"""Forensic Evidence Vault service: immutable storage & SHA-256 verification."""

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from sqlalchemy.orm import Session

from app.config import EVIDENCE_VAULT_DIR
from app.models import EvidenceFile
from app.security import compute_sha256, validate_uploaded_file


def store_evidence_file(
    db: Session,
    *,
    filename: str,
    content: bytes,
    uploaded_by: str,
    detected_columns: Optional[List[str]] = None,
    column_mapping: Optional[Dict[str, Optional[str]]] = None,
    notes: Optional[str] = None,
) -> EvidenceFile:
    """Persist an exact unmodified copy of the uploaded evidence file with SHA-256."""
    safe_name, ext = validate_uploaded_file(filename, content)
    sha256_digest = compute_sha256(content)
    evidence_uid = f"EV-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"

    vault_filename = f"{evidence_uid}_{safe_name}"
    vault_path = EVIDENCE_VAULT_DIR / vault_filename

    # Write original bytes verbatim — never modified after creation
    vault_path.write_bytes(content)

    record = EvidenceFile(
        evidence_uid=evidence_uid,
        original_filename=safe_name,
        stored_path=str(vault_path),
        file_extension=ext,
        file_size_bytes=len(content),
        sha256_hash=sha256_digest,
        detected_columns=detected_columns or [],
        column_mapping=column_mapping or {},
        uploaded_by=uploaded_by,
        integrity_status="VERIFIED",
        last_verified_at=datetime.now(timezone.utc),
        notes=notes,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def verify_evidence_integrity(db: Session, evidence: EvidenceFile) -> dict:
    """Recompute SHA-256 hash of preserved vault file and compare against stored digest."""
    file_path = Path(evidence.stored_path)
    now = datetime.now(timezone.utc)

    if not file_path.exists():
        evidence.integrity_status = "MISSING_FILE"
        evidence.last_verified_at = now
        db.commit()
        return {
            "evidence_uid": evidence.evidence_uid,
            "verified": False,
            "integrity_status": "MISSING_FILE",
            "expected_sha256": evidence.sha256_hash,
            "actual_sha256": None,
            "verified_at": now.isoformat(),
        }

    actual_bytes = file_path.read_bytes()
    actual_hash = compute_sha256(actual_bytes)
    matches = actual_hash == evidence.sha256_hash
    evidence.integrity_status = "VERIFIED" if matches else "TAMPERED"
    evidence.last_verified_at = now
    db.commit()

    return {
        "evidence_uid": evidence.evidence_uid,
        "verified": matches,
        "integrity_status": evidence.integrity_status,
        "expected_sha256": evidence.sha256_hash,
        "actual_sha256": actual_hash,
        "file_size_bytes": len(actual_bytes),
        "verified_at": now.isoformat(),
    }
