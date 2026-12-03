"""Forensic Evidence Vault, SHA-256 verification, and Audit Log endpoints."""

from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, EvidenceFile, User
from app.security import get_current_user, require_roles
from app.services.audit_service import record_audit
from app.services.evidence_service import verify_evidence_integrity

router = APIRouter(prefix="/api", tags=["Forensic Evidence & Audit"])


@router.get("/evidence")
def list_evidence_files(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    files = db.query(EvidenceFile).order_by(EvidenceFile.upload_timestamp.desc()).all()
    return {
        "evidence_files": [
            {
                "evidence_uid": f.evidence_uid,
                "original_filename": f.original_filename,
                "file_extension": f.file_extension,
                "file_size_bytes": f.file_size_bytes,
                "sha256_hash": f.sha256_hash,
                "detected_columns": f.detected_columns,
                "column_mapping": f.column_mapping,
                "uploaded_by": f.uploaded_by,
                "upload_timestamp": f.upload_timestamp.isoformat(),
                "last_verified_at": f.last_verified_at.isoformat() if f.last_verified_at else None,
                "integrity_status": f.integrity_status,
                "notes": f.notes,
            }
            for f in files
        ]
    }


@router.post("/evidence/{evidence_uid}/verify")
def verify_evidence(
    evidence_uid: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "investigator", "viewer"])),
):
    evidence = db.query(EvidenceFile).filter(EvidenceFile.evidence_uid == evidence_uid).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence file not found.")

    result = verify_evidence_integrity(db, evidence)
    record_audit(
        db,
        actor=current_user.username,
        role=current_user.role,
        action="EVIDENCE_INTEGRITY_VERIFIED",
        resource_type="evidence_file",
        resource_id=evidence_uid,
        details=f"Result={result['integrity_status']}",
        status="SUCCESS" if result["verified"] else "ALERT",
    )
    return result


@router.get("/evidence/{evidence_uid}/download")
def download_original_evidence(
    evidence_uid: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "investigator"])),
):
    evidence = db.query(EvidenceFile).filter(EvidenceFile.evidence_uid == evidence_uid).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence file not found.")
    path = Path(evidence.stored_path)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Preserved evidence file missing from vault.")

    record_audit(
        db,
        actor=current_user.username,
        role=current_user.role,
        action="EVIDENCE_ORIGINAL_DOWNLOADED",
        resource_type="evidence_file",
        resource_id=evidence_uid,
        details=f"Downloaded unmodified {evidence.original_filename}",
    )
    return FileResponse(path=str(path), filename=evidence.original_filename, media_type="application/octet-stream")


@router.get("/audit-logs")
def get_audit_logs(
    limit: int = 100,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    logs = db.query(AuditLog).order_by(AuditLog.timestamp.desc()).limit(min(limit, 500)).all()
    return {
        "audit_logs": [
            {
                "id": log.id,
                "timestamp": log.timestamp.isoformat(),
                "actor": log.actor,
                "role": log.role,
                "action": log.action,
                "resource_type": log.resource_type,
                "resource_id": log.resource_id,
                "details": log.details,
                "status": log.status,
            }
            for log in logs
        ]
    }
