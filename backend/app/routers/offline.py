"""Option 1: Offline Forensic File Analysis module (.log, .csv, .txt, .json)."""

import json
import uuid
from datetime import datetime, timezone
from typing import Dict, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.database import get_db
from app.ml.anomaly_engine import ml_engine
from app.models import ForensicEvent, Investigation, SystemSetting, User
from app.schemas import ColumnPreviewResponse
from app.security import require_roles, validate_uploaded_file
from app.services.audit_service import record_audit
from app.services.evidence_service import store_evidence_file
from app.services.parser_service import extract_raw_records, normalize_records, suggest_column_mapping

router = APIRouter(prefix="/api/offline", tags=["Offline Forensic Analysis"])


def _get_threshold(db: Session) -> float:
    setting = db.query(SystemSetting).filter(SystemSetting.key == "ml_config").first()
    if setting and isinstance(setting.value, dict):
        return float(setting.value.get("sensitivity_threshold", 0.52))
    return 0.52


@router.post("/preview", response_model=ColumnPreviewResponse)
async def preview_forensic_file(
    file: UploadFile = File(...),
    _user: User = Depends(require_roles(["admin", "investigator", "viewer"])),
):
    """Inspect uploaded forensic file columns & sample rows before running full ML analysis."""
    content = await file.read()
    safe_name, ext = validate_uploaded_file(file.filename or "sample.csv", content)
    raw_records, detected_columns = extract_raw_records(safe_name, content)
    if not raw_records:
        raise HTTPException(status_code=400, detail="No parsable forensic records found in file.")

    suggested = suggest_column_mapping(detected_columns)
    return ColumnPreviewResponse(
        filename=safe_name,
        extension=ext,
        detected_columns=detected_columns,
        suggested_mapping=suggested,
        sample_rows=raw_records[:8],
        total_preview_rows=len(raw_records),
    )


@router.post("/analyze")
async def analyze_offline_file(
    file: UploadFile = File(...),
    title: Optional[str] = Form(default=None),
    column_mapping_json: Optional[str] = Form(default=None),
    notes: Optional[str] = Form(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "investigator"])),
):
    """Preserve original file in SHA-256 vault, preprocess records, and run ML anomaly detection."""
    content = await file.read()
    safe_name, _ext = validate_uploaded_file(file.filename or "evidence.log", content)

    custom_mapping: Optional[Dict[str, Optional[str]]] = None
    if column_mapping_json:
        try:
            loaded = json.loads(column_mapping_json)
            if isinstance(loaded, dict):
                custom_mapping = loaded
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail="Invalid column_mapping_json format.") from exc

    raw_records, detected_columns = extract_raw_records(safe_name, content)
    if not raw_records:
        raise HTTPException(status_code=400, detail="Uploaded file contains zero valid wearable records.")

    normalized_events, prep_stats = normalize_records(raw_records, detected_columns, custom_mapping)
    if not normalized_events:
        raise HTTPException(status_code=400, detail="Normalization produced zero usable events.")

    # 1. Store original unmodified file in Evidence Vault with SHA-256
    evidence = store_evidence_file(
        db,
        filename=safe_name,
        content=content,
        uploaded_by=current_user.username,
        detected_columns=detected_columns,
        column_mapping=prep_stats["effective_column_mapping"],
        notes=notes,
    )

    # 2. Run multi-algorithm ML anomaly detection
    threshold = _get_threshold(db)
    scored_events, eval_metrics = ml_engine.score_events(
        normalized_events,
        sensitivity_threshold=threshold,
        retrain_unsupervised_on_batch=True,
    )

    suspicious_count = sum(1 for e in scored_events if e["is_suspicious"])
    critical_count = sum(1 for e in scored_events if e["is_suspicious"] and e["severity"] == "Critical")
    normal_count = len(scored_events) - suspicious_count

    inv_uid = f"INV-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"
    investigation = Investigation(
        investigation_uid=inv_uid,
        title=title or f"Offline Analysis: {safe_name}",
        mode="OFFLINE_FILE",
        source_name=safe_name,
        evidence_file_id=evidence.id,
        analyst_username=current_user.username,
        status="COMPLETED",
        total_events=len(scored_events),
        normal_events=normal_count,
        suspicious_events=suspicious_count,
        critical_alerts=critical_count,
        models_used=list(scored_events[0]["algorithm_scores"].keys()) if scored_events else [],
        summary=(
            f"Analysed {len(scored_events)} cleaned wearable events from {safe_name}. "
            f"Identified {suspicious_count} suspicious event(s) requiring investigation "
            f"({critical_count} critical)."
        ),
        completed_at=datetime.now(timezone.utc),
    )
    db.add(investigation)
    db.commit()
    db.refresh(investigation)

    db_events = []
    for ev in scored_events:
        ev_uid = f"EVT-{uuid.uuid4().hex[:12].upper()}"
        db_ev = ForensicEvent(
            event_uid=ev_uid,
            investigation_id=investigation.id,
            evidence_file_id=evidence.id,
            source_record_index=ev["source_record_index"],
            event_timestamp=ev["event_timestamp"],
            device_id=ev["device_id"],
            device_type=ev["device_type"],
            event_type=ev["event_type"],
            auth_status=ev["auth_status"],
            bluetooth_mac=ev["bluetooth_mac"],
            bluetooth_event=ev["bluetooth_event"],
            data_volume_bytes=ev["data_volume_bytes"],
            connection_status=ev["connection_status"],
            ip_or_gateway=ev["ip_or_gateway"],
            raw_record=ev["raw_record"],
            is_suspicious=ev["is_suspicious"],
            anomaly_score=ev["anomaly_score"],
            confidence=ev["confidence"],
            severity=ev["severity"],
            detection_algorithm=ev["detection_algorithm"],
            algorithm_scores=ev["algorithm_scores"],
            reason_for_detection=ev["reason_for_detection"],
            explainability=ev["explainability"],
            investigation_status="Open" if ev["is_suspicious"] else "Closed",
        )
        db_events.append(db_ev)

    db.add_all(db_events)
    db.commit()

    record_audit(
        db,
        actor=current_user.username,
        role=current_user.role,
        action="OFFLINE_ANALYSIS_COMPLETED",
        resource_type="investigation",
        resource_id=inv_uid,
        details=f"File={safe_name}, SHA256={evidence.sha256_hash[:16]}..., Events={len(scored_events)}, Suspicious={suspicious_count}",
    )

    suspicious_preview = [
        {
            "event_uid": e.event_uid,
            "source_record_index": e.source_record_index,
            "event_timestamp": e.event_timestamp.isoformat(),
            "device_id": e.device_id,
            "event_type": e.event_type,
            "severity": e.severity,
            "anomaly_score": e.anomaly_score,
            "confidence": e.confidence,
            "detection_algorithm": e.detection_algorithm,
            "algorithm_scores": e.algorithm_scores,
            "reason_for_detection": e.reason_for_detection,
            "explainability": e.explainability,
            "raw_record": e.raw_record,
        }
        for e in db_events
        if e.is_suspicious
    ]

    return {
        "investigation": {
            "investigation_uid": investigation.investigation_uid,
            "title": investigation.title,
            "mode": investigation.mode,
            "total_events": investigation.total_events,
            "normal_events": investigation.normal_events,
            "suspicious_events": investigation.suspicious_events,
            "critical_alerts": investigation.critical_alerts,
            "models_used": investigation.models_used,
            "summary": investigation.summary,
        },
        "evidence": {
            "evidence_uid": evidence.evidence_uid,
            "original_filename": evidence.original_filename,
            "file_size_bytes": evidence.file_size_bytes,
            "sha256_hash": evidence.sha256_hash,
            "integrity_status": evidence.integrity_status,
            "upload_timestamp": evidence.upload_timestamp.isoformat(),
        },
        "preprocessing": prep_stats,
        "evaluation_metrics": eval_metrics,
        "suspicious_events": suspicious_preview,
    }
