"""Investigations & Suspicious Activity triage endpoints with rich forensic filtering."""

from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import EvidenceFile, ForensicEvent, Investigation, User
from app.schemas import EventStatusUpdate
from app.security import get_current_user, require_roles
from app.services.audit_service import record_audit

router = APIRouter(prefix="/api", tags=["Investigations & Suspicious Events"])


def _serialize_event(ev: ForensicEvent, evidence_uid: Optional[str] = None) -> dict:
    return {
        "event_uid": ev.event_uid,
        "investigation_id": ev.investigation_id,
        "evidence_uid": evidence_uid,
        "source_record_index": ev.source_record_index,
        "event_timestamp": ev.event_timestamp.isoformat(),
        "device_id": ev.device_id,
        "device_type": ev.device_type,
        "event_type": ev.event_type,
        "auth_status": ev.auth_status,
        "bluetooth_mac": ev.bluetooth_mac,
        "bluetooth_event": ev.bluetooth_event,
        "data_volume_bytes": ev.data_volume_bytes,
        "connection_status": ev.connection_status,
        "ip_or_gateway": ev.ip_or_gateway,
        "raw_record": ev.raw_record,
        "is_suspicious": ev.is_suspicious,
        "anomaly_score": ev.anomaly_score,
        "confidence": ev.confidence,
        "severity": ev.severity,
        "detection_algorithm": ev.detection_algorithm,
        "algorithm_scores": ev.algorithm_scores,
        "reason_for_detection": ev.reason_for_detection,
        "explainability": ev.explainability,
        "investigation_status": ev.investigation_status,
        "analyst_notes": ev.analyst_notes,
    }


@router.get("/investigations")
def list_investigations(
    mode: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    q = db.query(Investigation)
    if mode:
        q = q.filter(Investigation.mode == mode)
    items = q.order_by(Investigation.started_at.desc()).all()
    return {
        "investigations": [
            {
                "investigation_uid": inv.investigation_uid,
                "title": inv.title,
                "mode": inv.mode,
                "source_name": inv.source_name,
                "analyst_username": inv.analyst_username,
                "status": inv.status,
                "total_events": inv.total_events,
                "normal_events": inv.normal_events,
                "suspicious_events": inv.suspicious_events,
                "critical_alerts": inv.critical_alerts,
                "models_used": inv.models_used,
                "summary": inv.summary,
                "started_at": inv.started_at.isoformat() if inv.started_at else None,
                "completed_at": inv.completed_at.isoformat() if inv.completed_at else None,
            }
            for inv in items
        ]
    }


@router.get("/events/suspicious")
def list_suspicious_events(
    device_id: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    event_type: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    include_normal: bool = Query(default=False),
    limit: int = Query(default=200, ge=1, le=1000),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    q = db.query(ForensicEvent)
    if not include_normal:
        q = q.filter(ForensicEvent.is_suspicious.is_(True))
    if device_id:
        q = q.filter(ForensicEvent.device_id.ilike(f"%{device_id}%"))
    if severity:
        q = q.filter(ForensicEvent.severity == severity)
    if event_type:
        q = q.filter(ForensicEvent.event_type.ilike(f"%{event_type}%"))
    if status_filter:
        q = q.filter(ForensicEvent.investigation_status == status_filter)
    if date_from:
        try:
            dt_from = datetime.fromisoformat(date_from.replace("Z", "+00:00"))
            q = q.filter(ForensicEvent.event_timestamp >= dt_from)
        except ValueError:
            pass
    if date_to:
        try:
            dt_to = datetime.fromisoformat(date_to.replace("Z", "+00:00"))
            q = q.filter(ForensicEvent.event_timestamp <= dt_to)
        except ValueError:
            pass

    events = q.order_by(ForensicEvent.anomaly_score.desc(), ForensicEvent.event_timestamp.desc()).limit(limit).all()

    ev_ids = {e.evidence_file_id for e in events if e.evidence_file_id}
    evidence_map = {}
    if ev_ids:
        for ef in db.query(EvidenceFile).filter(EvidenceFile.id.in_(ev_ids)).all():
            evidence_map[ef.id] = ef.evidence_uid

    distinct_devices = sorted({r[0] for r in db.query(ForensicEvent.device_id).distinct().all() if r[0]})
    distinct_types = sorted({r[0] for r in db.query(ForensicEvent.event_type).distinct().all() if r[0]})

    return {
        "total_returned": len(events),
        "events": [_serialize_event(ev, evidence_map.get(ev.evidence_file_id)) for ev in events],
        "facets": {
            "devices": distinct_devices,
            "event_types": distinct_types,
            "severities": ["Low", "Medium", "High", "Critical"],
            "statuses": ["Open", "Under Investigation", "Confirmed Suspicious", "False Positive", "Closed"],
        },
    }


@router.patch("/events/{event_uid}/status")
def update_event_triage_status(
    event_uid: str,
    payload: EventStatusUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "investigator"])),
):
    ev = db.query(ForensicEvent).filter(ForensicEvent.event_uid == event_uid).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Forensic event not found.")

    old_status = ev.investigation_status
    ev.investigation_status = payload.investigation_status
    if payload.analyst_notes is not None:
        ev.analyst_notes = payload.analyst_notes
    db.commit()
    db.refresh(ev)

    record_audit(
        db,
        actor=current_user.username,
        role=current_user.role,
        action="EVENT_TRIAGE_UPDATED",
        resource_type="forensic_event",
        resource_id=event_uid,
        details=f"Status changed {old_status} -> {payload.investigation_status}",
    )

    return {"updated": True, "event": _serialize_event(ev)}
