"""Downloadable Forensic Investigation Reports (HTML, JSON, CSV)."""

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import EvidenceFile, ForensicEvent, Investigation, User
from app.security import get_current_user
from app.services.audit_service import record_audit
from app.services.report_service import generate_csv_report, generate_html_report, generate_json_report

router = APIRouter(prefix="/api/reports", tags=["Investigation Reports"])


@router.get("/{investigation_uid}/export")
def export_investigation_report(
    investigation_uid: str,
    format: str = Query(default="html", pattern="^(html|json|csv)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    investigation = (
        db.query(Investigation)
        .filter(Investigation.investigation_uid == investigation_uid)
        .first()
    )
    if not investigation:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    events = (
        db.query(ForensicEvent)
        .filter(ForensicEvent.investigation_id == investigation.id)
        .order_by(ForensicEvent.event_timestamp.asc())
        .all()
    )
    evidence = (
        db.query(EvidenceFile).filter(EvidenceFile.id == investigation.evidence_file_id).first()
        if investigation.evidence_file_id
        else None
    )

    record_audit(
        db,
        actor=current_user.username,
        role=current_user.role,
        action="FORENSIC_REPORT_EXPORTED",
        resource_type="investigation",
        resource_id=investigation_uid,
        details=f"Format={format.upper()}",
    )

    if format == "json":
        body = generate_json_report(investigation, events, evidence, current_user.username)
        return Response(
            content=body,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{investigation_uid}_report.json"'},
        )
    if format == "csv":
        body = generate_csv_report(events)
        return Response(
            content=body,
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{investigation_uid}_events.csv"'},
        )

    body = generate_html_report(investigation, events, evidence, current_user.username)
    return Response(
        content=body,
        media_type="text/html",
        headers={"Content-Disposition": f'attachment; filename="{investigation_uid}_dossier.html"'},
    )
