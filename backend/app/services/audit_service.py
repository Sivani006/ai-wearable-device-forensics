"""Audit logging service for forensic chain-of-custody and security tracking."""

from typing import Optional
from sqlalchemy.orm import Session

from app.models import AuditLog


def record_audit(
    db: Session,
    *,
    actor: str,
    role: str,
    action: str,
    resource_type: str,
    resource_id: Optional[str] = None,
    details: Optional[str] = None,
    status: str = "SUCCESS",
) -> AuditLog:
    entry = AuditLog(
        actor=actor,
        role=role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=details,
        status=status,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry
