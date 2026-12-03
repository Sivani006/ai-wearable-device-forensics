"""System configuration, ML threshold tuning, and database architecture settings."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.config import DATABASE_URL
from app.database import get_db
from app.models import SystemSetting, User
from app.schemas import SettingUpdateRequest
from app.security import get_current_user, require_roles
from app.services.audit_service import record_audit

router = APIRouter(prefix="/api/settings", tags=["Settings"])

DEFAULT_ML_CONFIG = {
    "sensitivity_threshold": 0.52,
    "contamination": 0.12,
    "enable_autoencoder": True,
    "retention_days": 365,
    "database_backend": "PostgreSQL" if DATABASE_URL.startswith("postgresql") else "SQLite (PostgreSQL-compatible)",
}


@router.get("")
def get_settings(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    setting = db.query(SystemSetting).filter(SystemSetting.key == "ml_config").first()
    config = {**DEFAULT_ML_CONFIG, **(setting.value if setting and isinstance(setting.value, dict) else {})}
    return {"settings": config}


@router.put("")
def update_settings(
    payload: SettingUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "investigator"])),
):
    setting = db.query(SystemSetting).filter(SystemSetting.key == "ml_config").first()
    current = {**DEFAULT_ML_CONFIG, **(setting.value if setting and isinstance(setting.value, dict) else {})}

    updates = payload.model_dump(exclude_none=True)
    current.update(updates)

    if setting:
        setting.value = current
        setting.updated_by = current_user.username
    else:
        setting = SystemSetting(key="ml_config", value=current, updated_by=current_user.username)
        db.add(setting)

    db.commit()
    record_audit(
        db,
        actor=current_user.username,
        role=current_user.role,
        action="SETTINGS_UPDATED",
        resource_type="system_settings",
        resource_id="ml_config",
        details=f"Updated keys: {list(updates.keys())}",
    )
    return {"settings": current}
