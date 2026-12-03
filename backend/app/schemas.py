"""Pydantic request/response schemas for WearForensics AI."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    username: str
    password: str


class RegisterUserRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    email: str
    full_name: str
    password: str = Field(..., min_length=6)
    role: str = Field(default="investigator")


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class ColumnPreviewResponse(BaseModel):
    filename: str
    extension: str
    detected_columns: List[str]
    suggested_mapping: Dict[str, Optional[str]]
    sample_rows: List[Dict[str, Any]]
    total_preview_rows: int


class EventStatusUpdate(BaseModel):
    investigation_status: str = Field(
        ...,
        pattern="^(Open|Under Investigation|Confirmed Suspicious|False Positive|Closed)$",
    )
    analyst_notes: Optional[str] = None


class MLTrainRequest(BaseModel):
    contamination: float = Field(default=0.12, ge=0.01, le=0.45)
    enable_autoencoder: bool = True
    use_existing_db_events: bool = True


class LiveConnectRequest(BaseModel):
    adapter_id: str
    device_name: Optional[str] = None
    device_identifier: Optional[str] = None
    authorization_granted: bool = False
    credentials: Optional[Dict[str, Any]] = None


class LiveEventIn(BaseModel):
    timestamp: Optional[str] = None
    device_id: str
    device_type: Optional[str] = "Wearable-BLE"
    event_type: str
    auth_status: Optional[str] = None
    bluetooth_mac: Optional[str] = None
    bluetooth_event: Optional[str] = None
    data_volume_bytes: float = 0.0
    connection_status: Optional[str] = None
    ip_or_gateway: Optional[str] = None
    raw_payload: Optional[Dict[str, Any]] = None


class LiveBatchIngestRequest(BaseModel):
    session_uid: str
    events: List[LiveEventIn]


class SettingUpdateRequest(BaseModel):
    sensitivity_threshold: Optional[float] = Field(default=None, ge=0.2, le=0.95)
    contamination: Optional[float] = Field(default=None, ge=0.01, le=0.45)
    enable_autoencoder: Optional[bool] = None
    retention_days: Optional[int] = Field(default=None, ge=7, le=3650)
    postgres_dsn_preview: Optional[str] = None
