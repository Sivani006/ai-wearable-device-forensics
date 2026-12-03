"""SQLAlchemy ORM models for wearable forensics, evidence vault, ML & audit."""

from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(128), unique=True, nullable=False)
    full_name = Column(String(128), nullable=False)
    role = Column(String(32), nullable=False, default="investigator")  # admin, investigator, viewer
    password_hash = Column(String(256), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class EvidenceFile(Base):
    __tablename__ = "evidence_files"

    id = Column(Integer, primary_key=True, index=True)
    evidence_uid = Column(String(64), unique=True, nullable=False, index=True)
    original_filename = Column(String(255), nullable=False)
    stored_path = Column(String(512), nullable=False)
    file_extension = Column(String(16), nullable=False)
    file_size_bytes = Column(Integer, nullable=False)
    sha256_hash = Column(String(64), nullable=False, index=True)
    detected_columns = Column(JSON, nullable=True)
    column_mapping = Column(JSON, nullable=True)
    uploaded_by = Column(String(64), nullable=False)
    upload_timestamp = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_verified_at = Column(DateTime(timezone=True), nullable=True)
    integrity_status = Column(String(32), default="VERIFIED", nullable=False)
    notes = Column(Text, nullable=True)

    investigations = relationship("Investigation", back_populates="evidence_file")


class Investigation(Base):
    __tablename__ = "investigations"

    id = Column(Integer, primary_key=True, index=True)
    investigation_uid = Column(String(64), unique=True, nullable=False, index=True)
    title = Column(String(200), nullable=False)
    mode = Column(String(32), nullable=False, index=True)  # OFFLINE_FILE | LIVE_DEVICE
    source_name = Column(String(255), nullable=False)
    evidence_file_id = Column(Integer, ForeignKey("evidence_files.id"), nullable=True)
    adapter_id = Column(String(64), nullable=True)
    analyst_username = Column(String(64), nullable=False)
    status = Column(String(32), default="COMPLETED", nullable=False)
    total_events = Column(Integer, default=0, nullable=False)
    normal_events = Column(Integer, default=0, nullable=False)
    suspicious_events = Column(Integer, default=0, nullable=False)
    critical_alerts = Column(Integer, default=0, nullable=False)
    models_used = Column(JSON, nullable=True)
    summary = Column(Text, nullable=True)
    started_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    evidence_file = relationship("EvidenceFile", back_populates="investigations")
    events = relationship("ForensicEvent", back_populates="investigation", cascade="all, delete-orphan")


class ForensicEvent(Base):
    __tablename__ = "forensic_events"

    id = Column(Integer, primary_key=True, index=True)
    event_uid = Column(String(64), unique=True, nullable=False, index=True)
    investigation_id = Column(Integer, ForeignKey("investigations.id"), nullable=False, index=True)
    evidence_file_id = Column(Integer, ForeignKey("evidence_files.id"), nullable=True)
    source_record_index = Column(Integer, nullable=True)
    event_timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    device_id = Column(String(128), nullable=False, index=True)
    device_type = Column(String(64), nullable=True)
    event_type = Column(String(64), nullable=False, index=True)
    auth_status = Column(String(32), nullable=True)
    bluetooth_mac = Column(String(64), nullable=True)
    bluetooth_event = Column(String(64), nullable=True)
    data_volume_bytes = Column(Float, default=0.0, nullable=False)
    connection_status = Column(String(32), nullable=True)
    ip_or_gateway = Column(String(64), nullable=True)
    raw_record = Column(Text, nullable=False)

    # AI / ML outputs
    is_suspicious = Column(Boolean, default=False, nullable=False, index=True)
    anomaly_score = Column(Float, default=0.0, nullable=False, index=True)
    confidence = Column(Float, default=0.0, nullable=False)
    severity = Column(String(16), default="Normal", nullable=False, index=True)  # Normal, Low, Medium, High, Critical
    detection_algorithm = Column(String(128), nullable=True)
    algorithm_scores = Column(JSON, nullable=True)
    reason_for_detection = Column(Text, nullable=True)
    explainability = Column(JSON, nullable=True)

    # Forensic triage workflow
    investigation_status = Column(
        String(32), default="Open", nullable=False, index=True
    )  # Open, Under Investigation, Confirmed Suspicious, False Positive, Closed
    analyst_notes = Column(Text, nullable=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    investigation = relationship("Investigation", back_populates="events")


class LiveDeviceSession(Base):
    __tablename__ = "live_device_sessions"

    id = Column(Integer, primary_key=True, index=True)
    session_uid = Column(String(64), unique=True, nullable=False, index=True)
    adapter_id = Column(String(64), nullable=False)
    device_name = Column(String(128), nullable=False)
    device_identifier = Column(String(128), nullable=False)
    transport = Column(String(32), nullable=False)  # WEB_BLE, USB_ADB, COMPANION_API, OS_BLUETOOTH
    authorization_granted = Column(Boolean, default=False, nullable=False)
    connection_status = Column(String(32), default="DISCONNECTED", nullable=False)
    data_collection_status = Column(String(32), default="IDLE", nullable=False)
    investigation_id = Column(Integer, ForeignKey("investigations.id"), nullable=True)
    events_received = Column(Integer, default=0, nullable=False)
    suspicious_detected = Column(Integer, default=0, nullable=False)
    session_metadata = Column(JSON, nullable=True)
    started_by = Column(String(64), nullable=False)
    connected_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    disconnected_at = Column(DateTime(timezone=True), nullable=True)


class MLModelRun(Base):
    __tablename__ = "ml_model_runs"

    id = Column(Integer, primary_key=True, index=True)
    run_uid = Column(String(64), unique=True, nullable=False, index=True)
    algorithm = Column(String(64), nullable=False)
    status = Column(String(32), nullable=False)
    training_samples = Column(Integer, default=0, nullable=False)
    contamination = Column(Float, default=0.12, nullable=False)
    metrics = Column(JSON, nullable=True)
    feature_importances = Column(JSON, nullable=True)
    trained_by = Column(String(64), nullable=False)
    trained_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    actor = Column(String(64), nullable=False, index=True)
    role = Column(String(32), nullable=False)
    action = Column(String(64), nullable=False, index=True)
    resource_type = Column(String(64), nullable=False)
    resource_id = Column(String(128), nullable=True)
    details = Column(Text, nullable=True)
    status = Column(String(24), default="SUCCESS", nullable=False)


class SystemSetting(Base):
    __tablename__ = "system_settings"

    key = Column(String(64), primary_key=True)
    value = Column(JSON, nullable=False)
    updated_by = Column(String(64), nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
