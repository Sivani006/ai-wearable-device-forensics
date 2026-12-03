"""Unit tests for multi-format log parsers, file validation, and SHA-256 evidence vault."""

from pathlib import Path
import pytest
from fastapi import HTTPException

from app.database import SessionLocal
from app.security import compute_sha256, validate_uploaded_file
from app.services.evidence_service import store_evidence_file, verify_evidence_integrity
from app.services.parser_service import extract_raw_records, normalize_records

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "sample_datasets"


def test_parse_all_supported_formats():
    for fname in (
        "wearable_mixed_forensic.csv",
        "smartwatch_system.log",
        "ble_activity.json",
        "wearable_raw_events.txt",
    ):
        raw_bytes = (SAMPLES_DIR / fname).read_bytes()
        raw_records, cols = extract_raw_records(fname, raw_bytes)
        assert len(raw_records) >= 3, f"Expected >=3 records from {fname}"
        normalized, stats = normalize_records(raw_records, cols)
        assert len(normalized) >= 3
        assert stats["normalized_records"] == len(normalized)


def test_custom_column_mapping():
    raw_bytes = (SAMPLES_DIR / "custom_columns_fitband.csv").read_bytes()
    raw_records, cols = extract_raw_records("custom_columns_fitband.csv", raw_bytes)
    custom_map = {
        "timestamp": "recorded_at",
        "device_id": "watch_serial",
        "device_type": "hardware_model",
        "event_type": "action_name",
        "auth_status": "login_result",
        "bluetooth_mac": "ble_addr",
        "bluetooth_event": "ble_status",
        "data_volume_bytes": "tx_bytes",
        "connection_status": "link_state",
        "ip_or_gateway": "gateway_ip",
    }
    normalized, _ = normalize_records(raw_records, cols, custom_map)
    assert normalized[0]["device_id"] == "BAND-CUST-10"
    assert normalized[3]["device_id"] == "UNKNOWN-CUST-99"
    assert normalized[3]["data_volume_bytes"] == 16777216.0


def test_file_upload_validation_rejects_unsafe_inputs():
    with pytest.raises(HTTPException) as exc1:
        validate_uploaded_file("malware.exe", b"MZ...")
    assert exc1.value.status_code == 400

    with pytest.raises(HTTPException) as exc2:
        validate_uploaded_file("empty.csv", b"")
    assert exc2.value.status_code == 400

    with pytest.raises(HTTPException) as exc3:
        validate_uploaded_file("fake.log", b"abc\x00\x00binary")
    assert exc3.value.status_code == 400


def test_evidence_preservation_and_tamper_detection():
    db = SessionLocal()
    try:
        original = b"timestamp,device_id,event_type\n2026-12-01T10:00:00Z,WATCH-1,HEART_RATE_SYNC\n"
        ev = store_evidence_file(
            db,
            filename="custody_test.csv",
            content=original,
            uploaded_by="investigator",
        )
        assert ev.sha256_hash == compute_sha256(original)
        verified = verify_evidence_integrity(db, ev)
        assert verified["verified"] is True
        assert verified["integrity_status"] == "VERIFIED"

        # Simulate external tampering on vault file and verify detection
        vault_file = Path(ev.stored_path)
        vault_file.write_bytes(original + b"TAMPERED_LINE\n")
        tampered = verify_evidence_integrity(db, ev)
        assert tampered["verified"] is False
        assert tampered["integrity_status"] == "TAMPERED"
    finally:
        db.close()
