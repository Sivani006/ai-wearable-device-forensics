"""Multi-format wearable forensic log parser (.csv, .json, .log, .txt) & cleaner."""

import csv
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from dateutil import parser as date_parser

STANDARD_FIELDS = [
    "timestamp",
    "device_id",
    "device_type",
    "event_type",
    "auth_status",
    "bluetooth_mac",
    "bluetooth_event",
    "data_volume_bytes",
    "connection_status",
    "ip_or_gateway",
    "label",
]

COLUMN_SYNONYMS: Dict[str, List[str]] = {
    "timestamp": [
        "timestamp", "time", "datetime", "date", "event_time", "recorded_at",
        "ts", "created_at", "log_time", "occurred_at",
    ],
    "device_id": [
        "device_id", "device", "wearable_id", "watch_id", "band_id",
        "serial", "device_serial", "client_id", "asset_id", "dev_id",
    ],
    "device_type": [
        "device_type", "model", "wearable_type", "device_model", "hardware", "platform",
    ],
    "event_type": [
        "event_type", "event", "activity", "action", "type", "category", "operation",
    ],
    "auth_status": [
        "auth_status", "auth", "authentication", "login_status", "auth_result", "status_auth",
    ],
    "bluetooth_mac": [
        "bluetooth_mac", "bt_mac", "mac", "mac_address", "ble_mac", "peer_mac", "bt_addr",
    ],
    "bluetooth_event": [
        "bluetooth_event", "bt_event", "ble_event", "bluetooth_action", "bt_status",
    ],
    "data_volume_bytes": [
        "data_volume_bytes", "bytes", "data_bytes", "transfer_bytes", "volume",
        "payload_size", "data_size", "bytes_transferred", "tx_bytes",
    ],
    "connection_status": [
        "connection_status", "conn_status", "status", "result", "state", "link_status",
    ],
    "ip_or_gateway": [
        "ip_or_gateway", "ip", "ip_address", "gateway", "remote_ip", "source_ip", "host",
    ],
    "label": [
        "label", "is_suspicious", "is_anomaly", "anomaly", "ground_truth", "class", "target",
    ],
}

TIMESTAMP_REGEX = re.compile(
    r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)
MAC_REGEX = re.compile(r"\b([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\b")
IP_REGEX = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
KV_REGEX = re.compile(r'([A-Za-z0-9_.-]+)=("[^"]*"|\S+)')


def parse_timestamp(value: Any) -> datetime:
    """Safely parse ISO, syslog, or epoch timestamps into UTC datetime."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if value is None or str(value).strip() == "":
        return datetime.now(timezone.utc)
    raw = str(value).strip()
    if raw.isdigit() and len(raw) in (10, 13):
        epoch = int(raw) / (1000.0 if len(raw) == 13 else 1.0)
        return datetime.fromtimestamp(epoch, tz=timezone.utc)
    try:
        dt = date_parser.parse(raw)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


def parse_float(value: Any, default: float = 0.0) -> float:
    if value is None:
        return default
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip().upper()
    if not text:
        return default
    multiplier = 1.0
    if text.endswith("MB"):
        multiplier = 1024 * 1024
        text = text[:-2].strip()
    elif text.endswith("KB"):
        multiplier = 1024
        text = text[:-2].strip()
    elif text.endswith("B") and text[:-1].replace(".", "", 1).isdigit():
        text = text[:-1].strip()
    try:
        return max(0.0, float(text) * multiplier)
    except ValueError:
        return default


def suggest_column_mapping(columns: List[str]) -> Dict[str, Optional[str]]:
    """Auto-map detected columns to WearForensics standard fields."""
    lower_lookup = {c.lower().strip(): c for c in columns}
    mapping: Dict[str, Optional[str]] = {}
    for std_field in STANDARD_FIELDS:
        matched = None
        for synonym in COLUMN_SYNONYMS.get(std_field, [std_field]):
            if synonym in lower_lookup:
                matched = lower_lookup[synonym]
                break
        if not matched:
            for col_lower, original in lower_lookup.items():
                if std_field in col_lower or any(s in col_lower for s in COLUMN_SYNONYMS.get(std_field, [])):
                    matched = original
                    break
        mapping[std_field] = matched
    return mapping


def _parse_unstructured_line(line: str, idx: int) -> Dict[str, Any]:
    """Extract forensic fields from .log or .txt lines using KV pairs + regex heuristics."""
    record: Dict[str, Any] = {"raw_line": line, "line_number": idx + 1}

    ts_match = TIMESTAMP_REGEX.search(line)
    if ts_match:
        record["timestamp"] = ts_match.group(1)

    for key, val in KV_REGEX.findall(line):
        clean_key = key.lower().strip()
        clean_val = val.strip('"')
        record[clean_key] = clean_val

    if "bluetooth_mac" not in record and "bt_mac" not in record and "mac" not in record:
        mac_match = MAC_REGEX.search(line)
        if mac_match:
            record["bluetooth_mac"] = mac_match.group(1).upper()

    if "ip_or_gateway" not in record and "ip" not in record:
        ip_match = IP_REGEX.search(line)
        if ip_match:
            record["ip_or_gateway"] = ip_match.group(1)

    lower = line.lower()
    if "event_type" not in record and "event" not in record:
        if any(k in lower for k in ("auth", "login", "pin", "token", "biometric")):
            record["event_type"] = "AUTH_EVENT"
        elif any(k in lower for k in ("ble", "bluetooth", "gatt", "pairing")):
            record["event_type"] = "BLUETOOTH_EVENT"
        elif any(k in lower for k in ("sync", "upload", "transfer", "exfil", "bytes")):
            record["event_type"] = "DATA_TRANSFER"
        elif any(k in lower for k in ("connect", "disconnect", "handshake")):
            record["event_type"] = "CONNECTION_EVENT"
        else:
            record["event_type"] = "SYSTEM_ACTIVITY"

    if "auth_status" not in record:
        if any(k in lower for k in ("auth_failed", "login_failed", "invalid_pin", "denied", "unauthorized", "failed")):
            record["auth_status"] = "FAILED"
        elif any(k in lower for k in ("auth_ok", "login_success", "authenticated", "verified")):
            record["auth_status"] = "SUCCESS"

    if "connection_status" not in record:
        if any(k in lower for k in ("failed", "timeout", "dropped", "refused", "rejected", "error")):
            record["connection_status"] = "FAILED"
        elif any(k in lower for k in ("connected", "success", "ok", "established")):
            record["connection_status"] = "SUCCESS"

    if "bluetooth_event" not in record and ("ble" in lower or "bluetooth" in lower or "pairing" in lower):
        if "unexpected" in lower or "unpaired" in lower or "rogue" in lower or "unknown" in lower:
            record["bluetooth_event"] = "UNEXPECTED_PAIRING"
        elif "connect" in lower:
            record["bluetooth_event"] = "BLE_CONNECT"
        elif "scan" in lower:
            record["bluetooth_event"] = "BLE_SCAN"
        else:
            record["bluetooth_event"] = "BLE_ACTIVITY"

    if "data_volume_bytes" not in record and "bytes" not in record:
        vol_match = re.search(r"(\d+(?:\.\d+)?)\s*(bytes|kb|mb)\b", lower)
        if vol_match:
            record["data_volume_bytes"] = f"{vol_match.group(1)}{vol_match.group(2)}"

    if "device_id" not in record and "device" not in record:
        dev_match = re.search(r"\b((?:WATCH|BAND|WEAR|DEV|FIT|RING|SENSOR)-[A-Za-z0-9_-]+)\b", line, re.IGNORECASE)
        record["device_id"] = dev_match.group(1).upper() if dev_match else "UNKNOWN-WEARABLE"

    return record


def extract_raw_records(filename: str, content: bytes) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Parse raw bytes (.csv, .json, .log, .txt) into list of dicts + detected column list."""
    ext = Path(filename).suffix.lower()
    text = content.decode("utf-8", errors="replace").strip()
    if not text:
        return [], []

    records: List[Dict[str, Any]] = []
    if ext == ".csv":
        reader = csv.DictReader(io.StringIO(text))
        columns = list(reader.fieldnames or [])
        for row in reader:
            cleaned = {k.strip(): (v.strip() if isinstance(v, str) else v) for k, v in row.items() if k is not None}
            if any(cleaned.values()):
                records.append(cleaned)
        return records, columns

    if ext == ".json":
        try:
            loaded = json.loads(text)
            if isinstance(loaded, dict):
                for key in ("events", "records", "logs", "data", "activities"):
                    if key in loaded and isinstance(loaded[key], list):
                        loaded = loaded[key]
                        break
                else:
                    loaded = [loaded]
            if isinstance(loaded, list):
                records = [item for item in loaded if isinstance(item, dict)]
        except json.JSONDecodeError:
            # Fallback to NDJSON (one JSON object per line)
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        records.append(obj)
                except json.JSONDecodeError:
                    continue
        columns = sorted({k for rec in records for k in rec.keys()})
        return records, columns

    # .log or .txt
    for idx, line in enumerate(text.splitlines()):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                obj = json.loads(stripped)
                if isinstance(obj, dict):
                    records.append(obj)
                    continue
            except json.JSONDecodeError:
                pass
        records.append(_parse_unstructured_line(stripped, idx))

    columns = sorted({k for rec in records for k in rec.keys() if k not in ("raw_line", "line_number")})
    return records, columns


def normalize_records(
    raw_records: List[Dict[str, Any]],
    detected_columns: List[str],
    column_mapping: Optional[Dict[str, Optional[str]]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Clean, normalize, and map raw parsed records into uniform forensic event dicts."""
    auto_map = suggest_column_mapping(detected_columns)
    effective_map = {**auto_map, **(column_mapping or {})}

    normalized: List[Dict[str, Any]] = []
    seen_fingerprints = set()
    duplicates_removed = 0
    missing_imputed = 0

    for idx, rec in enumerate(raw_records):
        def _pick(field: str, fallback: Any = None) -> Any:
            col = effective_map.get(field)
            if col and col in rec and rec[col] not in (None, ""):
                return rec[col]
            if field in rec and rec[field] not in (None, ""):
                return rec[field]
            return fallback

        raw_ts = _pick("timestamp")
        if not raw_ts:
            missing_imputed += 1
        event_ts = parse_timestamp(raw_ts)

        device_id = str(_pick("device_id", "UNKNOWN-DEVICE")).strip()
        if device_id in ("", "None", "null", "N/A"):
            device_id = "UNKNOWN-DEVICE"
            missing_imputed += 1

        device_type = str(_pick("device_type", "Wearable")).strip()
        event_type = str(_pick("event_type", "ACTIVITY_LOG")).strip().upper()
        auth_status = _pick("auth_status")
        auth_status = str(auth_status).strip().upper() if auth_status else None
        bt_mac = _pick("bluetooth_mac")
        bt_mac = str(bt_mac).strip().upper() if bt_mac else None
        bt_event = _pick("bluetooth_event")
        bt_event = str(bt_event).strip().upper() if bt_event else None
        data_bytes = parse_float(_pick("data_volume_bytes", 0.0))
        conn_status = _pick("connection_status")
        conn_status = str(conn_status).strip().upper() if conn_status else "UNKNOWN"
        ip_gateway = _pick("ip_or_gateway")
        ip_gateway = str(ip_gateway).strip() if ip_gateway else None

        raw_label = _pick("label")
        parsed_label: Optional[int] = None
        if raw_label is not None and str(raw_label).strip() != "":
            lbl = str(raw_label).strip().lower()
            if lbl in ("1", "true", "yes", "suspicious", "anomaly", "malicious", "attack"):
                parsed_label = 1
            elif lbl in ("0", "false", "no", "normal", "benign"):
                parsed_label = 0

        raw_record_str = rec.get("raw_line") if "raw_line" in rec else json.dumps(rec, default=str)

        fingerprint = f"{event_ts.isoformat()}|{device_id}|{event_type}|{data_bytes}|{bt_mac}|{auth_status}"
        if fingerprint in seen_fingerprints:
            duplicates_removed += 1
            continue
        seen_fingerprints.add(fingerprint)

        normalized.append(
            {
                "source_record_index": idx + 1,
                "event_timestamp": event_ts,
                "device_id": device_id,
                "device_type": device_type,
                "event_type": event_type,
                "auth_status": auth_status,
                "bluetooth_mac": bt_mac,
                "bluetooth_event": bt_event,
                "data_volume_bytes": data_bytes,
                "connection_status": conn_status,
                "ip_or_gateway": ip_gateway,
                "label": parsed_label,
                "raw_record": raw_record_str,
            }
        )

    preprocessing_stats = {
        "raw_records_read": len(raw_records),
        "normalized_records": len(normalized),
        "duplicates_removed": duplicates_removed,
        "missing_fields_imputed": missing_imputed,
        "effective_column_mapping": effective_map,
    }
    return normalized, preprocessing_stats
