"""Feature extraction and preprocessing for wearable forensic events."""

from collections import Counter, defaultdict
from datetime import datetime
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd

FEATURE_NAMES = [
    "hour_sin",
    "hour_cos",
    "is_unusual_hour",
    "log_data_volume",
    "data_volume_zscore",
    "is_auth_failure",
    "is_conn_failure",
    "failed_auth_streak",
    "conn_failure_streak",
    "is_unexpected_bt",
    "has_bt_mac",
    "is_unknown_device",
    "device_rarity_score",
    "log_inter_arrival_sec",
    "event_type_code",
]

EVENT_TYPE_CODES = {
    "SYSTEM_ACTIVITY": 0.1,
    "ACTIVITY_LOG": 0.15,
    "HEART_RATE_SYNC": 0.2,
    "STEP_SYNC": 0.2,
    "HEALTH_SYNC": 0.25,
    "CONNECTION_EVENT": 0.4,
    "BLUETOOTH_EVENT": 0.55,
    "BLE_SCAN": 0.55,
    "BLE_CONNECT": 0.6,
    "DATA_TRANSFER": 0.7,
    "AUTH_EVENT": 0.85,
    "LOGIN": 0.85,
    "FIRMWARE_UPDATE": 0.9,
}


def extract_feature_matrix(events: List[Dict[str, Any]]) -> Tuple[np.ndarray, pd.DataFrame]:
    """Convert normalized forensic events into a scaled-ready numeric feature matrix."""
    if not events:
        return np.empty((0, len(FEATURE_NAMES)), dtype=float), pd.DataFrame(columns=FEATURE_NAMES)

    total = max(len(events), 1)
    device_counts = Counter(e.get("device_id", "UNKNOWN") for e in events)
    volumes = np.array([float(e.get("data_volume_bytes") or 0.0) for e in events], dtype=float)
    vol_mean = float(np.mean(volumes))
    vol_std = float(np.std(volumes)) if float(np.std(volumes)) > 1e-6 else 1.0

    # Sort indices chronologically per device to compute streaks and inter-arrival times
    indexed = sorted(
        enumerate(events),
        key=lambda pair: (
            pair[1].get("device_id", ""),
            pair[1].get("event_timestamp") or datetime.min,
        ),
    )

    last_ts: Dict[str, datetime] = {}
    auth_fail_streak: Dict[str, int] = defaultdict(int)
    conn_fail_streak: Dict[str, int] = defaultdict(int)
    per_event_streaks: Dict[int, Tuple[int, int, float]] = {}

    for orig_idx, ev in indexed:
        dev = ev.get("device_id", "UNKNOWN")
        ts = ev.get("event_timestamp")
        auth_status = (ev.get("auth_status") or "").upper()
        conn_status = (ev.get("connection_status") or "").upper()

        if any(tok in auth_status for tok in ("FAIL", "DENIED", "INVALID", "UNAUTHORIZED")):
            auth_fail_streak[dev] += 1
        elif auth_status in ("SUCCESS", "OK", "AUTHENTICATED"):
            auth_fail_streak[dev] = 0

        if any(tok in conn_status for tok in ("FAIL", "TIMEOUT", "DROP", "REFUSED", "ERROR")):
            conn_fail_streak[dev] += 1
        elif conn_status in ("SUCCESS", "OK", "CONNECTED", "ESTABLISHED"):
            conn_fail_streak[dev] = 0

        inter_sec = 60.0
        if isinstance(ts, datetime) and dev in last_ts:
            diff = abs((ts - last_ts[dev]).total_seconds())
            inter_sec = max(0.5, min(diff, 86400.0))
        if isinstance(ts, datetime):
            last_ts[dev] = ts

        per_event_streaks[orig_idx] = (
            auth_fail_streak[dev],
            conn_fail_streak[dev],
            float(np.log1p(inter_sec)),
        )

    rows: List[List[float]] = []
    for idx, ev in enumerate(events):
        ts = ev.get("event_timestamp")
        hour = ts.hour + (ts.minute / 60.0) if isinstance(ts, datetime) else 12.0
        hour_sin = float(np.sin(2.0 * np.pi * hour / 24.0))
        hour_cos = float(np.cos(2.0 * np.pi * hour / 24.0))
        is_unusual_hour = 1.0 if (1 <= int(hour) <= 4) else 0.0

        vol = float(ev.get("data_volume_bytes") or 0.0)
        log_vol = float(np.log1p(max(vol, 0.0)))
        vol_z = float(max(-3.0, min(10.0, (vol - vol_mean) / vol_std)))

        auth_status = (ev.get("auth_status") or "").upper()
        conn_status = (ev.get("connection_status") or "").upper()
        bt_event = (ev.get("bluetooth_event") or "").upper()
        bt_mac = (ev.get("bluetooth_mac") or "").strip()
        dev = (ev.get("device_id") or "UNKNOWN").strip()
        ev_type = (ev.get("event_type") or "SYSTEM_ACTIVITY").upper()

        is_auth_fail = 1.0 if any(t in auth_status for t in ("FAIL", "DENIED", "INVALID", "UNAUTHORIZED")) else 0.0
        is_conn_fail = 1.0 if any(t in conn_status for t in ("FAIL", "TIMEOUT", "DROP", "REFUSED", "ERROR")) else 0.0
        is_unexpected_bt = (
            1.0
            if any(t in bt_event for t in ("UNEXPECTED", "UNPAIRED", "ROGUE", "UNKNOWN", "UNAUTHORIZED", "SPOOF"))
            else 0.0
        )
        has_bt_mac = 1.0 if bt_mac else 0.0
        is_unknown_dev = 1.0 if ("UNKNOWN" in dev.upper() or "ROGUE" in dev.upper() or "UNREG" in dev.upper()) else 0.0

        freq = device_counts.get(dev, 1)
        device_rarity = float(1.0 - (freq / total))

        a_streak, c_streak, log_inter = per_event_streaks[idx]
        ev_code = EVENT_TYPE_CODES.get(ev_type, 0.5)

        rows.append(
            [
                hour_sin,
                hour_cos,
                is_unusual_hour,
                log_vol,
                vol_z,
                is_auth_fail,
                is_conn_fail,
                float(min(a_streak, 10)),
                float(min(c_streak, 10)),
                is_unexpected_bt,
                has_bt_mac,
                is_unknown_dev,
                device_rarity,
                log_inter,
                ev_code,
            ]
        )

    matrix = np.array(rows, dtype=float)
    df = pd.DataFrame(matrix, columns=FEATURE_NAMES)
    return matrix, df
