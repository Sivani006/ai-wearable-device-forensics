"""Integration tests for Option 2 Live Device Adapters & Strict No-Fake-Data Policy."""

from tests.conftest import get_auth_headers


def test_live_adapters_honest_failure_and_authorized_stream(client):
    headers = get_auth_headers(client, "investigator", "Forensics@123")

    # 1. List adapters
    adapters_resp = client.get("/api/live/adapters", headers=headers)
    assert adapters_resp.status_code == 200
    adapter_ids = {a["adapter_id"] for a in adapters_resp.json()["adapters"]}
    assert {"web_ble", "usb_adb", "fitbit_api", "companion_stream"}.issubset(adapter_ids)

    # 2. Attempting Web BLE without browser authorization MUST fail honestly (never simulated)
    ble_fail = client.post(
        "/api/live/connect",
        headers=headers,
        json={"adapter_id": "web_ble", "authorization_granted": False},
    )
    assert ble_fail.status_code == 409
    assert ble_fail.json()["detail"]["use_offline_alternative"] is True

    # 3. Attempting Fitbit API without real OAuth token MUST fail honestly
    fitbit_fail = client.post(
        "/api/live/connect",
        headers=headers,
        json={"adapter_id": "fitbit_api", "authorization_granted": True, "credentials": {}},
    )
    assert fitbit_fail.status_code == 409

    # 4. Authorized companion stream opens session with 0 fake events, then processes real pushed event
    conn = client.post(
        "/api/live/connect",
        headers=headers,
        json={
            "adapter_id": "companion_stream",
            "authorization_granted": True,
            "device_name": "Authorized Pixel Watch Companion",
            "device_identifier": "PIXEL-WATCH-LIVE-01",
        },
    )
    assert conn.status_code == 200
    session_uid = conn.json()["session_uid"]

    ingest = client.post(
        "/api/live/ingest",
        headers=headers,
        json={
            "session_uid": session_uid,
            "events": [
                {
                    "timestamp": "2026-12-03T02:30:00Z",
                    "device_id": "UNKNOWN-LIVE-99",
                    "event_type": "BLUETOOTH_EVENT",
                    "auth_status": "FAILED",
                    "bluetooth_mac": "DE:AD:BE:EF:11:22",
                    "bluetooth_event": "UNEXPECTED_PAIRING",
                    "data_volume_bytes": 15000000,
                    "connection_status": "FAILED",
                }
            ],
        },
    )
    assert ingest.status_code == 200
    assert ingest.json()["ingested"] == 1
    assert ingest.json()["suspicious_detected"] == 1

    # 5. Disconnect device cleanly
    disc = client.post(f"/api/live/disconnect/{session_uid}", headers=headers)
    assert disc.status_code == 200
    assert disc.json()["status"] == "DISCONNECTED"
