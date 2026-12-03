"""End-to-end API tests: Auth, RBAC, Offline Analysis, Evidence, Triage, Dashboard, Reports."""

from pathlib import Path
from tests.conftest import get_auth_headers

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "sample_datasets"


def test_auth_rbac_and_full_offline_forensic_workflow(client):
    inv_headers = get_auth_headers(client, "investigator", "Forensics@123")
    viewer_headers = get_auth_headers(client, "viewer", "Viewer@123")

    # Viewer cannot upload/analyze offline evidence (RBAC check)
    sample_bytes = (SAMPLES_DIR / "wearable_mixed_forensic.csv").read_bytes()
    forbidden = client.post(
        "/api/offline/analyze",
        headers=viewer_headers,
        files={"file": ("wearable_mixed_forensic.csv", sample_bytes, "text/csv")},
    )
    assert forbidden.status_code == 403

    # 1. Preview columns
    preview = client.post(
        "/api/offline/preview",
        headers=inv_headers,
        files={"file": ("wearable_mixed_forensic.csv", sample_bytes, "text/csv")},
    )
    assert preview.status_code == 200
    assert "device_id" in preview.json()["detected_columns"]

    # 2. Run full offline analysis
    analysis = client.post(
        "/api/offline/analyze",
        headers=inv_headers,
        files={"file": ("wearable_mixed_forensic.csv", sample_bytes, "text/csv")},
        data={"title": "API E2E Wearable Case"},
    )
    assert analysis.status_code == 200, analysis.text
    body = analysis.json()
    inv_uid = body["investigation"]["investigation_uid"]
    ev_uid = body["evidence"]["evidence_uid"]
    assert body["investigation"]["total_events"] >= 45
    assert body["investigation"]["suspicious_events"] >= 8
    assert len(body["evidence"]["sha256_hash"]) == 64

    # 3. Verify dashboard reflects real DB counts
    dash = client.get("/api/dashboard/summary", headers=inv_headers)
    assert dash.status_code == 200
    kpis = dash.json()["kpis"]
    assert kpis["total_events_analysed"] >= 45
    assert kpis["suspicious_activities"] >= 8
    assert kpis["total_files_uploaded"] >= 1

    # 4. Filter suspicious events & triage first event as Confirmed Suspicious
    susp_resp = client.get("/api/events/suspicious", headers=inv_headers)
    assert susp_resp.status_code == 200
    susp_events = susp_resp.json()["events"]
    assert len(susp_events) >= 8
    target_event_uid = susp_events[0]["event_uid"]

    triage = client.patch(
        f"/api/events/{target_event_uid}/status",
        headers=inv_headers,
        json={"investigation_status": "Confirmed Suspicious", "analyst_notes": "Verified abnormal exfil."},
    )
    assert triage.status_code == 200
    assert triage.json()["event"]["investigation_status"] == "Confirmed Suspicious"

    # 5. Verify evidence SHA-256 integrity
    verify_resp = client.post(f"/api/evidence/{ev_uid}/verify", headers=inv_headers)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["verified"] is True

    # 6. Export reports in HTML, JSON, CSV
    for fmt in ("html", "json", "csv"):
        rep = client.get(f"/api/reports/{inv_uid}/export?format={fmt}", headers=inv_headers)
        assert rep.status_code == 200
        assert len(rep.content) > 100
