"""Pytest fixtures with isolated temporary database and evidence vault."""

import os
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

_TEST_TMP = Path(tempfile.mkdtemp(prefix="wearforensics_test_"))
os.environ["WEARFORENSICS_DATA_DIR"] = str(_TEST_TMP)
os.environ["WEARFORENSICS_VAULT_DIR"] = str(_TEST_TMP / "evidence_vault")
os.environ["WEARFORENSICS_MODEL_DIR"] = str(_TEST_TMP / "models")
os.environ["WEARFORENSICS_REPORTS_DIR"] = str(_TEST_TMP / "reports")
os.environ["DATABASE_URL"] = f"sqlite:///{(_TEST_TMP / 'test_wearforensics.db').as_posix()}"

from app.main import app  # noqa: E402


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


def get_auth_headers(client: TestClient, username: str, password: str) -> dict:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
