"""Tests for persisted sessions and the hash-chained audit log."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


@pytest.fixture(scope="session")
def client():
    from fastapi.testclient import TestClient
    from backend.main import app
    with TestClient(app) as c:
        yield c


def _token(client, user):
    r = client.post("/api/auth/login", json={"username": user, "password": user})
    assert r.status_code == 200
    return r.json()["token"]


def test_session_survives_new_client(client):
    token = _token(client, "analyst")
    # Simulates a fresh request path: token is stored in DB, not memory
    r = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert r.json()["role"] == "analyst"


def test_logout_deletes_session(client):
    token = _token(client, "analyst")
    r = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    r = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401


def test_audit_records_login(client):
    _token(client, "lead")
    token = _token(client, "analyst")
    r = client.get("/api/audit?limit=50",
                   headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    actions = [row["action"] for row in r.json()]
    assert "auth.login" in actions


def test_failed_login_is_audited(client):
    client.post("/api/auth/login", json={"username": "analyst", "password": "nope"})
    token = _token(client, "analyst")
    r = client.get("/api/audit?action=auth.login.failed",
                   headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert len(r.json()) >= 1


def test_audit_chain_verifies(client):
    token = _token(client, "analyst")
    # Create some real activity to be chained
    client.post("/api/cases",
                json={"title": "audit chain test", "severity": "LOW"},
                headers={"Authorization": f"Bearer {token}"})
    r = client.get("/api/audit/verify")
    assert r.status_code == 200
    body = r.json()
    assert body["valid"] is True
    assert body["rows"] > 0


def test_viewer_cannot_read_audit(client):
    token = _token(client, "viewer")
    r = client.get("/api/audit", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403
