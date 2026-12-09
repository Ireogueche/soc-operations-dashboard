"""Smoke tests for the AEGIS backend.

Run from repo root:  pytest -q tests/
Uses FastAPI TestClient against the same app object that uvicorn serves.
Set AEGIS_TEST_DB=1 to use a throwaway SQLite file.
"""
import os
import sys
from pathlib import Path

import pytest

# Ensure repo root is importable so `backend.main` resolves
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

os.environ.setdefault("AEGIS_TEST_DB", "1")


@pytest.fixture(scope="session")
def client():
    from fastapi.testclient import TestClient
    from backend.main import app
    with TestClient(app) as c:
        yield c


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "healthy"


def test_login_and_me(client):
    r = client.post("/api/auth/login", json={"username": "analyst", "password": "analyst"})
    assert r.status_code == 200
    token = r.json()["token"]
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["role"] == "analyst"


def test_login_rejects_bad_password(client):
    r = client.post("/api/auth/login", json={"username": "analyst", "password": "wrong"})
    assert r.status_code == 401


def test_case_requires_auth(client):
    r = client.post("/api/cases", json={"title": "unauth", "severity": "LOW"})
    assert r.status_code == 401


def test_analyst_can_create_case(client):
    token = client.post("/api/auth/login",
                        json={"username": "analyst", "password": "analyst"}).json()["token"]
    r = client.post("/api/cases",
                    json={"title": "pytest case", "severity": "HIGH",
                          "priority": "P1", "assignee": "pytest"},
                    headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    body = r.json()
    assert body["case_number"].startswith("CASE-")
    assert body["severity"] == "HIGH"


def test_viewer_cannot_create_case(client):
    token = client.post("/api/auth/login",
                        json={"username": "viewer", "password": "viewer"}).json()["token"]
    r = client.post("/api/cases",
                    json={"title": "viewer attempt", "severity": "LOW"},
                    headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403


def test_asset_delete_requires_lead(client):
    # seed
    client.post("/api/assets/seed")
    assets = client.get("/api/assets").json()
    assert assets, "seed should create assets"
    aid = assets[0]["id"]

    analyst = client.post("/api/auth/login",
                          json={"username": "analyst", "password": "analyst"}).json()["token"]
    r = client.delete(f"/api/assets/{aid}", headers={"Authorization": f"Bearer {analyst}"})
    assert r.status_code == 403

    lead = client.post("/api/auth/login",
                       json={"username": "lead", "password": "lead"}).json()["token"]
    r = client.delete(f"/api/assets/{aid}", headers={"Authorization": f"Bearer {lead}"})
    assert r.status_code == 200


def test_reports_build_with_filters(client):
    r = client.post("/api/reports/build",
                    json={"title": "t", "analyst": "a", "window_hours": 168,
                          "min_severity": "LOW", "event_type": "",
                          "source_ip": "", "notes": "",
                          "include_sections": ["summary"]})
    assert r.status_code == 200
    assert "events_total" in r.json()


def test_intel_analytics_shape(client):
    r = client.get("/api/analytics/intel?window_hours=168")
    assert r.status_code == 200
    body = r.json()
    for key in ("kill_chain", "attack_tactics", "temporal_pattern",
                "source_reliability", "entity_graph", "assessments"):
        assert key in body, f"missing {key}"
