"""Threat-intel indicator tests."""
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


def _token(client, user="lead"):
    return client.post("/api/auth/login",
                       json={"username": user, "password": user}).json()["token"]


def test_seed_and_list_indicators(client):
    r = client.post("/api/indicators/seed")
    assert r.status_code == 200
    r = client.get("/api/indicators")
    assert r.status_code == 200
    assert len(r.json()) >= 1


def test_create_indicator_requires_auth(client):
    r = client.post("/api/indicators", json={"kind": "ip", "value": "1.2.3.4"})
    assert r.status_code == 401


def test_create_indicator_rejects_bad_kind(client):
    token = _token(client)
    r = client.post("/api/indicators",
                    json={"kind": "nonsense", "value": "x"},
                    headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 400


def test_indicator_stats_match(client):
    token = _token(client)
    # ingest an event from a known-bad IP
    client.post("/api/indicators",
                json={"kind": "ip", "value": "198.51.100.10", "confidence": "HIGH"},
                headers={"Authorization": f"Bearer {token}"})
    client.post("/api/events",
                json={"source": "test", "event_type": "brute_force",
                      "source_ip": "198.51.100.10", "severity": "HIGH",
                      "description": "test"})
    r = client.get("/api/indicators/stats")
    assert r.status_code == 200
    body = r.json()
    assert body["events_matched"] >= 1
    assert any(row["ip"] == "198.51.100.10" for row in body["top_bad_ips"])


def test_delete_indicator_requires_lead(client):
    analyst = _token(client, "analyst")
    lead = _token(client, "lead")
    create = client.post("/api/indicators",
                         json={"kind": "ip", "value": "203.0.113.99"},
                         headers={"Authorization": f"Bearer {analyst}"})
    iid = create.json()["id"]
    r = client.delete(f"/api/indicators/{iid}",
                      headers={"Authorization": f"Bearer {analyst}"})
    assert r.status_code == 403
    r = client.delete(f"/api/indicators/{iid}",
                      headers={"Authorization": f"Bearer {lead}"})
    assert r.status_code == 200
