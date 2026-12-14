"""Negative tests for agent request authentication and the RBAC route matrix."""
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from app.main import app
from helpers import create_agent, ensure_user, event_body, ingest, login, signed_headers


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(scope="module")
def admin(client):
    return login(client)


@pytest.fixture(scope="module")
def agent(client, admin):
    return create_agent(client, admin)


def test_valid_request_accepted(client, agent):
    assert ingest(client, agent).status_code == 202


def test_replayed_nonce_rejected(client, agent):
    body = event_body()
    headers = signed_headers(agent, body)
    assert client.post("/api/v1/events", headers=headers, content=body).status_code == 202
    assert client.post("/api/v1/events", headers=headers, content=body).status_code == 409


@pytest.mark.parametrize("offset", [-301, 301, -3600])
def test_stale_or_future_timestamp_rejected(client, agent, offset):
    body = event_body()
    headers = signed_headers(agent, body, timestamp=int(time.time()) + offset)
    assert client.post("/api/v1/events", headers=headers, content=body).status_code == 401


def test_short_nonce_rejected(client, agent):
    body = event_body()
    headers = signed_headers(agent, body, nonce="short")
    assert client.post("/api/v1/events", headers=headers, content=body).status_code == 401


def test_wrong_key_rejected(client, agent):
    body = event_body()
    headers = signed_headers(agent, body, key="00" * 32)
    assert client.post("/api/v1/events", headers=headers, content=body).status_code == 401


def test_body_tampering_rejected(client, agent):
    body = event_body()
    headers = signed_headers(agent, body)
    tampered = body.replace(b'"severity":8', b'"severity":1')
    assert client.post("/api/v1/events", headers=headers, content=tampered).status_code == 401


def test_unknown_agent_rejected(client, agent):
    body = event_body()
    headers = {**signed_headers(agent, body), "X-Agent-Id": str(uuid.uuid4())}
    assert client.post("/api/v1/events", headers=headers, content=body).status_code == 401


def test_non_numeric_timestamp_rejected(client, agent):
    body = event_body()
    headers = {**signed_headers(agent, body), "X-Agent-Timestamp": "yesterday"}
    assert client.post("/api/v1/events", headers=headers, content=body).status_code == 401


def test_duplicate_event_id_rejected(client, agent):
    event_id = uuid.uuid4().hex
    assert ingest(client, agent, event_id=event_id).status_code == 202
    assert ingest(client, agent, event_id=event_id).status_code == 409


def test_unknown_event_field_rejected(client, agent):
    assert ingest(client, agent, unexpected="x").status_code == 422


def test_failed_login_is_audited(client, admin):
    username = f"nobody-{uuid.uuid4().hex[:6]}"
    assert client.post("/api/v1/auth/login", json={"username": username, "password": "wrong"}).status_code == 401
    records = client.get("/api/v1/audit", headers=admin).json()
    assert any(r["action"] == "login_failed" and r["actor_id"] == username for r in records)


# --- RBAC matrix -------------------------------------------------------------------

ROUTES = [
    # (method, path, json, allowed roles)
    ("GET", "/api/v1/events", None, {"admin", "analyst", "viewer"}),
    ("GET", "/api/v1/incidents", None, {"admin", "analyst", "viewer"}),
    ("GET", "/api/v1/actions", None, {"admin", "analyst", "viewer"}),
    ("GET", "/api/v1/investigations", None, {"admin", "analyst", "viewer"}),
    ("GET", "/api/v1/audit", None, {"admin"}),
    ("GET", "/api/v1/audit/verify", None, {"admin"}),
    ("POST", "/api/v1/agents", {"name": "rbac-probe", "platform": "linux"}, {"admin"}),
    ("POST", "/api/v1/investigations", {"incident_id": 999999}, {"admin", "analyst"}),
    ("POST", "/api/v1/actions", {"incident_id": 999999, "action_type": "notify", "target": "x"},
     {"admin", "analyst"}),
    ("POST", "/api/v1/actions/999999/approve", None, {"admin"}),
]


@pytest.fixture(scope="module")
def role_headers(client, admin):
    headers = {"admin": admin}
    for role in ("analyst", "viewer"):
        password = ensure_user(f"rbac-{role}", role)
        headers[role] = login(client, f"rbac-{role}", password)
    return headers


@pytest.mark.parametrize("method,path,payload,allowed", ROUTES)
@pytest.mark.parametrize("role", ["admin", "analyst", "viewer", "anonymous"])
def test_rbac_matrix(client, role_headers, method, path, payload, allowed, role):
    headers = role_headers.get(role, {})
    if path == "/api/v1/agents" and role == "admin":
        payload = {"name": f"rbac-{uuid.uuid4().hex[:8]}", "platform": "linux"}
    response = client.request(method, path, headers=headers, json=payload)
    if role == "anonymous":
        assert response.status_code == 401
    elif role in allowed:
        # Allowed roles pass authorization; 404 is expected for the probe ids.
        assert response.status_code not in (401, 403), response.text
    else:
        assert response.status_code == 403


def test_analyst_cannot_request_real_action(client, role_headers, agent):
    incident_id = ingest(client, agent).json()["incident_id"]
    response = client.post("/api/v1/actions", headers=role_headers["analyst"],
                           json={"incident_id": incident_id, "action_type": "notify", "target": "x",
                                 "simulation": False})
    assert response.status_code == 403
