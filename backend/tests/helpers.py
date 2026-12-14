"""Shared helpers for API tests."""
from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from typing import Any

from app.database import connection, utc_now
from app.security import hash_password

ADMIN_PASSWORD = "correct-horse-battery-staple"


def login(client, username: str = "admin", password: str = ADMIN_PASSWORD) -> dict[str, str]:
    response = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def ensure_user(username: str, role: str, password: str = "role-test-password-123") -> str:
    with connection() as db:
        if not db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone():
            db.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",
                       (username, hash_password(password), role, utc_now()))
    return password


def create_agent(client, admin_headers) -> dict[str, Any]:
    response = client.post("/api/v1/agents", headers=admin_headers,
                           json={"name": f"t-{uuid.uuid4().hex[:10]}", "platform": "windows"})
    assert response.status_code == 201, response.text
    return response.json()


def signed_headers(agent: dict[str, Any], body: bytes, timestamp: int | None = None,
                   nonce: str | None = None, key: str | None = None) -> dict[str, str]:
    timestamp_text = str(int(time.time()) if timestamp is None else timestamp)
    nonce = nonce or uuid.uuid4().hex
    message = f"{timestamp_text}\n{nonce}\n{hashlib.sha256(body).hexdigest()}".encode()
    signature = hmac.new(bytes.fromhex(key or agent["signing_key"]), message, hashlib.sha256).hexdigest()
    return {"X-Agent-Id": agent["id"], "X-Agent-Timestamp": timestamp_text, "X-Agent-Nonce": nonce,
            "X-Agent-Signature": signature, "Content-Type": "application/json"}


def event_body(**overrides: Any) -> bytes:
    payload = {"event_id": uuid.uuid4().hex, "event_type": "detection", "occurred_at": "2026-11-05T10:00:00Z",
               "severity": 8, "source_ip": "203.0.113.10", "description": "Controlled test",
               "attributes": {"confirmed_indicator": False}}
    payload.update(overrides)
    return json.dumps(payload, separators=(",", ":")).encode()


def ingest(client, agent, **overrides: Any):
    body = event_body(**overrides)
    return client.post("/api/v1/events", headers=signed_headers(agent, body), content=body)
