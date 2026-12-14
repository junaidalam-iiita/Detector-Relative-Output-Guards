"""Hardware-bound agent keys and the per-agent telemetry chain."""
import hashlib
import time
import uuid

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fastapi.testclient import TestClient

from app import agent_keys
from app.main import app
from helpers import create_agent, event_body, ingest, login


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(scope="module")
def admin(client):
    return login(client)


class Device:
    """Stands in for the TPM: a P-256 key the test never exports to the backend."""

    def __init__(self, raw_signatures: bool = True):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.raw = raw_signatures
        self.seq, self.head = 0, agent_keys.GENESIS

    def public_hex(self) -> str:
        return self.key.public_key().public_bytes(serialization.Encoding.X962,
                                                  serialization.PublicFormat.UncompressedPoint).hex()

    def headers(self, agent_id: str, body: bytes, seq: int | None = None, prev: str | None = None,
                key=None) -> dict[str, str]:
        seq = self.seq + 1 if seq is None else seq
        prev = self.head if prev is None else prev
        timestamp, nonce = str(int(time.time())), uuid.uuid4().hex
        message = agent_keys.signed_message(timestamp, nonce, seq, prev, body)
        der = (key or self.key).sign(message, ec.ECDSA(hashes.SHA256()))
        if self.raw:  # CNG returns r || s, not DER
            r, s = decode_dss_signature(der)
            signature = (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()
        else:
            signature = der.hex()
        return {"X-Agent-Id": agent_id, "X-Agent-Timestamp": timestamp, "X-Agent-Nonce": nonce,
                "X-Agent-Signature": signature, "X-Agent-Seq": str(seq), "X-Agent-Prev": prev,
                "Content-Type": "application/json"}

    def send(self, client, agent_id: str, body: bytes | None = None, **kwargs):
        body = body or event_body(event_id=uuid.uuid4().hex)
        response = client.post("/api/v1/events", headers=self.headers(agent_id, body, **kwargs), content=body)
        if response.status_code == 202 and not kwargs:
            self.seq, self.head = self.seq + 1, agent_keys.link(self.seq + 1, self.head, body)
        return response


def keyed_agent(client, admin, device: Device):
    agent = create_agent(client, admin)
    response = client.post(f"/api/v1/agents/{agent['id']}/key", headers=admin,
                           json={"public_key": device.public_hex(), "provider": "software"})
    assert response.status_code == 200, response.text
    return agent


def test_chain_accepts_in_order_uploads(client, admin):
    device = Device()
    agent = keyed_agent(client, admin, device)
    for _ in range(3):
        assert device.send(client, agent["id"]).status_code == 202
    assert device.seq == 3


def test_der_signatures_accepted(client, admin):
    device = Device(raw_signatures=False)
    agent = keyed_agent(client, admin, device)
    assert device.send(client, agent["id"]).status_code == 202


def test_shared_secret_rejected_after_key_registration(client, admin):
    device = Device()
    agent = keyed_agent(client, admin, device)
    assert ingest(client, agent).status_code == 401


def test_missing_chain_headers_rejected(client, admin):
    device = Device()
    agent = keyed_agent(client, admin, device)
    body = event_body(event_id=uuid.uuid4().hex)
    headers = device.headers(agent["id"], body)
    del headers["X-Agent-Seq"]
    assert client.post("/api/v1/events", headers=headers, content=body).status_code == 401


def test_other_key_rejected(client, admin):
    device = Device()
    agent = keyed_agent(client, admin, device)
    stolen = ec.generate_private_key(ec.SECP256R1())
    assert device.send(client, agent["id"], key=stolen).status_code == 401


@pytest.mark.parametrize("case", ["gap", "replayed_seq", "fork"])
def test_chain_violations_rejected(client, admin, case):
    device = Device()
    agent = keyed_agent(client, admin, device)
    assert device.send(client, agent["id"]).status_code == 202
    if case == "gap":
        response = device.send(client, agent["id"], seq=device.seq + 2)
    elif case == "replayed_seq":
        response = device.send(client, agent["id"], seq=device.seq, prev=agent_keys.GENESIS)
    else:  # right sequence number, wrong predecessor: a forked history
        response = device.send(client, agent["id"], prev=hashlib.sha256(b"other").hexdigest())
    assert response.status_code == 409
    assert device.send(client, agent["id"]).status_code == 202  # the true chain still extends


def test_invalid_event_does_not_advance_chain(client, admin):
    device = Device()
    agent = keyed_agent(client, admin, device)
    bad = b'{"event_id":"x","unknown_field":1}'
    response = client.post("/api/v1/events", headers=device.headers(agent["id"], bad), content=bad)
    assert response.status_code == 422
    assert device.send(client, agent["id"]).status_code == 202


def test_key_registration_is_one_way_and_validated(client, admin):
    device = Device()
    agent = keyed_agent(client, admin, device)
    again = client.post(f"/api/v1/agents/{agent['id']}/key", headers=admin,
                        json={"public_key": Device().public_hex()})
    assert again.status_code == 409
    other = create_agent(client, admin)
    p384 = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    assert client.post(f"/api/v1/agents/{other['id']}/key", headers=admin,
                       json={"public_key": p384}).status_code == 422


def test_non_admin_cannot_register_key(client, admin):
    from helpers import ensure_user
    password = ensure_user("keys-analyst", "analyst")
    analyst = login(client, "keys-analyst", password)
    agent = create_agent(client, admin)
    response = client.post(f"/api/v1/agents/{agent['id']}/key", headers=analyst,
                           json={"public_key": Device().public_hex()})
    assert response.status_code == 403


def test_events_store_chain_position(client, admin):
    device = Device()
    agent = keyed_agent(client, admin, device)
    device.send(client, agent["id"])
    rows = client.get("/api/v1/events?limit=500", headers=admin).json()
    mine = [r for r in rows if r["agent_id"] == agent["id"]]
    assert mine and mine[0]["agent_seq"] == 1 and mine[0]["chain_hash"] == device.head
