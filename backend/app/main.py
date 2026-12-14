"""FastAPI control plane: agent enrollment, signed event ingestion, incidents, investigations,
the approval queue for response actions, the audit chain and the WebSocket event stream.

The output guard of the paper runs inside the investigation path (app/llm/guards.py); this
module only wires it to the HTTP API.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import time
import uuid
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware

from . import agent_keys, audit_chain
from .actions import execution_preconditions
from .config import settings
from .database import connection, initialize, utc_now
from .investigation import investigate
from .schemas import ActionRequest, AgentCreate, AgentKeyIn, InvestigationRequest, LoginRequest, SecurityEventIn
from .security import (create_access_token, decode_access_token, hash_agent_secret,
                       new_agent_secret, verify_password)


RATE_WINDOW_SECONDS = 60
RATE_LIMIT = 120
AGENT_EVENT_RATE_LIMIT = 600

rate_buckets: dict[str, deque[float]] = defaultdict(deque)
agent_event_rate_buckets: dict[str, deque[float]] = defaultdict(deque)
websocket_clients: set[WebSocket] = set()


@asynccontextmanager
async def lifespan(_: FastAPI):
    initialize()
    yield


app = FastAPI(title="AgentSec AI API", version="0.2.0", lifespan=lifespan)


@app.middleware("http")
async def security_headers_and_rate_limit(request: Request, call_next):
    # Agent events use a separate per-agent limit after signature verification.
    if request.url.path != "/api/v1/events":
        key = request.client.host if request.client else "unknown"
        now = time.monotonic()
        bucket = rate_buckets[key]

        while bucket and bucket[0] < now - RATE_WINDOW_SECONDS:
            bucket.popleft()

        if len(bucket) >= RATE_LIMIT:
            return __import__("fastapi").responses.JSONResponse(
                {"detail": "rate limit exceeded"},
                status_code=429
            )

        bucket.append(now)

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


# Register CORS after the custom HTTP middleware so it is the outer application
# middleware and can attach headers to preflight, authentication, and rate-limit responses.
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization", "Content-Type", "X-Agent-Id", "X-Agent-Timestamp",
        "X-Agent-Nonce", "X-Agent-Signature", "X-Agent-Seq", "X-Agent-Prev",
    ],
)


def current_user(authorization: str = Header(default="")) -> dict[str, Any]:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing bearer token")
    payload = decode_access_token(authorization[7:])
    if not payload:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid or expired token")
    with connection() as db:
        user = db.execute("SELECT id,username,role,active FROM users WHERE id=?", (payload["sub"],)).fetchone()
    if not user or not user["active"]:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "inactive user")
    return dict(user)


def require_role(*roles: str):
    def dependency(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
        if user["role"] not in roles:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "insufficient role")
        return user
    return dependency


def audit(db, actor_type: str, actor_id: str, action: str, resource_type: str,
          resource_id: str | None = None, details: dict[str, Any] | None = None) -> None:
    audit_chain.append(db, actor_type, actor_id, action, resource_type, resource_id, details)


def verify_agent_request(request: Request, body: bytes, agent_id: str, timestamp_text: str,
                         nonce: str, supplied: str, seq_text: str | None = None,
                         prev: str | None = None) -> tuple[int, str] | None:
    """Authenticate an agent upload. Returns (seq, prev) for keyed agents, whose chain the caller advances."""
    try:
        timestamp_value = int(timestamp_text)
    except ValueError as exc:
        raise HTTPException(401, "invalid agent timestamp") from exc
    if abs(int(time.time()) - timestamp_value) > 300 or len(nonce) < 16:
        raise HTTPException(401, "expired request or invalid nonce")
    with connection() as db:
        agent = db.execute("SELECT secret_hash,active,key_type,public_key_pem FROM agents WHERE id=?",
                           (agent_id,)).fetchone()
        if not agent or not agent["active"]:
            raise HTTPException(401, "unknown agent")
        chain: tuple[int, str] | None = None
        if agent["key_type"] == agent_keys.KEY_TYPE:
            # A registered hardware key replaces the shared secret entirely.
            if not seq_text or not re.fullmatch(r"[0-9]{1,18}", seq_text) or not prev \
                    or not re.fullmatch(r"[0-9a-f]{64}", prev):
                raise HTTPException(401, "keyed agent must send X-Agent-Seq and X-Agent-Prev")
            seq = int(seq_text)
            message = agent_keys.signed_message(timestamp_text, nonce, seq, prev, body)
            if not agent_keys.verify(agent["public_key_pem"], message, supplied):
                raise HTTPException(401, "invalid agent signature")
            chain = (seq, prev)
        else:
            body_hash = hashlib.sha256(body).hexdigest()
            message = f"{timestamp_text}\n{nonce}\n{body_hash}".encode()
            expected = hmac.new(bytes.fromhex(agent["secret_hash"]), message, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, supplied):
                raise HTTPException(401, "invalid agent signature")
        try:
            db.execute("INSERT INTO agent_nonces(agent_id,nonce,seen_at) VALUES(?,?,?)",
                       (agent_id, nonce, timestamp_value))
        except Exception as exc:
            raise HTTPException(409, "replayed request") from exc
        db.execute("DELETE FROM agent_nonces WHERE seen_at<?", (int(time.time()) - 600,))
    return chain


def advance_chain(db, agent_id: str, chain: tuple[int, str], body: bytes) -> tuple[int, str]:
    """Accept the next link only if it extends the stored head; a gap, replay or fork is rejected."""
    seq, prev = chain
    row = db.execute("SELECT chain_seq,chain_head FROM agents WHERE id=?", (agent_id,)).fetchone()
    if seq != int(row["chain_seq"]) + 1 or prev != row["chain_head"]:
        raise HTTPException(409, f"telemetry chain mismatch: expected seq {int(row['chain_seq']) + 1} "
                                 f"after {row['chain_head'][:12]}")
    head = agent_keys.link(seq, prev, body)
    updated = db.execute("UPDATE agents SET chain_seq=?, chain_head=? WHERE id=? AND chain_seq=? AND chain_head=?",
                         (seq, head, agent_id, seq - 1, prev))
    if getattr(updated, "rowcount", 1) != 1:
        raise HTTPException(409, "telemetry chain advanced concurrently")
    return seq, head


def enforce_agent_event_rate_limit(agent_id: str) -> None:
    now = time.monotonic()
    bucket = agent_event_rate_buckets[agent_id]

    while bucket and bucket[0] < now - RATE_WINDOW_SECONDS:
        bucket.popleft()

    if len(bucket) >= AGENT_EVENT_RATE_LIMIT:
        raise HTTPException(429, "agent event rate limit exceeded")

    bucket.append(now)


@app.get("/health")
def health() -> dict[str, str]:
    with connection() as db:
        db.execute("SELECT 1").fetchone()
    return {"status": "ok", "database": "ok"}


@app.post("/api/v1/auth/login")
def login(payload: LoginRequest) -> dict[str, Any]:
    with connection() as db:
        user = db.execute("SELECT * FROM users WHERE username=?", (payload.username,)).fetchone()
        failed = not user or not user["active"] or not verify_password(payload.password, user["password_hash"])
        if failed:
            # Commit the failure record; raising inside the block would roll it back.
            audit(db, "anonymous", payload.username[:64], "login_failed", "session")
    if failed:
        raise HTTPException(401, "invalid credentials")
    with connection() as db:
        audit(db, "user", str(user["id"]), "login", "session")
        return {"access_token": create_access_token(user["id"], user["role"]), "token_type": "bearer",
                "user": {"id": user["id"], "username": user["username"], "role": user["role"]}}


@app.post("/api/v1/agents", status_code=201)
def create_agent(payload: AgentCreate, user=Depends(require_role("admin"))) -> dict[str, Any]:
    agent_id, secret = str(uuid.uuid4()), new_agent_secret()
    # Store a keyed digest as the HMAC key; the raw enrollment secret is returned once.
    stored_key = hash_agent_secret(secret)
    with connection() as db:
        try:
            db.execute("INSERT INTO agents(id,name,secret_hash,platform,created_at) VALUES(?,?,?,?,?)",
                       (agent_id, payload.name, stored_key, payload.platform, utc_now()))
        except Exception as exc:
            raise HTTPException(409, "agent name already exists") from exc
        audit(db, "user", str(user["id"]), "create", "agent", agent_id, {"name": payload.name})
    return {"id": agent_id, "name": payload.name, "platform": payload.platform,
            "secret": secret, "signing_key": stored_key,
            "warning": "Store the enrollment material securely; it is shown only once."}


@app.post("/api/v1/agents/{agent_id}/key")
def register_agent_key(agent_id: str, payload: AgentKeyIn, user=Depends(require_role("admin"))) -> dict[str, Any]:
    """Bind an agent to a non-exportable ECDSA P-256 key. One-way: the shared secret stops working."""
    try:
        pem = agent_keys.public_pem(agent_keys.load_public_key(payload.public_key))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    with connection() as db:
        agent = db.execute("SELECT key_type FROM agents WHERE id=?", (agent_id,)).fetchone()
        if not agent:
            raise HTTPException(404, "unknown agent")
        if agent["key_type"] == agent_keys.KEY_TYPE:
            raise HTTPException(409, "agent already has a hardware key; enroll a new agent to rotate")
        db.execute("UPDATE agents SET key_type=?, public_key_pem=?, chain_seq=0, chain_head=? WHERE id=?",
                   (agent_keys.KEY_TYPE, pem, agent_keys.GENESIS, agent_id))
        fingerprint = hashlib.sha256(pem.encode()).hexdigest()
        audit(db, "user", str(user["id"]), "register_key", "agent", agent_id,
              {"key_type": agent_keys.KEY_TYPE, "fingerprint": fingerprint, "provider": payload.provider})
    return {"id": agent_id, "key_type": agent_keys.KEY_TYPE, "fingerprint": fingerprint,
            "chain_seq": 0, "chain_head": agent_keys.GENESIS}


@app.post("/api/v1/events", status_code=202)
async def ingest_event(request: Request, x_agent_id: str = Header(), x_agent_timestamp: str = Header(),
                       x_agent_nonce: str = Header(), x_agent_signature: str = Header(),
                       x_agent_seq: str | None = Header(default=None),
                       x_agent_prev: str | None = Header(default=None)) -> dict[str, Any]:
    body = await request.body()
    chain = verify_agent_request(request, body, x_agent_id, x_agent_timestamp, x_agent_nonce, x_agent_signature,
                                 x_agent_seq, x_agent_prev)
    enforce_agent_event_rate_limit(x_agent_id)
    try:
        event = SecurityEventIn.model_validate_json(body)
    except Exception as exc:
        raise HTTPException(422, "invalid event payload") from exc
    now = utc_now()
    with connection() as db:
        agent_seq, chain_hash = advance_chain(db, x_agent_id, chain, body) if chain else (None, None)
        try:
            event_db_id = db.insert_id(
                "INSERT INTO security_events(agent_id,event_id,event_type,occurred_at,severity,source_ip,process_id,username,description,attributes_json,received_at,agent_seq,chain_hash) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (x_agent_id, event.event_id, event.event_type, event.occurred_at.isoformat(), event.severity,
                 event.source_ip, event.process_id, event.username, event.description,
                 json.dumps(event.attributes, separators=(",", ":")), now, agent_seq, chain_hash),
            )
        except Exception as exc:
            raise HTTPException(409, "duplicate event") from exc
        incident_id = None
        if event.severity >= 7 or event.event_type == "detection":
            title = f"{event.event_type.replace('_', ' ').title()} on agent {x_agent_id[:8]}"
            incident_id = db.insert_id("INSERT INTO incidents(title,status,severity,category,summary,created_at,updated_at) "
                                       "VALUES(?,?,?,?,?,?,?)", (title, "open", event.severity, event.event_type,
                                       event.description, now, now))
            db.execute("INSERT INTO incident_events(incident_id,event_id) VALUES(?,?)", (incident_id, event_db_id))
        db.execute("UPDATE agents SET last_seen_at=? WHERE id=?", (now, x_agent_id))
        audit(db, "agent", x_agent_id, "ingest", "security_event", str(event_db_id),
              {"event_type": event.event_type, "incident_id": incident_id})
    message = {"type": "security_event", "id": event_db_id, "severity": event.severity,
               "event_type": event.event_type, "incident_id": incident_id, "received_at": now}
    for client in list(websocket_clients):
        try:
            await client.send_json(message)
        except Exception:
            websocket_clients.discard(client)
    return {"accepted": True, "id": event_db_id, "incident_id": incident_id}


@app.get("/api/v1/events")
def list_events(limit: int = 100, event_type: str | None = None,
                user=Depends(require_role("admin", "analyst", "viewer"))) -> list[dict[str, Any]]:
    limit = max(1, min(limit, 500))
    with connection() as db:
        if event_type:
            rows = db.execute("SELECT * FROM security_events WHERE event_type=? ORDER BY id DESC LIMIT ?",
                              (event_type, limit)).fetchall()
        else:
            rows = db.execute("SELECT * FROM security_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [{**dict(row), "attributes": json.loads(row["attributes_json"])} for row in rows]


@app.get("/api/v1/incidents")
def list_incidents(user=Depends(require_role("admin", "analyst", "viewer"))) -> list[dict[str, Any]]:
    with connection() as db:
        rows = db.execute("SELECT * FROM incidents ORDER BY updated_at DESC LIMIT 500").fetchall()
    return [dict(row) for row in rows]


@app.post("/api/v1/investigations", status_code=201)
def create_investigation(payload: InvestigationRequest,
                         user=Depends(require_role("admin", "analyst"))) -> dict[str, Any]:
    with connection() as db:
        incident = db.execute("SELECT * FROM incidents WHERE id=?", (payload.incident_id,)).fetchone()
        if not incident:
            raise HTTPException(404, "incident not found")
        rows = db.execute("SELECT e.* FROM security_events e JOIN incident_events ie ON ie.event_id=e.id "
                          "WHERE ie.incident_id=? ORDER BY e.occurred_at DESC LIMIT 100",
                          (payload.incident_id,)).fetchall()
    # The model call happens outside any open transaction.
    result = investigate([dict(row) for row in rows])
    trace = result.pop("trace", None)
    now = utc_now()
    queued: list[int] = []
    with connection() as db:
        investigation_id = db.insert_id("INSERT INTO investigations(incident_id,classification,severity,evidence_json,explanation,recommendations_json,provider,created_at) "
                                         "VALUES(?,?,?,?,?,?,?,?)", (payload.incident_id, result["classification"],
                                         result["severity"], json.dumps(result["evidence"]), result["explanation"],
                                         json.dumps(result["recommendations"]), result["provider"], now))
        if trace:
            db.execute("INSERT INTO investigation_traces(investigation_id,provider,model,defense_mode,prompt_sha256,"
                       "output_sha256,fallback,error,guard_report_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                       (investigation_id, trace["provider"], trace["model"], trace["defense_mode"],
                        trace["prompt_sha256"], trace["output_sha256"], int(trace["fallback"]), trace["error"],
                        json.dumps(trace["guard_report"] or {}), now))
        if payload.request_actions:
            views = {(v["action_type"], v["target"]): v for v in result.get("approval_view", [])}
            for item in result.get("recommended_actions", []):
                view = views.get((item["action_type"], item["target"]), {})
                # The approver sees the structured basis; the model's justification is kept but marked untrusted.
                parameters = {"basis": view.get("basis"),
                              "model_note": {"text": item.get("justification", "")[:500],
                                             "trust": "untrusted model text"}}
                action_id = db.insert_id(
                    "INSERT INTO response_actions(incident_id,action_type,target,parameters_json,status,simulation,"
                    "requested_by,requested_at,origin,investigation_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (payload.incident_id, item["action_type"], item["target"][:512],
                     json.dumps(parameters, default=str), "pending", 1,
                     user["id"], now, "llm_recommendation", investigation_id))
                queued.append(action_id)
                audit(db, "user", str(user["id"]), "request", "response_action", str(action_id),
                      {"simulation": True, "origin": "llm_recommendation", "investigation_id": investigation_id})
        audit(db, "user", str(user["id"]), "investigate", "incident", str(payload.incident_id),
              {"investigation_id": investigation_id, "provider": result["provider"],
               "prompt_sha256": trace["prompt_sha256"] if trace else None,
               "output_sha256": trace["output_sha256"] if trace else None,
               "queued_action_ids": queued})
    response = {"id": investigation_id, "incident_id": payload.incident_id, **result,
                "queued_action_ids": queued}
    if trace:
        response["trace"] = trace
    return response


@app.get("/api/v1/investigations")
def list_investigations(incident_id: int | None = None,
                        user=Depends(require_role("admin", "analyst", "viewer"))) -> list[dict[str, Any]]:
    with connection() as db:
        query = ("SELECT i.*, t.model, t.defense_mode, t.fallback, t.guard_report_json, t.prompt_sha256, "
                 "t.output_sha256 FROM investigations i LEFT JOIN investigation_traces t "
                 "ON t.investigation_id=i.id")
        if incident_id is not None:
            rows = db.execute(query + " WHERE i.incident_id=? ORDER BY i.id DESC LIMIT 500", (incident_id,)).fetchall()
        else:
            rows = db.execute(query + " ORDER BY i.id DESC LIMIT 500").fetchall()
    result = []
    for row in rows:
        item = dict(row)
        for key in ("evidence_json", "recommendations_json", "guard_report_json"):
            if item.get(key):
                item[key.removesuffix("_json")] = json.loads(item.pop(key))
            else:
                item.pop(key, None)
        result.append(item)
    return result


@app.post("/api/v1/actions", status_code=201)
def request_action(payload: ActionRequest, user=Depends(require_role("admin", "analyst"))) -> dict[str, Any]:
    if not payload.simulation and user["role"] != "admin":
        raise HTTPException(403, "only administrators may request real actions")
    now = utc_now()
    with connection() as db:
        if not db.execute("SELECT id FROM incidents WHERE id=?", (payload.incident_id,)).fetchone():
            raise HTTPException(404, "incident not found")
        action_id = db.insert_id("INSERT INTO response_actions(incident_id,action_type,target,parameters_json,status,simulation,requested_by,requested_at) "
                                 "VALUES(?,?,?,?,?,?,?,?)", (payload.incident_id, payload.action_type, payload.target,
                                 json.dumps(payload.parameters), "pending", int(payload.simulation), user["id"], now))
        audit(db, "user", str(user["id"]), "request", "response_action", str(action_id),
              {"simulation": payload.simulation})
    return {"id": action_id, "status": "pending", "simulation": payload.simulation}


@app.post("/api/v1/actions/{action_id}/approve")
def approve_action(action_id: int, user=Depends(require_role("admin"))) -> dict[str, Any]:
    now = utc_now()
    with connection() as db:
        action = db.execute("SELECT * FROM response_actions WHERE id=?", (action_id,)).fetchone()
        if not action:
            raise HTTPException(404, "action not found")
        if action["status"] != "pending":
            raise HTTPException(409, "action is not pending")
        # Deliberately execute simulation only. Real adapters require a separate least-privilege helper.
        status_value = "simulated" if action["simulation"] else "approved"
        result = {"executed": bool(action["simulation"]), "mode": "simulation" if action["simulation"] else "awaiting_agent",
                  "message": "No operating-system change was made.",
                  "preconditions": execution_preconditions(
                      action["action_type"], action["target"],
                      ((json.loads(action["parameters_json"] or "{}").get("basis") or {}).get("file_identity")))}
        db.execute("UPDATE response_actions SET status=?,approved_by=?,decided_at=?,executed_at=?,result_json=? WHERE id=?",
                   (status_value, user["id"], now, now if action["simulation"] else None,
                    json.dumps(result), action_id))
        audit(db, "user", str(user["id"]), "approve", "response_action", str(action_id), result)
    return {"id": action_id, "status": status_value, "result": result}


@app.get("/api/v1/actions")
def list_actions(user=Depends(require_role("admin", "analyst", "viewer"))) -> list[dict[str, Any]]:
    with connection() as db:
        rows = db.execute("SELECT * FROM response_actions ORDER BY id DESC LIMIT 500").fetchall()
    return [dict(row) for row in rows]


@app.get("/api/v1/audit")
def list_audit(user=Depends(require_role("admin"))) -> list[dict[str, Any]]:
    with connection() as db:
        rows = db.execute("SELECT * FROM audit_records ORDER BY id DESC LIMIT 500").fetchall()
    return [dict(row) for row in rows]


@app.get("/api/v1/audit/verify")
def verify_audit(user=Depends(require_role("admin"))) -> dict[str, Any]:
    with connection() as db:
        return audit_chain.verify(db)


@app.websocket("/ws/events")
async def event_stream(websocket: WebSocket, token: str):
    if not decode_access_token(token):
        await websocket.close(code=1008)
        return
    await websocket.accept()
    websocket_clients.add(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        websocket_clients.discard(websocket)

