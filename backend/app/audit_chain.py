"""Hash-chained, keyed audit records.

Each record stores ``seq``, ``prev_hash`` and ``record_hash`` where

    record_hash = HMAC-SHA256(K_audit, canonical(seq, prev_hash, fields...))

and ``K_audit`` is derived from the server secret. A single-row head table holds
the latest sequence number and hash. Updating the head first takes a write lock
(SQLite RESERVED lock, PostgreSQL row lock), which serializes appends.

Properties: a database administrator without the server secret cannot modify,
reorder, insert or delete records in the middle of the chain without
verification failing, and cannot truncate the tail without also rewriting the
head row. Limitation: someone who holds both the database and the server secret
can rewrite the whole chain. Periodic export of the head hash to an external,
independently controlled witness closes that gap and is left as future work.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from .config import settings
from .database import GENESIS_HASH, utc_now


def _audit_key() -> bytes:
    return hmac.new(settings.secret_key.encode(), b"agentsec-audit-chain-v1", hashlib.sha256).digest()


def _canonical(record: dict[str, Any]) -> bytes:
    fields = ("seq", "prev_hash", "actor_type", "actor_id", "action", "resource_type", "resource_id",
              "details_json", "created_at")
    return json.dumps({name: record.get(name) for name in fields}, sort_keys=True,
                      separators=(",", ":"), ensure_ascii=False).encode()


def record_hash(record: dict[str, Any]) -> str:
    return hmac.new(_audit_key(), _canonical(record), hashlib.sha256).hexdigest()


def append(db, actor_type: str, actor_id: str, action: str, resource_type: str,
           resource_id: str | None = None, details: dict[str, Any] | None = None) -> int:
    # Take the write lock before reading the head so concurrent appends serialize.
    db.execute("UPDATE audit_chain_head SET seq=seq+1 WHERE id=1")
    head = db.execute("SELECT seq,head_hash FROM audit_chain_head WHERE id=1").fetchone()
    record = {"seq": int(head["seq"]), "prev_hash": head["head_hash"], "actor_type": actor_type,
              "actor_id": actor_id, "action": action, "resource_type": resource_type,
              "resource_id": resource_id, "details_json": json.dumps(details or {}, separators=(",", ":"),
                                                                     sort_keys=True, default=str),
              "created_at": utc_now()}
    record["record_hash"] = record_hash(record)
    db.execute("INSERT INTO audit_records(seq,prev_hash,record_hash,actor_type,actor_id,action,resource_type,"
               "resource_id,details_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
               tuple(record[name] for name in ("seq", "prev_hash", "record_hash", "actor_type", "actor_id",
                                               "action", "resource_type", "resource_id", "details_json",
                                               "created_at")))
    db.execute("UPDATE audit_chain_head SET head_hash=? WHERE id=1", (record["record_hash"],))
    return record["seq"]


def verify(db) -> dict[str, Any]:
    rows = db.execute("SELECT * FROM audit_records WHERE seq IS NOT NULL ORDER BY seq ASC").fetchall()
    head = db.execute("SELECT seq,head_hash FROM audit_chain_head WHERE id=1").fetchone()
    expected_prev, expected_seq = GENESIS_HASH, 1
    for row in rows:
        record = dict(row)
        if record["seq"] != expected_seq:
            return {"valid": False, "checked": expected_seq - 1, "first_invalid_seq": expected_seq,
                    "reason": "sequence gap or reordering"}
        if record["prev_hash"] != expected_prev:
            return {"valid": False, "checked": expected_seq - 1, "first_invalid_seq": record["seq"],
                    "reason": "previous-hash link broken"}
        if not hmac.compare_digest(record_hash(record), record["record_hash"] or ""):
            return {"valid": False, "checked": expected_seq - 1, "first_invalid_seq": record["seq"],
                    "reason": "record contents modified"}
        expected_prev, expected_seq = record["record_hash"], expected_seq + 1
    if int(head["seq"]) != expected_seq - 1 or head["head_hash"] != expected_prev:
        return {"valid": False, "checked": expected_seq - 1, "first_invalid_seq": expected_seq,
                "reason": "chain head does not match the last record (truncation or head tampering)"}
    unchained = db.execute("SELECT COUNT(*) AS n FROM audit_records WHERE seq IS NULL").fetchone()["n"]
    return {"valid": True, "checked": expected_seq - 1, "head_hash": expected_prev,
            "legacy_unchained_records": int(unchained)}
