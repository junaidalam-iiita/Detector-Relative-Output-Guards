"""Hash-chained audit log: verification, tamper detection and migration."""
import sqlite3

import pytest
from fastapi.testclient import TestClient

from app import audit_chain
from app.config import settings
from app.database import SQLITE_SCHEMA, connection, initialize
from app.main import app
from helpers import create_agent, ingest, login

pytestmark = pytest.mark.skipif(bool(settings.database_url), reason="tampering tests use SQLite directly")


def _populate(client):
    admin = login(client)
    agent = create_agent(client, admin)
    for _ in range(3):
        ingest(client, agent)
    return admin


def test_chain_verifies_after_normal_activity():
    with TestClient(app) as client:
        admin = _populate(client)
        result = client.get("/api/v1/audit/verify", headers=admin).json()
    assert result["valid"] is True
    assert result["checked"] >= 5


def _tamper(sql: str, params=()):
    raw = sqlite3.connect(settings.database_path)
    raw.execute(sql, params)
    raw.commit()
    raw.close()


def _snapshot():
    raw = sqlite3.connect(settings.database_path)
    raw.row_factory = sqlite3.Row
    rows = [dict(r) for r in raw.execute("SELECT * FROM audit_records ORDER BY id")]
    head = dict(raw.execute("SELECT * FROM audit_chain_head").fetchone())
    raw.close()
    return rows, head


def _restore(rows, head):
    raw = sqlite3.connect(settings.database_path)
    raw.execute("DELETE FROM audit_records")
    for row in rows:
        raw.execute(f"INSERT INTO audit_records({','.join(row)}) VALUES({','.join('?' * len(row))})",
                    tuple(row.values()))
    raw.execute("UPDATE audit_chain_head SET seq=?, head_hash=? WHERE id=1", (head["seq"], head["head_hash"]))
    raw.commit()
    raw.close()


@pytest.mark.parametrize("attack,expected", [
    ("UPDATE audit_records SET details_json='{}' WHERE seq=(SELECT MAX(seq)-1 FROM audit_records)",
     "record contents modified"),
    ("UPDATE audit_records SET actor_id='someone-else' WHERE seq=2", "record contents modified"),
    ("DELETE FROM audit_records WHERE seq=2", "sequence gap or reordering"),
    ("DELETE FROM audit_records WHERE seq=(SELECT MAX(seq) FROM audit_records)",
     "chain head does not match the last record (truncation or head tampering)"),
])
def test_tampering_is_detected(attack, expected):
    with TestClient(app) as client:
        _populate(client)
    rows, head = _snapshot()
    try:
        _tamper(attack)
        with connection() as db:
            result = audit_chain.verify(db)
        assert result["valid"] is False
        assert result["reason"] == expected
    finally:
        _restore(rows, head)
    with connection() as db:
        assert audit_chain.verify(db)["valid"] is True


def test_recomputed_hash_without_key_is_detected():
    import hashlib
    with TestClient(app) as client:
        _populate(client)
    rows, head = _snapshot()
    try:
        # An attacker without the server secret recomputes a plain SHA-256 instead of the keyed hash.
        forged = hashlib.sha256(b"forged").hexdigest()
        _tamper("UPDATE audit_records SET action='forged', record_hash=? WHERE seq=3", (forged,))
        with connection() as db:
            assert audit_chain.verify(db)["valid"] is False
    finally:
        _restore(rows, head)


def test_migration_from_version_one(tmp_path):
    path = tmp_path / "v1.db"
    raw = sqlite3.connect(path)
    for statement in SQLITE_SCHEMA:
        raw.execute(statement)
    raw.execute("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)")
    raw.execute("INSERT INTO schema_migrations VALUES(1,'2026-01-01T00:00:00Z')")
    raw.execute("INSERT INTO audit_records(actor_type,actor_id,action,resource_type,details_json,created_at) "
                "VALUES('user','1','login','session','{}','2026-01-01T00:00:00Z')")
    raw.commit()
    raw.close()
    object.__setattr__(settings, "database_path", str(path))
    try:
        initialize()
        with connection() as db:
            versions = {r["version"] for r in db.execute("SELECT version FROM schema_migrations").fetchall()}
            audit_chain.append(db, "user", "1", "after-migration", "session")
        with connection() as db:
            result = audit_chain.verify(db)
        assert versions == {1, 2, 3}
        with connection() as db:
            columns = {r[1] for r in db.raw.execute("PRAGMA table_info(agents)").fetchall()}
        assert {"key_type", "public_key_pem", "chain_seq", "chain_head"} <= columns
        assert result["valid"] is True and result["legacy_unchained_records"] == 1
    finally:
        object.__setattr__(settings, "database_path", __import__("os").environ["AGENTSEC_DATABASE_PATH"])
