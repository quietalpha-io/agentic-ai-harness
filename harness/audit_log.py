"""
Append-only, tamper-evident audit log in SQLite.

- Triggers reject UPDATE and DELETE on the table.
- Each event stores the hash of the one before it, so an edited, removed or
  reordered event breaks the chain and verify_chain() reports where.

Someone who can write to the database file could still drop the triggers and
rebuild the whole chain, or cut events off the end. To detect that, copy the
head hash from verify_chain() to a system they cannot write to.
"""
from __future__ import annotations
import hashlib
import json
import logging
import os
import sqlite3
from typing import List, Optional

from harness.models import AuditEvent

logger = logging.getLogger(__name__)
DB_PATH = os.getenv("AUDIT_DB_PATH", "data/audit.db")
GENESIS = "0" * 64
_FIELDS = ("event_id", "trace_id", "event_type", "actor", "details", "timestamp", "outcome")


def _get_conn() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    conn = sqlite3.connect(DB_PATH, isolation_level=None)
    conn.row_factory = sqlite3.Row
    return conn


def init_audit_db() -> None:
    conn = _get_conn()
    try:
        columns = {r["name"] for r in conn.execute("PRAGMA table_info(audit_log)")}
        if columns and "event_hash" not in columns:
            raise RuntimeError(
                f"{DB_PATH} was created by an older version without hash chaining. "
                "Archive that file and start a new one."
            )
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS audit_log (
                seq         INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id    TEXT NOT NULL UNIQUE,
                trace_id    TEXT NOT NULL,
                event_type  TEXT NOT NULL,
                actor       TEXT NOT NULL,
                details     TEXT NOT NULL,
                timestamp   TEXT NOT NULL,
                outcome     TEXT NOT NULL,
                prev_hash   TEXT NOT NULL,
                event_hash  TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_trace ON audit_log (trace_id);
            CREATE INDEX IF NOT EXISTS idx_event_type ON audit_log (event_type);
            CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
                BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
            CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
                BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
        """)
    finally:
        conn.close()


def _hash_event(prev_hash: str, values: dict) -> str:
    body = json.dumps([prev_hash] + [values[f] for f in _FIELDS], ensure_ascii=False)
    return hashlib.sha256(body.encode()).hexdigest()


def log_event(event: AuditEvent) -> None:
    """Append one event. Raises if it cannot be stored, so the action stops too."""
    values = {
        "event_id": event.event_id,
        "trace_id": event.trace_id,
        "event_type": event.event_type,
        "actor": event.actor,
        "details": json.dumps(event.details),
        "timestamp": event.timestamp.isoformat(),
        "outcome": event.outcome,
    }
    conn = _get_conn()
    try:
        # Take the write lock before reading the head, so two writers cannot
        # chain onto the same event.
        conn.execute("BEGIN IMMEDIATE")
        head = conn.execute("SELECT event_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = head["event_hash"] if head else GENESIS
        conn.execute(
            f"INSERT INTO audit_log ({', '.join(_FIELDS)}, prev_hash, event_hash) "
            f"VALUES ({', '.join('?' * (len(_FIELDS) + 2))})",
            [values[f] for f in _FIELDS] + [prev_hash, _hash_event(prev_hash, values)],
        )
        conn.execute("COMMIT")
    except Exception as exc:
        logger.error("AUDIT LOG FAILURE — event not persisted: %s", exc)
        raise
    finally:
        conn.close()


def verify_chain() -> dict:
    """Recompute every hash. Reports the first broken event, or the head hash."""
    conn = _get_conn()
    try:
        prev_hash, count = GENESIS, 0
        for row in conn.execute("SELECT * FROM audit_log ORDER BY seq ASC"):
            if row["prev_hash"] != prev_hash or row["event_hash"] != _hash_event(prev_hash, dict(row)):
                return {"valid": False, "events_checked": count, "broken_at_seq": row["seq"]}
            prev_hash, count = row["event_hash"], count + 1
        return {"valid": True, "events_checked": count, "head_hash": prev_hash}
    finally:
        conn.close()


def _query(sql: str, params: tuple) -> List[dict]:
    conn = _get_conn()
    try:
        rows = [dict(r) for r in conn.execute(sql, params)]
    finally:
        conn.close()
    for r in rows:
        r["details"] = json.loads(r["details"])
    return rows


def get_trace(trace_id: str) -> List[dict]:
    return _query("SELECT * FROM audit_log WHERE trace_id = ? ORDER BY seq ASC", (trace_id,))


def get_recent_events(limit: int = 50, event_type: Optional[str] = None) -> List[dict]:
    if event_type:
        return _query(
            "SELECT * FROM audit_log WHERE event_type = ? ORDER BY seq DESC LIMIT ?",
            (event_type, limit),
        )
    return _query("SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?", (limit,))
