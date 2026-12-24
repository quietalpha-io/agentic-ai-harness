"""Tests for the audit log."""
from __future__ import annotations
import sqlite3
import time
import uuid

import pytest

import harness.audit_log as audit
from harness.audit_log import get_recent_events, get_trace, init_audit_db, log_event, verify_chain
from harness.models import AuditEvent


def _event(trace_id: str, event_type: str = "tool_call", outcome: str = "success") -> AuditEvent:
    return AuditEvent(
        trace_id=trace_id,
        event_type=event_type,
        actor="test_actor",
        details={"key": "value"},
        outcome=outcome,
    )


class TestEventInsertion:
    def test_event_can_be_inserted(self):
        trace_id = str(uuid.uuid4())
        event = _event(trace_id)
        log_event(event)  # Should not raise
        events = get_trace(trace_id)
        assert len(events) == 1
        assert events[0]["event_id"] == event.event_id

    def test_event_details_preserved(self):
        trace_id = str(uuid.uuid4())
        event = _event(trace_id)
        event.details = {"tool": "crm_lookup", "result": "found"}
        log_event(event)
        events = get_trace(trace_id)
        assert events[0]["details"]["tool"] == "crm_lookup"


class TestGetTrace:
    def test_get_trace_returns_events_in_order(self):
        trace_id = str(uuid.uuid4())
        for i in range(3):
            e = _event(trace_id, event_type=f"event_{i}")
            log_event(e)
            time.sleep(0.01)
        events = get_trace(trace_id)
        assert len(events) == 3
        # Should be ascending by timestamp
        timestamps = [e["timestamp"] for e in events]
        assert timestamps == sorted(timestamps)

    def test_get_trace_not_found_returns_empty(self):
        result = get_trace("nonexistent-trace-id")
        assert result == []
        # Must not raise an exception


class TestGetRecentEvents:
    def test_returns_correct_count(self):
        trace_id = str(uuid.uuid4())
        for _ in range(5):
            log_event(_event(trace_id))
        events = get_recent_events(limit=3)
        assert len(events) <= 3

    def test_filter_by_event_type(self):
        trace_id = str(uuid.uuid4())
        log_event(_event(trace_id, event_type="tool_call"))
        log_event(_event(trace_id, event_type="policy_eval"))
        log_event(_event(trace_id, event_type="tool_call"))

        tool_events = get_recent_events(limit=50, event_type="tool_call")
        for e in tool_events:
            assert e["event_type"] == "tool_call"

    def test_empty_db_returns_empty_list(self):
        # Fresh DB from fixture
        result = get_recent_events(limit=10)
        assert result == []


class TestTamperEvidence:
    def _fill(self, n=4):
        for _ in range(n):
            log_event(_event("t"))

    def test_intact_chain_verifies(self):
        self._fill()
        result = verify_chain()
        assert result["valid"] and result["events_checked"] == 4

    @pytest.mark.parametrize("sql", [
        "UPDATE audit_log SET outcome = 'approved'",
        "DELETE FROM audit_log",
    ])
    def test_update_and_delete_are_refused(self, sql):
        self._fill()
        with sqlite3.connect(audit.DB_PATH) as conn:
            with pytest.raises(sqlite3.IntegrityError, match="append-only"):
                conn.execute(sql)

    @pytest.mark.parametrize("sql, broken_at", [
        ("UPDATE audit_log SET actor = 'someone_else' WHERE seq = 2", 2),
        ("DELETE FROM audit_log WHERE seq = 2", 3),
    ])
    def test_edit_with_triggers_removed_breaks_the_chain(self, sql, broken_at):
        self._fill()
        with sqlite3.connect(audit.DB_PATH) as conn:
            conn.execute("DROP TRIGGER audit_no_update")
            conn.execute("DROP TRIGGER audit_no_delete")
            conn.execute(sql)
        result = verify_chain()
        assert result["valid"] is False and result["broken_at_seq"] == broken_at

    def test_concurrent_writers_keep_one_chain(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(8) as pool:
            list(pool.map(lambda _: log_event(_event("t")), range(40)))
        result = verify_chain()
        assert result["valid"] and result["events_checked"] == 40

    def test_old_format_file_is_refused(self, tmp_path, monkeypatch):
        old = str(tmp_path / "old.db")
        with sqlite3.connect(old) as conn:
            conn.execute("CREATE TABLE audit_log (event_id TEXT, timestamp TEXT)")
        monkeypatch.setattr(audit, "DB_PATH", old)
        with pytest.raises(RuntimeError, match="older version"):
            init_audit_db()
