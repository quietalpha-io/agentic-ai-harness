"""Every test gets its own audit database and a clean gate."""
from __future__ import annotations
import pytest

import harness.approval_gate as gate
import harness.audit_log as audit
import harness.rate_limit as rate_limit
from harness.policy_engine import load_rules
from harness.tool_registry import load_registry


@pytest.fixture(autouse=True)
def isolated_harness(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "DB_PATH", str(tmp_path / "audit.db"))
    monkeypatch.setattr(gate, "DRY_RUN", False)
    gate._pending.clear()
    rate_limit.reset()
    audit.init_audit_db()
    load_registry()
    load_rules()
    yield
    gate._pending.clear()
