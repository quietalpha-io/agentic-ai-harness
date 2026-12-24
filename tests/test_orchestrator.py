"""End-to-end control tests through the orchestrator."""
from __future__ import annotations
import copy

import pytest

import harness.approval_gate as gate
import harness.orchestrator as orch_module
import tools.mock_db_tool as db
from harness.approval_gate import decide_approval, get_pending_approvals
from harness.audit_log import get_trace
from harness.models import ApprovalLevel, ApprovalStatus
from harness.orchestrator import AgentOrchestrator
from harness.tool_registry import get_tool

WRITE = {
    "tool_name": "db_write",
    "parameters": {"table": "orders", "record_id": "o-001", "data": {"status": "shipped"}},
}
LOOKUP = {"tool_name": "crm_lookup", "parameters": {"customer_id": "cust-001"}}


@pytest.fixture(autouse=True)
def fresh_db(monkeypatch):
    monkeypatch.setattr(db, "_db", copy.deepcopy(db._db))


def _status() -> str:
    return db._db["orders"]["o-001"]["status"]


def test_dry_run_does_not_execute_writes(monkeypatch):
    monkeypatch.setattr(gate, "DRY_RUN", True)
    turn = AgentOrchestrator().process_request("Update the order", [WRITE])
    assert turn.tool_calls[0].approval_status == ApprovalStatus.DRY_RUN
    assert _status() == "completed"


def test_write_waits_then_runs_once_approved():
    orch = AgentOrchestrator()
    turn = orch.process_request("Update the order", [WRITE], requested_by="agent")
    assert _status() == "completed"

    request, decision = decide_approval(turn.tool_calls[0].approval_request_id, True, "jane")
    tc = orch.execute_approved(request, decision)
    assert tc.approval_status == ApprovalStatus.APPROVED and tc.error is None
    assert _status() == "shipped"
    assert [e["event_type"] for e in get_trace(orch.trace_id)] == [
        "policy_eval", "approval_request", "agent_turn",
        "approval_decision", "tool_start", "tool_call",
    ]


def test_tool_blocked_while_waiting_does_not_run():
    orch = AgentOrchestrator()
    turn = orch.process_request("Update the order", [WRITE])
    request, decision = decide_approval(turn.tool_calls[0].approval_request_id, True, "jane")
    get_tool("db_write").required_approval_level = ApprovalLevel.BLOCKED
    assert "now blocked" in orch.execute_approved(request, decision).error
    assert _status() == "completed"


def test_policy_rule_holds_a_read_only_tool():
    turn = AgentOrchestrator().process_request("Export customer data", [LOOKUP])
    assert turn.tool_calls[0].approval_status == ApprovalStatus.PENDING
    assert "PII-001" in get_pending_approvals()[0]["reason"]


def test_undeclared_parameter_is_refused():
    call = {"tool_name": "crm_lookup", "parameters": {"customer_id": "cust-001", "as_admin": True}}
    turn = AgentOrchestrator().process_request("Look up a customer", [call])
    assert "as_admin" in turn.tool_calls[0].error


def test_depth_limit_is_enforced_and_logged(monkeypatch):
    monkeypatch.setattr(orch_module, "MAX_DEPTH", 2)
    orch = AgentOrchestrator()
    turn = orch.process_request("Look up a customer", [LOOKUP] * 3)
    assert [t.error is None for t in turn.tool_calls] == [True, True, False]
    assert any("MAX_TOOL_DEPTH" in e["details"].get("reason", "") for e in get_trace(orch.trace_id))


def test_rate_limit_applies_across_requests():
    results = []
    for _ in range(121):
        orch = AgentOrchestrator.__new__(AgentOrchestrator)
        orch.trace_id, orch._tool_call_depth = "t", 0
        results.append(orch._execute_tool("crm_lookup", {"customer_id": "cust-001"}, "t")[0].error)
    assert results[:120] == [None] * 120
    assert "Rate limit" in results[120]


def test_tool_does_not_run_if_it_cannot_be_logged(monkeypatch):
    called = []
    monkeypatch.setattr(AgentOrchestrator, "_dispatch", lambda *a: called.append(a))
    orch = AgentOrchestrator()

    def failing_log(event):
        raise OSError("disk full")

    monkeypatch.setattr(orch_module, "log_event", failing_log)
    with pytest.raises(OSError):
        orch._execute_tool("crm_lookup", {"customer_id": "cust-001"}, "t")
    assert called == []
