"""Tests for the approval gate."""
from __future__ import annotations
import uuid
from datetime import timedelta

import pytest

import harness.approval_gate as gate
from harness.approval_gate import (
    ApprovalNotFound,
    SelfApproval,
    check_approval,
    decide_approval,
    get_pending_approvals,
)
from harness.audit_log import get_trace
from harness.models import ApprovalStatus, ToolCall
from harness.tool_registry import get_tool


def _tc(tool_name: str) -> ToolCall:
    return ToolCall(
        trace_id=str(uuid.uuid4()),
        tool_name=tool_name,
        parameters={},
    )


class TestReadOnlyAutoApproved:
    def test_crm_lookup_auto_approved(self):
        tc = _tc("crm_lookup")
        tool_def = get_tool("crm_lookup")
        status = check_approval(tc, tool_def, tc.trace_id)
        assert status == ApprovalStatus.AUTO_APPROVED

    def test_db_read_auto_approved(self):
        tc = _tc("db_read")
        tool_def = get_tool("db_read")
        status = check_approval(tc, tool_def, tc.trace_id)
        assert status == ApprovalStatus.AUTO_APPROVED


class TestWriteToolsPending:
    def test_db_write_returns_pending(self):
        tc = _tc("db_write")
        tool_def = get_tool("db_write")
        status = check_approval(tc, tool_def, tc.trace_id)
        assert status == ApprovalStatus.PENDING

    def test_send_email_returns_pending(self):
        tc = _tc("send_email")
        tool_def = get_tool("send_email")
        status = check_approval(tc, tool_def, tc.trace_id)
        assert status == ApprovalStatus.PENDING


class TestDryRunMode:
    def test_dry_run_is_not_an_approval(self, monkeypatch):
        monkeypatch.setattr(gate, "DRY_RUN", True)
        tc = _tc("db_write")
        assert check_approval(tc, get_tool("db_write"), tc.trace_id) == ApprovalStatus.DRY_RUN
        assert get_pending_approvals() == []

    def test_dry_run_does_not_unblock_a_blocked_tool(self, monkeypatch):
        monkeypatch.setattr(gate, "DRY_RUN", True)
        tc = _tc("payment_transfer")
        assert check_approval(tc, get_tool("payment_transfer"), tc.trace_id) == ApprovalStatus.DENIED


class TestBlockedTool:
    def test_payment_transfer_denied(self):
        tc = _tc("payment_transfer")
        tool_def = get_tool("payment_transfer")
        status = check_approval(tc, tool_def, tc.trace_id)
        assert status == ApprovalStatus.DENIED


class TestPolicyCanDemandApproval:
    def test_read_tool_is_held_when_policy_says_so(self):
        tc = _tc("crm_lookup")
        status = check_approval(tc, get_tool("crm_lookup"), tc.trace_id, policy_reason="PII-001")
        assert status == ApprovalStatus.PENDING
        assert get_pending_approvals()[0]["reason"] == "PII-001"


class TestApprovalDecision:
    def _hold(self, requested_by="agent"):
        tc = _tc("db_write")
        check_approval(tc, get_tool("db_write"), tc.trace_id, requested_by)
        return tc

    def test_decision_is_recorded_against_the_approver(self):
        tc = self._hold()
        decide_approval(tc.approval_request_id, True, "jane", "checked")
        assert get_pending_approvals() == []
        event = get_trace(tc.trace_id)[-1]
        assert (event["event_type"], event["actor"], event["outcome"]) == (
            "approval_decision", "jane", "approved",
        )

    def test_a_request_can_only_be_decided_once(self):
        tc = self._hold()
        decide_approval(tc.approval_request_id, False, "jane")
        with pytest.raises(ApprovalNotFound):
            decide_approval(tc.approval_request_id, True, "jane")

    def test_unknown_request_is_refused(self):
        with pytest.raises(ApprovalNotFound):
            decide_approval("made-up", True, "jane")

    def test_requester_cannot_approve_their_own_request(self):
        tc = self._hold(requested_by="jane")
        with pytest.raises(SelfApproval):
            decide_approval(tc.approval_request_id, True, "jane")
        assert len(get_pending_approvals()) == 1

    def test_expired_request_cannot_be_approved(self):
        tc = self._hold()
        req = gate._pending[tc.approval_request_id]
        req.requested_at -= timedelta(seconds=req.timeout_seconds)
        with pytest.raises(ApprovalNotFound):
            decide_approval(tc.approval_request_id, True, "jane")
        assert get_trace(tc.trace_id)[-1]["outcome"] == "timeout"

    def test_held_parameters_cannot_be_changed_after_the_request(self):
        tc = ToolCall(trace_id="t", tool_name="db_write", parameters={"data": {"status": "shipped"}})
        check_approval(tc, get_tool("db_write"), "t")
        tc.parameters["data"]["status"] = "cancelled"
        assert get_pending_approvals()[0]["parameters"] == {"data": {"status": "shipped"}}
