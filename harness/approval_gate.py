"""
Human approval gate.

A tool call that needs approval is held here with its exact parameters. An
approver decides once. If approved, the held call runs with those parameters.
A request nobody decides in time expires and never runs.

With DRY_RUN=true, calls that would need approval are recorded and not executed.
"""
from __future__ import annotations
import logging
import os
import threading
from datetime import timedelta
from typing import Dict, List, Tuple

from harness.models import (
    ApprovalDecision,
    ApprovalLevel,
    ApprovalRequest,
    ApprovalStatus,
    AuditEvent,
    ToolCall,
    ToolDefinition,
    utcnow,
)
from harness.audit_log import log_event

logger = logging.getLogger(__name__)
DRY_RUN = os.getenv("DRY_RUN", "false").lower() == "true"
APPROVAL_TTL_SECONDS = int(os.getenv("APPROVAL_TTL_SECONDS", "300"))

_pending: Dict[str, ApprovalRequest] = {}
_lock = threading.Lock()


class ApprovalNotFound(Exception):
    """No such pending request: never existed, already decided, or expired."""


class SelfApproval(Exception):
    """The person who asked for the action tried to approve it."""


def request_approval(
    tool_call: ToolCall,
    tool_definition: ToolDefinition,
    trace_id: str,
    requested_by: str,
    reason: str = "",
) -> ApprovalRequest:
    req = ApprovalRequest(
        trace_id=trace_id,
        call_id=tool_call.call_id,
        tool_name=tool_call.tool_name,
        parameters=tool_call.model_copy(deep=True).parameters,
        requested_by=requested_by,
        reason=reason or (
            f"Tool '{tool_call.tool_name}' requires approval "
            f"(side_effect={tool_definition.side_effect_class.value})"
        ),
        side_effect_class=tool_definition.side_effect_class,
        timeout_seconds=APPROVAL_TTL_SECONDS,
    )
    log_event(AuditEvent(
        trace_id=trace_id,
        event_type="approval_request",
        actor=requested_by,
        details=req.model_dump(mode="json"),
        outcome="pending",
    ))
    with _lock:
        _pending[req.request_id] = req
    logger.info("Approval requested: request_id=%s tool=%s", req.request_id, tool_call.tool_name)
    return req


def _expire_old_requests() -> None:
    now = utcnow()
    with _lock:
        expired = [
            r for r in _pending.values()
            if now >= r.requested_at + timedelta(seconds=r.timeout_seconds)
        ]
        for r in expired:
            del _pending[r.request_id]
    for r in expired:
        log_event(AuditEvent(
            trace_id=r.trace_id,
            event_type="approval_decision",
            actor="approval_gate",
            details={"request_id": r.request_id, "tool": r.tool_name, "reason": "Expired undecided"},
            outcome="timeout",
        ))


def decide_approval(
    request_id: str,
    approved: bool,
    decided_by: str,
    decision_reason: str = "",
) -> Tuple[ApprovalRequest, ApprovalDecision]:
    """
    Record one decision and release the held request.

    decided_by must come from the authenticated identity, never from the
    request body. Each request can be decided once.
    """
    _expire_old_requests()
    with _lock:
        req = _pending.get(request_id)
        if req is None:
            raise ApprovalNotFound(request_id)
        if approved and req.requested_by == decided_by:
            raise SelfApproval(request_id)
        del _pending[request_id]

    decision = ApprovalDecision(
        request_id=request_id,
        approved=approved,
        decided_by=decided_by,
        decision_reason=decision_reason,
    )
    log_event(AuditEvent(
        trace_id=req.trace_id,
        event_type="approval_decision",
        actor=decided_by,
        details=decision.model_dump(mode="json"),
        outcome="approved" if approved else "denied",
    ))
    logger.info("Approval decision: request_id=%s approved=%s by=%s", request_id, approved, decided_by)
    return req, decision


def check_approval(
    tool_call: ToolCall,
    tool_definition: ToolDefinition,
    trace_id: str,
    requested_by: str = "local",
    policy_reason: str = "",
) -> ApprovalStatus:
    """
    Decide whether this tool call can proceed now.

    - BLOCKED in the registry -> DENIED, always
    - No approval needed by registry or policy -> AUTO_APPROVED
    - DRY_RUN -> DRY_RUN (the caller must not execute it)
    - Otherwise -> PENDING until an approver decides

    policy_reason is set when a policy rule demands approval. It can only add
    a requirement. It never relaxes the registry's level.
    """
    level = tool_definition.required_approval_level

    if level == ApprovalLevel.BLOCKED:
        log_event(AuditEvent(
            trace_id=trace_id,
            event_type="tool_call",
            actor="approval_gate",
            details={"tool": tool_call.tool_name, "reason": "Tool is BLOCKED in registry"},
            outcome="blocked",
        ))
        return ApprovalStatus.DENIED

    if level == ApprovalLevel.NONE and not policy_reason:
        return ApprovalStatus.AUTO_APPROVED

    if DRY_RUN:
        log_event(AuditEvent(
            trace_id=trace_id,
            event_type="tool_call",
            actor="approval_gate",
            details={"tool": tool_call.tool_name, "parameters": tool_call.parameters},
            outcome="dry_run",
        ))
        return ApprovalStatus.DRY_RUN

    req = request_approval(tool_call, tool_definition, trace_id, requested_by, policy_reason)
    tool_call.approval_request_id = req.request_id
    return ApprovalStatus.PENDING


def get_pending_approvals() -> List[dict]:
    _expire_old_requests()
    with _lock:
        return [r.model_dump(mode="json") for r in _pending.values()]
