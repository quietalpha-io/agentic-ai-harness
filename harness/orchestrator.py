"""
Main agent orchestration loop.

Demonstrates:
  1. Policy check on incoming request
  2. Tool selection and registry validation
  3. Approval gate enforcement
  4. Structured audit logging at every step
  5. Execution of approved calls, with the parameters the approver saw
  6. Depth and rate limits to prevent runaway loops
"""
from __future__ import annotations
import logging
import os
import uuid
from typing import Any, Dict, List, Optional, Tuple

from harness.audit_log import init_audit_db, log_event
from harness.approval_gate import check_approval
from harness.models import (
    AgentTurn,
    ApprovalDecision,
    ApprovalLevel,
    ApprovalRequest,
    ApprovalStatus,
    AuditEvent,
    ToolCall,
    utcnow,
)
from harness.policy_engine import is_blocked, load_rules, requires_approval
from harness.rate_limit import allow_call
from harness.tool_registry import get_tool, is_registered, load_registry

logger = logging.getLogger(__name__)
MAX_DEPTH = int(os.getenv("MAX_TOOL_DEPTH", "10"))


class AgentOrchestrator:
    """
    Minimal agentic loop demonstrating the full control surface:
    policy -> registry -> approval -> execute -> audit.
    """

    def __init__(self):
        init_audit_db()
        load_registry()
        load_rules()
        self.trace_id = str(uuid.uuid4())
        self._tool_call_depth = 0

    def new_trace(self) -> str:
        self.trace_id = str(uuid.uuid4())
        self._tool_call_depth = 0
        return self.trace_id

    def process_request(
        self,
        user_input: str,
        requested_tools: Optional[List[Dict[str, Any]]] = None,
        turn_index: int = 0,
        requested_by: str = "local",
    ) -> AgentTurn:
        trace_id = self.trace_id

        blocked, policy_eval = is_blocked(user_input, trace_id)
        needs_approval = requires_approval(policy_eval)
        log_event(AuditEvent(
            trace_id=trace_id,
            event_type="policy_eval",
            actor="policy_engine",
            details={**policy_eval.model_dump(mode="json"), "requested_by": requested_by},
            outcome=(
                "blocked" if blocked else "approval_required" if needs_approval else "allowed"
            ),
        ))

        if blocked:
            logger.warning("Request blocked by policy: %s", policy_eval.reason)
            turn = AgentTurn(
                trace_id=trace_id,
                turn_index=turn_index,
                user_input=user_input,
                model_response=f"[BLOCKED] Request denied by policy: {policy_eval.reason}",
                policy_decision=policy_eval.reason,
            )
            self._log_turn(turn)
            return turn

        tool_calls: List[ToolCall] = []
        response_parts: List[str] = []

        for tool_req in (requested_tools or []):
            tool_name = tool_req.get("tool_name", "")
            parameters = tool_req.get("parameters", {})
            tc, result = self._execute_tool(
                tool_name, parameters, trace_id, requested_by,
                policy_reason=policy_eval.reason if needs_approval else "",
            )
            tool_calls.append(tc)
            response_parts.append(f"[{tool_name}] -> {result}")

        turn = AgentTurn(
            trace_id=trace_id,
            turn_index=turn_index,
            user_input=user_input,
            model_response="\n".join(response_parts) if response_parts else "[No tools called]",
            tool_calls=tool_calls,
            policy_decision=policy_eval.reason if needs_approval else "allowed",
        )
        self._log_turn(turn)
        return turn

    def _refuse(self, tc: ToolCall, msg: str) -> Tuple[ToolCall, str]:
        logger.error(msg)
        log_event(AuditEvent(
            trace_id=tc.trace_id, event_type="tool_call", actor="orchestrator",
            details={"tool": tc.tool_name, "parameters": tc.parameters, "reason": msg},
            outcome="blocked",
        ))
        tc.approval_status = ApprovalStatus.DENIED
        tc.error = msg
        return tc, f"BLOCKED: {msg}"

    def _execute_tool(
        self,
        tool_name: str,
        parameters: Dict[str, Any],
        trace_id: str,
        requested_by: str = "local",
        policy_reason: str = "",
    ) -> Tuple[ToolCall, str]:
        tc = ToolCall(trace_id=trace_id, tool_name=tool_name, parameters=parameters)

        if self._tool_call_depth >= MAX_DEPTH:
            return self._refuse(tc, f"MAX_TOOL_DEPTH ({MAX_DEPTH}) exceeded")
        self._tool_call_depth += 1

        problem = self._validate(tc)
        if problem:
            return self._refuse(tc, problem)

        tool_def = get_tool(tool_name)
        tc.approval_status = check_approval(tc, tool_def, trace_id, requested_by, policy_reason)

        if tc.approval_status == ApprovalStatus.DENIED:
            tc.error = f"Tool '{tool_name}' is blocked"
            return tc, f"BLOCKED: {tc.error}"
        if tc.approval_status == ApprovalStatus.PENDING:
            tc.error = f"Tool '{tool_name}' is waiting for approval"
            return tc, f"PENDING_APPROVAL: request_id={tc.approval_request_id}"
        if tc.approval_status == ApprovalStatus.DRY_RUN:
            return tc, "DRY_RUN: recorded, not executed"

        return self._run(tc)

    def execute_approved(self, request: ApprovalRequest, decision: ApprovalDecision) -> ToolCall:
        """
        Run a call an approver has just released, with the parameters they saw.

        The registry is checked again, because a tool can be blocked while a
        request is waiting.
        """
        tc = ToolCall(
            call_id=request.call_id,
            trace_id=request.trace_id,
            tool_name=request.tool_name,
            parameters=request.parameters,
            requested_at=request.requested_at,
            approved_at=decision.decided_at,
            approval_status=ApprovalStatus.APPROVED,
            approval_request_id=request.request_id,
        )
        problem = self._validate(tc)
        if not problem and get_tool(tc.tool_name).required_approval_level == ApprovalLevel.BLOCKED:
            problem = f"Tool '{tc.tool_name}' is now blocked"
        if problem:
            return self._refuse(tc, problem)[0]
        return self._run(tc)[0]

    @staticmethod
    def _validate(tc: ToolCall) -> Optional[str]:
        """Return why the registry forbids this call, or None."""
        if not is_registered(tc.tool_name):
            return f"Tool '{tc.tool_name}' is not in the registry"
        allowed = get_tool(tc.tool_name).allowed_parameters
        extra = sorted(set(tc.parameters) - set(allowed))
        # A blocked tool declares no parameters. Let the gate report it as blocked.
        if extra and get_tool(tc.tool_name).required_approval_level != ApprovalLevel.BLOCKED:
            return f"Parameters not allowed for '{tc.tool_name}': {extra}"
        return None

    def _run(self, tc: ToolCall) -> Tuple[ToolCall, str]:
        limit = get_tool(tc.tool_name).rate_limit_per_minute
        if not allow_call(tc.tool_name, limit):
            return self._refuse(tc, f"Rate limit reached for '{tc.tool_name}' ({limit} per minute)")

        # Written first: if this cannot be logged, the tool does not run.
        log_event(AuditEvent(
            trace_id=tc.trace_id, event_type="tool_start", actor=tc.tool_name,
            details={"call_id": tc.call_id, "tool": tc.tool_name, "parameters": tc.parameters},
            outcome="started",
        ))
        try:
            result = self._dispatch(tc.tool_name, tc.parameters)
        except Exception as exc:
            tc.error = str(exc)
            log_event(AuditEvent(
                trace_id=tc.trace_id, event_type="error", actor=tc.tool_name,
                details={"call_id": tc.call_id, "tool": tc.tool_name, "error": str(exc)},
                outcome="failure",
            ))
            return tc, f"ERROR: {exc}"

        tc.completed_at = utcnow()
        tc.outcome = str(result)
        log_event(AuditEvent(
            trace_id=tc.trace_id, event_type="tool_call", actor=tc.tool_name,
            details={"call_id": tc.call_id, "tool": tc.tool_name, "result": str(result)[:500]},
            outcome="success",
        ))
        return tc, str(result)

    def _dispatch(self, tool_name: str, parameters: Dict[str, Any]) -> Any:
        import importlib
        tool_map = {
            "crm_lookup": ("tools.mock_crm_tool", "lookup_customer"),
            "send_email": ("tools.mock_email_tool", "send_email"),
            "db_read": ("tools.mock_db_tool", "read_record"),
            "db_write": ("tools.mock_db_tool", "write_record"),
            "http_get": ("tools.safe_http_client", "safe_get"),
        }
        if tool_name not in tool_map:
            raise ValueError(f"No dispatch mapping for tool '{tool_name}'")
        module_path, func_name = tool_map[tool_name]
        module = importlib.import_module(module_path)
        func = getattr(module, func_name)
        return func(**parameters)

    def _log_turn(self, turn: AgentTurn) -> None:
        log_event(AuditEvent(
            trace_id=turn.trace_id,
            event_type="agent_turn",
            actor="orchestrator",
            details={
                "turn_id": turn.turn_id,
                "turn_index": turn.turn_index,
                "user_input": turn.user_input[:200],
                "model_response": turn.model_response[:500],
                "tool_call_count": len(turn.tool_calls),
                "policy_decision": turn.policy_decision,
            },
            outcome="success",
        ))
