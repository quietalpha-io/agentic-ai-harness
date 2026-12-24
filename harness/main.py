"""Agentic AI Harness — FastAPI entrypoint."""
from __future__ import annotations
import logging
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
load_dotenv()

from fastapi import Depends, FastAPI, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from harness.approval_gate import (
    ApprovalNotFound,
    SelfApproval,
    decide_approval,
    get_pending_approvals,
)
from harness.audit_log import get_recent_events, get_trace, init_audit_db, verify_chain
from harness.auth import Principal, load_principals, require_role
from harness.orchestrator import AgentOrchestrator
from harness.tool_registry import list_tools, load_registry
from harness.policy_engine import load_rules

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_audit_db()
    load_registry()
    load_rules()
    if not load_principals():
        logger.warning("HARNESS_TOKENS is empty: every protected endpoint will refuse requests.")
    yield


app = FastAPI(
    title="Agentic AI Harness",
    description="Reference governance and control wrapper for agentic AI workflows.",
    version="2.0.0",
    lifespan=lifespan,
)


class StrictModel(BaseModel):
    """Unknown fields are refused, so nobody can believe one was honoured."""
    model_config = ConfigDict(extra="forbid")


class ToolRequest(StrictModel):
    tool_name: str
    parameters: Dict[str, Any] = Field(default_factory=dict)


class RunRequest(StrictModel):
    user_input: str
    requested_tools: List[ToolRequest] = Field(default_factory=list)


class DecisionRequest(StrictModel):
    approved: bool
    decision_reason: str = ""


@app.get("/health")
def health():
    return {"status": "ok", "service": "agentic-ai-harness"}


@app.post("/run")
def run(req: RunRequest, principal: Principal = Depends(require_role("caller"))):
    orchestrator = AgentOrchestrator()
    turn = orchestrator.process_request(
        user_input=req.user_input,
        requested_tools=[t.model_dump() for t in req.requested_tools],
        requested_by=principal.name,
    )
    return {
        "trace_id": orchestrator.trace_id,
        "turn": turn.model_dump(mode="json"),
    }


@app.get("/tools")
def get_tools(principal: Principal = Depends(require_role("caller"))):
    tools = list_tools()
    return {"tools": [t.model_dump() for t in tools.values()]}


@app.get("/approvals/pending")
def pending_approvals(principal: Principal = Depends(require_role("approver"))):
    return {"pending": get_pending_approvals()}


@app.post("/approvals/{request_id}/decide")
def make_approval_decision(
    request_id: str,
    body: DecisionRequest,
    principal: Principal = Depends(require_role("approver")),
):
    try:
        request, decision = decide_approval(
            request_id, body.approved, principal.name, body.decision_reason
        )
    except ApprovalNotFound:
        raise HTTPException(
            status_code=404, detail="No pending request with that ID. It may be decided or expired."
        )
    except SelfApproval:
        raise HTTPException(status_code=403, detail="You cannot approve your own request.")

    tool_call = AgentOrchestrator().execute_approved(request, decision) if body.approved else None
    return {
        "request_id": request_id,
        "trace_id": request.trace_id,
        "approved": body.approved,
        "decided_by": principal.name,
        "tool_call": tool_call.model_dump(mode="json") if tool_call else None,
    }


@app.get("/audit/trace/{trace_id}")
def audit_trace(trace_id: str, principal: Principal = Depends(require_role("auditor"))):
    events = get_trace(trace_id)
    if not events:
        raise HTTPException(status_code=404, detail=f"Trace '{trace_id}' not found.")
    return {"trace_id": trace_id, "events": events}


@app.get("/audit/recent")
def audit_recent(
    limit: int = Query(default=50, ge=1, le=500),
    event_type: Optional[str] = None,
    principal: Principal = Depends(require_role("auditor")),
):
    return {"events": get_recent_events(limit=limit, event_type=event_type)}


@app.get("/audit/verify")
def audit_verify(principal: Principal = Depends(require_role("auditor"))):
    return verify_chain()
