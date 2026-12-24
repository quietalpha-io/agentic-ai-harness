"""Pydantic schemas for the agentic AI harness."""
from __future__ import annotations
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field
import uuid


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class SideEffectClass(str, Enum):
    READ = "read"           # No side effects
    WRITE = "write"         # Modifies state — requires approval
    EXTERNAL = "external"   # Calls external APIs — requires approval
    FINANCIAL = "financial" # Money movement — always requires approval


class ApprovalLevel(str, Enum):
    NONE = "none"       # No approval required
    ASYNC = "async"     # Needs approval; the requester is not expected to wait
    SYNC = "sync"       # Needs approval; the requester waits for it
    BLOCKED = "blocked" # Never allowed


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    TIMEOUT = "timeout"
    AUTO_APPROVED = "auto_approved"
    DRY_RUN = "dry_run"  # Recorded, not executed


class PolicyAction(str, Enum):
    """Only actions the harness enforces. Any other value in rules.yaml fails at load."""
    ALLOW = "allow"
    BLOCK = "block"
    REQUIRE_APPROVAL = "require_approval"


class ToolDefinition(BaseModel):
    name: str
    description: str
    side_effect_class: SideEffectClass
    required_approval_level: ApprovalLevel
    scoped_credential_key: Optional[str] = None
    allowed_parameters: List[str] = Field(default_factory=list)
    rate_limit_per_minute: int = 60
    timeout_seconds: int = 30
    tags: List[str] = Field(default_factory=list)


class ToolCall(BaseModel):
    call_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    trace_id: str
    tool_name: str
    parameters: Dict[str, Any]
    requested_at: datetime = Field(default_factory=utcnow)
    approved_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    approval_status: ApprovalStatus = ApprovalStatus.PENDING
    approval_request_id: Optional[str] = None
    outcome: Optional[str] = None
    error: Optional[str] = None


class AgentTurn(BaseModel):
    turn_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    trace_id: str
    turn_index: int
    user_input: str
    model_response: str
    tool_calls: List[ToolCall] = Field(default_factory=list)
    policy_decision: Optional[str] = None
    created_at: datetime = Field(default_factory=utcnow)


class ApprovalRequest(BaseModel):
    request_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    trace_id: str
    call_id: str
    tool_name: str
    parameters: Dict[str, Any]
    requested_by: str
    reason: str
    side_effect_class: SideEffectClass
    requested_at: datetime = Field(default_factory=utcnow)
    timeout_seconds: int = 300


class ApprovalDecision(BaseModel):
    request_id: str
    approved: bool
    decided_by: str
    decision_reason: str = ""
    decided_at: datetime = Field(default_factory=utcnow)


class PolicyEvaluation(BaseModel):
    request_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    trace_id: str
    input_text: str
    matched_rules: List[str]
    action: PolicyAction
    reason: str
    evaluated_at: datetime = Field(default_factory=utcnow)


class AuditEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    trace_id: str
    event_type: str
    actor: str
    details: Dict[str, Any]
    timestamp: datetime = Field(default_factory=utcnow)
    outcome: str = "unknown"
