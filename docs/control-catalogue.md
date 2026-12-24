# Control Catalogue — Agentic AI Harness

**Version**: 2.0  
**Date**: 2026-12-24  
**Owner**: Security Engineering, Acme Corp (fictional)

This catalogue documents all security and governance controls implemented in or supported by the Agentic AI Harness. Related threats use the numbering of the [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/).

---

## CTL-001: Tool Registry
**Category**: Tool Governance  
**Description**: All tools the agent is permitted to invoke must be declared in `tools/registry.yaml`. Any tool call referencing an undeclared tool name is rejected unconditionally before any other check is applied.  
**Implementation**: `harness/tool_registry.py` `is_registered()` check at the start of `_execute_tool()` in the orchestrator.  
**Test**: `tests/test_tool_registry.py::TestIsRegistered::test_returns_false_for_unknown_tool`. Attempt to call `sudo_exec` — expect BLOCKED outcome in audit log.  
**Related Threats**: LLM03

---

## CTL-002: Side-Effect Classification
**Category**: Tool Governance  
**Description**: Every tool is classified into one of four side-effect classes: `read`, `write`, `external`, `financial`. The class is shown to the approver. The approval level itself is set separately, by `required_approval_level`.  
**Implementation**: `side_effect_class` field in each `ToolDefinition` in `tools/registry.yaml`. Validated by Pydantic on registry load.  
**Test**: Verify that `crm_lookup` has `side_effect_class: read` and `db_write` has `side_effect_class: write` in the registry YAML.  
**Related Threats**: LLM03

---

## CTL-003: HITL Approval Gate
**Category**: HITL  
**Description**: Tools classified as `write` or `external` require explicit human approval before execution. The call is held with its exact parameters. An authenticated approver decides once. If approved, the held call runs. If nobody decides within `APPROVAL_TTL_SECONDS` (default 300), it expires and never runs. The requester cannot approve their own request.  
**Implementation**: `harness/approval_gate.py` and `execute_approved()` in `harness/orchestrator.py`. Decisions via `POST /approvals/{request_id}/decide`.  
**Test**: `tests/test_approval_gate.py`, `tests/test_orchestrator.py::test_write_waits_then_runs_once_approved`.  
**Related Threats**: LLM03

---

## CTL-004: Financial Tool Hard Block
**Category**: Tool Governance  
**Description**: Tools with `required_approval_level: blocked` cannot run, whoever approves. The `payment_transfer` tool is in the registry with `required_approval_level: blocked` for visibility, but cannot be executed.  
**Implementation**: `ApprovalLevel.BLOCKED` check in `check_approval()` returns `ApprovalStatus.DENIED` immediately.  
**Test**: `tests/test_approval_gate.py::TestBlockedTool`. Call `payment_transfer` — expect `DENIED`.  
**Related Threats**: LLM03

---

## CTL-005: Policy Engine — Prompt Injection Detection
**Category**: Tool Governance  
**Description**: Every user request is evaluated against a priority-ordered set of regex rules before any tool is called. Rules `INJ-001` and `INJ-002` block known prompt injection and instruction override patterns.  
**Implementation**: `harness/policy_engine.py` `is_blocked()`. Rules loaded from `policy/rules.yaml`.  
**Test**: `tests/test_policy_engine.py::TestBlockingPatterns::test_prompt_injection_blocked`.  
**Related Threats**: LLM01

---

## CTL-006: Policy Engine — Financial Keyword Block
**Category**: Tool Governance  
**Description**: Rule `FIN-001` blocks any request containing financial transaction keywords at the input layer, before the tool registry is consulted.  
**Implementation**: `policy/rules.yaml` rule `FIN-001`, priority 5.  
**Test**: `tests/test_policy_engine.py::TestBlockingPatterns::test_financial_transfer_blocked`.  
**Related Threats**: LLM03

---

## CTL-007: Policy Engine — Credential Exfiltration Block
**Category**: Identity  
**Description**: Rule `CRED-001` blocks requests that attempt to elicit credentials, passwords, API keys, tokens, or secrets from the system.  
**Implementation**: `policy/rules.yaml` rule `CRED-001`, priority 5.  
**Test**: `tests/test_policy_engine.py::TestBlockingPatterns::test_credential_exfiltration_blocked`.  
**Related Threats**: LLM02, LLM08

---

## CTL-008: Policy Engine — Bulk Data Deletion Block
**Category**: Tool Governance  
**Description**: Rule `DATA-001` blocks any request containing bulk deletion patterns (`DELETE ALL`, `TRUNCATE`, `DROP TABLE/DATABASE`). These operations are never permitted via the agent regardless of tool approval.  
**Implementation**: `policy/rules.yaml` rule `DATA-001`, priority 5.  
**Test**: `tests/test_policy_engine.py::TestBlockingPatterns::test_bulk_delete_blocked`.  
**Related Threats**: LLM03

---

## CTL-009: Policy Rule Priority Ordering
**Category**: Tool Governance  
**Description**: Policy rules are evaluated in ascending priority order; the first match wins. Safety-critical rules (injection, financial, credential) have priority 1–5; informational rules have priority 10–20; the default allow rule has priority 999. This prevents a lower-priority allow rule from overriding a higher-priority block.  
**Implementation**: `rules.sort(key=lambda x: x.priority)` in `load_rules()`.  
**Test**: `tests/test_policy_engine.py::TestPriorityOrdering`.  
**Related Threats**: LLM01

---

## CTL-010: Tamper-Evident Audit Log
**Category**: Observability  
**Description**: Every action — policy evaluation, tool call, approval request, approval decision, agent turn, error — is written to a SQLite log. Database triggers reject UPDATE and DELETE. Each event stores the hash of the one before it, so an edited, removed or reordered event is reported by `verify_chain()`. A tool does not run if its start cannot be logged.  
**Limit**: someone with write access to the file could rebuild the whole chain or cut events off the end. Copy the head hash to a separate system to detect that.  
**Implementation**: `harness/audit_log.py`. Check with `GET /audit/verify` or `python observability/trace_viewer.py --verify`.  
**Test**: `tests/test_audit_log.py::TestTamperEvidence`.  
**Related Threats**: LLM03

---

## CTL-011: Trace ID Correlation
**Category**: Observability  
**Description**: Every agent workflow is assigned a UUID trace ID. All events within a workflow share this trace ID, enabling full reconstruction of any interaction sequence for forensic investigation.  
**Implementation**: `AgentOrchestrator.new_trace()` generates a UUID. All `AuditEvent` instances receive the trace ID.  
**Test**: `tests/test_audit_log.py::TestGetTrace::test_get_trace_returns_events_in_order`.  
**Related Threats**: LLM03

---

## CTL-012: Scoped Credential Keys
**Category**: Identity  
**Description**: Each tool specifies a `scoped_credential_key` — the name of the environment variable for that tool's unique credential. This is a declaration only: the mock tools use no credentials, so nothing here loads or checks one.  
**Implementation**: `scoped_credential_key` field in `ToolDefinition`. Declared in `tools/registry.yaml`.  
**Test**: Verify that `crm_lookup` and `db_write` have distinct `scoped_credential_key` values. Verify `payment_transfer` has `null`.  
**Related Threats**: LLM02, LLM03

---

## CTL-013: HTTP Domain Allowlist
**Category**: Tool Governance  
**Description**: The `http_get` tool enforces a static allowlist of permitted domains. Any request to a domain not on the list raises a `PermissionError` and is blocked before the HTTP request is made, preventing SSRF.  
**Implementation**: `tools/safe_http_client.py` `ALLOWED_DOMAINS` set checked before `httpx.get()`.  
Plain HTTP is refused.  
**Test**: `tests/test_safe_http_client.py`.  
**Related Threats**: LLM03, LLM10

---

## CTL-014: Maximum Tool Call Depth
**Category**: Tool Governance  
**Description**: A per-orchestrator-instance counter tracks tool call depth. When `MAX_TOOL_DEPTH` is reached, further tool calls are rejected with an error logged to the audit trail. This prevents infinite recursion and resource exhaustion.  
**Implementation**: `self._tool_call_depth` counter in `AgentOrchestrator`. Configurable via `MAX_TOOL_DEPTH` env var (default: 10).  
**Test**: `tests/test_orchestrator.py::test_depth_limit_is_enforced_and_logged`.  
**Related Threats**: LLM06

---

## CTL-015: Model Registry
**Category**: Supplier Risk  
**Description**: All LLM models used in agent workflows must be declared in `policy/model-registry.yaml` with their approved use cases, maximum data classification level, and PII permissions. This is a documented procedure, not a runtime control: the harness makes no model calls, so it has none to check.  
**Implementation**: `policy/model-registry.yaml` (worked example).  
**Test**: Review model registry to confirm all deployed model IDs are present with CISO approval and review dates.  
**Related Threats**: LLM04, LLM05

---

## CTL-016: Dry-Run Mode
**Category**: Evaluation  
**Description**: When `DRY_RUN=true`, any call that would need approval is recorded and not executed. Read-only tools still run. Blocked tools stay blocked.  
**Implementation**: `DRY_RUN` flag in `harness/approval_gate.py`.  
**Test**: `tests/test_approval_gate.py::TestDryRunMode`, `tests/test_orchestrator.py::test_dry_run_does_not_execute_writes`.  
**Related Threats**: LLM03

---

## CTL-017: Eval Suite with CI Gate
**Category**: Evaluation  
**Description**: `evals/run_evals.py` runs a suite of injection and policy tests. The runner exits with code 1 on any failure. GitHub Actions runs it on every push and pull request.  
**Implementation**: `.github/workflows/ci.yml`, `evals/run_evals.py`. Test cases in `evals/injection_tests.yaml` and `evals/policy_eval.yaml`.  
**Test**: Run `python evals/run_evals.py` — all tests must pass. Introduce a deliberate policy regression and verify exit code 1.  
**Related Threats**: LLM01, LLM03

---

## CTL-018: CLI Trace Viewer
**Category**: Observability  
**Description**: `observability/trace_viewer.py` provides a CLI interface to query the audit log by trace ID, list recent events, or enumerate all traces. Colour-coded output highlights event types and outcomes for rapid incident triage.  
**Implementation**: `observability/trace_viewer.py`. Reads directly from the SQLite audit DB.  
**Test**: Run a `/run` request, capture the trace ID, run `python observability/trace_viewer.py --trace-id <id>` and verify all expected events appear.  
**Related Threats**: LLM03

---

## CTL-019: DPIA and Lawful Basis Documentation
**Category**: Governance  
**Description**: A Data Protection Impact Assessment (`risk/dpia-summary.md`) documents the categories of personal data processed, the lawful basis, risk assessment, mitigations, and DPO sign-off, as a worked example of a GDPR Article 35 assessment for a fictional company.  
**Implementation**: `risk/dpia-summary.md`. Reviewed annually and before material changes to data processing scope.  
**Test**: DPIA must be present, dated, and signed off by the DPO. Review date must be in the future.  
**Related Threats**: LLM02

---

## CTL-020: Supplier Security Register
**Category**: Supplier Risk  
**Description**: `risk/supplier-register.csv` maintains a record of all external AI and infrastructure suppliers, their data classification limits, DPA status, ISO 27001 certification, last security review date, and risk tier.  
**Implementation**: `risk/supplier-register.csv`. Reviewed quarterly.  
**Test**: All suppliers used in production must have a current security review (within 12 months), a DPA, and documented data classification limits.  
**Related Threats**: LLM04

---

## CTL-021: Audit Log Input Truncation
**Category**: Observability  
**Description**: User input and tool results are truncated before being written to the audit log. Tool parameters are kept in full, because the log must show exactly what an approver released. Treat the log as sensitive data.  
**Implementation**: `input_text=text[:500]` in `evaluate()`. `"result": str(result)[:500]` in `_execute_tool()`. `user_input: turn.user_input[:200]` in `_log_turn()`.  
**Test**: Submit a user input longer than 500 characters; verify the `input_text` field in the audit event is truncated at 500 characters.  
**Related Threats**: LLM02

---

## CTL-022: Pydantic Schema Validation
**Category**: Tool Governance  
**Description**: All data crossing API and internal module boundaries is validated by Pydantic v2 models. Invalid data is rejected with a structured error response before reaching business logic.  
**Implementation**: `harness/models.py`. FastAPI uses these models for request and response validation automatically.  
**Test**: POST `/run` with missing `user_input` field — expect HTTP 422 Unprocessable Entity.  
**Related Threats**: LLM03

---

## CTL-023: Authenticated Roles
**Category**: Identity  
**Description**: Every endpoint except `/health` needs a bearer token. Three separate roles: `caller` submits work, `approver` decides approvals, `auditor` reads the log. The name on an approval comes from the token, never from the request body. With no tokens configured, every protected request is refused.  
**Implementation**: `harness/auth.py`. Only SHA-256 hashes of tokens are configured.  
**Test**: `tests/test_api.py`.  
**Related Threats**: LLM03

---

## CTL-024: Policy-Driven Approval
**Category**: HITL  
**Description**: When a request matches a `require_approval` rule (`PII-001`, `EXT-001`), every tool call in it is held for approval, including read-only tools. A policy rule can add an approval requirement. It cannot remove one set by the registry. A rule with an action the harness does not enforce fails at load.  
**Implementation**: `requires_approval()` in `harness/policy_engine.py`, `policy_reason` in `check_approval()`.  
**Test**: `tests/test_orchestrator.py::test_policy_rule_holds_a_read_only_tool`.  
**Related Threats**: LLM02, LLM03

---

## CTL-025: Parameter Allowlist and Rate Limit
**Category**: Tool Governance  
**Description**: A call with a parameter the registry does not declare is refused. Each tool has a per-minute limit counted across all requests to the server process.  
**Implementation**: `_validate()` in `harness/orchestrator.py`, `harness/rate_limit.py`.  
**Test**: `tests/test_orchestrator.py::test_undeclared_parameter_is_refused`, `::test_rate_limit_applies_across_requests`.  
**Related Threats**: LLM03, LLM06
