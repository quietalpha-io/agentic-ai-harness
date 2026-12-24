# Threat Model — Agentic AI Harness

**Version**: 2.0  
**Date**: 2026-12-24  
**Framework**: [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/)

Version 1.0 of this document used the 2023 category names under a 2025 label. This version uses the 2026 list and states only what the code does. Control numbers refer to `control-catalogue.md`.

The harness makes no model calls. It governs the tool calls a model or agent asks for. Threats that live inside a model are out of its reach, and are marked that way below.

---

## LLM01:2026 Prompt Injection

**Exposure**: `/run` accepts text and a list of tool calls from the caller. In a real deployment the agent making that call may already have been manipulated.

**Controls**: Regex rules block known injection phrasing (CTL-005). More important, the approval, registry and role controls do not depend on detecting the injection. A manipulated agent still cannot write, send or spend without a person.

**Residual risk**: Regex rules are easy to rephrase around, and they check the request text only, not tool parameters or tool results. Treat them as a tripwire, not a barrier.

## LLM02:2026 Sensitive Information Disclosure

**Exposure**: Read tools return customer records. The audit log keeps full tool parameters.

**Controls**: Requests that match the bulk personal data rule are held for approval (CTL-024). Credential requests are blocked (CTL-007). Only auditors can read the log (CTL-023).

**Residual risk**: Single-record lookups need no approval. The bulk rule matches the request text, so a caller that describes the request differently avoids it. There is no redaction of tool results.

## LLM03:2026 Excessive Agency

**Exposure**: The tools can write to a database, send email and make web requests.

**Controls**: Undeclared tools and parameters are refused (CTL-001, CTL-025). Write and external tools wait for an authenticated approver who is not the requester (CTL-003, CTL-023). Payments are blocked outright (CTL-004). An approved call runs once, with the parameters the approver saw.

**Residual risk**: All callers share the same tools. Approval quality depends on the person: an approver who clicks through everything is not a control.

## LLM04:2026 Supply Chain

**Exposure**: Python packages from PyPI, and any model provider added later.

**Controls**: Worked examples of a model registry and supplier register (CTL-015, CTL-020). CI actions are pinned to commit hashes.

**Residual risk**: `requirements.txt` sets minimum versions, not exact ones. Pin with hashes before any real use.

## LLM05:2026 Data and Model Poisoning

**Exposure**: Out of reach. The harness trains and stores nothing.

**Controls**: Indirect only. A poisoned model meets the same registry and approval checks as a healthy one.

## LLM06:2026 Unbounded Consumption

**Exposure**: A caller can send many tool calls or many requests.

**Controls**: Depth limit per request (CTL-014) and per-tool rate limit across requests (CTL-025).

**Residual risk**: Limits are per server process, not per caller. There are no token or cost budgets, because the harness makes no model calls.

## LLM07:2026 Misinformation

**Exposure**: A wrong model output can become a wrong action.

**Controls**: The harness returns raw tool output, not a model summary. Approvers see the exact parameters, not the agent's description of them.

**Residual risk**: The harness cannot tell whether an approved action was a good idea.

## LLM08:2026 Hidden Context Exposure

**Exposure**: Tool names and descriptions are visible to any caller through `/tools`.

**Controls**: No secrets in the registry. No control relies on the tool list or rules being secret.

## LLM09:2026 Vector and Embedding Weaknesses

Not applicable. The harness has no retrieval. See [secure-rag-demo](https://github.com/quietalpha-io/secure-rag-demo).

## LLM10:2026 Improper Output Handling

**Exposure**: `/run` returns tool output as JSON. Something downstream may render or execute it.

**Controls**: The harness does not render or execute output. Web requests go only to allowlisted HTTPS hosts (CTL-013).

**Residual risk**: Consumers must encode output for wherever they use it.
