# A2A Protocol Adapter Evaluation (`#90`)

- **Status:** Decided — **DEFER**
- **Date:** 2026-12-29
- **Tracking issue:** [#90](https://github.com/ParaProServices/agent-bus-mcp/issues/90)
- **Verified codebase baseline:** `ParaProServices/agent-bus-mcp` `main` (`7fde7bf`)
- **External specification referenced:** [Agent2Agent (A2A) Protocol Specification](https://a2a-protocol.org/latest/specification/) ([a2aproject/A2A](https://github.com/a2aproject/A2A))

---

## 1. Question Evaluated

Issue `#90` asks whether `agent-bus-mcp` should ship an optional adapter that maps Agent2Agent (A2A) protocol tasks onto the restricted facade tools `send_task` and `get_result`, and requires recording the decision in `docs/design/` before implementing anything.

This document evaluates A2A against the current `agent-bus-mcp` architecture and security posture, records the **DEFER** decision, and specifies the re-evaluation triggers and mandatory security constraints if an adapter is built in the future.

*(The companion cross-machine remote-access guide and two-environment end-to-end test for `#90` are delivered separately so this decision record stays self-contained.)*

---

## 2. Verified Current Codebase Baseline

Every anchor below was verified directly against `main` (`7fde7bf`):

| Component | Verified Location | Current Behavior |
| --- | --- | --- |
| Facade tool allowlist | `src/agent_bus_mcp/_bus/registry.py:42-53` | 8 total tools in `FACADE_SCOPE_TOOLS`: 7 granted by default (`whoami`, `list_agents`, `publish`, `poll`, `read_item_chunk`, `send_task`, `get_result`) plus opt-in `ack_items` (`_bus/keys.py:132`). |
| Scope & role invariants | `src/agent_bus_mcp/_bus/policy.py:23-26`, `_bus/keys.py:316` | Three scopes (`bus`, `facade`, `service`); `facade` keys must satisfy `principal.allowed_tools <= FACADE_SCOPE_TOOLS`. |
| Task submission | `src/agent_bus_mcp/_bus/tools/facade.py:479-575` | `send_task(to_agent, task)` accepts one target seat (checked against `principal.allowed_recipients`) and one plain UTF-8 string up to `_FACADE_MAX_BODY_BYTES` (16 KiB), screened by `credential_shape()`, persisted in thread `facade-task:<seat>` (`facade.py:534`). |
| Task result & anti-IDOR | `src/agent_bus_mcp/_bus/tools/facade.py:623-665` | `get_result(task_id)` verifies `authenticated_from_principal == p.principal_id` and `thread == f"facade-task:{p.seat}"` (`facade.py:647-648`), returning identical `not_found` for absent or foreign IDs while recording existence-dependent alarms out-of-band. |
| Out-of-band security alerts | `src/agent_bus_mcp/_bus/schema.py:195-219` | `auth_alerts` table stores security alarms separately from `messages`, so rejected probes do not advance `messages.id`. |
| Read & storage budgets | `src/agent_bus_mcp/_bus/policy.py:43,72-99` | Bounded reads (`AGENT_BUS_READ_BYTE_BUDGET`, default 24,000 bytes) and per-principal facade storage quotas (`AGENT_BUS_FACADE_MAX_MESSAGES`, `AGENT_BUS_FACADE_MAX_BYTES`). |
| Historical design draft | `docs/design/v0.2-remote-access.md:1-15` | Still marked `Status: Draft (Step 0 — Design Review, Revision 2)`; predates managed single-account CLI profiles (`init`/`setup`/`serve`/`proxy`/`doctor`), `whoami`/`read_item_chunk`, and the separate `auth_alerts` table. |

---

## 3. Technical Comparison: A2A Protocol vs `agent-bus-mcp` Facade

| Dimension | A2A Protocol (Latest Spec) | `agent-bus-mcp` Facade (`send_task` / `get_result`) | Alignment & Friction |
| --- | --- | --- | --- |
| **Transport & discovery** | JSON-RPC 2.0 / gRPC / HTTP+REST; expects an `AgentCard` at `GET /.well-known/agent-card.json` advertising identity, skills, capabilities, and `securitySchemes`. | MCP Streamable HTTP (`/mcp`) only; zero unauthenticated discovery (every unauthenticated request returns `401` with `WWW-Authenticate: Bearer`, or `406` on liveness probes). | **High security tension:** A public discovery card conflicts with `agent-bus-mcp`'s posture of hiding seat rosters and capabilities from unauthenticated callers. |
| **Task submission** | `SendMessage` (formerly `tasks/send`) accepts structured `Message {role, parts: [TextPart \| FilePart(bytes/uri) \| DataPart]}` plus optional `taskId`/`contextId` for multi-turn continuation; may return either a `Task` or an immediate `Message`. | `send_task(to_agent, task)` requires an explicit `to_agent` in `allowed_recipients` and a single plain-text UTF-8 string (`<= 16 KiB`); always returns `{ok, task_id, status: "pending"}`. | **Moderate friction:** A2A has no `to_agent` routing parameter; `FilePart` URIs introduce SSRF risk if dereferenced; multi-turn `SendMessage` against an existing `taskId` has no equivalent in `send_task`. |
| **Task state machine** | 8 states (`SUBMITTED`, `WORKING`, `INPUT_REQUIRED`, `AUTH_REQUIRED`, `COMPLETED`, `FAILED`, `CANCELED`, `REJECTED`). | 3 states in `get_result`: `pending` (`acked=0, done=0`), `acked` (`acked=1, done=0`), `done` (`done=1`). | **Lossy mapping:** The bus does not separate `COMPLETED` from `FAILED` (failure details live in plain-text `result`), has no `INPUT_REQUIRED` pause/resume, and has no `CANCELED` transition (`complete_message` preserves first completion). |
| **Results & artifacts** | Typed multi-part `Task.artifacts[]` with MIME types plus full `Task.history[]`. | Single `result: str \| null` and `done_ts: float \| null`, plus bounded `poll` / `read_item_chunk` for `facade-task:<seat>` replies. | **Moderate friction:** Plain text must be wrapped into a synthetic `text/plain` artifact with `history` omitted or truncated. |
| **Streaming & async push** | `SendStreamingMessage`, `SubscribeToTask` (long-lived SSE), and `TaskPushNotificationConfig` (server-initiated outbound HTTP webhooks to caller-supplied URLs). | Strictly stateless HTTP (`stateless_http=True`), cursor polling (`poll`), zero server-initiated outbound HTTP requests, and local ID-only wake logs (`read_inbox_ids`). | **Severe architectural & security mismatch:** Outbound push webhooks create an SSRF vector and break `agent-bus-mcp`'s zero-egress model; long-lived SSE undermines stateless per-request auth and rate budgets. |
| **Task management** | `GetTask`, `ListTasks`, `CancelTask`, `SubscribeToTask`, `Set/GetTaskPushNotificationConfig`. | `get_result(task_id)` only. | `CancelTask` cannot safely preempt an autonomous remote agent turn and would have to return `UnsupportedOperationError`. |
| **Auth & isolation** | OAuth 2.0 / OIDC / API key / mTLS declared in `AgentCard`; multi-tenant isolation left to each server. | Per-key SHA-256 bearer auth (`enforce`), disjoint `ext-*` seats, `allowed_recipients`, strict anti-IDOR ownership (`facade.py:647-648`), per-principal message/byte quotas. | Existing `agent-bus-mcp` controls are strict and well-tested; an A2A surface would need to inherit 100% of them without widening attack surface. |

---

## 4. Decision: DEFER

**Decision:** Do **not** implement an A2A adapter in `agent-bus-mcp` now. Keep MCP Streamable HTTP (`/mcp`) with the restricted `facade` scope as the sole authenticated cross-machine protocol.

### Rationale

1. **MCP Streamable HTTP already connects every target agent harness.** Claude Code/Desktop/Web, Codex/ChatGPT Connectors, Gemini, Cursor, OpenCode, OpenClaw, Amp, Hermes, and LibreChat all connect natively over MCP (`stdio` or Streamable HTTP with `Authorization: Bearer`). None requires A2A to exchange cross-machine tasks over `agent-bus-mcp`.
2. **Protocol mismatch outweighs incremental benefit.** Because `agent-bus-mcp` is intentionally a stateless, plain-text, 3-state, zero-egress message bus, an A2A adapter would have to reject or stub `CancelTask`, `SubscribeToTask`, `SendStreamingMessage`, `TaskPushNotificationConfig`, `FilePart` URIs, `INPUT_REQUIRED`, and `FAILED` with `UnsupportedOperationError`. That delivers only a narrow A2A subset while adding a second HTTP/JSON-RPC parser, a discovery endpoint, and ongoing A2A schema maintenance as the A2A specification continues evolving.
3. **Protects the compact security surface.** Preserving `/mcp` as the only authenticated endpoint keeps the fail-closed auth middleware, `Host`/`Origin` validation, anonymous DoS budgets, and zero-outbound-egress posture small and auditable.

### Re-Evaluation Triggers

Re-open this decision only if **at least one** of the following becomes true:

1. A primary external agent platform required by operators supports **A2A-only** remote delegation and does not support MCP Streamable HTTP with bearer authentication; or
2. Concrete operator demand emerges for cross-organization A2A orchestration that cannot be satisfied by a standalone external MCP-to-A2A translation proxy.

---

## 5. Mandatory Security Constraints (If Revisited Later)

If a future release approves an optional A2A adapter, the implementation **must** satisfy all eight constraints before merge:

1. **Opt-in sidecar or explicit flag (never enabled by default):** Run as a separate translation proxy or behind an explicit opt-in flag that calls only `facade`-scoped operations (`send_task`, `get_result`) with a `facade` bearer key (`ext-*`). Never expose `bus`, `service`, or `admin` scopes, and refuse startup in `off` or `shadow` auth modes.
2. **Zero unauthenticated roster or capability disclosure:** Any `GET /.well-known/agent-card.json` endpoint must return a static, generic card (`streaming: false`, `pushNotifications: false`, `stateTransitionHistory: false`, bearer `securitySchemes`) and must never enumerate seat names, hostnames, presence state, or channels.
3. **Zero SSRF and zero server-initiated egress:** Permanently disable `SetTaskPushNotificationConfig` / outbound webhooks (`PushNotificationNotSupportedError`), reject `FilePart` URIs (`ContentTypeNotSupportedError`), and accept text-only `TextPart` payloads that are valid UTF-8, `<= 16,384` bytes (`_FACADE_MAX_BODY_BYTES`), and pass `credential_shape()`.
4. **Explicit single-target routing bound to `allowed_recipients`:** Map each A2A route or `tenant` parameter to a single operator-configured recipient in `principal.allowed_recipients`, rejecting broadcast inboxes, `channel:*`, `ext-*`, and reserved senders.
5. **Anti-IDOR ownership and quota parity:** Enforce `authenticated_from_principal == p.principal_id` and `thread == f"facade-task:{p.seat}"` (`_bus/tools/facade.py:647-648`) on every `GetTask`, returning identical `TaskNotFoundError` for missing or foreign task IDs, writing existence-dependent probes to `auth_alerts`, and enforcing `AGENT_BUS_FACADE_MAX_MESSAGES` / `AGENT_BUS_FACADE_MAX_BYTES`.
6. **Honest state mapping and strict refusal of unsupported verbs:** Map `pending -> SUBMITTED`, `acked -> WORKING`, `done -> COMPLETED`, and return JSON-RPC `UnsupportedOperationError` for `CancelTask`, `SubscribeToTask`, `SendStreamingMessage`, `ListTasks`, and follow-up `SendMessage` calls referencing an existing `taskId`.
7. **Stateless transport hardening parity:** Preserve `uvicorn.Config(proxy_headers=False)`, strict `Host`/`Origin` checks, RFC 6750 `401` (`WWW-Authenticate: Bearer`) with zero SQLite writes on unauthenticated requests, and per-key plus anonymous rate budgets.
8. **ID-only wake and untrusted-content boundary:** Persist A2A tasks with `client_class="facade"` and `authenticated_from_principal="facade:ext-..."` so local wake pollers continue reading IDs and timestamps only (`read_inbox_ids`), never remote task prose.
