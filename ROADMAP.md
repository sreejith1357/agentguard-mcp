# AgentGuard MCP Roadmap

This roadmap tracks planned capabilities beyond the current `v4.0.x` advisory guardrail server. Priorities reflect direct production deployment gaps identified during security and architecture audits.

---

## Near-Term (`v4.1.x`)

### 1. First-Class TypeScript & Python Client SDKs
- **Current state**: `sdk/python` ships synchronous and asynchronous HTTP/SSE clients plus `v2` webhook verification; Node/TypeScript callers currently use `@modelcontextprotocol/sdk` directly.
- **Goal**: Publish an ergonomic `@agentguard/sdk` TypeScript client package matching Python SDK ergonomics (`wrapTool`, pre-flight `checkCircuit` + post-call `reportToolResult`, automatic `log_checkpoint` middleware for Vercel AI SDK / LangGraph / Anthropic MCP agents, and typed `v2` webhook verification), alongside expanding `sdk/python` wrapper decorators.

### 2. Grafana Dashboard & Prometheus `/metrics` Exporter
- **Current state**: Detailed call counts, error counts, and latency histogram buckets (`h_0`..`h_22`) are persisted in `call_log_hourly_rollup` and exposed in JSON via `GET /admin/usage` and `GET /admin/metrics`.
- **Goal**: Expose an optional Prometheus text exposition endpoint (authenticated or internal bind port) exporting per-tenant/tool call rates, circuit transitions, SSRF block counts, quota headroom, and SSE session counts, shipped with a ready-to-import Grafana JSON dashboard provisioning pack.

---

## Medium-Term (`v4.2.x` / `v5.0`)

### 3. Optional Enforcing MCP Proxy / Gateway Mode
- **Current state**: AgentGuard MCP is strictly **advisory** — agents or host runtimes must choose to consult AgentGuard tools and honor returned decisions (`OPEN` circuits, `loop_detected`, SSRF/injection blocks).
- **Goal**: Introduce an optional intercepting MCP reverse-proxy mode (`agentguard proxy --upstream <mcp-server-url-or-cmd>`) that sits transparently inline between untrusted agents and downstream MCP tool servers to **enforce**:
  - Automatic circuit-breaker short-circuiting before forwarding `tools/call`,
  - Hard blocking of repeating agent loops past configurable step thresholds,
  - Inline schema and signature-based injection filtering on downstream tool results before they enter model context,
  - Per-tenant quota & scope enforcement over upstream tools without relying on agent cooperation.

### 4. Pluggable Semantic Injection Detector Interface
- **Goal**: Add an optional external webhook/HTTP classifier hook alongside the built-in 256 KB signature scanner so operators with GPU inference or third-party guardrail APIs can combine deterministic signature checks with ML semantic classification while preserving fail-closed timeouts.

### 5. Automated CI Benchmarks & Regression Gate
- **Goal**: Run the 5-minute `benchmarks/soak_audit.mjs` mixed-workload benchmark in CI on release candidates to detect latency or RSS regressions automatically prior to tagging.

---

## Out of Scope (By Design)
- **Bundled PostgreSQL clustering / HA orchestration**: Deploy PostgreSQL 16 HA, replication, and pgBouncer via your infrastructure provider or Kubernetes operator.
- **Multi-writer SQLite across NFS/EFS**: Shared multi-node deployments must use `STORAGE_BACKEND=postgres`.
