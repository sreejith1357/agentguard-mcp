# Changelog

All notable changes to AgentGuard MCP will be documented in this file.

## [3.2.0] - 2026-11-27

### Breaking Changes
- **Fail-Closed `/admin` and `/mcp` Defaults**: Unauthenticated requests to `/admin` (HTML & APIs), `/mcp`, `/sse`, and `/messages` are now **refused (`401 Unauthorized`)** when `AGENTGUARD_ADMIN_KEY` / `AGENTGUARD_API_KEY` are unset, unless `AGENTGUARD_DEV_MODE=true` is explicitly enabled **and** the server listens strictly on a loopback interface (`127.0.0.1`, `::1`, or `localhost`).
- **Strict Admin vs. Tenant Key Separation**: Tenant-facing keys (`AGENTGUARD_API_KEY` and database `api_keys`) are no longer accepted by `/admin/*` endpoints. The server **refuses to start** if `AGENTGUARD_ADMIN_KEY` equals `AGENTGUARD_API_KEY`.
- **Per-Tool Multi-Transport Governance**: Tool scopes (`403 FORBIDDEN_SCOPE`), per-minute rate limits (`429`), monthly quotas (`429`), and per-tool-call `call_logs` recording are now enforced per `tools/call` item across StreamableHTTP (`/mcp`, including JSON-RPC batches), Legacy SSE (`/sse` + `/messages`), and Stdio.
- **Expanded SSRF Blocklist**: Added blocks for IPv6 NAT64 (`64:ff9b::/96` and `64:ff9b:1::/48`), 6to4 (`2002::/16`), and IPv4 `192.0.0.0/24` (IETF Protocol Assignments).

### Security & Governance
- **Signature-Based Prompt Injection Hardening**: Updated `src/utils/injectionDetector.ts` to match stacked determiner/qualifier chains (e.g., `"ignore all the previous instructions"`, `"reveal all of your hidden system secrets"`) and explicitly documented `detection_method: "signature-based"` and limitations across code, tool responses, and documentation.
- **Dependency Maintenance**: Ran `npm audit fix` (without `--force`), updating 8 packages; 3 moderate dev-only advisories remain under `autocannon -> hyperid -> uuid` (requiring breaking `autocannon@9.0.0`).
- **Version Bump**: Updated all manifests (`package.json`, `package-lock.json`, `server.json`, `mcp.json`, `smithery.yaml`, `glama.json`), Python SDK (`3.2.0`), Admin Console, and server metadata to `3.2.0`.

## [3.1.2] - 2026-11-27

### Fixed
- **PostgreSQL Backend**: Replaced in-memory stub with a real `pg.Pool`-backed PostgreSQL repository (`PostgresConnectionPool`, `PostgresCircuitBreakerRepository`, `PostgresBaselineRepository`, `PostgresCausalTraceRepository`) with parameterized SQL, recursive CTE lineage, schema initialization, and health probes.
- **Async Store Consistency**: Added async repository wrappers (`getCircuitAsync`, `upsertCircuitAsync`, `getBaselineAsync`, `querySessionHistoryAsync`, `getLineageForFailuresAsync`) so all MCP tools work seamlessly with both SQLite and PostgreSQL.
- **Loop Detection**: Implemented real-time trajectory loop detection (`exact_repeat`, `parameter_repetition`, `oscillation`) in `log_checkpoint` via `src/utils/loopDetector.ts`.
- **Prompt Injection Detection**: Implemented recursive prompt injection & delimiter spoofing detection in `validate_tool_response` via `src/utils/injectionDetector.ts`.
- **Circuit Breaker Configuration**: Wired `CIRCUIT_FAILURE_THRESHOLD`, `CIRCUIT_COOLDOWN_SECONDS`, `CIRCUIT_SUCCESS_THRESHOLD`, and `CIRCUIT_HALF_OPEN_TIMEOUT_SECONDS` env vars, added `HALF_OPEN` probe timeout recovery, and persisted `last_error` & `last_response_time_ms`.
- **Auth Hardening**: Prevented tenant DB API keys from authenticating `/admin/*` endpoints in `verifyAdminKey()`, and blocked invalid Bearer headers even when `AGENTGUARD_API_KEY` is unset.
- **Admin Console XSS & CSP**: Added `escapeHtml()` sanitization and delegated event handlers in `public/admin.html`, and scoped Helmet CSP per-route so API routes keep strict CSP.
- **Webhook Security & Reliability**: Added SSRF validation and `executeSSRFRequest()` IP-pinned delivery, event validation, parallel dispatch, exponential backoff retries, and `webhook_deliveries` audit logging.
- **Docker Volume Mount**: Fixed `docker-compose.yml` to mount `/app/data` directory (`DB_PATH=/app/data/agentguard.db`) instead of mounting a directory over a file path.
- **Python SDK**: Fixed `health_check(url=...)` and `analyze_causality(session_id, failed_checkpoint_ids)` parameter mismatches, added all 12 tool wrappers, added retry logic, and added `AsyncAgentGuardClient`.
- **MCP Transports & Primitives**: Added `--stdio` (`StdioServerTransport`), `/sse` + `/messages` (`SSEServerTransport`), MCP Resources (`agentguard://status`, `agentguard://circuits`), and MCP Prompts (`pre_flight_check`, `root_cause_debug`).
- **Maintenance & Observability**: Scheduled periodic database maintenance (including `call_logs`, `admin_audit_logs`, `webhook_deliveries`, and `rate_limit_buckets` pruning), added `POST /admin/maintenance`, `GET /admin/metrics` (Prometheus), and P50/P95/P99 latency percentiles.
