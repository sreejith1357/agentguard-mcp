# Changelog

All notable changes to AgentGuard MCP will be documented in this file.

## [4.0.0] - Recommended Version (Supersedes Staged `3.2.0` Pre-Release)

> **SemVer Recommendation**: Manifests on `fix/phase2` currently carry `3.2.0` from pre-audit staging, but because the hardened changes since `v3.1.x` introduce multiple backward-incompatible security, runtime, protocol, and HTTP contract breaks, the next tagged release **should be published as `4.0.0` (Major)**.

### Breaking Changes (Since `v3.1.2`)
- **Tenant Context & Rate-Limit Fail-Closed Defaults**:
  - `getTenantContext()` now throws `MissingTenantContextError` in HTTP mode when no `AsyncLocalStorage` tenant context is active; implicit `"default-tenant"` fallback is restricted exclusively to `--stdio` / `MCP_TRANSPORT=stdio`.
  - `RATE_LIMIT_FAIL_MODE` now defaults to `"closed"` instead of fail-open when storage quota checks fail (set `RATE_LIMIT_FAIL_MODE=fallback` to opt into bounded in-process fallback).
  - Unauthenticated requests to `/admin`, `/mcp`, `/sse`, and `/messages` are **refused (`401 Unauthorized`)** unless `AGENTGUARD_DEV_MODE=true` is enabled on loopback-only listeners (`127.0.0.1`, `::1`, `localhost`) with local `Host`/`Origin`.
  - Server startup fails fast when `AGENTGUARD_ADMIN_KEY === AGENTGUARD_API_KEY`, when `STORAGE_BACKEND`/`PORT`/`RATE_LIMIT_FAIL_MODE`/`DATABASE_URL` fail Zod startup validation, or when PostgreSQL fails to connect. Tenant keys never grant `/admin` access; SSE `/messages` returns `403` unless the caller uses the exact API key identity that opened `/sse`.
- **Webhook Signing (`v2`), Replay Protection & At-Rest Encryption**:
  - Outbound webhooks now emit `X-AgentGuard-Signature-Version: v2` and `X-AgentGuard-Signature: t=<unix_sec>,v2=<hex_hmac>` signed over `${t}.${rawBody}` (replacing legacy `v1`). Receivers (`verifyWebhookSignature` and Python SDK `verify_webhook_signature`) retain `v1` compatibility during migration unless `v2` is explicitly enforced.
  - `AGENTGUARD_WEBHOOK_KEK` (or `AGENTGUARD_WEBHOOK_SECRET_KEY`) is required in `NODE_ENV=production` to encrypt `webhooks.secret` (`enc:v1:...`), to decrypt encrypted rows, and when invoking webhook encryption/rotation migrations (failing closed when omitted).
- **SSRF Outbound Port Restriction (`80` / `443` Default) & Protocol Hardening**:
  - `health_check` and webhook delivery now restrict outbound destinations to ports `80` and `443` by default (`ALLOWED_HTTP_PORTS` / `SSRF_ALLOWED_PORTS` required to allow non-standard ports), block `https://` → `http://` downgrade redirects, strip trailing DNS dots, block `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `192.0.0.0/24`, and destroy response streams at `maxBodyBytes`.
- **CORS Default Disabled (`false`)**:
  - Unset `CORS_ORIGIN` now defaults to `false` across **all** environments (removing the prior `*` wildcard default in non-production keyed mode). Browser clients from external origins must configure `CORS_ORIGIN` explicitly.
- **Minimal Public `/health` Output & Probe Split**:
  - Public `GET /health` no longer exposes cross-tenant usage totals, open circuit counts, or tenant details, returning only minimal server/database health fields. Full cross-tenant diagnostics moved to authenticated `GET /admin/health`; Kubernetes-style `GET /livez` and `GET /readyz` (`503` during `SIGTERM` drain) were added.
- **Node.js `>=22` Runtime Requirement**:
  - Minimum supported Node.js version raised to `>=22` across `package.json`, `Dockerfile` (pinned `node:22-slim` SHA256 digest), and CI (Node 20 dropped).
- **Strict Input Bounds, Auth Rate Limits & Admin CSP**:
  - Repeated array/object query parameters return `400`; `limit` query/store bounds clamp to `[1, 1000]`; JSON nesting `> 64` returns `400`; `NaN`/`Infinity` rejected across numeric tool schemas; failed `/admin` auth throttled (`ADMIN_AUTH_FAIL_MAX=10/min`); `/admin` removes `'unsafe-inline'` via externalized `/admin/app.js` and `/admin/app.css`.

### Security, Reliability & Operations (Staged `3.2.0` + `fix/phase2` Hardening)
- **Tamper-Evident Audit Log Chaining & Verification CLI**: SHA-256 `prev_hash` → `entry_hash` chaining across SQLite & PostgreSQL plus `npm run audit:verify` (`src/utils/verifyAuditLog.ts`).
- **Linear/Timeout-Killed ReDoS Engine & Algorithm Fixes**: Isolated worker timeout engine in `validate_tool_response`; `(1 - alpha)` EMA variance factor, sliding-window outlier ratio, `HALF_OPEN` single-probe lease, atomic `resetCircuit`, `session_id`-scoped recursive CTE with `lineage_truncated`, and bounded `McpServer` pooling.
- **Non-Destructive Versioned Migrations & Online Backups**: Transactional `schema_migrations` copy-and-swap upgrades (zero `DROP TABLE` data loss), SQLite WAL `auto_vacuum=INCREMENTAL` + `npm run backup`, webhook key rotation helpers, Python SDK `verify_webhook_signature`, and Apache-2.0 governance docs.

## [3.2.0] - 2026-11-27 (Pre-Audit Staging Snapshot)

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
