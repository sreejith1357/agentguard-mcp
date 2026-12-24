# AgentGuard MCP Threat Model (STRIDE)

## Scope & Architecture Boundaries

AgentGuard MCP Server operates as an **advisory** MCP governance server and multi-tenant control plane over `stdio`, Streamable HTTP (`/mcp`), and legacy SSE (`/sse`, `/messages`), backed by SQLite (WAL mode) or PostgreSQL 16, alongside an operator Admin Console (`/admin`).

> **Deployment Assumption**: AgentGuard tools (`validate_tool_response`, `detect_loop`, `check_circuit_breaker`, `detect_anomaly`, `adaptive_baseline`, `verify_lineage`, `save_checkpoint`) return structured decisions to callers. **They do not block arbitrary side effects inside external agents unless deployed behind an enforcing MCP gateway/proxy.**

### Trust Boundaries

1. **Untrusted Network / MCP Client -> HTTP Transport (`/mcp`, `/sse`, `/messages`, `/health`)**: Untrusted JSON-RPC payloads, headers, origins, API keys.
2. **Operator / Admin Client -> Admin Plane (`/admin/*`)**: Admin key (`AGENTGUARD_ADMIN_KEY`), CSP-restricted UI (`public/admin.js`, `public/admin.css`), tenant management.
3. **Server -> Outbound Targets (`health_check`, `webhookDispatcher`)**: Arbitrary URLs supplied by callers/admins resolved via DNS and pinned at socket connection time.
4. **Server -> Storage (`SQLite` / `PostgreSQL`)**: Multi-tenant isolation (`tenant_id`), quota reservations, webhook secrets (`AES-256-GCM`), hash-chained audit logs.
5. **Untrusted Regex Rules (`validate_tool_response`)**: User-supplied regex patterns evaluated in a time-bounded worker with a fallback timeout.

---

## STRIDE Threat Analysis

### 1. Spoofing (Identity & Origin)

| Threat | Implemented Mitigation | Code References |
| --- | --- | --- |
| Bearer key / admin key forgery or timing side-channels | SHA-256 pre-hashed keys stored in DB; constant-time digest comparison (`timingSafeEqual`); identical `AGENTGUARD_ADMIN_KEY === AGENTGUARD_API_KEY` rejected at startup | `src/utils/auth.ts`, `src/utils/apiKeyStore.ts` |
| Missing tenant context silently falling back to a default tenant | HTTP/SSE requests without resolved auth throw `MissingTenantContextError` (fail-closed); `"default-tenant"` fallback is restricted exclusively to `--stdio` / `MCP_TRANSPORT=stdio` | `src/utils/auth.ts` |
| SSE session hijacking across callers or tenants | `/messages` requires the exact same `api_key_id` identity (and tenant) that opened the `/sse` session (`403` otherwise) | `src/index.ts` |
| DNS rebinding / Host header / CSRF Origin spoofing in local dev mode | When `AGENTGUARD_DEV_MODE=true`, non-loopback `HOST` fails closed, non-local `Host`/`Origin` headers are rejected, and `CORS_ORIGIN` defaults to `false` across all environments | `src/index.ts`, `src/utils/auth.ts` |
| Unauthenticated webhook spoofing | Outbound webhooks signed with HMAC-SHA256 over `${timestamp}.${rawBody}` (`X-AgentGuard-Signature-Version: v2`, `X-AgentGuard-Signature: t=...,v2=...`, with `v1` receiver fallback during migration) to enable replay-window verification | `src/utils/webhookDispatcher.ts`, `sdk/python/agentguard/webhooks.py` |

### 2. Tampering (Data, Logs & Outbound Requests)

| Threat | Implemented Mitigation | Code References |
| --- | --- | --- |
| Silent deletion/mutation of admin audit log rows | `admin_audit_logs` records are SHA-256 hash-chained (`prev_hash` -> `entry_hash` including sequence, tenant, action, actor, target, details, timestamp) making post-hoc tampering detectable via chain verification (**tamper-evident**, not WORM hardware immutable) | `src/utils/auditHash.ts`, `src/utils/auditLogger.ts` |
| Stored XSS in Admin Console or audit log viewer | Strict CSP (`default-src 'self'; script-src 'self'; script-src-attr 'none'; style-src 'self'`), zero inline scripts/styles, DOM escaping (`textContent`) in `public/admin.js` | `src/index.ts`, `public/admin.js` |
| Prototype pollution / SQL injection / deep JSON payload manipulation | Strict Zod schemas with `.finite()`, max bounds, prototype-key rejection, parameterized queries across SQLite/PG, and JSON nesting depth cap (`<= 64`) | `src/utils/validation.ts`, `src/repositories/*` |
| SSRF redirect chain tampering or scheme downgrade | Redirects blocked from `https:` -> `http:`, hop limit capped, DNS re-resolved and pinned per hop, trailing dots stripped, IPv4/IPv6 transition/private CIDRs (`64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `192.0.0.0/24`, etc.) blocked | `src/utils/ssrfGuard.ts` |

### 3. Repudiation (Auditability & Attribution)

| Threat | Implemented Mitigation | Code References |
| --- | --- | --- |
| Operators or keys denying admin configuration changes | Hash-chained `admin_audit_logs` capture actor IP/key metadata, action, target ID, and timestamp; `verifyAuditChain` detects broken links | `src/utils/auditLogger.ts`, `src/utils/auditHash.ts` |
| Spoofed `X-Request-ID` / CRLF log injection | `X-Request-ID` validated against `^[A-Za-z0-9._-]{1,64}$` (invalid values replaced with a fresh UUID); JSON structured request logs sanitize control fields | `src/utils/validation.ts`, `src/middleware/requestLogger.ts` |
| Cross-session lineage spoofing or cyclic graphs | `verify_lineage` CTE filters by `tenant_id` **and** `session_id`, maintains visited cycle tracking, caps traversal depth, and flags `lineage_truncated` | `src/repositories/sqliteRepository.ts`, `src/repositories/postgresRepository.ts` |

### 4. Information Disclosure (Tenants, Secrets & Errors)

| Threat | Implemented Mitigation | Code References |
| --- | --- | --- |
| Cross-tenant IDOR on tools, checkpoints, circuits, baselines, webhooks, or audit logs | Every repository method scopes queries by `tenant_id` derived from `AsyncLocalStorage` context; tenant deletion runs atomically inside transactions | `src/repositories/*`, `src/utils/auth.ts` |
| Plaintext webhook signing secrets exposed via DB dump | `webhooks.secret` encrypted at rest with AES-256-GCM using `AGENTGUARD_WEBHOOK_KEK` (or `AGENTGUARD_WEBHOOK_SECRET_KEY`), with migration for legacy plaintext rows | `src/utils/webhookCrypto.ts` |
| Public `/health` leaking internal versions, pool metrics, or schema metadata | Public `/health`, `/livez`, `/readyz` return minimal `{ status }` probes; detailed diagnostics require `AGENTGUARD_ADMIN_KEY` at `/admin/health` | `src/index.ts` |
| Stack traces or raw SQL errors returned to MCP/HTTP clients | Central Express JSON error handler catches malformed JSON and unhandled route errors and returns sanitized error codes/messages | `src/index.ts` |
| Accidental secret leakage in repo snapshots | Runtime `.db`, `.db-wal`, `.db-shm`, `scratch/`, and `data/*.jsonl` excluded via `.gitignore` and `.dockerignore` (see residual risk below for historical git commits) | `.gitignore`, `.dockerignore` |

### 5. Denial of Service (CPU, Memory, Storage & Concurrency)

| Threat | Implemented Mitigation | Code References |
| --- | --- | --- |
| Catastrophic backtracking (ReDoS) in `validate_tool_response` custom patterns | Pattern length cap + execution inside isolated worker thread (`REGEX_WORKER_TIMEOUT_MS`, default `25ms`) with hard worker termination on timeout | `src/tools/validateToolResponse.ts`, `src/utils/regexWorker.ts` |
| Quota bypass via parallel burst requests | Atomic compare-and-reserve SQL quota update at request ingress before tool execution; per-tenant rate limiter (`RATE_LIMIT_FAIL_MODE=closed` default) + Express rate limits | `src/utils/rateLimiter.ts`, `src/repositories/*` |
| Brute-force guessing against `AGENTGUARD_ADMIN_KEY` | Dedicated `adminFailedAuthLimiter` throttles failed `/admin/*` auth attempts (`ADMIN_AUTH_FAIL_MAX`, default `10` failed attempts/min) | `src/index.ts` |
| Unbounded stateless `McpServer` allocation or large HTTP bodies | Bounded `McpServer` pool reuse (`MCP_SERVER_POOL_MAX`, default `64`), max body/query/limit caps (`limit` clamped `[1, 1000]`), array query params rejected (`400`), HTTP socket timeouts (`HTTP_REQUEST_TIMEOUT_MS`) | `src/index.ts`, `src/utils/validation.ts` |
| Unbounded SQLite WAL growth or table bloat (`call_logs`, `metric_observations`) | Indexed batched retention pruning (`5000` rows/batch), periodic `WAL` checkpointing, `MAX_OBSERVATIONS_PER_METRIC` sliding window cap, and `HALF_OPEN` single-probe circuit lease | `src/utils/maintenance.ts`, `src/tools/circuitBreaker.ts`, `src/db/schema.ts` |
| Outbound slowloris / unbounded HTTP download in `health_check` or webhooks | Response body destroyed at `maxBodyBytes` limit + total end-to-end request deadline | `src/utils/ssrfGuard.ts` |

### 6. Elevation of Privilege (Admin vs Tenant Keys & Scopes)

| Threat | Implemented Mitigation | Code References |
| --- | --- | --- |
| Tenant API key or `AGENTGUARD_API_KEY` accessing `/admin/*` | `/admin/*` authenticates exclusively against `AGENTGUARD_ADMIN_KEY`; tenant keys and `AGENTGUARD_API_KEY` are always rejected | `src/utils/auth.ts` |
| Scoped API key executing restricted MCP tools or bypassing via batch/SSE | Tool-level scopes enforced uniformly per individual tool invocation on `/mcp` single calls, JSON-RPC batches, and SSE `/messages` | `src/index.ts`, `src/utils/auth.ts` |
| Unintended cross-tenant master key override | `AGENTGUARD_ALLOW_MASTER_TENANT_OVERRIDE` defaults to `"false"`, pinning `AGENTGUARD_API_KEY` to `default-tenant` unless `"true"` is explicitly opted into | `src/utils/auth.ts` |

---

## Residual Risks & Operational Caveats

1. **Advisory Governance**: Without a downstream MCP proxy or host runtime enforcing `allow`/`deny`/`trip` responses, a misbehaving agent can ignore AgentGuard verdicts.
2. **Signature-Based Prompt Injection Detection**: `validate_tool_response` uses deterministic pattern matching (including base64/percent-decoded views) — novel semantic prompt injections without matching signatures are not flagged.
3. **In-Memory Fallback Limiter Limits**: Even when `RATE_LIMIT_FAIL_MODE=fallback`, single-process in-memory counters do not synchronize across multiple replicas. Default `closed` avoids silent quota drift when storage is unavailable.
4. **Historical Git Snapshots (AG-007)**: Older commits prior to `.gitignore` hardening contain historical SQLite DB/scratch artifacts on `audit/phase1`; any previously deployed secrets must be treated as rotated unless git history rewrite (`git filter-repo`) is approved by the repository maintainer.
5. **External Verification Gates**: Container vulnerability scanning (Trivy), secret scanning (Gitleaks), CodeQL, live PostgreSQL CI suite, and 30-minute soak testing are configured in CI / `benchmarks/` and tracked in [`docs/maintainers/RELEASE_GATES.md`](maintainers/RELEASE_GATES.md).
