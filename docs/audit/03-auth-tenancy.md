# Audit 03: MCP Transport, Auth & Multi-Tenant Isolation (`docs/audit/03-auth-tenancy.md`)

- **Branch**: `audit/phase1`
- **Scope**: `src/index.ts`, `src/utils/auth.ts`, `src/utils/apiKeyStore.ts`, `src/utils/rateLimiter.ts`, `src/middleware/requestLogger.ts`, `public/admin.html`, and all `12` MCP tools / `/admin` routes.
- **Added Audit Tests**: `tests/auditAuthTenancy.test.ts` (`npm run build && npm test`: **`92/92`** tests passing across `35` suites).

---

## 1. Control Verification Summary

| Control / Property | Verified Implementation | Result / Test Coverage |
| :--- | :--- | :--- |
| **Default Bind Address** | `src/index.ts:1187` binds `127.0.0.1` when `AGENTGUARD_DEV_MODE=true`, else `0.0.0.0` | **Enforced** (`tests/auth.test.ts`, `src/index.ts:1187`) |
| **Origin / Host Validation** | Strict localhost `Host`/`Origin` & `Origin: null` rejection in dev mode without keys; prod `CORS_ORIGIN` defaults `false` (`src/index.ts:399-442`) | **Enforced in dev/prod**; `SSEServerTransport` `enableDnsRebindingProtection` off when keys set (`F-AT-05`) |
| **SSE Session ID / Fixation / Cleanup** | UUIDv4 generated via `crypto.randomUUID()` (`sse.js:21`), caller credential + `tenant_id` equality (`src/index.ts:665-679`), `res.on("close")` + `60s` reaper (`SSE_SESSION_IDLE_MS=30m`) | **Verified** (`tests/auditAuthTenancy.test.ts`) |
| **Size, JSON Depth, Malformed / Batch RPC** | `express.json({ limit: "2mb" })` -> `413`; malformed JSON -> `400`; `/messages` non-JSON `Content-Type` -> `400`; batch scopes/quotas enforced | **Verified** except JSON depth uncapped (`F-AT-03`) |
| **API Key Entropy / Hash / Compare** | `crypto.randomBytes(24)` (`192` bits, `ag_live_` + `48` hex); bare SHA-256 stored (`key_hash`); `crypto.timingSafeEqual` after length check | **Verified** (`tests/auditAuthTenancy.test.ts`, `auth.ts:70-74`) |
| **Revocation Latency** | `revokeApiKeyAsync` evicts `keyCache` on local instance immediately (`apiKeyStore.ts:344`); multi-node `CACHE_TTL_MS = 30000` (`apiKeyStore.ts:45`) | **Immediate local**, `<=30s` multi-node cache window (`F-AT-04`) |
| **Rate Limit Keying (IP vs Tenant)** | Global (`500/15m`) & `/admin` (`120/m`) keyed by `req.ip`; MCP tool RPM/quota keyed by `tenant_id` | **Verified** (`src/index.ts:452, 715`, `rateLimiter.ts`) |
| **Two-Tenant IDOR (All 12 Tools + `/admin`)** | Tenant A vs Tenant B tested across all 12 tools & 17 `/admin` method+route checks (`401` on all non-admin keys); concurrent `Promise.all` ALS isolated | **Verified Passing** (`tests/auditAuthTenancy.test.ts`) |
| **Cookies & CSRF** | Zero HTTP cookies issued (`Set-Cookie: null`); Admin UI uses `sessionStorage` + explicit `Authorization: Bearer` header (`public/admin.html:564-582`) | **Cookie-free** (`tests/auditAuthTenancy.test.ts`) |
| **Missing ALS Context Fail-Closed** | `getTenantContext()` (`auth.ts:177-194`) and HTTP fallback (`src/index.ts:534`) default to `'default-tenant'` | **Fails Open to `'default-tenant'`** (**High**, `F-AT-01`) |
| **Monthly Quota Race Condition** | `checkTenantRateLimitAsync` reads cached `COUNT(*)` (`5s` TTL) before async tool I/O, logging `call_logs` in `finally` | **Quota Bypass Reproduced** (`F-AT-02`) |
| **Admin Brute-Force Protection** | `adminRateLimiter` permits `120 req/min` per IP (`7,200/hr`) with no exponential backoff or lockout (`src/index.ts:715-723`) | **Reproduced** (`F-AT-04`) |

- **UNVERIFIED**: Live multi-node horizontal cache behavior under external PostgreSQL (`POSTGRES_URL`) and `SSE_SESSION_IDLE_MS` elapsed reaper firing across wall-clock `30m` wait (only `res.on("close")` immediate teardown was executed in tests).

---

## 2. Detailed Findings

### F-AT-01: Missing `AsyncLocalStorage` Tenant Context Fails Open to `"default-tenant"`
- **Severity**: High
- **CWE**: CWE-636 (Not Failing Securely / Fail Open), CWE-287 (Improper Authentication)
- **Locations**:
  - `src/utils/auth.ts:177-194` (`getTenantContext`)
  - `src/index.ts:534-540` (`POST /mcp` fallback when `req.tenantIdentity` absent)
  - `src/middleware/requestLogger.ts:56` (`tenantCtx?.tenant_id || "default-tenant"`)
- **Details**: If `getTenantContext()` is invoked outside an active `tenantContextStorage.run(...)` scope (for example after ALS propagation loss or a miswired HTTP handler in HTTP mode), it silently returns `{ tenant_id: "default-tenant", project_id: "default-project" }` instead of throwing/failing closed. Stdio defaults (`AGENTGUARD_STDIO_TENANT_ID` / `"default-tenant"`) apply unconditionally even when HTTP server mode is active.
- **Reproduction Command & Output**:
  ```text
  # Invoked getTenantContext() outside tenantContextStorage.run():
  REPRO_MISSING_ALS_CONTEXT: {"tenant_id":"default-tenant","project_id":"default-project"}
  ```
- **Proposed Fix**: Gate `"default-tenant"` fallback strictly on explicit stdio mode (`MCP_TRANSPORT === "stdio"` / `--stdio`), and make `getTenantContext()` throw an explicit `MissingTenantContextError` in HTTP mode when `tenantContextStorage.getStore()` is `undefined`. Remove the hardcoded `"default-tenant"` fallback in `POST /mcp` (`src/index.ts:534`).

---

### F-AT-02: TOCTOU Monthly Quota Overrun Race Condition Under Concurrent Async Requests
- **Severity**: Medium
- **CWE**: CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization / Race Condition), CWE-770
- **Locations**:
  - `src/utils/rateLimiter.ts:68-84, 174-185` (`getMonthlyCallCountAsync`, `checkTenantRateLimitAsync`)
  - `src/index.ts:199-215` (`logCallAsync` called only in `finally` after tool execution)
- **Details**: `checkTenantRateLimitAsync` reads `call_logs` counts (cached for `5,000 ms` via `MONTHLY_CACHE_TTL_MS = 5000`), but usage rows are only inserted and `monthlyCountCache` incremented after tool execution finishes (`finally`). Concurrent in-flight async calls (e.g., `health_check` awaiting network/DNS I/O) all observe `monthlyUsed = 999 < 1000` and succeed simultaneously.
- **Reproduction Command & Output**:
  ```text
  # Tenant pre-seeded with 999 calls on "free" plan (monthly_quota = 1000); 5 concurrent health_check calls:
  POST /mcp 200 - - 22.266 ms
  POST /mcp 200 - - 4.432 ms
  POST /mcp 200 - - 3.984 ms
  POST /mcp 200 - - 3.655 ms
  POST /mcp 200 - - 3.808 ms
  REPRO_ASYNC_IO_QUOTA_RACE: [ 200, 200, 200, 200, 200 ] FINAL_USED_VS_1000_QUOTA: 1004
  ```
- **Proposed Fix**: Maintain an atomic monthly reservation/increment counter in `rate_limit_buckets` (or monthly bucket row inside `db.transaction` / Postgres `INSERT ... ON CONFLICT DO UPDATE WHERE count + $units <= $quota`) checked at ingress prior to handler execution.

---

### F-AT-03: No JSON Nesting Depth Limit on HTTP Ingress (`/mcp`, `/messages`, `/admin`)
- **Severity**: Medium
- **CWE**: CWE-400 (Uncontrolled Resource Consumption)
- **Locations**: `src/index.ts:446` (`app.use(express.json({ limit: "2mb" }))`)
- **Details**: Payload byte size is capped at `2 MB`, but JSON nesting depth is uncapped. Deeply nested JSON structures parse in V8/express before tool-level depth guards run.
- **Reproduction Command & Output**:
  ```text
  # Sent {"a":{"a":...}} nested 1500 levels deep to POST /mcp:
  POST /mcp 200 - - 22.760 ms
  REPRO_JSON_DEPTH_1500: 200
  ```
- **Proposed Fix**: Validate parsed JSON depth with a fast streaming/recursive pre-check (e.g., max depth `64`) inside Express middleware returning `400` (`JSON_DEPTH_EXCEEDED`).

---

### F-AT-04: Weak Admin Brute-Force Protection (120 req/min/IP, No Failure Lockout) & Multi-Node 30s Key Cache
- **Severity**: Medium
- **CWE**: CWE-307 (Improper Restriction of Excessive Authentication Attempts), CWE-613 (Insufficient Session/Credential Expiration)
- **Locations**:
  - `src/index.ts:715-723` (`adminRateLimiter`: `max: 120` per `60_000ms` by IP)
  - `src/index.ts:752-772` (`requireAdminAuth` logs `401` audit row without backoff/delay)
  - `src/utils/apiKeyStore.ts:44-45` (`CACHE_TTL_MS = 30000`)
- **Details**:
  1. `adminRateLimiter` allows `120` requests per minute (`7,200/hr`) per source IP across `/admin/*` with no failed-auth backoff or lockout, and every rejected `401` writes an `ADMIN_AUTH_FAILED` row to `admin_audit_logs`.
  2. Multi-node deployments using PostgreSQL cache verified API keys in local `keyCache` for `30s`; revoking a key on Node A leaves Node B accepting the revoked key for up to `30s` (`CACHE_TTL_MS`).
- **Reproduction Command & Output**:
  ```text
  # 15 consecutive invalid Bearer guesses against /admin/tenants:
  REPRO_ADMIN_BRUTE_STATUSES: 401,401,401,401,401,401,401,401,401,401,401,401,401,401,401
  ```
- **Proposed Fix**: Lower failed-auth tolerance via a strict `skipSuccessfulRequests` failed-admin limiter (e.g., `10` failed attempts per `15m` per IP) and shorten or disable `keyCache` TTL (`API_KEY_CACHE_TTL_MS`, e.g., `<= 5s` or `0` in multi-node HA).

---

### F-AT-05: Transport Origin / CORS Permissiveness in Non-Production Keyed Mode & Unauthenticated `GET /mcp`
- **Severity**: Low
- **CWE**: CWE-942 (Overly Permissive Cross-domain Whitelist)
- **Locations**: `src/index.ts:433-442` (CORS defaults `*` when `NODE_ENV !== "production"` and keys set), `src/index.ts:497-531` (`GET /mcp`), `src/index.ts:555, 620` (`enableDnsRebindingProtection` not set on SDK transports)
- **Details**: In `NODE_ENV=production`, unset `CORS_ORIGIN` safely defaults to `false`; in non-production environments when keys are configured without `CORS_ORIGIN`, Express CORS falls back to `*` (allowing cross-origin preflights to keyed localhost instances), and `GET /mcp` returns server/tool metadata without auth. `SSEServerTransport` is instantiated without SDK `enableDnsRebindingProtection` (`allowedHosts` / `allowedOrigins`).
- **Proposed Fix**: Default `CORS_ORIGIN` to `false` (or strict localhost origins) across all environments unless explicitly set, and require auth on `GET /mcp` when `AGENTGUARD_API_KEY` or DB keys are active.
