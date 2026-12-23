# AgentGuard MCP Architecture

This document summarizes the internal runtime architecture of `agentguard-mcp-server` (`v4.0.0`).

---

## 1. High-Level Request Flow

```text
Caller (MCP Client / Proxy / Browser / Admin CLI)
   │
   ├─► Public Health Probes (/livez, /readyz, /health) ──► Minimal { status } response
   │
   ├─► Admin Console (/admin, /admin/*)
   │      ├─► adminFailedAuthLimiter (failed auth brute-force throttle)
   │      ├─► adminRateLimiter (ADMIN_RATE_LIMIT_PER_MIN, default 120/min)
   │      ├─► requireAdminAuth (AGENTGUARD_ADMIN_KEY strictly; loopback dev bypass if no keys)
   │      └─► ControlPlane actions + tamper-evident SHA-256 admin_audit_logs
   │
   └─► MCP Transports (--stdio, POST /mcp, GET /sse + POST /messages)
          ├─► Depth & size bounds (Express 2MB limit, JSON nesting depth <= 64, pre-quota batch cap <= 100)
          ├─► Auth (SHA-256 hashed DB keys or AGENTGUARD_API_KEY; fails closed outside --stdio & dev mode)
          ├─► AsyncLocalStorage (tenant_id, project_id, env, scopes, credentialId)
          ├─► Project cardinality guard (MAX_PROJECTS_PER_TENANT = 50)
          ├─► Atomic Quota & Rate Limiter
          │      ├─► tools/call -> per-minute RPM + atomic monthly SQL UPSERT (tenant_monthly_quotas)
          │      └─► protocol ops -> separate PROTOCOL_RPM_LIMIT (600/min, zero monthly quota burn)
          ├─► Pooled Stateless McpServer Execution (MCP_SERVER_POOL_MAX = 64) + Tool Scope Check
          └─► Non-blocking Call Logger (CALL_LOG_MODE=sampled + hourly histogram call_log_hourly_rollup)
```

---

## 2. Core Modules

- **`src/index.ts`**: HTTP server (`express`), helmet CSP, CORS, rate limiters, SSE session registry + idle reaper (`SSE_SESSION_IDLE_MS`), pooled `McpServer` governance wrapper, graceful `SIGTERM` drain (`SHUTDOWN_GRACE_MS`).
- **`src/utils/auth.ts` & `src/utils/apiKeyStore.ts`**: Key verification, 10,000-entry LRU key cache with 60s expiry sweep, `AsyncLocalStorage` tenant context propagation (`MissingTenantContextError`), and structured Bearer validation.
- **`src/utils/ssrfGuard.ts` & `src/utils/webhookDispatcher.ts`**: DNS pre-resolution, CIDR blocklists (IPv4 private/loopback/CGNAT/IMDS/`192.0.0.0/24`, IPv6 `::1`/ULA/NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`/6to4 `2002::/16`/Teredo), socket IP pinning, redirect validation, AES-256-GCM secret storage (`webhookCrypto.ts`), and `v2` `${t}.${body}` HMAC webhook signing.
- **`src/tools/`**: 12 registered tools (`healthCheck`, `validateToolResponse`, `logCheckpoint`, `getSessionHistory`, `analyzeCausality`, `circuitBreaker` x3, `adaptiveBaseline` x3, `detectAnomaly`).
- **`src/repositories/` & `src/db/`**:
  - `SqliteRepository` (`better-sqlite3`, WAL mode, incremental auto-vacuum, single-node).
  - `PostgresRepository` (`pg.Pool`, `pg_advisory_xact_lock` for migrations & audit log chain ordering, `pg_try_advisory_lock` for singleton maintenance across replicas).
  - Versioned transactional migrations keyed by `schema_migrations` (`src/db/migrations.ts`).

---

## 3. Data Growth & Concurrency Guarantees

- **Quota exactness**: Concurrent requests across processes execute atomic SQL `INSERT ... ON CONFLICT DO UPDATE WHERE count + excluded <= limit`, guaranteeing zero quota overshoot.
- **Lineage & Loops**: `analyze_causality` queries recursive CTEs scoped by `(tenant_id, project_id, session_id)` with cycle prevention, depth limit 100, node cap 2,000, and `lineage_truncated` reporting. `log_checkpoint` hashes normalized tool inputs (excluding `step_index`, timestamps, and request IDs) to catch repeating loops.
- **Analytics at scale**: Call telemetry writes directly into `call_log_hourly_rollup` (including latency histogram buckets `h_0`..`h_22`) while raw `call_logs` retention/sampling (`CALL_LOG_MODE=sampled`, `CALL_LOG_TTL_DAYS=14`) keeps disk growth flat under steady traffic.
