# Configuration Reference

All environment variables read by AgentGuard MCP Server are documented below alongside their validated defaults and bounds from `src/`.

Invalid startup values for `STORAGE_BACKEND`, `PORT`, `HOST`, `RATE_LIMIT_FAIL_MODE`, `DATABASE_URL` / `POSTGRES_URL`, or bounded integer configs throw `Invalid startup configuration` before listening or opening database connections.

---

## Authentication, Dev Mode & CORS

| Variable | Default | Valid Values / Range | Description |
| --- | --- | --- | --- |
| `AGENTGUARD_ADMIN_KEY` | *(unset)* | Non-empty secret (`>= 32` chars in prod, distinct from `AGENTGUARD_API_KEY`) | Master secret for `/admin/*`, `/admin/health`, and `X-Admin-Key` / `Authorization: Bearer`. Production startup refuses keys shorter than 32 chars, common defaults/placeholders, or keys matching `AGENTGUARD_API_KEY`. |
| `AGENTGUARD_AUDIT_KEY` | *(required in `NODE_ENV=production`)* | Non-empty secret string | HMAC-SHA256 key used to sign and verify audit retention-pruning checkpoints (`audit_chain_checkpoints`). Non-production logs a startup warning if unset; production refuses startup unless `AGENTGUARD_ALLOW_INSECURE=true`. |
| `AGENTGUARD_ALLOW_INSECURE` | `"false"` | `"true"` \| `"false"` | Explicit production opt-out allowing `NODE_ENV=production` startup without `AGENTGUARD_WEBHOOK_KEK` or `AGENTGUARD_AUDIT_KEY` (logs warnings naming each unprotected item). |
| `AGENTGUARD_AUDIT_PREVIOUS_KEY` | *(unset)* | Non-empty secret string | Optional previous audit key accepted during verification and `npm run audit:rotate` checkpoint re-signing across rolling key rotation. |
| `AGENTGUARD_AUDIT_CHECKPOINT_KEY` | *(legacy non-prod alias)* | Non-empty secret string | Non-production fallback alias for `AGENTGUARD_AUDIT_KEY`. |
| `AGENTGUARD_API_KEY` | *(unset)* | Non-empty string | Single-instance master MCP key for `/mcp`, `/sse`, `/messages`. Refused if equal to `AGENTGUARD_ADMIN_KEY`. |
| `AGENTGUARD_DEV_MODE` | `"false"` | `"true"` \| `"false"` | Enables unauthenticated local dev access **only** when keys are unset and bound strictly to loopback (`127.0.0.1` / `localhost` / `::1`) with local `Host`/`Origin` validation. |
| `AGENTGUARD_ALLOW_MASTER_TENANT_OVERRIDE` | `"false"` | `"true"` \| `"false"` | Controls whether callers using `AGENTGUARD_API_KEY` may scope requests via `tenant_id:project_id:env:key` prefixes. Defaults to `"false"` (pinned to `default-tenant`); set `"true"` only if intentionally delegating multi-tenant scoping to a trusted gateway. |
| `AGENTGUARD_WEBHOOK_KEK` | *(unset)* | Non-empty secret string | AES-256-GCM Key Encryption Key for encrypting `webhooks.secret` at rest. |
| `AGENTGUARD_WEBHOOK_PREVIOUS_KEK` | *(unset)* | Non-empty secret string | Optional previous KEK consulted as read fallback during rolling webhook key rotation (`KEK_1 -> KEK_2`). |
| `AGENTGUARD_WEBHOOK_SECRET_KEY` | *(unset)* | Non-empty secret string | Legacy fallback alias for `AGENTGUARD_WEBHOOK_KEK` if `AGENTGUARD_WEBHOOK_KEK` is unset. |
| `WEBHOOK_SIGNATURE_V1` | `"true"` | `"true"` \| `"false"` | Emits both `v2` (`${t}.${body}`) and legacy `v1` (`body`) tags in `X-AgentGuard-Signature` by default; set `"false"` to disable `v1`. |
| `WEBHOOK_REQUIRE_V2` | `"false"` | `"true"` \| `"false"` | Set to `"true"` to require v2 signatures on incoming webhooks. Node and Python ignore case and surrounding whitespace. All other values allow v1 fallback. An explicit `requireV2` (Node) or `require_v2` (Python) boolean overrides this default. |
| `CORS_ORIGIN` | `false` *(disabled)* | Comma-separated origins or `"false"` | Configures Express CORS `origin`. Disabled (`false`) by default in all environments, including dev mode. |
| `TRUST_PROXY` | `false` *(HTTPS/HTTP default)* | `"true"`, `"false"`, or integer `[0, 10]` | Express `trust proxy` hops setting (`parseEnvInt` range `0..10` when numeric; defaults to `false`). When deployed behind a reverse proxy or load balancer, set `TRUST_PROXY` accurately (e.g., `1`) so IP rate limiting (`RATE_LIMIT_MAX` / `/admin` limiters) evaluates the real client IP instead of bucketing all users under the proxy IP; never enable `TRUST_PROXY=true` directly exposed to untrusted clients without a proxy stripping forged `X-Forwarded-For` headers. |
| `API_KEY_CACHE_TTL_MS` | `5000` | Integer `[0, 60000]` | In-memory API key lookup cache TTL (ms). Set `0` to disable caching for immediate revocation visibility. |
| `API_KEY_CACHE_MAX` | `10000` | Integer `[1, 1000000]` | Maximum entries kept in the bounded in-memory API key LRU cache before evicting oldest keys. |
| `ADMIN_RATE_LIMIT_PER_MIN` | `120` | Integer `[1, 100000]` | Maximum HTTP requests per minute per IP against `/admin/*` endpoints before returning `429`. |
| `ADMIN_AUTH_FAIL_MAX` | `10` | Integer `[1, 1000]` | Maximum failed `/admin/*` authentication attempts per IP per 60s window before `429`. |

---

## Transport, Server & Pooling

| Variable | Default | Valid Values / Range | Description |
| --- | --- | --- | --- |
| `MCP_TRANSPORT` | *(HTTP mode)* | `"stdio"` \| *(unset for HTTP)* | Switches entrypoint to `--stdio` mode (`stdin`/`stdout` transport). |
| `HOST` | `"0.0.0.0"` (`"127.0.0.1"` if `AGENTGUARD_DEV_MODE=true`) | Non-empty bind host | HTTP bind address. Must be loopback when `AGENTGUARD_DEV_MODE=true` without keys. |
| `PORT` | `3000` | Integer `[1, 65535]` | HTTP listen port. |
| `NODE_ENV` | `"development"` | Standard Node env string | Affects stdio `tenantCtx.env`, production key checks (`AGENTGUARD_WEBHOOK_KEK`), and operational logging. |
| `MCP_SERVER_POOL_MAX` | `64` | Integer `[1, 512]` | Maximum reusable stateless `McpServer` instances kept in memory pool (`acquireMcpServer` / `releaseMcpServer`). |
| `MAX_SSE_SESSIONS` | `1000` | Integer `[1, 100000]` | Maximum concurrent legacy `/sse` sessions globally. |
| `MAX_SSE_SESSIONS_PER_TENANT` | `20` | Integer `[1, 10000]` | Maximum concurrent legacy `/sse` sessions per `tenant_id` (returns HTTP `503` beyond limit). |
| `SSE_SESSION_IDLE_MS` | `1800000` *(30 min)* | Integer `[10000, 86400000]` | Idle timeout before stale `/sse` sessions are closed and pruned. |
| `HTTP_REQUEST_TIMEOUT_MS` | `30000` | Integer `[1000, 600000]` | Node `server.requestTimeout` in ms. |
| `HTTP_KEEP_ALIVE_TIMEOUT_MS` | `5000` | Integer `[1000, 120000]` | Node `server.keepAliveTimeout` in ms. |
| `HTTP_HEADERS_TIMEOUT_MS` | `15000` | Integer `[1000, 120000]` *(>= keepAlive + 1000)* | Node `server.headersTimeout` in ms. |
| `SHUTDOWN_GRACE_MS` | `5000` | Integer `[0, 30000]` | Grace period before draining connections after `SIGTERM`/`SIGINT` (`/readyz` immediately flips to `503`). Set Docker `stop_grace_period` or Kubernetes `terminationGracePeriodSeconds` higher than `SHUTDOWN_GRACE_MS` + `HTTP_REQUEST_TIMEOUT_MS`. |
| `UNHANDLED_REJECTION_POLICY` | `"exit"` | `"exit"` \| `"log"` | Controls `unhandledRejection` handling: `"exit"` logs the rejection, initiates graceful shutdown, and exits with code `1`; `"log"` logs without shutting down. |

### Stdio-Only Identity Overrides

Only applied when `MCP_TRANSPORT=stdio` or `--stdio` CLI flag is passed (never in HTTP mode):

| Variable | Default | Description |
| --- | --- | --- |
| `AGENTGUARD_STDIO_TENANT_ID` | `"default-tenant"` | Tenant ID bound to local stdio sessions. |
| `AGENTGUARD_STDIO_PROJECT_ID` | `"default-project"` | Project ID bound to local stdio sessions. |
| `AGENTGUARD_STDIO_SCOPES` | *(unrestricted)* | Comma-separated tool scope allowlist for stdio mode. |

---

## Storage: SQLite & PostgreSQL

| Variable | Default | Valid Values / Range | Description |
| --- | --- | --- | --- |
| `STORAGE_BACKEND` | `"sqlite"` | `"sqlite"` \| `"postgres"` | Storage backend selector (`postgres` requires `DATABASE_URL` or `POSTGRES_URL`). |
| `AGENTGUARD_DB_PATH` | `./agentguard.db` | File path | SQLite database path (takes precedence over `DB_PATH`). |
| `DB_PATH` | `./agentguard.db` | File path | Legacy alias for `AGENTGUARD_DB_PATH`. |
| `WAL_CHECKPOINT_INTERVAL_MS` | `60000` | Integer `>= 10` | Interval in ms for background `PRAGMA wal_checkpoint(PASSIVE)` (SQLite). |
| `DATABASE_URL` | *(unset)* | `postgres://...` or `postgresql://...` | PostgreSQL connection string (takes precedence over `POSTGRES_URL`). |
| `POSTGRES_URL` | *(unset)* | `postgres://...` or `postgresql://...` | Alternative PostgreSQL connection string env var. |
| `DATABASE_SSL` | *(unset)* | `"true"` \| `"false"` | Enables TLS for PostgreSQL pool when `"true"`. |
| `PGSSLMODE` | *(unset)* | `"require"` \| `"verify-ca"` \| `"verify-full"` \| ... | Standard Postgres SSL mode (`require`/`verify-*` enables TLS). |
| `DATABASE_SSL_REJECT_UNAUTHORIZED` | `"true"` | `"true"` \| `"false"` | Controls certificate verification (`rejectUnauthorized: false` only when explicitly `"false"`). |
| `PG_POOL_MAX` | `20` | Integer `[1, 200]` | Maximum PostgreSQL `pg.Pool` connections. |
| `PG_STATEMENT_TIMEOUT_MS` | `15000` | Integer `[500, 300000]` | Per-statement server timeout in ms for PostgreSQL queries. |
| `PG_QUERY_TIMEOUT_MS` | `15000` | Integer `[500, 300000]` | Client-side `pg` query timeout in ms. |
| `PG_L1_CACHE_TTL_MS` | `2000` | Integer `[0, 300000]` | Short-lived L1 read cache TTL in `PostgresRepository`. |

---

## Rate Limiting, Retention & Security Guards

| Variable | Default | Valid Values / Range | Description |
| --- | --- | --- | --- |
| `RATE_LIMIT_MAX` | `5000` | Integer `>= 1` | Global Express HTTP IP rate limit max requests per 15-minute window for unauthenticated routes and `/admin/*` (runs before `express.json`). `/livez`, `/readyz`, `/health`, and authenticated `POST /mcp` / `POST /messages` calls are exempt because tenant RPM (`TENANT_RPM_LIMIT`) and monthly quota already apply. Note: configure `TRUST_PROXY` behind a reverse proxy so `req.ip` reflects client IPs rather than the proxy IP. |
| `TENANT_RPM_LIMIT` | `600` | Integer `>= 1` | Default per-tenant `tools/call` requests-per-minute ceiling when no tenant override is stored (`RATE_LIMIT_RPM` fallback alias). Evaluated before monthly quota reservation so `429` RPM rejections do not consume monthly quota. |
| `RATE_LIMIT_RPM` | `600` | Integer `>= 1` | Legacy fallback alias for `TENANT_RPM_LIMIT` when `TENANT_RPM_LIMIT` is unset. |
| `MAX_JSONRPC_BATCH_SIZE` | `100` | Integer `[1, 10000]` | Maximum JSON-RPC items permitted in a single batch HTTP request (`/mcp`, `/messages`). Checked before protocol/tool RPM and monthly quota metering so oversized batches (`400 BATCH_TOO_LARGE`) consume zero quota. |
| `MAX_PROJECTS_PER_TENANT` | `50` | Integer `[1, 10000]` | Maximum distinct `project_id`s permitted per tenant before returning `403 PROJECT_CAP_REACHED` (blocks unbounded project-cardinality growth). |
| `PROTOCOL_RPM_LIMIT` | `600` | Integer `>= 1` | Separate per-tenant per-minute ceiling for MCP protocol methods (`initialize`, `tools/list`, `resources/*`, `prompts/*`, etc.). Protocol methods never consume monthly tool quota; scoped keys require explicit `"resources"` and `"prompts"` scopes for `resources/read` and `prompts/get`. |
| `RATE_LIMIT_FAIL_MODE` | `"closed"` | `"closed"` \| `"fallback"` | Behavior when storage quota checks fail: `"closed"` rejects with fail-closed error; `"fallback"` uses in-process memory counters. |
| `QUOTA_RETENTION_MONTHS` | `13` | Integer `>= 1` | Months of `tenant_monthly_quotas` history retained during maintenance (rows older than `13` months are pruned). **Quota accounting:** admitted `tools/call` executions consume `1` unit per `tools/call` item (including JSON-RPC batches and calls whose tool execution returns an error); rejected `401` (invalid/suspended tenant), `403` scope errors, `429` RPM limits, and `429` quota-exceeded calls consume `0` units. |
| `ALLOWED_HTTP_PORTS` | `"80,443"` | Comma-separated ports `[1, 65535]` | Allowed destination ports in `ssrfGuard.ts` for `health_check` and webhooks. |
| `SSRF_ALLOWED_PORTS` | *(unset)* | Comma-separated ports `[1, 65535]` | Fallback alias if `ALLOWED_HTTP_PORTS` is unset. |
| `WEBHOOK_MAX_CONCURRENCY_PER_TENANT` | `5` | Integer `[1, 100]` | Maximum concurrent outbound webhook deliveries per tenant. |
| `WEBHOOK_QUEUE_MAX_SIZE` | `1000` | Integer `[1, 100000]` | Bounded in-memory webhook dispatch queue capacity; overflow events are dropped and counted. |
| `REGEX_WORKER_TIMEOUT_MS` | `25` | Integer `[5, 2000]` | Hard execution timeout in ms for custom user regexes in `validate_tool_response`. |
| `MAX_CHECKPOINTS_PER_SESSION` | `500` | Integer `>= 1` | Rolling per-session cap in `session_checkpoints`; oldest checkpoints in that session are evicted cleanly on insert (causing `analyze_causality` to set `lineage_truncated: true` without erroring). |
| `MAX_CHECKPOINTS_PER_TENANT` | `3000` | Integer `>= 1` | Rolling per-tenant row cap across all sessions in `session_checkpoints`; drops the oldest whole sessions first before falling back to intra-session trim if a single active session exceeds the tenant cap. |
| `SESSION_TTL_DAYS` | `7` | Integer `>= 1` | Retention window in days for `session_checkpoints`, `metric_observations`, and `webhook_deliveries` maintenance pruning. |
| `CALL_LOG_MODE` | `"sampled"` | `"full"` \| `"sampled"` \| `"failures"` | Call logging detail policy: `"sampled"` stores all failures and 1% of successes in `call_logs` while incrementing `call_log_hourly_rollup` for every call; `"failures"` stores only failures in `call_logs`; `"full"` stores every call in both. |
| `MAX_CALL_LOGS_PER_TENANT` | `5000` | Integer `>= 1` | Rolling per-tenant row cap for detailed rows retained in `call_logs`; oldest rows for the tenant are trimmed when raw logs are persisted. |
| `CALL_LOG_TTL_DAYS` | `14` | Integer `>= 1` | Retention window in days for `call_logs` batched pruning (`5000` rows/batch; monthly quota counters persist independently in `tenant_monthly_quotas`). |
| `CALL_LOG_ROLLUP_TTL_DAYS` | `400` | Integer `>= 1` | Retention window in days for hourly analytics summaries in `call_log_hourly_rollup`. |
| `AUDIT_LOG_TTL_DAYS` | `180` | Integer `>= 1` | Retention window in days for `admin_audit_logs` maintenance pruning. |

---

## Anomaly Detection, Baselines & Circuit Breakers

| Variable | Default | Valid Values / Range | Description |
| --- | --- | --- | --- |
| `EMA_WINDOW_SIZE` | `20` | Integer `[2, 1000]` | Exponential Moving Average window (`alpha = 2 / (N + 1)`). |
| `BASELINE_MIN_ACTIVE_SAMPLES` | `50` | Integer `[5, 10000]` | Minimum observations before baseline exits warmup / active calibration. |
| `BASELINE_STALE_DAYS` | `14` | Integer `[1, 3650]` | Days without observations before a baseline is marked stale. |
| `MAX_OBSERVATIONS_PER_METRIC` | `1000` | Integer `>= 1` | Maximum `metric_observations` retained per `(tenant_id, project_id, metric_name)` sliding window. |
| `MAX_OBSERVATIONS_PER_TENANT` | `5000` | Integer `>= 1` | Rolling per-tenant row cap across all metrics in `metric_observations`; oldest rows for the tenant are trimmed on insert. |
| `MAX_BASELINES_PER_TENANT` | `1000` | Integer `>= 1` | Hard per-tenant cap on distinct `metric_baselines` names; new metric names beyond the cap fail with `BaselineLimitError`. |
| `MAX_CIRCUITS_PER_TENANT` | `1000` | Integer `>= 1` | Hard per-tenant cap on distinct `circuit_breakers` names; new circuit names beyond the cap fail with `CircuitLimitError`. |
| `CIRCUIT_FAILURE_THRESHOLD` | `5` | Integer `[1, 1000]` | Default consecutive failures required to trip a circuit breaker to `OPEN`. |
| `CIRCUIT_COOLDOWN_SECONDS` | `60` | Integer `[1, 86400]` | Cooldown duration in `OPEN` state before transitioning to `HALF_OPEN`. |
| `CIRCUIT_SUCCESS_THRESHOLD` | `1` | Integer `[1, 100]` | Successful probe calls in `HALF_OPEN` required to close the circuit. |
| `CIRCUIT_HALF_OPEN_TIMEOUT_SECONDS` | `120` | Integer `[5, 86400]` | Maximum lease duration for an in-flight `HALF_OPEN` single probe before expiry. |
