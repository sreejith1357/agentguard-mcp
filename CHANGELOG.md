# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [4.0.1] - YYYY-MM-DD

### Added
- **Admin Console CSV / JSON Export** (`#43`, thanks `@A2-37`): Added CSP-safe CSV and JSON download buttons on the Usage Analytics (all cached rows) and Security Audit Trail (live `input`-filtered rows) tabs, with RFC 4180 quoting and spreadsheet formula-injection neutralization (`=`, `+`, `-`, `@`, tab/CR/LF).
- **`WEBHOOK_REQUIRE_V2` Receiver Default** (`#42`, thanks `@SuNeK9`): Honored `WEBHOOK_REQUIRE_V2=true` when `requireV2` / `require_v2` is omitted in both the Node (`verifyWebhookSignature`) and Python (`verify_webhook_signature`) verifiers, with bidirectional env docs parity.
- **Audit Export Hash Verification (`--expected-hash`)** (`#35`, thanks `@rajatkolhapure`): Added `--expected-hash <sha256>` / `--expected-hash=<sha256>` to `audit:export-hash` for external witness tail-truncation verification.
- **Latency Histogram Bucket Ranges Helper** (`#34`, thanks `@GudavalliAchyuth`): Exported `getHistogramBucketRanges()` exposing human-readable labels and contiguous ms boundaries for `h_0`..`h_22`.
- **Machine-Readable Demo Output (`--json`)** (`#25`, thanks `@rajatkolhapure`): Added `--json` flag to `scripts/demo.mjs` while routing fallback build output off `stdout`.

### Security & Reliability
- **Strict `ALLOWED_HTTP_PORTS` Validation** (`#33`, thanks `@Saksham576`): Replaced `parseInt` prefix truncation (e.g. `80abc`) in `getAllowedOutboundPorts()` with strict `/^\d+$/` `[1, 65535]` validation and invalid-token warnings.
- **Multi-Layer URL Decoding & ReDoS Hardening** (`#36`, thanks `@rajatkolhapure`): Tightened `markdown_system_header` leading whitespace to `[ \t]*`, checked intermediate layers across up to 3 percent-decoding passes in `injectionDetector.ts`, and added URL-safe base64 (`-`/`_`) coverage.
- **Actionable SQLite Backup Permission Hints** (`#26`, thanks `@rajatkolhapure`): Wrapped `EACCES`/`EPERM` errors in `createOnlineSqliteBackup()` with destination directory, non-root ownership, and `--force` hints while preserving `err.code` and all overwrite/`0600` guards.
- **Loop Fingerprint & Dependency Updates** (`#37`, thanks `@Saksham576`): Verified nested key-order permutation stability in `canonicalJson` / `detectExecutionLoop`, updated `tar` (`8.2.3`) and `minimatch` (`11.0.31`) lockfile resolutions, and added the Glama listing badge to `README.md` (`#44`).

## [4.0.0] - YYYY-MM-DD

### Added
- **Atomic Monthly Quota Counter (`tenant_monthly_quotas`)**: Added dedicated `(tenant_id, month_key, count)` counter table with single-UPSERT atomic reservation at request ingress (`consumeMonthlyQuotaUnit`), removing per-request `COUNT(*) FROM call_logs` scans, plus migration `3.2.6_tenant_monthly_quotas` to backfill counts from historical `call_logs`.
- **Covering Per-Tenant & Observation Trim Indexes**: Added `idx_metric_obs_tenant_metric_id` (`3.2.7_metric_obs_trim_index`) and covering per-tenant trim indexes (`3.3.0_per_tenant_caps_indexes`: `idx_session_checkpoints_tenant_created`, `idx_metric_obs_tenant_id`, `idx_call_logs_tenant_id`) across SQLite and PostgreSQL to eliminate table scans and temporary B-tree sorting during cap enforcement.
- **Per-Session & Per-Tenant Storage Caps (`MAX_CHECKPOINTS_PER_SESSION`, `MAX_CHECKPOINTS_PER_TENANT`, `MAX_OBSERVATIONS_PER_TENANT`, `MAX_CALL_LOGS_PER_TENANT`)**: Added bounded rolling retention per session (`MAX_CHECKPOINTS_PER_SESSION=500`, evicting oldest checkpoints in the session cleanly and causing `analyze_causality` to set `lineage_truncated: true` without erroring) and per tenant (`MAX_CHECKPOINTS_PER_TENANT=3000`, dropping the oldest whole sessions first; `MAX_OBSERVATIONS_PER_TENANT=5000`; `MAX_OBSERVATIONS_PER_METRIC=1000` down from `5000`; `MAX_CALL_LOGS_PER_TENANT=5000`).
- **Tamper-Evident Audit Log & Signed Checkpoints**: Added SHA-256 `prev_hash` → `entry_hash` chaining on `admin_audit_logs` (`3.2.4_audit_log_hash_chain`), `audit_chain_checkpoints` (`3.2.5_audit_chain_checkpoints`) storing SHA-256 chain hashes signed with `HMAC-SHA256` via `AGENTGUARD_AUDIT_KEY`, `AGENTGUARD_AUDIT_PREVIOUS_KEY` verification compatibility, `npm run audit:verify`, `npm run audit:rotate`, and `npm run audit:export-hash`.
- **Call Logging Policy & Rollup-Based Analytics (`CALL_LOG_MODE=sampled`, `call_log_hourly_rollup`)**: Set `CALL_LOG_MODE=sampled` as the default (`full|sampled|failures`, storing all failures + 1% of successes in `call_logs` while recording every call into `call_log_hourly_rollup` via `3.2.8_call_log_hourly_rollup`), migrated Admin Console usage analytics (`getUsageStats`, `getAllTenantsStats`, `getMonthlyUsageSummary`) to query `call_log_hourly_rollup`, and added `CALL_LOG_ROLLUP_TTL_DAYS` retention (default `400` days).
- **Monthly Quota Retention (`QUOTA_RETENTION_MONTHS`)**: Added `idx_tenant_monthly_quotas_month` (`3.2.9_quota_month_index`) and maintenance pruning of `tenant_monthly_quotas` rows older than `13` months, plus RPM check precedence before monthly quota reservation.
- **Dual Webhook Signing (`v2` + Legacy `v1`) & At-Rest KEK Encryption**: Outbound webhooks send `X-AgentGuard-Signature-Version: v2` and `X-AgentGuard-Signature: t=<sec>,v2=<hmac>,v1=<legacy_hmac>` by default (`WEBHOOK_SIGNATURE_V1=true`), with `WEBHOOK_SIGNATURE_V1=false` to disable `v1`, timestamp replay window enforcement, and AES-256-GCM encryption (`enc:v1:...`) + key rotation for `webhooks.secret`.
- **Versioned Idempotent Migrations & Backups**: Added ordered, transactional `schema_migrations` runners for both SQLite and PostgreSQL, SQLite online WAL backup (`npm run backup`), periodic WAL checkpointing, one-time `auto_vacuum=INCREMENTAL` setup, and [`docs/RUNBOOK_BACKUP_RESTORE.md`](docs/RUNBOOK_BACKUP_RESTORE.md).
- **Kubernetes Probes & Diagnostics Split**: Added `GET /livez`, `GET /readyz` (`503` during graceful `SIGTERM` drain), and authenticated `GET /admin/health`.
- **Open-Source Governance & Tooling**: Switched to Apache-2.0 (`LICENSE`, `NOTICE`, SPDX source headers), added `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, GitHub issue/PR templates, `CODEOWNERS`, Dependabot, [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), [`docs/CONFIG_REFERENCE.md`](docs/CONFIG_REFERENCE.md), [`docs/UPGRADING.md`](docs/UPGRADING.md), `scripts/check-versions.mjs`, mixed-workload soak tooling (`benchmarks/soak_audit.mjs`), and GitHub Actions CI workflows (including CodeQL, Trivy, Gitleaks, CycloneDX SBOM, and `postgres:16` full-suite + multi-instance adversarial CI jobs verified in `.github/workflows/ci.yml`).

### Changed
- **Breaking — Fail-Closed Tenant & Auth Isolation**:
  - `getTenantContext()` throws `MissingTenantContextError` in HTTP mode when no `AsyncLocalStorage` context exists; implicit `"default-tenant"` fallback is permitted only in `--stdio` / `MCP_TRANSPORT=stdio`.
  - Unauthenticated `/admin`, `/mcp`, `/sse`, and `/messages` requests return `401 Unauthorized` unless `AGENTGUARD_DEV_MODE=true` on loopback listeners (`127.0.0.1`, `::1`, `localhost`) with local `Host` and `Origin` headers.
  - Server startup fails fast when `AGENTGUARD_ADMIN_KEY === AGENTGUARD_API_KEY`, when Zod env config validation fails (`STORAGE_BACKEND`, `PORT`, `HOST`, `RATE_LIMIT_FAIL_MODE`, `DATABASE_URL`), or when PostgreSQL connection fails. Tenant keys never authorize `/admin/*`; SSE `/messages` returns `403` unless the caller matches the exact API key identity that opened `/sse`; `AGENTGUARD_ALLOW_MASTER_TENANT_OVERRIDE` defaults to `"false"` (pinning `AGENTGUARD_API_KEY` to `default-tenant`).
- **Breaking — Rate Limit & Quota Fail-Closed Default**: `RATE_LIMIT_FAIL_MODE` defaults to `"closed"` (instead of fail-open) when storage rate/quota checks fail; opt into bounded fallback via `RATE_LIMIT_FAIL_MODE=fallback`.
  - **Scope Rules (including `"*"`)**: `tools/call` checks the target tool name, `resources/read` requires `"resources"`, and `prompts/get` requires `"prompts"` across `/mcp` (single & batch), `/sse` + `/messages`, and `--stdio`. The `"*"` wildcard scope IS included (`isToolAllowedByScopes`: omitted `scopes` = unrestricted, `["*"]` = all tools + `"resources"` + `"prompts"`, `[]` = no access).
  - **Protocol Rate Limit (`PROTOCOL_RPM_LIMIT`)**: Non-`tools/call` MCP protocol methods (`initialize`, `tools/list`, `resources/read`, `prompts/get`) enforce a separate per-tenant limit (default `600`/min via `PROTOCOL_RPM_LIMIT`) in `rate_limit_buckets` (`__proto:<tenant_id>`) without consuming monthly quota.
  - **Quota Semantics**: Monthly quota (`tenant_monthly_quotas`) is consumed strictly per admitted `tools/call` item (including each `tools/call` inside JSON-RPC batches). Rejected `401`, `403 FORBIDDEN_SCOPE`, and RPM-exceeded calls fail before quota consumption, while admitted `tools/call` executions consume quota regardless of tool outcome.
  - **Failure Classification**: `buildErrorResponse` sets `isError: true`; tool failure logging uses `res.isError === true` or explicit `TOOL_FAILURE_MARKER` metadata (never JSON/string substring matching). Advisory `"unhealthy"` `health_check` responses are not classified as tool failures.
- **Breaking — Required Production Encryption & Audit Keys (KEK Backup)**: `AGENTGUARD_WEBHOOK_KEK` (or `AGENTGUARD_WEBHOOK_SECRET_KEY`) is required in `NODE_ENV=production` to encrypt/decrypt/rotate webhook secrets, and `AGENTGUARD_AUDIT_KEY` is required in `NODE_ENV=production` for pruning checkpoint signing and verification (verification rejects forged or stripped HMAC signatures). Always back up both the database and `AGENTGUARD_WEBHOOK_KEK` (plus `AGENTGUARD_WEBHOOK_PREVIOUS_KEK` / `AGENTGUARD_AUDIT_KEY`) before migrating or rotating keys—lost KEKs leave encrypted webhook secrets unrecoverable.
- **Breaking — Schema Tenant Foreign Keys & Startup Seeding**: Added missing `tenant_id` `ON DELETE CASCADE` foreign keys across SQLite and PostgreSQL tenant tables, wrapped `deleteTenantCascade` in transactions, replaced `DROP TABLE` schema upgrades with copy-and-rename upgrades preserving rows, and seeded required tenant rows cleanly on clean-DB startup. Migrations are one-way; see [`docs/UPGRADING.md`](docs/UPGRADING.md) and back up before upgrading.
- **Breaking — Outbound SSRF Ports & Redirect Policy**: `health_check` and webhook delivery restrict outbound targets to ports `80` and `443` by default (`ALLOWED_HTTP_PORTS` / `SSRF_ALLOWED_PORTS` to customize), block `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `192.0.0.0/24`, canonicalize hex/octal/integer IPs, validate webhook DNS at creation, strip trailing dots, block `https` → `http` downgrade redirects, cap total deadline, and destroy streams exceeding `maxBodyBytes`.
- **Breaking — CORS Default Disabled & Public `/health` Redaction**: Unset `CORS_ORIGIN` defaults to `false` in all environments; public `GET /health` omits cross-tenant usage/circuit counts (moved to `/admin/health`).
- **Breaking — Node.js >= 22 Required**: Raised minimum `engines.node` to `>=22`, updated `Dockerfile` to digest-pinned `node:22-slim` with a Node healthcheck, and dropped Node 20 from CI.
- **Breaking — Call Log & Session Retention Defaults**: Lowered default `CALL_LOG_TTL_DAYS` from `90` to `14` days and `SESSION_TTL_DAYS` from `30` to `7` days (for `session_checkpoints`, `metric_observations`, and `webhook_deliveries`, using batched deletes of 5,000 rows over retention indexes + jittered `SQLITE_BUSY` retry).
- **Schema Migrations (`3.2.5` through `3.3.0`)**: Executed one-way ordered migrations `3.2.5_audit_chain_checkpoints`, `3.2.6_tenant_monthly_quotas`, `3.2.7_metric_obs_trim_index`, `3.2.8_call_log_hourly_rollup`, `3.2.9_quota_month_index`, and `3.3.0_per_tenant_caps_indexes` on both SQLite and PostgreSQL.
- **HTTP Request Validation, Request IDs & JSON Error Middleware**:
  - `X-Request-ID` headers are validated against `^[A-Za-z0-9._-]{1,64}$` and replaced with a generated UUID when invalid or missing.
  - Added centralized Express JSON error middleware returning structured JSON errors (`JSON_DEPTH_EXCEEDED`, `PAYLOAD_TOO_LARGE`, `INVALID_JSON`, `BAD_REQUEST`, sanitized `500`) across malformed JSON, `entity.depth.exceeded` (`depth > 64`), and URI errors.
  - Repeated array/object query parameters return `400`; `limit` parameters/stores clamp to `[1, 1000]`; `/admin/*` authentication failures are rate-limited (`ADMIN_AUTH_FAIL_MAX`); Admin Console `/admin` removes `'unsafe-inline'` scripts/styles via `/admin/app.js` and `/admin/app.css`.
- **Regex Engine & Rule Validation (`validate_tool_response`)**: Replaced static nested-quantifier regex heuristics with `safeRegexTest()` — dynamically importing optional linear-time `re2` (listed in `optionalDependencies`) or `re2-wasm` when installed, and falling back to isolated Node `worker_threads` execution with `REGEX_WORKER_TIMEOUT_MS` hard timeout and `worker.terminate()` kill — plus per-call budgets of max 5 pattern rules and 100ms total regex time alongside `MAX_REGEX_PATTERN_LEN` (`256`) and `MAX_REGEX_INPUT_LEN` (`16384`).
- **Statistical & Circuit Algorithm Semantics**:
  - Updated anomaly z-score standard deviation floor from fixed `1.0` to relative epsilon `max(sqrt(ema_variance), 0.05 * |ema_mean|, 1e-6)`, fixed `(1 - alpha)` EMA variance weighting against Finch EWMA, added sliding-window outlier ratio (`outlier_window`), atomic baseline updates (`recordAndUpdateBaselineAtomic`), and `.finite()` / `Number.isFinite` numeric schema bounds.
  - Circuit breaker adds atomic `HALF_OPEN` single-probe lease (`probe_leased`, stale lease recovery via `CIRCUIT_HALF_OPEN_TIMEOUT_SECONDS`) and atomic `resetCircuit`.
  - `analyze_causality` enforces `session_id` isolation in recursive CTEs (SQLite and PostgreSQL), breaks parent cycles cleanly, raises bounded graph traversal limit to `MAX_GRAPH_NODES = 2000`, emits `lineage_truncated` / `graph_truncated`, tie-breaks equally old ancestors toward the deepest ancestor, and clarifies structural dependency semantics (`dependency_note`).
  - Documented explicitly that prompt-injection detection (`detection_method: "signature-based"`, stacked-determiner patterns) and MCP tools operate as advisory controls unless enforced behind an inline proxy/gateway.
- **Performance & Memory Management**: Added bounded `McpServer` pooling (`MCP_SERVER_POOL_MAX`) for stateless `/mcp` requests, verified flat heap under forced GC across a 30-minute 20-tenant mixed-workload soak (`0` errors, `p50 = 10ms`, `p99 = 18–21ms`), and upgraded Python SDK (`agentguard-mcp-sdk`) to verify `v2` webhook signatures with `v1` compatibility.

### Fixed
- Eliminated `checkpoint` metadata and `tool_input` unbounded payload vectors by enforcing byte, key, and nesting depth bounds (`MAX_PAYLOAD_BYTES`, `MAX_PAYLOAD_KEYS`, `MAX_PAYLOAD_DEPTH`).
- Fixed signature-based prompt injection matching for stacked modifiers (e.g., `"ignore all the previous instructions"`).
- Removed unused dead exports and enforced `tsc --noUnusedLocals --noUnusedParameters`.

### Security
- Added failed `/admin` authentication throttling, removed inline scripts/styles from Admin Console CSP, encrypted stored webhook secrets at rest (`enc:v1:...`), and enforced HMAC-SHA256 verification on audit pruning checkpoints.

## [3.1.2] - 2026-11-27

### Added
- **PostgreSQL Repository Implementation**: Added `pg.Pool`-backed `PostgresConnectionPool`, `PostgresCircuitBreakerRepository`, `PostgresBaselineRepository`, and `PostgresCausalTraceRepository` (validated locally via unit/mock-pool tests; CI `postgres:16` job configured in `.github/workflows/ci.yml`).
- **MCP Transports & Primitives**: Added `--stdio`, legacy SSE (`/sse` + `/messages`), MCP Resources (`agentguard://status`, `agentguard://circuits`), MCP Prompts (`pre_flight_check`, `root_cause_debug`), Prometheus `GET /admin/metrics`, `POST /admin/maintenance`, and latency percentile reporting.
- **Python SDK & Webhook Verification**: Added all 12 MCP tool wrappers, retry handling, and `AsyncAgentGuardClient`.

### Fixed
- Implemented real-time trajectory loop detection (`exact_repeat`, `parameter_repetition`, `oscillation`) in `log_checkpoint` and recursive prompt-injection / delimiter-spoofing detection in `validate_tool_response`.
- Wired circuit breaker threshold env vars (`CIRCUIT_FAILURE_THRESHOLD`, `CIRCUIT_COOLDOWN_SECONDS`, `CIRCUIT_SUCCESS_THRESHOLD`, `CIRCUIT_HALF_OPEN_TIMEOUT_SECONDS`) and persisted `last_error` / `last_response_time_ms`.
- Fixed Admin Console XSS (`escapeHtml()`, delegated handlers), blocked invalid Bearer headers, fixed `docker-compose.yml` `/app/data` volume mount, and aligned Python SDK parameter signatures (`health_check`, `analyze_causality`).
