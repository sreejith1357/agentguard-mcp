# Upgrading & Rollback Guide

> **Target release version:** **`4.0.0`** — changes since `v3.1.2` include breaking runtime, protocol, authentication, webhook signing, SSRF default, and one-way schema changes.

---

## 1. Mandatory Pre-Upgrade Backup (One-Way Migrations)

Versioned migrations in `src/db/schema.ts` and `src/repositories/postgresRepository.ts` are **one-way** and cannot be automatically downgraded by running an older AgentGuard binary. Always back up your database **before** upgrading:

### SQLite (`STORAGE_BACKEND=sqlite`)
Run the online WAL backup utility (`VACUUM INTO`) while the database is live or quiesced:

```bash
npm run backup -- /backups/agentguard-pre-upgrade.db
```

### PostgreSQL (`STORAGE_BACKEND=postgres`)
Take a full custom-format dump prior to starting the upgraded image:

```bash
pg_dump --format=custom --no-owner --file=/backups/agentguard-pre-upgrade.dump "$DATABASE_URL"
```

*(See [`docs/RUNBOOK_BACKUP_RESTORE.md`](RUNBOOK_BACKUP_RESTORE.md) for point-in-time and full restore commands.)*

---

## 2. Upgrading from `v3.1.x`

### Step 1: Upgrade Runtime to Node.js >= 22
Node.js `20.x` is no longer supported. Update your runtime or use the digest-pinned `Dockerfile` (`node:22-slim`).

### Step 2: Configure Required Production Secrets
In `NODE_ENV=production`, the server now **fails closed** if key environment variables are missing or misconfigured:

1. **Separate Admin vs MCP Keys**: Set distinct values for `AGENTGUARD_ADMIN_KEY` and `AGENTGUARD_API_KEY` (startup fails if identical). Unset keys refuse `/admin`, `/mcp`, `/sse`, and `/messages` unless `AGENTGUARD_DEV_MODE=true` on loopback (`127.0.0.1` / `localhost` / `::1`) with local `Host`/`Origin`.
2. **Webhook Secret Encryption (`AGENTGUARD_WEBHOOK_KEK`)**: Set a high-entropy 32-byte secret (hex or base64 in production). Creation and migration of `webhooks.secret` (`enc:v2:...`) fail closed in production if unset. Existing plaintext rows are encrypted automatically once on startup migration `3.2.2_encrypt_webhook_secrets` (and upgraded to AAD-bound `enc:v2:` in `3.3.2_reencrypt_webhook_secrets_aad`). **Back up both your database AND `AGENTGUARD_WEBHOOK_KEK` (plus `AGENTGUARD_WEBHOOK_PREVIOUS_KEK` during rotation)** in a secrets vault before upgrading—without the key, encrypted webhook secrets cannot be recovered.
3. **Audit Checkpoint Signing (`AGENTGUARD_AUDIT_KEY`)**: Set a dedicated HMAC-SHA256 secret. In production, audit retention pruning and `npm run audit:verify` fail closed if `AGENTGUARD_AUDIT_KEY` is missing. Export the latest hash externally after upgrades via `npm run audit:export-hash`.

### Step 3: Review Changed Defaults & HTTP Contracts
- **CORS (`CORS_ORIGIN`)**: Defaults to `false` (disabled) in all environments. Browser-hosted consoles on separate origins must configure an explicit allowlist.
- **Health Probes & Graceful Drain (`SHUTDOWN_GRACE_MS=5000`)**: `GET /health` returns minimal server/database status (`200`/`503`) without cross-tenant diagnostics. Point Kubernetes liveness/readiness probes to `GET /livez` and `GET /readyz` (`503` immediately on `SIGTERM` drain). `SHUTDOWN_GRACE_MS` defaults to `5000` ms so load balancers and Kubernetes endpoints finish deregistering before HTTP connection draining begins; configure Kubernetes `terminationGracePeriodSeconds` (and Docker `stop_grace_period`) larger than `SHUTDOWN_GRACE_MS` plus `HTTP_REQUEST_TIMEOUT_MS`. Point internal telemetry dashboards to authenticated `GET /admin/health`.
- **SSRF Outbound Ports**: `health_check` and webhook delivery allow only ports `80` and `443` by default. Set `ALLOWED_HTTP_PORTS` / `SSRF_ALLOWED_PORTS` if internal/custom ports are required.
- **Fail-Closed Rate Limits, Protocol RPM & Quota Semantics**: `RATE_LIMIT_FAIL_MODE` defaults to `"closed"` (set `"fallback"` to allow bounded in-process buckets on DB failure). Non-`tools/call` protocol requests (`initialize`, `tools/list`, `resources/read`, `prompts/get`) are metered under a separate `PROTOCOL_RPM_LIMIT` (default `600`/min per tenant) and do **not** consume monthly quota. Monthly quotas (`tenant_monthly_quotas`, backfilled in `3.2.6_tenant_monthly_quotas`) are reserved atomically at ingress **only per admitted `tools/call` item** (including batch entries); rejected `401`/`403`/`RPM` calls fail before consuming quota, whereas admitted `tools/call` calls consume quota regardless of tool result.
- **API Key Scope Rules (Wildcard `"*"`, `resources`, `prompts`)**: Tool keys check individual tool names on `tools/call`, `"resources"` on `resources/read`, and `"prompts"` on `prompts/get`. The `"*"` wildcard scope IS supported (`undefined`/omitted `scopes` = unrestricted, `["*"]` = all tools + `"resources"` + `"prompts"`, `[]` = no access).
- **Explicit Tool Failure Classification**: `buildErrorResponse` sets `isError: true`, and governance call logging determines failures strictly via `res.isError === true` or the internal `TOOL_FAILURE_MARKER` symbol (never string/error-word heuristics). Advisory `"unhealthy"` verdicts from `health_check` are **not** marked as tool execution failures.
- **Call Log Retention (`CALL_LOG_TTL_DAYS`) & Session Retention (`SESSION_TTL_DAYS`)**: Default `CALL_LOG_TTL_DAYS` lowered from `90` to `14` days and default `SESSION_TTL_DAYS` lowered from `30` to `7` days (covering `session_checkpoints`, `metric_observations`, and `webhook_deliveries`); set `CALL_LOG_TTL_DAYS=90` and `SESSION_TTL_DAYS=30` to preserve longer raw detail.
- **Sampling Policy & Rollup-Based Analytics (`CALL_LOG_MODE=sampled`, `call_log_hourly_rollup`)**: `CALL_LOG_MODE=sampled` is now the default, persisting all failures and `1%` of successes in `call_logs` while counting every call in `call_log_hourly_rollup` (retained for `CALL_LOG_ROLLUP_TTL_DAYS=400` days) for Admin Console usage analytics. Set `CALL_LOG_MODE=full` if full per-request success payloads in `call_logs` are required.
- **Per-Tenant & Per-Session Rolling Caps**: Default caps enforce `MAX_CHECKPOINTS_PER_SESSION=500`, `MAX_CHECKPOINTS_PER_TENANT=3000` (dropping oldest whole sessions first; `analyze_causality` returns `lineage_truncated: true` without erroring on evicted history), `MAX_OBSERVATIONS_PER_METRIC=1000` (down from `5000`), `MAX_OBSERVATIONS_PER_TENANT=5000`, and `MAX_CALL_LOGS_PER_TENANT=5000`.
- **Master Key Tenant Override (`AGENTGUARD_ALLOW_MASTER_TENANT_OVERRIDE`)**: Now defaults to `"false"` (pinning `AGENTGUARD_API_KEY` callers to `default-tenant` / `default-project` / `production`). Set `AGENTGUARD_ALLOW_MASTER_TENANT_OVERRIDE=true` only if a trusted proxy intentionally multiplexes tenants using `tenant_id:project_id:env:<AGENTGUARD_API_KEY>`.
- **API Key Empty Scopes (`scopes: []`) Migration Note**: Empty `scopes: []` arrays are now rejected with HTTP `400` on `POST /admin/api-keys`, and any legacy key row stored with `scopes_json = '[]'` now resolves to **no tool access** (`403 FORBIDDEN_SCOPE`) instead of unrestricted access. Omit `scopes` when creating unrestricted keys, and inspect/update any legacy `'[]'` rows (`UPDATE api_keys SET scopes_json = NULL WHERE scopes_json = '[]'`) after taking a backup if they were intended to be unrestricted.
- **One-Way Schema Migrations (`3.2.5` through `3.3.2`)**: Startup runs `3.2.5_audit_chain_checkpoints`, `3.2.6_tenant_monthly_quotas`, `3.2.7_metric_obs_trim_index`, `3.2.8_call_log_hourly_rollup`, `3.2.9_quota_month_index`, `3.3.0_per_tenant_caps_indexes`, `3.3.1_pg_audit_chain_seq` (Postgres), and `3.3.2_reencrypt_webhook_secrets_aad` in order across SQLite and PostgreSQL. Back up existing databases before upgrading.
  - **Orphaned `call_logs` Tenant Backfill (`3.2.6` / `3.2.8`)**: Historical `call_logs` rows whose `tenant_id` is absent from `tenants` are backfilled into `tenants` with `status = 'suspended'` (never `'active'`) to preserve foreign-key integrity for quota/rollup backfills without activating unknown tenants. Reactivate any intentionally retained tenant manually via `PATCH /admin/tenants/:tenant_id`.
- **HTTP Validation**: Repeated query params, JSON nesting depth `> 64`, `NaN`/`Infinity` numerics, non-matching `X-Request-ID` headers (`^[A-Za-z0-9._-]{1,64}$`), and non-local dev `Host`/`Origin` are rejected or normalized with structured JSON error bodies.

### Step 4: Dual Webhook Signing (`v2` + Legacy `v1`) Rollout
1. **Default Dual Delivery**: AgentGuard includes a unique UUID `event_id` in the JSON body (`X-AgentGuard-Event-Id` header) for deduplication and emits `X-AgentGuard-Signature-Version: v2` with `X-AgentGuard-Signature: t=<unix_sec>,v2=<hex_v2>,v1=<hex_v1>` (`v2` = HMAC-SHA256 over `${t}.${rawBody}`, `v1` = HMAC-SHA256 over `rawBody`). Legacy `v1` receivers and upgraded `v2` receivers both verify during rollout.
2. **Upgrade & Enforce Receivers (`requireV2` / `require_v2=True`)**: Upgrade your Python (`agentguard-mcp-sdk`) or Node receivers (`verify_webhook_signature` / `verifyWebhookSignature`) to accept `v2` timestamps and `${t}.${rawBody}` signing. Because body-only `v1` signatures do not bind `t`, always enable `requireV2 = true` (Node) or `require_v2=True` (Python) once upgraded to reject captured `v1` signatures paired with forged `t` values.
3. **Disable Legacy `v1`**: Once all webhook consumers verify `v2` with `requireV2`/`require_v2=True`, set `WEBHOOK_SIGNATURE_V1=false` to emit `v2` signatures exclusively.

### Step 5: Webhook Key Rotation (Zero Downtime)
To rotate `AGENTGUARD_WEBHOOK_KEK`:
1. Set `AGENTGUARD_WEBHOOK_PREVIOUS_KEK=<old_kek>` and `AGENTGUARD_WEBHOOK_KEK=<new_kek>`.
2. Take a fresh backup first (`npm run backup` or `pg_dump`).
3. Execute `rotateWebhookSecretsSqlite` / `rotateWebhookSecretsPostgres` cleanly, then remove `AGENTGUARD_WEBHOOK_PREVIOUS_KEK` once complete.

---

## 3. Rollback Procedure

Do **not** downgrade the binary directly against an upgraded database—older releases cannot decrypt `enc:v1:...` webhook secrets, write hash-chained `admin_audit_logs` / `audit_chain_checkpoints`, or interpret migrated schemas cleanly.

1. **Stop traffic & terminate the upgraded AgentGuard instance.**
2. **Restore pre-upgrade database state:**
   - **SQLite**: Replace the DB file (and remove stale `-wal` / `-shm` sidecars) from your pre-upgrade backup:
     ```bash
     rm -f /app/data/agentguard.db-wal /app/data/agentguard.db-shm
     cp /backups/agentguard-pre-upgrade.db /app/data/agentguard.db
     ```
   - **PostgreSQL**: Restore from `/backups/agentguard-pre-upgrade.dump` following [`docs/RUNBOOK_BACKUP_RESTORE.md`](RUNBOOK_BACKUP_RESTORE.md).
3. **Deploy the previous container image / git tag (`v3.1.2`)** with the previous environment configuration.
4. **Verify** `/health` returns `200` and existing API keys / webhooks operate normally.
