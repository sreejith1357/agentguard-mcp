# Audit 06 — Storage, Migrations, Backups & Operational Reliability

**Branch:** `audit/phase1`  
**Scope:** [`src/db/schema.ts`](file:///home/sreejith/agentguard-mcp/src/db/schema.ts), [`src/repositories/sqliteRepository.ts`](file:///home/sreejith/agentguard-mcp/src/repositories/sqliteRepository.ts), [`src/repositories/postgresRepository.ts`](file:///home/sreejith/agentguard-mcp/src/repositories/postgresRepository.ts), [`src/repositories/factory.ts`](file:///home/sreejith/agentguard-mcp/src/repositories/factory.ts), [`src/utils/maintenance.ts`](file:///home/sreejith/agentguard-mcp/src/utils/maintenance.ts), [`src/utils/apiKeyStore.ts`](file:///home/sreejith/agentguard-mcp/src/utils/apiKeyStore.ts), [`src/index.ts`](file:///home/sreejith/agentguard-mcp/src/index.ts)  
**Test Suite Added:** [`tests/auditDataReliability.test.ts`](file:///home/sreejith/agentguard-mcp/tests/auditDataReliability.test.ts) (`7/7` passing; full SQLite `npm run build && npm test`: `114/114` passing across `41` suites, `0` failed, `0` skipped)

---

## 1. Backend Verification Summary & Behavioral Differences

| Backend Run | Environment / Driver | Result | Notes & Differences |
| --- | --- | --- | --- |
| `STORAGE_BACKEND=sqlite` (default) | `better-sqlite3` on `/tmp/agentguard-test.db` | **`114/114` pass, `0` fail** (`41` suites) | Full suite + integration + audit tests pass under WAL mode |
| Mocked PostgreSQL unit suite | [`tests/postgres.test.ts`](file:///home/sreejith/agentguard-mcp/tests/postgres.test.ts) | **`5/5` pass, `0` fail** | Validates parameterized SQL strings against an in-memory `PgQueryExecutor` mock |
| `STORAGE_BACKEND=postgres` (no local server) | Offline `127.0.0.1:59999/agentguard` (`which psql/postgres/docker` empty) | **`54` pass, `50` fail, `4` cancelled** (`108` tests pre-`auditDataReliability.test.ts`) | Reveals unawaited `connect().catch`, sync wrapper `createApiKey`/`listApiKeys`/`revokeApiKey` gaps, and SQLite-coupled tests. **Live PostgreSQL runtime is `UNVERIFIED`** |

### Architectural Differences Between SQLite & PostgreSQL Implementations
1. **Caching & Multi-Replica Consistency:** SQLite caches circuits/baselines in-process; [`PostgresCircuitBreakerRepository`](file:///home/sreejith/agentguard-mcp/src/repositories/postgresRepository.ts#L43-L45) and `PostgresBaselineRepository` maintain bounded in-memory L1 caches (`MAX_PG_L1_CACHE_SIZE = 10_000`, `PG_L1_CACHE_TTL_MS = 2000`), creating up to 2s stale-read windows across horizontal replicas.
2. **Transactions:** [`SqliteControlPlaneRepository.deleteTenantCascade`](file:///home/sreejith/agentguard-mcp/src/repositories/sqliteRepository.ts#L872-L887) wraps all 10 `DELETE` statements inside `db.transaction`, whereas [`PostgresControlPlaneRepository.deleteTenantCascade`](file:///home/sreejith/agentguard-mcp/src/repositories/postgresRepository.ts#L1422-L1434) issues separate un-transacted queries (**F-REL-05**).
3. **Sync API Compatibility:** Helper wrappers in [`src/utils/apiKeyStore.ts:219-339`](file:///home/sreejith/agentguard-mcp/src/utils/apiKeyStore.ts#L219-L339) return `[]`/`false` or swallow promises (`res.catch(() => {})`) when `getControlPlaneRepository()` returns promises on Postgres.
4. **Migrations:** SQLite tracks `"3.2.0"` in `schema_migrations` plus `ensureColumnsExist` (`ALTER TABLE`) and destructive `DROP TABLE`; Postgres [`POSTGRES_SCHEMA_SQL`](file:///home/sreejith/agentguard-mcp/src/repositories/postgresRepository.ts#L64-L232) creates tables once via `CREATE TABLE IF NOT EXISTS`, never inserts into `schema_migrations`, and lacks column upgrade DDL (**F-REL-06**).
5. **Reclamation:** SQLite calls `PRAGMA incremental_vacuum` after maintenance deletes (currently broken, **F-REL-01**); Postgres relies on autovacuum (`vacuum_executed: false`).

---

## 2. EXPLAIN QUERY PLAN Findings (SQLite Hot Paths vs Maintenance)

Verified in [`tests/auditDataReliability.test.ts`](file:///home/sreejith/agentguard-mcp/tests/auditDataReliability.test.ts) and direct `node --import tsx` probe:
- **Indexed hot queries:**
  - `verifyApiKeyByHash`: `SEARCH k USING INDEX sqlite_autoindex_api_keys_2 (key_hash=?)` + `SEARCH t USING INDEX sqlite_autoindex_tenants_1 (tenant_id=?)`
  - `getCircuit` / `getBaseline`: composite PK `sqlite_autoindex_*` lookup
  - `countObservations` / `getUsageCount_callLogs`: `COVERING INDEX` (`idx_metric_obs_tenant_metric_time`, `idx_call_logs_tenant`)
  - `queryHistory`: `SEARCH session_checkpoints USING INDEX idx_session_checkpoints_tenant_session_time`
- **Full table scans during retention & admin queries:**
  - `maintenance_call_logs` (`DELETE FROM call_logs WHERE called_at < ?`): **`SCAN call_logs`**
  - `maintenance_observations` (`DELETE FROM metric_observations WHERE recorded_at < ?`): **`SCAN metric_observations`**
  - `maintenance_webhook_deliveries` (`DELETE FROM webhook_deliveries WHERE delivered_at < ?`): **`SCAN webhook_deliveries`**
  - `maintenance_checkpoints` (`DELETE FROM session_checkpoints WHERE created_at < ?`): **`SCAN session_checkpoints`** + secondary **`SCAN session_checkpoints USING COVERING INDEX idx_session_checkpoints_tenant_parent`**
  - `maintenance_rate_buckets`: **`SCAN rate_limit_buckets`**
  - `getAllCircuits_acrossTenants` (`SELECT * FROM circuit_breakers ORDER BY state DESC, updated_at DESC`): `SCAN circuit_breakers USING INDEX idx_circuit_breakers_state` + `USE TEMP B-TREE FOR LAST TERM OF ORDER BY`

---

## 3. Findings

### F-REL-01 (High, CWE-400) — Broken SQLite `auto_vacuum = INCREMENTAL` & Zero WAL Checkpointing Never Reclaim Disk Space
- **Location:** [`src/db/schema.ts:42-48`](file:///home/sreejith/agentguard-mcp/src/db/schema.ts#L42-L48), [`src/repositories/sqliteRepository.ts:1270-1276`](file:///home/sreejith/agentguard-mcp/src/repositories/sqliteRepository.ts#L1270-L1276)
- **Detail:** `schema.ts:42` executes `db.pragma("journal_mode = WAL")` *before* `db.pragma("auto_vacuum = INCREMENTAL")` (`line 48`). Because `journal_mode = WAL` initializes database header/WAL state first, SQLite silently ignores `auto_vacuum = INCREMENTAL` and remains `auto_vacuum = 0` (`NONE`). Furthermore, `wal_checkpoint` is never called anywhere in the codebase, so `-wal` and main `.db` files do not shrink after [`runDatabaseMaintenance`](file:///home/sreejith/agentguard-mcp/src/utils/maintenance.ts#L19-L36).
- **Reproduction:** Verified in [`tests/auditDataReliability.test.ts`](file:///home/sreejith/agentguard-mcp/tests/auditDataReliability.test.ts): on a fresh DB, `auto_vacuum === 0`; inserting and deleting `2000` `call_logs` via `runDatabaseMaintenance()` reported `vacuum_executed: true`, yet DB size stayed `421888 === 421888` bytes even after manual checkpoint.
- **Proposed Fix:** Set `db.pragma("auto_vacuum = INCREMENTAL")` *before* `db.pragma("journal_mode = WAL")` on new DBs (or run `VACUUM` once during migration if `auto_vacuum === 0`), and run `db.pragma("wal_checkpoint(PASSIVE)")` / bounded `TRUNCATE` in `runDatabaseMaintenance`.

### F-REL-02 (High, CWE-703 / CWE-290) — SQLite Health Check Returns `healthy: true` After Connection Failure; No `/readyz` Drain State
- **Location:** [`src/repositories/factory.ts:123-136`](file:///home/sreejith/agentguard-mcp/src/repositories/factory.ts#L123-L136), [`src/index.ts:1067-1141`](file:///home/sreejith/agentguard-mcp/src/index.ts#L1067-L1141), [`src/index.ts:1238-1263`](file:///home/sreejith/agentguard-mcp/src/index.ts#L1238-L1263)
- **Detail:** `RepositoryFactory.getDatabaseHealth()` for SQLite never executes `SELECT 1` and unconditionally returns `{ healthy: true, backend: "sqlite" }`. Additionally, `/health` is the sole probe (running 5+ cross-tenant queries without authentication and exposing aggregate tenant/call metrics), and `shutdown()` sets no `isShuttingDown` readiness flag so load balancers can route traffic during drain.
- **Reproduction:** Verified in [`tests/auditDataReliability.test.ts`](file:///home/sreejith/agentguard-mcp/tests/auditDataReliability.test.ts): calling `localDb.close()` then `factory.getDatabaseHealth()` returns `{ healthy: true, backend: "sqlite", connection_pooled: false, latency_ms: 0 }`.
- **Proposed Fix:** Query `db.prepare("SELECT 1").get()` in `getDatabaseHealth()`, add separate lightweight `/livez` and `/readyz` endpoints (returning `503` while `isShuttingDown` or DB ping fails), and gate cross-tenant metrics behind `/admin/metrics`.

### F-REL-03 (High, CWE-400) — Unbounded Table Growth & Full-Table-Scan Retention Deletes Locking Writers
- **Location:** [`src/repositories/sqliteRepository.ts:1253-1268`](file:///home/sreejith/agentguard-mcp/src/repositories/sqliteRepository.ts#L1253-L1268), [`src/repositories/postgresRepository.ts:1779-1802`](file:///home/sreejith/agentguard-mcp/src/repositories/postgresRepository.ts#L1779-L1802), [`src/db/schema.ts:184-272`](file:///home/sreejith/agentguard-mcp/src/db/schema.ts#L184-L272), [`src/index.ts:1179-1184`](file:///home/sreejith/agentguard-mcp/src/index.ts#L1179-L1184)
- **Detail:** `metric_observations` and `call_logs` have no per-tenant/global row cap (`MAX_CHECKPOINTS` applies only to `session_checkpoints`), `metric_observations` has no dedicated TTL (`SESSION_TTL_DAYS` = 30 days default, `CALL_LOG_TTL_DAYS` = 90 days default), and maintenance runs only every 6 hours deleting all expired rows in a single unbounded query/transaction using full table scans (`EXPLAIN QUERY PLAN` confirms `SCAN` on 5 of 6 tables). Under busy SQLite traffic, an unbatched `DELETE` scan risks exceeding the 5000ms `busy_timeout`, while repositories have no `SQLITE_BUSY` retry wrapper (reproduced `SqliteError: database is locked` under `BEGIN EXCLUSIVE`).
- **Proposed Fix:** Add leading timestamp indexes (`(called_at)`, `(recorded_at)`, `(created_at)`, `(delivered_at)`, `(window_start)`), batch retention deletes (e.g., `LIMIT 5000` loops), cap stored raw `metric_observations` per metric, and add jittered backoff retries for transient `SQLITE_BUSY`.

### F-REL-04 (Medium, CWE-248 / CWE-755) — Unhandled Rejections, Missing Pool Error Listener, No DB Statement Timeout, & Missing `httpServer` Timeouts
- **Location:** [`src/repositories/postgresRepository.ts:248-275`](file:///home/sreejith/agentguard-mcp/src/repositories/postgresRepository.ts#L248-L275), [`src/index.ts:1193-1267`](file:///home/sreejith/agentguard-mcp/src/index.ts#L1193-L1267)
- **Detail:**
  1. [`PostgresConnectionPool`](file:///home/sreejith/agentguard-mcp/src/repositories/postgresRepository.ts#L259-L275) configures `max` (default `20`), `idleTimeoutMillis: 30_000`, and `connectionTimeoutMillis: 5_000`, but sets no `statement_timeout` or `query_timeout` and registers **zero** `"error"` listeners on `pg.Pool` (`listenerCount("error") === 0` verified). An idle client network drop emits an unhandled `'error'` crashing Node.js.
  2. [`src/index.ts`](file:///home/sreejith/agentguard-mcp/src/index.ts) registers no `process.on("unhandledRejection")` / `uncaughtException` handlers, sets no explicit `httpServer.requestTimeout` / `headersTimeout` / `keepAliveTimeout`, and on the 10s shutdown timeout (`line 1260`) exits via `process.exit(1)` without calling `RepositoryFactory.close()` or `db.close()` (`SIGTERM` with an active SSE + keep-alive socket otherwise drained cleanly in `< 3s`).
- **Proposed Fix:** Attach `this.pool.on("error", ...)` in `PostgresConnectionPool`, configure `statement_timeout` / `query_timeout`, add `unhandledRejection` logging/shutdown hooks, configure HTTP server timeouts, and invoke `closeIdleConnections()` + best-effort DB close before forced shutdown exit.

### F-REL-05 (Medium, CWE-362 / CWE-662) — Non-Transactional Postgres `deleteTenantCascade` & Missing Foreign Keys on 7 Tenant-Scoped Tables
- **Location:** [`src/repositories/postgresRepository.ts:1422-1434`](file:///home/sreejith/agentguard-mcp/src/repositories/postgresRepository.ts#L1422-L1434), [`src/db/schema.ts:97-272`](file:///home/sreejith/agentguard-mcp/src/db/schema.ts#L97-L272), [`src/repositories/postgresRepository.ts:71-229`](file:///home/sreejith/agentguard-mcp/src/repositories/postgresRepository.ts#L71-L229)
- **Detail:** Only `api_keys` and `webhooks` define `FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE`. Seven tables (`session_checkpoints`, `circuit_breakers`, `metric_observations`, `metric_baselines`, `webhook_deliveries`, `call_logs`, `rate_limit_buckets`, plus nullable `admin_audit_logs`) lack `tenant_id` FKs and accept rows for nonexistent tenants (verified via `ghost-tenant` insert in `tests/auditDataReliability.test.ts`). Worse, `PostgresControlPlaneRepository.deleteTenantCascade` runs all 10 `DELETE` queries outside a transaction (`runInTransaction`), leaving partial deletions on mid-way failure (reproduced in mock pool test).
- **Proposed Fix:** Wrap `PostgresControlPlaneRepository.deleteTenantCascade` inside `this.pool.runInTransaction`, add `tenant_id` FKs (except `admin_audit_logs` where post-delete audit retention is desired) in versioned migrations, and reject/validate missing tenants at ingestion.

### F-REL-06 (High, CWE-1188 / Data Loss) — Destructive SQLite Migrations (`DROP TABLE`) & Non-Versioned Postgres Schema Upgrades
- **Location:** [`src/db/schema.ts:139-146`](file:///home/sreejith/agentguard-mcp/src/db/schema.ts#L139-L146), [`src/db/schema.ts:208-216`](file:///home/sreejith/agentguard-mcp/src/db/schema.ts#L208-L216), [`src/db/schema.ts:404-407`](file:///home/sreejith/agentguard-mcp/src/db/schema.ts#L404-L407), [`src/repositories/postgresRepository.ts:321-324`](file:///home/sreejith/agentguard-mcp/src/repositories/postgresRepository.ts#L321-L324)
- **Detail:** Upgrading a legacy SQLite DB whose `circuit_breakers` or `metric_baselines` lacks `tenant_id` executes `DROP TABLE ...`, destroying all rows (reproduced in [`tests/auditDataReliability.test.ts`](file:///home/sreejith/agentguard-mcp/tests/auditDataReliability.test.ts): `1` legacy row -> `0` rows). `schema_migrations` merely logs `"3.2.0"` afterward rather than gating ordered, idempotent steps; Postgres `connect()` runs static `CREATE TABLE IF NOT EXISTS` once (`schemaReady = true`) with zero version tracking or `ALTER TABLE` column migrations.
- **Proposed Fix:** Implement ordered transactional migrations gated by `SELECT version FROM schema_migrations` on both SQLite and Postgres (`CREATE TABLE _new -> INSERT SELECT -> DROP/RENAME`), removing `DROP TABLE` data wipes.

### F-REL-07 (Medium, CWE-1188) — Missing Fail-Fast Config Validation & Unawaited Postgres Initialization
- **Location:** [`src/repositories/factory.ts:44-55`](file:///home/sreejith/agentguard-mcp/src/repositories/factory.ts#L44-L55), [`src/index.ts:1169-1188`](file:///home/sreejith/agentguard-mcp/src/index.ts#L1169-L1188)
- **Detail:** Invalid `STORAGE_BACKEND` values (e.g., `typo_db`) silently fall back to `sqlite` (`factory.ts:45`), `STORAGE_BACKEND=postgres` does not fail fast when `DATABASE_URL` is unreachable (`this.pgPool.connect().catch(...)` fires asynchronously while [`src/index.ts:1171`](file:///home/sreejith/agentguard-mcp/src/index.ts#L1171) unconditionally runs SQLite `initializeDatabase()` creating `agentguard.db`), and invalid `PORT=notaport` throws an unhandled `RangeError` late inside `app.listen`. Verified via subprocess tests (`tests/auditDataReliability.test.ts` + diagnostics).
- **Proposed Fix:** Validate all startup env vars (`PORT`, `STORAGE_BACKEND`, `DATABASE_URL`, keys) with Zod before binding/initializing storage, conditionally initialize SQLite only when `STORAGE_BACKEND=sqlite`, and `await pgPool.connect()` before accepting HTTP/stdio traffic.

### F-REL-08 (Low, CWE-362 / Availability) — No Backup / Restore Mechanism or Safe WAL Snapshot Utility
- **Location:** Repository-wide (`grep` across `src/`, `docs/`, `package.json`, `docker-compose.yml` returned 0 backup/restore utilities, endpoints, or `VACUUM INTO` / `sqlite3.backup` commands)
- **Detail:** In WAL mode, copying `agentguard.db` via filesystem `cp`/tar while the server writes produces torn snapshots missing `-wal` frames. Neither SQLite (`better-sqlite3` `.backup()` / `VACUUM INTO`) nor PostgreSQL (`pg_dump` instructions/scripts) has documented or scripted backup/restore workflows.
- **Proposed Fix:** Add a CLI/admin-triggered online SQLite backup (`db.backup()` or `VACUUM INTO`) plus documented restore verification procedure and Postgres `pg_dump`/`pg_restore` runbook.
