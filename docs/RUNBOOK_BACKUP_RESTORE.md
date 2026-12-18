# AgentGuard MCP Backup & Restore Runbook

This runbook covers online backups, integrity verification, and point-in-time recovery procedures for both **SQLite (WAL mode)** and **PostgreSQL** deployments.

---

## 1. SQLite (WAL Mode) Online Backup & Restore

Never copy a live SQLite WAL database using plain `cp` while AgentGuard is running; copying only the `.db` file without `-wal` can corrupt pages or lose recent commits. Use the built-in online SQLite Backup API CLI instead.

### Create an Online Backup

```bash
npm run build
AGENTGUARD_DB_PATH=/app/data/agentguard.db npm run backup -- /backups/agentguard-$(date -u +%Y%m%dT%H%M%SZ).db
```

What `createOnlineSqliteBackup` does:
1. Invokes `better-sqlite3`'s `db.backup(destPath)` (SQLite C online backup API), safely reading consistent pages across concurrent WAL writers.
2. Opens the destination snapshot read-only and executes `PRAGMA quick_check` to verify integrity (`verified: true`).

### Restore SQLite Snapshot

1. Stop the running AgentGuard server (`SIGTERM` drains HTTP/SSE requests and closes SQLite cleanly).
2. Remove any stale `-wal` and `-shm` sidecar files alongside the target DB path:
   ```bash
   rm -f /app/data/agentguard.db-wal /app/data/agentguard.db-shm
   ```
3. Copy the verified backup into place:
   ```bash
   cp /backups/agentguard-20261218T000000Z.db /app/data/agentguard.db
   ```
4. If webhook secret encryption at rest is enabled, ensure `AGENTGUARD_WEBHOOK_KEK` (or `AGENTGUARD_WEBHOOK_SECRET_KEY`) matches the key active when secrets were encrypted.
5. Start AgentGuard and verify readiness (`GET /readyz` returns `200`, `GET /admin/health` with Admin key confirms expected tenant/circuit counts).

---

## 2. PostgreSQL Backup & Restore Runbook

For `STORAGE_BACKEND=postgres`, use standard `pg_dump` / `pg_restore` (and continuous WAL archiving for PITR in managed Postgres such as RDS/Cloud SQL).

### Logical Online Backup (`pg_dump`)

```bash
pg_dump \
  --format=custom \
  --no-owner \
  --no-privileges \
  --file="/backups/agentguard-pg-$(date -u +%Y%m%dT%H%M%SZ).dump" \
  "$DATABASE_URL"
```

Verify archive readability without modifying any database:

```bash
pg_restore --list /backups/agentguard-pg-20261218T000000Z.dump > /dev/null
```

### Restore Procedure (`pg_restore`)

1. Stop or drain AgentGuard application replicas (`/readyz` stops receiving traffic).
2. Provision a fresh target database (or drop/recreate in staging):
   ```bash
   createdb -h "$PGHOST" -U "$PGUSER" agentguard_restore
   ```
3. Restore schema and data cleanly in dependency order:
   ```bash
   pg_restore \
     --dbname="postgresql://$PGUSER@$PGHOST:5432/agentguard_restore" \
     --single-transaction \
     --exit-on-error \
     --no-owner \
     --no-privileges \
     /backups/agentguard-pg-20261218T000000Z.dump
   ```
4. Verify applied migrations and row counts:
   ```sql
   SELECT version, applied_at FROM schema_migrations ORDER BY applied_at;
   SELECT COUNT(*) FROM tenants;
   SELECT COUNT(*) FROM webhooks;
   ```
5. Point `DATABASE_URL` to the restored database (preserving `AGENTGUARD_WEBHOOK_KEK` if encrypted webhook rows exist), start AgentGuard (`dist/index.js` runs idempotent `runPostgresMigrations` before listening), and verify `GET /readyz` + `GET /admin/health`.

---

## 3. Backup Before Webhook Secret Encryption & Key Rotation

Always create and verify a full database backup **before** enabling `AGENTGUARD_WEBHOOK_KEK` on an existing plaintext installation or rotating to a new Key Encryption Key (`KEK`). If key material is lost or corrupted, existing `enc:v1:` webhook secrets fail closed and cannot be decrypted.

1. **Take & Verify Pre-Migration Backup**:
   - **SQLite**: `AGENTGUARD_DB_PATH=/app/data/agentguard.db npm run backup -- /backups/pre-kek-$(date -u +%Y%m%dT%H%M%SZ).db` (confirm `"verified": true`).
   - **PostgreSQL**: Run `pg_dump --format=custom ...` above and confirm `pg_restore --list` succeeds.
2. **Initial Plaintext Encryption Migration**:
   - Generate a 256-bit key (`openssl rand -hex 32`) and set `AGENTGUARD_WEBHOOK_KEK=<new_key>`.
   - On startup (with `AGENTGUARD_WEBHOOK_KEK` set), AgentGuard executes `migrateWebhookSecretsSqlite` / `migrateWebhookSecretsPostgres` once for every non-`enc:v1:` row (idempotent; re-running skips already-encrypted rows without double-encrypting).
   - If `AGENTGUARD_WEBHOOK_KEK` is missing when encrypted rows exist (or in `NODE_ENV=production` during webhook creation/migration), AgentGuard fails closed with an explicit key error.
3. **Zero-Downtime Key Rotation (`KEK_1 -> KEK_2`)**:
   - Backup the database first.
   - Set `AGENTGUARD_WEBHOOK_KEK=<KEK_2>` and `AGENTGUARD_WEBHOOK_PREVIOUS_KEK=<KEK_1>` during rollout so `decryptWebhookSecret` seamlessly decrypts rows still encrypted under `KEK_1`.
   - Execute `rotateWebhookSecretsSqlite(db, KEK_2, KEK_1)` or `rotateWebhookSecretsPostgres(pool, KEK_2, KEK_1)` atomically.
   - Remove `AGENTGUARD_WEBHOOK_PREVIOUS_KEK` once all rows are re-encrypted under `KEK_2` and verified.
