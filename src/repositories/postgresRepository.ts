// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP v4.0.0 — Distributed PostgreSQL Repository & Connection Pool Implementation
 *
 * Implements ICircuitBreakerRepository, IBaselineRepository, and ICausalTraceRepository
 * backed by `pg` (node-postgres) Pool with parameterized SQL queries, recursive CTE lineage,
 * automatic schema initialization, health probes, and reconnect support.
 */

import crypto from "node:crypto";
import { Pool, type PoolConfig, type QueryResult, type QueryResultRow } from "pg";
import { hasWebhookEncryptionKey, migrateWebhookSecretsPostgres } from "../utils/webhookCrypto.js";
import {
    AUDIT_CHAIN_GENESIS,
    buildAuditChainCheckpoint,
    computeAuditEntryHash,
    resolveAuditCheckpointKey,
    type AuditChainCheckpoint,
} from "../utils/auditHash.js";
import type { CircuitRow, BaselineRow, ObservationRow, CheckpointEntry } from "../types/index.js";
import {
    CircuitLimitError,
    BaselineLimitError,
    type ICircuitBreakerRepository,
    IBaselineRepository,
    ICausalTraceRepository,
    IControlPlaneRepository,
    ControlPlaneTenantRecord,
    ControlPlaneApiKeyRow,
    ControlPlaneVerifiedKey,
    ControlPlaneCallLogInput,
    ControlPlaneUsageStats,
    ControlPlaneWebhookRow,
    ControlPlaneWebhookDelivery,
    ControlPlaneAuditLog,
    ControlPlaneMaintenanceResult,
    IDatabaseHealth,
    QueryHistoryOptions,
    QueryHistoryResult,
    AtomicCircuitRecordParams,
    AtomicCircuitRecordResult,
    AtomicCircuitTransitionResult,
    AtomicCircuitResetResult,
    AtomicBaselineUpdateParams,
    AtomicBaselineUpdateResult,
} from "./interfaces.js";
import { parseEnvInt, normalizeRegisteredToolName } from "../utils/validation.js";
import {
    LATENCY_HISTOGRAM_COLUMNS,
    LATENCY_HISTOGRAM_COLUMN_DEFS_PG,
    LATENCY_HISTOGRAM_SUM_SELECT_SQL,
    LATENCY_HISTOGRAM_UPSERT_UPDATE_PG_SQL,
    buildHistogramInsertVector,
    buildLatencyHistogramBackfillExprSql,
    computeHistogramPercentile,
    extractHistogramCounts,
} from "../utils/latencyHistogram.js";
import { shouldPersistRawCallLog } from "../utils/callLogger.js";
import { computeQuotaCutoffMonth } from "../utils/maintenance.js";
import { resolveTenantScope } from "../utils/auth.js";
import {
    getMaxCheckpointsPerSession,
    getMaxCheckpointsPerTenant,
    recordSessionEviction,
} from "../utils/storage.js";
import { computeNextCircuitRow } from "../utils/circuitStore.js";
import { computeNextBaselineRow } from "../utils/metricStore.js";
import { runPostgresMigrations, type PostgresMigration } from "../db/migrations.js";

const MAX_PG_L1_CACHE_SIZE = 10_000;

function getPgL1CacheTtlMs(): number {
    return parseEnvInt("PG_L1_CACHE_TTL_MS", 2000, 0, 300_000);
}

interface PgTimedCacheEntry<T> {
    row: T | null;
    cachedAt: number;
}

export interface PgClientExecutor {
    query<R extends QueryResultRow = Record<string, unknown>>(
        text: string,
        values?: unknown[]
    ): Promise<QueryResult<R> | { rows: R[]; rowCount?: number | null }>;
    release(): void;
}

/** Minimal structural interface compatible with `pg.Pool` (and test mocks). */
export interface PgQueryExecutor {
    query<R extends QueryResultRow = Record<string, unknown>>(
        text: string,
        values?: unknown[]
    ): Promise<QueryResult<R> | { rows: R[]; rowCount?: number | null }>;
    connect?(): Promise<PgClientExecutor>;
    end?(): Promise<void>;
}

export const POSTGRES_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     TEXT PRIMARY KEY,
    description TEXT NOT NULL,
    applied_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tenants (
    tenant_id     TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    plan          TEXT NOT NULL DEFAULT 'free' CHECK (plan IN ('free', 'starter', 'pro', 'team')),
    monthly_quota INTEGER NOT NULL DEFAULT 1000,
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at    TEXT NOT NULL,
    email         TEXT,
    notes         TEXT
);

INSERT INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at)
VALUES ('default-tenant', 'Default Tenant', 'pro', 500000, 'active', '${new Date().toISOString()}')
ON CONFLICT (tenant_id) DO NOTHING;

CREATE TABLE IF NOT EXISTS session_checkpoints (
    checkpoint_id        TEXT PRIMARY KEY,
    tenant_id            TEXT NOT NULL DEFAULT 'default-tenant' REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    project_id           TEXT NOT NULL DEFAULT 'default-project',
    session_id           TEXT NOT NULL,
    parent_checkpoint_id TEXT REFERENCES session_checkpoints(checkpoint_id) ON DELETE SET NULL,
    checkpoint_type      TEXT NOT NULL,
    tool_name            TEXT,
    status               TEXT,
    content              TEXT NOT NULL,
    metadata_json        TEXT,
    tags_json            TEXT,
    payload_json         TEXT,
    created_at           TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_checkpoints_tenant_session_time
    ON session_checkpoints (tenant_id, project_id, session_id, created_at);

CREATE INDEX IF NOT EXISTS idx_pg_checkpoints_tenant_parent
    ON session_checkpoints (tenant_id, project_id, parent_checkpoint_id);

CREATE INDEX IF NOT EXISTS idx_pg_checkpoints_created
    ON session_checkpoints (created_at);

CREATE INDEX IF NOT EXISTS idx_pg_checkpoints_tenant_created
    ON session_checkpoints (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS circuit_breakers (
    tenant_id               TEXT NOT NULL DEFAULT 'default-tenant' REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    project_id              TEXT NOT NULL DEFAULT 'default-project',
    name                    TEXT NOT NULL,
    state                   TEXT NOT NULL DEFAULT 'CLOSED' CHECK (state IN ('CLOSED', 'OPEN', 'HALF_OPEN')),
    failure_count           INTEGER NOT NULL DEFAULT 0,
    success_count           INTEGER NOT NULL DEFAULT 0,
    half_open_success_count INTEGER NOT NULL DEFAULT 0,
    last_failure_at         TEXT,
    last_success_at         TEXT,
    opened_at               TEXT,
    half_opened_at          TEXT,
    last_error              TEXT,
    last_response_time_ms   DOUBLE PRECISION,
    updated_at              TEXT NOT NULL,
    PRIMARY KEY (tenant_id, project_id, name)
);

CREATE INDEX IF NOT EXISTS idx_pg_circuits_state
    ON circuit_breakers (state);

CREATE TABLE IF NOT EXISTS metric_observations (
    id            BIGSERIAL PRIMARY KEY,
    tenant_id     TEXT NOT NULL DEFAULT 'default-tenant' REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    project_id    TEXT NOT NULL DEFAULT 'default-project',
    metric_name   TEXT NOT NULL,
    value         DOUBLE PRECISION NOT NULL,
    recorded_at   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_metric_obs_tenant_metric_time
    ON metric_observations (tenant_id, project_id, metric_name, recorded_at);

CREATE INDEX IF NOT EXISTS idx_pg_metric_obs_tenant_metric_id
    ON metric_observations (tenant_id, project_id, metric_name, id);

CREATE INDEX IF NOT EXISTS idx_pg_metric_obs_tenant_id
    ON metric_observations (tenant_id, id);

CREATE INDEX IF NOT EXISTS idx_pg_metric_obs_recorded
    ON metric_observations (recorded_at);

CREATE TABLE IF NOT EXISTS metric_baselines (
    tenant_id         TEXT NOT NULL DEFAULT 'default-tenant' REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    project_id        TEXT NOT NULL DEFAULT 'default-project',
    metric_name       TEXT NOT NULL,
    ema_mean          DOUBLE PRECISION NOT NULL,
    ema_variance      DOUBLE PRECISION NOT NULL,
    observation_count INTEGER NOT NULL DEFAULT 0,
    status            TEXT NOT NULL DEFAULT 'learning' CHECK (status IN ('learning', 'active', 'degraded')),
    winsorized_count  INTEGER NOT NULL DEFAULT 0,
    outlier_window    TEXT NOT NULL DEFAULT '',
    first_observed_at TEXT NOT NULL,
    last_observed_at  TEXT NOT NULL,
    window_size       INTEGER NOT NULL DEFAULT 20,
    updated_at        TEXT NOT NULL,
    PRIMARY KEY (tenant_id, project_id, metric_name)
);

CREATE TABLE IF NOT EXISTS api_keys (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    key_hash     TEXT NOT NULL UNIQUE,
    prefix       TEXT NOT NULL,
    name         TEXT NOT NULL,
    is_active    BOOLEAN NOT NULL DEFAULT TRUE,
    expires_at   TEXT,
    scopes_json  TEXT,
    created_at   TEXT NOT NULL,
    last_used_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_pg_api_keys_hash ON api_keys(key_hash);
CREATE INDEX IF NOT EXISTS idx_pg_api_keys_tenant ON api_keys(tenant_id);

CREATE TABLE IF NOT EXISTS webhooks (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    url         TEXT NOT NULL,
    secret      TEXT NOT NULL,
    events_json TEXT NOT NULL,
    is_active   BOOLEAN NOT NULL DEFAULT TRUE,
    created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_webhooks_tenant ON webhooks(tenant_id);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id            TEXT PRIMARY KEY,
    webhook_id    TEXT NOT NULL,
    tenant_id     TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    event         TEXT NOT NULL,
    status_code   INTEGER,
    success       BOOLEAN NOT NULL DEFAULT FALSE,
    attempt       INTEGER NOT NULL DEFAULT 1,
    error_message TEXT,
    delivered_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_webhook_deliveries_tenant ON webhook_deliveries(tenant_id, delivered_at DESC);
CREATE INDEX IF NOT EXISTS idx_pg_webhook_deliveries_delivered ON webhook_deliveries(delivered_at);

CREATE TABLE IF NOT EXISTS call_logs (
    id               BIGSERIAL PRIMARY KEY,
    tenant_id        TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    project_id       TEXT NOT NULL,
    env              TEXT NOT NULL,
    tool_name        TEXT NOT NULL,
    success          BOOLEAN NOT NULL DEFAULT TRUE,
    response_time_ms DOUBLE PRECISION,
    error_code       TEXT,
    called_at        TEXT NOT NULL,
    month_key        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pg_call_logs_tenant ON call_logs(tenant_id, month_key);
CREATE INDEX IF NOT EXISTS idx_pg_call_logs_month ON call_logs(month_key);
CREATE INDEX IF NOT EXISTS idx_pg_call_logs_tool ON call_logs(tenant_id, tool_name);
CREATE INDEX IF NOT EXISTS idx_pg_call_logs_called ON call_logs(called_at);
CREATE INDEX IF NOT EXISTS idx_pg_call_logs_tenant_id ON call_logs(tenant_id, id);

CREATE TABLE IF NOT EXISTS call_log_hourly_rollup (
    tenant_id         TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    tool_name         TEXT NOT NULL,
    hour              TEXT NOT NULL,
    calls             INTEGER NOT NULL DEFAULT 0,
    errors            INTEGER NOT NULL DEFAULT 0,
    total_response_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
    ${LATENCY_HISTOGRAM_COLUMN_DEFS_PG},
    PRIMARY KEY (tenant_id, tool_name, hour)
);

CREATE INDEX IF NOT EXISTS idx_pg_call_log_rollup_hour ON call_log_hourly_rollup(hour);
CREATE INDEX IF NOT EXISTS idx_pg_call_log_rollup_tenant_hour ON call_log_hourly_rollup(tenant_id, hour);

CREATE TABLE IF NOT EXISTS tenant_monthly_quotas (
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    month_key TEXT NOT NULL,
    count     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, month_key)
);

CREATE INDEX IF NOT EXISTS idx_pg_tenant_monthly_quotas_month ON tenant_monthly_quotas(month_key);

CREATE TABLE IF NOT EXISTS rate_limit_buckets (
    tenant_id    TEXT PRIMARY KEY,
    window_start BIGINT NOT NULL,
    count        INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_pg_rate_limit_buckets_window ON rate_limit_buckets(window_start);

CREATE TABLE IF NOT EXISTS admin_audit_logs (
    id          TEXT PRIMARY KEY,
    action      TEXT NOT NULL,
    tenant_id   TEXT,
    details     TEXT,
    ip_address  TEXT,
    created_at  TEXT NOT NULL,
    prev_hash   TEXT NOT NULL DEFAULT '',
    entry_hash  TEXT NOT NULL DEFAULT '',
    chain_seq   BIGSERIAL
);

CREATE INDEX IF NOT EXISTS idx_pg_audit_logs_created ON admin_audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_pg_audit_logs_chain_seq ON admin_audit_logs(chain_seq DESC);

CREATE TABLE IF NOT EXISTS audit_chain_checkpoints (
    id                     TEXT PRIMARY KEY,
    last_pruned_id         TEXT NOT NULL,
    last_pruned_created_at TEXT NOT NULL,
    last_pruned_entry_hash TEXT NOT NULL,
    pruned_count           INTEGER NOT NULL DEFAULT 0,
    prev_checkpoint_hash   TEXT NOT NULL DEFAULT 'GENESIS',
    checkpoint_hash        TEXT NOT NULL,
    hmac_signature         TEXT NOT NULL DEFAULT '',
    updated_at             TEXT NOT NULL
);
`;

export const POSTGRES_MIGRATIONS: readonly PostgresMigration[] = [
    {
        version: "001_legacy_tenant_backfill",
        description:
            "Upgrade legacy single-tenant PostgreSQL circuit_breakers and metric_baselines via copy-and-rename preserving rows",
        async up(exec) {
            const cbColsRes = await exec.query<{ column_name: string }>(
                `SELECT column_name FROM information_schema.columns WHERE table_name = $1`,
                ["circuit_breakers"]
            );
            const cbCols = new Set(cbColsRes.rows.map((r) => r.column_name));
            if (cbCols.size > 0 && !cbCols.has("tenant_id")) {
                const sel = (name: string, fallbackSql: string) =>
                    cbCols.has(name) ? name : `${fallbackSql} AS ${name}`;
                await exec.query(`
                    CREATE TABLE circuit_breakers_v2 (
                        tenant_id               TEXT NOT NULL DEFAULT 'default-tenant',
                        project_id              TEXT NOT NULL DEFAULT 'default-project',
                        name                    TEXT NOT NULL,
                        state                   TEXT NOT NULL DEFAULT 'CLOSED' CHECK (state IN ('CLOSED', 'OPEN', 'HALF_OPEN')),
                        failure_count           INTEGER NOT NULL DEFAULT 0,
                        success_count           INTEGER NOT NULL DEFAULT 0,
                        half_open_success_count INTEGER NOT NULL DEFAULT 0,
                        last_failure_at         TEXT,
                        last_success_at         TEXT,
                        opened_at               TEXT,
                        half_opened_at          TEXT,
                        last_error              TEXT,
                        last_response_time_ms   DOUBLE PRECISION,
                        updated_at              TEXT NOT NULL,
                        PRIMARY KEY (tenant_id, project_id, name)
                    )
                `);
                await exec.query(`
                    INSERT INTO circuit_breakers_v2 (
                        tenant_id, project_id, name, state, failure_count, success_count,
                        half_open_success_count, last_failure_at, last_success_at, opened_at,
                        half_opened_at, last_error, last_response_time_ms, updated_at
                    )
                    SELECT
                        'default-tenant',
                        ${cbCols.has("project_id") ? "COALESCE(project_id, 'default-project')" : "'default-project'"},
                        name,
                        ${sel("state", "'CLOSED'")},
                        ${sel("failure_count", "0")},
                        ${sel("success_count", "0")},
                        ${sel("half_open_success_count", "0")},
                        ${sel("last_failure_at", "NULL")},
                        ${sel("last_success_at", "NULL")},
                        ${sel("opened_at", "NULL")},
                        ${sel("half_opened_at", "NULL")},
                        ${sel("last_error", "NULL")},
                        ${sel("last_response_time_ms", "NULL")},
                        ${sel("updated_at", "CURRENT_TIMESTAMP::text")}
                    FROM circuit_breakers
                `);
                await exec.query(`DROP TABLE circuit_breakers`);
                await exec.query(`ALTER TABLE circuit_breakers_v2 RENAME TO circuit_breakers`);
            }

            const mbColsRes = await exec.query<{ column_name: string }>(
                `SELECT column_name FROM information_schema.columns WHERE table_name = $1`,
                ["metric_baselines"]
            );
            const mbCols = new Set(mbColsRes.rows.map((r) => r.column_name));
            if (mbCols.size > 0 && !mbCols.has("tenant_id")) {
                const sel = (name: string, fallbackSql: string) =>
                    mbCols.has(name) ? name : `${fallbackSql} AS ${name}`;
                await exec.query(`
                    CREATE TABLE metric_baselines_v2 (
                        tenant_id         TEXT NOT NULL DEFAULT 'default-tenant',
                        project_id        TEXT NOT NULL DEFAULT 'default-project',
                        metric_name       TEXT NOT NULL,
                        ema_mean          DOUBLE PRECISION NOT NULL,
                        ema_variance      DOUBLE PRECISION NOT NULL,
                        observation_count INTEGER NOT NULL DEFAULT 0,
                        status            TEXT NOT NULL DEFAULT 'learning' CHECK (status IN ('learning', 'active', 'degraded')),
                        winsorized_count  INTEGER NOT NULL DEFAULT 0,
                        first_observed_at TEXT NOT NULL,
                        last_observed_at  TEXT NOT NULL,
                        window_size       INTEGER NOT NULL DEFAULT 20,
                        updated_at        TEXT NOT NULL,
                        PRIMARY KEY (tenant_id, project_id, metric_name)
                    )
                `);
                await exec.query(`
                    INSERT INTO metric_baselines_v2 (
                        tenant_id, project_id, metric_name, ema_mean, ema_variance,
                        observation_count, status, winsorized_count, first_observed_at,
                        last_observed_at, window_size, updated_at
                    )
                    SELECT
                        'default-tenant',
                        ${mbCols.has("project_id") ? "COALESCE(project_id, 'default-project')" : "'default-project'"},
                        metric_name,
                        ${sel("ema_mean", "0")},
                        ${sel("ema_variance", "0")},
                        ${sel("observation_count", "0")},
                        ${sel("status", "'learning'")},
                        ${sel("winsorized_count", "0")},
                        ${sel("first_observed_at", "CURRENT_TIMESTAMP::text")},
                        ${sel("last_observed_at", "CURRENT_TIMESTAMP::text")},
                        ${sel("window_size", "20")},
                        ${sel("updated_at", "CURRENT_TIMESTAMP::text")}
                    FROM metric_baselines
                `);
                await exec.query(`DROP TABLE metric_baselines`);
                await exec.query(`ALTER TABLE metric_baselines_v2 RENAME TO metric_baselines`);
            }
        },
    },
    {
        version: "3.2.0",
        description:
            "Enterprise control plane PostgreSQL schema with key expiry/scopes, webhook deliveries, circuit telemetry, retention indexes, and rate limit buckets",
        async up(exec) {
            await exec.query(POSTGRES_SCHEMA_SQL);
        },
    },
    {
        version: "3.2.1_tenant_foreign_keys",
        description:
            "Ensure tenant_id ON DELETE CASCADE foreign keys exist across all tenant-owned PostgreSQL tables",
        async up(exec) {
            const targetTables = [
                "session_checkpoints",
                "circuit_breakers",
                "metric_observations",
                "metric_baselines",
                "call_logs",
                "webhook_deliveries",
            ];
            for (const tbl of targetTables) {
                const fkRes = await exec.query<{ constraint_name: string }>(
                    `SELECT constraint_name FROM information_schema.table_constraints
                     WHERE table_name = $1 AND constraint_type = 'FOREIGN KEY'`,
                    [tbl]
                );
                if (fkRes.rows.some((r) => r.constraint_name?.includes("tenant"))) {
                    continue;
                }
                const colRes = await exec.query<{ column_name: string }>(
                    `SELECT column_name FROM information_schema.columns WHERE table_name = $1 AND column_name = 'tenant_id'`,
                    [tbl]
                );
                if (colRes.rows.length === 0) continue;
                await exec.query(
                    `INSERT INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at)
                     SELECT DISTINCT tenant_id, tenant_id, 'free', 1000, 'active', CURRENT_TIMESTAMP::text
                     FROM ${tbl}
                     WHERE tenant_id IS NOT NULL
                     ON CONFLICT (tenant_id) DO NOTHING`
                );
                const constraintName = `fk_${tbl}_tenant`;
                const hasNamed = fkRes.rows.some((r) => r.constraint_name === constraintName);
                if (!hasNamed) {
                    await exec.query(
                        `DO $$ BEGIN
                            IF NOT EXISTS (SELECT 1 FROM information_schema.table_constraints WHERE constraint_name = '${constraintName}') THEN
                                ALTER TABLE ${tbl} ADD CONSTRAINT ${constraintName} FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE;
                            END IF;
                        END $$;`
                    );
                }
            }
        },
    },
    {
        version: "3.2.2_encrypt_webhook_secrets",
        description:
            "Encrypt existing plaintext webhooks.secret rows at rest when AGENTGUARD_WEBHOOK_KEK is configured",
        async up(exec) {
            if (hasWebhookEncryptionKey()) {
                await migrateWebhookSecretsPostgres(exec);
            }
        },
    },
    {
        version: "3.2.3_sliding_outlier_window",
        description:
            "Add outlier_window column to metric_baselines for sliding-window outlier ratio degradation",
        async up(exec) {
            await exec.query(
                `ALTER TABLE metric_baselines ADD COLUMN IF NOT EXISTS outlier_window TEXT NOT NULL DEFAULT ''`
            );
        },
    },
    {
        version: "3.2.4_audit_log_hash_chain",
        description: "Add SHA-256 prev_hash/entry_hash chaining columns to admin_audit_logs",
        async up(exec) {
            await exec.query(
                `ALTER TABLE admin_audit_logs ADD COLUMN IF NOT EXISTS prev_hash TEXT NOT NULL DEFAULT ''`
            );
            await exec.query(
                `ALTER TABLE admin_audit_logs ADD COLUMN IF NOT EXISTS entry_hash TEXT NOT NULL DEFAULT ''`
            );
        },
    },
    {
        version: "3.2.5_audit_chain_checkpoints",
        description:
            "Add audit_chain_checkpoints table to store signed genesis anchors across retention pruning",
        async up(exec) {
            await exec.query(`
                CREATE TABLE IF NOT EXISTS audit_chain_checkpoints (
                    id                     TEXT PRIMARY KEY,
                    last_pruned_id         TEXT NOT NULL,
                    last_pruned_created_at TEXT NOT NULL,
                    last_pruned_entry_hash TEXT NOT NULL,
                    pruned_count           INTEGER NOT NULL DEFAULT 0,
                    prev_checkpoint_hash   TEXT NOT NULL DEFAULT 'GENESIS',
                    checkpoint_hash        TEXT NOT NULL,
                    hmac_signature         TEXT NOT NULL DEFAULT '',
                    updated_at             TEXT NOT NULL
                )
            `);
        },
    },
    {
        version: "3.2.6_tenant_monthly_quotas",
        description:
            "Create atomic tenant_monthly_quotas counter table and backfill counts from existing call_logs",
        async up(exec) {
            await exec.query(`
                CREATE TABLE IF NOT EXISTS tenant_monthly_quotas (
                    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
                    month_key TEXT NOT NULL,
                    count     INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (tenant_id, month_key)
                )
            `);
            await exec.query(`
                INSERT INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at)
                SELECT DISTINCT tenant_id, tenant_id, 'free', 1000, 'suspended', '${new Date().toISOString()}'
                FROM call_logs
                WHERE tenant_id IS NOT NULL AND tenant_id <> ''
                ON CONFLICT (tenant_id) DO NOTHING
            `);
            await exec.query(`
                INSERT INTO tenant_monthly_quotas (tenant_id, month_key, count)
                SELECT tenant_id, month_key, COUNT(*)::int
                FROM call_logs
                GROUP BY tenant_id, month_key
                ON CONFLICT (tenant_id, month_key) DO UPDATE SET
                    count = GREATEST(tenant_monthly_quotas.count, EXCLUDED.count)
            `);
        },
    },
    {
        version: "3.2.7_metric_obs_trim_index",
        description:
            "Add covering (tenant_id, project_id, metric_name, id) index on metric_observations to eliminate sort during cap trimming",
        async up(exec) {
            await exec.query(`
                CREATE INDEX IF NOT EXISTS idx_pg_metric_obs_tenant_metric_id
                    ON metric_observations (tenant_id, project_id, metric_name, id)
            `);
        },
    },
    {
        version: "3.2.8_call_log_hourly_rollup",
        description:
            "Create call_log_hourly_rollup table and backfill historical hourly call/error/latency rollups from call_logs",
        async up(exec) {
            await exec.query(`
                CREATE TABLE IF NOT EXISTS call_log_hourly_rollup (
                    tenant_id         TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
                    tool_name         TEXT NOT NULL,
                    hour              TEXT NOT NULL,
                    calls             INTEGER NOT NULL DEFAULT 0,
                    errors            INTEGER NOT NULL DEFAULT 0,
                    total_response_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
                    PRIMARY KEY (tenant_id, tool_name, hour)
                )
            `);
            await exec.query(
                `CREATE INDEX IF NOT EXISTS idx_pg_call_log_rollup_hour ON call_log_hourly_rollup(hour)`
            );
            await exec.query(
                `CREATE INDEX IF NOT EXISTS idx_pg_call_log_rollup_tenant_hour ON call_log_hourly_rollup(tenant_id, hour)`
            );
            await exec.query(`
                INSERT INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at)
                SELECT DISTINCT tenant_id, tenant_id, 'free', 1000, 'suspended', '${new Date().toISOString()}'
                FROM call_logs
                WHERE tenant_id IS NOT NULL AND tenant_id <> ''
                ON CONFLICT (tenant_id) DO NOTHING
            `);
            await exec.query(`
                INSERT INTO call_log_hourly_rollup (tenant_id, tool_name, hour, calls, errors, total_response_ms)
                SELECT
                    tenant_id,
                    tool_name,
                    SUBSTRING(called_at FROM 1 FOR 13) AS hour,
                    COUNT(*)::int AS calls,
                    SUM(CASE WHEN NOT success THEN 1 ELSE 0 END)::int AS errors,
                    COALESCE(SUM(COALESCE(response_time_ms, 0)), 0)::double precision AS total_response_ms
                FROM call_logs
                WHERE LENGTH(called_at) >= 13
                GROUP BY tenant_id, tool_name, SUBSTRING(called_at FROM 1 FOR 13)
                ON CONFLICT (tenant_id, tool_name, hour) DO UPDATE SET
                    calls = GREATEST(call_log_hourly_rollup.calls, EXCLUDED.calls),
                    errors = GREATEST(call_log_hourly_rollup.errors, EXCLUDED.errors),
                    total_response_ms = GREATEST(call_log_hourly_rollup.total_response_ms, EXCLUDED.total_response_ms)
            `);
        },
    },
    {
        version: "3.2.9_quota_month_index",
        description: "Add month_key index on tenant_monthly_quotas for indexed >13-month retention pruning",
        async up(exec) {
            await exec.query(
                `CREATE INDEX IF NOT EXISTS idx_pg_tenant_monthly_quotas_month ON tenant_monthly_quotas(month_key)`
            );
        },
    },
    {
        version: "3.3.0_per_tenant_caps_indexes",
        description:
            "Add covering per-tenant trim indexes on session_checkpoints, metric_observations, and call_logs",
        async up(exec) {
            await exec.query(
                `CREATE INDEX IF NOT EXISTS idx_pg_checkpoints_tenant_created ON session_checkpoints (tenant_id, created_at)`
            );
            await exec.query(
                `CREATE INDEX IF NOT EXISTS idx_pg_metric_obs_tenant_id ON metric_observations (tenant_id, id)`
            );
            await exec.query(
                `CREATE INDEX IF NOT EXISTS idx_pg_call_logs_tenant_id ON call_logs (tenant_id, id)`
            );
        },
    },
    {
        version: "3.3.1_pg_audit_chain_seq",
        description:
            "Add monotonic chain_seq BIGSERIAL column to admin_audit_logs for concurrent hash chain ordering",
        async up(exec) {
            await exec.query(`ALTER TABLE admin_audit_logs ADD COLUMN IF NOT EXISTS chain_seq BIGSERIAL`);
            await exec.query(
                `CREATE INDEX IF NOT EXISTS idx_pg_audit_logs_chain_seq ON admin_audit_logs(chain_seq DESC)`
            );
        },
    },
    {
        version: "3.3.2_reencrypt_webhook_secrets_aad",
        description:
            "Upgrade legacy enc:v1 and plaintext webhooks.secret rows to AAD-bound enc:v2 ciphertext",
        async up(exec) {
            if (hasWebhookEncryptionKey()) {
                await migrateWebhookSecretsPostgres(exec);
            }
        },
    },
    {
        version: "3.3.3_call_log_latency_histogram",
        description:
            "Add latency histogram bucket columns (h_0..h_22) to call_log_hourly_rollup and backfill from call_logs",
        async up(exec) {
            const addColsSql = LATENCY_HISTOGRAM_COLUMNS.map(
                (col) => `ADD COLUMN IF NOT EXISTS ${col} BIGINT NOT NULL DEFAULT 0`
            ).join(", ");
            await exec.query(`ALTER TABLE call_log_hourly_rollup ${addColsSql}`);
            const backfillSelectExprs = LATENCY_HISTOGRAM_COLUMNS.map((_, idx) =>
                buildLatencyHistogramBackfillExprSql(idx, "postgres")
            ).join(", ");
            const conflictMaxUpdates = LATENCY_HISTOGRAM_COLUMNS.map(
                (c) => `${c} = GREATEST(call_log_hourly_rollup.${c}, EXCLUDED.${c})`
            ).join(", ");
            await exec.query(
                `INSERT INTO call_log_hourly_rollup (
                    tenant_id, tool_name, hour, calls, errors, total_response_ms,
                    ${LATENCY_HISTOGRAM_COLUMNS.join(", ")}
                 )
                 SELECT
                    tenant_id,
                    tool_name,
                    SUBSTRING(called_at FROM 1 FOR 13) AS hour,
                    COUNT(*)::int AS calls,
                    SUM(CASE WHEN success THEN 0 ELSE 1 END)::int AS errors,
                    COALESCE(SUM(COALESCE(response_time_ms, 0)), 0) AS total_response_ms,
                    ${backfillSelectExprs}
                 FROM call_logs
                 WHERE length(called_at) >= 13
                 GROUP BY tenant_id, tool_name, SUBSTRING(called_at FROM 1 FOR 13)
                 ON CONFLICT (tenant_id, tool_name, hour) DO UPDATE SET
                    ${conflictMaxUpdates}`
            );
        },
    },
];

export class PostgresConnectionPool {
    private connected = false;
    private schemaReady = false;
    private connectionString: string;
    private maxPoolSize: number;
    private pool: PgQueryExecutor;
    private lastError?: string;

    constructor(connectionString?: string, maxPoolSize: number = 20, customPool?: PgQueryExecutor) {
        this.connectionString =
            connectionString ||
            process.env.DATABASE_URL ||
            process.env.POSTGRES_URL ||
            "postgres://localhost:5432/agentguard";
        this.maxPoolSize = parseEnvInt("PG_POOL_MAX", maxPoolSize, 1, 200);

        if (customPool) {
            this.pool = customPool;
        } else {
            const sslMode = (process.env.PGSSLMODE || "").toLowerCase();
            const useSsl =
                process.env.DATABASE_SSL === "true" ||
                (sslMode !== "" && sslMode !== "disable") ||
                /sslmode=(require|verify-ca|verify-full|no-verify)/i.test(this.connectionString);

            const config: PoolConfig = {
                connectionString: this.connectionString,
                max: this.maxPoolSize,
                idleTimeoutMillis: 30_000,
                connectionTimeoutMillis: 5_000,
                statement_timeout: parseEnvInt("PG_STATEMENT_TIMEOUT_MS", 15_000, 500, 300_000),
                query_timeout: parseEnvInt("PG_QUERY_TIMEOUT_MS", 15_000, 500, 300_000),
                ...(useSsl
                    ? {
                          ssl: {
                              rejectUnauthorized:
                                  process.env.DATABASE_SSL_REJECT_UNAUTHORIZED !== "false" &&
                                  sslMode !== "no-verify",
                          },
                      }
                    : {}),
            };
            const pgPool = new Pool(config);
            pgPool.on("error", (err) => {
                this.connected = false;
                this.lastError = err instanceof Error ? err.message : String(err);
                console.error("[AgentGuard] PostgreSQL pool error:", this.lastError);
            });
            this.pool = pgPool;
        }
    }

    async queryDirect<R extends QueryResultRow = Record<string, unknown>>(
        text: string,
        values?: unknown[]
    ): Promise<{ rows: R[]; rowCount?: number | null }> {
        return this.pool.query<R>(text, values);
    }

    async query<R extends QueryResultRow = Record<string, unknown>>(
        text: string,
        values?: unknown[]
    ): Promise<{ rows: R[]; rowCount?: number | null }> {
        if (!this.connected) {
            const ok = await this.connect();
            if (!ok) {
                throw new Error(this.lastError || "PostgreSQL connection pool is offline");
            }
        }
        return this.pool.query<R>(text, values);
    }

    hasTransactionalClients(): boolean {
        return typeof this.pool.connect === "function";
    }

    async runInTransactionDirect<T>(
        fn: (executor: Pick<PgQueryExecutor, "query">) => Promise<T>
    ): Promise<T> {
        if (typeof this.pool.connect === "function") {
            const client = await this.pool.connect();
            try {
                await client.query("BEGIN");
                const result = await fn(client);
                await client.query("COMMIT");
                return result;
            } catch (err) {
                await client.query("ROLLBACK").catch(() => {});
                throw err;
            } finally {
                client.release();
            }
        }

        return fn(this.pool);
    }

    async runInTransaction<T>(fn: (executor: Pick<PgQueryExecutor, "query">) => Promise<T>): Promise<T> {
        if (!this.connected) {
            const ok = await this.connect();
            if (!ok) {
                throw new Error(this.lastError || "PostgreSQL connection pool is offline");
            }
        }

        return this.runInTransactionDirect(fn);
    }

    /**
     * Attempts a non-blocking session-level PostgreSQL advisory lock on a single checked-out client.
     * Returns `{ acquired: false }` immediately if another replica holds the lock.
     */
    async withSessionAdvisoryLock<T>(
        key1: number,
        key2: number,
        fn: (executor: Pick<PgQueryExecutor, "query">) => Promise<T>
    ): Promise<{ acquired: true; result: T } | { acquired: false }> {
        if (!this.connected) {
            const ok = await this.connect();
            if (!ok) {
                throw new Error(this.lastError || "PostgreSQL connection pool is offline");
            }
        }

        if (typeof this.pool.connect === "function") {
            const client = await this.pool.connect();
            try {
                const lockRes = await client.query<{ locked: boolean }>(
                    "SELECT pg_try_advisory_lock($1, $2) AS locked",
                    [key1, key2]
                );
                if (!lockRes.rows[0]?.locked) {
                    return { acquired: false };
                }
                try {
                    const result = await fn(client);
                    return { acquired: true, result };
                } finally {
                    await client.query("SELECT pg_advisory_unlock($1, $2)", [key1, key2]).catch(() => {});
                }
            } finally {
                client.release();
            }
        }

        const lockRes = await this.pool.query<{ locked: boolean }>(
            "SELECT pg_try_advisory_lock($1, $2) AS locked",
            [key1, key2]
        );
        if (!lockRes.rows[0]?.locked) {
            return { acquired: false };
        }
        try {
            const result = await fn(this.pool);
            return { acquired: true, result };
        } finally {
            await this.pool.query("SELECT pg_advisory_unlock($1, $2)", [key1, key2]).catch(() => {});
        }
    }

    async connect(): Promise<boolean> {
        try {
            await this.pool.query("SELECT 1");
            if (!this.schemaReady) {
                await runPostgresMigrations(this, POSTGRES_MIGRATIONS);
                this.schemaReady = true;
            }
            if (hasWebhookEncryptionKey()) {
                await migrateWebhookSecretsPostgres(this.pool);
            }
            this.connected = true;
            this.lastError = undefined;
            return true;
        } catch (err) {
            this.connected = false;
            this.lastError = err instanceof Error ? err.message : String(err);
            return false;
        }
    }

    async checkHealth(): Promise<IDatabaseHealth> {
        const start = performance.now();
        try {
            await this.pool.query("SELECT 1");
            this.connected = true;
            this.lastError = undefined;
            const latency_ms = Number((performance.now() - start).toFixed(2));
            return {
                healthy: true,
                backend: "postgres",
                connection_pooled: true,
                latency_ms,
            };
        } catch (err) {
            this.connected = false;
            this.lastError = err instanceof Error ? err.message : String(err);
            const latency_ms = Number((performance.now() - start).toFixed(2));
            return {
                healthy: false,
                backend: "postgres",
                connection_pooled: true,
                latency_ms,
                error: this.lastError || "PostgreSQL connection pool offline",
            };
        }
    }

    async reconnect(): Promise<boolean> {
        this.connected = false;
        this.schemaReady = false;
        return this.connect();
    }

    async close(): Promise<void> {
        this.connected = false;
        if (this.pool.end) {
            await this.pool.end();
        }
    }

    isConnected(): boolean {
        return this.connected;
    }

    getLastError(): string | undefined {
        return this.lastError;
    }
}

// ===========================================================================
// 1. PostgresCircuitBreakerRepository
// ===========================================================================

export class PostgresCircuitBreakerRepository implements ICircuitBreakerRepository {
    private cache = new Map<string, PgTimedCacheEntry<CircuitRow>>();

    constructor(private pool: PostgresConnectionPool) {}

    private getCacheKey(tid: string, pid: string, name: string): string {
        return `${tid}:${pid}:${name}`;
    }

    private getCached(key: string): CircuitRow | null | undefined {
        const ttlMs = getPgL1CacheTtlMs();
        if (ttlMs <= 0) {
            this.cache.clear();
            return undefined;
        }
        const entry = this.cache.get(key);
        if (!entry) return undefined;
        if (Date.now() - entry.cachedAt > ttlMs) {
            this.cache.delete(key);
            return undefined;
        }
        return entry.row;
    }

    private setCached(key: string, row: CircuitRow | null): void {
        const ttlMs = getPgL1CacheTtlMs();
        if (ttlMs <= 0) return;
        if (this.cache.size >= MAX_PG_L1_CACHE_SIZE && !this.cache.has(key)) {
            const oldest = this.cache.keys().next().value;
            if (oldest) this.cache.delete(oldest);
        }
        this.cache.set(key, { row, cachedAt: Date.now() });
    }

    clearCache(): void {
        this.cache.clear();
    }

    async get(name: string, tenantId?: string, projectId?: string): Promise<CircuitRow | undefined> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const key = this.getCacheKey(tid, pid, name);

        const cached = this.getCached(key);
        if (cached !== undefined) {
            return cached ?? undefined;
        }

        const res = await this.pool.query<CircuitRow>(
            `SELECT tenant_id, project_id, name, state, failure_count, success_count, half_open_success_count,
                    last_failure_at, last_success_at, opened_at, half_opened_at,
                    last_error, last_response_time_ms, updated_at
             FROM circuit_breakers
             WHERE tenant_id = $1 AND project_id = $2 AND name = $3`,
            [tid, pid, name]
        );
        const row = res.rows[0];
        this.setCached(key, row ?? null);
        return row;
    }

    async upsert(
        name: string,
        data: Partial<CircuitRow>,
        tenantId?: string,
        projectId?: string
    ): Promise<void> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const key = this.getCacheKey(tid, pid, name);
        const now = new Date().toISOString();

        const merged = await this.pool.runInTransaction(async (exec) => {
            const forUpdateSuffix = this.pool.hasTransactionalClients() ? " FOR UPDATE" : "";
            const existingRes = await exec.query<CircuitRow>(
                `SELECT tenant_id, project_id, name, state, failure_count, success_count, half_open_success_count,
                        last_failure_at, last_success_at, opened_at, half_opened_at,
                        last_error, last_response_time_ms, updated_at
                 FROM circuit_breakers
                 WHERE tenant_id = $1 AND project_id = $2 AND name = $3${forUpdateSuffix}`,
                [tid, pid, name]
            );
            const existing = existingRes.rows[0];
            if (!existing) {
                const maxCircuits = parseEnvInt("MAX_CIRCUITS_PER_TENANT", 1000, 1);
                const countRes = await exec.query<{ cnt: string | number }>(
                    `SELECT COUNT(*)::int AS cnt FROM circuit_breakers WHERE tenant_id = $1`,
                    [tid]
                );
                const cnt = Number(countRes.rows[0]?.cnt ?? 0);
                if (cnt >= maxCircuits) {
                    throw new CircuitLimitError(tid, maxCircuits);
                }
            }
            const nextRow: CircuitRow = Object.assign(
                {
                    tenant_id: tid,
                    project_id: pid,
                    name,
                    state: "CLOSED" as const,
                    failure_count: 0,
                    success_count: 0,
                    half_open_success_count: 0,
                    last_failure_at: null,
                    last_success_at: null,
                    opened_at: null,
                    half_opened_at: null,
                    last_error: null,
                    last_response_time_ms: null,
                    updated_at: now,
                },
                existing ?? {},
                data,
                { updated_at: now, tenant_id: tid, project_id: pid }
            );

            await exec.query(
                `INSERT INTO circuit_breakers
                    (tenant_id, project_id, name, state, failure_count, success_count, half_open_success_count,
                     last_failure_at, last_success_at, opened_at, half_opened_at,
                     last_error, last_response_time_ms, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
                 ON CONFLICT (tenant_id, project_id, name) DO UPDATE SET
                    state                   = EXCLUDED.state,
                    failure_count           = EXCLUDED.failure_count,
                    success_count           = EXCLUDED.success_count,
                    half_open_success_count = EXCLUDED.half_open_success_count,
                    last_failure_at         = EXCLUDED.last_failure_at,
                    last_success_at         = EXCLUDED.last_success_at,
                    opened_at               = EXCLUDED.opened_at,
                    half_opened_at          = EXCLUDED.half_opened_at,
                    last_error              = EXCLUDED.last_error,
                    last_response_time_ms   = EXCLUDED.last_response_time_ms,
                    updated_at              = EXCLUDED.updated_at`,
                [
                    tid,
                    pid,
                    name,
                    nextRow.state,
                    nextRow.failure_count,
                    nextRow.success_count,
                    nextRow.half_open_success_count ?? 0,
                    nextRow.last_failure_at,
                    nextRow.last_success_at,
                    nextRow.opened_at,
                    nextRow.half_opened_at,
                    nextRow.last_error ?? null,
                    nextRow.last_response_time_ms ?? null,
                    nextRow.updated_at,
                ]
            );
            return nextRow;
        });

        this.setCached(key, merged);
    }

    async recordResultAtomic(params: AtomicCircuitRecordParams): Promise<AtomicCircuitRecordResult> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(params.tenantId, params.projectId);
        const key = this.getCacheKey(tid, pid, params.name);

        const result = await this.pool.runInTransaction(async (exec) => {
            const forUpdateSuffix = this.pool.hasTransactionalClients() ? " FOR UPDATE" : "";
            const existingRes = await exec.query<CircuitRow>(
                `SELECT tenant_id, project_id, name, state, failure_count, success_count, half_open_success_count,
                        last_failure_at, last_success_at, opened_at, half_opened_at,
                        last_error, last_response_time_ms, updated_at
                 FROM circuit_breakers
                 WHERE tenant_id = $1 AND project_id = $2 AND name = $3${forUpdateSuffix}`,
                [tid, pid, params.name]
            );
            const existing = existingRes.rows[0];
            if (!existing) {
                const maxCircuits = parseEnvInt("MAX_CIRCUITS_PER_TENANT", 1000, 1);
                const countRes = await exec.query<{ cnt: string | number }>(
                    `SELECT COUNT(*)::int AS cnt FROM circuit_breakers WHERE tenant_id = $1`,
                    [tid]
                );
                const cnt = Number(countRes.rows[0]?.cnt ?? 0);
                if (cnt >= maxCircuits) {
                    throw new CircuitLimitError(tid, maxCircuits);
                }
            }
            const computed = computeNextCircuitRow(existing, {
                tenant_id: tid,
                project_id: pid,
                name: params.name,
                success: params.success,
                error_message: params.error_message,
                response_time_ms: params.response_time_ms,
                failureThreshold: params.failureThreshold,
                successThreshold: params.successThreshold,
            });
            const r = computed.row;

            await exec.query(
                `INSERT INTO circuit_breakers
                    (tenant_id, project_id, name, state, failure_count, success_count, half_open_success_count,
                     last_failure_at, last_success_at, opened_at, half_opened_at,
                     last_error, last_response_time_ms, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
                 ON CONFLICT (tenant_id, project_id, name) DO UPDATE SET
                    state                   = EXCLUDED.state,
                    failure_count           = EXCLUDED.failure_count,
                    success_count           = EXCLUDED.success_count,
                    half_open_success_count = EXCLUDED.half_open_success_count,
                    last_failure_at         = EXCLUDED.last_failure_at,
                    last_success_at         = EXCLUDED.last_success_at,
                    opened_at               = EXCLUDED.opened_at,
                    half_opened_at          = EXCLUDED.half_opened_at,
                    last_error              = EXCLUDED.last_error,
                    last_response_time_ms   = EXCLUDED.last_response_time_ms,
                    updated_at              = EXCLUDED.updated_at`,
                [
                    tid,
                    pid,
                    params.name,
                    r.state,
                    r.failure_count,
                    r.success_count,
                    r.half_open_success_count ?? 0,
                    r.last_failure_at,
                    r.last_success_at,
                    r.opened_at,
                    r.half_opened_at,
                    r.last_error ?? null,
                    r.last_response_time_ms ?? null,
                    r.updated_at,
                ]
            );

            return computed;
        });

        this.setCached(key, result.row);
        return result;
    }

    async tryTransitionOpenToHalfOpen(
        name: string,
        cooldownSeconds: number,
        tenantId?: string,
        projectId?: string
    ): Promise<AtomicCircuitTransitionResult> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const key = this.getCacheKey(tid, pid, name);
        const now = new Date().toISOString();
        const cutoffIso = new Date(Date.now() - cooldownSeconds * 1000).toISOString();

        const updatedRes = await this.pool.query<CircuitRow>(
            `UPDATE circuit_breakers
             SET state = 'HALF_OPEN', half_opened_at = $4, half_open_success_count = 0, updated_at = $4
             WHERE tenant_id = $1 AND project_id = $2 AND name = $3
               AND state = 'OPEN' AND opened_at IS NOT NULL AND opened_at <= $5
             RETURNING *`,
            [tid, pid, name, now, cutoffIso]
        );

        if (updatedRes.rows.length > 0) {
            const row = updatedRes.rows[0];
            this.setCached(key, row);
            return { transitioned: true, row };
        }

        this.cache.delete(key);
        const current = await this.get(name, tid, pid);
        return { transitioned: false, row: current };
    }

    async tryRecoverStaleHalfOpen(
        name: string,
        halfOpenTimeoutSeconds: number,
        tenantId?: string,
        projectId?: string
    ): Promise<AtomicCircuitTransitionResult> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const key = this.getCacheKey(tid, pid, name);
        const now = new Date().toISOString();
        const cutoffIso = new Date(Date.now() - halfOpenTimeoutSeconds * 1000).toISOString();

        const updatedRes = await this.pool.query<CircuitRow>(
            `UPDATE circuit_breakers
             SET state = 'OPEN', opened_at = $4, half_opened_at = NULL, half_open_success_count = 0, updated_at = $4
             WHERE tenant_id = $1 AND project_id = $2 AND name = $3
               AND state = 'HALF_OPEN' AND half_opened_at IS NOT NULL AND half_opened_at <= $5
             RETURNING *`,
            [tid, pid, name, now, cutoffIso]
        );

        if (updatedRes.rows.length > 0) {
            const row = updatedRes.rows[0];
            this.setCached(key, row);
            return { transitioned: true, row };
        }

        this.cache.delete(key);
        const current = await this.get(name, tid, pid);
        return { transitioned: false, row: current };
    }

    async resetCircuit(
        name: string,
        resetCounters: boolean = false,
        tenantId?: string,
        projectId?: string
    ): Promise<AtomicCircuitResetResult> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const key = this.getCacheKey(tid, pid, name);
        const now = new Date().toISOString();

        const result = await this.pool.runInTransaction(async (exec) => {
            const forUpdate = this.pool.hasTransactionalClients() ? " FOR UPDATE" : "";
            const existingRes = await exec.query<CircuitRow>(
                `SELECT * FROM circuit_breakers
                 WHERE tenant_id = $1 AND project_id = $2 AND name = $3${forUpdate}`,
                [tid, pid, name]
            );
            const existing = existingRes.rows[0];
            if (!existing) {
                return { found: false } as AtomicCircuitResetResult;
            }
            const updatedRes = await exec.query<CircuitRow>(
                `UPDATE circuit_breakers
                 SET state = 'CLOSED',
                     failure_count = 0,
                     half_open_success_count = 0,
                     success_count = ${resetCounters ? "0" : "success_count"},
                     opened_at = NULL,
                     half_opened_at = NULL,
                     last_error = NULL,
                     updated_at = $4
                 WHERE tenant_id = $1 AND project_id = $2 AND name = $3
                 RETURNING *`,
                [tid, pid, name, now]
            );
            const row = updatedRes.rows[0] ?? {
                ...existing,
                state: "CLOSED" as const,
                failure_count: 0,
                half_open_success_count: 0,
                ...(resetCounters ? { success_count: 0 } : {}),
                opened_at: null,
                half_opened_at: null,
                last_error: null,
                updated_at: now,
            };
            return {
                found: true,
                previousState: existing.state,
                row,
            };
        });

        if (result.found && result.row) {
            this.setCached(key, result.row);
        } else {
            this.cache.delete(key);
        }
        return result;
    }

    async getAll(tenantId?: string, projectId?: string): Promise<CircuitRow[]> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const res = await this.pool.query<CircuitRow>(
            `SELECT * FROM circuit_breakers
             WHERE tenant_id = $1 AND project_id = $2
             ORDER BY name ASC`,
            [tid, pid]
        );
        return res.rows;
    }

    async getAllAcrossTenants(tenantId?: string, projectId?: string): Promise<CircuitRow[]> {
        if (tenantId && tenantId !== "all") {
            if (projectId) {
                const res = await this.pool.query<CircuitRow>(
                    `SELECT * FROM circuit_breakers WHERE tenant_id = $1 AND project_id = $2 ORDER BY name ASC`,
                    [tenantId, projectId]
                );
                return res.rows;
            }
            const res = await this.pool.query<CircuitRow>(
                `SELECT * FROM circuit_breakers WHERE tenant_id = $1 ORDER BY project_id ASC, name ASC`,
                [tenantId]
            );
            return res.rows;
        }
        const res = await this.pool.query<CircuitRow>(
            `SELECT * FROM circuit_breakers ORDER BY tenant_id ASC, project_id ASC, name ASC`
        );
        return res.rows;
    }

    async getStateCounts(): Promise<{ state: string; cnt: number }[]> {
        try {
            const res = await this.pool.query<{ state: string; cnt: string | number }>(
                `SELECT state, COUNT(*)::int AS cnt FROM circuit_breakers GROUP BY state`
            );
            return res.rows.map((r) => ({ state: r.state, cnt: Number(r.cnt) }));
        } catch {
            return [];
        }
    }

    async delete(name: string, tenantId?: string, projectId?: string): Promise<void> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        this.cache.delete(this.getCacheKey(tid, pid, name));
        await this.pool.query(
            `DELETE FROM circuit_breakers WHERE tenant_id = $1 AND project_id = $2 AND name = $3`,
            [tid, pid, name]
        );
    }
}

// ===========================================================================
// 2. PostgresBaselineRepository
// ===========================================================================

export class PostgresBaselineRepository implements IBaselineRepository {
    private cache = new Map<string, PgTimedCacheEntry<BaselineRow>>();

    constructor(private pool: PostgresConnectionPool) {}

    private getCacheKey(tid: string, pid: string, name: string): string {
        return `${tid}:${pid}:${name}`;
    }

    private getCached(key: string): BaselineRow | null | undefined {
        const ttlMs = getPgL1CacheTtlMs();
        if (ttlMs <= 0) {
            this.cache.clear();
            return undefined;
        }
        const entry = this.cache.get(key);
        if (!entry) return undefined;
        if (Date.now() - entry.cachedAt > ttlMs) {
            this.cache.delete(key);
            return undefined;
        }
        return entry.row;
    }

    private setCached(key: string, row: BaselineRow | null): void {
        const ttlMs = getPgL1CacheTtlMs();
        if (ttlMs <= 0) return;
        if (this.cache.size >= MAX_PG_L1_CACHE_SIZE && !this.cache.has(key)) {
            const oldest = this.cache.keys().next().value;
            if (oldest) this.cache.delete(oldest);
        }
        this.cache.set(key, { row, cachedAt: Date.now() });
    }

    clearCache(): void {
        this.cache.clear();
    }

    async recordObservation(
        metricName: string,
        value: number,
        tenantId?: string,
        projectId?: string
    ): Promise<void> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const cap = parseEnvInt("MAX_OBSERVATIONS_PER_METRIC", 1000, 1);
        const tenantCap = parseEnvInt("MAX_OBSERVATIONS_PER_TENANT", 5000, 1);

        await this.pool.runInTransaction(async (exec) => {
            await exec.query(
                `INSERT INTO metric_observations (tenant_id, project_id, metric_name, value, recorded_at)
                 VALUES ($1, $2, $3, $4, $5)`,
                [tid, pid, metricName, value, new Date().toISOString()]
            );
            await exec.query(
                `DELETE FROM metric_observations
                 WHERE id IN (
                    SELECT id FROM metric_observations
                    WHERE tenant_id = $1 AND project_id = $2 AND metric_name = $3
                    ORDER BY id DESC OFFSET $4
                 )`,
                [tid, pid, metricName, cap]
            );
            await exec.query(
                `DELETE FROM metric_observations
                 WHERE id IN (
                    SELECT id FROM metric_observations
                    WHERE tenant_id = $1
                    ORDER BY id DESC OFFSET $2
                 )`,
                [tid, tenantCap]
            );
        });
    }

    async get(metricName: string, tenantId?: string, projectId?: string): Promise<BaselineRow | undefined> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const key = this.getCacheKey(tid, pid, metricName);

        const cached = this.getCached(key);
        if (cached !== undefined) {
            return cached ?? undefined;
        }

        const res = await this.pool.query<BaselineRow>(
            `SELECT * FROM metric_baselines
             WHERE tenant_id = $1 AND project_id = $2 AND metric_name = $3`,
            [tid, pid, metricName]
        );
        const row = res.rows[0];
        this.setCached(key, row ?? null);
        return row;
    }

    async upsert(
        metricName: string,
        data: Partial<BaselineRow>,
        tenantId?: string,
        projectId?: string
    ): Promise<void> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const key = this.getCacheKey(tid, pid, metricName);
        const now = new Date().toISOString();

        const merged = await this.pool.runInTransaction(async (exec) => {
            const forUpdateSuffix = this.pool.hasTransactionalClients() ? " FOR UPDATE" : "";
            const existingRes = await exec.query<BaselineRow>(
                `SELECT * FROM metric_baselines
                 WHERE tenant_id = $1 AND project_id = $2 AND metric_name = $3${forUpdateSuffix}`,
                [tid, pid, metricName]
            );
            const existing = existingRes.rows[0];
            if (!existing) {
                const maxBaselines = parseEnvInt("MAX_BASELINES_PER_TENANT", 1000, 1);
                const countRes = await exec.query<{ cnt: string | number }>(
                    `SELECT COUNT(*)::int AS cnt FROM metric_baselines WHERE tenant_id = $1`,
                    [tid]
                );
                const cnt = Number(countRes.rows[0]?.cnt ?? 0);
                if (cnt >= maxBaselines) {
                    throw new BaselineLimitError(tid, maxBaselines);
                }
            }
            const nextRow: BaselineRow = Object.assign(
                {
                    tenant_id: tid,
                    project_id: pid,
                    metric_name: metricName,
                    ema_mean: 0,
                    ema_variance: 0,
                    observation_count: 0,
                    status: "learning" as const,
                    winsorized_count: 0,
                    outlier_window: "",
                    first_observed_at: now,
                    last_observed_at: now,
                    window_size: 20,
                    updated_at: now,
                },
                existing ?? {},
                data,
                { updated_at: now, tenant_id: tid, project_id: pid }
            );

            await exec.query(
                `INSERT INTO metric_baselines
                    (tenant_id, project_id, metric_name, ema_mean, ema_variance, observation_count,
                     status, winsorized_count, outlier_window, first_observed_at, last_observed_at, window_size, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
                 ON CONFLICT (tenant_id, project_id, metric_name) DO UPDATE SET
                    ema_mean          = EXCLUDED.ema_mean,
                    ema_variance      = EXCLUDED.ema_variance,
                    observation_count = EXCLUDED.observation_count,
                    status            = EXCLUDED.status,
                    winsorized_count  = EXCLUDED.winsorized_count,
                    outlier_window    = EXCLUDED.outlier_window,
                    last_observed_at  = EXCLUDED.last_observed_at,
                    window_size       = EXCLUDED.window_size,
                    updated_at        = EXCLUDED.updated_at`,
                [
                    tid,
                    pid,
                    metricName,
                    nextRow.ema_mean,
                    nextRow.ema_variance,
                    nextRow.observation_count,
                    nextRow.status,
                    nextRow.winsorized_count,
                    nextRow.outlier_window ?? "",
                    nextRow.first_observed_at,
                    nextRow.last_observed_at,
                    nextRow.window_size,
                    nextRow.updated_at,
                ]
            );
            return nextRow;
        });

        this.setCached(key, merged);
    }

    async recordAndUpdateBaselineAtomic(
        params: AtomicBaselineUpdateParams
    ): Promise<AtomicBaselineUpdateResult> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(params.tenantId, params.projectId);
        const key = this.getCacheKey(tid, pid, params.metricName);

        const cap = parseEnvInt("MAX_OBSERVATIONS_PER_METRIC", 1000, 1);
        const tenantCap = parseEnvInt("MAX_OBSERVATIONS_PER_TENANT", 5000, 1);
        const result = await this.pool.runInTransaction(async (exec) => {
            const forUpdateSuffix = this.pool.hasTransactionalClients() ? " FOR UPDATE" : "";
            const existingRes = await exec.query<BaselineRow>(
                `SELECT * FROM metric_baselines
                 WHERE tenant_id = $1 AND project_id = $2 AND metric_name = $3${forUpdateSuffix}`,
                [tid, pid, params.metricName]
            );
            const existing = existingRes.rows[0];
            if (!existing) {
                const maxBaselines = parseEnvInt("MAX_BASELINES_PER_TENANT", 1000, 1);
                const countRes = await exec.query<{ cnt: string | number }>(
                    `SELECT COUNT(*)::int AS cnt FROM metric_baselines WHERE tenant_id = $1`,
                    [tid]
                );
                const cnt = Number(countRes.rows[0]?.cnt ?? 0);
                if (cnt >= maxBaselines) {
                    throw new BaselineLimitError(tid, maxBaselines);
                }
            }

            const now = new Date().toISOString();
            await exec.query(
                `INSERT INTO metric_observations (tenant_id, project_id, metric_name, value, recorded_at)
                 VALUES ($1, $2, $3, $4, $5)`,
                [tid, pid, params.metricName, params.value, now]
            );
            await exec.query(
                `DELETE FROM metric_observations
                 WHERE id IN (
                    SELECT id FROM metric_observations
                    WHERE tenant_id = $1 AND project_id = $2 AND metric_name = $3
                    ORDER BY id DESC OFFSET $4
                 )`,
                [tid, pid, params.metricName, cap]
            );
            await exec.query(
                `DELETE FROM metric_observations
                 WHERE id IN (
                    SELECT id FROM metric_observations
                    WHERE tenant_id = $1
                    ORDER BY id DESC OFFSET $2
                 )`,
                [tid, tenantCap]
            );

            const computed = computeNextBaselineRow(existing, {
                ...params,
                tenant_id: tid,
                project_id: pid,
                now,
            });
            const r = computed.row;

            await exec.query(
                `INSERT INTO metric_baselines
                    (tenant_id, project_id, metric_name, ema_mean, ema_variance, observation_count,
                     status, winsorized_count, outlier_window, first_observed_at, last_observed_at, window_size, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
                 ON CONFLICT (tenant_id, project_id, metric_name) DO UPDATE SET
                    ema_mean          = EXCLUDED.ema_mean,
                    ema_variance      = EXCLUDED.ema_variance,
                    observation_count = EXCLUDED.observation_count,
                    status            = EXCLUDED.status,
                    winsorized_count  = EXCLUDED.winsorized_count,
                    outlier_window    = EXCLUDED.outlier_window,
                    last_observed_at  = EXCLUDED.last_observed_at,
                    window_size       = EXCLUDED.window_size,
                    updated_at        = EXCLUDED.updated_at`,
                [
                    tid,
                    pid,
                    params.metricName,
                    r.ema_mean,
                    r.ema_variance,
                    r.observation_count,
                    r.status,
                    r.winsorized_count,
                    r.outlier_window ?? "",
                    r.first_observed_at,
                    r.last_observed_at,
                    r.window_size,
                    r.updated_at,
                ]
            );
            return computed;
        });

        this.setCached(key, result.row);
        return result;
    }

    async reset(
        metricName: string,
        hardDelete: boolean = false,
        tenantId?: string,
        projectId?: string
    ): Promise<void> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const key = this.getCacheKey(tid, pid, metricName);

        await this.pool.query(
            `DELETE FROM metric_observations WHERE tenant_id = $1 AND project_id = $2 AND metric_name = $3`,
            [tid, pid, metricName]
        );

        if (hardDelete) {
            this.cache.delete(key);
            await this.pool.query(
                `DELETE FROM metric_baselines WHERE tenant_id = $1 AND project_id = $2 AND metric_name = $3`,
                [tid, pid, metricName]
            );
        } else {
            const now = new Date().toISOString();
            const existing = await this.get(metricName, tid, pid);
            if (existing) {
                this.setCached(key, {
                    ...existing,
                    ema_mean: 0,
                    ema_variance: 0,
                    observation_count: 0,
                    status: "learning",
                    winsorized_count: 0,
                    outlier_window: "",
                    updated_at: now,
                });
            }
            await this.pool.query(
                `UPDATE metric_baselines
                 SET ema_mean = 0, ema_variance = 0, observation_count = 0, status = 'learning', winsorized_count = 0, outlier_window = '', updated_at = $1
                 WHERE tenant_id = $2 AND project_id = $3 AND metric_name = $4`,
                [now, tid, pid, metricName]
            );
        }
    }

    async getRecentObservations(
        metricName: string,
        limit: number,
        tenantId?: string,
        projectId?: string
    ): Promise<ObservationRow[]> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);

        const res = await this.pool.query<ObservationRow>(
            `SELECT id, tenant_id, project_id, metric_name, value, recorded_at
             FROM metric_observations
             WHERE tenant_id = $1 AND project_id = $2 AND metric_name = $3
             ORDER BY recorded_at DESC
             LIMIT $4`,
            [tid, pid, metricName, limit]
        );
        return res.rows;
    }

    async getObservationCount(metricName: string, tenantId?: string, projectId?: string): Promise<number> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);

        const res = await this.pool.query<{ count: string | number }>(
            `SELECT COUNT(*)::int AS count
             FROM metric_observations
             WHERE tenant_id = $1 AND project_id = $2 AND metric_name = $3`,
            [tid, pid, metricName]
        );
        return Number(res.rows[0]?.count ?? 0);
    }

    async checkpointExists(
        sessionId: string,
        checkpointId: string,
        tenantId?: string,
        projectId?: string
    ): Promise<boolean> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const res = await this.pool.query(
            `SELECT 1 FROM session_checkpoints
             WHERE tenant_id = $1 AND project_id = $2 AND session_id = $3 AND checkpoint_id = $4
             LIMIT 1`,
            [tid, pid, sessionId, checkpointId]
        );
        return res.rows.length > 0;
    }

    async getStats(
        tenantId?: string,
        projectId?: string
    ): Promise<{ total_metrics_tracked: number; confident_baselines: number }> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);

        const res = await this.pool.query<{ total: string | number; confident: string | number | null }>(
            `SELECT
                COUNT(*)::int AS total,
                COALESCE(SUM(CASE WHEN observation_count >= window_size THEN 1 ELSE 0 END), 0)::int AS confident
             FROM metric_baselines
             WHERE tenant_id = $1 AND project_id = $2`,
            [tid, pid]
        );
        return {
            total_metrics_tracked: Number(res.rows[0]?.total ?? 0),
            confident_baselines: Number(res.rows[0]?.confident ?? 0),
        };
    }
}

// ===========================================================================
// 3. PostgresCausalTraceRepository
// ===========================================================================

interface PgCheckpointRow {
    checkpoint_id: string;
    tenant_id: string;
    project_id: string;
    session_id: string;
    parent_checkpoint_id: string | null;
    checkpoint_type: string;
    tool_name: string | null;
    status: string | null;
    content: string;
    metadata_json: string | null;
    tags_json: string | null;
    payload_json: string | null;
    created_at: string;
}

function parsePgParentEvicted(payloadJson: string | null | undefined): boolean {
    if (!payloadJson) return false;
    try {
        const parsed = JSON.parse(payloadJson);
        return Boolean(parsed && typeof parsed === "object" && parsed.parent_evicted === true);
    } catch {
        return false;
    }
}

function mapPgRowToEntry(row: PgCheckpointRow): CheckpointEntry {
    let metadata: Record<string, unknown> | undefined;
    let tags: string[] | undefined;

    if (row.metadata_json) {
        try {
            metadata = JSON.parse(row.metadata_json);
        } catch {
            /* ignore */
        }
    }
    if (row.tags_json) {
        try {
            tags = JSON.parse(row.tags_json);
        } catch {
            /* ignore */
        }
    }
    const parentEvicted = parsePgParentEvicted(row.payload_json);

    return {
        id: row.checkpoint_id,
        session_id: row.session_id,
        checkpoint_type: row.checkpoint_type as CheckpointEntry["checkpoint_type"],
        ...(row.tool_name ? { tool_name: row.tool_name } : {}),
        ...(row.status ? { status: row.status } : {}),
        content: row.content,
        metadata,
        tags,
        parent_checkpoint_id: row.parent_checkpoint_id,
        ...(parentEvicted ? { parent_evicted: true } : {}),
        created_at: row.created_at,
    };
}

export class PostgresCausalTraceRepository implements ICausalTraceRepository {
    constructor(private pool: PostgresConnectionPool) {}

    async append<T extends object>(
        sessionId: string,
        record: T,
        tenantId?: string,
        projectId?: string
    ): Promise<void> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const entry = record as Partial<CheckpointEntry> & { checkpoint_id?: string; payload?: unknown };
        const checkpointId = entry.id || entry.checkpoint_id || crypto.randomUUID();

        const count = await this.countRecords(sessionId, tid, pid);
        const sessionCap = getMaxCheckpointsPerSession();
        const tenantCap = getMaxCheckpointsPerTenant();
        await this.pool.runInTransaction(async (exec) => {
            await exec.query(
                `INSERT INTO session_checkpoints (
                    checkpoint_id, tenant_id, project_id, session_id, parent_checkpoint_id,
                    checkpoint_type, tool_name, status, content, metadata_json, tags_json,
                    payload_json, created_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
                [
                    checkpointId,
                    tid,
                    pid,
                    sessionId,
                    entry.parent_checkpoint_id ?? null,
                    entry.checkpoint_type ?? "reasoning",
                    entry.tool_name ?? null,
                    entry.status ?? null,
                    entry.content ?? "",
                    entry.metadata ? JSON.stringify(entry.metadata) : null,
                    entry.tags ? JSON.stringify(entry.tags) : null,
                    entry.payload ? JSON.stringify(entry.payload) : null,
                    entry.created_at ?? new Date().toISOString(),
                ]
            );
            const evictOldestFromPgSession = async (keepCount: number): Promise<void> => {
                const evictRes = await exec.query<{ checkpoint_id: string }>(
                    `SELECT checkpoint_id FROM session_checkpoints
                     WHERE tenant_id = $1 AND project_id = $2 AND session_id = $3
                     ORDER BY created_at DESC, checkpoint_id DESC OFFSET $4`,
                    [tid, pid, sessionId, keepCount]
                );
                const evictedIds = evictRes.rows.map((r) => r.checkpoint_id);
                if (evictedIds.length === 0) return;

                const childrenRes = await exec.query<{ checkpoint_id: string; payload_json: string | null }>(
                    `SELECT checkpoint_id, payload_json FROM session_checkpoints
                     WHERE tenant_id = $1 AND project_id = $2 AND parent_checkpoint_id = ANY($3::text[])`,
                    [tid, pid, evictedIds]
                );
                for (const child of childrenRes.rows) {
                    let payloadObj: Record<string, unknown> = {};
                    if (child.payload_json) {
                        try {
                            const parsed = JSON.parse(child.payload_json);
                            if (parsed && typeof parsed === "object") payloadObj = parsed;
                        } catch {
                            /* ignore */
                        }
                    }
                    payloadObj.parent_evicted = true;
                    await exec.query(
                        `UPDATE session_checkpoints SET payload_json = $1 WHERE checkpoint_id = $2`,
                        [JSON.stringify(payloadObj), child.checkpoint_id]
                    );
                }

                await exec.query(`DELETE FROM session_checkpoints WHERE checkpoint_id = ANY($1::text[])`, [
                    evictedIds,
                ]);
                recordSessionEviction(tid, pid, sessionId);
            };

            if (count + 1 > sessionCap) {
                await evictOldestFromPgSession(sessionCap);
            }
            const tenantCountRes = await exec.query<{ count: string | number }>(
                `SELECT COUNT(*)::int AS count FROM session_checkpoints WHERE tenant_id = $1`,
                [tid]
            );
            let remaining = Number(tenantCountRes.rows[0]?.count ?? 0);
            if (remaining > tenantCap) {
                const sessRes = await exec.query<{
                    project_id: string;
                    session_id: string;
                    cnt: string | number;
                }>(
                    `SELECT project_id, session_id, COUNT(*)::int AS cnt
                     FROM session_checkpoints
                     WHERE tenant_id = $1
                     GROUP BY project_id, session_id
                     ORDER BY (CASE WHEN project_id = $2 AND session_id = $3 THEN 1 ELSE 0 END) ASC, MAX(created_at) ASC`,
                    [tid, pid, sessionId]
                );
                for (const sess of sessRes.rows) {
                    if (remaining <= tenantCap) break;
                    if (sess.project_id === pid && sess.session_id === sessionId) {
                        await evictOldestFromPgSession(tenantCap);
                        break;
                    }
                    const delRes = await exec.query(
                        `DELETE FROM session_checkpoints WHERE tenant_id = $1 AND project_id = $2 AND session_id = $3`,
                        [tid, sess.project_id, sess.session_id]
                    );
                    if ((delRes.rowCount ?? 0) > 0) {
                        recordSessionEviction(tid, sess.project_id, sess.session_id);
                        remaining -= Number(sess.cnt);
                    }
                }
            }
        });
    }

    async readAll<T = CheckpointEntry>(
        sessionId: string,
        tenantId?: string,
        projectId?: string
    ): Promise<T[]> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);

        const res = await this.pool.query<PgCheckpointRow>(
            `SELECT * FROM session_checkpoints
             WHERE tenant_id = $1 AND project_id = $2 AND session_id = $3
             ORDER BY created_at ASC`,
            [tid, pid, sessionId]
        );
        return res.rows.map((r) => mapPgRowToEntry(r) as unknown as T);
    }

    async queryHistory(options: QueryHistoryOptions): Promise<QueryHistoryResult> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(options.tenant_id, options.project_id);
        const {
            session_id,
            limit = 50,
            offset = 0,
            checkpoint_type,
            since_timestamp,
            until_timestamp,
            tags,
            tag_match = "all",
        } = options;

        let whereClause = `WHERE tenant_id = $1 AND project_id = $2 AND session_id = $3`;
        const params: unknown[] = [tid, pid, session_id];
        let idx = 4;

        if (checkpoint_type) {
            whereClause += ` AND checkpoint_type = $${idx++}`;
            params.push(checkpoint_type);
        }
        if (since_timestamp) {
            whereClause += ` AND created_at >= $${idx++}`;
            params.push(since_timestamp);
        }
        if (until_timestamp) {
            whereClause += ` AND created_at <= $${idx++}`;
            params.push(until_timestamp);
        }

        if (!tags || tags.length === 0) {
            const countRes = await this.pool.query<{ count: string | number }>(
                `SELECT COUNT(*)::int AS count FROM session_checkpoints ${whereClause}`,
                params
            );
            const totalFound = Number(countRes.rows[0]?.count ?? 0);

            let rows: PgCheckpointRow[];
            if (offset > 0) {
                const res = await this.pool.query<PgCheckpointRow>(
                    `SELECT * FROM session_checkpoints ${whereClause} ORDER BY created_at ASC LIMIT $${idx} OFFSET $${idx + 1}`,
                    [...params, limit, offset]
                );
                rows = res.rows;
            } else {
                const res = await this.pool.query<PgCheckpointRow>(
                    `SELECT * FROM session_checkpoints ${whereClause} ORDER BY created_at DESC LIMIT $${idx}`,
                    [...params, limit]
                );
                rows = [...res.rows].reverse();
            }

            const paginated = rows.map(mapPgRowToEntry);
            return {
                entries: paginated,
                totalFound,
                hasMore: offset > 0 ? offset + paginated.length < totalFound : totalFound > limit,
            };
        }

        const res = await this.pool.query<PgCheckpointRow>(
            `SELECT * FROM session_checkpoints ${whereClause} ORDER BY created_at ASC`,
            params
        );
        let entries = res.rows.map(mapPgRowToEntry);

        if (tag_match === "any") {
            entries = entries.filter((e) => e.tags && tags.some((t) => e.tags!.includes(t)));
        } else {
            entries = entries.filter((e) => e.tags && tags.every((t) => e.tags!.includes(t)));
        }

        const totalFound = entries.length;
        const paginated = offset > 0 ? entries.slice(offset, offset + limit) : entries.slice(-limit);
        return {
            entries: paginated,
            totalFound,
            hasMore: offset > 0 ? offset + paginated.length < totalFound : totalFound > limit,
        };
    }

    async getLineageForFailures(
        sessionId: string,
        failedCheckpointIds: string[],
        tenantId?: string,
        projectId?: string
    ): Promise<CheckpointEntry[]> {
        if (failedCheckpointIds.length === 0) return [];
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);

        const placeholders = failedCheckpointIds.map((_, i) => `$${i + 4}`).join(",");
        const query = `
            WITH RECURSIVE lineage(checkpoint_id, parent_checkpoint_id, depth) AS (
                SELECT checkpoint_id, parent_checkpoint_id, 0
                FROM session_checkpoints
                WHERE tenant_id = $1 AND project_id = $2 AND session_id = $3 AND checkpoint_id IN (${placeholders})

                UNION

                SELECT c.checkpoint_id, c.parent_checkpoint_id, l.depth + 1
                FROM session_checkpoints c
                JOIN lineage l ON c.checkpoint_id = l.parent_checkpoint_id
                WHERE l.parent_checkpoint_id IS NOT NULL AND l.depth < 100 AND c.tenant_id = $1 AND c.project_id = $2 AND c.session_id = $3
            )
            SELECT DISTINCT c.* FROM session_checkpoints c
            JOIN lineage l ON c.checkpoint_id = l.checkpoint_id
            ORDER BY c.created_at ASC
        `;

        const res = await this.pool.query<PgCheckpointRow>(query, [
            tid,
            pid,
            sessionId,
            ...failedCheckpointIds,
        ]);
        return res.rows.map(mapPgRowToEntry);
    }

    async countRecords(sessionId: string, tenantId?: string, projectId?: string): Promise<number> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);

        const res = await this.pool.query<{ count: string | number }>(
            `SELECT COUNT(*)::int AS count FROM session_checkpoints
             WHERE tenant_id = $1 AND project_id = $2 AND session_id = $3`,
            [tid, pid, sessionId]
        );
        return Number(res.rows[0]?.count ?? 0);
    }

    async checkpointExists(
        sessionId: string,
        checkpointId: string,
        tenantId?: string,
        projectId?: string
    ): Promise<boolean> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const res = await this.pool.query(
            `SELECT 1 FROM session_checkpoints
             WHERE tenant_id = $1 AND project_id = $2 AND session_id = $3 AND checkpoint_id = $4
             LIMIT 1`,
            [tid, pid, sessionId, checkpointId]
        );
        return res.rows.length > 0;
    }

    async getStats(
        tenantId?: string,
        projectId?: string
    ): Promise<{ total_sessions: number; total_checkpoints: number }> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);

        const res = await this.pool.query<{
            total_sessions: string | number;
            total_checkpoints: string | number;
        }>(
            `SELECT COUNT(DISTINCT session_id)::int AS total_sessions, COUNT(*)::int AS total_checkpoints
             FROM session_checkpoints
             WHERE tenant_id = $1 AND project_id = $2`,
            [tid, pid]
        );
        return {
            total_sessions: Number(res.rows[0]?.total_sessions ?? 0),
            total_checkpoints: Number(res.rows[0]?.total_checkpoints ?? 0),
        };
    }
}

// ===========================================================================
// 4. PostgresControlPlaneRepository
// ===========================================================================

export class PostgresControlPlaneRepository implements IControlPlaneRepository {
    constructor(private pool: PostgresConnectionPool) {}

    async verifyApiKeyByHash(keyHash: string): Promise<ControlPlaneVerifiedKey | null> {
        const res = await this.pool.query<ControlPlaneVerifiedKey>(
            `SELECT k.id AS key_id, k.tenant_id, t.plan, t.monthly_quota, t.status, k.expires_at, k.scopes_json
             FROM api_keys k
             JOIN tenants t ON k.tenant_id = t.tenant_id
             WHERE k.key_hash = $1 AND k.is_active = TRUE AND t.status = 'active'`,
            [keyHash]
        );
        return res.rows[0] ?? null;
    }

    async touchApiKeyLastUsed(keyId: string, usedAt: string): Promise<void> {
        try {
            await this.pool.query(`UPDATE api_keys SET last_used_at = $1 WHERE id = $2`, [usedAt, keyId]);
        } catch {
            /* non-fatal */
        }
    }

    async insertApiKey(record: {
        id: string;
        tenant_id: string;
        key_hash: string;
        prefix: string;
        name: string;
        expires_at: string | null;
        scopes_json: string | null;
        created_at: string;
    }): Promise<void> {
        await this.pool.query(
            `INSERT INTO api_keys (id, tenant_id, key_hash, prefix, name, is_active, expires_at, scopes_json, created_at)
             VALUES ($1, $2, $3, $4, $5, TRUE, $6, $7, $8)`,
            [
                record.id,
                record.tenant_id,
                record.key_hash,
                record.prefix,
                record.name,
                record.expires_at,
                record.scopes_json,
                record.created_at,
            ]
        );
    }

    async listApiKeys(tenant_id?: string): Promise<ControlPlaneApiKeyRow[]> {
        const res =
            tenant_id && tenant_id !== "all"
                ? await this.pool.query<ControlPlaneApiKeyRow & { is_active: boolean | number }>(
                      `SELECT id, tenant_id, key_hash, prefix, name, is_active, expires_at, scopes_json, created_at, last_used_at
                       FROM api_keys WHERE tenant_id = $1 ORDER BY created_at DESC`,
                      [tenant_id]
                  )
                : await this.pool.query<ControlPlaneApiKeyRow & { is_active: boolean | number }>(
                      `SELECT id, tenant_id, key_hash, prefix, name, is_active, expires_at, scopes_json, created_at, last_used_at
                       FROM api_keys ORDER BY created_at DESC`
                  );

        return res.rows.map((r) => ({
            id: r.id,
            tenant_id: r.tenant_id,
            key_hash: r.key_hash,
            prefix: r.prefix,
            name: r.name,
            is_active: Boolean(r.is_active),
            expires_at: r.expires_at || null,
            scopes_json: r.scopes_json || null,
            created_at: r.created_at,
            last_used_at: r.last_used_at || null,
        }));
    }

    async revokeApiKey(keyId: string): Promise<{ revoked: boolean; key_hash?: string }> {
        const res = await this.pool.query<{ key_hash: string }>(
            `UPDATE api_keys SET is_active = FALSE WHERE id = $1 AND is_active = TRUE RETURNING key_hash`,
            [keyId]
        );
        return {
            revoked: res.rows.length > 0,
            key_hash: res.rows[0]?.key_hash,
        };
    }

    async upsertTenant(record: {
        tenant_id: string;
        name: string;
        plan: "free" | "starter" | "pro" | "team";
        monthly_quota: number;
        created_at: string;
        email: string | null;
        notes: string | null;
    }): Promise<ControlPlaneTenantRecord> {
        const res = await this.pool.query<{
            tenant_id: string;
            name: string;
            plan: ControlPlaneTenantRecord["plan"];
            monthly_quota: string | number;
            status: ControlPlaneTenantRecord["status"];
            created_at: string;
            notes: string | null;
            email: string | null;
        }>(
            `INSERT INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at, email, notes)
             VALUES ($1, $2, $3, $4, 'active', $5, $6, $7)
             ON CONFLICT (tenant_id) DO UPDATE SET
                name = EXCLUDED.name,
                plan = EXCLUDED.plan,
                monthly_quota = EXCLUDED.monthly_quota,
                email = COALESCE(EXCLUDED.email, tenants.email),
                notes = COALESCE(EXCLUDED.notes, tenants.notes)
             RETURNING *`,
            [
                record.tenant_id,
                record.name,
                record.plan,
                record.monthly_quota,
                record.created_at,
                record.email,
                record.notes,
            ]
        );
        const row = res.rows[0];
        return {
            tenant_id: row.tenant_id,
            name: row.name,
            plan: row.plan,
            monthly_quota: Number(row.monthly_quota),
            status: row.status,
            created_at: row.created_at,
            notes: row.notes || null,
            email: row.email || null,
        };
    }

    async updateTenant(
        tenant_id: string,
        fields: {
            status: "active" | "suspended";
            plan: "free" | "starter" | "pro" | "team";
            monthly_quota: number;
            notes: string | null;
            email: string | null;
        }
    ): Promise<ControlPlaneTenantRecord | null> {
        const res = await this.pool.query<{
            tenant_id: string;
            name: string;
            plan: ControlPlaneTenantRecord["plan"];
            monthly_quota: string | number;
            status: ControlPlaneTenantRecord["status"];
            created_at: string;
            notes: string | null;
            email: string | null;
        }>(
            `UPDATE tenants
             SET status = $1, plan = $2, monthly_quota = $3, notes = $4, email = $5
             WHERE tenant_id = $6
             RETURNING *`,
            [fields.status, fields.plan, fields.monthly_quota, fields.notes, fields.email, tenant_id]
        );
        const row = res.rows[0];
        if (!row) return null;
        return {
            tenant_id: row.tenant_id,
            name: row.name,
            plan: row.plan,
            monthly_quota: Number(row.monthly_quota),
            status: row.status,
            created_at: row.created_at,
            notes: row.notes || null,
            email: row.email || null,
        };
    }

    async deleteTenantCascade(tenant_id: string): Promise<boolean> {
        return this.pool.runInTransaction(async (exec) => {
            await exec.query(`DELETE FROM call_logs WHERE tenant_id = $1`, [tenant_id]);
            await exec.query(`DELETE FROM call_log_hourly_rollup WHERE tenant_id = $1`, [tenant_id]);
            await exec.query(`DELETE FROM session_checkpoints WHERE tenant_id = $1`, [tenant_id]);
            await exec.query(`DELETE FROM circuit_breakers WHERE tenant_id = $1`, [tenant_id]);
            await exec.query(`DELETE FROM metric_observations WHERE tenant_id = $1`, [tenant_id]);
            await exec.query(`DELETE FROM metric_baselines WHERE tenant_id = $1`, [tenant_id]);
            await exec.query(`DELETE FROM webhook_deliveries WHERE tenant_id = $1`, [tenant_id]);
            await exec.query(`DELETE FROM webhooks WHERE tenant_id = $1`, [tenant_id]);
            await exec.query(`DELETE FROM api_keys WHERE tenant_id = $1`, [tenant_id]);
            await exec.query(`DELETE FROM tenant_monthly_quotas WHERE tenant_id = $1`, [tenant_id]);
            await exec.query(
                `DELETE FROM rate_limit_buckets WHERE tenant_id IN ($1, $2) OR tenant_id LIKE $3`,
                [tenant_id, `__proto:${tenant_id}`, `__quota:${tenant_id}:%`]
            );
            const res = await exec.query(`DELETE FROM tenants WHERE tenant_id = $1 RETURNING tenant_id`, [
                tenant_id,
            ]);
            return (res.rowCount ?? res.rows.length) > 0;
        });
    }

    async getTenant(tenant_id: string): Promise<ControlPlaneTenantRecord | null> {
        try {
            const res = await this.pool.query<{
                tenant_id: string;
                name: string;
                plan: ControlPlaneTenantRecord["plan"];
                monthly_quota: string | number;
                status: ControlPlaneTenantRecord["status"];
                created_at: string;
                notes: string | null;
                email: string | null;
            }>(`SELECT * FROM tenants WHERE tenant_id = $1`, [tenant_id]);
            const row = res.rows[0];
            if (!row) return null;
            return {
                tenant_id: row.tenant_id,
                name: row.name,
                plan: row.plan,
                monthly_quota: Number(row.monthly_quota),
                status: row.status,
                created_at: row.created_at,
                notes: row.notes || null,
                email: row.email || null,
            };
        } catch {
            return null;
        }
    }

    async listTenants(): Promise<ControlPlaneTenantRecord[]> {
        try {
            const res = await this.pool.query<{
                tenant_id: string;
                name: string;
                plan: ControlPlaneTenantRecord["plan"];
                monthly_quota: string | number;
                status: ControlPlaneTenantRecord["status"];
                created_at: string;
                notes: string | null;
                email: string | null;
            }>(`SELECT * FROM tenants ORDER BY created_at DESC`);
            return res.rows.map((row) => ({
                tenant_id: row.tenant_id,
                name: row.name,
                plan: row.plan,
                monthly_quota: Number(row.monthly_quota),
                status: row.status,
                created_at: row.created_at,
                notes: row.notes || null,
                email: row.email || null,
            }));
        } catch {
            return [];
        }
    }

    async consumeRateLimitUnit(
        tenant_id: string,
        windowStart: number,
        units: number,
        perMinuteLimit: number
    ): Promise<{ allowed: boolean; countAfter: number }> {
        const res = await this.pool.query<{ count: string | number }>(
            `INSERT INTO rate_limit_buckets (tenant_id, window_start, count)
             SELECT $1::text, $2::bigint, $3::integer WHERE $3::integer <= $4::integer
             ON CONFLICT (tenant_id) DO UPDATE SET
                window_start = EXCLUDED.window_start,
                count = CASE
                    WHEN rate_limit_buckets.window_start <> EXCLUDED.window_start THEN EXCLUDED.count
                    ELSE rate_limit_buckets.count + EXCLUDED.count
                END
             WHERE (CASE
                WHEN rate_limit_buckets.window_start <> EXCLUDED.window_start THEN EXCLUDED.count
                ELSE rate_limit_buckets.count + EXCLUDED.count
             END) <= $4::integer
             RETURNING count`,
            [tenant_id, windowStart, units, perMinuteLimit]
        );

        if (res.rows.length > 0) {
            return { allowed: true, countAfter: Number(res.rows[0].count) };
        }

        const existing = await this.pool.query<{ window_start: string | number; count: string | number }>(
            `SELECT window_start, count FROM rate_limit_buckets WHERE tenant_id = $1`,
            [tenant_id]
        );
        const row = existing.rows[0];
        const currentCount = row && Number(row.window_start) === windowStart ? Number(row.count) : 0;
        return { allowed: false, countAfter: currentCount };
    }

    async consumeMonthlyQuotaUnit(
        tenant_id: string,
        monthKey: string,
        units: number,
        monthlyQuota: number
    ): Promise<{ allowed: boolean; countAfter: number }> {
        if (units > monthlyQuota || monthlyQuota <= 0) {
            const curRes = await this.pool.query<{ count: string | number }>(
                `SELECT count FROM tenant_monthly_quotas WHERE tenant_id = $1 AND month_key = $2`,
                [tenant_id, monthKey]
            );
            return { allowed: false, countAfter: Number(curRes.rows[0]?.count ?? 0) };
        }
        const res = await this.pool.query<{ count: string | number }>(
            `INSERT INTO tenant_monthly_quotas (tenant_id, month_key, count)
             VALUES ($1, $2, $3)
             ON CONFLICT (tenant_id, month_key) DO UPDATE SET
                 count = tenant_monthly_quotas.count + EXCLUDED.count
             WHERE tenant_monthly_quotas.count + EXCLUDED.count <= $4
             RETURNING count`,
            [tenant_id, monthKey, units, monthlyQuota]
        );
        if (res.rows[0]) {
            return { allowed: true, countAfter: Number(res.rows[0].count) };
        }
        const curRes = await this.pool.query<{ count: string | number }>(
            `SELECT count FROM tenant_monthly_quotas WHERE tenant_id = $1 AND month_key = $2`,
            [tenant_id, monthKey]
        );
        return { allowed: false, countAfter: Number(curRes.rows[0]?.count ?? 0) };
    }

    async clearRateLimitBuckets(): Promise<void> {
        try {
            await this.pool.query(`DELETE FROM rate_limit_buckets`);
        } catch {
            /* ignore */
        }
    }

    async insertCallLog(entry: ControlPlaneCallLogInput): Promise<void> {
        const hour = entry.called_at.slice(0, 13);
        const errorInc = entry.success ? 0 : 1;
        const responseMs = entry.response_time_ms ?? 0;
        const safeToolName = normalizeRegisteredToolName(entry.tool_name);
        const histVec = buildHistogramInsertVector(entry.response_time_ms);
        const histPlaceholders = LATENCY_HISTOGRAM_COLUMNS.map((_, idx) => `$${6 + idx}`).join(", ");
        const rollupSql = `INSERT INTO call_log_hourly_rollup (
                tenant_id, tool_name, hour, calls, errors, total_response_ms,
                ${LATENCY_HISTOGRAM_COLUMNS.join(", ")}
             )
             VALUES ($1, $2, $3, 1, $4, $5, ${histPlaceholders})
             ON CONFLICT (tenant_id, tool_name, hour) DO UPDATE SET
                calls = call_log_hourly_rollup.calls + 1,
                errors = call_log_hourly_rollup.errors + EXCLUDED.errors,
                total_response_ms = call_log_hourly_rollup.total_response_ms + EXCLUDED.total_response_ms,
                ${LATENCY_HISTOGRAM_UPSERT_UPDATE_PG_SQL}`;
        const rollupParams = [entry.tenant_id, safeToolName, hour, errorInc, responseMs, ...histVec];

        if (!shouldPersistRawCallLog(entry.success)) {
            await this.pool.query(rollupSql, rollupParams);
            return;
        }

        const callTenantCap = parseEnvInt("MAX_CALL_LOGS_PER_TENANT", 5000, 1);
        await this.pool.runInTransaction(async (exec) => {
            await exec.query(rollupSql, rollupParams);
            await exec.query(
                `INSERT INTO call_logs (
                    tenant_id, project_id, env, tool_name, success, response_time_ms, error_code, called_at, month_key
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
                [
                    entry.tenant_id,
                    entry.project_id,
                    entry.env,
                    safeToolName,
                    entry.success,
                    entry.response_time_ms,
                    entry.error_code,
                    entry.called_at,
                    entry.month_key,
                ]
            );
            await exec.query(
                `DELETE FROM call_logs
                 WHERE id IN (
                    SELECT id FROM call_logs
                    WHERE tenant_id = $1
                    ORDER BY id DESC OFFSET $2
                 )`,
                [entry.tenant_id, callTenantCap]
            );
        });
    }

    async getMonthlyCallCount(tenant_id: string, month_key: string): Promise<number> {
        try {
            const res = await this.pool.query<{ cnt: string | number }>(
                `SELECT COUNT(*)::int AS cnt FROM call_logs WHERE tenant_id = $1 AND month_key = $2`,
                [tenant_id, month_key]
            );
            return Number(res.rows[0]?.cnt ?? 0);
        } catch {
            return 0;
        }
    }

    async getUsageStats(tenant_id: string, month_key: string): Promise<ControlPlaneUsageStats> {
        const isAll = tenant_id === "all";
        const hourStart = `${month_key}-01T00`;
        const hourEnd = `${month_key}-31T23`;
        const rollupWhere = isAll
            ? "WHERE hour >= $1 AND hour <= $2"
            : "WHERE tenant_id = $1 AND hour >= $2 AND hour <= $3";
        const rollupParams = isAll ? [hourStart, hourEnd] : [tenant_id, hourStart, hourEnd];
        const rawWhere = isAll ? "WHERE month_key = $1" : "WHERE tenant_id = $1 AND month_key = $2";
        const rawParams = isAll ? [month_key] : [tenant_id, month_key];

        try {
            const rollupSummaryRes = await this.pool.query<
                Record<string, string | number | null | undefined> & {
                    total_calls: string | number;
                    failed_calls: string | number;
                    total_response_ms: string | number;
                    first_hour: string | null;
                    last_hour: string | null;
                }
            >(
                `SELECT
                    COALESCE(SUM(calls), 0)::int AS total_calls,
                    COALESCE(SUM(errors), 0)::int AS failed_calls,
                    COALESCE(SUM(total_response_ms), 0)::double precision AS total_response_ms,
                    MIN(hour) AS first_hour,
                    MAX(hour) AS last_hour,
                    ${LATENCY_HISTOGRAM_SUM_SELECT_SQL}
                 FROM call_log_hourly_rollup ${rollupWhere}`,
                rollupParams
            );
            const rollupRow = rollupSummaryRes.rows[0];
            const totalCalls = Number(rollupRow?.total_calls || 0);
            const failedCalls = Number(rollupRow?.failed_calls || 0);
            const successfulCalls = Math.max(0, totalCalls - failedCalls);
            const avgResponseTimeMs =
                totalCalls > 0
                    ? Number((Number(rollupRow?.total_response_ms || 0) / totalCalls).toFixed(2))
                    : 0;

            const byToolRes = await this.pool.query<{ tool_name: string; count: string | number }>(
                `SELECT tool_name, SUM(calls)::int AS count FROM call_log_hourly_rollup ${rollupWhere} GROUP BY tool_name ORDER BY count DESC`,
                rollupParams
            );
            const errorRes = await this.pool.query<{ code: string; count: string | number }>(
                `SELECT error_code AS code, COUNT(*)::int AS count FROM call_logs ${rawWhere} AND error_code IS NOT NULL AND error_code != '' GROUP BY error_code ORDER BY count DESC`,
                rawParams
            );
            const dailyRes = await this.pool.query<{ date: string; count: string | number }>(
                `SELECT SUBSTRING(hour FROM 1 FOR 10) AS date, SUM(calls)::int AS count FROM call_log_hourly_rollup ${rollupWhere} GROUP BY SUBSTRING(hour FROM 1 FOR 10) ORDER BY date ASC`,
                rollupParams
            );
            const rawBoundsRes = await this.pool.query<{
                first_call_at: string | null;
                last_call_at: string | null;
            }>(
                `SELECT MIN(called_at) AS first_call_at, MAX(called_at) AS last_call_at FROM call_logs ${rawWhere}`,
                rawParams
            );
            const rawBounds = rawBoundsRes.rows[0];
            const histogramCounts = extractHistogramCounts(rollupRow);

            return {
                tenant_id,
                month: month_key,
                total_calls: totalCalls,
                successful_calls: successfulCalls,
                failed_calls: failedCalls,
                calls_by_tool: byToolRes.rows.map((r) => ({
                    tool_name: r.tool_name,
                    count: Number(r.count),
                })),
                avg_response_time_ms: avgResponseTimeMs,
                p50_response_time_ms: computeHistogramPercentile(histogramCounts, 50),
                p95_response_time_ms: computeHistogramPercentile(histogramCounts, 95),
                p99_response_time_ms: computeHistogramPercentile(histogramCounts, 99),
                error_codes: errorRes.rows.map((r) => ({ code: r.code, count: Number(r.count) })),
                daily_breakdown: dailyRes.rows.map((r) => ({ date: r.date, count: Number(r.count) })),
                first_call_at:
                    rawBounds?.first_call_at ||
                    (rollupRow?.first_hour ? `${rollupRow.first_hour}:00:00.000Z` : null),
                last_call_at:
                    rawBounds?.last_call_at ||
                    (rollupRow?.last_hour ? `${rollupRow.last_hour}:59:59.999Z` : null),
            };
        } catch {
            return {
                tenant_id,
                month: month_key,
                total_calls: 0,
                successful_calls: 0,
                failed_calls: 0,
                calls_by_tool: [],
                avg_response_time_ms: 0,
                p50_response_time_ms: 0,
                p95_response_time_ms: 0,
                p99_response_time_ms: 0,
                error_codes: [],
                daily_breakdown: [],
                first_call_at: null,
                last_call_at: null,
            };
        }
    }

    async getAllTenantsStats(month_key: string): Promise<{ tenant_id: string; total_calls: number }[]> {
        const hourStart = `${month_key}-01T00`;
        const hourEnd = `${month_key}-31T23`;
        try {
            const res = await this.pool.query<{ tenant_id: string; total_calls: string | number }>(
                `SELECT tenant_id, SUM(calls)::int AS total_calls FROM call_log_hourly_rollup WHERE hour >= $1 AND hour <= $2 GROUP BY tenant_id ORDER BY total_calls DESC`,
                [hourStart, hourEnd]
            );
            return res.rows.map((r) => ({ tenant_id: r.tenant_id, total_calls: Number(r.total_calls) }));
        } catch {
            return [];
        }
    }

    async getMonthlyUsageSummary(
        month_key: string
    ): Promise<{ total_calls_this_month: number; active_tenants_this_month: number }> {
        const hourStart = `${month_key}-01T00`;
        const hourEnd = `${month_key}-31T23`;
        try {
            const res = await this.pool.query<{
                total_calls_this_month: string | number;
                active_tenants_this_month: string | number;
            }>(
                `SELECT COALESCE(SUM(calls), 0)::int AS total_calls_this_month, COUNT(DISTINCT tenant_id)::int AS active_tenants_this_month FROM call_log_hourly_rollup WHERE hour >= $1 AND hour <= $2`,
                [hourStart, hourEnd]
            );
            return {
                total_calls_this_month: Number(res.rows[0]?.total_calls_this_month || 0),
                active_tenants_this_month: Number(res.rows[0]?.active_tenants_this_month || 0),
            };
        } catch {
            return { total_calls_this_month: 0, active_tenants_this_month: 0 };
        }
    }

    async listDistinctProjectsForTenant(tenant_id: string, limit: number = 51): Promise<string[]> {
        const clamped = Math.min(Math.max(limit, 1), 10_000);
        try {
            const res = await this.pool.query<{ project_id: string }>(
                `SELECT project_id FROM (
                    SELECT DISTINCT project_id FROM circuit_breakers WHERE tenant_id = $1
                    UNION
                    SELECT DISTINCT project_id FROM metric_baselines WHERE tenant_id = $2
                    UNION
                    SELECT DISTINCT project_id FROM session_checkpoints WHERE tenant_id = $3
                    UNION
                    SELECT DISTINCT project_id FROM call_logs WHERE tenant_id = $4
                ) AS proj_union
                LIMIT $5`,
                [tenant_id, tenant_id, tenant_id, tenant_id, clamped]
            );
            return res.rows.map((r) => r.project_id).filter(Boolean);
        } catch {
            return [];
        }
    }

    async insertWebhook(record: {
        id: string;
        tenant_id: string;
        url: string;
        secret: string;
        events_json: string;
        created_at: string;
    }): Promise<void> {
        await this.pool.query(
            `INSERT INTO webhooks (id, tenant_id, url, secret, events_json, is_active, created_at)
             VALUES ($1, $2, $3, $4, $5, TRUE, $6)`,
            [record.id, record.tenant_id, record.url, record.secret, record.events_json, record.created_at]
        );
    }

    async listWebhooks(tenant_id?: string): Promise<ControlPlaneWebhookRow[]> {
        try {
            const res =
                tenant_id && tenant_id !== "all"
                    ? await this.pool.query<ControlPlaneWebhookRow & { is_active: boolean | number }>(
                          `SELECT * FROM webhooks WHERE tenant_id = $1 ORDER BY created_at DESC`,
                          [tenant_id]
                      )
                    : await this.pool.query<ControlPlaneWebhookRow & { is_active: boolean | number }>(
                          `SELECT * FROM webhooks ORDER BY created_at DESC`
                      );
            return res.rows.map((r) => ({
                id: r.id,
                tenant_id: r.tenant_id,
                url: r.url,
                secret: r.secret,
                events_json: r.events_json,
                is_active: Boolean(r.is_active),
                created_at: r.created_at,
            }));
        } catch {
            return [];
        }
    }

    async deleteWebhook(hookId: string): Promise<boolean> {
        try {
            const res = await this.pool.query(`DELETE FROM webhooks WHERE id = $1 RETURNING id`, [hookId]);
            return (res.rowCount ?? res.rows.length) > 0;
        } catch {
            return false;
        }
    }

    async insertWebhookDelivery(record: ControlPlaneWebhookDelivery): Promise<void> {
        try {
            await this.pool.query(
                `INSERT INTO webhook_deliveries (id, webhook_id, tenant_id, event, status_code, success, attempt, error_message, delivered_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
                [
                    record.id,
                    record.webhook_id,
                    record.tenant_id,
                    record.event,
                    record.status_code,
                    record.success,
                    record.attempt,
                    record.error_message,
                    record.delivered_at,
                ]
            );
        } catch {
            /* non-fatal */
        }
    }

    async listWebhookDeliveries(
        tenant_id?: string,
        limit: number = 50
    ): Promise<ControlPlaneWebhookDelivery[]> {
        const safeLimit = Math.min(Math.max(Number.isFinite(limit) ? Math.trunc(limit) : 50, 1), 1000);
        try {
            const res =
                tenant_id && tenant_id !== "all"
                    ? await this.pool.query<
                          ControlPlaneWebhookDelivery & {
                              success: boolean | number;
                              attempt: string | number;
                          }
                      >(
                          `SELECT * FROM webhook_deliveries WHERE tenant_id = $1 ORDER BY delivered_at DESC LIMIT $2`,
                          [tenant_id, safeLimit]
                      )
                    : await this.pool.query<
                          ControlPlaneWebhookDelivery & {
                              success: boolean | number;
                              attempt: string | number;
                          }
                      >(`SELECT * FROM webhook_deliveries ORDER BY delivered_at DESC LIMIT $1`, [safeLimit]);
            return res.rows.map((r) => ({
                id: r.id,
                webhook_id: r.webhook_id,
                tenant_id: r.tenant_id,
                event: r.event,
                status_code: r.status_code ?? null,
                success: Boolean(r.success),
                attempt: Number(r.attempt),
                error_message: r.error_message ?? null,
                delivered_at: r.delivered_at,
            }));
        } catch {
            return [];
        }
    }

    async insertAdminAuditLog(record: ControlPlaneAuditLog): Promise<void> {
        try {
            await this.pool.runInTransaction(async (exec) => {
                await exec.query(`SELECT pg_advisory_xact_lock(7340219, 2)`);
                const lastRes = await exec.query<{ entry_hash: string }>(
                    `SELECT entry_hash FROM admin_audit_logs WHERE entry_hash <> '' ORDER BY chain_seq DESC LIMIT 1`
                );
                const cpRes = !lastRes.rows[0]
                    ? await exec.query<{ last_pruned_entry_hash: string }>(
                          `SELECT last_pruned_entry_hash FROM audit_chain_checkpoints WHERE id = 'latest'`
                      )
                    : null;
                const prevHash =
                    lastRes.rows[0]?.entry_hash ||
                    cpRes?.rows[0]?.last_pruned_entry_hash ||
                    AUDIT_CHAIN_GENESIS;
                const entryHash = computeAuditEntryHash(prevHash, record);
                record.prev_hash = prevHash;
                record.entry_hash = entryHash;
                await exec.query(
                    `INSERT INTO admin_audit_logs (id, action, tenant_id, details, ip_address, created_at, prev_hash, entry_hash)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
                    [
                        record.id,
                        record.action,
                        record.tenant_id,
                        record.details,
                        record.ip_address,
                        record.created_at,
                        prevHash,
                        entryHash,
                    ]
                );
            });
        } catch (err) {
            console.error("[AuditLogger] Failed to write Postgres audit log:", err);
        }
    }

    async listAdminAuditLogs(opts: {
        limit: number;
        action?: string;
        tenant_id?: string;
        since?: string;
    }): Promise<ControlPlaneAuditLog[]> {
        try {
            let sql = `SELECT id, action, tenant_id, details, ip_address, created_at, prev_hash, entry_hash FROM admin_audit_logs WHERE 1=1`;
            const params: unknown[] = [];
            let idx = 1;
            if (opts.action) {
                sql += ` AND action = $${idx++}`;
                params.push(opts.action);
            }
            if (opts.tenant_id && opts.tenant_id !== "all") {
                sql += ` AND tenant_id = $${idx++}`;
                params.push(opts.tenant_id);
            }
            if (opts.since) {
                sql += ` AND created_at >= $${idx++}`;
                params.push(opts.since);
            }
            const safeLimit = Math.min(
                Math.max(Number.isFinite(opts.limit) ? Math.trunc(opts.limit) : 100, 1),
                1000
            );
            sql += ` ORDER BY created_at DESC LIMIT $${idx}`;
            params.push(safeLimit);
            const res = await this.pool.query<ControlPlaneAuditLog>(sql, params);
            return res.rows;
        } catch {
            return [];
        }
    }

    async runMaintenance(cutoffs: {
        sessionCutoff: string;
        callLogCutoff: string;
        auditCutoff: string;
        rateBucketCutoffMs: number;
        rollupCutoffHour?: string;
        quotaCutoffMonth?: string;
    }): Promise<ControlPlaneMaintenanceResult> {
        const lockOutcome = await this.pool.withSessionAdvisoryLock(7340219, 3, async (exec) => {
            const rollupCutoff =
                cutoffs.rollupCutoffHour ||
                new Date(Date.now() - 400 * 24 * 60 * 60 * 1000).toISOString().slice(0, 13);
            const quotaCutoff = cutoffs.quotaCutoffMonth || computeQuotaCutoffMonth();
            const batchSize = 5000;
            const deleteBatched = async (
                table: string,
                predicateSql: string,
                cutoff: string | number
            ): Promise<number> => {
                let total = 0;
                while (true) {
                    const res = await exec.query(
                        `DELETE FROM ${table} WHERE ctid IN (SELECT ctid FROM ${table} WHERE ${predicateSql} LIMIT $2)`,
                        [cutoff, batchSize]
                    );
                    const count = res.rowCount ?? 0;
                    total += count;
                    if (count < batchSize) break;
                }
                return total;
            };

            const lastPrunedRes = await exec.query<{ id: string; created_at: string; entry_hash: string }>(
                `SELECT id, created_at, entry_hash FROM admin_audit_logs WHERE created_at < $1 AND entry_hash <> '' ORDER BY chain_seq DESC LIMIT 1`,
                [cutoffs.auditCutoff]
            );
            const lastPrunedAudit = lastPrunedRes.rows[0];
            if (lastPrunedAudit) {
                resolveAuditCheckpointKey({ requiredInProduction: true });
            }

            const deletedCheckpoints = await deleteBatched(
                "session_checkpoints",
                "created_at < $1",
                cutoffs.sessionCutoff
            );
            const deletedObservations = await deleteBatched(
                "metric_observations",
                "recorded_at < $1",
                cutoffs.sessionCutoff
            );
            const deletedCallLogs = await deleteBatched("call_logs", "called_at < $1", cutoffs.callLogCutoff);
            const deletedCallLogRollups = await deleteBatched(
                "call_log_hourly_rollup",
                "hour < $1",
                rollupCutoff
            );
            const deletedQuotaMonths = await deleteBatched(
                "tenant_monthly_quotas",
                "month_key < $1",
                quotaCutoff
            );
            const deletedAuditLogs = await deleteBatched(
                "admin_audit_logs",
                "created_at < $1",
                cutoffs.auditCutoff
            );
            const deletedWebhookDeliveries = await deleteBatched(
                "webhook_deliveries",
                "delivered_at < $1",
                cutoffs.sessionCutoff
            );
            const deletedRateBuckets = await deleteBatched(
                "rate_limit_buckets",
                "window_start < $1",
                cutoffs.rateBucketCutoffMs
            );

            if (deletedAuditLogs > 0 && lastPrunedAudit) {
                const cpRes = await exec.query<AuditChainCheckpoint>(
                    `SELECT * FROM audit_chain_checkpoints WHERE id = 'latest'`
                );
                const existingCp = cpRes.rows[0];
                const nextCp = buildAuditChainCheckpoint({
                    prev_checkpoint_hash: existingCp?.checkpoint_hash || AUDIT_CHAIN_GENESIS,
                    last_pruned_id: lastPrunedAudit.id,
                    last_pruned_created_at: lastPrunedAudit.created_at,
                    last_pruned_entry_hash: lastPrunedAudit.entry_hash,
                    pruned_count: Number(existingCp?.pruned_count || 0) + deletedAuditLogs,
                });
                await exec.query(
                    `INSERT INTO audit_chain_checkpoints (
                        id, last_pruned_id, last_pruned_created_at, last_pruned_entry_hash,
                        pruned_count, prev_checkpoint_hash, checkpoint_hash, hmac_signature, updated_at
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                    ON CONFLICT (id) DO UPDATE SET
                        last_pruned_id = EXCLUDED.last_pruned_id,
                        last_pruned_created_at = EXCLUDED.last_pruned_created_at,
                        last_pruned_entry_hash = EXCLUDED.last_pruned_entry_hash,
                        pruned_count = EXCLUDED.pruned_count,
                        prev_checkpoint_hash = EXCLUDED.prev_checkpoint_hash,
                        checkpoint_hash = EXCLUDED.checkpoint_hash,
                        hmac_signature = EXCLUDED.hmac_signature,
                        updated_at = EXCLUDED.updated_at`,
                    [
                        nextCp.id,
                        nextCp.last_pruned_id,
                        nextCp.last_pruned_created_at,
                        nextCp.last_pruned_entry_hash,
                        nextCp.pruned_count,
                        nextCp.prev_checkpoint_hash,
                        nextCp.checkpoint_hash,
                        nextCp.hmac_signature,
                        nextCp.updated_at,
                    ]
                );
            }

            return {
                deleted_checkpoints: deletedCheckpoints,
                deleted_observations: deletedObservations,
                deleted_call_logs: deletedCallLogs,
                deleted_call_log_rollups: deletedCallLogRollups,
                deleted_quota_months: deletedQuotaMonths,
                deleted_audit_logs: deletedAuditLogs,
                deleted_webhook_deliveries: deletedWebhookDeliveries,
                deleted_rate_buckets: deletedRateBuckets,
                vacuum_executed: false, // PostgreSQL autovacuum manages MVCC space automatically
                skipped: false,
                timestamp: new Date().toISOString(),
            };
        });

        if (!lockOutcome.acquired) {
            return {
                deleted_checkpoints: 0,
                deleted_observations: 0,
                deleted_call_logs: 0,
                deleted_call_log_rollups: 0,
                deleted_quota_months: 0,
                deleted_audit_logs: 0,
                deleted_webhook_deliveries: 0,
                deleted_rate_buckets: 0,
                vacuum_executed: false,
                skipped: true,
                timestamp: new Date().toISOString(),
            };
        }

        return lockOutcome.result;
    }
}
