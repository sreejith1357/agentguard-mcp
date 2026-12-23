// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP v4.0.0 — Multi-Tenant SQLite Database Layer
 *
 * Opens a single WAL-mode SQLite database at the project root and ensures all
 * required multi-tenant tables and indices exist before the server starts accepting traffic.
 *
 * Tables created here:
 *   session_checkpoints   — persistent session reasoning checkpoints & causal graph with tenant isolation
 *   circuit_breakers      — persistent state for Circuit Breakers scoped by (tenant_id, project_id, name)
 *   metric_observations   — time-series data for Adaptive Baseline Learning scoped by (tenant_id, project_id, metric_name)
 *   metric_baselines      — pre-computed EMA statistics scoped by (tenant_id, project_id, metric_name)
 */

import Database from "better-sqlite3";
import path from "node:path";
import fs from "node:fs";
import { runSqliteMigrations, type SqliteMigration } from "./migrations.js";
import { hasWebhookEncryptionKey, migrateWebhookSecretsSqlite } from "../utils/webhookCrypto.js";
import { AUDIT_CHAIN_GENESIS, computeAuditEntryHash } from "../utils/auditHash.js";
import {
    LATENCY_HISTOGRAM_COLUMNS,
    LATENCY_HISTOGRAM_COLUMN_DEFS_SQLITE,
    buildLatencyHistogramBackfillExprSql,
} from "../utils/latencyHistogram.js";

// ---------------------------------------------------------------------------
// Database path resolution — resolves to AGENTGUARD_DB_PATH, DB_PATH, or <project-root>/agentguard.db
// CJS __dirname = dist/db/ or src/db/ depending on dev vs prod
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Lazy database handle — opened & migrated only when SQLite is actually used
// ---------------------------------------------------------------------------

let _db: Database.Database | null = null;
let schemaInitialized = false;

export function isSqliteOpened(): boolean {
    return _db !== null;
}

function resolveDbPath(): string {
    const rawDbPath =
        process.env.AGENTGUARD_DB_PATH?.trim() ||
        process.env.DB_PATH?.trim() ||
        path.resolve(__dirname, "..", "..", "agentguard.db");
    let targetPath = rawDbPath;
    if (fs.existsSync(rawDbPath) && fs.statSync(rawDbPath).isDirectory()) {
        targetPath = path.join(rawDbPath, "agentguard.sqlite");
    }
    const dbDir = path.dirname(targetPath);
    if (!fs.existsSync(dbDir)) {
        fs.mkdirSync(dbDir, { recursive: true });
    }
    return targetPath;
}

function ensureRawSqliteOpened(): Database.Database {
    if (_db) return _db;

    const instance = new Database(resolveDbPath());
    // Busy timeout of 5000ms for concurrent writer safety
    instance.pragma("busy_timeout = 5000");
    // Set auto_vacuum = INCREMENTAL before WAL initialization or table creation (brand-new DBs)
    instance.pragma("auto_vacuum = INCREMENTAL");
    // WAL mode for concurrent read performance and crash safety
    instance.pragma("journal_mode = WAL");
    // Enforce relational integrity on all foreign key constraints
    instance.pragma("foreign_keys = ON");

    _db = instance;
    return instance;
}

const db = new Proxy({} as Database.Database, {
    get(_target, prop) {
        initializeDatabase();
        const real = _db!;
        const val = Reflect.get(real, prop);
        return typeof val === "function" ? val.bind(real) : val;
    },
});

function ensureColumnsExist(
    table: string,
    columns: { name: string; type: string; defaultVal?: string; notNull?: boolean }[],
    database: Database.Database = ensureRawSqliteOpened()
): void {
    try {
        const tableInfo = database.prepare(`PRAGMA table_info(${table})`).all() as { name: string }[];
        const existing = new Set(tableInfo.map((col) => col.name));

        for (const col of columns) {
            if (tableInfo.length > 0 && !existing.has(col.name)) {
                const nullClause =
                    col.notNull && col.defaultVal !== undefined
                        ? ` NOT NULL DEFAULT '${col.defaultVal}'`
                        : col.defaultVal !== undefined
                          ? ` DEFAULT '${col.defaultVal}'`
                          : "";
                database.exec(`ALTER TABLE ${table} ADD COLUMN ${col.name} ${col.type}${nullClause}`);
            }
        }
    } catch {
        /* ignore if table doesn't exist yet */
    }
}

function migrateLegacyCircuitBreakers(database: Database.Database): void {
    const cbInfo = database.prepare(`PRAGMA table_info(circuit_breakers)`).all() as { name: string }[];
    if (cbInfo.length === 0 || cbInfo.some((c) => c.name === "tenant_id")) return;

    const cols = new Set(cbInfo.map((c) => c.name));
    const sel = (name: string, fallbackSql: string): string =>
        cols.has(name) ? name : `${fallbackSql} AS ${name}`;

    database.exec(`
        DROP TABLE IF EXISTS circuit_breakers_v2;
        CREATE TABLE circuit_breakers_v2 (
            tenant_id               TEXT NOT NULL DEFAULT 'default-tenant',
            project_id              TEXT NOT NULL DEFAULT 'default-project',
            name                    TEXT NOT NULL,
            state                   TEXT NOT NULL DEFAULT 'CLOSED'
                                    CHECK (state IN ('CLOSED', 'OPEN', 'HALF_OPEN')),
            failure_count           INTEGER NOT NULL DEFAULT 0,
            success_count           INTEGER NOT NULL DEFAULT 0,
            half_open_success_count INTEGER NOT NULL DEFAULT 0,
            last_failure_at         TEXT,
            last_success_at         TEXT,
            opened_at               TEXT,
            half_opened_at          TEXT,
            last_error              TEXT,
            last_response_time_ms   REAL,
            updated_at              TEXT NOT NULL,
            PRIMARY KEY (tenant_id, project_id, name)
        );
        INSERT INTO circuit_breakers_v2 (
            tenant_id, project_id, name, state, failure_count, success_count,
            half_open_success_count, last_failure_at, last_success_at, opened_at,
            half_opened_at, last_error, last_response_time_ms, updated_at
        )
        SELECT
            'default-tenant',
            ${cols.has("project_id") ? "COALESCE(project_id, 'default-project')" : "'default-project'"},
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
            ${sel("updated_at", "datetime('now')")}
        FROM circuit_breakers;
        DROP TABLE circuit_breakers;
        ALTER TABLE circuit_breakers_v2 RENAME TO circuit_breakers;
    `);
}

function migrateLegacyMetricBaselines(database: Database.Database): void {
    const mbInfo = database.prepare(`PRAGMA table_info(metric_baselines)`).all() as { name: string }[];
    if (mbInfo.length === 0 || mbInfo.some((c) => c.name === "tenant_id")) return;

    const cols = new Set(mbInfo.map((c) => c.name));
    const sel = (name: string, fallbackSql: string): string =>
        cols.has(name) ? name : `${fallbackSql} AS ${name}`;

    database.exec(`
        DROP TABLE IF EXISTS metric_baselines_v2;
        CREATE TABLE metric_baselines_v2 (
            tenant_id         TEXT NOT NULL DEFAULT 'default-tenant',
            project_id        TEXT NOT NULL DEFAULT 'default-project',
            metric_name       TEXT NOT NULL,
            ema_mean          REAL NOT NULL,
            ema_variance      REAL NOT NULL,
            observation_count INTEGER NOT NULL DEFAULT 0,
            status            TEXT NOT NULL DEFAULT 'learning'
                              CHECK (status IN ('learning', 'active', 'degraded')),
            winsorized_count  INTEGER NOT NULL DEFAULT 0,
            first_observed_at TEXT NOT NULL,
            last_observed_at  TEXT NOT NULL,
            window_size       INTEGER NOT NULL DEFAULT 20,
            updated_at        TEXT NOT NULL,
            PRIMARY KEY (tenant_id, project_id, metric_name)
        );
        INSERT INTO metric_baselines_v2 (
            tenant_id, project_id, metric_name, ema_mean, ema_variance,
            observation_count, status, winsorized_count, first_observed_at,
            last_observed_at, window_size, updated_at
        )
        SELECT
            'default-tenant',
            ${cols.has("project_id") ? "COALESCE(project_id, 'default-project')" : "'default-project'"},
            metric_name,
            ${sel("ema_mean", "0")},
            ${sel("ema_variance", "0")},
            ${sel("observation_count", "0")},
            ${sel("status", "'learning'")},
            ${sel("winsorized_count", "0")},
            ${sel("first_observed_at", "datetime('now')")},
            ${sel("last_observed_at", "datetime('now')")},
            ${sel("window_size", "20")},
            ${sel("updated_at", "datetime('now')")}
        FROM metric_baselines;
        DROP TABLE metric_baselines;
        ALTER TABLE metric_baselines_v2 RENAME TO metric_baselines;
    `);
}

const SQLITE_MIGRATIONS: readonly SqliteMigration[] = [
    {
        version: "001_legacy_tenant_backfill",
        description:
            "Backfill legacy single-tenant circuit_breakers and metric_baselines rows to default-tenant",
        transactional: true,
        up(database) {
            migrateLegacyCircuitBreakers(database);
            migrateLegacyMetricBaselines(database);
        },
    },
    {
        version: "002_auto_vacuum_incremental",
        description: "One-time VACUUM migration to enable auto_vacuum=INCREMENTAL on existing databases",
        transactional: false,
        up(database) {
            if (database.pragma("auto_vacuum", { simple: true }) !== 2) {
                database.pragma("auto_vacuum = INCREMENTAL");
                database.exec("VACUUM;");
            }
        },
    },
    {
        version: "3.2.0",
        description:
            "Enterprise control plane schema with key expiry/scopes, webhook deliveries, circuit telemetry, retention indexes, and rate limit buckets",
        transactional: true,
        up(database) {
            database.exec(`
                CREATE TABLE IF NOT EXISTS tenants (
                    tenant_id     TEXT PRIMARY KEY,
                    name          TEXT NOT NULL,
                    plan          TEXT NOT NULL DEFAULT 'free' CHECK (plan IN ('free', 'starter', 'pro', 'team')),
                    monthly_quota INTEGER NOT NULL DEFAULT 1000,
                    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
                    created_at    TEXT NOT NULL,
                    email         TEXT,
                    notes         TEXT
                )
            `);

            ensureColumnsExist("tenants", [
                { name: "email", type: "TEXT" },
                { name: "notes", type: "TEXT" },
            ]);

            database
                .prepare(
                    `
                INSERT OR IGNORE INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at)
                VALUES ('default-tenant', 'Default Tenant', 'pro', 500000, 'active', ?)
            `
                )
                .run(new Date().toISOString());

            database.exec(`
                CREATE TABLE IF NOT EXISTS session_checkpoints (
                    checkpoint_id        TEXT PRIMARY KEY,
                    tenant_id            TEXT NOT NULL DEFAULT 'default-tenant',
                    project_id           TEXT NOT NULL DEFAULT 'default-project',
                    session_id           TEXT NOT NULL,
                    parent_checkpoint_id TEXT,
                    checkpoint_type      TEXT NOT NULL,
                    tool_name            TEXT,
                    status               TEXT,
                    content              TEXT NOT NULL,
                    metadata_json        TEXT,
                    tags_json            TEXT,
                    payload_json         TEXT,
                    created_at           TEXT NOT NULL,
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE,
                    FOREIGN KEY (parent_checkpoint_id) REFERENCES session_checkpoints(checkpoint_id) ON DELETE SET NULL
                )
            `);

            ensureColumnsExist("session_checkpoints", [
                { name: "tenant_id", type: "TEXT", defaultVal: "default-tenant", notNull: true },
                { name: "project_id", type: "TEXT", defaultVal: "default-project", notNull: true },
            ]);

            database.exec(`
                CREATE INDEX IF NOT EXISTS idx_session_checkpoints_tenant_session_time
                    ON session_checkpoints (tenant_id, project_id, session_id, created_at);
                CREATE INDEX IF NOT EXISTS idx_session_checkpoints_tenant_parent
                    ON session_checkpoints (tenant_id, project_id, parent_checkpoint_id);
                CREATE INDEX IF NOT EXISTS idx_session_checkpoints_tenant_type
                    ON session_checkpoints (tenant_id, project_id, session_id, checkpoint_type);
                CREATE INDEX IF NOT EXISTS idx_session_checkpoints_created
                    ON session_checkpoints (created_at);
                CREATE INDEX IF NOT EXISTS idx_session_checkpoints_tenant_created
                    ON session_checkpoints (tenant_id, created_at);
                CREATE INDEX IF NOT EXISTS idx_session_checkpoints_parent
                    ON session_checkpoints (parent_checkpoint_id);
            `);

            database.exec(`
                CREATE TABLE IF NOT EXISTS circuit_breakers (
                    tenant_id               TEXT NOT NULL DEFAULT 'default-tenant',
                    project_id              TEXT NOT NULL DEFAULT 'default-project',
                    name                    TEXT NOT NULL,
                    state                   TEXT NOT NULL DEFAULT 'CLOSED'
                                            CHECK (state IN ('CLOSED', 'OPEN', 'HALF_OPEN')),
                    failure_count           INTEGER NOT NULL DEFAULT 0,
                    success_count           INTEGER NOT NULL DEFAULT 0,
                    half_open_success_count INTEGER NOT NULL DEFAULT 0,
                    last_failure_at         TEXT,
                    last_success_at         TEXT,
                    opened_at               TEXT,
                    half_opened_at          TEXT,
                    last_error              TEXT,
                    last_response_time_ms   REAL,
                    updated_at              TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, project_id, name),
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                )
            `);

            ensureColumnsExist("circuit_breakers", [
                { name: "half_open_success_count", type: "INTEGER", defaultVal: "0", notNull: true },
                { name: "last_error", type: "TEXT" },
                { name: "last_response_time_ms", type: "REAL" },
            ]);

            database.exec(`
                CREATE INDEX IF NOT EXISTS idx_circuit_breakers_state
                    ON circuit_breakers (state)
            `);

            database.exec(`
                CREATE TABLE IF NOT EXISTS metric_observations (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id     TEXT NOT NULL DEFAULT 'default-tenant',
                    project_id    TEXT NOT NULL DEFAULT 'default-project',
                    metric_name   TEXT NOT NULL,
                    value         REAL NOT NULL,
                    recorded_at   TEXT NOT NULL,
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                )
            `);

            ensureColumnsExist("metric_observations", [
                { name: "tenant_id", type: "TEXT", defaultVal: "default-tenant", notNull: true },
                { name: "project_id", type: "TEXT", defaultVal: "default-project", notNull: true },
            ]);

            database.exec(`
                CREATE INDEX IF NOT EXISTS idx_metric_obs_tenant_metric_time
                    ON metric_observations (tenant_id, project_id, metric_name, recorded_at);
                CREATE INDEX IF NOT EXISTS idx_metric_obs_tenant_metric_id
                    ON metric_observations (tenant_id, project_id, metric_name, id);
                CREATE INDEX IF NOT EXISTS idx_metric_obs_tenant_id
                    ON metric_observations (tenant_id, id);
                CREATE INDEX IF NOT EXISTS idx_metric_obs_recorded
                    ON metric_observations (recorded_at);
            `);

            database.exec(`
                CREATE TABLE IF NOT EXISTS metric_baselines (
                    tenant_id         TEXT NOT NULL DEFAULT 'default-tenant',
                    project_id        TEXT NOT NULL DEFAULT 'default-project',
                    metric_name       TEXT NOT NULL,
                    ema_mean          REAL NOT NULL,
                    ema_variance      REAL NOT NULL,
                    observation_count INTEGER NOT NULL DEFAULT 0,
                    status            TEXT NOT NULL DEFAULT 'learning'
                                      CHECK (status IN ('learning', 'active', 'degraded')),
                    winsorized_count  INTEGER NOT NULL DEFAULT 0,
                    outlier_window    TEXT NOT NULL DEFAULT '',
                    first_observed_at TEXT NOT NULL,
                    last_observed_at  TEXT NOT NULL,
                    window_size       INTEGER NOT NULL DEFAULT 20,
                    updated_at        TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, project_id, metric_name),
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                )
            `);

            ensureColumnsExist("metric_baselines", [
                { name: "tenant_id", type: "TEXT", defaultVal: "default-tenant", notNull: true },
                { name: "project_id", type: "TEXT", defaultVal: "default-project", notNull: true },
                { name: "status", type: "TEXT", defaultVal: "learning", notNull: true },
                { name: "winsorized_count", type: "INTEGER", defaultVal: "0", notNull: true },
                { name: "outlier_window", type: "TEXT", defaultVal: "", notNull: true },
            ]);

            database.exec(`
                CREATE TABLE IF NOT EXISTS call_logs (
                    id               INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id        TEXT NOT NULL,
                    project_id       TEXT NOT NULL,
                    env              TEXT NOT NULL,
                    tool_name        TEXT NOT NULL,
                    success          INTEGER NOT NULL DEFAULT 1,
                    response_time_ms INTEGER,
                    error_code       TEXT,
                    called_at        TEXT NOT NULL,
                    month_key        TEXT NOT NULL,
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_call_logs_tenant ON call_logs(tenant_id, month_key);
                CREATE INDEX IF NOT EXISTS idx_call_logs_month ON call_logs(month_key);
                CREATE INDEX IF NOT EXISTS idx_call_logs_tool ON call_logs(tenant_id, tool_name);
                CREATE INDEX IF NOT EXISTS idx_call_logs_called ON call_logs(called_at);
                CREATE INDEX IF NOT EXISTS idx_call_logs_tenant_id ON call_logs(tenant_id, id);
            `);

            database.exec(`
                CREATE TABLE IF NOT EXISTS call_log_hourly_rollup (
                    tenant_id         TEXT NOT NULL,
                    tool_name         TEXT NOT NULL,
                    hour              TEXT NOT NULL,
                    calls             INTEGER NOT NULL DEFAULT 0,
                    errors            INTEGER NOT NULL DEFAULT 0,
                    total_response_ms REAL NOT NULL DEFAULT 0,
                    ${LATENCY_HISTOGRAM_COLUMN_DEFS_SQLITE},
                    PRIMARY KEY (tenant_id, tool_name, hour),
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_call_log_rollup_hour ON call_log_hourly_rollup(hour);
                CREATE INDEX IF NOT EXISTS idx_call_log_rollup_tenant_hour ON call_log_hourly_rollup(tenant_id, hour);
            `);

            database.exec(`
                CREATE TABLE IF NOT EXISTS tenant_monthly_quotas (
                    tenant_id TEXT NOT NULL,
                    month_key TEXT NOT NULL,
                    count     INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (tenant_id, month_key),
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_tenant_monthly_quotas_month ON tenant_monthly_quotas(month_key);
            `);

            database.exec(`
                CREATE TABLE IF NOT EXISTS api_keys (
                    id           TEXT PRIMARY KEY,
                    tenant_id    TEXT NOT NULL,
                    key_hash     TEXT NOT NULL UNIQUE,
                    prefix       TEXT NOT NULL,
                    name         TEXT NOT NULL,
                    is_active    INTEGER NOT NULL DEFAULT 1,
                    expires_at   TEXT,
                    scopes_json  TEXT,
                    created_at   TEXT NOT NULL,
                    last_used_at TEXT,
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                )
            `);

            ensureColumnsExist("api_keys", [
                { name: "expires_at", type: "TEXT" },
                { name: "scopes_json", type: "TEXT" },
            ]);

            database.exec(`
                CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash);
                CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON api_keys(tenant_id);
            `);

            database.exec(`
                CREATE TABLE IF NOT EXISTS webhooks (
                    id          TEXT PRIMARY KEY,
                    tenant_id   TEXT NOT NULL,
                    url         TEXT NOT NULL,
                    secret      TEXT NOT NULL,
                    events_json TEXT NOT NULL,
                    is_active   INTEGER NOT NULL DEFAULT 1,
                    created_at  TEXT NOT NULL,
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_webhooks_tenant ON webhooks(tenant_id);
            `);

            database.exec(`
                CREATE TABLE IF NOT EXISTS webhook_deliveries (
                    id            TEXT PRIMARY KEY,
                    webhook_id    TEXT NOT NULL,
                    tenant_id     TEXT NOT NULL,
                    event         TEXT NOT NULL,
                    status_code   INTEGER,
                    success       INTEGER NOT NULL DEFAULT 0,
                    attempt       INTEGER NOT NULL DEFAULT 1,
                    error_message TEXT,
                    delivered_at  TEXT NOT NULL,
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_tenant ON webhook_deliveries(tenant_id, delivered_at DESC);
                CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_delivered ON webhook_deliveries(delivered_at);
            `);

            database.exec(`
                CREATE TABLE IF NOT EXISTS rate_limit_buckets (
                    tenant_id    TEXT PRIMARY KEY,
                    window_start INTEGER NOT NULL,
                    count        INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_rate_limit_buckets_window ON rate_limit_buckets(window_start);
            `);

            database.exec(`
                CREATE TABLE IF NOT EXISTS admin_audit_logs (
                    id          TEXT PRIMARY KEY,
                    action      TEXT NOT NULL,
                    tenant_id   TEXT,
                    details     TEXT,
                    ip_address  TEXT,
                    created_at  TEXT NOT NULL,
                    prev_hash   TEXT NOT NULL DEFAULT '',
                    entry_hash  TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON admin_audit_logs(created_at DESC);
            `);

            database.exec(`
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
            `);
        },
    },
    {
        version: "3.2.1_tenant_foreign_keys",
        description:
            "Ensure tenant_id foreign keys on all tenant-owned tables via non-destructive copy-and-rename",
        transactional: false,
        up(database) {
            const hasTenantFk = (table: string): boolean => {
                const fks = database.prepare(`PRAGMA foreign_key_list(${table})`).all() as {
                    table: string;
                    from: string;
                }[];
                return fks.some((fk) => fk.table === "tenants" && fk.from === "tenant_id");
            };

            const tableSpecs: Array<{ name: string; createV2: string; indexes: string }> = [
                {
                    name: "session_checkpoints",
                    createV2: `
                        CREATE TABLE session_checkpoints_v2 (
                            checkpoint_id        TEXT PRIMARY KEY,
                            tenant_id            TEXT NOT NULL DEFAULT 'default-tenant',
                            project_id           TEXT NOT NULL DEFAULT 'default-project',
                            session_id           TEXT NOT NULL,
                            parent_checkpoint_id TEXT,
                            checkpoint_type      TEXT NOT NULL,
                            tool_name            TEXT,
                            status               TEXT,
                            content              TEXT NOT NULL,
                            metadata_json        TEXT,
                            tags_json            TEXT,
                            payload_json         TEXT,
                            created_at           TEXT NOT NULL,
                            FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE,
                            FOREIGN KEY (parent_checkpoint_id) REFERENCES session_checkpoints(checkpoint_id) ON DELETE SET NULL
                        );
                    `,
                    indexes: `
                        CREATE INDEX IF NOT EXISTS idx_session_checkpoints_tenant_session_time ON session_checkpoints (tenant_id, project_id, session_id, created_at);
                        CREATE INDEX IF NOT EXISTS idx_session_checkpoints_tenant_parent ON session_checkpoints (tenant_id, project_id, parent_checkpoint_id);
                        CREATE INDEX IF NOT EXISTS idx_session_checkpoints_tenant_type ON session_checkpoints (tenant_id, project_id, session_id, checkpoint_type);
                        CREATE INDEX IF NOT EXISTS idx_session_checkpoints_created ON session_checkpoints (created_at);
                        CREATE INDEX IF NOT EXISTS idx_session_checkpoints_parent ON session_checkpoints (parent_checkpoint_id);
                    `,
                },
                {
                    name: "circuit_breakers",
                    createV2: `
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
                            last_response_time_ms   REAL,
                            updated_at              TEXT NOT NULL,
                            PRIMARY KEY (tenant_id, project_id, name),
                            FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                        );
                    `,
                    indexes: `CREATE INDEX IF NOT EXISTS idx_circuit_breakers_state ON circuit_breakers (state);`,
                },
                {
                    name: "metric_observations",
                    createV2: `
                        CREATE TABLE metric_observations_v2 (
                            id            INTEGER PRIMARY KEY AUTOINCREMENT,
                            tenant_id     TEXT NOT NULL DEFAULT 'default-tenant',
                            project_id    TEXT NOT NULL DEFAULT 'default-project',
                            metric_name   TEXT NOT NULL,
                            value         REAL NOT NULL,
                            recorded_at   TEXT NOT NULL,
                            FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                        );
                    `,
                    indexes: `
                        CREATE INDEX IF NOT EXISTS idx_metric_obs_tenant_metric_time ON metric_observations (tenant_id, project_id, metric_name, recorded_at);
                        CREATE INDEX IF NOT EXISTS idx_metric_obs_recorded ON metric_observations (recorded_at);
                    `,
                },
                {
                    name: "metric_baselines",
                    createV2: `
                        CREATE TABLE metric_baselines_v2 (
                            tenant_id         TEXT NOT NULL DEFAULT 'default-tenant',
                            project_id        TEXT NOT NULL DEFAULT 'default-project',
                            metric_name       TEXT NOT NULL,
                            ema_mean          REAL NOT NULL,
                            ema_variance      REAL NOT NULL,
                            observation_count INTEGER NOT NULL DEFAULT 0,
                            status            TEXT NOT NULL DEFAULT 'learning' CHECK (status IN ('learning', 'active', 'degraded')),
                            winsorized_count  INTEGER NOT NULL DEFAULT 0,
                            outlier_window    TEXT NOT NULL DEFAULT '',
                            first_observed_at TEXT NOT NULL,
                            last_observed_at  TEXT NOT NULL,
                            window_size       INTEGER NOT NULL DEFAULT 20,
                            updated_at        TEXT NOT NULL,
                            PRIMARY KEY (tenant_id, project_id, metric_name),
                            FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                        );
                    `,
                    indexes: "",
                },
                {
                    name: "call_logs",
                    createV2: `
                        CREATE TABLE call_logs_v2 (
                            id               INTEGER PRIMARY KEY AUTOINCREMENT,
                            tenant_id        TEXT NOT NULL,
                            project_id       TEXT NOT NULL,
                            env              TEXT NOT NULL,
                            tool_name        TEXT NOT NULL,
                            success          INTEGER NOT NULL DEFAULT 1,
                            response_time_ms INTEGER,
                            error_code       TEXT,
                            called_at        TEXT NOT NULL,
                            month_key        TEXT NOT NULL,
                            FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                        );
                    `,
                    indexes: `
                        CREATE INDEX IF NOT EXISTS idx_call_logs_tenant ON call_logs(tenant_id, month_key);
                        CREATE INDEX IF NOT EXISTS idx_call_logs_month ON call_logs(month_key);
                        CREATE INDEX IF NOT EXISTS idx_call_logs_tool ON call_logs(tenant_id, tool_name);
                        CREATE INDEX IF NOT EXISTS idx_call_logs_called ON call_logs(called_at);
                    `,
                },
                {
                    name: "webhook_deliveries",
                    createV2: `
                        CREATE TABLE webhook_deliveries_v2 (
                            id            TEXT PRIMARY KEY,
                            webhook_id    TEXT NOT NULL,
                            tenant_id     TEXT NOT NULL,
                            event         TEXT NOT NULL,
                            status_code   INTEGER,
                            success       INTEGER NOT NULL DEFAULT 0,
                            attempt       INTEGER NOT NULL DEFAULT 1,
                            error_message TEXT,
                            delivered_at  TEXT NOT NULL,
                            FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                        );
                    `,
                    indexes: `
                        CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_tenant ON webhook_deliveries(tenant_id, delivered_at DESC);
                        CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_delivered ON webhook_deliveries(delivered_at);
                    `,
                },
            ];

            const pending = tableSpecs.filter((s) => !hasTenantFk(s.name));
            if (pending.length === 0) return;

            const seedOrphanTenant = database.prepare(`
                INSERT OR IGNORE INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at)
                VALUES (?, ?, 'free', 1000, 'active', ?)
            `);

            database.pragma("foreign_keys = OFF");
            try {
                database.transaction(() => {
                    const now = new Date().toISOString();
                    for (const spec of pending) {
                        const orphans = database
                            .prepare(`SELECT DISTINCT tenant_id FROM ${spec.name}`)
                            .all() as { tenant_id: string }[];
                        for (const o of orphans) {
                            if (o.tenant_id) seedOrphanTenant.run(o.tenant_id, o.tenant_id, now);
                        }
                        database.exec(`DROP TABLE IF EXISTS ${spec.name}_v2`);
                        database.exec(spec.createV2);
                        const targetCols = (
                            database.prepare(`PRAGMA table_info(${spec.name}_v2)`).all() as { name: string }[]
                        ).map((c) => c.name);
                        const sourceSet = new Set(
                            (
                                database.prepare(`PRAGMA table_info(${spec.name})`).all() as {
                                    name: string;
                                }[]
                            ).map((c) => c.name)
                        );
                        const copyCols = targetCols.filter((c) => sourceSet.has(c));
                        const selectExprs = copyCols.map((c) =>
                            c === "tenant_id"
                                ? `COALESCE(NULLIF(tenant_id, ''), 'default-tenant')`
                                : c === "project_id"
                                  ? `COALESCE(NULLIF(project_id, ''), 'default-project')`
                                  : c
                        );
                        database.exec(
                            `INSERT INTO ${spec.name}_v2 (${copyCols.join(", ")}) SELECT ${selectExprs.join(", ")} FROM ${spec.name}`
                        );
                        database.exec(`DROP TABLE ${spec.name}`);
                        database.exec(`ALTER TABLE ${spec.name}_v2 RENAME TO ${spec.name}`);
                        if (spec.indexes) database.exec(spec.indexes);
                    }
                })();
            } finally {
                database.pragma("foreign_keys = ON");
            }
        },
    },
    {
        version: "3.2.2_encrypt_webhook_secrets",
        description:
            "Encrypt existing plaintext webhooks.secret rows at rest when AGENTGUARD_WEBHOOK_KEK is configured",
        up(database) {
            if (hasWebhookEncryptionKey()) {
                migrateWebhookSecretsSqlite(database);
            }
        },
    },
    {
        version: "3.2.3_sliding_outlier_window",
        description:
            "Add outlier_window column to metric_baselines for sliding-window outlier ratio degradation",
        up(database) {
            const cols = (
                database.prepare("PRAGMA table_info(metric_baselines)").all() as { name: string }[]
            ).map((c) => c.name);
            if (!cols.includes("outlier_window")) {
                database.exec(
                    "ALTER TABLE metric_baselines ADD COLUMN outlier_window TEXT NOT NULL DEFAULT ''"
                );
            }
        },
    },
    {
        version: "3.2.4_audit_log_hash_chain",
        description:
            "Add SHA-256 prev_hash/entry_hash chaining columns to admin_audit_logs and backfill existing entries",
        up(database) {
            const cols = (
                database.prepare("PRAGMA table_info(admin_audit_logs)").all() as { name: string }[]
            ).map((c) => c.name);
            if (!cols.includes("prev_hash")) {
                database.exec("ALTER TABLE admin_audit_logs ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''");
            }
            if (!cols.includes("entry_hash")) {
                database.exec("ALTER TABLE admin_audit_logs ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''");
            }
            const unchained = database
                .prepare(
                    "SELECT rowid, id, action, tenant_id, details, ip_address, created_at, prev_hash, entry_hash FROM admin_audit_logs ORDER BY rowid ASC"
                )
                .all() as Array<{
                rowid: number;
                id: string;
                action: string;
                tenant_id: string | null;
                details: string | null;
                ip_address: string | null;
                created_at: string;
                prev_hash: string;
                entry_hash: string;
            }>;
            const upd = database.prepare(
                "UPDATE admin_audit_logs SET prev_hash = ?, entry_hash = ? WHERE rowid = ?"
            );
            let prevHash = AUDIT_CHAIN_GENESIS;
            for (const row of unchained) {
                if (row.entry_hash && row.prev_hash) {
                    prevHash = row.entry_hash;
                    continue;
                }
                const entryHash = computeAuditEntryHash(prevHash, row);
                upd.run(prevHash, entryHash, row.rowid);
                prevHash = entryHash;
            }
        },
    },
    {
        version: "3.2.5_audit_chain_checkpoints",
        description:
            "Add audit_chain_checkpoints table to store signed genesis anchors across retention pruning",
        up(database) {
            database.exec(`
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
            `);
        },
    },
    {
        version: "3.2.6_tenant_monthly_quotas",
        description:
            "Create atomic tenant_monthly_quotas counter table and backfill counts from existing call_logs",
        up(database) {
            database.exec(`
                CREATE TABLE IF NOT EXISTS call_log_hourly_rollup (
                    tenant_id         TEXT NOT NULL,
                    tool_name         TEXT NOT NULL,
                    hour              TEXT NOT NULL,
                    calls             INTEGER NOT NULL DEFAULT 0,
                    errors            INTEGER NOT NULL DEFAULT 0,
                    total_response_ms REAL NOT NULL DEFAULT 0,
                    ${LATENCY_HISTOGRAM_COLUMN_DEFS_SQLITE},
                    PRIMARY KEY (tenant_id, tool_name, hour),
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_call_log_rollup_hour ON call_log_hourly_rollup(hour);
                CREATE INDEX IF NOT EXISTS idx_call_log_rollup_tenant_hour ON call_log_hourly_rollup(tenant_id, hour);
            `);

            database.exec(`
                CREATE TABLE IF NOT EXISTS tenant_monthly_quotas (
                    tenant_id TEXT NOT NULL,
                    month_key TEXT NOT NULL,
                    count     INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (tenant_id, month_key),
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_tenant_monthly_quotas_month ON tenant_monthly_quotas(month_key);
            `);
            database.exec(`
                INSERT OR IGNORE INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at)
                SELECT DISTINCT tenant_id, tenant_id, 'free', 1000, 'suspended', '${new Date().toISOString()}'
                FROM call_logs
                WHERE tenant_id IS NOT NULL AND tenant_id != '';
            `);
            database.exec(`
                INSERT INTO tenant_monthly_quotas (tenant_id, month_key, count)
                SELECT tenant_id, month_key, COUNT(*)
                FROM call_logs
                GROUP BY tenant_id, month_key
                ON CONFLICT(tenant_id, month_key) DO UPDATE SET
                    count = MAX(tenant_monthly_quotas.count, excluded.count);
            `);
        },
    },
    {
        version: "3.2.7_metric_obs_trim_index",
        description:
            "Add covering (tenant_id, project_id, metric_name, id) index on metric_observations to eliminate temp B-tree sort during cap trimming",
        up(database) {
            database.exec(`
                CREATE INDEX IF NOT EXISTS idx_metric_obs_tenant_metric_id
                    ON metric_observations (tenant_id, project_id, metric_name, id);
            `);
        },
    },
    {
        version: "3.2.8_call_log_hourly_rollup",
        description:
            "Create call_log_hourly_rollup table and backfill historical hourly call/error/latency rollups from call_logs",
        up(database) {
            database.exec(`
                CREATE TABLE IF NOT EXISTS call_log_hourly_rollup (
                    tenant_id         TEXT NOT NULL,
                    tool_name         TEXT NOT NULL,
                    hour              TEXT NOT NULL,
                    calls             INTEGER NOT NULL DEFAULT 0,
                    errors            INTEGER NOT NULL DEFAULT 0,
                    total_response_ms REAL NOT NULL DEFAULT 0,
                    ${LATENCY_HISTOGRAM_COLUMN_DEFS_SQLITE},
                    PRIMARY KEY (tenant_id, tool_name, hour),
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_call_log_rollup_hour ON call_log_hourly_rollup(hour);
                CREATE INDEX IF NOT EXISTS idx_call_log_rollup_tenant_hour ON call_log_hourly_rollup(tenant_id, hour);
            `);
            database.exec(`
                INSERT OR IGNORE INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at)
                SELECT DISTINCT tenant_id, tenant_id, 'free', 1000, 'suspended', '${new Date().toISOString()}'
                FROM call_logs
                WHERE tenant_id IS NOT NULL AND tenant_id != '';
            `);
            database.exec(`
                INSERT INTO call_log_hourly_rollup (tenant_id, tool_name, hour, calls, errors, total_response_ms)
                SELECT
                    tenant_id,
                    tool_name,
                    substr(called_at, 1, 13) AS hour,
                    COUNT(*) AS calls,
                    SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) AS errors,
                    COALESCE(SUM(COALESCE(response_time_ms, 0)), 0) AS total_response_ms
                FROM call_logs
                WHERE length(called_at) >= 13
                GROUP BY tenant_id, tool_name, substr(called_at, 1, 13)
                ON CONFLICT(tenant_id, tool_name, hour) DO UPDATE SET
                    calls = MAX(call_log_hourly_rollup.calls, excluded.calls),
                    errors = MAX(call_log_hourly_rollup.errors, excluded.errors),
                    total_response_ms = MAX(call_log_hourly_rollup.total_response_ms, excluded.total_response_ms);
            `);
        },
    },
    {
        version: "3.2.9_quota_month_index",
        description: "Add month_key index on tenant_monthly_quotas for indexed >13-month retention pruning",
        up(database) {
            database.exec(`
                CREATE INDEX IF NOT EXISTS idx_tenant_monthly_quotas_month ON tenant_monthly_quotas(month_key);
            `);
        },
    },
    {
        version: "3.3.0_per_tenant_caps_indexes",
        description:
            "Add covering per-tenant trim indexes on session_checkpoints, metric_observations, and call_logs",
        up(database) {
            database.exec(`
                CREATE INDEX IF NOT EXISTS idx_session_checkpoints_tenant_created
                    ON session_checkpoints (tenant_id, created_at);
                CREATE INDEX IF NOT EXISTS idx_metric_obs_tenant_id
                    ON metric_observations (tenant_id, id);
                CREATE INDEX IF NOT EXISTS idx_call_logs_tenant_id
                    ON call_logs (tenant_id, id);
            `);
        },
    },
    {
        version: "3.3.2_reencrypt_webhook_secrets_aad",
        description:
            "Upgrade legacy enc:v1 and plaintext webhooks.secret rows to AAD-bound enc:v2 ciphertext",
        up(database) {
            if (hasWebhookEncryptionKey()) {
                migrateWebhookSecretsSqlite(database);
            }
        },
    },
    {
        version: "3.3.3_call_log_latency_histogram",
        description:
            "Add latency histogram bucket columns (h_0..h_22) to call_log_hourly_rollup and backfill from call_logs",
        up(database) {
            const cols = (
                database.prepare("PRAGMA table_info(call_log_hourly_rollup)").all() as Array<{ name: string }>
            ).map((c) => c.name);
            const colSet = new Set(cols);
            for (const col of LATENCY_HISTOGRAM_COLUMNS) {
                if (!colSet.has(col)) {
                    database.exec(
                        `ALTER TABLE call_log_hourly_rollup ADD COLUMN ${col} INTEGER NOT NULL DEFAULT 0;`
                    );
                }
            }
            const backfillSelectExprs = LATENCY_HISTOGRAM_COLUMNS.map((_, idx) =>
                buildLatencyHistogramBackfillExprSql(idx, "sqlite")
            ).join(",\n                    ");
            const conflictMaxUpdates = LATENCY_HISTOGRAM_COLUMNS.map(
                (c) => `${c} = MAX(call_log_hourly_rollup.${c}, excluded.${c})`
            ).join(",\n                    ");
            database.exec(`
                INSERT INTO call_log_hourly_rollup (
                    tenant_id, tool_name, hour, calls, errors, total_response_ms,
                    ${LATENCY_HISTOGRAM_COLUMNS.join(", ")}
                )
                SELECT
                    tenant_id,
                    tool_name,
                    substr(called_at, 1, 13) AS hour,
                    COUNT(*) AS calls,
                    SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) AS errors,
                    COALESCE(SUM(COALESCE(response_time_ms, 0)), 0) AS total_response_ms,
                    ${backfillSelectExprs}
                FROM call_logs
                WHERE length(called_at) >= 13
                GROUP BY tenant_id, tool_name, substr(called_at, 1, 13)
                ON CONFLICT(tenant_id, tool_name, hour) DO UPDATE SET
                    ${conflictMaxUpdates};
            `);
        },
    },
];

export function initializeDatabase(force: boolean = false): void {
    const rawDb = ensureRawSqliteOpened();
    if (schemaInitialized && !force) return;
    runSqliteMigrations(rawDb, SQLITE_MIGRATIONS);
    if (hasWebhookEncryptionKey()) {
        migrateWebhookSecretsSqlite(rawDb);
    }
    schemaInitialized = true;
}

/** Execute a SQLite WAL checkpoint safely (no-op if DB is unopened or closed). */
export function runWalCheckpoint(mode: "PASSIVE" | "FULL" | "RESTART" | "TRUNCATE" = "PASSIVE"): void {
    if (!_db) return;
    try {
        _db.pragma(`wal_checkpoint(${mode})`);
    } catch {
        /* non-fatal if closed or transiently locked */
    }
}

export default db;
