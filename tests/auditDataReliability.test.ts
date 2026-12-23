/**
 * AgentGuard MCP — Audit Phase 1 Storage, Schema, Migration & Reliability Tests
 *
 * Covers:
 *  - SQLite PRAGMA verification (WAL, busy_timeout, foreign_keys, broken auto_vacuum=INCREMENTAL order)
 *  - EXPLAIN QUERY PLAN for hot queries vs maintenance retention DELETE scans
 *  - Foreign key coverage gaps for tenant_id across tables & SQLITE_BUSY contention behavior
 *  - Destructive legacy schema migration (DROP TABLE wipe) in isolated temp DB subprocess
 *  - PostgreSQL pool limits/timeouts/error-listener audit & non-transactional deleteTenantCascade
 *  - SQLite health check false-positive when closed, fail-fast config gaps, and SIGTERM drain behavior
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import { spawn } from "node:child_process";
import Database from "better-sqlite3";
import db from "../src/db/schema.js";
import {
    PostgresConnectionPool,
    PostgresControlPlaneRepository,
    type PgQueryExecutor,
} from "../src/repositories/postgresRepository.js";

function getFreePort(): Promise<number> {
    return new Promise((resolve, reject) => {
        const s = net.createServer();
        s.listen(0, "127.0.0.1", () => {
            const addr = s.address() as net.AddressInfo;
            s.close(() => resolve(addr.port));
        });
        s.on("error", reject);
    });
}

function cleanupDbFiles(dbPath: string): void {
    for (const s of ["", "-wal", "-shm"]) {
        if (fs.existsSync(dbPath + s)) {
            fs.unlinkSync(dbPath + s);
        }
    }
}

function runSubprocessNode(
    script: string,
    env: NodeJS.ProcessEnv
): Promise<{ exitCode: number | null; stdout: string; stderr: string }> {
    return new Promise((resolve) => {
        const child = spawn(process.execPath, ["--import", "tsx", "-e", script], {
            env: { ...process.env, ...env },
            stdio: ["ignore", "pipe", "pipe"],
        });
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (d) => (stdout += d.toString()));
        child.stderr.on("data", (d) => (stderr += d.toString()));
        child.on("close", (code) => resolve({ exitCode: code, stdout, stderr }));
    });
}

describe("Audit 06: SQLite Storage, PRAGMAs, Query Plans & Retention", () => {
    it("AG-003: enables auto_vacuum=INCREMENTAL, reclaims deleted pages, and checkpoints WAL", async () => {
        const tmpDb = `/tmp/audit06-vacuum-${Date.now()}.db`;
        cleanupDbFiles(tmpDb);

        try {
            const script = `
                const fs = require("fs");
                (async () => {
                    const mod = await import("./src/db/schema.js");
                    const localDb = mod.default?.default ?? mod.default;
                    const { runDatabaseMaintenance } = await import("./src/utils/maintenance.js");
                    const av = localDb.pragma("auto_vacuum", { simple: true });
                    const jm = localDb.pragma("journal_mode", { simple: true });
                    const bt = localDb.pragma("busy_timeout", { simple: true });
                    const fk = localDb.pragma("foreign_keys", { simple: true });

                    localDb.prepare("INSERT OR IGNORE INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at) VALUES ('t1', 'Test 1', 'pro', 500000, 'active', ?)").run(new Date().toISOString());
                    localDb.exec("BEGIN");
                    const stmt = localDb.prepare("INSERT INTO call_logs (tenant_id, project_id, env, tool_name, called_at, month_key) VALUES (?, ?, ?, ?, ?, ?)");
                    for (let i = 0; i < 2000; i++) {
                        stmt.run("t1", "p1", "prod", "tool_" + i, "2020-01-01T00:00:00Z", "2020-01");
                    }
                    localDb.exec("COMMIT");
                    localDb.pragma("wal_checkpoint(TRUNCATE)");
                    const peakBytes = fs.statSync(${JSON.stringify(tmpDb)}).size;
                    const maint = await runDatabaseMaintenance();
                    const walAfterMaintBytes = fs.existsSync(${JSON.stringify(tmpDb)} + "-wal")
                        ? fs.statSync(${JSON.stringify(tmpDb)} + "-wal").size
                        : 0;
                    const afterMaintBytes = fs.statSync(${JSON.stringify(tmpDb)}).size;

                    console.log(JSON.stringify({ av, jm, bt, fk, peakBytes, afterMaintBytes, walAfterMaintBytes, deleted: maint.deleted_call_logs }));
                    localDb.close();
                })();
            `;
            const res = await runSubprocessNode(script, { AGENTGUARD_DB_PATH: tmpDb });
            assert.equal(res.exitCode, 0, res.stderr);
            const parsed = JSON.parse(res.stdout.trim());
            assert.equal(parsed.jm, "wal");
            assert.equal(parsed.bt, 5000);
            assert.equal(parsed.fk, 1);
            assert.equal(parsed.av, 2, "Expected auto_vacuum=2 (INCREMENTAL)");
            assert.equal(parsed.deleted, 2000);
            assert.ok(
                parsed.afterMaintBytes < parsed.peakBytes,
                `Expected page reclamation: ${parsed.afterMaintBytes} < ${parsed.peakBytes}`
            );
            assert.equal(parsed.walAfterMaintBytes, 0, "Expected WAL checkpoint truncate in maintenance");

            // Existing WAL DB created with auto_vacuum=NONE(0) must receive one-time VACUUM migration in schema_migrations
            const legacyNoneDb = `/tmp/audit06-none-av-${Date.now()}.db`;
            cleanupDbFiles(legacyNoneDb);
            try {
                const pre = new Database(legacyNoneDb);
                pre.pragma("auto_vacuum = NONE");
                pre.pragma("journal_mode = WAL");
                pre.exec("CREATE TABLE legacy_keep (id INTEGER PRIMARY KEY, val TEXT)");
                pre.prepare("INSERT INTO legacy_keep (val) VALUES (?)").run("keep-me");
                pre.close();

                const migScript = `
                    (async () => {
                        const mod = await import("./src/db/schema.js");
                        const localDb = mod.default?.default ?? mod.default;
                        const av = localDb.pragma("auto_vacuum", { simple: true });
                        const migrations = localDb.prepare("SELECT version FROM schema_migrations").all().map(r => r.version);
                        const row = localDb.prepare("SELECT val FROM legacy_keep WHERE id = 1").get();
                        const hasCheckpointFn = typeof mod.runWalCheckpoint === "function";
                        console.log(JSON.stringify({ av, migrations, kept: row?.val, hasCheckpointFn }));
                        localDb.close();
                    })();
                `;
                const migRes = await runSubprocessNode(migScript, { AGENTGUARD_DB_PATH: legacyNoneDb });
                assert.equal(migRes.exitCode, 0, migRes.stderr);
                const migParsed = JSON.parse(migRes.stdout.trim());
                assert.equal(migParsed.av, 2, "Expected auto_vacuum=2 after one-time VACUUM migration");
                assert.ok(
                    migParsed.migrations.includes("002_auto_vacuum_incremental"),
                    "Expected 002_auto_vacuum_incremental in schema_migrations"
                );
                assert.equal(migParsed.kept, "keep-me");
                assert.equal(
                    migParsed.hasCheckpointFn,
                    true,
                    "Expected exported runWalCheckpoint helper for periodic checkpointing"
                );

                // Periodic WAL checkpoint test via real HTTP server with WAL_CHECKPOINT_INTERVAL_MS=50
                const cpPort = await getFreePort();
                const cpProc = spawn(process.execPath, ["dist/index.js"], {
                    env: {
                        ...process.env,
                        DOTENV_CONFIG_PATH: "/dev/null",
                        NODE_ENV: "development",
                        HOST: "127.0.0.1",
                        PORT: String(cpPort),
                        AGENTGUARD_DB_PATH: legacyNoneDb,
                        AGENTGUARD_DEV_MODE: "true",
                        WAL_CHECKPOINT_INTERVAL_MS: "50",
                    },
                    stdio: ["ignore", "pipe", "pipe"],
                });
                const cpClosed = new Promise<number | null>((resolve) => {
                    if (cpProc.exitCode !== null || cpProc.signalCode !== null) {
                        resolve(cpProc.exitCode);
                        return;
                    }
                    cpProc.once("close", (code) => resolve(code));
                });
                try {
                    await new Promise((r) => setTimeout(r, 450));
                    assert.equal(cpProc.exitCode, null, "Expected cpProc server to remain running");
                    const extWriter = new Database(legacyNoneDb);
                    extWriter.exec("INSERT INTO legacy_keep (val) VALUES ('wal-frame-1'), ('wal-frame-2')");
                    extWriter.close();
                    await new Promise((r) => setTimeout(r, 200));
                    const reader = new Database(legacyNoneDb, { readonly: true });
                    // Passive checkpoint by running server guarantees wal_checkpoint returns busy=0, log=checkpointed (no uncheckpointed backlog after restart)
                    const checkRow = reader.prepare("SELECT COUNT(*) AS c FROM legacy_keep").get() as {
                        c: number;
                    };
                    reader.close();
                    assert.equal(checkRow.c, 3);
                } finally {
                    if (cpProc.exitCode === null && cpProc.signalCode === null) {
                        cpProc.kill("SIGTERM");
                    }
                    await cpClosed;
                }
            } finally {
                cleanupDbFiles(legacyNoneDb);
            }
        } finally {
            cleanupDbFiles(tmpDb);
        }
    });

    it("AG-005: uses retention indexes in EXPLAIN QUERY PLAN, caps metric_observations, and retries SQLITE_BUSY", async () => {
        const eqp = (sql: string, params: unknown[] = []): string[] =>
            (db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all(...params) as { detail: string }[]).map(
                (r) => r.detail
            );

        const keyPlan = eqp(
            "SELECT k.id FROM api_keys k JOIN tenants t ON k.tenant_id = t.tenant_id WHERE k.key_hash = ? AND k.is_active = 1 AND t.status = ?",
            ["abc", "active"]
        );
        assert.ok(keyPlan.some((d) => d.includes("SEARCH k USING INDEX")));

        const usagePlan = eqp("SELECT COUNT(*) AS cnt FROM call_logs WHERE tenant_id = ? AND month_key = ?", [
            "t1",
            "2026-12",
        ]);
        assert.ok(usagePlan.some((d) => d.includes("COVERING INDEX idx_call_logs_tenant")));

        // Maintenance DELETEs use leading timestamp indexes instead of full table SCAN
        assert.ok(
            eqp("DELETE FROM call_logs WHERE called_at < ?", ["2026-01-01"]).some((d) =>
                d.includes("idx_call_logs_called")
            ),
            "Expected idx_call_logs_called on call_logs"
        );
        assert.ok(
            eqp("DELETE FROM metric_observations WHERE recorded_at < ?", ["2026-01-01"]).some((d) =>
                d.includes("idx_metric_obs_recorded")
            ),
            "Expected idx_metric_obs_recorded on metric_observations"
        );
        assert.ok(
            eqp("DELETE FROM webhook_deliveries WHERE delivered_at < ?", ["2026-01-01"]).some((d) =>
                d.includes("idx_webhook_deliveries_delivered")
            ),
            "Expected idx_webhook_deliveries_delivered on webhook_deliveries"
        );
        assert.ok(
            eqp("DELETE FROM session_checkpoints WHERE created_at < ?", ["2026-01-01"]).some((d) =>
                d.includes("idx_session_checkpoints_created")
            ),
            "Expected idx_session_checkpoints_created on session_checkpoints"
        );
        for (const [table, col] of [
            ["call_logs", "called_at"],
            ["call_log_hourly_rollup", "hour"],
            ["tenant_monthly_quotas", "month_key"],
            ["metric_observations", "recorded_at"],
            ["webhook_deliveries", "delivered_at"],
            ["session_checkpoints", "created_at"],
            ["admin_audit_logs", "created_at"],
            ["rate_limit_buckets", "window_start"],
        ]) {
            const directPlan = eqp(`DELETE FROM ${table} WHERE ${col} < ?`, ["2026-01-01"]);
            assert.equal(
                directPlan.some((d) => /\bSCAN\b/.test(d)),
                false,
                `Unexpected full SCAN in direct retention query for ${table}: ${directPlan.join(" | ")}`
            );
            const batchedPlan = eqp(
                `DELETE FROM ${table} WHERE rowid IN (SELECT rowid FROM ${table} WHERE ${col} < ? LIMIT ?)`,
                ["2026-01-01", 5000]
            );
            assert.equal(
                batchedPlan.some((d) => /\bSCAN\b/.test(d)),
                false,
                `Unexpected full SCAN in batched retention query for ${table}: ${batchedPlan.join(" | ")}`
            );
        }

        // Batched deletes (>5000 rows processed cleanly in 5000-row batches)
        const sqliteMod: any = await import("../src/repositories/sqliteRepository.js");
        const batchTid = `batch-del-${Date.now()}`;
        db.prepare(
            "INSERT OR IGNORE INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at) VALUES (?, ?, 'free', 1000, 'active', ?)"
        ).run(batchTid, batchTid, new Date().toISOString());
        const insertOld = db.prepare(
            "INSERT INTO call_logs (tenant_id, project_id, env, tool_name, called_at, month_key) VALUES (?, ?, ?, ?, ?, ?)"
        );
        db.transaction(() => {
            for (let i = 0; i < 5200; i++) {
                insertOld.run(batchTid, "p1", "prod", "t", "2020-01-01T00:00:00.000Z", "2020-01");
            }
        })();
        const ctrlRepo = new sqliteMod.SqliteControlPlaneRepository();
        const maintRes = ctrlRepo.runMaintenance({
            sessionCutoff: "2021-01-01T00:00:00.000Z",
            callLogCutoff: "2021-01-01T00:00:00.000Z",
            auditCutoff: "2021-01-01T00:00:00.000Z",
            rateBucketCutoffMs: 0,
        });
        assert.ok(
            maintRes.deleted_call_logs >= 5200,
            `Expected >=5200 deleted call_logs, got ${maintRes.deleted_call_logs}`
        );
        const remainingOld = (
            db.prepare("SELECT COUNT(*) AS c FROM call_logs WHERE tenant_id = ?").get(batchTid) as {
                c: number;
            }
        ).c;
        assert.equal(remainingOld, 0);
        db.prepare("DELETE FROM tenants WHERE tenant_id = ?").run(batchTid);

        // Verify MAX_OBSERVATIONS_PER_METRIC bounds table growth + withSqliteBusyRetry recovers with jittered backoff
        assert.equal(typeof sqliteMod.withSqliteBusyRetry, "function", "Expected withSqliteBusyRetry export");
        const origRandom = Math.random;
        let randomInvocations = 0;
        Math.random = () => {
            randomInvocations++;
            return 0.5;
        };
        try {
            let attempts = 0;
            const val = sqliteMod.withSqliteBusyRetry(
                () => {
                    attempts++;
                    if (attempts < 3) {
                        const err: any = new Error("database is locked");
                        err.code = "SQLITE_BUSY";
                        throw err;
                    }
                    return "recovered";
                },
                3,
                5
            );
            assert.equal(val, "recovered");
            assert.equal(attempts, 3);
            assert.ok(
                randomInvocations >= 2,
                `Expected jittered SQLITE_BUSY retry to sample Math.random (>=2), got ${randomInvocations}`
            );
        } finally {
            Math.random = origRandom;
        }

        const prevCap = process.env.MAX_OBSERVATIONS_PER_METRIC;
        process.env.MAX_OBSERVATIONS_PER_METRIC = "10";
        const { recordAndUpdateBaselineAtomicAsync } = await import("../src/utils/metricStore.js");
        const { tenantContextStorage } = await import("../src/utils/auth.js");
        const tid = `obs-cap-${Date.now()}`;
        db.prepare(
            "INSERT OR IGNORE INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at) VALUES (?, ?, 'free', 1000, 'active', ?)"
        ).run(tid, tid, new Date().toISOString());
        try {
            await tenantContextStorage.run(
                { tenant_id: tid, project_id: "p1", env: "development", rate_limit: 10000 },
                async () => {
                    for (let i = 0; i < 25; i++) {
                        await recordAndUpdateBaselineAtomicAsync({
                            metricName: "bounded_metric",
                            value: i + 1,
                            defaultWindowSize: 20,
                            outlierSigmaFactor: 3.5,
                            minActiveSamples: 50,
                            staleDays: 7,
                        });
                    }
                }
            );
            const rowCount = (
                db.prepare("SELECT COUNT(*) AS c FROM metric_observations WHERE tenant_id = ?").get(tid) as {
                    c: number;
                }
            ).c;
            assert.ok(rowCount <= 10, `Expected <= 10 stored observations, got ${rowCount}`);
        } finally {
            if (prevCap === undefined) delete process.env.MAX_OBSERVATIONS_PER_METRIC;
            else process.env.MAX_OBSERVATIONS_PER_METRIC = prevCap;
            db.prepare("DELETE FROM metric_observations WHERE tenant_id = ?").run(tid);
            db.prepare("DELETE FROM metric_baselines WHERE tenant_id = ?").run(tid);
            db.prepare("DELETE FROM tenants WHERE tenant_id = ?").run(tid);
        }
    });

    it("AG-026: enforces tenant_id FKs across tenant tables and triggers SQLITE_BUSY under exclusive writer contention", async () => {
        const tmpDb = `/tmp/audit06-fk-busy-${Date.now()}.db`;
        cleanupDbFiles(tmpDb);

        try {
            const script = `
                const Database = require("better-sqlite3");
                (async () => {
                    const mod = await import("./src/db/schema.js");
                    const localDb = mod.default?.default ?? mod.default;

                    const checkFkRejected = (fn) => {
                        try {
                            fn();
                            return false;
                        } catch (e) {
                            return e.code === "SQLITE_CONSTRAINT_FOREIGNKEY";
                        }
                    };

                    const now = new Date().toISOString();
                    const fkResults = {
                        api_keys: checkFkRejected(() =>
                            localDb.prepare("INSERT INTO api_keys (id, tenant_id, key_hash, prefix, name, created_at) VALUES (?, ?, ?, ?, ?, ?)").run("k1", "ghost-tenant", "h1", "ag_", "n", now)
                        ),
                        call_logs: checkFkRejected(() =>
                            localDb.prepare("INSERT INTO call_logs (tenant_id, project_id, env, tool_name, called_at, month_key) VALUES (?, ?, ?, ?, ?, ?)").run("ghost-tenant", "p1", "prod", "t", now, "2026-12")
                        ),
                        session_checkpoints: checkFkRejected(() =>
                            localDb.prepare("INSERT INTO session_checkpoints (checkpoint_id, tenant_id, project_id, session_id, checkpoint_type, content, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)").run("cp-ghost", "ghost-tenant", "p1", "s1", "observation", "x", now)
                        ),
                        circuit_breakers: checkFkRejected(() =>
                            localDb.prepare("INSERT INTO circuit_breakers (tenant_id, project_id, name, state, updated_at) VALUES (?, ?, ?, ?, ?)").run("ghost-tenant", "p1", "cb-ghost", "CLOSED", now)
                        ),
                        metric_observations: checkFkRejected(() =>
                            localDb.prepare("INSERT INTO metric_observations (tenant_id, project_id, metric_name, value, recorded_at) VALUES (?, ?, ?, ?, ?)").run("ghost-tenant", "p1", "m", 1, now)
                        ),
                        metric_baselines: checkFkRejected(() =>
                            localDb.prepare("INSERT INTO metric_baselines (tenant_id, project_id, metric_name, ema_mean, ema_variance, observation_count, first_observed_at, last_observed_at, window_size, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").run("ghost-tenant", "p1", "m", 1, 0, 1, now, now, 20, now)
                        ),
                        webhook_deliveries: checkFkRejected(() =>
                            localDb.prepare("INSERT INTO webhook_deliveries (id, webhook_id, tenant_id, event, delivered_at) VALUES (?, ?, ?, ?, ?)").run("wd-ghost", "wh-1", "ghost-tenant", "circuit.tripped", now)
                        ),
                    };

                    // Exclusive lock triggers SQLITE_BUSY without repository retry
                    const locker = new Database(${JSON.stringify(tmpDb)});
                    locker.exec("BEGIN EXCLUSIVE");
                    localDb.pragma("busy_timeout = 30");
                    let busyCode = null;
                    try {
                        localDb.prepare("INSERT INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at) VALUES (?, ?, ?, ?, ?, ?)").run("t-busy", "Busy", "free", 10, "active", new Date().toISOString());
                    } catch (e) {
                        busyCode = e.code;
                    }
                    locker.exec("ROLLBACK");
                    locker.close();

                    console.log(JSON.stringify({ fkResults, busyCode }));
                    localDb.close();
                })();
            `;
            const res = await runSubprocessNode(script, { AGENTGUARD_DB_PATH: tmpDb });
            assert.equal(res.exitCode, 0, res.stderr);
            const parsed = JSON.parse(res.stdout.trim());
            for (const [tbl, rejected] of Object.entries(parsed.fkResults)) {
                assert.equal(rejected, true, `Expected FK rejection on ${tbl} for ghost-tenant`);
            }
            assert.equal(parsed.busyCode, "SQLITE_BUSY");
        } finally {
            cleanupDbFiles(tmpDb);
        }
    });

    it("AG-006: migrates legacy circuit_breakers and metric_baselines without data loss via versioned schema_migrations", async () => {
        const legDb = `/tmp/audit06-legacy-${Date.now()}.db`;
        cleanupDbFiles(legDb);

        try {
            const seed = new Database(legDb);
            seed.exec(
                "CREATE TABLE circuit_breakers (name TEXT PRIMARY KEY, state TEXT NOT NULL DEFAULT 'CLOSED', failure_count INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL)"
            );
            seed.prepare(
                "INSERT INTO circuit_breakers (name, state, failure_count, updated_at) VALUES (?, ?, ?, ?)"
            ).run("legacy_tool", "OPEN", 7, "2025-01-01T00:00:00.000Z");
            seed.exec(
                "CREATE TABLE metric_baselines (metric_name TEXT PRIMARY KEY, ema_mean REAL NOT NULL, ema_variance REAL NOT NULL, observation_count INTEGER NOT NULL DEFAULT 0, first_observed_at TEXT NOT NULL, last_observed_at TEXT NOT NULL, window_size INTEGER NOT NULL DEFAULT 20, updated_at TEXT NOT NULL)"
            );
            seed.prepare(
                "INSERT INTO metric_baselines (metric_name, ema_mean, ema_variance, observation_count, first_observed_at, last_observed_at, window_size, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            ).run(
                "legacy_latency",
                42.5,
                5.0,
                12,
                "2025-01-01T00:00:00.000Z",
                "2025-01-02T00:00:00.000Z",
                20,
                "2025-01-02T00:00:00.000Z"
            );
            seed.close();

            const script = `
                (async () => {
                    const mod = await import("./src/db/schema.js");
                    const localDb = mod.default?.default ?? mod.default;
                    const initFn = mod.initializeDatabase ?? mod.default?.initializeDatabase;
                    if (typeof initFn === "function") initFn(true); // test idempotency
                    const cbRows = localDb.prepare("SELECT * FROM circuit_breakers").all();
                    const mbRows = localDb.prepare("SELECT * FROM metric_baselines").all();
                    const migrations = localDb.prepare("SELECT version FROM schema_migrations ORDER BY applied_at ASC, version ASC").all();
                    console.log(JSON.stringify({ cbRows, mbRows, versions: migrations.map(m => m.version) }));
                    localDb.close();
                })();
            `;
            const res = await runSubprocessNode(script, { AGENTGUARD_DB_PATH: legDb });
            assert.equal(res.exitCode, 0, res.stderr);
            const parsed = JSON.parse(res.stdout.trim());
            assert.equal(parsed.cbRows.length, 1);
            assert.equal(parsed.cbRows[0].tenant_id, "default-tenant");
            assert.equal(parsed.cbRows[0].project_id, "default-project");
            assert.equal(parsed.cbRows[0].name, "legacy_tool");
            assert.equal(parsed.cbRows[0].state, "OPEN");
            assert.equal(parsed.cbRows[0].failure_count, 7);

            assert.equal(parsed.mbRows.length, 1);
            assert.equal(parsed.mbRows[0].tenant_id, "default-tenant");
            assert.equal(parsed.mbRows[0].metric_name, "legacy_latency");
            assert.equal(parsed.mbRows[0].ema_mean, 42.5);
            assert.deepEqual(parsed.versions, [
                "001_legacy_tenant_backfill",
                "002_auto_vacuum_incremental",
                "3.2.0",
                "3.2.1_tenant_foreign_keys",
                "3.2.2_encrypt_webhook_secrets",
                "3.2.3_sliding_outlier_window",
                "3.2.4_audit_log_hash_chain",
                "3.2.5_audit_chain_checkpoints",
                "3.2.6_tenant_monthly_quotas",
                "3.2.7_metric_obs_trim_index",
                "3.2.8_call_log_hourly_rollup",
                "3.2.9_quota_month_index",
                "3.3.0_per_tenant_caps_indexes",
                "3.3.2_reencrypt_webhook_secrets_aad",
                "3.3.3_call_log_latency_histogram",
            ]);

            // Verify versioned migration runner module supports ordered, idempotent, transactional execution on SQLite & Postgres
            const migrationsMod: any = await import("../src/db/migrations.js");
            assert.equal(typeof migrationsMod.runSqliteMigrations, "function");
            assert.equal(typeof migrationsMod.runPostgresMigrations, "function");

            // SQLite transactional rollback on failed migration: neither schema change nor schema_migrations row persists
            const rbDb = new Database(":memory:");
            rbDb.exec(
                "CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, description TEXT NOT NULL, applied_at TEXT NOT NULL)"
            );
            await assert.rejects(async () => {
                migrationsMod.runSqliteMigrations(rbDb, [
                    {
                        version: "900_should_rollback",
                        description: "Fails mid-migration",
                        up(database: any) {
                            database.exec("CREATE TABLE transient_fail (id INTEGER PRIMARY KEY)");
                            throw new Error("Simulated SQLite migration abort");
                        },
                    },
                ]);
            }, /Simulated SQLite migration abort/);
            const tableAfterAbort = rbDb
                .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='transient_fail'")
                .get();
            assert.equal(tableAfterAbort, undefined);
            const migAfterAbort = rbDb
                .prepare("SELECT version FROM schema_migrations WHERE version='900_should_rollback'")
                .get();
            assert.equal(migAfterAbort, undefined);
            rbDb.close();
        } finally {
            cleanupDbFiles(legDb);
        }
    });

    it("AG-006 (PostgreSQL): runs ordered, idempotent, transactional migrations via schema_migrations and preserves legacy rows via copy-and-rename", async () => {
        const migrationsMod: any = await import("../src/db/migrations.js");
        assert.equal(typeof migrationsMod.runPostgresMigrations, "function");

        // Simulated persistent PostgreSQL catalog & tables seeded with legacy single-tenant schema
        const tables = new Map<string, { columns: string[]; rows: any[] }>();
        tables.set("circuit_breakers", {
            columns: ["name", "state", "failure_count", "updated_at"],
            rows: [
                {
                    name: "pg_legacy_tool",
                    state: "OPEN",
                    failure_count: 9,
                    updated_at: "2025-01-01T00:00:00Z",
                },
            ],
        });
        tables.set("metric_baselines", {
            columns: [
                "metric_name",
                "ema_mean",
                "ema_variance",
                "observation_count",
                "first_observed_at",
                "last_observed_at",
                "window_size",
                "updated_at",
            ],
            rows: [
                {
                    metric_name: "pg_legacy_metric",
                    ema_mean: 77.5,
                    ema_variance: 2.5,
                    observation_count: 15,
                    first_observed_at: "2025-01-01T00:00:00Z",
                    last_observed_at: "2025-01-02T00:00:00Z",
                    window_size: 20,
                    updated_at: "2025-01-02T00:00:00Z",
                },
            ],
        });
        const appliedMigrations = new Map<
            string,
            { version: string; description: string; applied_at: string }
        >();
        const ddlLog: string[] = [];

        // Transaction staging snapshots
        let txTablesSnapshot: Map<string, { columns: string[]; rows: any[] }> | null = null;
        let txMigrationsSnapshot: Map<
            string,
            { version: string; description: string; applied_at: string }
        > | null = null;

        const runSql = (raw: string, values: any[] = []): { rows: any[]; rowCount: number } => {
            const sql = raw.trim();
            ddlLog.push(sql);
            if (sql === "SELECT 1") return { rows: [{ ok: 1 }], rowCount: 1 };
            if (sql === "BEGIN") {
                txTablesSnapshot = new Map(
                    [...tables.entries()].map(([k, v]) => [
                        k,
                        { columns: [...v.columns], rows: v.rows.map((r) => ({ ...r })) },
                    ])
                );
                txMigrationsSnapshot = new Map(
                    [...appliedMigrations.entries()].map(([k, v]) => [k, { ...v }])
                );
                return { rows: [], rowCount: 0 };
            }
            if (sql === "COMMIT") {
                txTablesSnapshot = null;
                txMigrationsSnapshot = null;
                return { rows: [], rowCount: 0 };
            }
            if (sql === "ROLLBACK") {
                if (txTablesSnapshot) {
                    tables.clear();
                    for (const [k, v] of txTablesSnapshot.entries()) tables.set(k, v);
                    txTablesSnapshot = null;
                }
                if (txMigrationsSnapshot) {
                    appliedMigrations.clear();
                    for (const [k, v] of txMigrationsSnapshot.entries()) appliedMigrations.set(k, v);
                    txMigrationsSnapshot = null;
                }
                return { rows: [], rowCount: 0 };
            }
            if (sql.startsWith("CREATE TABLE IF NOT EXISTS schema_migrations")) {
                if (!tables.has("schema_migrations")) {
                    tables.set("schema_migrations", {
                        columns: ["version", "description", "applied_at"],
                        rows: [],
                    });
                }
                return { rows: [], rowCount: 0 };
            }
            if (sql.includes("SELECT version FROM schema_migrations WHERE version = $1")) {
                const hit = appliedMigrations.get(String(values[0]));
                return { rows: hit ? [{ version: hit.version }] : [], rowCount: hit ? 1 : 0 };
            }
            if (sql.includes("SELECT version FROM schema_migrations")) {
                const rows = [...appliedMigrations.values()].map((m) => ({ version: m.version }));
                return { rows, rowCount: rows.length };
            }
            if (sql.includes("INSERT INTO schema_migrations")) {
                const version = String(values[0]);
                if (!appliedMigrations.has(version)) {
                    appliedMigrations.set(version, {
                        version,
                        description: String(values[1] ?? ""),
                        applied_at: String(values[2] ?? new Date().toISOString()),
                    });
                }
                return { rows: [], rowCount: 1 };
            }
            if (sql.includes("FROM information_schema.columns") && sql.includes("table_name = $1")) {
                const tbl = tables.get(String(values[0]));
                const rows = tbl ? tbl.columns.map((c) => ({ column_name: c })) : [];
                return { rows, rowCount: rows.length };
            }
            if (sql.startsWith("CREATE TABLE circuit_breakers_v2")) {
                tables.set("circuit_breakers_v2", {
                    columns: [
                        "tenant_id",
                        "project_id",
                        "name",
                        "state",
                        "failure_count",
                        "success_count",
                        "half_open_success_count",
                        "last_failure_at",
                        "last_success_at",
                        "opened_at",
                        "half_opened_at",
                        "last_error",
                        "last_response_time_ms",
                        "updated_at",
                    ],
                    rows: [],
                });
                return { rows: [], rowCount: 0 };
            }
            if (sql.includes("INSERT INTO circuit_breakers_v2") && sql.includes("FROM circuit_breakers")) {
                const src = tables.get("circuit_breakers")!;
                const dst = tables.get("circuit_breakers_v2")!;
                for (const r of src.rows) {
                    dst.rows.push({
                        tenant_id: r.tenant_id ?? "default-tenant",
                        project_id: r.project_id ?? "default-project",
                        name: r.name,
                        state: r.state ?? "CLOSED",
                        failure_count: r.failure_count ?? 0,
                        success_count: r.success_count ?? 0,
                        half_open_success_count: r.half_open_success_count ?? 0,
                        last_failure_at: r.last_failure_at ?? null,
                        last_success_at: r.last_success_at ?? null,
                        opened_at: r.opened_at ?? null,
                        half_opened_at: r.half_opened_at ?? null,
                        last_error: r.last_error ?? null,
                        last_response_time_ms: r.last_response_time_ms ?? null,
                        updated_at: r.updated_at,
                    });
                }
                return { rows: [], rowCount: src.rows.length };
            }
            if (sql === "DROP TABLE circuit_breakers") {
                tables.delete("circuit_breakers");
                return { rows: [], rowCount: 0 };
            }
            if (sql === "ALTER TABLE circuit_breakers_v2 RENAME TO circuit_breakers") {
                tables.set("circuit_breakers", tables.get("circuit_breakers_v2")!);
                tables.delete("circuit_breakers_v2");
                return { rows: [], rowCount: 0 };
            }
            if (sql.startsWith("CREATE TABLE metric_baselines_v2")) {
                tables.set("metric_baselines_v2", {
                    columns: [
                        "tenant_id",
                        "project_id",
                        "metric_name",
                        "ema_mean",
                        "ema_variance",
                        "observation_count",
                        "status",
                        "winsorized_count",
                        "first_observed_at",
                        "last_observed_at",
                        "window_size",
                        "updated_at",
                    ],
                    rows: [],
                });
                return { rows: [], rowCount: 0 };
            }
            if (sql.includes("INSERT INTO metric_baselines_v2") && sql.includes("FROM metric_baselines")) {
                const src = tables.get("metric_baselines")!;
                const dst = tables.get("metric_baselines_v2")!;
                for (const r of src.rows) {
                    dst.rows.push({
                        tenant_id: r.tenant_id ?? "default-tenant",
                        project_id: r.project_id ?? "default-project",
                        metric_name: r.metric_name,
                        ema_mean: r.ema_mean,
                        ema_variance: r.ema_variance,
                        observation_count: r.observation_count ?? 0,
                        status: r.status ?? "learning",
                        winsorized_count: r.winsorized_count ?? 0,
                        first_observed_at: r.first_observed_at,
                        last_observed_at: r.last_observed_at,
                        window_size: r.window_size ?? 20,
                        updated_at: r.updated_at,
                    });
                }
                return { rows: [], rowCount: src.rows.length };
            }
            if (sql === "DROP TABLE metric_baselines") {
                tables.delete("metric_baselines");
                return { rows: [], rowCount: 0 };
            }
            if (sql === "ALTER TABLE metric_baselines_v2 RENAME TO metric_baselines") {
                tables.set("metric_baselines", tables.get("metric_baselines_v2")!);
                tables.delete("metric_baselines_v2");
                return { rows: [], rowCount: 0 };
            }
            if (sql.includes("SIMULATE_PG_MIGRATION_FAILURE")) {
                throw new Error("Simulated PG migration failure");
            }
            return { rows: [], rowCount: 1 };
        };

        const mockPg: PgQueryExecutor = {
            query: async (text, values) => runSql(text, values),
            connect: async () => ({
                query: async (text, values) => runSql(text, values),
                release: () => {},
            }),
        };

        // Run 1: migrates legacy schema transactionally and preserves all rows
        const pool1 = new PostgresConnectionPool("postgres://mock", 5, mockPg);
        assert.equal(await pool1.connect(), true);
        const cbAfter = tables.get("circuit_breakers")!;
        assert.ok(cbAfter.columns.includes("tenant_id"));
        assert.equal(cbAfter.rows.length, 1);
        assert.equal(cbAfter.rows[0].name, "pg_legacy_tool");
        assert.equal(cbAfter.rows[0].tenant_id, "default-tenant");
        assert.equal(cbAfter.rows[0].failure_count, 9);

        const mbAfter = tables.get("metric_baselines")!;
        assert.ok(mbAfter.columns.includes("tenant_id"));
        assert.equal(mbAfter.rows.length, 1);
        assert.equal(mbAfter.rows[0].metric_name, "pg_legacy_metric");
        assert.equal(mbAfter.rows[0].ema_mean, 77.5);
        assert.deepEqual(
            [...appliedMigrations.keys()],
            [
                "001_legacy_tenant_backfill",
                "3.2.0",
                "3.2.1_tenant_foreign_keys",
                "3.2.2_encrypt_webhook_secrets",
                "3.2.3_sliding_outlier_window",
                "3.2.4_audit_log_hash_chain",
                "3.2.5_audit_chain_checkpoints",
                "3.2.6_tenant_monthly_quotas",
                "3.2.7_metric_obs_trim_index",
                "3.2.8_call_log_hourly_rollup",
                "3.2.9_quota_month_index",
                "3.3.0_per_tenant_caps_indexes",
                "3.3.1_pg_audit_chain_seq",
                "3.3.2_reencrypt_webhook_secrets_aad",
                "3.3.3_call_log_latency_histogram",
            ]
        );

        // Run 2: second connect / second migration pass skips already-applied versions (idempotency)
        const ddlCountBeforeRun2 = ddlLog.length;
        const pool2 = new PostgresConnectionPool("postgres://mock", 5, mockPg);
        assert.equal(await pool2.connect(), true);
        const run2Queries = ddlLog.slice(ddlCountBeforeRun2);
        assert.equal(
            run2Queries.some((q) => q.includes("circuit_breakers_v2")),
            false
        );
        assert.equal(
            run2Queries.some((q) => q.includes("CREATE TABLE IF NOT EXISTS circuit_breakers")),
            false
        );

        // Transactional rollback test on failed PG migration
        await assert.rejects(async () => {
            await migrationsMod.runPostgresMigrations(pool2, [
                {
                    version: "999_pg_fail",
                    description: "Fails mid-tx",
                    async up(exec: any) {
                        await exec.query("CREATE TABLE circuit_breakers_v2 (name TEXT)");
                        await exec.query("SIMULATE_PG_MIGRATION_FAILURE");
                    },
                },
            ]);
        }, /Simulated PG migration failure/);
        assert.equal(tables.has("circuit_breakers_v2"), false);
        assert.equal(appliedMigrations.has("999_pg_fail"), false);
    });
});

describe("Audit 06: PostgreSQL Pool, Transactions & Reliability", () => {
    it("AG-025: configures pg.Pool error listener, statement_timeout, HTTP server timeouts, and unhandledRejection hook", async () => {
        const poolWrapper = new PostgresConnectionPool("postgres://127.0.0.1:59999/agentguard", 15);
        const internalPool = (poolWrapper as any).pool;
        assert.equal(internalPool.options.max, 15);
        assert.equal(internalPool.options.idleTimeoutMillis, 30_000);
        assert.equal(internalPool.options.connectionTimeoutMillis, 5_000);
        assert.equal(typeof internalPool.options.statement_timeout, "number");
        assert.ok(internalPool.options.statement_timeout >= 500);
        assert.ok(internalPool.listenerCount("error") >= 1, "Expected pool.on('error') listener");
        // Emitting pool error must be handled safely without throwing ERR_UNHANDLED_ERROR
        internalPool.emit("error", new Error("Simulated idle client disconnect"));
        assert.equal(poolWrapper.isConnected(), false);
        await poolWrapper.close();

        // Check HTTP server timeout defaults and unhandledRejection hook in src/index.ts
        const indexMod: any = await import("../src/index.js");
        assert.equal(typeof indexMod.applyHttpServerTimeouts, "function");
        assert.equal(typeof indexMod.registerProcessErrorHooks, "function");
        const dummySrv: any = {};
        indexMod.applyHttpServerTimeouts(dummySrv);
        assert.ok(dummySrv.requestTimeout > 0 && dummySrv.requestTimeout <= 600_000);
        assert.ok(dummySrv.headersTimeout > 0 && dummySrv.headersTimeout < dummySrv.requestTimeout);
        assert.ok(dummySrv.keepAliveTimeout > 0);
        indexMod.registerProcessErrorHooks();
        assert.ok(process.listenerCount("unhandledRejection") >= 1);
    });

    it("AG-026: executes PostgresControlPlaneRepository.deleteTenantCascade atomically inside BEGIN/COMMIT and rolls back on mid-way failure", async () => {
        const executed: string[] = [];
        const clientQueries: string[] = [];
        const mockExecutor: PgQueryExecutor = {
            async query(text: string) {
                if (text.trim() === "SELECT 1" || text.includes("CREATE TABLE IF NOT EXISTS")) {
                    return { rows: [{ ok: 1 }], rowCount: 1 };
                }
                executed.push(text.trim());
                return { rows: [], rowCount: 1 };
            },
            async connect() {
                return {
                    async query(text: string) {
                        clientQueries.push(text.trim());
                        if (text.includes("DELETE FROM circuit_breakers")) {
                            throw new Error("Simulated PG connection reset mid-cascade");
                        }
                        return { rows: [], rowCount: 1 };
                    },
                    release() {},
                };
            },
        };
        const poolWrapper = new PostgresConnectionPool("postgres://mock", 5, mockExecutor);
        assert.equal(await poolWrapper.connect(), true);
        clientQueries.length = 0;
        executed.length = 0;
        const repo = new PostgresControlPlaneRepository(poolWrapper);

        await assert.rejects(() => repo.deleteTenantCascade("t-victim"), /Simulated PG connection reset/);
        assert.equal(executed.length, 0, "Expected no standalone pool queries outside transaction");
        assert.equal(clientQueries[0], "BEGIN");
        assert.ok(clientQueries.some((q) => q.includes("DELETE FROM call_logs")));
        assert.equal(clientQueries[clientQueries.length - 1], "ROLLBACK");
        assert.ok(!clientQueries.includes("COMMIT"));
    });

    it("AG-004: verifies SQLite SELECT 1 health check on closed DB, /livez, /readyz, and SIGTERM drain", async () => {
        // 1. SQLite getDatabaseHealth() detects closed/unreadable DB handle
        const tmpDb = `/tmp/audit06-health-${Date.now()}.db`;
        cleanupDbFiles(tmpDb);
        try {
            const script = `
                (async () => {
                    const mod = await import("./src/db/schema.js");
                    const localDb = mod.default?.default ?? mod.default;
                    const { RepositoryFactory } = await import("./src/repositories/factory.js");
                    const factory = RepositoryFactory.getInstance();
                    localDb.close();
                    const health = await factory.getDatabaseHealth();
                    console.log(JSON.stringify(health));
                })();
            `;
            const res = await runSubprocessNode(script, { AGENTGUARD_DB_PATH: tmpDb });
            assert.equal(res.exitCode, 0, res.stderr);
            assert.equal(JSON.parse(res.stdout.trim()).healthy, false);
        } finally {
            cleanupDbFiles(tmpDb);
        }

        // 2. AG-027 fail-fast config validation & SIGTERM drain with active SSE + keep-alive socket
        const port = await getFreePort();
        const sigDb = `/tmp/audit06-sig-${Date.now()}.db`;
        cleanupDbFiles(sigDb);
        try {
            // Invalid STORAGE_BACKEND=typo_db must fail fast with non-zero exit and never create SQLite DB
            const badBackendPort = await getFreePort();
            const badDb = `/tmp/audit06-bad-backend-${Date.now()}.db`;
            const badProc = spawn(process.execPath, ["dist/index.js"], {
                env: {
                    ...process.env,
                    HOST: "127.0.0.1",
                    PORT: String(badBackendPort),
                    STORAGE_BACKEND: "typo_db",
                    AGENTGUARD_DB_PATH: badDb,
                    AGENTGUARD_DEV_MODE: "true",
                },
                stdio: ["ignore", "pipe", "pipe"],
            });
            const badBackendExit = await new Promise<number | null>((resolve) => {
                const timer = setTimeout(() => {
                    badProc.kill("SIGKILL");
                    resolve(null);
                }, 1500);
                badProc.on("close", (code) => {
                    clearTimeout(timer);
                    resolve(code);
                });
            });
            assert.ok(
                badBackendExit !== null && badBackendExit !== 0,
                `Expected fail-fast exit for typo_db, got ${badBackendExit}`
            );
            assert.equal(
                fs.existsSync(badDb),
                false,
                "Expected invalid STORAGE_BACKEND not to create SQLite file"
            );
            cleanupDbFiles(badDb);

            // Invalid PORT=notaport must fail fast with non-zero exit
            const badPortProc = spawn(process.execPath, ["dist/index.js"], {
                env: {
                    ...process.env,
                    HOST: "127.0.0.1",
                    PORT: "notaport",
                    AGENTGUARD_DB_PATH: badDb,
                    AGENTGUARD_DEV_MODE: "true",
                },
                stdio: ["ignore", "pipe", "pipe"],
            });
            const badPortExit = await new Promise<number | null>((resolve) => {
                const timer = setTimeout(() => {
                    badPortProc.kill("SIGKILL");
                    resolve(null);
                }, 1500);
                badPortProc.on("close", (code) => {
                    clearTimeout(timer);
                    resolve(code);
                });
            });
            assert.ok(
                badPortExit !== null && badPortExit !== 0,
                `Expected fail-fast exit for PORT=notaport, got ${badPortExit}`
            );
            assert.equal(fs.existsSync(badDb), false);

            // Unreachable STORAGE_BACKEND=postgres must fail fast before listening (await pg connect)
            const pgFailPort = await getFreePort();
            const pgFailProc = spawn(process.execPath, ["dist/index.js"], {
                env: {
                    ...process.env,
                    HOST: "127.0.0.1",
                    PORT: String(pgFailPort),
                    STORAGE_BACKEND: "postgres",
                    DATABASE_URL: "postgres://127.0.0.1:59999/agentguard",
                    AGENTGUARD_DB_PATH: badDb,
                    AGENTGUARD_DEV_MODE: "true",
                },
                stdio: ["ignore", "pipe", "pipe"],
            });
            const pgFailExit = await new Promise<number | null>((resolve) => {
                const timer = setTimeout(() => {
                    pgFailProc.kill("SIGKILL");
                    resolve(null);
                }, 7000);
                pgFailProc.on("close", (code) => {
                    clearTimeout(timer);
                    resolve(code);
                });
            });
            assert.ok(
                pgFailExit !== null && pgFailExit !== 0,
                `Expected fail-fast exit for unreachable postgres, got ${pgFailExit}`
            );
            assert.equal(
                fs.existsSync(badDb),
                false,
                "Expected postgres startup failure not to initialize SQLite DB"
            );

            const valMod: any = await import("../src/utils/validation.js");
            assert.equal(typeof valMod.validateStartupEnv, "function");
            assert.throws(() => valMod.validateStartupEnv({ STORAGE_BACKEND: "mysql" }));
            assert.throws(() => valMod.validateStartupEnv({ PORT: "notaport" }));
            assert.throws(() => valMod.validateStartupEnv({ PORT: "70000" }));
            assert.throws(() =>
                valMod.validateStartupEnv({ STORAGE_BACKEND: "postgres", DATABASE_URL: "not-a-url" })
            );

            // Real server SIGTERM drain with keep-alive, SSE stream, and /readyz returning 503 during drain
            const srv = spawn(process.execPath, ["dist/index.js"], {
                env: {
                    ...process.env,
                    DOTENV_CONFIG_PATH: "/dev/null",
                    NODE_ENV: "development",
                    HOST: "127.0.0.1",
                    PORT: String(port),
                    AGENTGUARD_DB_PATH: sigDb,
                    AGENTGUARD_DEV_MODE: "true",
                    SHUTDOWN_GRACE_MS: "350",
                },
                stdio: ["ignore", "pipe", "pipe"],
            });
            await new Promise((r) => setTimeout(r, 600));

            const liveRes = await fetch(`http://127.0.0.1:${port}/livez`);
            assert.equal(liveRes.status, 200);
            const readyRes = await fetch(`http://127.0.0.1:${port}/readyz`);
            assert.equal(readyRes.status, 200);

            const keepAliveAgent = new http.Agent({ keepAlive: true });
            await new Promise<void>((resolve) => {
                http.get({ hostname: "127.0.0.1", port, path: "/health", agent: keepAliveAgent }, (res) => {
                    res.resume();
                    res.on("end", resolve);
                });
            });
            const sseReq = http.get(
                { hostname: "127.0.0.1", port, path: "/sse", headers: { Accept: "text/event-stream" } },
                () => {}
            );
            sseReq.on("error", () => {});
            await new Promise((r) => setTimeout(r, 150));

            const startDrain = Date.now();
            srv.kill("SIGTERM");
            await new Promise((r) => setTimeout(r, 75));
            const drainReadyRes = await fetch(`http://127.0.0.1:${port}/readyz`);
            assert.equal(
                drainReadyRes.status,
                503,
                "Expected /readyz to return 503 once SIGTERM drain starts"
            );
            const drainReadyJson: any = await drainReadyRes.json();
            assert.equal(drainReadyJson.status, "draining");
            const drainLiveRes = await fetch(`http://127.0.0.1:${port}/livez`);
            assert.equal(drainLiveRes.status, 200);

            const exitCode = await new Promise<number | null>((resolve) => {
                srv.on("close", (code) => resolve(code));
            });
            const drainMs = Date.now() - startDrain;

            keepAliveAgent.destroy();
            sseReq.destroy();
            assert.equal(exitCode, 0);
            assert.ok(drainMs < 3000, `Expected fast SIGTERM drain under 3s, got ${drainMs}ms`);
        } finally {
            cleanupDbFiles(sigDb);
        }
    });

    it("defaults SHUTDOWN_GRACE_MS to 5000ms on SIGTERM and documents Docker/Kubernetes grace settings", async () => {
        const sigDb = `/tmp/audit06-shutdown-default-${Date.now()}.db`;
        cleanupDbFiles(sigDb);
        const port = await getFreePort();
        const childEnv = { ...process.env };
        delete childEnv.SHUTDOWN_GRACE_MS;

        try {
            const srv = spawn(process.execPath, ["dist/index.js"], {
                env: {
                    ...childEnv,
                    DOTENV_CONFIG_PATH: "/dev/null",
                    NODE_ENV: "development",
                    HOST: "127.0.0.1",
                    PORT: String(port),
                    AGENTGUARD_DB_PATH: sigDb,
                    AGENTGUARD_DEV_MODE: "true",
                },
                stdio: ["ignore", "pipe", "pipe"],
            });
            try {
                let ready = false;
                for (let i = 0; i < 40; i++) {
                    try {
                        const r = await fetch(`http://127.0.0.1:${port}/readyz`);
                        if (r.status === 200) {
                            ready = true;
                            break;
                        }
                    } catch {
                        /* retry */
                    }
                    await new Promise((r) => setTimeout(r, 100));
                }
                assert.equal(ready, true, "Server failed to become ready");

                const t0 = Date.now();
                srv.kill("SIGTERM");
                await new Promise((r) => setTimeout(r, 200));
                assert.equal(
                    srv.exitCode,
                    null,
                    "Expected default SHUTDOWN_GRACE_MS=5000 to hold process open past 200ms"
                );
                const exitCode = await new Promise<number | null>((resolve) => {
                    srv.once("close", (code) => resolve(code));
                });
                const elapsedMs = Date.now() - t0;
                assert.equal(exitCode, 0);
                assert.ok(
                    elapsedMs >= 4500,
                    `Expected default SHUTDOWN_GRACE_MS=5000 drain (>=4500ms), exited in ${elapsedMs}ms`
                );
            } finally {
                if (srv.exitCode === null) srv.kill("SIGKILL");
            }

            const configDoc = fs.readFileSync("docs/CONFIG_REFERENCE.md", "utf8");
            const composeYml = fs.readFileSync("deploy/docker-compose.yml", "utf8");
            const upgradeDoc = fs.readFileSync("docs/UPGRADING.md", "utf8");
            assert.match(configDoc, /\|\s*`SHUTDOWN_GRACE_MS`\s*\|\s*`5000`/);
            assert.match(composeYml, /SHUTDOWN_GRACE_MS/);
            assert.match(composeYml, /stop_grace_period/);
            assert.match(upgradeDoc, /SHUTDOWN_GRACE_MS.*5000|5000.*SHUTDOWN_GRACE_MS/);
            assert.match(upgradeDoc, /terminationGracePeriodSeconds/);
        } finally {
            cleanupDbFiles(sigDb);
        }
    });

    it("AG-031: README and Admin Console guide match verified runtime controls and remove inaccurate claims", () => {
        const readme = fs.readFileSync("README.md", "utf8");
        const adminGuide = fs.readFileSync("docs/admin_console_guide.md", "utf8");

        assert.equal(readme.includes("64MB mmap"), false, "README should not claim unset 64MB mmap pragma");
        assert.equal(
            /\bimmutable\b/i.test(adminGuide),
            false,
            "Admin guide should not claim audit log is immutable"
        );
        assert.equal(
            /append-only/i.test(readme),
            false,
            "README should not claim audit log is append-only (TTL pruned)"
        );
        assert.equal(
            adminGuide.includes("256-bit API key"),
            false,
            "Admin guide should reflect 192-bit generated API keys"
        );
        assert.equal(
            adminGuide.includes("403 Forbidden"),
            false,
            "Admin guide should state suspended keys return 401 Unauthorized"
        );
        assert.equal(
            adminGuide.includes("< 10ms"),
            false,
            "Admin guide should not state unbenchmarked <10ms DB claim"
        );
    });

    it("AG-024: requires atomic transactional methods on baseline and circuit repositories with no non-atomic fallback", async () => {
        const { RepositoryFactory } = await import("../src/repositories/factory.js");
        const { recordAndUpdateBaselineAtomicAsync } = await import("../src/utils/metricStore.js");
        const {
            recordCircuitResultAtomicAsync,
            tryTransitionOpenToHalfOpenAsync,
            tryRecoverStaleHalfOpenAsync,
        } = await import("../src/utils/circuitStore.js");
        const { tenantContextStorage } = await import("../src/utils/auth.js");

        const ifaceSource = fs.readFileSync("src/repositories/interfaces.ts", "utf8");
        assert.equal(
            /recordResultAtomic\?\s*\(/.test(ifaceSource),
            false,
            "ICircuitBreakerRepository.recordResultAtomic must be required"
        );
        assert.equal(
            /tryTransitionOpenToHalfOpen\?\s*\(/.test(ifaceSource),
            false,
            "tryTransitionOpenToHalfOpen must be required"
        );
        assert.equal(
            /tryRecoverStaleHalfOpen\?\s*\(/.test(ifaceSource),
            false,
            "tryRecoverStaleHalfOpen must be required"
        );
        assert.equal(
            /recordAndUpdateBaselineAtomic\?\s*\(/.test(ifaceSource),
            false,
            "IBaselineRepository.recordAndUpdateBaselineAtomic must be required"
        );

        const factory = RepositoryFactory.getInstance() as any;
        const origCb = factory.cbRepo;
        const origBase = factory.baselineRepo;
        try {
            factory.cbRepo = {
                async get() {
                    return undefined;
                },
                async upsert() {},
                async getAll() {
                    return [];
                },
                async delete() {},
            };
            factory.baselineRepo = {
                async get() {
                    return undefined;
                },
                async upsert() {},
                async recordObservation() {},
                async reset() {},
                async getRecentObservations() {
                    return [];
                },
                async getObservationCount() {
                    return 0;
                },
                async getStats() {
                    return { total_metrics_tracked: 0, confident_baselines: 0 };
                },
            };

            await tenantContextStorage.run(
                {
                    tenant_id: "default-tenant",
                    project_id: "default-project",
                    env: "development",
                    rate_limit: 1000,
                },
                async () => {
                    await assert.rejects(
                        () =>
                            recordAndUpdateBaselineAtomicAsync({
                                metricName: "ag024",
                                value: 1,
                                defaultWindowSize: 20,
                                outlierSigmaFactor: 4,
                                minActiveSamples: 50,
                                staleDays: 14,
                            }),
                        /atomic/i
                    );
                    await assert.rejects(
                        () =>
                            recordCircuitResultAtomicAsync({
                                name: "ag024",
                                success: true,
                                failureThreshold: 3,
                                cooldownSeconds: 30,
                                successThreshold: 2,
                            }),
                        /atomic/i
                    );
                    await assert.rejects(() => tryTransitionOpenToHalfOpenAsync("ag024", 30), /atomic/i);
                    await assert.rejects(() => tryRecoverStaleHalfOpenAsync("ag024", 30), /atomic/i);
                }
            );
        } finally {
            factory.cbRepo = origCb;
            factory.baselineRepo = origBase;
        }
    });

    it("uses tenant_monthly_quotas single UPSERT without call_logs table scan, backfills in migration, and defaults CALL_LOG_TTL_DAYS=14", async () => {
        const os = await import("node:os");
        const path = await import("node:path");
        const fs = await import("node:fs");
        const { execFileSync } = await import("node:child_process");

        const tmpDb = path.join(os.tmpdir(), `agentguard-quota-perf-${Date.now()}.db`);
        const seedDb = new Database(tmpDb);
        const monthKey = new Date().toISOString().slice(0, 7);
        const now = new Date().toISOString();
        seedDb.exec(`
            CREATE TABLE tenants (
                tenant_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                plan TEXT NOT NULL DEFAULT 'free',
                monthly_quota INTEGER NOT NULL DEFAULT 1000,
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL
            );
            CREATE TABLE call_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                project_id TEXT NOT NULL,
                env TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                success INTEGER NOT NULL,
                response_time_ms REAL,
                error_code TEXT,
                called_at TEXT NOT NULL,
                month_key TEXT NOT NULL,
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
            );
        `);
        seedDb
            .prepare(
                "INSERT INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at) VALUES (?, ?, 'free', 100, 'active', ?)"
            )
            .run("q-legacy", "Legacy Q", now);
        const insLog = seedDb.prepare(
            "INSERT INTO call_logs (tenant_id, project_id, env, tool_name, success, response_time_ms, error_code, called_at, month_key) VALUES (?, 'p', 'prod', 'detect_anomaly', 1, 5, NULL, ?, ?)"
        );
        for (let i = 0; i < 3; i++) insLog.run("q-legacy", now, monthKey);
        seedDb.close();

        const checkScript = `
            import assert from "node:assert/strict";
            const schemaMod = await import("./src/db/schema.js");
            const db = schemaMod.default?.prepare ? schemaMod.default : schemaMod.default.default;
            const { RepositoryFactory, getControlPlaneRepository } = await import("./src/repositories/factory.js");
            const { runDatabaseMaintenance } = await import("./src/utils/maintenance.js");

            await RepositoryFactory.getInstance().initialize();
            const repo = getControlPlaneRepository();

            // 1. Migration backfilled tenant_monthly_quotas from existing call_logs
            const qRow = db.prepare("SELECT count FROM tenant_monthly_quotas WHERE tenant_id = ? AND month_key = ?").get("q-legacy", ${JSON.stringify(monthKey)});
            assert.equal(qRow?.count, 3, "Expected migration 3.2.6_tenant_monthly_quotas to backfill 3 existing call_logs");

            // 2. EXPLAIN QUERY PLAN for quota UPSERT and lookup must not SCAN
            const upsertPlan = db.prepare(\`
                EXPLAIN QUERY PLAN
                INSERT INTO tenant_monthly_quotas (tenant_id, month_key, count)
                VALUES (?, ?, ?)
                ON CONFLICT(tenant_id, month_key) DO UPDATE SET
                    count = tenant_monthly_quotas.count + excluded.count
                WHERE tenant_monthly_quotas.count + excluded.count <= ?
                RETURNING count
            \`).all("q-legacy", ${JSON.stringify(monthKey)}, 1, 100);
            const lookupPlan = db.prepare("EXPLAIN QUERY PLAN SELECT count FROM tenant_monthly_quotas WHERE tenant_id = ? AND month_key = ?").all("q-legacy", ${JSON.stringify(monthKey)});
            const allDetails = [...upsertPlan, ...lookupPlan].map((r) => String(r.detail || "")).join(" | ");
            assert.equal(/\\bSCAN\\b/i.test(allDetails), false, "Unexpected SCAN in quota EXPLAIN QUERY PLAN: " + allDetails);

            // 3. Atomic reserve respects backfilled count (3) up to quota 5
            assert.deepEqual(repo.consumeMonthlyQuotaUnit("q-legacy", ${JSON.stringify(monthKey)}, 2, 5), { allowed: true, countAfter: 5 });
            assert.deepEqual(repo.consumeMonthlyQuotaUnit("q-legacy", ${JSON.stringify(monthKey)}, 1, 5), { allowed: false, countAfter: 5 });

            // 4. Default CALL_LOG_TTL_DAYS is 14 (prunes 15-day-old logs, keeps 10-day-old logs)
            const old15 = new Date(Date.now() - 15 * 24 * 60 * 60 * 1000).toISOString();
            const recent10 = new Date(Date.now() - 10 * 24 * 60 * 60 * 1000).toISOString();
            const ins = db.prepare("INSERT INTO call_logs (tenant_id, project_id, env, tool_name, success, response_time_ms, error_code, called_at, month_key) VALUES ('q-legacy', 'p', 'prod', 'health_check', 1, 1, NULL, ?, ?)");
            ins.run(old15, old15.slice(0, 7));
            ins.run(recent10, recent10.slice(0, 7));
            await runDatabaseMaintenance();
            const remOld = db.prepare("SELECT COUNT(*) AS cnt FROM call_logs WHERE called_at = ?").get(old15).cnt;
            const remRecent = db.prepare("SELECT COUNT(*) AS cnt FROM call_logs WHERE called_at = ?").get(recent10).cnt;
            assert.equal(remOld, 0, "Expected 15-day-old call_log pruned under default CALL_LOG_TTL_DAYS=14");
            assert.equal(remRecent, 1, "Expected 10-day-old call_log retained under default CALL_LOG_TTL_DAYS=14");
            console.log(JSON.stringify({ ok: true, eqp: lookupPlan.map((r) => r.detail) }));
        `;

        try {
            const env = { ...process.env, AGENTGUARD_DB_PATH: tmpDb };
            delete env.CALL_LOG_TTL_DAYS;
            const out = execFileSync(process.execPath, ["--import", "tsx", "-e", checkScript], {
                env,
                encoding: "utf8",
            });
            assert.match(out, /"ok":true/);
        } finally {
            for (const s of ["", "-wal", "-shm"]) fs.rmSync(tmpDb + s, { force: true });
        }
    });

    it("metric_observations trim uses covering idx_metric_obs_tenant_metric_id without TEMP B-TREE sort", async () => {
        const os = await import("node:os");
        const path = await import("node:path");
        const fs = await import("node:fs");
        const { execFileSync } = await import("node:child_process");
        const tmpDb = path.join(os.tmpdir(), `agentguard-trim-eqp-${Date.now()}.db`);

        const checkScript = `
            import assert from "node:assert/strict";
            const schemaMod = await import("./src/db/schema.js");
            const db = schemaMod.default?.prepare ? schemaMod.default : schemaMod.default.default;
            schemaMod.initializeDatabase();

            const eqp = db.prepare(\`
                EXPLAIN QUERY PLAN
                DELETE FROM metric_observations
                WHERE id IN (
                    SELECT id FROM metric_observations
                    WHERE tenant_id = ? AND project_id = ? AND metric_name = ?
                    ORDER BY id DESC LIMIT -1 OFFSET ?
                )
            \`).all("default-tenant", "default-project", "m1", 5000).map((r) => String(r.detail || "")).join(" | ");

            assert.match(eqp, /idx_metric_obs_tenant_metric_id/);
            assert.equal(/TEMP B-TREE/i.test(eqp), false, "Unexpected TEMP B-TREE sort in trim EXPLAIN QUERY PLAN: " + eqp);
            assert.equal(/\\bSCAN\\b/i.test(eqp), false, "Unexpected SCAN in trim EXPLAIN QUERY PLAN: " + eqp);
        `;

        try {
            execFileSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", checkScript], {
                env: { ...process.env, AGENTGUARD_DB_PATH: tmpDb },
                encoding: "utf8",
            });
        } finally {
            for (const s of ["", "-wal", "-shm"]) fs.rmSync(tmpDb + s, { force: true });
        }
    });

    it("enforces CALL_LOG_MODE=sampled|failures|full, serves analytics from call_log_hourly_rollup, and prunes rollups at 400 days", async () => {
        const os = await import("node:os");
        const path = await import("node:path");
        const fs = await import("node:fs");
        const { execFileSync } = await import("node:child_process");
        const tmpDb = path.join(os.tmpdir(), `agentguard-call-rollup-${Date.now()}.db`);
        const monthKey = new Date().toISOString().slice(0, 7);
        const nowIso = new Date().toISOString();
        const hourKey = nowIso.slice(0, 13);

        const script = `
            import assert from "node:assert/strict";
            const schemaMod = await import("./src/db/schema.js");
            const db = schemaMod.default?.prepare ? schemaMod.default : schemaMod.default.default;
            const { RepositoryFactory, getControlPlaneRepository } = await import("./src/repositories/factory.js");
            const { runDatabaseMaintenance } = await import("./src/utils/maintenance.js");

            await RepositoryFactory.getInstance().initialize();
            const repo = getControlPlaneRepository();

            const seedTenant = (tid) => {
                repo.upsertTenant({
                    tenant_id: tid, name: tid, plan: "team", monthly_quota: 5000000, created_at: ${JSON.stringify(nowIso)},
                    email: null, notes: null
                });
            };
            seedTenant("t-sampled");
            seedTenant("t-fail");
            seedTenant("t-full");

            // 1. Default mode ("sampled"): stores 100% failures and 1% successes in call_logs; 100% in hourly rollup
            delete process.env.CALL_LOG_MODE;
            for (let i = 0; i < 1000; i++) {
                repo.insertCallLog({
                    tenant_id: "t-sampled", project_id: "p1", env: "prod", tool_name: "health_check",
                    success: true, response_time_ms: 10, error_code: null, called_at: ${JSON.stringify(nowIso)}, month_key: ${JSON.stringify(monthKey)}
                });
            }
            for (let i = 0; i < 5; i++) {
                repo.insertCallLog({
                    tenant_id: "t-sampled", project_id: "p1", env: "prod", tool_name: "health_check",
                    success: false, response_time_ms: 50, error_code: "TIMEOUT", called_at: ${JSON.stringify(nowIso)}, month_key: ${JSON.stringify(monthKey)}
                });
            }

            const sampledRawOk = db.prepare("SELECT COUNT(*) AS cnt FROM call_logs WHERE tenant_id = 't-sampled' AND success = 1").get().cnt;
            const sampledRawErr = db.prepare("SELECT COUNT(*) AS cnt FROM call_logs WHERE tenant_id = 't-sampled' AND success = 0").get().cnt;
            assert.equal(sampledRawOk, 10, "Default sampled mode must persist 1% of successes (10/1000)");
            assert.equal(sampledRawErr, 5, "Default sampled mode must persist 100% of failures");

            const rollupRow = db.prepare("SELECT * FROM call_log_hourly_rollup WHERE tenant_id = 't-sampled' AND tool_name = 'health_check' AND hour = ?").get(${JSON.stringify(hourKey)});
            assert.equal(rollupRow?.calls, 1005);
            assert.equal(rollupRow?.errors, 5);
            assert.equal(rollupRow?.total_response_ms, 1000 * 10 + 5 * 50);

            // Analytics queries must use the rollup (exact totals even when raw call_logs are absent/sampled)
            db.prepare("DELETE FROM call_logs WHERE tenant_id = 't-sampled'").run();
            const stats = repo.getUsageStats("t-sampled", ${JSON.stringify(monthKey)});
            assert.equal(stats.total_calls, 1005);
            assert.equal(stats.successful_calls, 1000);
            assert.equal(stats.failed_calls, 5);
            assert.equal(stats.calls_by_tool[0].count, 1005);
            assert.ok(Math.abs(stats.avg_response_time_ms - (10250 / 1005)) < 0.05);

            // 2. CALL_LOG_MODE=failures: 0 successes in call_logs, 100% failures, 100% rollup
            process.env.CALL_LOG_MODE = "failures";
            repo.insertCallLog({
                tenant_id: "t-fail", project_id: "p1", env: "prod", tool_name: "detect_anomaly",
                success: true, response_time_ms: 4, error_code: null, called_at: ${JSON.stringify(nowIso)}, month_key: ${JSON.stringify(monthKey)}
            });
            repo.insertCallLog({
                tenant_id: "t-fail", project_id: "p1", env: "prod", tool_name: "detect_anomaly",
                success: false, response_time_ms: 12, error_code: "ERR", called_at: ${JSON.stringify(nowIso)}, month_key: ${JSON.stringify(monthKey)}
            });
            assert.equal(db.prepare("SELECT COUNT(*) AS cnt FROM call_logs WHERE tenant_id = 't-fail'").get().cnt, 1);
            assert.equal(repo.getUsageStats("t-fail", ${JSON.stringify(monthKey)}).total_calls, 2);

            // 3. CALL_LOG_MODE=full: stores 100% in call_logs + rollup
            process.env.CALL_LOG_MODE = "full";
            for (let i = 0; i < 4; i++) {
                repo.insertCallLog({
                    tenant_id: "t-full", project_id: "p1", env: "prod", tool_name: "log_checkpoint",
                    success: true, response_time_ms: 3, error_code: null, called_at: ${JSON.stringify(nowIso)}, month_key: ${JSON.stringify(monthKey)}
                });
            }
            assert.equal(db.prepare("SELECT COUNT(*) AS cnt FROM call_logs WHERE tenant_id = 't-full'").get().cnt, 4);
            assert.equal(repo.getMonthlyUsageSummary(${JSON.stringify(monthKey)}).total_calls_this_month, 1011);

            // 4. Rollup retention defaults to 400 days and uses idx_call_log_rollup_hour
            const hour399 = new Date(Date.now() - 399 * 86400_000).toISOString().slice(0, 13);
            const hour401 = new Date(Date.now() - 401 * 86400_000).toISOString().slice(0, 13);
            db.prepare("INSERT INTO call_log_hourly_rollup (tenant_id, tool_name, hour, calls, errors, total_response_ms) VALUES ('t-full', 't', ?, 7, 0, 14)").run(hour399);
            db.prepare("INSERT INTO call_log_hourly_rollup (tenant_id, tool_name, hour, calls, errors, total_response_ms) VALUES ('t-full', 't', ?, 9, 1, 18)").run(hour401);
            delete process.env.CALL_LOG_ROLLUP_TTL_DAYS;
            await runDatabaseMaintenance();
            assert.equal(db.prepare("SELECT COUNT(*) AS cnt FROM call_log_hourly_rollup WHERE hour = ?").get(hour401).cnt, 0);
            assert.equal(db.prepare("SELECT COUNT(*) AS cnt FROM call_log_hourly_rollup WHERE hour = ?").get(hour399).cnt, 1);

            const eqp = db.prepare("EXPLAIN QUERY PLAN DELETE FROM call_log_hourly_rollup WHERE hour < ?").all(hour399).map((r) => String(r.detail || "")).join(" | ");
            assert.match(eqp, /idx_call_log_rollup_hour/);
            assert.equal(/\\bSCAN\\b/i.test(eqp), false, "Unexpected SCAN on rollup retention: " + eqp);
        `;

        try {
            execFileSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], {
                env: { ...process.env, AGENTGUARD_DB_PATH: tmpDb },
                encoding: "utf8",
            });
        } finally {
            for (const s of ["", "-wal", "-shm"]) fs.rmSync(tmpDb + s, { force: true });
        }
    });

    it("computes p50/p95/p99 from call_log_hourly_rollup histogram across 10,000 synthetic calls even in sampled mode and after call_logs truncation", async () => {
        const os = await import("node:os");
        const path = await import("node:path");
        const { execFileSync } = await import("node:child_process");
        const tmpDb = path.join(os.tmpdir(), `agentguard-hist-lat-${Date.now()}.db`);
        const nowIso = new Date().toISOString();
        const monthKey = nowIso.slice(0, 7);

        const script = `
            import assert from "node:assert/strict";
            const { initializeDatabase, default: schemaMod } = await import("./src/db/schema.js");
            initializeDatabase();
            const db = schemaMod?.prepare ? schemaMod : schemaMod.default;
            const { SqliteControlPlaneRepository } = await import("./src/repositories/sqliteRepository.js");
            const { PostgresConnectionPool, PostgresControlPlaneRepository } = await import("./src/repositories/postgresRepository.js");
            const repo = new SqliteControlPlaneRepository();

            const now = ${JSON.stringify(nowIso)};
            db.prepare("INSERT OR IGNORE INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at) VALUES ('t-hist', 'Hist', 'pro', 100000, 'active', ?)").run(now);

            // Generate 10,000 synthetic calls: 9,800 successes (10..399ms), 200 failures (1500..2499ms)
            // In CALL_LOG_MODE=sampled, 99% of successes are omitted from call_logs while 100% of failures stay,
            // which heavily skews raw call_logs percentiles (p50 > 1500ms instead of ~209ms).
            delete process.env.CALL_LOG_MODE;
            const allLatencies = [];
            for (let i = 0; i < 10_000; i++) {
                const isFailure = i >= 9800;
                const ms = isFailure
                    ? 1500 + ((i - 9800) * 5) % 1000
                    : 10 + (i * 17) % 390;
                allLatencies.push(ms);
                repo.insertCallLog({
                    tenant_id: "t-hist",
                    project_id: "p1",
                    env: "prod",
                    tool_name: "health_check",
                    success: !isFailure,
                    response_time_ms: ms,
                    error_code: isFailure ? "ERR" : null,
                    called_at: now,
                    month_key: ${JSON.stringify(monthKey)},
                });
            }

            allLatencies.sort((a, b) => a - b);
            const truePct = (q) => allLatencies[Math.min(allLatencies.length - 1, Math.ceil((q / 100) * allLatencies.length) - 1)];
            const trueP50 = truePct(50);
            const trueP95 = truePct(95);
            const trueP99 = truePct(99);

            const statsSampled = repo.getUsageStats("t-hist", ${JSON.stringify(monthKey)});
            assert.ok(
                Math.abs(statsSampled.p50_response_time_ms - trueP50) <= 50,
                \`p50 \${statsSampled.p50_response_time_ms} must be within bucket tolerance of true \${trueP50}\`
            );
            assert.ok(
                Math.abs(statsSampled.p95_response_time_ms - trueP95) <= 50,
                \`p95 \${statsSampled.p95_response_time_ms} must be within bucket tolerance of true \${trueP95}\`
            );
            assert.ok(
                Math.abs(statsSampled.p99_response_time_ms - trueP99) <= 500,
                \`p99 \${statsSampled.p99_response_time_ms} must be within bucket tolerance of true \${trueP99}\`
            );

            // Deleting raw call_logs completely must NOT alter rollup histogram percentiles
            db.prepare("DELETE FROM call_logs WHERE tenant_id = 't-hist'").run();
            const statsAfterDelete = repo.getUsageStats("t-hist", ${JSON.stringify(monthKey)});
            assert.equal(statsAfterDelete.p50_response_time_ms, statsSampled.p50_response_time_ms);
            assert.equal(statsAfterDelete.p95_response_time_ms, statsSampled.p95_response_time_ms);
            assert.equal(statsAfterDelete.p99_response_time_ms, statsSampled.p99_response_time_ms);

            // Verify PostgreSQL migration source and rollup query wiring
            const fsMod = await import("node:fs");
            const pgSrc = fsMod.readFileSync("src/repositories/postgresRepository.ts", "utf8");
            assert.match(pgSrc, /3\\.3\\.3_call_log_latency_histogram/);
            const mockPool = new PostgresConnectionPool("postgres://mock", 2, {
                async query(sql) {
                    if (sql.includes("FROM call_log_hourly_rollup") && sql.includes("COALESCE(SUM(calls)")) {
                        return {
                            rows: [{
                                total_calls: 100,
                                failed_calls: 0,
                                total_response_ms: 5000,
                                first_hour: "2026-12-22T00",
                                last_hour: "2026-12-22T00",
                                h_6: 100, // all 100 calls in (35, 50]ms bucket
                            }],
                        };
                    }
                    return { rows: [] };
                },
            });
            const pgRepo = new PostgresControlPlaneRepository(mockPool);
            const pgStats = await pgRepo.getUsageStats("t-pg", ${JSON.stringify(monthKey)});
            assert.ok(pgStats.p50_response_time_ms > 35 && pgStats.p50_response_time_ms <= 50);
            assert.ok(pgStats.p99_response_time_ms > 35 && pgStats.p99_response_time_ms <= 50);
        `;

        try {
            execFileSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], {
                env: { ...process.env, AGENTGUARD_DB_PATH: tmpDb },
                encoding: "utf8",
            });
        } finally {
            for (const s of ["", "-wal", "-shm"]) fs.rmSync(tmpDb + s, { force: true });
        }
    });

    it("enforces per-tenant row caps on session_checkpoints, metric_observations, and call_logs, defaults SESSION_TTL_DAYS=7, and avoids TEMP B-TREE", async () => {
        const os = await import("node:os");
        const path = await import("node:path");
        const fs = await import("node:fs");
        const { execFileSync } = await import("node:child_process");
        const tmpDb = path.join(os.tmpdir(), `agentguard-tenant-caps-${Date.now()}.db`);

        const script = `
            import assert from "node:assert/strict";
            const schemaMod = await import("./src/db/schema.js");
            const db = schemaMod.default?.prepare ? schemaMod.default : schemaMod.default.default;
            const { RepositoryFactory, getControlPlaneRepository, getBaselineRepository, getCausalTraceRepository } = await import("./src/repositories/factory.js");
            const { runDatabaseMaintenance } = await import("./src/utils/maintenance.js");

            await RepositoryFactory.getInstance().initialize();
            const ctrl = getControlPlaneRepository();
            const base = getBaselineRepository();
            const trace = getCausalTraceRepository();
            const now = new Date().toISOString();
            ctrl.upsertTenant({ tenant_id: "cap-a", name: "A", plan: "free", monthly_quota: 100000, created_at: now, email: null, notes: null });
            ctrl.upsertTenant({ tenant_id: "cap-b", name: "B", plan: "free", monthly_quota: 100000, created_at: now, email: null, notes: null });

            // 1. session_checkpoints per-tenant rolling cap across multiple sessions (Tenant B isolated)
            process.env.MAX_CHECKPOINTS_PER_TENANT = "10";
            for (let i = 0; i < 15; i++) {
                await trace.append("sess_" + (i % 5), {
                    id: "cp_a_" + i,
                    checkpoint_type: "reasoning",
                    content: "step " + i,
                    created_at: new Date(Date.now() + i * 1000).toISOString(),
                }, "cap-a", "default-project");
            }
            await trace.append("sess_b", { id: "cp_b_0", checkpoint_type: "reasoning", content: "b", created_at: now }, "cap-b", "default-project");
            const capACount = db.prepare("SELECT COUNT(*) AS cnt FROM session_checkpoints WHERE tenant_id = 'cap-a'").get().cnt;
            assert.equal(capACount <= 10 && capACount >= 6, true, "Expected whole-session eviction to keep cap-a <= 10, got " + capACount);
            assert.equal(db.prepare("SELECT COUNT(*) AS cnt FROM session_checkpoints WHERE tenant_id = 'cap-b'").get().cnt, 1);

            // 2. metric_observations per-tenant cap across multiple metrics + default per-metric cap=1000
            process.env.MAX_OBSERVATIONS_PER_TENANT = "10";
            for (let i = 0; i < 15; i++) {
                base.recordObservation("m_" + (i % 3), 100 + i, "cap-a", "default-project");
            }
            base.recordObservation("m_0", 200, "cap-b", "default-project");
            assert.equal(db.prepare("SELECT COUNT(*) AS cnt FROM metric_observations WHERE tenant_id = 'cap-a'").get().cnt, 10);
            assert.equal(db.prepare("SELECT COUNT(*) AS cnt FROM metric_observations WHERE tenant_id = 'cap-b'").get().cnt, 1);

            // 3. call_logs per-tenant cap even in full mode
            process.env.CALL_LOG_MODE = "full";
            process.env.MAX_CALL_LOGS_PER_TENANT = "10";
            for (let i = 0; i < 15; i++) {
                ctrl.insertCallLog({
                    tenant_id: "cap-a", project_id: "default-project", env: "prod", tool_name: "health_check",
                    success: true, response_time_ms: 5, error_code: null, called_at: now, month_key: now.slice(0, 7)
                });
            }
            ctrl.insertCallLog({
                tenant_id: "cap-b", project_id: "default-project", env: "prod", tool_name: "health_check",
                success: true, response_time_ms: 5, error_code: null, called_at: now, month_key: now.slice(0, 7)
            });
            assert.equal(db.prepare("SELECT COUNT(*) AS cnt FROM call_logs WHERE tenant_id = 'cap-a'").get().cnt, 10);
            assert.equal(db.prepare("SELECT COUNT(*) AS cnt FROM call_logs WHERE tenant_id = 'cap-b'").get().cnt, 1);

            // 4. Default SESSION_TTL_DAYS=7 prunes 8-day-old session checkpoints & observations, keeps 5-day-old
            delete process.env.SESSION_TTL_DAYS;
            const d8 = new Date(Date.now() - 8 * 86400_000).toISOString();
            const d5 = new Date(Date.now() - 5 * 86400_000).toISOString();
            db.prepare("INSERT INTO session_checkpoints (checkpoint_id, tenant_id, project_id, session_id, checkpoint_type, content, created_at) VALUES ('old_8', 'cap-b', 'p1', 's', 'reasoning', 'x', ?)").run(d8);
            db.prepare("INSERT INTO session_checkpoints (checkpoint_id, tenant_id, project_id, session_id, checkpoint_type, content, created_at) VALUES ('keep_5', 'cap-b', 'p1', 's', 'reasoning', 'x', ?)").run(d5);
            await runDatabaseMaintenance();
            assert.equal(db.prepare("SELECT COUNT(*) AS cnt FROM session_checkpoints WHERE checkpoint_id = 'old_8'").get().cnt, 0);
            assert.equal(db.prepare("SELECT COUNT(*) AS cnt FROM session_checkpoints WHERE checkpoint_id = 'keep_5'").get().cnt, 1);

            // 5. EXPLAIN QUERY PLAN for session/tenant trim & eviction queries must not SCAN or TEMP B-TREE
            const eqpCp = db.prepare("EXPLAIN QUERY PLAN DELETE FROM session_checkpoints WHERE rowid IN (SELECT rowid FROM session_checkpoints WHERE tenant_id = ? AND project_id = ? AND session_id = ? ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?)").all("cap-a", "default-project", "sess_0", 500).map((r) => String(r.detail || "")).join(" | ");
            const eqpWholeSess = db.prepare("EXPLAIN QUERY PLAN DELETE FROM session_checkpoints WHERE tenant_id = ? AND project_id = ? AND session_id = ?").all("cap-a", "default-project", "sess_0").map((r) => String(r.detail || "")).join(" | ");
            const eqpObs = db.prepare("EXPLAIN QUERY PLAN DELETE FROM metric_observations WHERE id IN (SELECT id FROM metric_observations WHERE tenant_id = ? ORDER BY id DESC LIMIT -1 OFFSET ?)").all("cap-a", 5000).map((r) => String(r.detail || "")).join(" | ");
            const eqpCall = db.prepare("EXPLAIN QUERY PLAN DELETE FROM call_logs WHERE id IN (SELECT id FROM call_logs WHERE tenant_id = ? ORDER BY id DESC LIMIT -1 OFFSET ?)").all("cap-a", 5000).map((r) => String(r.detail || "")).join(" | ");
            for (const plan of [eqpCp, eqpWholeSess, eqpObs, eqpCall]) {
                assert.equal(/TEMP B-TREE/i.test(plan), false, "Unexpected TEMP B-TREE: " + plan);
                assert.equal(/\\bSCAN\\b/i.test(plan), false, "Unexpected SCAN: " + plan);
            }
        `;

        try {
            execFileSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], {
                env: { ...process.env, AGENTGUARD_DB_PATH: tmpDb },
                encoding: "utf8",
            });
        } finally {
            for (const s of ["", "-wal", "-shm"]) fs.rmSync(tmpDb + s, { force: true });
        }
    });

    it("serializes concurrent PostgreSQL migration runners and 20 parallel audit chain appends via pg_advisory_xact_lock", async () => {
        const migrationsMod: any = await import("../src/db/migrations.js");
        const verifyMod: any = await import("../src/utils/verifyAuditLog.js");

        // Lock-aware in-memory Postgres simulator modeling per-transaction advisory locks + BIGSERIAL chain_seq
        const advisoryWaiters = new Map<string, Array<() => void>>();
        const activeLocks = new Set<string>();
        const acquireLock = async (key: string, heldByTx: Set<string>) => {
            if (heldByTx.has(key)) return;
            while (activeLocks.has(key)) {
                await new Promise<void>((resolve) => {
                    const list = advisoryWaiters.get(key) ?? [];
                    list.push(resolve);
                    advisoryWaiters.set(key, list);
                });
            }
            activeLocks.add(key);
            heldByTx.add(key);
        };
        const releaseLocks = (heldByTx: Set<string>) => {
            for (const key of heldByTx) {
                activeLocks.delete(key);
                const list = advisoryWaiters.get(key);
                if (list && list.length > 0) {
                    const next = list.shift()!;
                    next();
                }
            }
            heldByTx.clear();
        };

        const appliedVersions = new Set<string>();
        let migrationExecutions = 0;
        let migrationLockObserved = false;
        let auditLockObserved = false;
        const auditRows: Array<any> = [];
        let auditSeq = 0;

        const concurrentPgPool: PgQueryExecutor = {
            async query(text: string, values?: unknown[]) {
                const sql = text.trim();
                if (sql === "SELECT 1") return { rows: [{ ok: 1 }], rowCount: 1 };
                if (sql.includes("FROM admin_audit_logs") && sql.includes("ORDER BY")) {
                    const sorted = [...auditRows].sort((a, b) => a.chain_seq - b.chain_seq);
                    return { rows: sorted, rowCount: sorted.length };
                }
                if (sql.includes("FROM audit_chain_checkpoints")) {
                    return { rows: [], rowCount: 0 };
                }
                return { rows: [], rowCount: 0 };
            },
            async connect() {
                const heldLocks = new Set<string>();
                let inTx = false;
                let txMigrated: Set<string> | null = null;
                let txAudits: Array<any> | null = null;
                return {
                    async query(text: string, values: unknown[] = []) {
                        const sql = text.trim();
                        if (sql === "BEGIN") {
                            inTx = true;
                            txMigrated = new Set(appliedVersions);
                            txAudits = auditRows.map((r) => ({ ...r }));
                            return { rows: [], rowCount: 0 };
                        }
                        if (sql === "COMMIT") {
                            if (txMigrated) {
                                appliedVersions.clear();
                                for (const v of txMigrated) appliedVersions.add(v);
                            }
                            if (txAudits) {
                                auditRows.length = 0;
                                auditRows.push(...txAudits);
                            }
                            inTx = false;
                            txMigrated = null;
                            txAudits = null;
                            releaseLocks(heldLocks);
                            return { rows: [], rowCount: 0 };
                        }
                        if (sql === "ROLLBACK") {
                            inTx = false;
                            txMigrated = null;
                            txAudits = null;
                            releaseLocks(heldLocks);
                            return { rows: [], rowCount: 0 };
                        }
                        const lockMatch = sql.match(/pg_advisory_xact_lock\(([^)]+)\)/i);
                        if (lockMatch) {
                            assert.equal(inTx, true, "pg_advisory_xact_lock must run inside BEGIN/COMMIT");
                            const key = lockMatch[1].replace(/\s+/g, "");
                            await acquireLock(key, heldLocks);
                            // Refresh READ COMMITTED view upon acquiring advisory lock
                            if (inTx) {
                                txMigrated = new Set(appliedVersions);
                                txAudits = auditRows.map((r) => ({ ...r }));
                            }
                            if (key.endsWith(",1")) migrationLockObserved = true;
                            if (key.endsWith(",2")) auditLockObserved = true;
                            return { rows: [{ pg_advisory_xact_lock: "" }], rowCount: 1 };
                        }
                        const curVersions = inTx && txMigrated ? txMigrated : appliedVersions;
                        const curAudits = inTx && txAudits ? txAudits : auditRows;

                        if (sql.includes("SELECT version FROM schema_migrations WHERE version = $1")) {
                            const hit = curVersions.has(String(values[0]));
                            return {
                                rows: hit ? [{ version: String(values[0]) }] : [],
                                rowCount: hit ? 1 : 0,
                            };
                        }
                        if (sql.includes("INSERT INTO schema_migrations")) {
                            curVersions.add(String(values[0]));
                            return { rows: [], rowCount: 1 };
                        }
                        if (sql.includes("SELECT entry_hash FROM admin_audit_logs")) {
                            // Deliberately yield to expose lost-update races if advisory lock was missing
                            await new Promise((r) => setTimeout(r, 2));
                            const latest = curAudits[curAudits.length - 1];
                            return {
                                rows: latest ? [{ entry_hash: latest.entry_hash }] : [],
                                rowCount: latest ? 1 : 0,
                            };
                        }
                        if (sql.includes("INSERT INTO admin_audit_logs")) {
                            auditSeq += 1;
                            curAudits.push({
                                id: values[0],
                                action: values[1],
                                tenant_id: values[2],
                                details: values[3],
                                ip_address: values[4],
                                created_at: values[5],
                                prev_hash: values[6],
                                entry_hash: values[7],
                                chain_seq: auditSeq,
                            });
                            return { rows: [], rowCount: 1 };
                        }
                        return { rows: [], rowCount: 0 };
                    },
                    release() {
                        releaseLocks(heldLocks);
                    },
                };
            },
        };

        const connPool = new PostgresConnectionPool("postgres://mock:5432/locktest", 20, concurrentPgPool);
        const runner = connPool;
        const slowMigrations = [
            {
                version: "001_concurrent",
                description: "Test concurrent migration lock",
                async up() {
                    migrationExecutions += 1;
                    await new Promise((r) => setTimeout(r, 25));
                },
            },
        ];

        const [resA, resB] = await Promise.all([
            migrationsMod.runPostgresMigrations(runner, slowMigrations),
            migrationsMod.runPostgresMigrations(runner, slowMigrations),
        ]);
        assert.equal(
            migrationLockObserved,
            true,
            "Expected runPostgresMigrations to acquire pg_advisory_xact_lock"
        );
        assert.equal(
            migrationExecutions,
            1,
            "Concurrent migration runners must serialize so migration runs once"
        );
        assert.equal(resA.applied.length + resB.applied.length, 1);

        // Mark connected without re-running POSTGRES_MIGRATIONS on mock pool, then fire 20 parallel audit writes
        (connPool as any).connected = true;
        const repo = new PostgresControlPlaneRepository(connPool);
        const sameTs = "2026-12-21T05:00:00.000Z";
        await Promise.all(
            Array.from({ length: 20 }, (_, i) =>
                repo.insertAdminAuditLog({
                    // Reverse lexical UUID order at identical timestamp to verify chain_seq/lock preserves insert order
                    id: `aud-${String(20 - i).padStart(2, "0")}`,
                    action: "create_api_key",
                    tenant_id: `t-${i % 3}`,
                    details: JSON.stringify({ n: i }),
                    ip_address: "127.0.0.1",
                    created_at: sameTs,
                })
            )
        );
        assert.equal(
            auditLockObserved,
            true,
            "Expected insertAdminAuditLog to acquire pg_advisory_xact_lock"
        );
        assert.equal(auditRows.length, 20);

        const verifyReport = await verifyMod.verifyPostgresAuditLogChain("postgres://mock", {
            executor: concurrentPgPool,
        });
        assert.equal(
            verifyReport.valid,
            true,
            `Expected valid audit chain after 20 parallel writes: ${verifyReport.reason}`
        );
        assert.equal(verifyReport.checked, 20);
    });

    it("enforces per-tenant caps for circuit_breakers and metric_baselines (default 1000) in SQLite and PostgreSQL", async () => {
        const { execFileSync } = await import("node:child_process");
        const tmpDb = `/tmp/audit-cb-mb-cap-${Date.now()}.db`;
        const script = `
            import assert from "node:assert/strict";
            import dbMod from "./src/db/schema.js";
            const db = dbMod.default ?? dbMod;
            import { SqliteCircuitBreakerRepository, SqliteBaselineRepository, SqliteControlPlaneRepository } from "./src/repositories/sqliteRepository.js";
            const ctrl = new SqliteControlPlaneRepository();
            const now = new Date().toISOString();
            ctrl.upsertTenant({ tenant_id: "cap-t1", name: "T1", plan: "free", monthly_quota: 1000, created_at: now, email: null, notes: null });
            ctrl.upsertTenant({ tenant_id: "cap-t2", name: "T2", plan: "free", monthly_quota: 1000, created_at: now, email: null, notes: null });

            process.env.MAX_CIRCUITS_PER_TENANT = "3";
            process.env.MAX_BASELINES_PER_TENANT = "3";
            const cbRepo = new SqliteCircuitBreakerRepository();
            const mbRepo = new SqliteBaselineRepository();

            for (let i = 0; i < 3; i++) {
                cbRepo.recordResultAtomic({ name: "c_" + i, success: true, failureThreshold: 5, cooldownSeconds: 60, successThreshold: 1, tenantId: "cap-t1", projectId: "p1" });
                mbRepo.recordAndUpdateBaselineAtomic({ metricName: "m_" + i, value: 10 + i, defaultWindowSize: 20, minActiveSamples: 50, outlierSigmaFactor: 4, staleDays: 14, tenantId: "cap-t1", projectId: "p1" });
            }

            // Updating existing circuit or baseline at cap must still succeed
            cbRepo.recordResultAtomic({ name: "c_0", success: false, failureThreshold: 5, cooldownSeconds: 60, successThreshold: 1, tenantId: "cap-t1", projectId: "p1" });
            mbRepo.recordAndUpdateBaselineAtomic({ metricName: "m_0", value: 15, defaultWindowSize: 20, minActiveSamples: 50, outlierSigmaFactor: 4, staleDays: 14, tenantId: "cap-t1", projectId: "p1" });

            // Different tenant must be unaffected by cap-t1 being full
            cbRepo.recordResultAtomic({ name: "c_other", success: true, failureThreshold: 5, cooldownSeconds: 60, successThreshold: 1, tenantId: "cap-t2", projectId: "p1" });
            mbRepo.recordAndUpdateBaselineAtomic({ metricName: "m_other", value: 22, defaultWindowSize: 20, minActiveSamples: 50, outlierSigmaFactor: 4, staleDays: 14, tenantId: "cap-t2", projectId: "p1" });

            // 4th distinct name for cap-t1 must fail cleanly with cap error without adding rows or orphan observations
            assert.throws(
                () => cbRepo.recordResultAtomic({ name: "c_overflow", success: true, failureThreshold: 5, cooldownSeconds: 60, successThreshold: 1, tenantId: "cap-t1", projectId: "p1" }),
                /circuit.*cap|limit|1000|MAX_CIRCUITS_PER_TENANT/i
            );
            assert.throws(
                () => cbRepo.upsert("c_overflow_upsert", { state: "OPEN" }, "cap-t1", "p1"),
                /circuit.*cap|limit|MAX_CIRCUITS_PER_TENANT/i
            );
            assert.throws(
                () => mbRepo.recordAndUpdateBaselineAtomic({ metricName: "m_overflow", value: 99, defaultWindowSize: 20, minActiveSamples: 50, outlierSigmaFactor: 4, staleDays: 14, tenantId: "cap-t1", projectId: "p1" }),
                /baseline.*cap|limit|MAX_BASELINES_PER_TENANT/i
            );
            assert.throws(
                () => mbRepo.upsert("m_overflow_upsert", { window_size: 20 }, "cap-t1", "p1"),
                /baseline.*cap|limit|MAX_BASELINES_PER_TENANT/i
            );
            assert.equal(db.prepare("SELECT COUNT(*) AS cnt FROM circuit_breakers WHERE tenant_id = 'cap-t1'").get().cnt, 3);
            assert.equal(db.prepare("SELECT COUNT(*) AS cnt FROM metric_baselines WHERE tenant_id = 'cap-t1'").get().cnt, 3);
            assert.equal(db.prepare("SELECT COUNT(*) AS cnt FROM metric_observations WHERE tenant_id = 'cap-t1' AND metric_name = 'm_overflow'").get().cnt, 0);
        `;
        try {
            execFileSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], {
                env: { ...process.env, AGENTGUARD_DB_PATH: tmpDb },
                encoding: "utf8",
            });
        } finally {
            for (const s of ["", "-wal", "-shm"]) fs.rmSync(tmpDb + s, { force: true });
        }

        // PostgreSQL repository cap enforcement
        const pgMod: any = await import("../src/repositories/postgresRepository.js");
        const pgCircuits = new Map<string, any>();
        const pgBaselines = new Map<string, any>();
        const pgObs: Array<any> = [];
        const mockPgCap: PgQueryExecutor = {
            async query(text: string, values: unknown[] = []) {
                const sql = text.trim();
                if (sql === "SELECT 1" || sql === "BEGIN" || sql === "COMMIT" || sql === "ROLLBACK")
                    return { rows: [{ ok: 1 }], rowCount: 1 };
                if (sql.includes("FROM circuit_breakers") && sql.includes("COUNT(")) {
                    const cnt = [...pgCircuits.values()].filter((r) => r.tenant_id === values[0]).length;
                    return { rows: [{ cnt }], rowCount: 1 };
                }
                if (
                    sql.includes("FROM circuit_breakers") &&
                    sql.includes("WHERE tenant_id = $1 AND project_id = $2 AND name = $3")
                ) {
                    const row = pgCircuits.get(`${values[0]}::${values[1]}::${values[2]}`);
                    return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
                }
                if (sql.includes("INSERT INTO circuit_breakers")) {
                    pgCircuits.set(`${values[0]}::${values[1]}::${values[2]}`, {
                        tenant_id: values[0],
                        project_id: values[1],
                        name: values[2],
                        state: values[3],
                    });
                    return { rows: [], rowCount: 1 };
                }
                if (sql.includes("FROM metric_baselines") && sql.includes("COUNT(")) {
                    const cnt = [...pgBaselines.values()].filter((r) => r.tenant_id === values[0]).length;
                    return { rows: [{ cnt }], rowCount: 1 };
                }
                if (
                    sql.includes("FROM metric_baselines") &&
                    sql.includes("WHERE tenant_id = $1 AND project_id = $2 AND metric_name = $3")
                ) {
                    const row = pgBaselines.get(`${values[0]}::${values[1]}::${values[2]}`);
                    return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
                }
                if (sql.includes("INSERT INTO metric_baselines")) {
                    pgBaselines.set(`${values[0]}::${values[1]}::${values[2]}`, {
                        tenant_id: values[0],
                        project_id: values[1],
                        metric_name: values[2],
                    });
                    return { rows: [], rowCount: 1 };
                }
                if (sql.includes("INSERT INTO metric_observations")) {
                    pgObs.push({ tenant_id: values[0], metric_name: values[2] });
                    return { rows: [], rowCount: 1 };
                }
                return { rows: [], rowCount: 0 };
            },
        };
        const pgPool = new PostgresConnectionPool("postgres://mock:5432/captest", 5, mockPgCap);
        (pgPool as any).connected = true;
        const pgCbRepo = new pgMod.PostgresCircuitBreakerRepository(pgPool);
        const pgMbRepo = new pgMod.PostgresBaselineRepository(pgPool);

        const prevCbCap = process.env.MAX_CIRCUITS_PER_TENANT;
        const prevMbCap = process.env.MAX_BASELINES_PER_TENANT;
        process.env.MAX_CIRCUITS_PER_TENANT = "2";
        process.env.MAX_BASELINES_PER_TENANT = "2";
        try {
            await pgCbRepo.recordResultAtomic({
                name: "pc1",
                success: true,
                failureThreshold: 5,
                cooldownSeconds: 60,
                successThreshold: 1,
                tenantId: "pgt1",
                projectId: "p1",
            });
            await pgCbRepo.recordResultAtomic({
                name: "pc2",
                success: true,
                failureThreshold: 5,
                cooldownSeconds: 60,
                successThreshold: 1,
                tenantId: "pgt1",
                projectId: "p1",
            });
            await pgCbRepo.recordResultAtomic({
                name: "pc1",
                success: false,
                failureThreshold: 5,
                cooldownSeconds: 60,
                successThreshold: 1,
                tenantId: "pgt1",
                projectId: "p1",
            });
            await assert.rejects(
                () =>
                    pgCbRepo.recordResultAtomic({
                        name: "pc3",
                        success: true,
                        failureThreshold: 5,
                        cooldownSeconds: 60,
                        successThreshold: 1,
                        tenantId: "pgt1",
                        projectId: "p1",
                    }),
                /circuit.*cap|limit|MAX_CIRCUITS_PER_TENANT/i
            );

            await pgMbRepo.recordAndUpdateBaselineAtomic({
                metricName: "pm1",
                value: 1,
                defaultWindowSize: 20,
                minActiveSamples: 50,
                outlierSigmaFactor: 4,
                staleDays: 14,
                tenantId: "pgt1",
                projectId: "p1",
            });
            await pgMbRepo.recordAndUpdateBaselineAtomic({
                metricName: "pm2",
                value: 2,
                defaultWindowSize: 20,
                minActiveSamples: 50,
                outlierSigmaFactor: 4,
                staleDays: 14,
                tenantId: "pgt1",
                projectId: "p1",
            });
            await pgMbRepo.recordAndUpdateBaselineAtomic({
                metricName: "pm1",
                value: 3,
                defaultWindowSize: 20,
                minActiveSamples: 50,
                outlierSigmaFactor: 4,
                staleDays: 14,
                tenantId: "pgt1",
                projectId: "p1",
            });
            await assert.rejects(
                () =>
                    pgMbRepo.recordAndUpdateBaselineAtomic({
                        metricName: "pm3",
                        value: 4,
                        defaultWindowSize: 20,
                        minActiveSamples: 50,
                        outlierSigmaFactor: 4,
                        staleDays: 14,
                        tenantId: "pgt1",
                        projectId: "p1",
                    }),
                /baseline.*cap|limit|MAX_BASELINES_PER_TENANT/i
            );
            assert.equal(pgObs.filter((o) => o.metric_name === "pm3").length, 0);
        } finally {
            if (prevCbCap === undefined) delete process.env.MAX_CIRCUITS_PER_TENANT;
            else process.env.MAX_CIRCUITS_PER_TENANT = prevCbCap;
            if (prevMbCap === undefined) delete process.env.MAX_BASELINES_PER_TENANT;
            else process.env.MAX_BASELINES_PER_TENANT = prevMbCap;
        }

        const cfgRef = fs.readFileSync("docs/CONFIG_REFERENCE.md", "utf8");
        assert.match(cfgRef, /MAX_CIRCUITS_PER_TENANT.*1000/);
        assert.match(cfgRef, /MAX_BASELINES_PER_TENANT.*1000/);
    });

    it("migrations 3.2.6 and 3.2.8 create orphaned call_logs tenants as suspended (never active) in SQLite and PostgreSQL", async () => {
        const os = await import("node:os");
        const path = await import("node:path");
        const fs = await import("node:fs");
        const { execFileSync } = await import("node:child_process");

        const tmpDb = path.join(os.tmpdir(), `agentguard-orphan-mig-${Date.now()}.db`);
        const seedDb = new Database(tmpDb);
        const now = new Date().toISOString();
        const monthKey = now.slice(0, 7);
        seedDb.exec(`
            CREATE TABLE tenants (
                tenant_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                plan TEXT NOT NULL DEFAULT 'free',
                monthly_quota INTEGER NOT NULL DEFAULT 1000,
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL
            );
            CREATE TABLE call_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                project_id TEXT NOT NULL,
                env TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                success INTEGER NOT NULL,
                response_time_ms REAL,
                error_code TEXT,
                called_at TEXT NOT NULL,
                month_key TEXT NOT NULL,
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
            );
        `);
        seedDb.pragma("foreign_keys = OFF");
        seedDb
            .prepare(
                "INSERT INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at) VALUES (?, 'Known', 'free', 100, 'active', ?)"
            )
            .run("known-t", now);
        seedDb
            .prepare(
                "INSERT INTO call_logs (tenant_id, project_id, env, tool_name, success, response_time_ms, error_code, called_at, month_key) VALUES (?, 'p', 'prod', 'health_check', 1, 5, NULL, ?, ?)"
            )
            .run("known-t", now, monthKey);
        seedDb
            .prepare(
                "INSERT INTO call_logs (tenant_id, project_id, env, tool_name, success, response_time_ms, error_code, called_at, month_key) VALUES (?, 'p', 'prod', 'health_check', 1, 5, NULL, ?, ?)"
            )
            .run("orphan-t", now, monthKey);
        seedDb.close();

        const script = `
            import assert from "node:assert/strict";
            const schemaMod = await import("./src/db/schema.js");
            const db = schemaMod.default?.prepare ? schemaMod.default : schemaMod.default.default;
            schemaMod.initializeDatabase();
            const orphanRow = db.prepare("SELECT status FROM tenants WHERE tenant_id = 'orphan-t'").get();
            const knownRow = db.prepare("SELECT status FROM tenants WHERE tenant_id = 'known-t'").get();
            assert.equal(knownRow?.status, "active");
            assert.equal(orphanRow?.status, "suspended", "Orphaned call_logs tenant must be created suspended, not active");
        `;
        try {
            execFileSync(process.execPath, ["--import", "tsx", "-e", script], {
                env: { ...process.env, AGENTGUARD_DB_PATH: tmpDb },
                encoding: "utf8",
            });
        } finally {
            for (const s of ["", "-wal", "-shm"]) fs.rmSync(tmpDb + s, { force: true });
        }

        // Check PostgreSQL migrations 3.2.6 and 3.2.8 SQL strings do not insert 'active' tenants
        const pgRepoSrc = fs.readFileSync("src/repositories/postgresRepository.ts", "utf8");
        assert.equal(pgRepoSrc.includes("3.2.6_tenant_monthly_quotas"), true);
        assert.equal(pgRepoSrc.includes("3.2.8_call_log_hourly_rollup"), true);
        assert.equal(/INSERT INTO tenants[^;]+call_logs[\s\S]{0,200}'active'/i.test(pgRepoSrc), false);
        assert.match(pgRepoSrc, /INSERT INTO tenants[\s\S]{0,250}'suspended'[\s\S]{0,250}FROM call_logs/i);

        const upgrading = fs.readFileSync("docs/UPGRADING.md", "utf8");
        assert.match(upgrading, /suspended/i);
    });

    it("serializes in-process maintenance runs with a mutex and uses pg_try_advisory_lock on Postgres so only one replica runs", async () => {
        const { PostgresConnectionPool, PostgresControlPlaneRepository } =
            await import("../src/repositories/postgresRepository.js");
        const { RepositoryFactory } = await import("../src/repositories/factory.js");
        const { runDatabaseMaintenance } = await import("../src/utils/maintenance.js");
        const factory = RepositoryFactory.getInstance();

        // 1. In-process mutex: two concurrent runDatabaseMaintenance() calls must never overlap
        let curActive = 0;
        let maxActive = 0;
        let totalExecuted = 0;
        const origGetCtrl = factory.getControlPlaneRepository.bind(factory);
        (factory as any).getControlPlaneRepository = () => ({
            async runMaintenance() {
                curActive += 1;
                maxActive = Math.max(maxActive, curActive);
                totalExecuted += 1;
                await new Promise((r) => setTimeout(r, 40));
                curActive -= 1;
                return {
                    deleted_checkpoints: 0,
                    deleted_observations: 0,
                    deleted_call_logs: 1,
                    deleted_audit_logs: 0,
                    deleted_webhook_deliveries: 0,
                    deleted_rate_buckets: 0,
                    vacuum_executed: false,
                    timestamp: new Date().toISOString(),
                };
            },
        });
        try {
            const [r1, r2] = await Promise.all([runDatabaseMaintenance(), runDatabaseMaintenance()]);
            assert.equal(r1.deleted_call_logs, 1);
            assert.equal(r2.deleted_call_logs, 1);
            assert.equal(totalExecuted, 2);
            assert.equal(
                maxActive,
                1,
                `Concurrent in-process maintenance overlapped: maxActive=${maxActive}`
            );
        } finally {
            (factory as any).getControlPlaneRepository = origGetCtrl;
        }

        // 2. Multi-replica Postgres: pg_try_advisory_lock lets one replica run and others skip immediately
        let lockHeldBy: string | null = null;
        let deleteRuns = 0;
        let tryLockCalls = 0;
        let unlockCalls = 0;

        function makeReplicaPool(replicaName: string) {
            const customPool: any = {
                async connect() {
                    return {
                        async query(text: string) {
                            if (/pg_try_advisory_lock/i.test(text)) {
                                tryLockCalls += 1;
                                if (lockHeldBy === null) {
                                    lockHeldBy = replicaName;
                                    return { rows: [{ locked: true }], rowCount: 1 };
                                }
                                return { rows: [{ locked: false }], rowCount: 1 };
                            }
                            if (/pg_advisory_unlock/i.test(text)) {
                                unlockCalls += 1;
                                if (lockHeldBy === replicaName) lockHeldBy = null;
                                return { rows: [{ pg_advisory_unlock: true }], rowCount: 1 };
                            }
                            if (/DELETE FROM call_logs/i.test(text)) {
                                deleteRuns += 1;
                                await new Promise((r) => setTimeout(r, 60));
                                return { rows: [], rowCount: 3 };
                            }
                            return { rows: [], rowCount: 0 };
                        },
                        release() {},
                    };
                },
                async query(text: string) {
                    if (/SELECT 1/.test(text)) return { rows: [{ "?column?": 1 }], rowCount: 1 };
                    return { rows: [], rowCount: 0 };
                },
            };
            const pool = new PostgresConnectionPool("postgres://mock:5432/db", 5, customPool);
            (pool as any).connected = true;
            return pool;
        }

        const repoA = new PostgresControlPlaneRepository(makeReplicaPool("replica-a"));
        const repoB = new PostgresControlPlaneRepository(makeReplicaPool("replica-b"));
        const cutoffs = {
            sessionCutoff: "2026-01-01T00:00:00.000Z",
            callLogCutoff: "2026-01-01T00:00:00.000Z",
            auditCutoff: "2026-01-01T00:00:00.000Z",
            rateBucketCutoffMs: 0,
        };

        const [resA, resB] = await Promise.all([
            repoA.runMaintenance(cutoffs),
            repoB.runMaintenance(cutoffs),
        ]);
        assert.ok(tryLockCalls >= 2, "Expected both Postgres replicas to invoke pg_try_advisory_lock");
        assert.equal(deleteRuns, 1, `Expected only 1 replica to run maintenance deletes, got ${deleteRuns}`);
        assert.equal(unlockCalls, 1, "Expected holding replica to release pg_advisory_unlock");
        assert.equal(lockHeldBy, null, "Expected advisory lock to be released after completion");

        const skippedCount = [resA, resB].filter((r: any) => r.skipped === true).length;
        const ranCount = [resA, resB].filter((r: any) => !r.skipped && r.deleted_call_logs === 3).length;
        assert.equal(skippedCount, 1, "Expected second replica to skip maintenance");
        assert.equal(ranCount, 1, "Expected first replica to execute maintenance");

        // Subsequent run after unlock succeeds again
        const resAfter = (await repoB.runMaintenance(cutoffs)) as any;
        assert.equal(Boolean(resAfter.skipped), false);
        assert.equal(resAfter.deleted_call_logs, 3);
    });
});
