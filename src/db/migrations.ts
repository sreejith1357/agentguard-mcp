// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP — Ordered, Idempotent, Transactional Schema Migration Runner
 *
 * Shared runner for both SQLite (better-sqlite3) and PostgreSQL (`pg`) keyed by
 * the `schema_migrations` table. Guarantees:
 *   1. Deterministic declaration-order execution.
 *   2. Idempotency: versions already present in `schema_migrations` are skipped.
 *   3. Atomicity: DDL/backfill work and `schema_migrations` insert share one transaction
 *      (except non-transactional SQLite maintenance operations like `VACUUM`).
 */

import type Database from "better-sqlite3";
import type { QueryResultRow } from "pg";

export interface MigrationRunResult {
    applied: string[];
    skipped: string[];
}

export interface SqliteMigration {
    version: string;
    description: string;
    /** Defaults to true. Set false only for SQLite statements illegal inside a transaction (e.g. VACUUM). */
    transactional?: boolean;
    up(db: Database.Database): void;
}

export interface PostgresMigrationExecutor {
    query<R extends QueryResultRow = Record<string, unknown>>(
        text: string,
        values?: unknown[]
    ): Promise<{ rows: R[]; rowCount?: number | null }>;
}

export interface PostgresMigration {
    version: string;
    description: string;
    up(exec: PostgresMigrationExecutor): Promise<void>;
}

export interface PostgresTransactionRunner {
    query<R extends QueryResultRow = Record<string, unknown>>(
        text: string,
        values?: unknown[]
    ): Promise<{ rows: R[]; rowCount?: number | null }>;
    queryDirect?<R extends QueryResultRow = Record<string, unknown>>(
        text: string,
        values?: unknown[]
    ): Promise<{ rows: R[]; rowCount?: number | null }>;
    runInTransactionDirect?<T>(fn: (exec: PostgresMigrationExecutor) => Promise<T>): Promise<T>;
    runInTransaction<T>(fn: (exec: PostgresMigrationExecutor) => Promise<T>): Promise<T>;
}

export function runSqliteMigrations(
    database: Database.Database,
    migrations: readonly SqliteMigration[]
): MigrationRunResult {
    database.exec(`
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version     TEXT PRIMARY KEY,
            description TEXT NOT NULL,
            applied_at  TEXT NOT NULL
        )
    `);

    const existingRows = database.prepare(`SELECT version FROM schema_migrations`).all() as {
        version: string;
    }[];
    const appliedSet = new Set(existingRows.map((r) => r.version));

    const applied: string[] = [];
    const skipped: string[] = [];
    const insertStmt = database.prepare(`
        INSERT OR IGNORE INTO schema_migrations (version, description, applied_at)
        VALUES (?, ?, ?)
    `);

    for (const migration of migrations) {
        if (appliedSet.has(migration.version)) {
            skipped.push(migration.version);
            continue;
        }

        const now = new Date().toISOString();
        if (migration.transactional === false) {
            migration.up(database);
            insertStmt.run(migration.version, migration.description, now);
        } else {
            database.transaction(() => {
                migration.up(database);
                insertStmt.run(migration.version, migration.description, now);
            })();
        }

        appliedSet.add(migration.version);
        applied.push(migration.version);
    }

    return { applied, skipped };
}

const POSTGRES_MIGRATION_ADVISORY_LOCK_KEY_1 = 7340219;
const POSTGRES_MIGRATION_ADVISORY_LOCK_KEY_2 = 1;

export async function runPostgresMigrations(
    runner: PostgresTransactionRunner,
    migrations: readonly PostgresMigration[]
): Promise<MigrationRunResult> {
    const runTx = runner.runInTransactionDirect
        ? runner.runInTransactionDirect.bind(runner)
        : runner.runInTransaction.bind(runner);

    return runTx(async (exec) => {
        await exec.query(
            `SELECT pg_advisory_xact_lock(${POSTGRES_MIGRATION_ADVISORY_LOCK_KEY_1}, ${POSTGRES_MIGRATION_ADVISORY_LOCK_KEY_2})`
        );
        await exec.query(`
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version     TEXT PRIMARY KEY,
                description TEXT NOT NULL,
                applied_at  TEXT NOT NULL
            )
        `);

        const applied: string[] = [];
        const skipped: string[] = [];

        for (const migration of migrations) {
            const check = await exec.query<{ version: string }>(
                `SELECT version FROM schema_migrations WHERE version = $1`,
                [migration.version]
            );
            if (check.rows.length > 0) {
                skipped.push(migration.version);
                continue;
            }
            await migration.up(exec);
            await exec.query(
                `INSERT INTO schema_migrations (version, description, applied_at)
                 VALUES ($1, $2, $3)
                 ON CONFLICT (version) DO NOTHING`,
                [migration.version, migration.description, new Date().toISOString()]
            );
            applied.push(migration.version);
        }

        return { applied, skipped };
    });
}
