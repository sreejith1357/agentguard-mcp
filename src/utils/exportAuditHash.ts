// SPDX-License-Identifier: Apache-2.0
/**
 * Audit Log Latest Hash Export Utility & CLI (`npm run audit:export-hash`).
 * Outputs the latest `entry_hash` and checkpoint anchor so operators can persist
 * external witnesses against tail truncation.
 */

import Database from "better-sqlite3";
import path from "node:path";
import defaultDb, { initializeDatabase } from "../db/schema.js";
import { AUDIT_CHAIN_GENESIS, type AuditChainCheckpoint } from "./auditHash.js";

export interface AuditHashExport {
    latest_entry_hash: string;
    latest_id: string | null;
    latest_created_at: string | null;
    checkpoint_anchor_hash: string;
    checkpoint_hash: string | null;
    row_count: number;
    backend: "sqlite" | "postgres";
    exported_at: string;
}

export function exportSqliteAuditHash(
    options: {
        dbPath?: string;
        dbInstance?: Database.Database;
    } = {}
): AuditHashExport {
    let targetDb: Database.Database;
    let shouldClose = false;

    if (options.dbInstance) {
        targetDb = options.dbInstance;
    } else if (options.dbPath) {
        targetDb = new Database(path.resolve(options.dbPath), { readonly: true });
        shouldClose = true;
    } else {
        initializeDatabase();
        targetDb = defaultDb;
    }

    try {
        const latest = targetDb
            .prepare(
                "SELECT id, created_at, entry_hash FROM admin_audit_logs WHERE entry_hash != '' ORDER BY rowid DESC LIMIT 1"
            )
            .get() as { id: string; created_at: string; entry_hash: string } | undefined;

        const countRow = targetDb.prepare("SELECT COUNT(*) AS cnt FROM admin_audit_logs").get() as {
            cnt: number;
        };

        let checkpoint: AuditChainCheckpoint | undefined;
        const cpTable = targetDb
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'audit_chain_checkpoints'"
            )
            .get() as { name: string } | undefined;
        if (cpTable) {
            checkpoint = targetDb
                .prepare("SELECT * FROM audit_chain_checkpoints WHERE id = 'latest'")
                .get() as AuditChainCheckpoint | undefined;
        }

        const anchorHash = checkpoint?.last_pruned_entry_hash || AUDIT_CHAIN_GENESIS;
        return {
            latest_entry_hash: latest?.entry_hash || anchorHash,
            latest_id: latest?.id ?? checkpoint?.last_pruned_id ?? null,
            latest_created_at: latest?.created_at ?? checkpoint?.last_pruned_created_at ?? null,
            checkpoint_anchor_hash: anchorHash,
            checkpoint_hash: checkpoint?.checkpoint_hash ?? null,
            row_count: Number(countRow?.cnt || 0),
            backend: "sqlite",
            exported_at: new Date().toISOString(),
        };
    } finally {
        if (shouldClose) {
            targetDb.close();
        }
    }
}

export async function exportPostgresAuditHash(pgUrl: string): Promise<AuditHashExport> {
    const { Pool } = await import("pg");
    const pool = new Pool({ connectionString: pgUrl });
    try {
        const latestRes = await pool.query<{ id: string; created_at: string; entry_hash: string }>(
            `SELECT id, created_at, entry_hash FROM admin_audit_logs WHERE entry_hash <> '' ORDER BY chain_seq DESC, created_at DESC, id DESC LIMIT 1`
        );
        const countRes = await pool.query<{ cnt: string }>(`SELECT COUNT(*) AS cnt FROM admin_audit_logs`);
        let checkpoint: AuditChainCheckpoint | undefined;
        try {
            const cpRes = await pool.query<AuditChainCheckpoint>(
                `SELECT * FROM audit_chain_checkpoints WHERE id = 'latest'`
            );
            checkpoint = cpRes.rows[0];
        } catch {
            /* ignore if table absent */
        }

        const latest = latestRes.rows[0];
        const anchorHash = checkpoint?.last_pruned_entry_hash || AUDIT_CHAIN_GENESIS;
        return {
            latest_entry_hash: latest?.entry_hash || anchorHash,
            latest_id: latest?.id ?? checkpoint?.last_pruned_id ?? null,
            latest_created_at: latest?.created_at ?? checkpoint?.last_pruned_created_at ?? null,
            checkpoint_anchor_hash: anchorHash,
            checkpoint_hash: checkpoint?.checkpoint_hash ?? null,
            row_count: Number(countRes.rows[0]?.cnt || 0),
            backend: "postgres",
            exported_at: new Date().toISOString(),
        };
    } finally {
        await pool.end();
    }
}

export interface AuditHashCliOptions {
    dbArg?: string;
    expectedHash?: string;
}

export function parseExportAuditHashArgs(args: readonly string[]): AuditHashCliOptions {
    let dbArg: string | undefined;
    let expectedHash: string | undefined;

    for (let i = 0; i < args.length; i += 1) {
        const arg = args[i];
        if (arg === "--expected-hash") {
            const next = args[i + 1]?.trim();
            if (!next || next.startsWith("-")) {
                throw new Error("--expected-hash requires a SHA-256 hash value");
            }
            expectedHash = next;
            i += 1;
            continue;
        }
        if (arg.startsWith("--expected-hash=")) {
            const val = arg.slice("--expected-hash=".length).trim();
            if (!val) {
                throw new Error("--expected-hash requires a SHA-256 hash value");
            }
            expectedHash = val;
            continue;
        }
        if (!arg.startsWith("-") && !dbArg) {
            dbArg = arg;
        }
    }

    return { dbArg, expectedHash };
}

export function verifyExportedAuditHash(
    exported: AuditHashExport,
    expectedHash: string
): { matched: boolean; expected_hash: string; actual_hash: string } {
    const normalizedExpected = expectedHash.trim().toLowerCase();
    const normalizedActual = exported.latest_entry_hash.trim().toLowerCase();
    return {
        matched: normalizedActual === normalizedExpected,
        expected_hash: normalizedExpected,
        actual_hash: normalizedActual,
    };
}

async function runCli(): Promise<void> {
    const { dbArg, expectedHash } = parseExportAuditHashArgs(process.argv.slice(2));
    const backend = (process.env.STORAGE_BACKEND || "sqlite").trim().toLowerCase();

    let exported: AuditHashExport;
    if (backend === "postgres") {
        const pgUrl = process.env.DATABASE_URL || process.env.POSTGRES_URL;
        if (!pgUrl) {
            throw new Error("DATABASE_URL or POSTGRES_URL is required when STORAGE_BACKEND=postgres");
        }
        exported = await exportPostgresAuditHash(pgUrl);
    } else {
        const dbPath = dbArg || process.env.AGENTGUARD_DB_PATH || process.env.DB_PATH;
        exported = exportSqliteAuditHash({ dbPath: dbPath || undefined });
    }

    if (expectedHash !== undefined) {
        const check = verifyExportedAuditHash(exported, expectedHash);
        if (!check.matched) {
            console.error(
                JSON.stringify({
                    error: "AUDIT_HASH_MISMATCH",
                    message:
                        "Latest audit entry hash does not match --expected-hash (possible tail truncation or database replacement).",
                    expected_hash: check.expected_hash,
                    actual_hash: check.actual_hash,
                })
            );
            process.exit(1);
        }
        console.log(JSON.stringify({ ...exported, expected_hash_verified: true }));
        return;
    }

    console.log(JSON.stringify(exported));
}

if (typeof require !== "undefined" && require.main === module) {
    runCli().catch((err) => {
        console.error(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
        process.exit(1);
    });
}
