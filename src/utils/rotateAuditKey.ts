// SPDX-License-Identifier: Apache-2.0
/**
 * Audit Checkpoint HMAC Key Rotation Utility & CLI (`npm run audit:rotate`).
 * Verifies existing `audit_chain_checkpoints` rows against `AGENTGUARD_AUDIT_KEY` or
 * `AGENTGUARD_AUDIT_PREVIOUS_KEY` and re-signs older rows with `AGENTGUARD_AUDIT_KEY`.
 */

import Database from "better-sqlite3";
import path from "node:path";
import defaultDb, { initializeDatabase } from "../db/schema.js";
import {
    computeAuditCheckpointHash,
    computeAuditCheckpointHmac,
    verifyAuditChainCheckpoint,
    type AuditChainCheckpoint,
} from "./auditHash.js";

export interface AuditKeyRotationReport {
    ok: boolean;
    total: number;
    rotated: number;
    already_current: number;
    backend: "sqlite" | "postgres";
    rotated_at: string;
}

function resolveRotationKeys(newKey?: string, previousKey?: string): { targetKey: string; prevKey: string } {
    const targetKey = (newKey ?? process.env.AGENTGUARD_AUDIT_KEY ?? "").trim();
    if (!targetKey) {
        throw new Error("AGENTGUARD_AUDIT_KEY is required to re-sign audit checkpoints");
    }
    const prevKey = (previousKey ?? process.env.AGENTGUARD_AUDIT_PREVIOUS_KEY ?? "").trim();
    return { targetKey, prevKey };
}

function planCheckpointResign(
    cp: AuditChainCheckpoint,
    targetKey: string,
    prevKey: string
): { action: "keep" | "resign"; nextHmac?: string } {
    // Sign previously unsigned checkpoints only after verifying structural checkpoint_hash integrity
    if (!cp.hmac_signature) {
        const expectedHash = computeAuditCheckpointHash({
            prev_checkpoint_hash: cp.prev_checkpoint_hash,
            last_pruned_id: cp.last_pruned_id,
            last_pruned_created_at: cp.last_pruned_created_at,
            last_pruned_entry_hash: cp.last_pruned_entry_hash,
            pruned_count: Number(cp.pruned_count),
            updated_at: cp.updated_at,
        });
        if (!cp.last_pruned_entry_hash || !cp.checkpoint_hash || cp.checkpoint_hash !== expectedHash) {
            throw new Error(
                `Unsigned checkpoint "${cp.id}" failed integrity verification (checkpoint hash mismatch)`
            );
        }
        return {
            action: "resign",
            nextHmac: computeAuditCheckpointHmac(cp.checkpoint_hash, targetKey),
        };
    }

    // Already verified under targetKey -> idempotent skip
    const withNew = verifyAuditChainCheckpoint(cp, targetKey);
    if (withNew.valid) {
        return { action: "keep" };
    }
    // Must verify under previousKey (fail closed otherwise)
    if (!prevKey) {
        throw new Error(
            `Checkpoint "${cp.id}" failed verification under AGENTGUARD_AUDIT_KEY (${withNew.reason || "mismatch"}); set AGENTGUARD_AUDIT_PREVIOUS_KEY to authorize rotation`
        );
    }
    const withPrev = verifyAuditChainCheckpoint(cp, prevKey);
    if (!withPrev.valid) {
        throw new Error(
            `Checkpoint "${cp.id}" failed verification under both AGENTGUARD_AUDIT_KEY and AGENTGUARD_AUDIT_PREVIOUS_KEY (${withPrev.reason || "mismatch"})`
        );
    }
    return {
        action: "resign",
        nextHmac: computeAuditCheckpointHmac(cp.checkpoint_hash, targetKey),
    };
}

/**
 * Re-signs stored SQLite `audit_chain_checkpoints` with `AGENTGUARD_AUDIT_KEY` cleanly inside a transaction.
 */
export function rotateSqliteAuditCheckpointKey(
    options: {
        dbPath?: string;
        dbInstance?: Database.Database;
        newKey?: string;
        previousKey?: string;
    } = {}
): AuditKeyRotationReport {
    const { targetKey, prevKey } = resolveRotationKeys(options.newKey, options.previousKey);

    let targetDb: Database.Database;
    let shouldClose = false;
    if (options.dbInstance) {
        targetDb = options.dbInstance;
    } else if (options.dbPath) {
        targetDb = new Database(path.resolve(options.dbPath));
        shouldClose = true;
    } else {
        initializeDatabase();
        targetDb = defaultDb;
    }

    try {
        const cpTable = targetDb
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'audit_chain_checkpoints'"
            )
            .get() as { name: string } | undefined;
        if (!cpTable) {
            return {
                ok: true,
                total: 0,
                rotated: 0,
                already_current: 0,
                backend: "sqlite",
                rotated_at: new Date().toISOString(),
            };
        }

        let rotated = 0;
        let alreadyCurrent = 0;
        let total = 0;

        const tx = targetDb.transaction(() => {
            const rows = targetDb
                .prepare("SELECT * FROM audit_chain_checkpoints")
                .all() as AuditChainCheckpoint[];
            total = rows.length;
            const updateStmt = targetDb.prepare(
                "UPDATE audit_chain_checkpoints SET hmac_signature = ? WHERE id = ?"
            );
            for (const row of rows) {
                const plan = planCheckpointResign(row, targetKey, prevKey);
                if (plan.action === "keep") {
                    alreadyCurrent += 1;
                } else {
                    updateStmt.run(plan.nextHmac!, row.id);
                    rotated += 1;
                }
            }
        });
        tx();

        return {
            ok: true,
            total,
            rotated,
            already_current: alreadyCurrent,
            backend: "sqlite",
            rotated_at: new Date().toISOString(),
        };
    } finally {
        if (shouldClose) {
            targetDb.close();
        }
    }
}

/**
 * Re-signs stored PostgreSQL `audit_chain_checkpoints` with `AGENTGUARD_AUDIT_KEY` inside a transaction.
 */
export async function rotatePostgresAuditCheckpointKey(
    pgUrl: string,
    options: { newKey?: string; previousKey?: string } = {}
): Promise<AuditKeyRotationReport> {
    const { targetKey, prevKey } = resolveRotationKeys(options.newKey, options.previousKey);
    const { Pool } = await import("pg");
    const pool = new Pool({ connectionString: pgUrl });
    const client = await pool.connect();

    try {
        await client.query("BEGIN");
        const existsRes = await client.query<{ exists: boolean }>(
            `SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = 'audit_chain_checkpoints') AS exists`
        );
        if (!existsRes.rows[0]?.exists) {
            await client.query("COMMIT");
            return {
                ok: true,
                total: 0,
                rotated: 0,
                already_current: 0,
                backend: "postgres",
                rotated_at: new Date().toISOString(),
            };
        }

        const rowsRes = await client.query<AuditChainCheckpoint>(
            `SELECT * FROM audit_chain_checkpoints FOR UPDATE`
        );
        const rows = rowsRes.rows;
        let rotated = 0;
        let alreadyCurrent = 0;

        for (const row of rows) {
            const plan = planCheckpointResign(row, targetKey, prevKey);
            if (plan.action === "keep") {
                alreadyCurrent += 1;
            } else {
                await client.query(`UPDATE audit_chain_checkpoints SET hmac_signature = $1 WHERE id = $2`, [
                    plan.nextHmac!,
                    row.id,
                ]);
                rotated += 1;
            }
        }

        await client.query("COMMIT");
        return {
            ok: true,
            total: rows.length,
            rotated,
            already_current: alreadyCurrent,
            backend: "postgres",
            rotated_at: new Date().toISOString(),
        };
    } catch (err) {
        await client.query("ROLLBACK").catch(() => {});
        throw err;
    } finally {
        client.release();
        await pool.end();
    }
}

async function runCli(): Promise<void> {
    const args = process.argv.slice(2);
    const dbArg = args.find((a) => !a.startsWith("-"));
    const backend = (process.env.STORAGE_BACKEND || "sqlite").trim().toLowerCase();

    let report: AuditKeyRotationReport;
    if (backend === "postgres") {
        const pgUrl = process.env.DATABASE_URL || process.env.POSTGRES_URL;
        if (!pgUrl) {
            throw new Error("DATABASE_URL or POSTGRES_URL is required when STORAGE_BACKEND=postgres");
        }
        report = await rotatePostgresAuditCheckpointKey(pgUrl);
    } else {
        const dbPath = dbArg || process.env.AGENTGUARD_DB_PATH || process.env.DB_PATH;
        report = rotateSqliteAuditCheckpointKey({ dbPath: dbPath || undefined });
    }

    console.log(JSON.stringify(report));
    process.exit(0);
}

if (typeof require !== "undefined" && require.main === module) {
    runCli().catch((err) => {
        console.error(
            JSON.stringify({
                ok: false,
                error: err instanceof Error ? err.message : String(err),
            })
        );
        process.exit(1);
    });
}
