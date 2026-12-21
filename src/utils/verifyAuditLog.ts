// SPDX-License-Identifier: Apache-2.0
/**
 * Audit Log Chain Verification Utility & CLI (`npm run audit:verify`).
 * Reads persisted `admin_audit_logs` in chronological order and verifies SHA-256 chaining
 * against `GENESIS` or the latest signed retention-pruning checkpoint anchor.
 */

import Database from "better-sqlite3";
import path from "node:path";
import defaultDb, { initializeDatabase } from "../db/schema.js";
import type { ControlPlaneAuditLog } from "../repositories/interfaces.js";
import {
    AUDIT_CHAIN_GENESIS,
    verifyAuditChainCheckpoint,
    verifyAuditLogChain,
    type AuditChainCheckpoint,
} from "./auditHash.js";

export interface AuditChainVerificationReport {
    valid: boolean;
    checked: number;
    brokenAtId?: string;
    reason?: string;
    anchorHash: string;
    checkpointVerified?: boolean;
    backend: "sqlite" | "postgres";
    requireGenesis: boolean;
}

/**
 * Verifies the stored `admin_audit_logs` hash chain directly from the configured SQLite database.
 */
export function verifySqliteAuditLogChain(
    options: {
        dbPath?: string;
        dbInstance?: Database.Database;
        requireGenesis?: boolean;
        checkpointKey?: string;
    } = {}
): AuditChainVerificationReport {
    const requireGenesis = options.requireGenesis !== false;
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
        let anchorHash = AUDIT_CHAIN_GENESIS;
        let checkpointVerified: boolean | undefined;

        const cpTable = targetDb
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'audit_chain_checkpoints'"
            )
            .get() as { name: string } | undefined;

        if (cpTable) {
            const cp = targetDb.prepare("SELECT * FROM audit_chain_checkpoints WHERE id = 'latest'").get() as
                AuditChainCheckpoint | undefined;
            if (cp) {
                const cpRes = verifyAuditChainCheckpoint(cp, options.checkpointKey);
                if (!cpRes.valid) {
                    return {
                        valid: false,
                        checked: 0,
                        reason: cpRes.reason,
                        anchorHash: cp.last_pruned_entry_hash || AUDIT_CHAIN_GENESIS,
                        checkpointVerified: false,
                        backend: "sqlite",
                        requireGenesis,
                    };
                }
                checkpointVerified = true;
                anchorHash = cp.last_pruned_entry_hash;
            }
        }

        const rows = targetDb
            .prepare(
                `SELECT id, action, tenant_id, details, ip_address, created_at, prev_hash, entry_hash
                 FROM admin_audit_logs
                 ORDER BY rowid ASC`
            )
            .all() as ControlPlaneAuditLog[];

        const res = verifyAuditLogChain(rows, { requireGenesis, expectedAnchorHash: anchorHash });
        return {
            ...res,
            anchorHash,
            ...(checkpointVerified !== undefined ? { checkpointVerified } : {}),
            backend: "sqlite",
            requireGenesis,
        };
    } finally {
        if (shouldClose) {
            targetDb.close();
        }
    }
}

/**
 * Verifies the stored `admin_audit_logs` hash chain from PostgreSQL (when `STORAGE_BACKEND=postgres`).
 */
export async function verifyPostgresAuditLogChain(
    pgUrl: string,
    options: {
        requireGenesis?: boolean;
        checkpointKey?: string;
        executor?: {
            query: <R = Record<string, unknown>>(text: string, values?: unknown[]) => Promise<{ rows: R[] }>;
        };
    } = {}
): Promise<AuditChainVerificationReport> {
    const requireGenesis = options.requireGenesis !== false;
    const ownsPool = !options.executor;
    const pool = options.executor ?? new (await import("pg")).Pool({ connectionString: pgUrl });
    try {
        let anchorHash = AUDIT_CHAIN_GENESIS;
        let checkpointVerified: boolean | undefined;

        try {
            const cpRes = await pool.query<AuditChainCheckpoint>(
                `SELECT * FROM audit_chain_checkpoints WHERE id = 'latest'`
            );
            const cp = cpRes.rows[0];
            if (cp) {
                const cpCheck = verifyAuditChainCheckpoint(cp, options.checkpointKey);
                if (!cpCheck.valid) {
                    return {
                        valid: false,
                        checked: 0,
                        reason: cpCheck.reason,
                        anchorHash: cp.last_pruned_entry_hash || AUDIT_CHAIN_GENESIS,
                        checkpointVerified: false,
                        backend: "postgres",
                        requireGenesis,
                    };
                }
                checkpointVerified = true;
                anchorHash = cp.last_pruned_entry_hash;
            }
        } catch {
            /* legacy schema without audit_chain_checkpoints table falls back to GENESIS */
        }

        const res = await pool.query<ControlPlaneAuditLog>(
            `SELECT id, action, tenant_id, details, ip_address, created_at, prev_hash, entry_hash
             FROM admin_audit_logs
             ORDER BY chain_seq ASC, created_at ASC, id ASC`
        );
        const check = verifyAuditLogChain(res.rows || [], { requireGenesis, expectedAnchorHash: anchorHash });
        return {
            ...check,
            anchorHash,
            ...(checkpointVerified !== undefined ? { checkpointVerified } : {}),
            backend: "postgres",
            requireGenesis,
        };
    } finally {
        if (ownsPool && "end" in pool && typeof (pool as { end?: () => Promise<void> }).end === "function") {
            await (pool as { end: () => Promise<void> }).end();
        }
    }
}

async function runCli(): Promise<void> {
    const args = process.argv.slice(2);
    const allowPruned = args.includes("--allow-pruned");
    const dbArg = args.find((a) => !a.startsWith("-"));
    const backend = (process.env.STORAGE_BACKEND || "sqlite").trim().toLowerCase();

    let report: AuditChainVerificationReport;
    if (backend === "postgres") {
        const pgUrl = process.env.DATABASE_URL || process.env.POSTGRES_URL;
        if (!pgUrl) {
            throw new Error("DATABASE_URL or POSTGRES_URL is required when STORAGE_BACKEND=postgres");
        }
        report = await verifyPostgresAuditLogChain(pgUrl, { requireGenesis: !allowPruned });
    } else {
        const dbPath = dbArg || process.env.AGENTGUARD_DB_PATH || process.env.DB_PATH;
        report = verifySqliteAuditLogChain({
            dbPath: dbPath || undefined,
            requireGenesis: !allowPruned,
        });
    }

    console.log(JSON.stringify(report));
    process.exit(report.valid ? 0 : 1);
}

if (typeof require !== "undefined" && require.main === module) {
    runCli().catch((err) => {
        console.error(
            JSON.stringify({
                valid: false,
                error: err instanceof Error ? err.message : String(err),
            })
        );
        process.exit(1);
    });
}
