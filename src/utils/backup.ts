// SPDX-License-Identifier: Apache-2.0
/**
 * Online SQLite WAL backup utility and integrity verifier.
 * Safely copies active WAL-mode SQLite databases via SQLite's online backup API without stopping writers.
 */

import Database from "better-sqlite3";
import fs from "node:fs";
import path from "node:path";
import defaultDb, { initializeDatabase } from "../db/schema.js";

export interface SqliteBackupResult {
    destination: string;
    sizeBytes: number;
    durationMs: number;
    verified: boolean;
}

/**
 * Creates a consistent snapshot of the live SQLite WAL database at `destPath`
 * and verifies it with `PRAGMA quick_check`.
 */
export async function createOnlineSqliteBackup(
    destPath: string,
    sourceDb: Database.Database = defaultDb
): Promise<SqliteBackupResult> {
    if (!destPath || !destPath.trim()) {
        throw new Error("Backup destination path is required");
    }
    const resolvedDest = path.resolve(destPath);
    fs.mkdirSync(path.dirname(resolvedDest), { recursive: true });
    if (fs.existsSync(resolvedDest)) {
        fs.rmSync(resolvedDest, { force: true });
    }

    if (sourceDb === defaultDb) {
        initializeDatabase();
    }

    const start = Date.now();
    await sourceDb.backup(resolvedDest);

    const checkDb = new Database(resolvedDest, { readonly: true });
    let verified: boolean;
    try {
        const res = checkDb.pragma("quick_check") as Array<{ quick_check?: string }>;
        verified = res.length === 1 && res[0]?.quick_check === "ok";
    } finally {
        checkDb.close();
    }
    if (!verified) {
        throw new Error(`SQLite backup integrity verification failed for ${resolvedDest}`);
    }

    const stats = fs.statSync(resolvedDest);
    return {
        destination: resolvedDest,
        sizeBytes: stats.size,
        durationMs: Date.now() - start,
        verified,
    };
}

if (typeof require !== "undefined" && require.main === module) {
    const outArg =
        process.argv[2] || `./backups/agentguard-${new Date().toISOString().replace(/[:.]/g, "-")}.db`;
    createOnlineSqliteBackup(outArg)
        .then((res) => {
            console.log(JSON.stringify({ status: "ok", ...res }));
            process.exit(0);
        })
        .catch((err) => {
            console.error("[AgentGuard Backup] Failed:", err instanceof Error ? err.message : String(err));
            process.exit(1);
        });
}
