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

export interface SqliteBackupOptions {
    sourceDb?: Database.Database;
    force?: boolean;
}

function canonicalizePath(targetPath: string): string {
    const resolved = path.resolve(targetPath);
    if (fs.existsSync(resolved)) {
        try {
            return fs.realpathSync(resolved);
        } catch {
            return resolved;
        }
    }
    const parent = path.dirname(resolved);
    if (fs.existsSync(parent)) {
        try {
            return path.join(fs.realpathSync(parent), path.basename(resolved));
        } catch {
            return resolved;
        }
    }
    return resolved;
}

/**
 * Creates a consistent snapshot of the live SQLite WAL database at `destPath`
 * and verifies it with `PRAGMA quick_check`.
 * Refuses overwriting the live source DB (or its `-wal`/`-shm` sidecars) and refuses
 * overwriting any existing file unless `force: true` (`--force`). Sets mode `0600`.
 */
export async function createOnlineSqliteBackup(
    destPath: string,
    sourceDbOrOptions: Database.Database | SqliteBackupOptions = defaultDb,
    maybeOptions: { force?: boolean } = {}
): Promise<SqliteBackupResult> {
    if (!destPath || !destPath.trim()) {
        throw new Error("Backup destination path is required");
    }

    const sourceDb =
        sourceDbOrOptions && typeof (sourceDbOrOptions as Database.Database).backup === "function"
            ? (sourceDbOrOptions as Database.Database)
            : ((sourceDbOrOptions as SqliteBackupOptions)?.sourceDb ?? defaultDb);
    const force =
        sourceDbOrOptions && typeof (sourceDbOrOptions as Database.Database).backup === "function"
            ? Boolean(maybeOptions?.force)
            : Boolean((sourceDbOrOptions as SqliteBackupOptions)?.force ?? maybeOptions?.force);

    if (sourceDb === defaultDb) {
        initializeDatabase();
    }

    const resolvedDest = path.resolve(destPath);
    const canonicalDest = canonicalizePath(resolvedDest);

    const sourceName = sourceDb.name;
    if (sourceName && sourceName !== ":memory:") {
        const resolvedSource = path.resolve(sourceName);
        const canonicalSource = canonicalizePath(resolvedSource);
        const forbiddenTargets = new Set([
            resolvedSource,
            `${resolvedSource}-wal`,
            `${resolvedSource}-shm`,
            canonicalSource,
            `${canonicalSource}-wal`,
            `${canonicalSource}-shm`,
        ]);
        if (forbiddenTargets.has(resolvedDest) || forbiddenTargets.has(canonicalDest)) {
            throw new Error(
                "Refusing backup: destination path matches the live source database or its -wal/-shm files"
            );
        }
    }

    if (fs.existsSync(resolvedDest) && !force) {
        throw new Error(`Backup destination already exists (${resolvedDest}); pass --force to overwrite`);
    }

    fs.mkdirSync(path.dirname(resolvedDest), { recursive: true });
    if (fs.existsSync(resolvedDest)) {
        fs.rmSync(resolvedDest, { force: true });
    }
    // Pre-create with restrictive 0600 permissions before SQLite writes pages into it
    fs.closeSync(
        fs.openSync(resolvedDest, fs.constants.O_CREAT | fs.constants.O_WRONLY | fs.constants.O_TRUNC, 0o600)
    );
    fs.chmodSync(resolvedDest, 0o600);

    const start = Date.now();
    await sourceDb.backup(resolvedDest);
    fs.chmodSync(resolvedDest, 0o600);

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
    const cliArgs = process.argv.slice(2);
    const force = cliArgs.includes("--force");
    const positional = cliArgs.filter((a) => a !== "--force");
    const outArg =
        positional[0] || `./backups/agentguard-${new Date().toISOString().replace(/[:.]/g, "-")}.db`;
    createOnlineSqliteBackup(outArg, { force })
        .then((res) => {
            console.log(JSON.stringify({ status: "ok", ...res }));
            process.exit(0);
        })
        .catch((err) => {
            console.error("[AgentGuard Backup] Failed:", err instanceof Error ? err.message : String(err));
            process.exit(1);
        });
}
