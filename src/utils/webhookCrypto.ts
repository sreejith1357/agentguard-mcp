// SPDX-License-Identifier: Apache-2.0
/**
 * AES-256-GCM encryption at rest and plaintext/v1-row migration helpers for webhook secrets.
 * Ciphertext format:
 *   - `enc:v2:<iv>:<authTag>:<ciphertext>` bound to `webhookId` via AES-GCM AAD
 *   - `enc:v1:<iv>:<authTag>:<ciphertext>` legacy unbound format (supported for decryption & upgrade migration)
 */

import crypto from "node:crypto";
import type BetterSqlite3 from "better-sqlite3";

const ENCRYPTED_PREFIX_V1 = "enc:v1:";
const ENCRYPTED_PREFIX_V2 = "enc:v2:";
const WEBHOOK_KEK_SCRYPT_SALT = "agentguard-mcp:webhook-kek:v1";
const scryptKekCache = new Map<string, Buffer>();

/**
 * Parses a strict 32-byte key formatted as 64 hex chars or canonical base64 (32 decoded bytes).
 * Returns null for arbitrary passphrases.
 */
export function parseStrict32ByteWebhookKek(raw: string): Buffer | null {
    const trimmed = raw.trim();
    if (!trimmed) return null;
    if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
        return Buffer.from(trimmed, "hex");
    }
    if (/^[A-Za-z0-9+/=]{43,44}$/.test(trimmed)) {
        try {
            const b64 = Buffer.from(trimmed, "base64");
            if (
                b64.length === 32 &&
                b64.toString("base64").replace(/=+$/, "") === trimmed.replace(/=+$/, "")
            ) {
                return b64;
            }
        } catch {
            return null;
        }
    }
    return null;
}

/**
 * Resolves a 32-byte AES-256-GCM key.
 * - Production (`NODE_ENV=production`): strictly requires 32-byte hex or base64 and rejects passphrases.
 * - Non-production: accepts 32-byte hex/base64, or derives 32 bytes from a passphrase via scrypt with a fixed app salt.
 */
function deriveWebhookKek(raw: string): Buffer {
    const trimmed = raw.trim();
    const strictKey = parseStrict32ByteWebhookKek(trimmed);
    if (strictKey) {
        return strictKey;
    }

    if (process.env.NODE_ENV === "production") {
        throw new Error(
            "AGENTGUARD_WEBHOOK_KEK must be a 32-byte hex (64 chars) or base64 key in production; arbitrary passphrases are rejected"
        );
    }

    const cached = scryptKekCache.get(trimmed);
    if (cached) return cached;
    const derived = crypto.scryptSync(trimmed, WEBHOOK_KEK_SCRYPT_SALT, 32, { N: 16384, r: 8, p: 1 });
    if (scryptKekCache.size >= 64) {
        const oldest = scryptKekCache.keys().next().value;
        if (oldest !== undefined) scryptKekCache.delete(oldest);
    }
    scryptKekCache.set(trimmed, derived);
    return derived;
}

/**
 * Resolves the 32-byte encryption key from `AGENTGUARD_WEBHOOK_KEK` or `AGENTGUARD_WEBHOOK_SECRET_KEY`.
 */
function resolveWebhookKek(): Buffer | null {
    const raw = process.env.AGENTGUARD_WEBHOOK_KEK || process.env.AGENTGUARD_WEBHOOK_SECRET_KEY;
    if (!raw || !raw.trim()) return null;
    return deriveWebhookKek(raw);
}

function resolvePreviousWebhookKek(): Buffer | null {
    const raw = process.env.AGENTGUARD_WEBHOOK_PREVIOUS_KEK;
    if (!raw || !raw.trim()) return null;
    return deriveWebhookKek(raw);
}

function encryptWithKeyBuffer(plaintext: string, key: Buffer, webhookId?: string): string {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    const aad = webhookId ? Buffer.from(webhookId, "utf8") : undefined;
    if (aad) {
        cipher.setAAD(aad);
    }
    const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    const prefix = aad ? ENCRYPTED_PREFIX_V2 : ENCRYPTED_PREFIX_V1;
    return `${prefix}${iv.toString("base64url")}:${tag.toString("base64url")}:${ciphertext.toString("base64url")}`;
}

function decryptWithKeyBuffer(stored: string, key: Buffer, webhookId?: string): string {
    const isV2 = stored.startsWith(ENCRYPTED_PREFIX_V2);
    const prefixLen = isV2 ? ENCRYPTED_PREFIX_V2.length : ENCRYPTED_PREFIX_V1.length;
    if (isV2 && !webhookId) {
        throw new Error("webhookId AAD is required to decrypt enc:v2 webhook secrets");
    }
    const rest = stored.slice(prefixLen);
    const parts = rest.split(":");
    if (parts.length !== 3) {
        throw new Error("Malformed encrypted webhook secret format");
    }
    const [ivB64, tagB64, ctB64] = parts;
    const iv = Buffer.from(ivB64, "base64url");
    const tag = Buffer.from(tagB64, "base64url");
    const ct = Buffer.from(ctB64, "base64url");
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    if (isV2 && webhookId) {
        decipher.setAAD(Buffer.from(webhookId, "utf8"));
    }
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
}

export function hasWebhookEncryptionKey(): boolean {
    return Boolean(
        (process.env.AGENTGUARD_WEBHOOK_KEK || process.env.AGENTGUARD_WEBHOOK_SECRET_KEY || "").trim()
    );
}

export function isEncryptedWebhookSecret(value: string): boolean {
    return value.startsWith(ENCRYPTED_PREFIX_V2) || value.startsWith(ENCRYPTED_PREFIX_V1);
}

/**
 * Encrypts a webhook secret using AES-256-GCM (`enc:v2:` bound to `webhookId` when provided, or `enc:v1:`).
 * Fails closed in production if no valid 32-byte KEK env var is configured; passes through in non-production without a key.
 */
export function encryptWebhookSecret(plaintext: string, webhookId?: string): string {
    if (!plaintext || isEncryptedWebhookSecret(plaintext)) {
        return plaintext;
    }
    const key = resolveWebhookKek();
    if (!key) {
        if (process.env.NODE_ENV === "production" && process.env.AGENTGUARD_ALLOW_INSECURE !== "true") {
            throw new Error(
                "AGENTGUARD_WEBHOOK_KEK (or AGENTGUARD_WEBHOOK_SECRET_KEY) must be configured in production to encrypt webhook secrets at rest"
            );
        }
        return plaintext;
    }
    return encryptWithKeyBuffer(plaintext, key, webhookId);
}

/**
 * Decrypts an `enc:v2:...` (AAD-bound to `webhookId`) or legacy `enc:v1:...` webhook secret
 * (checking `AGENTGUARD_WEBHOOK_PREVIOUS_KEK` during rolling rotation), or returns plaintext unchanged.
 */
export function decryptWebhookSecret(stored: string, webhookId?: string): string {
    if (!stored || !isEncryptedWebhookSecret(stored)) {
        return stored;
    }
    const key = resolveWebhookKek();
    if (!key) {
        throw new Error(
            "AGENTGUARD_WEBHOOK_KEK (or AGENTGUARD_WEBHOOK_SECRET_KEY) is required to decrypt stored webhook secrets"
        );
    }
    try {
        return decryptWithKeyBuffer(stored, key, webhookId);
    } catch (primaryErr) {
        const prevKey = resolvePreviousWebhookKek();
        if (prevKey) {
            return decryptWithKeyBuffer(stored, prevKey, webhookId);
        }
        throw primaryErr;
    }
}

/**
 * Re-encrypts a single webhook secret from `oldKekRaw` (if encrypted) to `newKekRaw`, binding AAD to `webhookId` when supplied.
 */
export function rotateWebhookSecret(
    stored: string,
    newKekRaw: string,
    oldKekRaw?: string,
    webhookId?: string
): string {
    if (!newKekRaw || !newKekRaw.trim()) {
        throw new Error("New KEK is required for webhook secret key rotation");
    }
    const newKey = deriveWebhookKek(newKekRaw);
    if (!stored) return stored;

    let plaintext: string;
    if (isEncryptedWebhookSecret(stored)) {
        const oldRaw =
            oldKekRaw?.trim() ||
            process.env.AGENTGUARD_WEBHOOK_PREVIOUS_KEK?.trim() ||
            process.env.AGENTGUARD_WEBHOOK_KEK?.trim() ||
            process.env.AGENTGUARD_WEBHOOK_SECRET_KEY?.trim();
        if (!oldRaw) {
            throw new Error(
                "Previous KEK (oldKekRaw or AGENTGUARD_WEBHOOK_KEK) is required to rotate encrypted webhook secrets"
            );
        }
        plaintext = decryptWithKeyBuffer(stored, deriveWebhookKek(oldRaw), webhookId);
    } else {
        plaintext = stored;
    }
    return encryptWithKeyBuffer(plaintext, newKey, webhookId);
}

interface SqliteStatementLike {
    get: (...params: unknown[]) => unknown;
    all: (...params: unknown[]) => unknown[];
    run: (...params: unknown[]) => unknown;
}

type SqliteDbLike =
    | BetterSqlite3.Database
    | {
          prepare: (sql: string) => SqliteStatementLike;
          transaction?: <T>(fn: () => T) => () => T;
      };

/**
 * Encrypts all plaintext and upgrades legacy `enc:v1:` `webhooks.secret` rows to AAD-bound `enc:v2:` in SQLite inside a transaction.
 */
export function migrateWebhookSecretsSqlite(db: SqliteDbLike): number {
    if (!hasWebhookEncryptionKey()) {
        throw new Error(
            "AGENTGUARD_WEBHOOK_KEK (or AGENTGUARD_WEBHOOK_SECRET_KEY) is required to migrate webhook secrets"
        );
    }
    const tableExists = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'webhooks'")
        .get() as { name: string } | undefined;
    if (!tableExists) return 0;

    const candidateRows = db
        .prepare("SELECT id, secret FROM webhooks WHERE secret NOT LIKE 'enc:v2:%'")
        .all() as Array<{ id: string; secret: string }>;
    if (candidateRows.length === 0) return 0;

    const prepared = candidateRows
        .filter((row) => row.secret && !row.secret.startsWith(ENCRYPTED_PREFIX_V2))
        .map((row) => {
            const plaintext = row.secret.startsWith(ENCRYPTED_PREFIX_V1)
                ? decryptWebhookSecret(row.secret, row.id)
                : row.secret;
            return { id: row.id, nextSecret: encryptWebhookSecret(plaintext, row.id) };
        })
        .filter((row) => row.nextSecret.startsWith(ENCRYPTED_PREFIX_V2));
    if (prepared.length === 0) return 0;

    const updateStmt = db.prepare("UPDATE webhooks SET secret = ? WHERE id = ?");
    const applyUpdates = () => {
        for (const row of prepared) {
            updateStmt.run(row.nextSecret, row.id);
        }
    };
    if (typeof db.transaction === "function") {
        (db as { transaction: (fn: () => void) => () => void }).transaction(applyUpdates)();
    } else {
        applyUpdates();
    }
    return prepared.length;
}

type PgSimpleExecutor = {
    query: (
        text: string,
        values?: unknown[]
    ) => Promise<{ rows: Array<Record<string, unknown>>; rowCount?: number | null }>;
};

type PgSecretExecutor = PgSimpleExecutor & {
    connect?: () => Promise<PgSimpleExecutor & { release: () => void }>;
    runInTransactionDirect?: <T>(fn: (exec: PgSimpleExecutor) => Promise<T>) => Promise<T>;
    runInTransaction?: <T>(fn: (exec: PgSimpleExecutor) => Promise<T>) => Promise<T>;
};

async function runPostgresSecretWork<T>(
    exec: PgSecretExecutor,
    fn: (txExec: PgSimpleExecutor) => Promise<T>
): Promise<T> {
    if (typeof exec.runInTransactionDirect === "function") {
        return exec.runInTransactionDirect(fn);
    }
    if (typeof exec.runInTransaction === "function") {
        return exec.runInTransaction(fn);
    }
    if (typeof exec.connect === "function" && typeof (exec as { release?: unknown }).release !== "function") {
        const client = await exec.connect();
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
    return fn(exec);
}

/**
 * Encrypts all plaintext and upgrades legacy `enc:v1:` `webhooks.secret` rows to AAD-bound `enc:v2:` in PostgreSQL inside a transaction.
 */
export async function migrateWebhookSecretsPostgres(exec: PgSecretExecutor): Promise<number> {
    if (!hasWebhookEncryptionKey()) {
        throw new Error(
            "AGENTGUARD_WEBHOOK_KEK (or AGENTGUARD_WEBHOOK_SECRET_KEY) is required to migrate webhook secrets"
        );
    }
    return runPostgresSecretWork(exec, async (txExec) => {
        const res = await txExec.query("SELECT id, secret FROM webhooks WHERE secret NOT LIKE 'enc:v2:%'");
        const rows = (res.rows || []) as Array<{ id: string; secret: string }>;
        let updated = 0;
        for (const row of rows) {
            if (!row.secret || row.secret.startsWith(ENCRYPTED_PREFIX_V2)) continue;
            const plaintext = row.secret.startsWith(ENCRYPTED_PREFIX_V1)
                ? decryptWebhookSecret(row.secret, row.id)
                : row.secret;
            const encrypted = encryptWebhookSecret(plaintext, row.id);
            if (encrypted !== row.secret) {
                await txExec.query("UPDATE webhooks SET secret = $1 WHERE id = $2", [encrypted, row.id]);
                updated++;
            }
        }
        return updated;
    });
}

/**
 * Atomically rotates all `webhooks.secret` rows in SQLite from `oldKekRaw` to `newKekRaw` (binding AAD to row `id`).
 */
export function rotateWebhookSecretsSqlite(db: SqliteDbLike, newKekRaw: string, oldKekRaw?: string): number {
    if (!newKekRaw || !newKekRaw.trim()) {
        throw new Error("New KEK is required for webhook secret key rotation");
    }
    const tableExists = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'webhooks'")
        .get() as { name: string } | undefined;
    if (!tableExists) return 0;

    const rows = db.prepare("SELECT id, secret FROM webhooks").all() as Array<{ id: string; secret: string }>;
    if (rows.length === 0) return 0;

    const newKey = deriveWebhookKek(newKekRaw);
    const updates: Array<{ id: string; nextSecret: string }> = [];
    for (const r of rows) {
        if (!r.secret) continue;
        if (r.secret.startsWith(ENCRYPTED_PREFIX_V2)) {
            try {
                decryptWithKeyBuffer(r.secret, newKey, r.id);
                continue;
            } catch {
                /* needs rotation from old KEK */
            }
        }
        updates.push({
            id: r.id,
            nextSecret: rotateWebhookSecret(r.secret, newKekRaw, oldKekRaw, r.id),
        });
    }
    if (updates.length === 0) return 0;

    const updStmt = db.prepare("UPDATE webhooks SET secret = ? WHERE id = ?");
    const apply = () => {
        for (const u of updates) {
            updStmt.run(u.nextSecret, u.id);
        }
    };
    if (typeof db.transaction === "function") {
        (db as { transaction: (fn: () => void) => () => void }).transaction(apply)();
    } else {
        apply();
    }
    return updates.length;
}

/**
 * Atomically rotates `webhooks.secret` rows in PostgreSQL from `oldKekRaw` to `newKekRaw`
 * inside a transaction, skipping rows already encrypted with `newKekRaw` (AAD-bound to row `id`).
 */
export async function rotateWebhookSecretsPostgres(
    exec: PgSecretExecutor,
    newKekRaw: string,
    oldKekRaw?: string
): Promise<number> {
    if (!newKekRaw || !newKekRaw.trim()) {
        throw new Error("New KEK is required for webhook secret key rotation");
    }
    const newKey = deriveWebhookKek(newKekRaw);
    return runPostgresSecretWork(exec, async (txExec) => {
        const res = await txExec.query("SELECT id, secret FROM webhooks");
        const rows = (res.rows || []) as Array<{ id: string; secret: string }>;
        if (rows.length === 0) return 0;

        const updates: Array<{ id: string; nextSecret: string }> = [];
        for (const r of rows) {
            if (!r.secret) continue;
            if (r.secret.startsWith(ENCRYPTED_PREFIX_V2)) {
                try {
                    decryptWithKeyBuffer(r.secret, newKey, r.id);
                    continue;
                } catch {
                    /* needs rotation from old KEK */
                }
            }
            updates.push({
                id: r.id,
                nextSecret: rotateWebhookSecret(r.secret, newKekRaw, oldKekRaw, r.id),
            });
        }
        if (updates.length === 0) return 0;

        for (const u of updates) {
            await txExec.query("UPDATE webhooks SET secret = $1 WHERE id = $2", [u.nextSecret, u.id]);
        }
        return updates.length;
    });
}
