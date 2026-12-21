// SPDX-License-Identifier: Apache-2.0
/**
 * AES-256-GCM encryption at rest and plaintext-row migration helpers for webhook secrets.
 */

import crypto from "node:crypto";

const ENCRYPTED_PREFIX = "enc:v1:";

/**
 * Derives a 32-byte AES-256-GCM key from a hex, 32-byte base64, or passphrase string.
 */
function deriveWebhookKek(raw: string): Buffer {
    const trimmed = raw.trim();
    if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
        return Buffer.from(trimmed, "hex");
    }
    try {
        const b64 = Buffer.from(trimmed, "base64");
        if (b64.length === 32 && trimmed.endsWith("=")) {
            return b64;
        }
    } catch {
        /* fall through to SHA-256 derivation */
    }
    return crypto.createHash("sha256").update(trimmed, "utf8").digest();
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

function encryptWithKeyBuffer(plaintext: string, key: Buffer): string {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${ENCRYPTED_PREFIX}${iv.toString("base64url")}:${tag.toString("base64url")}:${ciphertext.toString("base64url")}`;
}

function decryptWithKeyBuffer(stored: string, key: Buffer): string {
    const rest = stored.slice(ENCRYPTED_PREFIX.length);
    const parts = rest.split(":");
    if (parts.length !== 3) {
        throw new Error("Malformed encrypted webhook secret format");
    }
    const [ivB64, tagB64, ctB64] = parts;
    const iv = Buffer.from(ivB64, "base64url");
    const tag = Buffer.from(tagB64, "base64url");
    const ct = Buffer.from(ctB64, "base64url");
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
}

export function hasWebhookEncryptionKey(): boolean {
    return resolveWebhookKek() !== null;
}

export function isEncryptedWebhookSecret(value: string): boolean {
    return value.startsWith(ENCRYPTED_PREFIX);
}

/**
 * Encrypts a webhook secret using AES-256-GCM (`enc:v1:<iv>:<authTag>:<ciphertext>`).
 * Fails closed in production if no key env var is configured; passes through in non-production without a key.
 */
export function encryptWebhookSecret(plaintext: string): string {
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
    return encryptWithKeyBuffer(plaintext, key);
}

/**
 * Decrypts an `enc:v1:...` webhook secret (checking `AGENTGUARD_WEBHOOK_PREVIOUS_KEK` during rolling rotation),
 * or returns legacy plaintext secrets unchanged. Fails closed if no KEK is configured or decryption fails.
 */
export function decryptWebhookSecret(stored: string): string {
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
        return decryptWithKeyBuffer(stored, key);
    } catch (primaryErr) {
        const prevKey = resolvePreviousWebhookKek();
        if (prevKey) {
            return decryptWithKeyBuffer(stored, prevKey);
        }
        throw primaryErr;
    }
}

/**
 * Re-encrypts a single webhook secret from `oldKekRaw` (if encrypted) to `newKekRaw`.
 */
export function rotateWebhookSecret(stored: string, newKekRaw: string, oldKekRaw?: string): string {
    if (!newKekRaw || !newKekRaw.trim()) {
        throw new Error("New KEK is required for webhook secret key rotation");
    }
    const newKey = deriveWebhookKek(newKekRaw);
    if (!stored) return stored;

    let plaintext: string;
    if (isEncryptedWebhookSecret(stored)) {
        const oldRaw = oldKekRaw?.trim() || process.env.AGENTGUARD_WEBHOOK_PREVIOUS_KEK?.trim() || process.env.AGENTGUARD_WEBHOOK_KEK?.trim() || process.env.AGENTGUARD_WEBHOOK_SECRET_KEY?.trim();
        if (!oldRaw) {
            throw new Error("Previous KEK (oldKekRaw or AGENTGUARD_WEBHOOK_KEK) is required to rotate encrypted webhook secrets");
        }
        plaintext = decryptWithKeyBuffer(stored, deriveWebhookKek(oldRaw));
    } else {
        plaintext = stored;
    }
    return encryptWithKeyBuffer(plaintext, newKey);
}

/**
 * Encrypts all unencrypted `webhooks.secret` rows in SQLite inside a transaction.
 * Fails closed if no KEK env var is configured.
 */
export function migrateWebhookSecretsSqlite(db: {
    prepare: (sql: string) => any;
    transaction?: <T>(fn: () => T) => () => T;
}): number {
    if (!hasWebhookEncryptionKey()) {
        throw new Error(
            "AGENTGUARD_WEBHOOK_KEK (or AGENTGUARD_WEBHOOK_SECRET_KEY) is required to migrate webhook secrets"
        );
    }
    const tableExists = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'webhooks'")
        .get() as { name: string } | undefined;
    if (!tableExists) return 0;

    const plaintextRows = db
        .prepare("SELECT id, secret FROM webhooks WHERE secret NOT LIKE 'enc:v1:%'")
        .all() as Array<{ id: string; secret: string }>;
    if (plaintextRows.length === 0) return 0;

    const updateStmt = db.prepare("UPDATE webhooks SET secret = ? WHERE id = ?");
    const applyUpdates = () => {
        for (const row of plaintextRows) {
            updateStmt.run(encryptWebhookSecret(row.secret), row.id);
        }
    };
    if (typeof db.transaction === "function") {
        db.transaction(applyUpdates)();
    } else {
        applyUpdates();
    }
    return plaintextRows.length;
}

type PgSimpleExecutor = {
    query: (text: string, values?: unknown[]) => Promise<{ rows: any[]; rowCount?: number | null }>;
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
    if (typeof exec.connect === "function") {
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
 * Encrypts all unencrypted `webhooks.secret` rows in PostgreSQL inside a transaction.
 * Fails closed if no KEK env var is configured. Idempotent on already-encrypted rows.
 */
export async function migrateWebhookSecretsPostgres(exec: PgSecretExecutor): Promise<number> {
    if (!hasWebhookEncryptionKey()) {
        throw new Error(
            "AGENTGUARD_WEBHOOK_KEK (or AGENTGUARD_WEBHOOK_SECRET_KEY) is required to migrate webhook secrets"
        );
    }
    return runPostgresSecretWork(exec, async (txExec) => {
        const res = await txExec.query(
            "SELECT id, secret FROM webhooks WHERE secret NOT LIKE 'enc:v1:%'"
        );
        const rows = (res.rows || []) as Array<{ id: string; secret: string }>;
        let updated = 0;
        for (const row of rows) {
            if (!row.secret || isEncryptedWebhookSecret(row.secret)) continue;
            const encrypted = encryptWebhookSecret(row.secret);
            if (encrypted !== row.secret) {
                await txExec.query("UPDATE webhooks SET secret = $1 WHERE id = $2", [encrypted, row.id]);
                updated++;
            }
        }
        return updated;
    });
}

/**
 * Atomically rotates all `webhooks.secret` rows in SQLite from `oldKekRaw` to `newKekRaw`.
 */
export function rotateWebhookSecretsSqlite(
    db: { prepare: (sql: string) => any; transaction?: <T>(fn: () => T) => () => T },
    newKekRaw: string,
    oldKekRaw?: string
): number {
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
        if (isEncryptedWebhookSecret(r.secret)) {
            try {
                decryptWithKeyBuffer(r.secret, newKey);
                continue;
            } catch {
                /* needs rotation from old KEK */
            }
        }
        updates.push({
            id: r.id,
            nextSecret: rotateWebhookSecret(r.secret, newKekRaw, oldKekRaw),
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
        db.transaction(apply)();
    } else {
        apply();
    }
    return updates.length;
}

/**
 * Atomically rotates `webhooks.secret` rows in PostgreSQL from `oldKekRaw` to `newKekRaw`
 * inside a transaction, skipping rows already encrypted with `newKekRaw` (idempotent).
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
            if (isEncryptedWebhookSecret(r.secret)) {
                try {
                    decryptWithKeyBuffer(r.secret, newKey);
                    continue;
                } catch {
                    /* needs rotation from old KEK */
                }
            }
            updates.push({
                id: r.id,
                nextSecret: rotateWebhookSecret(r.secret, newKekRaw, oldKekRaw),
            });
        }
        if (updates.length === 0) return 0;

        for (const u of updates) {
            await txExec.query("UPDATE webhooks SET secret = $1 WHERE id = $2", [u.nextSecret, u.id]);
        }
        return updates.length;
    });
}
