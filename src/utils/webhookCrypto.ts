// SPDX-License-Identifier: Apache-2.0
/**
 * AES-256-GCM encryption at rest and plaintext-row migration helpers for webhook secrets.
 */

import crypto from "node:crypto";

const ENCRYPTED_PREFIX = "enc:v1:";

/**
 * Resolves the 32-byte encryption key from `AGENTGUARD_WEBHOOK_KEK` or `AGENTGUARD_WEBHOOK_SECRET_KEY`.
 */
function resolveWebhookKek(): Buffer | null {
    const raw = process.env.AGENTGUARD_WEBHOOK_KEK || process.env.AGENTGUARD_WEBHOOK_SECRET_KEY;
    if (!raw || !raw.trim()) return null;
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
        if (process.env.NODE_ENV === "production") {
            throw new Error(
                "AGENTGUARD_WEBHOOK_KEK (or AGENTGUARD_WEBHOOK_SECRET_KEY) must be configured in production to encrypt webhook secrets at rest"
            );
        }
        return plaintext;
    }
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${ENCRYPTED_PREFIX}${iv.toString("base64url")}:${tag.toString("base64url")}:${ciphertext.toString("base64url")}`;
}

/**
 * Decrypts an `enc:v1:...` webhook secret, or returns legacy plaintext secrets unchanged.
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

/**
 * Encrypts all unencrypted `webhooks.secret` rows in SQLite inside a transaction.
 */
export function migrateWebhookSecretsSqlite(db: {
    prepare: (sql: string) => any;
    transaction?: <T>(fn: () => T) => () => T;
}): number {
    if (!hasWebhookEncryptionKey()) return 0;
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

/**
 * Encrypts all unencrypted `webhooks.secret` rows in PostgreSQL.
 */
export async function migrateWebhookSecretsPostgres(exec: {
    query: (text: string, values?: unknown[]) => Promise<{ rows: any[]; rowCount?: number | null }>;
}): Promise<number> {
    if (!hasWebhookEncryptionKey()) return 0;
    const res = await exec.query(
        "SELECT id, secret FROM webhooks WHERE secret NOT LIKE 'enc:v1:%'"
    );
    const rows = (res.rows || []) as Array<{ id: string; secret: string }>;
    let updated = 0;
    for (const row of rows) {
        if (!row.secret || isEncryptedWebhookSecret(row.secret)) continue;
        const encrypted = encryptWebhookSecret(row.secret);
        if (encrypted !== row.secret) {
            await exec.query("UPDATE webhooks SET secret = $1 WHERE id = $2", [encrypted, row.id]);
            updated++;
        }
    }
    return updated;
}
