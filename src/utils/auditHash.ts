// SPDX-License-Identifier: Apache-2.0
/**
 * Cryptographic SHA-256 hash chaining and verification for tamper-evident admin audit logs.
 */

import crypto from "node:crypto";
import type { ControlPlaneAuditLog } from "../repositories/interfaces.js";

export const AUDIT_CHAIN_GENESIS = "GENESIS";

export interface AuditChainCheckpoint {
    id: string;
    last_pruned_id: string;
    last_pruned_created_at: string;
    last_pruned_entry_hash: string;
    pruned_count: number;
    prev_checkpoint_hash: string;
    checkpoint_hash: string;
    hmac_signature: string;
    updated_at: string;
}

export function resolveAuditCheckpointKey(options: { requiredInProduction?: boolean } = {}): string {
    const auditKey = (process.env.AGENTGUARD_AUDIT_KEY || "").trim();
    if (process.env.NODE_ENV === "production") {
        if (!auditKey && options.requiredInProduction && process.env.AGENTGUARD_ALLOW_INSECURE !== "true") {
            throw new Error(
                "AGENTGUARD_AUDIT_KEY must be configured in production to sign or verify audit checkpoints"
            );
        }
        return auditKey;
    }
    return (
        auditKey ||
        process.env.AGENTGUARD_AUDIT_CHECKPOINT_KEY ||
        process.env.AGENTGUARD_ADMIN_KEY ||
        ""
    ).trim();
}

/**
 * Returns candidate audit verification keys `[primary, previous]` without duplicates.
 * Always validates against the active `AGENTGUARD_AUDIT_KEY` first, then `AGENTGUARD_AUDIT_PREVIOUS_KEY`.
 */
export function resolveAuditCheckpointKeys(): string[] {
    const primary = resolveAuditCheckpointKey();
    const previous = (process.env.AGENTGUARD_AUDIT_PREVIOUS_KEY || "").trim();
    const out: string[] = [];
    if (primary) out.push(primary);
    if (previous && !out.includes(previous)) out.push(previous);
    return out;
}

export function computeAuditCheckpointHash(record: {
    prev_checkpoint_hash: string;
    last_pruned_id: string;
    last_pruned_created_at: string;
    last_pruned_entry_hash: string;
    pruned_count: number;
    updated_at: string;
}): string {
    const canonical = JSON.stringify([
        record.prev_checkpoint_hash,
        record.last_pruned_id,
        record.last_pruned_created_at,
        record.last_pruned_entry_hash,
        record.pruned_count,
        record.updated_at,
    ]);
    return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

export function computeAuditCheckpointHmac(checkpointHash: string, signingKey: string): string {
    if (!signingKey) return "";
    return crypto.createHmac("sha256", signingKey).update(checkpointHash, "utf8").digest("hex");
}

export function buildAuditChainCheckpoint(params: {
    prev_checkpoint_hash: string;
    last_pruned_id: string;
    last_pruned_created_at: string;
    last_pruned_entry_hash: string;
    pruned_count: number;
    updated_at?: string;
    signingKey?: string;
}): AuditChainCheckpoint {
    const updated_at = params.updated_at || new Date().toISOString();
    const checkpoint_hash = computeAuditCheckpointHash({
        prev_checkpoint_hash: params.prev_checkpoint_hash,
        last_pruned_id: params.last_pruned_id,
        last_pruned_created_at: params.last_pruned_created_at,
        last_pruned_entry_hash: params.last_pruned_entry_hash,
        pruned_count: params.pruned_count,
        updated_at,
    });
    const key =
        params.signingKey !== undefined
            ? params.signingKey.trim()
            : resolveAuditCheckpointKey({ requiredInProduction: true });
    if (process.env.NODE_ENV === "production" && !key) {
        throw new Error(
            "AGENTGUARD_AUDIT_KEY must be configured in production to sign audit checkpoints"
        );
    }
    const hmac_signature = computeAuditCheckpointHmac(checkpoint_hash, key);
    return {
        id: "latest",
        last_pruned_id: params.last_pruned_id,
        last_pruned_created_at: params.last_pruned_created_at,
        last_pruned_entry_hash: params.last_pruned_entry_hash,
        pruned_count: params.pruned_count,
        prev_checkpoint_hash: params.prev_checkpoint_hash,
        checkpoint_hash,
        hmac_signature,
        updated_at,
    };
}

export function verifyAuditChainCheckpoint(
    checkpoint: AuditChainCheckpoint,
    signingKey?: string
): { valid: boolean; reason?: string } {
    if (!checkpoint.last_pruned_entry_hash || !checkpoint.checkpoint_hash) {
        return { valid: false, reason: "Missing checkpoint hash fields" };
    }
    const candidateKeys =
        signingKey !== undefined
            ? (signingKey.trim() ? [signingKey.trim()] : [])
            : resolveAuditCheckpointKeys();
    const primaryKey = signingKey !== undefined ? signingKey.trim() : resolveAuditCheckpointKey();
    if (process.env.NODE_ENV === "production" && !primaryKey) {
        return {
            valid: false,
            reason: "AGENTGUARD_AUDIT_KEY must be configured in production to verify audit checkpoints",
        };
    }
    const expectedHash = computeAuditCheckpointHash({
        prev_checkpoint_hash: checkpoint.prev_checkpoint_hash,
        last_pruned_id: checkpoint.last_pruned_id,
        last_pruned_created_at: checkpoint.last_pruned_created_at,
        last_pruned_entry_hash: checkpoint.last_pruned_entry_hash,
        pruned_count: Number(checkpoint.pruned_count),
        updated_at: checkpoint.updated_at,
    });
    if (checkpoint.checkpoint_hash !== expectedHash) {
        return { valid: false, reason: "Checkpoint hash mismatch" };
    }
    if (candidateKeys.length > 0 || process.env.NODE_ENV === "production") {
        if (!checkpoint.hmac_signature) {
            return { valid: false, reason: "Missing required checkpoint HMAC signature" };
        }
        if (!/^[0-9a-f]{64}$/i.test(checkpoint.hmac_signature)) {
            return { valid: false, reason: "Malformed checkpoint HMAC signature" };
        }
        const a = Buffer.from(checkpoint.hmac_signature.toLowerCase(), "hex");
        const matched = candidateKeys.some((key) => {
            const expectedHmac = computeAuditCheckpointHmac(checkpoint.checkpoint_hash, key);
            const b = Buffer.from(expectedHmac, "hex");
            return a.length === b.length && crypto.timingSafeEqual(a, b);
        });
        if (!matched) {
            return { valid: false, reason: "Checkpoint HMAC signature mismatch" };
        }
    } else if (checkpoint.hmac_signature) {
        return { valid: false, reason: "Checkpoint HMAC signature present but signing key is unset" };
    }
    return { valid: true };
}

export function computeAuditEntryHash(
    prevHash: string,
    record: {
        id: string;
        action: string;
        tenant_id: string | null;
        details: string | null;
        ip_address: string | null;
        created_at: string;
    }
): string {
    const canonical = JSON.stringify([
        prevHash,
        record.id,
        record.action,
        record.tenant_id ?? "",
        record.details ?? "",
        record.ip_address ?? "",
        record.created_at,
    ]);
    return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

/**
 * Verifies a chronological (ascending) slice of audit log entries for hash-chain integrity.
 * Anchors index 0 to `expectedAnchorHash` (defaults to `GENESIS` or latest signed pruning checkpoint).
 */
export function verifyAuditLogChain(
    entriesAscending: ControlPlaneAuditLog[],
    options: { requireGenesis?: boolean; expectedAnchorHash?: string } = {}
): {
    valid: boolean;
    checked: number;
    brokenAtId?: string;
} {
    const requireGenesis = options.requireGenesis === true;
    const expectedAnchor = options.expectedAnchorHash || AUDIT_CHAIN_GENESIS;
    for (let i = 0; i < entriesAscending.length; i++) {
        const entry = entriesAscending[i];
        if (!entry.prev_hash || !entry.entry_hash) {
            return { valid: false, checked: i + 1, brokenAtId: entry.id };
        }
        if (i === 0 && requireGenesis && entry.prev_hash !== expectedAnchor) {
            return { valid: false, checked: 1, brokenAtId: entry.id };
        }
        if (i > 0 && entry.prev_hash !== entriesAscending[i - 1].entry_hash) {
            return { valid: false, checked: i + 1, brokenAtId: entry.id };
        }
        const expected = computeAuditEntryHash(entry.prev_hash, entry);
        if (entry.entry_hash !== expected) {
            return { valid: false, checked: i + 1, brokenAtId: entry.id };
        }
    }
    return { valid: true, checked: entriesAscending.length };
}
