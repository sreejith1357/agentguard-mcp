// SPDX-License-Identifier: Apache-2.0
/**
 * Cryptographic SHA-256 hash chaining and verification for tamper-evident admin audit logs.
 */

import crypto from "node:crypto";
import type { ControlPlaneAuditLog } from "../repositories/interfaces.js";

export const AUDIT_CHAIN_GENESIS = "GENESIS";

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
 * Supports TTL-pruned tails where the first retained entry's `prev_hash` links to `"GENESIS"` or a pruned predecessor.
 */
export function verifyAuditLogChain(
    entriesAscending: ControlPlaneAuditLog[],
    options: { requireGenesis?: boolean } = {}
): {
    valid: boolean;
    checked: number;
    brokenAtId?: string;
} {
    const requireGenesis = options.requireGenesis === true;
    for (let i = 0; i < entriesAscending.length; i++) {
        const entry = entriesAscending[i];
        if (!entry.prev_hash || !entry.entry_hash) {
            return { valid: false, checked: i + 1, brokenAtId: entry.id };
        }
        if (i === 0 && requireGenesis && entry.prev_hash !== AUDIT_CHAIN_GENESIS) {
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
