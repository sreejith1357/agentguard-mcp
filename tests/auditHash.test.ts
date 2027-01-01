// SPDX-License-Identifier: Apache-2.0
import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import {
    AUDIT_CHAIN_GENESIS,
    buildAuditChainCheckpoint,
    computeAuditCheckpointHash,
    computeAuditCheckpointHmac,
    resolveAuditCheckpointKey,
    resolveAuditCheckpointKeys,
    verifyAuditChainCheckpoint,
} from "../src/utils/auditHash.js";

const ENV_KEYS = [
    "NODE_ENV",
    "AGENTGUARD_AUDIT_KEY",
    "AGENTGUARD_AUDIT_CHECKPOINT_KEY",
    "AGENTGUARD_AUDIT_PREVIOUS_KEY",
    "AGENTGUARD_ALLOW_INSECURE",
] as const;

const savedEnv = new Map<string, string | undefined>();
for (const key of ENV_KEYS) {
    savedEnv.set(key, process.env[key]);
}

function restoreEnv(): void {
    for (const [key, value] of savedEnv.entries()) {
        if (value === undefined) {
            delete process.env[key];
        } else {
            process.env[key] = value;
        }
    }
}

describe("auditHash checkpoint HMAC and tamper detection", () => {
    afterEach(() => {
        restoreEnv();
    });

    it("deduplicates identical primary and previous keys and prioritizes primary first", () => {
        process.env.NODE_ENV = "test";
        process.env.AGENTGUARD_AUDIT_KEY = "  primary-key-value  ";
        process.env.AGENTGUARD_AUDIT_PREVIOUS_KEY = "primary-key-value";
        assert.deepEqual(resolveAuditCheckpointKeys(), ["primary-key-value"]);

        process.env.AGENTGUARD_AUDIT_PREVIOUS_KEY = "previous-key-value";
        assert.deepEqual(resolveAuditCheckpointKeys(), ["primary-key-value", "previous-key-value"]);

        delete process.env.AGENTGUARD_AUDIT_KEY;
        delete process.env.AGENTGUARD_AUDIT_CHECKPOINT_KEY;
        assert.deepEqual(resolveAuditCheckpointKeys(), ["previous-key-value"]);
    });

    it("signs checkpoints deterministically and rejects mutated fields", () => {
        process.env.NODE_ENV = "test";
        process.env.AGENTGUARD_AUDIT_KEY = "deterministic-signing-key";
        delete process.env.AGENTGUARD_AUDIT_PREVIOUS_KEY;

        const params = {
            prev_checkpoint_hash: AUDIT_CHAIN_GENESIS,
            last_pruned_id: "audit-10",
            last_pruned_created_at: "2026-12-01T00:00:00.000Z",
            last_pruned_entry_hash: "a".repeat(64),
            pruned_count: 10,
            updated_at: "2026-12-02T00:00:00.000Z",
        };

        const cp1 = buildAuditChainCheckpoint(params);
        const cp2 = buildAuditChainCheckpoint(params);
        assert.deepEqual(cp1, cp2);

        const expectedHash = computeAuditCheckpointHash({
            prev_checkpoint_hash: params.prev_checkpoint_hash,
            last_pruned_id: params.last_pruned_id,
            last_pruned_created_at: params.last_pruned_created_at,
            last_pruned_entry_hash: params.last_pruned_entry_hash,
            pruned_count: params.pruned_count,
            updated_at: params.updated_at,
        });
        assert.equal(cp1.checkpoint_hash, expectedHash);
        assert.equal(
            cp1.hmac_signature,
            computeAuditCheckpointHmac(expectedHash, "deterministic-signing-key")
        );
        assert.deepEqual(verifyAuditChainCheckpoint(cp1), { valid: true });

        // Mutating pruned_count invalidates hash verification.
        assert.equal(verifyAuditChainCheckpoint({ ...cp1, pruned_count: 11 }).valid, false);
        // Mutating last_pruned_entry_hash invalidates hash verification.
        assert.equal(
            verifyAuditChainCheckpoint({ ...cp1, last_pruned_entry_hash: "b".repeat(64) }).valid,
            false
        );
        // Mutating hmac_signature invalidates HMAC verification.
        const flippedHmac = (cp1.hmac_signature[0] === "0" ? "1" : "0") + cp1.hmac_signature.slice(1);
        assert.equal(verifyAuditChainCheckpoint({ ...cp1, hmac_signature: flippedHmac }).valid, false);
        // Missing or malformed HMAC signature fails when a key is active.
        assert.equal(verifyAuditChainCheckpoint({ ...cp1, hmac_signature: "" }).valid, false);
        assert.equal(verifyAuditChainCheckpoint({ ...cp1, hmac_signature: "not-hex" }).valid, false);
    });

    it("fails closed in production when AGENTGUARD_AUDIT_KEY is unset and insecure mode is off", () => {
        process.env.NODE_ENV = "production";
        delete process.env.AGENTGUARD_AUDIT_KEY;
        delete process.env.AGENTGUARD_AUDIT_CHECKPOINT_KEY;
        delete process.env.AGENTGUARD_ALLOW_INSECURE;

        assert.throws(
            () => resolveAuditCheckpointKey({ requiredInProduction: true }),
            /AGENTGUARD_AUDIT_KEY/
        );
        assert.throws(
            () =>
                buildAuditChainCheckpoint({
                    prev_checkpoint_hash: AUDIT_CHAIN_GENESIS,
                    last_pruned_id: "audit-1",
                    last_pruned_created_at: "2026-12-01T00:00:00.000Z",
                    last_pruned_entry_hash: "c".repeat(64),
                    pruned_count: 1,
                    updated_at: "2026-12-02T00:00:00.000Z",
                }),
            /AGENTGUARD_AUDIT_KEY/
        );
    });
});
