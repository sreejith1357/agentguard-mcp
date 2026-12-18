# AgentGuard MCP v4.0.0 — Security & Hardening Review Pack (Part 4/4)

### src/utils/rateLimiter.ts

```ts
// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP — Rate Limiting & Monthly Plan Quota Middleware
 *
 * Enforces per-minute rate limits (configurable via TENANT_RPM_LIMIT, default 600 RPM)
 * backed by SQLite `rate_limit_buckets` for restart persistence, plus cached monthly call quotas.
 * Supports multi-call charges (`callCount`) for JSON-RPC batch requests.
 */

import { getControlPlaneRepository } from "../repositories/factory.js";
import { getTenantAsync, getTenantQuotaCacheEpoch } from "./apiKeyStore.js";
import { parseEnvInt } from "./validation.js";

const WINDOW_DURATION_MS = 60 * 1000; // 1 minute window
const DEFAULT_UNKNOWN_TENANT_QUOTA = 1000; // Fail-safe free-tier quota if tenant record is absent

function getPerMinuteLimit(): number {
    return parseEnvInt("TENANT_RPM_LIMIT", parseEnvInt("RATE_LIMIT_RPM", 600, 1), 1);
}

const monthlyCountCache = new Map<string, { count: number; expiresAt: number }>();
const MONTHLY_CACHE_TTL_MS = 5000;

const tenantQuotaCache = new Map<string, { quota: number; expiresAt: number; epoch: number }>();
const TENANT_QUOTA_CACHE_TTL_MS = 5000;

const MAX_FALLBACK_ENTRIES = 10_000;
const fallbackRpmBuckets = new Map<string, { windowStart: number; count: number }>();
const fallbackMonthlyBuckets = new Map<string, { monthKey: string; count: number }>();

function setBounded<V>(map: Map<string, V>, key: string, value: V): void {
    if (!map.has(key) && map.size >= MAX_FALLBACK_ENTRIES) {
        const oldest = map.keys().next().value;
        if (oldest !== undefined) map.delete(oldest);
    }
    map.set(key, value);
}

function consumeFallbackLimit(params: {
    tenant_id: string;
    monthKey: string;
    windowStart: number;
    resetAtMs: number;
    units: number;
    perMinuteLimit: number;
    monthlyQuota: number;
}): RateLimitCheckResult {
    const failMode = (process.env.RATE_LIMIT_FAIL_MODE || "closed").trim().toLowerCase();
    if (failMode !== "fallback") {
        return formatRateLimitResult({
            allowed: false,
            reason: "per_minute_rate_exceeded",
            limit: params.perMinuteLimit,
            remaining: 0,
            resetAt: Math.floor(params.resetAtMs / 1000),
            monthlyUsed: 0,
            monthlyQuota: params.monthlyQuota,
        });
    }

    const existingRpm = fallbackRpmBuckets.get(params.tenant_id);
    const baseRpm = existingRpm && existingRpm.windowStart === params.windowStart ? existingRpm.count : 0;
    const projectedRpm = baseRpm + params.units;
    const mKey = `${params.tenant_id}:${params.monthKey}`;
    const existingM = fallbackMonthlyBuckets.get(mKey);
    const cachedM = monthlyCountCache.get(mKey)?.count ?? 0;
    const baseMonthly = existingM && existingM.monthKey === params.monthKey ? Math.max(existingM.count, cachedM) : cachedM;

    if (projectedRpm > params.perMinuteLimit) {
        return formatRateLimitResult({
            allowed: false,
            reason: "per_minute_rate_exceeded",
            limit: params.perMinuteLimit,
            remaining: Math.max(0, params.perMinuteLimit - baseRpm),
            resetAt: Math.floor(params.resetAtMs / 1000),
            monthlyUsed: baseMonthly,
            monthlyQuota: params.monthlyQuota,
        });
    }

    if (baseMonthly + params.units > params.monthlyQuota) {
        const d = new Date(params.windowStart);
        return formatRateLimitResult({
            allowed: false,
            reason: "monthly_quota_exceeded",
            limit: params.monthlyQuota,
            remaining: 0,
            resetAt: Math.floor(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1) / 1000),
            monthlyUsed: baseMonthly,
            monthlyQuota: params.monthlyQuota,
        });
    }
    const nextMonthly = baseMonthly + params.units;
    setBounded(fallbackMonthlyBuckets, mKey, { monthKey: params.monthKey, count: nextMonthly });
    setBounded(fallbackRpmBuckets, params.tenant_id, { windowStart: params.windowStart, count: projectedRpm });
    return formatRateLimitResult({
        allowed: true,
        limit: params.perMinuteLimit,
        remaining: Math.max(0, params.perMinuteLimit - projectedRpm),
        resetAt: Math.floor(params.resetAtMs / 1000),
        monthlyUsed: nextMonthly,
        monthlyQuota: params.monthlyQuota,
    });
}

async function resolveTenantQuotaAsync(tenant_id: string): Promise<number> {
    const now = Date.now();
    const epoch = getTenantQuotaCacheEpoch();
    const cached = tenantQuotaCache.get(tenant_id);
    if (cached && cached.expiresAt > now && cached.epoch === epoch) {
        return cached.quota;
    }
    const tenant = await getTenantAsync(tenant_id);
    const quota = tenant ? tenant.monthly_quota : DEFAULT_UNKNOWN_TENANT_QUOTA;
    if (tenant) {
        tenantQuotaCache.set(tenant_id, { quota, expiresAt: now + TENANT_QUOTA_CACHE_TTL_MS, epoch });
    }
    return quota;
}

export function incrementMonthlyCountCache(tenant_id: string, monthKey?: string): void {
    const month = monthKey || new Date().toISOString().slice(0, 7);
    const key = `${tenant_id}:${month}`;
    const entry = monthlyCountCache.get(key);
    if (entry && entry.expiresAt > Date.now()) {
        entry.count += 1;
    }
}

export function clearRateLimitState(): void {
    monthlyCountCache.clear();
    tenantQuotaCache.clear();
    fallbackRpmBuckets.clear();
    fallbackMonthlyBuckets.clear();
    try {
        const res = getControlPlaneRepository().clearRateLimitBuckets();
        if (res instanceof Promise) res.catch(() => {});
    } catch { /* ignore */ }
}

async function getMonthlyCallCountAsync(tenant_id: string, monthKey?: string): Promise<number> {
    const month = monthKey || new Date().toISOString().slice(0, 7);
    const key = `${tenant_id}:${month}`;
    const now = Date.now();
    const cached = monthlyCountCache.get(key);
    if (cached && cached.expiresAt > now) {
        return cached.count;
    }

    try {
        const count = await getControlPlaneRepository().getMonthlyCallCount(tenant_id, month);
        monthlyCountCache.set(key, { count, expiresAt: now + MONTHLY_CACHE_TTL_MS });
        return count;
    } catch {
        return 0;
    }
}

export interface RateLimitCheckResult {
    allowed: boolean;
    reason?: "monthly_quota_exceeded" | "per_minute_rate_exceeded";
    limit: number;
    remaining: number;
    resetAt: number;
    monthlyUsed?: number;
    monthlyQuota?: number;
}

function formatRateLimitResult(params: {
    allowed: boolean;
    reason?: "monthly_quota_exceeded" | "per_minute_rate_exceeded";
    limit: number;
    remaining: number;
    resetAt: number;
    monthlyUsed: number;
    monthlyQuota: number;
}): RateLimitCheckResult {
    return params;
}

/**
 * Async-safe rate limit & monthly quota check supporting both SQLite and PostgreSQL.
 */
export async function checkTenantRateLimitAsync(tenant_id: string, callCount: number = 1): Promise<RateLimitCheckResult> {
    const units = Math.max(1, Math.floor(callCount));
    const now = Date.now();
    const d = new Date(now);
    const monthKey = d.toISOString().slice(0, 7);
    const nextMonthResetSec = Math.floor(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1) / 1000);
    const perMinuteLimit = getPerMinuteLimit();
    const windowStart = Math.floor(now / WINDOW_DURATION_MS) * WINDOW_DURATION_MS;
    const resetAtMs = windowStart + WINDOW_DURATION_MS;
    const repo = getControlPlaneRepository();

    let monthlyQuota = DEFAULT_UNKNOWN_TENANT_QUOTA;
    try {
        monthlyQuota = await resolveTenantQuotaAsync(tenant_id);

        const { allowed, countAfter } = await repo.consumeRateLimitUnit(
            tenant_id,
            windowStart,
            units,
            perMinuteLimit
        );
        const remaining = Math.max(0, perMinuteLimit - countAfter);

        if (!allowed) {
            const monthlyUsed = monthlyCountCache.get(`${tenant_id}:${monthKey}`)?.count ?? 0;
            return formatRateLimitResult({
                allowed: false,
                reason: "per_minute_rate_exceeded",
                limit: perMinuteLimit,
                remaining,
                resetAt: Math.floor(resetAtMs / 1000),
                monthlyUsed,
                monthlyQuota,
            });
        }

        let monthlyUsed: number;
        if (repo.consumeMonthlyQuotaUnit) {
            const quotaCheck = await repo.consumeMonthlyQuotaUnit(tenant_id, monthKey, units, monthlyQuota);
            monthlyUsed = quotaCheck.countAfter;
            monthlyCountCache.set(`${tenant_id}:${monthKey}`, { count: monthlyUsed, expiresAt: now + MONTHLY_CACHE_TTL_MS });
            if (!quotaCheck.allowed) {
                return formatRateLimitResult({
                    allowed: false,
                    reason: "monthly_quota_exceeded",
                    limit: monthlyQuota,
                    remaining: 0,
                    resetAt: nextMonthResetSec,
                    monthlyUsed,
                    monthlyQuota,
                });
            }
        } else {
            monthlyUsed = await getMonthlyCallCountAsync(tenant_id, monthKey);
            if (monthlyUsed + units > monthlyQuota) {
                return formatRateLimitResult({
                    allowed: false,
                    reason: "monthly_quota_exceeded",
                    limit: monthlyQuota,
                    remaining: 0,
                    resetAt: nextMonthResetSec,
                    monthlyUsed,
                    monthlyQuota,
                });
            }
        }

        return formatRateLimitResult({
            allowed: true,
            limit: perMinuteLimit,
            remaining,
            resetAt: Math.floor(resetAtMs / 1000),
            monthlyUsed,
            monthlyQuota,
        });
    } catch {
        return consumeFallbackLimit({ tenant_id, monthKey, windowStart, resetAtMs, units, perMinuteLimit, monthlyQuota });
    }
}
```

### src/repositories/sqliteRepository.ts (quota counter + retention)

```ts
// Lines 851-863 (prepared statements)
    private stmtReserveMonthlyQuota = db.prepare<[string, string, number, number], { count: number }>(`
        INSERT INTO tenant_monthly_quotas (tenant_id, month_key, count)
        VALUES (?, ?, ?)
        ON CONFLICT(tenant_id, month_key) DO UPDATE SET
            count = tenant_monthly_quotas.count + excluded.count
        WHERE tenant_monthly_quotas.count + excluded.count <= ?
        RETURNING count
    `);

    private stmtGetMonthlyQuotaCount = db.prepare<[string, string], { count: number }>(
        "SELECT count FROM tenant_monthly_quotas WHERE tenant_id = ? AND month_key = ?"
    );


// Lines 1061-1077 (consumeMonthlyQuotaUnit)
    consumeMonthlyQuotaUnit(
        tenant_id: string,
        monthKey: string,
        units: number,
        monthlyQuota: number
    ): { allowed: boolean; countAfter: number } {
        if (units > monthlyQuota || monthlyQuota <= 0) {
            const current = this.stmtGetMonthlyQuotaCount.get(tenant_id, monthKey);
            return { allowed: false, countAfter: current?.count ?? 0 };
        }
        const reserved = this.stmtReserveMonthlyQuota.get(tenant_id, monthKey, units, monthlyQuota);
        if (reserved) {
            return { allowed: true, countAfter: reserved.count };
        }
        const current = this.stmtGetMonthlyQuotaCount.get(tenant_id, monthKey);
        return { allowed: false, countAfter: current?.count ?? 0 };
    }

// Lines 1440-1471 (runMaintenance quota retention)
    runMaintenance(cutoffs: {
        sessionCutoff: string;
        callLogCutoff: string;
        auditCutoff: string;
        rateBucketCutoffMs: number;
        rollupCutoffHour?: string;
        quotaCutoffMonth?: string;
    }): ControlPlaneMaintenanceResult {
        const rollupCutoff =
            cutoffs.rollupCutoffHour ||
            new Date(Date.now() - 400 * 24 * 60 * 60 * 1000).toISOString().slice(0, 13);
        const quotaCutoff = cutoffs.quotaCutoffMonth || computeQuotaCutoffMonth();
        const lastPrunedAudit = db
            .prepare(
                "SELECT id, created_at, entry_hash FROM admin_audit_logs WHERE created_at < ? AND entry_hash != '' ORDER BY rowid DESC LIMIT 1"
            )
            .get(cutoffs.auditCutoff) as { id: string; created_at: string; entry_hash: string } | undefined;

        if (lastPrunedAudit) {
            resolveAuditCheckpointKey({ requiredInProduction: true });
        }

        const deleted = {
            checkpoints: deleteInBatches("session_checkpoints", "created_at < ?", cutoffs.sessionCutoff),
            observations: deleteInBatches("metric_observations", "recorded_at < ?", cutoffs.sessionCutoff),
            call_logs: deleteInBatches("call_logs", "called_at < ?", cutoffs.callLogCutoff),
            call_log_rollups: deleteInBatches("call_log_hourly_rollup", "hour < ?", rollupCutoff),
            quota_months: deleteInBatches("tenant_monthly_quotas", "month_key < ?", quotaCutoff),
            audit_logs: deleteInBatches("admin_audit_logs", "created_at < ?", cutoffs.auditCutoff),
            webhook_deliveries: deleteInBatches("webhook_deliveries", "delivered_at < ?", cutoffs.sessionCutoff),
            rate_buckets: deleteInBatches("rate_limit_buckets", "window_start < ?", cutoffs.rateBucketCutoffMs),
        };
```

### src/repositories/postgresRepository.ts (quota counter + retention)

```ts
// Lines 1995-2025 (consumeMonthlyQuotaUnit)
    async consumeMonthlyQuotaUnit(
        tenant_id: string,
        monthKey: string,
        units: number,
        monthlyQuota: number
    ): Promise<{ allowed: boolean; countAfter: number }> {
        if (units > monthlyQuota || monthlyQuota <= 0) {
            const curRes = await this.pool.query<{ count: string | number }>(
                `SELECT count FROM tenant_monthly_quotas WHERE tenant_id = $1 AND month_key = $2`,
                [tenant_id, monthKey]
            );
            return { allowed: false, countAfter: Number(curRes.rows[0]?.count ?? 0) };
        }
        const res = await this.pool.query<{ count: string | number }>(
            `INSERT INTO tenant_monthly_quotas (tenant_id, month_key, count)
             VALUES ($1, $2, $3)
             ON CONFLICT (tenant_id, month_key) DO UPDATE SET
                 count = tenant_monthly_quotas.count + EXCLUDED.count
             WHERE tenant_monthly_quotas.count + EXCLUDED.count <= $4
             RETURNING count`,
            [tenant_id, monthKey, units, monthlyQuota]
        );
        if (res.rows[0]) {
            return { allowed: true, countAfter: Number(res.rows[0].count) };
        }
        const curRes = await this.pool.query<{ count: string | number }>(
            `SELECT count FROM tenant_monthly_quotas WHERE tenant_id = $1 AND month_key = $2`,
            [tenant_id, monthKey]
        );
        return { allowed: false, countAfter: Number(curRes.rows[0]?.count ?? 0) };
    }

// Lines 2368-2412 (runMaintenance quota retention)
    async runMaintenance(cutoffs: {
        sessionCutoff: string;
        callLogCutoff: string;
        auditCutoff: string;
        rateBucketCutoffMs: number;
        rollupCutoffHour?: string;
        quotaCutoffMonth?: string;
    }): Promise<ControlPlaneMaintenanceResult> {
        const rollupCutoff =
            cutoffs.rollupCutoffHour ||
            new Date(Date.now() - 400 * 24 * 60 * 60 * 1000).toISOString().slice(0, 13);
        const quotaCutoff = cutoffs.quotaCutoffMonth || computeQuotaCutoffMonth();
        const batchSize = 5000;
        const deleteBatched = async (table: string, predicateSql: string, cutoff: string | number): Promise<number> => {
            let total = 0;
            while (true) {
                const res = await this.pool.query(
                    `DELETE FROM ${table} WHERE ctid IN (SELECT ctid FROM ${table} WHERE ${predicateSql} LIMIT $2)`,
                    [cutoff, batchSize]
                );
                const count = res.rowCount ?? 0;
                total += count;
                if (count < batchSize) break;
            }
            return total;
        };

        const lastPrunedRes = await this.pool.query<{ id: string; created_at: string; entry_hash: string }>(
            `SELECT id, created_at, entry_hash FROM admin_audit_logs WHERE created_at < $1 AND entry_hash <> '' ORDER BY created_at DESC, id DESC LIMIT 1`,
            [cutoffs.auditCutoff]
        );
        const lastPrunedAudit = lastPrunedRes.rows[0];
        if (lastPrunedAudit) {
            resolveAuditCheckpointKey({ requiredInProduction: true });
        }

        const deletedCheckpoints = await deleteBatched("session_checkpoints", "created_at < $1", cutoffs.sessionCutoff);
        const deletedObservations = await deleteBatched("metric_observations", "recorded_at < $1", cutoffs.sessionCutoff);
        const deletedCallLogs = await deleteBatched("call_logs", "called_at < $1", cutoffs.callLogCutoff);
        const deletedCallLogRollups = await deleteBatched("call_log_hourly_rollup", "hour < $1", rollupCutoff);
        const deletedQuotaMonths = await deleteBatched("tenant_monthly_quotas", "month_key < $1", quotaCutoff);
        const deletedAuditLogs = await deleteBatched("admin_audit_logs", "created_at < $1", cutoffs.auditCutoff);
        const deletedWebhookDeliveries = await deleteBatched("webhook_deliveries", "delivered_at < $1", cutoffs.sessionCutoff);
        const deletedRateBuckets = await deleteBatched("rate_limit_buckets", "window_start < $1", cutoffs.rateBucketCutoffMs);

```

### src/utils/auditHash.ts

```ts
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
        if (!auditKey && options.requiredInProduction) {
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
```

### .github/workflows/release.yml

```yaml
name: Release

on:
  push:
    tags:
      - "v*"

permissions:
  contents: read

jobs:
  verify-and-package:
    name: Verify Release Tag, Tests & Packages
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-node@v4
        with:
          node-version: "22"
          cache: "npm"

      - name: Verify manifest versions match git tag
        run: node scripts/check-versions.mjs --tag "${{ github.ref_name }}"

      - name: Install dependencies
        run: npm ci

      - name: Lint, build, and strict typecheck
        run: |
          npm run lint
          npm run build
          npx --no-install tsc --noEmit --noUnusedLocals --noUnusedParameters

      - name: Run full test suite
        run: AGENTGUARD_DB_PATH=/tmp/agentguard-release-test.db node --import tsx --test --test-concurrency=1 tests/**/*.test.ts

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Verify Python SDK tests, build, and packaging allowlists
        run: |
          python -m pip install --upgrade pip build
          python -m pip install -e sdk/python
          PYTHONPATH=sdk/python python -m unittest discover -s sdk/python/tests -v
          python -m build sdk/python
          npm run check:packaging

      - name: Upload Python distribution artifacts
        uses: actions/upload-artifact@v4
        with:
          name: python-dist
          path: sdk/python/dist/*

  publish-npm:
    name: Publish npm Package (Protected Environment)
    needs: verify-and-package
    runs-on: ubuntu-latest
    environment:
      name: release
      url: https://www.npmjs.com/package/agentguard-mcp-server
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-node@v4
        with:
          node-version: "22"
          cache: "npm"
          registry-url: "https://registry.npmjs.org"

      - name: Verify tag and manifest versions before publish
        run: node scripts/check-versions.mjs --tag "${{ github.ref_name }}"

      - name: Install, build, and validate npm tarball
        run: |
          npm ci
          npm run build
          npm pack --dry-run

      - name: Publish to npm with provenance attestation
        env:
          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}
        run: npm publish --provenance --access public

  publish-pypi:
    name: Publish Python SDK (Protected Environment)
    needs: verify-and-package
    runs-on: ubuntu-latest
    environment:
      name: release
      url: https://pypi.org/project/agentguard-mcp-sdk/
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: python-dist
          path: dist/

      - name: Publish Python SDK via PyPI Trusted Publishing
        uses: pypa/gh-action-pypi-publish@release/v1
        with:
          packages-dir: dist/
```

### .github/workflows/ci.yml

```yaml
name: CI

on:
  push:
    branches: [main, master, "audit/**", "fix/**"]
  pull_request:
    branches: [main, master]

permissions:
  contents: read

jobs:
  lint-and-typecheck:
    name: Lint & Typecheck
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-node@v4
        with:
          node-version: "22"
          cache: "npm"

      - name: Install dependencies
        run: npm ci

      - name: TypeScript strict check and build
        run: |
          npm run lint
          npm run build

      - name: Strict unused-symbols check
        run: npx --no-install tsc --noEmit --noUnusedLocals --noUnusedParameters

      - name: Verify manifest version consistency
        run: node scripts/check-versions.mjs

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Python SDK bytecode compile check
        run: python -m compileall -q sdk/python/agentguard sdk/python/tests

  test-matrix:
    name: Test Matrix (Node ${{ matrix.node-version }})
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        node-version: ["22"]
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-node@v4
        with:
          node-version: ${{ matrix.node-version }}
          cache: "npm"

      - name: Install dependencies
        run: npm ci

      - name: TypeScript build
        run: npm run build

      - name: Run unit & integration suite with coverage thresholds (Node 22)
        run: >
          AGENTGUARD_DB_PATH=/tmp/agentguard-cov.db
          node --import tsx --test
          --experimental-test-coverage
          --test-coverage-exclude="dist/**"
          --test-coverage-exclude="tests/**"
          --test-coverage-lines=80
          --test-coverage-branches=70
          --test-coverage-functions=75
          --test-concurrency=1
          tests/**/*.test.ts

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install Python SDK & run tests
        run: |
          python -m pip install --upgrade pip build
          python -m pip install -e sdk/python
          PYTHONPATH=sdk/python python -m unittest discover -s sdk/python/tests -v
          python -m build sdk/python

  test-postgres:
    name: Full Suite (PostgreSQL 16)
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:16
        env:
          POSTGRES_USER: postgres
          POSTGRES_PASSWORD: agentguard_ci_password
          POSTGRES_DB: agentguard
        ports:
          - 5432:5432
        options: >-
          --health-cmd pg_isready
          --health-interval 10s
          --health-timeout 5s
          --health-retries 5
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-node@v4
        with:
          node-version: "22"
          cache: "npm"

      - name: Install dependencies
        run: npm ci

      - name: TypeScript build
        run: npm run build

      - name: Run full test suite against PostgreSQL backend
        env:
          STORAGE_BACKEND: postgres
          DATABASE_URL: postgresql://postgres:agentguard_ci_password@127.0.0.1:5432/agentguard
          AGENTGUARD_DB_PATH: /tmp/agentguard-pg-cov.db
        run: node --import tsx --test --test-concurrency=1 tests/**/*.test.ts

  codeql:
    name: CodeQL SAST
    runs-on: ubuntu-latest
    permissions:
      actions: read
      contents: read
      security-events: write
    strategy:
      fail-fast: false
      matrix:
        language: ["javascript-typescript", "python"]
    steps:
      - uses: actions/checkout@v4

      - uses: github/codeql-action/init@v3
        with:
          languages: ${{ matrix.language }}

      - uses: github/codeql-action/autobuild@v3

      - uses: github/codeql-action/analyze@v3
        with:
          category: "/language:${{ matrix.language }}"

  dependency-review:
    name: Dependency Review
    runs-on: ubuntu-latest
    if: github.event_name == 'pull_request'
    permissions:
      contents: read
      pull-requests: read
    steps:
      - uses: actions/checkout@v4

      - uses: actions/dependency-review-action@v4
        with:
          fail-on-severity: high
          deny-licenses: GPL-2.0, GPL-3.0, AGPL-3.0

  supply-chain-audit:
    name: npm audit & CycloneDX SBOM
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-node@v4
        with:
          node-version: "22"
          cache: "npm"

      - name: Install dependencies
        run: npm ci

      - name: Run npm audit
        run: npm audit --audit-level=high

      - name: Generate CycloneDX SBOM
        run: npx --yes @cyclonedx/cyclonedx-npm --output-file sbom.cdx.json

      - uses: actions/upload-artifact@v4
        with:
          name: cyclonedx-sbom
          path: sbom.cdx.json

  secret-scan:
    name: Secret Scan (Gitleaks)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: gitleaks/gitleaks-action@v2
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}

  docker-build-and-scan:
    name: Docker Build & Trivy Scan
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - uses: docker/setup-buildx-action@v3

      - name: Build container image
        uses: docker/build-push-action@v6
        with:
          context: .
          push: false
          load: true
          tags: agentguard-mcp:ci

      - name: Scan image with Trivy
        uses: aquasecurity/trivy-action@0.28.0
        with:
          image-ref: agentguard-mcp:ci
          format: table
          exit-code: "1"
          ignore-unfixed: true
          severity: CRITICAL,HIGH
```

### git log --oneline fix/phase2 ^audit/phase1

```text
4261208 AG-030: harden release.yml with tag-only triggers, protected environment, and npm provenance
0d25b1e AG-028: enforce npm and Python sdist/wheel packaging guardrails in build
d992b78 AG-005: add per-tenant row caps, lower SESSION_TTL_DAYS=7, and add dbstat breakdown
b705a6a Release 4.0.0: sync all manifests, Python SDK, CHANGELOG, and enforce tag check in release workflow
d90adfb AG-031: support AGENTGUARD_AUDIT_PREVIOUS_KEY verification and audit:rotate checkpoint re-signing
d513ecd AG-015: harden quota rollover, batch weights, RPM precedence, suspension, plan changes, and 13mo cleanup
965486a AG-005: add CALL_LOG_MODE=full|sampled|failures, call_log_hourly_rollup analytics, and 400d rollup retention
c32305f AG-045: rewrite CHANGELOG, add UPGRADING guide, enforce manifest versions in CI
a8cbf45 AG-032: add 20-tenant mixed soak harness and covering metric_observations trim index
06e3c08 AG-031: sign audit checkpoints with AGENTGUARD_AUDIT_KEY, fail closed in prod, reject forged HMAC
91276bf AG-015: replace COUNT(*) quota scan with atomic tenant_monthly_quotas UPSERT and default CALL_LOG_TTL_DAYS=14
69ed5ec AG-032: drain child stdout/stderr pipes in soak_audit.mjs and record 30m GC soak telemetry
5ea479f AG-031: add signed audit pruning checkpoints, export-hash CLI, and tail-truncation docs
0997959 AG-036: emit legacy v1 and v2 webhook signature headers by default with WEBHOOK_SIGNATURE_V1 toggle
ecdbf4a AG-032: record 30-minute soak metrics and clean-clone results in RELEASE_GATES.md
4f694d4 AG-031: document breaking changes since v3.1 in CHANGELOG and recommend v4.0.0
8a55cd1 AG-031: handle non-JSON proxy error responses in Python SDK and document source-clone start
73f33cd AG-036: enforce webhook KEK fail-closed migration, idempotency, and key rotation
732dfc8 AG-036: add webhook v2 signature header, Python SDK verifier, and migration docs
f8b6bfa AG-026: seed startup tenants for stdio/HTTP modes and add fresh-DB 12-tool e2e suite
ce29421 AG-031: add audit:verify CLI command and row modify/delete tamper tests
a794a4a AG-032: add RELEASE_GATES.md with 60s soak benchmark and verification results
4d0c0c5 AG-045: add OSS governance templates, STRIDE threat model, and config reference
dbea9ad AG-031: add tamper-evident SHA-256 audit log chaining and align advisory/claims docs
ec90ceb AG-046: remove dead exports and satisfy strict unused parameter checks
2bda35a AG-044: add online SQLite backup CLI and PostgreSQL restore runbook
9815a23 AG-030: enable fix/** triggers and npm run lint in CI supply-chain workflow
dc031d4 AG-029: pin Python SDK dependencies, enforce allowScripts, and add lint script
e342378 AG-028: pin Docker base digest, use Node healthcheck, and harden .dockerignore
51af2ed AG-017: add failed-auth /admin rate limiter and reduce API key cache TTL to 5s
4cff824 AG-038: externalize admin scripts and styles to remove unsafe-inline from CSP
473cc60 AG-037: default CORS_ORIGIN to false across all environments
dc57090 AG-031: update docs for updated baseline, circuit, and causal behaviors
d3dbe39 AG-042: implement atomic resetCircuit across SQLite and PostgreSQL repositories
75fef93 AG-040: use sliding-window outlier ratio for baseline degradation and recovery
a3bb0b1 AG-039: apply (1-alpha) factor in EMA variance matching Finch reference
a3c2670 AG-036: sign webhooks over t.body with tolerance and encrypt webhook secrets at rest
67a9f88 AG-035: restrict SSRF and webhook targets to default ports 80 and 443
c0d5209 AG-034: canonicalize integer, octal, hex, and shorthand IPv4 inputs in SSRF helpers
a11c1a3 AG-026: add GitHub Actions PostgreSQL 16 service job running full test suite
122b025 AG-024: require atomic transactional repository methods and remove non-atomic fallbacks
9230b57 AG-027: validate startup env with Zod, lazy-open SQLite, and await Postgres before listening
03dfb8f AG-025: add pg.Pool error listener, statement_timeout, HTTP timeouts, and unhandledRejection hook
8a791dc AG-026: map explicit columns with COALESCE in tenant FK table rebuilds
838e60b AG-026: enforce tenant_id ON DELETE CASCADE foreign keys across all tenant-owned tables
f0faa7d AG-006: add ordered transactional schema_migrations runner for SQLite and PostgreSQL
85c6133 AG-005: index parent_checkpoint_id to eliminate retention FK SCAN and add jittered SQLITE_BUSY retry
79f70f9 AG-004: return 503 on /readyz after SIGTERM drain starts with SHUTDOWN_GRACE_MS
8da04e8 AG-003: track one-time auto_vacuum VACUUM migration and add periodic WAL checkpointing
474089b AG-041: guard Number.isFinite in detectNumeric to reject NaN/Infinity inputs
56fe1ed AG-019: validate X-Request-ID format and add JSON Express error middleware
f676df0 AG-018: add .finite() and .max() bounds across MCP tool and admin Zod schemas
8efa63a AG-016: reject JSON payloads nested deeper than 64 levels with HTTP 400
774ad35 AG-014: enforce byte, key, and depth limits on checkpoint metadata and tool_input
9aa79f2 AG-026: restore transactional deleteTenantCascade and resolveTenantScope in PostgresRepository
31427c7 AG-012: clamp admin query limits and repository caps to [1, 1000]
fa91bd0 AG-011: return HTTP 400 on array/object query parameters and invalid month format
bc2719b AG-002: replace static regex heuristics with RE2/worker timeout-killed engine
598473e AG-013: default RATE_LIMIT_FAIL_MODE to closed and test two-tenant fallback
b216507 AG-015: add 50-parallel-call HTTP ingress quota and two-tenant regression test
1097781 AG-021: add same-session two-tenant and Postgres recursive CTE regression tests
7b02132 AG-001: enforce MissingTenantContextError across HTTP mode with two-tenant regression test
e6ab950 AG-045: migrate to Apache-2.0 with NOTICE and SPDX headers, enforce Node >=22 in CI, and harden ignore files
f4dafa6 AG-031: align README and Admin Console guide with verified runtime behavior
cb5826f AG-032: pool stateless McpServer instances and expose reuse metrics
0973dfb AG-023: grant atomic single probe_leased token on OPEN-to-HALF_OPEN transition
5ac46d2 AG-022: detect truncated CTE lineage, tie-break toward deepest ancestor, and fill MAX_GRAPH_NODES
609aec6 AG-020: replace 1.0 stddev floor with 1e-6 epsilon so fractional metrics detect anomalies
9e90a95 AG-010: destroy oversized SSRF streams early and enforce total request deadline
592bcf4 AG-009: block HTTPS-to-HTTP protocol downgrade redirects in SSRF guard
a28a20a AG-008: normalize trailing-dot hostnames and pre-validate webhook DNS targets
32555b2 AG-026: wrap Postgres deleteTenantCascade in transaction and harden cascade integrity
a4fa307 AG-006: replace destructive DROP TABLE upgrades with transactional versioned migrations
34ee1b8 AG-005: add retention indexes, batch maintenance deletes, cap observations, and retry SQLITE_BUSY
a9323c4 AG-033: move cross-tenant diagnostics from /health to authenticated /admin/health
b1eccbb AG-004: query SQLite in health check and expose /livez and /readyz drain probes
b14b780 AG-003: enable auto_vacuum=INCREMENTAL before WAL and checkpoint WAL in maintenance
c542f7d AG-013: replace fail-open rate limiting on DB errors with bounded fallback and closed mode
30360e8 AG-015: reserve monthly quota atomically in DB bucket before tool execution
bfb905d AG-021: restrict recursive CTE lineage traversal to the queried session
b9a255d AG-002: replace regex ReDoS heuristics with token-stack static analyzer
bbc8bad AG-001: fail closed on missing HTTP tenant context instead of default-tenant fallback
```

