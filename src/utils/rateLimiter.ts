// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP — Rate Limiting & Monthly Plan Quota Middleware
 *
 * Enforces per-minute rate limits (configurable via TENANT_RPM_LIMIT, default 600 RPM)
 * backed by SQLite `rate_limit_buckets` for restart persistence, plus cached monthly call quotas.
 * Supports multi-call charges (`callCount`) for JSON-RPC batch requests.
 */

import { getControlPlaneRepository } from "../repositories/factory.js";
import { getTenant, getTenantAsync, getTenantQuotaCacheEpoch } from "./apiKeyStore.js";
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
    const failMode = (process.env.RATE_LIMIT_FAIL_MODE || "fallback").trim().toLowerCase();
    if (failMode === "closed") {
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

    const mKey = `${params.tenant_id}:${params.monthKey}`;
    const existingM = fallbackMonthlyBuckets.get(mKey);
    const cachedM = monthlyCountCache.get(mKey)?.count ?? 0;
    const baseMonthly = existingM && existingM.monthKey === params.monthKey ? Math.max(existingM.count, cachedM) : cachedM;
    if (baseMonthly + params.units > params.monthlyQuota) {
        return formatRateLimitResult({
            allowed: false,
            reason: "monthly_quota_exceeded",
            limit: params.monthlyQuota,
            remaining: 0,
            resetAt: Math.floor(new Date(new Date().getFullYear(), new Date().getMonth() + 1, 1).getTime() / 1000),
            monthlyUsed: baseMonthly,
            monthlyQuota: params.monthlyQuota,
        });
    }
    const nextMonthly = baseMonthly + params.units;
    setBounded(fallbackMonthlyBuckets, mKey, { monthKey: params.monthKey, count: nextMonthly });

    const existingRpm = fallbackRpmBuckets.get(params.tenant_id);
    const baseRpm = existingRpm && existingRpm.windowStart === params.windowStart ? existingRpm.count : 0;
    const projectedRpm = baseRpm + params.units;
    if (projectedRpm > params.perMinuteLimit) {
        return formatRateLimitResult({
            allowed: false,
            reason: "per_minute_rate_exceeded",
            limit: params.perMinuteLimit,
            remaining: Math.max(0, params.perMinuteLimit - baseRpm),
            resetAt: Math.floor(params.resetAtMs / 1000),
            monthlyUsed: nextMonthly,
            monthlyQuota: params.monthlyQuota,
        });
    }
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

function resolveTenantQuotaSync(tenant_id: string): number {
    const now = Date.now();
    const epoch = getTenantQuotaCacheEpoch();
    const cached = tenantQuotaCache.get(tenant_id);
    if (cached && cached.expiresAt > now && cached.epoch === epoch) {
        return cached.quota;
    }
    const tenant = getTenant(tenant_id);
    const quota = tenant ? tenant.monthly_quota : DEFAULT_UNKNOWN_TENANT_QUOTA;
    if (tenant) {
        tenantQuotaCache.set(tenant_id, { quota, expiresAt: now + TENANT_QUOTA_CACHE_TTL_MS, epoch });
    }
    return quota;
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

export async function clearRateLimitStateAsync(): Promise<void> {
    monthlyCountCache.clear();
    tenantQuotaCache.clear();
    fallbackRpmBuckets.clear();
    fallbackMonthlyBuckets.clear();
    try {
        await getControlPlaneRepository().clearRateLimitBuckets();
    } catch { /* ignore */ }
}

export function getMonthlyCallCount(tenant_id: string, monthKey?: string): number {
    const month = monthKey || new Date().toISOString().slice(0, 7);
    const key = `${tenant_id}:${month}`;
    const now = Date.now();
    const cached = monthlyCountCache.get(key);
    if (cached && cached.expiresAt > now) {
        return cached.count;
    }

    try {
        const res = getControlPlaneRepository().getMonthlyCallCount(tenant_id, month);
        if (res instanceof Promise) {
            res.catch(() => {});
            return 0;
        }
        monthlyCountCache.set(key, { count: res, expiresAt: now + MONTHLY_CACHE_TTL_MS });
        return res;
    } catch {
        return 0;
    }
}

export async function getMonthlyCallCountAsync(tenant_id: string, monthKey?: string): Promise<number> {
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

export function checkTenantRateLimit(tenant_id: string, callCount: number = 1): RateLimitCheckResult {
    const units = Math.max(1, Math.floor(callCount));
    const now = Date.now();
    const monthKey = new Date().toISOString().slice(0, 7);
    const perMinuteLimit = getPerMinuteLimit();

    const windowStart = Math.floor(now / WINDOW_DURATION_MS) * WINDOW_DURATION_MS;
    const resetAtMs = windowStart + WINDOW_DURATION_MS;
    const repo = getControlPlaneRepository();

    let monthlyQuota = DEFAULT_UNKNOWN_TENANT_QUOTA;
    try {
        monthlyQuota = resolveTenantQuotaSync(tenant_id);
        let monthlyUsed: number;
        if (repo.consumeMonthlyQuotaUnit) {
            const quotaRes = repo.consumeMonthlyQuotaUnit(tenant_id, monthKey, units, monthlyQuota);
            const resolved = quotaRes instanceof Promise ? { allowed: true, countAfter: units } : quotaRes;
            if (quotaRes instanceof Promise) quotaRes.catch(() => {});
            monthlyUsed = resolved.countAfter;
            monthlyCountCache.set(`${tenant_id}:${monthKey}`, { count: monthlyUsed, expiresAt: now + MONTHLY_CACHE_TTL_MS });
            if (!resolved.allowed) {
                return formatRateLimitResult({
                    allowed: false,
                    reason: "monthly_quota_exceeded",
                    limit: monthlyQuota,
                    remaining: 0,
                    resetAt: Math.floor(new Date(new Date().getFullYear(), new Date().getMonth() + 1, 1).getTime() / 1000),
                    monthlyUsed,
                    monthlyQuota,
                });
            }
        } else {
            monthlyUsed = getMonthlyCallCount(tenant_id, monthKey);
            if (monthlyUsed + units > monthlyQuota) {
                return formatRateLimitResult({
                    allowed: false,
                    reason: "monthly_quota_exceeded",
                    limit: monthlyQuota,
                    remaining: 0,
                    resetAt: Math.floor(new Date(new Date().getFullYear(), new Date().getMonth() + 1, 1).getTime() / 1000),
                    monthlyUsed,
                    monthlyQuota,
                });
            }
        }

        const bucketRes = repo.consumeRateLimitUnit(tenant_id, windowStart, units, perMinuteLimit);
        const { allowed, countAfter } =
            bucketRes instanceof Promise ? { allowed: true, countAfter: units } : bucketRes;
        if (bucketRes instanceof Promise) bucketRes.catch(() => {});

        const remaining = Math.max(0, perMinuteLimit - countAfter);

        if (!allowed) {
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

/**
 * Async-safe rate limit & monthly quota check supporting both SQLite and PostgreSQL.
 */
export async function checkTenantRateLimitAsync(tenant_id: string, callCount: number = 1): Promise<RateLimitCheckResult> {
    const units = Math.max(1, Math.floor(callCount));
    const now = Date.now();
    const monthKey = new Date().toISOString().slice(0, 7);
    const perMinuteLimit = getPerMinuteLimit();
    const windowStart = Math.floor(now / WINDOW_DURATION_MS) * WINDOW_DURATION_MS;
    const resetAtMs = windowStart + WINDOW_DURATION_MS;
    const repo = getControlPlaneRepository();

    let monthlyQuota = DEFAULT_UNKNOWN_TENANT_QUOTA;
    try {
        monthlyQuota = await resolveTenantQuotaAsync(tenant_id);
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
                    resetAt: Math.floor(new Date(new Date().getFullYear(), new Date().getMonth() + 1, 1).getTime() / 1000),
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
                    resetAt: Math.floor(new Date(new Date().getFullYear(), new Date().getMonth() + 1, 1).getTime() / 1000),
                    monthlyUsed,
                    monthlyQuota,
                });
            }
        }

        const { allowed, countAfter } = await repo.consumeRateLimitUnit(
            tenant_id,
            windowStart,
            units,
            perMinuteLimit
        );
        const remaining = Math.max(0, perMinuteLimit - countAfter);

        if (!allowed) {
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
