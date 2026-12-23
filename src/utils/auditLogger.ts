// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP v4.0.0 — Admin Audit Logger Utility
 *
 * Provides persistent SQLite audit trail logging for administrative actions
 * with filterable querying (action, tenant_id, since, limit).
 */

import crypto from "node:crypto";
import { getControlPlaneRepository } from "../repositories/factory.js";
import type { ControlPlaneAuditLog } from "../repositories/interfaces.js";
import { computeAuditEntryHash, verifyAuditLogChain } from "./auditHash.js";

export type AuditLogRecord = ControlPlaneAuditLog;
export { computeAuditEntryHash, verifyAuditLogChain };

function buildAuditRecord(params: {
    action: string;
    tenant_id?: string | null;
    details?: string | null;
    ip_address?: string | null;
    created_at?: string;
}): AuditLogRecord {
    const rawDetails = params.details || null;
    const normalizedDetails =
        rawDetails && params.action === "ADMIN_AUTH_FAILED" ? rawDetails.slice(0, 200) : rawDetails;
    return {
        id: `audit_${crypto.randomBytes(8).toString("hex")}`,
        action: params.action,
        tenant_id: params.tenant_id || null,
        details: normalizedDetails,
        ip_address: params.ip_address || "unknown",
        created_at: params.created_at || new Date().toISOString(),
    };
}

export const RESET_CIRCUIT_AUDIT_MAX_PER_MIN = 10;
const RESET_CIRCUIT_AUDIT_MAX_BUCKETS = 10_000;
const resetCircuitAuditBuckets = new Map<string, { minuteBucket: number; count: number }>();

/**
 * Reserves one audit-log slot for a `RESET_CIRCUIT` state change under a per-tenant
 * per-minute cap (max 10 rows/tenant/minute) so repeated circuit resets cannot flood the audit log.
 */
export function consumeResetCircuitAuditSlot(tenantId: string, nowMs: number = Date.now()): boolean {
    const cleanTenant = tenantId.trim() || "unknown";
    const minuteBucket = Math.floor(nowMs / 60_000);
    const existing = resetCircuitAuditBuckets.get(cleanTenant);

    if (existing && existing.minuteBucket === minuteBucket) {
        if (existing.count >= RESET_CIRCUIT_AUDIT_MAX_PER_MIN) {
            return false;
        }
        existing.count += 1;
        return true;
    }

    if (resetCircuitAuditBuckets.size >= RESET_CIRCUIT_AUDIT_MAX_BUCKETS) {
        for (const [k, v] of resetCircuitAuditBuckets.entries()) {
            if (v.minuteBucket < minuteBucket) {
                resetCircuitAuditBuckets.delete(k);
            }
        }
        if (resetCircuitAuditBuckets.size >= RESET_CIRCUIT_AUDIT_MAX_BUCKETS) {
            const oldest = resetCircuitAuditBuckets.keys().next().value;
            if (oldest !== undefined) resetCircuitAuditBuckets.delete(oldest);
        }
    }

    resetCircuitAuditBuckets.set(cleanTenant, { minuteBucket, count: 1 });
    return true;
}

export async function logAdminActionAsync(params: {
    action: string;
    tenant_id?: string | null;
    details?: string | null;
    ip_address?: string | null;
    created_at?: string;
}): Promise<AuditLogRecord> {
    const record = buildAuditRecord(params);
    try {
        await getControlPlaneRepository().insertAdminAuditLog(record);
    } catch (err) {
        console.error("[AuditLogger] Failed to write audit log:", err);
    }
    return record;
}

const ADMIN_AUTH_FAIL_MAX_BUCKETS = 10_000;
const ADMIN_AUTH_FAIL_DETAILS_MAX = 200;

interface PendingAdminAuthFailure {
    ip_address: string;
    minuteBucket: number;
    count: number;
    sampleDetails: string;
    lastTimestamp: string;
}

const pendingAdminAuthFailures = new Map<string, PendingAdminAuthFailure>();
const emittedAdminAuthMinutes = new Map<string, number>();
let adminAuthFlushTimer: ReturnType<typeof setTimeout> | null = null;
let flushInFlight: Promise<void> = Promise.resolve();

function formatAggregatedAuthFailureDetails(count: number, sampleDetails: string): string {
    const sanitizedSample = sampleDetails.replace(/[\r\n\t]+/g, " ").trim();
    return `count=${count}; ${sanitizedSample}`.slice(0, ADMIN_AUTH_FAIL_DETAILS_MAX);
}

function pruneEmittedMinutes(currentMinute: number): void {
    for (const [k, m] of emittedAdminAuthMinutes.entries()) {
        if (currentMinute - m > 10) {
            emittedAdminAuthMinutes.delete(k);
        }
    }
}

function scheduleAdminAuthFlush(nextMinuteBoundaryMs: number): void {
    const delay = Math.max(10, nextMinuteBoundaryMs - Date.now() + 10);
    if (adminAuthFlushTimer !== null) {
        return;
    }
    adminAuthFlushTimer = setTimeout(() => {
        adminAuthFlushTimer = null;
        void flushExpiredAdminAuthFailedAuditLogs();
    }, delay);
    if (adminAuthFlushTimer && typeof (adminAuthFlushTimer as { unref?: () => void }).unref === "function") {
        (adminAuthFlushTimer as { unref: () => void }).unref();
    }
}

async function drainAdminAuthFailureBuckets(flushAll: boolean): Promise<number> {
    const nowMinute = Math.floor(Date.now() / 60_000);
    pruneEmittedMinutes(nowMinute);

    const toEmit: Array<{ key: string; entry: PendingAdminAuthFailure }> = [];
    for (const [key, entry] of pendingAdminAuthFailures.entries()) {
        if (flushAll || entry.minuteBucket < nowMinute) {
            pendingAdminAuthFailures.delete(key);
            toEmit.push({ key, entry });
        }
    }

    if (flushAll && adminAuthFlushTimer !== null) {
        clearTimeout(adminAuthFlushTimer);
        adminAuthFlushTimer = null;
    } else if (!flushAll && pendingAdminAuthFailures.size > 0 && adminAuthFlushTimer === null) {
        let earliestBucket = Infinity;
        for (const e of pendingAdminAuthFailures.values()) {
            if (e.minuteBucket < earliestBucket) earliestBucket = e.minuteBucket;
        }
        if (Number.isFinite(earliestBucket)) {
            scheduleAdminAuthFlush((earliestBucket + 1) * 60_000);
        }
    }

    let emitted = 0;
    for (const { key, entry } of toEmit) {
        if (emittedAdminAuthMinutes.has(key)) {
            continue;
        }
        emittedAdminAuthMinutes.set(key, entry.minuteBucket);
        await logAdminActionAsync({
            action: "ADMIN_AUTH_FAILED",
            tenant_id: null,
            details: formatAggregatedAuthFailureDetails(entry.count, entry.sampleDetails),
            ip_address: entry.ip_address,
            created_at: entry.lastTimestamp,
        });
        emitted += 1;
    }
    return emitted;
}

export function flushExpiredAdminAuthFailedAuditLogs(): Promise<number> {
    let count = 0;
    const next = flushInFlight.then(async () => {
        count = await drainAdminAuthFailureBuckets(false);
    });
    flushInFlight = next.catch(() => {});
    return next.then(() => count);
}

/**
 * Flushes all buffered `ADMIN_AUTH_FAILED` per-IP-per-minute summaries into the audit log.
 */
export function flushAdminAuthFailedAuditLogs(): Promise<number> {
    let count = 0;
    const next = flushInFlight.then(async () => {
        count = await drainAdminAuthFailureBuckets(true);
    });
    flushInFlight = next.catch(() => {});
    return next.then(() => count);
}

/**
 * Records a rejected admin auth attempt, aggregating to at most one `ADMIN_AUTH_FAILED` row
 * per IP per minute with a failure count and details truncated to <= 200 characters.
 */
export function recordAdminAuthFailure(params: {
    ip_address?: string | null;
    details?: string | null;
}): void {
    const nowMs = Date.now();
    const minuteBucket = Math.floor(nowMs / 60_000);
    const ip = (params.ip_address || "unknown").trim() || "unknown";
    const key = `${ip}::${minuteBucket}`;
    const rawDetails = params.details || "Rejected admin request";

    // Flush older completed minute buckets lazily when new traffic arrives
    let hasExpired = false;
    for (const entry of pendingAdminAuthFailures.values()) {
        if (entry.minuteBucket < minuteBucket) {
            hasExpired = true;
            break;
        }
    }
    if (hasExpired) {
        void flushExpiredAdminAuthFailedAuditLogs();
    }

    if (emittedAdminAuthMinutes.has(key)) {
        return;
    }

    const existing = pendingAdminAuthFailures.get(key);
    if (existing) {
        existing.count += 1;
        existing.sampleDetails = rawDetails.slice(0, ADMIN_AUTH_FAIL_DETAILS_MAX);
        existing.lastTimestamp = new Date(nowMs).toISOString();
    } else {
        if (pendingAdminAuthFailures.size >= ADMIN_AUTH_FAIL_MAX_BUCKETS) {
            const oldestKey = pendingAdminAuthFailures.keys().next().value;
            if (oldestKey !== undefined) {
                pendingAdminAuthFailures.delete(oldestKey);
            }
        }
        pendingAdminAuthFailures.set(key, {
            ip_address: ip,
            minuteBucket,
            count: 1,
            sampleDetails: rawDetails.slice(0, ADMIN_AUTH_FAIL_DETAILS_MAX),
            lastTimestamp: new Date(nowMs).toISOString(),
        });
    }

    scheduleAdminAuthFlush((minuteBucket + 1) * 60_000);
}

function normalizeAuditQuery(
    optionsOrLimit:
        | number
        | {
              limit?: number;
              action?: string;
              tenant_id?: string;
              since?: string;
          } = 100
) {
    const opts = typeof optionsOrLimit === "number" ? { limit: optionsOrLimit } : optionsOrLimit;
    return {
        limit: Math.min(Math.max(opts.limit ?? 100, 1), 1000),
        action: opts.action,
        tenant_id: opts.tenant_id,
        since: opts.since,
    };
}

export function listAdminAuditLogs(
    optionsOrLimit:
        | number
        | {
              limit?: number;
              action?: string;
              tenant_id?: string;
              since?: string;
          } = 100
): AuditLogRecord[] {
    try {
        const res = getControlPlaneRepository().listAdminAuditLogs(normalizeAuditQuery(optionsOrLimit));
        return res instanceof Promise ? [] : res;
    } catch {
        return [];
    }
}

export async function listAdminAuditLogsAsync(
    optionsOrLimit:
        | number
        | {
              limit?: number;
              action?: string;
              tenant_id?: string;
              since?: string;
          } = 100
): Promise<AuditLogRecord[]> {
    try {
        return await getControlPlaneRepository().listAdminAuditLogs(normalizeAuditQuery(optionsOrLimit));
    } catch {
        return [];
    }
}
