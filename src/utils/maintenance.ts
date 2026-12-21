// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP v3.2.0 — Scheduled Database Maintenance Utility
 *
 * Runs periodic maintenance across the active backend (SQLite or PostgreSQL):
 *  1. Rolling TTL cleanup for expired session checkpoints and time-series observations.
 *  2. Retention pruning for call_logs, admin_audit_logs, webhook_deliveries, and expired rate_limit_buckets.
 *  3. PRAGMA incremental_vacuum execution on SQLite to reclaim freed pages.
 */

import { getControlPlaneRepository } from "../repositories/factory.js";
import type { ControlPlaneMaintenanceResult } from "../repositories/interfaces.js";
import { parseEnvInt } from "./validation.js";

export type MaintenanceResult = ControlPlaneMaintenanceResult;

let maintenanceMutex: Promise<void> = Promise.resolve();

async function withInProcessMaintenanceLock<T>(fn: () => Promise<T>): Promise<T> {
    const previous = maintenanceMutex;
    let release!: () => void;
    maintenanceMutex = new Promise<void>((resolve) => {
        release = resolve;
    });
    await previous;
    try {
        return await fn();
    } finally {
        release();
    }
}

/**
 * Computes the inclusive retention cutoff YYYY-MM for monthly quota counters (`now - keepMonths`).
 * Rows strictly older than this cutoff (`month_key < cutoff`) are pruned.
 */
export function computeQuotaCutoffMonth(
    nowMs: number = Date.now(),
    keepMonths: number = parseEnvInt("QUOTA_RETENTION_MONTHS", 13, 1)
): string {
    const d = new Date(nowMs);
    return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - keepMonths, 1)).toISOString().slice(0, 7);
}

/**
 * Executes rolling TTL pruning and storage reclamation on the active backend.
 */
export async function runDatabaseMaintenance(
    retentionDays: number = parseEnvInt("SESSION_TTL_DAYS", 7, 1),
    callLogDays: number = parseEnvInt("CALL_LOG_TTL_DAYS", 14, 1),
    auditLogDays: number = parseEnvInt("AUDIT_LOG_TTL_DAYS", 180, 1),
    rollupDays: number = parseEnvInt("CALL_LOG_ROLLUP_TTL_DAYS", 400, 1),
    quotaRetentionMonths: number = parseEnvInt("QUOTA_RETENTION_MONTHS", 13, 1)
): Promise<MaintenanceResult> {
    return withInProcessMaintenanceLock(async () => {
        const nowMs = Date.now();
        const sessionCutoff = new Date(nowMs - retentionDays * 24 * 60 * 60 * 1000).toISOString();
        const callLogCutoff = new Date(nowMs - callLogDays * 24 * 60 * 60 * 1000).toISOString();
        const auditCutoff = new Date(nowMs - auditLogDays * 24 * 60 * 60 * 1000).toISOString();
        const rollupCutoffHour = new Date(nowMs - rollupDays * 24 * 60 * 60 * 1000)
            .toISOString()
            .slice(0, 13);
        const quotaCutoffMonth = computeQuotaCutoffMonth(nowMs, quotaRetentionMonths);
        const rateBucketCutoffMs = nowMs - 5 * 60 * 1000;

        return await getControlPlaneRepository().runMaintenance({
            sessionCutoff,
            callLogCutoff,
            auditCutoff,
            rateBucketCutoffMs,
            rollupCutoffHour,
            quotaCutoffMonth,
        });
    });
}
