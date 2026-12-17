// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP v3.1.2 — Admin Audit Logger Utility
 *
 * Provides persistent SQLite audit trail logging for administrative actions
 * with filterable querying (action, tenant_id, since, limit).
 */

import crypto from "node:crypto";
import { getControlPlaneRepository } from "../repositories/factory.js";
import type { ControlPlaneAuditLog } from "../repositories/interfaces.js";

export type AuditLogRecord = ControlPlaneAuditLog;

function buildAuditRecord(params: {
    action: string;
    tenant_id?: string | null;
    details?: string | null;
    ip_address?: string | null;
}): AuditLogRecord {
    return {
        id: `audit_${crypto.randomBytes(8).toString("hex")}`,
        action: params.action,
        tenant_id: params.tenant_id || null,
        details: params.details || null,
        ip_address: params.ip_address || "unknown",
        created_at: new Date().toISOString(),
    };
}

/**
 * Logs an administrative action to the active backend audit trail.
 */
export function logAdminAction(params: {
    action: string;
    tenant_id?: string | null;
    details?: string | null;
    ip_address?: string | null;
}): AuditLogRecord {
    const record = buildAuditRecord(params);
    try {
        const res = getControlPlaneRepository().insertAdminAuditLog(record);
        if (res instanceof Promise) res.catch((err) => console.error("[AuditLogger] Failed:", err));
    } catch (err) {
        console.error("[AuditLogger] Failed to write audit log:", err);
    }
    return record;
}

export async function logAdminActionAsync(params: {
    action: string;
    tenant_id?: string | null;
    details?: string | null;
    ip_address?: string | null;
}): Promise<AuditLogRecord> {
    const record = buildAuditRecord(params);
    try {
        await getControlPlaneRepository().insertAdminAuditLog(record);
    } catch (err) {
        console.error("[AuditLogger] Failed to write audit log:", err);
    }
    return record;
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
