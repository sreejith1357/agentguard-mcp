// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP v4.0.0 — Unified Repository Interfaces
 *
 * Defines the persistence tier contracts (Repository Pattern) for:
 *   1. ICircuitBreakerRepository
 *   2. IBaselineRepository
 *   3. ICausalTraceRepository
 *
 * Allows seamless runtime swapping between local SQLite and distributed PostgreSQL.
 */

import type { CircuitRow, BaselineRow, ObservationRow, CheckpointEntry } from "../types/index.js";

export class CircuitLimitError extends Error {
    readonly tenantId: string;
    readonly limit: number;

    constructor(tenantId: string, limit: number) {
        super(
            `Tenant "${tenantId}" has reached the maximum of ${limit} circuit breakers ` +
                `(MAX_CIRCUITS_PER_TENANT=${limit}). Delete unused circuits or raise MAX_CIRCUITS_PER_TENANT.`
        );
        this.name = "CircuitLimitError";
        this.tenantId = tenantId;
        this.limit = limit;
    }
}

export class BaselineLimitError extends Error {
    readonly tenantId: string;
    readonly limit: number;

    constructor(tenantId: string, limit: number) {
        super(
            `Tenant "${tenantId}" has reached the maximum of ${limit} metric baselines ` +
                `(MAX_BASELINES_PER_TENANT=${limit}). Delete unused baselines with hard_delete=true or raise MAX_BASELINES_PER_TENANT.`
        );
        this.name = "BaselineLimitError";
        this.tenantId = tenantId;
        this.limit = limit;
    }
}

export interface IDatabaseHealth {
    healthy: boolean;
    backend: "sqlite" | "postgres";
    connection_pooled: boolean;
    latency_ms: number;
    error?: string;
}

export interface QueryHistoryOptions {
    session_id: string;
    limit?: number;
    offset?: number;
    checkpoint_type?: string;
    since_timestamp?: string;
    until_timestamp?: string;
    tags?: string[];
    tag_match?: "all" | "any";
    tenant_id?: string;
    project_id?: string;
}

export interface QueryHistoryResult {
    entries: CheckpointEntry[];
    totalFound: number;
    hasMore?: boolean;
}

export interface AtomicCircuitRecordParams {
    name: string;
    success: boolean;
    error_message?: string;
    response_time_ms?: number;
    failureThreshold: number;
    cooldownSeconds: number;
    successThreshold: number;
    tenantId?: string;
    projectId?: string;
}

export interface AtomicCircuitRecordResult {
    row: CircuitRow;
    previousState: CircuitRow["state"];
    currentState: CircuitRow["state"];
    action_taken: string;
    now: string;
}

export interface AtomicCircuitTransitionResult {
    transitioned: boolean;
    row?: CircuitRow;
}

export interface AtomicCircuitResetResult {
    found: boolean;
    previousState?: CircuitRow["state"];
    row?: CircuitRow;
}

export interface ICircuitBreakerRepository {
    get(
        name: string,
        tenantId?: string,
        projectId?: string
    ): Promise<CircuitRow | undefined> | CircuitRow | undefined;
    upsert(
        name: string,
        data: Partial<CircuitRow>,
        tenantId?: string,
        projectId?: string
    ): Promise<void> | void;
    recordResultAtomic(
        params: AtomicCircuitRecordParams
    ): Promise<AtomicCircuitRecordResult> | AtomicCircuitRecordResult;
    tryTransitionOpenToHalfOpen(
        name: string,
        cooldownSeconds: number,
        tenantId?: string,
        projectId?: string
    ): Promise<AtomicCircuitTransitionResult> | AtomicCircuitTransitionResult;
    tryRecoverStaleHalfOpen(
        name: string,
        halfOpenTimeoutSeconds: number,
        tenantId?: string,
        projectId?: string
    ): Promise<AtomicCircuitTransitionResult> | AtomicCircuitTransitionResult;
    resetCircuit(
        name: string,
        resetCounters?: boolean,
        tenantId?: string,
        projectId?: string
    ): Promise<AtomicCircuitResetResult> | AtomicCircuitResetResult;
    getAll(tenantId?: string, projectId?: string): Promise<CircuitRow[]> | CircuitRow[];
    getAllAcrossTenants?(tenantId?: string, projectId?: string): Promise<CircuitRow[]> | CircuitRow[];
    getStateCounts?(): Promise<{ state: string; cnt: number }[]> | { state: string; cnt: number }[];
    delete(name: string, tenantId?: string, projectId?: string): Promise<void> | void;
    clearCache?(): void;
}

export interface AtomicBaselineUpdateParams {
    metricName: string;
    value: number;
    requestedWindowSize?: number;
    defaultWindowSize: number;
    minActiveSamples: number;
    outlierSigmaFactor: number;
    staleDays: number;
    tenantId?: string;
    projectId?: string;
}

export interface AtomicBaselineUpdateResult {
    row: BaselineRow;
    is_winsorized: boolean;
    effective_value_used: number;
    degradation_reason?: string;
    now: string;
}

export interface IBaselineRepository {
    get(
        metricName: string,
        tenantId?: string,
        projectId?: string
    ): Promise<BaselineRow | undefined> | BaselineRow | undefined;
    upsert(
        metricName: string,
        data: Partial<BaselineRow>,
        tenantId?: string,
        projectId?: string
    ): Promise<void> | void;
    recordObservation(
        metricName: string,
        value: number,
        tenantId?: string,
        projectId?: string
    ): Promise<void> | void;
    recordAndUpdateBaselineAtomic(
        params: AtomicBaselineUpdateParams
    ): Promise<AtomicBaselineUpdateResult> | AtomicBaselineUpdateResult;
    reset(
        metricName: string,
        hardDelete?: boolean,
        tenantId?: string,
        projectId?: string
    ): Promise<void> | void;
    getRecentObservations(
        metricName: string,
        limit: number,
        tenantId?: string,
        projectId?: string
    ): Promise<ObservationRow[]> | ObservationRow[];
    getObservationCount(metricName: string, tenantId?: string, projectId?: string): Promise<number> | number;
    getStats(
        tenantId?: string,
        projectId?: string
    ):
        | Promise<{ total_metrics_tracked: number; confident_baselines: number }>
        | { total_metrics_tracked: number; confident_baselines: number };
    clearCache?(): void;
}

export interface ICausalTraceRepository {
    append<T extends object>(
        sessionId: string,
        record: T,
        tenantId?: string,
        projectId?: string
    ): Promise<void>;
    readAll<T = CheckpointEntry>(sessionId: string, tenantId?: string, projectId?: string): Promise<T[]>;
    queryHistory(options: QueryHistoryOptions): Promise<QueryHistoryResult> | QueryHistoryResult;
    getLineageForFailures(
        sessionId: string,
        failedCheckpointIds: string[],
        tenantId?: string,
        projectId?: string
    ): Promise<CheckpointEntry[]> | CheckpointEntry[];
    countRecords(sessionId: string, tenantId?: string, projectId?: string): Promise<number>;
    checkpointExists?(
        sessionId: string,
        checkpointId: string,
        tenantId?: string,
        projectId?: string
    ): Promise<boolean> | boolean;
    getStats(
        tenantId?: string,
        projectId?: string
    ): Promise<{ total_sessions: number; total_checkpoints: number }>;
}

// ---------------------------------------------------------------------------
// Unified Control-Plane Repository Contracts (Tenants, Keys, Rate Limits,
// Call Logs, Webhooks, Audit Logs & Maintenance)
// ---------------------------------------------------------------------------

export interface ControlPlaneTenantRecord {
    tenant_id: string;
    name: string;
    plan: "free" | "starter" | "pro" | "team";
    monthly_quota: number;
    status: "active" | "suspended";
    created_at: string;
    notes?: string | null;
    email?: string | null;
}

export interface ControlPlaneApiKeyRow {
    id: string;
    tenant_id: string;
    key_hash: string;
    prefix: string;
    name: string;
    is_active: boolean;
    expires_at: string | null;
    scopes_json: string | null;
    created_at: string;
    last_used_at: string | null;
}

export interface ControlPlaneVerifiedKey {
    key_id: string;
    tenant_id: string;
    plan: "free" | "starter" | "pro" | "team";
    monthly_quota: number;
    status: "active" | "suspended";
    expires_at: string | null;
    scopes_json: string | null;
}

export interface ControlPlaneCallLogInput {
    tenant_id: string;
    project_id: string;
    env: string;
    tool_name: string;
    success: boolean;
    response_time_ms: number | null;
    error_code: string | null;
    called_at: string;
    month_key: string;
}

export interface ControlPlaneUsageStats {
    tenant_id: string;
    month: string;
    total_calls: number;
    successful_calls: number;
    failed_calls: number;
    calls_by_tool: { tool_name: string; count: number }[];
    avg_response_time_ms: number;
    p50_response_time_ms: number;
    p95_response_time_ms: number;
    p99_response_time_ms: number;
    error_codes: { code: string; count: number }[];
    daily_breakdown: { date: string; count: number }[];
    first_call_at: string | null;
    last_call_at: string | null;
}

export interface ControlPlaneWebhookRow {
    id: string;
    tenant_id: string;
    url: string;
    secret: string;
    events_json: string;
    is_active: boolean;
    created_at: string;
}

export interface ControlPlaneWebhookDelivery {
    id: string;
    webhook_id: string;
    tenant_id: string;
    event: string;
    status_code: number | null;
    success: boolean;
    attempt: number;
    error_message: string | null;
    delivered_at: string;
}

export interface ControlPlaneAuditLog {
    id: string;
    action: string;
    tenant_id: string | null;
    details: string | null;
    ip_address: string | null;
    created_at: string;
    prev_hash?: string;
    entry_hash?: string;
}

export interface ControlPlaneMaintenanceResult {
    deleted_checkpoints: number;
    deleted_observations: number;
    deleted_call_logs: number;
    deleted_call_log_rollups?: number;
    deleted_quota_months?: number;
    deleted_audit_logs: number;
    deleted_webhook_deliveries: number;
    deleted_rate_buckets: number;
    vacuum_executed: boolean;
    skipped?: boolean;
    timestamp: string;
}

export interface IControlPlaneRepository {
    // API Keys & Tenants
    verifyApiKeyByHash(
        keyHash: string
    ): Promise<ControlPlaneVerifiedKey | null> | ControlPlaneVerifiedKey | null;
    touchApiKeyLastUsed(keyId: string, usedAt: string): Promise<void> | void;
    insertApiKey(record: {
        id: string;
        tenant_id: string;
        key_hash: string;
        prefix: string;
        name: string;
        expires_at: string | null;
        scopes_json: string | null;
        created_at: string;
    }): Promise<void> | void;
    listApiKeys(tenant_id?: string): Promise<ControlPlaneApiKeyRow[]> | ControlPlaneApiKeyRow[];
    revokeApiKey(
        keyId: string
    ): Promise<{ revoked: boolean; key_hash?: string }> | { revoked: boolean; key_hash?: string };
    upsertTenant(record: {
        tenant_id: string;
        name: string;
        plan: "free" | "starter" | "pro" | "team";
        monthly_quota: number;
        created_at: string;
        email: string | null;
        notes: string | null;
    }): Promise<ControlPlaneTenantRecord> | ControlPlaneTenantRecord;
    updateTenant(
        tenant_id: string,
        fields: {
            status: "active" | "suspended";
            plan: "free" | "starter" | "pro" | "team";
            monthly_quota: number;
            notes: string | null;
            email: string | null;
        }
    ): Promise<ControlPlaneTenantRecord | null> | ControlPlaneTenantRecord | null;
    deleteTenantCascade(tenant_id: string): Promise<boolean> | boolean;
    getTenant(tenant_id: string): Promise<ControlPlaneTenantRecord | null> | ControlPlaneTenantRecord | null;
    listTenants(): Promise<ControlPlaneTenantRecord[]> | ControlPlaneTenantRecord[];
    listDistinctProjectsForTenant?(tenant_id: string, limit?: number): Promise<string[]> | string[];

    // Rate Limit Buckets
    consumeRateLimitUnit(
        tenant_id: string,
        windowStart: number,
        units: number,
        perMinuteLimit: number
    ): Promise<{ allowed: boolean; countAfter: number }> | { allowed: boolean; countAfter: number };
    consumeMonthlyQuotaUnit?(
        tenant_id: string,
        monthKey: string,
        units: number,
        monthlyQuota: number
    ): Promise<{ allowed: boolean; countAfter: number }> | { allowed: boolean; countAfter: number };
    clearRateLimitBuckets(): Promise<void> | void;

    // Call Logs & Analytics
    insertCallLog(entry: ControlPlaneCallLogInput): Promise<void> | void;
    getMonthlyCallCount(tenant_id: string, month_key: string): Promise<number> | number;
    getUsageStats(
        tenant_id: string,
        month_key: string
    ): Promise<ControlPlaneUsageStats> | ControlPlaneUsageStats;
    getAllTenantsStats(
        month_key: string
    ): Promise<{ tenant_id: string; total_calls: number }[]> | { tenant_id: string; total_calls: number }[];
    getMonthlyUsageSummary(
        month_key: string
    ):
        | Promise<{ total_calls_this_month: number; active_tenants_this_month: number }>
        | { total_calls_this_month: number; active_tenants_this_month: number };

    // Webhooks & Deliveries
    insertWebhook(record: {
        id: string;
        tenant_id: string;
        url: string;
        secret: string;
        events_json: string;
        created_at: string;
    }): Promise<void> | void;
    listWebhooks(tenant_id?: string): Promise<ControlPlaneWebhookRow[]> | ControlPlaneWebhookRow[];
    deleteWebhook(hookId: string): Promise<boolean> | boolean;
    insertWebhookDelivery(record: ControlPlaneWebhookDelivery): Promise<void> | void;
    listWebhookDeliveries(
        tenant_id?: string,
        limit?: number
    ): Promise<ControlPlaneWebhookDelivery[]> | ControlPlaneWebhookDelivery[];

    // Admin Audit Logs
    insertAdminAuditLog(record: ControlPlaneAuditLog): Promise<void> | void;
    listAdminAuditLogs(opts: {
        limit: number;
        action?: string;
        tenant_id?: string;
        since?: string;
    }): Promise<ControlPlaneAuditLog[]> | ControlPlaneAuditLog[];

    // Retention Maintenance
    runMaintenance(cutoffs: {
        sessionCutoff: string;
        callLogCutoff: string;
        auditCutoff: string;
        rateBucketCutoffMs: number;
        rollupCutoffHour?: string;
        quotaCutoffMonth?: string;
    }): Promise<ControlPlaneMaintenanceResult> | ControlPlaneMaintenanceResult;
}
