// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP v4.0.0 — SQLite Repository Implementation
 *
 * Implements ICircuitBreakerRepository, IBaselineRepository, and ICausalTraceRepository
 * using better-sqlite3 WAL mode + in-memory L1 cache.
 */

import crypto from "node:crypto";
import db from "../db/schema.js";
import type { CircuitRow, BaselineRow, ObservationRow, CheckpointEntry } from "../types/index.js";
import {
    CircuitLimitError,
    BaselineLimitError,
    type ICircuitBreakerRepository,
    IBaselineRepository,
    ICausalTraceRepository,
    IControlPlaneRepository,
    ControlPlaneTenantRecord,
    ControlPlaneApiKeyRow,
    ControlPlaneVerifiedKey,
    ControlPlaneCallLogInput,
    ControlPlaneUsageStats,
    ControlPlaneWebhookRow,
    ControlPlaneWebhookDelivery,
    ControlPlaneAuditLog,
    ControlPlaneMaintenanceResult,
    QueryHistoryOptions,
    QueryHistoryResult,
    AtomicCircuitRecordParams,
    AtomicCircuitRecordResult,
    AtomicCircuitTransitionResult,
    AtomicCircuitResetResult,
    AtomicBaselineUpdateParams,
    AtomicBaselineUpdateResult,
} from "./interfaces.js";
import { getTenantContext, resolveTenantScope } from "../utils/auth.js";
import {
    getMaxCheckpointsPerSession,
    getMaxCheckpointsPerTenant,
    recordSessionEviction,
} from "../utils/storage.js";
import {
    AUDIT_CHAIN_GENESIS,
    buildAuditChainCheckpoint,
    computeAuditEntryHash,
    resolveAuditCheckpointKey,
    type AuditChainCheckpoint,
} from "../utils/auditHash.js";
import { computeNextCircuitRow } from "../utils/circuitStore.js";
import { computeNextBaselineRow } from "../utils/metricStore.js";
import { parseEnvInt, normalizeRegisteredToolName } from "../utils/validation.js";
import {
    LATENCY_HISTOGRAM_COLUMNS,
    LATENCY_HISTOGRAM_SUM_SELECT_SQL,
    LATENCY_HISTOGRAM_UPSERT_UPDATE_SQL,
    buildHistogramInsertVector,
    computeHistogramPercentile,
    extractHistogramCounts,
} from "../utils/latencyHistogram.js";
import { shouldPersistRawCallLog } from "../utils/callLogger.js";
import { computeQuotaCutoffMonth } from "../utils/maintenance.js";

const MAX_CACHE_SIZE = 10_000;
const MAINTENANCE_BATCH_SIZE = 5_000;
const BUSY_WAIT_BUFFER = new Int32Array(new SharedArrayBuffer(4));

/** Retries synchronous SQLite operations when transient SQLITE_BUSY contention occurs. */
export function withSqliteBusyRetry<T>(fn: () => T, maxRetries: number = 3, baseDelayMs: number = 15): T {
    let attempt = 0;
    while (true) {
        try {
            return fn();
        } catch (err: unknown) {
            const code =
                typeof err === "object" && err !== null && "code" in err
                    ? (err as { code?: string }).code
                    : undefined;
            if (code !== "SQLITE_BUSY" || attempt >= maxRetries) {
                throw err;
            }
            const expDelayMs = baseDelayMs * Math.pow(2, attempt);
            const jitterMs = Math.floor(Math.random() * Math.max(1, baseDelayMs));
            const delayMs = Math.min(200, Math.max(1, expDelayMs + jitterMs));
            Atomics.wait(BUSY_WAIT_BUFFER, 0, 0, delayMs);
            attempt++;
        }
    }
}

function deleteInBatches(table: string, predicateSql: string, cutoff: string | number): number {
    const stmt = db.prepare(
        `DELETE FROM ${table} WHERE rowid IN (SELECT rowid FROM ${table} WHERE ${predicateSql} LIMIT ?)`
    );
    let total = 0;
    while (true) {
        const res = withSqliteBusyRetry(() =>
            db.transaction(() => stmt.run(cutoff, MAINTENANCE_BATCH_SIZE))()
        );
        total += res.changes;
        if (res.changes < MAINTENANCE_BATCH_SIZE) break;
    }
    return total;
}

// ===========================================================================
// 1. SqliteCircuitBreakerRepository
// ===========================================================================

export class SqliteCircuitBreakerRepository implements ICircuitBreakerRepository {
    private cache = new Map<string, CircuitRow | null>();

    private stmtGet = db.prepare<[string, string, string], CircuitRow>(
        "SELECT * FROM circuit_breakers WHERE tenant_id = ? AND project_id = ? AND name = ?"
    );
    private stmtGetAll = db.prepare<[string, string], CircuitRow>(
        "SELECT * FROM circuit_breakers WHERE tenant_id = ? AND project_id = ? ORDER BY name ASC"
    );
    private stmtDelete = db.prepare<[string, string, string]>(
        "DELETE FROM circuit_breakers WHERE tenant_id = ? AND project_id = ? AND name = ?"
    );
    private stmtCountByTenant = db.prepare<[string], { cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM circuit_breakers WHERE tenant_id = ?"
    );

    private getCacheKey(tid: string, pid: string, name: string): string {
        return `${tid}:${pid}:${name}`;
    }

    private setCached(key: string, row: CircuitRow | null): void {
        if (this.cache.size >= MAX_CACHE_SIZE && !this.cache.has(key)) {
            const oldest = this.cache.keys().next().value;
            if (oldest) this.cache.delete(oldest);
        }
        this.cache.set(key, row);
    }

    private stmtUpsert = db.prepare<CircuitRow>(`
        INSERT INTO circuit_breakers
            (tenant_id, project_id, name, state, failure_count, success_count, half_open_success_count,
             last_failure_at, last_success_at, opened_at, half_opened_at, last_error, last_response_time_ms, updated_at)
        VALUES
            (@tenant_id, @project_id, @name, @state, @failure_count, @success_count, @half_open_success_count,
             @last_failure_at, @last_success_at, @opened_at, @half_opened_at, @last_error, @last_response_time_ms, @updated_at)
        ON CONFLICT(tenant_id, project_id, name) DO UPDATE SET
            state                   = excluded.state,
            failure_count           = excluded.failure_count,
            success_count           = excluded.success_count,
            half_open_success_count = excluded.half_open_success_count,
            last_failure_at         = excluded.last_failure_at,
            last_success_at         = excluded.last_success_at,
            opened_at               = excluded.opened_at,
            half_opened_at          = excluded.half_opened_at,
            last_error              = excluded.last_error,
            last_response_time_ms   = excluded.last_response_time_ms,
            updated_at              = excluded.updated_at
    `);

    clearCache(): void {
        this.cache.clear();
    }

    get(name: string, tenantId?: string, projectId?: string): CircuitRow | undefined {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const key = this.getCacheKey(tid, pid, name);

        if (this.cache.has(key)) {
            return this.cache.get(key) ?? undefined;
        }

        const row = this.stmtGet.get(tid, pid, name);
        this.setCached(key, row ?? null);
        return row;
    }

    upsert(name: string, data: Partial<CircuitRow>, tenantId?: string, projectId?: string): void {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const key = this.getCacheKey(tid, pid, name);
        const now = new Date().toISOString();

        const tx = db.transaction(() => {
            const existing = this.stmtGet.get(tid, pid, name);
            if (!existing) {
                const maxCircuits = parseEnvInt("MAX_CIRCUITS_PER_TENANT", 1000, 1);
                const { cnt } = this.stmtCountByTenant.get(tid) ?? { cnt: 0 };
                if (cnt >= maxCircuits) {
                    throw new CircuitLimitError(tid, maxCircuits);
                }
            }
            const merged: CircuitRow = Object.assign(
                {
                    tenant_id: tid,
                    project_id: pid,
                    name,
                    state: "CLOSED" as const,
                    failure_count: 0,
                    success_count: 0,
                    half_open_success_count: 0,
                    last_failure_at: null,
                    last_success_at: null,
                    opened_at: null,
                    half_opened_at: null,
                    last_error: null,
                    last_response_time_ms: null,
                    updated_at: now,
                },
                existing ?? {},
                data,
                { updated_at: now, tenant_id: tid, project_id: pid }
            );

            this.stmtUpsert.run(merged);
            this.setCached(key, merged);
        });
        tx();
    }

    recordResultAtomic(params: AtomicCircuitRecordParams): AtomicCircuitRecordResult {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(params.tenantId, params.projectId);
        const key = this.getCacheKey(tid, pid, params.name);

        const tx = db.transaction(() => {
            const existing = this.stmtGet.get(tid, pid, params.name);
            if (!existing) {
                const maxCircuits = parseEnvInt("MAX_CIRCUITS_PER_TENANT", 1000, 1);
                const { cnt } = this.stmtCountByTenant.get(tid) ?? { cnt: 0 };
                if (cnt >= maxCircuits) {
                    throw new CircuitLimitError(tid, maxCircuits);
                }
            }
            const result = computeNextCircuitRow(existing, {
                tenant_id: tid,
                project_id: pid,
                name: params.name,
                success: params.success,
                error_message: params.error_message,
                response_time_ms: params.response_time_ms,
                failureThreshold: params.failureThreshold,
                successThreshold: params.successThreshold,
            });
            this.stmtUpsert.run(result.row);
            this.setCached(key, result.row);
            return result;
        });

        return tx();
    }

    tryTransitionOpenToHalfOpen(
        name: string,
        cooldownSeconds: number,
        tenantId?: string,
        projectId?: string
    ): AtomicCircuitTransitionResult {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const key = this.getCacheKey(tid, pid, name);

        const tx = db.transaction(() => {
            const existing = this.stmtGet.get(tid, pid, name);
            if (!existing || existing.state !== "OPEN" || !existing.opened_at) {
                this.setCached(key, existing ?? null);
                return { transitioned: false, row: existing };
            }
            const elapsedSeconds = (Date.now() - new Date(existing.opened_at).getTime()) / 1000;
            if (elapsedSeconds < cooldownSeconds) {
                this.setCached(key, existing);
                return { transitioned: false, row: existing };
            }
            const now = new Date().toISOString();
            const updated: CircuitRow = {
                ...existing,
                state: "HALF_OPEN",
                half_opened_at: now,
                half_open_success_count: 0,
                updated_at: now,
            };
            this.stmtUpsert.run(updated);
            this.setCached(key, updated);
            return { transitioned: true, row: updated };
        });

        return tx();
    }

    tryRecoverStaleHalfOpen(
        name: string,
        halfOpenTimeoutSeconds: number,
        tenantId?: string,
        projectId?: string
    ): AtomicCircuitTransitionResult {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const key = this.getCacheKey(tid, pid, name);

        const tx = db.transaction(() => {
            const existing = this.stmtGet.get(tid, pid, name);
            if (!existing || existing.state !== "HALF_OPEN" || !existing.half_opened_at) {
                this.setCached(key, existing ?? null);
                return { transitioned: false, row: existing };
            }
            const elapsedSeconds = (Date.now() - new Date(existing.half_opened_at).getTime()) / 1000;
            if (elapsedSeconds < halfOpenTimeoutSeconds) {
                this.setCached(key, existing);
                return { transitioned: false, row: existing };
            }
            const now = new Date().toISOString();
            const updated: CircuitRow = {
                ...existing,
                state: "OPEN",
                opened_at: now,
                half_opened_at: null,
                half_open_success_count: 0,
                updated_at: now,
            };
            this.stmtUpsert.run(updated);
            this.setCached(key, updated);
            return { transitioned: true, row: updated };
        });

        return tx();
    }

    resetCircuit(
        name: string,
        resetCounters: boolean = false,
        tenantId?: string,
        projectId?: string
    ): AtomicCircuitResetResult {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const key = this.getCacheKey(tid, pid, name);

        const tx = db.transaction(() => {
            const existing = this.stmtGet.get(tid, pid, name);
            if (!existing) {
                this.cache.delete(key);
                return { found: false };
            }
            const now = new Date().toISOString();
            const updated: CircuitRow = {
                ...existing,
                state: "CLOSED",
                failure_count: 0,
                half_open_success_count: 0,
                ...(resetCounters ? { success_count: 0 } : {}),
                opened_at: null,
                half_opened_at: null,
                last_error: null,
                updated_at: now,
            };
            this.stmtUpsert.run(updated);
            this.setCached(key, updated);
            return {
                found: true,
                previousState: existing.state,
                row: updated,
            };
        });

        return tx();
    }

    getAll(tenantId?: string, projectId?: string): CircuitRow[] {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        return this.stmtGetAll.all(tid, pid);
    }

    getAllAcrossTenants(tenantId?: string, projectId?: string): CircuitRow[] {
        if (tenantId && tenantId !== "all") {
            if (projectId) {
                return this.stmtGetAll.all(tenantId, projectId);
            }
            return db
                .prepare(
                    "SELECT * FROM circuit_breakers WHERE tenant_id = ? ORDER BY project_id ASC, name ASC"
                )
                .all(tenantId) as CircuitRow[];
        }
        return db
            .prepare("SELECT * FROM circuit_breakers ORDER BY tenant_id ASC, project_id ASC, name ASC")
            .all() as CircuitRow[];
    }

    getStateCounts(): { state: string; cnt: number }[] {
        try {
            return db.prepare("SELECT state, COUNT(*) as cnt FROM circuit_breakers GROUP BY state").all() as {
                state: string;
                cnt: number;
            }[];
        } catch {
            return [];
        }
    }

    delete(name: string, tenantId?: string, projectId?: string): void {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const key = this.getCacheKey(tid, pid, name);

        this.cache.delete(key);
        this.stmtDelete.run(tid, pid, name);
    }
}

// ===========================================================================
// 2. SqliteBaselineRepository
// ===========================================================================

export class SqliteBaselineRepository implements IBaselineRepository {
    private cache = new Map<string, BaselineRow | null>();

    private stmtInsertObs = db.prepare<{
        tenant_id: string;
        project_id: string;
        metric_name: string;
        value: number;
        recorded_at: string;
    }>(`
        INSERT INTO metric_observations (tenant_id, project_id, metric_name, value, recorded_at)
        VALUES (@tenant_id, @project_id, @metric_name, @value, @recorded_at)
    `);

    private stmtGetBaseline = db.prepare<[string, string, string], BaselineRow>(
        "SELECT * FROM metric_baselines WHERE tenant_id = ? AND project_id = ? AND metric_name = ?"
    );

    private stmtGetRecentObs = db.prepare<[string, string, string, number], ObservationRow>(`
        SELECT * FROM metric_observations
        WHERE tenant_id = ? AND project_id = ? AND metric_name = ?
        ORDER BY recorded_at DESC
        LIMIT ?
    `);

    private stmtCountObs = db.prepare<[string, string, string], { count: number }>(
        "SELECT COUNT(*) AS count FROM metric_observations WHERE tenant_id = ? AND project_id = ? AND metric_name = ?"
    );
    private stmtTrimObs = db.prepare<[string, string, string, number]>(
        "DELETE FROM metric_observations WHERE id IN (SELECT id FROM metric_observations WHERE tenant_id = ? AND project_id = ? AND metric_name = ? ORDER BY id DESC LIMIT -1 OFFSET ?)"
    );
    private stmtTrimObsTenant = db.prepare<[string, number]>(
        "DELETE FROM metric_observations WHERE id IN (SELECT id FROM metric_observations WHERE tenant_id = ? ORDER BY id DESC LIMIT -1 OFFSET ?)"
    );

    private trimObservations(tid: string, pid: string, metricName: string): void {
        const cap = parseEnvInt("MAX_OBSERVATIONS_PER_METRIC", 1000, 1);
        this.stmtTrimObs.run(tid, pid, metricName, cap);
        const tenantCap = parseEnvInt("MAX_OBSERVATIONS_PER_TENANT", 5000, 1);
        this.stmtTrimObsTenant.run(tid, tenantCap);
    }

    private getCacheKey(tid: string, pid: string, name: string): string {
        return `${tid}:${pid}:${name}`;
    }

    clearCache(): void {
        this.cache.clear();
    }

    recordObservation(metricName: string, value: number, tenantId?: string, projectId?: string): void {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);

        withSqliteBusyRetry(() =>
            db.transaction(() => {
                this.stmtInsertObs.run({
                    tenant_id: tid,
                    project_id: pid,
                    metric_name: metricName,
                    value,
                    recorded_at: new Date().toISOString(),
                });
                this.trimObservations(tid, pid, metricName);
            })()
        );
    }

    get(metricName: string, tenantId?: string, projectId?: string): BaselineRow | undefined {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const key = this.getCacheKey(tid, pid, metricName);

        if (this.cache.has(key)) {
            return this.cache.get(key) ?? undefined;
        }

        const row = this.stmtGetBaseline.get(tid, pid, metricName);

        if (this.cache.size >= MAX_CACHE_SIZE) {
            const oldest = this.cache.keys().next().value;
            if (oldest) this.cache.delete(oldest);
        }

        this.cache.set(key, row ?? null);
        return row;
    }

    private stmtCountBaselinesByTenant = db.prepare<[string], { cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM metric_baselines WHERE tenant_id = ?"
    );

    private stmtUpsertBaseline = db.prepare<BaselineRow>(`
        INSERT INTO metric_baselines
            (tenant_id, project_id, metric_name, ema_mean, ema_variance, observation_count,
             status, winsorized_count, outlier_window, first_observed_at, last_observed_at, window_size, updated_at)
        VALUES
            (@tenant_id, @project_id, @metric_name, @ema_mean, @ema_variance, @observation_count,
             @status, @winsorized_count, @outlier_window, @first_observed_at, @last_observed_at, @window_size, @updated_at)
        ON CONFLICT(tenant_id, project_id, metric_name) DO UPDATE SET
            ema_mean          = excluded.ema_mean,
            ema_variance      = excluded.ema_variance,
            observation_count = excluded.observation_count,
            status            = excluded.status,
            winsorized_count  = excluded.winsorized_count,
            outlier_window    = excluded.outlier_window,
            last_observed_at  = excluded.last_observed_at,
            window_size       = excluded.window_size,
            updated_at        = excluded.updated_at
    `);

    private setCachedBaseline(key: string, row: BaselineRow | null): void {
        if (this.cache.size >= MAX_CACHE_SIZE && !this.cache.has(key)) {
            const oldest = this.cache.keys().next().value;
            if (oldest) this.cache.delete(oldest);
        }
        this.cache.set(key, row);
    }

    upsert(metricName: string, data: Partial<BaselineRow>, tenantId?: string, projectId?: string): void {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const key = this.getCacheKey(tid, pid, metricName);
        const now = new Date().toISOString();

        const tx = db.transaction(() => {
            const existing = this.stmtGetBaseline.get(tid, pid, metricName);
            if (!existing) {
                const maxBaselines = parseEnvInt("MAX_BASELINES_PER_TENANT", 1000, 1);
                const { cnt } = this.stmtCountBaselinesByTenant.get(tid) ?? { cnt: 0 };
                if (cnt >= maxBaselines) {
                    throw new BaselineLimitError(tid, maxBaselines);
                }
            }

            const merged: BaselineRow = Object.assign(
                {
                    tenant_id: tid,
                    project_id: pid,
                    metric_name: metricName,
                    ema_mean: 0,
                    ema_variance: 0,
                    observation_count: 0,
                    status: "learning" as const,
                    winsorized_count: 0,
                    outlier_window: "",
                    first_observed_at: now,
                    last_observed_at: now,
                    window_size: 20,
                    updated_at: now,
                },
                existing ?? {},
                data,
                { updated_at: now, tenant_id: tid, project_id: pid }
            );

            this.stmtUpsertBaseline.run({
                ...merged,
                outlier_window: merged.outlier_window ?? "",
            });
            this.setCachedBaseline(key, merged);
        });
        tx();
    }

    recordAndUpdateBaselineAtomic(params: AtomicBaselineUpdateParams): AtomicBaselineUpdateResult {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(params.tenantId, params.projectId);
        const key = this.getCacheKey(tid, pid, params.metricName);

        const tx = db.transaction(() => {
            const existing = this.stmtGetBaseline.get(tid, pid, params.metricName);
            if (!existing) {
                const maxBaselines = parseEnvInt("MAX_BASELINES_PER_TENANT", 1000, 1);
                const { cnt } = this.stmtCountBaselinesByTenant.get(tid) ?? { cnt: 0 };
                if (cnt >= maxBaselines) {
                    throw new BaselineLimitError(tid, maxBaselines);
                }
            }
            const now = new Date().toISOString();
            this.stmtInsertObs.run({
                tenant_id: tid,
                project_id: pid,
                metric_name: params.metricName,
                value: params.value,
                recorded_at: now,
            });
            this.trimObservations(tid, pid, params.metricName);
            const result = computeNextBaselineRow(existing, {
                ...params,
                tenant_id: tid,
                project_id: pid,
                now,
            });
            this.stmtUpsertBaseline.run(result.row);
            this.setCachedBaseline(key, result.row);
            return result;
        });

        return withSqliteBusyRetry(() => tx());
    }

    reset(metricName: string, hardDelete: boolean = false, tenantId?: string, projectId?: string): void {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const key = this.getCacheKey(tid, pid, metricName);

        db.prepare(
            "DELETE FROM metric_observations WHERE tenant_id = ? AND project_id = ? AND metric_name = ?"
        ).run(tid, pid, metricName);

        if (hardDelete) {
            this.cache.delete(key);
            db.prepare(
                "DELETE FROM metric_baselines WHERE tenant_id = ? AND project_id = ? AND metric_name = ?"
            ).run(tid, pid, metricName);
        } else {
            const existing = this.get(metricName, tid, pid);
            if (existing) {
                const now = new Date().toISOString();
                const resetRow: BaselineRow = {
                    ...existing,
                    ema_mean: 0,
                    ema_variance: 0,
                    observation_count: 0,
                    status: "learning",
                    winsorized_count: 0,
                    outlier_window: "",
                    updated_at: now,
                };
                this.cache.set(key, resetRow);
            }
            const now = new Date().toISOString();
            db.prepare(
                `
                UPDATE metric_baselines
                SET ema_mean = 0, ema_variance = 0, observation_count = 0, status = 'learning', winsorized_count = 0, outlier_window = '', updated_at = ?
                WHERE tenant_id = ? AND project_id = ? AND metric_name = ?
            `
            ).run(now, tid, pid, metricName);
        }
    }

    getRecentObservations(
        metricName: string,
        limit: number,
        tenantId?: string,
        projectId?: string
    ): ObservationRow[] {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        return this.stmtGetRecentObs.all(tid, pid, metricName, limit);
    }

    getObservationCount(metricName: string, tenantId?: string, projectId?: string): number {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const row = this.stmtCountObs.get(tid, pid, metricName);
        return row?.count ?? 0;
    }

    getStats(
        tenantId?: string,
        projectId?: string
    ): { total_metrics_tracked: number; confident_baselines: number } {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);

        const row = db
            .prepare<[string, string], { total: number; confident: number }>(
                `SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN observation_count >= window_size THEN 1 ELSE 0 END) AS confident
                FROM metric_baselines
                WHERE tenant_id = ? AND project_id = ?`
            )
            .get(tid, pid);

        return {
            total_metrics_tracked: row?.total ?? 0,
            confident_baselines: row?.confident ?? 0,
        };
    }
}

// ===========================================================================
// 3. SqliteCausalTraceRepository
// ===========================================================================

interface CheckpointRow {
    checkpoint_id: string;
    tenant_id: string;
    project_id: string;
    session_id: string;
    parent_checkpoint_id: string | null;
    checkpoint_type: string;
    tool_name: string | null;
    status: string | null;
    content: string;
    metadata_json: string | null;
    tags_json: string | null;
    payload_json: string | null;
    created_at: string;
}

function parseParentEvicted(payloadJson: string | null | undefined): boolean {
    if (!payloadJson) return false;
    try {
        const parsed = JSON.parse(payloadJson);
        return Boolean(parsed && typeof parsed === "object" && parsed.parent_evicted === true);
    } catch {
        return false;
    }
}

function mapRowToEntry(row: CheckpointRow): CheckpointEntry {
    let metadata: Record<string, unknown> | undefined;
    let tags: string[] | undefined;

    if (row.metadata_json) {
        try {
            metadata = JSON.parse(row.metadata_json);
        } catch {
            /* ignore */
        }
    }
    if (row.tags_json) {
        try {
            tags = JSON.parse(row.tags_json);
        } catch {
            /* ignore */
        }
    }
    const parentEvicted = parseParentEvicted(row.payload_json);

    return {
        id: row.checkpoint_id,
        session_id: row.session_id,
        checkpoint_type: row.checkpoint_type as CheckpointEntry["checkpoint_type"],
        ...(row.tool_name ? { tool_name: row.tool_name } : {}),
        ...(row.status ? { status: row.status } : {}),
        content: row.content,
        metadata,
        tags,
        parent_checkpoint_id: row.parent_checkpoint_id,
        ...(parentEvicted ? { parent_evicted: true } : {}),
        created_at: row.created_at,
    };
}

export class SqliteCausalTraceRepository implements ICausalTraceRepository {
    private stmtCount = db.prepare(
        `SELECT COUNT(*) AS count FROM session_checkpoints WHERE tenant_id = ? AND project_id = ? AND session_id = ?`
    );
    private stmtInsert = db.prepare(`
        INSERT INTO session_checkpoints (
            checkpoint_id, tenant_id, project_id, session_id, parent_checkpoint_id,
            checkpoint_type, tool_name, status, content, metadata_json, tags_json,
            payload_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    private stmtReadAll = db.prepare(
        `SELECT * FROM session_checkpoints WHERE tenant_id = ? AND project_id = ? AND session_id = ? ORDER BY created_at ASC`
    );
    private stmtStats = db.prepare(
        `SELECT COUNT(DISTINCT session_id) AS total_sessions, COUNT(*) AS total_checkpoints FROM session_checkpoints WHERE tenant_id = ? AND project_id = ?`
    );
    private stmtSelectEvictedSession = db.prepare<
        [string, string, string, number],
        { checkpoint_id: string }
    >(
        `SELECT checkpoint_id FROM session_checkpoints WHERE tenant_id = ? AND project_id = ? AND session_id = ? ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?`
    );
    private stmtCountTenantCheckpoints = db.prepare<[string], { count: number }>(
        `SELECT COUNT(*) AS count FROM session_checkpoints WHERE tenant_id = ?`
    );
    private stmtListTenantSessionsOldest = db.prepare<
        [string, string, string],
        { project_id: string; session_id: string; last_at: string; cnt: number }
    >(`
        SELECT project_id, session_id, MAX(created_at) AS last_at, COUNT(*) AS cnt
        FROM session_checkpoints
        WHERE tenant_id = ?
        GROUP BY project_id, session_id
        ORDER BY (CASE WHEN project_id = ? AND session_id = ? THEN 1 ELSE 0 END) ASC, last_at ASC
    `);
    private stmtDeleteWholeSession = db.prepare<[string, string, string]>(
        `DELETE FROM session_checkpoints WHERE tenant_id = ? AND project_id = ? AND session_id = ?`
    );
    private stmtCheckpointExists = db.prepare<[string, string, string, string], { found: number }>(
        `SELECT 1 AS found FROM session_checkpoints WHERE checkpoint_id = ? AND tenant_id = ? AND project_id = ? AND session_id = ? LIMIT 1`
    );

    private evictOldestFromSession(tid: string, pid: string, sessionId: string, keepCount: number): number {
        const evictedRows = this.stmtSelectEvictedSession.all(tid, pid, sessionId, keepCount);
        if (evictedRows.length === 0) return 0;

        for (let i = 0; i < evictedRows.length; i += 500) {
            const chunk = evictedRows.slice(i, i + 500).map((r) => r.checkpoint_id);
            const ph = chunk.map(() => "?").join(",");
            const children = db
                .prepare(
                    `SELECT checkpoint_id, payload_json FROM session_checkpoints WHERE tenant_id = ? AND project_id = ? AND parent_checkpoint_id IN (${ph})`
                )
                .all(tid, pid, ...chunk) as Array<{ checkpoint_id: string; payload_json: string | null }>;
            for (const child of children) {
                let payloadObj: Record<string, unknown> = {};
                if (child.payload_json) {
                    try {
                        const parsed = JSON.parse(child.payload_json);
                        if (parsed && typeof parsed === "object") payloadObj = parsed;
                    } catch {
                        /* ignore */
                    }
                }
                payloadObj.parent_evicted = true;
                db.prepare(`UPDATE session_checkpoints SET payload_json = ? WHERE checkpoint_id = ?`).run(
                    JSON.stringify(payloadObj),
                    child.checkpoint_id
                );
            }
            db.prepare(`DELETE FROM session_checkpoints WHERE checkpoint_id IN (${ph})`).run(...chunk);
        }

        recordSessionEviction(tid, pid, sessionId);
        return evictedRows.length;
    }

    async append<T extends object>(
        sessionId: string,
        record: T,
        tenantId?: string,
        projectId?: string
    ): Promise<void> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const entry = record as Partial<CheckpointEntry> & { checkpoint_id?: string; payload?: unknown };
        const checkpointId = entry.id || entry.checkpoint_id || crypto.randomUUID();
        const sessionCap = getMaxCheckpointsPerSession();
        const tenantCap = getMaxCheckpointsPerTenant();

        const insertTx = db.transaction(() => {
            const countRow = this.stmtCount.get(tid, pid, sessionId) as { count: number };

            this.stmtInsert.run(
                checkpointId,
                tid,
                pid,
                sessionId,
                entry.parent_checkpoint_id ?? null,
                entry.checkpoint_type ?? "reasoning",
                entry.tool_name ?? null,
                entry.status ?? null,
                entry.content ?? "",
                entry.metadata ? JSON.stringify(entry.metadata) : null,
                entry.tags ? JSON.stringify(entry.tags) : null,
                entry.payload ? JSON.stringify(entry.payload) : null,
                entry.created_at ?? new Date().toISOString()
            );

            if (countRow.count + 1 > sessionCap) {
                this.evictOldestFromSession(tid, pid, sessionId, sessionCap);
            }

            let remaining = this.stmtCountTenantCheckpoints.get(tid)?.count ?? 0;
            if (remaining > tenantCap) {
                const sessions = this.stmtListTenantSessionsOldest.all(tid, pid, sessionId);
                for (const sess of sessions) {
                    if (remaining <= tenantCap) break;
                    if (sess.project_id === pid && sess.session_id === sessionId) {
                        this.evictOldestFromSession(tid, pid, sessionId, tenantCap);
                        break;
                    }
                    const delRes = this.stmtDeleteWholeSession.run(tid, sess.project_id, sess.session_id);
                    if (delRes.changes > 0) {
                        recordSessionEviction(tid, sess.project_id, sess.session_id);
                        remaining -= Number(sess.cnt);
                    }
                }
            }
        });

        withSqliteBusyRetry(() => insertTx());
    }

    async readAll<T = CheckpointEntry>(
        sessionId: string,
        tenantId?: string,
        projectId?: string
    ): Promise<T[]> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const rows = this.stmtReadAll.all(tid, pid, sessionId) as CheckpointRow[];
        return rows.map((r) => mapRowToEntry(r) as unknown as T);
    }

    queryHistory(options: QueryHistoryOptions): QueryHistoryResult {
        const ctx = getTenantContext();
        const tid = options.tenant_id ?? ctx.tenant_id;
        const pid = options.project_id ?? ctx.project_id;
        const {
            session_id,
            limit = 50,
            offset = 0,
            checkpoint_type,
            since_timestamp,
            until_timestamp,
            tags,
            tag_match = "all",
        } = options;

        let whereClause = `WHERE tenant_id = ? AND project_id = ? AND session_id = ?`;
        const params: unknown[] = [tid, pid, session_id];

        if (checkpoint_type) {
            whereClause += ` AND checkpoint_type = ?`;
            params.push(checkpoint_type);
        }
        if (since_timestamp) {
            whereClause += ` AND created_at >= ?`;
            params.push(since_timestamp);
        }
        if (until_timestamp) {
            whereClause += ` AND created_at <= ?`;
            params.push(until_timestamp);
        }

        // Push LIMIT/OFFSET down to SQL whenever tag filtering is not requested.
        if (!tags || tags.length === 0) {
            const countRow = db
                .prepare(`SELECT COUNT(*) AS count FROM session_checkpoints ${whereClause}`)
                .get(...params) as { count: number };
            const totalFound = countRow?.count ?? 0;

            let rows: CheckpointRow[];
            if (offset > 0) {
                rows = db
                    .prepare(
                        `SELECT * FROM session_checkpoints ${whereClause} ORDER BY created_at ASC, rowid ASC LIMIT ? OFFSET ?`
                    )
                    .all(...params, limit, offset) as CheckpointRow[];
            } else {
                rows = db
                    .prepare(
                        `SELECT * FROM session_checkpoints ${whereClause} ORDER BY created_at DESC, rowid DESC LIMIT ?`
                    )
                    .all(...params, limit) as CheckpointRow[];
                rows.reverse();
            }

            const paginated = rows.map(mapRowToEntry);
            return {
                entries: paginated,
                totalFound,
                hasMore: offset > 0 ? offset + paginated.length < totalFound : totalFound > limit,
            };
        }

        const rows = db
            .prepare(`SELECT * FROM session_checkpoints ${whereClause} ORDER BY created_at ASC`)
            .all(...params) as CheckpointRow[];
        let entries = rows.map(mapRowToEntry);

        if (tag_match === "any") {
            entries = entries.filter((e) => e.tags && tags.some((t) => e.tags!.includes(t)));
        } else {
            entries = entries.filter((e) => e.tags && tags.every((t) => e.tags!.includes(t)));
        }

        const totalFound = entries.length;
        const paginated = offset > 0 ? entries.slice(offset, offset + limit) : entries.slice(-limit);

        return {
            entries: paginated,
            totalFound,
            hasMore: offset > 0 ? offset + paginated.length < totalFound : totalFound > limit,
        };
    }

    getLineageForFailures(
        sessionId: string,
        failedCheckpointIds: string[],
        tenantId?: string,
        projectId?: string
    ): CheckpointEntry[] {
        if (failedCheckpointIds.length === 0) return [];
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);

        const placeholders = failedCheckpointIds.map(() => "?").join(",");
        const query = `
            WITH RECURSIVE lineage(checkpoint_id, parent_checkpoint_id, depth) AS (
                SELECT checkpoint_id, parent_checkpoint_id, 0
                FROM session_checkpoints
                WHERE checkpoint_id IN (${placeholders}) AND tenant_id = ? AND project_id = ? AND session_id = ?

                UNION

                SELECT c.checkpoint_id, c.parent_checkpoint_id, l.depth + 1
                FROM session_checkpoints c
                JOIN lineage l ON c.checkpoint_id = l.parent_checkpoint_id
                WHERE l.parent_checkpoint_id IS NOT NULL AND l.depth < 100 AND c.tenant_id = ? AND c.project_id = ? AND c.session_id = ?
            )
            SELECT DISTINCT c.* FROM session_checkpoints c
            JOIN lineage l ON c.checkpoint_id = l.checkpoint_id
            ORDER BY c.created_at ASC
        `;

        const rows = db
            .prepare(query)
            .all(...failedCheckpointIds, tid, pid, sessionId, tid, pid, sessionId) as CheckpointRow[];
        return rows.map(mapRowToEntry);
    }

    async countRecords(sessionId: string, tenantId?: string, projectId?: string): Promise<number> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const row = this.stmtCount.get(tid, pid, sessionId) as { count: number };
        return row?.count ?? 0;
    }

    checkpointExists(
        sessionId: string,
        checkpointId: string,
        tenantId?: string,
        projectId?: string
    ): boolean {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        return Boolean(this.stmtCheckpointExists.get(checkpointId, tid, pid, sessionId));
    }

    async getStats(
        tenantId?: string,
        projectId?: string
    ): Promise<{ total_sessions: number; total_checkpoints: number }> {
        const { tenant_id: tid, project_id: pid } = resolveTenantScope(tenantId, projectId);
        const row = this.stmtStats.get(tid, pid) as { total_sessions: number; total_checkpoints: number };
        return {
            total_sessions: row?.total_sessions || 0,
            total_checkpoints: row?.total_checkpoints || 0,
        };
    }
}

// ===========================================================================
// 4. SqliteControlPlaneRepository
// ===========================================================================

export class SqliteControlPlaneRepository implements IControlPlaneRepository {
    private stmtInsertCall = db.prepare(`
        INSERT INTO call_logs (
            tenant_id, project_id, env, tool_name, success, response_time_ms, error_code, called_at, month_key
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    private stmtTrimCallLogsTenant = db.prepare<[string, number]>(
        "DELETE FROM call_logs WHERE id IN (SELECT id FROM call_logs WHERE tenant_id = ? ORDER BY id DESC LIMIT -1 OFFSET ?)"
    );

    private stmtUpsertCallRollup = db.prepare<unknown[]>(`
        INSERT INTO call_log_hourly_rollup (
            tenant_id, tool_name, hour, calls, errors, total_response_ms,
            ${LATENCY_HISTOGRAM_COLUMNS.join(", ")}
        )
        VALUES (?, ?, ?, 1, ?, ?, ${LATENCY_HISTOGRAM_COLUMNS.map(() => "?").join(", ")})
        ON CONFLICT(tenant_id, tool_name, hour) DO UPDATE SET
            calls = call_log_hourly_rollup.calls + 1,
            errors = call_log_hourly_rollup.errors + excluded.errors,
            total_response_ms = call_log_hourly_rollup.total_response_ms + excluded.total_response_ms,
            ${LATENCY_HISTOGRAM_UPSERT_UPDATE_SQL}
    `);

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

    verifyApiKeyByHash(keyHash: string): ControlPlaneVerifiedKey | null {
        const row = db
            .prepare(
                `
            SELECT k.id as key_id, k.tenant_id, t.plan, t.monthly_quota, t.status, k.expires_at, k.scopes_json
            FROM api_keys k
            JOIN tenants t ON k.tenant_id = t.tenant_id
            WHERE k.key_hash = ? AND k.is_active = 1 AND t.status = 'active'
        `
            )
            .get(keyHash) as ControlPlaneVerifiedKey | undefined;
        return row ?? null;
    }

    touchApiKeyLastUsed(keyId: string, usedAt: string): void {
        try {
            db.prepare("UPDATE api_keys SET last_used_at = ? WHERE id = ?").run(usedAt, keyId);
        } catch {
            /* non-fatal */
        }
    }

    insertApiKey(record: {
        id: string;
        tenant_id: string;
        key_hash: string;
        prefix: string;
        name: string;
        expires_at: string | null;
        scopes_json: string | null;
        created_at: string;
    }): void {
        db.prepare(
            `
            INSERT INTO api_keys (id, tenant_id, key_hash, prefix, name, is_active, expires_at, scopes_json, created_at)
            VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)
        `
        ).run(
            record.id,
            record.tenant_id,
            record.key_hash,
            record.prefix,
            record.name,
            record.expires_at,
            record.scopes_json,
            record.created_at
        );
    }

    listApiKeys(tenant_id?: string): ControlPlaneApiKeyRow[] {
        const rows = (
            tenant_id && tenant_id !== "all"
                ? db
                      .prepare(
                          `SELECT id, tenant_id, key_hash, prefix, name, is_active, expires_at, scopes_json, created_at, last_used_at FROM api_keys WHERE tenant_id = ? ORDER BY created_at DESC`
                      )
                      .all(tenant_id)
                : db
                      .prepare(
                          `SELECT id, tenant_id, key_hash, prefix, name, is_active, expires_at, scopes_json, created_at, last_used_at FROM api_keys ORDER BY created_at DESC`
                      )
                      .all()
        ) as {
            id: string;
            tenant_id: string;
            key_hash: string;
            prefix: string;
            name: string;
            is_active: number | boolean;
            expires_at: string | null;
            scopes_json: string | null;
            created_at: string;
            last_used_at: string | null;
        }[];
        return rows.map((r) => ({
            id: r.id,
            tenant_id: r.tenant_id,
            key_hash: r.key_hash,
            prefix: r.prefix,
            name: r.name,
            is_active: Boolean(r.is_active),
            expires_at: r.expires_at || null,
            scopes_json: r.scopes_json || null,
            created_at: r.created_at,
            last_used_at: r.last_used_at || null,
        }));
    }

    revokeApiKey(keyId: string): { revoked: boolean; key_hash?: string } {
        const existing = db.prepare("SELECT key_hash FROM api_keys WHERE id = ?").get(keyId) as
            { key_hash: string } | undefined;
        const result = db
            .prepare("UPDATE api_keys SET is_active = 0 WHERE id = ? AND is_active = 1")
            .run(keyId);
        return { revoked: result.changes > 0, key_hash: existing?.key_hash };
    }

    upsertTenant(record: {
        tenant_id: string;
        name: string;
        plan: "free" | "starter" | "pro" | "team";
        monthly_quota: number;
        created_at: string;
        email: string | null;
        notes: string | null;
    }): ControlPlaneTenantRecord {
        db.prepare(
            `
            INSERT INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at, email, notes)
            VALUES (?, ?, ?, ?, 'active', ?, ?, ?)
            ON CONFLICT(tenant_id) DO UPDATE SET
                name = excluded.name,
                plan = excluded.plan,
                monthly_quota = excluded.monthly_quota,
                email = COALESCE(excluded.email, tenants.email),
                notes = COALESCE(excluded.notes, tenants.notes)
        `
        ).run(
            record.tenant_id,
            record.name,
            record.plan,
            record.monthly_quota,
            record.created_at,
            record.email,
            record.notes
        );
        return this.getTenant(record.tenant_id)!;
    }

    updateTenant(
        tenant_id: string,
        fields: {
            status: "active" | "suspended";
            plan: "free" | "starter" | "pro" | "team";
            monthly_quota: number;
            notes: string | null;
            email: string | null;
        }
    ): ControlPlaneTenantRecord | null {
        const res = db
            .prepare(
                `
            UPDATE tenants
            SET status = ?, plan = ?, monthly_quota = ?, notes = ?, email = ?
            WHERE tenant_id = ?
        `
            )
            .run(fields.status, fields.plan, fields.monthly_quota, fields.notes, fields.email, tenant_id);
        if (res.changes === 0) return null;
        return this.getTenant(tenant_id);
    }

    deleteTenantCascade(tenant_id: string): boolean {
        const deleteTx = db.transaction(() => {
            db.prepare("DELETE FROM call_logs WHERE tenant_id = ?").run(tenant_id);
            db.prepare("DELETE FROM call_log_hourly_rollup WHERE tenant_id = ?").run(tenant_id);
            db.prepare("DELETE FROM session_checkpoints WHERE tenant_id = ?").run(tenant_id);
            db.prepare("DELETE FROM circuit_breakers WHERE tenant_id = ?").run(tenant_id);
            db.prepare("DELETE FROM metric_observations WHERE tenant_id = ?").run(tenant_id);
            db.prepare("DELETE FROM metric_baselines WHERE tenant_id = ?").run(tenant_id);
            db.prepare("DELETE FROM webhook_deliveries WHERE tenant_id = ?").run(tenant_id);
            db.prepare("DELETE FROM webhooks WHERE tenant_id = ?").run(tenant_id);
            db.prepare("DELETE FROM api_keys WHERE tenant_id = ?").run(tenant_id);
            db.prepare("DELETE FROM tenant_monthly_quotas WHERE tenant_id = ?").run(tenant_id);
            db.prepare("DELETE FROM rate_limit_buckets WHERE tenant_id IN (?, ?) OR tenant_id LIKE ?").run(
                tenant_id,
                `__proto:${tenant_id}`,
                `__quota:${tenant_id}:%`
            );
            return db.prepare("DELETE FROM tenants WHERE tenant_id = ?").run(tenant_id);
        });
        const result = withSqliteBusyRetry(() => deleteTx());
        return result.changes > 0;
    }

    getTenant(tenant_id: string): ControlPlaneTenantRecord | null {
        try {
            const row = db.prepare("SELECT * FROM tenants WHERE tenant_id = ?").get(tenant_id) as
                | {
                      tenant_id: string;
                      name: string;
                      plan: ControlPlaneTenantRecord["plan"];
                      monthly_quota: number;
                      status: ControlPlaneTenantRecord["status"];
                      created_at: string;
                      notes: string | null;
                      email: string | null;
                  }
                | undefined;
            if (!row) return null;
            return {
                tenant_id: row.tenant_id,
                name: row.name,
                plan: row.plan,
                monthly_quota: row.monthly_quota,
                status: row.status,
                created_at: row.created_at,
                notes: row.notes || null,
                email: row.email || null,
            };
        } catch {
            return null;
        }
    }

    listTenants(): ControlPlaneTenantRecord[] {
        try {
            const rows = db.prepare("SELECT * FROM tenants ORDER BY created_at DESC").all() as {
                tenant_id: string;
                name: string;
                plan: ControlPlaneTenantRecord["plan"];
                monthly_quota: number;
                status: ControlPlaneTenantRecord["status"];
                created_at: string;
                notes: string | null;
                email: string | null;
            }[];
            return rows.map((row) => ({
                tenant_id: row.tenant_id,
                name: row.name,
                plan: row.plan,
                monthly_quota: row.monthly_quota,
                status: row.status,
                created_at: row.created_at,
                notes: row.notes || null,
                email: row.email || null,
            }));
        } catch {
            return [];
        }
    }

    consumeRateLimitUnit(
        tenant_id: string,
        windowStart: number,
        units: number,
        perMinuteLimit: number
    ): { allowed: boolean; countAfter: number } {
        let allowed = true;
        let countAfter = units;
        const tx = db.transaction(() => {
            const existing = db
                .prepare("SELECT window_start, count FROM rate_limit_buckets WHERE tenant_id = ?")
                .get(tenant_id) as { window_start: number; count: number } | undefined;

            const currentCount = !existing || existing.window_start !== windowStart ? 0 : existing.count;
            const projected = currentCount + units;

            if (projected > perMinuteLimit) {
                allowed = false;
                countAfter = currentCount;
                return;
            }

            db.prepare(
                `
                INSERT INTO rate_limit_buckets (tenant_id, window_start, count)
                VALUES (?, ?, ?)
                ON CONFLICT(tenant_id) DO UPDATE SET window_start = excluded.window_start, count = ?
            `
            ).run(tenant_id, windowStart, projected, projected);
            countAfter = projected;
        });
        tx();
        return { allowed, countAfter };
    }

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

    clearRateLimitBuckets(): void {
        try {
            db.prepare("DELETE FROM rate_limit_buckets").run();
        } catch {
            /* ignore */
        }
    }

    insertCallLog(entry: ControlPlaneCallLogInput): void {
        const hour = entry.called_at.slice(0, 13);
        const errorIncrement = entry.success ? 0 : 1;
        const responseMs = entry.response_time_ms ?? 0;
        const safeToolName = normalizeRegisteredToolName(entry.tool_name);
        const histVec = buildHistogramInsertVector(entry.response_time_ms);

        if (!shouldPersistRawCallLog(entry.success)) {
            this.stmtUpsertCallRollup.run(
                entry.tenant_id,
                safeToolName,
                hour,
                errorIncrement,
                responseMs,
                ...histVec
            );
            return;
        }

        const callTenantCap = parseEnvInt("MAX_CALL_LOGS_PER_TENANT", 5000, 1);
        const insertBoth = db.transaction(() => {
            this.stmtUpsertCallRollup.run(
                entry.tenant_id,
                safeToolName,
                hour,
                errorIncrement,
                responseMs,
                ...histVec
            );
            this.stmtInsertCall.run(
                entry.tenant_id,
                entry.project_id,
                entry.env,
                safeToolName,
                entry.success ? 1 : 0,
                entry.response_time_ms,
                entry.error_code,
                entry.called_at,
                entry.month_key
            );
            this.stmtTrimCallLogsTenant.run(entry.tenant_id, callTenantCap);
        });
        insertBoth();
    }

    getMonthlyCallCount(tenant_id: string, month_key: string): number {
        try {
            const row = db
                .prepare("SELECT COUNT(*) as cnt FROM call_logs WHERE tenant_id = ? AND month_key = ?")
                .get(tenant_id, month_key) as { cnt: number } | undefined;
            return row ? row.cnt : 0;
        } catch {
            return 0;
        }
    }

    getUsageStats(tenant_id: string, month_key: string): ControlPlaneUsageStats {
        const isAll = tenant_id === "all";
        const hourStart = `${month_key}-01T00`;
        const hourEnd = `${month_key}-31T23`;
        const rollupWhere = isAll
            ? "WHERE hour >= ? AND hour <= ?"
            : "WHERE tenant_id = ? AND hour >= ? AND hour <= ?";
        const rollupParams = isAll ? [hourStart, hourEnd] : [tenant_id, hourStart, hourEnd];
        const rawWhere = isAll ? "WHERE month_key = ?" : "WHERE tenant_id = ? AND month_key = ?";
        const rawParams = isAll ? [month_key] : [tenant_id, month_key];

        try {
            const rollupSummary = db
                .prepare(
                    `
                SELECT
                    COALESCE(SUM(calls), 0) as total_calls,
                    COALESCE(SUM(errors), 0) as failed_calls,
                    COALESCE(SUM(total_response_ms), 0) as total_response_ms,
                    MIN(hour) as first_hour,
                    MAX(hour) as last_hour,
                    ${LATENCY_HISTOGRAM_SUM_SELECT_SQL}
                FROM call_log_hourly_rollup
                ${rollupWhere}
            `
                )
                .get(...rollupParams) as
                | ({
                      total_calls: number;
                      failed_calls: number;
                      total_response_ms: number;
                      first_hour: string | null;
                      last_hour: string | null;
                  } & Record<string, unknown>)
                | undefined;

            const totalCalls = rollupSummary?.total_calls || 0;
            const failedCalls = rollupSummary?.failed_calls || 0;
            const successfulCalls = Math.max(0, totalCalls - failedCalls);
            const avgResponseTimeMs =
                totalCalls > 0
                    ? Number(((rollupSummary?.total_response_ms || 0) / totalCalls).toFixed(2))
                    : 0;

            const calls_by_tool = db
                .prepare(
                    `
                SELECT tool_name, SUM(calls) as count
                FROM call_log_hourly_rollup
                ${rollupWhere}
                GROUP BY tool_name
                ORDER BY count DESC
            `
                )
                .all(...rollupParams) as { tool_name: string; count: number }[];

            const error_codes = db
                .prepare(
                    `
                SELECT error_code as code, COUNT(*) as count
                FROM call_logs
                ${rawWhere} AND error_code IS NOT NULL AND error_code != ''
                GROUP BY error_code
                ORDER BY count DESC
            `
                )
                .all(...rawParams) as { code: string; count: number }[];

            const daily_breakdown = db
                .prepare(
                    `
                SELECT substr(hour, 1, 10) as date, SUM(calls) as count
                FROM call_log_hourly_rollup
                ${rollupWhere}
                GROUP BY substr(hour, 1, 10)
                ORDER BY date ASC
            `
                )
                .all(...rollupParams) as { date: string; count: number }[];

            const rawBounds = db
                .prepare(
                    `
                SELECT MIN(called_at) as first_call_at, MAX(called_at) as last_call_at
                FROM call_logs
                ${rawWhere}
            `
                )
                .get(...rawParams) as
                { first_call_at: string | null; last_call_at: string | null } | undefined;

            const histogramCounts = extractHistogramCounts(rollupSummary);

            return {
                tenant_id,
                month: month_key,
                total_calls: totalCalls,
                successful_calls: successfulCalls,
                failed_calls: failedCalls,
                calls_by_tool,
                avg_response_time_ms: avgResponseTimeMs,
                p50_response_time_ms: computeHistogramPercentile(histogramCounts, 50),
                p95_response_time_ms: computeHistogramPercentile(histogramCounts, 95),
                p99_response_time_ms: computeHistogramPercentile(histogramCounts, 99),
                error_codes,
                daily_breakdown,
                first_call_at:
                    rawBounds?.first_call_at ||
                    (rollupSummary?.first_hour ? `${rollupSummary.first_hour}:00:00.000Z` : null),
                last_call_at:
                    rawBounds?.last_call_at ||
                    (rollupSummary?.last_hour ? `${rollupSummary.last_hour}:59:59.999Z` : null),
            };
        } catch {
            return {
                tenant_id,
                month: month_key,
                total_calls: 0,
                successful_calls: 0,
                failed_calls: 0,
                calls_by_tool: [],
                avg_response_time_ms: 0,
                p50_response_time_ms: 0,
                p95_response_time_ms: 0,
                p99_response_time_ms: 0,
                error_codes: [],
                daily_breakdown: [],
                first_call_at: null,
                last_call_at: null,
            };
        }
    }

    getAllTenantsStats(month_key: string): { tenant_id: string; total_calls: number }[] {
        const hourStart = `${month_key}-01T00`;
        const hourEnd = `${month_key}-31T23`;
        try {
            return db
                .prepare(
                    `
                SELECT tenant_id, SUM(calls) as total_calls
                FROM call_log_hourly_rollup
                WHERE hour >= ? AND hour <= ?
                GROUP BY tenant_id
                ORDER BY total_calls DESC
            `
                )
                .all(hourStart, hourEnd) as { tenant_id: string; total_calls: number }[];
        } catch {
            return [];
        }
    }

    getMonthlyUsageSummary(month_key: string): {
        total_calls_this_month: number;
        active_tenants_this_month: number;
    } {
        const hourStart = `${month_key}-01T00`;
        const hourEnd = `${month_key}-31T23`;
        try {
            const row = db
                .prepare(
                    `
                SELECT
                    COALESCE(SUM(calls), 0) as total_calls_this_month,
                    COUNT(DISTINCT tenant_id) as active_tenants_this_month
                FROM call_log_hourly_rollup
                WHERE hour >= ? AND hour <= ?
            `
                )
                .get(hourStart, hourEnd) as
                { total_calls_this_month: number; active_tenants_this_month: number } | undefined;
            return {
                total_calls_this_month: row?.total_calls_this_month || 0,
                active_tenants_this_month: row?.active_tenants_this_month || 0,
            };
        } catch {
            return { total_calls_this_month: 0, active_tenants_this_month: 0 };
        }
    }

    listDistinctProjectsForTenant(tenant_id: string, limit: number = 51): string[] {
        const clamped = Math.min(Math.max(limit, 1), 10_000);
        try {
            const rows = db
                .prepare(
                    `
                SELECT project_id FROM (
                    SELECT DISTINCT project_id FROM circuit_breakers WHERE tenant_id = ?
                    UNION
                    SELECT DISTINCT project_id FROM metric_baselines WHERE tenant_id = ?
                    UNION
                    SELECT DISTINCT project_id FROM session_checkpoints WHERE tenant_id = ?
                    UNION
                    SELECT DISTINCT project_id FROM call_logs WHERE tenant_id = ?
                )
                LIMIT ?
            `
                )
                .all(tenant_id, tenant_id, tenant_id, tenant_id, clamped) as Array<{ project_id: string }>;
            return rows.map((r) => r.project_id).filter(Boolean);
        } catch {
            return [];
        }
    }

    insertWebhook(record: {
        id: string;
        tenant_id: string;
        url: string;
        secret: string;
        events_json: string;
        created_at: string;
    }): void {
        db.prepare(
            `
            INSERT INTO webhooks (id, tenant_id, url, secret, events_json, is_active, created_at)
            VALUES (?, ?, ?, ?, ?, 1, ?)
        `
        ).run(record.id, record.tenant_id, record.url, record.secret, record.events_json, record.created_at);
    }

    listWebhooks(tenant_id?: string): ControlPlaneWebhookRow[] {
        try {
            const rows = (
                tenant_id && tenant_id !== "all"
                    ? db
                          .prepare("SELECT * FROM webhooks WHERE tenant_id = ? ORDER BY created_at DESC")
                          .all(tenant_id)
                    : db.prepare("SELECT * FROM webhooks ORDER BY created_at DESC").all()
            ) as {
                id: string;
                tenant_id: string;
                url: string;
                secret: string;
                events_json: string;
                is_active: number | boolean;
                created_at: string;
            }[];
            return rows.map((r) => ({
                id: r.id,
                tenant_id: r.tenant_id,
                url: r.url,
                secret: r.secret,
                events_json: r.events_json,
                is_active: Boolean(r.is_active),
                created_at: r.created_at,
            }));
        } catch {
            return [];
        }
    }

    deleteWebhook(hookId: string): boolean {
        try {
            const res = db.prepare("DELETE FROM webhooks WHERE id = ?").run(hookId);
            return res.changes > 0;
        } catch {
            return false;
        }
    }

    insertWebhookDelivery(record: ControlPlaneWebhookDelivery): void {
        try {
            db.prepare(
                `
                INSERT INTO webhook_deliveries (id, webhook_id, tenant_id, event, status_code, success, attempt, error_message, delivered_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            `
            ).run(
                record.id,
                record.webhook_id,
                record.tenant_id,
                record.event,
                record.status_code,
                record.success ? 1 : 0,
                record.attempt,
                record.error_message,
                record.delivered_at
            );
        } catch {
            /* non-fatal */
        }
    }

    listWebhookDeliveries(tenant_id?: string, limit: number = 50): ControlPlaneWebhookDelivery[] {
        const safeLimit = Math.min(Math.max(Number.isFinite(limit) ? Math.trunc(limit) : 50, 1), 1000);
        try {
            const rows = (
                tenant_id && tenant_id !== "all"
                    ? db
                          .prepare(
                              "SELECT * FROM webhook_deliveries WHERE tenant_id = ? ORDER BY delivered_at DESC LIMIT ?"
                          )
                          .all(tenant_id, safeLimit)
                    : db
                          .prepare("SELECT * FROM webhook_deliveries ORDER BY delivered_at DESC LIMIT ?")
                          .all(safeLimit)
            ) as {
                id: string;
                webhook_id: string;
                tenant_id: string;
                event: string;
                status_code: number | null;
                success: number | boolean;
                attempt: number;
                error_message: string | null;
                delivered_at: string;
            }[];
            return rows.map((r) => ({
                id: r.id,
                webhook_id: r.webhook_id,
                tenant_id: r.tenant_id,
                event: r.event,
                status_code: r.status_code ?? null,
                success: Boolean(r.success),
                attempt: r.attempt,
                error_message: r.error_message ?? null,
                delivered_at: r.delivered_at,
            }));
        } catch {
            return [];
        }
    }

    insertAdminAuditLog(record: ControlPlaneAuditLog): void {
        try {
            const tx = db.transaction(() => {
                const lastRow = db
                    .prepare(
                        "SELECT entry_hash FROM admin_audit_logs WHERE entry_hash != '' ORDER BY rowid DESC LIMIT 1"
                    )
                    .get() as { entry_hash: string } | undefined;
                const checkpointRow = !lastRow
                    ? (db
                          .prepare(
                              "SELECT last_pruned_entry_hash FROM audit_chain_checkpoints WHERE id = 'latest'"
                          )
                          .get() as { last_pruned_entry_hash: string } | undefined)
                    : undefined;
                const prevHash =
                    lastRow?.entry_hash || checkpointRow?.last_pruned_entry_hash || AUDIT_CHAIN_GENESIS;
                const entryHash = computeAuditEntryHash(prevHash, record);
                record.prev_hash = prevHash;
                record.entry_hash = entryHash;
                db.prepare(
                    `
                    INSERT INTO admin_audit_logs (id, action, tenant_id, details, ip_address, created_at, prev_hash, entry_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                `
                ).run(
                    record.id,
                    record.action,
                    record.tenant_id,
                    record.details,
                    record.ip_address,
                    record.created_at,
                    prevHash,
                    entryHash
                );
            });
            withSqliteBusyRetry(() => tx());
        } catch (err) {
            console.error("[AuditLogger] Failed to write audit log:", err);
        }
    }

    listAdminAuditLogs(opts: {
        limit: number;
        action?: string;
        tenant_id?: string;
        since?: string;
    }): ControlPlaneAuditLog[] {
        try {
            let sql = `SELECT id, action, tenant_id, details, ip_address, created_at, prev_hash, entry_hash FROM admin_audit_logs WHERE 1=1`;
            const params: unknown[] = [];
            if (opts.action) {
                sql += ` AND action = ?`;
                params.push(opts.action);
            }
            if (opts.tenant_id && opts.tenant_id !== "all") {
                sql += ` AND tenant_id = ?`;
                params.push(opts.tenant_id);
            }
            if (opts.since) {
                sql += ` AND created_at >= ?`;
                params.push(opts.since);
            }
            const safeLimit = Math.min(
                Math.max(Number.isFinite(opts.limit) ? Math.trunc(opts.limit) : 100, 1),
                1000
            );
            sql += ` ORDER BY created_at DESC, rowid DESC LIMIT ?`;
            params.push(safeLimit);
            return db.prepare(sql).all(...params) as ControlPlaneAuditLog[];
        } catch {
            return [];
        }
    }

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
            webhook_deliveries: deleteInBatches(
                "webhook_deliveries",
                "delivered_at < ?",
                cutoffs.sessionCutoff
            ),
            rate_buckets: deleteInBatches(
                "rate_limit_buckets",
                "window_start < ?",
                cutoffs.rateBucketCutoffMs
            ),
        };

        if (deleted.audit_logs > 0 && lastPrunedAudit) {
            const existingCp = db
                .prepare("SELECT * FROM audit_chain_checkpoints WHERE id = 'latest'")
                .get() as AuditChainCheckpoint | undefined;
            const nextCp = buildAuditChainCheckpoint({
                prev_checkpoint_hash: existingCp?.checkpoint_hash || AUDIT_CHAIN_GENESIS,
                last_pruned_id: lastPrunedAudit.id,
                last_pruned_created_at: lastPrunedAudit.created_at,
                last_pruned_entry_hash: lastPrunedAudit.entry_hash,
                pruned_count: Number(existingCp?.pruned_count || 0) + deleted.audit_logs,
            });
            db.prepare(
                `
                INSERT INTO audit_chain_checkpoints (
                    id, last_pruned_id, last_pruned_created_at, last_pruned_entry_hash,
                    pruned_count, prev_checkpoint_hash, checkpoint_hash, hmac_signature, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    last_pruned_id = excluded.last_pruned_id,
                    last_pruned_created_at = excluded.last_pruned_created_at,
                    last_pruned_entry_hash = excluded.last_pruned_entry_hash,
                    pruned_count = excluded.pruned_count,
                    prev_checkpoint_hash = excluded.prev_checkpoint_hash,
                    checkpoint_hash = excluded.checkpoint_hash,
                    hmac_signature = excluded.hmac_signature,
                    updated_at = excluded.updated_at
            `
            ).run(
                nextCp.id,
                nextCp.last_pruned_id,
                nextCp.last_pruned_created_at,
                nextCp.last_pruned_entry_hash,
                nextCp.pruned_count,
                nextCp.prev_checkpoint_hash,
                nextCp.checkpoint_hash,
                nextCp.hmac_signature,
                nextCp.updated_at
            );
        }

        let vacuumExecuted: boolean;
        try {
            db.exec("PRAGMA incremental_vacuum;");
            db.pragma("wal_checkpoint(TRUNCATE)");
            vacuumExecuted = true;
        } catch {
            vacuumExecuted = false;
        }

        return {
            deleted_checkpoints: deleted.checkpoints,
            deleted_observations: deleted.observations,
            deleted_call_logs: deleted.call_logs,
            deleted_call_log_rollups: deleted.call_log_rollups,
            deleted_quota_months: deleted.quota_months,
            deleted_audit_logs: deleted.audit_logs,
            deleted_webhook_deliveries: deleted.webhook_deliveries,
            deleted_rate_buckets: deleted.rate_buckets,
            vacuum_executed: vacuumExecuted,
            timestamp: new Date().toISOString(),
        };
    }
}
