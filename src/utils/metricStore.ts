// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP v3.1.2 — Metric Store
 *
 * Unified data-access layer delegating to the active persistence repository
 * (SQLite or PostgreSQL) via RepositoryFactory.
 */

import type { BaselineRow, BaselineStatus, ObservationRow } from "../types/index.js";
import type { AtomicBaselineUpdateParams, AtomicBaselineUpdateResult } from "../repositories/interfaces.js";
import { getBaselineRepository } from "../repositories/factory.js";

function countWindowOutliers(windowStr: string): number {
    let outliers = 0;
    for (let i = 0; i < windowStr.length; i++) {
        if (windowStr[i] === "1") outliers++;
    }
    return outliers;
}

/**
 * Check whether an adaptive baseline has become degraded due to sliding-window outlier poisoning or staleness.
 */
export function evaluateBaselineDegradation(params: {
    observation_count: number;
    winsorized_count: number;
    outlier_window?: string;
    last_observed_at: string;
    staleDays: number;
}): { degraded: boolean; reason?: string } {
    const win = params.outlier_window;
    if (win !== undefined && win.length > 0) {
        if (win.length >= 10) {
            const poisonRatio = countWindowOutliers(win) / win.length;
            if (poisonRatio > 0.3) {
                return {
                    degraded: true,
                    reason: `High sliding-window outlier rate (${(poisonRatio * 100).toFixed(1)}% over last ${win.length} observations) — baseline may be drifting or poisoned.`,
                };
            }
        }
    } else if (params.observation_count >= 10) {
        const poisonRatio = params.winsorized_count / params.observation_count;
        if (poisonRatio > 0.3) {
            return {
                degraded: true,
                reason: `High outlier rate (${(poisonRatio * 100).toFixed(1)}% of observations winsorized) — baseline may be drifting or poisoned.`,
            };
        }
    }

    const lastMs = new Date(params.last_observed_at).getTime();
    if (!Number.isNaN(lastMs)) {
        const ageDays = (Date.now() - lastMs) / (24 * 60 * 60 * 1000);
        if (ageDays > params.staleDays) {
            return {
                degraded: true,
                reason: `Baseline is stale (${ageDays.toFixed(1)} days since last observation; threshold ${params.staleDays}d).`,
            };
        }
    }

    return { degraded: false };
}

/**
 * Pure EMA + Winsorization calculation shared across SQLite, PostgreSQL, and fallback paths.
 */
export function computeNextBaselineRow(
    existing: BaselineRow | undefined,
    params: AtomicBaselineUpdateParams & { tenant_id: string; project_id: string; now?: string }
): AtomicBaselineUpdateResult {
    const now = params.now ?? new Date().toISOString();
    const window_size = existing?.window_size ?? params.requestedWindowSize ?? params.defaultWindowSize;
    const alpha = 2 / (window_size + 1);

    let ema_mean: number;
    let ema_variance: number;
    let observation_count: number;
    let first_observed_at: string;
    let winsorized_count = existing?.winsorized_count ?? 0;
    let is_winsorized = false;
    let effective_value_used = params.value;

    if (!existing || existing.observation_count === 0) {
        ema_mean = params.value;
        ema_variance = 0;
        observation_count = 1;
        first_observed_at = now;
    } else {
        const oldMean = existing.ema_mean;
        const oldVariance = existing.ema_variance;
        const oldStdDev = Math.sqrt(oldVariance);
        const effectiveStdDev = oldStdDev > 0 ? oldStdDev : Math.max(0.05 * Math.abs(oldMean), 1e-6);

        if (existing.observation_count >= 3) {
            const diff = params.value - oldMean;
            const thresholdDelta = params.outlierSigmaFactor * effectiveStdDev;
            if (Math.abs(diff) > thresholdDelta) {
                is_winsorized = true;
                effective_value_used = oldMean + (diff > 0 ? 1 : -1) * thresholdDelta;
                winsorized_count += 1;
            }
        }

        const effectiveDiff = effective_value_used - oldMean;
        ema_mean = oldMean + alpha * effectiveDiff;
        ema_variance = (1 - alpha) * (oldVariance + alpha * effectiveDiff * effectiveDiff);
        observation_count = existing.observation_count + 1;
        first_observed_at = existing.first_observed_at;
    }

    const windowCap = Math.min(Math.max(window_size, 10), 100);
    const prevOutlierWindow = existing?.outlier_window ?? "";
    const outlier_window = (prevOutlierWindow + (is_winsorized ? "1" : "0")).slice(-windowCap);

    const degradation = evaluateBaselineDegradation({
        observation_count,
        winsorized_count,
        outlier_window,
        last_observed_at: now,
        staleDays: params.staleDays,
    });

    const status: BaselineStatus = degradation.degraded
        ? "degraded"
        : observation_count >= params.minActiveSamples
        ? "active"
        : "learning";

    const row: BaselineRow = {
        tenant_id: params.tenant_id,
        project_id: params.project_id,
        metric_name: params.metricName,
        ema_mean,
        ema_variance,
        observation_count,
        status,
        winsorized_count,
        outlier_window,
        first_observed_at,
        last_observed_at: now,
        window_size,
        updated_at: now,
    };

    return {
        row,
        is_winsorized,
        effective_value_used,
        degradation_reason: degradation.reason,
        now,
    };
}

export async function recordAndUpdateBaselineAtomicAsync(
    params: AtomicBaselineUpdateParams
): Promise<AtomicBaselineUpdateResult> {
    const repo = getBaselineRepository();
    if (typeof repo.recordAndUpdateBaselineAtomic !== "function") {
        throw new Error(
            "Baseline repository must implement atomic transactional method recordAndUpdateBaselineAtomic()."
        );
    }
    return await repo.recordAndUpdateBaselineAtomic(params);
}

export function clearMetricCache(): void {
    getBaselineRepository().clearCache?.();
}

export function recordObservation(
    metric_name: string,
    value: number,
    tenantId?: string,
    projectId?: string
): void {
    const res = getBaselineRepository().recordObservation(metric_name, value, tenantId, projectId);
    if (res instanceof Promise) res.catch(() => {});
}

export async function recordObservationAsync(
    metric_name: string,
    value: number,
    tenantId?: string,
    projectId?: string
): Promise<void> {
    await getBaselineRepository().recordObservation(metric_name, value, tenantId, projectId);
}

export function getBaseline(
    metric_name: string,
    tenantId?: string,
    projectId?: string
): BaselineRow | undefined {
    const res = getBaselineRepository().get(metric_name, tenantId, projectId);
    return res instanceof Promise ? undefined : res;
}

export async function getBaselineAsync(
    metric_name: string,
    tenantId?: string,
    projectId?: string
): Promise<BaselineRow | undefined> {
    return await getBaselineRepository().get(metric_name, tenantId, projectId);
}

export function upsertBaseline(
    metric_name: string,
    data: Partial<BaselineRow>,
    tenantId?: string,
    projectId?: string
): void {
    const res = getBaselineRepository().upsert(metric_name, data, tenantId, projectId);
    if (res instanceof Promise) res.catch(() => {});
}

export async function upsertBaselineAsync(
    metric_name: string,
    data: Partial<BaselineRow>,
    tenantId?: string,
    projectId?: string
): Promise<void> {
    await getBaselineRepository().upsert(metric_name, data, tenantId, projectId);
}

export function resetBaseline(
    metric_name: string,
    hardDelete: boolean = false,
    tenantId?: string,
    projectId?: string
): void {
    const res = getBaselineRepository().reset(metric_name, hardDelete, tenantId, projectId);
    if (res instanceof Promise) res.catch(() => {});
}

export async function resetBaselineAsync(
    metric_name: string,
    hardDelete: boolean = false,
    tenantId?: string,
    projectId?: string
): Promise<void> {
    await getBaselineRepository().reset(metric_name, hardDelete, tenantId, projectId);
}

export function getRecentObservations(
    metric_name: string,
    limit: number,
    tenantId?: string,
    projectId?: string
): ObservationRow[] {
    const res = getBaselineRepository().getRecentObservations(metric_name, limit, tenantId, projectId);
    return res instanceof Promise ? [] : res;
}

export async function getRecentObservationsAsync(
    metric_name: string,
    limit: number,
    tenantId?: string,
    projectId?: string
): Promise<ObservationRow[]> {
    return await getBaselineRepository().getRecentObservations(metric_name, limit, tenantId, projectId);
}

export function getObservationCount(
    metric_name: string,
    tenantId?: string,
    projectId?: string
): number {
    const res = getBaselineRepository().getObservationCount(metric_name, tenantId, projectId);
    return res instanceof Promise ? 0 : res;
}

export async function getObservationCountAsync(
    metric_name: string,
    tenantId?: string,
    projectId?: string
): Promise<number> {
    return await getBaselineRepository().getObservationCount(metric_name, tenantId, projectId);
}

export function getBaselineStats(
    tenantId?: string,
    projectId?: string
): {
    total_metrics_tracked: number;
    confident_baselines: number;
} {
    const res = getBaselineRepository().getStats(tenantId, projectId);
    return res instanceof Promise ? { total_metrics_tracked: 0, confident_baselines: 0 } : res;
}

export async function getBaselineStatsAsync(
    tenantId?: string,
    projectId?: string
): Promise<{
    total_metrics_tracked: number;
    confident_baselines: number;
}> {
    return await getBaselineRepository().getStats(tenantId, projectId);
}
