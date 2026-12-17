// SPDX-License-Identifier: Apache-2.0
import type { CircuitRow, CircuitState } from "../types/index.js";
import type { AtomicCircuitRecordParams, AtomicCircuitRecordResult, AtomicCircuitTransitionResult } from "../repositories/interfaces.js";
import { getCircuitBreakerRepository } from "../repositories/factory.js";
import { getTenantContext } from "./auth.js";

/**
 * Pure state-transition helper shared across SQLite, PostgreSQL, and fallback paths.
 */
export function computeNextCircuitRow(
    existing: CircuitRow | undefined,
    params: {
        tenant_id: string;
        project_id: string;
        name: string;
        success: boolean;
        error_message?: string;
        response_time_ms?: number;
        failureThreshold: number;
        successThreshold: number;
        now?: string;
    }
): AtomicCircuitRecordResult {
    const now = params.now ?? new Date().toISOString();
    const previousState: CircuitState = existing?.state ?? "CLOSED";
    let currentState: CircuitState = previousState;
    let failure_count = existing?.failure_count ?? 0;
    let success_count = existing?.success_count ?? 0;
    let half_open_success_count = existing?.half_open_success_count ?? 0;
    let opened_at = existing?.opened_at ?? null;
    let half_opened_at = existing?.half_opened_at ?? null;
    let last_failure_at = existing?.last_failure_at ?? null;
    let last_success_at = existing?.last_success_at ?? null;
    let last_error = existing?.last_error ?? null;
    const last_response_time_ms =
        params.response_time_ms !== undefined
            ? params.response_time_ms
            : (existing?.last_response_time_ms ?? null);
    let action_taken: string;

    if (params.success) {
        success_count += 1;
        last_success_at = now;

        if (currentState === "HALF_OPEN") {
            half_open_success_count += 1;
            if (half_open_success_count >= params.successThreshold) {
                currentState = "CLOSED";
                failure_count = 0;
                half_open_success_count = 0;
                opened_at = null;
                half_opened_at = null;
                last_error = null;
                action_taken = "circuit_closed";
            } else {
                action_taken = "half_open_probe_recorded";
            }
        } else {
            if (currentState === "CLOSED") {
                failure_count = 0;
            }
            action_taken = currentState === "OPEN" ? "recorded_success_ignored" : "recorded_success";
        }
    } else {
        failure_count += 1;
        last_failure_at = now;
        if (params.error_message !== undefined) {
            last_error = params.error_message;
        }

        if (currentState === "HALF_OPEN") {
            currentState = "OPEN";
            half_open_success_count = 0;
            opened_at = now;
            half_opened_at = null;
            action_taken = "circuit_reopened";
        } else if (currentState === "CLOSED" && failure_count >= params.failureThreshold) {
            currentState = "OPEN";
            half_open_success_count = 0;
            opened_at = now;
            action_taken = "circuit_opened";
        } else {
            action_taken = "recorded_failure";
        }
    }

    const row: CircuitRow = {
        tenant_id: params.tenant_id,
        project_id: params.project_id,
        name: params.name,
        state: currentState,
        failure_count,
        success_count,
        half_open_success_count,
        last_failure_at,
        last_success_at,
        opened_at,
        half_opened_at,
        last_error,
        last_response_time_ms,
        updated_at: now,
    };

    return { row, previousState, currentState, action_taken, now };
}

export async function recordCircuitResultAtomicAsync(params: AtomicCircuitRecordParams): Promise<AtomicCircuitRecordResult> {
    const repo = getCircuitBreakerRepository();
    if (repo.recordResultAtomic) {
        return await repo.recordResultAtomic(params);
    }
    const existing = await repo.get(params.name, params.tenantId, params.projectId);
    const ctx = getTenantContext();
    const result = computeNextCircuitRow(existing, {
        tenant_id: params.tenantId ?? existing?.tenant_id ?? ctx.tenant_id,
        project_id: params.projectId ?? existing?.project_id ?? ctx.project_id,
        name: params.name,
        success: params.success,
        error_message: params.error_message,
        response_time_ms: params.response_time_ms,
        failureThreshold: params.failureThreshold,
        successThreshold: params.successThreshold,
    });
    await repo.upsert(params.name, result.row, params.tenantId, params.projectId);
    return result;
}

export async function tryTransitionOpenToHalfOpenAsync(
    name: string,
    cooldownSeconds: number,
    tenantId?: string,
    projectId?: string
): Promise<AtomicCircuitTransitionResult> {
    const repo = getCircuitBreakerRepository();
    if (repo.tryTransitionOpenToHalfOpen) {
        return await repo.tryTransitionOpenToHalfOpen(name, cooldownSeconds, tenantId, projectId);
    }
    const circuit = await repo.get(name, tenantId, projectId);
    if (!circuit || circuit.state !== "OPEN" || !circuit.opened_at) {
        return { transitioned: false, row: circuit };
    }
    const elapsed = (Date.now() - new Date(circuit.opened_at).getTime()) / 1000;
    if (elapsed < cooldownSeconds) {
        return { transitioned: false, row: circuit };
    }
    const now = new Date().toISOString();
    await repo.upsert(name, { state: "HALF_OPEN", half_opened_at: now, half_open_success_count: 0 }, tenantId, projectId);
    return { transitioned: true, row: await repo.get(name, tenantId, projectId) };
}

export async function tryRecoverStaleHalfOpenAsync(
    name: string,
    halfOpenTimeoutSeconds: number,
    tenantId?: string,
    projectId?: string
): Promise<AtomicCircuitTransitionResult> {
    const repo = getCircuitBreakerRepository();
    if (repo.tryRecoverStaleHalfOpen) {
        return await repo.tryRecoverStaleHalfOpen(name, halfOpenTimeoutSeconds, tenantId, projectId);
    }
    const circuit = await repo.get(name, tenantId, projectId);
    if (!circuit || circuit.state !== "HALF_OPEN" || !circuit.half_opened_at) {
        return { transitioned: false, row: circuit };
    }
    const elapsed = (Date.now() - new Date(circuit.half_opened_at).getTime()) / 1000;
    if (elapsed < halfOpenTimeoutSeconds) {
        return { transitioned: false, row: circuit };
    }
    const now = new Date().toISOString();
    await repo.upsert(name, { state: "OPEN", opened_at: now, half_opened_at: null, half_open_success_count: 0 }, tenantId, projectId);
    return { transitioned: true, row: await repo.get(name, tenantId, projectId) };
}

/**
 * Retrieve a single circuit breaker row by name scoped by tenant identity (sync fast-path for SQLite).
 */
export function getCircuit(name: string, tenantId?: string, projectId?: string): CircuitRow | undefined {
    const res = getCircuitBreakerRepository().get(name, tenantId, projectId);
    return res instanceof Promise ? undefined : res;
}

/**
 * Async-safe retrieval across both SQLite and PostgreSQL backends.
 */
export async function getCircuitAsync(name: string, tenantId?: string, projectId?: string): Promise<CircuitRow | undefined> {
    return await getCircuitBreakerRepository().get(name, tenantId, projectId);
}

/**
 * Insert or update a circuit breaker row (sync fast-path for SQLite).
 */
export function upsertCircuit(
    name: string,
    data: Partial<CircuitRow>,
    tenantId?: string,
    projectId?: string
): void {
    const res = getCircuitBreakerRepository().upsert(name, data, tenantId, projectId);
    if (res instanceof Promise) res.catch(() => {});
}

/**
 * Async-safe upsert across both SQLite and PostgreSQL backends.
 */
export async function upsertCircuitAsync(
    name: string,
    data: Partial<CircuitRow>,
    tenantId?: string,
    projectId?: string
): Promise<void> {
    await getCircuitBreakerRepository().upsert(name, data, tenantId, projectId);
}

/**
 * Return all circuit breaker rows for the active tenant (sync fast-path for SQLite).
 */
export function getAllCircuits(tenantId?: string, projectId?: string): CircuitRow[] {
    const res = getCircuitBreakerRepository().getAll(tenantId, projectId);
    return res instanceof Promise ? [] : res;
}

/**
 * Async-safe listing across both SQLite and PostgreSQL backends.
 */
export async function getAllCircuitsAsync(tenantId?: string, projectId?: string): Promise<CircuitRow[]> {
    return await getCircuitBreakerRepository().getAll(tenantId, projectId);
}

/**
 * Admin listing across all tenants (or filtered by optional tenant/project) on active backend.
 */
export async function getAllCircuitsAcrossTenantsAsync(tenantId?: string, projectId?: string): Promise<CircuitRow[]> {
    const repo = getCircuitBreakerRepository();
    if (repo.getAllAcrossTenants) {
        return await repo.getAllAcrossTenants(tenantId, projectId);
    }
    return await repo.getAll(tenantId, projectId);
}

/**
 * Aggregate circuit counts by state across all tenants for Prometheus & health metrics.
 */
export async function getCircuitStateCountsAsync(): Promise<{ state: string; cnt: number }[]> {
    const repo = getCircuitBreakerRepository();
    if (repo.getStateCounts) {
        return await repo.getStateCounts();
    }
    return [];
}

/**
 * Permanently remove a circuit breaker for the active tenant.
 */
export function deleteCircuit(name: string, tenantId?: string, projectId?: string): void {
    const res = getCircuitBreakerRepository().delete(name, tenantId, projectId);
    if (res instanceof Promise) res.catch(() => {});
}

export async function deleteCircuitAsync(name: string, tenantId?: string, projectId?: string): Promise<void> {
    await getCircuitBreakerRepository().delete(name, tenantId, projectId);
}

/**
 * Clear circuit cache on active repository.
 */
export function clearCircuitCache(): void {
    getCircuitBreakerRepository().clearCache?.();
}
