// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP v4.0.0 — Unified Session Storage Utility
 *
 * Provides transaction-safe storage for reasoning checkpoints and causal dependency graphs,
 * delegating to the active persistence repository (SQLite or PostgreSQL) via RepositoryFactory.
 */

import type { CheckpointEntry } from "../types/index.js";
import type { QueryHistoryOptions, QueryHistoryResult } from "../repositories/interfaces.js";
import { getCausalTraceRepository, getControlPlaneRepository } from "../repositories/factory.js";
import { resolveTenantScope } from "./auth.js";
import { parseEnvInt } from "./validation.js";

export function getMaxCheckpointsPerSession(): number {
    return parseEnvInt("MAX_CHECKPOINTS_PER_SESSION", 500, 1);
}

export function getMaxCheckpointsPerTenant(): number {
    return parseEnvInt("MAX_CHECKPOINTS_PER_TENANT", 3000, 1);
}

const EVICTED_SESSION_CACHE_MAX = 10_000;
const evictedSessionKeys = new Set<string>();

function sessionEvictionKey(tenantId: string, projectId: string, sessionId: string): string {
    return `${tenantId}\0${projectId}\0${sessionId}`;
}

/** Record that one or more checkpoints were evicted for a scoped session. */
export function recordSessionEviction(tenantId: string, projectId: string, sessionId: string): void {
    const key = sessionEvictionKey(tenantId, projectId, sessionId);
    if (evictedSessionKeys.has(key)) {
        evictedSessionKeys.delete(key);
    } else if (evictedSessionKeys.size >= EVICTED_SESSION_CACHE_MAX) {
        const oldest = evictedSessionKeys.values().next().value;
        if (oldest !== undefined) evictedSessionKeys.delete(oldest);
    }
    evictedSessionKeys.add(key);
}

/** Return true if checkpoints in this scoped session were evicted by cap enforcement. */
export function wasSessionEvicted(sessionId: string, tenantId?: string, projectId?: string): boolean {
    const { tenant_id, project_id } = resolveTenantScope(tenantId, projectId);
    return evictedSessionKeys.has(sessionEvictionKey(tenant_id, project_id, sessionId));
}

/**
 * Atomically insert a checkpoint into storage scoped by tenant.
 * Enforces rolling MAX_CHECKPOINTS_PER_SESSION and MAX_CHECKPOINTS_PER_TENANT eviction caps.
 */
export async function append<T extends object>(
    sessionId: string,
    record: T,
    tenantId?: string,
    projectId?: string
): Promise<void> {
    return getCausalTraceRepository().append(sessionId, record, tenantId, projectId);
}

/**
 * Checks whether a parent checkpoint exists in the exact scoped `(tenant_id, project_id, session_id)`.
 */
export async function parentCheckpointExistsInSessionAsync(
    sessionId: string,
    parentCheckpointId: string,
    tenantId?: string,
    projectId?: string
): Promise<boolean> {
    const repo = getCausalTraceRepository();
    if (typeof repo.checkpointExists === "function") {
        return await repo.checkpointExists(sessionId, parentCheckpointId, tenantId, projectId);
    }
    const existing = await repo.readAll<CheckpointEntry>(sessionId, tenantId, projectId);
    return existing.some((entry) => entry.id === parentCheckpointId);
}

/**
 * Read all checkpoints for a given session scoped by tenant identity.
 */
export async function readAll<T = CheckpointEntry>(
    sessionId: string,
    tenantId?: string,
    projectId?: string
): Promise<T[]> {
    return getCausalTraceRepository().readAll<T>(sessionId, tenantId, projectId);
}

/**
 * Filtered query for session history directly using database indexes scoped by tenant context (sync SQLite fast-path).
 */
export function querySessionHistory(options: QueryHistoryOptions): QueryHistoryResult {
    const res = getCausalTraceRepository().queryHistory(options);
    return res instanceof Promise ? { entries: [], totalFound: 0, hasMore: false } : res;
}

/**
 * Async-safe filtered query across both SQLite and PostgreSQL backends.
 */
export async function querySessionHistoryAsync(options: QueryHistoryOptions): Promise<QueryHistoryResult> {
    return await getCausalTraceRepository().queryHistory(options);
}

/**
 * Traces failure lineage recursively using a Common Table Expression (CTE) scoped by tenant (sync SQLite fast-path).
 */
export function getLineageForFailures(
    sessionId: string,
    failedCheckpointIds: string[],
    tenantId?: string,
    projectId?: string
): CheckpointEntry[] {
    const res = getCausalTraceRepository().getLineageForFailures(
        sessionId,
        failedCheckpointIds,
        tenantId,
        projectId
    );
    return res instanceof Promise ? [] : res;
}

/**
 * Async-safe failure lineage across both SQLite and PostgreSQL backends.
 */
export async function getLineageForFailuresAsync(
    sessionId: string,
    failedCheckpointIds: string[],
    tenantId?: string,
    projectId?: string
): Promise<CheckpointEntry[]> {
    return await getCausalTraceRepository().getLineageForFailures(
        sessionId,
        failedCheckpointIds,
        tenantId,
        projectId
    );
}

/**
 * Check if a session exists in storage.
 */
export async function sessionExists(
    sessionId: string,
    tenantId?: string,
    projectId?: string
): Promise<boolean> {
    const count = await countRecords(sessionId, tenantId, projectId);
    return count > 0;
}

/**
 * Count the number of checkpoints for a session.
 */
export async function countRecords(
    sessionId: string,
    tenantId?: string,
    projectId?: string
): Promise<number> {
    return getCausalTraceRepository().countRecords(sessionId, tenantId, projectId);
}

/**
 * Aggregate storage statistics across all sessions for active tenant context.
 */
export async function getStorageStats(
    tenantId?: string,
    projectId?: string
): Promise<{
    total_sessions: number;
    total_checkpoints: number;
}> {
    return getCausalTraceRepository().getStats(tenantId, projectId);
}

/**
 * Execute rolling TTL pruning and incremental vacuuming within a transaction.
 */
export async function cleanupOldSessions(
    maxAgeMs: number = parseInt(process.env.SESSION_TTL_DAYS ?? "7", 10) * 24 * 60 * 60 * 1000
): Promise<{ deleted_files: number; deleted_records: number }> {
    const nowMs = Date.now();
    const sessionCutoff = new Date(nowMs - maxAgeMs).toISOString();
    const result = await getControlPlaneRepository().runMaintenance({
        sessionCutoff,
        callLogCutoff: new Date(nowMs - 90 * 24 * 60 * 60 * 1000).toISOString(),
        auditCutoff: new Date(nowMs - 180 * 24 * 60 * 60 * 1000).toISOString(),
        rateBucketCutoffMs: nowMs - 5 * 60 * 1000,
    });
    return { deleted_files: 0, deleted_records: result.deleted_checkpoints };
}
