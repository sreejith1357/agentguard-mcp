// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP v4.0.0 — Call Logger, Usage Analytics & Prometheus Metrics Utility
 *
 * Delegates persistence across SQLite and PostgreSQL via IControlPlaneRepository,
 * maintaining percentile latency analytics (P50/P95/P99) and Prometheus metrics.
 */

import { getControlPlaneRepository } from "../repositories/factory.js";
import type { ControlPlaneUsageStats } from "../repositories/interfaces.js";
import { getCircuitStateCountsAsync } from "./circuitStore.js";
import { incrementMonthlyCountCache } from "./rateLimiter.js";
import { normalizeRegisteredToolName, type CallLogMode } from "./validation.js";

let sampledSuccessCounter = 0;
let callLogFailuresTotal = 0;

/** Increment in-memory counter for failed call log persistence attempts. */
export function incrementCallLogFailuresTotal(): void {
    callLogFailuresTotal += 1;
}

/** Return total failed call log persistence attempts since process start. */
export function getCallLogFailuresTotal(): number {
    return callLogFailuresTotal;
}

/**
 * Resolves `CALL_LOG_MODE` (`full` | `sampled` | `failures`), defaulting to `"sampled"`.
 */
export function getCallLogMode(): CallLogMode {
    const raw = (process.env.CALL_LOG_MODE || "sampled").trim().toLowerCase();
    if (raw === "full" || raw === "failures" || raw === "sampled") {
        return raw;
    }
    return "sampled";
}

/**
 * Determines whether a call event should also be persisted to detailed `call_logs`.
 * Failures are always persisted; successes follow `CALL_LOG_MODE` (1% sampling in `"sampled"` mode).
 */
export function shouldPersistRawCallLog(success: boolean): boolean {
    const mode = getCallLogMode();
    if (mode === "full") return true;
    if (!success) return true;
    if (mode === "failures") return false;
    sampledSuccessCounter = (sampledSuccessCounter + 1) % 100;
    return sampledSuccessCounter === 0;
}

export interface LogCallParams {
    tenant_id: string;
    project_id: string;
    env: string;
    tool_name: string;
    success: boolean;
    response_time_ms?: number;
    error_code?: string;
}

export type UsageStats = ControlPlaneUsageStats;

/**
 * Synchronously log a tool execution call (SQLite fast-path; fires background promise on Postgres).
 */
export function logCall(params: LogCallParams): void {
    try {
        const now = new Date().toISOString();
        const month_key = now.slice(0, 7);
        const safeToolName = normalizeRegisteredToolName(params.tool_name);

        const res = getControlPlaneRepository().insertCallLog({
            tenant_id: params.tenant_id,
            project_id: params.project_id,
            env: params.env,
            tool_name: safeToolName,
            success: params.success,
            response_time_ms: params.response_time_ms ?? null,
            error_code: params.error_code ?? null,
            called_at: now,
            month_key,
        });
        if (res instanceof Promise) {
            res.catch((err) => {
                incrementCallLogFailuresTotal();
                console.error("[AgentGuard] Call logging error:", err);
            });
        }

        incrementMonthlyCountCache(params.tenant_id, month_key);
    } catch (error) {
        incrementCallLogFailuresTotal();
        console.error("[AgentGuard] Call logging error:", error);
    }
}

export async function logCallAsync(params: LogCallParams): Promise<void> {
    try {
        const now = new Date().toISOString();
        const month_key = now.slice(0, 7);
        const safeToolName = normalizeRegisteredToolName(params.tool_name);
        await getControlPlaneRepository().insertCallLog({
            tenant_id: params.tenant_id,
            project_id: params.project_id,
            env: params.env,
            tool_name: safeToolName,
            success: params.success,
            response_time_ms: params.response_time_ms ?? null,
            error_code: params.error_code ?? null,
            called_at: now,
            month_key,
        });
        incrementMonthlyCountCache(params.tenant_id, month_key);
    } catch (error) {
        incrementCallLogFailuresTotal();
        console.error("[AgentGuard] Call logging error:", error);
    }
}

function emptyUsageStats(tenant_id: string, month: string): UsageStats {
    return {
        tenant_id,
        month,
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

export function getUsageStats(tenant_id: string, month_key?: string): UsageStats {
    const month = month_key || new Date().toISOString().slice(0, 7);
    try {
        const res = getControlPlaneRepository().getUsageStats(tenant_id, month);
        return res instanceof Promise ? emptyUsageStats(tenant_id, month) : res;
    } catch {
        return emptyUsageStats(tenant_id, month);
    }
}

export async function getUsageStatsAsync(tenant_id: string, month_key?: string): Promise<UsageStats> {
    const month = month_key || new Date().toISOString().slice(0, 7);
    try {
        return await getControlPlaneRepository().getUsageStats(tenant_id, month);
    } catch {
        return emptyUsageStats(tenant_id, month);
    }
}

export function getAllTenantsStats(month_key?: string): { tenant_id: string; total_calls: number }[] {
    const month = month_key || new Date().toISOString().slice(0, 7);
    try {
        const res = getControlPlaneRepository().getAllTenantsStats(month);
        return res instanceof Promise ? [] : res;
    } catch {
        return [];
    }
}

export async function getAllTenantsStatsAsync(
    month_key?: string
): Promise<{ tenant_id: string; total_calls: number }[]> {
    const month = month_key || new Date().toISOString().slice(0, 7);
    try {
        return await getControlPlaneRepository().getAllTenantsStats(month);
    } catch {
        return [];
    }
}

export function getMonthlyUsageSummary(month_key?: string): {
    total_calls_this_month: number;
    active_tenants_this_month: number;
} {
    const month = month_key || new Date().toISOString().slice(0, 7);
    try {
        const res = getControlPlaneRepository().getMonthlyUsageSummary(month);
        return res instanceof Promise ? { total_calls_this_month: 0, active_tenants_this_month: 0 } : res;
    } catch {
        return { total_calls_this_month: 0, active_tenants_this_month: 0 };
    }
}

export async function getMonthlyUsageSummaryAsync(month_key?: string): Promise<{
    total_calls_this_month: number;
    active_tenants_this_month: number;
}> {
    const month = month_key || new Date().toISOString().slice(0, 7);
    try {
        return await getControlPlaneRepository().getMonthlyUsageSummary(month);
    } catch {
        return { total_calls_this_month: 0, active_tenants_this_month: 0 };
    }
}

function formatPrometheusText(
    uptimeSeconds: number,
    stats: UsageStats,
    circuitCounts: { state: string; cnt: number }[]
): string {
    const lines: string[] = [
        "# HELP agentguard_uptime_seconds Process uptime in seconds",
        "# TYPE agentguard_uptime_seconds gauge",
        `agentguard_uptime_seconds ${uptimeSeconds}`,
        "# HELP agentguard_mcp_calls_total Total MCP tool calls for current month",
        "# TYPE agentguard_mcp_calls_total counter",
        `agentguard_mcp_calls_total{status="success"} ${stats.successful_calls}`,
        `agentguard_mcp_calls_total{status="error"} ${stats.failed_calls}`,
        "# HELP agentguard_call_log_failures_total Total failed tool call log persistence attempts",
        "# TYPE agentguard_call_log_failures_total counter",
        `agentguard_call_log_failures_total ${callLogFailuresTotal}`,
        "# HELP agentguard_mcp_response_time_ms Tool call response latency in milliseconds",
        "# TYPE agentguard_mcp_response_time_ms gauge",
        `agentguard_mcp_response_time_ms{quantile="0.5"} ${stats.p50_response_time_ms}`,
        `agentguard_mcp_response_time_ms{quantile="0.95"} ${stats.p95_response_time_ms}`,
        `agentguard_mcp_response_time_ms{quantile="0.99"} ${stats.p99_response_time_ms}`,
    ];

    const aggregatedToolCounts = new Map<string, number>();
    for (const t of stats.calls_by_tool) {
        const safeTool = normalizeRegisteredToolName(t.tool_name).replace(/[^a-zA-Z0-9_]/g, "_");
        aggregatedToolCounts.set(safeTool, (aggregatedToolCounts.get(safeTool) ?? 0) + t.count);
    }
    for (const [safeTool, count] of aggregatedToolCounts.entries()) {
        lines.push(`agentguard_mcp_tool_calls_total{tool="${safeTool}"} ${count}`);
    }

    if (circuitCounts.length > 0) {
        lines.push("# HELP agentguard_circuits_total Number of tracked circuits by state");
        lines.push("# TYPE agentguard_circuits_total gauge");
        for (const row of circuitCounts) {
            lines.push(`agentguard_circuits_total{state="${row.state}"} ${row.cnt}`);
        }
    }

    return lines.join("\n") + "\n";
}

export async function getPrometheusMetricsAsync(uptimeSeconds: number): Promise<string> {
    const [stats, circuitCounts] = await Promise.all([
        getUsageStatsAsync("all"),
        getCircuitStateCountsAsync(),
    ]);
    return formatPrometheusText(uptimeSeconds, stats, circuitCounts);
}
