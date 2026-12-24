// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP v4.0.0 — Tool: Circuit Breaker
 *
 * Implements a persistent circuit breaker for AI agents across SQLite & PostgreSQL.
 * Thresholds are dynamically configurable via environment variables:
 *   CIRCUIT_FAILURE_THRESHOLD          (default: 5)
 *   CIRCUIT_COOLDOWN_SECONDS           (default: 60)
 *   CIRCUIT_SUCCESS_THRESHOLD          (default: 1)
 *   CIRCUIT_HALF_OPEN_TIMEOUT_SECONDS  (default: 120)
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { buildResponse, buildErrorResponse } from "../utils/response.js";
import {
    getCircuitAsync,
    recordCircuitResultAtomicAsync,
    tryTransitionOpenToHalfOpenAsync,
    tryRecoverStaleHalfOpenAsync,
    resetCircuitAtomicAsync,
} from "../utils/circuitStore.js";
import { parseEnvInt } from "../utils/validation.js";
import type { CircuitState } from "../types/index.js";
import { getTenantContext } from "../utils/auth.js";
import { consumeResetCircuitAuditSlot, logAdminActionAsync } from "../utils/auditLogger.js";
import { dispatchWebhookEvent } from "../utils/webhookDispatcher.js";

function getCircuitThresholds() {
    return {
        FAILURE_THRESHOLD: parseEnvInt("CIRCUIT_FAILURE_THRESHOLD", 5, 1, 1000),
        COOLDOWN_SECONDS: parseEnvInt("CIRCUIT_COOLDOWN_SECONDS", 60, 1, 86400),
        SUCCESS_THRESHOLD: parseEnvInt("CIRCUIT_SUCCESS_THRESHOLD", 1, 1, 100),
        HALF_OPEN_TIMEOUT_SECONDS: parseEnvInt("CIRCUIT_HALF_OPEN_TIMEOUT_SECONDS", 120, 5, 86400),
    };
}

export function circuitBreakerTools(server: McpServer): void {
    // -----------------------------------------------------------------------
    // TOOL 1: report_tool_result
    // -----------------------------------------------------------------------

    server.registerTool(
        "report_tool_result",
        {
            description:
                "Report the success or failure of any tool or API call to the circuit breaker. " +
                "Call this AFTER every tool call your agent makes that could fail. " +
                "AgentGuard tracks consecutive failures and automatically opens the circuit " +
                "to help callers isolate cascading failures.",
            inputSchema: {
                tool_name: z
                    .string()
                    .min(1)
                    .max(128)
                    .describe(
                        "Unique identifier for this circuit. For multi-tenant deployments use a namespaced format: 'tenant/environment/tool_name' (e.g. 'acme/prod/payment_api')."
                    ),
                success: z
                    .boolean()
                    .describe(
                        "true if the call completed successfully, false if it failed or threw an error."
                    ),
                error_message: z
                    .string()
                    .max(500)
                    .optional()
                    .describe(
                        "Optional error details when success=false. Stored in the circuit record for observability."
                    ),
                response_time_ms: z
                    .number()
                    .finite()
                    .min(0)
                    .max(86_400_000)
                    .optional()
                    .describe(
                        "How long the call took in milliseconds. Persisted as latest latency telemetry."
                    ),
            },
        },
        async ({ tool_name, success, error_message, response_time_ms }) => {
            try {
                const { FAILURE_THRESHOLD, COOLDOWN_SECONDS, SUCCESS_THRESHOLD } = getCircuitThresholds();
                const atomic = await recordCircuitResultAtomicAsync({
                    name: tool_name,
                    success,
                    error_message,
                    response_time_ms,
                    failureThreshold: FAILURE_THRESHOLD,
                    cooldownSeconds: COOLDOWN_SECONDS,
                    successThreshold: SUCCESS_THRESHOLD,
                });

                const { previousState, currentState, action_taken, now, row } = atomic;

                if (currentState === "OPEN" && previousState !== "OPEN") {
                    const ctx = getTenantContext();
                    dispatchWebhookEvent({
                        tenant_id: ctx.tenant_id,
                        event: "circuit.tripped",
                        payload: {
                            tool_name,
                            failure_count: row.failure_count,
                            error_message,
                            timestamp: now,
                        },
                    });
                }

                return buildResponse({
                    tool_name,
                    success,
                    previous_state: previousState,
                    current_state: currentState,
                    failure_count: row.failure_count,
                    success_count: row.success_count,
                    action_taken,
                    ...(error_message !== undefined && { error_message }),
                    ...(response_time_ms !== undefined && { response_time_ms }),
                    failure_threshold: FAILURE_THRESHOLD,
                    cooldown_seconds: COOLDOWN_SECONDS,
                    timestamp: now,
                });
            } catch (error) {
                return buildErrorResponse("report_tool_result", error);
            }
        }
    );

    // -----------------------------------------------------------------------
    // TOOL 2: get_circuit_state
    // -----------------------------------------------------------------------

    server.registerTool(
        "get_circuit_state",
        {
            description:
                "Check the current state of a circuit breaker before calling a tool. " +
                "If state is OPEN, do not call the tool — it is currently failing. " +
                "If HALF_OPEN, proceed with caution and report the result. " +
                "Pass check_cooldown=false for a strict read-only peek that never transitions state or leases a HALF_OPEN probe.",
            inputSchema: {
                tool_name: z.string().min(1).max(128).describe("Unique identifier for this circuit."),
                check_cooldown: z
                    .boolean()
                    .optional()
                    .default(true)
                    .describe(
                        "When true (default), automatically transitions OPEN → HALF_OPEN if the cooldown period has elapsed, and recovers stale HALF_OPEN probes. Pass false for a read-only peek that never mutates state or leases a probe."
                    ),
            },
        },
        async ({ tool_name, check_cooldown }) => {
            try {
                const { FAILURE_THRESHOLD, COOLDOWN_SECONDS, HALF_OPEN_TIMEOUT_SECONDS } =
                    getCircuitThresholds();
                const isPeek = !check_cooldown;
                const now = new Date().toISOString();
                const nowMs = Date.now();
                let circuit = await getCircuitAsync(tool_name);

                if (!circuit) {
                    return buildResponse({
                        tool_name,
                        state: "CLOSED" as CircuitState,
                        failure_count: 0,
                        success_count: 0,
                        last_failure_at: null,
                        last_success_at: null,
                        opened_at: null,
                        half_opened_at: null,
                        ...(isPeek ? { read_only_peek: true, probe_leased: false } : {}),
                        failure_threshold: FAILURE_THRESHOLD,
                        cooldown_seconds: COOLDOWN_SECONDS,
                        recommendation: "✅ Circuit is healthy — proceed normally",
                        message: "No failures recorded for this tool.",
                        timestamp: now,
                    });
                }

                let probeLeased = false;

                // Auto-transition OPEN → HALF_OPEN atomically if cooldown has elapsed (never in peek mode)
                if (!isPeek && circuit.state === "OPEN" && circuit.opened_at) {
                    const transition = await tryTransitionOpenToHalfOpenAsync(tool_name, COOLDOWN_SECONDS);
                    if (transition.row) {
                        circuit = transition.row;
                    }
                    if (transition.transitioned) {
                        probeLeased = true;
                    }
                } else if (!isPeek && circuit.state === "HALF_OPEN" && circuit.half_opened_at) {
                    // Recover stale HALF_OPEN probes atomically (never in peek mode)
                    const recovery = await tryRecoverStaleHalfOpenAsync(tool_name, HALF_OPEN_TIMEOUT_SECONDS);
                    if (recovery.row) {
                        circuit = recovery.row;
                    }
                }

                let seconds_until_half_open: number | undefined;
                if (circuit.state === "OPEN" && circuit.opened_at) {
                    const elapsedSeconds = (nowMs - new Date(circuit.opened_at).getTime()) / 1000;
                    seconds_until_half_open = Math.max(0, Math.ceil(COOLDOWN_SECONDS - elapsedSeconds));
                }

                const recommendation =
                    circuit.state === "CLOSED"
                        ? "✅ Circuit is healthy — proceed normally"
                        : circuit.state === "OPEN"
                          ? "🔴 Circuit is OPEN — do not call this tool"
                          : isPeek
                            ? "🟡 Circuit is HALF_OPEN (read-only peek — no probe leased)"
                            : probeLeased
                              ? "🟡 Circuit is testing — call once and report result"
                              : "🟠 HALF_OPEN probe already in flight — wait before calling this tool";

                return buildResponse({
                    tool_name,
                    state: circuit.state,
                    failure_count: circuit.failure_count,
                    success_count: circuit.success_count,
                    last_failure_at: circuit.last_failure_at,
                    last_success_at: circuit.last_success_at,
                    opened_at: circuit.opened_at,
                    half_opened_at: circuit.half_opened_at,
                    ...(isPeek ? { read_only_peek: true, probe_leased: false } : {}),
                    ...(!isPeek && circuit.state === "HALF_OPEN"
                        ? { probe_leased: probeLeased, ...(!probeLeased ? { probe_in_flight: true } : {}) }
                        : {}),
                    ...(circuit.last_error ? { last_error: circuit.last_error } : {}),
                    ...(circuit.last_response_time_ms !== null && circuit.last_response_time_ms !== undefined
                        ? { last_response_time_ms: circuit.last_response_time_ms }
                        : {}),
                    ...(seconds_until_half_open !== undefined && { seconds_until_half_open }),
                    failure_threshold: FAILURE_THRESHOLD,
                    cooldown_seconds: COOLDOWN_SECONDS,
                    recommendation,
                    timestamp: now,
                });
            } catch (error) {
                return buildErrorResponse("get_circuit_state", error);
            }
        }
    );

    // -----------------------------------------------------------------------
    // TOOL 3: reset_circuit
    // -----------------------------------------------------------------------

    server.registerTool(
        "reset_circuit",
        {
            description:
                "Manually force a circuit breaker back to CLOSED state. " +
                "Use when you have confirmed the underlying issue is resolved " +
                "and want to restore normal operation without waiting for cooldown.",
            inputSchema: {
                tool_name: z.string().min(1).max(128).describe("Unique identifier for this circuit."),
                reason: z
                    .string()
                    .max(500)
                    .optional()
                    .describe(
                        "Optional explanation of why the circuit is being manually reset — recorded for audit purposes."
                    ),
                reset_counters: z
                    .boolean()
                    .optional()
                    .default(false)
                    .describe(
                        "If true, also clears historical success_count to 0 (default: false, preserves success history)."
                    ),
            },
        },
        async ({ tool_name, reason, reset_counters }) => {
            try {
                const now = new Date().toISOString();
                const res = await resetCircuitAtomicAsync(tool_name, reset_counters);

                if (!res.found || !res.row) {
                    return buildResponse({
                        tool_name,
                        reset: false,
                        message: `No circuit found for "${tool_name}" — nothing to reset.`,
                        timestamp: now,
                    });
                }

                const ctx = getTenantContext();
                const stateChanged = res.previousState !== "CLOSED";
                if (stateChanged && consumeResetCircuitAuditSlot(ctx.tenant_id)) {
                    const credId = ctx.credentialId || "unknown";
                    await logAdminActionAsync({
                        action: "RESET_CIRCUIT",
                        tenant_id: ctx.tenant_id,
                        details: `Reset circuit breaker '${tool_name}' (${ctx.tenant_id}/${ctx.project_id}, credential_id=${credId}) from ${res.previousState} to CLOSED (reset_counters=${reset_counters})${reason ? `; reason: ${reason}` : ""}`,
                    });
                }

                return buildResponse({
                    tool_name,
                    reset: true,
                    previous_state: res.previousState,
                    current_state: "CLOSED" as CircuitState,
                    success_count_preserved: reset_counters ? 0 : res.row.success_count,
                    ...(reason !== undefined && { reason }),
                    reset_at: res.row.updated_at || now,
                });
            } catch (error) {
                return buildErrorResponse("reset_circuit", error);
            }
        }
    );
}
