// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP — Request Lifecycle, Batch Governance & Per-Tool Telemetry
 *
 * Extracts single or batched JSON-RPC `tools/call` entries, enforces tool scopes,
 * rate limits, and monthly quotas per tool call on HTTP transports (`/mcp`, `/messages`),
 * and ensures every tool execution across StreamableHTTP, SSE, and Stdio is logged.
 */

import type { Request, Response } from "express";
import { incrementCallLogFailuresTotal, logCallAsync } from "../utils/callLogger.js";
import {
    checkTenantProtocolRateLimitAsync,
    checkTenantRateLimitAsync,
    type RateLimitCheckResult,
} from "../utils/rateLimiter.js";
import { dispatchWebhookEvent } from "../utils/webhookDispatcher.js";
import { MissingTenantContextError, type TenantIdentity } from "../utils/auth.js";
import { normalizeRegisteredToolName, parseEnvInt } from "../utils/validation.js";

export interface ExtractedRpcBatch {
    items: unknown[];
    toolCallNames: string[];
    protocolCount: number;
    requiredScopes: string[];
    isBatch: boolean;
}

function extractRpcCalls(body: unknown): ExtractedRpcBatch {
    const isBatch = Array.isArray(body);
    const items: unknown[] = isBatch ? (body as unknown[]) : body && typeof body === "object" ? [body] : [];
    const toolCallNames: string[] = [];
    const requiredScopes: string[] = [];
    let protocolCount = 0;

    for (const item of items) {
        const rpc = item && typeof item === "object" ? (item as Record<string, unknown>) : null;
        if (rpc && rpc.method === "tools/call") {
            const params =
                rpc.params && typeof rpc.params === "object" ? (rpc.params as Record<string, unknown>) : null;
            const name = params?.name;
            const cleanName = typeof name === "string" && name.trim() ? name.trim().slice(0, 128) : "unknown";
            toolCallNames.push(cleanName);
            requiredScopes.push(cleanName);
        } else {
            protocolCount += 1;
            if (rpc && rpc.method === "resources/read") {
                requiredScopes.push("resources");
            } else if (rpc && rpc.method === "prompts/get") {
                requiredScopes.push("prompts");
            }
        }
    }

    if (items.length === 0) {
        protocolCount = 1;
    }

    return { items, toolCallNames, protocolCount, requiredScopes, isBatch };
}

/**
 * Checks whether `scopes` allows `target` (a tool name, `"resources"`, or `"prompts"`).
 * `undefined` means unrestricted access; an explicit empty array `[]` grants no access.
 */
export function isToolAllowedByScopes(scopes: string[] | undefined, toolName: string): boolean {
    if (scopes === undefined) return true;
    if (scopes.length === 0) return false;
    if (scopes.includes("*")) return true;
    return scopes.includes(toolName);
}

function sendRateLimitFailure(res: Response, tenantId: string, rateLimitCheck: RateLimitCheckResult): void {
    res.setHeader("Retry-After", String(Math.max(1, rateLimitCheck.resetAt - Math.floor(Date.now() / 1000))));
    if (rateLimitCheck.reason === "store_unavailable") {
        res.status(503).json({
            error: "RATE_LIMIT_STORE_UNAVAILABLE",
            reason: "store_unavailable",
            message: "Rate-limit and quota store is unavailable; retry later.",
            timestamp: new Date().toISOString(),
        });
        return;
    }
    res.setHeader("X-RateLimit-Limit", rateLimitCheck.limit);
    res.setHeader("X-RateLimit-Remaining", rateLimitCheck.remaining);

    if (rateLimitCheck.reason === "monthly_quota_exceeded") {
        dispatchWebhookEvent({
            tenant_id: tenantId,
            event: "quota.warning",
            payload: {
                monthly_used: rateLimitCheck.monthlyUsed,
                monthly_quota: rateLimitCheck.monthlyQuota,
                message: "Monthly call quota exceeded",
            },
        });
    }

    res.status(429).json({
        error: "TOO_MANY_REQUESTS",
        reason: rateLimitCheck.reason,
        message:
            rateLimitCheck.reason === "monthly_quota_exceeded"
                ? `Monthly call quota of ${rateLimitCheck.limit.toLocaleString()} calls exceeded for plan.`
                : `Per-minute rate limit of ${rateLimitCheck.limit} requests/min exceeded.`,
        monthly_used: rateLimitCheck.monthlyUsed,
        monthly_quota: rateLimitCheck.monthlyQuota,
        timestamp: new Date().toISOString(),
    });
}

/**
 * Enforces scopes (`tools/call` tool names plus `"resources"` / `"prompts"`),
 * protocol RPM (`PROTOCOL_RPM_LIMIT`, non-quota), and tool RPM + monthly quota (`tools/call` only)
 * on HTTP MCP requests (`/mcp` and `/messages`), supporting both single and batch JSON-RPC payloads.
 * Returns `false` if a 403/429/503 response was already written.
 */
export async function enforceHttpMcpGovernance(
    req: Request,
    res: Response,
    tenantCtx?: TenantIdentity
): Promise<{ allowed: boolean; toolCallNames: string[] }> {
    if (!tenantCtx?.tenant_id) {
        res.status(401).json({
            error: "MISSING_TENANT_CONTEXT",
            message: "Authenticated tenant context is required for HTTP MCP requests.",
            timestamp: new Date().toISOString(),
        });
        return { allowed: false, toolCallNames: [] };
    }

    const maxBatchSize = parseEnvInt("MAX_JSONRPC_BATCH_SIZE", 100, 1, 10_000);
    if (Array.isArray(req.body) && req.body.length > maxBatchSize) {
        res.status(400).json({
            jsonrpc: "2.0",
            error: {
                code: -32600,
                message: `Invalid Request: Batch must not exceed ${maxBatchSize} messages`,
                data: { error: "BATCH_TOO_LARGE", max_batch_size: maxBatchSize },
            },
            id: null,
        });
        return { allowed: false, toolCallNames: [] };
    }

    const { toolCallNames, protocolCount, requiredScopes } = extractRpcCalls(req.body);
    const tenantId = tenantCtx.tenant_id;

    // 1. Enforce per-key scopes for every tools/call, resources/read ("resources"), and prompts/get ("prompts")
    if (Array.isArray(tenantCtx?.scopes) && requiredScopes.length > 0) {
        const disallowed = requiredScopes.filter((scope) => !isToolAllowedByScopes(tenantCtx.scopes, scope));
        if (disallowed.length > 0) {
            const allowedLabel = tenantCtx.scopes.length > 0 ? tenantCtx.scopes.join(", ") : "(none)";
            res.status(403).json({
                error: "FORBIDDEN_SCOPE",
                message: `API key is not authorized for scope(s): ${[...new Set(disallowed)].join(", ")}. Allowed scopes: ${allowedLabel}`,
                timestamp: new Date().toISOString(),
            });
            return { allowed: false, toolCallNames };
        }
    }

    // 2. Enforce separate protocol per-minute limit without consuming monthly quota
    if (protocolCount > 0) {
        const protoCheck = await checkTenantProtocolRateLimitAsync(tenantId, protocolCount);
        if (!protoCheck.allowed) {
            sendRateLimitFailure(res, tenantId, protoCheck);
            return { allowed: false, toolCallNames };
        }
    }

    // 3. Enforce tool RPM + monthly quota strictly per tools/call item
    if (toolCallNames.length > 0) {
        const rateLimitCheck = await checkTenantRateLimitAsync(tenantId, toolCallNames.length);
        if (!rateLimitCheck.allowed) {
            sendRateLimitFailure(res, tenantId, rateLimitCheck);
            return { allowed: false, toolCallNames };
        }
    }

    return { allowed: true, toolCallNames };
}

/**
 * Fallback HTTP telemetry for malformed/rejected tool calls that did not reach a tool handler.
 * Normal tool calls are logged individually per invocation by `wrapMcpServerGovernance`.
 */
export function attachMcpCallTelemetry(
    _req: Request,
    res: Response,
    tenantCtx: TenantIdentity,
    toolCallNames: string[]
): void {
    const startTime = Date.now();
    if (!tenantCtx?.tenant_id) {
        throw new MissingTenantContextError("Missing active tenant context for HTTP MCP telemetry.");
    }
    const tenantId = tenantCtx.tenant_id;
    const projectId = tenantCtx.project_id || "default-project";
    const env = tenantCtx.env || (process.env.AGENTGUARD_API_KEY ? "production" : "development");

    res.once("finish", () => {
        const loggedCount = tenantCtx.toolCallsLogged ?? 0;

        // Log any remaining batch tool calls that failed at HTTP/transport level before reaching handlers
        if (res.statusCode >= 400 && toolCallNames.length > loggedCount) {
            const responseTime = Date.now() - startTime;
            for (const toolName of toolCallNames.slice(loggedCount)) {
                logCallAsync({
                    tenant_id: tenantId,
                    project_id: projectId,
                    env,
                    tool_name: normalizeRegisteredToolName(toolName),
                    success: false,
                    response_time_ms: responseTime,
                    error_code: `HTTP_${res.statusCode}`,
                }).catch(() => {
                    incrementCallLogFailuresTotal();
                });
            }
        }
    });
}
