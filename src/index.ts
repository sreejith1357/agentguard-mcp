#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
import dotenv from "dotenv";
dotenv.config({ quiet: true });
import express, { Request, Response, NextFunction } from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import rateLimit, { MemoryStore } from "express-rate-limit";
import helmet from "helmet";
import cors from "cors";
import morgan from "morgan";
import { randomUUID } from "node:crypto";
import path from "node:path";
import { z } from "zod";

// Tools
import { healthCheckTool } from "./tools/healthCheck.js";
import { validateToolResponseTool } from "./tools/validateToolResponse.js";
import { logCheckpointTool } from "./tools/logCheckpoint.js";
import { detectAnomalyTool } from "./tools/detectAnomaly.js";
import { getSessionHistoryTool } from "./tools/getSessionHistory.js";
import { circuitBreakerTools } from "./tools/circuitBreaker.js";
import { causalChainTools } from "./tools/causalChain.js";
import { adaptiveBaselineTools } from "./tools/adaptiveBaseline.js";

// Infrastructure & Utilities
import { isSqliteOpened, runWalCheckpoint } from "./db/schema.js";
import db from "./db/schema.js";
import { RepositoryFactory } from "./repositories/factory.js";
import { getStorageStats, getMaxCheckpointsPerSession, getMaxCheckpointsPerTenant } from "./utils/storage.js";
import {
    getAllCircuitsAsync,
    getAllCircuitsAcrossTenantsAsync,
    resetCircuitAtomicAsync,
} from "./utils/circuitStore.js";
import { getBaselineStatsAsync } from "./utils/metricStore.js";
import {
    assertDistinctAuthKeys,
    authenticateRequestAsync,
    ensureTenantProjectAllowedAsync,
    getTenantContext,
    isAllowedLocalHostHeader,
    isAllowedLocalOriginHeader,
    isDevLocalhostAllowed,
    isDevModeWithoutKeys,
    safeCredentialEqual,
    setServerListenHost,
    tenantContextStorage,
    verifyAdminKey,
    type AuthResult,
    type TenantIdentity,
} from "./utils/auth.js";
import { runDatabaseMaintenance } from "./utils/maintenance.js";
import {
    getUsageStatsAsync,
    getAllTenantsStatsAsync,
    getMonthlyUsageSummaryAsync,
    getPrometheusMetricsAsync,
    incrementCallLogFailuresTotal,
    logCallAsync,
} from "./utils/callLogger.js";
import { checkTenantProtocolRateLimitAsync, checkTenantRateLimitAsync } from "./utils/rateLimiter.js";
import {
    createApiKeyAsync,
    listApiKeysAsync,
    revokeApiKeyAsync,
    createTenantAsync,
    listTenantsAsync,
    getTenantAsync,
    updateTenantStatusAsync,
    deleteTenantAsync,
} from "./utils/apiKeyStore.js";
import {
    createWebhookAsync,
    listWebhooksAsync,
    deleteWebhookAsync,
    listWebhookDeliveriesAsync,
    dispatchWebhookEvent,
} from "./utils/webhookDispatcher.js";
import {
    logAdminActionAsync,
    listAdminAuditLogsAsync,
    recordAdminAuthFailure,
    flushAdminAuthFailedAuditLogs,
} from "./utils/auditLogger.js";
import {
    attachMcpCallTelemetry,
    enforceHttpMcpGovernance,
    isToolAllowedByScopes,
} from "./middleware/requestLogger.js";
import {
    getUnhandledRejectionPolicy,
    parseEnvInt,
    REGISTERED_TOOL_NAMES,
    validateStartupEnv,
    warnUnprotectedSecurityKeys,
} from "./utils/validation.js";
import { PACKAGE_VERSION } from "./utils/version.js";
import { TOOL_FAILURE_MARKER } from "./utils/response.js";

export const SERVER_NAME = "AgentGuard MCP";
export const SERVER_VERSION = PACKAGE_VERSION;
const START_TIME = Date.now();
let isShuttingDown = false;

export const REGISTERED_TOOLS = REGISTERED_TOOL_NAMES;

// ---------------------------------------------------------------------------
// MCP Server Factory (Tools + Resources + Prompts)
// ---------------------------------------------------------------------------

function wrapMcpServerGovernance(mcp: McpServer): void {
    const safeLogCall = async (params: Parameters<typeof logCallAsync>[0]): Promise<void> => {
        try {
            await logCallAsync(params);
        } catch (err) {
            incrementCallLogFailuresTotal();
            console.error("[AgentGuard] Governance call logging error:", err);
        }
    };
    type McpToolResult = {
        isError?: boolean;
        content: { type: "text"; text: string }[];
        [key: string]: unknown;
    };
    type McpToolHandler = (...args: unknown[]) => Promise<McpToolResult>;
    type AsyncProtoHandler = (...args: unknown[]) => Promise<unknown>;
    type McpPatchTarget = {
        registerTool: (name: string, config: unknown, cb: McpToolHandler) => unknown;
        registerResource: (...args: unknown[]) => unknown;
        registerPrompt: (...args: unknown[]) => unknown;
    };
    const patchableMcp = mcp as unknown as McpPatchTarget;
    const origRegisterTool = patchableMcp.registerTool.bind(mcp);
    patchableMcp.registerTool = (name: string, config: unknown, cb: McpToolHandler) => {
        const governedCb: McpToolHandler = async (...cbArgs: unknown[]) => {
            const ctx = getTenantContext();
            const startTime = Date.now();

            // Non-HTTP transports (e.g. stdio) enforce scopes, rate limits, and quotas per tool call here
            if (!ctx.httpIngressChecked) {
                if (!isToolAllowedByScopes(ctx.scopes, name)) {
                    await safeLogCall({
                        tenant_id: ctx.tenant_id,
                        project_id: ctx.project_id,
                        env: ctx.env,
                        tool_name: name,
                        success: false,
                        response_time_ms: Date.now() - startTime,
                        error_code: "FORBIDDEN_SCOPE",
                    });
                    return {
                        isError: true,
                        content: [
                            {
                                type: "text" as const,
                                text: JSON.stringify({
                                    error: "FORBIDDEN_SCOPE",
                                    message: `API key is not authorized to invoke tool "${name}".`,
                                }),
                            },
                        ],
                    };
                }

                const rateLimitCheck = await checkTenantRateLimitAsync(ctx.tenant_id, 1);
                if (!rateLimitCheck.allowed) {
                    if (rateLimitCheck.reason === "monthly_quota_exceeded") {
                        dispatchWebhookEvent({
                            tenant_id: ctx.tenant_id,
                            event: "quota.warning",
                            payload: {
                                monthly_used: rateLimitCheck.monthlyUsed,
                                monthly_quota: rateLimitCheck.monthlyQuota,
                                message: "Monthly call quota exceeded",
                            },
                        });
                    }
                    const errCode =
                        rateLimitCheck.reason === "store_unavailable"
                            ? "RATE_LIMIT_STORE_UNAVAILABLE"
                            : "TOO_MANY_REQUESTS";
                    await safeLogCall({
                        tenant_id: ctx.tenant_id,
                        project_id: ctx.project_id,
                        env: ctx.env,
                        tool_name: name,
                        success: false,
                        response_time_ms: Date.now() - startTime,
                        error_code: errCode,
                    });
                    return {
                        isError: true,
                        content: [
                            {
                                type: "text" as const,
                                text: JSON.stringify({
                                    error: errCode,
                                    reason: rateLimitCheck.reason,
                                    message:
                                        errCode === "RATE_LIMIT_STORE_UNAVAILABLE"
                                            ? "Rate-limit and quota store is unavailable."
                                            : "Rate limit or monthly quota exceeded.",
                                }),
                            },
                        ],
                    };
                }
            }

            let isSuccess = true;
            let errorCode: string | undefined;
            try {
                const res = await cb(...cbArgs);
                const explicitErrorCode =
                    res && typeof res === "object"
                        ? (res as Record<symbol, unknown>)[TOOL_FAILURE_MARKER]
                        : undefined;
                if (res?.isError === true || typeof explicitErrorCode === "string") {
                    isSuccess = false;
                    errorCode = typeof explicitErrorCode === "string" ? explicitErrorCode : "TOOL_ERROR";
                }
                return res;
            } catch (err) {
                isSuccess = false;
                errorCode = err instanceof Error ? err.name : "EXCEPTION";
                throw err;
            } finally {
                if (ctx.toolCallsLogged !== undefined) {
                    ctx.toolCallsLogged += 1;
                }
                await safeLogCall({
                    tenant_id: ctx.tenant_id,
                    project_id: ctx.project_id,
                    env: ctx.env,
                    tool_name: name,
                    success: isSuccess,
                    response_time_ms: Date.now() - startTime,
                    ...(errorCode ? { error_code: errorCode } : {}),
                });
            }
        };

        return origRegisterTool(name, config, governedCb);
    };

    const enforceNonHttpProtocolScope = async (requiredScope: "resources" | "prompts") => {
        const ctx = getTenantContext();
        if (ctx.httpIngressChecked) return;
        if (!isToolAllowedByScopes(ctx.scopes, requiredScope)) {
            throw new Error(`FORBIDDEN_SCOPE: API key is not authorized for "${requiredScope}".`);
        }
        const protoCheck = await checkTenantProtocolRateLimitAsync(ctx.tenant_id, 1);
        if (!protoCheck.allowed) {
            const errCode =
                protoCheck.reason === "store_unavailable"
                    ? "RATE_LIMIT_STORE_UNAVAILABLE"
                    : "TOO_MANY_REQUESTS";
            throw new Error(`${errCode}: Protocol rate limit exceeded.`);
        }
    };

    const origRegisterResource = patchableMcp.registerResource.bind(mcp);
    patchableMcp.registerResource = (...args: unknown[]) => {
        const cb = args[args.length - 1];
        if (typeof cb !== "function") return origRegisterResource(...args);
        const typedCb = cb as AsyncProtoHandler;
        const governedResourceCb: AsyncProtoHandler = async (...cbArgs: unknown[]) => {
            await enforceNonHttpProtocolScope("resources");
            return await typedCb(...cbArgs);
        };
        return origRegisterResource(...args.slice(0, -1), governedResourceCb);
    };

    const origRegisterPrompt = patchableMcp.registerPrompt.bind(mcp);
    patchableMcp.registerPrompt = (...args: unknown[]) => {
        const cb = args[args.length - 1];
        if (typeof cb !== "function") return origRegisterPrompt(...args);
        const typedCb = cb as AsyncProtoHandler;
        const governedPromptCb: AsyncProtoHandler = async (...cbArgs: unknown[]) => {
            await enforceNonHttpProtocolScope("prompts");
            return await typedCb(...cbArgs);
        };
        return origRegisterPrompt(...args.slice(0, -1), governedPromptCb);
    };
}

const MAX_MCP_POOL_SIZE = parseEnvInt("MCP_SERVER_POOL_MAX", 64, 1, 512);
const mcpServerPool: McpServer[] = [];
let mcpServerCreationsTotal = 0;
let mcpServerReusesTotal = 0;

function acquireMcpServer(): McpServer {
    const pooled = mcpServerPool.pop();
    if (pooled) {
        mcpServerReusesTotal += 1;
        return pooled;
    }
    mcpServerCreationsTotal += 1;
    return createMcpServer();
}

function releaseMcpServer(server: McpServer): void {
    try {
        const inner = server.server as unknown as {
            _transport?: unknown;
            _clientCapabilities?: unknown;
            _clientVersion?: unknown;
        };
        inner._clientCapabilities = undefined;
        inner._clientVersion = undefined;
        if (!inner._transport && mcpServerPool.length < MAX_MCP_POOL_SIZE) {
            mcpServerPool.push(server);
        }
    } catch {
        // Ignore pool return errors on damaged server instances
    }
}

export function createMcpServer(): McpServer {
    const mcp = new McpServer({
        name: SERVER_NAME,
        version: SERVER_VERSION,
        description:
            "Production-grade reliability and observability infrastructure for AI agents. Detects silent failures, validates tool outputs against signature-based prompt injection checks, logs reasoning checkpoints with loop detection, trips circuit breakers, and provides persistent session memory.",
    });

    wrapMcpServerGovernance(mcp);

    // Register all 12 tools
    healthCheckTool(mcp);
    validateToolResponseTool(mcp);
    logCheckpointTool(mcp);
    detectAnomalyTool(mcp);
    getSessionHistoryTool(mcp);
    circuitBreakerTools(mcp);
    causalChainTools(mcp);
    adaptiveBaselineTools(mcp);

    // Register MCP Resources
    mcp.registerResource(
        "agentguard_status",
        "agentguard://status",
        {
            title: "AgentGuard Control Plane Status",
            description: "Live status summary, registered tools, and storage backend information",
            mimeType: "application/json",
        },
        async (uri) => {
            const dbHealth = await RepositoryFactory.getInstance().getDatabaseHealth();
            const circuits = await getAllCircuitsAsync();
            const baselineStats = await getBaselineStatsAsync();
            return {
                contents: [
                    {
                        uri: uri.href,
                        mimeType: "application/json",
                        text: JSON.stringify(
                            {
                                server: SERVER_NAME,
                                version: SERVER_VERSION,
                                uptime_seconds: Math.floor((Date.now() - START_TIME) / 1000),
                                database_health: dbHealth,
                                circuits_tracked: circuits.length,
                                open_circuits: circuits.filter((c) => c.state === "OPEN").length,
                                adaptive_baselines: baselineStats,
                            },
                            null,
                            2
                        ),
                    },
                ],
            };
        }
    );

    mcp.registerResource(
        "agentguard_circuits",
        "agentguard://circuits",
        {
            title: "Circuit Breaker Grid",
            description: "Current state of all tracked tool circuit breakers for the active tenant",
            mimeType: "application/json",
        },
        async (uri) => {
            const circuits = await getAllCircuitsAsync();
            return {
                contents: [
                    {
                        uri: uri.href,
                        mimeType: "application/json",
                        text: JSON.stringify({ circuits }, null, 2),
                    },
                ],
            };
        }
    );

    // Register MCP Prompts
    mcp.registerPrompt(
        "pre_flight_check",
        {
            title: "Pre-Flight Tool Governance Check",
            description:
                "Guided workflow to verify circuit breaker state and endpoint health before invoking an external tool.",
            argsSchema: {
                tool_name: z.string().describe("Name of the external tool or API"),
                url: z.string().optional().describe("Optional HTTP/HTTPS endpoint URL to probe"),
            },
        },
        async ({ tool_name, url }) => ({
            messages: [
                {
                    role: "user",
                    content: {
                        type: "text",
                        text:
                            `Run a pre-flight safety check before calling "${tool_name}":\n` +
                            `1. Call get_circuit_state with tool_name="${tool_name}". If state is OPEN, abort and use a fallback.\n` +
                            (url
                                ? `2. Call health_check on url="${url}". If unhealthy, do not proceed.\n`
                                : "") +
                            `3. After executing "${tool_name}", always call report_tool_result and validate_tool_response.`,
                    },
                },
            ],
        })
    );

    mcp.registerPrompt(
        "root_cause_debug",
        {
            title: "Session Failure Root-Cause Analysis",
            description: "Guided workflow to inspect session history and trace causal failure chains.",
            argsSchema: {
                session_id: z.string().describe("Session identifier to diagnose"),
            },
        },
        async ({ session_id }) => ({
            messages: [
                {
                    role: "user",
                    content: {
                        type: "text",
                        text:
                            `Diagnose failures in session "${session_id}":\n` +
                            `1. Call get_session_history with session_id="${session_id}" and checkpoint_type="error".\n` +
                            `2. Collect the failed checkpoint UUIDs and call analyze_causality with include_downstream=true.\n` +
                            `3. Summarize the root-cause candidate and impacted downstream steps.`,
                    },
                },
            ],
        })
    );

    return mcp;
}

const server = createMcpServer();

// ---------------------------------------------------------------------------
// Express HTTP Application Setup
// ---------------------------------------------------------------------------

export const app = express();

// Reverse proxy trust: disabled by default to stop X-Forwarded-For IP spoofing.
// Set TRUST_PROXY=1 (or hop count / true) only when deployed behind a trusted proxy.
const trustProxyRaw = process.env.TRUST_PROXY?.trim();
const trustProxyValue =
    !trustProxyRaw || trustProxyRaw === "false"
        ? false
        : trustProxyRaw === "true"
          ? 1
          : parseEnvInt("TRUST_PROXY", 1, 0, 10);
app.set("trust proxy", trustProxyValue);

const VALID_REQUEST_ID_REGEX = /^[A-Za-z0-9._-]{1,64}$/;

// Request ID & UTF-8 charset enforcement middleware
app.use((req: Request, res: Response, next: NextFunction) => {
    const rawRequestId = req.headers["x-request-id"];
    const requestId =
        typeof rawRequestId === "string" && VALID_REQUEST_ID_REGEX.test(rawRequestId)
            ? rawRequestId
            : randomUUID();
    req.headers["x-request-id"] = requestId;
    res.setHeader("X-Request-ID", requestId);

    const originalSetHeader = res.setHeader.bind(res);
    res.setHeader = function (name: string, value: number | string | readonly string[]) {
        if (typeof name === "string" && name.toLowerCase() === "content-type") {
            if (typeof value === "string" && !value.toLowerCase().includes("charset")) {
                value = `${value}; charset=utf-8`;
            }
        }
        return originalSetHeader(name, value);
    };

    next();
});

// Full Helmet security headers (CSP enabled globally; tailored per-route only for /admin HTML)
app.use(helmet());

// DNS rebinding & cross-origin guard for dev mode without keys
app.use((req: Request, res: Response, next: NextFunction) => {
    if (isDevModeWithoutKeys()) {
        if (!isAllowedLocalHostHeader(req.headers.host)) {
            res.status(403).json({
                error: "FORBIDDEN_HOST",
                message: "Dev mode without keys only accepts Host: localhost, 127.0.0.1, or [::1].",
                timestamp: new Date().toISOString(),
            });
            return;
        }
        if (req.headers.origin !== undefined && !isAllowedLocalOriginHeader(req.headers.origin)) {
            res.status(403).json({
                error: "FORBIDDEN_ORIGIN",
                message: "Dev mode without keys rejects non-local Origin headers.",
                timestamp: new Date().toISOString(),
            });
            return;
        }
    }
    next();
});

// Dynamic CORS: never emit Access-Control-Allow-Origin: * by default; require explicit CORS_ORIGIN across all environments.
app.use((req: Request, res: Response, next: NextFunction) => {
    if (isDevModeWithoutKeys()) {
        cors({
            origin: (origin, callback) => {
                if (origin && isAllowedLocalOriginHeader(origin)) {
                    callback(null, true);
                } else {
                    callback(null, false);
                }
            },
        })(req, res, next);
        return;
    }
    const configuredOrigin = process.env.CORS_ORIGIN?.trim();
    if (!configuredOrigin || configuredOrigin.toLowerCase() === "false") {
        cors({ origin: false })(req, res, next);
        return;
    }
    const allowAllOrigins = configuredOrigin === "*";
    const allowedOrigins = new Set(
        configuredOrigin
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean)
    );
    cors({
        origin(requestOrigin, callback) {
            if (!requestOrigin) {
                callback(null, false);
                return;
            }
            callback(null, allowAllOrigins || allowedOrigins.has(requestOrigin));
        },
    })(req, res, next);
});
app.use(morgan(":method :url :status :res[content-length] - :response-time ms [req-id: :req[x-request-id]]"));

// ---------------------------------------------------------------------------
// Liveness, Readiness & Health endpoints (mounted BEFORE global IP rate limiter)
// ---------------------------------------------------------------------------

app.get("/livez", (_req: Request, res: Response) => {
    res.status(200).json({
        status: "ok",
        uptime_seconds: Math.floor((Date.now() - START_TIME) / 1000),
        timestamp: new Date().toISOString(),
    });
});

app.get("/readyz", async (_req: Request, res: Response) => {
    if (isShuttingDown) {
        res.status(503).json({ status: "draining" });
        return;
    }
    try {
        const dbHealth = await RepositoryFactory.getInstance().getDatabaseHealth();
        if (!dbHealth.healthy) {
            console.error("[AgentGuard] /readyz check unhealthy:", dbHealth.error || "database unhealthy");
        }
        res.status(dbHealth.healthy ? 200 : 503).json({
            status: dbHealth.healthy ? "ready" : "not_ready",
        });
    } catch (err) {
        console.error("[AgentGuard] /readyz check failed:", err instanceof Error ? err.message : String(err));
        res.status(503).json({ status: "not_ready" });
    }
});

app.get("/health", async (_req: Request, res: Response) => {
    if (isShuttingDown) {
        res.status(503).json({ status: "draining" });
        return;
    }
    try {
        const dbHealth = await RepositoryFactory.getInstance().getDatabaseHealth();
        if (!dbHealth.healthy) {
            console.error("[AgentGuard] /health check degraded:", dbHealth.error || "database unhealthy");
        }
        res.status(dbHealth.healthy ? 200 : 503).json({
            status: dbHealth.healthy ? "ok" : "degraded",
        });
    } catch (err) {
        console.error("[AgentGuard] /health check failed:", err instanceof Error ? err.message : String(err));
        res.status(503).json({ status: "degraded" });
    }
});

// Global IP rate limiter (mounted BEFORE express.json; exempts authenticated POST /mcp & /messages
// because tenant RPM and monthly quota already apply there, while keeping unauthenticated routes & /admin limited).
const RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;
const RATE_LIMIT_MAX = parseEnvInt("RATE_LIMIT_MAX", 5000, 1);
const GLOBAL_IP_EXEMPT_MCP_PATHS = new Set(["/mcp", "/messages"]);

app.use(
    rateLimit({
        windowMs: RATE_LIMIT_WINDOW_MS,
        max: RATE_LIMIT_MAX,
        standardHeaders: true,
        legacyHeaders: false,
        skip: async (req: Request): Promise<boolean> => {
            if (req.method !== "POST" || !GLOBAL_IP_EXEMPT_MCP_PATHS.has(req.path)) {
                return false;
            }
            try {
                const authResult = await authenticateRequestAsync(req);
                (req as Request & { _cachedAuthResult?: AuthResult })._cachedAuthResult = authResult;
                return authResult.authenticated;
            } catch {
                return false;
            }
        },
        handler: (_req: Request, res: Response) => {
            res.status(429).json({
                error: "Too Many Requests",
                message: `Rate limit exceeded: ${RATE_LIMIT_MAX} requests per 15 minutes per IP`,
                retry_after_seconds: Math.ceil(RATE_LIMIT_WINDOW_MS / 1000),
                timestamp: new Date().toISOString(),
            });
        },
    })
);

const MAX_JSON_BODY_DEPTH = 64;

function exceedsJsonNestingDepth(buf: Buffer, maxDepth: number): boolean {
    let depth = 0;
    let inString = false;
    let escaped = false;
    for (let i = 0; i < buf.length; i++) {
        const b = buf[i];
        if (inString) {
            if (escaped) {
                escaped = false;
            } else if (b === 0x5c /* \\ */) {
                escaped = true;
            } else if (b === 0x22 /* " */) {
                inString = false;
            }
            continue;
        }
        if (b === 0x22 /* " */) {
            inString = true;
        } else if (b === 0x7b /* { */ || b === 0x5b /* [ */) {
            depth++;
            if (depth > maxDepth) {
                return true;
            }
        } else if (b === 0x7d /* } */ || b === 0x5d /* ] */) {
            if (depth > 0) depth--;
        }
    }
    return false;
}

app.use(
    express.json({
        limit: "2mb",
        verify: (_req, _res, buf) => {
            if (exceedsJsonNestingDepth(buf, MAX_JSON_BODY_DEPTH)) {
                throw Object.assign(
                    new Error(`JSON nesting depth exceeds maximum of ${MAX_JSON_BODY_DEPTH} levels.`),
                    { type: "entity.depth.exceeded" }
                );
            }
        },
    })
);

// Reject array/object query parameters (e.g., ?tenant_id=a&tenant_id=b) with 400
app.use((req: Request, res: Response, next: NextFunction) => {
    for (const [k, v] of Object.entries(req.query)) {
        if (v !== undefined && typeof v !== "string") {
            res.status(400).json({
                error: "INVALID_QUERY_PARAMETER",
                message: `Query parameter '${k}' must be a single string.`,
                timestamp: new Date().toISOString(),
            });
            return;
        }
    }
    next();
});

// ---------------------------------------------------------------------------
// Auth & Quota Helper for MCP Endpoints
// ---------------------------------------------------------------------------

async function enforceMcpAuth(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
        const cached = (req as Request & { _cachedAuthResult?: AuthResult })._cachedAuthResult;
        const result = cached ?? (await authenticateRequestAsync(req));
        if (!result.authenticated) {
            res.status(401).json({
                error: "UNAUTHORIZED",
                message: result.error,
                hint: "Set AGENTGUARD_API_KEY or generate a tenant key and pass: Authorization: Bearer <key>",
                timestamp: new Date().toISOString(),
            });
            return;
        }
        if (result.identity) {
            const projCheck = await ensureTenantProjectAllowedAsync(
                result.identity.tenant_id,
                result.identity.project_id || "default-project"
            );
            if (!projCheck.allowed) {
                res.status(403).json({
                    error: "PROJECT_CAP_REACHED",
                    message: `Tenant "${result.identity.tenant_id}" has reached MAX_PROJECTS_PER_TENANT (${projCheck.limit}).`,
                    limit: projCheck.limit,
                    count: projCheck.count,
                    timestamp: new Date().toISOString(),
                });
                return;
            }
            const authedReq = req as Request & { tenantIdentity?: TenantIdentity; credentialId?: string };
            authedReq.tenantIdentity = result.credentialId
                ? { ...result.identity, credentialId: result.credentialId }
                : result.identity;
        }
        if (result.credentialId) {
            (req as Request & { credentialId?: string }).credentialId = result.credentialId;
        }
        next();
    } catch (err) {
        next(err);
    }
}

app.use("/mcp", (req: Request, res: Response, next: NextFunction) => {
    if (req.method === "POST") {
        void enforceMcpAuth(req, res, next);
        return;
    }
    next();
});

// ---------------------------------------------------------------------------
// MCP StreamableHTTP Endpoint
// ---------------------------------------------------------------------------

app.get("/mcp", (_req: Request, res: Response) => {
    res.json({
        service: SERVER_NAME,
        version: SERVER_VERSION,
        protocol: "Model Context Protocol (MCP) StreamableHTTP",
        message: "The /mcp endpoint accepts POST requests containing JSON-RPC 2.0 tool invocation payloads.",
        usage: {
            method: "POST",
            url: "/mcp",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: "Bearer <your-api-key>",
            },
        },
        sse_endpoint: "/sse",
        admin_console: "/admin",
        health_check: "/health",
        registered_tools_count: REGISTERED_TOOLS.length,
        registered_tools: REGISTERED_TOOLS,
        timestamp: new Date().toISOString(),
    });
});

app.post("/mcp", async (req: Request, res: Response) => {
    const baseCtx: TenantIdentity | undefined = (req as Request & { tenantIdentity?: TenantIdentity })
        .tenantIdentity;
    if (!baseCtx?.tenant_id) {
        res.status(401).json({
            error: "MISSING_TENANT_CONTEXT",
            message: "Authenticated tenant context is required for HTTP MCP requests.",
            timestamp: new Date().toISOString(),
        });
        return;
    }

    const gov = await enforceHttpMcpGovernance(req, res, baseCtx);
    if (!gov.allowed) return;

    const governedIdentity: TenantIdentity = {
        ...baseCtx,
        httpIngressChecked: true,
        toolCallsLogged: 0,
    };

    attachMcpCallTelemetry(req, res, governedIdentity, gov.toolCallNames);

    let requestServer: McpServer | undefined;
    let transport: StreamableHTTPServerTransport | undefined;
    let cleanedUp = false;
    let poisoned = false;

    const cleanup = async () => {
        if (cleanedUp) return;
        cleanedUp = true;
        if (transport) {
            await transport.close().catch(() => {
                poisoned = true;
            });
        }
        if (requestServer) {
            await requestServer.close().catch(() => {
                poisoned = true;
            });
            if (!poisoned) {
                releaseMcpServer(requestServer);
            }
        }
    };

    res.once("close", () => {
        void cleanup();
    });

    try {
        const handleMcpRequest = async () => {
            requestServer = acquireMcpServer();
            transport = new StreamableHTTPServerTransport({
                sessionIdGenerator: undefined,
            });
            await requestServer.connect(transport);
            await transport.handleRequest(req, res, req.body);
        };

        await tenantContextStorage.run(governedIdentity, handleMcpRequest);
        if (res.writableEnded) {
            await cleanup();
        }
    } catch (error) {
        poisoned = true;
        await cleanup();
        console.error("[AgentGuard] MCP request error:", error);
        if (!res.headersSent) {
            res.status(500).json({
                error: "Internal server error",
                message: error instanceof Error ? error.message : String(error),
                timestamp: new Date().toISOString(),
            });
        }
    }
});

// ---------------------------------------------------------------------------
// Legacy SSE Transport (/sse + /messages) for SSE MCP Clients
// ---------------------------------------------------------------------------

interface SseSessionEntry {
    transport: SSEServerTransport;
    server: McpServer;
    identity?: TenantIdentity;
    credentialId?: string;
    createdAt: number;
    lastActivityAt: number;
}

const MAX_SSE_SESSIONS = parseEnvInt("MAX_SSE_SESSIONS", 1000, 1, 100_000);
const SSE_SESSION_IDLE_MS = parseEnvInt("SSE_SESSION_IDLE_MS", 30 * 60 * 1000, 10_000, 86_400_000);
const sseSessions = new Map<string, SseSessionEntry>();

const sseReaperInterval = setInterval(() => {
    const now = Date.now();
    for (const [sid, session] of sseSessions.entries()) {
        if (now - session.lastActivityAt > SSE_SESSION_IDLE_MS) {
            sseSessions.delete(sid);
            session.server.close().catch(() => {});
        }
    }
}, 60_000);
sseReaperInterval.unref();

app.get("/sse", enforceMcpAuth, async (req: Request, res: Response) => {
    req.setTimeout(0);
    res.setTimeout(0);
    if (sseSessions.size >= MAX_SSE_SESSIONS) {
        res.status(503).json({
            error: "TOO_MANY_SSE_SESSIONS",
            message: "Maximum active SSE session capacity reached.",
            timestamp: new Date().toISOString(),
        });
        return;
    }
    const authedReq = req as Request & { tenantIdentity?: TenantIdentity; credentialId?: string };
    const identity: TenantIdentity | undefined = authedReq.tenantIdentity;
    const credentialId: string | undefined = authedReq.credentialId;
    const maxSsePerTenant = parseEnvInt("MAX_SSE_SESSIONS_PER_TENANT", 20, 1, 10_000);
    const tenantId = identity?.tenant_id || "default-tenant";
    let activeForTenant = 0;
    for (const existing of sseSessions.values()) {
        if ((existing.identity?.tenant_id || "default-tenant") === tenantId) {
            activeForTenant += 1;
        }
    }
    if (activeForTenant >= maxSsePerTenant) {
        res.status(503).json({
            error: "TOO_MANY_TENANT_SSE_SESSIONS",
            message: "Maximum active SSE session capacity per tenant reached.",
            timestamp: new Date().toISOString(),
        });
        return;
    }
    const sseServer = createMcpServer();
    const transport = new SSEServerTransport("/messages", res);
    const now = Date.now();
    sseSessions.set(transport.sessionId, {
        transport,
        server: sseServer,
        identity,
        credentialId,
        createdAt: now,
        lastActivityAt: now,
    });

    res.on("close", () => {
        sseSessions.delete(transport.sessionId);
        sseServer.close().catch(() => {});
    });

    try {
        if (identity) {
            await tenantContextStorage.run(identity, () => sseServer.connect(transport));
        } else {
            await sseServer.connect(transport);
        }
    } catch (error) {
        sseSessions.delete(transport.sessionId);
        sseServer.close().catch(() => {});
        if (!res.headersSent) {
            res.status(500).json({
                error: "SSE_CONNECT_ERROR",
                message: error instanceof Error ? error.message : String(error),
                timestamp: new Date().toISOString(),
            });
        }
    }
});

app.post("/messages", enforceMcpAuth, async (req: Request, res: Response) => {
    const sessionId = String(req.query.sessionId || "");
    const session = sseSessions.get(sessionId);
    if (!session) {
        res.status(404).json({ error: "SSE session not found", sessionId });
        return;
    }

    const callerReq = req as Request & { tenantIdentity?: TenantIdentity; credentialId?: string };
    const callerIdentity: TenantIdentity | undefined = callerReq.tenantIdentity;
    const callerCredentialId: string | undefined = callerReq.credentialId;
    if (
        !session.identity ||
        !callerIdentity ||
        !session.credentialId ||
        !callerCredentialId ||
        !safeCredentialEqual(session.credentialId, callerCredentialId) ||
        session.identity.tenant_id !== callerIdentity.tenant_id
    ) {
        res.status(403).json({
            error: "FORBIDDEN_SSE_SESSION",
            message: "SSE /messages caller credential does not match the credential that opened the session.",
            timestamp: new Date().toISOString(),
        });
        return;
    }

    session.lastActivityAt = Date.now();
    const baseCtx: TenantIdentity = callerIdentity;

    const gov = await enforceHttpMcpGovernance(req, res, baseCtx);
    if (!gov.allowed) return;

    const governedIdentity: TenantIdentity = {
        ...baseCtx,
        httpIngressChecked: true,
        toolCallsLogged: 0,
    };

    attachMcpCallTelemetry(req, res, governedIdentity, gov.toolCallNames);

    try {
        await tenantContextStorage.run(governedIdentity, () =>
            session.transport.handlePostMessage(req, res, req.body)
        );
    } catch (error) {
        console.error("[AgentGuard] SSE /messages error:", error);
        if (!res.headersSent) {
            res.status(500).json({
                error: "Internal server error",
                message: error instanceof Error ? error.message : String(error),
                timestamp: new Date().toISOString(),
            });
        }
    }
});

// ---------------------------------------------------------------------------
// Admin Endpoints & Standalone Admin Console (/admin)
// ---------------------------------------------------------------------------

const adminRateLimitStore = new MemoryStore();

export async function resetAdminRateLimiter(): Promise<void> {
    await adminRateLimitStore.resetAll();
}

const adminRateLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: () => parseEnvInt("ADMIN_RATE_LIMIT_PER_MIN", 120, 1, 100_000),
    standardHeaders: true,
    legacyHeaders: false,
    store: adminRateLimitStore,
    message: { error: "TOO_MANY_REQUESTS", message: "Admin rate limit exceeded. Please wait 1 minute." },
});

const adminAuthFailStore = new MemoryStore();

export async function resetAdminAuthFailLimiter(): Promise<void> {
    await adminAuthFailStore.resetAll();
}

const adminFailedAuthLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: () => parseEnvInt("ADMIN_AUTH_FAIL_MAX", 10, 1, 1000),
    standardHeaders: true,
    legacyHeaders: false,
    skipSuccessfulRequests: true,
    store: adminAuthFailStore,
    skip: (req: Request) => req.method === "OPTIONS" || verifyAdminKey(req.headers.authorization, req),
    message: {
        error: "TOO_MANY_AUTH_FAILURES",
        message: "Too many failed admin authentication attempts. Please wait 1 minute.",
    },
});

app.use("/admin", adminRateLimiter);
app.use("/admin", adminFailedAuthLimiter);

// Serve standalone Admin Console HTML/CSS/JS with strict CSP (no 'unsafe-inline')
app.get("/admin/app.css", (req: Request, res: Response) => {
    const adminConfigured = Boolean(process.env.AGENTGUARD_ADMIN_KEY?.trim());
    if (!adminConfigured && !isDevLocalhostAllowed(req)) {
        res.status(401).json({
            error: "Unauthorized",
            message:
                "Admin access disabled: set AGENTGUARD_ADMIN_KEY (or set AGENTGUARD_DEV_MODE=true on localhost).",
            timestamp: new Date().toISOString(),
        });
        return;
    }
    res.setHeader("Content-Type", "text/css; charset=utf-8");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.sendFile(path.resolve(__dirname, "..", "public", "admin.css"));
});

app.get("/admin/app.js", (req: Request, res: Response) => {
    const adminConfigured = Boolean(process.env.AGENTGUARD_ADMIN_KEY?.trim());
    if (!adminConfigured && !isDevLocalhostAllowed(req)) {
        res.status(401).json({
            error: "Unauthorized",
            message:
                "Admin access disabled: set AGENTGUARD_ADMIN_KEY (or set AGENTGUARD_DEV_MODE=true on localhost).",
            timestamp: new Date().toISOString(),
        });
        return;
    }
    res.setHeader("Content-Type", "application/javascript; charset=utf-8");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.sendFile(path.resolve(__dirname, "..", "public", "admin.js"));
});

app.get("/admin", (req: Request, res: Response) => {
    const adminConfigured = Boolean(process.env.AGENTGUARD_ADMIN_KEY?.trim());
    if (!adminConfigured && !isDevLocalhostAllowed(req)) {
        res.status(401).json({
            error: "Unauthorized",
            message:
                "Admin access disabled: set AGENTGUARD_ADMIN_KEY (or set AGENTGUARD_DEV_MODE=true on localhost).",
            timestamp: new Date().toISOString(),
        });
        return;
    }

    const adminPath = path.resolve(__dirname, "..", "public", "admin.html");
    res.setHeader(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; script-src-attr 'none'; style-src 'self'; connect-src 'self'; img-src 'self' data:;"
    );
    res.setHeader("Cache-Control", "no-cache, no-store, must-revalidate");
    res.setHeader("Pragma", "no-cache");
    res.setHeader("Expires", "0");
    res.sendFile(adminPath);
});

function requireAdminAuth(req: Request, res: Response, next: NextFunction) {
    if (req.method === "OPTIONS") {
        next();
        return;
    }
    const auth = req.headers.authorization;
    if (!verifyAdminKey(auth, req)) {
        recordAdminAuthFailure({
            details: `Rejected ${req.method} ${req.originalUrl || req.path}`,
            ip_address: req.ip || req.socket.remoteAddress,
        });
        res.status(401).json({
            error: "Unauthorized",
            message: "Invalid or missing Admin API Key",
            timestamp: new Date().toISOString(),
        });
        return;
    }
    next();
}

app.use("/admin", requireAdminAuth);

// Zod schemas for Admin REST endpoints
const CreateTenantBodySchema = z.object({
    tenant_id: z
        .string()
        .min(1)
        .max(64)
        .regex(/^[a-zA-Z0-9_-]+$/, "tenant_id must be alphanumeric with dashes/underscores"),
    name: z.string().min(1).max(128),
    plan: z.enum(["free", "starter", "pro", "team"]).optional(),
    email: z.string().email().max(254).optional().or(z.literal("")),
    notes: z.string().max(2000).optional(),
});

const UpdateTenantBodySchema = z.object({
    status: z.enum(["active", "suspended"]).optional(),
    plan: z.enum(["free", "starter", "pro", "team"]).optional(),
    notes: z.string().max(2000).optional(),
    email: z.string().email().max(254).optional().or(z.literal("")),
});

const CreateApiKeyBodySchema = z.object({
    tenant_id: z.string().min(1).max(64),
    name: z.string().min(1).max(128).optional(),
    expires_in_days: z.number().int().finite().min(1).max(3650).optional(),
    expires_at: z.string().max(64).optional(),
    scopes: z.array(z.string().trim().min(1).max(64)).min(1).max(32).optional(),
});

const CreateWebhookBodySchema = z.object({
    tenant_id: z.string().min(1).max(64),
    url: z.string().url().max(2048),
    events: z.array(z.string().min(1).max(64)).max(16).optional(),
});

app.get("/admin/usage", async (req: Request, res: Response) => {
    const tenant_id =
        typeof req.query.tenant_id === "string" && req.query.tenant_id ? req.query.tenant_id : "all";
    const month =
        typeof req.query.month === "string" && req.query.month
            ? req.query.month
            : new Date().toISOString().slice(0, 7);
    if (!/^\d{4}-\d{2}$/.test(month)) {
        res.status(400).json({
            error: "INVALID_QUERY_PARAMETER",
            message: "Query parameter 'month' must match YYYY-MM.",
            timestamp: new Date().toISOString(),
        });
        return;
    }

    try {
        const [stats, tenantList] = await Promise.all([
            getUsageStatsAsync(tenant_id, month),
            getAllTenantsStatsAsync(month),
        ]);

        res.json({
            ...stats,
            tenants: tenantList,
            timestamp: new Date().toISOString(),
        });
    } catch {
        res.status(500).json({ error: "USAGE_QUERY_FAILED", timestamp: new Date().toISOString() });
    }
});

app.get("/admin/metrics", async (_req: Request, res: Response) => {
    const uptimeSeconds = Math.floor((Date.now() - START_TIME) / 1000);
    res.setHeader("Content-Type", "text/plain; version=0.0.4; charset=utf-8");
    const baseMetrics = await getPrometheusMetricsAsync(uptimeSeconds);
    const poolMetrics =
        `# HELP agentguard_mcp_server_creations_total Total McpServer instances constructed\n` +
        `# TYPE agentguard_mcp_server_creations_total counter\n` +
        `agentguard_mcp_server_creations_total ${mcpServerCreationsTotal}\n` +
        `# HELP agentguard_mcp_server_reuses_total Total stateless /mcp requests served with a pooled McpServer\n` +
        `# TYPE agentguard_mcp_server_reuses_total counter\n` +
        `agentguard_mcp_server_reuses_total ${mcpServerReusesTotal}\n` +
        `# HELP agentguard_mcp_server_pool_available Current idle McpServer instances in pool\n` +
        `# TYPE agentguard_mcp_server_pool_available gauge\n` +
        `agentguard_mcp_server_pool_available ${mcpServerPool.length}\n`;
    res.send(baseMetrics + poolMetrics);
});

app.get("/admin/tenants", async (_req: Request, res: Response) => {
    res.json({ tenants: await listTenantsAsync(), timestamp: new Date().toISOString() });
});

app.post("/admin/tenants", async (req: Request, res: Response) => {
    const parsed = CreateTenantBodySchema.safeParse(req.body || {});
    if (!parsed.success) {
        res.status(400).json({ error: "Invalid request payload", details: parsed.error.issues });
        return;
    }
    const { tenant_id, name, plan, email, notes } = parsed.data;
    const existing = await getTenantAsync(tenant_id);
    if (existing) {
        res.status(409).json({
            error: "TENANT_ALREADY_EXISTS",
            message: `Tenant '${tenant_id}' already exists. Use PATCH /admin/tenants/${encodeURIComponent(tenant_id)} to update.`,
        });
        return;
    }
    const tenant = await createTenantAsync({ tenant_id, name, plan, email: email || undefined, notes });
    await logAdminActionAsync({
        action: "CREATE_TENANT",
        tenant_id: tenant.tenant_id,
        details: `Created tenant '${tenant.name}' with plan '${tenant.plan}'${email ? ` (${email})` : ""}`,
        ip_address: req.ip || req.socket.remoteAddress,
    });
    res.json({ tenant, timestamp: new Date().toISOString() });
});

app.patch("/admin/tenants/:id", async (req: Request, res: Response) => {
    const tenant_id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
    const parsed = UpdateTenantBodySchema.safeParse(req.body || {});
    if (!parsed.success) {
        res.status(400).json({ error: "Invalid request payload", details: parsed.error.issues });
        return;
    }
    const { status, plan, notes, email } = parsed.data;
    const updated = await updateTenantStatusAsync({
        tenant_id,
        status,
        plan,
        notes,
        email: email === "" ? undefined : email,
    });
    if (!updated) {
        res.status(404).json({ error: "Tenant not found" });
        return;
    }
    await logAdminActionAsync({
        action: "UPDATE_TENANT",
        tenant_id: updated.tenant_id,
        details: `Updated tenant: status='${updated.status}', plan='${updated.plan}'${notes !== undefined ? `, notes updated` : ""}`,
        ip_address: req.ip || req.socket.remoteAddress,
    });
    res.json({ tenant: updated, timestamp: new Date().toISOString() });
});

app.delete("/admin/tenants/:id", async (req: Request, res: Response) => {
    const tenant_id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
    if (tenant_id === "default-tenant") {
        res.status(400).json({ error: "Cannot delete the default system tenant." });
        return;
    }
    try {
        const existing = await getTenantAsync(tenant_id);
        if (!existing) {
            res.status(404).json({ error: "Tenant not found" });
            return;
        }
        const deleted = await deleteTenantAsync(tenant_id);
        if (!deleted) {
            res.status(500).json({ error: "Delete operation failed" });
            return;
        }
        await logAdminActionAsync({
            action: "DELETE_TENANT",
            tenant_id,
            details: `Permanently deleted tenant '${existing.name}' (${tenant_id})`,
            ip_address: req.ip || req.socket.remoteAddress,
        });
        res.json({
            message: `Tenant '${tenant_id}' deleted successfully.`,
            timestamp: new Date().toISOString(),
        });
    } catch (err: unknown) {
        res.status(500).json({ error: err instanceof Error ? err.message : "Failed to delete tenant" });
    }
});

app.get("/admin/api-keys", async (req: Request, res: Response) => {
    const tenant_id = req.query.tenant_id as string;
    res.json({ api_keys: await listApiKeysAsync(tenant_id), timestamp: new Date().toISOString() });
});

app.post("/admin/api-keys", async (req: Request, res: Response) => {
    const parsed = CreateApiKeyBodySchema.safeParse(req.body || {});
    if (!parsed.success) {
        res.status(400).json({ error: "Invalid request payload", details: parsed.error.issues });
        return;
    }
    try {
        const apiKey = await createApiKeyAsync(parsed.data);
        await logAdminActionAsync({
            action: "CREATE_API_KEY",
            tenant_id: apiKey.tenant_id,
            details: `Generated API Key '${apiKey.prefix}' (${apiKey.name})${apiKey.expires_at ? ` expires ${apiKey.expires_at}` : ""}`,
            ip_address: req.ip || req.socket.remoteAddress,
        });
        res.json({
            message: "API key created successfully. Save this raw key now, it will not be shown again.",
            api_key: apiKey.key,
            id: apiKey.id,
            prefix: apiKey.prefix,
            tenant_id: apiKey.tenant_id,
            name: apiKey.name,
            expires_at: apiKey.expires_at,
            scopes: apiKey.scopes,
            timestamp: new Date().toISOString(),
        });
    } catch (err: unknown) {
        res.status(400).json({ error: err instanceof Error ? err.message : "Failed to create API key" });
    }
});

app.delete("/admin/api-keys/:id", async (req: Request, res: Response) => {
    const keyId = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
    const success = await revokeApiKeyAsync(keyId);
    if (!success) {
        res.status(404).json({ error: "API key not found or already revoked" });
        return;
    }
    await logAdminActionAsync({
        action: "REVOKE_API_KEY",
        details: `Revoked API key '${keyId}'`,
        ip_address: req.ip || req.socket.remoteAddress,
    });
    res.json({ message: "API key revoked successfully", timestamp: new Date().toISOString() });
});

app.get("/admin/webhooks", async (req: Request, res: Response) => {
    const tenant_id = req.query.tenant_id as string;
    res.json({ webhooks: await listWebhooksAsync(tenant_id), timestamp: new Date().toISOString() });
});

app.get("/admin/webhooks/deliveries", async (req: Request, res: Response) => {
    const tenant_id = req.query.tenant_id as string;
    const rawLimit = parseInt(String(req.query.limit ?? "50"), 10);
    const limit = Math.min(Math.max(Number.isFinite(rawLimit) ? rawLimit : 50, 1), 1000);
    res.json({
        deliveries: await listWebhookDeliveriesAsync(tenant_id, limit),
        timestamp: new Date().toISOString(),
    });
});

app.post("/admin/webhooks", async (req: Request, res: Response) => {
    const parsed = CreateWebhookBodySchema.safeParse(req.body || {});
    if (!parsed.success) {
        res.status(400).json({ error: "Invalid request payload", details: parsed.error.issues });
        return;
    }
    try {
        const webhook = await createWebhookAsync(parsed.data);
        await logAdminActionAsync({
            action: "CREATE_WEBHOOK",
            tenant_id: webhook.tenant_id,
            details: `Subscribed webhook '${webhook.id}' to '${webhook.url}'`,
            ip_address: req.ip || req.socket.remoteAddress,
        });
        res.json({ webhook, timestamp: new Date().toISOString() });
    } catch (err: unknown) {
        res.status(400).json({ error: err instanceof Error ? err.message : "Invalid webhook configuration" });
    }
});

app.delete("/admin/webhooks/:id", async (req: Request, res: Response) => {
    const hookId = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
    const success = await deleteWebhookAsync(hookId);
    if (!success) {
        res.status(404).json({ error: "Webhook not found" });
        return;
    }
    await logAdminActionAsync({
        action: "DELETE_WEBHOOK",
        details: `Deleted webhook '${hookId}'`,
        ip_address: req.ip || req.socket.remoteAddress,
    });
    res.json({ message: "Webhook deleted successfully", timestamp: new Date().toISOString() });
});

app.get("/admin/circuits", async (req: Request, res: Response) => {
    const tenant_id = req.query.tenant_id as string | undefined;
    const project_id = req.query.project_id as string | undefined;
    try {
        const circuits = await getAllCircuitsAcrossTenantsAsync(tenant_id, project_id);
        res.json({ circuits, timestamp: new Date().toISOString() });
    } catch {
        res.status(500).json({ error: "CIRCUITS_QUERY_FAILED", timestamp: new Date().toISOString() });
    }
});

app.post("/admin/circuits/:name/reset", async (req: Request, res: Response) => {
    const circuitName = Array.isArray(req.params.name) ? req.params.name[0] : req.params.name;
    const rawTenantId = req.body?.tenant_id ?? req.query.tenant_id;
    const rawProjectId = req.body?.project_id ?? req.query.project_id;
    const tenant_id = typeof rawTenantId === "string" ? rawTenantId.trim() : "";
    const project_id = typeof rawProjectId === "string" ? rawProjectId.trim() : "";

    if (!tenant_id || !project_id) {
        res.status(400).json({
            error: "MISSING_SCOPE",
            message: "Both tenant_id and project_id are required to reset a circuit breaker.",
            timestamp: new Date().toISOString(),
        });
        return;
    }

    try {
        await resetCircuitAtomicAsync(circuitName, false, tenant_id, project_id);
        await logAdminActionAsync({
            action: "RESET_CIRCUIT",
            tenant_id,
            details: `Reset circuit breaker '${circuitName}' (${tenant_id}/${project_id}) to CLOSED`,
            ip_address: req.ip || req.socket.remoteAddress,
        });
        res.json({
            message: `Circuit '${circuitName}' reset to CLOSED`,
            tenant_id,
            project_id,
            timestamp: new Date().toISOString(),
        });
    } catch (err: unknown) {
        res.status(400).json({ error: err instanceof Error ? err.message : "Failed to reset circuit" });
    }
});

app.get("/admin/audit-logs", async (req: Request, res: Response) => {
    const rawLimit = parseInt(String(req.query.limit ?? "100"), 10);
    const limit = Math.min(Math.max(Number.isFinite(rawLimit) ? rawLimit : 100, 1), 1000);
    const action = req.query.action as string | undefined;
    const tenant_id = req.query.tenant_id as string | undefined;
    const since = req.query.since as string | undefined;

    const logs = await listAdminAuditLogsAsync({ limit, action, tenant_id, since });
    res.json({ audit_logs: logs, timestamp: new Date().toISOString() });
});

app.post("/admin/maintenance", async (req: Request, res: Response) => {
    try {
        const result = await runDatabaseMaintenance();
        await logAdminActionAsync({
            action: "RUN_MAINTENANCE",
            details: `Pruned ${result.deleted_checkpoints} checkpoints, ${result.deleted_observations} observations, ${result.deleted_call_logs} call logs`,
            ip_address: req.ip || req.socket.remoteAddress,
        });
        res.json({ maintenance: result, timestamp: new Date().toISOString() });
    } catch (err: unknown) {
        res.status(500).json({ error: err instanceof Error ? err.message : "Maintenance failed" });
    }
});

app.get("/admin/health", async (_req: Request, res: Response) => {
    const uptimeSeconds = Math.floor((Date.now() - START_TIME) / 1000);
    const dbHealth = await RepositoryFactory.getInstance()
        .getDatabaseHealth()
        .catch((err) => ({
            healthy: false,
            backend: RepositoryFactory.getInstance().getBackend(),
            connection_pooled: false,
            latency_ms: -1,
            error: String(err),
        }));

    const storage = await getStorageStats().catch(() => ({
        total_sessions: -1,
        total_checkpoints: -1,
    }));

    let total_circuits = 0;
    let open_circuits = 0;
    let half_open_circuits = 0;
    try {
        const circuits = await getAllCircuitsAcrossTenantsAsync();
        total_circuits = circuits.length;
        open_circuits = circuits.filter((c) => c.state === "OPEN").length;
        half_open_circuits = circuits.filter((c) => c.state === "HALF_OPEN").length;
    } catch {
        /* non-fatal */
    }

    let total_metrics_tracked = 0;
    let confident_baselines = 0;
    try {
        const baselineStats = await getBaselineStatsAsync();
        total_metrics_tracked = baselineStats.total_metrics_tracked;
        confident_baselines = baselineStats.confident_baselines;
    } catch {
        /* non-fatal */
    }

    let usageSummary = { total_calls_this_month: 0, active_tenants_this_month: 0 };
    try {
        usageSummary = await getMonthlyUsageSummaryAsync();
    } catch {
        /* non-fatal */
    }

    res.status(dbHealth.healthy ? 200 : 503).json({
        status: dbHealth.healthy ? "ok" : "degraded",
        server: SERVER_NAME,
        version: SERVER_VERSION,
        uptime_seconds: uptimeSeconds,
        node_version: process.version,
        tools_registered: REGISTERED_TOOLS.length,
        tools: REGISTERED_TOOLS,
        database_health: dbHealth,
        storage: {
            total_sessions: storage.total_sessions,
            total_checkpoints: storage.total_checkpoints,
            checkpoint_limit_per_session: getMaxCheckpointsPerSession(),
            checkpoint_limit_per_tenant: getMaxCheckpointsPerTenant(),
        },
        usage: usageSummary,
        storage_mode: dbHealth.backend,
        storage_note: "Supports runtime backend switching between local SQLite and distributed PostgreSQL.",
        v2_systems: {
            circuit_breaker: {
                total_circuits,
                open_circuits,
                half_open_circuits,
            },
            adaptive_baseline: {
                total_metrics_tracked,
                confident_baselines,
            },
        },
        auth_mode: process.env.AGENTGUARD_API_KEY?.trim()
            ? "authenticated"
            : isDevLocalhostAllowed()
              ? "dev-localhost"
              : "fail-closed (db-keys-only)",
        timestamp: new Date().toISOString(),
    });
});

// ---------------------------------------------------------------------------
// 404 Handler
// ---------------------------------------------------------------------------

app.use((_req: Request, res: Response) => {
    res.status(404).json({
        error: "Not Found",
        message:
            "Available endpoints: POST /mcp, GET /sse, POST /messages, GET /health, GET /admin (Admin Console UI), GET /admin/usage, GET /admin/metrics, GET /admin/tenants, GET /admin/api-keys, GET /admin/circuits, GET /admin/webhooks, POST /admin/maintenance",
        timestamp: new Date().toISOString(),
    });
});

// ---------------------------------------------------------------------------
// Global JSON Error Handler (never emit HTML stack traces or raw internals)
// ---------------------------------------------------------------------------

app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (res.headersSent) {
        return;
    }
    const errObj =
        err && typeof err === "object"
            ? (err as { type?: string; status?: number; statusCode?: number; message?: string })
            : {};
    if (errObj.type === "entity.depth.exceeded") {
        res.status(400).json({
            error: "JSON_DEPTH_EXCEEDED",
            message: `JSON nesting depth exceeds maximum allowed depth of ${MAX_JSON_BODY_DEPTH} levels.`,
            timestamp: new Date().toISOString(),
        });
        return;
    }
    if (errObj.type === "entity.too.large" || errObj.status === 413 || errObj.statusCode === 413) {
        res.status(413).json({
            error: "PAYLOAD_TOO_LARGE",
            message: "Request body exceeds maximum allowed size.",
            timestamp: new Date().toISOString(),
        });
        return;
    }
    if (errObj.type === "entity.parse.failed" || err instanceof SyntaxError) {
        res.status(400).json({
            error: "INVALID_JSON",
            message: "Malformed JSON request body.",
            timestamp: new Date().toISOString(),
        });
        return;
    }
    if (err instanceof URIError || errObj.status === 400 || errObj.statusCode === 400) {
        res.status(400).json({
            error: "BAD_REQUEST",
            message: "Malformed request URL or parameters.",
            timestamp: new Date().toISOString(),
        });
        return;
    }
    const status =
        typeof errObj.status === "number" && errObj.status >= 400 && errObj.status < 600
            ? errObj.status
            : typeof errObj.statusCode === "number" && errObj.statusCode >= 400 && errObj.statusCode < 600
              ? errObj.statusCode
              : 500;
    console.error("[AgentGuard] Unhandled Express error:", errObj.message || String(err));
    res.status(status).json({
        error: status >= 500 ? "INTERNAL_SERVER_ERROR" : "REQUEST_ERROR",
        message: status >= 500 ? "Internal server error" : "Invalid request",
        timestamp: new Date().toISOString(),
    });
});

// ---------------------------------------------------------------------------
// Startup (HTTP or Stdio transport)
// ---------------------------------------------------------------------------

let processErrorHooksRegistered = false;
let activeShutdownHandler: ((signal: string, exitCode?: number) => void) | null = null;

export function registerProcessErrorHooks(): void {
    if (processErrorHooksRegistered) return;
    processErrorHooksRegistered = true;
    process.on("unhandledRejection", (reason) => {
        const msg = reason instanceof Error ? reason.stack || reason.message : String(reason);
        console.error("[AgentGuard] Unhandled promise rejection:", msg);
        if (getUnhandledRejectionPolicy() === "log") {
            return;
        }
        if (activeShutdownHandler) {
            activeShutdownHandler("unhandledRejection", 1);
            return;
        }
        if (isShuttingDown) return;
        isShuttingDown = true;
        console.error("\n[AgentGuard] Received unhandledRejection. Shutting down gracefully…");
        Promise.resolve()
            .then(() => RepositoryFactory.getInstance().close())
            .catch(() => {})
            .finally(() => {
                if (isSqliteOpened()) {
                    try {
                        db.close();
                    } catch {
                        /* ignore if already closed */
                    }
                }
                console.log("[AgentGuard] Server closed. Goodbye.");
                process.exit(1);
            });
    });
    process.on("uncaughtExceptionMonitor", (err) => {
        console.error(
            "[AgentGuard] Uncaught exception:",
            err instanceof Error ? err.stack || err.message : String(err)
        );
    });
}

export function applyHttpServerTimeouts(srv: {
    requestTimeout: number;
    headersTimeout: number;
    keepAliveTimeout: number;
}): void {
    const requestTimeout = parseEnvInt("HTTP_REQUEST_TIMEOUT_MS", 30_000, 1_000, 600_000);
    const keepAliveTimeout = parseEnvInt("HTTP_KEEP_ALIVE_TIMEOUT_MS", 5_000, 1_000, 120_000);
    const headersTimeout = Math.min(
        Math.max(parseEnvInt("HTTP_HEADERS_TIMEOUT_MS", 15_000, 1_000, 120_000), keepAliveTimeout + 1_000),
        Math.max(1_000, requestTimeout - 1_000)
    );
    srv.requestTimeout = requestTimeout;
    srv.headersTimeout = headersTimeout;
    srv.keepAliveTimeout = keepAliveTimeout;
}

async function ensureStartupTenantSeeded(tenantId: string): Promise<void> {
    const cleanId = tenantId.trim();
    if (!cleanId) return;
    const existing = await getTenantAsync(cleanId);
    if (!existing) {
        await createTenantAsync({
            tenant_id: cleanId,
            name: cleanId === "default-tenant" ? "Default Tenant" : cleanId,
            plan: "pro",
        });
    }
}

async function startStdioMode(): Promise<void> {
    registerProcessErrorHooks();
    validateStartupEnv(process.env);
    warnUnprotectedSecurityKeys(process.env);
    assertDistinctAuthKeys();
    await RepositoryFactory.getInstance().initialize();
    await ensureStartupTenantSeeded("default-tenant");
    const stdioTenantId = process.env.AGENTGUARD_STDIO_TENANT_ID?.trim();
    if (stdioTenantId && stdioTenantId !== "default-tenant") {
        await ensureStartupTenantSeeded(stdioTenantId);
    }
    runDatabaseMaintenance().catch((err) => console.error("[AgentGuard] Maintenance error:", err));
    const transport = new StdioServerTransport();
    await server.connect(transport);
    console.error(`[AgentGuard] ${SERVER_NAME} v${SERVER_VERSION} running on stdio transport`);
}

export async function startHttpMode(): Promise<void> {
    registerProcessErrorHooks();
    const startupEnv = validateStartupEnv(process.env);
    warnUnprotectedSecurityKeys(process.env);
    assertDistinctAuthKeys();
    const repoFactory = RepositoryFactory.getInstance();
    await repoFactory.initialize();
    await ensureStartupTenantSeeded("default-tenant");
    const activeBackend = repoFactory.getBackend();
    console.log(`[AgentGuard] Storage schema verified (active backend: ${activeBackend.toUpperCase()})`);
    runDatabaseMaintenance().catch((err) => console.error("[AgentGuard] Maintenance error:", err));

    // Periodic maintenance every 6 hours
    const maintenanceInterval = setInterval(
        () => {
            runDatabaseMaintenance().catch((err) =>
                console.error("[AgentGuard] Scheduled maintenance error:", err)
            );
        },
        6 * 60 * 60 * 1000
    );
    maintenanceInterval.unref();

    // Periodic SQLite WAL checkpoint to bound WAL growth between maintenance runs
    const walCheckpointIntervalMs = parseEnvInt("WAL_CHECKPOINT_INTERVAL_MS", 60_000, 10);
    const walCheckpointInterval = setInterval(() => {
        if (RepositoryFactory.getInstance().getBackend() === "sqlite") {
            runWalCheckpoint("PASSIVE");
        }
    }, walCheckpointIntervalMs);
    walCheckpointInterval.unref();

    const PORT = startupEnv.PORT;
    const HOST = startupEnv.HOST || (process.env.AGENTGUARD_DEV_MODE === "true" ? "127.0.0.1" : "0.0.0.0");
    setServerListenHost(HOST);

    const boxWidth = 50;
    const padLine = (text: string) => `│ ${text.padEnd(boxWidth - 3)}│`;

    const httpServer = app.listen(PORT, HOST, () => {
        const addr = httpServer.address();
        const boundHost = addr && typeof addr === "object" && addr.address ? addr.address : "localhost";
        const boundPort = addr && typeof addr === "object" && addr.port ? addr.port : 3000;
        if (addr && typeof addr === "object" && addr.address) {
            setServerListenHost(addr.address);
        }
        console.log("");
        console.log(`┌${"─".repeat(boxWidth - 2)}┐`);
        console.log(padLine(`     ${SERVER_NAME} v${SERVER_VERSION}`));
        console.log(`├${"─".repeat(boxWidth - 2)}┤`);
        console.log(padLine(`Listening     : ${boundHost}:${boundPort}`));
        console.log(padLine(`MCP endpoint  : http://localhost:${boundPort}/mcp`));
        console.log(padLine(`SSE endpoint  : http://localhost:${boundPort}/sse`));
        console.log(padLine(`Admin Console : http://localhost:${boundPort}/admin`));
        console.log(padLine(`Health check  : http://localhost:${boundPort}/health`));
        console.log(`├${"─".repeat(boxWidth - 2)}┤`);
        console.log(padLine("Registered tools:"));
        REGISTERED_TOOLS.forEach((t) => console.log(padLine(`  • ${t}`)));
        console.log(`└${"─".repeat(boxWidth - 2)}┘`);

        console.log("");
        console.log(
            `[AgentGuard] ℹ️  Storage backend: ${RepositoryFactory.getInstance().getBackend().toUpperCase()}.`
        );

        if (!process.env.AGENTGUARD_API_KEY) {
            if (isDevLocalhostAllowed()) {
                console.warn(
                    "[AgentGuard] ⚠️  AGENTGUARD_API_KEY not set — unauthenticated localhost access enabled via AGENTGUARD_DEV_MODE=true."
                );
            } else {
                console.warn(
                    "[AgentGuard] 🔒 AGENTGUARD_API_KEY not set — unauthenticated /mcp requests are REFUSED (only DB API keys accepted)."
                );
            }
        } else {
            console.log("[AgentGuard] ✅  API key authentication enabled");
        }

        if (!process.env.AGENTGUARD_ADMIN_KEY) {
            if (isDevLocalhostAllowed()) {
                console.warn(
                    "[AgentGuard] ⚠️  AGENTGUARD_ADMIN_KEY not set — Admin Console open on localhost via AGENTGUARD_DEV_MODE=true."
                );
            } else {
                console.warn(
                    "[AgentGuard] 🔒 AGENTGUARD_ADMIN_KEY not set — /admin access is REFUSED by default."
                );
            }
        } else {
            console.log("[AgentGuard] ✅  Admin Console protected by AGENTGUARD_ADMIN_KEY");
        }
    });
    applyHttpServerTimeouts(httpServer);

    function shutdown(signal: string, exitCode: number = 0): void {
        if (isShuttingDown) return;
        isShuttingDown = true;
        console.log(`\n[AgentGuard] Received ${signal}. Shutting down gracefully…`);
        clearInterval(maintenanceInterval);
        clearInterval(walCheckpointInterval);
        clearInterval(sseReaperInterval);
        for (const session of sseSessions.values()) {
            session.server.close().catch(() => {});
        }
        sseSessions.clear();

        const drainGraceMs = parseEnvInt("SHUTDOWN_GRACE_MS", 5000, 0, 30_000);
        const closeHttpServer = () => {
            httpServer.close(async (err) => {
                await flushAdminAuthFailedAuditLogs().catch(() => {});
                await RepositoryFactory.getInstance()
                    .close()
                    .catch(() => {});
                if (isSqliteOpened()) {
                    try {
                        db.close();
                    } catch {
                        /* ignore if already closed */
                    }
                }
                if (err) {
                    console.error("[AgentGuard] Error during shutdown:", err);
                    process.exit(1);
                }
                console.log("[AgentGuard] Server closed. Goodbye.");
                process.exit(exitCode);
            });
            httpServer.closeIdleConnections?.();
        };

        if (drainGraceMs > 0) {
            setTimeout(closeHttpServer, drainGraceMs);
        } else {
            closeHttpServer();
        }

        setTimeout(() => {
            console.error("[AgentGuard] Forced shutdown after 10s timeout.");
            httpServer.closeIdleConnections?.();
            Promise.resolve()
                .then(() => RepositoryFactory.getInstance().close())
                .catch(() => {})
                .finally(() => {
                    if (isSqliteOpened()) {
                        try {
                            db.close();
                        } catch {
                            /* ignore */
                        }
                    }
                    process.exit(1);
                });
        }, 10_000 + drainGraceMs).unref();
    }

    activeShutdownHandler = shutdown;
    process.on("SIGTERM", () => shutdown("SIGTERM", 0));
    process.on("SIGINT", () => shutdown("SIGINT", 0));
}

if (require.main === module) {
    const isStdio = process.argv.includes("--stdio") || process.env.MCP_TRANSPORT === "stdio";
    if (isStdio) {
        startStdioMode().catch((err) => {
            console.error("[AgentGuard] Fatal stdio error:", err);
            process.exit(1);
        });
    } else {
        startHttpMode().catch((err) => {
            console.error(
                "[AgentGuard] Fatal startup error:",
                err instanceof Error ? err.message : String(err)
            );
            process.exit(1);
        });
    }
}
