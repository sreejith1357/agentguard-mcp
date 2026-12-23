// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP — Multi-Tenant Bearer Token Authentication & Identity Utility
 *
 * Fail-closed defaults:
 *  - `/admin` refuses access when AGENTGUARD_ADMIN_KEY is unset unless
 *    AGENTGUARD_DEV_MODE=true AND the server is listening strictly on localhost.
 *  - Tenant-facing keys (AGENTGUARD_API_KEY or DB tenant api_keys) NEVER grant `/admin` access.
 *  - `/mcp` and `/sse` / `/messages` refuse unauthenticated access when AGENTGUARD_API_KEY
 *    is unset unless AGENTGUARD_DEV_MODE=true AND listening strictly on localhost.
 */

import type { Request } from "express";
import crypto from "node:crypto";
import { AsyncLocalStorage } from "node:async_hooks";
import {
    registerTenantDeletionListener,
    verifyApiKey,
    verifyApiKeyAsync,
    type ValidatedKeyContext,
} from "./apiKeyStore.js";
import { getControlPlaneRepository } from "../repositories/factory.js";
import { parseEnvInt } from "./validation.js";

export interface TenantIdentity {
    tenant_id: string;
    project_id: string;
    env: string;
    rate_limit: number;
    plan?: string;
    monthly_quota?: number;
    scopes?: string[];
    /** Non-secret identifier of the credential used to authenticate this request. */
    credentialId?: string;
    /** True when HTTP ingress already checked scopes/rate-limit/quota for this request. */
    httpIngressChecked?: boolean;
    /** Counter incremented by per-tool governance wrapper to prevent duplicate call logs. */
    toolCallsLogged?: number;
}

export interface AuthResult {
    authenticated: boolean;
    identity?: TenantIdentity;
    /** Non-secret identifier of the credential used to authenticate this request. */
    credentialId?: string;
    error?: string;
}

let serverListenHost: string | null = null;

/**
 * Ensures AGENTGUARD_ADMIN_KEY and AGENTGUARD_API_KEY are never configured to the same secret.
 * Throws an error if both are non-empty and identical.
 */
export function assertDistinctAuthKeys(): void {
    const adminKey = process.env.AGENTGUARD_ADMIN_KEY?.trim() || "";
    const apiKey = process.env.AGENTGUARD_API_KEY?.trim() || "";
    if (adminKey !== "" && apiKey !== "" && adminKey === apiKey) {
        throw new Error(
            "Security configuration error: AGENTGUARD_ADMIN_KEY must not equal AGENTGUARD_API_KEY. Refusing to start."
        );
    }
}

export function setServerListenHost(host: string | null): void {
    serverListenHost = host;
}

function isLoopbackAddress(addr?: string | null): boolean {
    if (!addr) return false;
    const clean = addr.trim().toLowerCase();
    return clean === "127.0.0.1" || clean === "::1" || clean === "localhost" || clean === "::ffff:127.0.0.1";
}

export function safeCredentialEqual(a: string, b: string): boolean {
    const aBuf = Buffer.from(a, "utf8");
    const bBuf = Buffer.from(b, "utf8");
    return aBuf.length === bBuf.length && crypto.timingSafeEqual(aBuf, bBuf);
}

/**
 * Validates that an HTTP Host header strictly identifies localhost, 127.0.0.1, or [::1]
 * (with optional valid port).
 */
export function isAllowedLocalHostHeader(hostHeader?: string | string[]): boolean {
    if (!hostHeader || Array.isArray(hostHeader)) return false;
    const host = hostHeader.trim().toLowerCase();
    if (!host || /[\s,@/]/.test(host)) return false;

    if (host.startsWith("[")) {
        const m = /^\[([^\]]+)\](?::(\d+))?$/.exec(host);
        if (!m || m[1] !== "::1") return false;
        if (m[2] !== undefined) {
            const port = Number(m[2]);
            if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
        }
        return true;
    }

    const parts = host.split(":");
    if (parts.length > 2) return false;
    if (parts[0] !== "localhost" && parts[0] !== "127.0.0.1") return false;
    if (parts.length === 2) {
        if (!/^\d+$/.test(parts[1])) return false;
        const port = Number(parts[1]);
        if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
    }
    return true;
}

/**
 * Validates that a present HTTP Origin header strictly identifies a local origin
 * (http/https on localhost, 127.0.0.1, or [::1]). Rejects `Origin: null` and non-local origins.
 */
export function isAllowedLocalOriginHeader(originHeader?: string | string[]): boolean {
    if (!originHeader || Array.isArray(originHeader)) return false;
    const trimmed = originHeader.trim();
    if (!trimmed || trimmed.toLowerCase() === "null" || trimmed.endsWith("/")) return false;

    try {
        const parsed = new URL(trimmed);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
        if (parsed.username !== "" || parsed.password !== "") return false;
        if (parsed.pathname !== "/" || parsed.search !== "" || parsed.hash !== "") return false;
        const hostname = parsed.hostname.toLowerCase();
        return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
    } catch {
        return false;
    }
}

/**
 * Returns true when AGENTGUARD_DEV_MODE=true and at least one primary env key
 * (AGENTGUARD_API_KEY or AGENTGUARD_ADMIN_KEY) is unset.
 */
export function isDevModeWithoutKeys(): boolean {
    if (process.env.AGENTGUARD_DEV_MODE !== "true") {
        return false;
    }
    const hasApiKey = Boolean(process.env.AGENTGUARD_API_KEY?.trim());
    const hasAdminKey = Boolean(process.env.AGENTGUARD_ADMIN_KEY?.trim());
    return !hasApiKey || !hasAdminKey;
}

/**
 * Returns true ONLY when the explicit dev flag is enabled AND the server's
 * configured listen host, socket local address, Host header, and any present Origin header
 * are strictly localhost/127.0.0.1/[::1].
 */
export function isDevLocalhostAllowed(req?: Request): boolean {
    if (process.env.AGENTGUARD_DEV_MODE !== "true") {
        return false;
    }

    const effectiveHost = process.env.HOST?.trim() || serverListenHost || "0.0.0.0";
    if (!isLoopbackAddress(effectiveHost)) {
        return false;
    }

    if (req) {
        const headers = req.headers ?? {};
        if (
            headers["x-forwarded-for"] !== undefined ||
            headers["x-forwarded-host"] !== undefined ||
            headers["x-forwarded-proto"] !== undefined
        ) {
            return false;
        }
        const socketLocal = req.socket?.localAddress;
        if (socketLocal && !isLoopbackAddress(socketLocal)) {
            return false;
        }
        if (!isAllowedLocalHostHeader(headers.host)) {
            return false;
        }
        if (headers.origin !== undefined && !isAllowedLocalOriginHeader(headers.origin)) {
            return false;
        }
    }

    return true;
}

/** AsyncLocalStorage container for request-scoped tenant identity propagation */
export const tenantContextStorage = new AsyncLocalStorage<TenantIdentity>();

export class MissingTenantContextError extends Error {
    constructor(message = "Missing active HTTP tenant context; refusing fallback to default-tenant.") {
        super(message);
        this.name = "MissingTenantContextError";
    }
}

/**
 * Returns the active TenantIdentity for the current async execution context.
 * Always requires explicit AsyncLocalStorage tenant context unless running on stdio transport (`--stdio` or `MCP_TRANSPORT=stdio`).
 */
export function getTenantContext(): TenantIdentity {
    const active = tenantContextStorage.getStore();
    if (active) return active;

    const isStdio = process.argv.includes("--stdio") || process.env.MCP_TRANSPORT === "stdio";
    if (!isStdio) {
        throw new MissingTenantContextError();
    }

    const stdioScopesRaw = process.env.AGENTGUARD_STDIO_SCOPES?.trim();
    const stdioScopes = stdioScopesRaw
        ? stdioScopesRaw
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean)
        : undefined;

    return {
        tenant_id: process.env.AGENTGUARD_STDIO_TENANT_ID?.trim() || "default-tenant",
        project_id: process.env.AGENTGUARD_STDIO_PROJECT_ID?.trim() || "default-project",
        env: process.env.NODE_ENV === "production" ? "production" : "development",
        rate_limit: 10000,
        credentialId: "stdio",
        ...(stdioScopes && stdioScopes.length > 0 ? { scopes: stdioScopes } : {}),
    };
}

/**
 * Resolves `(tenant_id, project_id)` without requiring ALS context when both IDs
 * are explicitly supplied (e.g., cross-tenant /admin routes), while still failing
 * closed via `getTenantContext()` if either ID is omitted.
 */
export function resolveTenantScope(
    tenantId?: string,
    projectId?: string
): { tenant_id: string; project_id: string } {
    if (tenantId !== undefined && projectId !== undefined) {
        return { tenant_id: tenantId, project_id: projectId };
    }
    const ctx = getTenantContext();
    return {
        tenant_id: tenantId ?? ctx.tenant_id,
        project_id: projectId ?? ctx.project_id,
    };
}

/**
 * Constant-time UTF-8 string comparison to avoid length/byte timing leaks.
 */
function safeTokenEqual(a: string, b: string): boolean {
    const aBuf = Buffer.from(a, "utf8");
    const bBuf = Buffer.from(b, "utf8");
    return aBuf.length === bBuf.length && crypto.timingSafeEqual(aBuf, bBuf);
}

const TENANT_SEGMENT_RE = /^[a-zA-Z0-9_-]{1,64}$/;

/**
 * Authenticate an incoming Express HTTP request for `/mcp`, `/sse`, and `/messages`.
 * Supports DB hashed API keys and AGENTGUARD_API_KEY env key.
 * Refuses unauthenticated requests by default unless AGENTGUARD_DEV_MODE=true on localhost.
 */
function finishTokenAuth(
    tokenKey: string,
    customTenantId: string | null,
    customProjectId: string,
    customEnv: string,
    envApiKey: string,
    dbKeyCtx: ValidatedKeyContext | null
): AuthResult {
    if (dbKeyCtx) {
        if (customTenantId !== null && customTenantId !== dbKeyCtx.tenant_id) {
            return {
                authenticated: false,
                error: "Tenant segment in structured Bearer token does not match API key tenant.",
            };
        }
        const credentialId = `db:${dbKeyCtx.key_id}`;
        return {
            authenticated: true,
            credentialId,
            identity: {
                tenant_id: dbKeyCtx.tenant_id,
                project_id: customProjectId,
                env: customEnv,
                rate_limit: dbKeyCtx.monthly_quota,
                plan: dbKeyCtx.plan,
                monthly_quota: dbKeyCtx.monthly_quota,
                credentialId,
                ...(dbKeyCtx.scopes !== null ? { scopes: dbKeyCtx.scopes } : {}),
            },
        };
    }

    if (envApiKey !== "" && safeTokenEqual(tokenKey, envApiKey)) {
        const allowTenantOverride = process.env.AGENTGUARD_ALLOW_MASTER_TENANT_OVERRIDE === "true";
        const resolvedTenantId = allowTenantOverride && customTenantId ? customTenantId : "default-tenant";
        const resolvedProjectId = allowTenantOverride ? customProjectId : "default-project";
        const resolvedEnv = allowTenantOverride ? customEnv : "production";
        const keyDigest = crypto.createHash("sha256").update(tokenKey).digest("hex");
        const credentialId = `env:${keyDigest}`;
        return {
            authenticated: true,
            credentialId,
            identity: {
                tenant_id: resolvedTenantId,
                project_id: resolvedProjectId,
                env: resolvedEnv,
                rate_limit: 10000,
                credentialId,
            },
        };
    }

    return {
        authenticated: false,
        error: "Invalid, expired, or revoked API key",
    };
}

function extractBearerComponents(
    req: Request,
    envApiKey: string = ""
): {
    empty?: boolean;
    error?: string;
    tokenKey?: string;
    customTenantId?: string | null;
    customProjectId?: string;
    customEnv?: string;
} {
    const authHeader = req.headers["authorization"] || req.headers["Authorization"];
    if (!authHeader || typeof authHeader !== "string" || authHeader.trim() === "") {
        return { empty: true };
    }

    const trimmedHeader = authHeader.trim();
    const tokenRaw = trimmedHeader.startsWith("Bearer ") ? trimmedHeader.slice(7).trim() : trimmedHeader;
    if (!tokenRaw) {
        return { error: "Empty Bearer token" };
    }

    // Check unsplit credential first so secrets containing colons work cleanly.
    if (envApiKey && safeTokenEqual(tokenRaw, envApiKey)) {
        return {
            tokenKey: tokenRaw,
            customTenantId: null,
            customProjectId: "default-project",
            customEnv: "production",
        };
    }

    let tokenKey = tokenRaw;
    let customTenantId: string | null = null;
    let customProjectId = "default-project";
    let customEnv = "production";

    const parts = tokenRaw.split(":");
    if (
        parts.length >= 4 &&
        TENANT_SEGMENT_RE.test(parts[0]) &&
        TENANT_SEGMENT_RE.test(parts[1]) &&
        TENANT_SEGMENT_RE.test(parts[2])
    ) {
        const trailingKey = parts.slice(3).join(":");
        if (trailingKey) {
            customTenantId = parts[0];
            customProjectId = parts[1];
            customEnv = parts[2];
            tokenKey = trailingKey;
        }
    }

    return { tokenKey, customTenantId, customProjectId, customEnv };
}

/**
 * Synchronous Express HTTP authentication (SQLite fast-path).
 */
export function authenticateRequest(req: Request): AuthResult {
    const envApiKey = process.env.AGENTGUARD_API_KEY?.trim() || "";
    const parsed = extractBearerComponents(req, envApiKey);

    if (parsed.empty) {
        if (!envApiKey && isDevLocalhostAllowed(req)) {
            return {
                authenticated: true,
                credentialId: "dev:open",
                identity: {
                    tenant_id: "default-tenant",
                    project_id: "default-project",
                    env: "development",
                    rate_limit: 10000,
                    credentialId: "dev:open",
                },
            };
        }
        return {
            authenticated: false,
            error: envApiKey
                ? "Missing Authorization header. Use: Bearer <your-api-key>"
                : "MCP authentication required: set AGENTGUARD_API_KEY or pass a valid tenant API key (or set AGENTGUARD_DEV_MODE=true on localhost).",
        };
    }

    if (parsed.error || !parsed.tokenKey) {
        return { authenticated: false, error: parsed.error || "Empty Bearer token" };
    }

    const dbKeyCtx = verifyApiKey(parsed.tokenKey);
    return finishTokenAuth(
        parsed.tokenKey,
        parsed.customTenantId ?? null,
        parsed.customProjectId ?? "default-project",
        parsed.customEnv ?? "production",
        envApiKey,
        dbKeyCtx
    );
}

/**
 * Async-safe Express HTTP authentication supporting both SQLite and PostgreSQL backends.
 */
export async function authenticateRequestAsync(req: Request): Promise<AuthResult> {
    const envApiKey = process.env.AGENTGUARD_API_KEY?.trim() || "";
    const parsed = extractBearerComponents(req, envApiKey);

    if (parsed.empty) {
        if (!envApiKey && isDevLocalhostAllowed(req)) {
            return {
                authenticated: true,
                credentialId: "dev:open",
                identity: {
                    tenant_id: "default-tenant",
                    project_id: "default-project",
                    env: "development",
                    rate_limit: 10000,
                    credentialId: "dev:open",
                },
            };
        }
        return {
            authenticated: false,
            error: envApiKey
                ? "Missing Authorization header. Use: Bearer <your-api-key>"
                : "MCP authentication required: set AGENTGUARD_API_KEY or pass a valid tenant API key (or set AGENTGUARD_DEV_MODE=true on localhost).",
        };
    }

    if (parsed.error || !parsed.tokenKey) {
        return { authenticated: false, error: parsed.error || "Empty Bearer token" };
    }

    const dbKeyCtx = await verifyApiKeyAsync(parsed.tokenKey);
    return finishTokenAuth(
        parsed.tokenKey,
        parsed.customTenantId ?? null,
        parsed.customProjectId ?? "default-project",
        parsed.customEnv ?? "production",
        envApiKey,
        dbKeyCtx
    );
}

/**
 * Verifies if the incoming Authorization header contains a valid AGENTGUARD_ADMIN_KEY.
 * Refuses access when AGENTGUARD_ADMIN_KEY is unset unless AGENTGUARD_DEV_MODE=true
 * and the server is listening strictly on localhost (and no bogus auth header was sent).
 * NEVER accepts tenant-facing keys (AGENTGUARD_API_KEY or DB tenant api_keys).
 */
export function verifyAdminKey(authHeader?: string, req?: Request): boolean {
    const adminKey = (process.env.AGENTGUARD_ADMIN_KEY || "").trim();

    if (adminKey === "") {
        if (authHeader && typeof authHeader === "string" && authHeader.trim() !== "") {
            return false;
        }
        return isDevLocalhostAllowed(req);
    }

    if (!authHeader || typeof authHeader !== "string") {
        return false;
    }

    const trimmed = authHeader.trim();
    const tokenRaw = trimmed.startsWith("Bearer ") ? trimmed.slice(7).trim() : trimmed;
    if (!tokenRaw) return false;

    if (safeTokenEqual(tokenRaw, adminKey)) {
        return true;
    }

    return false;
}

// ---------------------------------------------------------------------------
// Bounded Per-Tenant Project Capacity Tracking (`MAX_PROJECTS_PER_TENANT`)
// ---------------------------------------------------------------------------

const MAX_PROJECT_CACHE_TENANTS = 10_000;
const tenantProjectsCache = new Map<string, Set<string>>();
const tenantProjectsInFlight = new Map<string, Promise<Set<string>>>();

function setBoundedTenantProjects(tenantId: string, projects: Set<string>): void {
    if (tenantProjectsCache.has(tenantId)) {
        tenantProjectsCache.delete(tenantId);
    } else if (tenantProjectsCache.size >= MAX_PROJECT_CACHE_TENANTS) {
        const oldest = tenantProjectsCache.keys().next().value;
        if (oldest !== undefined) tenantProjectsCache.delete(oldest);
    }
    tenantProjectsCache.set(tenantId, projects);
}

async function getOrLoadTenantProjects(tenantId: string, maxProjects: number): Promise<Set<string>> {
    const cached = tenantProjectsCache.get(tenantId);
    if (cached) {
        // Maintain LRU freshness on warm lookup
        setBoundedTenantProjects(tenantId, cached);
        return cached;
    }

    const inFlight = tenantProjectsInFlight.get(tenantId);
    if (inFlight) {
        return await inFlight;
    }

    const loader = (async () => {
        try {
            const repo = getControlPlaneRepository();
            const existing = repo.listDistinctProjectsForTenant
                ? await repo.listDistinctProjectsForTenant(tenantId, maxProjects + 1)
                : [];
            const set = new Set<string>(existing.slice(0, maxProjects));
            setBoundedTenantProjects(tenantId, set);
            return set;
        } finally {
            tenantProjectsInFlight.delete(tenantId);
        }
    })();

    tenantProjectsInFlight.set(tenantId, loader);
    return await loader;
}

/**
 * Enforces `MAX_PROJECTS_PER_TENANT` (default `50`) for `(tenant_id, project_id)` without
 * allowing attacker-controlled random `project_id`s to grow memory or DB cardinality beyond the cap.
 */
export async function ensureTenantProjectAllowedAsync(
    tenantId: string,
    projectId: string
): Promise<{ allowed: boolean; error?: "PROJECT_CAP_REACHED"; count: number; limit: number }> {
    const maxProjects = parseEnvInt("MAX_PROJECTS_PER_TENANT", 50, 1, 10_000);
    const cleanProject = projectId.trim() || "default-project";
    const projects = await getOrLoadTenantProjects(tenantId, maxProjects);

    if (projects.has(cleanProject)) {
        return { allowed: true, count: projects.size, limit: maxProjects };
    }
    if (projects.size >= maxProjects) {
        return { allowed: false, error: "PROJECT_CAP_REACHED", count: projects.size, limit: maxProjects };
    }
    projects.add(cleanProject);
    return { allowed: true, count: projects.size, limit: maxProjects };
}

export function getTrackedProjectCountForTenant(tenantId: string): number {
    return tenantProjectsCache.get(tenantId)?.size ?? 0;
}

export function invalidateTenantProjectCache(tenantId?: string): void {
    if (tenantId) {
        tenantProjectsCache.delete(tenantId);
        tenantProjectsInFlight.delete(tenantId);
    } else {
        tenantProjectsCache.clear();
        tenantProjectsInFlight.clear();
    }
}

registerTenantDeletionListener((tid) => {
    invalidateTenantProjectCache(tid);
});
