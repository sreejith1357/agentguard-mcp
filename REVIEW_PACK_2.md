# AgentGuard MCP v4.0.0 — Security & Hardening Review Pack (Part 2/4)

### src/utils/auth.ts

```ts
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
import { verifyApiKey, verifyApiKeyAsync, type ValidatedKeyContext } from "./apiKeyStore.js";

export interface TenantIdentity {
    tenant_id: string;
    project_id: string;
    env: string;
    rate_limit: number;
    plan?: string;
    monthly_quota?: number;
    scopes?: string[];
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
    return (
        clean === "127.0.0.1" ||
        clean === "::1" ||
        clean === "localhost" ||
        clean === "::ffff:127.0.0.1"
    );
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
        const socketLocal = req.socket?.localAddress;
        if (socketLocal && !isLoopbackAddress(socketLocal)) {
            return false;
        }
        if (!isAllowedLocalHostHeader(req.headers?.host)) {
            return false;
        }
        if (req.headers?.origin !== undefined && !isAllowedLocalOriginHeader(req.headers.origin)) {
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

let requireExplicitTenantContext = false;

/** Enables fail-closed behavior for getTenantContext() in HTTP server mode. */
export function setRequireExplicitTenantContext(enabled: boolean): void {
    requireExplicitTenantContext = enabled;
}

/**
 * Returns the active TenantIdentity for the current async execution context.
 */
export function getTenantContext(): TenantIdentity {
    const active = tenantContextStorage.getStore();
    if (active) return active;

    const isStdio = process.argv.includes("--stdio") || process.env.MCP_TRANSPORT === "stdio";
    if (requireExplicitTenantContext && !isStdio) {
        throw new MissingTenantContextError();
    }

    const stdioScopesRaw = process.env.AGENTGUARD_STDIO_SCOPES?.trim();
    const stdioScopes = stdioScopesRaw
        ? stdioScopesRaw.split(",").map((s) => s.trim()).filter(Boolean)
        : undefined;

    return {
        tenant_id: process.env.AGENTGUARD_STDIO_TENANT_ID?.trim() || "default-tenant",
        project_id: process.env.AGENTGUARD_STDIO_PROJECT_ID?.trim() || "default-project",
        env: process.env.NODE_ENV === "production" ? "production" : "development",
        rate_limit: 10000,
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
        return {
            authenticated: true,
            credentialId: `db:${dbKeyCtx.key_id}`,
            identity: {
                tenant_id: dbKeyCtx.tenant_id,
                project_id: customProjectId,
                env: customEnv,
                rate_limit: dbKeyCtx.monthly_quota,
                plan: dbKeyCtx.plan,
                monthly_quota: dbKeyCtx.monthly_quota,
                ...(dbKeyCtx.scopes && dbKeyCtx.scopes.length > 0 ? { scopes: dbKeyCtx.scopes } : {}),
            },
        };
    }

    if (envApiKey !== "" && safeTokenEqual(tokenKey, envApiKey)) {
        const allowTenantOverride = process.env.AGENTGUARD_ALLOW_MASTER_TENANT_OVERRIDE !== "false";
        const resolvedTenantId = allowTenantOverride && customTenantId ? customTenantId : "default-tenant";
        const resolvedProjectId = allowTenantOverride ? customProjectId : "default-project";
        const resolvedEnv = allowTenantOverride ? customEnv : "production";
        const keyDigest = crypto.createHash("sha256").update(tokenKey).digest("hex");
        return {
            authenticated: true,
            credentialId: `env:${keyDigest}`,
            identity: {
                tenant_id: resolvedTenantId,
                project_id: resolvedProjectId,
                env: resolvedEnv,
                rate_limit: 10000,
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
```

### src/utils/apiKeyStore.ts

```ts
// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP v3.1.2 — API Key & Tenant Management Store
 *
 * Provides cryptographic generation, SHA-256 hashing, expiry & scope enforcement,
 * lookup, creation, and revocation of tenant API keys backed by SQLite.
 */

import crypto from "node:crypto";
import { getControlPlaneRepository } from "../repositories/factory.js";
import type { ControlPlaneTenantRecord, ControlPlaneApiKeyRow, ControlPlaneVerifiedKey } from "../repositories/interfaces.js";
import { parseEnvInt } from "./validation.js";

export type TenantRecord = ControlPlaneTenantRecord;

export interface ApiKeySummary {
    id: string;
    tenant_id: string;
    prefix: string;
    name: string;
    is_active: boolean;
    expires_at: string | null;
    scopes: string[] | null;
    created_at: string;
    last_used_at: string | null;
}

export interface ValidatedKeyContext {
    key_id: string;
    tenant_id: string;
    plan: "free" | "starter" | "pro" | "team";
    monthly_quota: number;
    status: "active" | "suspended";
    expires_at: string | null;
    scopes: string[] | null;
}

export const PLAN_QUOTAS: Record<string, number> = {
    free: 1000,
    starter: 50000,
    pro: 500000,
    team: 5000000,
};

// Simple in-memory cache for ultra-fast verification hot paths (default 5s revocation window)
const keyCache = new Map<string, { data: ValidatedKeyContext | null; expiresAt: number }>();
function getKeyCacheTtlMs(): number {
    return parseEnvInt("API_KEY_CACHE_TTL_MS", 5000, 0, 60000);
}
let tenantQuotaCacheEpoch = 0;

export function getTenantQuotaCacheEpoch(): number {
    return tenantQuotaCacheEpoch;
}

export function bumpTenantQuotaCacheEpoch(): void {
    tenantQuotaCacheEpoch += 1;
}

export function clearApiKeyCache(): void {
    keyCache.clear();
    bumpTenantQuotaCacheEpoch();
}

export function hashApiKey(rawKey: string): string {
    return crypto.createHash("sha256").update(rawKey).digest("hex");
}

function parseScopes(raw: string | null | undefined): string[] | null {
    if (!raw) return null;
    try {
        const parsed = JSON.parse(raw);
        return Array.isArray(parsed) && parsed.length > 0 ? parsed.map(String) : null;
    } catch {
        return null;
    }
}

function buildValidatedContext(row: ControlPlaneVerifiedKey | null, keyHash: string, now: number): ValidatedKeyContext | null {
    const ttlMs = getKeyCacheTtlMs();
    if (!row) {
        keyCache.set(keyHash, { data: null, expiresAt: now + ttlMs });
        return null;
    }

    if (row.expires_at && new Date(row.expires_at).getTime() <= now) {
        keyCache.set(keyHash, { data: null, expiresAt: now + ttlMs });
        return null;
    }

    const touchRes = getControlPlaneRepository().touchApiKeyLastUsed(row.key_id, new Date().toISOString());
    if (touchRes instanceof Promise) touchRes.catch(() => {});

    const context: ValidatedKeyContext = {
        key_id: row.key_id,
        tenant_id: row.tenant_id,
        plan: (row.plan as any) || "free",
        monthly_quota: row.monthly_quota || PLAN_QUOTAS[row.plan] || 1000,
        status: (row.status as any) || "active",
        expires_at: row.expires_at || null,
        scopes: parseScopes(row.scopes_json),
    };

    keyCache.set(keyHash, { data: context, expiresAt: now + ttlMs });
    return context;
}

function getCachedKey(keyHash: string, now: number): { hit: boolean; value: ValidatedKeyContext | null } {
    const cached = keyCache.get(keyHash);
    if (cached && cached.expiresAt > now) {
        if (cached.data?.expires_at && new Date(cached.data.expires_at).getTime() <= now) {
            keyCache.delete(keyHash);
            return { hit: true, value: null };
        }
        return { hit: true, value: cached.data };
    }
    return { hit: false, value: null };
}

/**
 * Validates a raw API key string against the database (sync fast-path for SQLite).
 */
export function verifyApiKey(rawKey: string): ValidatedKeyContext | null {
    if (!rawKey || typeof rawKey !== "string") return null;

    const keyHash = hashApiKey(rawKey);
    const now = Date.now();
    const cached = getCachedKey(keyHash, now);
    if (cached.hit) return cached.value;

    try {
        const res = getControlPlaneRepository().verifyApiKeyByHash(keyHash);
        if (res instanceof Promise) {
            res.catch(() => {});
            return null;
        }
        return buildValidatedContext(res, keyHash, now);
    } catch (err) {
        console.error("Error in verifyApiKey:", err);
        return null;
    }
}

/**
 * Async-safe API key verification across SQLite and PostgreSQL backends.
 */
export async function verifyApiKeyAsync(rawKey: string): Promise<ValidatedKeyContext | null> {
    if (!rawKey || typeof rawKey !== "string") return null;

    const keyHash = hashApiKey(rawKey);
    const now = Date.now();
    const cached = getCachedKey(keyHash, now);
    if (cached.hit) return cached.value;

    try {
        const row = await getControlPlaneRepository().verifyApiKeyByHash(keyHash);
        return buildValidatedContext(row, keyHash, now);
    } catch (err) {
        console.error("Error in verifyApiKeyAsync:", err);
        return null;
    }
}

/**
 * Generates a new API key for a tenant with optional expiration (days or ISO timestamp) and tool scopes.
 */
function prepareNewApiKey(params: {
    tenant_id: string;
    name?: string;
    expires_in_days?: number;
    expires_at?: string;
    scopes?: string[];
}) {
    const randomBytes = crypto.randomBytes(24).toString("hex");
    const rawKey = `ag_live_${randomBytes}`;
    const keyHash = hashApiKey(rawKey);
    const prefix = rawKey.slice(0, 15) + "...";
    const id = `key_${crypto.randomBytes(8).toString("hex")}`;
    const createdAt = new Date().toISOString();
    const keyName = params.name?.trim() || "Default Key";

    let expiresAt: string | null = null;
    if (params.expires_at) {
        const d = new Date(params.expires_at);
        if (Number.isNaN(d.getTime())) {
            throw new Error(`Invalid expires_at timestamp: '${params.expires_at}'`);
        }
        expiresAt = d.toISOString();
    } else if (typeof params.expires_in_days === "number" && params.expires_in_days > 0) {
        expiresAt = new Date(Date.now() + params.expires_in_days * 24 * 60 * 60 * 1000).toISOString();
    }

    const cleanScopes =
        Array.isArray(params.scopes) && params.scopes.length > 0
            ? params.scopes.map((s) => s.trim()).filter(Boolean)
            : null;
    const scopesJson = cleanScopes && cleanScopes.length > 0 ? JSON.stringify(cleanScopes) : null;

    return { rawKey, keyHash, prefix, id, createdAt, keyName, expiresAt, cleanScopes, scopesJson };
}

function mapApiKeyRow(r: ControlPlaneApiKeyRow): ApiKeySummary {
    return {
        id: r.id,
        tenant_id: r.tenant_id,
        prefix: r.prefix,
        name: r.name,
        is_active: r.is_active,
        expires_at: r.expires_at || null,
        scopes: parseScopes(r.scopes_json),
        created_at: r.created_at,
        last_used_at: r.last_used_at,
    };
}

function invalidateCachedKeysForTenant(tenant_id: string): void {
    for (const [hash, entry] of keyCache.entries()) {
        if (entry.data?.tenant_id === tenant_id) {
            keyCache.delete(hash);
        }
    }
}

export function createApiKey(params: {
    tenant_id: string;
    name?: string;
    expires_in_days?: number;
    expires_at?: string;
    scopes?: string[];
}): {
    key: string;
    id: string;
    prefix: string;
    tenant_id: string;
    name: string;
    expires_at: string | null;
    scopes: string[] | null;
} {
    const tenant = getTenant(params.tenant_id);
    if (!tenant) {
        throw new Error(`Tenant '${params.tenant_id}' does not exist.`);
    }

    const prep = prepareNewApiKey(params);
    const res = getControlPlaneRepository().insertApiKey({
        id: prep.id,
        tenant_id: params.tenant_id,
        key_hash: prep.keyHash,
        prefix: prep.prefix,
        name: prep.keyName,
        expires_at: prep.expiresAt,
        scopes_json: prep.scopesJson,
        created_at: prep.createdAt,
    });
    if (res instanceof Promise) res.catch(() => {});

    return {
        key: prep.rawKey,
        id: prep.id,
        prefix: prep.prefix,
        tenant_id: params.tenant_id,
        name: prep.keyName,
        expires_at: prep.expiresAt,
        scopes: prep.cleanScopes,
    };
}

export async function createApiKeyAsync(params: {
    tenant_id: string;
    name?: string;
    expires_in_days?: number;
    expires_at?: string;
    scopes?: string[];
}): Promise<{
    key: string;
    id: string;
    prefix: string;
    tenant_id: string;
    name: string;
    expires_at: string | null;
    scopes: string[] | null;
}> {
    const tenant = await getTenantAsync(params.tenant_id);
    if (!tenant) {
        throw new Error(`Tenant '${params.tenant_id}' does not exist.`);
    }

    const prep = prepareNewApiKey(params);
    await getControlPlaneRepository().insertApiKey({
        id: prep.id,
        tenant_id: params.tenant_id,
        key_hash: prep.keyHash,
        prefix: prep.prefix,
        name: prep.keyName,
        expires_at: prep.expiresAt,
        scopes_json: prep.scopesJson,
        created_at: prep.createdAt,
    });

    return {
        key: prep.rawKey,
        id: prep.id,
        prefix: prep.prefix,
        tenant_id: params.tenant_id,
        name: prep.keyName,
        expires_at: prep.expiresAt,
        scopes: prep.cleanScopes,
    };
}

export function listApiKeys(tenant_id?: string): ApiKeySummary[] {
    try {
        const res = getControlPlaneRepository().listApiKeys(tenant_id);
        return res instanceof Promise ? [] : res.map(mapApiKeyRow);
    } catch (err) {
        console.error("Error in listApiKeys:", err);
        return [];
    }
}

export async function listApiKeysAsync(tenant_id?: string): Promise<ApiKeySummary[]> {
    try {
        const rows = await getControlPlaneRepository().listApiKeys(tenant_id);
        return rows.map(mapApiKeyRow);
    } catch (err) {
        console.error("Error in listApiKeysAsync:", err);
        return [];
    }
}

export function revokeApiKey(keyId: string): boolean {
    try {
        const res = getControlPlaneRepository().revokeApiKey(keyId);
        if (res instanceof Promise) {
            res.catch(() => {});
            return false;
        }
        if (res.key_hash) keyCache.delete(res.key_hash);
        return res.revoked;
    } catch (err) {
        console.error("Error revoking API key:", err);
        return false;
    }
}

export async function revokeApiKeyAsync(keyId: string): Promise<boolean> {
    try {
        const res = await getControlPlaneRepository().revokeApiKey(keyId);
        if (res.key_hash) keyCache.delete(res.key_hash);
        return res.revoked;
    } catch (err) {
        console.error("Error revoking API key:", err);
        return false;
    }
}

export function createTenant(params: {
    tenant_id: string;
    name: string;
    plan?: "free" | "starter" | "pro" | "team";
    email?: string;
    notes?: string;
}): TenantRecord {
    const plan = params.plan || "free";
    const quota = PLAN_QUOTAS[plan] || 1000;
    const createdAt = new Date().toISOString();

    const res = getControlPlaneRepository().upsertTenant({
        tenant_id: params.tenant_id,
        name: params.name,
        plan,
        monthly_quota: quota,
        created_at: createdAt,
        email: params.email || null,
        notes: params.notes || null,
    });
    bumpTenantQuotaCacheEpoch();
    if (res instanceof Promise) {
        res.catch(() => {});
        return {
            tenant_id: params.tenant_id,
            name: params.name,
            plan,
            monthly_quota: quota,
            status: "active",
            created_at: createdAt,
            email: params.email || null,
            notes: params.notes || null,
        };
    }
    return res;
}

export async function createTenantAsync(params: {
    tenant_id: string;
    name: string;
    plan?: "free" | "starter" | "pro" | "team";
    email?: string;
    notes?: string;
}): Promise<TenantRecord> {
    const plan = params.plan || "free";
    const quota = PLAN_QUOTAS[plan] || 1000;
    const createdAt = new Date().toISOString();
    const res = await getControlPlaneRepository().upsertTenant({
        tenant_id: params.tenant_id,
        name: params.name,
        plan,
        monthly_quota: quota,
        created_at: createdAt,
        email: params.email || null,
        notes: params.notes || null,
    });
    bumpTenantQuotaCacheEpoch();
    return res;
}

export async function updateTenantStatusAsync(params: {
    tenant_id: string;
    status?: "active" | "suspended";
    plan?: "free" | "starter" | "pro" | "team";
    notes?: string;
    email?: string;
}): Promise<TenantRecord | null> {
    const tenant = await getTenantAsync(params.tenant_id);
    if (!tenant) return null;

    const newStatus = params.status || tenant.status;
    const newPlan = params.plan || tenant.plan;
    const newQuota = params.plan ? (PLAN_QUOTAS[params.plan] || tenant.monthly_quota) : tenant.monthly_quota;
    const newNotes = params.notes !== undefined ? params.notes : tenant.notes ?? null;
    const newEmail = params.email !== undefined ? params.email : tenant.email ?? null;

    const updated = await getControlPlaneRepository().updateTenant(params.tenant_id, {
        status: newStatus,
        plan: newPlan,
        monthly_quota: newQuota,
        notes: newNotes || null,
        email: newEmail || null,
    });
    invalidateCachedKeysForTenant(params.tenant_id);
    bumpTenantQuotaCacheEpoch();
    return updated;
}

export function deleteTenant(tenant_id: string): boolean {
    try {
        const res = getControlPlaneRepository().deleteTenantCascade(tenant_id);
        invalidateCachedKeysForTenant(tenant_id);
        bumpTenantQuotaCacheEpoch();
        if (res instanceof Promise) {
            res.catch(() => {});
            return false;
        }
        return res;
    } catch (err) {
        console.error("Error deleting tenant:", err);
        return false;
    }
}

export async function deleteTenantAsync(tenant_id: string): Promise<boolean> {
    try {
        const deleted = await getControlPlaneRepository().deleteTenantCascade(tenant_id);
        invalidateCachedKeysForTenant(tenant_id);
        bumpTenantQuotaCacheEpoch();
        return deleted;
    } catch (err) {
        console.error("Error deleting tenant:", err);
        return false;
    }
}

export function getTenant(tenant_id: string): TenantRecord | null {
    try {
        const res = getControlPlaneRepository().getTenant(tenant_id);
        return res instanceof Promise ? null : res;
    } catch {
        return null;
    }
}

export async function getTenantAsync(tenant_id: string): Promise<TenantRecord | null> {
    try {
        return await getControlPlaneRepository().getTenant(tenant_id);
    } catch {
        return null;
    }
}

export function listTenants(): TenantRecord[] {
    try {
        const res = getControlPlaneRepository().listTenants();
        return res instanceof Promise ? [] : res;
    } catch {
        return [];
    }
}

export async function listTenantsAsync(): Promise<TenantRecord[]> {
    try {
        return await getControlPlaneRepository().listTenants();
    } catch {
        return [];
    }
}
```

