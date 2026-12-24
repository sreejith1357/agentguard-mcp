// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP v4.0.0 — API Key & Tenant Management Store
 *
 * Provides cryptographic generation, SHA-256 hashing, expiry & scope enforcement,
 * lookup, creation, and revocation of tenant API keys backed by SQLite.
 */

import crypto from "node:crypto";
import { getControlPlaneRepository } from "../repositories/factory.js";
import type {
    ControlPlaneTenantRecord,
    ControlPlaneApiKeyRow,
    ControlPlaneVerifiedKey,
} from "../repositories/interfaces.js";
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

const VALID_PLANS = new Set<ValidatedKeyContext["plan"]>(["free", "starter", "pro", "team"]);

function normalizeTenantPlan(plan: string | undefined): ValidatedKeyContext["plan"] {
    return plan && VALID_PLANS.has(plan as ValidatedKeyContext["plan"])
        ? (plan as ValidatedKeyContext["plan"])
        : "free";
}

function normalizeTenantStatus(status: string | undefined): ValidatedKeyContext["status"] {
    return status === "suspended" ? "suspended" : "active";
}

export const PLAN_QUOTAS: Record<string, number> = {
    free: 1000,
    starter: 50000,
    pro: 500000,
    team: 5000000,
};

// Bounded LRU in-memory cache for verification hot paths (default 5s revocation window, 10k max keys)
const keyCache = new Map<string, { data: ValidatedKeyContext | null; expiresAt: number }>();
function getKeyCacheTtlMs(): number {
    return parseEnvInt("API_KEY_CACHE_TTL_MS", 5000, 0, 60000);
}
function getKeyCacheMaxEntries(): number {
    return parseEnvInt("API_KEY_CACHE_MAX", 10_000, 1, 1_000_000);
}
let tenantQuotaCacheEpoch = 0;

function setKeyCacheEntry(
    keyHash: string,
    entry: { data: ValidatedKeyContext | null; expiresAt: number }
): void {
    const maxEntries = getKeyCacheMaxEntries();
    if (keyCache.has(keyHash)) {
        keyCache.delete(keyHash);
    } else {
        while (keyCache.size >= maxEntries) {
            const oldestKey = keyCache.keys().next().value;
            if (oldestKey === undefined) break;
            keyCache.delete(oldestKey);
        }
    }
    keyCache.set(keyHash, entry);
}

export function sweepExpiredApiKeyCache(now: number = Date.now()): number {
    let removed = 0;
    for (const [hash, entry] of keyCache.entries()) {
        const keyExp = entry.data?.expires_at ? new Date(entry.data.expires_at).getTime() : Infinity;
        if (entry.expiresAt <= now || keyExp <= now) {
            keyCache.delete(hash);
            removed += 1;
        }
    }
    return removed;
}

const keyCacheSweepTimer = setInterval(() => {
    sweepExpiredApiKeyCache();
}, 60_000);
keyCacheSweepTimer.unref();

export function getApiKeyCacheStats(): { size: number; maxEntries: number } {
    return {
        size: keyCache.size,
        maxEntries: getKeyCacheMaxEntries(),
    };
}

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
    if (raw === null || raw === undefined || raw === "") return null;
    try {
        const parsed = JSON.parse(raw);
        if (!Array.isArray(parsed)) return null;
        return parsed.map((s) => String(s).trim()).filter(Boolean);
    } catch {
        return [];
    }
}

function buildValidatedContext(
    row: ControlPlaneVerifiedKey | null,
    keyHash: string,
    now: number
): ValidatedKeyContext | null {
    const ttlMs = getKeyCacheTtlMs();
    if (!row) {
        setKeyCacheEntry(keyHash, { data: null, expiresAt: now + ttlMs });
        return null;
    }

    if (row.expires_at && new Date(row.expires_at).getTime() <= now) {
        setKeyCacheEntry(keyHash, { data: null, expiresAt: now + ttlMs });
        return null;
    }

    const touchRes = getControlPlaneRepository().touchApiKeyLastUsed(row.key_id, new Date().toISOString());
    if (touchRes instanceof Promise) touchRes.catch(() => {});

    const context: ValidatedKeyContext = {
        key_id: row.key_id,
        tenant_id: row.tenant_id,
        plan: normalizeTenantPlan(row.plan),
        monthly_quota: row.monthly_quota || PLAN_QUOTAS[row.plan] || 1000,
        status: normalizeTenantStatus(row.status),
        expires_at: row.expires_at || null,
        scopes: parseScopes(row.scopes_json),
    };

    setKeyCacheEntry(keyHash, { data: context, expiresAt: now + ttlMs });
    return context;
}

function getCachedKey(keyHash: string, now: number): { hit: boolean; value: ValidatedKeyContext | null } {
    const cached = keyCache.get(keyHash);
    if (!cached) {
        return { hit: false, value: null };
    }
    if (cached.expiresAt <= now) {
        keyCache.delete(keyHash);
        return { hit: false, value: null };
    }
    if (cached.data?.expires_at && new Date(cached.data.expires_at).getTime() <= now) {
        keyCache.delete(keyHash);
        return { hit: true, value: null };
    }
    // LRU promotion on cache hit
    keyCache.delete(keyHash);
    keyCache.set(keyHash, cached);
    return { hit: true, value: cached.data };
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

    let cleanScopes: string[] | null = null;
    if (params.scopes !== undefined) {
        if (!Array.isArray(params.scopes)) {
            throw new Error("scopes must be an array of non-empty tool names.");
        }
        cleanScopes = params.scopes.map((s) => s.trim()).filter(Boolean);
        if (cleanScopes.length === 0) {
            throw new Error(
                "scopes array cannot be empty; omit scopes for unrestricted access or provide at least one tool scope."
            );
        }
    }
    const scopesJson = cleanScopes ? JSON.stringify(cleanScopes) : null;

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

const tenantDeletionListeners: Array<(tenantId: string) => void> = [];

export function registerTenantDeletionListener(cb: (tenantId: string) => void): void {
    tenantDeletionListeners.push(cb);
}

function invalidateCachedKeysForTenant(tenant_id: string): void {
    for (const [hash, entry] of keyCache.entries()) {
        if (entry.data?.tenant_id === tenant_id) {
            keyCache.delete(hash);
        }
    }
    for (const cb of tenantDeletionListeners) {
        try {
            cb(tenant_id);
        } catch {
            /* non-fatal */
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
    const newQuota = params.plan ? PLAN_QUOTAS[params.plan] || tenant.monthly_quota : tenant.monthly_quota;
    const newNotes = params.notes !== undefined ? params.notes : (tenant.notes ?? null);
    const newEmail = params.email !== undefined ? params.email : (tenant.email ?? null);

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
