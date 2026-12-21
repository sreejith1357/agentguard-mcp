// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP v3.1.2 — Async SSRF-Protected Webhook Event Dispatcher
 *
 * Provides event subscription management and async, non-blocking webhook delivery:
 *  - Validates webhook target URLs against SSRF / private CIDR ranges on creation and delivery
 *  - Signs payloads with HMAC-SHA256 headers (`X-AgentGuard-Signature`)
 *  - Delivers in parallel across matching endpoints with exponential backoff retries (3 attempts)
 *  - Persists delivery attempts in `webhook_deliveries` for observability
 */

import crypto from "node:crypto";
import { getControlPlaneRepository } from "../repositories/factory.js";
import type { ControlPlaneWebhookRow } from "../repositories/interfaces.js";
import { encryptWebhookSecret, decryptWebhookSecret } from "./webhookCrypto.js";
import { parseEnvInt } from "./validation.js";
import { PACKAGE_VERSION } from "./version.js";
import {
    getSSRFBlockCategory,
    getAllowedOutboundPorts,
    executeSSRFRequest,
    resolveAndValidateTarget,
    SSRFBlockError,
} from "./ssrfGuard.js";

export const ALLOWED_WEBHOOK_EVENTS = [
    "circuit.tripped",
    "anomaly.detected",
    "quota.warning",
    "loop.detected",
] as const;

export type WebhookEvent = (typeof ALLOWED_WEBHOOK_EVENTS)[number];

export interface WebhookRecord {
    id: string;
    tenant_id: string;
    url: string;
    secret: string;
    events: string[];
    is_active: boolean;
    created_at: string;
}

export interface WebhookDeliveryRecord {
    id: string;
    webhook_id: string;
    tenant_id: string;
    event: string;
    status_code: number | null;
    success: boolean;
    attempt: number;
    error_message: string | null;
    delivered_at: string;
}

/**
 * Validates a webhook URL against protocol and SSRF rules.
 */
export function validateWebhookUrl(urlStr: string, allowedPorts?: number[]): URL {
    let parsed: URL;
    try {
        parsed = new URL(urlStr);
    } catch {
        throw new Error(`Invalid webhook URL: "${urlStr}"`);
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error(
            `Webhook protocol "${parsed.protocol}" is not allowed. Only http: and https: are permitted.`
        );
    }

    const blockedCategory = getSSRFBlockCategory(parsed.hostname);
    if (blockedCategory) {
        throw new SSRFBlockError(
            `Webhook URL host "${parsed.hostname}" is in a private/reserved range (${blockedCategory})`,
            blockedCategory,
            parsed.hostname
        );
    }

    const port = parsed.port ? parseInt(parsed.port, 10) : parsed.protocol === "https:" ? 443 : 80;
    const allowedSet = getAllowedOutboundPorts(allowedPorts);
    if (!allowedSet.has(port)) {
        throw new SSRFBlockError(
            `PORT_BLOCKED: Webhook port ${port} is not in allowed outbound ports [${[...allowedSet].join(", ")}]`,
            "hostname_reserved",
            parsed.hostname
        );
    }

    return parsed;
}

/**
 * Validates and normalizes subscribed webhook events.
 */
function validateWebhookEvents(events?: string[]): WebhookEvent[] {
    if (!events || events.length === 0) {
        return ["circuit.tripped", "anomaly.detected", "quota.warning"];
    }
    const allowedSet = new Set<string>(ALLOWED_WEBHOOK_EVENTS);
    const invalid = events.filter((e) => !allowedSet.has(e));
    if (invalid.length > 0) {
        throw new Error(
            `Invalid webhook event(s): ${invalid.join(", ")}. Allowed events: ${ALLOWED_WEBHOOK_EVENTS.join(", ")}`
        );
    }
    return [...new Set(events)] as WebhookEvent[];
}

function mapWebhookRow(r: ControlPlaneWebhookRow, includeSecrets: boolean): WebhookRecord {
    const decryptedSecret = decryptWebhookSecret(String(r.secret), r.id);
    return {
        id: r.id,
        tenant_id: r.tenant_id,
        url: r.url,
        secret: includeSecrets ? decryptedSecret : `${decryptedSecret.slice(0, 10)}...`,
        events: JSON.parse(r.events_json || "[]"),
        is_active: r.is_active,
        created_at: r.created_at,
    };
}

export function createWebhook(params: { tenant_id: string; url: string; events?: string[] }): WebhookRecord {
    validateWebhookUrl(params.url);
    const events = validateWebhookEvents(params.events);

    const id = `wh_${crypto.randomBytes(8).toString("hex")}`;
    const secret = `whsec_${crypto.randomBytes(24).toString("hex")}`;
    const storedSecret = encryptWebhookSecret(secret, id);
    const createdAt = new Date().toISOString();

    const res = getControlPlaneRepository().insertWebhook({
        id,
        tenant_id: params.tenant_id,
        url: params.url,
        secret: storedSecret,
        events_json: JSON.stringify(events),
        created_at: createdAt,
    });
    if (res instanceof Promise) res.catch(() => {});

    return {
        id,
        tenant_id: params.tenant_id,
        url: params.url,
        secret,
        events,
        is_active: true,
        created_at: createdAt,
    };
}

export async function createWebhookAsync(params: {
    tenant_id: string;
    url: string;
    events?: string[];
}): Promise<WebhookRecord> {
    const parsed = validateWebhookUrl(params.url);
    await resolveAndValidateTarget(parsed.hostname);
    const events = validateWebhookEvents(params.events);

    const id = `wh_${crypto.randomBytes(8).toString("hex")}`;
    const secret = `whsec_${crypto.randomBytes(24).toString("hex")}`;
    const storedSecret = encryptWebhookSecret(secret, id);
    const createdAt = new Date().toISOString();

    await getControlPlaneRepository().insertWebhook({
        id,
        tenant_id: params.tenant_id,
        url: params.url,
        secret: storedSecret,
        events_json: JSON.stringify(events),
        created_at: createdAt,
    });

    return {
        id,
        tenant_id: params.tenant_id,
        url: params.url,
        secret,
        events,
        is_active: true,
        created_at: createdAt,
    };
}

export function listWebhooks(tenant_id?: string, includeSecrets: boolean = false): WebhookRecord[] {
    try {
        const res = getControlPlaneRepository().listWebhooks(tenant_id);
        return res instanceof Promise ? [] : res.map((r) => mapWebhookRow(r, includeSecrets));
    } catch {
        return [];
    }
}

export async function listWebhooksAsync(
    tenant_id?: string,
    includeSecrets: boolean = false
): Promise<WebhookRecord[]> {
    try {
        const rows = await getControlPlaneRepository().listWebhooks(tenant_id);
        return rows.map((r) => mapWebhookRow(r, includeSecrets));
    } catch {
        return [];
    }
}

export function deleteWebhook(id: string): boolean {
    try {
        const res = getControlPlaneRepository().deleteWebhook(id);
        if (res instanceof Promise) {
            res.catch(() => {});
            return false;
        }
        return res;
    } catch {
        return false;
    }
}

export async function deleteWebhookAsync(id: string): Promise<boolean> {
    try {
        return await getControlPlaneRepository().deleteWebhook(id);
    } catch {
        return false;
    }
}

function clampDeliveryLimit(limit: number): number {
    return Math.min(Math.max(Number.isFinite(limit) ? Math.trunc(limit) : 50, 1), 1000);
}

export function listWebhookDeliveries(tenant_id?: string, limit: number = 50): WebhookDeliveryRecord[] {
    try {
        const res = getControlPlaneRepository().listWebhookDeliveries(tenant_id, clampDeliveryLimit(limit));
        return res instanceof Promise ? [] : res;
    } catch {
        return [];
    }
}

export async function listWebhookDeliveriesAsync(
    tenant_id?: string,
    limit: number = 50
): Promise<WebhookDeliveryRecord[]> {
    try {
        return await getControlPlaneRepository().listWebhookDeliveries(tenant_id, clampDeliveryLimit(limit));
    } catch {
        return [];
    }
}

async function recordDeliveryAttemptAsync(params: {
    webhook_id: string;
    tenant_id: string;
    event: string;
    status_code: number | null;
    success: boolean;
    attempt: number;
    error_message: string | null;
}): Promise<void> {
    try {
        const id = `whd_${crypto.randomBytes(8).toString("hex")}`;
        await getControlPlaneRepository().insertWebhookDelivery({
            id,
            webhook_id: params.webhook_id,
            tenant_id: params.tenant_id,
            event: params.event,
            status_code: params.status_code,
            success: params.success,
            attempt: params.attempt,
            error_message: params.error_message,
            delivered_at: new Date().toISOString(),
        });
    } catch {
        /* non-fatal logging */
    }
}

function sleep(ms: number): Promise<void> {
    return new Promise((resolve) => {
        const timer = setTimeout(resolve, ms);
        timer.unref?.();
    });
}

export interface WebhookDispatchOptions {
    maxRetries?: number;
    retryDelaysMs?: number[];
    allowLoopback?: boolean;
    allowedPorts?: number[];
}

/**
 * Verifies an `X-AgentGuard-Signature` header:
 *  - v2 (`X-AgentGuard-Signature-Version: v2`, `t=<unix_sec>,v2=<hex_hmac>`): HMAC-SHA256 over `${t}.${body}` within `toleranceSeconds`.
 *  - v1 (`t=<unix_sec>,v1=<hex_hmac>` or legacy `v1=<hex_hmac>`): accepted when `signatureVersionHeader` is omitted or `"v1"`
 *    for receiver backward compatibility during v1 -> v2 migration.
 */
export function verifyWebhookSignature(
    body: string,
    signatureHeader: string,
    secret: string,
    toleranceSeconds: number = 300,
    nowSeconds: number = Math.floor(Date.now() / 1000),
    signatureVersionHeader?: string,
    requireV2: boolean = false
): boolean {
    if (!signatureHeader || !secret) return false;
    const reqVersion = signatureVersionHeader?.trim().toLowerCase();
    if (reqVersion && reqVersion !== "v1" && reqVersion !== "v2") {
        return false;
    }
    if (requireV2 && reqVersion === "v1") {
        return false;
    }

    const parts: Record<string, string> = {};
    for (const segment of signatureHeader.split(",")) {
        const eqIdx = segment.indexOf("=");
        if (eqIdx <= 0) continue;
        parts[segment.slice(0, eqIdx).trim()] = segment.slice(eqIdx + 1).trim();
    }

    const plainSecret = decryptWebhookSecret(secret);
    const compareHex = (actualHex: string, expectedHex: string): boolean => {
        if (!/^[0-9a-f]{64}$/i.test(actualHex)) return false;
        const actualBuf = Buffer.from(actualHex.toLowerCase(), "hex");
        const expectedBuf = Buffer.from(expectedHex, "hex");
        return actualBuf.length === expectedBuf.length && crypto.timingSafeEqual(actualBuf, expectedBuf);
    };

    const tStr = parts.t;
    const hasTimestamp = typeof tStr === "string" && tStr.length > 0;
    const timestampValid = (() => {
        if (!hasTimestamp || !/^\d+$/.test(tStr)) return false;
        const tNum = Number(tStr);
        return Number.isFinite(tNum) && Math.abs(nowSeconds - tNum) <= toleranceSeconds;
    })();

    // Prefer v2 (required when requireV2 is true or X-AgentGuard-Signature-Version is v2)
    if (parts.v2 && (requireV2 || reqVersion !== "v1")) {
        if (!timestampValid) return false;
        const expectedV2 = crypto.createHmac("sha256", plainSecret).update(`${tStr}.${body}`).digest("hex");
        return compareHex(parts.v2, expectedV2);
    }
    if (requireV2 || reqVersion === "v2") {
        return false;
    }

    // Legacy v1 fallback for receivers upgrading from v1 -> v2
    if (!parts.v1) return false;
    if (hasTimestamp) {
        if (!timestampValid) return false;
        const expectedTimestampedV1 = crypto
            .createHmac("sha256", plainSecret)
            .update(`${tStr}.${body}`)
            .digest("hex");
        if (compareHex(parts.v1, expectedTimestampedV1)) return true;
        const expectedBodyOnlyV1 = crypto.createHmac("sha256", plainSecret).update(body).digest("hex");
        return compareHex(parts.v1, expectedBodyOnlyV1);
    }

    const expectedLegacyV1 = crypto.createHmac("sha256", plainSecret).update(body).digest("hex");
    return compareHex(parts.v1, expectedLegacyV1);
}

/**
 * Synchronous-awaitable delivery for a single webhook with SSRF pinning & exponential backoff retries.
 */
export async function deliverWebhookWithRetry(
    wh: WebhookRecord,
    event: WebhookEvent,
    payload: Record<string, unknown>,
    options: WebhookDispatchOptions = {}
): Promise<boolean> {
    const maxRetries = options.maxRetries ?? 3;
    const retryDelaysMs = options.retryDelaysMs ?? [1000, 4000, 16000];
    const eventId = crypto.randomUUID();
    const timestampSec = Math.floor(Date.now() / 1000);
    const timestampIso = new Date(timestampSec * 1000).toISOString();
    const body = JSON.stringify({
        event_id: eventId,
        event,
        tenant_id: wh.tenant_id,
        timestamp: timestampIso,
        data: payload,
    });
    const signingSecret = decryptWebhookSecret(wh.secret, wh.id);
    const includeLegacyV1 = (process.env.WEBHOOK_SIGNATURE_V1 || "true").trim().toLowerCase() !== "false";
    const signatureV2 = crypto
        .createHmac("sha256", signingSecret)
        .update(`${timestampSec}.${body}`)
        .digest("hex");
    const signatureV1 = includeLegacyV1
        ? crypto.createHmac("sha256", signingSecret).update(body).digest("hex")
        : null;
    const signatureHeader = signatureV1
        ? `t=${timestampSec},v2=${signatureV2},v1=${signatureV1}`
        : `t=${timestampSec},v2=${signatureV2}`;

    for (let attempt = 1; attempt <= maxRetries; attempt++) {
        try {
            const response = await executeSSRFRequest(wh.url, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "User-Agent": `AgentGuard-MCP-Webhook/${PACKAGE_VERSION}`,
                    "X-AgentGuard-Event": event,
                    "X-AgentGuard-Event-Id": eventId,
                    "X-AgentGuard-Delivery": `${wh.id}:${attempt}`,
                    "X-AgentGuard-Signature-Version": "v2",
                    "X-AgentGuard-Signature": signatureHeader,
                },
                body,
                timeoutMs: 5000,
                maxRedirects: 2,
                allowLoopback: options.allowLoopback ?? false,
                allowedPorts: options.allowedPorts,
            });

            const success = response.status >= 200 && response.status < 300;
            await recordDeliveryAttemptAsync({
                webhook_id: wh.id,
                tenant_id: wh.tenant_id,
                event,
                status_code: response.status,
                success,
                attempt,
                error_message: success ? null : `HTTP ${response.status} ${response.statusText}`,
            });

            if (success) return true;
        } catch (err) {
            const errMsg = err instanceof Error ? err.message : String(err);
            await recordDeliveryAttemptAsync({
                webhook_id: wh.id,
                tenant_id: wh.tenant_id,
                event,
                status_code: null,
                success: false,
                attempt,
                error_message: errMsg.slice(0, 500),
            });

            // Never retry SSRF blocks
            if (err instanceof SSRFBlockError) {
                return false;
            }
        }

        if (attempt < maxRetries) {
            const delay = retryDelaysMs[attempt - 1] ?? 4000;
            await sleep(delay);
        }
    }

    return false;
}

interface QueuedWebhookDispatch {
    tenant_id: string;
    event: WebhookEvent;
    payload: Record<string, unknown>;
    options: WebhookDispatchOptions;
}

const MAX_DROP_TRACKED_TENANTS = 10_000;
const webhookDispatchQueue: QueuedWebhookDispatch[] = [];
const tenantInFlight = new Map<string, number>();
const tenantSlotWaiters = new Map<string, Array<() => void>>();
const droppedByTenant = new Map<string, number>();
let totalInFlight = 0;
let droppedTotal = 0;
let drainScheduled = false;

function getWebhookMaxConcurrencyPerTenant(): number {
    return parseEnvInt("WEBHOOK_MAX_CONCURRENCY_PER_TENANT", 5, 1, 100);
}

function getWebhookQueueMaxSize(): number {
    return parseEnvInt("WEBHOOK_QUEUE_MAX_SIZE", 1000, 1, 100_000);
}

function recordWebhookDrop(tenantId: string): void {
    droppedTotal += 1;
    if (droppedByTenant.size >= MAX_DROP_TRACKED_TENANTS && !droppedByTenant.has(tenantId)) {
        const oldest = droppedByTenant.keys().next().value;
        if (oldest !== undefined) droppedByTenant.delete(oldest);
    }
    droppedByTenant.set(tenantId, (droppedByTenant.get(tenantId) ?? 0) + 1);
}

function releaseTenantSlot(tenantId: string): void {
    totalInFlight = Math.max(0, totalInFlight - 1);
    const cur = tenantInFlight.get(tenantId) ?? 0;
    if (cur <= 1) {
        tenantInFlight.delete(tenantId);
    } else {
        tenantInFlight.set(tenantId, cur - 1);
    }
    const waiters = tenantSlotWaiters.get(tenantId);
    if (waiters && waiters.length > 0) {
        const next = waiters.shift()!;
        if (waiters.length === 0) tenantSlotWaiters.delete(tenantId);
        tenantInFlight.set(tenantId, (tenantInFlight.get(tenantId) ?? 0) + 1);
        totalInFlight += 1;
        next();
        return;
    }
    if (webhookDispatchQueue.length > 0) {
        scheduleWebhookDrain();
    }
}

async function acquireTenantSlot(tenantId: string, cap: number): Promise<void> {
    const cur = tenantInFlight.get(tenantId) ?? 0;
    if (cur < cap) {
        tenantInFlight.set(tenantId, cur + 1);
        totalInFlight += 1;
        return;
    }
    await new Promise<void>((resolve) => {
        const list = tenantSlotWaiters.get(tenantId) ?? [];
        list.push(resolve);
        tenantSlotWaiters.set(tenantId, list);
    });
}

async function runQueuedWebhookDispatch(item: QueuedWebhookDispatch, cap: number): Promise<void> {
    try {
        const webhooks = (await listWebhooksAsync(item.tenant_id, true)).filter(
            (wh) => wh.is_active && wh.events.includes(item.event)
        );
        if (webhooks.length === 0) return;

        // Use the task's held slot for the first matching webhook; fan-out acquires bounded tenant slots
        const [first, ...rest] = webhooks;
        await Promise.allSettled([
            deliverWebhookWithRetry(first, item.event, item.payload, item.options),
            ...rest.map(async (wh) => {
                await acquireTenantSlot(item.tenant_id, cap);
                try {
                    await deliverWebhookWithRetry(wh, item.event, item.payload, item.options);
                } finally {
                    releaseTenantSlot(item.tenant_id);
                }
            }),
        ]);
    } catch (err) {
        console.error("Webhook dispatch error:", err);
    } finally {
        releaseTenantSlot(item.tenant_id);
    }
}

function drainWebhookQueue(): void {
    const cap = getWebhookMaxConcurrencyPerTenant();
    let idx = 0;
    while (idx < webhookDispatchQueue.length) {
        const item = webhookDispatchQueue[idx];
        const cur = tenantInFlight.get(item.tenant_id) ?? 0;
        if (cur >= cap) {
            idx += 1;
            continue;
        }
        webhookDispatchQueue.splice(idx, 1);
        tenantInFlight.set(item.tenant_id, cur + 1);
        totalInFlight += 1;
        void runQueuedWebhookDispatch(item, cap);
    }
}

function scheduleWebhookDrain(): void {
    if (drainScheduled) return;
    drainScheduled = true;
    setImmediate(() => {
        drainScheduled = false;
        drainWebhookQueue();
    });
}

export function getWebhookDispatchStats(): {
    queue_depth: number;
    queue_max: number;
    per_tenant_concurrency_max: number;
    in_flight_total: number;
    in_flight_by_tenant: Record<string, number>;
    dropped_total: number;
    dropped_by_tenant: Record<string, number>;
} {
    return {
        queue_depth: webhookDispatchQueue.length,
        queue_max: getWebhookQueueMaxSize(),
        per_tenant_concurrency_max: getWebhookMaxConcurrencyPerTenant(),
        in_flight_total: totalInFlight,
        in_flight_by_tenant: Object.fromEntries(tenantInFlight.entries()),
        dropped_total: droppedTotal,
        dropped_by_tenant: Object.fromEntries(droppedByTenant.entries()),
    };
}

export function resetWebhookDispatchStats(): void {
    webhookDispatchQueue.length = 0;
    tenantInFlight.clear();
    tenantSlotWaiters.clear();
    droppedByTenant.clear();
    totalInFlight = 0;
    droppedTotal = 0;
    drainScheduled = false;
}

/**
 * Enqueues an event payload for bounded async delivery across matching active webhooks
 * (default per-tenant concurrency cap: 5; default bounded queue: 1,000, dropping overflow).
 */
export function dispatchWebhookEvent(
    params: { tenant_id: string; event: WebhookEvent; payload: Record<string, unknown> },
    options: WebhookDispatchOptions = {}
): void {
    const maxQueue = getWebhookQueueMaxSize();
    if (webhookDispatchQueue.length >= maxQueue) {
        recordWebhookDrop(params.tenant_id);
        console.warn(
            `[AgentGuard] Webhook dispatch queue full (${webhookDispatchQueue.length}/${maxQueue}); dropped event '${params.event}' for tenant '${params.tenant_id}' (total dropped: ${droppedTotal}).`
        );
        return;
    }
    webhookDispatchQueue.push({
        tenant_id: params.tenant_id,
        event: params.event,
        payload: params.payload,
        options,
    });
    scheduleWebhookDrain();
}
