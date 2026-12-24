/**
 * AgentGuard MCP — Audit Phase 1 Security Tests: MCP Transport, Auth & Multi-Tenant IDOR
 *
 * Tests across local HTTP/SSE transport & SQLite store:
 *  - Host/Origin validation, SSE UUID session generation, fixation rejection, cleanup
 *  - Request size limit (>2MB), malformed JSON, Content-Type enforcement, JSON-RPC batch governance
 *  - API key entropy (>=192 bits), SHA-256 non-plaintext storage, immediate revocation invalidation
 *  - Two-tenant IDOR isolation across all 12 MCP tools and all /admin endpoints
 *  - Concurrent AsyncLocalStorage tenant context isolation under parallel load
 */

import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { app, resetAdminAuthFailLimiter } from "../src/index.js";
import * as authMod from "../src/utils/auth.js";
import { enforceHttpMcpGovernance } from "../src/middleware/requestLogger.js";
import { createTenant, createApiKey, revokeApiKeyAsync, hashApiKey } from "../src/utils/apiKeyStore.js";
import { clearRateLimitState, checkTenantRateLimitAsync } from "../src/utils/rateLimiter.js";
import { RepositoryFactory } from "../src/repositories/factory.js";
import { PostgresConnectionPool } from "../src/repositories/postgresRepository.js";
import db from "../src/db/schema.js";

describe("Audit 03: Transport, Auth & Multi-Tenant IDOR", () => {
    let server: http.Server;
    let baseUrl: string;
    const ADMIN_KEY = "audit03-admin-secret-key";
    const API_KEY = "audit03-master-secret-key";
    let prevAdminKey: string | undefined;
    let prevApiKey: string | undefined;

    before(
        () =>
            new Promise<void>((resolve) => {
                RepositoryFactory.getInstance().setBackend("sqlite");
                prevAdminKey = process.env.AGENTGUARD_ADMIN_KEY;
                prevApiKey = process.env.AGENTGUARD_API_KEY;
                process.env.AGENTGUARD_ADMIN_KEY = ADMIN_KEY;
                process.env.AGENTGUARD_API_KEY = API_KEY;
                clearRateLimitState();

                server = app.listen(0, "127.0.0.1", () => {
                    const addr = server.address() as { port: number };
                    baseUrl = `http://127.0.0.1:${addr.port}`;
                    resolve();
                });
            })
    );

    after(async () => {
        if (prevAdminKey === undefined) delete process.env.AGENTGUARD_ADMIN_KEY;
        else process.env.AGENTGUARD_ADMIN_KEY = prevAdminKey;
        if (prevApiKey === undefined) delete process.env.AGENTGUARD_API_KEY;
        else process.env.AGENTGUARD_API_KEY = prevApiKey;
        server.closeAllConnections?.();
        await new Promise<void>((resolve) => server.close(() => resolve()));
        await RepositoryFactory.getInstance().close();
    });

    async function callToolAs(bearer: string, name: string, args: Record<string, unknown>) {
        const res = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${bearer}`,
            },
            body: JSON.stringify({
                jsonrpc: "2.0",
                id: 1,
                method: "tools/call",
                params: { name, arguments: args },
            }),
        });
        assert.equal(res.status, 200, `Tool ${name} returned HTTP ${res.status}`);
        const txt = await res.text();
        let rpc: any;
        try {
            rpc = JSON.parse(txt);
        } catch {
            const line = txt.split("\n").find((l) => l.startsWith("data: "));
            rpc = line ? JSON.parse(line.slice(6)) : {};
        }
        return JSON.parse(rpc.result.content[0].text);
    }

    it("enforces request size >2MB, malformed JSON, Content-Type, SSE fixation & session cleanup", async () => {
        // Oversized payload (> 2MB limit) rejected with 413
        const bigPayload = JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: { name: "validate_tool_response", arguments: { data: "x".repeat(2_200_000) } },
        });
        const tooBigRes = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${API_KEY}`,
            },
            body: bigPayload,
        });
        assert.equal(tooBigRes.status, 413);

        // Malformed JSON rejected with 400
        const badJsonRes = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${API_KEY}`,
            },
            body: "{not-valid-json",
        });
        assert.equal(badJsonRes.status, 400);

        // Attacker-supplied fixed sessionId fails with 404 (no session fixation)
        const fixedRes = await fetch(`${baseUrl}/messages?sessionId=attacker-chosen-session`, {
            method: "POST",
            headers: { "Content-Type": "application/json", Authorization: `Bearer ${API_KEY}` },
            body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
        });
        assert.equal(fixedRes.status, 404);

        // Open real SSE stream, check UUIDv4 format, verify text/plain rejected, close and verify cleanup
        const ctrl = new AbortController();
        const sseRes = await fetch(`${baseUrl}/sse`, {
            headers: { Authorization: `Bearer ${API_KEY}` },
            signal: ctrl.signal,
        });
        assert.equal(sseRes.status, 200);
        const reader = sseRes.body!.getReader();
        const firstChunk = new TextDecoder().decode((await reader.read()).value);
        const match = /sessionId=([0-9a-f-]{36})/i.exec(firstChunk);
        assert.ok(match, `Expected UUIDv4 sessionId in SSE endpoint event, got: ${firstChunk}`);
        const sessionId = match![1];

        // Unsupported Content-Type rejected on /messages
        const badCtRes = await fetch(`${baseUrl}/messages?sessionId=${sessionId}`, {
            method: "POST",
            headers: { "Content-Type": "text/plain", Authorization: `Bearer ${API_KEY}` },
            body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
        });
        assert.equal(badCtRes.status, 400);

        // Disconnect SSE and confirm server cleans up session map entry
        ctrl.abort();
        await new Promise((r) => setTimeout(r, 40));
        const afterCloseRes = await fetch(`${baseUrl}/messages?sessionId=${sessionId}`, {
            method: "POST",
            headers: { "Content-Type": "application/json", Authorization: `Bearer ${API_KEY}` },
            body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
        });
        assert.equal(afterCloseRes.status, 404);
    });

    it("enforces key entropy (>=192 bits), hashed storage, immediate revocation, and cookie-free /admin auth", async () => {
        const tid = `ent-${Date.now()}`;
        createTenant({ tenant_id: tid, name: "Entropy Tenant", plan: "pro" });
        const keyObj = createApiKey({ tenant_id: tid, name: "Entropy Key" });

        // ag_live_ + 48 hex chars (24 bytes = 192 bits entropy)
        assert.match(keyObj.key, /^ag_live_[0-9a-f]{48}$/);

        // Stored hashed in DB, not plaintext
        const row = db.prepare("SELECT key_hash, prefix FROM api_keys WHERE id = ?").get(keyObj.id) as any;
        assert.equal(row.key_hash, hashApiKey(keyObj.key));
        assert.notEqual(row.key_hash, keyObj.key);
        assert.equal(hashApiKey(keyObj.key).length, 64);

        // Works before revocation
        const okRes = await callToolAs(keyObj.key, "validate_tool_response", { data: { ok: true } });
        assert.equal(okRes.valid, true);

        // Immediately fails with 401 after revocation (same-node cache invalidated)
        assert.equal(await revokeApiKeyAsync(keyObj.id), true);
        const revokedHttp = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${keyObj.key}`,
            },
            body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
        });
        assert.equal(revokedHttp.status, 401);

        // Verify no Set-Cookie headers on /admin login shell
        const adminHtmlRes = await fetch(`${baseUrl}/admin`, { headers: { Accept: "text/html" } });
        assert.equal(adminHtmlRes.status, 200);
        assert.equal(adminHtmlRes.headers.get("set-cookie"), null);
    });

    it("prevents IDOR across ALL 12 tools and ALL admin endpoints between Tenant A and Tenant B (and under concurrent ALS)", async () => {
        const ts = Date.now();
        const tenantA = `idor-a-${ts}`;
        const tenantB = `idor-b-${ts}`;
        createTenant({ tenant_id: tenantA, name: "Tenant A", plan: "pro" });
        createTenant({ tenant_id: tenantB, name: "Tenant B", plan: "pro" });
        const keyA = createApiKey({ tenant_id: tenantA, name: "Key A" }).key;
        const keyB = createApiKey({ tenant_id: tenantB, name: "Key B" }).key;

        const sharedSession = `shared-sess-${ts}`;
        const sharedMetric = `shared-metric-${ts}`;
        const sharedCircuit = `shared-svc-${ts}`;

        // Seed Tenant A state across checkpoints, causality, circuit breaker, and adaptive baseline
        const rootA = await callToolAs(keyA, "log_checkpoint", {
            session_id: sharedSession,
            checkpoint_type: "reasoning",
            content: "Tenant A sensitive plan",
        });
        const errA = await callToolAs(keyA, "log_checkpoint", {
            session_id: sharedSession,
            checkpoint_type: "error",
            content: "Tenant A failure",
            parent_checkpoint_id: rootA.id,
        });
        await callToolAs(keyA, "report_tool_result", {
            tool_name: sharedCircuit,
            success: false,
            error_message: "A err",
        });
        await callToolAs(keyA, "record_observation", { metric_name: sharedMetric, value: 42 });

        // Tenant B tests against ALL stateful + stateless tools using Tenant A's exact IDs
        const histB = await callToolAs(keyB, "get_session_history", { session_id: sharedSession });
        assert.equal(histB.total_found, 0);

        const causeB = await callToolAs(keyB, "analyze_causality", {
            session_id: sharedSession,
            failed_checkpoint_ids: [errA.id],
        });
        assert.equal(causeB.error, "SESSION_NOT_FOUND");

        const circB = await callToolAs(keyB, "get_circuit_state", { tool_name: sharedCircuit });
        assert.equal(circB.state, "CLOSED");
        assert.equal(circB.failure_count, 0);

        // Tenant B calling reset_circuit on sharedCircuit must NOT reset Tenant A's failure_count
        await callToolAs(keyB, "reset_circuit", { tool_name: sharedCircuit, reset_counters: true });
        const circAAfterResetB = await callToolAs(keyA, "get_circuit_state", { tool_name: sharedCircuit });
        assert.equal(circAAfterResetB.failure_count, 1);

        const baseB = await callToolAs(keyB, "get_learned_baseline", { metric_name: sharedMetric });
        assert.equal(baseB.error, "NO_BASELINE_FOUND");

        // Tenant B resetting sharedMetric must NOT delete Tenant A's baseline
        await callToolAs(keyB, "reset_baseline", { metric_name: sharedMetric, hard_delete: true });
        const baseAAfter = await callToolAs(keyA, "get_learned_baseline", { metric_name: sharedMetric });
        assert.equal(baseAAfter.observation_count, 1);

        // detect_anomaly must NOT read Tenant A's metric
        const anomB = await callToolAs(keyB, "detect_anomaly", { metric_name: sharedMetric, value: 42 });
        assert.equal(anomB.error, "BASELINE_REQUIRED");

        // Stateless tools execute cleanly without cross-tenant contamination
        const valB = await callToolAs(keyB, "validate_tool_response", { data: { ok: true } });
        assert.equal(valB.valid, true);
        const hcB = await callToolAs(keyB, "health_check", { url: "http://127.0.0.1/blocked" });
        assert.equal(hcB.error, "BLOCKED_PRIVATE_IP");

        // Tenant keys & master API key must receive 401 on EVERY /admin endpoint
        const adminRoutes: Array<[string, string]> = [
            ["GET", "/admin/usage"],
            ["GET", "/admin/metrics"],
            ["GET", "/admin/tenants"],
            ["POST", "/admin/tenants"],
            ["PATCH", `/admin/tenants/${tenantA}`],
            ["DELETE", `/admin/tenants/${tenantA}`],
            ["GET", "/admin/api-keys"],
            ["POST", "/admin/api-keys"],
            ["DELETE", "/admin/api-keys/fake-id"],
            ["GET", "/admin/webhooks"],
            ["GET", "/admin/webhooks/deliveries"],
            ["POST", "/admin/webhooks"],
            ["DELETE", "/admin/webhooks/fake-id"],
            ["GET", "/admin/circuits"],
            ["POST", `/admin/circuits/${sharedCircuit}/reset`],
            ["GET", "/admin/audit-logs"],
            ["POST", "/admin/maintenance"],
        ];
        const prevFailMax = process.env.ADMIN_AUTH_FAIL_MAX;
        process.env.ADMIN_AUTH_FAIL_MAX = "200";
        try {
            for (const [method, endpoint] of adminRoutes) {
                for (const nonAdminBearer of [keyA, keyB, API_KEY]) {
                    const r = await fetch(`${baseUrl}${endpoint}`, {
                        method,
                        headers: {
                            Authorization: `Bearer ${nonAdminBearer}`,
                            ...(method !== "GET" ? { "Content-Type": "application/json" } : {}),
                        },
                        ...(method !== "GET" ? { body: "{}" } : {}),
                    });
                    assert.equal(
                        r.status,
                        401,
                        `Expected 401 for ${method} ${endpoint} with non-admin key, got ${r.status}`
                    );
                }
            }
        } finally {
            if (prevFailMax === undefined) delete process.env.ADMIN_AUTH_FAIL_MAX;
            else process.env.ADMIN_AUTH_FAIL_MAX = prevFailMax;
            await resetAdminAuthFailLimiter();
        }

        // Concurrent AsyncLocalStorage tenant context isolation across interleaved requests
        const parSess = `als-par-${ts}`;
        await Promise.all([
            callToolAs(keyA, "log_checkpoint", {
                session_id: parSess,
                checkpoint_type: "milestone",
                content: "only-A-1",
            }),
            callToolAs(keyB, "log_checkpoint", {
                session_id: parSess,
                checkpoint_type: "milestone",
                content: "only-B-1",
            }),
            callToolAs(keyA, "log_checkpoint", {
                session_id: parSess,
                checkpoint_type: "milestone",
                content: "only-A-2",
            }),
            callToolAs(keyB, "log_checkpoint", {
                session_id: parSess,
                checkpoint_type: "milestone",
                content: "only-B-2",
            }),
        ]);

        const parA = await callToolAs(keyA, "get_session_history", { session_id: parSess });
        const parB = await callToolAs(keyB, "get_session_history", { session_id: parSess });
        assert.equal(parA.total_found, 2);
        assert.equal(parB.total_found, 2);
        assert.ok(parA.entries.every((e: any) => e.content.startsWith("only-A-")));
        assert.ok(parB.entries.every((e: any) => e.content.startsWith("only-B-")));
    });

    it("AG-001: fails closed with MissingTenantContextError in HTTP mode, allows default-tenant only in --stdio, removes global toggle, and isolates two tenants", async () => {
        const { execFileSync } = await import("node:child_process");
        assert.equal(
            "setRequireExplicitTenantContext" in authMod,
            false,
            "Global setRequireExplicitTenantContext toggle must be removed"
        );

        // Fresh process importing auth.ts directly (without src/index.ts side effects) must still fail closed
        execFileSync(
            process.execPath,
            [
                "--import",
                "tsx",
                "--input-type=module",
                "-e",
                `import assert from "node:assert/strict";
                 import { getTenantContext } from "./src/utils/auth.js";
                 assert.throws(() => getTenantContext(), (err) => err?.name === "MissingTenantContextError");`,
            ],
            {
                env: { ...process.env, MCP_TRANSPORT: "" },
                encoding: "utf8",
            }
        );

        // non-stdio getTenantContext() fails closed by default
        assert.throws(
            () => authMod.getTenantContext(),
            (err: any) => err?.name === "MissingTenantContextError"
        );

        // --stdio mode explicitly permits default-tenant fallback
        const prevTransport = process.env.MCP_TRANSPORT;
        process.env.MCP_TRANSPORT = "stdio";
        try {
            const stdioCtx = authMod.getTenantContext();
            assert.equal(stdioCtx.tenant_id, "default-tenant");
        } finally {
            if (prevTransport === undefined) delete process.env.MCP_TRANSPORT;
            else process.env.MCP_TRANSPORT = prevTransport;
        }

        // Two-tenant HTTP regression: Tenant A and Tenant B execute in isolated contexts,
        // and subsequent unauthenticated ingress fails closed (401 MISSING_TENANT_CONTEXT)
        const ts = Date.now();
        const tidA = `ag001-a-${ts}`;
        const tidB = `ag001-b-${ts}`;
        createTenant({ tenant_id: tidA, name: "AG001 Tenant A", plan: "free" });
        createTenant({ tenant_id: tidB, name: "AG001 Tenant B", plan: "free" });
        const keyA = createApiKey({ tenant_id: tidA, name: "kA" }).key;
        const keyB = createApiKey({ tenant_id: tidB, name: "kB" }).key;

        const [resA, resB] = await Promise.all([
            callToolAs(keyA, "log_checkpoint", {
                session_id: `s-${ts}`,
                checkpoint_type: "reasoning",
                content: "iso-A",
            }),
            callToolAs(keyB, "log_checkpoint", {
                session_id: `s-${ts}`,
                checkpoint_type: "reasoning",
                content: "iso-B",
            }),
        ]);
        assert.equal(resA.logged, true);
        assert.equal(resB.logged, true);

        const histA = await callToolAs(keyA, "get_session_history", { session_id: `s-${ts}` });
        const histB = await callToolAs(keyB, "get_session_history", { session_id: `s-${ts}` });
        assert.equal(histA.entries.length, 1);
        assert.equal(histA.entries[0].content, "iso-A");
        assert.equal(histB.entries.length, 1);
        assert.equal(histB.entries[0].content, "iso-B");

        let statusCode = 200;
        let jsonBody: any = null;
        const mockRes: any = {
            status(code: number) {
                statusCode = code;
                return this;
            },
            json(payload: unknown) {
                jsonBody = payload;
                return this;
            },
            setHeader() {},
        };
        const gov = await enforceHttpMcpGovernance(
            {
                body: { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "detect_anomaly" } },
            } as any,
            mockRes,
            undefined
        );
        assert.equal(gov.allowed, false);
        assert.equal(statusCode, 401);
        assert.equal(jsonBody?.error, "MISSING_TENANT_CONTEXT");
    });

    it("AG-015: enforces monthly quota atomically under 50 parallel HTTP ingress requests with two-tenant isolation", async () => {
        const ts = Date.now();
        const tidA = `quota-race-a-${ts}`;
        const tidB = `quota-race-b-${ts}`;
        createTenant({ tenant_id: tidA, name: "Quota Race Tenant A", plan: "free" });
        createTenant({ tenant_id: tidB, name: "Quota Race Tenant B", plan: "free" });
        const limit = 10;
        db.prepare("UPDATE tenants SET monthly_quota = ? WHERE tenant_id = ?").run(limit, tidA);
        const { key: keyA } = createApiKey({ tenant_id: tidA, name: "race-key-a" });
        const { key: keyB } = createApiKey({ tenant_id: tidB, name: "race-key-b" });

        // 50 parallel HTTP /mcp ingress requests for Tenant A (quota limit = 10)
        const parallelReqs = Array.from({ length: 50 }, (_, idx) =>
            fetch(`${baseUrl}/mcp`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json, text/event-stream",
                    Authorization: `Bearer ${keyA}`,
                },
                body: JSON.stringify({
                    jsonrpc: "2.0",
                    id: idx + 1,
                    method: "tools/call",
                    params: { name: "get_circuit_state", arguments: { tool_name: "quota_probe" } },
                }),
            }).then(async (res) => ({ status: res.status, text: await res.text() }))
        );
        const responses = await Promise.all(parallelReqs);
        const okCount = responses.filter((r) => r.status === 200).length;
        const blocked = responses.filter((r) => r.status === 429);

        assert.ok(okCount <= limit, `Allowed calls (${okCount}) must never exceed quota limit (${limit})`);
        assert.equal(okCount, limit);
        assert.equal(blocked.length, 50 - limit);
        assert.ok(blocked.every((r) => JSON.parse(r.text).reason === "monthly_quota_exceeded"));

        const monthKey = new Date().toISOString().slice(0, 7);
        const quotaRow = db
            .prepare("SELECT count FROM tenant_monthly_quotas WHERE tenant_id = ? AND month_key = ?")
            .get(tidA, monthKey) as { count: number } | undefined;
        assert.ok(
            (quotaRow?.count ?? 0) <= limit,
            `Reserved quota count ${quotaRow?.count} exceeded limit ${limit}`
        );

        // Two-tenant regression: Tenant B remains completely unaffected
        const bRes = await callToolAs(keyB, "get_circuit_state", { tool_name: "quota_probe" });
        assert.equal(bRes.state, "CLOSED");
    });

    it("AG-013: defaults RATE_LIMIT_FAIL_MODE to closed on DB outage and isolates two tenants in fallback mode", async () => {
        const factory = RepositoryFactory.getInstance();
        const prevBackend = factory.getBackend();
        const prevRpm = process.env.TENANT_RPM_LIMIT;
        const prevFailMode = process.env.RATE_LIMIT_FAIL_MODE;

        const failingPool = new PostgresConnectionPool("postgres://mock", 2, {
            async query() {
                throw new Error("Simulated DB outage");
            },
        });

        try {
            clearRateLimitState();
            factory.setBackend("postgres", failingPool);
            process.env.TENANT_RPM_LIMIT = "2";
            delete process.env.RATE_LIMIT_FAIL_MODE;

            // Default fail mode is "closed" — rejects both tenants during DB outage
            const defA = await checkTenantRateLimitAsync("outage-default-a", 1);
            const defB = await checkTenantRateLimitAsync("outage-default-b", 1);
            assert.equal(defA.allowed, false, "Expected unset RATE_LIMIT_FAIL_MODE to default to closed");
            assert.equal(
                defB.allowed,
                false,
                "Expected unset RATE_LIMIT_FAIL_MODE to fail closed for Tenant B too"
            );
            assert.equal(defA.reason, "store_unavailable");

            process.env.RATE_LIMIT_FAIL_MODE = "closed";
            const closedRes = await checkTenantRateLimitAsync("outage-closed-a", 1);
            assert.equal(closedRes.allowed, false);
            assert.equal(closedRes.reason, "store_unavailable");

            // HTTP transport in closed mode during DB outage returns 503 + Retry-After + RATE_LIMIT_STORE_UNAVAILABLE
            const prevApiKey = process.env.AGENTGUARD_API_KEY;
            process.env.AGENTGUARD_API_KEY = "ag_master_outage_key_123456";
            try {
                const outageHttp = await fetch(`${baseUrl}/mcp`, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        Accept: "application/json, text/event-stream",
                        Authorization: "Bearer ag_master_outage_key_123456",
                    },
                    body: JSON.stringify({
                        jsonrpc: "2.0",
                        id: 1,
                        method: "tools/call",
                        params: { name: "get_circuit_state", arguments: { tool_name: "svc" } },
                    }),
                });
                assert.equal(
                    outageHttp.status,
                    503,
                    "Expected HTTP 503 during closed-mode rate limit store outage"
                );
                assert.ok(
                    Number(outageHttp.headers.get("retry-after")) >= 1,
                    "Expected Retry-After header >= 1"
                );
                const outageBody = (await outageHttp.json()) as any;
                assert.equal(outageBody.error, "RATE_LIMIT_STORE_UNAVAILABLE");
            } finally {
                if (prevApiKey === undefined) delete process.env.AGENTGUARD_API_KEY;
                else process.env.AGENTGUARD_API_KEY = prevApiKey;
            }

            // Fallback mode uses bounded per-tenant memory buckets with strict two-tenant isolation
            process.env.RATE_LIMIT_FAIL_MODE = "fallback";
            const a1 = await checkTenantRateLimitAsync("outage-fallback-a", 1);
            const a2 = await checkTenantRateLimitAsync("outage-fallback-a", 1);
            const a3 = await checkTenantRateLimitAsync("outage-fallback-a", 1);
            assert.equal(a1.allowed, true);
            assert.equal(a2.allowed, true);
            assert.equal(a3.allowed, false);
            assert.equal(a3.reason, "per_minute_rate_exceeded");

            // Two-tenant regression: Tenant A exhaustion must not impact Tenant B
            const b1 = await checkTenantRateLimitAsync("outage-fallback-b", 1);
            const b2 = await checkTenantRateLimitAsync("outage-fallback-b", 1);
            const b3 = await checkTenantRateLimitAsync("outage-fallback-b", 1);
            assert.equal(b1.allowed, true);
            assert.equal(b2.allowed, true);
            assert.equal(b3.allowed, false);
        } finally {
            factory.setBackend(prevBackend);
            if (prevRpm === undefined) delete process.env.TENANT_RPM_LIMIT;
            else process.env.TENANT_RPM_LIMIT = prevRpm;
            if (prevFailMode === undefined) delete process.env.RATE_LIMIT_FAIL_MODE;
            else process.env.RATE_LIMIT_FAIL_MODE = prevFailMode;
            clearRateLimitState();
        }
    });

    it("AG-033: strips cross-tenant stats from unauthenticated /health and exposes full diagnostics on /admin/health", async () => {
        const unauthHealth = await fetch(`${baseUrl}/health`);
        assert.equal(unauthHealth.status, 200);
        const pubBody: any = await unauthHealth.json();
        assert.equal(pubBody.status, "ok");
        assert.equal(pubBody.usage, undefined);
        assert.equal(pubBody.storage, undefined);
        assert.equal(pubBody.v2_systems, undefined);
        assert.equal(pubBody.tools, undefined);
        assert.equal(pubBody.node_version, undefined);

        const unauthAdminHealth = await fetch(`${baseUrl}/admin/health`);
        assert.equal(unauthAdminHealth.status, 401);

        const adminHealth = await fetch(`${baseUrl}/admin/health`, {
            headers: { Authorization: `Bearer ${ADMIN_KEY}` },
        });
        assert.equal(adminHealth.status, 200);
        const privBody: any = await adminHealth.json();
        assert.ok(privBody.usage);
        assert.ok(privBody.storage);
        assert.ok(privBody.v2_systems);
    });

    it("AG-011: rejects array/object query parameters with HTTP 400 across admin and SSE routes", async () => {
        const arrayEndpoints = [
            "/admin/circuits?tenant_id=a&tenant_id=b",
            "/admin/api-keys?tenant_id=a&tenant_id=b",
            "/admin/webhooks?tenant_id=a&tenant_id=b",
            "/admin/webhooks/deliveries?tenant_id=a&tenant_id=b",
            "/admin/usage?tenant_id=a&tenant_id=b",
            "/admin/audit-logs?action=a&action=b",
        ];
        for (const ep of arrayEndpoints) {
            const res = await fetch(`${baseUrl}${ep}`, {
                headers: { Authorization: `Bearer ${ADMIN_KEY}` },
            });
            assert.equal(res.status, 400, `Expected 400 for array query on ${ep}, got ${res.status}`);
        }

        const badMonth = await fetch(`${baseUrl}/admin/usage?month=not-a-month`, {
            headers: { Authorization: `Bearer ${ADMIN_KEY}` },
        });
        assert.equal(badMonth.status, 400);

        const sseArr = await fetch(`${baseUrl}/messages?sessionId=s1&sessionId=s2`, {
            method: "POST",
            headers: { "Content-Type": "application/json", Authorization: `Bearer ${API_KEY}` },
            body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
        });
        assert.equal(sseArr.status, 400);
    });

    it("AG-012: clamps ?limit= and direct store limits to [1, 1000] across deliveries and audit logs", async () => {
        const ts = Date.now();
        const tid = `ag012-${ts}`;
        db.prepare(
            "INSERT OR IGNORE INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at) VALUES (?, ?, 'pro', 500000, 'active', ?)"
        ).run(tid, tid, new Date().toISOString());
        const repo = RepositoryFactory.getInstance().getControlPlaneRepository();
        const { listWebhookDeliveriesAsync } = await import("../src/utils/webhookDispatcher.js");
        for (let i = 0; i < 4; i++) {
            await repo.insertWebhookDelivery({
                id: `whd-ag012-${ts}-${i}`,
                webhook_id: `wh-${ts}`,
                tenant_id: tid,
                event: "circuit.tripped",
                status_code: 200,
                success: true,
                attempt: 1,
                error_message: null,
                delivered_at: new Date(ts + i * 1000).toISOString(),
            });
        }

        try {
            // Route ?limit=-1 must clamp to 1 row instead of returning all 4
            const negRoute = await fetch(`${baseUrl}/admin/webhooks/deliveries?tenant_id=${tid}&limit=-1`, {
                headers: { Authorization: `Bearer ${ADMIN_KEY}` },
            });
            assert.equal(negRoute.status, 200);
            const negJson: any = await negRoute.json();
            assert.equal(negJson.deliveries.length, 1);

            // Store / dispatcher helpers must clamp negative limits to 1 row
            const directDispatcher = await listWebhookDeliveriesAsync(tid, -1);
            assert.equal(directDispatcher.length, 1);
            const directRepo = await repo.listWebhookDeliveries(tid, -1);
            assert.equal(directRepo.length, 1);
            const directAudit = await repo.listAdminAuditLogs({ limit: -1 });
            assert.ok(directAudit.length <= 1);
        } finally {
            db.prepare("DELETE FROM webhook_deliveries WHERE tenant_id = ?").run(tid);
            db.prepare("DELETE FROM tenants WHERE tenant_id = ?").run(tid);
        }
    });

    it("AG-016: rejects JSON request bodies nested deeper than 64 levels with HTTP 400", async () => {
        // 70 nested objects: { "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": { "d": ... } }
        let nested: Record<string, unknown> = { leaf: true };
        for (let i = 0; i < 68; i++) {
            nested = { a: nested };
        }
        const deepRes = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${API_KEY}`,
            },
            body: JSON.stringify({
                jsonrpc: "2.0",
                id: 1,
                method: "tools/list",
                params: nested,
            }),
        });
        assert.equal(deepRes.status, 400);
        const deepBody: any = await deepRes.json();
        assert.equal(deepBody.error, "JSON_DEPTH_EXCEEDED");

        // Exactly 64 levels (root=1, params=2, 62 nested objects=64) must NOT be rejected for depth
        let okNested: Record<string, unknown> = { leaf: true };
        for (let i = 0; i < 61; i++) {
            okNested = { a: okNested };
        }
        const okRes = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${API_KEY}`,
            },
            body: JSON.stringify({
                jsonrpc: "2.0",
                id: 2,
                method: "tools/list",
                params: okNested,
            }),
        });
        assert.equal(okRes.status, 200);
    });

    it("AG-019: sanitizes X-Request-ID to ^[A-Za-z0-9._-]{1,64}$ and returns JSON errors instead of Express HTML stack traces", async () => {
        const badTabRes = await fetch(`${baseUrl}/health`, {
            headers: { "X-Request-ID": "bad\tid-with-control" },
        });
        assert.equal(badTabRes.status, 200);
        const tabReqId = badTabRes.headers.get("x-request-id") || "";
        assert.notEqual(tabReqId, "bad\tid-with-control");
        assert.match(tabReqId, /^[A-Za-z0-9._-]{1,64}$/);

        const tooLongRes = await fetch(`${baseUrl}/health`, {
            headers: { "X-Request-ID": "a".repeat(65) },
        });
        const longReqId = tooLongRes.headers.get("x-request-id") || "";
        assert.notEqual(longReqId, "a".repeat(65));
        assert.match(longReqId, /^[A-Za-z0-9._-]{1,64}$/);

        const validRes = await fetch(`${baseUrl}/health`, {
            headers: { "X-Request-ID": "trace_01.ok-99" },
        });
        assert.equal(validRes.headers.get("x-request-id"), "trace_01.ok-99");

        // Malformed URL encoding in Express params must produce clean JSON 400, never HTML stack trace
        const badUriRes = await fetch(`${baseUrl}/admin/circuits/%E0%A4%A/reset`, {
            method: "POST",
            headers: { Authorization: `Bearer ${ADMIN_KEY}` },
        });
        assert.equal(badUriRes.status, 400);
        assert.match(badUriRes.headers.get("content-type") || "", /application\/json/);
        const badUriText = await badUriRes.text();
        assert.ok(!badUriText.includes("<!DOCTYPE"), `Expected JSON error, got HTML: ${badUriText}`);
        const badUriJson = JSON.parse(badUriText);
        assert.ok(typeof badUriJson.error === "string" && badUriJson.error.length > 0);

        // Malformed JSON body must also return clean JSON error
        const badJsonRes = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${API_KEY}`,
            },
            body: "{not-json",
        });
        assert.equal(badJsonRes.status, 400);
        assert.match(badJsonRes.headers.get("content-type") || "", /application\/json/);
        const badJsonText = await badJsonRes.text();
        assert.ok(!badJsonText.includes("<!DOCTYPE"), `Expected JSON error, got HTML: ${badJsonText}`);
        const badJsonBody = JSON.parse(badJsonText);
        assert.ok(typeof badJsonBody.error === "string" && badJsonBody.error.length > 0);
    });

    it("AG-037: defaults CORS_ORIGIN to false across all environments when unset", async () => {
        const prevCors = process.env.CORS_ORIGIN;
        const prevNodeEnv = process.env.NODE_ENV;
        delete process.env.CORS_ORIGIN;
        process.env.NODE_ENV = "development";
        try {
            const res = await fetch(`${baseUrl}/health`, {
                headers: { Origin: "https://evil.example" },
            });
            assert.equal(res.status, 200);
            const allowOrigin = res.headers.get("access-control-allow-origin");
            assert.equal(
                allowOrigin,
                null,
                `Expected no Access-Control-Allow-Origin header when CORS_ORIGIN is unset, got: ${allowOrigin}`
            );
        } finally {
            if (prevCors === undefined) delete process.env.CORS_ORIGIN;
            else process.env.CORS_ORIGIN = prevCors;
            if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
            else process.env.NODE_ENV = prevNodeEnv;
        }
    });

    it("AG-017: enforces failed-auth rate limiter on /admin without locking out valid admin requests", async () => {
        await resetAdminAuthFailLimiter();
        // Send 15 rapid invalid-auth requests -> must hit HTTP 429 before 15
        const statuses: number[] = [];
        for (let i = 0; i < 15; i++) {
            const r = await fetch(`${baseUrl}/admin/tenants`, {
                headers: { Authorization: `Bearer wrong-admin-key-${i}` },
            });
            statuses.push(r.status);
        }
        assert.ok(statuses.includes(401), `Expected initial 401 responses, got: ${statuses.join(",")}`);
        assert.ok(
            statuses.includes(429),
            `Expected HTTP 429 lockout on repeated /admin auth failures, got: ${statuses.join(",")}`
        );

        // Valid admin key must still succeed
        const okRes = await fetch(`${baseUrl}/admin/tenants`, {
            headers: { Authorization: `Bearer ${ADMIN_KEY}` },
        });
        assert.equal(okRes.status, 200);
        await resetAdminAuthFailLimiter();
    });

    it("enforces quota counter month rollover, batch weights, failure/rejection accounting, suspension, mid-month plan changes, and >13mo cleanup", async (t) => {
        const { updateTenantStatusAsync } = await import("../src/utils/apiKeyStore.js");
        const { runDatabaseMaintenance } = await import("../src/utils/maintenance.js");

        const tid = `quota-edge-${Date.now()}`;
        createTenant({ tenant_id: tid, name: "Quota Edge Corp", plan: "free" });
        const fullKey = createApiKey({ tenant_id: tid, name: "full-key" });
        const scopedKey = createApiKey({ tenant_id: tid, name: "scoped-key", scopes: ["get_circuit_state"] });
        const curMonth = new Date().toISOString().slice(0, 7);

        // Set initial tight quota=5 for batch + failure/rejection assertions via direct tenant plan override
        db.prepare("UPDATE tenants SET monthly_quota = 5 WHERE tenant_id = ?").run(tid);
        clearRateLimitState();

        // 1. JSON-RPC batch of 3 tools/call consumes exact 3 units
        const batchRes = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${fullKey.key}`,
            },
            body: JSON.stringify([
                {
                    jsonrpc: "2.0",
                    id: 1,
                    method: "tools/call",
                    params: { name: "get_circuit_state", arguments: { tool_name: "b1" } },
                },
                {
                    jsonrpc: "2.0",
                    id: 2,
                    method: "tools/call",
                    params: { name: "get_circuit_state", arguments: { tool_name: "b2" } },
                },
                {
                    jsonrpc: "2.0",
                    id: 3,
                    method: "tools/call",
                    params: { name: "get_circuit_state", arguments: { tool_name: "b3" } },
                },
            ]),
        });
        assert.equal(batchRes.status, 200);
        const getCnt = (m: string = curMonth) =>
            (
                db
                    .prepare("SELECT count FROM tenant_monthly_quotas WHERE tenant_id = ? AND month_key = ?")
                    .get(tid, m) as { count: number } | undefined
            )?.count ?? 0;
        assert.equal(getCnt(), 3, "Batch of 3 tools/call must consume 3 quota units");

        // Batch of 3 when only 2 remain fails 429 without advancing counter
        const overBatchRes = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${fullKey.key}`,
            },
            body: JSON.stringify([
                {
                    jsonrpc: "2.0",
                    id: 4,
                    method: "tools/call",
                    params: { name: "get_circuit_state", arguments: { tool_name: "b4" } },
                },
                {
                    jsonrpc: "2.0",
                    id: 5,
                    method: "tools/call",
                    params: { name: "get_circuit_state", arguments: { tool_name: "b5" } },
                },
                {
                    jsonrpc: "2.0",
                    id: 6,
                    method: "tools/call",
                    params: { name: "get_circuit_state", arguments: { tool_name: "b6" } },
                },
            ]),
        });
        assert.equal(overBatchRes.status, 429);
        assert.equal(getCnt(), 3, "Quota-rejected batch must consume 0 units");

        // 2. Rejected calls (401 invalid key, 403 scope, 429 RPM) must consume 0 quota units
        const badAuth = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: "Bearer ag_live_invalid_token_12345",
            },
            body: JSON.stringify({
                jsonrpc: "2.0",
                id: 7,
                method: "tools/call",
                params: { name: "get_circuit_state", arguments: { tool_name: "x" } },
            }),
        });
        assert.equal(badAuth.status, 401);
        assert.equal(getCnt(), 3);

        const scopeRej = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${scopedKey.key}`,
            },
            body: JSON.stringify({
                jsonrpc: "2.0",
                id: 8,
                method: "tools/call",
                params: { name: "reset_circuit", arguments: { tool_name: "x" } },
            }),
        });
        assert.equal(scopeRej.status, 403);
        assert.equal(getCnt(), 3, "403 FORBIDDEN_SCOPE call must consume 0 quota units");

        // RPM rejection must NOT burn monthly quota
        const prevRpm = process.env.TENANT_RPM_LIMIT;
        process.env.TENANT_RPM_LIMIT = "1";
        clearRateLimitState();
        try {
            const firstRpmOk = await checkTenantRateLimitAsync(tid, 1);
            assert.equal(firstRpmOk.allowed, true);
            assert.equal(getCnt(), 4);

            const rpmRejected = await checkTenantRateLimitAsync(tid, 1);
            assert.equal(rpmRejected.allowed, false);
            assert.equal(rpmRejected.reason, "per_minute_rate_exceeded");
            assert.equal(getCnt(), 4, "429 per_minute_rate_exceeded must consume 0 monthly quota units");
        } finally {
            if (prevRpm === undefined) delete process.env.TENANT_RPM_LIMIT;
            else process.env.TENANT_RPM_LIMIT = prevRpm;
            clearRateLimitState();
        }

        // Admitted failing tool call (isError / validation error) DOES consume 1 quota unit
        const failedToolRes = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${fullKey.key}`,
            },
            body: JSON.stringify({
                jsonrpc: "2.0",
                id: 9,
                method: "tools/call",
                params: {
                    name: "analyze_causality",
                    arguments: { session_id: "nonexistent-session", failed_checkpoint_ids: ["missing"] },
                },
            }),
        });
        assert.equal(failedToolRes.status, 200);
        assert.equal(getCnt(), 5, "Admitted failing tool execution must consume 1 quota unit");

        // 3. Suspended tenant is rejected (401) and preserves counter without incrementing; reactivation keeps counter
        await updateTenantStatusAsync({ tenant_id: tid, status: "suspended" });
        const suspRes = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${fullKey.key}`,
            },
            body: JSON.stringify({
                jsonrpc: "2.0",
                id: 10,
                method: "tools/call",
                params: { name: "get_circuit_state", arguments: { tool_name: "x" } },
            }),
        });
        assert.equal(suspRes.status, 401);
        assert.equal(getCnt(), 5);
        await updateTenantStatusAsync({ tenant_id: tid, status: "active" });

        // 4. Plan change mid-month: currently at 5/5 (blocked), upgrade to starter (50000) -> succeeds; downgrade back to free (1000) with >1000 used -> blocked
        const blockedAt5 = await checkTenantRateLimitAsync(tid, 1);
        assert.equal(blockedAt5.allowed, false);
        assert.equal(blockedAt5.reason, "monthly_quota_exceeded");

        await updateTenantStatusAsync({ tenant_id: tid, plan: "starter" });
        const afterUpgrade = await checkTenantRateLimitAsync(tid, 1);
        assert.equal(afterUpgrade.allowed, true);
        assert.equal(afterUpgrade.monthlyUsed, 6);

        db.prepare("UPDATE tenant_monthly_quotas SET count = 1005 WHERE tenant_id = ? AND month_key = ?").run(
            tid,
            curMonth
        );
        await updateTenantStatusAsync({ tenant_id: tid, plan: "free" });
        const afterDowngrade = await checkTenantRateLimitAsync(tid, 1);
        assert.equal(afterDowngrade.allowed, false);
        assert.equal(afterDowngrade.reason, "monthly_quota_exceeded");

        // 5. Cleanup of counter rows older than 13 months (+ index EXPLAIN QUERY PLAN)
        const shiftMonth = (baseYm: string, deltaMonths: number) => {
            const [y, m] = baseYm.split("-").map(Number);
            const d = new Date(Date.UTC(y, m - 1 + deltaMonths, 1));
            return d.toISOString().slice(0, 7);
        };
        const mExact13 = shiftMonth(curMonth, -13);
        const mOlder14 = shiftMonth(curMonth, -14);
        db.prepare(
            "INSERT OR REPLACE INTO tenant_monthly_quotas (tenant_id, month_key, count) VALUES (?, ?, 42)"
        ).run(tid, mExact13);
        db.prepare(
            "INSERT OR REPLACE INTO tenant_monthly_quotas (tenant_id, month_key, count) VALUES (?, ?, 99)"
        ).run(tid, mOlder14);
        await runDatabaseMaintenance();
        assert.equal(getCnt(mOlder14), 0, `14-month-old counter row (${mOlder14}) must be pruned`);
        assert.equal(getCnt(mExact13), 42, `13-month-old counter row (${mExact13}) must be retained`);

        const eqpQuota = db
            .prepare("EXPLAIN QUERY PLAN DELETE FROM tenant_monthly_quotas WHERE month_key < ?")
            .all(mExact13)
            .map((r: any) => String(r.detail || ""))
            .join(" | ");
        assert.match(eqpQuota, /idx_tenant_monthly_quotas_month/);
        assert.equal(/\bSCAN\b/i.test(eqpQuota), false, `Unexpected SCAN in quota cleanup EQP: ${eqpQuota}`);

        // 6. Month rollover across clock boundary (2026-12-31 -> 2027-01-01)
        const rollTid = `quota-roll-${Date.now()}`;
        createTenant({ tenant_id: rollTid, name: "Rollover Corp", plan: "free" });
        db.prepare("UPDATE tenants SET monthly_quota = 2 WHERE tenant_id = ?").run(rollTid);
        clearRateLimitState();
        t.mock.timers.enable({ apis: ["Date"], now: Date.parse("2026-12-31T23:59:59.000Z") });
        try {
            assert.equal((await checkTenantRateLimitAsync(rollTid, 2)).allowed, true);
            assert.equal((await checkTenantRateLimitAsync(rollTid, 1)).allowed, false);

            // Advance clock 2 seconds into 2027-01
            t.mock.timers.tick(2000);
            const janRes = await checkTenantRateLimitAsync(rollTid, 1);
            assert.equal(janRes.allowed, true, "New month must start with fresh 0 quota count");
            assert.equal(janRes.monthlyUsed, 1);
            const decCnt = (
                db
                    .prepare(
                        "SELECT count FROM tenant_monthly_quotas WHERE tenant_id = ? AND month_key = '2026-12'"
                    )
                    .get(rollTid) as { count: number }
            ).count;
            assert.equal(decCnt, 2);
        } finally {
            t.mock.timers.reset();
        }
    });

    it("caps apiKeyStore keyCache at 10,000 LRU entries, sweeps expired entries on 60s interval, and still verifies valid keys after 50,000 random probes", async (t) => {
        const apiKeyMod: any = await import("../src/utils/apiKeyStore.js");
        const {
            createTenant,
            createApiKey,
            verifyApiKey,
            clearApiKeyCache,
            getApiKeyCacheStats,
            sweepExpiredApiKeyCache,
        } = apiKeyMod;

        assert.equal(typeof getApiKeyCacheStats, "function", "getApiKeyCacheStats must exist");
        assert.equal(typeof sweepExpiredApiKeyCache, "function", "sweepExpiredApiKeyCache must exist");

        const tid = `lru-tenant-${Date.now()}`;
        createTenant({ tenant_id: tid, name: "LRU Test", plan: "free" });
        const valid = createApiKey({ tenant_id: tid, name: "Valid Key" });
        clearApiKeyCache();

        assert.equal(verifyApiKey(valid.key)?.tenant_id, tid);

        // Flood with 50,000 random non-existent keys
        for (let i = 0; i < 50_000; i++) {
            assert.equal(verifyApiKey(`ag_live_random_${i}_${i.toString(16)}`), null);
        }

        const stats = getApiKeyCacheStats();
        assert.equal(stats.maxEntries, 10_000);
        assert.equal(stats.size <= 10_000, true, `keyCache grew beyond 10,000 cap: ${stats.size}`);

        // Valid key still verifies cleanly after eviction (reloads from DB if evicted)
        const verifiedAfter = verifyApiKey(valid.key);
        assert.equal(verifiedAfter?.tenant_id, tid);
        assert.equal(verifiedAfter?.key_id, valid.id);

        // 60s periodic sweep clears expired cache entries
        clearApiKeyCache();
        t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
        try {
            assert.equal(verifyApiKey(valid.key)?.tenant_id, tid);
            assert.equal(verifyApiKey("ag_live_nonexistent_sweep_1"), null);
            assert.equal(getApiKeyCacheStats().size, 2);

            // Advance 61s (> 5s cache TTL) and run sweep
            t.mock.timers.tick(61_000);
            const evicted = sweepExpiredApiKeyCache(Date.now());
            assert.equal(evicted, 2);
            assert.equal(getApiKeyCacheStats().size, 0);
        } finally {
            t.mock.timers.reset();
        }
    });

    it("rejects empty scopes arrays at key creation (400) and treats stored empty scopes [] as no access", async () => {
        const db = (await import("../src/db/schema.js")).default;
        const { createTenant, createApiKey, verifyApiKey, clearApiKeyCache } =
            await import("../src/utils/apiKeyStore.js");
        const { isToolAllowedByScopes } = await import("../src/middleware/requestLogger.js");

        assert.equal(
            isToolAllowedByScopes([], "get_circuit_state"),
            false,
            "Empty scope list must deny all tools"
        );
        assert.equal(
            isToolAllowedByScopes(undefined, "get_circuit_state"),
            true,
            "Omitted scopes mean full access"
        );

        const tid = `empty-scope-${Date.now()}`;
        createTenant({ tenant_id: tid, name: "Empty Scope Corp", plan: "free" });
        assert.throws(() => createApiKey({ tenant_id: tid, name: "Bad Empty", scopes: [] }));

        // HTTP /admin/api-keys rejects scopes: [] with 400
        const badRes = await fetch(`${baseUrl}/admin/api-keys`, {
            method: "POST",
            headers: { "Content-Type": "application/json", Authorization: `Bearer ${ADMIN_KEY}` },
            body: JSON.stringify({ tenant_id: tid, name: "Empty Array Key", scopes: [] }),
        });
        assert.equal(badRes.status, 400);

        // Legacy DB row with stored scopes_json = "[]" must verify as [] and be denied on /mcp (403 FORBIDDEN_SCOPE)
        const legacyKey = createApiKey({ tenant_id: tid, name: "Legacy Stored Empty" });
        db.prepare("UPDATE api_keys SET scopes_json = '[]' WHERE id = ?").run(legacyKey.id);
        clearApiKeyCache();

        const verified = verifyApiKey(legacyKey.key);
        assert.deepEqual(verified?.scopes, []);

        const mcpDeny = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${legacyKey.key}`,
            },
            body: JSON.stringify({
                jsonrpc: "2.0",
                id: 1,
                method: "tools/call",
                params: { name: "get_circuit_state", arguments: { tool_name: "svc" } },
            }),
        });
        assert.equal(mcpDeny.status, 403);
        const denyJson = (await mcpDeny.json()) as any;
        assert.equal(denyJson.error, "FORBIDDEN_SCOPE");
    });

    it("refuses dev-mode bypass when X-Forwarded-For, X-Forwarded-Host, or X-Forwarded-Proto headers are present", async () => {
        const prevDev = process.env.AGENTGUARD_DEV_MODE;
        const prevHost = process.env.HOST;
        const prevApi = process.env.AGENTGUARD_API_KEY;
        const prevAdmin = process.env.AGENTGUARD_ADMIN_KEY;

        process.env.AGENTGUARD_DEV_MODE = "true";
        process.env.HOST = "127.0.0.1";
        delete process.env.AGENTGUARD_API_KEY;
        delete process.env.AGENTGUARD_ADMIN_KEY;
        authMod.setServerListenHost("127.0.0.1");

        try {
            const port = new URL(baseUrl).port;
            const localHost = `127.0.0.1:${port}`;
            assert.equal(
                authMod.isDevLocalhostAllowed({
                    headers: { host: localHost },
                    socket: { localAddress: "127.0.0.1" },
                } as any),
                true
            );
            for (const hdr of [
                { "x-forwarded-for": "203.0.113.10" },
                { "x-forwarded-host": "evil.example" },
                { "x-forwarded-proto": "https" },
            ]) {
                assert.equal(
                    authMod.isDevLocalhostAllowed({
                        headers: { host: localHost, ...hdr },
                        socket: { localAddress: "127.0.0.1" },
                    } as any),
                    false,
                    `Expected isDevLocalhostAllowed to refuse ${Object.keys(hdr)[0]}`
                );

                const mcpRes = await fetch(`${baseUrl}/mcp`, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        Accept: "application/json, text/event-stream",
                        ...hdr,
                    },
                    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
                });
                assert.equal(
                    mcpRes.status,
                    401,
                    `Expected /mcp to refuse dev-mode bypass with ${Object.keys(hdr)[0]}`
                );

                const adminRes = await fetch(`${baseUrl}/admin/tenants`, { headers: hdr });
                assert.equal(
                    adminRes.status,
                    401,
                    `Expected /admin/tenants to refuse dev-mode bypass with ${Object.keys(hdr)[0]}`
                );
            }

            // Control without X-Forwarded-* still allowed in localhost dev mode
            const okAdmin = await fetch(`${baseUrl}/admin/tenants`);
            assert.equal(okAdmin.status, 200);
        } finally {
            if (prevDev === undefined) delete process.env.AGENTGUARD_DEV_MODE;
            else process.env.AGENTGUARD_DEV_MODE = prevDev;
            if (prevHost === undefined) delete process.env.HOST;
            else process.env.HOST = prevHost;
            if (prevApi === undefined) delete process.env.AGENTGUARD_API_KEY;
            else process.env.AGENTGUARD_API_KEY = prevApi;
            if (prevAdmin === undefined) delete process.env.AGENTGUARD_ADMIN_KEY;
            else process.env.AGENTGUARD_ADMIN_KEY = prevAdmin;
        }
    });

    it("mounts /livez, /readyz, /health before global IP limiter, places limiter before express.json, exempts authenticated /mcp & /messages, raises default RATE_LIMIT_MAX to 5000, and handles 2000 /mcp + 1000 probe calls", async () => {
        const fs = await import("node:fs");
        const path = await import("node:path");

        // Verify source middleware ordering, default 5000, and TRUST_PROXY documentation
        const indexSrc = fs.readFileSync(path.join(process.cwd(), "src/index.ts"), "utf8");
        const probePos = indexSrc.indexOf('app.get("/livez"');
        const limiterPos = indexSrc.indexOf("rateLimit(");
        const jsonPos = indexSrc.indexOf("express.json(");
        assert.ok(probePos !== -1 && limiterPos !== -1 && jsonPos !== -1);
        assert.ok(
            probePos < limiterPos,
            "Probes (/livez, /readyz, /health) must be mounted BEFORE global IP limiter"
        );
        assert.ok(limiterPos < jsonPos, "Global IP limiter must be mounted BEFORE express.json");
        assert.match(indexSrc, /parseEnvInt\("RATE_LIMIT_MAX",\s*5000/);

        const cfgRef = fs.readFileSync(path.join(process.cwd(), "docs/CONFIG_REFERENCE.md"), "utf8");
        assert.match(cfgRef, /`RATE_LIMIT_MAX`\s*\|\s*`5000`/);
        assert.match(cfgRef, /TRUST_PROXY.*reverse proxy|reverse proxy.*TRUST_PROXY/is);

        // 1,000 probe calls (/livez, /readyz, /health) from same IP under default config must never return 429
        const probes = ["/livez", "/readyz", "/health"];
        for (let batch = 0; batch < 25; batch++) {
            const resList = await Promise.all(
                Array.from({ length: 40 }, (_, i) => fetch(`${baseUrl}${probes[(batch * 40 + i) % 3]}`))
            );
            for (const r of resList) {
                assert.notEqual(r.status, 429, `Probe returned 429 unexpectedly`);
            }
        }

        // 2,000 authenticated /mcp calls from one IP succeed under default config
        const tenants: Array<{ tid: string; key: string }> = [];
        for (let i = 0; i < 4; i++) {
            const tid = `rl-exempt-${Date.now()}-${i}`;
            createTenant({ tenant_id: tid, name: `RL Exempt ${i}`, plan: "pro" });
            const k = createApiKey({ tenant_id: tid, name: "RL Key" });
            tenants.push({ tid, key: k.key });
        }

        const payload = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} });
        let okCount = 0;
        for (let batch = 0; batch < 50; batch++) {
            const resList = await Promise.all(
                Array.from({ length: 40 }, (_, j) => {
                    const t = tenants[(batch * 40 + j) % tenants.length];
                    return fetch(`${baseUrl}/mcp`, {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json",
                            Accept: "application/json, text/event-stream",
                            Authorization: `Bearer ${t.key}`,
                        },
                        body: payload,
                    });
                })
            );
            for (const r of resList) {
                assert.equal(
                    r.status,
                    200,
                    `Expected 200 for authenticated /mcp call #${okCount + 1}, got ${r.status}`
                );
                okCount++;
            }
        }
        // Verify probes (/health, /livez, /readyz) do not emit IP RateLimit headers (before global limiter)
        // and authenticated POST /messages is exempt, whereas /admin and unauthenticated routes carry RateLimit-Limit: 5000
        const probeRes = await fetch(`${baseUrl}/health`);
        assert.equal(probeRes.headers.get("ratelimit-limit"), null);

        const authMsgRes = await fetch(`${baseUrl}/messages?sessionId=missing-session`, {
            method: "POST",
            headers: { "Content-Type": "application/json", Authorization: `Bearer ${tenants[0].key}` },
            body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
        });
        assert.equal(authMsgRes.status, 404);
        assert.equal(authMsgRes.headers.get("ratelimit-limit"), null);

        const expectedIpLimit = String(
            process.env.RATE_LIMIT_MAX ? Number.parseInt(process.env.RATE_LIMIT_MAX, 10) || 5000 : 5000
        );

        const unauthMcpRes = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
            body: payload,
        });
        assert.equal(unauthMcpRes.status, 401);
        assert.equal(unauthMcpRes.headers.get("ratelimit-limit"), expectedIpLimit);

        const adminRateRes = await fetch(`${baseUrl}/admin/tenants`, {
            headers: { Authorization: `Bearer ${ADMIN_KEY}` },
        });
        assert.equal(adminRateRes.status, 200);
        assert.equal(adminRateRes.headers.get("ratelimit-limit"), "120");

        assert.equal(okCount, 2000);
    });

    it("returns only {status} from /health and /readyz without leaking errors, hostnames, or file paths on forced DB failure", async () => {
        const okHealth = await fetch(`${baseUrl}/health`);
        assert.equal(okHealth.status, 200);
        assert.deepEqual(await okHealth.json(), { status: "ok" });

        const okReady = await fetch(`${baseUrl}/readyz`);
        assert.equal(okReady.status, 200);
        assert.deepEqual(await okReady.json(), { status: "ready" });

        const leakedHost = "pg-secret-db.internal.corp:5432";
        const leakedPath = "/var/lib/private/agentguard-prod.db";
        const leakedErrMsg = `ECONNREFUSED ${leakedHost} while opening ${leakedPath}`;
        const loggedMessages: string[] = [];
        const origErr = console.error;
        console.error = (...args: unknown[]) => {
            loggedMessages.push(args.map((a) => String(a)).join(" "));
        };

        const brokenPool = new PostgresConnectionPool(`postgres://user:pass@${leakedHost}/prod`, 5, {
            async query() {
                throw new Error(leakedErrMsg);
            },
        });
        RepositoryFactory.getInstance().setBackend("postgres", brokenPool);
        try {
            const hRes = await fetch(`${baseUrl}/health`);
            assert.equal(hRes.status, 503);
            const hText = await hRes.text();
            const hJson = JSON.parse(hText);
            assert.deepEqual(hJson, { status: "degraded" });
            assert.equal(hText.includes(leakedHost), false);
            assert.equal(hText.includes(leakedPath), false);
            assert.equal(hText.includes("ECONNREFUSED"), false);

            const rRes = await fetch(`${baseUrl}/readyz`);
            assert.equal(rRes.status, 503);
            const rText = await rRes.text();
            const rJson = JSON.parse(rText);
            assert.deepEqual(rJson, { status: "not_ready" });
            assert.equal(rText.includes(leakedHost), false);
            assert.equal(rText.includes(leakedPath), false);
            assert.equal(rText.includes("ECONNREFUSED"), false);

            assert.ok(
                loggedMessages.some((m) => m.includes("ECONNREFUSED")),
                "Expected raw DB health error to be logged server-side"
            );
        } finally {
            console.error = origErr;
            RepositoryFactory.getInstance().setBackend("sqlite");
        }
    });

    it("enforces MAX_SSE_SESSIONS_PER_TENANT (default 20) returning 503 beyond limit while isolating other tenants", async () => {
        const ts = Date.now();
        const tidA = `sse-cap-a-${ts}`;
        const tidB = `sse-cap-b-${ts}`;
        createTenant({ tenant_id: tidA, name: "SSE Cap A", plan: "pro" });
        createTenant({ tenant_id: tidB, name: "SSE Cap B", plan: "pro" });
        const keyA = createApiKey({ tenant_id: tidA, name: "SSE Key A" });
        const keyB = createApiKey({ tenant_id: tidB, name: "SSE Key B" });

        const openStreams: Array<{ req: http.ClientRequest; res: http.IncomingMessage }> = [];
        const openSse = (apiKey: string) =>
            new Promise<{ status: number; req: http.ClientRequest; res: http.IncomingMessage }>(
                (resolve, reject) => {
                    const req = http.get(
                        `${baseUrl}/sse`,
                        { headers: { Authorization: `Bearer ${apiKey}`, Accept: "text/event-stream" } },
                        (res) => resolve({ status: res.statusCode || 0, req, res })
                    );
                    req.on("error", reject);
                }
            );

        try {
            // Default MAX_SSE_SESSIONS_PER_TENANT is 20 -> 20 succeed
            for (let i = 0; i < 20; i++) {
                const conn = await openSse(keyA.key);
                openStreams.push(conn);
                assert.equal(conn.status, 200, `Expected SSE connection #${i + 1} to succeed with 200`);
            }

            // 21st connection for Tenant A returns 503
            const overCap = await openSse(keyA.key);
            openStreams.push(overCap);
            assert.equal(
                overCap.status,
                503,
                `Expected 21st Tenant A SSE connection to return 503, got ${overCap.status}`
            );
            overCap.res.resume();
            overCap.req.destroy();

            // Tenant B is unaffected and succeeds with 200
            const connB = await openSse(keyB.key);
            openStreams.push(connB);
            assert.equal(connB.status, 200, "Expected Tenant B SSE connection to succeed");

            // Closing one Tenant A stream frees a slot for Tenant A
            const closedA = openStreams.shift()!;
            closedA.res.destroy();
            closedA.req.destroy();
            await new Promise((r) => setTimeout(r, 40));

            const connAAfter = await openSse(keyA.key);
            openStreams.push(connAAfter);
            assert.equal(
                connAAfter.status,
                200,
                "Expected Tenant A to reconnect after closing one SSE stream"
            );
        } finally {
            for (const s of openStreams) {
                s.res.destroy();
                s.req.destroy();
            }
            await new Promise((r) => setTimeout(r, 30));
        }
    });

    it("returns 409 on POST /admin/tenants for an existing tenant_id without altering status or created_at, while PATCH updates", async () => {
        const tid = `dup-tenant-${Date.now()}`;

        const createRes = await fetch(`${baseUrl}/admin/tenants`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${ADMIN_KEY}`,
            },
            body: JSON.stringify({
                tenant_id: tid,
                name: "Original Corp",
                plan: "pro",
                email: "orig@example.com",
                notes: "original notes",
            }),
        });
        assert.equal(createRes.status, 200);
        const createdBody = (await createRes.json()) as {
            tenant: { tenant_id: string; status: string; created_at: string; plan: string; name: string };
        };
        const originalCreatedAt = createdBody.tenant.created_at;
        assert.equal(createdBody.tenant.status, "active");

        // Suspend via PATCH (the update path)
        const patchRes = await fetch(`${baseUrl}/admin/tenants/${encodeURIComponent(tid)}`, {
            method: "PATCH",
            headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${ADMIN_KEY}`,
            },
            body: JSON.stringify({ status: "suspended", notes: "patched notes" }),
        });
        assert.equal(patchRes.status, 200);
        const patchedBody = (await patchRes.json()) as {
            tenant: { status: string; created_at: string; notes: string | null };
        };
        assert.equal(patchedBody.tenant.status, "suspended");
        assert.equal(patchedBody.tenant.created_at, originalCreatedAt);
        assert.equal(patchedBody.tenant.notes, "patched notes");

        // Duplicate POST with different values must return 409 and never alter status, created_at, name, or plan
        const dupRes = await fetch(`${baseUrl}/admin/tenants`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${ADMIN_KEY}`,
            },
            body: JSON.stringify({
                tenant_id: tid,
                name: "Overwritten Corp",
                plan: "free",
                email: "new@example.com",
                notes: "overwritten",
            }),
        });
        assert.equal(dupRes.status, 409);

        const listRes = await fetch(`${baseUrl}/admin/tenants`, {
            headers: { Authorization: `Bearer ${ADMIN_KEY}` },
        });
        assert.equal(listRes.status, 200);
        const listBody = (await listRes.json()) as {
            tenants: Array<{
                tenant_id: string;
                name: string;
                plan: string;
                status: string;
                created_at: string;
                notes: string | null;
            }>;
        };
        const stored = listBody.tenants.find((t) => t.tenant_id === tid);
        assert.ok(stored, "Expected tenant to still exist");
        assert.equal(stored.status, "suspended");
        assert.equal(stored.created_at, originalCreatedAt);
        assert.equal(stored.name, "Original Corp");
        assert.equal(stored.plan, "pro");
        assert.equal(stored.notes, "patched notes");
    });

    it("enforces monthly quota only on tools/call, isolates protocol RPM (default 600/min), and requires explicit resources/prompts scopes for resources/read & prompts/get", async () => {
        const tid = `proto-quota-${Date.now()}`;
        createTenant({ tenant_id: tid, name: "Proto Quota Corp", plan: "free" });
        db.prepare("UPDATE tenants SET monthly_quota = 2 WHERE tenant_id = ?").run(tid);
        const fullKey = createApiKey({ tenant_id: tid, name: "full-proto-key" });
        const toolOnlyKey = createApiKey({
            tenant_id: tid,
            name: "tool-only",
            scopes: ["get_circuit_state"],
        });
        const resKey = createApiKey({
            tenant_id: tid,
            name: "res-key",
            scopes: ["get_circuit_state", "resources"],
        });
        const promptKey = createApiKey({
            tenant_id: tid,
            name: "prompt-key",
            scopes: ["get_circuit_state", "prompts"],
        });
        const curMonth = new Date().toISOString().slice(0, 7);
        const getQuotaCount = () =>
            (
                db
                    .prepare("SELECT count FROM tenant_monthly_quotas WHERE tenant_id = ? AND month_key = ?")
                    .get(tid, curMonth) as { count: number } | undefined
            )?.count ?? 0;

        clearRateLimitState();

        // 1. Protocol methods NEVER consume monthly quota
        for (const [idx, reqBody] of [
            {
                jsonrpc: "2.0",
                id: 1,
                method: "initialize",
                params: {
                    protocolVersion: "2024-11-05",
                    capabilities: {},
                    clientInfo: { name: "t", version: "1" },
                },
            },
            { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
            { jsonrpc: "2.0", id: 3, method: "resources/list", params: {} },
            {
                jsonrpc: "2.0",
                id: 4,
                method: "resources/read",
                params: { uri: "agentguard://status" },
            },
            { jsonrpc: "2.0", id: 5, method: "prompts/list", params: {} },
            {
                jsonrpc: "2.0",
                id: 6,
                method: "prompts/get",
                params: { name: "pre_flight_check", arguments: { tool_name: "svc" } },
            },
        ].entries()) {
            const r = await fetch(`${baseUrl}/mcp`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json, text/event-stream",
                    Authorization: `Bearer ${fullKey.key}`,
                },
                body: JSON.stringify(reqBody),
            });
            assert.equal(r.status, 200, `Protocol call #${idx} failed with ${r.status}`);
        }
        assert.equal(getQuotaCount(), 0, "Protocol methods must consume 0 monthly quota units");

        // 2 tools/call fill the quota=2; 3rd fails 429 monthly_quota_exceeded; tools/list still works
        for (let i = 0; i < 2; i++) {
            const ok = await fetch(`${baseUrl}/mcp`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json, text/event-stream",
                    Authorization: `Bearer ${fullKey.key}`,
                },
                body: JSON.stringify({
                    jsonrpc: "2.0",
                    id: 10 + i,
                    method: "tools/call",
                    params: { name: "get_circuit_state", arguments: { tool_name: "q" } },
                }),
            });
            assert.equal(ok.status, 200);
        }
        assert.equal(getQuotaCount(), 2);

        const overTool = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${fullKey.key}`,
            },
            body: JSON.stringify({
                jsonrpc: "2.0",
                id: 12,
                method: "tools/call",
                params: { name: "get_circuit_state", arguments: { tool_name: "q" } },
            }),
        });
        assert.equal(overTool.status, 429);

        const listAfterQuota = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${fullKey.key}`,
            },
            body: JSON.stringify({ jsonrpc: "2.0", id: 13, method: "tools/list", params: {} }),
        });
        assert.equal(
            listAfterQuota.status,
            200,
            "Protocol methods must continue working even when monthly tool quota is exhausted"
        );

        // 2. Separate protocol RPM limit (default 600/min, configurable via PROTOCOL_RPM_LIMIT)
        db.prepare("UPDATE tenants SET monthly_quota = 100 WHERE tenant_id = ?").run(tid);
        clearRateLimitState();
        const rateMod = await import("../src/utils/rateLimiter.js");
        assert.equal(rateMod.getProtocolPerMinuteLimit(), 600);

        const prevProtoRpm = process.env.PROTOCOL_RPM_LIMIT;
        const prevToolRpm = process.env.TENANT_RPM_LIMIT;
        process.env.PROTOCOL_RPM_LIMIT = "3";
        process.env.TENANT_RPM_LIMIT = "5";
        try {
            for (let i = 0; i < 3; i++) {
                const pr = await fetch(`${baseUrl}/mcp`, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        Accept: "application/json, text/event-stream",
                        Authorization: `Bearer ${fullKey.key}`,
                    },
                    body: JSON.stringify({ jsonrpc: "2.0", id: 20 + i, method: "tools/list", params: {} }),
                });
                assert.equal(pr.status, 200);
            }
            const protoBlocked = await fetch(`${baseUrl}/mcp`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json, text/event-stream",
                    Authorization: `Bearer ${fullKey.key}`,
                },
                body: JSON.stringify({ jsonrpc: "2.0", id: 24, method: "tools/list", params: {} }),
            });
            assert.equal(
                protoBlocked.status,
                429,
                "Expected 4th protocol request to hit PROTOCOL_RPM_LIMIT=3"
            );

            // Tool calls still succeed against separate TENANT_RPM_LIMIT=5!
            const toolStillOk = await fetch(`${baseUrl}/mcp`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json, text/event-stream",
                    Authorization: `Bearer ${fullKey.key}`,
                },
                body: JSON.stringify({
                    jsonrpc: "2.0",
                    id: 25,
                    method: "tools/call",
                    params: { name: "get_circuit_state", arguments: { tool_name: "sep" } },
                }),
            });
            assert.equal(toolStillOk.status, 200, "Tool RPM must stay separate from protocol RPM");
        } finally {
            if (prevProtoRpm === undefined) delete process.env.PROTOCOL_RPM_LIMIT;
            else process.env.PROTOCOL_RPM_LIMIT = prevProtoRpm;
            if (prevToolRpm === undefined) delete process.env.TENANT_RPM_LIMIT;
            else process.env.TENANT_RPM_LIMIT = prevToolRpm;
            clearRateLimitState();
        }

        // 3. Scoped keys require explicit "resources" and "prompts" scopes for resources/read & prompts/get
        const postMcp = (apiKey: string, body: unknown) =>
            fetch(`${baseUrl}/mcp`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json, text/event-stream",
                    Authorization: `Bearer ${apiKey}`,
                },
                body: JSON.stringify(body),
            });

        assert.equal(
            (await postMcp(toolOnlyKey.key, { jsonrpc: "2.0", id: 30, method: "resources/list", params: {} }))
                .status,
            200
        );
        assert.equal(
            (
                await postMcp(toolOnlyKey.key, {
                    jsonrpc: "2.0",
                    id: 31,
                    method: "resources/read",
                    params: { uri: "agentguard://status" },
                })
            ).status,
            403
        );
        assert.equal(
            (
                await postMcp(toolOnlyKey.key, {
                    jsonrpc: "2.0",
                    id: 32,
                    method: "prompts/get",
                    params: { name: "pre_flight_check", arguments: { tool_name: "svc" } },
                })
            ).status,
            403
        );
        // Batch carrying disallowed resources/read must also fail 403
        assert.equal(
            (
                await postMcp(toolOnlyKey.key, [
                    {
                        jsonrpc: "2.0",
                        id: 33,
                        method: "tools/call",
                        params: { name: "get_circuit_state", arguments: { tool_name: "x" } },
                    },
                    {
                        jsonrpc: "2.0",
                        id: 34,
                        method: "resources/read",
                        params: { uri: "agentguard://status" },
                    },
                ])
            ).status,
            403
        );

        assert.equal(
            (
                await postMcp(resKey.key, {
                    jsonrpc: "2.0",
                    id: 35,
                    method: "resources/read",
                    params: { uri: "agentguard://status" },
                })
            ).status,
            200
        );
        assert.equal(
            (
                await postMcp(resKey.key, {
                    jsonrpc: "2.0",
                    id: 36,
                    method: "prompts/get",
                    params: { name: "pre_flight_check", arguments: { tool_name: "svc" } },
                })
            ).status,
            403
        );
        assert.equal(
            (
                await postMcp(promptKey.key, {
                    jsonrpc: "2.0",
                    id: 37,
                    method: "prompts/get",
                    params: { name: "pre_flight_check", arguments: { tool_name: "svc" } },
                })
            ).status,
            200
        );
        assert.equal(
            (
                await postMcp(promptKey.key, {
                    jsonrpc: "2.0",
                    id: 38,
                    method: "resources/read",
                    params: { uri: "agentguard://status" },
                })
            ).status,
            403
        );

        // 4. SSE /messages also enforces explicit "resources" and "prompts" scopes
        const sseCtrl = new AbortController();
        const sseResp = await fetch(`${baseUrl}/sse`, {
            headers: { Authorization: `Bearer ${toolOnlyKey.key}` },
            signal: sseCtrl.signal,
        });
        assert.equal(sseResp.status, 200);
        const sseReader = sseResp.body!.getReader();
        const sseDec = new TextDecoder();
        let sseBuf = "";
        let sessionEndpoint = "";
        while (!sessionEndpoint) {
            const { value, done } = await sseReader.read();
            if (done) break;
            sseBuf += sseDec.decode(value, { stream: true });
            const m = sseBuf.match(/data:\s*(\/messages\?sessionId=[^\r\n]+)/);
            if (m) sessionEndpoint = m[1].trim();
        }
        try {
            assert.ok(sessionEndpoint, "Expected SSE endpoint URL");
            const sseResDenied = await fetch(`${baseUrl}${sessionEndpoint}`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Authorization: `Bearer ${toolOnlyKey.key}`,
                },
                body: JSON.stringify({
                    jsonrpc: "2.0",
                    id: 39,
                    method: "resources/read",
                    params: { uri: "agentguard://status" },
                }),
            });
            assert.equal(sseResDenied.status, 403);

            const ssePromptDenied = await fetch(`${baseUrl}${sessionEndpoint}`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Authorization: `Bearer ${toolOnlyKey.key}`,
                },
                body: JSON.stringify({
                    jsonrpc: "2.0",
                    id: 40,
                    method: "prompts/get",
                    params: { name: "pre_flight_check", arguments: { tool_name: "svc" } },
                }),
            });
            assert.equal(ssePromptDenied.status, 403);
        } finally {
            sseCtrl.abort();
            await sseReader.cancel().catch(() => {});
        }
    });

    it("enforces monthly quota only on tools/call, isolates protocol RPM (default 600/min), and requires explicit resources/prompts scopes for resources/read & prompts/get", async () => {
        const tid = `proto-quota-${Date.now()}`;
        createTenant({ tenant_id: tid, name: "Proto Quota Corp", plan: "free" });
        db.prepare("UPDATE tenants SET monthly_quota = 2 WHERE tenant_id = ?").run(tid);
        const fullKey = createApiKey({ tenant_id: tid, name: "full-proto-key" });
        const toolOnlyKey = createApiKey({
            tenant_id: tid,
            name: "tool-only",
            scopes: ["get_circuit_state"],
        });
        const resKey = createApiKey({
            tenant_id: tid,
            name: "res-key",
            scopes: ["get_circuit_state", "resources"],
        });
        const promptKey = createApiKey({
            tenant_id: tid,
            name: "prompt-key",
            scopes: ["get_circuit_state", "prompts"],
        });
        const curMonth = new Date().toISOString().slice(0, 7);
        const getQuotaCount = () =>
            (
                db
                    .prepare("SELECT count FROM tenant_monthly_quotas WHERE tenant_id = ? AND month_key = ?")
                    .get(tid, curMonth) as { count: number } | undefined
            )?.count ?? 0;

        clearRateLimitState();

        // 1. Protocol methods NEVER consume monthly quota
        for (const [idx, reqBody] of [
            {
                jsonrpc: "2.0",
                id: 1,
                method: "initialize",
                params: {
                    protocolVersion: "2024-11-05",
                    capabilities: {},
                    clientInfo: { name: "t", version: "1" },
                },
            },
            { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
            { jsonrpc: "2.0", id: 3, method: "resources/list", params: {} },
            {
                jsonrpc: "2.0",
                id: 4,
                method: "resources/read",
                params: { uri: "agentguard://status" },
            },
            { jsonrpc: "2.0", id: 5, method: "prompts/list", params: {} },
            {
                jsonrpc: "2.0",
                id: 6,
                method: "prompts/get",
                params: { name: "pre_flight_check", arguments: { tool_name: "svc" } },
            },
        ].entries()) {
            const r = await fetch(`${baseUrl}/mcp`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json, text/event-stream",
                    Authorization: `Bearer ${fullKey.key}`,
                },
                body: JSON.stringify(reqBody),
            });
            assert.equal(r.status, 200, `Protocol call #${idx} failed with ${r.status}`);
        }
        assert.equal(getQuotaCount(), 0, "Protocol methods must consume 0 monthly quota units");

        // 2 tools/call fill the quota=2; 3rd fails 429 monthly_quota_exceeded; tools/list still works
        for (let i = 0; i < 2; i++) {
            const ok = await fetch(`${baseUrl}/mcp`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json, text/event-stream",
                    Authorization: `Bearer ${fullKey.key}`,
                },
                body: JSON.stringify({
                    jsonrpc: "2.0",
                    id: 10 + i,
                    method: "tools/call",
                    params: { name: "get_circuit_state", arguments: { tool_name: "q" } },
                }),
            });
            assert.equal(ok.status, 200);
        }
        assert.equal(getQuotaCount(), 2);

        const overTool = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${fullKey.key}`,
            },
            body: JSON.stringify({
                jsonrpc: "2.0",
                id: 12,
                method: "tools/call",
                params: { name: "get_circuit_state", arguments: { tool_name: "q" } },
            }),
        });
        assert.equal(overTool.status, 429);

        const listAfterQuota = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${fullKey.key}`,
            },
            body: JSON.stringify({ jsonrpc: "2.0", id: 13, method: "tools/list", params: {} }),
        });
        assert.equal(
            listAfterQuota.status,
            200,
            "Protocol methods must continue working even when monthly tool quota is exhausted"
        );

        // 2. Separate protocol RPM limit (default 600/min, configurable via PROTOCOL_RPM_LIMIT)
        db.prepare("UPDATE tenants SET monthly_quota = 100 WHERE tenant_id = ?").run(tid);
        clearRateLimitState();
        const rateMod = await import("../src/utils/rateLimiter.js");
        assert.equal(rateMod.getProtocolPerMinuteLimit(), 600);

        const prevProtoRpm = process.env.PROTOCOL_RPM_LIMIT;
        const prevToolRpm = process.env.TENANT_RPM_LIMIT;
        process.env.PROTOCOL_RPM_LIMIT = "3";
        process.env.TENANT_RPM_LIMIT = "5";
        try {
            for (let i = 0; i < 3; i++) {
                const pr = await fetch(`${baseUrl}/mcp`, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        Accept: "application/json, text/event-stream",
                        Authorization: `Bearer ${fullKey.key}`,
                    },
                    body: JSON.stringify({ jsonrpc: "2.0", id: 20 + i, method: "tools/list", params: {} }),
                });
                assert.equal(pr.status, 200);
            }
            const protoBlocked = await fetch(`${baseUrl}/mcp`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json, text/event-stream",
                    Authorization: `Bearer ${fullKey.key}`,
                },
                body: JSON.stringify({ jsonrpc: "2.0", id: 24, method: "tools/list", params: {} }),
            });
            assert.equal(
                protoBlocked.status,
                429,
                "Expected 4th protocol request to hit PROTOCOL_RPM_LIMIT=3"
            );

            // Tool calls still succeed against separate TENANT_RPM_LIMIT=5!
            const toolStillOk = await fetch(`${baseUrl}/mcp`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json, text/event-stream",
                    Authorization: `Bearer ${fullKey.key}`,
                },
                body: JSON.stringify({
                    jsonrpc: "2.0",
                    id: 25,
                    method: "tools/call",
                    params: { name: "get_circuit_state", arguments: { tool_name: "sep" } },
                }),
            });
            assert.equal(toolStillOk.status, 200, "Tool RPM must stay separate from protocol RPM");
        } finally {
            if (prevProtoRpm === undefined) delete process.env.PROTOCOL_RPM_LIMIT;
            else process.env.PROTOCOL_RPM_LIMIT = prevProtoRpm;
            if (prevToolRpm === undefined) delete process.env.TENANT_RPM_LIMIT;
            else process.env.TENANT_RPM_LIMIT = prevToolRpm;
            clearRateLimitState();
        }

        // 3. Scoped keys require explicit "resources" and "prompts" scopes for resources/read & prompts/get
        const postMcp = (apiKey: string, body: unknown) =>
            fetch(`${baseUrl}/mcp`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json, text/event-stream",
                    Authorization: `Bearer ${apiKey}`,
                },
                body: JSON.stringify(body),
            });

        assert.equal(
            (await postMcp(toolOnlyKey.key, { jsonrpc: "2.0", id: 30, method: "resources/list", params: {} }))
                .status,
            200
        );
        assert.equal(
            (
                await postMcp(toolOnlyKey.key, {
                    jsonrpc: "2.0",
                    id: 31,
                    method: "resources/read",
                    params: { uri: "agentguard://status" },
                })
            ).status,
            403
        );
        assert.equal(
            (
                await postMcp(toolOnlyKey.key, {
                    jsonrpc: "2.0",
                    id: 32,
                    method: "prompts/get",
                    params: { name: "pre_flight_check", arguments: { tool_name: "svc" } },
                })
            ).status,
            403
        );
        // Batch carrying disallowed resources/read must also fail 403
        assert.equal(
            (
                await postMcp(toolOnlyKey.key, [
                    {
                        jsonrpc: "2.0",
                        id: 33,
                        method: "tools/call",
                        params: { name: "get_circuit_state", arguments: { tool_name: "x" } },
                    },
                    {
                        jsonrpc: "2.0",
                        id: 34,
                        method: "resources/read",
                        params: { uri: "agentguard://status" },
                    },
                ])
            ).status,
            403
        );

        assert.equal(
            (
                await postMcp(resKey.key, {
                    jsonrpc: "2.0",
                    id: 35,
                    method: "resources/read",
                    params: { uri: "agentguard://status" },
                })
            ).status,
            200
        );
        assert.equal(
            (
                await postMcp(resKey.key, {
                    jsonrpc: "2.0",
                    id: 36,
                    method: "prompts/get",
                    params: { name: "pre_flight_check", arguments: { tool_name: "svc" } },
                })
            ).status,
            403
        );
        assert.equal(
            (
                await postMcp(promptKey.key, {
                    jsonrpc: "2.0",
                    id: 37,
                    method: "prompts/get",
                    params: { name: "pre_flight_check", arguments: { tool_name: "svc" } },
                })
            ).status,
            200
        );
        assert.equal(
            (
                await postMcp(promptKey.key, {
                    jsonrpc: "2.0",
                    id: 38,
                    method: "resources/read",
                    params: { uri: "agentguard://status" },
                })
            ).status,
            403
        );

        // 4. SSE /messages also enforces explicit "resources" and "prompts" scopes
        const sseCtrl = new AbortController();
        const sseResp = await fetch(`${baseUrl}/sse`, {
            headers: { Authorization: `Bearer ${toolOnlyKey.key}` },
            signal: sseCtrl.signal,
        });
        assert.equal(sseResp.status, 200);
        const sseReader = sseResp.body!.getReader();
        const sseDec = new TextDecoder();
        let sseBuf = "";
        let sessionEndpoint = "";
        while (!sessionEndpoint) {
            const { value, done } = await sseReader.read();
            if (done) break;
            sseBuf += sseDec.decode(value, { stream: true });
            const m = sseBuf.match(/data:\s*(\/messages\?sessionId=[^\r\n]+)/);
            if (m) sessionEndpoint = m[1].trim();
        }
        try {
            assert.ok(sessionEndpoint, "Expected SSE endpoint URL");
            const sseResDenied = await fetch(`${baseUrl}${sessionEndpoint}`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Authorization: `Bearer ${toolOnlyKey.key}`,
                },
                body: JSON.stringify({
                    jsonrpc: "2.0",
                    id: 39,
                    method: "resources/read",
                    params: { uri: "agentguard://status" },
                }),
            });
            assert.equal(sseResDenied.status, 403);

            const ssePromptDenied = await fetch(`${baseUrl}${sessionEndpoint}`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Authorization: `Bearer ${toolOnlyKey.key}`,
                },
                body: JSON.stringify({
                    jsonrpc: "2.0",
                    id: 40,
                    method: "prompts/get",
                    params: { name: "pre_flight_check", arguments: { tool_name: "svc" } },
                }),
            });
            assert.equal(ssePromptDenied.status, 403);
        } finally {
            sseCtrl.abort();
            await sseReader.cancel().catch(() => {});
        }
    });

    it("serves GET /admin HTML shell for any Accept header and configures ADMIN_RATE_LIMIT_PER_MIN (default 120)", async () => {
        const prevAdminLimit = process.env.ADMIN_RATE_LIMIT_PER_MIN;
        try {
            process.env.ADMIN_RATE_LIMIT_PER_MIN = "3";
            const { resetAdminRateLimiter } = (await import("../src/index.js")) as any;
            await resetAdminRateLimiter?.();

            const jsonAcceptNoAuth = await fetch(`${baseUrl}/admin`, {
                headers: { Accept: "application/json" },
            });
            assert.equal(jsonAcceptNoAuth.status, 200);
            assert.match(jsonAcceptNoAuth.headers.get("content-type") || "", /text\/html/i);

            const jsonAcceptAdminKey = await fetch(`${baseUrl}/admin`, {
                headers: {
                    Accept: "application/json",
                    Authorization: `Bearer ${ADMIN_KEY}`,
                },
            });
            assert.equal(jsonAcceptAdminKey.status, 200);
            assert.match(jsonAcceptAdminKey.headers.get("content-type") || "", /text\/html/i);

            const jsonAcceptBadKey = await fetch(`${baseUrl}/admin`, {
                headers: {
                    Accept: "application/json",
                    Authorization: "Bearer not-an-admin-key",
                },
            });
            assert.equal(jsonAcceptBadKey.status, 200);

            // 4th request to /admin in same minute exceeds ADMIN_RATE_LIMIT_PER_MIN=3 -> 429
            const fourth = await fetch(`${baseUrl}/admin/health`, {
                headers: { Authorization: `Bearer ${ADMIN_KEY}` },
            });
            assert.equal(fourth.status, 429);
        } finally {
            if (prevAdminLimit === undefined) delete process.env.ADMIN_RATE_LIMIT_PER_MIN;
            else process.env.ADMIN_RATE_LIMIT_PER_MIN = prevAdminLimit;
            const mod = (await import("../src/index.js")) as any;
            await mod.resetAdminRateLimiter?.();
        }
    });

    it("rejects structured DB Bearer tenant mismatch with 401 and caps distinct projects per tenant at MAX_PROJECTS_PER_TENANT (default 50, PROJECT_CAP_REACHED) even under 10,000 random project_ids", async () => {
        const tidA = `proj-cap-a-${Date.now()}`;
        const tidB = `proj-cap-b-${Date.now()}`;
        createTenant({ tenant_id: tidA, name: "Proj Cap A", plan: "team" });
        createTenant({ tenant_id: tidB, name: "Proj Cap B", plan: "team" });
        const keyA = createApiKey({ tenant_id: tidA, name: "proj-a-key" });

        const sendMcp = async (token: string, body: unknown) => {
            const res = await fetch(`${baseUrl}/mcp`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json, text/event-stream",
                    Authorization: `Bearer ${token}`,
                },
                body: JSON.stringify(body),
            });
            return { status: res.status, raw: await res.text() };
        };

        // 1. Mismatched tenant segment in structured DB Bearer MUST return 401
        const mismatchRes = await sendMcp(`${tidB}:proj1:production:${keyA.key}`, {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: { name: "get_circuit_state", arguments: { tool_name: "x" } },
        });
        assert.equal(
            mismatchRes.status,
            401,
            `Expected 401 when DB structured Bearer tenant differs (${tidB} vs ${tidA}), got ${mismatchRes.status}`
        );

        // 2. First 50 distinct project_ids succeed; 51st..10,000 random project_ids fail with PROJECT_CAP_REACHED
        const prevRpm = process.env.TENANT_RPM_LIMIT;
        const prevProtoRpm = process.env.PROTOCOL_RPM_LIMIT;
        const prevMaxProj = process.env.MAX_PROJECTS_PER_TENANT;
        process.env.TENANT_RPM_LIMIT = "100000";
        process.env.PROTOCOL_RPM_LIMIT = "100000";
        delete process.env.MAX_PROJECTS_PER_TENANT; // assert default = 50
        try {
            const admitted: string[] = [];
            for (let i = 0; i < 50; i++) {
                const pid = `proj_${i}`;
                const r = await sendMcp(`${tidA}:${pid}:production:${keyA.key}`, {
                    jsonrpc: "2.0",
                    id: i,
                    method: "tools/call",
                    params: { name: "get_circuit_state", arguments: { tool_name: "x" } },
                });
                assert.equal(
                    r.status,
                    200,
                    `Expected 200 for project #${i + 1} (${pid}), got ${r.status}: ${r.raw}`
                );
                admitted.push(pid);
            }

            // 51st project rejects with PROJECT_CAP_REACHED (403)
            const overRes = await sendMcp(`${tidA}:proj_50_over:production:${keyA.key}`, {
                jsonrpc: "2.0",
                id: 50,
                method: "tools/call",
                params: { name: "get_circuit_state", arguments: { tool_name: "x" } },
            });
            assert.equal(overRes.status, 403);
            assert.match(overRes.raw, /PROJECT_CAP_REACHED/);

            // Already-admitted project STILL works
            const reuseRes = await sendMcp(`${tidA}:${admitted[0]}:production:${keyA.key}`, {
                jsonrpc: "2.0",
                id: 51,
                method: "tools/call",
                params: { name: "get_circuit_state", arguments: { tool_name: "x" } },
            });
            assert.equal(reuseRes.status, 200);

            // 10,000 random project_id fuzz directly against ensureTenantProjectAllowedAsync
            const authMod: any = await import("../src/utils/auth.js");
            assert.equal(typeof authMod.ensureTenantProjectAllowedAsync, "function");
            let blockedCount = 0;
            for (let i = 0; i < 10_000; i++) {
                const randProj = `rnd_${i}_${Math.random().toString(36).slice(2, 10)}`;
                const ok = await authMod.ensureTenantProjectAllowedAsync(tidA, randProj);
                if (!ok.allowed && ok.error === "PROJECT_CAP_REACHED") blockedCount += 1;
            }
            assert.equal(blockedCount, 10_000);
            assert.equal(authMod.getTrackedProjectCountForTenant(tidA), 50);
        } finally {
            if (prevRpm === undefined) delete process.env.TENANT_RPM_LIMIT;
            else process.env.TENANT_RPM_LIMIT = prevRpm;
            if (prevProtoRpm === undefined) delete process.env.PROTOCOL_RPM_LIMIT;
            else process.env.PROTOCOL_RPM_LIMIT = prevProtoRpm;
            if (prevMaxProj === undefined) delete process.env.MAX_PROJECTS_PER_TENANT;
            else process.env.MAX_PROJECTS_PER_TENANT = prevMaxProj;
        }
    });

    it("enforces MAX_JSONRPC_BATCH_SIZE (default 100) before quota/RPM metering so rejected batches consume zero quota", async () => {
        const tid = `batch-cap-${Date.now()}`;
        createTenant({ tenant_id: tid, name: "Batch Cap Corp", plan: "free" });
        const key = createApiKey({ tenant_id: tid, name: "batch-key" });
        const curMonth = new Date().toISOString().slice(0, 7);

        // Send 101-item and 1,000-item tools/call batches over /mcp
        for (const count of [101, 1000]) {
            const batch = Array.from({ length: count }, (_, idx) => ({
                jsonrpc: "2.0",
                id: idx,
                method: "tools/call",
                params: { name: "validate_tool_response", arguments: { data: { idx } } },
            }));
            const r = await fetch(`${baseUrl}/mcp`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json, text/event-stream",
                    Authorization: `Bearer ${key.key}`,
                },
                body: JSON.stringify(batch),
            });
            assert.equal(r.status, 400, `Expected 400 for ${count}-item batch`);
            const body = await r.json();
            assert.equal(body?.error?.data?.error, "BATCH_TOO_LARGE");
        }

        const qCount =
            (
                db
                    .prepare("SELECT count FROM tenant_monthly_quotas WHERE tenant_id = ? AND month_key = ?")
                    .get(tid, curMonth) as { count: number } | undefined
            )?.count ?? 0;
        const rpmCount =
            (
                db.prepare("SELECT count FROM rate_limit_buckets WHERE tenant_id = ?").get(tid) as
                    { count: number } | undefined
            )?.count ?? 0;
        assert.equal(qCount, 0, `Oversized batch must consume 0 monthly quota, got ${qCount}`);
        assert.equal(rpmCount, 0, `Oversized batch must consume 0 RPM, got ${rpmCount}`);
    });
});
