import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { createInstalledEnv, recordAdversarialResult } from "./_harness.mjs";

type CredKind =
    | "none"
    | "malformed"
    | "tenant_key"
    | "master_key"
    | "admin_key"
    | "expired"
    | "revoked"
    | "suspended_tenant"
    | "scoped_key";

describe("Adversarial 02: Full Route x Credential Auth Matrix", () => {
    let envCtx: ReturnType<typeof createInstalledEnv>;
    const creds: Record<CredKind, string | undefined> = {
        none: undefined,
        malformed: "Basic bm90OmF1dGg=",
        tenant_key: "",
        master_key: "",
        admin_key: "",
        expired: "",
        revoked: "",
        suspended_tenant: "",
        scoped_key: "",
    };

    let activeWebhookId = "";
    let revokableKeyId = "";
    let suspendedTenantId = "";
    let sseSessionId = "";
    const sseAbort = new AbortController();

    // Use separate servers per route batch so adminRateLimiter (hardcoded 120 req/min/IP) does not mask auth statuses
    let srv1: Awaited<ReturnType<ReturnType<typeof createInstalledEnv>["spawnHttpServer"]>>;

    before(async () => {
        envCtx = createInstalledEnv();
        srv1 = await envCtx.spawnHttpServer({
            RATE_LIMIT_MAX: "50000",
            TENANT_RPM_LIMIT: "10000",
            ADMIN_AUTH_FAIL_MAX: "1000",
            API_KEY_CACHE_TTL_MS: "0",
        });

        creds.master_key = envCtx.envSecrets.AGENTGUARD_API_KEY;
        creds.admin_key = envCtx.envSecrets.AGENTGUARD_ADMIN_KEY;

        const tActive = `matrix-active-${Date.now()}`;
        const tSusp = `matrix-susp-${Date.now()}`;
        suspendedTenantId = tSusp;

        assert.equal(
            (
                await envCtx.adminFetch(srv1.baseUrl, "/admin/tenants", {
                    method: "POST",
                    body: JSON.stringify({ tenant_id: tActive, name: "Matrix Active", plan: "pro" }),
                })
            ).status,
            200
        );
        assert.equal(
            (
                await envCtx.adminFetch(srv1.baseUrl, "/admin/tenants", {
                    method: "POST",
                    body: JSON.stringify({ tenant_id: tSusp, name: "Matrix Suspended", plan: "free" }),
                })
            ).status,
            200
        );

        creds.tenant_key = (
            await envCtx.adminFetch(srv1.baseUrl, "/admin/api-keys", {
                method: "POST",
                body: JSON.stringify({ tenant_id: tActive, name: "unrestricted" }),
            })
        ).json.api_key;

        creds.scoped_key = (
            await envCtx.adminFetch(srv1.baseUrl, "/admin/api-keys", {
                method: "POST",
                body: JSON.stringify({
                    tenant_id: tActive,
                    name: "scoped-cb-only",
                    scopes: ["get_circuit_state"],
                }),
            })
        ).json.api_key;

        creds.expired = (
            await envCtx.adminFetch(srv1.baseUrl, "/admin/api-keys", {
                method: "POST",
                body: JSON.stringify({
                    tenant_id: tActive,
                    name: "expired-key",
                    expires_at: new Date(Date.now() - 120_000).toISOString(),
                }),
            })
        ).json.api_key;

        const revokedObj = (
            await envCtx.adminFetch(srv1.baseUrl, "/admin/api-keys", {
                method: "POST",
                body: JSON.stringify({ tenant_id: tActive, name: "to-revoke" }),
            })
        ).json;
        creds.revoked = revokedObj.api_key;
        revokableKeyId = revokedObj.id;
        assert.equal(
            (await envCtx.adminFetch(srv1.baseUrl, `/admin/api-keys/${revokableKeyId}`, { method: "DELETE" }))
                .status,
            200
        );

        creds.suspended_tenant = (
            await envCtx.adminFetch(srv1.baseUrl, "/admin/api-keys", {
                method: "POST",
                body: JSON.stringify({ tenant_id: tSusp, name: "susp-key" }),
            })
        ).json.api_key;
        assert.equal(
            (
                await envCtx.adminFetch(srv1.baseUrl, `/admin/tenants/${suspendedTenantId}`, {
                    method: "PATCH",
                    body: JSON.stringify({ status: "suspended" }),
                })
            ).status,
            200
        );

        const whRes = await envCtx.adminFetch(srv1.baseUrl, "/admin/webhooks", {
            method: "POST",
            body: JSON.stringify({ tenant_id: tActive, url: "http://93.184.216.34/matrix-wh" }),
        });
        activeWebhookId = whRes.json.webhook.id;

        const sseRes = await fetch(`${srv1.baseUrl}/sse`, {
            headers: { Authorization: `Bearer ${creds.tenant_key}` },
            signal: sseAbort.signal,
        });
        assert.equal(sseRes.status, 200);
        const reader = sseRes.body!.getReader();
        const dec = new TextDecoder();
        let buf = "";
        while (!sseSessionId) {
            const { value, done } = await reader.read();
            if (done) break;
            buf += dec.decode(value, { stream: true });
            const m = buf.match(/sessionId=([a-zA-Z0-9-]+)/);
            if (m) sseSessionId = m[1];
        }
        assert.ok(sseSessionId);
    });

    after(async () => {
        sseAbort.abort();
        await srv1?.stop();
        envCtx?.cleanup();
    });

    it("enforces exact HTTP status codes across every route x every credential kind", async (t) => {
        const mcpAllowedToolBody = {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: { name: "get_circuit_state", arguments: { tool_name: "m" } },
        };
        const mcpDisallowedToolBody = {
            jsonrpc: "2.0",
            id: 2,
            method: "tools/call",
            params: {
                name: "log_checkpoint",
                arguments: { session_id: "s", checkpoint_type: "reasoning", content: "c" },
            },
        };

        type RouteSpec = {
            id: string;
            method: string;
            route: string;
            body?: unknown;
            extraHeaders?: Record<string, string>;
            expected: Record<CredKind, number | number[]>;
        };

        const batch1Routes: RouteSpec[] = [
            {
                id: "GET /livez",
                method: "GET",
                route: "/livez",
                expected: {
                    none: 200,
                    malformed: 200,
                    tenant_key: 200,
                    master_key: 200,
                    admin_key: 200,
                    expired: 200,
                    revoked: 200,
                    suspended_tenant: 200,
                    scoped_key: 200,
                },
            },
            {
                id: "GET /readyz",
                method: "GET",
                route: "/readyz",
                expected: {
                    none: 200,
                    malformed: 200,
                    tenant_key: 200,
                    master_key: 200,
                    admin_key: 200,
                    expired: 200,
                    revoked: 200,
                    suspended_tenant: 200,
                    scoped_key: 200,
                },
            },
            {
                id: "GET /health",
                method: "GET",
                route: "/health",
                expected: {
                    none: 200,
                    malformed: 200,
                    tenant_key: 200,
                    master_key: 200,
                    admin_key: 200,
                    expired: 200,
                    revoked: 200,
                    suspended_tenant: 200,
                    scoped_key: 200,
                },
            },
            {
                id: "GET /mcp",
                method: "GET",
                route: "/mcp",
                expected: {
                    none: 200,
                    malformed: 200,
                    tenant_key: 200,
                    master_key: 200,
                    admin_key: 200,
                    expired: 200,
                    revoked: 200,
                    suspended_tenant: 200,
                    scoped_key: 200,
                },
            },
            {
                id: "GET /admin (Accept: text/html browser UI)",
                method: "GET",
                route: "/admin",
                extraHeaders: { Accept: "text/html" },
                expected: {
                    none: 200,
                    malformed: 200,
                    tenant_key: 200,
                    master_key: 200,
                    admin_key: 200,
                    expired: 200,
                    revoked: 200,
                    suspended_tenant: 200,
                    scoped_key: 200,
                },
            },
            {
                id: "GET /admin (Accept: application/json)",
                method: "GET",
                route: "/admin",
                extraHeaders: { Accept: "application/json" },
                expected: {
                    none: 200,
                    malformed: 200,
                    tenant_key: 200,
                    master_key: 200,
                    admin_key: 200,
                    expired: 200,
                    revoked: 200,
                    suspended_tenant: 200,
                    scoped_key: 200,
                },
            },
            {
                id: "GET /admin/app.js",
                method: "GET",
                route: "/admin/app.js",
                expected: {
                    none: 200,
                    malformed: 200,
                    tenant_key: 200,
                    master_key: 200,
                    admin_key: 200,
                    expired: 200,
                    revoked: 200,
                    suspended_tenant: 200,
                    scoped_key: 200,
                },
            },
            {
                id: "GET /admin/app.css",
                method: "GET",
                route: "/admin/app.css",
                expected: {
                    none: 200,
                    malformed: 200,
                    tenant_key: 200,
                    master_key: 200,
                    admin_key: 200,
                    expired: 200,
                    revoked: 200,
                    suspended_tenant: 200,
                    scoped_key: 200,
                },
            },
            {
                id: "POST /mcp (allowed tool)",
                method: "POST",
                route: "/mcp",
                body: mcpAllowedToolBody,
                expected: {
                    none: 401,
                    malformed: 401,
                    tenant_key: 200,
                    master_key: 200,
                    admin_key: 401,
                    expired: 401,
                    revoked: 401,
                    suspended_tenant: 401,
                    scoped_key: 200,
                },
            },
            {
                id: "POST /mcp (unscoped tool -> 403 for scoped_key)",
                method: "POST",
                route: "/mcp",
                body: mcpDisallowedToolBody,
                expected: {
                    none: 401,
                    malformed: 401,
                    tenant_key: 200,
                    master_key: 200,
                    admin_key: 401,
                    expired: 401,
                    revoked: 401,
                    suspended_tenant: 401,
                    scoped_key: 403,
                },
            },
            {
                id: "GET /sse",
                method: "GET",
                route: "/sse",
                expected: {
                    none: 401,
                    malformed: 401,
                    tenant_key: 200,
                    master_key: 200,
                    admin_key: 401,
                    expired: 401,
                    revoked: 401,
                    suspended_tenant: 401,
                    scoped_key: 200,
                },
            },
            {
                id: "POST /messages (session owned by tenant_key)",
                method: "POST",
                route: `/messages?sessionId=${sseSessionId}`,
                body: mcpAllowedToolBody,
                expected: {
                    none: 401,
                    malformed: 401,
                    tenant_key: [200, 202],
                    master_key: 403,
                    admin_key: 401,
                    expired: 401,
                    revoked: 401,
                    suspended_tenant: 401,
                    scoped_key: 403,
                },
            },
        ];

        const adminSpec = (
            id: string,
            method: string,
            route: string,
            adminExp: number,
            body?: unknown
        ): RouteSpec => ({
            id,
            method,
            route,
            body,
            expected: {
                none: 401,
                malformed: 401,
                tenant_key: 401,
                master_key: 401,
                admin_key: adminExp,
                expired: 401,
                revoked: 401,
                suspended_tenant: 401,
                scoped_key: 401,
            },
        });

        const mxNewId = `mx-new-${Date.now()}`;
        const batch2AdminRoutes: RouteSpec[] = [
            adminSpec("GET /admin/usage", "GET", "/admin/usage", 200),
            adminSpec("GET /admin/metrics", "GET", "/admin/metrics", 200),
            adminSpec("GET /admin/tenants", "GET", "/admin/tenants", 200),
            adminSpec("POST /admin/tenants", "POST", "/admin/tenants", 200, {
                tenant_id: mxNewId,
                name: "MX New 1",
            }),
            adminSpec("PATCH /admin/tenants/:id", "PATCH", `/admin/tenants/${mxNewId}`, 200, { notes: "ok" }),
            adminSpec("GET /admin/api-keys", "GET", "/admin/api-keys", 200),
            adminSpec("POST /admin/api-keys", "POST", "/admin/api-keys", 200, {
                tenant_id: mxNewId,
                name: "k",
            }),
            adminSpec("DELETE /admin/api-keys/:id", "DELETE", "/admin/api-keys/nonexistent_id", 404),
            adminSpec("GET /admin/webhooks", "GET", "/admin/webhooks", 200),
        ];

        const batch3AdminRoutes: RouteSpec[] = [
            adminSpec("GET /admin/webhooks/deliveries", "GET", "/admin/webhooks/deliveries", 200),
            adminSpec("POST /admin/webhooks", "POST", "/admin/webhooks", 200, {
                tenant_id: mxNewId,
                url: "http://93.184.216.34/h",
            }),
            adminSpec("DELETE /admin/webhooks/:id", "DELETE", `/admin/webhooks/${activeWebhookId}`, 200),
            adminSpec("GET /admin/circuits", "GET", "/admin/circuits", 200),
            adminSpec("POST /admin/circuits/:name/reset", "POST", "/admin/circuits/mx/reset", 200, {
                tenant_id: "default-tenant",
                project_id: "default-project",
            }),
            adminSpec("GET /admin/audit-logs", "GET", "/admin/audit-logs", 200),
            adminSpec("POST /admin/maintenance", "POST", "/admin/maintenance", 200),
            adminSpec("GET /admin/health", "GET", "/admin/health", 200),
            adminSpec("DELETE /admin/tenants/:id", "DELETE", `/admin/tenants/${mxNewId}`, 200),
        ];

        const runBatch = async (baseUrl: string, list: RouteSpec[]) => {
            const credOrder: CredKind[] = [
                "none",
                "malformed",
                "tenant_key",
                "master_key",
                "expired",
                "revoked",
                "suspended_tenant",
                "scoped_key",
                "admin_key",
            ];
            for (const r of list) {
                const observedRow: Record<string, number> = {};
                const mismatches: string[] = [];
                for (const c of credOrder) {
                    const authVal = creds[c];
                    const headers: Record<string, string> = { ...(r.extraHeaders || {}) };
                    if (authVal !== undefined) {
                        headers["Authorization"] = authVal.startsWith("Basic ")
                            ? authVal
                            : `Bearer ${authVal}`;
                    }
                    if (r.body !== undefined) {
                        headers["Content-Type"] = "application/json";
                        headers["Accept"] = "application/json, text/event-stream";
                    }
                    const res = await fetch(`${baseUrl}${r.route}`, {
                        method: r.method,
                        headers,
                        body: r.body !== undefined ? JSON.stringify(r.body) : undefined,
                    });
                    await res.body?.cancel().catch(() => {});
                    const got = res.status;
                    observedRow[c] = got;
                    const exp = r.expected[c];
                    const ok = Array.isArray(exp) ? exp.includes(got) : got === exp;
                    if (!ok) mismatches.push(`${c}: expected ${exp}, got ${got}`);
                }

                await t.test(`matrix: ${r.id}`, () => {
                    const pass = mismatches.length === 0;
                    recordAdversarialResult({
                        suite: "02-auth-matrix",
                        id: `AUTH-${r.id.replace(/[^a-zA-Z0-9]+/g, "-")}`,
                        caseName: r.id,
                        expected: JSON.stringify(r.expected),
                        observed: JSON.stringify(observedRow),
                        status: pass ? "PASS" : "FAIL",
                        evidence: mismatches.length > 0 ? mismatches.join("; ") : "All 9 credentials matched",
                    });
                    assert.equal(pass, true, `${r.id} deviations: ${mismatches.join("; ")}`);
                });
            }
        };

        await runBatch(srv1.baseUrl, batch1Routes);
        const srv2 = await envCtx.spawnHttpServer({
            RATE_LIMIT_MAX: "50000",
            ADMIN_AUTH_FAIL_MAX: "1000",
            API_KEY_CACHE_TTL_MS: "0",
        });
        try {
            await runBatch(srv2.baseUrl, batch2AdminRoutes);
        } finally {
            await srv2.stop();
        }
        const srv3 = await envCtx.spawnHttpServer({
            RATE_LIMIT_MAX: "50000",
            ADMIN_AUTH_FAIL_MAX: "1000",
            API_KEY_CACHE_TTL_MS: "0",
        });
        try {
            await runBatch(srv3.baseUrl, batch3AdminRoutes);
        } finally {
            await srv3.stop();
        }

        // Verify configurable ADMIN_RATE_LIMIT_PER_MIN triggers 429 cleanly after configured cap
        const srvLimited = await envCtx.spawnHttpServer({
            RATE_LIMIT_MAX: "50000",
            ADMIN_RATE_LIMIT_PER_MIN: "3",
        });
        try {
            const statuses: number[] = [];
            for (let i = 0; i < 4; i++) {
                const r = await envCtx.adminFetch(srvLimited.baseUrl, "/admin/health");
                statuses.push(r.status);
            }
            const pass =
                statuses[0] === 200 && statuses[1] === 200 && statuses[2] === 200 && statuses[3] === 429;
            recordAdversarialResult({
                suite: "02-auth-matrix",
                id: "AUTH-ADMIN-RATE-LIMIT-CONFIG",
                caseName: "Configurable ADMIN_RATE_LIMIT_PER_MIN=3 enforces 429 on 4th /admin call",
                expected: "[200,200,200,429]",
                observed: JSON.stringify(statuses),
                status: pass ? "PASS" : "FAIL",
                evidence: JSON.stringify(statuses),
            });
            assert.equal(pass, true);
        } finally {
            await srvLimited.stop();
        }
    });
});
