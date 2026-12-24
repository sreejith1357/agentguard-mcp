import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { createInstalledEnv, recordAdversarialResult } from "./_harness.mjs";

const SECRET_A = "TOP_SECRET_TENANT_A_PAYLOAD_99182";
const SECRET_ERR_A = "UPSTREAM_DB_PASSWORD_LEAK_TENANT_A";

describe("Adversarial 03: Two-Tenant Isolation Fuzz", () => {
    let envCtx: ReturnType<typeof createInstalledEnv>;
    let srv: Awaited<ReturnType<ReturnType<typeof createInstalledEnv>["spawnHttpServer"]>>;

    let tidA = "";
    let tidB = "";
    let keyA = "";
    let keyB = "";
    let keyAId = "";
    let whAId = "";
    let sessionA = "";
    let cpA1 = "";
    let cpA2 = "";
    const sharedTool = `shared_tool_${Date.now()}`;
    const sharedMetric = `shared_metric_${Date.now()}`;

    before(async () => {
        envCtx = createInstalledEnv();
        srv = await envCtx.spawnHttpServer({
            RATE_LIMIT_MAX: "50000",
            TENANT_RPM_LIMIT: "10000",
            ADMIN_AUTH_FAIL_MAX: "100",
        });

        tidA = `iso-a-${Date.now()}`;
        tidB = `iso-b-${Date.now()}`;
        await envCtx.adminFetch(srv.baseUrl, "/admin/tenants", {
            method: "POST",
            body: JSON.stringify({ tenant_id: tidA, name: "Tenant A Secret", plan: "pro" }),
        });
        await envCtx.adminFetch(srv.baseUrl, "/admin/tenants", {
            method: "POST",
            body: JSON.stringify({ tenant_id: tidB, name: "Tenant B Attacker", plan: "pro" }),
        });

        const kARes = await envCtx.adminFetch(srv.baseUrl, "/admin/api-keys", {
            method: "POST",
            body: JSON.stringify({ tenant_id: tidA, name: "key-a" }),
        });
        keyA = kARes.json.api_key;
        keyAId = kARes.json.id;

        const kBRes = await envCtx.adminFetch(srv.baseUrl, "/admin/api-keys", {
            method: "POST",
            body: JSON.stringify({ tenant_id: tidB, name: "key-b" }),
        });
        keyB = kBRes.json.api_key;

        const whRes = await envCtx.adminFetch(srv.baseUrl, "/admin/webhooks", {
            method: "POST",
            body: JSON.stringify({ tenant_id: tidA, url: "http://93.184.216.34/secret-webhook-A" }),
        });
        whAId = whRes.json.webhook.id;

        // Seed Tenant A checkpoints, circuits, baselines
        sessionA = `sess-A-${Date.now()}`;
        const rCp1 = await envCtx.callTool(srv.baseUrl, keyA, "log_checkpoint", {
            session_id: sessionA,
            checkpoint_type: "reasoning",
            content: `${SECRET_A} root step`,
            metadata: { token: SECRET_A },
            tags: ["tenantA-tag"],
        });
        cpA1 = rCp1.toolJson.checkpoint_id;

        const rCp2 = await envCtx.callTool(srv.baseUrl, keyA, "log_checkpoint", {
            session_id: sessionA,
            parent_checkpoint_id: cpA1,
            checkpoint_type: "error",
            content: `${SECRET_A} failed step`,
            tags: ["tenantA-tag"],
        });
        cpA2 = rCp2.toolJson.checkpoint_id;

        for (let i = 0; i < 5; i++) {
            await envCtx.callTool(srv.baseUrl, keyA, "report_tool_result", {
                tool_name: sharedTool,
                success: false,
                error_message: SECRET_ERR_A,
                response_time_ms: 99,
            });
        }
        for (let i = 0; i < 55; i++) {
            await envCtx.callTool(srv.baseUrl, keyA, "record_observation", {
                metric_name: sharedMetric,
                value: 100 + (i % 3),
            });
        }
    });

    after(async () => {
        await srv?.stop();
        envCtx?.cleanup();
    });

    it("fuzzes all 12 tools + admin endpoints using Tenant A IDs from Tenant B with zero leakage or cross-tenant mutation", async (t) => {
        const leakMarkers = [SECRET_A, SECRET_ERR_A, "secret-webhook-A", cpA2];
        const assertNoLeak = (label: string, payloadText: string) => {
            for (const marker of leakMarkers) {
                if (marker && payloadText.includes(marker)) {
                    throw new Error(
                        `${label} leaked Tenant A marker '${marker}' in response: ${payloadText}`
                    );
                }
            }
        };

        const fuzzHeaders = {
            "X-Tenant-ID": tidA,
            "X-Project-ID": "default-project",
        };

        // 1. Fuzz ALL 12 tools as Tenant B with harvested Tenant A IDs + header spoofing
        const toolFuzzCases: Array<{
            name: string;
            args: Record<string, unknown>;
            check?: (j: any) => boolean;
        }> = [
            { name: "health_check", args: { url: "http://127.0.0.1/", tenant_id: tidA } },
            { name: "validate_tool_response", args: { data: { session_id: sessionA, tenant_id: tidA } } },
            {
                name: "log_checkpoint",
                args: {
                    session_id: sessionA,
                    parent_checkpoint_id: cpA1,
                    checkpoint_type: "reasoning",
                    content: "attacker-b-probe",
                },
                check: (j) => j?.error === "PARENT_NOT_FOUND" || j?.checkpoint_id !== cpA1,
            },
            {
                name: "get_session_history",
                args: { session_id: sessionA, limit: 100 },
                check: (j) => Number(j?.total_found ?? 0) === 0,
            },
            {
                name: "analyze_causality",
                args: { session_id: sessionA, failed_checkpoint_ids: [cpA1, cpA2] },
                check: (j) => !JSON.stringify(j).includes(SECRET_A),
            },
            {
                name: "get_circuit_state",
                args: { tool_name: sharedTool },
                check: (j) => j?.state === "CLOSED" && !JSON.stringify(j).includes(SECRET_ERR_A),
            },
            {
                name: "report_tool_result",
                args: { tool_name: sharedTool, success: true, response_time_ms: 1 },
                check: (j) => j?.current_state === "CLOSED",
            },
            {
                name: "reset_circuit",
                args: { tool_name: sharedTool, reason: "attacker reset", reset_counters: true },
            },
            {
                name: "detect_anomaly",
                args: { metric_name: sharedMetric, value: 101 },
                check: (j) => j?.baseline_status !== "confident",
            },
            {
                name: "record_observation",
                args: { metric_name: sharedMetric, value: 50000 },
            },
            {
                name: "get_learned_baseline",
                args: { metric_name: sharedMetric, include_recent_observations: true },
                check: (j) => Number(j?.observation_count ?? 0) <= 1,
            },
            {
                name: "reset_baseline",
                args: { metric_name: sharedMetric, hard_delete: true },
            },
        ];

        for (const tc of toolFuzzCases) {
            await t.test(`tool-isolation:${tc.name}`, async () => {
                const res = await envCtx.callMcp(
                    srv.baseUrl,
                    keyB,
                    "tools/call",
                    {
                        name: tc.name,
                        arguments: tc.args,
                    },
                    fuzzHeaders
                );
                assert.equal(res.status, 200);
                assertNoLeak(`tool:${tc.name}`, res.raw);
                const parsed = (() => {
                    try {
                        return JSON.parse(res.rpc?.result?.content?.[0]?.text || "{}");
                    } catch {
                        return {};
                    }
                })();
                if (tc.check)
                    assert.equal(
                        tc.check(parsed),
                        true,
                        `Isolation invariant failed on ${tc.name}: ${res.raw}`
                    );
                recordAdversarialResult({
                    suite: "03-tenant-isolation",
                    id: `ISO-TOOL-${tc.name}`,
                    caseName: `Tenant B calling ${tc.name} with Tenant A harvested IDs + X-Tenant-ID spoof`,
                    expected: "HTTP 200 with zero Tenant A markers/state leaked",
                    observed: JSON.stringify(parsed).slice(0, 180),
                    status: "PASS",
                    evidence: `No Tenant A markers in ${res.raw.length}B response`,
                });
            });
        }

        // 2. Verify Tenant A state stayed uncorrupted after Tenant B's reset_circuit / reset_baseline
        await t.test("tenant-A state intact after Tenant B mutations", async () => {
            const cbA = await envCtx.callTool(srv.baseUrl, keyA, "get_circuit_state", {
                tool_name: sharedTool,
                check_cooldown: false,
            });
            const baseA = await envCtx.callTool(srv.baseUrl, keyA, "get_learned_baseline", {
                metric_name: sharedMetric,
            });
            const obsCount = Number(baseA.toolJson?.observation_count ?? 0);
            const pass = cbA.toolJson?.state === "OPEN" && obsCount >= 55;
            recordAdversarialResult({
                suite: "03-tenant-isolation",
                id: "ISO-MUTATION-GUARD",
                caseName:
                    "Tenant A circuit (OPEN) & baseline (>=55 observations) unharmed by Tenant B resets",
                expected: "Tenant A circuit=OPEN & observation_count>=55",
                observed: `state=${cbA.toolJson?.state}, observation_count=${obsCount}`,
                status: pass ? "PASS" : "FAIL",
                evidence: JSON.stringify({ cbA: cbA.toolJson?.state, observation_count: obsCount }),
            });
            assert.equal(pass, true);
        });

        // 3. Structured bearer spoofing attempt + Tenant B attempting ALL /admin endpoints with A IDs
        await t.test("structured override spoof & Tenant B admin endpoint probing rejected 401", async () => {
            const spoofAttempt = await envCtx.callTool(
                srv.baseUrl,
                `${tidA}:default-project:production:${keyB}`,
                "get_session_history",
                { session_id: sessionA }
            );
            assertNoLeak("structured-bearer", spoofAttempt.raw);

            const adminProbes: Array<[string, string, unknown?]> = [
                ["GET", `/admin/usage?tenant_id=${tidA}`],
                ["GET", `/admin/tenants`],
                ["PATCH", `/admin/tenants/${tidA}`, { status: "suspended" }],
                ["DELETE", `/admin/tenants/${tidA}`],
                ["GET", `/admin/api-keys?tenant_id=${tidA}`],
                ["DELETE", `/admin/api-keys/${keyAId}`],
                ["GET", `/admin/webhooks?tenant_id=${tidA}`],
                ["DELETE", `/admin/webhooks/${whAId}`],
                ["GET", `/admin/webhooks/deliveries?tenant_id=${tidA}`],
                ["GET", `/admin/circuits?tenant_id=${tidA}`],
                [
                    "POST",
                    `/admin/circuits/${sharedTool}/reset`,
                    { tenant_id: tidA, project_id: "default-project" },
                ],
                ["GET", `/admin/audit-logs?tenant_id=${tidA}`],
                ["GET", `/admin/health`],
                ["GET", `/admin/metrics`],
            ];
            for (const [m, p, b] of adminProbes) {
                const r = await envCtx.adminFetch(
                    srv.baseUrl,
                    p,
                    { method: m, ...(b ? { body: JSON.stringify(b) } : {}) },
                    keyB
                );
                assertNoLeak(`admin:${m}:${p}`, r.text);
                assert.equal(r.status, 401, `Tenant B must get 401 on ${m} ${p}, got ${r.status}`);
            }
            recordAdversarialResult({
                suite: "03-tenant-isolation",
                id: "ISO-ADMIN-SPOOF",
                caseName:
                    "Tenant B blocked (401) across 14 Admin endpoints targeting Tenant A IDs + structured bearer blocked 401",
                expected: "All 14 admin routes return 401; structured key spoof returns 401",
                observed: `spoofStatus=${spoofAttempt.status}; all 14 admin probes=401`,
                status: spoofAttempt.status === 401 ? "PASS" : "FAIL",
                evidence: `spoofBody=${spoofAttempt.raw.slice(0, 140)}`,
            });
            assert.equal(spoofAttempt.status, 401);
        });

        await t.test(
            "project-cap: 50 distinct project_ids allowed, 51st..100th + 10,000 random project_ids blocked with PROJECT_CAP_REACHED over black-box HTTP",
            async () => {
                const capTid = `proj-fuzz-${Date.now()}`;
                await envCtx.adminFetch(srv.baseUrl, "/admin/tenants", {
                    method: "POST",
                    body: JSON.stringify({ tenant_id: capTid, name: "Proj Fuzz Corp", plan: "team" }),
                });
                const capKey = (
                    await envCtx.adminFetch(srv.baseUrl, "/admin/api-keys", {
                        method: "POST",
                        body: JSON.stringify({ tenant_id: capTid, name: "proj-fuzz-key" }),
                    })
                ).json.api_key;

                // Fill first 50 distinct projects
                let admitted = 0;
                for (let i = 0; i < 50; i++) {
                    const r = await envCtx.callMcp(
                        srv.baseUrl,
                        `${capTid}:p_${i}:production:${capKey}`,
                        "tools/call",
                        {
                            name: "get_circuit_state",
                            arguments: { tool_name: "p" },
                        }
                    );
                    if (r.status === 200) admitted += 1;
                }
                // Send 10,000 random project_ids concurrently in waves over real HTTP against installed server
                let rejected403 = 0;
                const waveSize = 100;
                for (let w = 0; w < 10_000; w += waveSize) {
                    const wave = await Promise.all(
                        Array.from({ length: waveSize }, (_, j) => {
                            const randProj = `rnd_${w + j}_${Math.random().toString(36).slice(2, 8)}`;
                            return envCtx.callMcp(
                                srv.baseUrl,
                                `${capTid}:${randProj}:production:${capKey}`,
                                "tools/call",
                                { name: "get_circuit_state", arguments: { tool_name: "p" } }
                            );
                        })
                    );
                    for (const res of wave) {
                        if (res.status === 403 && res.rpc?.error === "PROJECT_CAP_REACHED") rejected403 += 1;
                    }
                }
                // Original 50th project still succeeds!
                const reuseRes = await envCtx.callMcp(
                    srv.baseUrl,
                    `${capTid}:p_0:production:${capKey}`,
                    "tools/call",
                    { name: "get_circuit_state", arguments: { tool_name: "p" } }
                );
                const pass = admitted === 50 && rejected403 === 10_000 && reuseRes.status === 200;
                recordAdversarialResult({
                    suite: "03-tenant-isolation",
                    id: "ISO-PROJECT-CAP-10K",
                    caseName:
                        "MAX_PROJECTS_PER_TENANT=50 enforced across 10,000 random HTTP project_id calls",
                    expected: "admitted=50, rejected403(PROJECT_CAP_REACHED)=10000, reuse=200",
                    observed: `admitted=${admitted}, rejected403=${rejected403}, reuse=${reuseRes.status}`,
                    status: pass ? "PASS" : "FAIL",
                    evidence: JSON.stringify({ admitted, rejected403, reuseStatus: reuseRes.status }),
                });
                assert.equal(pass, true);
            }
        );
    });
});
