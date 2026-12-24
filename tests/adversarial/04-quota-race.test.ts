import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import Database from "better-sqlite3";
import pg from "pg";
import {
    createInstalledEnv,
    getPostgresUrl,
    isPostgresBackend,
    recordAdversarialResult,
} from "./_harness.mjs";

describe("Adversarial 04: Quota Race (quota=100, 200 parallel HTTP & batch calls)", () => {
    let envCtx: ReturnType<typeof createInstalledEnv>;
    let srv: Awaited<ReturnType<ReturnType<typeof createInstalledEnv>["spawnHttpServer"]>>;
    let tidHttp = "";
    let tidBatch = "";
    let keyHttp = "";
    let keyBatch = "";

    before(async () => {
        envCtx = createInstalledEnv();

        // Boot temporarily to provision two tenants and API keys via Admin API, then configure exact quota=100
        const initSrv = await envCtx.spawnHttpServer({ TENANT_RPM_LIMIT: "10000" });
        try {
            tidHttp = `race-http-${Date.now()}`;
            tidBatch = `race-batch-${Date.now()}`;
            await envCtx.adminFetch(initSrv.baseUrl, "/admin/tenants", {
                method: "POST",
                body: JSON.stringify({ tenant_id: tidHttp, name: "Race HTTP", plan: "free" }),
            });
            await envCtx.adminFetch(initSrv.baseUrl, "/admin/tenants", {
                method: "POST",
                body: JSON.stringify({ tenant_id: tidBatch, name: "Race Batch", plan: "free" }),
            });
            keyHttp = (
                await envCtx.adminFetch(initSrv.baseUrl, "/admin/api-keys", {
                    method: "POST",
                    body: JSON.stringify({ tenant_id: tidHttp, name: "http-race-key" }),
                })
            ).json.api_key;
            keyBatch = (
                await envCtx.adminFetch(initSrv.baseUrl, "/admin/api-keys", {
                    method: "POST",
                    body: JSON.stringify({ tenant_id: tidBatch, name: "batch-race-key" }),
                })
            ).json.api_key;
        } finally {
            await initSrv.stop();
        }

        // Set monthly_quota = 100 in clean temp DB (SQLite or PostgreSQL) before booting black-box test server
        if (isPostgresBackend()) {
            const pool = new pg.Pool({ connectionString: getPostgresUrl() });
            pool.on("error", () => {});
            try {
                await pool.query("UPDATE tenants SET monthly_quota = 100 WHERE tenant_id = ANY($1)", [
                    [tidHttp, tidBatch],
                ]);
            } finally {
                await pool.end();
            }
        } else {
            const db = new Database(envCtx.dbPath);
            try {
                db.prepare("UPDATE tenants SET monthly_quota = 100 WHERE tenant_id IN (?, ?)").run(
                    tidHttp,
                    tidBatch
                );
            } finally {
                db.close();
            }
        }

        srv = await envCtx.spawnHttpServer({
            TENANT_RPM_LIMIT: "10000",
        });
    });

    after(async () => {
        await srv?.stop();
        envCtx?.cleanup();
    });

    it("enforces exact 100/200 ceiling under 200 concurrent single HTTP calls", async () => {
        const results = await Promise.all(
            Array.from({ length: 200 }, (_, i) =>
                envCtx.callMcp(srv.baseUrl, keyHttp, "tools/call", {
                    name: "validate_tool_response",
                    arguments: { data: { race: i } },
                })
            )
        );

        const ok200 = results.filter((r) => r.status === 200 && r.rpc?.result?.isError !== true).length;
        const quota429 = results.filter(
            (r) => r.status === 429 && r.rpc?.reason === "monthly_quota_exceeded"
        ).length;
        const other = results.filter((r) => r.status !== 200 && r.status !== 429).length;

        const usage = await envCtx.adminFetch(srv.baseUrl, `/admin/usage?tenant_id=${tidHttp}`);
        const dbCount = Number(usage.json?.total_calls ?? -1);

        const pass = ok200 === 100 && quota429 === 100 && other === 0 && dbCount === 100;
        recordAdversarialResult({
            suite: "04-quota-race",
            id: "RACE-HTTP-200",
            caseName: "200 parallel HTTP POST /mcp calls against monthly_quota=100",
            expected: "ok200=100, quota429=100, other=0, usage.total_calls=100",
            observed: `ok200=${ok200}, quota429=${quota429}, other=${other}, usage.total_calls=${dbCount}`,
            status: pass ? "PASS" : "FAIL",
            evidence: JSON.stringify({ ok200, quota429, other, dbCount }),
        });
        assert.equal(pass, true);
    });

    it("enforces exact 100-unit ceiling under 20 parallel 10-call JSON-RPC batches (200 units total)", async () => {
        const makeBatch = (batchIdx: number) =>
            Array.from({ length: 10 }, (_, j) => ({
                jsonrpc: "2.0",
                id: `${batchIdx}-${j}`,
                method: "tools/call",
                params: { name: "validate_tool_response", arguments: { data: { b: batchIdx, j } } },
            }));

        const results = await Promise.all(
            Array.from({ length: 20 }, async (_, batchIdx) => {
                const res = await fetch(`${srv.baseUrl}/mcp`, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        Accept: "application/json, text/event-stream",
                        Authorization: `Bearer ${keyBatch}`,
                    },
                    body: JSON.stringify(makeBatch(batchIdx)),
                });
                const text = await res.text();
                return { status: res.status, text };
            })
        );

        const okBatches = results.filter((r) => r.status === 200).length;
        const rejBatches = results.filter((r) => r.status === 429).length;
        const usage = await envCtx.adminFetch(srv.baseUrl, `/admin/usage?tenant_id=${tidBatch}`);
        const dbCount = Number(usage.json?.total_calls ?? -1);

        const pass = okBatches === 10 && rejBatches === 10 && dbCount === 100;
        recordAdversarialResult({
            suite: "04-quota-race",
            id: "RACE-BATCH-200",
            caseName: "20 parallel x10 JSON-RPC batches (200 tool calls) against monthly_quota=100",
            expected: "okBatches=10 (100 units), rejBatches=10, usage.total_calls=100",
            observed: `okBatches=${okBatches}, rejBatches=${rejBatches}, usage.total_calls=${dbCount}`,
            status: pass ? "PASS" : "FAIL",
            evidence: JSON.stringify({ okBatches, rejBatches, dbCount }),
        });
        assert.equal(pass, true);
    });
});
