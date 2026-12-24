import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import http from "node:http";
import path from "node:path";
import Database from "better-sqlite3";
import pg from "pg";
import {
    createInstalledEnv,
    getFreePort,
    getPostgresUrl,
    isPostgresBackend,
    recordAdversarialResult,
} from "./_harness.mjs";

describe("Adversarial 07: Crash Safety (SIGKILL under load -> restart, migrations, audit chain, quotas, webhook secret)", () => {
    let envCtx: ReturnType<typeof createInstalledEnv>;
    let mockWhPort = 0;
    let mockWhServer: http.Server;
    let preloadPath = "";
    const receivedWebhooks: Array<{ headers: http.IncomingHttpHeaders; body: string }> = [];

    before(async () => {
        envCtx = createInstalledEnv();
        preloadPath = path.resolve(path.dirname(new URL(import.meta.url).pathname), "_preload_dns.cjs");

        mockWhPort = await getFreePort();
        mockWhServer = http.createServer((req, res) => {
            let body = "";
            req.setEncoding("utf8");
            req.on("data", (c) => {
                body += c;
            });
            req.on("end", () => {
                receivedWebhooks.push({ headers: req.headers, body });
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end('{"received":true}');
            });
        });
        await new Promise<void>((r) => mockWhServer.listen(mockWhPort, "127.0.0.1", r));
    });

    after(async () => {
        await new Promise<void>((r) => mockWhServer?.close(() => r()));
        envCtx?.cleanup();
    });

    it("survives SIGKILL mid-load with idempotent migrations, unbroken audit chain, consistent quota counters, and non-double-encrypted webhook secret", async () => {
        const srvEnv = {
            RATE_LIMIT_MAX: "50000",
            TENANT_RPM_LIMIT: "10000",
            ADVERSARIAL_MOCK_PUBLIC_IP: "93.184.216.34",
            ADVERSARIAL_MOCK_HTTP_PORT: String(mockWhPort),
            NODE_OPTIONS: `--require ${preloadPath}`,
        };

        const srv1 = await envCtx.spawnHttpServer(srvEnv);
        const tid = `crash-${Date.now()}`;
        let apiKey = "";
        let webhookId: string;
        let webhookPlainSecret: string;
        let confirmed200Calls = 0;
        let attemptedCalls = 0;

        try {
            assert.equal(
                (
                    await envCtx.adminFetch(srv1.baseUrl, "/admin/tenants", {
                        method: "POST",
                        body: JSON.stringify({ tenant_id: tid, name: "Crash Test Corp", plan: "team" }),
                    })
                ).status,
                200
            );
            apiKey = (
                await envCtx.adminFetch(srv1.baseUrl, "/admin/api-keys", {
                    method: "POST",
                    body: JSON.stringify({ tenant_id: tid, name: "crash-key" }),
                })
            ).json.api_key;

            const whRes = await envCtx.adminFetch(srv1.baseUrl, "/admin/webhooks", {
                method: "POST",
                body: JSON.stringify({
                    tenant_id: tid,
                    url: "http://93.184.216.34/crash-wh",
                    events: ["circuit.tripped"],
                }),
            });
            assert.equal(whRes.status, 200);
            webhookId = whRes.json.webhook.id;
            webhookPlainSecret = whRes.json.webhook.secret;

            // Hammer MCP tools + admin audit writes in parallel, then SIGKILL mid-flight
            let keepHammering = true;
            const mcpWorkers = Array.from({ length: 6 }, async (_u, wIdx) => {
                let seq = 0;
                while (keepHammering) {
                    seq += 1;
                    attemptedCalls += 1;
                    try {
                        const r = await envCtx.callMcp(srv1.baseUrl, apiKey, "tools/call", {
                            name: "log_checkpoint",
                            arguments: {
                                session_id: `crash-s-${wIdx}`,
                                checkpoint_type: "reasoning",
                                content: `crash-step-${wIdx}-${seq}`,
                            },
                        });
                        if (r.status === 200) confirmed200Calls += 1;
                    } catch {
                        /* expected when server dies on SIGKILL */
                    }
                }
            });
            const adminWorkers = Array.from({ length: 2 }, async (_u, aIdx) => {
                while (keepHammering) {
                    try {
                        await envCtx.adminFetch(srv1.baseUrl, `/admin/circuits/crash_cb_${aIdx}/reset`, {
                            method: "POST",
                            body: JSON.stringify({ tenant_id: tid, project_id: "default-project" }),
                        });
                    } catch {
                        /* expected on SIGKILL */
                    }
                }
            });

            await new Promise((r) => setTimeout(r, 700));
            const killExit = new Promise<{ code: number | null; signal: string | null }>((resolve) => {
                srv1.proc.once("close", (code, signal) => resolve({ code, signal }));
            });
            srv1.proc.kill("SIGKILL");
            keepHammering = false;
            const { signal } = await killExit;
            await Promise.allSettled([...mcpWorkers, ...adminWorkers]);
            assert.equal(signal, "SIGKILL", `Expected SIGKILL exit, got ${signal}`);
        } finally {
            await srv1.stop("SIGKILL");
        }

        const pgMode = isPostgresBackend();
        let migrationsAfterKill = 0;
        let migrationsAfterRestart1 = 0;
        if (pgMode) {
            const pgCheckPool = new pg.Pool({ connectionString: getPostgresUrl() });
            pgCheckPool.on("error", () => {});
            try {
                migrationsAfterKill = Number(
                    (await pgCheckPool.query("SELECT COUNT(*)::int AS c FROM schema_migrations")).rows[0]
                        ?.c ?? 0
                );
            } finally {
                await pgCheckPool.end();
            }
        }

        // Restart 1 + Restart 2 on exact same DB and .env
        const srv2 = await envCtx.spawnHttpServer(srvEnv);
        await srv2.stop("SIGTERM");
        if (pgMode) {
            const pgCheckPool = new pg.Pool({ connectionString: getPostgresUrl() });
            pgCheckPool.on("error", () => {});
            try {
                migrationsAfterRestart1 = Number(
                    (await pgCheckPool.query("SELECT COUNT(*)::int AS c FROM schema_migrations")).rows[0]
                        ?.c ?? 0
                );
            } finally {
                await pgCheckPool.end();
            }
        }
        const srv3 = await envCtx.spawnHttpServer(srvEnv);

        let auditOut: string;
        let auditOk: boolean;
        let integrity: string;
        let encFormatCount: number;
        let secretValue: string;
        let migrationCount: number;
        let dbQuotaCount: number;
        let usageTotalCalls: number;
        let sigVerifiedAfterRestart = false;

        try {
            // 1. Check DB integrity (SQLite) / PG crash equivalents, migrations idempotency, webhook ciphertext format, quota consistency
            if (pgMode) {
                integrity = "skipped (postgres)";
                const pgCheckPool = new pg.Pool({ connectionString: getPostgresUrl() });
                pgCheckPool.on("error", () => {});
                try {
                    migrationCount = Number(
                        (await pgCheckPool.query("SELECT COUNT(*)::int AS c FROM schema_migrations")).rows[0]
                            ?.c ?? 0
                    );
                    const whRes = await pgCheckPool.query<{ secret: string }>(
                        "SELECT secret FROM webhooks WHERE id = $1",
                        [webhookId]
                    );
                    secretValue = whRes.rows[0]?.secret || "";
                    encFormatCount = (secretValue.match(/enc:v[12]:/g) || []).length;
                    const mKey = new Date().toISOString().slice(0, 7);
                    const qRes = await pgCheckPool.query<{ count: number }>(
                        "SELECT count FROM tenant_monthly_quotas WHERE tenant_id = $1 AND month_key = $2",
                        [tid, mKey]
                    );
                    dbQuotaCount = Number(qRes.rows[0]?.count ?? 0);
                } finally {
                    await pgCheckPool.end();
                }
            } else {
                const roDb = new Database(envCtx.dbPath, { readonly: true });
                try {
                    integrity = (roDb.prepare("PRAGMA integrity_check").get() as any).integrity_check;
                    migrationCount = (
                        roDb.prepare("SELECT COUNT(*) as c FROM schema_migrations").get() as any
                    ).c;
                    const whRow = roDb.prepare("SELECT secret FROM webhooks WHERE id = ?").get(webhookId) as {
                        secret: string;
                    };
                    secretValue = whRow?.secret || "";
                    encFormatCount = (secretValue.match(/enc:v[12]:/g) || []).length;
                    const mKey = new Date().toISOString().slice(0, 7);
                    const qRow = roDb
                        .prepare(
                            "SELECT count FROM tenant_monthly_quotas WHERE tenant_id = ? AND month_key = ?"
                        )
                        .get(tid, mKey) as { count: number } | undefined;
                    dbQuotaCount = qRow?.count ?? 0;
                } finally {
                    roDb.close();
                }
            }

            const usage = await envCtx.adminFetch(srv3.baseUrl, `/admin/usage?tenant_id=${tid}`);
            usageTotalCalls = Number(usage.json?.total_calls ?? -1);

            // 2. Run installed audit:verify CLI with .env keys loaded
            try {
                auditOut = execFileSync(
                    process.execPath,
                    [
                        path.join(
                            envCtx.cleanDir,
                            "node_modules/agentguard-mcp-server/dist/utils/verifyAuditLog.js"
                        ),
                    ],
                    {
                        cwd: envCtx.cleanDir,
                        env: {
                            ...process.env,
                            ...envCtx.envSecrets,
                            ...(pgMode
                                ? { STORAGE_BACKEND: "postgres", DATABASE_URL: getPostgresUrl() }
                                : { AGENTGUARD_DB_PATH: envCtx.dbPath }),
                        },
                        encoding: "utf8",
                    }
                );
                const parsedAudit = JSON.parse(auditOut.trim());
                auditOk =
                    parsedAudit.valid === true &&
                    Number(parsedAudit.checked) > 0 &&
                    (!pgMode || parsedAudit.backend === "postgres");
            } catch (err: any) {
                auditOut = `${err?.stdout || ""}\n${err?.stderr || ""}`;
                auditOk = false;
            }

            // 3. Verify webhook still decrypts to exact original `whsec_...` over real HTTP delivery after restarts
            const whBefore = receivedWebhooks.length;
            const tripName = `post_crash_trip_${Date.now()}`;
            for (let i = 0; i < 5; i++) {
                await envCtx.callTool(srv3.baseUrl, apiKey, "report_tool_result", {
                    tool_name: tripName,
                    success: false,
                    error_message: "post-crash-trip",
                });
            }
            const deadline = Date.now() + 5000;
            while (Date.now() < deadline && receivedWebhooks.length === whBefore) {
                await new Promise((r) => setTimeout(r, 100));
            }
            if (receivedWebhooks.length > whBefore) {
                const deliv = receivedWebhooks[receivedWebhooks.length - 1];
                const sigHdr = String(deliv.headers["x-agentguard-signature"] || "");
                const tMatch = sigHdr.match(/t=(\d+)/);
                const v2Match = sigHdr.match(/v2=([0-9a-f]+)/);
                if (tMatch && v2Match) {
                    const expectedHmac = crypto
                        .createHmac("sha256", webhookPlainSecret)
                        .update(`${tMatch[1]}.${deliv.body}`)
                        .digest("hex");
                    sigVerifiedAfterRestart = expectedHmac === v2Match[1];
                }
            }
        } finally {
            await srv3.stop("SIGTERM");
        }

        const quotaConsistent =
            confirmed200Calls > 10 &&
            dbQuotaCount >= confirmed200Calls &&
            dbQuotaCount <= attemptedCalls &&
            usageTotalCalls >= confirmed200Calls; // usageTotalCalls counts completed calls (including 5 post-crash trips)

        const migrationsIdempotent = pgMode
            ? migrationsAfterKill > 0 &&
              migrationsAfterRestart1 === migrationsAfterKill &&
              migrationCount === migrationsAfterKill
            : migrationCount > 0;
        const integrityOk = pgMode ? integrity === "skipped (postgres)" : integrity === "ok";

        const pass =
            integrityOk &&
            migrationsIdempotent &&
            auditOk &&
            quotaConsistent &&
            encFormatCount === 1 &&
            sigVerifiedAfterRestart;

        recordAdversarialResult({
            suite: "07-crash-safety",
            id: "CRASH-SIGKILL-RECOVERY",
            caseName:
                "SIGKILL mid-load followed by 2 restarts: integrity, migrations, audit:verify, quota, webhook secret",
            expected:
                "PRAGMA integrity_check=ok, migrations idempotent, audit:verify OK, quota consistent, single enc:v2 webhook + valid HMAC",
            observed: `integrity=${integrity}, migrations=${migrationCount}, auditOk=${auditOk}, confirmed200=${confirmed200Calls}, preRestartQuota=${dbQuotaCount}, attempted=${attemptedCalls}, usagePostCrash=${usageTotalCalls}, encTagCount=${encFormatCount}, webhookSigValid=${sigVerifiedAfterRestart}`,
            status: pass ? "PASS" : "FAIL",
            evidence: `${auditOut.trim().slice(0, 180)} | secretPrefix=${secretValue.slice(0, 12)}`,
        });
        assert.equal(pass, true);
    });
});
