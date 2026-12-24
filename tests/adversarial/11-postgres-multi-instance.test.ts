import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import path from "node:path";
import pg from "pg";
import {
    createInstalledEnv,
    getPostgresUrl,
    isPostgresBackend,
    recordAdversarialResult,
} from "./_harness.mjs";

const pgUrl = getPostgresUrl();
const runPostgresMulti = isPostgresBackend() && Boolean(pgUrl);

describe(
    "Adversarial 11: Two Concurrent App Instances Against One PostgreSQL",
    {
        skip: !runPostgresMulti ? "Requires STORAGE_BACKEND=postgres and DATABASE_URL" : false,
    },
    () => {
        let envCtx: ReturnType<typeof createInstalledEnv>;
        let adminPool: pg.Pool;
        let ephemeralPool: pg.Pool;
        let ephemeralDb = "";
        let ephemeralUrl = "";
        let inst1: Awaited<ReturnType<ReturnType<typeof createInstalledEnv>["spawnHttpServer"]>> | null =
            null;
        let inst2: Awaited<ReturnType<ReturnType<typeof createInstalledEnv>["spawnHttpServer"]>> | null =
            null;
        let qInst1: Awaited<ReturnType<ReturnType<typeof createInstalledEnv>["spawnHttpServer"]>> | null =
            null;
        let qInst2: Awaited<ReturnType<ReturnType<typeof createInstalledEnv>["spawnHttpServer"]>> | null =
            null;

        before(async () => {
            envCtx = createInstalledEnv();
            adminPool = new pg.Pool({ connectionString: pgUrl });
            adminPool.on("error", () => {});

            const dbName = `ag_adv_multi_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
            assert.match(dbName, /^[a-z0-9_]+$/);
            ephemeralDb = dbName;

            await adminPool.query(`CREATE DATABASE "${ephemeralDb}"`);
            const parsed = new URL(pgUrl);
            parsed.pathname = `/${ephemeralDb}`;
            ephemeralUrl = parsed.toString();
            ephemeralPool = new pg.Pool({ connectionString: ephemeralUrl });
            ephemeralPool.on("error", () => {});
        });

        after(async () => {
            await Promise.allSettled([
                inst1?.stop("SIGTERM"),
                inst2?.stop("SIGTERM"),
                qInst1?.stop("SIGTERM"),
                qInst2?.stop("SIGTERM"),
            ]);
            await ephemeralPool?.end().catch(() => {});
            if (adminPool && ephemeralDb) {
                await adminPool
                    .query(`DROP DATABASE IF EXISTS "${ephemeralDb}" WITH (FORCE)`)
                    .catch(() => {});
            }
            await adminPool?.end().catch(() => {});
            envCtx?.cleanup();
        });

        it("runs concurrent migrations cleanly on first boot across two simultaneous instances", async () => {
            const sharedEnv = {
                STORAGE_BACKEND: "postgres",
                DATABASE_URL: ephemeralUrl,
                RATE_LIMIT_MAX: "50000",
                TENANT_RPM_LIMIT: "10000",
                ADMIN_RATE_LIMIT_PER_MIN: "5000",
            };

            [inst1, inst2] = await Promise.all([
                envCtx.spawnHttpServer(sharedEnv),
                envCtx.spawnHttpServer(sharedEnv),
            ]);

            const [r1, r2, migRes, defRes] = await Promise.all([
                fetch(`${inst1.baseUrl}/readyz`),
                fetch(`${inst2.baseUrl}/readyz`),
                ephemeralPool.query<{ c: number }>("SELECT COUNT(*)::int AS c FROM schema_migrations"),
                ephemeralPool.query<{ tenant_id: string }>(
                    "SELECT tenant_id FROM tenants WHERE tenant_id = 'default-tenant'"
                ),
            ]);

            const migrationCount = Number(migRes.rows[0]?.c ?? 0);
            const hasDefaultTenant = defRes.rows.length === 1;
            const pass = r1.status === 200 && r2.status === 200 && migrationCount > 0 && hasDefaultTenant;

            recordAdversarialResult({
                suite: "11-postgres-multi-instance",
                id: "MULTI-PG-MIGRATIONS",
                caseName: "Two simultaneous instances booting against a brand-new empty Postgres DB",
                expected: "Both /readyz=200, schema_migrations populated once, default-tenant seeded",
                observed: `ready1=${r1.status}, ready2=${r2.status}, migrations=${migrationCount}, defaultTenant=${hasDefaultTenant}`,
                status: pass ? "PASS" : "FAIL",
                evidence: JSON.stringify({ migrationCount, hasDefaultTenant }),
            });
            assert.equal(pass, true);
        });

        it("serializes 20 parallel audit writes across both instances and verifies intact Postgres hash chain", async () => {
            assert.ok(inst1 && inst2);
            const prefix = `multi-aud-${Date.now()}`;
            const responses = await Promise.all(
                Array.from({ length: 20 }, (_, i) => {
                    const target = i % 2 === 0 ? inst1! : inst2!;
                    const tid = `${prefix}-${i}`;
                    return envCtx.adminFetch(target.baseUrl, "/admin/tenants", {
                        method: "POST",
                        body: JSON.stringify({ tenant_id: tid, name: `Multi Audit ${i}`, plan: "free" }),
                    });
                })
            );

            const allOk = responses.every((r) => r.status === 200);
            const cntRes = await ephemeralPool.query<{ c: number }>(
                "SELECT COUNT(*)::int AS c FROM admin_audit_logs WHERE action = 'CREATE_TENANT' AND tenant_id LIKE $1",
                [`${prefix}-%`]
            );
            const insertedRows = Number(cntRes.rows[0]?.c ?? 0);

            const verifyOut = execFileSync(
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
                        STORAGE_BACKEND: "postgres",
                        DATABASE_URL: ephemeralUrl,
                    },
                    encoding: "utf8",
                }
            );
            const parsedAudit = JSON.parse(verifyOut.trim());
            const pass =
                allOk &&
                insertedRows === 20 &&
                parsedAudit.valid === true &&
                parsedAudit.backend === "postgres" &&
                Number(parsedAudit.checked) >= 20;

            recordAdversarialResult({
                suite: "11-postgres-multi-instance",
                id: "MULTI-PG-AUDIT-20",
                caseName: "20 parallel CREATE_TENANT audit writes across 2 PG instances + audit:verify",
                expected: "20/20 HTTP 200, 20 rows stored, audit:verify valid=true & checked>=20",
                observed: `allOk=${allOk}, insertedRows=${insertedRows}, valid=${parsedAudit.valid}, checked=${parsedAudit.checked}`,
                status: pass ? "PASS" : "FAIL",
                evidence: verifyOut.trim().slice(0, 200),
            });
            assert.equal(pass, true);
        });

        it("ensures concurrent maintenance across both instances runs cleanly on only one instance", async () => {
            assert.ok(inst1 && inst2);
            const maintTid = `multi-maint-${Date.now()}`;
            assert.equal(
                (
                    await envCtx.adminFetch(inst1.baseUrl, "/admin/tenants", {
                        method: "POST",
                        body: JSON.stringify({ tenant_id: maintTid, name: "Multi Maint", plan: "team" }),
                    })
                ).status,
                200
            );

            // Seed 40,000 expired session checkpoints so pg_try_advisory_lock overlaps cleanly across 8 batches
            const seededCount = 40_000;
            await ephemeralPool.query(
                `INSERT INTO session_checkpoints (
                    checkpoint_id, tenant_id, project_id, session_id, parent_checkpoint_id,
                    checkpoint_type, tool_name, status, content, metadata_json, tags_json, payload_json, created_at
                )
                SELECT
                    'cp-' || md5(g::text),
                    $1,
                    'default-project',
                    'ms-' || (g % 20)::text,
                    NULL,
                    'reasoning',
                    NULL,
                    NULL,
                    'expired multi-instance row ' || g::text,
                    NULL,
                    NULL,
                    NULL,
                    '2020-01-01T00:00:00.000Z'
                FROM generate_series(1, $2) AS g`,
                [maintTid, seededCount]
            );

            const [m1, m2] = await Promise.all([
                envCtx.adminFetch(inst1.baseUrl, "/admin/maintenance", { method: "POST" }),
                envCtx.adminFetch(inst2.baseUrl, "/admin/maintenance", { method: "POST" }),
            ]);

            const maintResults = [m1, m2];
            const statusesOk = maintResults.every((r) => r.status === 200);
            const ran = maintResults.filter((r) => r.json?.maintenance?.skipped === false);
            const skipped = maintResults.filter((r) => r.json?.maintenance?.skipped === true);
            const totalDeleted = maintResults.reduce(
                (sum, r) => sum + Number(r.json?.maintenance?.deleted_checkpoints ?? 0),
                0
            );
            const remRes = await ephemeralPool.query<{ c: number }>(
                "SELECT COUNT(*)::int AS c FROM session_checkpoints WHERE tenant_id = $1",
                [maintTid]
            );
            const remaining = Number(remRes.rows[0]?.c ?? -1);

            const pass =
                statusesOk &&
                ran.length === 1 &&
                skipped.length === 1 &&
                totalDeleted >= seededCount &&
                remaining === 0;

            recordAdversarialResult({
                suite: "11-postgres-multi-instance",
                id: "MULTI-PG-MAINTENANCE",
                caseName: "Concurrent POST /admin/maintenance across 2 PG instances (advisory lock)",
                expected: `Both 200, ran=1, skipped=1, deleted>=${seededCount}, remaining=0`,
                observed: `statuses=${m1.status}/${m2.status}, ran=${ran.length}, skipped=${skipped.length}, deleted=${totalDeleted}, remaining=${remaining}`,
                status: pass ? "PASS" : "FAIL",
                evidence: JSON.stringify([m1.json?.maintenance, m2.json?.maintenance]),
            });
            assert.equal(pass, true);
        });

        it("enforces exact monthly quota across two concurrent instances (200 calls, quota 100 -> exactly 100 succeed)", async () => {
            assert.ok(inst1 && inst2);
            const qTid = `multi-quota-${Date.now()}`;
            assert.equal(
                (
                    await envCtx.adminFetch(inst1.baseUrl, "/admin/tenants", {
                        method: "POST",
                        body: JSON.stringify({ tenant_id: qTid, name: "Multi Quota Corp", plan: "free" }),
                    })
                ).status,
                200
            );
            const qKey = (
                await envCtx.adminFetch(inst1.baseUrl, "/admin/api-keys", {
                    method: "POST",
                    body: JSON.stringify({ tenant_id: qTid, name: "multi-quota-key" }),
                })
            ).json.api_key;
            assert.ok(qKey);

            // Update monthly_quota=100 directly in PG before spinning two fresh instances (empty caches)
            await ephemeralPool.query("UPDATE tenants SET monthly_quota = 100 WHERE tenant_id = $1", [qTid]);
            await Promise.all([inst1.stop("SIGTERM"), inst2.stop("SIGTERM")]);
            inst1 = null;
            inst2 = null;

            const sharedEnv = {
                STORAGE_BACKEND: "postgres",
                DATABASE_URL: ephemeralUrl,
                RATE_LIMIT_MAX: "50000",
                TENANT_RPM_LIMIT: "10000",
            };
            [qInst1, qInst2] = await Promise.all([
                envCtx.spawnHttpServer(sharedEnv),
                envCtx.spawnHttpServer(sharedEnv),
            ]);

            const calls = await Promise.all(
                Array.from({ length: 200 }, (_, i) => {
                    const target = i % 2 === 0 ? qInst1! : qInst2!;
                    return envCtx.callMcp(target.baseUrl, qKey, "tools/call", {
                        name: "validate_tool_response",
                        arguments: { data: { multi: i } },
                    });
                })
            );

            const ok200 = calls.filter((r) => r.status === 200 && r.rpc?.result?.isError !== true).length;
            const quota429 = calls.filter(
                (r) => r.status === 429 && r.rpc?.reason === "monthly_quota_exceeded"
            ).length;
            const other = calls.filter((r) => r.status !== 200 && r.status !== 429).length;

            const monthKey = new Date().toISOString().slice(0, 7);
            const qRow = await ephemeralPool.query<{ count: number }>(
                "SELECT count FROM tenant_monthly_quotas WHERE tenant_id = $1 AND month_key = $2",
                [qTid, monthKey]
            );
            const dbCount = Number(qRow.rows[0]?.count ?? -1);
            const [u1, u2] = await Promise.all([
                envCtx.adminFetch(qInst1.baseUrl, `/admin/usage?tenant_id=${qTid}`),
                envCtx.adminFetch(qInst2.baseUrl, `/admin/usage?tenant_id=${qTid}`),
            ]);
            const u1Total = Number(u1.json?.total_calls ?? -1);
            const u2Total = Number(u2.json?.total_calls ?? -1);

            const pass =
                ok200 === 100 &&
                quota429 === 100 &&
                other === 0 &&
                dbCount === 100 &&
                u1Total === 100 &&
                u2Total === 100;

            recordAdversarialResult({
                suite: "11-postgres-multi-instance",
                id: "MULTI-PG-QUOTA-200",
                caseName: "200 parallel HTTP /mcp calls across 2 PG instances with monthly_quota=100",
                expected: "ok200=100, quota429=100, other=0, dbCount=100, usage1=100, usage2=100",
                observed: `ok200=${ok200}, quota429=${quota429}, other=${other}, dbCount=${dbCount}, usage1=${u1Total}, usage2=${u2Total}`,
                status: pass ? "PASS" : "FAIL",
                evidence: JSON.stringify({ ok200, quota429, other, dbCount, u1Total, u2Total }),
            });
            assert.equal(pass, true);
        });
    }
);
