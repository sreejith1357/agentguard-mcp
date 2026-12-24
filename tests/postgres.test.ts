/**
 * AgentGuard MCP — Unit Tests: Real PostgreSQL Repository SQL Execution
 *
 * Uses a mocked PgQueryExecutor to verify real parameterized SQL queries,
 * connection pooling health checks, recursive CTEs, and schema initialization.
 */

import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import {
    PostgresConnectionPool,
    PostgresCircuitBreakerRepository,
    PostgresBaselineRepository,
    PostgresCausalTraceRepository,
    PostgresControlPlaneRepository,
    type PgQueryExecutor,
} from "../src/repositories/postgresRepository.js";
import { RepositoryFactory } from "../src/repositories/factory.js";

describe("PostgreSQL Repository Implementation", () => {
    after(async () => {
        await RepositoryFactory.getInstance().close();
    });

    function createMockPool() {
        const queries: { text: string; values?: unknown[] }[] = [];
        const cbStore = new Map<string, any>();
        const baselineStore = new Map<string, any>();
        const obsStore: any[] = [];
        const cpStore: any[] = [];

        const executor: PgQueryExecutor = {
            async query(text: string, values: unknown[] = []) {
                queries.push({ text, values });

                if (text.trim() === "SELECT 1" || text.includes("CREATE TABLE IF NOT EXISTS")) {
                    return { rows: [{ ok: 1 }], rowCount: 1 };
                }

                // Circuit Breakers
                if (
                    text.includes("FROM circuit_breakers") &&
                    text.includes("WHERE tenant_id = $1 AND project_id = $2 AND name = $3")
                ) {
                    const row = cbStore.get(`${values[0]}:${values[1]}:${values[2]}`);
                    return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
                }
                if (text.includes("INSERT INTO circuit_breakers")) {
                    const [tid, pid, name, state, fc, sc, hos, lf, ls, oa, ho, le, lrt, ua] = values;
                    cbStore.set(`${tid}:${pid}:${name}`, {
                        tenant_id: tid,
                        project_id: pid,
                        name,
                        state,
                        failure_count: fc,
                        success_count: sc,
                        half_open_success_count: hos,
                        last_failure_at: lf,
                        last_success_at: ls,
                        opened_at: oa,
                        half_opened_at: ho,
                        last_error: le,
                        last_response_time_ms: lrt,
                        updated_at: ua,
                    });
                    return { rows: [], rowCount: 1 };
                }

                // Baselines
                if (text.includes("INSERT INTO metric_observations")) {
                    obsStore.push({
                        id: obsStore.length + 1,
                        tenant_id: values[0],
                        project_id: values[1],
                        metric_name: values[2],
                        value: values[3],
                        recorded_at: values[4],
                    });
                    return { rows: [], rowCount: 1 };
                }
                if (text.includes("SELECT COUNT(*)::int AS count") && text.includes("metric_observations")) {
                    const cnt = obsStore.filter(
                        (o) =>
                            o.tenant_id === values[0] &&
                            o.project_id === values[1] &&
                            o.metric_name === values[2]
                    ).length;
                    return { rows: [{ count: cnt }], rowCount: 1 };
                }
                if (text.includes("SELECT * FROM metric_baselines")) {
                    const row = baselineStore.get(`${values[0]}:${values[1]}:${values[2]}`);
                    return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
                }
                if (text.includes("INSERT INTO metric_baselines")) {
                    baselineStore.set(`${values[0]}:${values[1]}:${values[2]}`, {
                        tenant_id: values[0],
                        project_id: values[1],
                        metric_name: values[2],
                        ema_mean: values[3],
                        ema_variance: values[4],
                        observation_count: values[5],
                        status: values[6],
                        winsorized_count: values[7],
                        first_observed_at: values[8],
                        last_observed_at: values[9],
                        window_size: values[10],
                        updated_at: values[11],
                    });
                    return { rows: [], rowCount: 1 };
                }

                // Causal Trace Checkpoints
                if (text.includes("SELECT COUNT(*)::int AS count FROM session_checkpoints")) {
                    const cnt = cpStore.filter(
                        (c) =>
                            c.tenant_id === values[0] &&
                            c.project_id === values[1] &&
                            c.session_id === values[2]
                    ).length;
                    return { rows: [{ count: cnt }], rowCount: 1 };
                }
                if (text.includes("INSERT INTO session_checkpoints")) {
                    cpStore.push({
                        checkpoint_id: values[0],
                        tenant_id: values[1],
                        project_id: values[2],
                        session_id: values[3],
                        parent_checkpoint_id: values[4],
                        checkpoint_type: values[5],
                        tool_name: values[6],
                        status: values[7],
                        content: values[8],
                        metadata_json: values[9],
                        tags_json: values[10],
                        payload_json: values[11],
                        created_at: values[12],
                    });
                    return { rows: [], rowCount: 1 };
                }
                if (text.includes("WITH RECURSIVE lineage")) {
                    return { rows: cpStore, rowCount: cpStore.length };
                }

                return { rows: [], rowCount: 0 };
            },
        };

        return { pool: new PostgresConnectionPool("postgres://mock:5432/db", 10, executor), queries };
    }

    it("initializes schema and passes health check", async () => {
        const { pool, queries } = createMockPool();
        assert.equal(await pool.connect(), true);
        assert.equal(pool.isConnected(), true);
        assert.ok(queries.some((q) => q.text.includes("CREATE TABLE IF NOT EXISTS circuit_breakers")));

        const health = await pool.checkHealth();
        assert.equal(health.healthy, true);
        assert.equal(health.backend, "postgres");
        assert.equal(health.connection_pooled, true);
    });

    it("executes parameterized SQL for circuit breakers and baselines", async () => {
        const { pool, queries } = createMockPool();
        const cbRepo = new PostgresCircuitBreakerRepository(pool);

        await cbRepo.upsert(
            "stripe",
            { state: "OPEN", failure_count: 5, last_error: "502" },
            "default-tenant",
            "default-project"
        );
        cbRepo.clearCache();
        const fetched = await cbRepo.get("stripe", "default-tenant", "default-project");
        assert.equal(fetched?.state, "OPEN");
        assert.equal(fetched?.last_error, "502");
        assert.ok(queries.some((q) => q.text.includes("ON CONFLICT (tenant_id, project_id, name)")));

        const baseRepo = new PostgresBaselineRepository(pool);
        await baseRepo.recordObservation("api.ms", 45, "default-tenant", "default-project");
        await baseRepo.upsert(
            "api.ms",
            { ema_mean: 45, observation_count: 1, status: "learning" },
            "default-tenant",
            "default-project"
        );
        baseRepo.clearCache();
        const b = await baseRepo.get("api.ms", "default-tenant", "default-project");
        assert.equal(b?.ema_mean, 45);
        assert.equal(await baseRepo.getObservationCount("api.ms", "default-tenant", "default-project"), 1);
    });

    it("executes recursive CTE lineage queries on PostgresCausalTraceRepository", async () => {
        const { pool, queries } = createMockPool();
        const traceRepo = new PostgresCausalTraceRepository(pool);

        await traceRepo.append(
            "pg-sess",
            {
                id: "cp-1",
                checkpoint_type: "reasoning",
                content: "Root",
                created_at: "2026-01-01T00:00:00Z",
            },
            "default-tenant",
            "default-project"
        );
        await traceRepo.append(
            "pg-sess",
            {
                id: "cp-2",
                parent_checkpoint_id: "cp-1",
                checkpoint_type: "error",
                content: "Failed",
                created_at: "2026-01-01T00:01:00Z",
            },
            "default-tenant",
            "default-project"
        );

        const lineage = await traceRepo.getLineageForFailures(
            "pg-sess",
            ["cp-2"],
            "default-tenant",
            "default-project"
        );
        assert.equal(lineage.length, 2);
        assert.ok(queries.some((q) => q.text.includes("WITH RECURSIVE lineage")));
    });

    it("executes parameterized SQL across all control-plane operations (tenants, keys, rate limits, call logs, webhooks, audit, maintenance)", async () => {
        const queries: { text: string; values?: unknown[] }[] = [];
        const tenants = new Map<string, any>();
        const apiKeys = new Map<string, any>();
        const buckets = new Map<string, { window_start: number; count: number }>();
        const monthlyQuotas = new Map<string, number>();
        const callLogs: any[] = [];
        const webhooks = new Map<string, any>();
        const deliveries: any[] = [];
        const audits: any[] = [];

        const cpExecutor: PgQueryExecutor = {
            async query(text: string, values: unknown[] = []) {
                queries.push({ text, values });
                if (text.trim() === "SELECT 1" || text.includes("CREATE TABLE IF NOT EXISTS")) {
                    return { rows: [{ ok: 1 }], rowCount: 1 };
                }
                if (text.includes("INSERT INTO tenants")) {
                    const row = {
                        tenant_id: values[0],
                        name: values[1],
                        plan: values[2],
                        monthly_quota: values[3],
                        status: "active",
                        created_at: values[4],
                        email: values[5],
                        notes: values[6],
                    };
                    tenants.set(String(values[0]), row);
                    return { rows: [row], rowCount: 1 };
                }
                if (text.includes("SELECT * FROM tenants WHERE tenant_id = $1")) {
                    const row = tenants.get(String(values[0]));
                    return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
                }
                if (text.includes("INSERT INTO api_keys")) {
                    apiKeys.set(String(values[0]), {
                        id: values[0],
                        tenant_id: values[1],
                        key_hash: values[2],
                        prefix: values[3],
                        name: values[4],
                        is_active: true,
                        expires_at: values[5],
                        scopes_json: values[6],
                        created_at: values[7],
                        last_used_at: null,
                    });
                    return { rows: [], rowCount: 1 };
                }
                if (text.includes("FROM api_keys k") && text.includes("WHERE k.key_hash = $1")) {
                    const key = [...apiKeys.values()].find((k) => k.key_hash === values[0] && k.is_active);
                    const t = key ? tenants.get(key.tenant_id) : undefined;
                    if (!key || !t || t.status !== "active") return { rows: [], rowCount: 0 };
                    return {
                        rows: [
                            {
                                key_id: key.id,
                                tenant_id: key.tenant_id,
                                plan: t.plan,
                                monthly_quota: t.monthly_quota,
                                status: t.status,
                                expires_at: key.expires_at,
                                scopes_json: key.scopes_json,
                            },
                        ],
                        rowCount: 1,
                    };
                }
                if (text.includes("INSERT INTO rate_limit_buckets")) {
                    assert.match(
                        text,
                        /\$1::text\s*,\s*\$2::bigint\s*,\s*\$3::integer[\s\S]*<=\s*\$4::integer/,
                        "consumeRateLimitUnit must cast parameters explicitly for PostgreSQL SELECT ... WHERE inference"
                    );
                    const [tid, win, units, limit] = values as [string, number, number, number];
                    const existing = buckets.get(tid);
                    const cur = !existing || existing.window_start !== win ? 0 : existing.count;
                    if (cur + units > limit) return { rows: [], rowCount: 0 };
                    buckets.set(tid, { window_start: win, count: cur + units });
                    return { rows: [{ count: cur + units }], rowCount: 1 };
                }
                if (text.includes("SELECT window_start, count FROM rate_limit_buckets")) {
                    const row = buckets.get(String(values[0]));
                    return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
                }
                if (text.includes("INSERT INTO tenant_monthly_quotas")) {
                    const [tid, monthKey, units, quota] = values as [string, string, number, number];
                    const qKey = `${tid}:${monthKey}`;
                    const cur = monthlyQuotas.get(qKey) ?? 0;
                    if (cur + units > quota) return { rows: [], rowCount: 0 };
                    monthlyQuotas.set(qKey, cur + units);
                    return { rows: [{ count: cur + units }], rowCount: 1 };
                }
                if (text.includes("SELECT count FROM tenant_monthly_quotas")) {
                    const qKey = `${values[0]}:${values[1]}`;
                    const cur = monthlyQuotas.get(qKey);
                    return {
                        rows: cur !== undefined ? [{ count: cur }] : [],
                        rowCount: cur !== undefined ? 1 : 0,
                    };
                }
                if (text.includes("INSERT INTO call_log_hourly_rollup")) {
                    return { rows: [], rowCount: 1 };
                }
                if (text.includes("INSERT INTO call_logs")) {
                    callLogs.push({
                        id: callLogs.length + 1,
                        tenant_id: values[0],
                        project_id: values[1],
                        env: values[2],
                        tool_name: values[3],
                        success: values[4],
                        response_time_ms: values[5],
                        error_code: values[6],
                        called_at: values[7],
                        month_key: values[8],
                    });
                    return { rows: [], rowCount: 1 };
                }
                if (text.includes("SELECT COUNT(*)::int AS cnt FROM call_logs")) {
                    const cnt = callLogs.filter(
                        (c) => c.tenant_id === values[0] && c.month_key === values[1]
                    ).length;
                    return { rows: [{ cnt }], rowCount: 1 };
                }
                if (text.includes("INSERT INTO webhooks")) {
                    webhooks.set(String(values[0]), {
                        id: values[0],
                        tenant_id: values[1],
                        url: values[2],
                        secret: values[3],
                        events_json: values[4],
                        is_active: true,
                        created_at: values[5],
                    });
                    return { rows: [], rowCount: 1 };
                }
                if (text.includes("INSERT INTO webhook_deliveries")) {
                    deliveries.push({ id: values[0], webhook_id: values[1], tenant_id: values[2] });
                    return { rows: [], rowCount: 1 };
                }
                if (text.includes("INSERT INTO admin_audit_logs")) {
                    audits.push({ id: values[0], action: values[1], tenant_id: values[2] });
                    return { rows: [], rowCount: 1 };
                }
                if (text.includes("pg_try_advisory_lock")) {
                    return { rows: [{ locked: true } as any], rowCount: 1 };
                }
                if (text.includes("pg_advisory_unlock")) {
                    return { rows: [{ pg_advisory_unlock: true } as any], rowCount: 1 };
                }
                if (text.includes("DELETE FROM call_logs") && text.includes("called_at < $1")) {
                    return { rows: [], rowCount: callLogs.length };
                }
                if (text.includes("DELETE FROM tenants WHERE tenant_id = $1")) {
                    const existed = tenants.delete(String(values[0]));
                    return { rows: existed ? [{ tenant_id: values[0] }] : [], rowCount: existed ? 1 : 0 };
                }
                return { rows: [], rowCount: 0 };
            },
        };

        const pool = new PostgresConnectionPool("postgres://mock:5432/db", 10, cpExecutor);
        const cpRepo = new PostgresControlPlaneRepository(pool);
        const now = new Date().toISOString();

        const tenant = await cpRepo.upsertTenant({
            tenant_id: "pg-tenant",
            name: "Postgres Corp",
            plan: "pro",
            monthly_quota: 500000,
            created_at: now,
            email: null,
            notes: null,
        });
        assert.equal(tenant.tenant_id, "pg-tenant");

        await cpRepo.insertApiKey({
            id: "k-pg-1",
            tenant_id: "pg-tenant",
            key_hash: "hash_pg_1",
            prefix: "ag_live_pg...",
            name: "PG Key",
            expires_at: null,
            scopes_json: '["health_check"]',
            created_at: now,
        });
        const verified = await cpRepo.verifyApiKeyByHash("hash_pg_1");
        assert.equal(verified?.tenant_id, "pg-tenant");
        assert.equal(verified?.key_id, "k-pg-1");

        const winStart = Math.floor(Date.now() / 60000) * 60000;
        const rl1 = await cpRepo.consumeRateLimitUnit("pg-tenant", winStart, 2, 3);
        const rl2 = await cpRepo.consumeRateLimitUnit("pg-tenant", winStart, 2, 3);
        assert.equal(rl1.allowed, true);
        assert.equal(rl1.countAfter, 2);
        assert.equal(rl2.allowed, false);
        assert.equal(rl2.countAfter, 2);

        const q1 = await cpRepo.consumeMonthlyQuotaUnit("pg-tenant", now.slice(0, 7), 2, 3);
        const q2 = await cpRepo.consumeMonthlyQuotaUnit("pg-tenant", now.slice(0, 7), 2, 3);
        assert.deepEqual(q1, { allowed: true, countAfter: 2 });
        assert.deepEqual(q2, { allowed: false, countAfter: 2 });

        const prevMode = process.env.CALL_LOG_MODE;
        process.env.CALL_LOG_MODE = "full";
        try {
            await cpRepo.insertCallLog({
                tenant_id: "pg-tenant",
                project_id: "default-project",
                env: "production",
                tool_name: "health_check",
                success: true,
                response_time_ms: 15,
                error_code: null,
                called_at: now,
                month_key: now.slice(0, 7),
            });
            assert.equal(await cpRepo.getMonthlyCallCount("pg-tenant", now.slice(0, 7)), 1);
        } finally {
            if (prevMode === undefined) delete process.env.CALL_LOG_MODE;
            else process.env.CALL_LOG_MODE = prevMode;
        }

        await cpRepo.insertWebhook({
            id: "wh-pg-1",
            tenant_id: "pg-tenant",
            url: "https://hooks.example.com",
            secret: "whsec_pg",
            events_json: '["circuit.tripped"]',
            created_at: now,
        });
        await cpRepo.insertAdminAuditLog({
            id: "audit-pg-1",
            action: "CREATE_TENANT",
            tenant_id: "pg-tenant",
            details: "ok",
            ip_address: "127.0.0.1",
            created_at: now,
        });
        const maint = await cpRepo.runMaintenance({
            sessionCutoff: now,
            callLogCutoff: now,
            auditCutoff: now,
            rateBucketCutoffMs: Date.now(),
        });
        assert.equal(maint.deleted_call_logs, 1);
        assert.equal(await cpRepo.deleteTenantCascade("pg-tenant"), true);
        assert.ok(queries.some((q) => q.text.includes("INSERT INTO rate_limit_buckets")));

        // Verify factory switching accepts custom PostgresConnectionPool cleanly
        RepositoryFactory.getInstance().setBackend("postgres", pool);
        assert.equal(RepositoryFactory.getInstance().getBackend(), "postgres");
        RepositoryFactory.getInstance().setBackend("sqlite");
    });

    it("enforces bounded TTL L1 cache, UNION recursive CTE, and SQL LIMIT pushdown in Postgres repositories", async () => {
        const queries: { text: string; values?: unknown[] }[] = [];
        const cbStore = new Map<string, any>([
            [
                "t1:p1:svc",
                {
                    tenant_id: "t1",
                    project_id: "p1",
                    name: "svc",
                    state: "CLOSED",
                    failure_count: 0,
                    success_count: 1,
                    half_open_success_count: 0,
                    last_failure_at: null,
                    last_success_at: null,
                    opened_at: null,
                    half_opened_at: null,
                    last_error: null,
                    last_response_time_ms: null,
                    updated_at: new Date().toISOString(),
                },
            ],
        ]);
        const executor: PgQueryExecutor = {
            async query(text: string, values: unknown[] = []) {
                queries.push({ text, values });
                if (text.includes("FROM circuit_breakers")) {
                    const row = cbStore.get(`${values[0]}:${values[1]}:${values[2]}`);
                    return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
                }
                if (text.includes("SELECT COUNT(*)::int AS count FROM session_checkpoints")) {
                    return { rows: [{ count: 10 }], rowCount: 1 };
                }
                if (
                    text.includes("FROM session_checkpoints") &&
                    text.includes("ORDER BY created_at DESC LIMIT")
                ) {
                    return {
                        rows: [
                            {
                                checkpoint_id: "cp-2",
                                tenant_id: "t1",
                                project_id: "p1",
                                session_id: "s1",
                                parent_checkpoint_id: null,
                                checkpoint_type: "tool_call",
                                tool_name: null,
                                status: null,
                                content: "two",
                                metadata_json: null,
                                tags_json: null,
                                payload_json: null,
                                created_at: "2026-01-01T00:02:00Z",
                            },
                            {
                                checkpoint_id: "cp-1",
                                tenant_id: "t1",
                                project_id: "p1",
                                session_id: "s1",
                                parent_checkpoint_id: null,
                                checkpoint_type: "tool_call",
                                tool_name: null,
                                status: null,
                                content: "one",
                                metadata_json: null,
                                tags_json: null,
                                payload_json: null,
                                created_at: "2026-01-01T00:01:00Z",
                            },
                        ],
                        rowCount: 2,
                    };
                }
                return { rows: [], rowCount: 0 };
            },
        };

        const pool = new PostgresConnectionPool("postgres://mock:5432/db", 5, executor);
        const cbRepo = new PostgresCircuitBreakerRepository(pool);
        const origTtl = process.env.PG_L1_CACHE_TTL_MS;
        try {
            process.env.PG_L1_CACHE_TTL_MS = "0";
            await cbRepo.get("svc", "t1", "p1");
            await cbRepo.get("svc", "t1", "p1");
            assert.equal(queries.filter((q) => q.text.includes("FROM circuit_breakers")).length, 2);

            process.env.PG_L1_CACHE_TTL_MS = "5000";
            await cbRepo.get("svc", "t1", "p1");
            await cbRepo.get("svc", "t1", "p1");
            assert.equal(queries.filter((q) => q.text.includes("FROM circuit_breakers")).length, 3);
        } finally {
            if (origTtl === undefined) delete process.env.PG_L1_CACHE_TTL_MS;
            else process.env.PG_L1_CACHE_TTL_MS = origTtl;
        }

        const traceRepo = new PostgresCausalTraceRepository(pool);
        const hist = await traceRepo.queryHistory({
            session_id: "s1",
            limit: 2,
            tenant_id: "t1",
            project_id: "p1",
        });
        assert.equal(hist.totalFound, 10);
        assert.equal(hist.entries[0].id, "cp-1");
        assert.equal(hist.entries[1].id, "cp-2");
        assert.ok(queries.some((q) => q.text.includes("ORDER BY created_at DESC LIMIT")));

        await traceRepo.getLineageForFailures("s1", ["cp-2"], "t1", "p1");
        await traceRepo.getLineageForFailures("s1", ["cp-2"], "t2", "p1");
        const cteQueries = queries.filter((q) => q.text.includes("WITH RECURSIVE lineage"));
        assert.equal(cteQueries.length, 2);
        assert.ok(!cteQueries[0].text.includes("UNION ALL"));
        assert.match(
            cteQueries[0].text,
            /c\.tenant_id = \$1 AND c\.project_id = \$2 AND c\.session_id = \$3/
        );
        assert.deepEqual(cteQueries[0].values, ["t1", "p1", "s1", "cp-2"]);
        assert.deepEqual(cteQueries[1].values, ["t2", "p1", "s1", "cp-2"]);
    });

    it("enforces Postgres quota rollover, batch weights, RPM before quota, mid-month plan change, and >13mo cleanup", async (t) => {
        const monthlyQuotas = new Map<string, number>();
        const rpmBuckets = new Map<string, { window_start: number; count: number }>();
        const tenants = new Map<string, any>([
            [
                "pg-q",
                {
                    tenant_id: "pg-q",
                    name: "PG Quota",
                    plan: "free",
                    monthly_quota: 5,
                    status: "active",
                    created_at: "2026-12-01T00:00:00Z",
                    email: null,
                    notes: null,
                },
            ],
        ]);
        const maintenanceSql: { text: string; values?: unknown[] }[] = [];

        const exec: PgQueryExecutor = {
            async query<T extends import("pg").QueryResultRow = any>(
                text: string,
                values: unknown[] = []
            ): Promise<import("pg").QueryResult<T>> {
                if (text.includes("SELECT * FROM tenants WHERE tenant_id = $1")) {
                    const row = tenants.get(String(values[0]));
                    return { rows: row ? [row] : [], rowCount: row ? 1 : 0 };
                }
                if (text.includes("UPDATE tenants")) {
                    const [status, plan, monthly_quota, notes, email, tid] = values as [
                        string,
                        string,
                        number,
                        string | null,
                        string | null,
                        string,
                    ];
                    const row = tenants.get(tid);
                    if (!row) return { rows: [], rowCount: 0 };
                    Object.assign(row, { status, plan, monthly_quota, notes, email });
                    return { rows: [row], rowCount: 1 };
                }
                if (text.includes("INSERT INTO rate_limit_buckets")) {
                    assert.match(
                        text,
                        /\$1::text\s*,\s*\$2::bigint\s*,\s*\$3::integer[\s\S]*<=\s*\$4::integer/,
                        "consumeRateLimitUnit must cast parameters explicitly for PostgreSQL SELECT ... WHERE inference"
                    );
                    const [tid, win, units, limit] = values as [string, number, number, number];
                    const cur = rpmBuckets.get(tid)?.window_start === win ? rpmBuckets.get(tid)!.count : 0;
                    if (cur + units > limit) return { rows: [], rowCount: 0 };
                    rpmBuckets.set(tid, { window_start: win, count: cur + units });
                    return { rows: [{ count: cur + units }], rowCount: 1 };
                }
                if (text.includes("SELECT window_start, count FROM rate_limit_buckets")) {
                    const b = rpmBuckets.get(String(values[0]));
                    return { rows: b ? [b as any] : [], rowCount: b ? 1 : 0 };
                }
                if (text.includes("INSERT INTO tenant_monthly_quotas")) {
                    const [tid, mKey, units, quota] = values as [string, string, number, number];
                    const key = `${tid}:${mKey}`;
                    const cur = monthlyQuotas.get(key) ?? 0;
                    if (cur + units > quota) return { rows: [], rowCount: 0 };
                    monthlyQuotas.set(key, cur + units);
                    return { rows: [{ count: cur + units }], rowCount: 1 };
                }
                if (text.includes("SELECT count FROM tenant_monthly_quotas")) {
                    const cur = monthlyQuotas.get(`${values[0]}:${values[1]}`);
                    return {
                        rows: cur !== undefined ? [{ count: cur } as any] : [],
                        rowCount: cur !== undefined ? 1 : 0,
                    };
                }
                if (text.includes("pg_try_advisory_lock")) {
                    return { rows: [{ locked: true } as any], rowCount: 1 };
                }
                if (text.includes("pg_advisory_unlock")) {
                    return { rows: [{ pg_advisory_unlock: true } as any], rowCount: 1 };
                }
                if (text.includes("DELETE FROM tenant_monthly_quotas WHERE ctid IN")) {
                    maintenanceSql.push({ text, values });
                    const cutoff = String(values[0]);
                    let deleted = 0;
                    for (const k of [...monthlyQuotas.keys()]) {
                        const mk = k.split(":")[1];
                        if (mk < cutoff) {
                            monthlyQuotas.delete(k);
                            deleted += 1;
                        }
                    }
                    return { rows: [], rowCount: deleted };
                }
                return { rows: [], rowCount: 0 };
            },
        };

        const pool = new PostgresConnectionPool("postgres://mock:5432/db", 5, exec);
        const factory = RepositoryFactory.getInstance();
        const { checkTenantRateLimitAsync, clearRateLimitState } =
            await import("../src/utils/rateLimiter.js");
        const { updateTenantStatusAsync } = await import("../src/utils/apiKeyStore.js");
        const { runDatabaseMaintenance } = await import("../src/utils/maintenance.js");

        const prevRpm = process.env.TENANT_RPM_LIMIT;
        factory.setBackend("postgres", pool);
        clearRateLimitState();
        t.mock.timers.enable({ apis: ["Date"], now: Date.parse("2026-12-31T23:59:59.000Z") });
        try {
            process.env.TENANT_RPM_LIMIT = "4";

            // Batch of 3 units allowed
            assert.equal((await checkTenantRateLimitAsync("pg-q", 3)).allowed, true);
            assert.equal(monthlyQuotas.get("pg-q:2026-12"), 3);

            // RPM exceeded (3+2 > 4) must NOT burn monthly quota!
            const rpmHit = await checkTenantRateLimitAsync("pg-q", 2);
            assert.equal(rpmHit.allowed, false);
            assert.equal(rpmHit.reason, "per_minute_rate_exceeded");
            assert.equal(monthlyQuotas.get("pg-q:2026-12"), 3);

            // Plan upgrade mid-month unlocks higher quota immediately
            process.env.TENANT_RPM_LIMIT = "100";
            assert.equal((await checkTenantRateLimitAsync("pg-q", 3)).allowed, false); // 3+3 > 5
            await updateTenantStatusAsync({ tenant_id: "pg-q", plan: "pro" });
            assert.equal((await checkTenantRateLimitAsync("pg-q", 3)).allowed, true);
            assert.equal(monthlyQuotas.get("pg-q:2026-12"), 6);

            // Month rollover to 2027-01
            t.mock.timers.tick(2000);
            const jan = await checkTenantRateLimitAsync("pg-q", 1);
            assert.equal(jan.allowed, true);
            assert.equal(monthlyQuotas.get("pg-q:2027-01"), 1);

            // >13mo cleanup (current 2027-01 -> cutoff 2025-12 -> 2025-11 deleted, 2025-12 retained)
            monthlyQuotas.set("pg-q:2025-11", 50);
            monthlyQuotas.set("pg-q:2025-12", 75);
            const maint = await runDatabaseMaintenance();
            assert.equal(maint.deleted_quota_months, 1);
            assert.equal(monthlyQuotas.has("pg-q:2025-11"), false);
            assert.equal(monthlyQuotas.get("pg-q:2025-12"), 75);
            assert.ok(maintenanceSql.some((q) => q.text.includes("DELETE FROM tenant_monthly_quotas")));
        } finally {
            t.mock.timers.reset();
            if (prevRpm === undefined) delete process.env.TENANT_RPM_LIMIT;
            else process.env.TENANT_RPM_LIMIT = prevRpm;
            factory.setBackend("sqlite");
        }
    });

    it("rate_limit_buckets has no FK on tenants and supports __proto: protocol rows without FK conflicts", async () => {
        const fs = await import("node:fs");
        const pgRepoSrc = fs.readFileSync("src/repositories/postgresRepository.ts", "utf8");

        // 1. Verify DDL in Postgres schema has NO REFERENCES tenants FK on rate_limit_buckets
        const ddlMatch = pgRepoSrc.match(/CREATE TABLE IF NOT EXISTS rate_limit_buckets\s*\(([\s\S]*?)\);/i);
        assert.ok(ddlMatch, "Expected rate_limit_buckets DDL in postgresRepository.ts");
        assert.doesNotMatch(
            ddlMatch[1],
            /REFERENCES\s+tenants/i,
            "rate_limit_buckets.tenant_id must not have a REFERENCES tenants FK (stores __proto:<tenant_id> keys)"
        );
        assert.doesNotMatch(
            pgRepoSrc,
            /ALTER TABLE\s+rate_limit_buckets[\s\S]{0,200}FOREIGN KEY|ADD CONSTRAINT[\s\S]{0,120}rate_limit_buckets[\s\S]{0,120}REFERENCES/i,
            "No migration may attach a tenants FK onto rate_limit_buckets"
        );

        // 2. Simulate strict Postgres FK enforcement on FK tables while executing __proto: protocol RPM + cascade delete
        const buckets = new Map<string, { window_start: number; count: number }>();
        const knownTenants = new Set<string>(); // empty -> '__proto:pg-proto' is NOT in tenants!
        const fkEnforcingExec: PgQueryExecutor = {
            async query<T extends import("pg").QueryResultRow = any>(
                text: string,
                values: unknown[] = []
            ): Promise<import("pg").QueryResult<T>> {
                if (text.includes("INSERT INTO rate_limit_buckets")) {
                    assert.match(
                        text,
                        /\$1::text\s*,\s*\$2::bigint\s*,\s*\$3::integer[\s\S]*<=\s*\$4::integer/,
                        "consumeRateLimitUnit must cast parameters explicitly for PostgreSQL SELECT ... WHERE inference"
                    );
                    const [tid, win, units, limit] = values as [string, number, number, number];
                    // If rate_limit_buckets had an FK to tenants, inserting __proto:<tid> would throw 23503!
                    const cur = buckets.get(tid)?.window_start === win ? buckets.get(tid)!.count : 0;
                    if (cur + units > limit) return { rows: [], rowCount: 0 };
                    buckets.set(tid, { window_start: win, count: cur + units });
                    return { rows: [{ count: cur + units }], rowCount: 1 };
                }
                if (text.includes("INSERT INTO tenant_monthly_quotas")) {
                    const [tid] = values as [string];
                    if (!knownTenants.has(tid)) {
                        const fkErr = new Error("insert or update on table violates foreign key constraint");
                        (fkErr as any).code = "23503";
                        throw fkErr;
                    }
                }
                if (text.includes("DELETE FROM rate_limit_buckets WHERE tenant_id IN")) {
                    const [t1, t2, prefix] = values as [string, string, string];
                    const likePrefix = prefix.replace(/%$/, "");
                    for (const k of [...buckets.keys()]) {
                        if (k === t1 || k === t2 || k.startsWith(likePrefix)) {
                            buckets.delete(k);
                        }
                    }
                    return { rows: [], rowCount: 1 };
                }
                return { rows: [], rowCount: 0 };
            },
        };

        const pool = new PostgresConnectionPool("postgres://mock:5432/db", 5, fkEnforcingExec);
        (pool as any).connected = true;
        const factory = RepositoryFactory.getInstance();
        const { checkTenantProtocolRateLimitAsync, clearRateLimitState } =
            await import("../src/utils/rateLimiter.js");
        const { PostgresControlPlaneRepository } = await import("../src/repositories/postgresRepository.js");

        factory.setBackend("postgres", pool);
        clearRateLimitState();
        try {
            const protoRes = await checkTenantProtocolRateLimitAsync("pg-proto-missing-row", 2);
            assert.equal(protoRes.allowed, true);
            assert.equal(buckets.has("__proto:pg-proto-missing-row"), true);
            assert.equal(buckets.get("__proto:pg-proto-missing-row")?.count, 2);

            const cpRepo = new PostgresControlPlaneRepository(pool);
            await cpRepo.deleteTenantCascade("pg-proto-missing-row");
            assert.equal(buckets.has("__proto:pg-proto-missing-row"), false);
        } finally {
            factory.setBackend("sqlite");
        }
    });

    it("does not re-connect an active pg.PoolClient when running webhook secret migrations or rotations", async () => {
        const { migrateWebhookSecretsPostgres, rotateWebhookSecretsPostgres, decryptWebhookSecret } =
            await import("../src/utils/webhookCrypto.js");
        const prevKek = process.env.AGENTGUARD_WEBHOOK_KEK;
        const oldKek = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        const newKek = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        process.env.AGENTGUARD_WEBHOOK_KEK = oldKek;

        const storedRows = [{ id: "wh-pg-client-1", secret: "whsec_plain_pg_client_secret" }];
        const activePoolClient = {
            connect() {
                throw new Error("Client has already been connected. You cannot reuse a client.");
            },
            release() {
                // pg.PoolClient exposes release(); migrate/rotate must treat this as an already-open client
            },
            async query(text: string, values: unknown[] = []) {
                if (text.includes("SELECT id, secret FROM webhooks")) {
                    return {
                        rows: storedRows.map((r) => ({ ...r })),
                        rowCount: storedRows.length,
                    };
                }
                if (text.includes("UPDATE webhooks SET secret = $1 WHERE id = $2")) {
                    const row = storedRows.find((r) => r.id === values[1]);
                    if (row) row.secret = String(values[0]);
                    return { rows: [], rowCount: 1 };
                }
                return { rows: [], rowCount: 0 };
            },
        };

        try {
            const migrated = await migrateWebhookSecretsPostgres(activePoolClient);
            assert.equal(migrated, 1);
            assert.equal(storedRows[0].secret.startsWith("enc:v2:"), true);

            const rotated = await rotateWebhookSecretsPostgres(activePoolClient, newKek, oldKek);
            assert.equal(rotated, 1);
            process.env.AGENTGUARD_WEBHOOK_KEK = newKek;
            assert.equal(
                decryptWebhookSecret(storedRows[0].secret, "wh-pg-client-1"),
                "whsec_plain_pg_client_secret"
            );
        } finally {
            if (prevKek === undefined) {
                delete process.env.AGENTGUARD_WEBHOOK_KEK;
            } else {
                process.env.AGENTGUARD_WEBHOOK_KEK = prevKek;
            }
        }
    });
});
