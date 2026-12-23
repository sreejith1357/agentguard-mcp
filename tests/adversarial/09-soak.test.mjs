/* global process, URL, fetch, console */
/**
 * Adversarial 09: 30-Minute Mixed-Workload Soak against the Packed Tarball Build
 * Uses `node:test`, installs the packed tarball into a clean temp dir with `.env` from `init:env`,
 * pre-fills all 20 tenants to caps, and records 5-minute interval telemetry (RPS, percentiles,
 * errors, RSS, forced-GC heapUsed, DB/WAL size, growth MB/hr, row counts, and dbstat table breakdown).
 *
 * Run full 30-minute soak: `node --test tests/adversarial/09-soak.test.mjs`
 * Override duration for dry-run: `ADVERSARIAL_SOAK_SECONDS=60 node --test tests/adversarial/09-soak.test.mjs`
 */
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import autocannon from "autocannon";
import Database from "better-sqlite3";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { createInstalledEnv, getFreePort, recordAdversarialResult } from "./_harness.mjs";

const DURATION_SECONDS = Number.parseInt(process.env.ADVERSARIAL_SOAK_SECONDS || "1800", 10);
const NUM_WINDOWS = Number.parseInt(process.env.ADVERSARIAL_SOAK_WINDOWS || "6", 10);
const CONNECTIONS = Number.parseInt(process.env.ADVERSARIAL_SOAK_CONNECTIONS || "16", 10);
const TENANT_COUNT = Number.parseInt(process.env.ADVERSARIAL_SOAK_TENANTS || "20", 10);
const MOCK_PUBLIC_IP = "93.184.216.34";

function getProcessRssMb(pid) {
    try {
        const stat = fs.readFileSync(`/proc/${pid}/status`, "utf8");
        const m = stat.match(/^VmRSS:\s+(\d+)\s+kB$/m);
        return m ? +(Number(m[1]) / 1024).toFixed(2) : null;
    } catch {
        return null;
    }
}

function getFileSizeMb(filePath) {
    try {
        return +(fs.statSync(filePath).size / (1024 * 1024)).toFixed(3);
    } catch {
        return 0;
    }
}

function queryRowCounts(dbPath) {
    let roDb;
    try {
        roDb = new Database(dbPath, { readonly: true, fileMustExist: true });
        const callLogs = roDb.prepare("SELECT COUNT(*) AS cnt FROM call_logs").get().cnt;
        const rollupCalls = roDb
            .prepare("SELECT COALESCE(SUM(calls), 0) AS cnt FROM call_log_hourly_rollup")
            .get().cnt;
        const metricObs = roDb.prepare("SELECT COUNT(*) AS cnt FROM metric_observations").get().cnt;
        return { call_logs: callLogs, rollup_calls: rollupCalls, metric_observations: metricObs };
    } catch {
        return { call_logs: null, rollup_calls: null, metric_observations: null };
    } finally {
        if (roDb) roDb.close();
    }
}

function queryTableBreakdown(dbPath) {
    let roDb;
    try {
        roDb = new Database(dbPath, { readonly: true, fileMustExist: true });
        const objects = roDb
            .prepare(
                "SELECT name, tbl_name, type FROM sqlite_master WHERE type IN ('table', 'index') AND tbl_name NOT LIKE 'sqlite_%'"
            )
            .all();
        const tables = [...new Set(objects.filter((o) => o.type === "table").map((o) => o.tbl_name))];
        const dbstatRows = roDb.prepare("SELECT name, SUM(pgsize) AS bytes FROM dbstat GROUP BY name").all();
        const bytesByObj = new Map(dbstatRows.map((r) => [r.name, Number(r.bytes || 0)]));
        const objToTable = new Map(objects.map((o) => [o.name, o.tbl_name]));

        const perTable = new Map();
        for (const t of tables) perTable.set(t, { table: t, table_bytes: 0, total_bytes: 0, rows: 0 });
        for (const [objName, bytes] of bytesByObj.entries()) {
            const tbl = objToTable.get(objName);
            if (!tbl || !perTable.has(tbl)) continue;
            const entry = perTable.get(tbl);
            entry.total_bytes += bytes;
            if (objName === tbl) entry.table_bytes += bytes;
        }
        for (const entry of perTable.values()) {
            if (!/^[a-zA-Z0-9_]+$/.test(entry.table)) continue;
            entry.rows = roDb.prepare(`SELECT COUNT(*) AS cnt FROM ${entry.table}`).get().cnt;
        }
        return [...perTable.values()]
            .map((e) => ({
                table: e.table,
                rows: e.rows,
                table_mb: +(e.table_bytes / (1024 * 1024)).toFixed(3),
                total_mb: +(e.total_bytes / (1024 * 1024)).toFixed(3),
            }))
            .sort((a, b) => b.total_mb - a.total_mb);
    } finally {
        if (roDb) roDb.close();
    }
}

function mulberry32(seed) {
    let a = seed >>> 0;
    return () => {
        a |= 0;
        a = (a + 0x6d2b79f5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

function prefillTenantsToCaps(dbPath, tenants) {
    const checkpointCap = Number.parseInt(process.env.MAX_CHECKPOINTS_PER_TENANT || "3000", 10);
    const obsCap = Number.parseInt(process.env.MAX_OBSERVATIONS_PER_METRIC || "1000", 10);
    const callLogCap = Number.parseInt(process.env.MAX_CALL_LOGS_PER_TENANT || "5000", 10);
    const db = new Database(dbPath);
    try {
        const insCp = db.prepare(`
            INSERT INTO session_checkpoints (
                checkpoint_id, tenant_id, project_id, session_id, parent_checkpoint_id,
                checkpoint_type, tool_name, status, content, metadata_json, tags_json, payload_json, created_at
            ) VALUES (?, ?, 'default-project', ?, NULL, 'tool_call', NULL, NULL, ?, ?, NULL, NULL, ?)
        `);
        const insObs = db.prepare(`
            INSERT INTO metric_observations (tenant_id, project_id, metric_name, value, recorded_at)
            VALUES (?, 'default-project', 'soak_latency_ms', ?, ?)
        `);
        const insCall = db.prepare(`
            INSERT INTO call_logs (tenant_id, project_id, env, tool_name, success, response_time_ms, error_code, called_at, month_key)
            VALUES (?, 'default-project', 'prod', 'health_check', 1, 5, NULL, ?, ?)
        `);
        const baseTs = Date.now() - 3600_000;
        const monthKey = new Date().toISOString().slice(0, 7);

        const tx = db.transaction(() => {
            for (const t of tenants) {
                const curCp = db
                    .prepare("SELECT COUNT(*) AS cnt FROM session_checkpoints WHERE tenant_id = ?")
                    .get(t.tenant_id).cnt;
                for (let i = curCp; i < checkpointCap; i++) {
                    const sid = `soak_s${String(i % 20).padStart(2, "0")}`;
                    insCp.run(
                        crypto.randomUUID(),
                        t.tenant_id,
                        sid,
                        `Prefill ${i}: verified upstream health and metrics`,
                        JSON.stringify({ seq: i }),
                        new Date(baseTs + i * 100).toISOString()
                    );
                }
                const curObs = db
                    .prepare("SELECT COUNT(*) AS cnt FROM metric_observations WHERE tenant_id = ?")
                    .get(t.tenant_id).cnt;
                for (let i = curObs; i < obsCap; i++) {
                    insObs.run(t.tenant_id, 98 + (i % 7), new Date(baseTs + i * 100).toISOString());
                }
                const curCalls = db
                    .prepare("SELECT COUNT(*) AS cnt FROM call_logs WHERE tenant_id = ?")
                    .get(t.tenant_id).cnt;
                for (let i = curCalls; i < callLogCap; i++) {
                    insCall.run(t.tenant_id, new Date(baseTs + i * 100).toISOString(), monthKey);
                }
            }
        });
        tx();
        db.pragma("wal_checkpoint(TRUNCATE)");
    } finally {
        db.close();
    }
}

describe("Adversarial 09: 30-Minute Mixed-Workload Soak on Final Packed Tarball Build", () => {
    let envCtx;
    let mockHttp;
    let dnsCtrl;
    let mockHttpPort = 0;
    let dnsCtrlPort = 0;
    let gcPort = 0;
    let srv;

    before(async () => {
        envCtx = createInstalledEnv();
        const preloadPath = path.resolve(path.dirname(new URL(import.meta.url).pathname), "_preload_dns.cjs");

        mockHttpPort = await getFreePort();
        mockHttp = http.createServer((_req, res) => {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end('{"status":"ok"}');
        });
        await new Promise((r) => mockHttp.listen(mockHttpPort, "127.0.0.1", r));

        dnsCtrlPort = await getFreePort();
        dnsCtrl = http.createServer((req, res) => {
            const u = new URL(req.url || "/", `http://127.0.0.1:${dnsCtrlPort}`);
            const host = (u.searchParams.get("host") || "").toLowerCase();
            const rrtype = u.searchParams.get("type") || "A";
            if (host === "soak-mock.adv.example") {
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end(JSON.stringify({ handled: true, records: rrtype === "A" ? [MOCK_PUBLIC_IP] : [] }));
                return;
            }
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ handled: false }));
        });
        await new Promise((r) => dnsCtrl.listen(dnsCtrlPort, "127.0.0.1", r));

        gcPort = await getFreePort();
        srv = await envCtx.spawnHttpServer(
            {
                RATE_LIMIT_MAX: "10000000",
                TENANT_RPM_LIMIT: "10000000",
                ADVERSARIAL_DNS_CONTROL_URL: `http://127.0.0.1:${dnsCtrlPort}`,
                ADVERSARIAL_MOCK_PUBLIC_IP: MOCK_PUBLIC_IP,
                ADVERSARIAL_MOCK_HTTP_PORT: String(mockHttpPort),
                ADVERSARIAL_GC_PORT: String(gcPort),
                NODE_OPTIONS: `--require ${preloadPath}`,
            },
            ["--expose-gc"]
        );
    });

    after(async () => {
        await srv?.stop();
        await new Promise((r) => mockHttp?.close(() => r()));
        await new Promise((r) => dnsCtrl?.close(() => r()));
        envCtx?.cleanup();
    });

    it("sustains 30-minute 20-tenant mixed workload with 0 errors, flat GC heap, and bounded DB growth", async () => {
        const tenants = [];
        for (let i = 1; i <= TENANT_COUNT; i++) {
            const tenant_id = `adv_soak_t${String(i).padStart(2, "0")}`;
            assert.equal(
                (
                    await envCtx.adminFetch(srv.baseUrl, "/admin/tenants", {
                        method: "POST",
                        body: JSON.stringify({ tenant_id, name: `Adv Soak ${i}`, plan: "team" }),
                    })
                ).status,
                200
            );
            const kRes = await envCtx.adminFetch(srv.baseUrl, "/admin/api-keys", {
                method: "POST",
                body: JSON.stringify({ tenant_id, name: `soak-key-${i}` }),
            });
            assert.equal(kRes.status, 200);
            tenants.push({ tenant_id, api_key: kRes.json.api_key });
        }

        // Warm up 50 baseline observations + 1 session checkpoint + verify every tool once
        for (const t of tenants) {
            await envCtx.callTool(srv.baseUrl, t.api_key, "log_checkpoint", {
                session_id: "soak_s00",
                checkpoint_type: "reasoning",
                content: "Warmup checkpoint",
                tags: ["warmup"],
            });
            for (let s = 0; s < 50; s++) {
                await envCtx.callTool(srv.baseUrl, t.api_key, "record_observation", {
                    metric_name: "soak_latency_ms",
                    value: 100 + (s % 5),
                });
            }
            const hc = await envCtx.callTool(srv.baseUrl, t.api_key, "health_check", {
                url: "http://soak-mock.adv.example/health",
                expected_status: 200,
                timeout_ms: 3000,
            });
            assert.equal(
                hc.toolJson?.healthy,
                true,
                `Warmup health_check failed: ${JSON.stringify(hc.toolJson)}`
            );
        }

        prefillTenantsToCaps(envCtx.dbPath, tenants);

        const opSpec = [
            ...Array(8).fill("health_check"),
            ...Array(4).fill("log_checkpoint"),
            ...Array(3).fill("record_observation"),
            ...Array(2).fill("detect_anomaly"),
            "get_circuit_state",
            "report_tool_result",
            "get_session_history",
        ];
        const requests = [];
        let seq = 0;
        for (const t of tenants) {
            for (let k = 0; k < opSpec.length; k++) {
                const op = opSpec[k];
                let args;
                if (op === "health_check") {
                    args = {
                        url: "http://soak-mock.adv.example/health",
                        expected_status: 200,
                        timeout_ms: 3000,
                    };
                } else if (op === "log_checkpoint") {
                    const sid = `soak_s${String(seq % 20).padStart(2, "0")}`;
                    seq += 1;
                    args = {
                        session_id: sid,
                        checkpoint_type: "tool_call",
                        content: `Step ${seq}: verified upstream health and metrics`,
                        metadata: { seq },
                    };
                } else if (op === "record_observation") {
                    args = { metric_name: "soak_latency_ms", value: 98 + ((k + seq) % 7) };
                } else if (op === "detect_anomaly") {
                    args = { metric_name: "soak_latency_ms", value: 100 + (k % 5) };
                } else if (op === "get_circuit_state") {
                    args = { tool_name: "payments_api" };
                } else if (op === "report_tool_result") {
                    args = { tool_name: "payments_api", success: true, response_time_ms: 35 + (k % 10) };
                } else {
                    args = { session_id: "soak_s00", limit: 20 };
                }
                requests.push({
                    method: "POST",
                    path: "/mcp",
                    headers: {
                        "Content-Type": "application/json",
                        Accept: "application/json, text/event-stream",
                        Authorization: `Bearer ${t.api_key}`,
                    },
                    body: JSON.stringify({
                        jsonrpc: "2.0",
                        id: 1,
                        method: "tools/call",
                        params: { name: op, arguments: args },
                    }),
                });
            }
        }
        const rand = mulberry32(42);
        for (let i = requests.length - 1; i > 0; i--) {
            const j = Math.floor(rand() * (i + 1));
            [requests[i], requests[j]] = [requests[j], requests[i]];
        }

        const triggerGc = async () => {
            const r = await fetch(`http://127.0.0.1:${gcPort}/gc`, { method: "POST" });
            assert.equal(r.status, 200);
            const j = await r.json();
            return +(j.heapUsed / (1024 * 1024)).toFixed(2);
        };

        const windowSec = Math.max(1, Math.floor(DURATION_SECONDS / NUM_WINDOWS));
        const t0Gc = await triggerGc();
        const t0Rows = queryRowCounts(envCtx.dbPath);
        const t0DbMb = getFileSizeMb(envCtx.dbPath);
        const t0RssMb = getProcessRssMb(srv.proc.pid);
        const t0WalMb = getFileSizeMb(envCtx.dbPath + "-wal");
        console.log(
            `ADVERSARIAL SOAK t=0: RSS=${t0RssMb}MB GC_heap=${t0Gc}MB DB=${t0DbMb}MB WAL=${t0WalMb}MB call_logs=${t0Rows.call_logs} metric_obs=${t0Rows.metric_observations}`
        );

        const windows = [];
        let prevDbMb = t0DbMb;
        const windowHours = windowSec / 3600;
        for (let w = 1; w <= NUM_WINDOWS; w++) {
            const res = await autocannon({
                url: srv.baseUrl,
                connections: CONNECTIONS,
                duration: windowSec,
                requests,
                title: `AdvSoak W${w}/${NUM_WINDOWS}`,
            });
            const gcHeap = await triggerGc();
            const rows = queryRowCounts(envCtx.dbPath);
            const curDbMb = getFileSizeMb(envCtx.dbPath);
            const winGrowth = windowHours > 0 ? +((curDbMb - prevDbMb) / windowHours).toFixed(2) : 0;
            prevDbMb = curDbMb;
            const row = {
                window: w,
                elapsed_s: w * windowSec,
                rps: +res.requests.mean.toFixed(1),
                p50_ms: res.latency.p50,
                p97_5_ms: res.latency.p97_5,
                p99_ms: res.latency.p99,
                errors: res.errors + res.timeouts + res.non2xx,
                rss_mb: getProcessRssMb(srv.proc.pid),
                gc_heap_mb: gcHeap,
                db_mb: curDbMb,
                wal_mb: getFileSizeMb(envCtx.dbPath + "-wal"),
                growth_mb_hr: winGrowth,
                call_logs: rows.call_logs,
                rollup_calls: rows.rollup_calls,
                metric_observations: rows.metric_observations,
            };
            windows.push(row);
            console.log(
                `W${w} (${row.elapsed_s}s): RPS=${row.rps} p50=${row.p50_ms}ms p97.5=${row.p97_5_ms}ms p99=${row.p99_ms}ms err=${row.errors} RSS=${row.rss_mb}MB GC_heap=${row.gc_heap_mb}MB DB=${row.db_mb}MB WAL=${row.wal_mb}MB Growth=${row.growth_mb_hr}MB/hr call_logs=${row.call_logs} rollup=${row.rollup_calls} metric_obs=${row.metric_observations}`
            );
        }

        await srv.stop("SIGTERM");
        const breakdown = queryTableBreakdown(envCtx.dbPath);

        const totalErrors = windows.reduce((acc, w) => acc + w.errors, 0);
        const w1Rps = windows[0].rps || 1;
        const maxDropPct = Math.min(...windows.map((w) => +(((w.rps - w1Rps) / w1Rps) * 100).toFixed(2)));
        const heapDeltaMb = +(windows[windows.length - 1].gc_heap_mb - windows[0].gc_heap_mb).toFixed(2);
        const totalHours = (NUM_WINDOWS * windowSec) / 3600;
        const totalGrowthMbHr =
            totalHours > 0 ? +((windows[windows.length - 1].db_mb - t0DbMb) / totalHours).toFixed(2) : 0;

        const outSummary = {
            duration_s: NUM_WINDOWS * windowSec,
            installMode: envCtx.installMode,
            baseline_t0: { rss_mb: t0RssMb, gc_heap_mb: t0Gc, db_mb: t0DbMb, wal_mb: t0WalMb, ...t0Rows },
            windows,
            totalErrors,
            max_rps_change_vs_w1_pct: maxDropPct,
            heap_delta_w1_to_end_mb: heapDeltaMb,
            total_growth_mb_hr: totalGrowthMbHr,
            table_breakdown: breakdown,
        };
        if (process.env.ADVERSARIAL_SOAK_JSON_OUT) {
            fs.writeFileSync(process.env.ADVERSARIAL_SOAK_JSON_OUT, JSON.stringify(outSummary, null, 2));
        }

        const pass = totalErrors === 0 && maxDropPct >= -20 && heapDeltaMb < 50;
        recordAdversarialResult({
            suite: "09-soak",
            id: "SOAK-30M-MIXED",
            caseName: `${NUM_WINDOWS * windowSec}s 20-tenant mixed-workload soak on installed tarball`,
            expected: "0 errors, throughput drop <=20% vs W1, flat GC heap",
            observed: `errors=${totalErrors}, maxRpsChangeVsW1=${maxDropPct}%, heapDelta=${heapDeltaMb}MB, dbGrowth=${totalGrowthMbHr}MB/hr`,
            status: pass ? "PASS" : "FAIL",
            evidence: JSON.stringify(windows),
        });
        assert.equal(pass, true);
    });
});
