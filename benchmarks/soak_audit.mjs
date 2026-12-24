/**
 * AgentGuard MCP — 30-Minute Mixed-Workload Soak & Percentile Load Test Harness (autocannon)
 *
 * Usage:
 *   npm run build && node benchmarks/soak_audit.mjs
 *
 * Environment variables:
 *   WORKLOAD          "mixed" (default: 40/20/15/10/10/5 across 20 tenants) | "detect_anomaly"
 *   DURATION_SECONDS  Total test duration across all windows (default: 1800 = 30 minutes)
 *   WINDOWS           Number of measurement intervals (default: 6 -> 5m ticks at 1800s)
 *   CONNECTIONS       Concurrent autocannon connections (default: 16)
 *   TENANT_COUNT      Number of tenants for mixed workload (default: 20)
 */

import autocannon from "autocannon";
import Database from "better-sqlite3";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";

const WORKLOAD = (process.env.WORKLOAD || "mixed").trim();
const DURATION_SECONDS = Number.parseInt(process.env.DURATION_SECONDS || "1800", 10);
const NUM_WINDOWS = Number.parseInt(process.env.WINDOWS || "6", 10);
const CONNECTIONS = Number.parseInt(process.env.CONNECTIONS || "16", 10);
const TENANT_COUNT = Number.parseInt(process.env.TENANT_COUNT || "20", 10);
const PREFILL_CAPS = (process.env.PREFILL_CAPS || "true").trim().toLowerCase() !== "false";

function getFreePort() {
    return new Promise((resolve, reject) => {
        const s = net.createServer();
        s.listen(0, "127.0.0.1", () => {
            const addr = s.address();
            s.close(() => resolve(addr.port));
        });
        s.on("error", reject);
    });
}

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
        const rollupCalls = roDb.prepare("SELECT COALESCE(SUM(calls), 0) AS cnt FROM call_log_hourly_rollup").get().cnt;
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
            .prepare("SELECT name, tbl_name, type FROM sqlite_master WHERE type IN ('table', 'index') AND tbl_name NOT LIKE 'sqlite_%'")
            .all();
        const tables = [...new Set(objects.filter((o) => o.type === "table").map((o) => o.tbl_name))];
        const dbstatRows = roDb.prepare("SELECT name, SUM(pgsize) AS bytes FROM dbstat GROUP BY name").all();
        const bytesByObj = new Map(dbstatRows.map((r) => [r.name, Number(r.bytes || 0)]));
        const objToTable = new Map(objects.map((o) => [o.name, o.tbl_name]));

        const perTable = new Map();
        for (const t of tables) {
            perTable.set(t, { table: t, table_bytes: 0, total_bytes: 0, rows: 0 });
        }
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

async function triggerGcProbe(gcPort) {
    const res = await fetch(`http://127.0.0.1:${gcPort}/gc`, { method: "POST" });
    if (!res.ok) throw new Error(`GC probe returned ${res.status}`);
    const data = await res.json();
    return {
        heap_used_mb: +(data.heapUsed / (1024 * 1024)).toFixed(2),
        rss_node_mb: +(data.rss / (1024 * 1024)).toFixed(2),
    };
}

async function waitForHealth(baseUrl, timeoutMs = 10000) {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
        try {
            const res = await fetch(`${baseUrl}/health`);
            if (res.ok) return;
        } catch {
            // retry
        }
        await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`Server did not become healthy at ${baseUrl}/health within ${timeoutMs}ms`);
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

async function callMcpTool(baseUrl, apiKey, toolName, args) {
    const res = await fetch(`${baseUrl}/mcp`, {
        method: "POST",
        headers: {
            "Content-Type": "application/json",
            Accept: "application/json, text/event-stream",
            Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: { name: toolName, arguments: args },
        }),
    });
    if (res.status !== 200) {
        throw new Error(`MCP HTTP ${res.status} for ${toolName}: ${await res.text()}`);
    }
    const text = await res.text();
    let payload;
    const dataLine = text.split("\n").find((l) => l.startsWith("data: "));
    if (dataLine) {
        payload = JSON.parse(dataLine.slice(6));
    } else {
        payload = JSON.parse(text);
    }
    if (payload.error || payload.result?.isError) {
        throw new Error(`Tool ${toolName} error: ${JSON.stringify(payload)}`);
    }
    return payload;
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
                const curCp = db.prepare("SELECT COUNT(*) AS cnt FROM session_checkpoints WHERE tenant_id = ?").get(t.tenant_id).cnt;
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

                const curObs = db.prepare("SELECT COUNT(*) AS cnt FROM metric_observations WHERE tenant_id = ?").get(t.tenant_id).cnt;
                for (let i = curObs; i < obsCap; i++) {
                    insObs.run(t.tenant_id, 98 + (i % 7), new Date(baseTs + i * 100).toISOString());
                }

                const curCalls = db.prepare("SELECT COUNT(*) AS cnt FROM call_logs WHERE tenant_id = ?").get(t.tenant_id).cnt;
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

async function provisionTenantsAndWarmup(baseUrl, adminKey, count) {
    const tenants = [];
    for (let i = 1; i <= count; i++) {
        const tenantId = `soak_t${String(i).padStart(2, "0")}`;
        const tRes = await fetch(`${baseUrl}/admin/tenants`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${adminKey}`,
            },
            body: JSON.stringify({
                tenant_id: tenantId,
                name: `Soak Tenant ${i}`,
                plan: "team",
            }),
        });
        if (!tRes.ok) {
            throw new Error(`Failed creating tenant ${tenantId}: ${tRes.status} ${await tRes.text()}`);
        }

        const kRes = await fetch(`${baseUrl}/admin/api-keys`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${adminKey}`,
            },
            body: JSON.stringify({
                tenant_id: tenantId,
                name: `soak-key-${i}`,
            }),
        });
        if (!kRes.ok) {
            throw new Error(`Failed creating key for ${tenantId}: ${kRes.status} ${await kRes.text()}`);
        }
        const keyJson = await kRes.json();
        tenants.push({ tenant_id: tenantId, api_key: keyJson.api_key });
    }

    // Seed baseline (50 samples -> active status) + 1 session checkpoint per tenant
    for (let i = 0; i < tenants.length; i++) {
        const { api_key } = tenants[i];
        await callMcpTool(baseUrl, api_key, "log_checkpoint", {
            session_id: "soak_s00",
            checkpoint_type: "reasoning",
            content: "Initial warmup checkpoint for get_session_history",
            tags: ["warmup"],
        });
        for (let s = 0; s < 50; s++) {
            await callMcpTool(baseUrl, api_key, "record_observation", {
                metric_name: "soak_latency_ms",
                value: 100 + (s % 5),
            });
        }
        // Preflight verify every tool in the mixed workload
        const hcRes = await callMcpTool(baseUrl, api_key, "health_check", {
            url: "http://soak-mock.example.com/health",
            expected_status: 200,
            timeout_ms: 3000,
        });
        const hcBody = JSON.parse(hcRes.result?.content?.[0]?.text || "{}");
        if (!hcBody.healthy) {
            throw new Error(`Preflight health_check was not healthy: ${JSON.stringify(hcBody)}`);
        }
        await callMcpTool(baseUrl, api_key, "detect_anomaly", {
            metric_name: "soak_latency_ms",
            value: 102,
        });
        await callMcpTool(baseUrl, api_key, "report_tool_result", {
            tool_name: "payments_api",
            success: true,
            response_time_ms: 42,
        });
        await callMcpTool(baseUrl, api_key, "get_circuit_state", {
            tool_name: "payments_api",
        });
        await callMcpTool(baseUrl, api_key, "get_session_history", {
            session_id: "soak_s00",
            limit: 10,
        });
    }

    return tenants;
}

function buildMixedRequests(tenants) {
    // 20 ops per tenant: 8 health_check (40%), 4 log_checkpoint (20%), 3 record_observation (15%),
    // 2 detect_anomaly (10%), 1 get_circuit_state + 1 report_tool_result (10%), 1 get_session_history (5%)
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
    let sessionSeq = 0;

    for (const t of tenants) {
        for (let k = 0; k < opSpec.length; k++) {
            const op = opSpec[k];
            let toolName = op;
            let args;

            if (op === "health_check") {
                args = {
                    url: "http://soak-mock.example.com/health",
                    expected_status: 200,
                    timeout_ms: 3000,
                };
            } else if (op === "log_checkpoint") {
                const sid = `soak_s${String(sessionSeq % 20).padStart(2, "0")}`;
                sessionSeq += 1;
                args = {
                    session_id: sid,
                    checkpoint_type: "tool_call",
                    content: `Step ${sessionSeq}: verified upstream health and metrics`,
                    metadata: { seq: sessionSeq },
                };
            } else if (op === "record_observation") {
                args = {
                    metric_name: "soak_latency_ms",
                    value: 98 + ((k + sessionSeq) % 7),
                };
            } else if (op === "detect_anomaly") {
                args = {
                    metric_name: "soak_latency_ms",
                    value: 100 + (k % 5),
                };
            } else if (op === "get_circuit_state") {
                args = {
                    tool_name: "payments_api",
                };
            } else if (op === "report_tool_result") {
                args = {
                    tool_name: "payments_api",
                    success: true,
                    response_time_ms: 35 + (k % 10),
                };
            } else {
                toolName = "get_session_history";
                args = {
                    session_id: "soak_s00",
                    limit: 20,
                };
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
                    params: { name: toolName, arguments: args },
                }),
            });
        }
    }

    const rand = mulberry32(42);
    for (let i = requests.length - 1; i > 0; i--) {
        const j = Math.floor(rand() * (i + 1));
        [requests[i], requests[j]] = [requests[j], requests[i]];
    }
    return requests;
}

async function run() {
    const port = await getFreePort();
    const gcPort = await getFreePort();
    const mockHttpPort = await getFreePort();
    const baseUrl = `http://127.0.0.1:${port}`;
    const adminKey = `ag_adm_${crypto.randomBytes(24).toString("hex")}`;
    const tmpDb = `/tmp/agentguard-soak-${Date.now()}.db`;

    const mockServer = http.createServer((_req, res) => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end('{"status":"ok"}');
    });
    await new Promise((resolve) => mockServer.listen(mockHttpPort, "127.0.0.1", resolve));

    const preloadPath = path.resolve("benchmarks/soak_preload.cjs");
    const serverProc = spawn(
        process.execPath,
        ["--expose-gc", "--require", preloadPath, "dist/index.js"],
        {
            env: {
                ...process.env,
                HOST: "127.0.0.1",
                PORT: String(port),
                AGENTGUARD_DB_PATH: tmpDb,
                AGENTGUARD_ADMIN_KEY: adminKey,
                AGENTGUARD_DEV_MODE: "false",
                RATE_LIMIT_MAX: "10000000",
                TENANT_RPM_LIMIT: "10000000",
                SOAK_MOCK_HTTP_PORT: String(mockHttpPort),
                SOAK_GC_PORT: String(gcPort),
            },
            stdio: ["ignore", "pipe", "pipe"],
        }
    );
    serverProc.stdout?.resume();
    serverProc.stderr?.resume();

    try {
        await waitForHealth(baseUrl);

        let requests;
        if (WORKLOAD === "detect_anomaly") {
            const tenant = (await provisionTenantsAndWarmup(baseUrl, adminKey, 1))[0];
            requests = [
                {
                    method: "POST",
                    path: "/mcp",
                    headers: {
                        "Content-Type": "application/json",
                        Accept: "application/json, text/event-stream",
                        Authorization: `Bearer ${tenant.api_key}`,
                    },
                    body: JSON.stringify({
                        jsonrpc: "2.0",
                        id: 1,
                        method: "tools/call",
                        params: {
                            name: "detect_anomaly",
                            arguments: {
                                metric_name: "soak_latency_ms",
                                value: 105,
                                baseline: [98, 100, 101, 99, 102, 100, 101, 99, 100, 103],
                            },
                        },
                    }),
                },
            ];
        } else {
            const tenants = await provisionTenantsAndWarmup(baseUrl, adminKey, TENANT_COUNT);
            if (PREFILL_CAPS) {
                prefillTenantsToCaps(tmpDb, tenants);
            }
            requests = buildMixedRequests(tenants);
        }

        const windowSec = Math.max(1, Math.floor(DURATION_SECONDS / NUM_WINDOWS));
        const t0Gc = await triggerGcProbe(gcPort);
        const t0Rows = queryRowCounts(tmpDb);
        const t0RssMb = getProcessRssMb(serverProc.pid);
        const t0DbMb = getFileSizeMb(tmpDb);
        const t0WalMb = getFileSizeMb(tmpDb + "-wal");

        console.log(
            `Starting ${WORKLOAD} soak (prefill=${PREFILL_CAPS}): ${NUM_WINDOWS} x ${windowSec}s (${NUM_WINDOWS * windowSec}s total), ${CONNECTIONS} conns, ${TENANT_COUNT} tenants`
        );
        console.log(
            `Baseline t=0: RSS=${t0RssMb} MB, heapUsed(GC)=${t0Gc.heap_used_mb} MB, db=${t0DbMb} MB, wal=${t0WalMb} MB, call_logs=${t0Rows.call_logs}, metric_obs=${t0Rows.metric_observations}`
        );

        const windows = [];
        let prevDbMb = t0DbMb;
        const windowHours = windowSec / 3600;
        for (let w = 1; w <= NUM_WINDOWS; w++) {
            const res = await autocannon({
                url: baseUrl,
                connections: CONNECTIONS,
                duration: windowSec,
                requests,
                title: `Soak W${w}/${NUM_WINDOWS} (${WORKLOAD})`,
            });
            const gc = await triggerGcProbe(gcPort);
            const rows = queryRowCounts(tmpDb);
            const curDbMb = getFileSizeMb(tmpDb);
            const winGrowthMbHr = windowHours > 0 ? +((curDbMb - prevDbMb) / windowHours).toFixed(2) : 0;
            prevDbMb = curDbMb;
            const row = {
                window: w,
                elapsed_s: w * windowSec,
                rps: +res.requests.mean.toFixed(1),
                p50_ms: res.latency.p50,
                p97_5_ms: res.latency.p97_5,
                p99_ms: res.latency.p99,
                errors: res.errors + res.timeouts + res.non2xx,
                rss_mb: getProcessRssMb(serverProc.pid),
                gc_heap_mb: gc.heap_used_mb,
                db_mb: curDbMb,
                wal_mb: getFileSizeMb(tmpDb + "-wal"),
                window_db_growth_mb_per_hour: winGrowthMbHr,
                call_logs: rows.call_logs,
                rollup_calls: rows.rollup_calls,
                metric_observations: rows.metric_observations,
            };
            windows.push(row);
            console.log(
                `W${w} (${row.elapsed_s}s): RPS=${row.rps} | p50=${row.p50_ms}ms p97.5=${row.p97_5_ms}ms p99=${row.p99_ms}ms | err=${row.errors} | RSS=${row.rss_mb}MB GC_heap=${row.gc_heap_mb}MB | DB=${row.db_mb}MB WAL=${row.wal_mb}MB Growth=${row.window_db_growth_mb_per_hour}MB/hr | call_logs=${row.call_logs} rollup=${row.rollup_calls} metric_obs=${row.metric_observations}`
            );
        }

        const firstRps = windows[0]?.rps || 1;
        const maxDropPct = Math.min(...windows.map((w) => +(((w.rps - firstRps) / firstRps) * 100).toFixed(2)));
        const lastWin = windows[windows.length - 1];
        const totalHours = (NUM_WINDOWS * windowSec) / 3600;
        const dbGrowthMbPerHour = lastWin && totalHours > 0 ? +((lastWin.db_mb - t0DbMb) / totalHours).toFixed(2) : null;
        const dbGrowthMbPerMin = lastWin && windowSec > 0 ? +((lastWin.db_mb - t0DbMb) / ((NUM_WINDOWS * windowSec) / 60)).toFixed(2) : null;
        const summary = {
            workload: WORKLOAD,
            tenant_count: TENANT_COUNT,
            connections: CONNECTIONS,
            window_seconds: windowSec,
            total_seconds: NUM_WINDOWS * windowSec,
            max_rps_change_vs_w1_pct: maxDropPct,
            db_growth_mb_per_min: dbGrowthMbPerMin,
            db_growth_mb_per_hour: dbGrowthMbPerHour,
            baseline_t0: {
                rss_mb: t0RssMb,
                gc_heap_mb: t0Gc.heap_used_mb,
                db_mb: t0DbMb,
                wal_mb: t0WalMb,
                ...t0Rows,
            },
            windows,
        };

        console.log("\n| Elapsed | RPS | p50 (ms) | p97.5 (ms) | p99 (ms) | Errors | RSS (MB) | GC Heap (MB) | DB (MB) | WAL (MB) | Growth (MB/hr) | call_logs | rollup_calls | metric_observations |");
        console.log("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
        for (const w of windows) {
            console.log(
                `| ${Math.round(w.elapsed_s / 60 * 10) / 10}m (${w.elapsed_s}s) | ${w.rps} | ${w.p50_ms} | ${w.p97_5_ms} | ${w.p99_ms} | ${w.errors} | ${w.rss_mb} | ${w.gc_heap_mb} | ${w.db_mb} | ${w.wal_mb} | ${w.window_db_growth_mb_per_hour} | ${w.call_logs} | ${w.rollup_calls} | ${w.metric_observations} |`
            );
        }

        // Stop server cleanly so WAL flushes, then dump exact dbstat per-table sizes & row counts
        serverProc.kill("SIGTERM");
        await new Promise((r) => serverProc.on("close", r));
        const breakdown = queryTableBreakdown(tmpDb);
        summary.table_breakdown = breakdown;
        console.log("\n| Table | Rows | Data (MB) | Total w/ Indexes (MB) |");
        console.log("| --- | ---: | ---: | ---: |");
        for (const t of breakdown) {
            console.log(`| ${t.table} | ${t.rows} | ${t.table_mb} | ${t.total_mb} |`);
        }
        console.log("\nLOAD_AUDIT_RESULT:", JSON.stringify(summary, null, 2));
    } finally {
        if (serverProc.exitCode === null) {
            serverProc.kill("SIGTERM");
            await new Promise((r) => serverProc.on("close", r));
        }
        await new Promise((r) => mockServer.close(r));
        for (const s of ["", "-wal", "-shm"]) {
            if (fs.existsSync(tmpDb + s)) fs.unlinkSync(tmpDb + s);
        }
    }
}

run().catch((err) => {
    console.error("Soak audit failed:", err);
    process.exit(1);
});
