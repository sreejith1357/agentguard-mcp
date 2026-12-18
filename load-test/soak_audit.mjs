/**
 * AgentGuard MCP — 30-Minute Soak & Percentile Load Test Harness (autocannon)
 *
 * Usage:
 *   npm run build && node load-test/soak_audit.mjs
 *
 * Environment variables:
 *   TEST_URL          Target server base URL (if unset, spawns an ephemeral local server on 127.0.0.1)
 *   DURATION_SECONDS  Total test duration per phase or soak (default: 1800 = 30 minutes)
 *   CONNECTIONS       Concurrent autocannon connections (default: 16)
 *   AGENTGUARD_API_KEY Optional Bearer token for authenticated /mcp targets
 */

import autocannon from "autocannon";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";

const DURATION_SECONDS = Number.parseInt(process.env.DURATION_SECONDS || "1800", 10);
const CONNECTIONS = Number.parseInt(process.env.CONNECTIONS || "16", 10);
const API_KEY = process.env.AGENTGUARD_API_KEY || "";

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

async function waitForHealth(baseUrl, timeoutMs = 8000) {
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

async function run() {
    let baseUrl = process.env.TEST_URL || "";
    let serverProc = null;
    let apiKey = API_KEY;
    const tmpDb = `/tmp/agentguard-soak-${Date.now()}.db`;

    if (!baseUrl) {
        const port = await getFreePort();
        baseUrl = `http://127.0.0.1:${port}`;
        apiKey = apiKey || `ag_bench_${crypto.randomBytes(24).toString("hex")}`;
        const adminKey = `ag_adm_${crypto.randomBytes(24).toString("hex")}`;
        serverProc = spawn(process.execPath, ["dist/index.js"], {
            env: {
                ...process.env,
                HOST: "127.0.0.1",
                PORT: String(port),
                AGENTGUARD_DB_PATH: tmpDb,
                AGENTGUARD_API_KEY: apiKey,
                AGENTGUARD_ADMIN_KEY: adminKey,
                AGENTGUARD_DEV_MODE: "false",
                RATE_LIMIT_MAX: "10000000",
                TENANT_RPM_LIMIT: "10000000",
            },
            stdio: ["ignore", "pipe", "pipe"],
        });
        serverProc.stdout?.resume();
        serverProc.stderr?.resume();
        await waitForHealth(baseUrl);
    }

    const headers = {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}),
    };

    const mcpPayload = JSON.stringify({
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
    });

    const preflight = await fetch(`${baseUrl}/mcp`, { method: "POST", headers, body: mcpPayload });
    if (preflight.status !== 200) {
        throw new Error(`Preflight /mcp returned ${preflight.status}: ${await preflight.text()}`);
    }

    const memorySamples = [];
    const sampleMemory = () => {
        const runnerMem = process.memoryUsage();
        memorySamples.push({
            t_s: Math.round((Date.now() - tStart) / 1000),
            server_rss_mb: serverProc ? getProcessRssMb(serverProc.pid) : null,
            harness_heap_mb: +(runnerMem.heapUsed / (1024 * 1024)).toFixed(2),
        });
    };

    const tStart = Date.now();
    sampleMemory();
    const sampler = setInterval(sampleMemory, Math.min(10_000, Math.max(1000, Math.floor((DURATION_SECONDS * 1000) / 5))));

    try {
        const result = await autocannon({
            url: `${baseUrl}/mcp`,
            method: "POST",
            headers,
            body: mcpPayload,
            connections: CONNECTIONS,
            duration: DURATION_SECONDS,
            title: `POST /mcp detect_anomaly (${DURATION_SECONDS}s, ${CONNECTIONS} conns)`,
        });
        clearInterval(sampler);
        sampleMemory();

        const summary = {
            target: `${baseUrl}/mcp`,
            duration_s: result.duration,
            connections: CONNECTIONS,
            requests_total: result.requests.total,
            rps_mean: +result.requests.mean.toFixed(1),
            latency_ms: {
                p50: result.latency.p50,
                p90: result.latency.p90,
                p95: result.latency.p97_5 ?? result.latency.p95 ?? null,
                p99: result.latency.p99,
                max: result.latency.max,
            },
            errors: result.errors,
            timeouts: result.timeouts,
            non2xx: result.non2xx,
            memory_samples: memorySamples,
        };
        console.log("LOAD_AUDIT_RESULT:", JSON.stringify(summary, null, 2));
    } finally {
        clearInterval(sampler);
        if (serverProc) {
            serverProc.kill("SIGTERM");
            await new Promise((r) => serverProc.on("close", r));
        }
        for (const s of ["", "-wal", "-shm"]) {
            if (fs.existsSync(tmpDb + s)) fs.unlinkSync(tmpDb + s);
        }
    }
}

run().catch((err) => {
    console.error("Soak audit failed:", err);
    process.exit(1);
});
