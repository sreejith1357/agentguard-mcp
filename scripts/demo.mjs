#!/usr/bin/env node
/* global process, fetch, setTimeout, console */
/**
 * Copyright 2026 Sreejith
 * SPDX-License-Identifier: Apache-2.0
 *
 * Self-contained 60-second scripted demo against local AGENTGUARD_DEV_MODE=true:
 *   1. Starts AgentGuard on localhost in dev mode with a local webhook receiver.
 *   2. Registers a webhook for `circuit.tripped`.
 *   3. Simulates 5 failing downstream calls -> circuit flips OPEN -> signed webhook fires.
 *   4. Queries `get_circuit_state` -> confirms `state: "OPEN"`.
 *   5. Loops `log_checkpoint` with repeated inputs -> confirms `loop_detected: true`.
 *
 * Flags:
 *   --fast   Skip theatrical pacing delays (useful for verification or quick checks).
 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const FAST = process.argv.includes("--fast");
const pause = (ms) => new Promise((r) => setTimeout(r, FAST ? Math.min(ms, 20) : ms));

function getFreePort() {
    return new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.unref();
        srv.on("error", reject);
        srv.listen(0, "127.0.0.1", () => {
            const addr = srv.address();
            const port = typeof addr === "object" && addr ? addr.port : 0;
            srv.close((err) => (err ? reject(err) : resolve(port)));
        });
    });
}

async function callMcpTool(baseUrl, name, args) {
    const res = await fetch(`${baseUrl}/mcp`, {
        method: "POST",
        headers: {
            "Content-Type": "application/json",
            Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
            jsonrpc: "2.0",
            id: Date.now(),
            method: "tools/call",
            params: { name, arguments: args },
        }),
    });
    const text = await res.text();
    const dataLine = text.split(/\r?\n/).find((l) => l.startsWith("data:"));
    const rpc = JSON.parse(dataLine ? dataLine.slice(5).trim() : text);
    const payload = rpc?.result?.content?.[0]?.text;
    return { status: res.status, json: payload ? JSON.parse(payload) : rpc };
}

async function main() {
    const entryPath = path.join(REPO_ROOT, "dist", "index.js");
    if (!fs.existsSync(entryPath)) {
        console.log("[demo] Building project first (`npm run build`)...");
        execFileSync("npm", ["run", "build"], { cwd: REPO_ROOT, stdio: "inherit" });
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-demo-"));
    const dbPath = path.join(tmpDir, "demo.db");
    const hookPath = path.join(tmpDir, "demo-net-hook.cjs");
    const receivedWebhooks = [];

    const whPort = await getFreePort();
    const whServer = http.createServer((req, res) => {
        let body = "";
        req.setEncoding("utf8");
        req.on("data", (chunk) => {
            body += chunk;
        });
        req.on("end", () => {
            receivedWebhooks.push({ headers: req.headers, body });
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end('{"ok":true}');
        });
    });
    await new Promise((r) => whServer.listen(whPort, "127.0.0.1", r));

    // Loopback redirect shim loaded ONLY inside the demo child process so AgentGuard's real
    // SSRF guard passes on public demo IP 93.184.216.34 without modifying any src/ code.
    fs.writeFileSync(
        hookPath,
        `"use strict";
const net = require("node:net");
const origConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
    const target = Array.isArray(args[0]) ? args[0][0] : args[0];
    if (target && typeof target === "object" && String(target.host || target.hostname) === "93.184.216.34" && Number(target.port) === 80) {
        target.host = "127.0.0.1";
        if ("hostname" in target) target.hostname = "127.0.0.1";
        target.port = ${whPort};
        delete target.lookup;
    }
    return origConnect.apply(this, args);
};
`,
        "utf8"
    );

    const serverPort = await getFreePort();
    const baseUrl = `http://127.0.0.1:${serverPort}`;
    const childEnv = {
        ...process.env,
        NODE_ENV: "development",
        AGENTGUARD_DEV_MODE: "true",
        HOST: "127.0.0.1",
        PORT: String(serverPort),
        AGENTGUARD_DB_PATH: dbPath,
        RATE_LIMIT_MAX: "5000",
        TENANT_RPM_LIMIT: "1000",
        NODE_OPTIONS: `--require ${hookPath}`,
    };
    delete childEnv.AGENTGUARD_API_KEY;
    delete childEnv.AGENTGUARD_ADMIN_KEY;
    delete childEnv.DOTENV_CONFIG_PATH;

    const proc = spawn(process.execPath, [entryPath], {
        cwd: tmpDir,
        env: childEnv,
        stdio: ["ignore", "pipe", "pipe"],
    });
    let stderrBuf = "";
    proc.stderr.on("data", (d) => {
        stderrBuf += d.toString();
    });

    try {
        const deadline = Date.now() + 15_000;
        while (Date.now() < deadline) {
            if (proc.exitCode !== null) {
                throw new Error(`Demo server exited early (${proc.exitCode}): ${stderrBuf}`);
            }
            try {
                const r = await fetch(`${baseUrl}/readyz`);
                if (r.status === 200) break;
            } catch {
                // retry
            }
            await new Promise((r) => setTimeout(r, 75));
        }

        console.log("\n=== AgentGuard MCP — 60-Second Advisory Guardrail Demo ===\n");
        console.log(`[1/5] Server ready at ${baseUrl} (AGENTGUARD_DEV_MODE=true, SQLite demo DB)`);
        await pause(400);

        // Register webhook for circuit.tripped
        const whRes = await fetch(`${baseUrl}/admin/webhooks`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                tenant_id: "default-tenant",
                url: "http://93.184.216.34/demo-webhook",
                events: ["circuit.tripped"],
            }),
        });
        const whData = await whRes.json();
        assert.equal(whRes.status, 200, `Webhook registration failed: ${JSON.stringify(whData)}`);
        const whSecret = whData.webhook.secret;
        console.log(`[2/5] Registered webhook ${whData.webhook.id} for event "circuit.tripped"`);
        await pause(500);

        // Simulate agent hammering a broken upstream tool 5 times
        console.log('\n[3/5] Agent calls failing tool "web_search" 5 times:');
        for (let i = 1; i <= 5; i++) {
            const res = await callMcpTool(baseUrl, "report_tool_result", {
                tool_name: "web_search",
                success: false,
                error_message: "503 Upstream Timeout",
                response_time_ms: 820 + i * 10,
            });
            console.log(
                `      failure #${i} -> state=${res.json.current_state} failures=${res.json.failure_count}`
            );
            await pause(250);
        }

        // Wait briefly for webhook delivery
        const whDeadline = Date.now() + 4000;
        while (Date.now() < whDeadline && receivedWebhooks.length === 0) {
            await new Promise((r) => setTimeout(r, 50));
        }
        assert.ok(receivedWebhooks.length >= 1, "Expected circuit.tripped webhook delivery");
        const delivery = receivedWebhooks[0];
        const sigHdr = String(delivery.headers["x-agentguard-signature"] || "");
        const tMatch = sigHdr.match(/t=(\d+)/);
        const v2Match = sigHdr.match(/v2=([0-9a-f]+)/);
        const expectedHmac = tMatch
            ? crypto.createHmac("sha256", whSecret).update(`${tMatch[1]}.${delivery.body}`).digest("hex")
            : "";
        const hmacOk = Boolean(v2Match && expectedHmac === v2Match[1]);
        assert.equal(hmacOk, true, "Webhook v2 HMAC verification failed");
        console.log(
            `      webhook fired -> eventId=${delivery.headers["x-agentguard-event-id"]} v2HmacValid=${hmacOk}`
        );

        // Check circuit state before retrying
        await pause(400);
        const circuitRes = await callMcpTool(baseUrl, "get_circuit_state", {
            tool_name: "web_search",
        });
        console.log(
            `\n[4/5] Pre-flight check: get_circuit_state("web_search") -> state=${circuitRes.json.state} retryIn=${circuitRes.json.seconds_until_half_open}s recommendation="${circuitRes.json.recommendation}"`
        );
        assert.equal(circuitRes.json.state, "OPEN");

        // Agent keeps looping with identical arguments -> log_checkpoint detects exact_repeat
        await pause(400);
        console.log('\n[5/5] Agent ignores failure and retries identical "log_checkpoint" steps:');
        const sessionId = `demo-session-${Date.now()}`;
        let detectedLoop = false;
        for (let step = 1; step <= 4; step++) {
            const cpRes = await callMcpTool(baseUrl, "log_checkpoint", {
                session_id: sessionId,
                checkpoint_type: "tool_call",
                step_index: step,
                tool_name: "web_search",
                tool_input: { query: "status check" },
                content: `Attempting search step ${step}`,
            });
            if (cpRes.json.loop_detected) detectedLoop = true;
            console.log(
                `      step=${step} -> loop_detected=${Boolean(cpRes.json.loop_detected)} loop_type=${cpRes.json.loop_type || "none"} repeat_count=${cpRes.json.repeat_count ?? 1}`
            );
            await pause(250);
        }
        assert.equal(detectedLoop, true, "Expected log_checkpoint to report loop_detected=true");

        console.log("\n=== Demo complete: circuit=OPEN, webhook=delivered+verified(v2), loop=detected ===\n");
    } finally {
        proc.kill("SIGTERM");
        await new Promise((r) => proc.once("close", r));
        await new Promise((r) => whServer.close(() => r()));
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

main().catch((err) => {
    console.error("[demo] Failed:", err);
    process.exit(1);
});
