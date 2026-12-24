/**
 * Fresh-Install End-to-End Verification across Stdio, HTTP Dev Mode, and HTTP Keyed Mode.
 * Deletes the database completely before each startup mode and exercises all 12 MCP tools.
 */

import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import net from "node:net";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";

const DIST_INDEX = path.resolve(process.cwd(), "dist", "index.js");

const ALL_TWELVE_TOOLS = [
    "health_check",
    "validate_tool_response",
    "log_checkpoint",
    "detect_anomaly",
    "get_session_history",
    "report_tool_result",
    "get_circuit_state",
    "reset_circuit",
    "analyze_causality",
    "record_observation",
    "get_learned_baseline",
    "reset_baseline",
];

function getFreePort(): Promise<number> {
    return new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.listen(0, "127.0.0.1", () => {
            const addr = srv.address() as net.AddressInfo;
            const port = addr.port;
            srv.close((err) => (err ? reject(err) : resolve(port)));
        });
        srv.on("error", reject);
    });
}

async function waitForHealth(baseUrl: string, proc: ChildProcess): Promise<void> {
    for (let i = 0; i < 60; i++) {
        if (proc.exitCode !== null) {
            throw new Error(`Server exited prematurely with code ${proc.exitCode}`);
        }
        try {
            const res = await fetch(`${baseUrl}/health`);
            if (res.ok) return;
        } catch {
            /* wait until ready */
        }
        await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`Timed out waiting for ${baseUrl}/health`);
}

function buildToolCallSteps(sessionPrefix: string): Array<{
    name: string;
    args: (ctx: { rootCheckpointId?: string }) => Record<string, unknown>;
    capture?: (parsed: any, ctx: { rootCheckpointId?: string }) => void;
    verify: (parsed: any) => void;
}> {
    return [
        {
            name: "health_check",
            args: () => ({ url: "http://127.0.0.1:9/health" }),
            verify: (parsed) => {
                assert.equal(typeof parsed.healthy, "boolean");
                assert.equal(parsed.error, "BLOCKED_PRIVATE_IP");
            },
        },
        {
            name: "validate_tool_response",
            args: () => ({
                data: { status: "ok", items: [1, 2, 3], timestamp: new Date().toISOString() },
                tool_name: "fresh_tool",
                expected_schema: { status: "string" },
            }),
            verify: (parsed) => {
                assert.equal(parsed.valid, true);
            },
        },
        {
            name: "log_checkpoint",
            args: () => ({
                session_id: `${sessionPrefix}-sess`,
                checkpoint_type: "tool_call",
                content: "Initial tool call step",
                tool_name: "fresh_tool",
                step_index: 1,
                status: "success",
            }),
            capture: (parsed, ctx) => {
                ctx.rootCheckpointId = parsed.checkpoint_id;
            },
            verify: (parsed) => {
                assert.ok(typeof parsed.checkpoint_id === "string" && parsed.checkpoint_id.length > 0);
            },
        },
        {
            name: "get_session_history",
            args: () => ({
                session_id: `${sessionPrefix}-sess`,
                limit: 10,
            }),
            verify: (parsed) => {
                assert.equal(parsed.error, undefined);
                assert.ok(Array.isArray(parsed.entries));
                assert.ok(parsed.entries.length >= 1);
            },
        },
        {
            name: "analyze_causality",
            args: (ctx) => ({
                session_id: `${sessionPrefix}-sess`,
                failed_checkpoint_ids: [ctx.rootCheckpointId!],
            }),
            verify: (parsed) => {
                assert.equal(parsed.error, undefined);
                assert.equal(parsed.session_id, `${sessionPrefix}-sess`);
                assert.ok(Array.isArray(parsed.failure_chain));
            },
        },
        {
            name: "detect_anomaly",
            args: () => ({
                value: 102,
                baseline: [98, 100, 101, 99, 100, 102, 99, 100],
                metric_name: "fresh_latency_ms",
            }),
            verify: (parsed) => {
                assert.equal(parsed.error, undefined);
                assert.equal(parsed.anomaly_detected, false);
            },
        },
        {
            name: "report_tool_result",
            args: () => ({
                tool_name: "fresh_circuit_api",
                success: false,
                error_message: "upstream timeout",
                response_time_ms: 250,
            }),
            verify: (parsed) => {
                assert.equal(parsed.error, undefined);
                assert.equal(parsed.tool_name, "fresh_circuit_api");
                assert.equal(parsed.failure_count, 1);
            },
        },
        {
            name: "get_circuit_state",
            args: () => ({
                tool_name: "fresh_circuit_api",
            }),
            verify: (parsed) => {
                assert.equal(parsed.error, undefined);
                assert.equal(parsed.tool_name, "fresh_circuit_api");
                assert.equal(parsed.state, "CLOSED");
            },
        },
        {
            name: "reset_circuit",
            args: () => ({
                tool_name: "fresh_circuit_api",
            }),
            verify: (parsed) => {
                assert.equal(parsed.error, undefined);
                assert.equal(parsed.tool_name, "fresh_circuit_api");
                assert.equal(parsed.reset, true);
                assert.equal(parsed.current_state, "CLOSED");
            },
        },
        {
            name: "record_observation",
            args: () => ({
                metric_name: "fresh_metric",
                value: 42.5,
            }),
            verify: (parsed) => {
                assert.equal(parsed.error, undefined);
                assert.equal(parsed.metric_name, "fresh_metric");
                assert.equal(parsed.observation_count, 1);
            },
        },
        {
            name: "get_learned_baseline",
            args: () => ({
                metric_name: "fresh_metric",
            }),
            verify: (parsed) => {
                assert.equal(parsed.error, undefined);
                assert.equal(parsed.metric_name, "fresh_metric");
                assert.equal(parsed.observation_count, 1);
            },
        },
        {
            name: "reset_baseline",
            args: () => ({
                metric_name: "fresh_metric",
                hard_delete: true,
            }),
            verify: (parsed) => {
                assert.equal(parsed.error, undefined);
                assert.equal(parsed.metric_name, "fresh_metric");
            },
        },
    ];
}

function parseMcpToolText(rpcResponse: any, toolName: string): any {
    assert.equal(
        rpcResponse.error,
        undefined,
        `${toolName} JSON-RPC error: ${JSON.stringify(rpcResponse.error)}`
    );
    assert.notEqual(
        rpcResponse.result?.isError,
        true,
        `${toolName} returned isError=true: ${JSON.stringify(rpcResponse.result)}`
    );
    const text = rpcResponse.result?.content?.[0]?.text;
    assert.equal(typeof text, "string", `${toolName} missing text payload`);
    return JSON.parse(text);
}

async function parseHttpRpcResponse(res: Response): Promise<any> {
    const raw = await res.text();
    const ct = (res.headers.get("content-type") || "").toLowerCase();
    if (ct.includes("text/event-stream") || raw.trimStart().startsWith("event:")) {
        for (const line of raw.split("\n")) {
            if (line.startsWith("data: ")) {
                return JSON.parse(line.slice(6));
            }
        }
        throw new Error(`Empty SSE payload: ${raw}`);
    }
    return JSON.parse(raw);
}

describe("Fresh-Install E2E Across All Modes & All 12 Tools", () => {
    const tempDirs: string[] = [];

    after(() => {
        for (const dir of tempDirs) {
            fs.rmSync(dir, { recursive: true, force: true });
        }
    });

    it("(a) clean DB -> stdio mode executes all 12 tools cleanly", async () => {
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-fresh-stdio-"));
        tempDirs.push(tmpDir);
        const dbFile = path.join(tmpDir, "agentguard.db");
        assert.equal(fs.existsSync(dbFile), false);

        const proc = spawn(process.execPath, [DIST_INDEX, "--stdio"], {
            cwd: "/tmp",
            env: {
                ...process.env,
                DOTENV_CONFIG_PATH: "/dev/null",
                AGENTGUARD_DB_PATH: dbFile,
                AGENTGUARD_DEV_MODE: "false",
                AGENTGUARD_STDIO_TENANT_ID: "stdio-custom-tenant",
            },
            stdio: ["pipe", "pipe", "pipe"],
        });

        let stderr = "";
        proc.stderr.on("data", (chunk) => {
            stderr += chunk.toString("utf8");
        });

        const responses = new Map<number, any>();
        const waiters = new Map<number, (msg: any) => void>();
        let buf = "";
        proc.stdout.on("data", (chunk) => {
            buf += chunk.toString("utf8");
            const lines = buf.split("\n");
            buf = lines.pop() ?? "";
            for (const line of lines) {
                const trimmed = line.trim();
                if (!trimmed) continue;
                try {
                    const msg = JSON.parse(trimmed);
                    if (typeof msg.id === "number") {
                        const cb = waiters.get(msg.id);
                        if (cb) {
                            waiters.delete(msg.id);
                            cb(msg);
                        } else {
                            responses.set(msg.id, msg);
                        }
                    }
                } catch {
                    /* ignore non-JSON */
                }
            }
        });

        const sendRpc = (id: number, method: string, params: Record<string, unknown>) =>
            new Promise<any>((resolve, reject) => {
                const timeout = setTimeout(() => {
                    waiters.delete(id);
                    reject(
                        new Error(
                            `Timed out waiting for stdio response id=${id} (${method}); stderr=${stderr}`
                        )
                    );
                }, 8000);
                if (responses.has(id)) {
                    clearTimeout(timeout);
                    const hit = responses.get(id);
                    responses.delete(id);
                    resolve(hit);
                    return;
                }
                waiters.set(id, (msg) => {
                    clearTimeout(timeout);
                    resolve(msg);
                });
                proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
            });

        try {
            const initRes = await sendRpc(1, "initialize", {
                protocolVersion: "2024-11-05",
                capabilities: {},
                clientInfo: { name: "fresh-e2e-stdio", version: "1.0.0" },
            });
            assert.ok(initRes.result, "Expected stdio initialize result");
            proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);

            const listRes = await sendRpc(2, "tools/list", {});
            const listedNames = (listRes.result?.tools || []).map((t: any) => t.name).sort();
            assert.deepEqual(listedNames, [...ALL_TWELVE_TOOLS].sort());

            const steps = buildToolCallSteps("stdio-fresh");
            const ctx: { rootCheckpointId?: string } = {};
            let nextId = 10;
            for (const step of steps) {
                const rpc = await sendRpc(nextId++, "tools/call", {
                    name: step.name,
                    arguments: step.args(ctx),
                });
                const parsed = parseMcpToolText(rpc, step.name);
                step.capture?.(parsed, ctx);
                step.verify(parsed);
            }
        } finally {
            proc.kill("SIGTERM");
            await new Promise<void>((r) => proc.once("exit", () => r()));
        }
    });

    it("(b) clean DB -> HTTP dev mode executes all 12 tools cleanly", async () => {
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-fresh-dev-"));
        tempDirs.push(tmpDir);
        const dbFile = path.join(tmpDir, "agentguard.db");
        const port = await getFreePort();

        const proc = spawn(process.execPath, [DIST_INDEX], {
            cwd: "/tmp",
            env: {
                ...process.env,
                DOTENV_CONFIG_PATH: "/dev/null",
                HOST: "127.0.0.1",
                PORT: String(port),
                AGENTGUARD_DB_PATH: dbFile,
                AGENTGUARD_DEV_MODE: "true",
                AGENTGUARD_API_KEY: "",
                AGENTGUARD_ADMIN_KEY: "",
            },
            stdio: ["ignore", "pipe", "pipe"],
        });

        try {
            const baseUrl = `http://127.0.0.1:${port}`;
            await waitForHealth(baseUrl, proc);

            const steps = buildToolCallSteps("http-dev-fresh");
            const ctx: { rootCheckpointId?: string } = {};
            let nextId = 100;
            for (const step of steps) {
                const res = await fetch(`${baseUrl}/mcp`, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        Accept: "application/json, text/event-stream",
                    },
                    body: JSON.stringify({
                        jsonrpc: "2.0",
                        id: nextId++,
                        method: "tools/call",
                        params: { name: step.name, arguments: step.args(ctx) },
                    }),
                });
                assert.equal(res.status, 200, `Expected HTTP 200 for ${step.name} in dev mode`);
                const rpc = await parseHttpRpcResponse(res);
                const parsed = parseMcpToolText(rpc, step.name);
                step.capture?.(parsed, ctx);
                step.verify(parsed);
            }
        } finally {
            proc.kill("SIGTERM");
            await new Promise<void>((r) => proc.once("exit", () => r()));
        }
    });

    it("(c) clean DB -> HTTP keyed mode (master key + custom X-Tenant-ID) executes all 12 tools cleanly", async () => {
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-fresh-keyed-"));
        tempDirs.push(tmpDir);
        const dbFile = path.join(tmpDir, "agentguard.db");
        const port = await getFreePort();
        const apiKey = `ag_fresh_${crypto.randomBytes(16).toString("hex")}`;
        const adminKey = `ag_adm_fresh_${crypto.randomBytes(16).toString("hex")}`;

        const proc = spawn(process.execPath, [DIST_INDEX], {
            cwd: "/tmp",
            env: {
                ...process.env,
                DOTENV_CONFIG_PATH: "/dev/null",
                HOST: "127.0.0.1",
                PORT: String(port),
                AGENTGUARD_DB_PATH: dbFile,
                AGENTGUARD_DEV_MODE: "false",
                AGENTGUARD_API_KEY: apiKey,
                AGENTGUARD_ADMIN_KEY: adminKey,
            },
            stdio: ["ignore", "pipe", "pipe"],
        });

        try {
            const baseUrl = `http://127.0.0.1:${port}`;
            await waitForHealth(baseUrl, proc);

            // Part 1: Master key using seeded default-tenant
            const steps = buildToolCallSteps("http-keyed-fresh");
            const ctx: { rootCheckpointId?: string } = {};
            let nextId = 200;
            for (const step of steps) {
                const res = await fetch(`${baseUrl}/mcp`, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        Accept: "application/json, text/event-stream",
                        Authorization: `Bearer ${apiKey}`,
                    },
                    body: JSON.stringify({
                        jsonrpc: "2.0",
                        id: nextId++,
                        method: "tools/call",
                        params: { name: step.name, arguments: step.args(ctx) },
                    }),
                });
                assert.equal(res.status, 200, `Expected HTTP 200 for ${step.name} in keyed mode`);
                const rpc = await parseHttpRpcResponse(res);
                const parsed = parseMcpToolText(rpc, step.name);
                step.capture?.(parsed, ctx);
                step.verify(parsed);
            }

            // Part 2: Admin provisions a new tenant + scoped DB API key, and executes all 12 tools cleanly
            const tenantCreateRes = await fetch(`${baseUrl}/admin/tenants`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Authorization: `Bearer ${adminKey}`,
                },
                body: JSON.stringify({
                    tenant_id: "custom-fresh-tenant",
                    name: "Custom Fresh Tenant",
                    plan: "pro",
                }),
            });
            assert.equal(tenantCreateRes.status, 200);

            const keyCreateRes = await fetch(`${baseUrl}/admin/api-keys`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Authorization: `Bearer ${adminKey}`,
                },
                body: JSON.stringify({
                    tenant_id: "custom-fresh-tenant",
                    name: "fresh-key",
                }),
            });
            assert.equal(keyCreateRes.status, 200);
            const keyPayload: any = await keyCreateRes.json();
            const dbApiKey = keyPayload.api_key;
            assert.equal(typeof dbApiKey, "string");

            const customCtx: { rootCheckpointId?: string } = {};
            for (const step of buildToolCallSteps("http-keyed-custom-tenant")) {
                const res = await fetch(`${baseUrl}/mcp`, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        Accept: "application/json, text/event-stream",
                        Authorization: `Bearer ${dbApiKey}`,
                    },
                    body: JSON.stringify({
                        jsonrpc: "2.0",
                        id: nextId++,
                        method: "tools/call",
                        params: { name: step.name, arguments: step.args(customCtx) },
                    }),
                });
                assert.equal(res.status, 200, `Expected HTTP 200 for ${step.name} with DB tenant API key`);
                const rpc = await parseHttpRpcResponse(res);
                const parsed = parseMcpToolText(rpc, step.name);
                step.capture?.(parsed, customCtx);
                step.verify(parsed);
            }
        } finally {
            proc.kill("SIGTERM");
            await new Promise<void>((r) => proc.once("exit", () => r()));
        }
    });

    it("(d) stdio mode with a .env fixture loads env quietly (DOTENV_CONFIG_QUIET=false still quiet) and emits only JSON-RPC frames on stdout", async () => {
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-stdio-dotenv-"));
        tempDirs.push(tmpDir);
        const dbFile = path.join(tmpDir, "agentguard-dotenv.db");
        const envFixturePath = `${tmpDir}/.env`;
        fs.writeFileSync(
            envFixturePath,
            `AGENTGUARD_STDIO_TENANT_ID=dotenv-stdio-tenant\nAGENTGUARD_DB_PATH=${dbFile}\n`,
            "utf8"
        );

        const cleanEnv = { ...process.env };
        delete cleanEnv.DOTENV_CONFIG_PATH;
        delete cleanEnv.AGENTGUARD_DB_PATH;
        delete cleanEnv.AGENTGUARD_STDIO_TENANT_ID;
        cleanEnv.STORAGE_BACKEND = "sqlite";
        delete cleanEnv.DATABASE_URL;
        delete cleanEnv.POSTGRES_URL;

        const proc = spawn(process.execPath, [DIST_INDEX, "--stdio"], {
            cwd: tmpDir,
            env: {
                ...cleanEnv,
                DOTENV_CONFIG_QUIET: "false",
                AGENTGUARD_DEV_MODE: "false",
            },
            stdio: ["pipe", "pipe", "pipe"],
        });

        let rawStdout = "";
        let stderr = "";
        const responses = new Map<number, any>();
        const waiters = new Map<number, (msg: any) => void>();
        let buf = "";

        proc.stderr.on("data", (chunk) => {
            stderr += chunk.toString("utf8");
        });
        proc.stdout.on("data", (chunk) => {
            const text = chunk.toString("utf8");
            rawStdout += text;
            buf += text;
            const lines = buf.split("\n");
            buf = lines.pop() ?? "";
            for (const line of lines) {
                const trimmed = line.trim();
                if (!trimmed) continue;
                try {
                    const msg = JSON.parse(trimmed);
                    if (typeof msg.id === "number") {
                        const cb = waiters.get(msg.id);
                        if (cb) {
                            waiters.delete(msg.id);
                            cb(msg);
                        } else {
                            responses.set(msg.id, msg);
                        }
                    }
                } catch {
                    /* caught cleanly by final stdout frame check */
                }
            }
        });

        const sendRpc = (id: number, method: string, params: Record<string, unknown>) =>
            new Promise<any>((resolve, reject) => {
                const timeout = setTimeout(() => {
                    waiters.delete(id);
                    reject(
                        new Error(`Timed out waiting for ${method}; stdout=${rawStdout}; stderr=${stderr}`)
                    );
                }, 8000);
                if (responses.has(id)) {
                    clearTimeout(timeout);
                    const hit = responses.get(id);
                    responses.delete(id);
                    resolve(hit);
                    return;
                }
                waiters.set(id, (msg) => {
                    clearTimeout(timeout);
                    resolve(msg);
                });
                proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
            });

        try {
            const initRes = await sendRpc(1, "initialize", {
                protocolVersion: "2024-11-05",
                capabilities: {},
                clientInfo: { name: "dotenv-stdio-e2e", version: "1.0.0" },
            });
            assert.ok(initRes.result);
            proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);

            const callRes = await sendRpc(2, "tools/call", {
                name: "log_checkpoint",
                arguments: {
                    session_id: "dotenv-sess",
                    checkpoint_type: "milestone",
                    content: "Loaded .env quietly",
                },
            });
            const parsedCall = parseMcpToolText(callRes, "log_checkpoint");
            assert.equal(parsedCall.logged, true);
        } finally {
            proc.kill("SIGTERM");
            await new Promise<void>((r) => proc.once("exit", () => r()));
        }

        // Every single non-empty line emitted on stdout MUST be a valid JSON-RPC 2.0 frame
        const nonEmptyLines = rawStdout
            .split("\n")
            .map((l) => l.trim())
            .filter(Boolean);
        assert.ok(
            nonEmptyLines.length >= 2,
            `Expected >=2 JSON-RPC frames on stdout, got ${nonEmptyLines.length}`
        );
        for (const line of nonEmptyLines) {
            const parsed = JSON.parse(line) as { jsonrpc?: string };
            assert.equal(parsed.jsonrpc, "2.0", `Unexpected non-JSON-RPC line on stdout: ${line}`);
        }
        assert.equal(rawStdout.includes("[dotenv"), false, "stdout must not contain dotenv banner");
        const indexSrc = fs.readFileSync("src/index.ts", "utf8");
        assert.match(indexSrc, /dotenv\.config\(\s*\{\s*quiet:\s*true\s*\}\s*\)/);

        // Confirm .env actually loaded into DB path and stdio tenant
        assert.equal(fs.existsSync(dbFile), true, "Expected DB file path from .env fixture to exist");
        const verifyDb = new (await import("better-sqlite3")).default(dbFile, { readonly: true });
        try {
            const row = verifyDb
                .prepare("SELECT tenant_id FROM session_checkpoints WHERE session_id = ?")
                .get("dotenv-sess") as { tenant_id: string } | undefined;
            assert.equal(row?.tenant_id, "dotenv-stdio-tenant");
        } finally {
            verifyDb.close();
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }
    });
});
