/**
 * AgentGuard MCP — Real Compiled Server Process Integration Tests
 *
 * Spawns the real compiled `dist/index.js` child process over TCP sockets to verify:
 *  1. Refusal to start when AGENTGUARD_ADMIN_KEY === AGENTGUARD_API_KEY.
 *  2. Refusal of /admin when AGENTGUARD_ADMIN_KEY is not set.
 *  3. Scoped tenant API key calling a blocked tool fails (403 FORBIDDEN_SCOPE) across:
 *     - Single POST /mcp request
 *     - JSON-RPC batch POST /mcp request
 *     - SSE GET /sse + POST /messages
 */

import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import net from "node:net";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import Database from "better-sqlite3";
import crypto from "node:crypto";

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
    for (let i = 0; i < 40; i++) {
        if (proc.exitCode !== null) {
            throw new Error(`Server exited prematurely with code ${proc.exitCode}`);
        }
        try {
            const res = await fetch(`${baseUrl}/health`);
            if (res.ok) return;
        } catch {
            // Wait until listening
        }
        await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error("Timed out waiting for real server /health");
}

describe("Real Server Process Release Verification", () => {
    const tempDirs: string[] = [];

    after(() => {
        for (const dir of tempDirs) {
            try {
                fs.rmSync(dir, { recursive: true, force: true });
            } catch {
                /* ignore */
            }
        }
    });

    it("refuses to start when AGENTGUARD_ADMIN_KEY equals AGENTGUARD_API_KEY", () => {
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-srvproc-samekey-"));
        tempDirs.push(tmpDir);
        const dbFile = path.join(tmpDir, "agentguard.db");
        const distIndexPath = path.resolve(process.cwd(), "dist", "index.js");

        const res = spawnSync("node", [distIndexPath], {
            cwd: "/tmp",
            env: {
                ...process.env,
                DOTENV_CONFIG_PATH: "/dev/null",
                PORT: "0",
                HOST: "127.0.0.1",
                AGENTGUARD_DEV_MODE: "false",
                AGENTGUARD_DB_PATH: dbFile,
                AGENTGUARD_ADMIN_KEY: "duplicate-secret-key",
                AGENTGUARD_API_KEY: "duplicate-secret-key",
            },
            encoding: "utf8",
            timeout: 5000,
        });

        assert.notEqual(res.status, 0, "Expected non-zero exit when ADMIN_KEY === API_KEY");
        assert.match(res.stderr, /AGENTGUARD_ADMIN_KEY must not equal AGENTGUARD_API_KEY/);
    });

    it("enforces scoped-key rejections (single, batch, SSE) and refuses /admin without admin key on real server", async () => {
        const port = await getFreePort();
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-srvproc-real-"));
        tempDirs.push(tmpDir);
        const dbFile = path.join(tmpDir, "agentguard.db");

        // Pre-seed a tenant and a scoped API key directly in the isolated SQLite DB
        // so the real server can run with NO AGENTGUARD_ADMIN_KEY configured.
        const distSchemaPath = path.resolve(process.cwd(), "dist", "db", "schema.js");
        const seedScript = `
            process.env.AGENTGUARD_DB_PATH = ${JSON.stringify(dbFile)};
            const { initializeDatabase } = require(${JSON.stringify(distSchemaPath)});
            const db = require(${JSON.stringify(distSchemaPath)}).default;
            const crypto = require("node:crypto");
            initializeDatabase();
            const now = new Date().toISOString();
            db.prepare("INSERT INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at) VALUES (?, ?, ?, ?, 'active', ?)").run("real-tenant", "Real Corp", "pro", 500000, now);
            const rawKey = "ag_live_realproc_" + crypto.randomBytes(12).toString("hex");
            const hash = crypto.createHash("sha256").update(rawKey).digest("hex");
            db.prepare("INSERT INTO api_keys (id, tenant_id, key_hash, prefix, name, is_active, scopes_json, created_at) VALUES (?, ?, ?, ?, ?, 1, ?, ?)").run(
                "key_realproc", "real-tenant", hash, rawKey.slice(0, 15) + "...", "Scoped Key", JSON.stringify(["get_circuit_state"]), now
            );
            process.stdout.write(rawKey);
        `;
        const seedRes = spawnSync("node", ["-e", seedScript], { encoding: "utf8" });
        assert.equal(seedRes.status, 0, seedRes.stderr);
        const scopedKey = seedRes.stdout.trim();
        assert.ok(scopedKey.startsWith("ag_live_realproc_"));

        const cleanEnv = { ...process.env };
        cleanEnv.STORAGE_BACKEND = "sqlite";
        delete cleanEnv.DATABASE_URL;
        delete cleanEnv.POSTGRES_URL;
        cleanEnv.DOTENV_CONFIG_PATH = "/dev/null";
        cleanEnv.AGENTGUARD_ADMIN_KEY = "";
        cleanEnv.AGENTGUARD_DEV_MODE = "false";
        cleanEnv.AGENTGUARD_API_KEY = "real-server-master-api-key";
        cleanEnv.AGENTGUARD_DB_PATH = dbFile;
        cleanEnv.PORT = String(port);
        cleanEnv.HOST = "127.0.0.1";
        cleanEnv.CALL_LOG_MODE = "full";

        const distIndexPath = path.resolve(process.cwd(), "dist", "index.js");
        const proc = spawn("node", [distIndexPath], {
            cwd: "/tmp",
            env: cleanEnv,
            stdio: ["ignore", "pipe", "pipe"],
        });

        const baseUrl = `http://127.0.0.1:${port}`;
        try {
            await waitForHealth(baseUrl, proc);

            // 1. /admin with no admin key must fail (both HTML UI and JSON API)
            const adminHtml = await fetch(`${baseUrl}/admin`, { headers: { Accept: "text/html" } });
            assert.equal(adminHtml.status, 401);
            const adminApi = await fetch(`${baseUrl}/admin/tenants`);
            assert.equal(adminApi.status, 401);

            // 2. Scoped key calling a blocked tool as a SINGLE request must fail (403)
            const singleBlocked = await fetch(`${baseUrl}/mcp`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json, text/event-stream",
                    Authorization: `Bearer ${scopedKey}`,
                },
                body: JSON.stringify({
                    jsonrpc: "2.0",
                    id: 1,
                    method: "tools/call",
                    params: { name: "reset_circuit", arguments: { tool_name: "stripe" } },
                }),
            });
            assert.equal(singleBlocked.status, 403);
            const singleBody = (await singleBlocked.json()) as any;
            assert.equal(singleBody.error, "FORBIDDEN_SCOPE");

            // 3. Scoped key calling a blocked tool inside a BATCH request must fail (403)
            const batchBlocked = await fetch(`${baseUrl}/mcp`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json, text/event-stream",
                    Authorization: `Bearer ${scopedKey}`,
                },
                body: JSON.stringify([
                    {
                        jsonrpc: "2.0",
                        id: 2,
                        method: "tools/call",
                        params: { name: "get_circuit_state", arguments: { tool_name: "stripe" } },
                    },
                    {
                        jsonrpc: "2.0",
                        id: 3,
                        method: "tools/call",
                        params: { name: "reset_circuit", arguments: { tool_name: "stripe" } },
                    },
                ]),
            });
            assert.equal(batchBlocked.status, 403);
            const batchBody = (await batchBlocked.json()) as any;
            assert.equal(batchBody.error, "FORBIDDEN_SCOPE");

            // 4. Scoped key calling a blocked tool over SSE (/sse + /messages) must fail (403)
            const controller = new AbortController();
            const sseRes = await fetch(`${baseUrl}/sse`, {
                headers: { Authorization: `Bearer ${scopedKey}` },
                signal: controller.signal,
            });
            assert.equal(sseRes.status, 200);
            const reader = sseRes.body!.getReader();
            const decoder = new TextDecoder();
            let buf = "";
            let messagesEndpoint = "";
            while (!messagesEndpoint) {
                const { value, done } = await reader.read();
                if (done) break;
                buf += decoder.decode(value, { stream: true });
                const match = buf.match(/event:\s*endpoint\s*\ndata:\s*([^\r\n]+)/);
                if (match) messagesEndpoint = match[1].trim();
            }
            assert.ok(messagesEndpoint.startsWith("/messages?sessionId="));

            const sseBlocked = await fetch(`${baseUrl}${messagesEndpoint}`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Authorization: `Bearer ${scopedKey}`,
                },
                body: JSON.stringify({
                    jsonrpc: "2.0",
                    id: 4,
                    method: "tools/call",
                    params: { name: "reset_circuit", arguments: { tool_name: "stripe" } },
                }),
            });
            assert.equal(sseBlocked.status, 403);
            const sseBlockedBody = (await sseBlocked.json()) as any;
            assert.equal(sseBlockedBody.error, "FORBIDDEN_SCOPE");

            // Sanity check: allowed tool succeeds on the real server
            const singleAllowed = await fetch(`${baseUrl}/mcp`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json, text/event-stream",
                    Authorization: `Bearer ${scopedKey}`,
                },
                body: JSON.stringify({
                    jsonrpc: "2.0",
                    id: 5,
                    method: "tools/call",
                    params: { name: "get_circuit_state", arguments: { tool_name: "stripe" } },
                }),
            });
            assert.equal(singleAllowed.status, 200);

            controller.abort();
        } finally {
            proc.kill("SIGTERM");
            await new Promise((r) => proc.once("exit", r));
        }

        // Verify call_logs didn't record blocked tool executions
        const verifyDb = new Database(dbFile, { readonly: true });
        const rows = verifyDb
            .prepare("SELECT tool_name FROM call_logs WHERE tenant_id = ?")
            .all("real-tenant") as { tool_name: string }[];
        verifyDb.close();
        assert.equal(rows.length, 1);
        assert.equal(rows[0].tool_name, "get_circuit_state");
    });

    it("AG-032: reuses pooled McpServer instances across stateless POST /mcp requests", async () => {
        const port = await getFreePort();
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-srvproc-pool-"));
        tempDirs.push(tmpDir);
        const dbFile = path.join(tmpDir, "agentguard.db");

        const adminKey = `ag_adm_${crypto.randomBytes(24).toString("hex")}`;
        const apiKey = `ag_api_${crypto.randomBytes(24).toString("hex")}`;
        const baseUrl = `http://127.0.0.1:${port}`;
        const proc = spawn(process.execPath, ["dist/index.js"], {
            env: {
                ...process.env,
                DOTENV_CONFIG_PATH: "/dev/null",
                NODE_ENV: "development",
                HOST: "127.0.0.1",
                PORT: String(port),
                AGENTGUARD_DB_PATH: dbFile,
                AGENTGUARD_ADMIN_KEY: adminKey,
                AGENTGUARD_API_KEY: apiKey,
                AGENTGUARD_DEV_MODE: "false",
                RATE_LIMIT_MAX: "10000",
                TENANT_RPM_LIMIT: "10000",
            },
            stdio: ["ignore", "pipe", "pipe"],
        });

        try {
            await waitForHealth(baseUrl, proc);

            // 30 stateless /mcp calls across sequential & concurrent bursts
            const callDetect = (id: number) =>
                fetch(`${baseUrl}/mcp`, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        Accept: "application/json, text/event-stream",
                        Authorization: `Bearer ${apiKey}`,
                    },
                    body: JSON.stringify({
                        jsonrpc: "2.0",
                        id,
                        method: "tools/call",
                        params: {
                            name: "detect_anomaly",
                            arguments: { metric_name: "pool_m", value: 10 + id, sensitivity: "medium" },
                        },
                    }),
                });

            for (let i = 1; i <= 15; i++) {
                const res = await callDetect(i);
                assert.equal(res.status, 200);
                await res.text();
            }
            const burst = await Promise.all(Array.from({ length: 8 }, (_, k) => callDetect(100 + k)));
            for (const r of burst) {
                assert.equal(r.status, 200);
                await r.text();
            }

            const metricsRes = await fetch(`${baseUrl}/admin/metrics`, {
                headers: { Authorization: `Bearer ${adminKey}` },
            });
            assert.equal(metricsRes.status, 200);
            const metricsText = await metricsRes.text();
            const createdMatch = metricsText.match(/agentguard_mcp_server_creations_total\s+(\d+)/);
            const reusedMatch = metricsText.match(/agentguard_mcp_server_reuses_total\s+(\d+)/);
            assert.ok(createdMatch, "Expected agentguard_mcp_server_creations_total metric");
            assert.ok(reusedMatch, "Expected agentguard_mcp_server_reuses_total metric");
            const creations = Number(createdMatch[1]);
            const reuses = Number(reusedMatch[1]);
            assert.ok(
                creations <= 10,
                `Expected <= 10 pooled McpServer creations for 23 requests, got ${creations}`
            );
            assert.ok(reuses >= 13, `Expected >= 13 pooled McpServer reuses, got ${reuses}`);
        } finally {
            proc.kill("SIGTERM");
            await new Promise((r) => proc.once("exit", r));
        }
    });
});
