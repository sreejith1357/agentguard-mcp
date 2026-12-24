#!/usr/bin/env node
/**
 * Copyright 2026 Sreejith
 * SPDX-License-Identifier: Apache-2.0
 *
 * Clean-tarball end-to-end verification using @modelcontextprotocol/sdk Client
 * over stdio (npx bin) and Streamable HTTP.
 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { pathToFileURL } from "node:url";

const strictNpmInstall = process.argv.includes("--strict-npm-install");
const tarballArgIdx = process.argv.indexOf("--tarball");
const providedTarballPath = tarballArgIdx !== -1 && process.argv[tarballArgIdx + 1]
    ? path.resolve(process.argv[tarballArgIdx + 1])
    : null;
const repoRoot = process.cwd();

async function getFreePort() {
    return await new Promise((resolve, reject) => {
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

async function waitForReadyz(url, proc, stderrRef, timeoutMs = 15000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        if (proc.exitCode !== null) {
            throw new Error(`HTTP server exited early with code ${proc.exitCode}: ${stderrRef.buf}`);
        }
        try {
            const res = await fetch(url);
            if (res.status === 200) return;
        } catch {
            // retry until ready
        }
        await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`Timed out waiting for ${url}. stderr=${stderrRef.buf}`);
}

function seedOfflineInstallFromWorkspace(tmpDir, tarballPath) {
    const pkgDir = path.join(tmpDir, "node_modules", "agentguard-mcp-server");
    const binDir = path.join(tmpDir, "node_modules", ".bin");
    fs.mkdirSync(pkgDir, { recursive: true });
    fs.mkdirSync(binDir, { recursive: true });

    execFileSync("tar", ["-xzf", tarballPath, "-C", pkgDir, "--strip-components=1"], {
        stdio: ["ignore", "pipe", "pipe"],
    });

    const repoNodeModules = path.join(repoRoot, "node_modules");
    for (const entry of fs.readdirSync(repoNodeModules)) {
        if (entry === ".bin" || entry === "agentguard-mcp-server") continue;
        const src = path.join(repoNodeModules, entry);
        const dst = path.join(tmpDir, "node_modules", entry);
        if (!fs.existsSync(dst)) {
            fs.symlinkSync(src, dst, "dir");
        }
    }

    const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgDir, "package.json"), "utf8"));
    const bins = typeof pkgJson.bin === "string"
        ? { [pkgJson.name]: pkgJson.bin }
        : (pkgJson.bin || {});
    for (const [binName, relTarget] of Object.entries(bins)) {
        const absTarget = path.join(pkgDir, relTarget);
        fs.chmodSync(absTarget, 0o755);
        fs.symlinkSync(path.relative(binDir, absTarget), path.join(binDir, binName));
    }
}

function installTarballInCleanDir(tmpDir, tarballPath) {
    fs.writeFileSync(
        path.join(tmpDir, "package.json"),
        JSON.stringify({ name: "agentguard-e2e-clean", version: "1.0.0", private: true }, null, 2)
    );
    const tmpCache = path.join(tmpDir, ".npm-cache");
    fs.mkdirSync(tmpCache, { recursive: true });

    try {
        execFileSync(
            "npm",
            ["install", "--no-audit", "--no-fund", "--no-update-notifier", tarballPath],
            {
                cwd: tmpDir,
                env: {
                    ...process.env,
                    npm_config_cache: tmpCache,
                    npm_config_update_notifier: "false",
                },
                encoding: "utf8",
                stdio: ["ignore", "pipe", "pipe"],
                timeout: 120_000,
            }
        );
        return "npm-install";
    } catch (err) {
        if (strictNpmInstall) {
            throw err;
        }
        const msg = `${err?.message || ""}\n${err?.stderr || ""}`;
        if (!/ENOTFOUND|EAI_AGAIN|ECONN|ENET|ETIMEDOUT|ENOTCACHED|EROFS|E403|403 Forbidden|network/i.test(msg)) {
            throw err;
        }
        seedOfflineInstallFromWorkspace(tmpDir, tarballPath);
        return "tarball-offline-seeded";
    }
}

async function terminateChildTree(proc, timeoutMs = 3000) {
    if (!proc) return;
    const signalTarget = (sig) => {
        if (process.platform !== "win32" && typeof proc.pid === "number" && proc.pid > 0) {
            try {
                process.kill(-proc.pid, sig);
                return;
            } catch {
                // process group may already be gone
            }
        }
        try {
            proc.kill(sig);
        } catch {
            // ignore
        }
    };

    if (proc.exitCode === null && proc.signalCode === null) {
        await new Promise((resolve) => {
            let settled = false;
            const finish = () => {
                if (settled) return;
                settled = true;
                resolve();
            };
            const killTimer = setTimeout(() => {
                signalTarget("SIGKILL");
                finish();
            }, timeoutMs);
            killTimer.unref?.();
            proc.once("close", () => {
                clearTimeout(killTimer);
                finish();
            });
            signalTarget("SIGTERM");
        });
    }

    proc.stdout?.destroy();
    proc.stderr?.destroy();
    proc.stdin?.destroy?.();
}

async function withTimeout(promise, ms, label) {
    let timer;
    try {
        return await Promise.race([
            promise,
            new Promise((_, reject) => {
                timer = setTimeout(() => reject(new Error(`Timed out after ${ms}ms during: ${label}`)), ms);
                timer.unref?.();
            }),
        ]);
    } finally {
        if (timer) clearTimeout(timer);
    }
}

function parseToolJson(res) {
    assert.notEqual(res.isError, true, `Tool call returned isError=true: ${JSON.stringify(res)}`);
    const text = res.content?.[0]?.text;
    assert.equal(typeof text, "string", "Tool response must return text content");
    return JSON.parse(text);
}

async function runFourToolCalls(client, sessionPrefix) {
    const val = parseToolJson(
        await client.callTool({
            name: "validate_tool_response",
            arguments: { data: { status: "ok", amount: 42 } },
        })
    );
    assert.equal(val.valid, true);

    const cp1 = parseToolJson(
        await client.callTool({
            name: "log_checkpoint",
            arguments: {
                session_id: `${sessionPrefix}-sess`,
                checkpoint_type: "reasoning",
                content: "Initial verified decision",
            },
        })
    );
    assert.equal(cp1.logged, true);
    assert.equal(typeof cp1.checkpoint_id, "string");

    const hist = parseToolJson(
        await client.callTool({
            name: "get_session_history",
            arguments: { session_id: `${sessionPrefix}-sess` },
        })
    );
    assert.equal(hist.total_found, 1);

    const rep = parseToolJson(
        await client.callTool({
            name: "report_tool_result",
            arguments: { tool_name: `${sessionPrefix}-upstream`, success: true, response_time_ms: 12 },
        })
    );
    assert.equal(rep.current_state, "CLOSED");

    const state = parseToolJson(
        await client.callTool({
            name: "get_circuit_state",
            arguments: { tool_name: `${sessionPrefix}-upstream` },
        })
    );
    assert.equal(state.state, "CLOSED");
}

export async function runRealClientE2e() {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-real-e2e-"));
    const packCache = path.join(tmpDir, ".pack-cache");
    fs.mkdirSync(packCache, { recursive: true });

    try {
        let tarballPath;
        if (providedTarballPath) {
            assert.equal(fs.existsSync(providedTarballPath), true, `Provided tarball not found: ${providedTarballPath}`);
            tarballPath = providedTarballPath;
        } else {
            const packedName = execFileSync("npm", ["pack", "--pack-destination", tmpDir], {
                cwd: repoRoot,
                env: { ...process.env, npm_config_cache: packCache },
                encoding: "utf8",
                stdio: ["ignore", "pipe", "pipe"],
            })
                .trim()
                .split(/\r?\n/)
                .pop();
            assert.ok(packedName && packedName.endsWith(".tgz"), `Unexpected npm pack output: ${packedName}`);
            tarballPath = path.join(tmpDir, packedName);
        }

        const installMode = installTarballInCleanDir(tmpDir, tarballPath);
        const installedEntry = path.join(tmpDir, "node_modules", "agentguard-mcp-server", "dist", "index.js");
        assert.equal(fs.existsSync(installedEntry), true, "Installed package missing dist/index.js");

        const firstLine = fs.readFileSync(installedEntry, "utf8").split(/\r?\n/, 1)[0];
        assert.equal(firstLine, "#!/usr/bin/env node", `dist/index.js must begin with node shebang, got: ${firstLine}`);

        // Verify direct OS execution of both bin aliases through npx works
        const stdioDbPath = path.join(tmpDir, "stdio.db");
        const sdkClientMod = await import(
            pathToFileURL(path.join(tmpDir, "node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js")).href
        );
        const stdioMod = await import(
            pathToFileURL(path.join(tmpDir, "node_modules/@modelcontextprotocol/sdk/dist/esm/client/stdio.js")).href
        );
        const httpMod = await import(
            pathToFileURL(path.join(tmpDir, "node_modules/@modelcontextprotocol/sdk/dist/esm/client/streamableHttp.js")).href
        );
        const { Client } = sdkClientMod;
        const { StdioClientTransport } = stdioMod;
        const { StreamableHTTPClientTransport } = httpMod;

        const runTag = `${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
        // 1. Official SDK Client over Stdio (via npx bin entry `agentguard-mcp-server --stdio`)
        const stdioTransport = new StdioClientTransport({
            command: "npx",
            args: ["--no-install", "agentguard-mcp-server", "--stdio"],
            cwd: tmpDir,
            env: {
                ...process.env,
                npm_config_update_notifier: "false",
                npm_config_yes: "true",
                AGENTGUARD_DB_PATH: stdioDbPath,
                AGENTGUARD_WEBHOOK_KEK: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                AGENTGUARD_AUDIT_KEY: "audit_e2e_secret_key_0123456789abcdef",
            },
            stderr: "pipe",
        });
        stdioTransport.stderr?.on("data", () => {
            // drain child stderr to avoid pipe backpressure stalls
        });
        const stdioClient = new Client({ name: "real-e2e-stdio", version: "1.0.0" });
        await withTimeout(stdioClient.connect(stdioTransport), 30_000, "stdioClient.connect");
        const stdioTools = await withTimeout(stdioClient.listTools(), 30_000, "stdioClient.listTools");
        assert.equal(stdioTools.tools.length, 12, `Expected 12 tools over stdio, got ${stdioTools.tools.length}`);
        await withTimeout(runFourToolCalls(stdioClient, `stdio-${runTag}`), 30_000, "stdioClient.runFourToolCalls");
        await withTimeout(stdioClient.close(), 15_000, "stdioClient.close");
        stdioTransport.stderr?.destroy?.();

        // Optional MCP Inspector CLI check when available in PATH
        let inspectorChecked = false;
        try {
            const inspectorPath = execFileSync("which", ["mcp-inspector"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
            if (inspectorPath) {
                const inspOut = execFileSync(
                    inspectorPath,
                    ["--cli", "npx", "--no-install", "agentguard-mcp-server", "--stdio", "--method", "tools/list"],
                    {
                        cwd: tmpDir,
                        env: { ...process.env, AGENTGUARD_DB_PATH: path.join(tmpDir, "insp.db") },
                        encoding: "utf8",
                    }
                );
                assert.match(inspOut, /validate_tool_response/);
                inspectorChecked = true;
            }
        } catch {
            inspectorChecked = false;
        }

        // 2. Official SDK Client over Streamable HTTP (via npx bin entry `agentguard-mcp`)
        const port = await getFreePort();
        const httpDbPath = path.join(tmpDir, "http.db");
        const apiKey = "ag_e2e_client_secret_key_0123456789abcdef0123456789abcdef";
        const adminKey = "ag_e2e_admin_secret_key_fedcba9876543210fedcba9876543210";
        const stderrRef = { buf: "" };
        const httpProc = spawn("npx", ["--no-install", "agentguard-mcp"], {
            cwd: tmpDir,
            detached: process.platform !== "win32",
            env: {
                ...process.env,
                npm_config_update_notifier: "false",
                npm_config_yes: "true",
                HOST: "127.0.0.1",
                PORT: String(port),
                AGENTGUARD_DB_PATH: httpDbPath,
                AGENTGUARD_API_KEY: apiKey,
                AGENTGUARD_ADMIN_KEY: adminKey,
                AGENTGUARD_WEBHOOK_KEK: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                AGENTGUARD_AUDIT_KEY: "audit_e2e_secret_key_0123456789abcdef",
            },
            stdio: ["ignore", "pipe", "pipe"],
        });
        httpProc.stdout?.on("data", () => {
            // drain child stdout to avoid pipe backpressure stalls
        });
        httpProc.stderr.on("data", (chunk) => { stderrRef.buf += chunk.toString(); });

        try {
            await waitForReadyz(`http://127.0.0.1:${port}/readyz`, httpProc, stderrRef);
            const httpTransport = new StreamableHTTPClientTransport(
                new URL(`http://127.0.0.1:${port}/mcp`),
                {
                    requestInit: {
                        headers: {
                            Authorization: `Bearer ${apiKey}`,
                        },
                    },
                }
            );
            const httpClient = new Client({ name: "real-e2e-http", version: "1.0.0" });
            await withTimeout(httpClient.connect(httpTransport), 30_000, "httpClient.connect");
            const httpTools = await withTimeout(httpClient.listTools(), 30_000, "httpClient.listTools");
            assert.equal(httpTools.tools.length, 12, `Expected 12 tools over Streamable HTTP, got ${httpTools.tools.length}`);
            await withTimeout(runFourToolCalls(httpClient, `http-${runTag}`), 30_000, "httpClient.runFourToolCalls");
            await withTimeout(httpClient.close(), 15_000, "httpClient.close");
        } finally {
            await terminateChildTree(httpProc, 3000);
        }

        return {
            installMode,
            stdioToolCount: stdioTools.tools.length,
            inspectorChecked,
            httpPort: port,
        };
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
    runRealClientE2e()
        .then((summary) => {
            console.log("REAL_CLIENT_E2E_OK", JSON.stringify(summary));
        })
        .catch((err) => {
            console.error(err);
            process.exit(1);
        });
}
