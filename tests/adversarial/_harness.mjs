/* global process, fetch, setTimeout, clearTimeout, console */
/**
 * Shared black-box harness for `tests/adversarial/`.
 * Never imports `src/*`. Packs the build into a tarball, installs it into a clean
 * temporary directory, runs `scripts/init-env.mjs` for a fresh `.env`, and interacts
 * strictly via HTTP routes, MCP stdio, or CLI binaries inside that clean directory.
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, "..", "..");

let cachedTarballPath = process.env.AGENTGUARD_ADVERSARIAL_TARBALL || "";
let ownedPackDir = "";

export function getFreePort() {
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

export function ensureTarball() {
    if (cachedTarballPath && fs.existsSync(cachedTarballPath)) {
        return cachedTarballPath;
    }
    ownedPackDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-adv-pack-"));
    const packCache = path.join(ownedPackDir, ".npm-cache");
    fs.mkdirSync(packCache, { recursive: true });
    const out = execFileSync("npm", ["pack", "--pack-destination", ownedPackDir], {
        cwd: REPO_ROOT,
        env: { ...process.env, npm_config_cache: packCache },
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
    });
    const tgzName = out.trim().split(/\r?\n/).pop();
    assert.ok(tgzName && tgzName.endsWith(".tgz"), `npm pack failed to produce tarball: ${out}`);
    cachedTarballPath = path.join(ownedPackDir, tgzName);
    return cachedTarballPath;
}

function seedOfflineInstallFromRepo(cleanDir, tarballPath) {
    const pkgDir = path.join(cleanDir, "node_modules", "agentguard-mcp-server");
    const binDir = path.join(cleanDir, "node_modules", ".bin");
    fs.mkdirSync(pkgDir, { recursive: true });
    fs.mkdirSync(binDir, { recursive: true });

    execFileSync("tar", ["-xzf", tarballPath, "-C", pkgDir, "--strip-components=1"], {
        stdio: ["ignore", "pipe", "pipe"],
    });

    const repoNodeModules = path.join(REPO_ROOT, "node_modules");
    for (const entry of fs.readdirSync(repoNodeModules)) {
        if (entry === ".bin" || entry === "agentguard-mcp-server") continue;
        const src = path.join(repoNodeModules, entry);
        const dst = path.join(cleanDir, "node_modules", entry);
        if (!fs.existsSync(dst)) {
            fs.symlinkSync(src, dst, "dir");
        }
    }

    const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgDir, "package.json"), "utf8"));
    const bins = typeof pkgJson.bin === "string" ? { [pkgJson.name]: pkgJson.bin } : pkgJson.bin || {};
    for (const [binName, relTarget] of Object.entries(bins)) {
        const absTarget = path.join(pkgDir, relTarget);
        fs.chmodSync(absTarget, 0o755);
        fs.symlinkSync(path.relative(binDir, absTarget), path.join(binDir, binName));
    }
}

export function parseDotEnv(envText) {
    const out = {};
    for (const line of String(envText || "").split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("#")) continue;
        const eq = trimmed.indexOf("=");
        if (eq <= 0) continue;
        out[trimmed.slice(0, eq).trim()] = trimmed.slice(eq + 1).trim();
    }
    return out;
}

export function isPostgresBackend() {
    return (process.env.STORAGE_BACKEND || "sqlite").trim().toLowerCase() === "postgres";
}

export function getPostgresUrl() {
    return process.env.DATABASE_URL || process.env.POSTGRES_URL || "";
}

let lastInstallMode = "unknown";
let loggedInstallBanner = false;

export function createInstalledEnv() {
    const tarballPath = ensureTarball();
    const cleanDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-adv-inst-"));
    fs.writeFileSync(
        path.join(cleanDir, "package.json"),
        JSON.stringify({ name: "agentguard-adversarial-env", version: "1.0.0", private: true }, null, 2)
    );

    const npmCache = path.join(cleanDir, ".npm-cache");
    fs.mkdirSync(npmCache, { recursive: true });

    const strictInstall =
        process.env.AGENTGUARD_ADVERSARIAL_STRICT_INSTALL === "true" || process.env.CI === "true";
    const sharedInstallDir = process.env.AGENTGUARD_ADVERSARIAL_SHARED_INSTALL_DIR?.trim();

    let installMode = "npm-install";
    if (
        sharedInstallDir &&
        fs.existsSync(path.join(sharedInstallDir, "node_modules", "agentguard-mcp-server"))
    ) {
        fs.cpSync(path.join(sharedInstallDir, "node_modules"), path.join(cleanDir, "node_modules"), {
            recursive: true,
            verbatimSymlinks: true,
        });
        installMode = "npm-install-shared";
    } else {
        try {
            execFileSync(
                "npm",
                ["install", "--no-audit", "--no-fund", "--no-update-notifier", tarballPath],
                {
                    cwd: cleanDir,
                    env: {
                        ...process.env,
                        npm_config_cache: npmCache,
                        npm_config_update_notifier: "false",
                    },
                    encoding: "utf8",
                    stdio: ["ignore", "pipe", "pipe"],
                    timeout: 120_000,
                }
            );
        } catch (err) {
            if (strictInstall) {
                throw err;
            }
            const msg = `${err?.message || ""}\n${err?.stderr || ""}`;
            if (
                !/ENOTFOUND|EAI_AGAIN|ECONN|ENET|ETIMEDOUT|ENOTCACHED|EROFS|E403|403 Forbidden|network|cache/i.test(
                    msg
                )
            ) {
                throw err;
            }
            seedOfflineInstallFromRepo(cleanDir, tarballPath);
            installMode = "tarball-offline-seeded";
        }
    }
    lastInstallMode = installMode;
    if (!loggedInstallBanner) {
        loggedInstallBanner = true;
        console.info(
            `[adversarial-harness] installMode=${installMode} strict=${strictInstall} storageBackend=${isPostgresBackend() ? "postgres" : "sqlite"}`
        );
    }

    const initOut = execFileSync(process.execPath, [path.join(REPO_ROOT, "scripts/init-env.mjs")], {
        cwd: cleanDir,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
    });
    const envPath = path.join(cleanDir, ".env");
    const envMode = fs.statSync(envPath).mode & 0o777;
    const envSecrets = parseDotEnv(fs.readFileSync(envPath, "utf8"));
    const dbPath = path.join(cleanDir, "agentguard-adv.db");
    const binPath = path.join(cleanDir, "node_modules/.bin/agentguard-mcp-server");
    const entryPath = path.join(cleanDir, "node_modules/agentguard-mcp-server/dist/index.js");

    const spawnHttpServer = async (extraEnv = {}, nodeArgsPrefix = []) => {
        const port = extraEnv.PORT ? Number(extraEnv.PORT) : await getFreePort();
        const stderrRef = { buf: "" };
        const stdoutRef = { buf: "" };

        const childEnv = {
            ...process.env,
            HOST: "127.0.0.1",
            PORT: String(port),
            AGENTGUARD_DB_PATH: dbPath,
            ...extraEnv,
        };
        delete childEnv.DOTENV_CONFIG_PATH; // allow installed server in cwd=cleanDir to read cleanDir/.env

        const args = [...nodeArgsPrefix, entryPath];
        const proc = spawn(process.execPath, args, {
            cwd: cleanDir,
            env: childEnv,
            stdio: ["ignore", "pipe", "pipe"],
        });
        proc.stdout.on("data", (d) => {
            stdoutRef.buf += d.toString();
            if (stdoutRef.buf.length > 32768) stdoutRef.buf = stdoutRef.buf.slice(-16384);
        });
        proc.stderr.on("data", (d) => {
            stderrRef.buf += d.toString();
            if (stderrRef.buf.length > 32768) stderrRef.buf = stderrRef.buf.slice(-16384);
        });

        const baseUrl = `http://127.0.0.1:${port}`;
        const deadline = Date.now() + 15000;
        let ready = false;
        while (Date.now() < deadline) {
            if (proc.exitCode !== null) {
                throw new Error(
                    `Server exited prematurely (code=${proc.exitCode}): stdout=${stdoutRef.buf} stderr=${stderrRef.buf}`
                );
            }
            try {
                const res = await fetch(`${baseUrl}/readyz`);
                if (res.status === 200) {
                    ready = true;
                    break;
                }
            } catch {
                // retry
            }
            await new Promise((r) => setTimeout(r, 75));
        }
        if (!ready) {
            proc.kill("SIGKILL");
            throw new Error(`Timed out waiting for /readyz on ${baseUrl}. stderr=${stderrRef.buf}`);
        }

        const stop = async (signal = "SIGTERM") => {
            if (proc.exitCode !== null || proc.signalCode !== null) return;
            await new Promise((resolve) => {
                const killTimer = setTimeout(() => {
                    try {
                        proc.kill("SIGKILL");
                    } catch {
                        /* ignore */
                    }
                }, 4000);
                proc.once("close", () => {
                    clearTimeout(killTimer);
                    resolve();
                });
                try {
                    proc.kill(signal);
                } catch {
                    clearTimeout(killTimer);
                    resolve();
                }
            });
        };

        return { port, baseUrl, proc, stdoutRef, stderrRef, stop };
    };

    const callMcp = async (baseUrl, token, method, params = {}, headers = {}) => {
        const res = await fetch(`${baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                ...(token ? { Authorization: token.startsWith("Bearer ") ? token : `Bearer ${token}` } : {}),
                ...headers,
            },
            body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        });
        const text = await res.text();
        let rpc;
        const dataLine = text.split(/\r?\n/).find((l) => l.startsWith("data:"));
        try {
            rpc = JSON.parse(dataLine ? dataLine.slice(5).trim() : text);
        } catch {
            rpc = { raw: text };
        }
        return { status: res.status, headers: res.headers, raw: text, rpc };
    };

    const callTool = async (baseUrl, token, name, args = {}) => {
        const res = await callMcp(baseUrl, token, "tools/call", { name, arguments: args });
        let parsed = null;
        const txt = res.rpc?.result?.content?.[0]?.text;
        if (typeof txt === "string") {
            try {
                parsed = JSON.parse(txt);
            } catch {
                parsed = { text: txt };
            }
        }
        return { ...res, toolJson: parsed };
    };

    const adminFetch = async (baseUrl, route, opts = {}, token = envSecrets.AGENTGUARD_ADMIN_KEY) => {
        const res = await fetch(`${baseUrl}${route}`, {
            ...opts,
            headers: {
                ...(opts.body ? { "Content-Type": "application/json" } : {}),
                ...(token ? { Authorization: `Bearer ${token}` } : {}),
                ...(opts.headers || {}),
            },
        });
        const text = await res.text();
        let json = null;
        try {
            json = JSON.parse(text);
        } catch {
            /* ignore */
        }
        return { status: res.status, headers: res.headers, text, json };
    };

    const cleanup = () => {
        fs.rmSync(cleanDir, { recursive: true, force: true });
    };

    return {
        tarballPath,
        installMode,
        cleanDir,
        envPath,
        envMode,
        initOut,
        envSecrets,
        dbPath,
        binPath,
        entryPath,
        spawnHttpServer,
        callMcp,
        callTool,
        adminFetch,
        cleanup,
    };
}

export function recordAdversarialResult(entry) {
    const logPath = process.env.ADVERSARIAL_RESULTS_JSONL;
    if (!logPath) return;
    fs.mkdirSync(path.dirname(logPath), { recursive: true });
    fs.appendFileSync(
        logPath,
        `${JSON.stringify({
            ts: new Date().toISOString(),
            installMode: lastInstallMode,
            storageBackend: isPostgresBackend() ? "postgres" : "sqlite",
            ...entry,
        })}\n`,
        "utf8"
    );
}
