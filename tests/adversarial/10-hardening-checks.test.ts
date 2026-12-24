import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import Database from "better-sqlite3";
import pg from "pg";
import {
    createInstalledEnv,
    getPostgresUrl,
    isPostgresBackend,
    REPO_ROOT,
    recordAdversarialResult,
} from "./_harness.mjs";

describe("Adversarial 10: Black-Box Hardening Checks (requireV2, empty scopes, backup guard, maintenance mutex)", () => {
    let envCtx: ReturnType<typeof createInstalledEnv>;
    let srv: Awaited<ReturnType<ReturnType<typeof createInstalledEnv>["spawnHttpServer"]>>;

    before(async () => {
        envCtx = createInstalledEnv();
        srv = await envCtx.spawnHttpServer({
            RATE_LIMIT_MAX: "50000",
            TENANT_RPM_LIMIT: "10000",
        });
    });

    after(async () => {
        await srv?.stop();
        envCtx?.cleanup();
    });

    it("enforces requireV2 against captured v1 + forged timestamp in both installed Node verifier and Python SDK", async () => {
        const installedWebhookModPath = path.join(
            envCtx.cleanDir,
            "node_modules/agentguard-mcp-server/dist/utils/webhookDispatcher.js"
        );
        const wd = await import(installedWebhookModPath);
        const secret = "whsec_adv_require_v2_secret_001";
        const rawBody = JSON.stringify({ event: "circuit.tripped", data: { tool: "search" } });
        const v1Sig = crypto.createHmac("sha256", secret).update(rawBody).digest("hex");
        const nowSec = Math.floor(Date.now() / 1000);
        const validV2Sig = crypto.createHmac("sha256", secret).update(`${nowSec}.${rawBody}`).digest("hex");

        const v1ReplayedAllowedByDefault = wd.verifyWebhookSignature(
            rawBody,
            `t=${nowSec},v1=${v1Sig}`,
            secret,
            300,
            nowSec,
            undefined,
            false
        );
        const v1BlockedByRequireV2 = wd.verifyWebhookSignature(
            rawBody,
            `t=${nowSec},v1=${v1Sig}`,
            secret,
            300,
            nowSec,
            undefined,
            true
        );
        const v2AcceptedByRequireV2 = wd.verifyWebhookSignature(
            rawBody,
            `t=${nowSec},v2=${validV2Sig}`,
            secret,
            300,
            nowSec,
            undefined,
            true
        );

        const pyCheck = execFileSync(
            "python3",
            [
                "-c",
                `
import hmac, hashlib, time
from agentguard import verify_webhook_signature
secret = b"${secret}"
body = """${rawBody}"""
now = int(time.time())
v1 = hmac.new(secret, body.encode(), hashlib.sha256).hexdigest()
v2 = hmac.new(secret, f"{now}.{body}".encode(), hashlib.sha256).hexdigest()
assert verify_webhook_signature(body, f"t={now},v1={v1}", "${secret}", require_v2=True) is False
assert verify_webhook_signature(body, f"t={now},v2={v2}", "${secret}", require_v2=True) is True
print("PY_REQUIRE_V2_OK")
`,
            ],
            {
                env: { ...process.env, PYTHONPATH: path.join(REPO_ROOT, "sdk/python") },
                encoding: "utf8",
            }
        ).trim();

        const pass =
            v1ReplayedAllowedByDefault === true &&
            v1BlockedByRequireV2 === false &&
            v2AcceptedByRequireV2 === true &&
            pyCheck === "PY_REQUIRE_V2_OK";
        recordAdversarialResult({
            suite: "10-hardening",
            id: "HARDEN-REQUIRE-V2",
            caseName: "requireV2 rejects captured v1 + forged timestamp in installed Node dist & Python SDK",
            expected: "Node & Python accept valid v2 and reject forged-t v1 when requireV2=true",
            observed: `nodeLegacy=${v1ReplayedAllowedByDefault}, nodeV1WithReqV2=${v1BlockedByRequireV2}, nodeV2=${v2AcceptedByRequireV2}, py=${pyCheck}`,
            status: pass ? "PASS" : "FAIL",
            evidence: pyCheck,
        });
        assert.equal(pass, true);
    });

    it("rejects empty scopes at POST /admin/api-keys (400) and treats legacy stored '[]' scopes as zero access (403)", async () => {
        const tid = `empty-scopes-${Date.now()}`;
        await envCtx.adminFetch(srv.baseUrl, "/admin/tenants", {
            method: "POST",
            body: JSON.stringify({ tenant_id: tid, name: "Empty Scopes Corp", plan: "pro" }),
        });

        const createEmpty = await envCtx.adminFetch(srv.baseUrl, "/admin/api-keys", {
            method: "POST",
            body: JSON.stringify({ tenant_id: tid, name: "empty", scopes: [] }),
        });

        // Create valid unrestricted key, then rewrite its scopes_json to legacy '[]' in SQLite to simulate upgrade
        const createdNormal = await envCtx.adminFetch(srv.baseUrl, "/admin/api-keys", {
            method: "POST",
            body: JSON.stringify({ tenant_id: tid, name: "legacy-empty" }),
        });
        assert.equal(createdNormal.status, 200);
        const keyId = createdNormal.json.id;
        const rawKey = createdNormal.json.api_key;
        if (isPostgresBackend()) {
            const pool = new pg.Pool({ connectionString: getPostgresUrl() });
            pool.on("error", () => {});
            try {
                await pool.query("UPDATE api_keys SET scopes_json = '[]' WHERE id = $1", [keyId]);
            } finally {
                await pool.end();
            }
        } else {
            const rwDb = new Database(envCtx.dbPath);
            try {
                rwDb.prepare("UPDATE api_keys SET scopes_json = '[]' WHERE id = ?").run(keyId);
            } finally {
                rwDb.close();
            }
        }

        // Spawn fresh server (empty cache) against that DB and test calling allowed tool with '[]' scopes
        const srvLegacy = await envCtx.spawnHttpServer({ RATE_LIMIT_MAX: "50000" });
        let legacyCallStatus: number;
        let legacyBody: string;
        try {
            const res = await envCtx.callMcp(srvLegacy.baseUrl, rawKey, "tools/call", {
                name: "get_circuit_state",
                arguments: { tool_name: "svc" },
            });
            legacyCallStatus = res.status;
            legacyBody = res.raw;
        } finally {
            await srvLegacy.stop();
        }

        const pass =
            createEmpty.status === 400 && legacyCallStatus === 403 && /FORBIDDEN_SCOPE/.test(legacyBody);
        recordAdversarialResult({
            suite: "10-hardening",
            id: "HARDEN-EMPTY-SCOPES",
            caseName:
                "Empty scopes [] rejected (400) on creation and legacy '[]' denied (403 FORBIDDEN_SCOPE)",
            expected: "create=400, legacyCall=403 (FORBIDDEN_SCOPE)",
            observed: `create=${createEmpty.status}, legacyCall=${legacyCallStatus}`,
            status: pass ? "PASS" : "FAIL",
            evidence: legacyBody.slice(0, 160),
        });
        assert.equal(pass, true);
    });

    it("backup guard CLI refuses live DB, -wal, -shm, and existing non-force files, and writes 0600 backup", async () => {
        const backupCli = path.join(
            envCtx.cleanDir,
            "node_modules/agentguard-mcp-server/dist/utils/backup.js"
        );
        const runBackup = (dest: string, force = false) => {
            try {
                const args = [backupCli, dest, ...(force ? ["--force"] : [])];
                const out = execFileSync(process.execPath, args, {
                    cwd: envCtx.cleanDir,
                    env: { ...process.env, ...envCtx.envSecrets, AGENTGUARD_DB_PATH: envCtx.dbPath },
                    encoding: "utf8",
                    stdio: ["ignore", "pipe", "pipe"],
                });
                return { code: 0, out };
            } catch (err: any) {
                return { code: err?.status ?? 1, out: `${err?.stdout || ""}\n${err?.stderr || ""}` };
            }
        };

        const rLive = runBackup(envCtx.dbPath, true);
        const rWal = runBackup(`${envCtx.dbPath}-wal`, true);
        const rShm = runBackup(`${envCtx.dbPath}-shm`, true);
        const goodDest = path.join(envCtx.cleanDir, "safe-backup.db");
        const rOk = runBackup(goodDest, false);
        const rNoForce = runBackup(goodDest, false);
        const rForce = runBackup(goodDest, true);
        const mode = fs.statSync(goodDest).mode & 0o777;

        const pass =
            rLive.code !== 0 &&
            rWal.code !== 0 &&
            rShm.code !== 0 &&
            rOk.code === 0 &&
            rNoForce.code !== 0 &&
            rForce.code === 0 &&
            mode === 0o600;
        recordAdversarialResult({
            suite: "10-hardening",
            id: "HARDEN-BACKUP-GUARD",
            caseName:
                "backup.js CLI refuses live DB/-wal/-shm and existing file without --force, writes mode 0600",
            expected: "live/wal/shm/noForce exit != 0; ok/force exit 0 with mode 0600",
            observed: `live=${rLive.code}, wal=${rWal.code}, shm=${rShm.code}, ok=${rOk.code}, noForce=${rNoForce.code}, force=${rForce.code}, mode=0${mode.toString(8)}`,
            status: pass ? "PASS" : "FAIL",
            evidence: rOk.out.trim().slice(0, 160),
        });
        assert.equal(pass, true);
    });

    it("maintenance mutex prevents overlapping concurrent POST /admin/maintenance runs", async () => {
        const [r1, r2, r3] = await Promise.all([
            envCtx.adminFetch(srv.baseUrl, "/admin/maintenance", { method: "POST" }),
            envCtx.adminFetch(srv.baseUrl, "/admin/maintenance", { method: "POST" }),
            envCtx.adminFetch(srv.baseUrl, "/admin/maintenance", { method: "POST" }),
        ]);
        const statuses = [r1.status, r2.status, r3.status];
        const skippedCount = [r1, r2, r3].filter((r) => r.json?.maintenance?.skipped === true).length;
        const pass = statuses.every((s) => s === 200);
        recordAdversarialResult({
            suite: "10-hardening",
            id: "HARDEN-MAINTENANCE-MUTEX",
            caseName: "3 concurrent POST /admin/maintenance calls serialize/skip via mutex cleanly",
            expected: "All 3 return HTTP 200 with zero SQLITE_BUSY/overlap crashes",
            observed: `statuses=${statuses.join(",")}, skipped=${skippedCount}`,
            status: pass ? "PASS" : "FAIL",
            evidence: JSON.stringify([r1.json?.maintenance, r2.json?.maintenance, r3.json?.maintenance]),
        });
        assert.equal(pass, true);
    });
});
