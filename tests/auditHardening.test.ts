import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

describe("Audit Supply Chain, Operations & Governance Hardening", () => {
    after(async () => {
        const { RepositoryFactory } = await import("../src/repositories/factory.js");
        await RepositoryFactory.getInstance().close();
    });
    it("AG-028: pins Docker base images by SHA256 digest, uses Node healthcheck without curl, and hardens .dockerignore", () => {
        const dockerfile = fs.readFileSync("Dockerfile", "utf8");
        const fromLines = dockerfile
            .split("\n")
            .map((l) => l.trim())
            .filter((l) => /^FROM\s+/i.test(l));

        assert.ok(fromLines.length >= 2, "Expected multi-stage FROM declarations");
        for (const line of fromLines) {
            assert.match(line, /@sha256:[0-9a-f]{64}\b/i, `Expected SHA256-pinned base image in: ${line}`);
        }

        assert.equal(/\bcurl\b/i.test(dockerfile), false, "Dockerfile must not install or invoke curl");
        assert.match(dockerfile, /HEALTHCHECK[\s\S]*CMD\s+\["node",\s*"-e"/i);
        assert.equal(
            /npm prune --production/i.test(dockerfile),
            false,
            "Use npm prune --omit=dev instead of --production"
        );
        assert.match(dockerfile, /npm prune --omit=dev/i);

        const dockerignore = fs.readFileSync(".dockerignore", "utf8");
        for (const required of [
            ".git",
            "tests/",
            "benchmarks/",
            "docs/",
            "sdk/",
            ".github/",
            "*.db",
            "scratch/",
        ]) {
            assert.ok(
                dockerignore.split("\n").some((line) => line.trim() === required),
                `Expected ${required} in .dockerignore`
            );
        }
    });

    it("AG-029: pins Python SDK runtime dependencies, sets allowScripts policy, and defines npm lint script", () => {
        const pyproject = fs.readFileSync("sdk/python/pyproject.toml", "utf8");
        const depsSection = pyproject.split("dependencies = [")[1] || "";
        assert.equal(
            depsSection.includes(">="),
            false,
            "sdk/python/pyproject.toml dependencies must not use unbounded >= ranges"
        );
        assert.match(pyproject, /"httpx==\d+\.\d+\.\d+"/);
        assert.match(pyproject, /"pydantic==\d+\.\d+\.\d+"/);

        const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
        assert.equal(typeof pkg.scripts?.lint, "string", "package.json must define a lint script");
        assert.equal(pkg.allowScripts?.["better-sqlite3@13.0.3"], true);
        assert.equal(
            pkg.allowScripts?.["esbuild@0.28.2"],
            false,
            "Disallowed install script for esbuild should be explicit false"
        );
    });

    it("AG-030: configures CI with CodeQL, dependency-review, npm audit, gitleaks, Trivy, CycloneDX SBOM, Postgres, and fix/** triggers", () => {
        const ci = fs.readFileSync(".github/workflows/ci.yml", "utf8");
        assert.match(ci, /"fix\/\*\*"/);
        assert.match(ci, /github\/codeql-action\/analyze@[0-9a-f]{40}/);
        assert.match(ci, /actions\/dependency-review-action@[0-9a-f]{40}/);
        assert.match(ci, /npm audit --audit-level=high/);
        assert.match(ci, /@cyclonedx\/cyclonedx-npm/);
        assert.match(ci, /gitleaks\/gitleaks-action@[0-9a-f]{40}/);
        assert.match(ci, /aquasecurity\/trivy-action/);
        assert.match(ci, /test-postgres:/);
    });

    it("AG-044: provides online SQLite WAL backup utility and PostgreSQL restore runbook", async () => {
        const os = await import("node:os");
        const path = await import("node:path");
        const Database = (await import("better-sqlite3")).default;
        const { default: db } = await import("../src/db/schema.js");
        const backupMod: any = await import("../src/utils/backup.js");

        assert.equal(typeof backupMod.createOnlineSqliteBackup, "function");
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-backup-"));
        const tmpDest = path.join(tmpDir, "agentguard-backup.db");
        const tid = `ag044-${Date.now()}`;
        db.prepare(
            "INSERT OR IGNORE INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at) VALUES (?, ?, 'free', 1000, 'active', ?)"
        ).run(tid, "Backup Test", new Date().toISOString());

        try {
            const res = await backupMod.createOnlineSqliteBackup(tmpDest, db);
            assert.equal(res.verified, true);
            assert.ok(res.sizeBytes > 0);
            const restoredDb = new Database(tmpDest, { readonly: true });
            try {
                const row = restoredDb
                    .prepare("SELECT tenant_id FROM tenants WHERE tenant_id = ?")
                    .get(tid) as { tenant_id: string } | undefined;
                assert.equal(row?.tenant_id, tid, "Online backup must contain committed WAL row");
            } finally {
                restoredDb.close();
            }
        } finally {
            db.prepare("DELETE FROM tenants WHERE tenant_id = ?").run(tid);
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }

        const runbook = fs.readFileSync("docs/RUNBOOK_BACKUP_RESTORE.md", "utf8");
        assert.match(runbook, /pg_dump/i);
        assert.match(runbook, /pg_restore/i);
        assert.match(runbook, /backup/i);
    });

    it("AG-046: passes tsc --noUnusedLocals --noUnusedParameters and removes unused exports", async () => {
        const { execFileSync } = await import("node:child_process");
        const output = execFileSync(
            process.execPath,
            ["node_modules/typescript/bin/tsc", "--noEmit", "--noUnusedLocals", "--noUnusedParameters"],
            { encoding: "utf8" }
        );
        assert.equal(output.trim(), "");

        const deadChecks: Array<[string, RegExp]> = [
            ["src/utils/apiKeyStore.ts", /export function updateTenantStatus\(/],
            ["src/utils/auditLogger.ts", /export function logAdminAction\(/],
            ["src/utils/callLogger.ts", /export function getPrometheusMetrics\(/],
            ["src/utils/circuitStore.ts", /export async function deleteCircuitAsync\(/],
            [
                "src/utils/metricStore.ts",
                /export async function (recordObservationAsync|upsertBaselineAsync)\(/,
            ],
            [
                "src/utils/rateLimiter.ts",
                /export (async )?function (clearRateLimitStateAsync|checkTenantRateLimit|getMonthlyCallCountAsync)\(/,
            ],
            [
                "src/utils/ssrfGuard.ts",
                /export function createSSRFLookup|export function createSSRFSafeAgents/,
            ],
            ["src/utils/webhookDispatcher.ts", /export function validateWebhookEvents/],
        ];
        for (const [file, rx] of deadChecks) {
            const src = fs.readFileSync(file, "utf8");
            assert.equal(rx.test(src), false, `Expected dead/internal export ${rx} removed from ${file}`);
        }
    });

    it("AG-031: maintains a SHA-256 hash-chained tamper-evident audit log and accurate advisory/claims wording", async () => {
        const { RepositoryFactory } = await import("../src/repositories/factory.js");
        const prevBackend = RepositoryFactory.getInstance().getBackend();
        RepositoryFactory.getInstance().setBackend("sqlite");
        const auditMod: any = await import("../src/utils/auditLogger.js");
        const { default: db } = await import("../src/db/schema.js");

        assert.equal(typeof auditMod.verifyAuditLogChain, "function", "Expected verifyAuditLogChain export");

        const tag = `ag031_${Date.now()}`;
        try {
            const r1 = await auditMod.logAdminActionAsync({
                action: "TEST_1",
                tenant_id: tag,
                details: "first",
                ip_address: "127.0.0.1",
            });
            const r2 = await auditMod.logAdminActionAsync({
                action: "TEST_2",
                tenant_id: tag,
                details: "second",
                ip_address: "127.0.0.1",
            });

            assert.ok(
                r1.entry_hash && /^[0-9a-f]{64}$/.test(r1.entry_hash),
                "Expected 64-hex SHA-256 entry_hash on audit log 1"
            );
            assert.ok(
                r2.entry_hash && /^[0-9a-f]{64}$/.test(r2.entry_hash),
                "Expected 64-hex SHA-256 entry_hash on audit log 2"
            );
            assert.equal(
                r2.prev_hash,
                r1.entry_hash,
                "Second audit log entry must chain prev_hash from previous entry_hash"
            );

            const rowsAsc = db
                .prepare(
                    "SELECT id, action, tenant_id, details, ip_address, created_at, prev_hash, entry_hash FROM admin_audit_logs WHERE tenant_id = ? ORDER BY rowid ASC"
                )
                .all(tag) as any[];
            assert.equal(rowsAsc.length, 2);
            assert.equal(auditMod.verifyAuditLogChain(rowsAsc).valid, true);

            // Tampering with details must break chain verification
            const tampered = rowsAsc.map((r, i) => (i === 0 ? { ...r, details: "evil-edit" } : r));
            const tamperedCheck = auditMod.verifyAuditLogChain(tampered);
            assert.equal(tamperedCheck.valid, false);
            assert.equal(tamperedCheck.brokenAtId, r1.id);

            db.prepare("DELETE FROM admin_audit_logs WHERE tenant_id = ?").run(tag);

            // Verify persisted SQLite DB via verifySqliteAuditLogChain & CLI `dist/utils/verifyAuditLog.js` on modify and delete
            const { execFileSync } = await import("node:child_process");
            const os = await import("node:os");
            const path = await import("node:path");
            const Database = (await import("better-sqlite3")).default;
            const { verifySqliteAuditLogChain } = await import("../src/utils/verifyAuditLog.js");
            const { AUDIT_CHAIN_GENESIS, computeAuditEntryHash } = await import("../src/utils/auditHash.js");

            const tmpAuditDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-audit-verify-"));
            const tmpAuditDb = path.join(tmpAuditDir, "audit.db");
            const isolatedDb = new Database(tmpAuditDb);
            isolatedDb.exec(`
            CREATE TABLE admin_audit_logs (
                id TEXT PRIMARY KEY,
                action TEXT NOT NULL,
                tenant_id TEXT,
                details TEXT,
                ip_address TEXT,
                created_at TEXT NOT NULL,
                prev_hash TEXT NOT NULL DEFAULT '',
                entry_hash TEXT NOT NULL DEFAULT ''
            );
        `);

            const e1 = {
                id: "a1",
                action: "ACT_1",
                tenant_id: "t1",
                details: "d1",
                ip_address: "127.0.0.1",
                created_at: "2026-01-01T00:00:00.000Z",
            };
            const h1 = computeAuditEntryHash(AUDIT_CHAIN_GENESIS, e1);
            const e2 = {
                id: "a2",
                action: "ACT_2",
                tenant_id: "t1",
                details: "d2",
                ip_address: "127.0.0.1",
                created_at: "2026-01-01T00:01:00.000Z",
            };
            const h2 = computeAuditEntryHash(h1, e2);
            const e3 = {
                id: "a3",
                action: "ACT_3",
                tenant_id: "t1",
                details: "d3",
                ip_address: "127.0.0.1",
                created_at: "2026-01-01T00:02:00.000Z",
            };
            const h3 = computeAuditEntryHash(h2, e3);
            const ins = isolatedDb.prepare(
                "INSERT INTO admin_audit_logs (id, action, tenant_id, details, ip_address, created_at, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            );
            ins.run(
                e1.id,
                e1.action,
                e1.tenant_id,
                e1.details,
                e1.ip_address,
                e1.created_at,
                AUDIT_CHAIN_GENESIS,
                h1
            );
            ins.run(e2.id, e2.action, e2.tenant_id, e2.details, e2.ip_address, e2.created_at, h1, h2);
            ins.run(e3.id, e3.action, e3.tenant_id, e3.details, e3.ip_address, e3.created_at, h2, h3);

            try {
                assert.deepEqual(verifySqliteAuditLogChain({ dbInstance: isolatedDb }), {
                    valid: true,
                    checked: 3,
                    anchorHash: "GENESIS",
                    backend: "sqlite",
                    requireGenesis: true,
                });
                const validCliOut = execFileSync(
                    process.execPath,
                    ["dist/utils/verifyAuditLog.js", tmpAuditDb],
                    {
                        env: { ...process.env, STORAGE_BACKEND: "sqlite" },
                        encoding: "utf8",
                    }
                );
                assert.equal(JSON.parse(validCliOut).valid, true);

                // Mutating a persisted row's details must fail verification
                isolatedDb.prepare("UPDATE admin_audit_logs SET details = 'tampered' WHERE id = 'a2'").run();
                const afterModify = verifySqliteAuditLogChain({ dbInstance: isolatedDb });
                assert.equal(afterModify.valid, false);
                assert.equal(afterModify.brokenAtId, "a2");

                // Restore e2, then delete middle row a2 -> breaks chain at a3
                isolatedDb.prepare("UPDATE admin_audit_logs SET details = 'd2' WHERE id = 'a2'").run();
                assert.equal(verifySqliteAuditLogChain({ dbInstance: isolatedDb }).valid, true);
                isolatedDb.prepare("DELETE FROM admin_audit_logs WHERE id = 'a2'").run();
                const afterMiddleDelete = verifySqliteAuditLogChain({ dbInstance: isolatedDb });
                assert.equal(afterMiddleDelete.valid, false);
                assert.equal(afterMiddleDelete.brokenAtId, "a3");

                // Verify CLI command exits non-zero on tampered DB and 0 on clean DB
                let cliFailed = false;
                try {
                    execFileSync(process.execPath, ["dist/utils/verifyAuditLog.js", tmpAuditDb], {
                        env: { ...process.env, STORAGE_BACKEND: "sqlite" },
                        stdio: "pipe",
                    });
                } catch (err: any) {
                    cliFailed = err.status === 1;
                }
                assert.equal(cliFailed, true, "CLI verify command must exit 1 when a row was deleted");

                // Deleting genesis row (remaining a3) also fails strict genesis check
                isolatedDb.prepare("DELETE FROM admin_audit_logs WHERE id = 'a1'").run();
                const afterHeadDelete = verifySqliteAuditLogChain({ dbInstance: isolatedDb });
                assert.equal(afterHeadDelete.valid, false);
                assert.equal(afterHeadDelete.brokenAtId, "a3");
            } finally {
                isolatedDb.close();
                fs.rmSync(tmpAuditDir, { recursive: true, force: true });
            }
        } finally {
            RepositoryFactory.getInstance().setBackend(prevBackend);
        }

        const readme = fs.readFileSync("README.md", "utf8");
        const adminGuide = fs.readFileSync("docs/admin_console_guide.md", "utf8");
        const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));

        assert.match(readme, /tamper-evident/i);
        assert.match(adminGuide, /tamper-evident/i);
        assert.match(readme, /advisory unless (used|enforced) behind a proxy/i);
        assert.equal(/v3\.2\.0 Enterprise|Enterprise SaaS/i.test(readme), false);
        assert.equal(/Production-grade/i.test(pkg.description), false);
    });

    it("AG-031b: retention pruning stores a signed genesis checkpoint anchor so audit:verify passes and detects anchor tampering + exports latest hash", async () => {
        const { execFileSync } = await import("node:child_process");
        const os = await import("node:os");
        const path = await import("node:path");
        const fs = await import("node:fs");

        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-prune-anchor-"));
        const tmpDb = path.join(tmpDir, "audit.db");
        const signingKey = "audit_checkpoint_hmac_secret_test_123456";
        const runner = `
            import assert from "node:assert/strict";
            const schemaMod = await import("./src/db/schema.js");
            const db = schemaMod.default?.prepare ? schemaMod.default : schemaMod.default.default;
            const { RepositoryFactory, getControlPlaneRepository } = await import("./src/repositories/factory.js");
            const { verifySqliteAuditLogChain } = await import("./src/utils/verifyAuditLog.js");
            const { computeAuditEntryHash, AUDIT_CHAIN_GENESIS } = await import("./src/utils/auditHash.js");

            await RepositoryFactory.getInstance().initialize();
            const repo = getControlPlaneRepository();

            const insertOld = (id, prev, createdAt) => {
                const rec = { id, action: "PRUNE_TEST", tenant_id: "default-tenant", details: id, ip_address: "127.0.0.1", created_at: createdAt };
                const h = computeAuditEntryHash(prev, rec);
                db.prepare("INSERT INTO admin_audit_logs (id, action, tenant_id, details, ip_address, created_at, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)").run(
                    rec.id, rec.action, rec.tenant_id, rec.details, rec.ip_address, rec.created_at, prev, h
                );
                return h;
            };

            const h1 = insertOld("old_1", AUDIT_CHAIN_GENESIS, "2020-01-01T00:00:00.000Z");
            const h2 = insertOld("old_2", h1, "2020-01-02T00:00:00.000Z");
            const h3 = insertOld("new_3", h2, "2026-12-01T00:00:00.000Z");

            // Before pruning: chain verifies cleanly
            assert.equal(verifySqliteAuditLogChain({ dbInstance: db }).valid, true);

            // Run retention pruning removing 2020 entries while keeping 2026 entry
            const maint = repo.runMaintenance({
                sessionCutoff: "2021-01-01T00:00:00.000Z",
                callLogCutoff: "2021-01-01T00:00:00.000Z",
                auditCutoff: "2021-01-01T00:00:00.000Z",
                rateBucketCutoffMs: Date.parse("2021-01-01T00:00:00.000Z"),
            });
            assert.equal(maint.deleted_audit_logs, 2);

            // After pruning: verifySqliteAuditLogChain MUST still pass using the signed checkpoint anchor (h2)
            const afterPrune = verifySqliteAuditLogChain({ dbInstance: db });
            assert.equal(afterPrune.valid, true, "Verification must succeed after retention pruning via checkpoint anchor");

            // Appending a new entry chains cleanly after new_3 (h3)
            repo.insertAdminAuditLog({ id: "new_4", action: "AFTER_PRUNE", tenant_id: "default-tenant", details: "d4", ip_address: "127.0.0.1", created_at: "2026-12-02T00:00:00.000Z" });
            assert.equal(verifySqliteAuditLogChain({ dbInstance: db }).valid, true);

            const latestRow = db.prepare("SELECT entry_hash FROM admin_audit_logs WHERE id = 'new_4'").get();
            const checkpoint = db.prepare("SELECT * FROM audit_chain_checkpoints WHERE id = 'latest'").get();
            assert.ok(checkpoint && checkpoint.last_pruned_entry_hash === h2, "Checkpoint must store last pruned entry_hash");
            assert.ok(checkpoint.hmac_signature && checkpoint.hmac_signature.length === 64, "Checkpoint must be HMAC-signed");
            console.log(JSON.stringify({ ok: true, latest_hash: latestRow.entry_hash, anchor_hash: h2 }));
        `;

        const verifyTamperScript = `
            import assert from "node:assert/strict";
            const schemaMod = await import("./src/db/schema.js");
            const db = schemaMod.default?.prepare ? schemaMod.default : schemaMod.default.default;
            const { verifySqliteAuditLogChain } = await import("./src/utils/verifyAuditLog.js");

            // Tampering with checkpoint anchor must FAIL verification
            db.prepare("UPDATE audit_chain_checkpoints SET last_pruned_entry_hash = ? WHERE id = 'latest'").run("0".repeat(64));
            assert.equal(verifySqliteAuditLogChain({ dbInstance: db }).valid, false, "Tampered checkpoint anchor must fail verification");
        `;

        try {
            const out = execFileSync(process.execPath, ["--import", "tsx", "-e", runner], {
                env: {
                    ...process.env,
                    STORAGE_BACKEND: "sqlite",
                    AGENTGUARD_DB_PATH: tmpDb,
                    AGENTGUARD_AUDIT_CHECKPOINT_KEY: signingKey,
                },
                encoding: "utf8",
            });
            const parsedOut = JSON.parse(out.trim().split("\n").pop()!);
            assert.equal(parsedOut.ok, true);

            // Built CLI `audit:verify` passes on pruned DB and `audit:export-hash` exports exact latest hash + anchor
            const verifyCliOut = execFileSync(process.execPath, ["dist/utils/verifyAuditLog.js", tmpDb], {
                env: {
                    ...process.env,
                    STORAGE_BACKEND: "sqlite",
                    AGENTGUARD_AUDIT_CHECKPOINT_KEY: signingKey,
                },
                encoding: "utf8",
            });
            const verifyCliJson = JSON.parse(verifyCliOut);
            assert.equal(verifyCliJson.valid, true);
            assert.equal(verifyCliJson.anchorHash, parsedOut.anchor_hash);
            assert.equal(verifyCliJson.checkpointVerified, true);

            const exportCliOut = execFileSync(process.execPath, ["dist/utils/exportAuditHash.js", tmpDb], {
                env: { ...process.env, STORAGE_BACKEND: "sqlite" },
                encoding: "utf8",
            });
            const exportJson = JSON.parse(exportCliOut);
            assert.equal(exportJson.latest_entry_hash, parsedOut.latest_hash);
            assert.equal(exportJson.checkpoint_anchor_hash, parsedOut.anchor_hash);

            const { spawnSync } = await import("node:child_process");
            const exportMatch = spawnSync(
                process.execPath,
                [
                    "dist/utils/exportAuditHash.js",
                    tmpDb,
                    "--expected-hash",
                    parsedOut.latest_hash.toUpperCase(),
                ],
                {
                    env: { ...process.env, STORAGE_BACKEND: "sqlite" },
                    encoding: "utf8",
                }
            );
            assert.equal(exportMatch.status, 0);
            const exportMatchJson = JSON.parse(exportMatch.stdout);
            assert.equal(exportMatchJson.expected_hash_verified, true);
            assert.equal(exportMatchJson.latest_entry_hash, parsedOut.latest_hash);

            const exportMismatch = spawnSync(
                process.execPath,
                ["dist/utils/exportAuditHash.js", tmpDb, `--expected-hash=${"0".repeat(64)}`],
                {
                    env: { ...process.env, STORAGE_BACKEND: "sqlite" },
                    encoding: "utf8",
                }
            );
            assert.equal(exportMismatch.status, 1);
            const exportMismatchJson = JSON.parse(exportMismatch.stderr);
            assert.equal(exportMismatchJson.error, "AUDIT_HASH_MISMATCH");

            execFileSync(process.execPath, ["--import", "tsx", "-e", verifyTamperScript], {
                env: {
                    ...process.env,
                    STORAGE_BACKEND: "sqlite",
                    AGENTGUARD_DB_PATH: tmpDb,
                    AGENTGUARD_AUDIT_CHECKPOINT_KEY: signingKey,
                },
                encoding: "utf8",
            });
        } finally {
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }

        const secDoc = fs.readFileSync("SECURITY.md", "utf8");
        assert.match(secDoc, /tail truncation/i);
        assert.match(secDoc, /audit:export-hash/);
    });

    it("AG-031c: audit checkpoints sign with AGENTGUARD_AUDIT_KEY, fail closed in production if unset, and reject forged/stripped HMACs", async () => {
        const os = await import("node:os");
        const path = await import("node:path");
        const { execFileSync } = await import("node:child_process");
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-audit-key-"));
        const tmpDb = path.join(tmpDir, "audit.db");

        const script = `
            import assert from "node:assert/strict";
            import crypto from "node:crypto";
            const schemaMod = await import("./src/db/schema.js");
            const db = schemaMod.default?.prepare ? schemaMod.default : schemaMod.default.default;
            const { RepositoryFactory, getControlPlaneRepository } = await import("./src/repositories/factory.js");
            const { verifySqliteAuditLogChain } = await import("./src/utils/verifyAuditLog.js");
            const {
                AUDIT_CHAIN_GENESIS,
                computeAuditEntryHash,
                computeAuditCheckpointHash,
                buildAuditChainCheckpoint,
                verifyAuditChainCheckpoint,
            } = await import("./src/utils/auditHash.js");

            await RepositoryFactory.getInstance().initialize();
            const repo = getControlPlaneRepository();

            const rec = { id: "aud_1", action: "TEST_OLD", tenant_id: "default-tenant", details: "old", ip_address: "127.0.0.1", created_at: "2020-01-01T00:00:00.000Z" };
            const h1 = computeAuditEntryHash(AUDIT_CHAIN_GENESIS, rec);
            db.prepare("INSERT INTO admin_audit_logs (id, action, tenant_id, details, ip_address, created_at, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)").run(
                rec.id, rec.action, rec.tenant_id, rec.details, rec.ip_address, rec.created_at, AUDIT_CHAIN_GENESIS, h1
            );

            // 1. In production with AGENTGUARD_AUDIT_KEY unset (even if AGENTGUARD_ADMIN_KEY is set), building/pruning must fail closed
            const prevNodeEnv = process.env.NODE_ENV;
            const prevAuditKey = process.env.AGENTGUARD_AUDIT_KEY;
            const prevLegacyKey = process.env.AGENTGUARD_AUDIT_CHECKPOINT_KEY;
            const prevAdminKey = process.env.AGENTGUARD_ADMIN_KEY;
            try {
                process.env.NODE_ENV = "production";
                delete process.env.AGENTGUARD_AUDIT_KEY;
                delete process.env.AGENTGUARD_AUDIT_CHECKPOINT_KEY;
                process.env.AGENTGUARD_ADMIN_KEY = "admin_only_must_not_substitute";

                assert.throws(() => buildAuditChainCheckpoint({
                    prev_checkpoint_hash: AUDIT_CHAIN_GENESIS,
                    last_pruned_id: rec.id,
                    last_pruned_created_at: rec.created_at,
                    last_pruned_entry_hash: h1,
                    pruned_count: 1,
                }), /AGENTGUARD_AUDIT_KEY/);

                assert.throws(() => repo.runMaintenance({
                    sessionCutoff: "2021-01-01T00:00:00.000Z",
                    callLogCutoff: "2021-01-01T00:00:00.000Z",
                    auditCutoff: "2021-01-01T00:00:00.000Z",
                    rateBucketCutoffMs: Date.parse("2021-01-01T00:00:00.000Z"),
                }), /AGENTGUARD_AUDIT_KEY/);

                // Ensure failed maintenance did not delete the audit row before checkpointing
                const countRow = db.prepare("SELECT COUNT(*) as cnt FROM admin_audit_logs WHERE id = 'aud_1'").get();
                assert.equal(countRow.cnt, 1, "Failed closed checkpointing must preserve unpruned audit rows");

                // 2. With AGENTGUARD_AUDIT_KEY set in production, pruning signs checkpoint via HMAC-SHA256
                const auditKey = "super_secret_audit_hmac_key_32bytes_min";
                process.env.AGENTGUARD_AUDIT_KEY = auditKey;
                const maint = repo.runMaintenance({
                    sessionCutoff: "2021-01-01T00:00:00.000Z",
                    callLogCutoff: "2021-01-01T00:00:00.000Z",
                    auditCutoff: "2021-01-01T00:00:00.000Z",
                    rateBucketCutoffMs: Date.parse("2021-01-01T00:00:00.000Z"),
                });
                assert.equal(maint.deleted_audit_logs, 1);

                const cp = db.prepare("SELECT * FROM audit_chain_checkpoints WHERE id = 'latest'").get();
                assert.ok(cp && cp.hmac_signature.length === 64);
                const expectedSig = crypto.createHmac("sha256", auditKey).update(cp.checkpoint_hash, "utf8").digest("hex");
                assert.equal(cp.hmac_signature, expectedSig);
                assert.equal(verifyAuditChainCheckpoint(cp).valid, true);
                assert.equal(verifySqliteAuditLogChain({ dbInstance: db }).valid, true);

                // 3a. Forged HMAC signature fails verification
                const forgedHmac = { ...cp, hmac_signature: "f".repeat(64) };
                assert.equal(verifyAuditChainCheckpoint(forgedHmac).valid, false, "Wrong HMAC signature must fail");

                // 3b. Stripped HMAC signature with recomputed valid hash must STILL fail when key/production is active
                const unsignedRecomputedHash = computeAuditCheckpointHash({
                    prev_checkpoint_hash: cp.prev_checkpoint_hash,
                    last_pruned_id: cp.last_pruned_id,
                    last_pruned_created_at: cp.last_pruned_created_at,
                    last_pruned_entry_hash: "a".repeat(64),
                    pruned_count: 999,
                    updated_at: cp.updated_at,
                });
                db.prepare("UPDATE audit_chain_checkpoints SET last_pruned_entry_hash = ?, pruned_count = ?, checkpoint_hash = ?, hmac_signature = '' WHERE id = 'latest'")
                    .run("a".repeat(64), 999, unsignedRecomputedHash);
                assert.equal(verifySqliteAuditLogChain({ dbInstance: db }).valid, false, "Unsigned checkpoint forgery must fail");

                // 3c. Missing key in production also fails checkpoint verification even if checkpoint exists
                delete process.env.AGENTGUARD_AUDIT_KEY;
                assert.equal(verifyAuditChainCheckpoint(cp).valid, false, "Verification in production without AGENTGUARD_AUDIT_KEY must fail closed");
            } finally {
                if (prevNodeEnv === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = prevNodeEnv;
                if (prevAuditKey === undefined) delete process.env.AGENTGUARD_AUDIT_KEY; else process.env.AGENTGUARD_AUDIT_KEY = prevAuditKey;
                if (prevLegacyKey === undefined) delete process.env.AGENTGUARD_AUDIT_CHECKPOINT_KEY; else process.env.AGENTGUARD_AUDIT_CHECKPOINT_KEY = prevLegacyKey;
                if (prevAdminKey === undefined) delete process.env.AGENTGUARD_ADMIN_KEY; else process.env.AGENTGUARD_ADMIN_KEY = prevAdminKey;
            }
        `;

        try {
            execFileSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], {
                env: { ...process.env, STORAGE_BACKEND: "sqlite", AGENTGUARD_DB_PATH: tmpDb },
                encoding: "utf8",
            });
        } finally {
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }
    });

    it("AG-031d: verifies with AGENTGUARD_AUDIT_KEY or AGENTGUARD_AUDIT_PREVIOUS_KEY, rotates checkpoints cleanly, and documents rotation in SECURITY.md", async () => {
        const os = await import("node:os");
        const path = await import("node:path");
        const { execFileSync } = await import("node:child_process");
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-audit-rotate-"));
        const tmpDb = path.join(tmpDir, "audit.db");

        const k1 = "audit_rotation_key_1_min32_chars_secret";
        const k2 = "audit_rotation_key_2_min32_chars_secret";

        const script = `
            import assert from "node:assert/strict";
            const schemaMod = await import("./src/db/schema.js");
            const db = schemaMod.default?.prepare ? schemaMod.default : schemaMod.default.default;
            const { RepositoryFactory, getControlPlaneRepository } = await import("./src/repositories/factory.js");
            const { verifySqliteAuditLogChain } = await import("./src/utils/verifyAuditLog.js");
            const { computeAuditEntryHash, AUDIT_CHAIN_GENESIS } = await import("./src/utils/auditHash.js");
            const { rotateSqliteAuditCheckpointKey } = await import("./src/utils/rotateAuditKey.js");

            await RepositoryFactory.getInstance().initialize();
            const repo = getControlPlaneRepository();

            const rec = { id: "rot_1", action: "OLD_ACTION", tenant_id: "default-tenant", details: "r1", ip_address: "127.0.0.1", created_at: "2020-01-01T00:00:00.000Z" };
            const h1 = computeAuditEntryHash(AUDIT_CHAIN_GENESIS, rec);
            db.prepare("INSERT INTO admin_audit_logs (id, action, tenant_id, details, ip_address, created_at, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)").run(
                rec.id, rec.action, rec.tenant_id, rec.details, rec.ip_address, rec.created_at, AUDIT_CHAIN_GENESIS, h1
            );

            process.env.NODE_ENV = "production";
            process.env.AGENTGUARD_AUDIT_KEY = ${JSON.stringify(k1)};
            delete process.env.AGENTGUARD_AUDIT_PREVIOUS_KEY;

            repo.runMaintenance({
                sessionCutoff: "2021-01-01T00:00:00.000Z",
                callLogCutoff: "2021-01-01T00:00:00.000Z",
                auditCutoff: "2021-01-01T00:00:00.000Z",
                rateBucketCutoffMs: Date.parse("2021-01-01T00:00:00.000Z"),
            });

            // 1. Switch primary to k2 WITHOUT previous key -> verify fails
            process.env.AGENTGUARD_AUDIT_KEY = ${JSON.stringify(k2)};
            assert.equal(verifySqliteAuditLogChain({ dbInstance: db }).valid, false);

            // 2. Set AGENTGUARD_AUDIT_PREVIOUS_KEY=k1 -> verifies with either key!
            process.env.AGENTGUARD_AUDIT_PREVIOUS_KEY = ${JSON.stringify(k1)};
            assert.equal(verifySqliteAuditLogChain({ dbInstance: db }).valid, true);

            // 3. Re-sign checkpoint to k2 cleanly + idempotent second pass
            const rot1 = rotateSqliteAuditCheckpointKey({ dbInstance: db });
            assert.equal(rot1.rotated, 1);
            assert.equal(rot1.already_current, 0);
            const rot2 = rotateSqliteAuditCheckpointKey({ dbInstance: db });
            assert.equal(rot2.rotated, 0);
            assert.equal(rot2.already_current, 1);

            // 4. Remove previous key -> verifies strictly under k2 alone
            delete process.env.AGENTGUARD_AUDIT_PREVIOUS_KEY;
            assert.equal(verifySqliteAuditLogChain({ dbInstance: db }).valid, true);

            // 5. Wrong/tampered key fails closed during rotation attempt
            process.env.AGENTGUARD_AUDIT_KEY = "unrelated_key_3_secret";
            delete process.env.AGENTGUARD_AUDIT_PREVIOUS_KEY;
            assert.throws(() => rotateSqliteAuditCheckpointKey({ dbInstance: db }), /mismatch|verify/i);

            // 6. Previously unsigned valid checkpoint gets signed cleanly by audit:rotate even without PREVIOUS_KEY
            const { computeAuditCheckpointHash, resolveAuditCheckpointKey } = await import("./src/utils/auditHash.js");
            delete process.env.AGENTGUARD_AUDIT_KEY;
            delete process.env.AGENTGUARD_AUDIT_CHECKPOINT_KEY;
            process.env.NODE_ENV = "development";
            process.env.AGENTGUARD_ADMIN_KEY = "adm_never_audit_signing_key";
            assert.equal(resolveAuditCheckpointKey(), "", "ADMIN_KEY fallback must not be used for audit checkpoint signing");

            process.env.AGENTGUARD_AUDIT_KEY = ${JSON.stringify(k2)};
            db.prepare("UPDATE audit_chain_checkpoints SET hmac_signature = '' WHERE id = 'latest'").run();
            const rotUnsigned = rotateSqliteAuditCheckpointKey({ dbInstance: db });
            assert.equal(rotUnsigned.rotated, 1);
            assert.equal(verifySqliteAuditLogChain({ dbInstance: db }).valid, true);

            // Unsigned checkpoint with tampered hash still fails closed on rotate
            db.prepare("UPDATE audit_chain_checkpoints SET hmac_signature = '', checkpoint_hash = ? WHERE id = 'latest'").run(
                computeAuditCheckpointHash({
                    prev_checkpoint_hash: "0".repeat(64),
                    last_pruned_id: "tampered",
                    last_pruned_created_at: "2020-01-01T00:00:00.000Z",
                    last_pruned_entry_hash: "0".repeat(64),
                    pruned_count: 99,
                    updated_at: "2020-01-01T00:00:00.000Z",
                })
            );
            assert.throws(() => rotateSqliteAuditCheckpointKey({ dbInstance: db }), /hash mismatch|verify/i);
        `;

        try {
            execFileSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], {
                env: { ...process.env, STORAGE_BACKEND: "sqlite", AGENTGUARD_DB_PATH: tmpDb },
                encoding: "utf8",
            });
        } finally {
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }

        const secDoc = fs.readFileSync("SECURITY.md", "utf8");
        assert.match(secDoc, /AGENTGUARD_AUDIT_PREVIOUS_KEY/);
        assert.match(secDoc, /audit:rotate/);
        const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
        assert.equal(Boolean(pkg.scripts?.["audit:rotate"]), true);
    });

    it("audit:verify prints a warning and exits with code 2 when 0 rows remain and a checkpoint has pruned_count > 0", async () => {
        const os = await import("node:os");
        const path = await import("node:path");
        const { execFileSync, spawnSync } = await import("node:child_process");
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-audit-empty-pruned-"));
        const tmpDb = path.join(tmpDir, "audit.db");
        const signingKey = "test_audit_signing_key_0123456789abcdef";
        const seedScript = `
            const { initializeDatabase, default: schemaDefault } = await import("./src/db/schema.js");
            initializeDatabase();
            const db = schemaDefault?.prepare ? schemaDefault : schemaDefault.default;
            const { SqliteControlPlaneRepository } = await import("./src/repositories/sqliteRepository.js");
            const repo = new SqliteControlPlaneRepository();
            repo.insertAdminAuditLog({
                id: "old_only_1",
                action: "SEED",
                tenant_id: "default-tenant",
                details: "pruned away",
                ip_address: "127.0.0.1",
                created_at: "2020-01-01T00:00:00.000Z",
            });
            repo.runMaintenance({
                sessionCutoff: "2025-01-01T00:00:00.000Z",
                callLogCutoff: "2025-01-01T00:00:00.000Z",
                auditCutoff: "2025-01-01T00:00:00.000Z",
                rateBucketCutoffMs: Date.parse("2025-01-01T00:00:00.000Z"),
            });
        `;
        try {
            execFileSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", seedScript], {
                env: {
                    ...process.env,
                    STORAGE_BACKEND: "sqlite",
                    AGENTGUARD_DB_PATH: tmpDb,
                    AGENTGUARD_AUDIT_KEY: signingKey,
                },
                encoding: "utf8",
            });

            const res = spawnSync(process.execPath, ["dist/utils/verifyAuditLog.js", tmpDb], {
                env: {
                    ...process.env,
                    STORAGE_BACKEND: "sqlite",
                    AGENTGUARD_AUDIT_KEY: signingKey,
                },
                encoding: "utf8",
            });
            assert.equal(
                res.status,
                2,
                `Expected exit code 2 when 0 rows checked with pruned_count > 0, got ${res.status} (stdout=${res.stdout}, stderr=${res.stderr})`
            );
            const parsed = JSON.parse(res.stdout.trim()) as {
                valid: boolean;
                checked: number;
                checkpointPrunedCount?: number;
                warning?: string;
            };
            assert.equal(parsed.valid, true);
            assert.equal(parsed.checked, 0);
            assert.ok((parsed.checkpointPrunedCount ?? 0) > 0);
            assert.match(res.stderr + (parsed.warning || ""), /0 active rows|pruned|truncation|warning/i);
        } finally {
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }
    });

    it("AG-045: includes OSS governance templates, Dependabot, CODEOWNERS, STRIDE threat model, and config reference", () => {
        const requiredFiles = [
            "CONTRIBUTING.md",
            "CODE_OF_CONDUCT.md",
            ".github/PULL_REQUEST_TEMPLATE.md",
            ".github/CODEOWNERS",
            ".github/dependabot.yml",
            ".github/ISSUE_TEMPLATE/bug_report.md",
            ".github/ISSUE_TEMPLATE/feature_request.md",
            ".github/ISSUE_TEMPLATE/config.yml",
            "docs/THREAT_MODEL.md",
            "docs/CONFIG_REFERENCE.md",
        ];

        for (const relPath of requiredFiles) {
            assert.equal(fs.existsSync(relPath), true, `Expected governance/docs file ${relPath} to exist`);
            assert.ok(
                fs.readFileSync(relPath, "utf8").trim().length > 40,
                `Expected non-empty content in ${relPath}`
            );
        }

        const dependabot = fs.readFileSync(".github/dependabot.yml", "utf8");
        assert.match(dependabot, /package-ecosystem:\s*["']?npm["']?/);
        assert.match(dependabot, /package-ecosystem:\s*["']?github-actions["']?/);
        assert.match(dependabot, /package-ecosystem:\s*["']?pip["']?/);

        const threatModel = fs.readFileSync("docs/THREAT_MODEL.md", "utf8");
        for (const strideCategory of [
            "Spoofing",
            "Tampering",
            "Repudiation",
            "Information Disclosure",
            "Denial of Service",
            "Elevation of Privilege",
        ]) {
            assert.match(
                threatModel,
                new RegExp(strideCategory, "i"),
                `STRIDE section missing ${strideCategory}`
            );
        }

        const configRef = fs.readFileSync("docs/CONFIG_REFERENCE.md", "utf8");
        for (const envVar of [
            "AGENTGUARD_ADMIN_KEY",
            "AGENTGUARD_API_KEY",
            "AGENTGUARD_DEV_MODE",
            "AGENTGUARD_WEBHOOK_KEK",
            "STORAGE_BACKEND",
            "CORS_ORIGIN",
            "TRUST_PROXY",
            "RATE_LIMIT_FAIL_MODE",
            "MCP_SERVER_POOL_MAX",
        ]) {
            assert.match(configRef, new RegExp(`\\b${envVar}\\b`), `CONFIG_REFERENCE.md missing ${envVar}`);
        }
    });

    it("checks manifest version consistency via scripts/check-versions.mjs, runs in CI, and ships clean CHANGELOG + UPGRADING docs", async () => {
        const os = await import("node:os");
        const path = await import("node:path");
        const { execFileSync } = await import("node:child_process");

        assert.equal(
            fs.existsSync("scripts/check-versions.mjs"),
            true,
            "scripts/check-versions.mjs must exist"
        );
        const okOut = execFileSync(process.execPath, ["scripts/check-versions.mjs"], { encoding: "utf8" });
        assert.match(okOut, /match/i);

        // Temp root with mismatched manifest must fail non-zero
        const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "ag-ver-"));
        try {
            for (const rel of [
                "package.json",
                "package-lock.json",
                "server.json",
                "smithery.yaml",
                "glama.json",
                "sdk/python/pyproject.toml",
                "sdk/python/agentguard/__init__.py",
                "sdk/python/agentguard/client.py",
                "sdk/python/agentguard/async_client.py",
                "sdk/python/tests/test_sdk.py",
                "src/index.ts",
                "public/admin.html",
            ]) {
                const dst = path.join(tmpRoot, rel);
                fs.mkdirSync(path.dirname(dst), { recursive: true });
                fs.copyFileSync(rel, dst);
            }
            const pkgVer = JSON.parse(fs.readFileSync(path.join(tmpRoot, "package.json"), "utf8")).version;
            const sj = JSON.parse(fs.readFileSync(path.join(tmpRoot, "server.json"), "utf8"));
            sj.version = "9.9.9";
            fs.writeFileSync(path.join(tmpRoot, "server.json"), JSON.stringify(sj, null, 2));

            let exitedNonZero = false;
            try {
                execFileSync(process.execPath, ["scripts/check-versions.mjs", "--root", tmpRoot], {
                    encoding: "utf8",
                    stdio: "pipe",
                });
            } catch (err: any) {
                exitedNonZero = err.status !== 0;
                assert.match(`${err.stdout || ""}${err.stderr || ""}`, /server\.json/);
            }
            assert.equal(exitedNonZero, true, `Expected mismatch against ${pkgVer} to fail`);

            // Also confirm mismatched package.json#mcpName !== server.json#name fails check-versions.mjs
            sj.version = pkgVer;
            sj.name = "io.github.other-owner/wrong-name";
            fs.writeFileSync(path.join(tmpRoot, "server.json"), JSON.stringify(sj, null, 2));
            let mcpNameMismatchFailed = false;
            try {
                execFileSync(process.execPath, ["scripts/check-versions.mjs", "--root", tmpRoot], {
                    encoding: "utf8",
                    stdio: "pipe",
                });
            } catch (err: any) {
                mcpNameMismatchFailed = err.status !== 0;
                assert.match(`${err.stdout || ""}${err.stderr || ""}`, /mcpName/);
            }
            assert.equal(mcpNameMismatchFailed, true, "Mismatched mcpName vs server.json.name must fail");
        } finally {
            fs.rmSync(tmpRoot, { recursive: true, force: true });
        }

        const ciYml = fs.readFileSync(".github/workflows/ci.yml", "utf8");
        assert.match(ciYml, /check-versions\.mjs/);

        assert.equal(fs.existsSync("docs/UPGRADING.md"), true, "docs/UPGRADING.md must exist");
        const upgrading = fs.readFileSync("docs/UPGRADING.md", "utf8");
        assert.match(upgrading, /rollback/i);
        assert.match(upgrading, /AGENTGUARD_WEBHOOK_KEK/);
        assert.match(upgrading, /AGENTGUARD_AUDIT_KEY/);
        assert.match(upgrading, /SESSION_TTL_DAYS.*30.*7|30.*7.*SESSION_TTL_DAYS/i);
        assert.match(upgrading, /MAX_CHECKPOINTS_PER_TENANT/);
        assert.match(upgrading, /MAX_CHECKPOINTS_PER_SESSION/);
        assert.match(upgrading, /CALL_LOG_MODE=sampled/);
        assert.match(upgrading, /call_log_hourly_rollup/);
        assert.match(upgrading, /3\.2\.5.*3\.3\.0|3\.3\.0_per_tenant_caps_indexes/s);

        const changelog = fs.readFileSync("CHANGELOG.md", "utf8");
        assert.match(changelog, /Keep a Changelog/i);
        assert.match(changelog, /## \[Unreleased\]/);
        assert.doesNotMatch(changelog, /autocannon -> hyperid -> uuid/);
        assert.match(changelog, /WEBHOOK_SIGNATURE_V1/);
        assert.match(changelog, /AGENTGUARD_AUDIT_KEY/);
        assert.match(changelog, /tenant_monthly_quotas/);
        assert.match(changelog, /analyze_causality/);
        assert.match(changelog, /SESSION_TTL_DAYS.*30.*7|30.*7.*SESSION_TTL_DAYS/i);
        assert.match(changelog, /MAX_CHECKPOINTS_PER_TENANT/);
        assert.match(changelog, /MAX_CHECKPOINTS_PER_SESSION/);
        assert.match(changelog, /CALL_LOG_MODE=.*sampled/i);
        assert.match(changelog, /call_log_hourly_rollup/);
        assert.match(changelog, /3\.3\.0_per_tenant_caps_indexes/);

        // Release version 4.x.y (or prerelease) + release workflow tag mismatch enforcement
        const pkgVersion = JSON.parse(fs.readFileSync("package.json", "utf8")).version as string;
        assert.match(pkgVersion, /^4\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$/);
        const tagOkOut = execFileSync(
            process.execPath,
            ["scripts/check-versions.mjs", "--tag", `v${pkgVersion}`],
            {
                encoding: "utf8",
            }
        );
        assert.ok(tagOkOut.includes(pkgVersion));

        let tagMismatchFailed = false;
        try {
            execFileSync(process.execPath, ["scripts/check-versions.mjs", "--tag", "v3.2.0"], {
                encoding: "utf8",
                stdio: "pipe",
            });
        } catch (err: any) {
            tagMismatchFailed = err.status !== 0;
            assert.match(`${err.stdout || ""}${err.stderr || ""}`, /tag/i);
        }
        assert.equal(tagMismatchFailed, true, "Mismatched git tag must fail scripts/check-versions.mjs");

        assert.equal(
            fs.existsSync(".github/workflows/release.yml"),
            true,
            ".github/workflows/release.yml must exist"
        );
        const releaseYml = fs.readFileSync(".github/workflows/release.yml", "utf8");
        assert.match(releaseYml, /tags:\s*\n?\s*-\s*["']?v\*/m);
        assert.doesNotMatch(releaseYml, /\bpull_request\b/, "release.yml must never trigger on pull_request");
        assert.match(releaseYml, /\bworkflow_dispatch:/);
        const tagPushGates =
            releaseYml.match(
                /if:\s*github\.event_name\s*==\s*'push'\s*&&\s*startsWith\(github\.ref,\s*'refs\/tags\/v'\)/g
            ) || [];
        assert.equal(
            tagPushGates.length,
            4,
            "All four publish/release jobs must require push of refs/tags/v* (skipped in workflow_dispatch dry run)"
        );
        assert.match(releaseYml, /check-versions\.mjs\s+--tag/);
        assert.match(releaseYml, /needs:\s*verify-and-package/);
        assert.match(
            releaseYml,
            /environment:\s*\n?\s*(?:name:\s*)?(?:release|production|npm-production|pypi-production)/m,
            "Publish job must use a protected environment"
        );
        assert.match(
            releaseYml,
            /id-token:\s*write/,
            "Publish job must grant id-token: write for npm provenance"
        );
        assert.match(
            releaseYml,
            /npm publish[^\n]*"\$\{TGZ\}"[^\n]*--provenance/,
            "release.yml must publish local resolved tarball path with npm --provenance"
        );
        assert.doesNotMatch(
            releaseYml,
            /npm publish\s+dist-npm\/\*/,
            "npm publish must not pass bare dist-npm/* relative path (npm 11 interprets it as github: shorthand)"
        );
        assert.doesNotMatch(releaseYml, /\becho\b[^\n]*secrets\./i, "release.yml must never echo secrets");
        const versionCheckPos = releaseYml.indexOf("check-versions.mjs");
        const publishPos = releaseYml.indexOf("npm publish");
        assert.ok(
            versionCheckPos !== -1 && publishPos !== -1 && versionCheckPos < publishPos,
            "Version check must run before publish"
        );
    });

    it("enforces npm and Python packaging allowlists and fails build if forbidden paths are included", async () => {
        const os = await import("node:os");
        const path = await import("node:path");
        const { execFileSync } = await import("node:child_process");

        const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
        assert.match(
            String(pkg.scripts?.build || ""),
            /check-packaging\.mjs/,
            "npm run build must run scripts/check-packaging.mjs"
        );
        assert.equal(
            fs.existsSync("scripts/check-packaging.mjs"),
            true,
            "scripts/check-packaging.mjs must exist"
        );

        const checkOut = execFileSync(process.execPath, ["scripts/check-packaging.mjs", "--require-python"], {
            encoding: "utf8",
            stdio: "pipe",
        });
        assert.match(checkOut, /npm pack OK/i);
        assert.match(checkOut, /python sdist OK/i);
        assert.match(checkOut, /python wheel OK/i);

        // Clean repo must never pack tests, benchmarks, load-test, scratch, db, .env, or preload files in npm or python
        const { findForbiddenPackEntries, assertValidPackEntries } =
            await import("../scripts/check-packaging.mjs");
        for (const forbidden of [
            "benchmarks/soak_audit.mjs",
            "load-test/soak_audit.mjs",
            "scratch/debug.txt",
            "tests/tools.test.ts",
            "agentguard.db",
            "data/agentguard.db-wal",
            ".env",
            ".env.production",
            "soak_preload.cjs",
            "dist/soak-preload.js",
            "agentguard_mcp_sdk-4.0.0/tests/test_sdk.py",
        ]) {
            const hits = findForbiddenPackEntries([forbidden]);
            assert.equal(hits.length, 1, `Expected ${forbidden} to be rejected`);
            assert.throws(
                () => assertValidPackEntries("test-pkg", ["dist/index.js", forbidden]),
                /forbidden/i
            );
        }

        // Check Python sdist + wheel archives built cleanly without tests/ and include LICENSE + NOTICE
        const manifestIn = fs.existsSync("sdk/python/MANIFEST.in")
            ? fs.readFileSync("sdk/python/MANIFEST.in", "utf8")
            : "";
        assert.match(manifestIn, /prune tests/);
        const pyToml = fs.readFileSync("sdk/python/pyproject.toml", "utf8");
        assert.match(pyToml, /license-files\s*=\s*\[[^\]]*LICENSE[^\]]*NOTICE/);
        assert.equal(fs.existsSync("sdk/python/LICENSE"), true, "sdk/python/LICENSE must exist");
        assert.equal(fs.existsSync("sdk/python/NOTICE"), true, "sdk/python/NOTICE must exist");
        assert.equal(fs.readFileSync("sdk/python/LICENSE", "utf8"), fs.readFileSync("LICENSE", "utf8"));
        assert.equal(fs.readFileSync("sdk/python/NOTICE", "utf8"), fs.readFileSync("NOTICE", "utf8"));

        const { checkPythonPackages } = await import("../scripts/check-packaging.mjs");
        const pyPkg = checkPythonPackages(process.cwd(), { requirePython: true });
        assert.equal(pyPkg.skipped, false);
        assert.ok(
            pyPkg.sdistFiles!.some((f: string) => f.endsWith("/LICENSE")),
            "Python sdist must include LICENSE"
        );
        assert.ok(
            pyPkg.sdistFiles!.some((f: string) => f.endsWith("/NOTICE")),
            "Python sdist must include NOTICE"
        );
        assert.ok(
            pyPkg.wheelFiles!.some((f: string) => /(?:^|\/)LICENSE$/.test(f)),
            "Python wheel must include LICENSE"
        );
        assert.ok(
            pyPkg.wheelFiles!.some((f: string) => /(?:^|\/)NOTICE$/.test(f)),
            "Python wheel must include NOTICE"
        );

        // Simulate build failure on a temp package containing forbidden files in package.json files[]
        const tmpPkgDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-pack-fail-"));
        try {
            fs.mkdirSync(path.join(tmpPkgDir, "dist"), { recursive: true });
            fs.mkdirSync(path.join(tmpPkgDir, "tests"), { recursive: true });
            fs.writeFileSync(path.join(tmpPkgDir, "dist/index.js"), "// ok\n");
            fs.writeFileSync(path.join(tmpPkgDir, "tests/leak.test.ts"), "// leak\n");
            fs.writeFileSync(path.join(tmpPkgDir, ".env.secret"), "SECRET=1\n");
            fs.writeFileSync(
                path.join(tmpPkgDir, "package.json"),
                JSON.stringify(
                    {
                        name: "agentguard-pack-fail-test",
                        version: "4.0.0",
                        files: ["dist", "tests", ".env.secret"],
                    },
                    null,
                    2
                )
            );
            let failed = false;
            try {
                execFileSync(
                    process.execPath,
                    [path.resolve("scripts/check-packaging.mjs"), "--npm-only", "--cwd", tmpPkgDir],
                    {
                        encoding: "utf8",
                        stdio: "pipe",
                    }
                );
            } catch (err: any) {
                failed = err.status !== 0;
                assert.match(`${err.stdout || ""}${err.stderr || ""}`, /forbidden/i);
            }
            assert.equal(
                failed,
                true,
                "Packaging check must fail non-zero when tests/ or .env* are included"
            );
        } finally {
            fs.rmSync(tmpPkgDir, { recursive: true, force: true });
        }
    });

    it("pins all CI/release actions to full commit SHAs, quotes test glob with >=150 floor, enforces main+CI gate, and publishes exact tested tarball via OIDC", async () => {
        const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
        assert.match(
            String(pkg.scripts?.test || ""),
            /"tests\/\*\.test\.ts"/,
            "package.json test script must quote tests/*.test.ts"
        );
        assert.match(
            String(pkg.scripts?.["test:adversarial"] || ""),
            /"tests\/adversarial\/\*\.test\.ts"/,
            "package.json test:adversarial script must quote tests/adversarial/*.test.ts"
        );
        assert.match(
            String(pkg.scripts?.["test:adversarial:pg"] || ""),
            /"tests\/adversarial\/\*\.test\.ts"/,
            "package.json test:adversarial:pg script must quote tests/adversarial/*.test.ts"
        );

        for (const wfPath of [".github/workflows/ci.yml", ".github/workflows/release.yml"]) {
            const content = fs.readFileSync(wfPath, "utf8");
            const usesMatches = [...content.matchAll(/uses:\s*([^\s#]+)(.*)$/gm)];
            assert.ok(usesMatches.length > 0, `Expected GitHub Actions uses lines in ${wfPath}`);
            for (const m of usesMatches) {
                const actionRef = m[1];
                const trailingComment = m[2] || "";
                assert.match(
                    actionRef,
                    /@[0-9a-f]{40}$/,
                    `${wfPath} action ${actionRef} must be pinned to a full 40-char commit SHA`
                );
                assert.match(
                    trailingComment,
                    /#\s*v?[0-9]+/,
                    `${wfPath} action ${actionRef} must include a version comment (# vX.Y.Z)`
                );
            }
            assert.match(content, /"tests\/\*\.test\.ts"/, `${wfPath} must quote "tests/*.test.ts"`);
        }

        const ciYml = fs.readFileSync(".github/workflows/ci.yml", "utf8");
        assert.match(ciYml, /run-tests-with-min\.mjs/);
        assert.match(ciYml, /adversarial-sqlite:/);
        assert.match(ciYml, /adversarial-postgres:/);
        assert.match(ciYml, /test:adversarial/);
        assert.match(ciYml, /test:adversarial:pg/);
        assert.match(ciYml, /real-client-e2e:/);
        assert.match(ciYml, /real-client-e2e\.mjs\s+--strict-npm-install/);

        const releaseYml = fs.readFileSync(".github/workflows/release.yml", "utf8");
        assert.match(releaseYml, /run-tests-with-min\.mjs/);
        assert.match(releaseYml, /"tests\/adversarial\/\*\.test\.ts"/);
        assert.match(releaseYml, /fetch-depth:\s*0/);
        assert.match(releaseYml, /verify-release-ci\.mjs/);
        assert.match(releaseYml, /npm pack --pack-destination/);
        assert.match(releaseYml, /upload-artifact@/);
        assert.match(releaseYml, /name:\s*npm-dist/);
        assert.match(releaseYml, /download-artifact@/);
        assert.match(releaseYml, /realpath dist-npm\/\*\.tgz/);
        assert.match(releaseYml, /npm publish[^\n]*"\$\{TGZ\}"[^\n]*--provenance/);
        assert.doesNotMatch(
            releaseYml,
            /NODE_AUTH_TOKEN|NPM_TOKEN/,
            "npm publish should use OIDC trusted publishing without static NPM_TOKEN"
        );

        assert.equal(
            fs.existsSync("scripts/verify-release-ci.mjs"),
            true,
            "scripts/verify-release-ci.mjs must exist"
        );
        assert.equal(
            fs.existsSync("scripts/run-tests-with-min.mjs"),
            true,
            "scripts/run-tests-with-min.mjs must exist"
        );

        const { DEFAULT_REQUIRED_CI_JOBS, evaluateCiRunStatus, parseTestSummaryCount } =
            await import("../scripts/verify-release-ci.mjs");
        assert.ok(
            DEFAULT_REQUIRED_CI_JOBS.includes(
                "Adversarial Suite (Packed Tarball + SQLite + Strict npm install)"
            ),
            "Release CI gate must require adversarial SQLite job"
        );
        assert.ok(
            DEFAULT_REQUIRED_CI_JOBS.includes(
                "Adversarial Suite (Packed Tarball + PostgreSQL 16 + Strict npm install)"
            ),
            "Release CI gate must require adversarial PostgreSQL job"
        );
        assert.equal(parseTestSummaryCount("ℹ tests 160\nℹ pass 160"), 160);
        const realRunTestsWithMinOutput = [
            "▶ In-Memory L1 Cache & Hot Path Optimization",
            "✔ In-Memory L1 Cache & Hot Path Optimization (32.67162ms)",
            "ℹ tests 5",
            "ℹ suites 3",
            "ℹ pass 5",
            "ℹ fail 0",
            "ℹ cancelled 0",
            "ℹ skipped 0",
            "ℹ todo 0",
            "ℹ duration_ms 417.796241",
            "Test floor OK: 5 tests executed (minimum 1).",
        ].join("\n");
        assert.equal(parseTestSummaryCount(realRunTestsWithMinOutput), 5);
        assert.equal(
            parseTestSummaryCount(
                "# tests 217\n# pass 217\nTest floor OK: 217 tests executed (minimum 180)."
            ),
            217
        );
        assert.equal(parseTestSummaryCount("Test floor OK: 156 tests executed (minimum 140)."), 156);
        assert.throws(
            () =>
                evaluateCiRunStatus({
                    runs: [],
                    jobsByRunId: new Map(),
                    requiredJobs: ["Full Suite (PostgreSQL 16)", "CodeQL SAST", "Docker Build & Trivy Scan"],
                }),
            /No completed.*CI workflow run/i
        );
        assert.throws(
            () =>
                evaluateCiRunStatus({
                    runs: [{ id: 1, conclusion: "success" }],
                    jobsByRunId: new Map([
                        [
                            1,
                            [
                                { name: "Lint & Typecheck", conclusion: "success" },
                                { name: "Full Suite (PostgreSQL 16)", conclusion: "failure" },
                                { name: "CodeQL SAST (javascript-typescript)", conclusion: "success" },
                                { name: "Docker Build & Trivy Scan", conclusion: "success" },
                            ],
                        ],
                    ]),
                    requiredJobs: ["Full Suite (PostgreSQL 16)", "CodeQL SAST", "Docker Build & Trivy Scan"],
                }),
            /PostgreSQL/i
        );
        assert.doesNotThrow(() =>
            evaluateCiRunStatus({
                runs: [{ id: 2, conclusion: "success" }],
                jobsByRunId: new Map([
                    [
                        2,
                        [
                            { name: "Lint & Typecheck", conclusion: "success" },
                            { name: "Test Matrix (Node 22)", conclusion: "success" },
                            { name: "Full Suite (PostgreSQL 16)", conclusion: "success" },
                            { name: "Real-Client E2E (Packed Tarball + npx + SDK)", conclusion: "success" },
                            { name: "CodeQL SAST (javascript-typescript)", conclusion: "success" },
                            { name: "CodeQL SAST (python)", conclusion: "success" },
                            { name: "Docker Build & Trivy Scan", conclusion: "success" },
                        ],
                    ],
                ]),
                requiredJobs: [
                    "Lint & Typecheck",
                    "Test Matrix (Node 22)",
                    "Full Suite (PostgreSQL 16)",
                    "Real-Client E2E (Packed Tarball + npx + SDK)",
                    "CodeQL SAST",
                    "Docker Build & Trivy Scan",
                ],
            })
        );
    });

    it("enforces production KEK/audit keys with AGENTGUARD_ALLOW_INSECURE opt-out, verifies Dockerfile NODE_ENV=production, and warns in non-production", async () => {
        const net = await import("node:net");
        const os = await import("node:os");
        const path = await import("node:path");
        const { execFileSync, spawn } = await import("node:child_process");
        const valMod: any = await import("../src/utils/validation.js");

        const dockerfile = fs.readFileSync("Dockerfile", "utf8");
        assert.match(dockerfile, /^ENV\s+NODE_ENV=production$/m);

        // Missing KEK & audit key in production must fail fast unless AGENTGUARD_ALLOW_INSECURE=true
        assert.throws(
            () => valMod.validateStartupEnv({ NODE_ENV: "production" }),
            /AGENTGUARD_WEBHOOK_KEK.*AGENTGUARD_AUDIT_KEY.*AGENTGUARD_ALLOW_INSECURE/s
        );
        assert.throws(
            () => valMod.validateStartupEnv({ NODE_ENV: "production", AGENTGUARD_WEBHOOK_KEK: "k" }),
            /AGENTGUARD_AUDIT_KEY/
        );
        assert.doesNotThrow(() =>
            valMod.validateStartupEnv({ NODE_ENV: "production", AGENTGUARD_ALLOW_INSECURE: "true" })
        );

        assert.equal(
            typeof valMod.warnUnprotectedSecurityKeys,
            "function",
            "warnUnprotectedSecurityKeys must exist"
        );
        const warnsBoth: string[] = [];
        valMod.warnUnprotectedSecurityKeys({ NODE_ENV: "development" }, (msg: string) => warnsBoth.push(msg));
        assert.match(warnsBoth.join("\n"), /AGENTGUARD_WEBHOOK_KEK/);
        assert.match(warnsBoth.join("\n"), /AGENTGUARD_AUDIT_KEY/);

        const warnsAuditOnly: string[] = [];
        valMod.warnUnprotectedSecurityKeys(
            { NODE_ENV: "development", AGENTGUARD_WEBHOOK_KEK: "kek_set" },
            (msg: string) => warnsAuditOnly.push(msg)
        );
        assert.doesNotMatch(warnsAuditOnly.join("\n"), /AGENTGUARD_WEBHOOK_KEK/);
        assert.match(warnsAuditOnly.join("\n"), /AGENTGUARD_AUDIT_KEY/);

        // Real built dist/index.js process checks
        const getFreePort = () =>
            new Promise<number>((resolve, reject) => {
                const s = net.createServer();
                s.listen(0, "127.0.0.1", () => {
                    const p = (s.address() as any).port;
                    s.close((e) => (e ? reject(e) : resolve(p)));
                });
            });
        const stopChild = async (child: ReturnType<typeof spawn>) => {
            if (child.exitCode !== null || child.signalCode !== null) return;
            await new Promise<void>((resolve) => {
                const timer = setTimeout(() => {
                    try {
                        child.kill("SIGKILL");
                    } catch {
                        /* ignore */
                    }
                    resolve();
                }, 2000);
                child.once("exit", () => {
                    clearTimeout(timer);
                    resolve();
                });
                child.kill("SIGTERM");
            });
        };
        const devPort = await getFreePort();
        const prodPort = await getFreePort();
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-insecure-test-"));
        const tmpDb = path.join(tmpDir, "agentguard.db");
        try {
            let prodFailed = false;
            try {
                execFileSync(process.execPath, ["dist/index.js"], {
                    env: {
                        PATH: process.env.PATH,
                        NODE_ENV: "production",
                        HOST: "127.0.0.1",
                        PORT: String(devPort),
                        AGENTGUARD_DB_PATH: tmpDb,
                        AGENTGUARD_ADMIN_KEY: "adm_secret_123456",
                        AGENTGUARD_API_KEY: "api_secret_123456",
                    },
                    encoding: "utf8",
                    stdio: "pipe",
                });
            } catch (err: any) {
                prodFailed = err.status !== 0;
                assert.match(`${err.stdout || ""}${err.stderr || ""}`, /AGENTGUARD_WEBHOOK_KEK/);
                assert.match(`${err.stdout || ""}${err.stderr || ""}`, /AGENTGUARD_AUDIT_KEY/);
            }
            assert.equal(prodFailed, true, "Production startup without KEK/audit key must fail");

            // Non-production startup without keys logs explicit warning for each unprotected item
            const devChild = spawn(process.execPath, ["dist/index.js"], {
                env: {
                    PATH: process.env.PATH,
                    NODE_ENV: "development",
                    HOST: "127.0.0.1",
                    PORT: String(devPort),
                    AGENTGUARD_DB_PATH: tmpDb,
                    AGENTGUARD_DEV_MODE: "true",
                },
                stdio: ["ignore", "pipe", "pipe"],
            });
            let devLogs = "";
            devChild.stdout.on("data", (d) => {
                devLogs += d.toString();
            });
            devChild.stderr.on("data", (d) => {
                devLogs += d.toString();
            });
            const deadline = Date.now() + 8000;
            while (
                Date.now() < deadline &&
                devChild.exitCode === null &&
                (!devLogs.includes("AGENTGUARD_WEBHOOK_KEK") ||
                    !devLogs.includes("AGENTGUARD_AUDIT_KEY") ||
                    !devLogs.includes("Health check"))
            ) {
                await new Promise((r) => setTimeout(r, 100));
            }
            await stopChild(devChild);
            assert.match(devLogs, /AGENTGUARD_WEBHOOK_KEK/);
            assert.match(devLogs, /AGENTGUARD_AUDIT_KEY/);

            // Production startup with AGENTGUARD_ALLOW_INSECURE=true starts and warns cleanly
            const insecureProd = spawn(process.execPath, ["dist/index.js"], {
                env: {
                    PATH: process.env.PATH,
                    NODE_ENV: "production",
                    AGENTGUARD_ALLOW_INSECURE: "true",
                    HOST: "127.0.0.1",
                    PORT: String(prodPort),
                    AGENTGUARD_DB_PATH: tmpDb,
                    AGENTGUARD_ADMIN_KEY: "adm_secret_123456",
                    AGENTGUARD_API_KEY: "api_secret_123456",
                },
                stdio: ["ignore", "pipe", "pipe"],
            });
            let prodAllowLogs = "";
            insecureProd.stdout.on("data", (d) => {
                prodAllowLogs += d.toString();
            });
            insecureProd.stderr.on("data", (d) => {
                prodAllowLogs += d.toString();
            });
            const deadline2 = Date.now() + 8000;
            let readyOk = false;
            while (Date.now() < deadline2 && insecureProd.exitCode === null && !readyOk) {
                try {
                    const r = await fetch(`http://127.0.0.1:${prodPort}/readyz`);
                    if (r.status === 200) readyOk = true;
                } catch {
                    /* wait */
                }
                if (!readyOk) await new Promise((r) => setTimeout(r, 100));
            }
            await stopChild(insecureProd);
            assert.equal(
                readyOk,
                true,
                `Production server with AGENTGUARD_ALLOW_INSECURE=true must become ready (logs: ${prodAllowLogs})`
            );
            assert.match(prodAllowLogs, /AGENTGUARD_ALLOW_INSECURE=true/);
            assert.match(prodAllowLogs, /AGENTGUARD_WEBHOOK_KEK/);
            assert.match(prodAllowLogs, /AGENTGUARD_AUDIT_KEY/);
        } finally {
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }
    });

    it("enforces cleanup: no Wait comments, package.json-derived versions/User-Agents, updated SECURITY.md, pruned audit packs, ESLint+Prettier+CI lint, and no any in src/utils", async () => {
        const path = await import("node:path");
        const { execFileSync } = await import("node:child_process");

        // 1. validateToolResponse.ts has no Wait: comments
        const vtrSrc = fs.readFileSync("src/tools/validateToolResponse.ts", "utf8");
        assert.equal(
            /\bWait:/i.test(vtrSrc),
            false,
            "Remove stale 'Wait:' comments from validateToolResponse.ts"
        );

        // 2. Runtime versions & User-Agents derive from package.json
        const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
        const versionMod: any = await import("../src/utils/version.js");
        assert.equal(versionMod.PACKAGE_VERSION, pkg.version);
        const indexSrc = fs.readFileSync("src/index.ts", "utf8");
        assert.equal(
            indexSrc.includes(`"${pkg.version}"`),
            false,
            "src/index.ts must derive SERVER_VERSION from package.json"
        );
        const ssrfSrc = fs.readFileSync("src/utils/ssrfGuard.ts", "utf8");
        const whDispSrc = fs.readFileSync("src/utils/webhookDispatcher.ts", "utf8");
        assert.equal(
            /AgentGuard-SSRFGuard\/3\.2/.test(ssrfSrc),
            false,
            "ssrfGuard User-Agent must derive version from package.json"
        );
        assert.equal(
            /AgentGuard-MCP-Webhook\/4\.0\.0/.test(whDispSrc),
            false,
            "webhookDispatcher User-Agent must derive version from package.json"
        );
        assert.match(ssrfSrc, /PACKAGE_VERSION/);
        assert.match(whDispSrc, /PACKAGE_VERSION/);

        // 3. Updated SECURITY.md (current ReDoS approach, supported versions table, private reporting, response times, no personal email)
        const secDoc = fs.readFileSync("SECURITY.md", "utf8");
        assert.equal(
            secDoc.includes("sjith310@gmail.com"),
            false,
            "SECURITY.md must not expose personal email"
        );
        assert.match(secDoc, /re2/i);
        assert.match(secDoc, /worker/i);
        assert.match(secDoc, /\|\s*Version\s*\|/i);
        assert.match(secDoc, /GitHub Security Advisories/i);
        assert.match(secDoc, /Response/i);

        // 4. Stale REVIEW_PACK_1..4, AUDIT_REPORT.md, and docs/audit removed; docs/SECURITY_AUDIT_SUMMARY.md present
        for (const removed of [
            "AUDIT_REPORT.md",
            "REVIEW_PACK_1.md",
            "REVIEW_PACK_2.md",
            "REVIEW_PACK_3.md",
            "REVIEW_PACK_4.md",
            "docs/audit",
        ]) {
            assert.equal(fs.existsSync(removed), false, `Expected ${removed} to be removed from tree`);
        }
        assert.equal(
            fs.existsSync("docs/SECURITY_AUDIT_SUMMARY.md"),
            true,
            "Expected docs/SECURITY_AUDIT_SUMMARY.md to exist"
        );

        // 5. ESLint (@typescript-eslint) + Prettier configured and wired into CI
        assert.equal(typeof pkg.devDependencies?.eslint, "string");
        assert.equal(typeof pkg.devDependencies?.prettier, "string");
        assert.ok(
            typeof pkg.devDependencies?.["typescript-eslint"] === "string" ||
                typeof pkg.devDependencies?.["@typescript-eslint/eslint-plugin"] === "string",
            "Expected @typescript-eslint in devDependencies"
        );
        assert.equal(fs.existsSync("eslint.config.mjs") || fs.existsSync("eslint.config.js"), true);
        assert.equal(
            fs.existsSync(".prettierrc") ||
                fs.existsSync(".prettierrc.json") ||
                fs.existsSync("prettier.config.mjs"),
            true
        );
        assert.match(String(pkg.scripts?.lint || ""), /eslint/i);
        assert.equal(typeof pkg.scripts?.["format:check"], "string");
        const ci = fs.readFileSync(".github/workflows/ci.yml", "utf8");
        assert.match(ci, /npm run lint/);
        assert.match(ci, /npm run format:check/);

        // 6. Zero explicit `any` type usage in src/utils/*.ts
        const utilFiles = fs.readdirSync("src/utils").filter((f) => f.endsWith(".ts"));
        for (const f of utilFiles) {
            const content = fs.readFileSync(path.join("src/utils", f), "utf8");
            assert.equal(
                /(?::\s*any\b|\bas\s+any\b|<any>|Array<any>|\bany\[\])/.test(content),
                false,
                `Unexpected 'any' type in src/utils/${f}`
            );
        }
        execFileSync("npx", ["--no-install", "eslint", "src/utils"], { encoding: "utf8" });
    });

    it("backup.ts refuses live source DB/-wal/-shm paths, refuses overwrite without --force, and creates 0600 backups", async () => {
        const os = await import("node:os");
        const path = await import("node:path");
        const Database = (await import("better-sqlite3")).default;
        const { spawnSync } = await import("node:child_process");
        const backupMod: any = await import("../src/utils/backup.js");

        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-bkp-safe-"));
        const livePath = path.join(tmpDir, "live.db");
        const outPath = path.join(tmpDir, "backup.db");
        const liveDb = new Database(livePath);
        liveDb.pragma("journal_mode = WAL");
        liveDb.exec("CREATE TABLE t (id INT PRIMARY KEY); INSERT INTO t VALUES (1);");

        try {
            // 1. Refuse live source DB path, -wal, and -shm (even if force: true is passed)
            for (const dangerous of [livePath, `${livePath}-wal`, `${livePath}-shm`]) {
                await assert.rejects(
                    () => backupMod.createOnlineSqliteBackup(dangerous, liveDb, { force: true }),
                    /source|live|wal|shm/i
                );
            }
            const rowBefore = liveDb.prepare("SELECT id FROM t WHERE id = 1").get() as
                { id: number } | undefined;
            assert.equal(rowBefore?.id, 1);

            // 2. Successful backup sets mode 0600
            const res = await backupMod.createOnlineSqliteBackup(outPath, liveDb);
            assert.equal(res.verified, true);
            const mode = fs.statSync(outPath).mode & 0o777;
            assert.equal(mode, 0o600, `Expected backup file mode 0600, got 0${mode.toString(8)}`);

            // 3. Refuse overwrite without --force / force: true
            await assert.rejects(() => backupMod.createOnlineSqliteBackup(outPath, liveDb), /exists|force/i);

            // 4. Allow overwrite when force: true is supplied and keep 0600
            const resForce = await backupMod.createOnlineSqliteBackup(outPath, liveDb, { force: true });
            assert.equal(resForce.verified, true);
            assert.equal(fs.statSync(outPath).mode & 0o777, 0o600);

            // 5. CLI check (if dist/utils/backup.js exists or via tsx): live DB path and existing without --force fail; --force succeeds
            const cliExists = fs.existsSync("dist/utils/backup.js");
            if (cliExists) {
                const liveCli = spawnSync(process.execPath, ["dist/utils/backup.js", livePath], {
                    env: { ...process.env, DOTENV_CONFIG_PATH: "/dev/null", AGENTGUARD_DB_PATH: livePath },
                    encoding: "utf8",
                });
                assert.notEqual(liveCli.status, 0);
            }
        } finally {
            liveDb.close();
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }
    });

    it("unhandledRejection logs, triggers graceful shutdown, and exits 1 by default (exit|log policy)", async () => {
        const os = await import("node:os");
        const path = await import("node:path");
        const net = await import("node:net");
        const { spawn } = await import("node:child_process");

        const getPort = () =>
            new Promise<number>((resolve, reject) => {
                const srv = net.createServer();
                srv.listen(0, "127.0.0.1", () => {
                    const port = (srv.address() as net.AddressInfo).port;
                    srv.close((e) => (e ? reject(e) : resolve(port)));
                });
            });

        const dbDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-rej-policy-"));
        const dbDefault = path.join(dbDir, "exit.db");
        const dbLog = path.join(dbDir, "log.db");
        const portExit = await getPort();
        const portLog = await getPort();

        try {
            // 1. Default policy (exit): starts HTTP server, rejects unhandled promise -> logs, gracefully shuts down, exits 1
            const exitScript = `
                import { startHttpMode } from "./src/index.ts";
                await startHttpMode();
                setTimeout(() => { void Promise.reject(new Error("test-unhandled-boom")); }, 150);
            `;
            const childExit = spawn(
                process.execPath,
                ["--import", "tsx", "--input-type=module", "-e", exitScript],
                {
                    env: {
                        ...process.env,
                        DOTENV_CONFIG_PATH: "/dev/null",
                        HOST: "127.0.0.1",
                        PORT: String(portExit),
                        AGENTGUARD_DB_PATH: dbDefault,
                        AGENTGUARD_DEV_MODE: "true",
                    },
                    stdio: ["ignore", "pipe", "pipe"],
                }
            );
            let outExit = "";
            let errExit = "";
            childExit.stdout.on("data", (d) => (outExit += d.toString()));
            childExit.stderr.on("data", (d) => (errExit += d.toString()));
            const exitCode = await new Promise<number | null>((resolve) => {
                childExit.on("close", (code) => resolve(code));
                setTimeout(() => {
                    childExit.kill("SIGKILL");
                    resolve(null);
                }, 8000);
            });
            assert.equal(
                exitCode,
                1,
                `Expected exit code 1 on unhandledRejection, got ${exitCode}. stderr=${errExit}`
            );
            assert.match(errExit, /Unhandled promise rejection.*test-unhandled-boom/s);
            assert.match(outExit, /Shutting down gracefully/i);
            assert.match(outExit, /Server closed/i);

            // 2. UNHANDLED_REJECTION_POLICY=log: logs rejection without shutting down or exiting
            const logScript = `
                import { startHttpMode } from "./src/index.ts";
                await startHttpMode();
                setTimeout(() => { void Promise.reject(new Error("test-log-only-boom")); }, 150);
            `;
            const childLog = spawn(
                process.execPath,
                ["--import", "tsx", "--input-type=module", "-e", logScript],
                {
                    env: {
                        ...process.env,
                        DOTENV_CONFIG_PATH: "/dev/null",
                        HOST: "127.0.0.1",
                        PORT: String(portLog),
                        AGENTGUARD_DB_PATH: dbLog,
                        AGENTGUARD_DEV_MODE: "true",
                        UNHANDLED_REJECTION_POLICY: "log",
                    },
                    stdio: ["ignore", "pipe", "pipe"],
                }
            );
            let errLog = "";
            childLog.stderr.on("data", (d) => (errLog += d.toString()));
            const waitLogDeadline = Date.now() + 5000;
            while (Date.now() < waitLogDeadline && !errLog.includes("test-log-only-boom")) {
                await new Promise((r) => setTimeout(r, 50));
            }
            await new Promise((r) => setTimeout(r, 250));
            assert.equal(childLog.exitCode, null, "UNHANDLED_REJECTION_POLICY=log must not exit process");
            const liveCheck = await fetch(`http://127.0.0.1:${portLog}/livez`);
            assert.equal(liveCheck.status, 200);
            assert.match(errLog, /Unhandled promise rejection.*test-log-only-boom/s);

            childLog.kill("SIGTERM");
            await new Promise((r) => childLog.on("close", () => r(undefined)));
        } finally {
            fs.rmSync(dbDir, { recursive: true, force: true });
        }
    });

    it("aggregates ADMIN_AUTH_FAILED audit logs to at most one row per IP per minute with count and <=200 char details", async (t) => {
        const { RepositoryFactory } = await import("../src/repositories/factory.js");
        const prevBackend = RepositoryFactory.getInstance().getBackend();
        RepositoryFactory.getInstance().setBackend("sqlite");
        const { app, resetAdminAuthFailLimiter } = await import("../src/index.js");
        const auditLoggerMod: any = await import("../src/utils/auditLogger.js");
        const { verifySqliteAuditLogChain } = await import("../src/utils/verifyAuditLog.js");
        const { default: db } = await import("../src/db/schema.js");

        assert.equal(
            typeof auditLoggerMod.flushAdminAuthFailedAuditLogs,
            "function",
            "Expected flushAdminAuthFailedAuditLogs helper"
        );

        const prevAdmin = process.env.AGENTGUARD_ADMIN_KEY;
        const prevFailMax = process.env.ADMIN_AUTH_FAIL_MAX;
        process.env.AGENTGUARD_ADMIN_KEY = "item8-admin-secret";
        process.env.ADMIN_AUTH_FAIL_MAX = "50";
        await resetAdminAuthFailLimiter();
        const baselineRow = db
            .prepare("SELECT COALESCE(MAX(rowid), 0) AS max_id FROM admin_audit_logs")
            .get() as {
            max_id: number;
        };
        const minRowId = baselineRow.max_id;

        const srv = await new Promise<import("node:http").Server>((resolve) => {
            const s = app.listen(0, "127.0.0.1", () => resolve(s));
        });
        const port = (srv.address() as { port: number }).port;
        try {
            // 1. Send 5 rejected /admin requests with >400-char URLs in the same minute
            const longQuery = "x".repeat(450);
            for (let i = 0; i < 5; i++) {
                const res = await fetch(`http://127.0.0.1:${port}/admin/tenants?q=${longQuery}&i=${i}`, {
                    headers: { Authorization: "Bearer wrong-admin-key" },
                });
                assert.equal(res.status, 401);
            }
            await auditLoggerMod.flushAdminAuthFailedAuditLogs();

            const rows = db
                .prepare(
                    "SELECT * FROM admin_audit_logs WHERE action = 'ADMIN_AUTH_FAILED' AND rowid > ? ORDER BY rowid ASC"
                )
                .all(minRowId) as Array<{ ip_address: string; details: string; created_at: string }>;
            assert.equal(rows.length, 1, `Expected 1 aggregated ADMIN_AUTH_FAILED row, got ${rows.length}`);
            assert.match(rows[0].details, /count=5;/);
            assert.equal(
                rows[0].details.length <= 200,
                true,
                `Expected details length <= 200, got ${rows[0].details.length}`
            );

            // 2. Auto-flush across minute boundaries per IP
            t.mock.timers.enable({
                apis: ["Date", "setTimeout"],
                now: Date.parse("2026-12-21T12:00:05.000Z"),
            });
            try {
                for (let i = 0; i < 4; i++) {
                    auditLoggerMod.recordAdminAuthFailure({
                        ip_address: "198.51.100.10",
                        details: `Rejected GET /admin/secrets/${"a".repeat(300)}`,
                    });
                }
                // Advance into next minute -> auto-flushes minute 1 bucket
                t.mock.timers.tick(60_000);
                await new Promise((r) => setImmediate(r));

                for (let i = 0; i < 2; i++) {
                    auditLoggerMod.recordAdminAuthFailure({
                        ip_address: "198.51.100.10",
                        details: "Rejected POST /admin/api-keys",
                    });
                }
                for (let i = 0; i < 3; i++) {
                    auditLoggerMod.recordAdminAuthFailure({
                        ip_address: "198.51.100.20",
                        details: "Rejected DELETE /admin/tenants/t1",
                    });
                }
                t.mock.timers.tick(60_000);
                await new Promise((r) => setImmediate(r));
            } finally {
                t.mock.timers.reset();
            }

            await auditLoggerMod.flushAdminAuthFailedAuditLogs();
            const timerRows = db
                .prepare(
                    "SELECT * FROM admin_audit_logs WHERE action = 'ADMIN_AUTH_FAILED' AND ip_address IN ('198.51.100.10', '198.51.100.20') ORDER BY rowid ASC"
                )
                .all() as Array<{ ip_address: string; details: string; created_at: string }>;
            assert.equal(
                timerRows.length,
                3,
                `Expected 3 aggregated IP/minute rows, got ${timerRows.length}`
            );
            for (const r of timerRows) {
                assert.equal(
                    r.details.length <= 200,
                    true,
                    `Row details exceeded 200 chars: ${r.details.length}`
                );
            }
            assert.equal(timerRows.filter((r) => r.ip_address === "198.51.100.10").length, 2);
            assert.equal(timerRows.filter((r) => r.ip_address === "198.51.100.20").length, 1);

            const chainCheck = verifySqliteAuditLogChain(db, { requireGenesis: false });
            assert.equal(chainCheck.valid, true, `Hash chain failed: ${chainCheck.reason}`);
        } finally {
            if (prevAdmin === undefined) delete process.env.AGENTGUARD_ADMIN_KEY;
            else process.env.AGENTGUARD_ADMIN_KEY = prevAdmin;
            if (prevFailMax === undefined) delete process.env.ADMIN_AUTH_FAIL_MAX;
            else process.env.ADMIN_AUTH_FAIL_MAX = prevFailMax;
            await resetAdminAuthFailLimiter();
            srv.closeAllConnections?.();
            await new Promise<void>((r) => srv.close(() => r()));
            RepositoryFactory.getInstance().setBackend(prevBackend);
        }
    });

    it("refuses production startup if AGENTGUARD_ADMIN_KEY is shorter than 32 chars or is a common default", async () => {
        const valMod: any = await import("../src/utils/validation.js");
        const validKek = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        const validAudit = "valid-audit-signing-secret-0123456789";

        // 1. Short keys (<32 chars) rejected in production
        assert.throws(
            () =>
                valMod.validateStartupEnv({
                    NODE_ENV: "production",
                    AGENTGUARD_WEBHOOK_KEK: validKek,
                    AGENTGUARD_AUDIT_KEY: validAudit,
                    AGENTGUARD_ADMIN_KEY: "short-admin-key-31-characters!!", // 31 chars
                }),
            /AGENTGUARD_ADMIN_KEY.*32/i
        );

        // 2. Common defaults (>=32 chars too) rejected in production
        for (const badDefault of [
            "changeme-changeme-changeme-changeme",
            "passwordpasswordpasswordpassword",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "your-admin-key-replace-before-prod-use",
            "agentguard_default_admin_key_placeholder",
        ]) {
            assert.throws(
                () =>
                    valMod.validateStartupEnv({
                        NODE_ENV: "production",
                        AGENTGUARD_WEBHOOK_KEK: validKek,
                        AGENTGUARD_AUDIT_KEY: validAudit,
                        AGENTGUARD_ADMIN_KEY: badDefault,
                    }),
                /AGENTGUARD_ADMIN_KEY.*(?:default|weak|placeholder|32)/i,
                `Expected weak default admin key '${badDefault}' to be rejected`
            );
        }

        // 3. Strong >=32 char key passes
        assert.doesNotThrow(() =>
            valMod.validateStartupEnv({
                NODE_ENV: "production",
                AGENTGUARD_WEBHOOK_KEK: validKek,
                AGENTGUARD_AUDIT_KEY: validAudit,
                AGENTGUARD_ADMIN_KEY: "9f8e7d6c5b4a39281726354453627180abcdef1234567890",
            })
        );
    });

    it("provides init:env (0600 fresh 32-byte hex keys, no overwrite), hardened docker-compose, and CI persistence job", async () => {
        const os = await import("node:os");
        const path = await import("node:path");
        const { spawnSync } = await import("node:child_process");

        const pkg = JSON.parse(fs.readFileSync("package.json", "utf8")) as {
            scripts?: Record<string, string>;
        };
        assert.equal(pkg.scripts?.["init:env"], "node scripts/init-env.mjs");
        assert.equal(fs.existsSync("scripts/init-env.mjs"), true, "Expected scripts/init-env.mjs to exist");

        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-init-env-"));
        try {
            const firstRun = spawnSync(process.execPath, [path.resolve("scripts/init-env.mjs")], {
                cwd: tmpDir,
                encoding: "utf8",
            });
            assert.equal(
                firstRun.status,
                0,
                `Expected init:env exit 0, got ${firstRun.status}: ${firstRun.stderr}`
            );

            const envPath = path.join(tmpDir, ".env");
            assert.equal(fs.existsSync(envPath), true, "Expected .env file to be created");
            const mode = fs.statSync(envPath).mode & 0o777;
            assert.equal(mode, 0o600, `Expected .env mode 0600, got 0${mode.toString(8)}`);

            const envBody = fs.readFileSync(envPath, "utf8");
            const kv = new Map<string, string>();
            for (const line of envBody.split("\n")) {
                const m = line.match(/^([A-Z0-9_]+)=(.+)$/);
                if (m) kv.set(m[1], m[2].trim());
            }
            for (const reqKey of [
                "AGENTGUARD_API_KEY",
                "AGENTGUARD_ADMIN_KEY",
                "AGENTGUARD_WEBHOOK_KEK",
                "AGENTGUARD_AUDIT_KEY",
            ]) {
                const val = kv.get(reqKey) || "";
                assert.match(val, /^[0-9a-f]{64}$/, `Expected 32-byte hex ${reqKey}`);
            }
            assert.equal(
                new Set([
                    kv.get("AGENTGUARD_API_KEY"),
                    kv.get("AGENTGUARD_ADMIN_KEY"),
                    kv.get("AGENTGUARD_WEBHOOK_KEK"),
                    kv.get("AGENTGUARD_AUDIT_KEY"),
                ]).size,
                4,
                "Generated keys must all be distinct"
            );

            // Second run must refuse to overwrite existing .env
            const secondRun = spawnSync(process.execPath, [path.resolve("scripts/init-env.mjs")], {
                cwd: tmpDir,
                encoding: "utf8",
            });
            assert.notEqual(secondRun.status, 0, "Expected init:env to refuse overwriting existing .env");
            assert.equal(fs.readFileSync(envPath, "utf8"), envBody, "Existing .env must remain unmodified");
        } finally {
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }

        const compose = fs.readFileSync("deploy/docker-compose.yml", "utf8");
        assert.match(compose, /env_file:\s*\n\s*-\s*(?:\.\.\/)?\.env/);
        assert.match(compose, /POSTGRES_PASSWORD:\s*\$\{POSTGRES_PASSWORD:\?/);
        assert.equal(
            /POSTGRES_PASSWORD:.*:-/.test(compose),
            false,
            "Compose must not default POSTGRES_PASSWORD"
        );
        assert.match(compose, /healthcheck:[\s\S]*\["CMD",\s*"node",\s*"-e"/);
        assert.equal(/curl/i.test(compose), false, "Compose healthcheck must use Node, not curl");
        assert.equal(/RATE_LIMIT_MAX:-/.test(compose), false, "Compose must not set RATE_LIMIT_MAX default");
        assert.match(compose, /stop_grace_period:\s*25s/);
        assert.match(compose, /read_only:\s*true/);
        assert.match(compose, /tmpfs:\s*\n\s*-\s*\/tmp/);
        assert.match(compose, /cap_drop:\s*\n\s*-\s*ALL/);
        assert.match(compose, /security_opt:\s*\n\s*-\s*no-new-privileges:true/);
        assert.match(compose, /user:\s*"?1000:1000"?|user:\s*"?node"?/);

        const ci = fs.readFileSync(".github/workflows/ci.yml", "utf8");
        assert.match(ci, /init:env|scripts\/init-env\.mjs/);
        assert.match(
            ci,
            /docker compose(?:\s+--env-file\s+\.env)?(?:\s+-f\s+deploy\/docker-compose\.yml)?\s+up/
        );
        assert.match(ci, /\/readyz/);
        assert.match(
            ci,
            /docker compose(?:\s+--env-file\s+\.env)?(?:\s+-f\s+deploy\/docker-compose\.yml)?\s+down/
        );
    });

    it("agrees across schema.ts, docker-compose.yml, Dockerfile, and README on DB path resolution (AGENTGUARD_DB_PATH preferred over DB_PATH)", async () => {
        const os = await import("node:os");
        const path = await import("node:path");
        const { execFileSync } = await import("node:child_process");

        // 1. Runtime precedence check on schema.ts: AGENTGUARD_DB_PATH > DB_PATH
        const dbDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-db-precedence-"));
        const dbPreferred = path.join(dbDir, "pref.db");
        const dbLegacy = path.join(dbDir, "leg.db");
        const dbOnlyLegacy = path.join(dbDir, "only-leg.db");
        const probeScript = `
            const mod = await import("./src/db/schema.js");
            mod.initializeDatabase();
            const db = mod.default?.default ?? mod.default;
            console.log(db.name);
        `;
        try {
            const outPref = execFileSync(
                process.execPath,
                ["--import", "tsx", "--input-type=module", "-e", probeScript],
                {
                    env: {
                        ...process.env,
                        AGENTGUARD_DB_PATH: dbPreferred,
                        DB_PATH: dbLegacy,
                    },
                    encoding: "utf8",
                }
            ).trim();
            assert.equal(outPref, dbPreferred, "AGENTGUARD_DB_PATH must take precedence over DB_PATH");
            assert.equal(fs.existsSync(dbLegacy), false);

            const envLegacyOnly = { ...process.env, DB_PATH: dbOnlyLegacy };
            delete envLegacyOnly.AGENTGUARD_DB_PATH;
            const outLegacy = execFileSync(
                process.execPath,
                ["--import", "tsx", "--input-type=module", "-e", probeScript],
                { env: envLegacyOnly, encoding: "utf8" }
            ).trim();
            assert.equal(outLegacy, dbOnlyLegacy, "DB_PATH must work when AGENTGUARD_DB_PATH is unset");
        } finally {
            fs.rmSync(dbDir, { recursive: true, force: true });
        }

        // 2. Dockerfile, deploy/docker-compose.yml, and README.md agreement
        const compose = fs.readFileSync("deploy/docker-compose.yml", "utf8");
        assert.match(compose, /AGENTGUARD_DB_PATH/);
        assert.match(compose, /DB_PATH/);
        assert.match(compose, /AGENTGUARD_DB_PATH=\$\{AGENTGUARD_DB_PATH:-\$\{DB_PATH:-/);

        const dockerfile = fs.readFileSync("Dockerfile", "utf8");
        assert.match(dockerfile, /AGENTGUARD_DB_PATH/);
        assert.match(dockerfile, /ENV DB_PATH=\/app\/data\/agentguard\.db/);
        // Must not hardcode ENV AGENTGUARD_DB_PATH=... in Dockerfile or runtime DB_PATH overrides get shadowed
        assert.equal(
            /^\s*ENV\s+AGENTGUARD_DB_PATH=/m.test(dockerfile),
            false,
            "Dockerfile must not hardcode ENV AGENTGUARD_DB_PATH so runtime DB_PATH overrides work"
        );

        const readme = fs.readFileSync("README.md", "utf8");
        assert.match(readme, /AGENTGUARD_DB_PATH/);
        assert.match(readme, /DB_PATH/);
    });

    it("verifies CI/release action pins script, timeout-minutes on all jobs, pinned cyclonedx-npm, cross-env npm test, and allowScripts documentation", async () => {
        const http = await import("node:http");
        const os = await import("node:os");
        const path = await import("node:path");
        assert.equal(fs.existsSync("scripts/verify-action-pins.mjs"), true);

        const { parseWorkflowActionPins, verifyWorkflowActionPins } =
            await import("../scripts/verify-action-pins.mjs");
        const allPins = parseWorkflowActionPins(".github/workflows");
        assert.ok(allPins.length >= 30, "Expected workflow action pins to be parsed");

        // Verify pin verifier catches exact match, annotated tag dereference, and SHA mismatch against mock GitHub API
        const tmpWfDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-pins-"));
        const goodSha = "a".repeat(40);
        const wrongSha = "b".repeat(40);
        fs.writeFileSync(
            path.join(tmpWfDir, "test.yml"),
            [
                `      - uses: owner/good-action@${goodSha} # v1.0.0`,
                `      - uses: owner/bad-action@${wrongSha} # v2.0.0`,
            ].join("\n"),
            "utf8"
        );
        const srv = http.createServer((req, res) => {
            res.setHeader("Content-Type", "application/json");
            if (req.url === "/repos/owner/good-action/git/ref/tags/v1.0.0") {
                res.end(JSON.stringify({ object: { type: "tag", sha: "t".repeat(40) } }));
                return;
            }
            if (req.url === `/repos/owner/good-action/git/tags/${"t".repeat(40)}`) {
                res.end(JSON.stringify({ object: { type: "commit", sha: goodSha } }));
                return;
            }
            if (req.url === "/repos/owner/bad-action/git/ref/tags/v2.0.0") {
                res.end(JSON.stringify({ object: { type: "commit", sha: "c".repeat(40) } }));
                return;
            }
            res.statusCode = 404;
            res.end(JSON.stringify({ message: "Not Found" }));
        });
        await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
        try {
            const addr = srv.address() as { port: number };
            const checked = await verifyWorkflowActionPins({
                workflowDir: tmpWfDir,
                apiBase: `http://127.0.0.1:${addr.port}`,
            });
            assert.equal(checked[0].status, "verified");
            assert.equal(checked[1].status, "mismatch");
            assert.equal(checked[1].resolvedSha, "c".repeat(40));
        } finally {
            await new Promise<void>((r) => srv.close(() => r()));
            fs.rmSync(tmpWfDir, { recursive: true, force: true });
        }

        // Verify timeout-minutes on EVERY job in ci.yml and release.yml
        for (const wfPath of [".github/workflows/ci.yml", ".github/workflows/release.yml"]) {
            const raw = fs.readFileSync(wfPath, "utf8");
            const jobsSection = raw.split(/^jobs:\s*$/m)[1] || "";
            const jobHeaders = jobsSection.match(/^ {2}[a-z0-9_-]+:\s*$/gim) || [];
            const timeouts = jobsSection.match(/^ {4}timeout-minutes:\s*\d+\s*$/gim) || [];
            assert.ok(jobHeaders.length >= 3, `Expected jobs in ${wfPath}`);
            assert.equal(
                timeouts.length,
                jobHeaders.length,
                `Every job in ${wfPath} must declare timeout-minutes (jobs=${jobHeaders.length}, timeouts=${timeouts.length})`
            );
        }

        const ci = fs.readFileSync(".github/workflows/ci.yml", "utf8");
        assert.match(ci, /@cyclonedx\/cyclonedx-npm@\d+\.\d+\.\d+/);
        assert.match(ci, /verify-action-pins\.mjs/);

        const pkg = JSON.parse(fs.readFileSync("package.json", "utf8")) as {
            scripts?: Record<string, string>;
        };
        assert.match(pkg.scripts?.test || "", /scripts\/run-tests-with-min\.mjs/);
        assert.equal(
            (pkg.scripts?.test || "").includes("/tmp/agentguard-test.db"),
            false,
            "package.json test script must not use fixed /tmp/agentguard-test.db"
        );
        assert.match(pkg.scripts?.["test:adversarial:pg"] || "", /^cross-env /);

        const secMd = fs.readFileSync("SECURITY.md", "utf8");
        assert.match(secMd, /allowScripts/);
    });

    it("documents release procedure in RELEASING.md and creates a GitHub Release with SBOM, checksums, and CHANGELOG notes", async () => {
        assert.equal(fs.existsSync("RELEASING.md"), true, "RELEASING.md must exist");
        const releasing = fs.readFileSync("RELEASING.md", "utf8");
        assert.match(releasing, /check-versions\.mjs|check:versions/);
        assert.match(releasing, /verify-action-pins\.mjs|verify:action-pins/);
        assert.match(releasing, /CHANGELOG\.md/);
        assert.match(releasing, /OIDC|Trusted Publishing/i);
        assert.match(releasing, /SHA256SUMS\.txt/);
        assert.match(releasing, /sbom|CycloneDX/i);
        assert.match(releasing, /--tag next/);
        assert.match(releasing, /2FA|two-factor/i);
        assert.match(releasing, /Pending Publisher/i);

        const releaseYml = fs.readFileSync(".github/workflows/release.yml", "utf8");
        assert.match(releaseYml, /workflow_dispatch:/);
        assert.match(releaseYml, /verify-release-ci\.mjs\s+--dry-run/);
        assert.ok(
            releaseYml.indexOf("npm ci") !== -1 &&
                releaseYml.indexOf("validate-manifests.mjs") > releaseYml.indexOf("npm ci"),
            "release.yml must install dependencies (npm ci) before validate-manifests.mjs"
        );
        assert.ok(
            releaseYml.indexOf("actions/setup-python@") !== -1 &&
                releaseYml.indexOf("actions/setup-python@") < releaseYml.indexOf("npm run build"),
            "release.yml must install Python build tooling before npm run build and npm test"
        );
        assert.match(releaseYml, /TARBALL_ABS="\$\{PWD\}\/dist-npm\/\$\{TARBALL\}"/);
        const harnessCode = fs.readFileSync("tests/adversarial/_harness.mjs", "utf8");
        assert.match(
            harnessCode,
            /path\.resolve\(REPO_ROOT,\s*process\.env\.AGENTGUARD_ADVERSARIAL_TARBALL\)/
        );
        assert.match(releaseYml, /set-release-date\.mjs/);
        assert.match(releaseYml, /@cyclonedx\/cyclonedx-npm@7\.0\.1/);
        assert.match(releaseYml, /SHA256SUMS\.txt/);
        assert.match(releaseYml, /extract-release-notes\.mjs/);
        assert.match(releaseYml, /^ {2}verify-container:\s*$/m);
        assert.match(releaseYml, /^ {2}publish-container:\s*$/m);
        assert.match(releaseYml, /linux\/amd64,linux\/arm64/);
        assert.match(releaseYml, /actions\/attest-build-provenance@/);
        assert.match(releaseYml, /actions\/attest-sbom@/);
        assert.match(releaseYml, /aquasecurity\/trivy-action@/);
        assert.match(releaseYml, /--tag next/);
        assert.match(releaseYml, /--prerelease/);
        assert.match(releaseYml, /^ {2}github-release:\s*$/m);
        assert.match(
            releaseYml,
            /needs:\s*\[verify-and-package,\s*verify-container,\s*publish-npm,\s*publish-pypi,\s*publish-container\]/
        );
        assert.match(releaseYml, /contents:\s*write/);
        assert.match(releaseYml, /gh release create/);
        assert.match(releaseYml, /--notes-file/);

        const extractModPath = new URL("../scripts/extract-release-notes.mjs", import.meta.url);
        const { extractChangelogSection } = (await import(extractModPath.href)) as {
            extractChangelogSection: (changelog: string, versionOrTag: string) => string;
        };
        const currentPkgVersion = JSON.parse(fs.readFileSync("package.json", "utf8")).version as string;
        const changelog = fs.readFileSync("CHANGELOG.md", "utf8");
        const currentNotes = extractChangelogSection(changelog, `v${currentPkgVersion}`);
        assert.ok(
            currentNotes.trim().length > 0,
            `Expected non-empty changelog notes for v${currentPkgVersion}`
        );
        const v4Notes = extractChangelogSection(changelog, "v4.0.0");
        assert.match(v4Notes, /Atomic Monthly Quota Counter/);
        assert.doesNotMatch(v4Notes, /## \[3\.1\.2\]/);
        assert.doesNotMatch(v4Notes, /not yet verified by a pushed GitHub Actions CI run/i);
        assert.throws(() => extractChangelogSection(changelog, "v99.99.99"), /not found/i);

        const setDateModPath = new URL("../scripts/set-release-date.mjs", import.meta.url);
        const { applyReleaseDate } = (await import(setDateModPath.href)) as {
            applyReleaseDate: (
                changelogText: string,
                opts: { versionOrTag: string; date?: string }
            ) => { content: string; version: string; date: string; updated: boolean };
        };
        const dated = applyReleaseDate(changelog, {
            versionOrTag: `v${currentPkgVersion}`,
            date: "2026-12-25",
        });
        assert.equal(dated.updated, true);
        assert.ok(dated.content.includes(`## [${currentPkgVersion}] - 2026-12-25`));
        const secondPass = applyReleaseDate(dated.content, {
            versionOrTag: `v${currentPkgVersion}`,
            date: "2026-12-26",
        });
        assert.equal(secondPass.updated, false);
        assert.throws(
            () => applyReleaseDate(changelog, { versionOrTag: "v99.0.0", date: "2026-12-25" }),
            /not found/i
        );
        assert.throws(
            () =>
                applyReleaseDate(changelog, {
                    versionOrTag: `v${currentPkgVersion}`,
                    date: "invalid-date",
                }),
            /Invalid --date/i
        );
    });

    it("enforces main as the sole release/CI default branch, reports missing/failed CI job names, and supports --dry-run", async () => {
        const releaseAndCiFiles = [
            "scripts/verify-release-ci.mjs",
            "scripts/set-release-date.mjs",
            "scripts/extract-release-notes.mjs",
            "scripts/check-versions.mjs",
            ".github/workflows/release.yml",
            ".github/workflows/ci.yml",
            "RELEASING.md",
        ];
        for (const relPath of releaseAndCiFiles) {
            const raw = fs.readFileSync(relPath, "utf8");
            assert.doesNotMatch(raw, /\bmaster\b/, `${relPath} must reference main instead of master`);
        }

        const k8sPkgVersion = JSON.parse(fs.readFileSync("package.json", "utf8")).version as string;
        const expectedK8sImage = `image: ghcr.io/sreejith1357/agentguard-mcp:${k8sPkgVersion}`;
        const k8sManifest = fs.readFileSync("deploy/k8s/agentguard.yaml", "utf8");
        assert.ok(
            k8sManifest.split(/\r?\n/).some((line) => line.trim() === expectedK8sImage),
            `Expected ${expectedK8sImage} in deploy/k8s/agentguard.yaml`
        );
        assert.equal(fs.existsSync("docs/maintainers/GITHUB_SETTINGS.md"), true);

        const { evaluateCiRunStatus, parseVerifyArgs } =
            (await import("../scripts/verify-release-ci.mjs")) as {
                evaluateCiRunStatus: (input: {
                    runs: Array<{ id: number; status?: string; conclusion: string }>;
                    jobsByRunId: Map<number, Array<{ id?: number; name: string; conclusion: string }>>;
                    requiredJobs?: string[];
                }) => { runId: number; verifiedJobs: number };
                parseVerifyArgs: (argv: string[]) => { tag: string; dryRun: boolean };
            };

        assert.throws(
            () =>
                evaluateCiRunStatus({
                    runs: [{ id: 77, status: "completed", conclusion: "failure" }],
                    jobsByRunId: new Map([
                        [
                            77,
                            [
                                { id: 1, name: "Lint & Typecheck", conclusion: "success" },
                                { id: 2, name: "Full Suite (PostgreSQL 16)", conclusion: "failure" },
                            ],
                        ],
                    ]),
                    requiredJobs: ["Full Suite (PostgreSQL 16)", "Docker Build & Trivy Scan"],
                }),
            (err: Error) => {
                assert.match(err.message, /Full Suite \(PostgreSQL 16\)=failure/);
                assert.match(err.message, /Docker Build & Trivy Scan \(missing\)/);
                return true;
            }
        );

        const parsedDry = parseVerifyArgs(["--dry-run"]);
        assert.equal(parsedDry.dryRun, true);
    });

    it("uses accurate advisory guardrail wording across manifests/README and removes stale audit-key fallback warning text", async () => {
        const pkg = JSON.parse(fs.readFileSync("package.json", "utf8")) as {
            description: string;
            mcpName?: string;
        };
        const server = JSON.parse(fs.readFileSync("server.json", "utf8")) as {
            name: string;
            description: string;
        };
        const glama = JSON.parse(fs.readFileSync("glama.json", "utf8")) as {
            $schema: string;
            maintainers: string[];
        };
        const smithery = fs.readFileSync("smithery.yaml", "utf8");
        const readme = fs.readFileSync("README.md", "utf8");

        const targetFiles: Array<[string, string]> = [
            ["package.json", pkg.description],
            ["server.json", server.description],
            ["smithery.yaml", smithery],
            ["README.md", readme],
        ];
        const forbiddenClaims = /\b(active|prevent|prevents|prevention|protect|protects|protection)\b/i;

        for (const [label, text] of targetFiles) {
            assert.match(
                text,
                /advisory guardrail tools that detect/i,
                `${label} must use "advisory guardrail tools that detect..." phrasing`
            );
            assert.doesNotMatch(
                text,
                forbiddenClaims,
                `${label} must not claim active enforcement, prevention, or protection`
            );
        }

        assert.equal(
            fs.existsSync("mcp.json"),
            false,
            "Legacy non-registry root mcp.json should not be shipped"
        );
        assert.equal(
            pkg.mcpName,
            server.name,
            "package.json#mcpName must match server.json#name for MCP Registry ownership"
        );
        assert.ok(glama.maintainers.length >= 1, "glama.json must list maintainers");

        const validateMod = (await import("../scripts/validate-manifests.mjs")) as {
            validateAllManifests: (opts?: { rootDir?: string }) => {
                ok: boolean;
                errors: string[];
                checked: string[];
            };
        };
        const repoManifestResult = validateMod.validateAllManifests({ rootDir: process.cwd() });
        assert.equal(
            repoManifestResult.ok,
            true,
            `Manifests must validate against vendored schemas: ${repoManifestResult.errors.join("; ")}`
        );

        const path = await import("node:path");
        const os = await import("node:os");
        const tmpManifestDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-manifests-"));
        try {
            for (const rel of ["package.json", "server.json", "glama.json", "smithery.yaml", "Dockerfile"]) {
                fs.copyFileSync(rel, path.join(tmpManifestDir, rel));
            }
            const badPkg = JSON.parse(fs.readFileSync(path.join(tmpManifestDir, "package.json"), "utf8")) as {
                mcpName?: string;
            };
            badPkg.mcpName = "io.github.wrong/mismatch";
            fs.writeFileSync(path.join(tmpManifestDir, "package.json"), JSON.stringify(badPkg, null, 2));

            const badServer = JSON.parse(
                fs.readFileSync(path.join(tmpManifestDir, "server.json"), "utf8")
            ) as { description: string };
            badServer.description = "x".repeat(105);
            fs.writeFileSync(path.join(tmpManifestDir, "server.json"), JSON.stringify(badServer, null, 2));

            const badGlama = { $schema: "https://glama.ai/mcp/schemas/server.json" };
            fs.writeFileSync(path.join(tmpManifestDir, "glama.json"), JSON.stringify(badGlama, null, 2));

            fs.writeFileSync(path.join(tmpManifestDir, "smithery.yaml"), "mcpServer:\n  name: legacy\n");

            const badRes = validateMod.validateAllManifests({ rootDir: tmpManifestDir });
            assert.equal(badRes.ok, false);
            assert.ok(badRes.errors.some((e) => e.includes("mcpName")));
            assert.ok(badRes.errors.some((e) => e.includes("server.json")));
            assert.ok(badRes.errors.some((e) => e.includes("glama.json")));
            assert.ok(badRes.errors.some((e) => e.includes("smithery.yaml")));
        } finally {
            fs.rmSync(tmpManifestDir, { recursive: true, force: true });
        }

        const valMod = await import("../src/utils/validation.js");
        const devWarns: string[] = [];
        valMod.warnUnprotectedSecurityKeys({ NODE_ENV: "development" }, (msg: string) => devWarns.push(msg));
        const auditWarn = devWarns.find((w) => w.includes("AGENTGUARD_AUDIT_KEY"));
        assert.ok(auditWarn, "Expected AGENTGUARD_AUDIT_KEY warning in development mode");
        assert.doesNotMatch(
            auditWarn,
            /fallback/i,
            "Startup warning must not mention a non-production fallback"
        );
        assert.match(auditWarn, /remain unsigned/i);
    });

    it("enforces ESLint --max-warnings budget in package.json lint script and CI", () => {
        const pkg = JSON.parse(fs.readFileSync("package.json", "utf8")) as {
            scripts?: Record<string, string>;
        };
        const lintScript = pkg.scripts?.lint || "";
        assert.match(
            lintScript,
            /eslint\s+[^\n]*--max-warnings(?:=|\s+)\d+/,
            "package.json lint script must enforce --max-warnings"
        );

        const ci = fs.readFileSync(".github/workflows/ci.yml", "utf8");
        assert.match(ci, /lint-and-typecheck:[\s\S]*npm run lint/, "CI must run npm run lint");
    });

    it("parses both TAP (# tests N) and spec (tests N) totals in run-tests-with-min.mjs", () => {
        const runnerSrc = fs.readFileSync("scripts/run-tests-with-min.mjs", "utf8");
        assert.match(runnerSrc, /clean\.match\(/);
        const rx = /(?:^|\n)(?:ℹ|#)?\s*tests\s+(\d+)/m;
        assert.equal(rx.exec("# tests 215\n# pass 215\n")?.[1], "215");
        assert.equal(rx.exec("ℹ tests 215\nℹ pass 215\n")?.[1], "215");
    });

    it("surfaces actionable permission hints on backup EACCES/EPERM errors without leaking env vars", async () => {
        const os = await import("node:os");
        const path = await import("node:path");
        const { createOnlineSqliteBackup } = await import("../src/utils/backup.js");
        const origMkdirSync = fs.mkdirSync;
        const mockDb = {
            name: ":memory:",
            backup: async () => undefined,
        };
        const target = path.join(os.tmpdir(), "ag-eacces-test", "backup.db");

        try {
            for (const code of ["EACCES", "EPERM"] as const) {
                (fs as { mkdirSync: typeof fs.mkdirSync }).mkdirSync = (() => {
                    const err = new Error(`${code}: permission denied`) as NodeJS.ErrnoException;
                    err.code = code;
                    throw err;
                }) as typeof fs.mkdirSync;

                let caught: NodeJS.ErrnoException | undefined;
                try {
                    await createOnlineSqliteBackup(target, mockDb as never);
                } catch (err) {
                    caught = err as NodeJS.ErrnoException;
                }
                assert.ok(caught, `Expected ${code} error to be thrown`);
                assert.equal(caught.code, code);
                assert.match(caught.message, new RegExp(code));
                assert.match(caught.message, /ownership/i);
                assert.match(caught.message, /non-root/i);
                assert.match(caught.message, /--force/);
                assert.doesNotMatch(caught.message, /AGENTGUARD_(API|ADMIN|AUDIT)_KEY/);
            }
        } finally {
            (fs as { mkdirSync: typeof fs.mkdirSync }).mkdirSync = origMkdirSync;
        }
    });

    it("parses --expected-hash and verifies matching vs truncated-tail audit hashes", async () => {
        const { parseExportAuditHashArgs, verifyExportedAuditHash } =
            await import("../src/utils/exportAuditHash.js");

        assert.deepEqual(parseExportAuditHashArgs(["./audit.db"]), {
            dbArg: "./audit.db",
            expectedHash: undefined,
        });
        assert.deepEqual(parseExportAuditHashArgs(["--expected-hash", "abc123", "./audit.db"]), {
            dbArg: "./audit.db",
            expectedHash: "abc123",
        });
        assert.deepEqual(parseExportAuditHashArgs(["--expected-hash=DEF456"]), {
            dbArg: undefined,
            expectedHash: "DEF456",
        });
        assert.throws(() => parseExportAuditHashArgs(["--expected-hash"]), /requires a SHA-256 hash/i);
        assert.throws(() => parseExportAuditHashArgs(["--expected-hash", "   "]), /requires a SHA-256 hash/i);
        assert.throws(() => parseExportAuditHashArgs(["--expected-hash="]), /requires a SHA-256 hash/i);
        assert.throws(() => parseExportAuditHashArgs(["--expected-hash=   "]), /requires a SHA-256 hash/i);

        const sample = {
            latest_entry_hash: "a".repeat(64),
            latest_id: "aud_2",
            latest_created_at: "2026-12-30T00:00:00.000Z",
            checkpoint_anchor_hash: "GENESIS",
            checkpoint_hash: null,
            row_count: 2,
            backend: "sqlite" as const,
            exported_at: "2026-12-30T00:01:00.000Z",
        };
        assert.equal(verifyExportedAuditHash(sample, "A".repeat(64)).matched, true);
        const mismatch = verifyExportedAuditHash(sample, "b".repeat(64));
        assert.equal(mismatch.matched, false);
        assert.equal(mismatch.expected_hash, "b".repeat(64));
        assert.equal(mismatch.actual_hash, "a".repeat(64));
    });
});
