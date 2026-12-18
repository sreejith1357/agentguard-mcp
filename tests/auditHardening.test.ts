import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

describe("Audit Supply Chain, Operations & Governance Hardening", () => {
    it("AG-028: pins Docker base images by SHA256 digest, uses Node healthcheck without curl, and hardens .dockerignore", () => {
        const dockerfile = fs.readFileSync("Dockerfile", "utf8");
        const fromLines = dockerfile
            .split("\n")
            .map((l) => l.trim())
            .filter((l) => /^FROM\s+/i.test(l));

        assert.ok(fromLines.length >= 2, "Expected multi-stage FROM declarations");
        for (const line of fromLines) {
            assert.match(
                line,
                /@sha256:[0-9a-f]{64}\b/i,
                `Expected SHA256-pinned base image in: ${line}`
            );
        }

        assert.equal(/\bcurl\b/i.test(dockerfile), false, "Dockerfile must not install or invoke curl");
        assert.match(dockerfile, /HEALTHCHECK[\s\S]*CMD\s+\["node",\s*"-e"/i);
        assert.equal(/npm prune --production/i.test(dockerfile), false, "Use npm prune --omit=dev instead of --production");
        assert.match(dockerfile, /npm prune --omit=dev/i);

        const dockerignore = fs.readFileSync(".dockerignore", "utf8");
        for (const required of [".git", "tests/", "load-test/", "docs/", "sdk/", ".github/", "*.db", "scratch/"]) {
            assert.ok(
                dockerignore.split("\n").some((line) => line.trim() === required),
                `Expected ${required} in .dockerignore`
            );
        }
    });

    it("AG-029: pins Python SDK runtime dependencies, sets allowScripts policy, and defines npm lint script", () => {
        const pyproject = fs.readFileSync("sdk/python/pyproject.toml", "utf8");
        const depsSection = pyproject.split("dependencies = [")[1] || "";
        assert.equal(depsSection.includes(">="), false, "sdk/python/pyproject.toml dependencies must not use unbounded >= ranges");
        assert.match(pyproject, /"httpx==\d+\.\d+\.\d+"/);
        assert.match(pyproject, /"pydantic==\d+\.\d+\.\d+"/);

        const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
        assert.equal(typeof pkg.scripts?.lint, "string", "package.json must define a lint script");
        assert.equal(pkg.allowScripts?.["better-sqlite3@13.0.3"], true);
        assert.equal(pkg.allowScripts?.["esbuild@0.28.2"], false, "Disallowed install script for esbuild should be explicit false");
    });

    it("AG-030: configures CI with CodeQL, dependency-review, npm audit, gitleaks, Trivy, CycloneDX SBOM, Postgres, and fix/** triggers", () => {
        const ci = fs.readFileSync(".github/workflows/ci.yml", "utf8");
        assert.match(ci, /"fix\/\*\*"/);
        assert.match(ci, /github\/codeql-action\/analyze@v3/);
        assert.match(ci, /actions\/dependency-review-action@v4/);
        assert.match(ci, /npm audit --audit-level=high/);
        assert.match(ci, /@cyclonedx\/cyclonedx-npm/);
        assert.match(ci, /gitleaks\/gitleaks-action@v2/);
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
        const tmpDest = path.join(os.tmpdir(), `agentguard-backup-${Date.now()}.db`);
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
                const row = restoredDb.prepare("SELECT tenant_id FROM tenants WHERE tenant_id = ?").get(tid) as
                    | { tenant_id: string }
                    | undefined;
                assert.equal(row?.tenant_id, tid, "Online backup must contain committed WAL row");
            } finally {
                restoredDb.close();
            }
        } finally {
            db.prepare("DELETE FROM tenants WHERE tenant_id = ?").run(tid);
            fs.rmSync(tmpDest, { force: true });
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
            ["src/utils/metricStore.ts", /export async function (recordObservationAsync|upsertBaselineAsync)\(/],
            ["src/utils/rateLimiter.ts", /export (async )?function (clearRateLimitStateAsync|checkTenantRateLimit|getMonthlyCallCountAsync)\(/],
            ["src/utils/ssrfGuard.ts", /export function createSSRFLookup|export function createSSRFSafeAgents/],
            ["src/utils/webhookDispatcher.ts", /export function validateWebhookEvents/],
        ];
        for (const [file, rx] of deadChecks) {
            const src = fs.readFileSync(file, "utf8");
            assert.equal(rx.test(src), false, `Expected dead/internal export ${rx} removed from ${file}`);
        }
    });
});
