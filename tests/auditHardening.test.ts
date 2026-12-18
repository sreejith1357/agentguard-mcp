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
});
