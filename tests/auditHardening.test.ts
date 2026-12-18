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
});
