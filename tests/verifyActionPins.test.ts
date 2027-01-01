import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import {
    parseWorkflowActionPins,
    resolveTagCommitSha,
    verifyWorkflowActionPins,
} from "../scripts/verify-action-pins.mjs";

const COMMIT_SHA = "1111111111111111111111111111111111111111";
const TAG_OBJ_SHA = "2222222222222222222222222222222222222222";
const TARGET_SHA = "3333333333333333333333333333333333333333";

function startMockServer(handler: http.RequestListener): Promise<{ server: http.Server; apiBase: string }> {
    return new Promise((resolve) => {
        const server = http.createServer(handler);
        server.listen(0, "127.0.0.1", () => {
            const addr = server.address();
            const port = typeof addr === "object" && addr !== null ? addr.port : 0;
            resolve({ server, apiBase: `http://127.0.0.1:${port}` });
        });
    });
}

function closeMockServer(server: http.Server): Promise<void> {
    return new Promise((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
    });
}

test("parseWorkflowActionPins parses SHA-pinned actions with tag comments", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ag-pins-parse-"));
    try {
        fs.writeFileSync(
            path.join(tmp, "ci.yml"),
            [
                "steps:",
                `  - uses: actions/checkout@${COMMIT_SHA} # v4`,
                `  - uses: org/repo/sub@${TARGET_SHA} # v2.1.0`,
                "  - uses: actions/setup-node@v4",
            ].join("\n"),
            "utf8"
        );
        const pins = parseWorkflowActionPins(tmp);
        assert.equal(pins.length, 2);
        assert.equal(pins[0].repo, "actions/checkout");
        assert.equal(pins[0].sha, COMMIT_SHA);
        assert.equal(pins[0].tag, "v4");
        assert.equal(pins[1].repo, "org/repo");
        assert.equal(pins[1].sha, TARGET_SHA);
        assert.equal(pins[1].tag, "v2.1.0");
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test("resolveTagCommitSha resolves direct commits and dereferences annotated tags", async () => {
    const { server, apiBase } = await startMockServer((req, res) => {
        res.setHeader("content-type", "application/json");
        if (req.url === "/repos/acme/direct/git/ref/tags/v1") {
            res.end(JSON.stringify({ object: { type: "commit", sha: COMMIT_SHA } }));
            return;
        }
        if (req.url === "/repos/acme/annotated/git/ref/tags/v2") {
            res.end(JSON.stringify({ object: { type: "tag", sha: TAG_OBJ_SHA } }));
            return;
        }
        if (req.url === `/repos/acme/annotated/git/tags/${TAG_OBJ_SHA}`) {
            res.end(JSON.stringify({ object: { type: "commit", sha: TARGET_SHA } }));
            return;
        }
        res.statusCode = 404;
        res.end(JSON.stringify({ message: "Not Found" }));
    });
    try {
        assert.equal(await resolveTagCommitSha("acme/direct", "v1", { apiBase }), COMMIT_SHA);
        assert.equal(await resolveTagCommitSha("acme/annotated", "v2", { apiBase }), TARGET_SHA);
    } finally {
        await closeMockServer(server);
    }
});

test("verifyWorkflowActionPins reports verified, mismatch, and unverified statuses", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ag-pins-verify-"));
    const { server, apiBase } = await startMockServer((req, res) => {
        res.setHeader("content-type", "application/json");
        if (req.url === "/repos/acme/ok/git/ref/tags/v1") {
            res.end(JSON.stringify({ object: { type: "commit", sha: COMMIT_SHA } }));
            return;
        }
        if (req.url === "/repos/acme/bad/git/ref/tags/v1") {
            res.end(JSON.stringify({ object: { type: "commit", sha: TARGET_SHA } }));
            return;
        }
        res.statusCode = 502;
        res.end(JSON.stringify({ message: "Bad Gateway" }));
    });
    try {
        fs.writeFileSync(
            path.join(tmp, "wf.yml"),
            [
                `  - uses: acme/ok@${COMMIT_SHA} # v1`,
                `  - uses: acme/bad@${COMMIT_SHA} # v1`,
                `  - uses: acme/err@${COMMIT_SHA} # v1`,
            ].join("\n"),
            "utf8"
        );
        const results = await verifyWorkflowActionPins({ workflowDir: tmp, apiBase });
        assert.equal(results.length, 3);
        assert.equal(results[0].status, "verified");
        assert.equal(results[1].status, "mismatch");
        assert.equal(results[1].resolvedSha, TARGET_SHA);
        assert.equal(results[2].status, "unverified");
        assert.match(results[2].error ?? "", /502/);
    } finally {
        await closeMockServer(server);
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
