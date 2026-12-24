#!/usr/bin/env node
/**
 * Copyright 2026 Sreejith
 * SPDX-License-Identifier: Apache-2.0
 *
 * Runs Node's test runner with a quoted recursive glob (passed unexpanded to Node)
 * and fails non-zero if fewer than `--min` (default 150) tests execute.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const args = process.argv.slice(2);
let minTests = 150;
const passThrough = [];

for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--min" && args[i + 1]) {
        minTests = Number(args[i + 1]);
        i += 1;
    } else {
        passThrough.push(args[i]);
    }
}

const childEnv = { ...process.env };
let ownedDbDir = null;
if (!childEnv.AGENTGUARD_DB_PATH && !childEnv.DB_PATH) {
    ownedDbDir = fs.mkdtempSync(path.join(os.tmpdir(), "agentguard-test-"));
    childEnv.AGENTGUARD_DB_PATH = path.join(ownedDbDir, "agentguard-test.db");
}

function cleanupOwnedDbDir() {
    if (ownedDbDir) {
        try {
            fs.rmSync(ownedDbDir, { recursive: true, force: true });
        } catch {
            // best effort
        }
        ownedDbDir = null;
    }
}

const nodeArgs = ["--import", "tsx", "--test", "--test-concurrency=1", ...passThrough];
const child = spawn(process.execPath, nodeArgs, {
    env: childEnv,
    stdio: ["inherit", "pipe", "pipe"],
    shell: false,
});

for (const sig of ["SIGINT", "SIGTERM"]) {
    process.on(sig, () => {
        child.kill(sig);
        cleanupOwnedDbDir();
        process.exit(1);
    });
}
process.on("exit", cleanupOwnedDbDir);

let combined = "";
child.stdout.on("data", (chunk) => {
    const str = chunk.toString();
    combined += str;
    process.stdout.write(chunk);
});
child.stderr.on("data", (chunk) => {
    const str = chunk.toString();
    combined += str;
    process.stderr.write(chunk);
});

child.on("close", (code, signal) => {
    cleanupOwnedDbDir();
    if (signal) {
        console.error(`Test runner killed by signal ${signal}`);
        process.exit(1);
    }
    const clean = combined.replace(/\u001b\[[0-9;]*m/g, "");
    const match = clean.match(/(?:^|\n)(?:ℹ|#)?\s*tests\s+(\d+)/m);
    const total = match ? Number(match[1]) : 0;
    const emitCiFailureAnnotation = (summary) => {
        if (process.env.GITHUB_ACTIONS !== "true") return;
        const lines = clean.split(/\r?\n/);
        const failTitles = lines
            .filter((l) => /^\s*(?:✖|not ok\s+\d+\s+-)/.test(l))
            .map((l) => l.trim())
            .slice(-6);
        const failDetails = lines
            .filter((l) => /AssertionError|ERR_ASSERTION|\bError:|FAIL:/.test(l))
            .map((l) => l.trim())
            .slice(-4);
        const msg = [summary, ...failTitles, ...failDetails].join(" | ").slice(0, 950);
        console.error(`::error::${msg}`);
    };
    if (total < minTests) {
        const msg = `FAIL: Expected at least ${minTests} tests to run, but observed ${total}.`;
        emitCiFailureAnnotation(msg);
        console.error(msg);
        process.exit(1);
    }
    if ((code ?? 1) !== 0) {
        emitCiFailureAnnotation(`Test runner exited with code ${code}`);
        process.exit(code ?? 1);
    }
    console.log(`Test floor OK: ${total} tests executed (minimum ${minTests}).`);
});
