#!/usr/bin/env node
/**
 * Copyright 2026 Sreejith
 * SPDX-License-Identifier: Apache-2.0
 *
 * Runs Node's test runner with a quoted recursive glob (passed unexpanded to Node)
 * and fails non-zero if fewer than `--min` (default 150) tests execute.
 */
import { spawn } from "node:child_process";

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

const nodeArgs = ["--import", "tsx", "--test", "--test-concurrency=1", ...passThrough];
const child = spawn(process.execPath, nodeArgs, {
    stdio: ["inherit", "pipe", "pipe"],
    shell: false,
});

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
    if (signal) {
        console.error(`Test runner killed by signal ${signal}`);
        process.exit(1);
    }
    const clean = combined.replace(/\u001b\[[0-9;]*m/g, "");
    const match = clean.match(/(?:^|\n)ℹ?\s*tests\s+(\d+)/m);
    const total = match ? Number(match[1]) : 0;
    if (total < minTests) {
        console.error(`FAIL: Expected at least ${minTests} tests to run, but observed ${total}.`);
        process.exit(1);
    }
    if ((code ?? 1) !== 0) {
        process.exit(code ?? 1);
    }
    console.log(`Test floor OK: ${total} tests executed (minimum ${minTests}).`);
});
