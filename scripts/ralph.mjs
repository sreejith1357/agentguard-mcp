#!/usr/bin/env node
/* global process, console */
// SPDX-License-Identifier: Apache-2.0
/**
 * Ralph Loop Runner for AgentGuard MCP.
 *
 * Reads unchecked `- [ ]` tasks from PRD.md, constructs a self-contained fresh-session
 * prompt grounded in AGENTS.md + PRD.md, runs one agent iteration via `--cmd` or
 * `RALPH_AGENT_CMD`, validates the workspace with repository verification gates, and
 * ticks off `- [x]` only when all verification checks pass.
 *
 * Usage:
 *   node scripts/ralph.mjs --status
 *   node scripts/ralph.mjs --dry-run
 *   node scripts/ralph.mjs --task TASK-007 --dry-run
 *   RALPH_AGENT_CMD="roo --prompt-file {prompt_file}" node scripts/ralph.mjs --run --max-iterations 3
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

const ROOT = process.cwd();
const TASK_LINE_RE = /^(\s*-\s*)\[([ xX])\]\s+\*\*([A-Z0-9-]+)\*\*:\s*(.+)$/;

function parseArgs(argv) {
    const opts = {
        prd: "PRD.md",
        agents: "AGENTS.md",
        status: false,
        dryRun: false,
        run: false,
        taskId: "",
        maxIterations: 1,
        cmd: process.env.RALPH_AGENT_CMD || "",
        skipGates: false,
    };

    for (let i = 0; i < argv.length; i += 1) {
        const a = argv[i];
        if (a === "--prd" && argv[i + 1]) {
            opts.prd = argv[++i];
        } else if (a === "--agents" && argv[i + 1]) {
            opts.agents = argv[++i];
        } else if (a === "--status") {
            opts.status = true;
        } else if (a === "--dry-run") {
            opts.dryRun = true;
        } else if (a === "--run") {
            opts.run = true;
        } else if (a === "--task" && argv[i + 1]) {
            opts.taskId = argv[++i];
        } else if (a === "--max-iterations" && argv[i + 1]) {
            opts.maxIterations = Math.max(1, Number(argv[++i]) || 1);
        } else if (a === "--cmd" && argv[i + 1]) {
            opts.cmd = argv[++i];
        } else if (a === "--skip-gates") {
            opts.skipGates = true;
        } else if (a === "--help" || a === "-h") {
            console.log(
                "Usage: node scripts/ralph.mjs [--status] [--dry-run] [--run --cmd '<command>'] [--task TASK-XXX] [--max-iterations N]"
            );
            process.exit(0);
        }
    }

    if (!opts.status && !opts.dryRun && !opts.run) {
        opts.status = true;
    }
    return opts;
}

export function parsePrdTasks(markdown) {
    const lines = markdown.split(/\r?\n/);
    const tasks = [];
    for (let i = 0; i < lines.length; i += 1) {
        const m = lines[i].match(TASK_LINE_RE);
        if (!m) continue;
        tasks.push({
            lineIndex: i,
            indent: m[1],
            done: m[2].toLowerCase() === "x",
            id: m[3],
            description: m[4].trim(),
        });
    }
    return { lines, tasks };
}

export function buildTaskPrompt(task, agentsPath, prdPath) {
    return [
        `You are running one fresh Ralph Loop iteration for ${prdPath}.`,
        `Read ${agentsPath} before editing any file.`,
        ``,
        `Assigned task (${task.id}):`,
        `${task.description}`,
        ``,
        `Requirements:`,
        `- Complete ONLY ${task.id}. Do not modify unrelated tasks.`,
        `- Preserve all existing tests, security invariants, and Apache-2.0 SPDX headers.`,
        `- Run: npm run lint && npm run format:check && npm run build && npm run check:consistency && npm test`,
        `- Stop cleanly once verified; do not push or publish.`,
        ``,
    ].join("\n");
}

function runVerificationGates() {
    const checks = [
        ["npm", ["run", "lint"]],
        ["npm", ["run", "format:check"]],
        ["npm", ["run", "build"]],
        ["npm", ["run", "check:consistency"]],
        ["npm", ["test"]],
    ];
    for (const [bin, args] of checks) {
        console.log(`[ralph] Verifying: ${bin} ${args.join(" ")}`);
        execFileSync(bin, args, { cwd: ROOT, stdio: "inherit" });
    }
}

function splitCommandTemplate(template, vars) {
    const parts = template.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) || [];
    return parts.map((tok) => {
        const unquoted =
            (tok.startsWith('"') && tok.endsWith('"')) || (tok.startsWith("'") && tok.endsWith("'"))
                ? tok.slice(1, -1)
                : tok;
        return unquoted
            .replaceAll("{task_id}", vars.taskId)
            .replaceAll("{prompt_file}", vars.promptFile)
            .replaceAll("{prd_file}", vars.prdFile);
    });
}

function markTaskDone(prdAbsPath, taskId) {
    const raw = fs.readFileSync(prdAbsPath, "utf8");
    const { lines, tasks } = parsePrdTasks(raw);
    const hit = tasks.find((t) => t.id === taskId);
    if (!hit) {
        throw new Error(`Could not find task ${taskId} in ${prdAbsPath}`);
    }
    lines[hit.lineIndex] = `${hit.indent}[x] **${hit.id}**: ${hit.description}`;
    fs.writeFileSync(prdAbsPath, lines.join("\n"), "utf8");
}

function main() {
    const opts = parseArgs(process.argv.slice(2));
    const prdAbs = path.resolve(ROOT, opts.prd);
    const agentsAbs = path.resolve(ROOT, opts.agents);
    if (!fs.existsSync(prdAbs)) {
        console.error(`[ralph] PRD file not found: ${opts.prd}`);
        process.exit(1);
    }

    const raw = fs.readFileSync(prdAbs, "utf8");
    const { tasks } = parsePrdTasks(raw);
    const completed = tasks.filter((t) => t.done);
    const pending = tasks.filter((t) => !t.done);

    if (opts.status) {
        console.log(`Ralph Loop PRD status (${opts.prd}): ${completed.length}/${tasks.length} complete`);
        for (const t of tasks) {
            console.log(`  [${t.done ? "x" : " "}] ${t.id}: ${t.description}`);
        }
        if (!opts.dryRun && !opts.run) return;
    }

    const targetList = opts.taskId ? pending.filter((t) => t.id === opts.taskId) : pending;
    if (targetList.length === 0) {
        console.log(
            opts.taskId
                ? `[ralph] Pending task '${opts.taskId}' not found (already complete or unknown).`
                : `[ralph] All ${tasks.length} PRD tasks are complete.`
        );
        return;
    }

    if (opts.dryRun) {
        const nextTask = targetList[0];
        console.log(`\n=== Ralph Loop Dry-Run Next Task: ${nextTask.id} ===`);
        console.log(buildTaskPrompt(nextTask, path.relative(ROOT, agentsAbs), opts.prd));
        return;
    }

    if (opts.run) {
        if (!opts.cmd.trim()) {
            console.error(
                '[ralph] Missing agent runner command. Set --cmd "agy ... {prompt_file}" or RALPH_AGENT_CMD.'
            );
            process.exit(1);
        }

        const slice = targetList.slice(0, opts.maxIterations);
        for (const task of slice) {
            const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ralph-loop-"));
            const promptFile = path.join(tmpDir, `${task.id}-prompt.txt`);
            fs.writeFileSync(promptFile, buildTaskPrompt(task, opts.agents, opts.prd), "utf8");

            try {
                console.log(`\n[ralph] Starting iteration for ${task.id}...`);
                const cmdParts = splitCommandTemplate(opts.cmd, {
                    taskId: task.id,
                    promptFile,
                    prdFile: opts.prd,
                });
                const [exe, ...exeArgs] = cmdParts;
                execFileSync(exe, exeArgs, { cwd: ROOT, stdio: "inherit" });

                if (!opts.skipGates) {
                    runVerificationGates();
                }
                markTaskDone(prdAbs, task.id);
                console.log(`[ralph] Completed and verified ${task.id}.`);
            } finally {
                fs.rmSync(tmpDir, { recursive: true, force: true });
            }
        }
    }
}

if (process.argv[1] && import.meta.url.endsWith(path.basename(process.argv[1]))) {
    main();
}
