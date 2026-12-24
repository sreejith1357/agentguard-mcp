#!/usr/bin/env node
/**
 * Copyright 2026 Sreejith
 * SPDX-License-Identifier: Apache-2.0
 *
 * Release gate verifying:
 *  1. The released git tag commit is an ancestor of `origin/main`.
 *  2. GitHub Actions `.github/workflows/ci.yml` succeeded on that exact commit,
 *     including Postgres, CodeQL, Real-Client E2E, and Trivy jobs.
 */
import { execFileSync } from "node:child_process";
import path from "node:path";
import { pathToFileURL } from "node:url";

export const DEFAULT_REQUIRED_CI_JOBS = [
    "Lint & Typecheck",
    "Test Matrix (Node 22)",
    "Full Suite (PostgreSQL 16)",
    "Adversarial Suite (Packed Tarball + SQLite + Strict npm install)",
    "Adversarial Suite (Packed Tarball + PostgreSQL 16 + Strict npm install)",
    "Real-Client E2E (Packed Tarball + npx + SDK)",
    "CodeQL SAST",
    "npm audit & CycloneDX SBOM",
    "Secret Scan (Gitleaks)",
    "Docker Build & Trivy Scan",
];

export function parseTestSummaryCount(output) {
    const clean = String(output || "").replace(/\u001b\[[0-9;]*m/g, "");
    const match = clean.match(/(?:^|\n)ℹ?\s*tests\s+(\d+)/m);
    return match ? Number(match[1]) : 0;
}

export function evaluateCiRunStatus({ runs, jobsByRunId, requiredJobs = DEFAULT_REQUIRED_CI_JOBS }) {
    const successfulRuns = (runs || []).filter((r) => r.conclusion === "success");
    if (successfulRuns.length === 0) {
        const statuses = (runs || []).map((r) => `${r.id}:${r.status}/${r.conclusion}`).join(", ") || "none";
        throw new Error(
            `No completed successful CI workflow run found for tag commit (observed: ${statuses}).`
        );
    }

    const errors = [];
    for (const run of successfulRuns) {
        const jobs = jobsByRunId.get(run.id) || [];
        const missingOrFailed = [];
        for (const req of requiredJobs) {
            const matched = jobs.filter((j) => j.name === req || j.name.startsWith(`${req} (`));
            if (matched.length === 0) {
                missingOrFailed.push(`${req} (missing)`);
            } else if (matched.some((j) => j.conclusion !== "success")) {
                const states = matched.map((j) => `${j.name}=${j.conclusion}`).join(", ");
                missingOrFailed.push(states);
            }
        }
        if (missingOrFailed.length === 0) {
            return { runId: run.id, verifiedJobs: jobs.length };
        }
        errors.push(`run ${run.id}: ${missingOrFailed.join("; ")}`);
    }

    throw new Error(`CI workflow run did not pass all required jobs (${errors.join(" | ")})`);
}

async function fetchJson(url, token) {
    const headers = {
        Accept: "application/vnd.github+json",
        "User-Agent": "agentguard-release-gate",
    };
    if (token) headers.Authorization = `Bearer ${token}`;
    const res = await fetch(url, { headers });
    if (!res.ok) {
        const body = await res.text();
        throw new Error(`GitHub API ${res.status} for ${url}: ${body.slice(0, 300)}`);
    }
    return await res.json();
}

async function verifyReleaseTagAndCi(tag) {
    if (!tag) {
        throw new Error("Missing required --tag <vX.Y.Z> argument");
    }

    const tagCommit = execFileSync("git", ["rev-parse", `${tag}^{commit}`], { encoding: "utf8" }).trim();
    execFileSync("git", ["fetch", "origin", "refs/heads/main:refs/remotes/origin/main"], {
        stdio: "inherit",
    });

    try {
        execFileSync("git", ["merge-base", "--is-ancestor", tagCommit, "refs/remotes/origin/main"], {
            stdio: "inherit",
        });
    } catch {
        throw new Error(`Release tag ${tag} (${tagCommit}) is NOT an ancestor of origin/main.`);
    }

    const repo = process.env.GITHUB_REPOSITORY;
    const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
    if (!repo || !token) {
        throw new Error("GITHUB_REPOSITORY and GITHUB_TOKEN are required to verify CI status.");
    }

    const runsUrl = `https://api.github.com/repos/${repo}/actions/workflows/ci.yml/runs?head_sha=${encodeURIComponent(tagCommit)}&status=completed&per_page=20`;
    const runsData = await fetchJson(runsUrl, token);
    const runs = runsData.workflow_runs || [];
    const jobsByRunId = new Map();
    for (const run of runs.filter((r) => r.conclusion === "success")) {
        const jobsData = await fetchJson(
            `https://api.github.com/repos/${repo}/actions/runs/${run.id}/jobs?per_page=100`,
            token
        );
        jobsByRunId.set(run.id, jobsData.jobs || []);
    }

    const verified = evaluateCiRunStatus({ runs, jobsByRunId });
    console.log(
        `Release gate OK: ${tag} (${tagCommit.slice(0, 12)}) is on origin/main and passed CI run ${verified.runId} (${verified.verifiedJobs} jobs).`
    );
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
    const idx = process.argv.indexOf("--tag");
    const tag = idx !== -1 ? process.argv[idx + 1] : process.env.GITHUB_REF_NAME;
    verifyReleaseTagAndCi(tag).catch((err) => {
        console.error(err instanceof Error ? err.message : String(err));
        process.exit(1);
    });
}
