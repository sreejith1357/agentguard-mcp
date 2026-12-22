#!/usr/bin/env node
/**
 * Copyright 2026 Sreejith
 * SPDX-License-Identifier: Apache-2.0
 *
 * Verifies every SHA-pinned `uses:` GitHub Action across `.github/workflows/*.yml`
 * resolves to its commented tag via the GitHub REST API (dereferencing annotated tags).
 *
 * Exit codes:
 *   0: All pinned SHAs matched their commented tags (or offline with --allow-offline).
 *   1: At least one SHA mismatch, unresolvable tag, or offline error (without --allow-offline).
 */
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const ACTION_USES_RE =
    /^\s*-?\s*uses:\s*([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)(?:\/[^\s@#]+)?@([0-9a-f]{40})\s*#\s*([^\s#]+)/i;

export function parseWorkflowActionPins(workflowDir = ".github/workflows") {
    const absDir = path.resolve(workflowDir);
    if (!fs.existsSync(absDir)) return [];
    const files = fs
        .readdirSync(absDir)
        .filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"))
        .sort();

    const pins = [];
    for (const file of files) {
        const rel = path.join(workflowDir, file);
        const lines = fs.readFileSync(path.join(absDir, file), "utf8").split("\n");
        lines.forEach((line, idx) => {
            const match = line.match(ACTION_USES_RE);
            if (match) {
                pins.push({
                    file: rel,
                    line: idx + 1,
                    repo: match[1],
                    sha: match[2].toLowerCase(),
                    tag: match[3].trim(),
                });
            }
        });
    }
    return pins;
}

export async function resolveTagCommitSha(repo, tag, options = {}) {
    const apiBase = (options.apiBase || "https://api.github.com").replace(/\/$/, "");
    const headers = {
        Accept: "application/vnd.github+json",
        "User-Agent": "agentguard-verify-action-pins",
    };
    const token = options.token ?? process.env.GITHUB_TOKEN;
    if (token) {
        headers.Authorization = `Bearer ${token}`;
    }

    const refUrl = `${apiBase}/repos/${repo}/git/ref/tags/${encodeURIComponent(tag)}`;
    const refRes = await fetch(refUrl, { headers, signal: AbortSignal.timeout(8000) });
    if (!refRes.ok) {
        const err = new Error(`GitHub API HTTP ${refRes.status} for ${repo}@${tag}`);
        err.status = refRes.status;
        throw err;
    }
    const refData = await refRes.json();
    if (!refData?.object?.sha) {
        throw new Error(`Unexpected tag ref response for ${repo}@${tag}`);
    }
    if (refData.object.type === "commit") {
        return String(refData.object.sha).toLowerCase();
    }
    if (refData.object.type === "tag") {
        const tagUrl = `${apiBase}/repos/${repo}/git/tags/${encodeURIComponent(refData.object.sha)}`;
        const tagRes = await fetch(tagUrl, { headers, signal: AbortSignal.timeout(8000) });
        if (!tagRes.ok) {
            const err = new Error(`GitHub API HTTP ${tagRes.status} dereferencing annotated tag ${repo}@${tag}`);
            err.status = tagRes.status;
            throw err;
        }
        const tagData = await tagRes.json();
        if (!tagData?.object?.sha) {
            throw new Error(`Missing target commit sha in annotated tag ${repo}@${tag}`);
        }
        return String(tagData.object.sha).toLowerCase();
    }
    return String(refData.object.sha).toLowerCase();
}

export async function verifyWorkflowActionPins(options = {}) {
    const pins = parseWorkflowActionPins(options.workflowDir);
    const cache = new Map();
    const results = [];

    for (const pin of pins) {
        const cacheKey = `${pin.repo}@${pin.tag}`;
        try {
            let resolvedSha;
            if (cache.has(cacheKey)) {
                resolvedSha = cache.get(cacheKey);
            } else {
                resolvedSha = await resolveTagCommitSha(pin.repo, pin.tag, options);
                cache.set(cacheKey, resolvedSha);
            }
            if (resolvedSha === pin.sha) {
                results.push({ ...pin, status: "verified", resolvedSha });
            } else {
                results.push({ ...pin, status: "mismatch", resolvedSha });
            }
        } catch (err) {
            results.push({
                ...pin,
                status: "unverified",
                error: err instanceof Error ? err.message : String(err),
            });
        }
    }

    return results;
}

async function runCli() {
    const args = process.argv.slice(2);
    const allowOffline = args.includes("--allow-offline");
    const results = await verifyWorkflowActionPins();
    const verified = results.filter((r) => r.status === "verified");
    const mismatches = results.filter((r) => r.status === "mismatch");
    const unverified = results.filter((r) => r.status === "unverified");

    for (const r of results) {
        if (r.status === "verified") {
            console.log(`[OK] ${r.file}:${r.line} ${r.repo}@${r.sha} (${r.tag})`);
        } else if (r.status === "mismatch") {
            console.error(
                `[MISMATCH] ${r.file}:${r.line} ${r.repo} (${r.tag}): pinned=${r.sha}, resolved=${r.resolvedSha}`
            );
        } else {
            console.warn(
                `[UNVERIFIED] ${r.file}:${r.line} ${r.repo}@${r.sha} (${r.tag}): ${r.error}`
            );
        }
    }

    console.log(
        JSON.stringify({
            total: results.length,
            verified: verified.length,
            mismatches: mismatches.length,
            unverified: unverified.length,
        })
    );

    if (mismatches.length > 0) {
        process.exit(1);
    }
    if (unverified.length > 0 && !allowOffline) {
        process.exit(1);
    }
}

const isEntrypoint =
    typeof process.argv[1] === "string" &&
    pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isEntrypoint) {
    runCli().catch((err) => {
        console.error(err instanceof Error ? err.message : String(err));
        process.exit(1);
    });
}
