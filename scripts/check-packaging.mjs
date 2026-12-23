#!/usr/bin/env node
/**
 * Copyright 2026 Sreejith
 * SPDX-License-Identifier: Apache-2.0
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";

const FORBIDDEN_PATTERNS = [
    /(?:^|\/)(?:benchmarks|load-test|scratch|tests)\//i,
    /(?:^|\/)(?:benchmarks|load-test|scratch|tests)\/?$/i,
    /\.db(?:-(?:wal|shm))?$/i,
    /(?:^|\/)\.env(?:[._-].*)?$/i,
    /preload/i,
];

function normalizePackPath(entry) {
    const posix = String(entry).replace(/\\/g, "/").replace(/\/+$/, "");
    return posix;
}

export function findForbiddenPackEntries(entries) {
    const hits = [];
    for (const raw of entries) {
        const normalized = normalizePackPath(raw);
        if (!normalized) continue;
        // Strip leading single top-level archive folder for sdist (e.g., agentguard_mcp_sdk-4.0.0/tests/test_sdk.py)
        const parts = normalized.split("/");
        const candidates = [normalized];
        if (parts.length > 1) {
            candidates.push(parts.slice(1).join("/"));
        }
        const matched = candidates.some((candidate) =>
            FORBIDDEN_PATTERNS.some((pattern) => pattern.test(candidate))
        );
        if (matched) {
            hits.push(normalized);
        }
    }
    return hits;
}

export function assertValidPackEntries(label, entries) {
    const forbidden = findForbiddenPackEntries(entries);
    if (forbidden.length > 0) {
        throw new Error(
            `${label} contains forbidden packaged entries: ${forbidden.join(", ")}`
        );
    }
}

export function checkNpmPackage(cwd = process.cwd()) {
    const tmpCache = fs.mkdtempSync(path.join(os.tmpdir(), "ag-npm-pack-cache-"));
    try {
        const raw = execFileSync("npm", ["pack", "--dry-run", "--json"], {
            cwd,
            env: { ...process.env, npm_config_cache: tmpCache },
            encoding: "utf8",
            stdio: ["ignore", "pipe", "pipe"],
        });
        const parsed = JSON.parse(raw);
        const packInfo = Array.isArray(parsed) ? parsed[0] : parsed;
        const files = (packInfo?.files || []).map((f) => String(f.path));
        if (files.length === 0) {
            throw new Error("npm pack --dry-run returned 0 files");
        }
        assertValidPackEntries("npm package", files);
        return files;
    } finally {
        fs.rmSync(tmpCache, { recursive: true, force: true });
    }
}

function findSetuptoolsPythonPath() {
    try {
        execFileSync("python3", ["-c", "import build, setuptools"], {
            stdio: "ignore",
        });
        return undefined;
    } catch {
        const wheelDir = "/usr/share/python-wheels";
        if (fs.existsSync(wheelDir)) {
            const entries = fs.readdirSync(wheelDir);
            const wheel = entries.find((name) => name.startsWith("setuptools-") && name.endsWith(".whl"));
            if (wheel) {
                const wheelPath = path.join(wheelDir, wheel);
                try {
                    execFileSync("python3", ["-c", "import build, setuptools"], {
                        env: {
                            ...process.env,
                            PYTHONPATH: process.env.PYTHONPATH
                                ? `${wheelPath}${path.delimiter}${process.env.PYTHONPATH}`
                                : wheelPath,
                        },
                        stdio: "ignore",
                    });
                    return wheelPath;
                } catch {
                    return null;
                }
            }
        }
        return null;
    }
}

export function checkPythonPackages(cwd = process.cwd(), { requirePython = false } = {}) {
    const sdkDir = path.join(cwd, "sdk", "python");
    if (!fs.existsSync(path.join(sdkDir, "pyproject.toml"))) {
        if (requirePython) {
            throw new Error(`Python SDK pyproject.toml not found under ${sdkDir}`);
        }
        return { skipped: true, reason: "sdk/python absent" };
    }

    const setuptoolsWheel = findSetuptoolsPythonPath();
    if (setuptoolsWheel === null) {
        if (requirePython) {
            throw new Error("Python `build` + `setuptools` are required to verify sdist/wheel packaging");
        }
        return { skipped: true, reason: "python3 build/setuptools unavailable" };
    }

    const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-py-dist-"));
    const buildEnv = { ...process.env };
    if (typeof setuptoolsWheel === "string") {
        buildEnv.PYTHONPATH = buildEnv.PYTHONPATH
            ? `${setuptoolsWheel}${path.delimiter}${buildEnv.PYTHONPATH}`
            : setuptoolsWheel;
    }

    try {
        execFileSync("python3", ["-m", "build", "--no-isolation", "--outdir", outDir, sdkDir], {
            env: buildEnv,
            encoding: "utf8",
            stdio: ["ignore", "pipe", "pipe"],
        });

        const built = fs.readdirSync(outDir);
        const sdistName = built.find((f) => f.endsWith(".tar.gz"));
        const wheelName = built.find((f) => f.endsWith(".whl"));
        if (!sdistName || !wheelName) {
            throw new Error(`Expected both .tar.gz and .whl outputs in ${outDir}, got: ${built.join(", ")}`);
        }

        const sdistListRaw = execFileSync("tar", ["-tzf", path.join(outDir, sdistName)], {
            encoding: "utf8",
        });
        const sdistFiles = sdistListRaw
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter(Boolean);
        assertValidPackEntries("python sdist", sdistFiles);
        if (!sdistFiles.some((f) => f.endsWith("/LICENSE")) || !sdistFiles.some((f) => f.endsWith("/NOTICE"))) {
            throw new Error("python sdist must include LICENSE and NOTICE");
        }

        const wheelListRaw = execFileSync(
            "python3",
            [
                "-c",
                "import sys, zipfile; z=zipfile.ZipFile(sys.argv[1]); print('\\n'.join(z.namelist()))",
                path.join(outDir, wheelName),
            ],
            { encoding: "utf8" }
        );
        const wheelFiles = wheelListRaw
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter(Boolean);
        assertValidPackEntries("python wheel", wheelFiles);
        if (!wheelFiles.some((f) => /(?:^|\/)LICENSE$/.test(f)) || !wheelFiles.some((f) => /(?:^|\/)NOTICE$/.test(f))) {
            throw new Error("python wheel must include LICENSE and NOTICE");
        }

        return { skipped: false, sdistFiles, wheelFiles, sdistName, wheelName };
    } finally {
        fs.rmSync(outDir, { recursive: true, force: true });
    }
}

function main() {
    const args = process.argv.slice(2);
    let cwd = process.cwd();
    let npmOnly = false;
    let requirePython = false;

    for (let i = 0; i < args.length; i += 1) {
        if (args[i] === "--cwd" && args[i + 1]) {
            cwd = path.resolve(args[i + 1]);
            i += 1;
        } else if (args[i] === "--npm-only") {
            npmOnly = true;
        } else if (args[i] === "--require-python") {
            requirePython = true;
        }
    }

    const npmFiles = checkNpmPackage(cwd);
    console.log(`npm pack OK (${npmFiles.length} files)`);

    if (!npmOnly) {
        const py = checkPythonPackages(cwd, { requirePython });
        if (py.skipped) {
            console.log(`python pack SKIPPED (${py.reason})`);
        } else {
            console.log(`python sdist OK (${py.sdistFiles.length} entries in ${py.sdistName})`);
            console.log(`python wheel OK (${py.wheelFiles.length} entries in ${py.wheelName})`);
        }
    }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
    main();
}
