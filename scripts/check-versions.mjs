#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Verifies that all package manifests, MCP registry configs, Python SDK files,
 * runtime SERVER_VERSION, Admin UI version labels, and (when provided) git tag match package.json.
 *
 * Usage: node scripts/check-versions.mjs [--root <dir>] [--tag <git-tag>]
 */

import fs from "node:fs";
import path from "node:path";

function parseArgs(argv) {
    let rootDir = process.cwd();
    let tag = "";
    for (let i = 0; i < argv.length; i++) {
        if (argv[i] === "--root" && argv[i + 1]) {
            rootDir = path.resolve(argv[i + 1]);
            i += 1;
        } else if (argv[i] === "--tag" && argv[i + 1]) {
            tag = argv[i + 1].trim();
            i += 1;
        }
    }
    return { rootDir, tag };
}

function readJson(filePath) {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

function extractMatch(filePath, regex, label) {
    const content = fs.readFileSync(filePath, "utf8");
    const m = content.match(regex);
    if (!m || !m[1]) {
        throw new Error(`${label} version pattern not found in ${filePath}`);
    }
    return m[1].trim();
}

function main() {
    const { rootDir, tag } = parseArgs(process.argv.slice(2));
    const pkgPath = path.join(rootDir, "package.json");
    const expected = readJson(pkgPath).version;

    if (!expected || typeof expected !== "string") {
        console.error("FAIL: package.json missing valid string version");
        process.exit(1);
    }

    const checks = [];
    const addCheck = (source, actual) => {
        checks.push({ source, actual, ok: actual === expected });
    };

    if (tag) {
        const normalizedTag = tag.replace(/^refs\/tags\//, "").replace(/^v/, "");
        addCheck(`git tag (${tag})`, normalizedTag);
    }

    const lock = readJson(path.join(rootDir, "package-lock.json"));
    addCheck("package-lock.json#version", lock.version);
    addCheck('package-lock.json#packages[""].version', lock.packages?.[""]?.version);

    const serverJson = readJson(path.join(rootDir, "server.json"));
    addCheck("server.json#version", serverJson.version);
    if (Array.isArray(serverJson.packages)) {
        for (const p of serverJson.packages) {
            addCheck(`server.json#packages[${p.name || p.registry}].version`, p.version);
        }
    }

    const mcpJson = readJson(path.join(rootDir, "mcp.json"));
    addCheck("mcp.json#version", mcpJson.version);

    const glamaJson = readJson(path.join(rootDir, "glama.json"));
    addCheck("glama.json#version", glamaJson.version);

    addCheck(
        "smithery.yaml#version",
        extractMatch(path.join(rootDir, "smithery.yaml"), /^\s*version:\s*["']?([^"'\s#]+)["']?/m, "smithery")
    );
    addCheck(
        "sdk/python/pyproject.toml#version",
        extractMatch(
            path.join(rootDir, "sdk/python/pyproject.toml"),
            /^\s*version\s*=\s*["']([^"']+)["']/m,
            "pyproject"
        )
    );
    addCheck(
        "sdk/python/agentguard/__init__.py#__version__",
        extractMatch(
            path.join(rootDir, "sdk/python/agentguard/__init__.py"),
            /__version__\s*=\s*["']([^"']+)["']/,
            "python __init__"
        )
    );
    addCheck(
        "sdk/python/agentguard/client.py#docstring",
        extractMatch(
            path.join(rootDir, "sdk/python/agentguard/client.py"),
            /AgentGuard MCP v([0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?)/,
            "python client docstring"
        )
    );
    addCheck(
        "sdk/python/agentguard/async_client.py#docstring",
        extractMatch(
            path.join(rootDir, "sdk/python/agentguard/async_client.py"),
            /AgentGuard MCP v([0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?)/,
            "python async_client docstring"
        )
    );
    addCheck(
        "sdk/python/tests/test_sdk.py#test_version_matches_release",
        extractMatch(
            path.join(rootDir, "sdk/python/tests/test_sdk.py"),
            /assertEqual\(__version__,\s*["']([^"']+)["']\)/,
            "python test_sdk"
        )
    );
    const indexSrcPath = path.join(rootDir, "src/index.ts");
    const indexSrc = fs.readFileSync(indexSrcPath, "utf8");
    const derivedVersionMatch = indexSrc.match(/SERVER_VERSION\s*=\s*PACKAGE_VERSION\b/);
    if (derivedVersionMatch) {
        addCheck("src/index.ts#SERVER_VERSION (PACKAGE_VERSION)", expected);
    } else {
        addCheck(
            "src/index.ts#SERVER_VERSION",
            extractMatch(
                indexSrcPath,
                /SERVER_VERSION\s*=\s*["']([^"']+)["']/,
                "SERVER_VERSION"
            )
        );
    }
    addCheck(
        "public/admin.html#title",
        extractMatch(
            path.join(rootDir, "public/admin.html"),
            /Admin Console v([0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?)/,
            "admin title"
        )
    );
    addCheck(
        "public/admin.html#badge",
        extractMatch(
            path.join(rootDir, "public/admin.html"),
            /<span class="badge-v3">v([^<\s]+)\s+Enterprise<\/span>/,
            "admin badge"
        )
    );

    const failures = checks.filter((c) => !c.ok);
    if (failures.length > 0) {
        console.error(`FAIL: Version consistency check failed (expected package.json ${expected}):`);
        for (const f of failures) {
            console.error(`  - ${f.source}: found "${f.actual}"`);
        }
        process.exit(1);
    }

    console.log(`OK: All ${checks.length} manifest/tag version references match ${expected}.`);
}

main();
