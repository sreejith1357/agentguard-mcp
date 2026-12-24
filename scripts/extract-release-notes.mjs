#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Extracts a single version section from CHANGELOG.md (Keep a Changelog format)
 * so release workflows can publish exact tag notes to GitHub Releases.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Extracts the markdown body under `## [<version>]` from Keep-a-Changelog text.
 */
export function extractChangelogSection(changelogText, versionOrTag) {
    const version = String(versionOrTag || "")
        .trim()
        .replace(/^v/i, "");
    if (!version) {
        throw new Error("A version or tag (e.g. v4.0.0) is required.");
    }

    const lines = String(changelogText || "").split(/\r?\n/);
    const escaped = version.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const startRx = new RegExp(`^##\\s+\\[${escaped}\\](?:\\s|$)`);

    const startIdx = lines.findIndex((line) => startRx.test(line));
    if (startIdx === -1) {
        throw new Error(`Changelog section for version ${version} not found.`);
    }

    let endIdx = lines.length;
    for (let i = startIdx + 1; i < lines.length; i++) {
        if (/^##\s+\[/.test(lines[i])) {
            endIdx = i;
            break;
        }
    }

    const body = lines
        .slice(startIdx + 1, endIdx)
        .join("\n")
        .trim();
    if (!body) {
        throw new Error(`Changelog section for version ${version} is empty.`);
    }
    return `${body}\n`;
}

function main() {
    const args = process.argv.slice(2);
    let tag = "";
    let changelogPath = path.resolve(process.cwd(), "CHANGELOG.md");
    let outPath = "";

    for (let i = 0; i < args.length; i++) {
        if (args[i] === "--tag" && args[i + 1]) {
            tag = args[++i];
        } else if (args[i] === "--changelog" && args[i + 1]) {
            changelogPath = path.resolve(process.cwd(), args[++i]);
        } else if (args[i] === "--out" && args[i + 1]) {
            outPath = path.resolve(process.cwd(), args[++i]);
        }
    }

    if (!tag) {
        const pkg = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), "package.json"), "utf8"));
        tag = pkg.version;
    }

    const changelogText = fs.readFileSync(changelogPath, "utf8");
    const notes = extractChangelogSection(changelogText, tag);
    if (outPath) {
        fs.mkdirSync(path.dirname(outPath), { recursive: true });
        fs.writeFileSync(outPath, notes, "utf8");
    } else {
        process.stdout.write(notes);
    }
}

const isEntrypoint =
    process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isEntrypoint) {
    main();
}
