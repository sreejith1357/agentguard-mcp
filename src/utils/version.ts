// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import path from "node:path";

interface PackageManifest {
    version?: string;
}

function loadPackageVersion(): string {
    try {
        const pkgPath = path.resolve(__dirname, "../../package.json");
        const parsed = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as PackageManifest;
        if (typeof parsed.version === "string" && parsed.version.trim().length > 0) {
            return parsed.version.trim();
        }
    } catch {
        // Fallback only if manifest cannot be read at runtime
    }
    return "0.0.0";
}

/** Runtime package version derived directly from package.json. */
export const PACKAGE_VERSION: string = loadPackageVersion();

/** Return the package version string read from package.json. */
export function getPackageVersion(): string {
    return PACKAGE_VERSION;
}
