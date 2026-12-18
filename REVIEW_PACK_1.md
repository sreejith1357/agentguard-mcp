# AgentGuard MCP v4.0.0 — Security & Hardening Review Pack (Part 1/4)

### src/utils/ssrfGuard.ts

```ts
// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP — Socket-Level SSRF & DNS Rebinding Guard
 *
 * Provides OWASP-grade SSRF protection:
 *  1. Full IPv4 and IPv6 CIDR blocklist checking (private, loopback, link-local/APIPA,
 *     CGNAT, multicast, ULA, documentation, zero-conf IPv4-mapped IPv6).
 *  2. Dual A (IPv4) & AAAA (IPv6) DNS pre-resolution via `node:dns/promises`.
 *  3. Instant rejection if ANY resolved IP maps to a restricted CIDR range (eliminates DNS Rebinding TOCTOU).
 *  4. Strict IP Pinning: connects directly to the validated IP address while preserving SNI `servername` and `Host` header.
 *  5. Client-level manual redirect handling with recursive pre-resolution validation on every hop.
 */

import type { LookupOptions } from "node:dns";
import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { URL } from "node:url";

// ---------------------------------------------------------------------------
// SSRF Block Categories
// ---------------------------------------------------------------------------

export type BlockedCategory =
    | "ipv4_private"
    | "ipv4_loopback"
    | "ipv4_link_local"
    | "ipv4_cgnat"
    | "ipv4_multicast"
    | "ipv6_loopback"
    | "ipv6_link_local"
    | "ipv6_unique_local"
    | "ipv6_multicast"
    | "ipv6_mapped"
    | "hostname_reserved";

export interface SSRFCheckResult {
    blocked: boolean;
    category?: BlockedCategory;
    reason?: string;
    resolvedIps?: string[];
}

export class SSRFBlockError extends Error {
    category: BlockedCategory;
    blockedIp?: string;

    constructor(message: string, category: BlockedCategory, blockedIp?: string) {
        super(message);
        this.name = "SSRFBlockError";
        this.category = category;
        this.blockedIp = blockedIp;
    }
}

const ALLOWED_PROTOCOLS = new Set(["http:", "https:"]);

/** Reserved hostnames blocked regardless of DNS resolution */
const BLOCKED_HOSTNAMES = new Set([
    "localhost",
    "metadata.google.internal",
    "metadata.internal",
    "metadata",
    "ip6-localhost",
    "ip6-loopback",
    "localhost.localdomain",
    "kube-apiserver",
    "kubernetes.default.svc",
    "kubernetes.default",
]);

// ---------------------------------------------------------------------------
// IPv6 Parsing & Zero-Conf / IPv4-Mapped Conversion
// ---------------------------------------------------------------------------

/**
 * Parses an IPv6 address string into 8 16-bit words [w0..w7], or null if invalid IPv6.
 * Correctly normalizes dot-notation embedded IPv4 (e.g. `::ffff:127.0.0.1` or `::ffff:169.254.169.254`).
 */

export function parseIPv6(ipStr: string): number[] | null {
    let str = ipStr.toLowerCase().trim();
    if (str.startsWith("[") && str.endsWith("]")) {
        str = str.slice(1, -1);
    }
    const pctIdx = str.indexOf("%");
    if (pctIdx !== -1) {
        str = str.slice(0, pctIdx);
    }

    const lastColon = str.lastIndexOf(":");
    if (lastColon !== -1) {
        const lastPart = str.slice(lastColon + 1);
        if (net.isIPv4(lastPart)) {
            const octets = lastPart.split(".").map(Number);
            if (octets.some((o) => isNaN(o) || o < 0 || o > 255)) return null;
            const high16 = (octets[0] << 8) | octets[1];
            const low16 = (octets[2] << 8) | octets[3];
            str = str.slice(0, lastColon + 1) + high16.toString(16) + ":" + low16.toString(16);
        }
    }

    const doubleColonParts = str.split("::");
    if (doubleColonParts.length > 2) return null;

    let firstHex: string[] = [];
    let secondHex: string[] = [];

    if (doubleColonParts[0]) {
        firstHex = doubleColonParts[0].split(":").filter(Boolean);
    }
    if (doubleColonParts.length === 2 && doubleColonParts[1]) {
        secondHex = doubleColonParts[1].split(":").filter(Boolean);
    }

    const missingCount = 8 - (firstHex.length + secondHex.length);
    if (doubleColonParts.length === 2 && missingCount < 0) return null;
    if (doubleColonParts.length === 1 && firstHex.length !== 8) return null;

    const zeros = new Array(missingCount > 0 ? missingCount : 0).fill("0");
    const fullHex = [...firstHex, ...zeros, ...secondHex];

    if (fullHex.length !== 8) return null;
    if (fullHex.some((h) => !/^[0-9a-f]{1,4}$/i.test(h))) return null;

    const words = fullHex.map((h) => parseInt(h, 16));
    if (words.some((w) => isNaN(w) || w < 0 || w > 0xffff)) return null;

    return words;
}

/**
 * Extracts embedded IPv4 string from IPv4-mapped or zero-conf IPv6 address if present.
 * Example: `::ffff:127.0.0.1` -> `"127.0.0.1"`, `::ffff:7f00:1` -> `"127.0.0.1"`,
 * `::ffff:a9fe:a9fe` -> `"169.254.169.254"`.
 */
export function extractEmbeddedIPv4(words: number[]): string | null {
    // Check if IPv4-mapped (::ffff:0:0/96) or IPv4-compatible (::0:0/96)
    const isMapped = words.slice(0, 5).every((w) => w === 0) && words[5] === 0xffff;
    const isCompat = words.slice(0, 6).every((w) => w === 0);

    if (isMapped || isCompat) {
        const w6 = words[6];
        const w7 = words[7];
        const b1 = (w6 >> 8) & 0xff;
        const b2 = w6 & 0xff;
        const b3 = (w7 >> 8) & 0xff;
        const b4 = w7 & 0xff;
        return `${b1}.${b2}.${b3}.${b4}`;
    }

    return null;
}

// ---------------------------------------------------------------------------
// CIDR Range Validation Engine
// ---------------------------------------------------------------------------

function stripUserinfoAndTrailingDot(hostname: string): string {
    let clean = hostname.trim();
    const atIdx = clean.lastIndexOf("@");
    if (atIdx !== -1) {
        clean = clean.slice(atIdx + 1);
    }
    clean = clean.replace(/\.+$/, "");
    if (clean.startsWith("[") && clean.endsWith("]")) {
        clean = clean.slice(1, -1).replace(/\.+$/, "");
    }
    return clean;
}

/**
 * Canonicalizes decimal/octal/hex/shorthand IPv4 representations (e.g. `2130706433`,
 * `0177.0.0.1`, `0x7f000001`, `127.1`) into standard dotted-quad IPv4 strings, or null.
 */
export function canonicalizeIPv4Literal(hostname: string): string | null {
    const clean = stripUserinfoAndTrailingDot(hostname);
    if (!clean || clean.includes(":")) return null;
    if (net.isIPv4(clean)) return clean;
    try {
        const parsed = new URL(`http://${clean}`);
        if (net.isIPv4(parsed.hostname)) {
            return parsed.hostname;
        }
    } catch {
        // Not a valid WHATWG IPv4 literal
    }
    return null;
}

/**
 * Returns the specific BlockedCategory if hostname or IP address is private/reserved,
 * or null if safe.
 */
export function getSSRFBlockCategory(hostname: string): BlockedCategory | null {
    const cleanHost = stripUserinfoAndTrailingDot(hostname);
    const lowerHost = cleanHost.toLowerCase();

    // 1. Reserved hostname check
    if (
        BLOCKED_HOSTNAMES.has(lowerHost) ||
        lowerHost.endsWith(".internal") ||
        lowerHost.endsWith(".local") ||
        lowerHost.endsWith(".localhost") ||
        lowerHost.endsWith(".localdomain")
    ) {
        return "hostname_reserved";
    }

    // 2. Direct & canonicalized IPv4 address check (handles decimal/octal/hex/shorthand literals)
    const canonicalIpv4 = canonicalizeIPv4Literal(cleanHost);
    if (canonicalIpv4) {
        return checkIPv4Octets(canonicalIpv4.split(".").map(Number));
    }

    // 3. IPv6 Address check
    const words = parseIPv6(cleanHost);
    if (words) {
        // Loopback / Unspecified (::1, ::)
        const isAllZero = words.every((w) => w === 0);
        const isLoopback = words.slice(0, 7).every((w) => w === 0) && words[7] === 1;
        if (isAllZero || isLoopback) return "ipv6_loopback";

        // IPv4-translated / NAT64 well-known (64:ff9b::/96), local-use NAT64 (64:ff9b:1::/48),
        // 6to4 (2002::/16), and Teredo tunneling (2001::/32)
        if (
            words[0] === 0x0064 &&
            words[1] === 0xff9b &&
            ((words[2] === 0 && words[3] === 0 && words[4] === 0 && words[5] === 0) || words[2] === 0x0001)
        ) {
            return "ipv6_mapped";
        }
        if (words[0] === 0x2002 || (words[0] === 0x2001 && words[1] === 0x0000)) {
            return "ipv6_mapped";
        }

        // Check embedded IPv4 (e.g. ::ffff:127.0.0.1, ::ffff:169.254.169.254)
        const embeddedIPv4 = extractEmbeddedIPv4(words);
        if (embeddedIPv4) {
            const mappedIPv4Category = checkIPv4Octets(embeddedIPv4.split(".").map(Number));
            if (mappedIPv4Category) {
                return mappedIPv4Category;
            }
            return "ipv6_mapped";
        }

        // Unique local (fc00::/7 → 0xfc00..0xfdff)
        if ((words[0] & 0xfe00) === 0xfc00) return "ipv6_unique_local";

        // Link-local (fe80::/10 → 0xfe80..0xfebf)
        if ((words[0] & 0xffc0) === 0xfe80) return "ipv6_link_local";

        // Multicast (ff00::/8 → 0xff00..0xffff)
        if ((words[0] & 0xff00) === 0xff00) return "ipv6_multicast";

        // Documentation range (2001:db8::/32)
        if (words[0] === 0x2001 && words[1] === 0x0db8) return "ipv6_unique_local";

        return null;
    }

    return null;
}

function checkIPv4Octets(octets: number[]): BlockedCategory | null {
    if (octets.length !== 4 || octets.some((o) => isNaN(o) || o < 0 || o > 255)) {
        return "ipv4_private";
    }

    const [a, b, c] = octets;

    // Loopback / Current network (127.0.0.0/8, 0.0.0.0/8)
    if (a === 127 || a === 0) return "ipv4_loopback";

    // Private networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 192.0.0.0/24 IETF,
    // 192.88.99.0/24 6to4 relay anycast, TEST-NETs, Benchmark)
    if (a === 10) return "ipv4_private";
    if (a === 172 && b >= 16 && b <= 31) return "ipv4_private";
    if (a === 192 && b === 168) return "ipv4_private";
    if (
        (a === 192 && b === 0 && c === 0) ||
        (a === 192 && b === 0 && c === 2) ||
        (a === 192 && b === 88 && c === 99) ||
        (a === 198 && b === 51 && c === 100) ||
        (a === 203 && b === 0 && c === 113) ||
        (a === 198 && (b === 18 || b === 19))
    ) {
        return "ipv4_private";
    }

    // Link-local / APIPA / Cloud Instance Metadata (169.254.0.0/16) and Azure Wire Server (168.63.129.16)
    if (a === 169 && b === 254) return "ipv4_link_local";
    if (a === 168 && b === 63 && c === 129 && octets[3] === 16) return "ipv4_link_local";

    // CGNAT (100.64.0.0/10)
    if (a === 100 && b >= 64 && b <= 127) return "ipv4_cgnat";

    // Multicast / Reserved / Broadcast (224.0.0.0/4, 240.0.0.0/4, 255.255.255.255)
    if (a >= 224) return "ipv4_multicast";

    return null;
}

export function isPrivateOrReservedIP(hostname: string): boolean {
    return getSSRFBlockCategory(hostname) !== null;
}

// ---------------------------------------------------------------------------
// DNS Pre-Resolution & Comprehensive Validation Wrapper
// ---------------------------------------------------------------------------

/**
 * Pre-resolves both A (IPv4) and AAAA (IPv6) records for `hostname`.
 * Validates EVERY resolved IP address against the CIDR blocklist.
 * If ANY resolved IP is in a restricted block, throws SSRFBlockError immediately.
 */
export async function resolveAndValidateTarget(
    hostname: string,
    options: { allowLoopback?: boolean } = {}
): Promise<string[]> {
    const normalizedHost = stripUserinfoAndTrailingDot(hostname);
    const staticCategory = getSSRFBlockCategory(normalizedHost);
    if (
        staticCategory &&
        !(
            options.allowLoopback &&
            (staticCategory === "ipv4_loopback" || staticCategory === "ipv6_loopback")
        )
    ) {
        throw new SSRFBlockError(
            `Hostname/IP "${hostname}" is in a private/reserved range (${staticCategory})`,
            staticCategory,
            hostname
        );
    }

    // If target is already a valid or canonicalized IP string (IPv4 or IPv6), static check was sufficient
    const canonicalIpv4 = canonicalizeIPv4Literal(normalizedHost);
    if (canonicalIpv4) {
        return [canonicalIpv4];
    }
    if (net.isIP(normalizedHost)) {
        return [normalizedHost];
    }

    // Resolve A (IPv4) and AAAA (IPv6) records concurrently
    const [aResults, aaaaResults] = await Promise.all([
        dns.resolve4(normalizedHost).catch(() => [] as string[]),
        dns.resolve6(normalizedHost).catch(() => [] as string[]),
    ]);

    const allResolved = [...new Set([...aResults, ...aaaaResults])];

    if (allResolved.length === 0) {
        // Try standard lookup fallback if resolve4/resolve6 returned nothing
        try {
            const lookupRes = await dns.lookup(normalizedHost, { all: true });
            for (const item of lookupRes) {
                if (item.address) allResolved.push(item.address);
            }
        } catch {
            // DNS resolution failed — caller handles HTTP network error
        }
    }

    const uniqueIps = [...new Set(allResolved)];

    // Validate EVERY resolved IP address against restricted CIDR ranges
    for (const ip of uniqueIps) {
        const category = getSSRFBlockCategory(ip);
        if (
            category &&
            !(
                options.allowLoopback &&
                (category === "ipv4_loopback" || category === "ipv6_loopback")
            )
        ) {
            throw new SSRFBlockError(
                `Hostname "${hostname}" resolved to restricted IP "${ip}" (${category})`,
                category,
                ip
            );
        }
    }

    return uniqueIps;
}

// ---------------------------------------------------------------------------
// Socket-Level Custom Agent & IP-Pinned HTTP Execution
// ---------------------------------------------------------------------------

/**
 * Custom lookup function for http.Agent / https.Agent options.
 * Re-validates target IP at socket connection time.
 */
function createSSRFLookup(options: { allowLoopback?: boolean } = {}) {
    return async (
        hostname: string,
        _opts: LookupOptions,
        callback: (err: NodeJS.ErrnoException | null, address: any, family?: number) => void
    ) => {
        try {
            const safeIps = await resolveAndValidateTarget(hostname, options);
            if (safeIps.length === 0) {
                const err = new Error(`getaddrinfo ENOTFOUND ${hostname}`) as NodeJS.ErrnoException;
                err.code = "ENOTFOUND";
                return callback(err, "", 4);
            }
            const chosen = safeIps[0];
            const family = net.isIPv6(chosen) ? 6 : 4;
            callback(null, chosen, family);
        } catch (error) {
            const err = new Error(
                `SSRF_BLOCKED: ${error instanceof Error ? error.message : String(error)}`
            ) as NodeJS.ErrnoException;
            err.code = "ENOTFOUND";
            callback(err, "", 4);
        }
    };
}

function createSSRFSafeAgents(options: { allowLoopback?: boolean } = {}): {
    httpAgent: http.Agent;
    httpsAgent: https.Agent;
} {
    const lookup = createSSRFLookup(options);
    return {
        httpAgent: new http.Agent({ lookup, keepAlive: false }),
        httpsAgent: new https.Agent({ lookup, keepAlive: false }),
    };
}

export interface SSRFRequestOptions {
    method?: string;
    headers?: Record<string, string>;
    body?: string | Buffer;
    timeoutMs?: number;
    maxRedirects?: number;
    allowLoopback?: boolean;
    allowSchemeDowngrade?: boolean;
    captureBody?: boolean;
    maxBodyBytes?: number;
    allowedPorts?: number[];
}

export function getAllowedOutboundPorts(override?: number[]): Set<number> {
    if (override && override.length > 0) {
        return new Set(override.filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535));
    }
    const raw = process.env.ALLOWED_HTTP_PORTS || process.env.SSRF_ALLOWED_PORTS;
    if (raw && raw.trim()) {
        const parsed = raw
            .split(",")
            .map((s) => parseInt(s.trim(), 10))
            .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535);
        if (parsed.length > 0) return new Set(parsed);
    }
    return new Set([80, 443]);
}

export interface SSRFResponse {
    status: number;
    statusText: string;
    headers: Record<string, string>;
    body?: string;
    url: string;
    responseTimeMs: number;
    redirectsFollowed: number;
}

/**
 * Executes an HTTP/HTTPS request with strict IP Pinning, SNI preservation,
 * and manual redirect evaluation.
 */
export async function executeSSRFRequest(
    targetUrlStr: string,
    options: SSRFRequestOptions = {}
): Promise<SSRFResponse> {
    const {
        method = "GET",
        headers = {},
        body,
        timeoutMs = 5000,
        maxRedirects = 5,
        allowLoopback = false,
        allowSchemeDowngrade = false,
        captureBody = false,
        maxBodyBytes = 65536,
        allowedPorts,
    } = options;

    const allowedPortsSet = getAllowedOutboundPorts(allowedPorts);

    let currentUrlStr = targetUrlStr;
    let currentMethod = method.toUpperCase();
    let currentBody = body;
    let currentHeaders: Record<string, string> = { ...headers };
    let redirectCount = 0;
    const totalStartTime = Date.now();
    const requestDeadline = totalStartTime + timeoutMs;

    const agents = createSSRFSafeAgents({ allowLoopback });

    try {
        while (true) {
            const remainingMs = requestDeadline - Date.now();
            if (remainingMs <= 0) {
                throw new Error(`TIMEOUT: Request timed out after ${timeoutMs}ms`);
            }
            const parsed = new URL(currentUrlStr);

            if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
                throw new SSRFBlockError(
                    `Protocol "${parsed.protocol}" is not allowed`,
                    "hostname_reserved"
                );
            }

            const isHttps = parsed.protocol === "https:";
            const defaultPort = isHttps ? 443 : 80;
            const port = parsed.port ? parseInt(parsed.port, 10) : defaultPort;
            if (!allowedPortsSet.has(port)) {
                throw new SSRFBlockError(
                    `PORT_BLOCKED: Port ${port} is not in allowed outbound ports [${[...allowedPortsSet].join(", ")}]`,
                    "hostname_reserved",
                    parsed.hostname
                );
            }

            // 1. DNS Pre-Resolution & Validation (throws immediately if ANY IP is blocked)
            const validatedIps = await resolveAndValidateTarget(parsed.hostname, { allowLoopback });

            const pinnedIp = validatedIps[0] || parsed.hostname;

            // 2. Format request options for IP Pinning
            const hostHeader = parsed.port ? `${parsed.hostname}:${parsed.port}` : parsed.hostname;

            const reqHeaders: Record<string, string> = {
                "User-Agent": "AgentGuard-SSRFGuard/3.2",
                ...currentHeaders,
                Host: hostHeader,
            };

            if (currentBody !== undefined && reqHeaders["Content-Length"] === undefined && reqHeaders["content-length"] === undefined) {
                reqHeaders["Content-Length"] = String(Buffer.byteLength(currentBody));
            }

            const client = isHttps ? https : http;
            const agent = isHttps ? agents.httpsAgent : agents.httpAgent;

            const requestOptions: http.RequestOptions = {
                hostname: pinnedIp,
                port,
                path: parsed.pathname + parsed.search,
                method: currentMethod,
                headers: reqHeaders,
                agent,
                timeout: remainingMs,
            };

            if (isHttps) {
                (requestOptions as https.RequestOptions).servername = parsed.hostname; // TLS SNI extension
            }

            // 3. Issue IP-Pinned Request
            const response = await new Promise<{
                status: number;
                statusText: string;
                headers: Record<string, string>;
                body?: string;
                location?: string;
            }>((resolve, reject) => {
                let settled = false;
                let req: http.ClientRequest;

                const deadlineTimer = setTimeout(() => {
                    if (settled) return;
                    settled = true;
                    req?.destroy();
                    reject(new Error(`TIMEOUT: Request timed out after ${timeoutMs}ms`));
                }, remainingMs);

                const finishResolve = (val: {
                    status: number;
                    statusText: string;
                    headers: Record<string, string>;
                    body?: string;
                    location?: string;
                }) => {
                    if (settled) return;
                    settled = true;
                    clearTimeout(deadlineTimer);
                    resolve(val);
                };

                const finishReject = (err: unknown) => {
                    if (settled) return;
                    settled = true;
                    clearTimeout(deadlineTimer);
                    reject(err);
                };

                req = client.request(requestOptions, (res) => {
                    const resHeaders: Record<string, string> = {};
                    for (const [k, v] of Object.entries(res.headers)) {
                        if (v) resHeaders[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : v;
                    }

                    const status = res.statusCode || 0;
                    const isRedirect = status >= 300 && status < 400 && Boolean(resHeaders["location"]);

                    if (!captureBody || isRedirect) {
                        finishResolve({
                            status,
                            statusText: res.statusMessage || "",
                            headers: resHeaders,
                            location: resHeaders["location"],
                        });
                        res.destroy();
                        return;
                    }

                    const chunks: Buffer[] = [];
                    let totalBytes = 0;
                    res.on("data", (chunk: Buffer) => {
                        if (settled) return;
                        if (totalBytes < maxBodyBytes) {
                            const remaining = maxBodyBytes - totalBytes;
                            const slice = chunk.subarray(0, remaining);
                            chunks.push(slice);
                            totalBytes += slice.length;
                        }
                        if (totalBytes >= maxBodyBytes) {
                            finishResolve({
                                status,
                                statusText: res.statusMessage || "",
                                headers: resHeaders,
                                body: Buffer.concat(chunks).toString("utf8"),
                                location: resHeaders["location"],
                            });
                            res.destroy();
                            req.destroy();
                        }
                    });
                    res.on("end", () => {
                        finishResolve({
                            status,
                            statusText: res.statusMessage || "",
                            headers: resHeaders,
                            body: Buffer.concat(chunks).toString("utf8"),
                            location: resHeaders["location"],
                        });
                    });
                    res.on("error", (err) => finishReject(err));
                });

                req.on("error", (err) => finishReject(err));
                req.on("timeout", () => {
                    req.destroy();
                    finishReject(new Error(`TIMEOUT: Request timed out after ${timeoutMs}ms`));
                });

                if (currentBody !== undefined) {
                    req.write(currentBody);
                }
                req.end();
            });

            const elapsed = Date.now() - totalStartTime;

            // 4. Handle Redirects Manually (strip sensitive headers across origins & downgrade 301/302/303 to GET)
            if (response.status >= 300 && response.status < 400 && response.location) {
                if (redirectCount >= maxRedirects) {
                    throw new Error(`TOO_MANY_REDIRECTS: Exceeded max redirects (${maxRedirects})`);
                }

                const redirectUrl = new URL(response.location, currentUrlStr);
                if (!allowSchemeDowngrade && parsed.protocol === "https:" && redirectUrl.protocol === "http:") {
                    throw new SSRFBlockError(
                        `SCHEME_DOWNGRADE: Blocked redirect downgrade from https: to http: (${redirectUrl.origin})`,
                        "hostname_reserved",
                        redirectUrl.hostname
                    );
                }
                if (redirectUrl.origin !== parsed.origin) {
                    for (const k of Object.keys(currentHeaders)) {
                        const lower = k.toLowerCase();
                        if (lower === "authorization" || lower === "cookie" || lower === "proxy-authorization") {
                            delete currentHeaders[k];
                        }
                    }
                }
                if ((response.status === 301 || response.status === 302 || response.status === 303) && currentMethod !== "GET" && currentMethod !== "HEAD") {
                    currentMethod = "GET";
                    currentBody = undefined;
                    for (const k of Object.keys(currentHeaders)) {
                        if (k.toLowerCase() === "content-length" || k.toLowerCase() === "content-type") {
                            delete currentHeaders[k];
                        }
                    }
                }
                currentUrlStr = redirectUrl.toString();
                redirectCount++;
                continue;
            }

            return {
                status: response.status,
                statusText: response.statusText,
                headers: response.headers,
                ...(captureBody && response.body !== undefined ? { body: response.body } : {}),
                url: currentUrlStr,
                responseTimeMs: elapsed,
                redirectsFollowed: redirectCount,
            };
        }
    } finally {
        agents.httpAgent.destroy();
        agents.httpsAgent.destroy();
    }
}
```

### src/utils/webhookCrypto.ts

```ts
// SPDX-License-Identifier: Apache-2.0
/**
 * AES-256-GCM encryption at rest and plaintext-row migration helpers for webhook secrets.
 */

import crypto from "node:crypto";

const ENCRYPTED_PREFIX = "enc:v1:";

/**
 * Derives a 32-byte AES-256-GCM key from a hex, 32-byte base64, or passphrase string.
 */
function deriveWebhookKek(raw: string): Buffer {
    const trimmed = raw.trim();
    if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
        return Buffer.from(trimmed, "hex");
    }
    try {
        const b64 = Buffer.from(trimmed, "base64");
        if (b64.length === 32 && trimmed.endsWith("=")) {
            return b64;
        }
    } catch {
        /* fall through to SHA-256 derivation */
    }
    return crypto.createHash("sha256").update(trimmed, "utf8").digest();
}

/**
 * Resolves the 32-byte encryption key from `AGENTGUARD_WEBHOOK_KEK` or `AGENTGUARD_WEBHOOK_SECRET_KEY`.
 */
function resolveWebhookKek(): Buffer | null {
    const raw = process.env.AGENTGUARD_WEBHOOK_KEK || process.env.AGENTGUARD_WEBHOOK_SECRET_KEY;
    if (!raw || !raw.trim()) return null;
    return deriveWebhookKek(raw);
}

function resolvePreviousWebhookKek(): Buffer | null {
    const raw = process.env.AGENTGUARD_WEBHOOK_PREVIOUS_KEK;
    if (!raw || !raw.trim()) return null;
    return deriveWebhookKek(raw);
}

function encryptWithKeyBuffer(plaintext: string, key: Buffer): string {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${ENCRYPTED_PREFIX}${iv.toString("base64url")}:${tag.toString("base64url")}:${ciphertext.toString("base64url")}`;
}

function decryptWithKeyBuffer(stored: string, key: Buffer): string {
    const rest = stored.slice(ENCRYPTED_PREFIX.length);
    const parts = rest.split(":");
    if (parts.length !== 3) {
        throw new Error("Malformed encrypted webhook secret format");
    }
    const [ivB64, tagB64, ctB64] = parts;
    const iv = Buffer.from(ivB64, "base64url");
    const tag = Buffer.from(tagB64, "base64url");
    const ct = Buffer.from(ctB64, "base64url");
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
}

export function hasWebhookEncryptionKey(): boolean {
    return resolveWebhookKek() !== null;
}

export function isEncryptedWebhookSecret(value: string): boolean {
    return value.startsWith(ENCRYPTED_PREFIX);
}

/**
 * Encrypts a webhook secret using AES-256-GCM (`enc:v1:<iv>:<authTag>:<ciphertext>`).
 * Fails closed in production if no key env var is configured; passes through in non-production without a key.
 */
export function encryptWebhookSecret(plaintext: string): string {
    if (!plaintext || isEncryptedWebhookSecret(plaintext)) {
        return plaintext;
    }
    const key = resolveWebhookKek();
    if (!key) {
        if (process.env.NODE_ENV === "production") {
            throw new Error(
                "AGENTGUARD_WEBHOOK_KEK (or AGENTGUARD_WEBHOOK_SECRET_KEY) must be configured in production to encrypt webhook secrets at rest"
            );
        }
        return plaintext;
    }
    return encryptWithKeyBuffer(plaintext, key);
}

/**
 * Decrypts an `enc:v1:...` webhook secret (checking `AGENTGUARD_WEBHOOK_PREVIOUS_KEK` during rolling rotation),
 * or returns legacy plaintext secrets unchanged. Fails closed if no KEK is configured or decryption fails.
 */
export function decryptWebhookSecret(stored: string): string {
    if (!stored || !isEncryptedWebhookSecret(stored)) {
        return stored;
    }
    const key = resolveWebhookKek();
    if (!key) {
        throw new Error(
            "AGENTGUARD_WEBHOOK_KEK (or AGENTGUARD_WEBHOOK_SECRET_KEY) is required to decrypt stored webhook secrets"
        );
    }
    try {
        return decryptWithKeyBuffer(stored, key);
    } catch (primaryErr) {
        const prevKey = resolvePreviousWebhookKek();
        if (prevKey) {
            return decryptWithKeyBuffer(stored, prevKey);
        }
        throw primaryErr;
    }
}

/**
 * Re-encrypts a single webhook secret from `oldKekRaw` (if encrypted) to `newKekRaw`.
 */
export function rotateWebhookSecret(stored: string, newKekRaw: string, oldKekRaw?: string): string {
    if (!newKekRaw || !newKekRaw.trim()) {
        throw new Error("New KEK is required for webhook secret key rotation");
    }
    const newKey = deriveWebhookKek(newKekRaw);
    if (!stored) return stored;

    let plaintext: string;
    if (isEncryptedWebhookSecret(stored)) {
        const oldRaw = oldKekRaw?.trim() || process.env.AGENTGUARD_WEBHOOK_PREVIOUS_KEK?.trim() || process.env.AGENTGUARD_WEBHOOK_KEK?.trim() || process.env.AGENTGUARD_WEBHOOK_SECRET_KEY?.trim();
        if (!oldRaw) {
            throw new Error("Previous KEK (oldKekRaw or AGENTGUARD_WEBHOOK_KEK) is required to rotate encrypted webhook secrets");
        }
        plaintext = decryptWithKeyBuffer(stored, deriveWebhookKek(oldRaw));
    } else {
        plaintext = stored;
    }
    return encryptWithKeyBuffer(plaintext, newKey);
}

/**
 * Encrypts all unencrypted `webhooks.secret` rows in SQLite inside a transaction.
 * Fails closed if no KEK env var is configured.
 */
export function migrateWebhookSecretsSqlite(db: {
    prepare: (sql: string) => any;
    transaction?: <T>(fn: () => T) => () => T;
}): number {
    if (!hasWebhookEncryptionKey()) {
        throw new Error(
            "AGENTGUARD_WEBHOOK_KEK (or AGENTGUARD_WEBHOOK_SECRET_KEY) is required to migrate webhook secrets"
        );
    }
    const tableExists = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'webhooks'")
        .get() as { name: string } | undefined;
    if (!tableExists) return 0;

    const plaintextRows = db
        .prepare("SELECT id, secret FROM webhooks WHERE secret NOT LIKE 'enc:v1:%'")
        .all() as Array<{ id: string; secret: string }>;
    if (plaintextRows.length === 0) return 0;

    const updateStmt = db.prepare("UPDATE webhooks SET secret = ? WHERE id = ?");
    const applyUpdates = () => {
        for (const row of plaintextRows) {
            updateStmt.run(encryptWebhookSecret(row.secret), row.id);
        }
    };
    if (typeof db.transaction === "function") {
        db.transaction(applyUpdates)();
    } else {
        applyUpdates();
    }
    return plaintextRows.length;
}

/**
 * Encrypts all unencrypted `webhooks.secret` rows in PostgreSQL.
 * Fails closed if no KEK env var is configured.
 */
export async function migrateWebhookSecretsPostgres(exec: {
    query: (text: string, values?: unknown[]) => Promise<{ rows: any[]; rowCount?: number | null }>;
}): Promise<number> {
    if (!hasWebhookEncryptionKey()) {
        throw new Error(
            "AGENTGUARD_WEBHOOK_KEK (or AGENTGUARD_WEBHOOK_SECRET_KEY) is required to migrate webhook secrets"
        );
    }
    const res = await exec.query(
        "SELECT id, secret FROM webhooks WHERE secret NOT LIKE 'enc:v1:%'"
    );
    const rows = (res.rows || []) as Array<{ id: string; secret: string }>;
    let updated = 0;
    for (const row of rows) {
        if (!row.secret || isEncryptedWebhookSecret(row.secret)) continue;
        const encrypted = encryptWebhookSecret(row.secret);
        if (encrypted !== row.secret) {
            await exec.query("UPDATE webhooks SET secret = $1 WHERE id = $2", [encrypted, row.id]);
            updated++;
        }
    }
    return updated;
}

/**
 * Atomically rotates all `webhooks.secret` rows in SQLite from `oldKekRaw` to `newKekRaw`.
 */
export function rotateWebhookSecretsSqlite(
    db: { prepare: (sql: string) => any; transaction?: <T>(fn: () => T) => () => T },
    newKekRaw: string,
    oldKekRaw?: string
): number {
    if (!newKekRaw || !newKekRaw.trim()) {
        throw new Error("New KEK is required for webhook secret key rotation");
    }
    const tableExists = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'webhooks'")
        .get() as { name: string } | undefined;
    if (!tableExists) return 0;

    const rows = db.prepare("SELECT id, secret FROM webhooks").all() as Array<{ id: string; secret: string }>;
    if (rows.length === 0) return 0;

    // Prepare all re-encrypted values before writing any row (fail closed on bad old KEK)
    const updates = rows.map((r) => ({
        id: r.id,
        nextSecret: rotateWebhookSecret(r.secret, newKekRaw, oldKekRaw),
    }));

    const updStmt = db.prepare("UPDATE webhooks SET secret = ? WHERE id = ?");
    const apply = () => {
        for (const u of updates) {
            updStmt.run(u.nextSecret, u.id);
        }
    };
    if (typeof db.transaction === "function") {
        db.transaction(apply)();
    } else {
        apply();
    }
    return updates.length;
}

/**
 * Rotates all `webhooks.secret` rows in PostgreSQL from `oldKekRaw` to `newKekRaw`.
 */
export async function rotateWebhookSecretsPostgres(
    exec: { query: (text: string, values?: unknown[]) => Promise<{ rows: any[]; rowCount?: number | null }> },
    newKekRaw: string,
    oldKekRaw?: string
): Promise<number> {
    if (!newKekRaw || !newKekRaw.trim()) {
        throw new Error("New KEK is required for webhook secret key rotation");
    }
    const res = await exec.query("SELECT id, secret FROM webhooks");
    const rows = (res.rows || []) as Array<{ id: string; secret: string }>;
    if (rows.length === 0) return 0;

    const updates = rows.map((r) => ({
        id: r.id,
        nextSecret: rotateWebhookSecret(r.secret, newKekRaw, oldKekRaw),
    }));
    for (const u of updates) {
        await exec.query("UPDATE webhooks SET secret = $1 WHERE id = $2", [u.nextSecret, u.id]);
    }
    return updates.length;
}
```

### src/utils/webhookDispatcher.ts

// Signing & verification (lines 285-458 of src/utils/webhookDispatcher.ts)
```ts
 *  - v2 (`X-AgentGuard-Signature-Version: v2`, `t=<unix_sec>,v2=<hex_hmac>`): HMAC-SHA256 over `${t}.${body}` within `toleranceSeconds`.
 *  - v1 (`t=<unix_sec>,v1=<hex_hmac>` or legacy `v1=<hex_hmac>`): accepted when `signatureVersionHeader` is omitted or `"v1"`
 *    for receiver backward compatibility during v1 -> v2 migration.
 */
export function verifyWebhookSignature(
    body: string,
    signatureHeader: string,
    secret: string,
    toleranceSeconds: number = 300,
    nowSeconds: number = Math.floor(Date.now() / 1000),
    signatureVersionHeader?: string
): boolean {
    if (!signatureHeader || !secret) return false;
    const reqVersion = signatureVersionHeader?.trim().toLowerCase();
    if (reqVersion && reqVersion !== "v1" && reqVersion !== "v2") {
        return false;
    }

    const parts: Record<string, string> = {};
    for (const segment of signatureHeader.split(",")) {
        const eqIdx = segment.indexOf("=");
        if (eqIdx <= 0) continue;
        parts[segment.slice(0, eqIdx).trim()] = segment.slice(eqIdx + 1).trim();
    }

    const plainSecret = decryptWebhookSecret(secret);
    const compareHex = (actualHex: string, expectedHex: string): boolean => {
        if (!/^[0-9a-f]{64}$/i.test(actualHex)) return false;
        const actualBuf = Buffer.from(actualHex.toLowerCase(), "hex");
        const expectedBuf = Buffer.from(expectedHex, "hex");
        return actualBuf.length === expectedBuf.length && crypto.timingSafeEqual(actualBuf, expectedBuf);
    };

    const tStr = parts.t;
    const hasTimestamp = typeof tStr === "string" && tStr.length > 0;
    const timestampValid = (() => {
        if (!hasTimestamp || !/^\d+$/.test(tStr)) return false;
        const tNum = Number(tStr);
        return Number.isFinite(tNum) && Math.abs(nowSeconds - tNum) <= toleranceSeconds;
    })();

    // Prefer v2 (required when X-AgentGuard-Signature-Version is v2)
    if (parts.v2 && reqVersion !== "v1") {
        if (!timestampValid) return false;
        const expectedV2 = crypto.createHmac("sha256", plainSecret).update(`${tStr}.${body}`).digest("hex");
        return compareHex(parts.v2, expectedV2);
    }
    if (reqVersion === "v2") {
        return false;
    }

    // Legacy v1 fallback for receivers upgrading from v1 -> v2
    if (!parts.v1) return false;
    if (hasTimestamp) {
        if (!timestampValid) return false;
        const expectedTimestampedV1 = crypto.createHmac("sha256", plainSecret).update(`${tStr}.${body}`).digest("hex");
        if (compareHex(parts.v1, expectedTimestampedV1)) return true;
        const expectedBodyOnlyV1 = crypto.createHmac("sha256", plainSecret).update(body).digest("hex");
        return compareHex(parts.v1, expectedBodyOnlyV1);
    }

    const expectedLegacyV1 = crypto.createHmac("sha256", plainSecret).update(body).digest("hex");
    return compareHex(parts.v1, expectedLegacyV1);
}

/**
 * Synchronous-awaitable delivery for a single webhook with SSRF pinning & exponential backoff retries.
 */
export async function deliverWebhookWithRetry(
    wh: WebhookRecord,
    event: WebhookEvent,
    payload: Record<string, any>,
    options: WebhookDispatchOptions = {}
): Promise<boolean> {
    const maxRetries = options.maxRetries ?? 3;
    const retryDelaysMs = options.retryDelaysMs ?? [1000, 4000, 16000];
    const timestampSec = Math.floor(Date.now() / 1000);
    const timestampIso = new Date(timestampSec * 1000).toISOString();
    const body = JSON.stringify({
        event,
        tenant_id: wh.tenant_id,
        timestamp: timestampIso,
        data: payload,
    });
    const signingSecret = decryptWebhookSecret(wh.secret);
    const includeLegacyV1 = (process.env.WEBHOOK_SIGNATURE_V1 || "true").trim().toLowerCase() !== "false";
    const signatureV2 = crypto.createHmac("sha256", signingSecret).update(`${timestampSec}.${body}`).digest("hex");
    const signatureV1 = includeLegacyV1
        ? crypto.createHmac("sha256", signingSecret).update(body).digest("hex")
        : null;
    const signatureHeader = signatureV1
        ? `t=${timestampSec},v2=${signatureV2},v1=${signatureV1}`
        : `t=${timestampSec},v2=${signatureV2}`;

    for (let attempt = 1; attempt <= maxRetries; attempt++) {
        try {
            const response = await executeSSRFRequest(wh.url, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "User-Agent": "AgentGuard-MCP-Webhook/4.0.0",
                    "X-AgentGuard-Event": event,
                    "X-AgentGuard-Delivery": `${wh.id}:${attempt}`,
                    "X-AgentGuard-Signature-Version": "v2",
                    "X-AgentGuard-Signature": signatureHeader,
                },
                body,
                timeoutMs: 5000,
                maxRedirects: 2,
                allowLoopback: options.allowLoopback ?? false,
                allowedPorts: options.allowedPorts,
            });

            const success = response.status >= 200 && response.status < 300;
            await recordDeliveryAttemptAsync({
                webhook_id: wh.id,
                tenant_id: wh.tenant_id,
                event,
                status_code: response.status,
                success,
                attempt,
                error_message: success ? null : `HTTP ${response.status} ${response.statusText}`,
            });

            if (success) return true;
        } catch (err) {
            const errMsg = err instanceof Error ? err.message : String(err);
            await recordDeliveryAttemptAsync({
                webhook_id: wh.id,
                tenant_id: wh.tenant_id,
                event,
                status_code: null,
                success: false,
                attempt,
                error_message: errMsg.slice(0, 500),
            });

            // Never retry SSRF blocks
            if (err instanceof SSRFBlockError) {
                return false;
            }
        }

        if (attempt < maxRetries) {
            const delay = retryDelaysMs[attempt - 1] ?? 4000;
            await sleep(delay);
        }
    }

    return false;
}

/**
 * Dispatches an event payload to all matching active webhooks asynchronously in parallel.
 */
export function dispatchWebhookEvent(
    params: { tenant_id: string; event: WebhookEvent; payload: Record<string, any> },
    options: WebhookDispatchOptions = {}
): void {
    setImmediate(async () => {
        try {
            const webhooks = (await listWebhooksAsync(params.tenant_id, true)).filter(
                (wh) => wh.is_active && wh.events.includes(params.event)
            );
            if (webhooks.length === 0) return;

            await Promise.allSettled(
                webhooks.map((wh) => deliverWebhookWithRetry(wh, params.event, params.payload, options))
            );
        } catch (err) {
            console.error("Webhook dispatch error:", err);
        }
    });
}
```

