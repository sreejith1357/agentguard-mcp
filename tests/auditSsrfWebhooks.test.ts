/**
 * AgentGuard MCP — Audit Phase 1 Security Tests: SSRF Guard, Health Check & Webhook Dispatcher
 *
 * Covers against local mock DNS/HTTP/HTTPS/Proxy servers:
 *  - DNS rebinding (TOCTOU) & pinned-IP Host/SNI + TLS certificate verification
 *  - IPv4/IPv6 bypass vectors (0.0.0.0/8, ::ffff:7f00:1, 64:ff9b::/96, 2002::/16,
 *    192.0.0.0/24, 198.18.0.0/15, 240.0.0.0/4, URL decimal/octal/hex/userinfo/IDN)
 *  - Redirect limits, hop re-validation, cross-origin credential stripping & 302 POST->GET
 *  - Allowed schemes, body caps, idle timeouts, proxy env var immunity
 *  - Webhook dispatcher guard behavior, HMAC signing, retries, and secret storage/masking
 */

import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import https from "node:https";
import tls from "node:tls";
import dns from "node:dns/promises";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import {
    getSSRFBlockCategory,
    isPrivateOrReservedIP,
    resolveAndValidateTarget,
    executeSSRFRequest,
    SSRFBlockError,
} from "../src/utils/ssrfGuard.js";
import {
    createWebhook,
    createWebhookAsync,
    deliverWebhookWithRetry,
    listWebhooks,
    validateWebhookUrl,
} from "../src/utils/webhookDispatcher.js";
import { createTenant } from "../src/utils/apiKeyStore.js";
import { RepositoryFactory } from "../src/repositories/factory.js";

describe("Audit 02: SSRF Guard, Health Check & Webhook Dispatcher", () => {
    before(() => {
        RepositoryFactory.getInstance().setBackend("sqlite");
    });

    after(async () => {
        await RepositoryFactory.getInstance().close();
    });
    it("blocks required IPv4/IPv6 special-use CIDRs and URL-normalized decimal/octal/hex/userinfo hosts", () => {
        const expectedBlocked: Array<[string, string]> = [
            ["0.0.0.0", "ipv4_loopback"],
            ["0.42.0.1", "ipv4_loopback"],
            ["::ffff:7f00:1", "ipv4_loopback"],
            ["64:ff9b::1", "ipv6_mapped"],
            ["64:ff9b::127.0.0.1", "ipv6_mapped"],
            ["64:ff9b:1::1", "ipv6_mapped"],
            ["2002::1", "ipv6_mapped"],
            ["2001:0000:4136:e378:8000:63bf:3fff:fdd2", "ipv6_mapped"],
            ["192.0.0.1", "ipv4_private"],
            ["198.18.0.1", "ipv4_private"],
            ["198.19.255.254", "ipv4_private"],
            ["240.0.0.1", "ipv4_multicast"],
            ["255.255.255.255", "ipv4_multicast"],
        ];

        for (const [host, category] of expectedBlocked) {
            assert.equal(getSSRFBlockCategory(host), category, `Expected ${host} -> ${category}`);
        }

        // URL parser normalizes decimal, octal, hex, and strips userinfo before hostname check
        for (const rawUrl of [
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://0x7f000001/",
            "http://public.example@127.0.0.1/",
            "http://user:pass@[::ffff:7f00:1]/",
        ]) {
            const parsed = new URL(rawUrl);
            assert.notEqual(getSSRFBlockCategory(parsed.hostname), null, `URL bypass not blocked: ${rawUrl}`);
        }

        // IDN punycode normalization via WHATWG URL
        const idn = new URL("http://bücher.example/");
        assert.equal(idn.hostname, "xn--bcher-kva.example");
    });

    it("enforces pinned-IP TLS SNI and rejects untrusted self-signed certs by default", async () => {
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-ssrf-tls-"));
        const keyPath = path.join(tmpDir, "key.pem");
        const certPath = path.join(tmpDir, "cert.pem");

        execFileSync(
            "openssl",
            [
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                keyPath,
                "-out",
                certPath,
                "-days",
                "1",
                "-subj",
                "/CN=pinned-tls.test",
                "-addext",
                "subjectAltName=DNS:pinned-tls.test,IP:127.0.0.1",
            ],
            { stdio: "ignore" }
        );

        const key = fs.readFileSync(keyPath);
        const cert = fs.readFileSync(certPath);
        let observedSni = "";
        let observedHost = "";

        const tlsServer = https.createServer(
            {
                key,
                cert,
                SNICallback: (servername, cb) => {
                    observedSni = servername;
                    cb(null, tls.createSecureContext({ key, cert }));
                },
            },
            (req, res) => {
                observedHost = String(req.headers.host || "");
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end(JSON.stringify({ ok: true }));
            }
        );

        await new Promise<void>((resolve) => tlsServer.listen(0, "127.0.0.1", () => resolve()));
        const tlsPort = (tlsServer.address() as any).port;

        const origResolve4 = dns.resolve4;
        const origResolve6 = dns.resolve6;
        try {
            dns.resolve4 = async () => ["127.0.0.1"];
            dns.resolve6 = async () => [];

            // Without trusted CA, TLS cert verification must reject self-signed cert
            await assert.rejects(
                () =>
                    executeSSRFRequest(`https://pinned-tls.test:${tlsPort}/check`, {
                        allowLoopback: true,
                        allowedPorts: [tlsPort],
                    }),
                (err: any) => err?.code === "DEPTH_ZERO_SELF_SIGNED_CERT"
            );

            // With trusted CA in NODE_EXTRA_CA_CERTS, verify SNI & Host preservation over pinned IP
            const child = spawn(
                process.execPath,
                [
                    "--import",
                    "tsx",
                    "-e",
                    `
                import dns from "node:dns/promises";
                import { executeSSRFRequest } from "./src/utils/ssrfGuard.js";
                dns.resolve4 = async () => ["127.0.0.1"];
                dns.resolve6 = async () => [];
                const res = await executeSSRFRequest("https://pinned-tls.test:${tlsPort}/check", { allowLoopback: true, allowedPorts: [${tlsPort}], captureBody: true });
                console.log(JSON.stringify(res));
                `,
                ],
                { env: { ...process.env, NODE_EXTRA_CA_CERTS: certPath } }
            );

            let stdout = "";
            child.stdout.on("data", (d) => {
                stdout += d;
            });
            const code = await new Promise<number | null>((resolve) => child.on("close", resolve));
            assert.equal(code, 0);
            const parsed = JSON.parse(stdout.trim());
            assert.equal(parsed.status, 200);
            assert.equal(observedSni, "pinned-tls.test");
            assert.equal(observedHost, `pinned-tls.test:${tlsPort}`);
        } finally {
            dns.resolve4 = origResolve4;
            dns.resolve6 = origResolve6;
            await new Promise<void>((resolve) => tlsServer.close(() => resolve()));
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }
    });

    it("prevents DNS rebinding TOCTOU when subsequent lookup flips to private IP", async () => {
        const origResolve4 = dns.resolve4;
        const origResolve6 = dns.resolve6;
        let lookups = 0;

        try {
            dns.resolve4 = async () => {
                lookups += 1;
                return lookups === 1 ? ["93.184.216.34"] : ["127.0.0.1"];
            };
            dns.resolve6 = async () => [];

            const first = await resolveAndValidateTarget("rebind-race.test");
            assert.deepEqual(first, ["93.184.216.34"]);

            await assert.rejects(
                () => executeSSRFRequest("http://rebind-race.test/health"),
                (err: any) => err instanceof SSRFBlockError && err.category === "ipv4_loopback"
            );
        } finally {
            dns.resolve4 = origResolve4;
            dns.resolve6 = origResolve6;
        }
    });

    it("enforces scheme restrictions, redirect limits, maxBodyBytes capture, timeouts, and ignores HTTP_PROXY", async () => {
        for (const badSchemeUrl of [
            "file:///etc/passwd",
            "ftp://example.com/",
            "gopher://127.0.0.1:6379/_INFO",
        ]) {
            await assert.rejects(
                () => executeSSRFRequest(badSchemeUrl),
                (err: any) => err instanceof SSRFBlockError
            );
        }

        let proxyHit = false;
        const proxySrv = http.createServer((_req, res) => {
            proxyHit = true;
            res.writeHead(200);
            res.end("proxy");
        });

        const appSrv = http.createServer((req, res) => {
            if (req.url === "/hop1") {
                res.writeHead(302, { Location: "/hop2" });
                res.end();
                return;
            }
            if (req.url === "/hop2") {
                res.writeHead(302, { Location: "/hop3" });
                res.end();
                return;
            }
            if (req.url === "/hop3") {
                res.writeHead(200);
                res.end("reached-hop3");
                return;
            }
            if (req.url === "/big") {
                res.writeHead(200, { "Content-Type": "text/plain" });
                res.end("A".repeat(4096));
                return;
            }
            if (req.url === "/stall") {
                // Intentionally never flush response to trigger idle timeout
                return;
            }
            res.writeHead(200);
            res.end("direct-ok");
        });

        await Promise.all([
            new Promise<void>((r) => proxySrv.listen(0, "127.0.0.1", r)),
            new Promise<void>((r) => appSrv.listen(0, "127.0.0.1", r)),
        ]);

        const proxyPort = (proxySrv.address() as any).port;
        const appPort = (appSrv.address() as any).port;

        const origHttpProxy = process.env.HTTP_PROXY;
        const origHttpsProxy = process.env.HTTPS_PROXY;
        const origAllProxy = process.env.ALL_PROXY;

        try {
            process.env.HTTP_PROXY = `http://127.0.0.1:${proxyPort}`;
            process.env.HTTPS_PROXY = `http://127.0.0.1:${proxyPort}`;
            process.env.ALL_PROXY = `http://127.0.0.1:${proxyPort}`;

            // Proxy env vars must not divert pinned request
            const direct = await executeSSRFRequest(`http://127.0.0.1:${appPort}/direct`, {
                allowLoopback: true,
                allowedPorts: [appPort],
                captureBody: true,
            });
            assert.equal(direct.body, "direct-ok");
            assert.equal(proxyHit, false);

            // Max redirects enforced
            await assert.rejects(
                () =>
                    executeSSRFRequest(`http://127.0.0.1:${appPort}/hop1`, {
                        allowLoopback: true,
                        allowedPorts: [appPort],
                        maxRedirects: 1,
                    }),
                /TOO_MANY_REDIRECTS/
            );

            // maxBodyBytes caps captured body
            const big = await executeSSRFRequest(`http://127.0.0.1:${appPort}/big`, {
                allowLoopback: true,
                allowedPorts: [appPort],
                captureBody: true,
                maxBodyBytes: 128,
            });
            assert.equal(big.body?.length, 128);

            // timeoutMs triggers TIMEOUT error on stalled server
            await assert.rejects(
                () =>
                    executeSSRFRequest(`http://127.0.0.1:${appPort}/stall`, {
                        allowLoopback: true,
                        allowedPorts: [appPort],
                        timeoutMs: 120,
                    }),
                /TIMEOUT/
            );
        } finally {
            if (origHttpProxy === undefined) delete process.env.HTTP_PROXY;
            else process.env.HTTP_PROXY = origHttpProxy;
            if (origHttpsProxy === undefined) delete process.env.HTTPS_PROXY;
            else process.env.HTTPS_PROXY = origHttpsProxy;
            if (origAllProxy === undefined) delete process.env.ALL_PROXY;
            else process.env.ALL_PROXY = origAllProxy;
            await Promise.all([
                new Promise<void>((r) => proxySrv.close(() => r())),
                new Promise<void>((r) => appSrv.close(() => r())),
            ]);
        }
    });

    it("verifies webhook SSRF redirect guard, HMAC signature integrity, and masked listing", async () => {
        const tid = `wh-audit-${Date.now()}`;
        createTenant({ tenant_id: tid, name: "WH Audit", plan: "pro" });
        const created = createWebhook({ tenant_id: tid, url: "https://example.com/hook" });
        const listed = listWebhooks(tid, false);
        assert.notEqual(listed[0].secret, created.secret);

        let receivedSig = "";
        let receivedSigVersion = "";
        let receivedBody = "";
        const hookSrv = http.createServer((req, res) => {
            if (req.url === "/redir-meta") {
                res.writeHead(302, { Location: "http://169.254.169.254/latest" });
                res.end();
                return;
            }
            const chunks: Buffer[] = [];
            req.on("data", (c) => chunks.push(c));
            req.on("end", () => {
                receivedSig = String(req.headers["x-agentguard-signature"] || "");
                receivedSigVersion = String(req.headers["x-agentguard-signature-version"] || "");
                receivedBody = Buffer.concat(chunks).toString("utf8");
                res.writeHead(200);
                res.end("ok");
            });
        });
        await new Promise<void>((r) => hookSrv.listen(0, "127.0.0.1", r));
        const hookPort = (hookSrv.address() as any).port;

        try {
            // Webhook delivery must fail cleanly when target redirects to metadata IP
            const ssrfBlocked = await deliverWebhookWithRetry(
                {
                    ...created,
                    url: `http://127.0.0.1:${hookPort}/redir-meta`,
                },
                "circuit.tripped",
                { tool: "test" },
                { maxRetries: 2, retryDelaysMs: [5], allowLoopback: true, allowedPorts: [hookPort] }
            );
            assert.equal(ssrfBlocked, false);

            // Normal delivery signs payload body with HMAC-SHA256
            const delivered = await deliverWebhookWithRetry(
                {
                    ...created,
                    url: `http://127.0.0.1:${hookPort}/ok`,
                },
                "circuit.tripped",
                { tool: "test" },
                { maxRetries: 1, allowLoopback: true, allowedPorts: [hookPort] }
            );
            assert.equal(delivered, true);
            assert.equal(receivedSigVersion, "v2");
            const parts = Object.fromEntries(receivedSig.split(",").map((s) => s.split("=")));
            const expectedHmac = crypto
                .createHmac("sha256", created.secret)
                .update(`${parts.t}.${receivedBody}`)
                .digest("hex");
            assert.equal(parts.v2, expectedHmac);
        } finally {
            await new Promise<void>((r) => hookSrv.close(() => r()));
        }
    });

    it("AG-008: blocks trailing-dot hostnames/IPs in getSSRFBlockCategory and private DNS resolution in createWebhookAsync", async () => {
        for (const host of [
            "localhost.",
            "metadata.google.internal.",
            "svc.local.",
            "127.0.0.1.",
            "169.254.169.254.",
        ]) {
            assert.notEqual(
                getSSRFBlockCategory(host),
                null,
                `Expected trailing-dot host ${host} to be blocked`
            );
        }

        const tid = `wh-ag008-${Date.now()}`;
        createTenant({ tenant_id: tid, name: "AG008", plan: "pro" });
        const origResolve4 = dns.resolve4;
        const origResolve6 = dns.resolve6;
        try {
            dns.resolve4 = async () => ["169.254.169.254"];
            dns.resolve6 = async () => [];
            await assert.rejects(
                () => createWebhookAsync({ tenant_id: tid, url: "https://sneaky-internal.example/hook" }),
                (err: any) => err instanceof SSRFBlockError
            );
        } finally {
            dns.resolve4 = origResolve4;
            dns.resolve6 = origResolve6;
        }
    });

    it("AG-009: rejects https-to-http protocol downgrade redirects by default", async () => {
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ag-ssrf-downgrade-"));
        const keyPath = path.join(tmpDir, "key.pem");
        const certPath = path.join(tmpDir, "cert.pem");
        execFileSync(
            "openssl",
            [
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                keyPath,
                "-out",
                certPath,
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
            ],
            { stdio: "ignore" }
        );

        let httpHit = false;
        const plainSrv = http.createServer((_req, res) => {
            httpHit = true;
            res.writeHead(200);
            res.end("downgraded");
        });
        await new Promise<void>((r) => plainSrv.listen(0, "127.0.0.1", r));
        const plainPort = (plainSrv.address() as any).port;

        const tlsSrv = https.createServer(
            {
                key: fs.readFileSync(keyPath),
                cert: fs.readFileSync(certPath),
            },
            (_req, res) => {
                res.writeHead(302, { Location: `http://127.0.0.1:${plainPort}/downgraded` });
                res.end();
            }
        );
        await new Promise<void>((r) => tlsSrv.listen(0, "127.0.0.1", r));
        const tlsPort = (tlsSrv.address() as any).port;

        try {
            const child = spawn(
                process.execPath,
                [
                    "--import",
                    "tsx",
                    "-e",
                    `
                import { executeSSRFRequest } from "./src/utils/ssrfGuard.js";
                try {
                    await executeSSRFRequest("https://127.0.0.1:${tlsPort}/start", { allowLoopback: true, allowedPorts: [${tlsPort}, ${plainPort}] });
                    console.log("FOLLOWED_DOWNGRADE");
                } catch (err) {
                    console.log(err.code || err.name || err.message);
                }
                `,
                ],
                { env: { ...process.env, NODE_EXTRA_CA_CERTS: certPath } }
            );
            let stdout = "";
            child.stdout.on("data", (d) => {
                stdout += d;
            });
            const code = await new Promise<number | null>((r) => child.on("close", r));
            assert.equal(code, 0);
            assert.equal(httpHit, false, "Expected HTTPS->HTTP redirect target not to be contacted");
            assert.match(stdout, /SSRFBlockError|SCHEME_DOWNGRADE/i);
        } finally {
            await Promise.all([
                new Promise<void>((r) => tlsSrv.close(() => r())),
                new Promise<void>((r) => plainSrv.close(() => r())),
            ]);
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }
    });

    it("AG-010: destroys oversized SSRF response streams early and enforces total deadline against trickle servers", async () => {
        let infiniteChunksSent = 0;
        let infiniteAbortedEarly = false;

        const srv = http.createServer((req, res) => {
            if (req.url === "/infinite") {
                res.writeHead(200, { "Content-Type": "text/plain" });
                const timer = setInterval(() => {
                    if (res.destroyed || req.destroyed) {
                        clearInterval(timer);
                        return;
                    }
                    infiniteChunksSent++;
                    if (infiniteChunksSent >= 50) {
                        clearInterval(timer);
                        res.end();
                        return;
                    }
                    res.write("B".repeat(256));
                }, 5);
                req.on("close", () => {
                    infiniteAbortedEarly = infiniteChunksSent < 10;
                    clearInterval(timer);
                });
                return;
            }
            if (req.url === "/trickle") {
                res.writeHead(200, { "Content-Type": "text/plain" });
                let count = 0;
                const timer = setInterval(() => {
                    if (res.destroyed || req.destroyed) {
                        clearInterval(timer);
                        return;
                    }
                    res.write("x");
                    count++;
                    if (count >= 12) {
                        clearInterval(timer);
                        res.end();
                    }
                }, 30); // Total 360ms (> 120ms timeoutMs), resets idle timer every 30ms
                req.on("close", () => clearInterval(timer));
                return;
            }
            res.writeHead(200);
            res.end("ok");
        });

        await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
        const port = (srv.address() as any).port;

        try {
            const capped = await executeSSRFRequest(`http://127.0.0.1:${port}/infinite`, {
                allowLoopback: true,
                allowedPorts: [port],
                captureBody: true,
                maxBodyBytes: 128,
                timeoutMs: 1000,
            });
            await new Promise((r) => setTimeout(r, 30));
            assert.equal(capped.body?.length, 128);
            assert.equal(
                infiniteAbortedEarly,
                true,
                `Expected early socket abort, sent ${infiniteChunksSent} chunks`
            );

            await assert.rejects(
                () =>
                    executeSSRFRequest(`http://127.0.0.1:${port}/trickle`, {
                        allowLoopback: true,
                        allowedPorts: [port],
                        captureBody: true,
                        timeoutMs: 120,
                    }),
                /TIMEOUT/
            );
        } finally {
            await new Promise<void>((r) => srv.close(() => r()));
        }
    });

    it("AG-034: canonicalizes integer, octal, hex, and shorthand IPv4 inputs directly inside SSRF helpers", async () => {
        const directIpBypassInputs: Array<[string, string]> = [
            ["2130706433", "ipv4_loopback"], // 127.0.0.1 decimal
            ["0177.0.0.1", "ipv4_loopback"], // 127.0.0.1 octal
            ["0x7f000001", "ipv4_loopback"], // 127.0.0.1 hex
            ["0x7f.0.0.1.", "ipv4_loopback"], // hex + trailing dot
            ["127.1", "ipv4_loopback"], // shorthand IPv4
            ["0", "ipv4_loopback"], // 0.0.0.0
            ["2852039166", "ipv4_link_local"], // 169.254.169.254 decimal
            ["0251.0376.0251.0376", "ipv4_link_local"], // 169.254.169.254 octal
            ["0xa9fea9fe", "ipv4_link_local"], // 169.254.169.254 hex
            ["167772161", "ipv4_private"], // 10.0.0.1 decimal
            ["user:pass@127.0.0.1", "ipv4_loopback"],
        ];

        for (const [host, category] of directIpBypassInputs) {
            assert.equal(
                getSSRFBlockCategory(host),
                category,
                `Expected getSSRFBlockCategory("${host}") -> ${category}`
            );
            assert.equal(
                isPrivateOrReservedIP(host),
                true,
                `Expected isPrivateOrReservedIP("${host}") -> true`
            );
        }

        await assert.rejects(
            () => resolveAndValidateTarget("2130706433"),
            (err: any) => err instanceof SSRFBlockError && err.category === "ipv4_loopback"
        );
        await assert.rejects(
            () => resolveAndValidateTarget("0x7f000001"),
            (err: any) => err instanceof SSRFBlockError && err.category === "ipv4_loopback"
        );
    });

    it("AG-035: restricts outbound SSRF and webhook ports to 80 and 443 by default while allowing env or explicit overrides", async () => {
        await assert.rejects(
            () => executeSSRFRequest("http://93.184.216.34:22/"),
            (err: any) => err instanceof SSRFBlockError && /PORT_BLOCKED/i.test(err.message)
        );
        await assert.rejects(
            () => executeSSRFRequest("http://93.184.216.34:6379/"),
            (err: any) => err instanceof SSRFBlockError && /PORT_BLOCKED/i.test(err.message)
        );
        assert.throws(
            () => validateWebhookUrl("https://93.184.216.34:6379/hook"),
            (err: any) => err instanceof SSRFBlockError && /PORT_BLOCKED/i.test(err.message)
        );

        const prevEnv = process.env.ALLOWED_HTTP_PORTS;
        process.env.ALLOWED_HTTP_PORTS = "80,443,8080";
        try {
            assert.doesNotThrow(() => validateWebhookUrl("https://93.184.216.34:8080/hook"));
            assert.throws(
                () => validateWebhookUrl("https://93.184.216.34:9090/hook"),
                (err: any) => err instanceof SSRFBlockError && /PORT_BLOCKED/i.test(err.message)
            );
        } finally {
            if (prevEnv === undefined) delete process.env.ALLOWED_HTTP_PORTS;
            else process.env.ALLOWED_HTTP_PORTS = prevEnv;
        }
    });

    it("AG-036: signs webhooks over t.body with timestamp tolerance and encrypts webhooks.secret at rest with migration", async () => {
        const webhookDisp: any = await import("../src/utils/webhookDispatcher.js");
        const webhookCrypto: any = await import("../src/utils/webhookCrypto.js");
        const schemaMod: any = await import("../src/db/schema.js");

        assert.equal(
            typeof webhookDisp.verifyWebhookSignature,
            "function",
            "Expected verifyWebhookSignature export"
        );
        assert.equal(
            typeof webhookCrypto.encryptWebhookSecret,
            "function",
            "Expected encryptWebhookSecret export"
        );
        assert.equal(
            typeof webhookCrypto.decryptWebhookSecret,
            "function",
            "Expected decryptWebhookSecret export"
        );

        // 1. Signature v2 (`X-AgentGuard-Signature-Version: v2`, `t=...,v2=...`) + backward-compatible v1 receivers
        const secret = "whsec_ag036_test_signing_key_123456";
        const body = JSON.stringify({ event: "circuit.tripped", data: { tool: "search" } });
        const nowSec = 1_700_000_000;
        const goodSig = crypto.createHmac("sha256", secret).update(`${nowSec}.${body}`).digest("hex");
        const legacyBodyOnlySig = crypto.createHmac("sha256", secret).update(body).digest("hex");

        assert.equal(
            webhookDisp.verifyWebhookSignature(
                body,
                `t=${nowSec},v2=${goodSig}`,
                secret,
                300,
                nowSec + 100,
                "v2"
            ),
            true
        );
        // Reject tampered timestamp even with same v2
        assert.equal(
            webhookDisp.verifyWebhookSignature(
                body,
                `t=${nowSec + 1},v2=${goodSig}`,
                secret,
                300,
                nowSec + 100,
                "v2"
            ),
            false
        );
        // Reject downgrade when header asserts v2 but payload only carries v1
        assert.equal(
            webhookDisp.verifyWebhookSignature(
                body,
                `t=${nowSec},v1=${goodSig}`,
                secret,
                300,
                nowSec + 100,
                "v2"
            ),
            false
        );
        // Backward compatibility: still accept v1 (timestamped and legacy body-only) when version header is absent or v1
        assert.equal(
            webhookDisp.verifyWebhookSignature(body, `t=${nowSec},v1=${goodSig}`, secret, 300, nowSec + 100),
            true
        );
        assert.equal(
            webhookDisp.verifyWebhookSignature(
                body,
                `v1=${legacyBodyOnlySig}`,
                secret,
                300,
                nowSec + 100,
                "v1"
            ),
            true
        );
        // Reject tampered timestamp even with same v1
        assert.equal(
            webhookDisp.verifyWebhookSignature(
                body,
                `t=${nowSec + 1},v1=${goodSig}`,
                secret,
                300,
                nowSec + 100
            ),
            false
        );
        // Reject stale timestamp past tolerance
        assert.equal(
            webhookDisp.verifyWebhookSignature(
                body,
                `t=${nowSec},v2=${goodSig}`,
                secret,
                300,
                nowSec + 301,
                "v2"
            ),
            false
        );
        // Reject far-future timestamp past tolerance
        assert.equal(
            webhookDisp.verifyWebhookSignature(
                body,
                `t=${nowSec},v2=${goodSig}`,
                secret,
                300,
                nowSec - 301,
                "v2"
            ),
            false
        );
        // Reject wrong HMAC
        assert.equal(
            webhookDisp.verifyWebhookSignature(
                body,
                `t=${nowSec},v2=${"0".repeat(64)}`,
                secret,
                300,
                nowSec,
                "v2"
            ),
            false
        );

        // 2. AES-256-GCM secret encryption at rest + plaintext row migration
        const prevKek = process.env.AGENTGUARD_WEBHOOK_KEK;
        const prevNodeEnv = process.env.NODE_ENV;
        const testKek = crypto.randomBytes(32).toString("hex");

        const hookSrv = http.createServer((req, res) => {
            const chunks: Buffer[] = [];
            req.on("data", (c) => chunks.push(c));
            req.on("end", () => {
                (hookSrv as any).lastSig = String(req.headers["x-agentguard-signature"] || "");
                (hookSrv as any).lastSigVersion = String(req.headers["x-agentguard-signature-version"] || "");
                (hookSrv as any).lastBody = Buffer.concat(chunks).toString("utf8");
                res.writeHead(200);
                res.end("ok");
            });
        });
        await new Promise<void>((r) => hookSrv.listen(0, "127.0.0.1", r));
        const hookPort = (hookSrv.address() as any).port;

        try {
            delete process.env.AGENTGUARD_WEBHOOK_KEK;
            delete process.env.AGENTGUARD_WEBHOOK_SECRET_KEY;
            process.env.NODE_ENV = "production";
            assert.throws(() => webhookCrypto.encryptWebhookSecret("whsec_prod_requires_kek"), /KEK|key/i);

            process.env.NODE_ENV = prevNodeEnv || "test";
            process.env.AGENTGUARD_WEBHOOK_KEK = testKek;

            const tid = `wh-enc-${Date.now()}`;
            createTenant({ tenant_id: tid, name: "Encrypted WH", plan: "pro" });
            const created = await createWebhookAsync({ tenant_id: tid, url: "https://93.184.216.34/hook" });
            assert.ok(created.secret.startsWith("whsec_"), "Returned secret on creation should be plaintext");

            const db = schemaMod.default;
            const rawRow = db.prepare("SELECT secret FROM webhooks WHERE id = ?").get(created.id) as {
                secret: string;
            };
            assert.ok(
                rawRow.secret.startsWith("enc:v2:"),
                `Expected AAD-bound enc:v2 encrypted secret in DB, got: ${rawRow.secret}`
            );
            assert.notEqual(rawRow.secret, created.secret);
            assert.equal(webhookCrypto.decryptWebhookSecret(rawRow.secret, created.id), created.secret);

            // Listing without secrets masks decrypted secret; listing with secrets decrypts it
            const masked = listWebhooks(tid, false).find((w) => w.id === created.id)!;
            assert.equal(masked.secret.startsWith("whsec_"), true);
            assert.ok(masked.secret.endsWith("..."));
            const unmasked = listWebhooks(tid, true).find((w) => w.id === created.id)!;
            assert.equal(unmasked.secret, created.secret);

            // Delivery uses decrypted secret to sign `${t}.${body}`
            const delivered = await deliverWebhookWithRetry(
                { ...unmasked, url: `http://127.0.0.1:${hookPort}/enc` },
                "circuit.tripped",
                { ok: true },
                { maxRetries: 1, allowLoopback: true, allowedPorts: [hookPort] }
            );
            assert.equal(delivered, true);
            assert.equal((hookSrv as any).lastSigVersion, "v2");
            assert.equal(
                webhookDisp.verifyWebhookSignature(
                    (hookSrv as any).lastBody,
                    (hookSrv as any).lastSig,
                    created.secret,
                    300,
                    undefined,
                    (hookSrv as any).lastSigVersion
                ),
                true
            );

            // Same default delivery must satisfy BOTH an old v1-only verifier (HMAC over body) and v2 verifier
            const legacyV1Verify = (rawBody: string, sigHeader: string, plainSecret: string): boolean => {
                const parts = Object.fromEntries(sigHeader.split(",").map((s) => s.split("=")));
                if (!parts.v1) return false;
                const expected = crypto.createHmac("sha256", plainSecret).update(rawBody).digest("hex");
                return parts.v1 === expected;
            };
            assert.equal(
                legacyV1Verify((hookSrv as any).lastBody, (hookSrv as any).lastSig, created.secret),
                true,
                "Old v1-only verifier must pass on default dual-signed webhook delivery"
            );

            // WEBHOOK_SIGNATURE_V1=false disables legacy v1 tag while retaining v2
            const prevV1Flag = process.env.WEBHOOK_SIGNATURE_V1;
            process.env.WEBHOOK_SIGNATURE_V1 = "false";
            try {
                const deliveredV2Only = await deliverWebhookWithRetry(
                    { ...unmasked, url: `http://127.0.0.1:${hookPort}/v2only` },
                    "circuit.tripped",
                    { ok: true },
                    { maxRetries: 1, allowLoopback: true, allowedPorts: [hookPort] }
                );
                assert.equal(deliveredV2Only, true);
                assert.equal(
                    legacyV1Verify((hookSrv as any).lastBody, (hookSrv as any).lastSig, created.secret),
                    false
                );
                assert.equal(
                    webhookDisp.verifyWebhookSignature(
                        (hookSrv as any).lastBody,
                        (hookSrv as any).lastSig,
                        created.secret,
                        300,
                        undefined,
                        (hookSrv as any).lastSigVersion
                    ),
                    true
                );
            } finally {
                if (prevV1Flag === undefined) delete process.env.WEBHOOK_SIGNATURE_V1;
                else process.env.WEBHOOK_SIGNATURE_V1 = prevV1Flag;
            }

            // Legacy plaintext row migration (idempotent — no double encryption)
            const legacyId = `wh_legacy_${Date.now()}`;
            const legacySecret = "whsec_legacy_plaintext_secret_987654";
            db.prepare(
                "INSERT INTO webhooks (id, tenant_id, url, secret, events_json, is_active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)"
            ).run(
                legacyId,
                tid,
                "https://93.184.216.34/legacy",
                legacySecret,
                '["circuit.tripped"]',
                new Date().toISOString()
            );

            const migratedCount = webhookCrypto.migrateWebhookSecretsSqlite(db);
            assert.ok(migratedCount >= 1);
            const firstCiphertext = (
                db.prepare("SELECT secret FROM webhooks WHERE id = ?").get(legacyId) as { secret: string }
            ).secret;
            const secondCount = webhookCrypto.migrateWebhookSecretsSqlite(db);
            assert.equal(secondCount, 0, "Migration must be idempotent");

            const migratedRaw = db.prepare("SELECT secret FROM webhooks WHERE id = ?").get(legacyId) as {
                secret: string;
            };
            assert.equal(
                migratedRaw.secret,
                firstCiphertext,
                "Second migration must not double-encrypt or rewrite ciphertext"
            );
            assert.ok(migratedRaw.secret.startsWith("enc:v2:"));
            assert.equal(webhookCrypto.decryptWebhookSecret(migratedRaw.secret, legacyId), legacySecret);

            // Fail closed on missing KEK for decryptWebhookSecret, migrateWebhookSecrets*, and rotation
            delete process.env.AGENTGUARD_WEBHOOK_KEK;
            delete process.env.AGENTGUARD_WEBHOOK_SECRET_KEY;
            assert.throws(
                () => webhookCrypto.decryptWebhookSecret(migratedRaw.secret, legacyId),
                /AGENTGUARD_WEBHOOK_KEK.*required to decrypt/i
            );
            assert.throws(
                () => webhookCrypto.migrateWebhookSecretsSqlite(db),
                /AGENTGUARD_WEBHOOK_KEK.*required to migrate/i
            );
            await assert.rejects(
                () =>
                    webhookCrypto.migrateWebhookSecretsPostgres({
                        async query() {
                            return { rows: [], rowCount: 0 };
                        },
                    }),
                /AGENTGUARD_WEBHOOK_KEK.*required to migrate/i
            );
            assert.throws(
                () => webhookCrypto.rotateWebhookSecretsSqlite(db, "", testKek),
                /New KEK is required/i
            );

            // Key rotation in isolated SQLite DB (clean single-KEK domain):
            const DatabaseMod = (await import("better-sqlite3")).default;
            const rotDb = new DatabaseMod(":memory:");
            rotDb.exec("CREATE TABLE webhooks (id TEXT PRIMARY KEY, secret TEXT NOT NULL)");
            const plainA = "whsec_rotate_a_123456";
            const plainB = "whsec_rotate_b_legacy_plain";
            process.env.AGENTGUARD_WEBHOOK_KEK = testKek;
            const encA = webhookCrypto.encryptWebhookSecret(plainA, "wh_rot_1");
            rotDb.prepare("INSERT INTO webhooks (id, secret) VALUES (?, ?)").run("wh_rot_1", encA);
            rotDb.prepare("INSERT INTO webhooks (id, secret) VALUES (?, ?)").run("wh_rot_2", plainB);

            const testKek2 = crypto.randomBytes(32).toString("hex");
            // Wrong old KEK fails atomically without altering rows
            assert.throws(() =>
                webhookCrypto.rotateWebhookSecretsSqlite(
                    rotDb,
                    testKek2,
                    crypto.randomBytes(32).toString("hex")
                )
            );
            process.env.AGENTGUARD_WEBHOOK_KEK = testKek;
            assert.equal(
                webhookCrypto.decryptWebhookSecret(
                    (
                        rotDb.prepare("SELECT secret FROM webhooks WHERE id = 'wh_rot_1'").get() as {
                            secret: string;
                        }
                    ).secret,
                    "wh_rot_1"
                ),
                plainA
            );

            // Key rotation: valid KEK_1 -> KEK_2 + zero-downtime AGENTGUARD_WEBHOOK_PREVIOUS_KEK fallback
            const rotatedCount = webhookCrypto.rotateWebhookSecretsSqlite(rotDb, testKek2, testKek);
            assert.equal(rotatedCount, 2);
            const rotatedRaw = (
                rotDb.prepare("SELECT secret FROM webhooks WHERE id = 'wh_rot_1'").get() as { secret: string }
            ).secret;
            const rotatedPlainB = (
                rotDb.prepare("SELECT secret FROM webhooks WHERE id = 'wh_rot_2'").get() as { secret: string }
            ).secret;
            assert.notEqual(rotatedRaw, encA);
            assert.ok(rotatedPlainB.startsWith("enc:v2:"));

            // Old KEK alone cannot decrypt rotated secret
            process.env.AGENTGUARD_WEBHOOK_KEK = testKek;
            assert.throws(() => webhookCrypto.decryptWebhookSecret(rotatedRaw, "wh_rot_1"));

            // Primary KEK_2 decrypts both rotated rows directly, and PREVIOUS_KEK fallback decrypts KEK_1 snapshots
            process.env.AGENTGUARD_WEBHOOK_KEK = testKek2;
            assert.equal(webhookCrypto.decryptWebhookSecret(rotatedRaw, "wh_rot_1"), plainA);
            assert.equal(webhookCrypto.decryptWebhookSecret(rotatedPlainB, "wh_rot_2"), plainB);
            process.env.AGENTGUARD_WEBHOOK_PREVIOUS_KEK = testKek;
            assert.equal(webhookCrypto.decryptWebhookSecret(encA, "wh_rot_1"), plainA);
            delete process.env.AGENTGUARD_WEBHOOK_PREVIOUS_KEK;
            rotDb.close();
            db.prepare("DELETE FROM webhooks WHERE id IN (?, ?)").run(created.id, legacyId);

            // Postgres plaintext migration idempotency + key rotation helper checks
            let pgSecret = "whsec_pg_plain_123";
            const mockPgExec = {
                async query(text: string, values?: unknown[]) {
                    if (text.includes("WHERE secret NOT LIKE")) {
                        return pgSecret.startsWith("enc:v2:")
                            ? { rows: [], rowCount: 0 }
                            : { rows: [{ id: "wh_pg_1", secret: pgSecret }], rowCount: 1 };
                    }
                    if (text.includes("SELECT id, secret FROM webhooks")) {
                        return { rows: [{ id: "wh_pg_1", secret: pgSecret }], rowCount: 1 };
                    }
                    if (text.includes("UPDATE webhooks SET secret")) {
                        pgSecret = String(values?.[0]);
                        return { rows: [], rowCount: 1 };
                    }
                    return { rows: [], rowCount: 0 };
                },
            };
            process.env.AGENTGUARD_WEBHOOK_KEK = testKek;
            assert.equal(await webhookCrypto.migrateWebhookSecretsPostgres(mockPgExec), 1);
            assert.equal(
                await webhookCrypto.migrateWebhookSecretsPostgres(mockPgExec),
                0,
                "Postgres migration must be idempotent"
            );
            assert.ok(pgSecret.startsWith("enc:v2:"));
            assert.equal(webhookCrypto.decryptWebhookSecret(pgSecret, "wh_pg_1"), "whsec_pg_plain_123");

            assert.equal(await webhookCrypto.rotateWebhookSecretsPostgres(mockPgExec, testKek2, testKek), 1);
            process.env.AGENTGUARD_WEBHOOK_KEK = testKek2;
            assert.equal(webhookCrypto.decryptWebhookSecret(pgSecret, "wh_pg_1"), "whsec_pg_plain_123");

            // Re-running rotateWebhookSecretsPostgres with the same newKek2 must be idempotent (skip already-rotated rows, return 0)
            assert.equal(
                await webhookCrypto.rotateWebhookSecretsPostgres(mockPgExec, testKek2, testKek),
                0,
                "Expected rotateWebhookSecretsPostgres to skip rows already encrypted with newKek2"
            );

            // Transactional rollback & partial-rotation idempotency on pool executor with .connect()
            const rows = new Map<string, string>();
            process.env.AGENTGUARD_WEBHOOK_KEK = testKek;
            const encOld = webhookCrypto.encryptWebhookSecret("secret-old-key", "wh_tx_1");
            process.env.AGENTGUARD_WEBHOOK_KEK = testKek2;
            const encAlreadyNew = webhookCrypto.encryptWebhookSecret("secret-already-new-key", "wh_tx_2");
            rows.set("wh_tx_1", encOld);
            rows.set("wh_tx_2", encAlreadyNew);

            let txLog: string[] = [];
            let txSnapshot: Map<string, string> | null = null;
            const txPool = {
                async query(text: string, values?: unknown[]) {
                    if (text.includes("WHERE secret NOT LIKE")) {
                        const out = [...rows.entries()]
                            .filter(([, s]) => !s.startsWith("enc:v2:"))
                            .map(([id, secret]) => ({ id, secret }));
                        return { rows: out, rowCount: out.length };
                    }
                    if (text.includes("SELECT id, secret FROM webhooks")) {
                        const out = [...rows.entries()].map(([id, secret]) => ({ id, secret }));
                        return { rows: out, rowCount: out.length };
                    }
                    if (text.includes("UPDATE webhooks SET secret")) {
                        rows.set(String(values?.[1]), String(values?.[0]));
                        return { rows: [], rowCount: 1 };
                    }
                    return { rows: [], rowCount: 0 };
                },
                async connect() {
                    return {
                        async query(text: string, values?: unknown[]) {
                            const sql = text.trim();
                            txLog.push(sql);
                            if (sql === "BEGIN") {
                                txSnapshot = new Map(rows);
                                return { rows: [], rowCount: 0 };
                            }
                            if (sql === "COMMIT") {
                                txSnapshot = null;
                                return { rows: [], rowCount: 0 };
                            }
                            if (sql === "ROLLBACK") {
                                if (txSnapshot) rows.clear();
                                if (txSnapshot) for (const [k, v] of txSnapshot.entries()) rows.set(k, v);
                                txSnapshot = null;
                                return { rows: [], rowCount: 0 };
                            }
                            return txPool.query(sql, values);
                        },
                        release() {},
                    };
                },
            };
            // Mixed table (wh_tx_1 under oldKek, wh_tx_2 already under newKek2): rotates only wh_tx_1 (count=1) inside BEGIN/COMMIT
            assert.equal(await webhookCrypto.rotateWebhookSecretsPostgres(txPool, testKek2, testKek), 1);
            assert.ok(txLog.includes("BEGIN"), "Expected rotateWebhookSecretsPostgres to open transaction");
            assert.ok(
                txLog.includes("COMMIT"),
                "Expected rotateWebhookSecretsPostgres to commit transaction"
            );
            assert.equal(
                rows.get("wh_tx_2"),
                encAlreadyNew,
                "Expected already-rotated row to remain untouched"
            );
            assert.equal(await webhookCrypto.rotateWebhookSecretsPostgres(txPool, testKek2, testKek), 0);

            // migrateWebhookSecretsPostgres wraps plaintext updates in BEGIN/COMMIT and skips encrypted rows
            rows.set("wh_tx_3", "plain-tx-3");
            txLog = [];
            process.env.AGENTGUARD_WEBHOOK_KEK = testKek2;
            assert.equal(await webhookCrypto.migrateWebhookSecretsPostgres(txPool), 1);
            assert.ok(txLog.includes("BEGIN"), "Expected migrateWebhookSecretsPostgres to open transaction");
            assert.ok(
                txLog.includes("COMMIT"),
                "Expected migrateWebhookSecretsPostgres to commit transaction"
            );
            assert.equal(await webhookCrypto.migrateWebhookSecretsPostgres(txPool), 0);

            const runbook = fs.readFileSync("docs/RUNBOOK_BACKUP_RESTORE.md", "utf8");
            assert.match(runbook, /Backup Before Webhook Secret Encryption/i);
        } finally {
            delete process.env.AGENTGUARD_WEBHOOK_PREVIOUS_KEK;
            if (prevKek === undefined) delete process.env.AGENTGUARD_WEBHOOK_KEK;
            else process.env.AGENTGUARD_WEBHOOK_KEK = prevKek;
            if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
            else process.env.NODE_ENV = prevNodeEnv;
            await new Promise<void>((r) => hookSrv.close(() => r()));
        }
    });

    it("enforces requireV2 against captured v1 + forged timestamp and includes unique event_id body field + X-AgentGuard-Event-Id header", async () => {
        const webhookDisp: any = await import("../src/utils/webhookDispatcher.js");
        const secret = "whsec_require_v2_test_secret_123456";
        const body = JSON.stringify({ event: "circuit.tripped", data: { tool: "search" } });
        const capturedSec = 1_690_000_000;
        const forgedNowSec = 1_700_000_000;
        const capturedV1 = crypto.createHmac("sha256", secret).update(body).digest("hex");
        const validV2 = crypto.createHmac("sha256", secret).update(`${forgedNowSec}.${body}`).digest("hex");

        // Captured v1 signature paired with a forged fresh timestamp is accepted by legacy v1 fallback
        assert.equal(
            webhookDisp.verifyWebhookSignature(
                body,
                `t=${forgedNowSec},v1=${capturedV1}`,
                secret,
                300,
                forgedNowSec,
                undefined,
                false
            ),
            true
        );
        // With requireV2 = true, captured v1 with forged `t` MUST be rejected!
        assert.equal(
            webhookDisp.verifyWebhookSignature(
                body,
                `t=${forgedNowSec},v1=${capturedV1}`,
                secret,
                300,
                forgedNowSec,
                undefined,
                true
            ),
            false
        );
        // With requireV2 = true, valid v2 at forgedNowSec succeeds (and version="v1" downgrade is rejected)
        assert.equal(
            webhookDisp.verifyWebhookSignature(
                body,
                `t=${forgedNowSec},v2=${validV2},v1=${capturedV1}`,
                secret,
                300,
                forgedNowSec,
                "v2",
                true
            ),
            true
        );
        assert.equal(
            webhookDisp.verifyWebhookSignature(
                body,
                `t=${forgedNowSec},v2=${validV2},v1=${capturedV1}`,
                secret,
                300,
                forgedNowSec,
                "v1",
                true
            ),
            false
        );
        assert.equal(capturedSec < forgedNowSec, true);

        // Deliver two webhook events and inspect unique event_id + X-AgentGuard-Event-Id header
        const seenDeliveries: Array<{ headerId: string; bodyEventId: string }> = [];
        const srv = http.createServer((req, res) => {
            const chunks: Buffer[] = [];
            req.on("data", (c) => chunks.push(c));
            req.on("end", () => {
                const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
                seenDeliveries.push({
                    headerId: String(req.headers["x-agentguard-event-id"] || ""),
                    bodyEventId: String(parsed.event_id || ""),
                });
                res.writeHead(200);
                res.end("ok");
            });
        });
        await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
        const port = (srv.address() as any).port;
        const prevKek = process.env.AGENTGUARD_WEBHOOK_KEK;
        process.env.AGENTGUARD_WEBHOOK_KEK = crypto.randomBytes(32).toString("hex");
        try {
            const wh = {
                id: "wh_evt_id_test",
                tenant_id: "default-tenant",
                url: `http://127.0.0.1:${port}/hook`,
                secret: "whsec_evt_id_test_1234",
                events: ["circuit.tripped"],
                is_active: true,
                created_at: new Date().toISOString(),
            };
            assert.equal(
                await webhookDisp.deliverWebhookWithRetry(
                    wh,
                    "circuit.tripped",
                    { tool: "t1" },
                    { allowLoopback: true, allowedPorts: [port] }
                ),
                true
            );
            assert.equal(
                await webhookDisp.deliverWebhookWithRetry(
                    wh,
                    "circuit.tripped",
                    { tool: "t2" },
                    { allowLoopback: true, allowedPorts: [port] }
                ),
                true
            );
            assert.equal(seenDeliveries.length, 2);
            for (const d of seenDeliveries) {
                assert.match(d.headerId, /^[0-9a-f-]{36}$/i);
                assert.equal(d.headerId, d.bodyEventId);
            }
            assert.notEqual(seenDeliveries[0].headerId, seenDeliveries[1].headerId);
        } finally {
            if (prevKek === undefined) delete process.env.AGENTGUARD_WEBHOOK_KEK;
            else process.env.AGENTGUARD_WEBHOOK_KEK = prevKek;
            await new Promise<void>((r) => srv.close(() => r()));
        }
    });

    it("enforces 32-byte KEK in production (rejects passphrases), uses scrypt with fixed salt in dev, binds AAD to webhook id, and migrates enc:v1 to enc:v2", async () => {
        const webhookCrypto: any = await import("../src/utils/webhookCrypto.js");
        const valMod: any = await import("../src/utils/validation.js");
        const DatabaseMod = (await import("better-sqlite3")).default;
        const prevKek = process.env.AGENTGUARD_WEBHOOK_KEK;
        const prevNodeEnv = process.env.NODE_ENV;
        const hexKey = crypto.randomBytes(32).toString("hex");
        const b64Key = crypto.randomBytes(32).toString("base64");

        try {
            // 1. Production rejects arbitrary passphrases and accepts 32-byte hex or base64
            process.env.NODE_ENV = "production";
            process.env.AGENTGUARD_WEBHOOK_KEK = "weak-passphrase-not-32-bytes";
            assert.throws(
                () => webhookCrypto.encryptWebhookSecret("whsec_secret_1", "wh_aad_1"),
                /32-byte|hex|base64|passphrase/i
            );
            assert.throws(
                () =>
                    valMod.validateStartupEnv({
                        NODE_ENV: "production",
                        AGENTGUARD_WEBHOOK_KEK: "weak-passphrase-not-32-bytes",
                        AGENTGUARD_AUDIT_KEY: "audit-key-ok",
                    }),
                /32-byte|hex|base64|passphrase/i
            );

            // Production accepts 32-byte base64 and hex KEKs cleanly
            process.env.AGENTGUARD_WEBHOOK_KEK = b64Key;
            const ctB64 = webhookCrypto.encryptWebhookSecret("whsec_b64_ok", "wh_b64_1");
            assert.ok(ctB64.startsWith("enc:v2:"));
            assert.equal(webhookCrypto.decryptWebhookSecret(ctB64, "wh_b64_1"), "whsec_b64_ok");

            process.env.AGENTGUARD_WEBHOOK_KEK = hexKey;
            const ctHex = webhookCrypto.encryptWebhookSecret("whsec_hex_ok", "wh_hex_1");
            assert.equal(webhookCrypto.decryptWebhookSecret(ctHex, "wh_hex_1"), "whsec_hex_ok");

            // 2. AAD binding: ciphertext for wh_hex_1 fails when decrypted for wh_other or without id
            assert.throws(
                () => webhookCrypto.decryptWebhookSecret(ctHex, "wh_other"),
                /authenticate|AAD|unable/i
            );
            assert.throws(
                () => webhookCrypto.decryptWebhookSecret(ctHex),
                /webhookId|AAD|required|authenticate/i
            );

            // 3. Non-production passphrase derives key via scryptSync with fixed app salt (matches explicit scryptSync)
            process.env.NODE_ENV = "development";
            const passphrase = "local-dev-passphrase";
            process.env.AGENTGUARD_WEBHOOK_KEK = passphrase;
            const devCt = webhookCrypto.encryptWebhookSecret("whsec_dev_scrypt", "wh_dev_1");
            assert.ok(devCt.startsWith("enc:v2:"));
            assert.equal(webhookCrypto.decryptWebhookSecret(devCt, "wh_dev_1"), "whsec_dev_scrypt");
            // Verify scrypt (not plain sha256) was used by decrypting manually with scryptSync
            const parts = devCt.slice("enc:v2:".length).split(":");
            const scryptDerived = crypto.scryptSync(passphrase, "agentguard-mcp:webhook-kek:v1", 32, {
                N: 16384,
                r: 8,
                p: 1,
            });
            const decipher = crypto.createDecipheriv(
                "aes-256-gcm",
                scryptDerived,
                Buffer.from(parts[0], "base64url")
            );
            decipher.setAAD(Buffer.from("wh_dev_1", "utf8"));
            decipher.setAuthTag(Buffer.from(parts[1], "base64url"));
            const manualPlain = Buffer.concat([
                decipher.update(Buffer.from(parts[2], "base64url")),
                decipher.final(),
            ]).toString("utf8");
            assert.equal(manualPlain, "whsec_dev_scrypt");

            // 4. Re-encryption migration upgrades legacy enc:v1 (no AAD) and plaintext -> AAD-bound enc:v2
            process.env.AGENTGUARD_WEBHOOK_KEK = hexKey;
            const legacyV1Cipher = webhookCrypto.encryptWebhookSecret("whsec_legacy_v1_secret");
            assert.ok(legacyV1Cipher.startsWith("enc:v1:"));
            const dbMem = new DatabaseMod(":memory:");
            dbMem.exec("CREATE TABLE webhooks (id TEXT PRIMARY KEY, secret TEXT NOT NULL)");
            dbMem.prepare("INSERT INTO webhooks (id, secret) VALUES (?, ?)").run("wh_mig_v1", legacyV1Cipher);
            dbMem
                .prepare("INSERT INTO webhooks (id, secret) VALUES (?, ?)")
                .run("wh_mig_plain", "whsec_plain_secret");

            assert.equal(webhookCrypto.migrateWebhookSecretsSqlite(dbMem), 2);
            const rowV1 = (
                dbMem.prepare("SELECT secret FROM webhooks WHERE id = 'wh_mig_v1'").get() as {
                    secret: string;
                }
            ).secret;
            const rowPlain = (
                dbMem.prepare("SELECT secret FROM webhooks WHERE id = 'wh_mig_plain'").get() as {
                    secret: string;
                }
            ).secret;
            assert.ok(rowV1.startsWith("enc:v2:"));
            assert.ok(rowPlain.startsWith("enc:v2:"));
            assert.equal(webhookCrypto.decryptWebhookSecret(rowV1, "wh_mig_v1"), "whsec_legacy_v1_secret");
            assert.equal(webhookCrypto.decryptWebhookSecret(rowPlain, "wh_mig_plain"), "whsec_plain_secret");
            assert.throws(() => webhookCrypto.decryptWebhookSecret(rowV1, "wh_mig_plain"));
            // Idempotent second pass skips already-v2 rows
            assert.equal(webhookCrypto.migrateWebhookSecretsSqlite(dbMem), 0);
            dbMem.close();
        } finally {
            if (prevKek === undefined) delete process.env.AGENTGUARD_WEBHOOK_KEK;
            else process.env.AGENTGUARD_WEBHOOK_KEK = prevKek;
            if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
            else process.env.NODE_ENV = prevNodeEnv;
        }
    });

    it("enforces per-tenant webhook dispatch concurrency cap (default 5) and bounded queue (default 1000) with overflow drop counting", async () => {
        const webhookDisp: any = await import("../src/utils/webhookDispatcher.js");
        const { createTenant } = await import("../src/utils/apiKeyStore.js");
        const schemaMod: any = await import("../src/db/schema.js");
        const { encryptWebhookSecret } = await import("../src/utils/webhookCrypto.js");
        assert.equal(
            typeof webhookDisp.getWebhookDispatchStats,
            "function",
            "Expected getWebhookDispatchStats export"
        );

        const defaults = webhookDisp.getWebhookDispatchStats();
        assert.equal(defaults.per_tenant_concurrency_max, 5);
        assert.equal(defaults.queue_max, 1000);

        let curInFlight = 0;
        let maxInFlight = 0;
        let totalReceived = 0;
        const slowSrv = http.createServer((_req, res) => {
            curInFlight += 1;
            if (curInFlight > maxInFlight) maxInFlight = curInFlight;
            totalReceived += 1;
            setTimeout(() => {
                curInFlight -= 1;
                res.writeHead(200);
                res.end("ok");
            }, 60);
        });
        await new Promise<void>((r) => slowSrv.listen(0, "127.0.0.1", r));
        const port = (slowSrv.address() as any).port;

        const prevConc = process.env.WEBHOOK_MAX_CONCURRENCY_PER_TENANT;
        const prevQueue = process.env.WEBHOOK_QUEUE_MAX_SIZE;
        const prevKek = process.env.AGENTGUARD_WEBHOOK_KEK;
        process.env.AGENTGUARD_WEBHOOK_KEK = crypto.randomBytes(32).toString("hex");

        const db = schemaMod.default;
        const tid = `wh-cap-${Date.now()}`;
        createTenant({ tenant_id: tid, name: "WH Cap Tenant", plan: "pro" });
        const whId = `wh_cap_${Date.now()}`;
        const storedSecret = encryptWebhookSecret("whsec_cap_secret_1234", whId);
        db.prepare(
            "INSERT INTO webhooks (id, tenant_id, url, secret, events_json, is_active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)"
        ).run(
            whId,
            tid,
            `http://127.0.0.1:${port}/hook`,
            storedSecret,
            '["circuit.tripped"]',
            new Date().toISOString()
        );

        try {
            webhookDisp.resetWebhookDispatchStats();
            delete process.env.WEBHOOK_MAX_CONCURRENCY_PER_TENANT;
            delete process.env.WEBHOOK_QUEUE_MAX_SIZE;

            // 1. Fire 12 concurrent events for one tenant -> default cap 5 in-flight max
            for (let i = 0; i < 12; i++) {
                webhookDisp.dispatchWebhookEvent(
                    { tenant_id: tid, event: "circuit.tripped", payload: { i } },
                    { maxRetries: 1, allowLoopback: true, allowedPorts: [port] }
                );
            }
            const waitDeadline = Date.now() + 4000;
            while (
                Date.now() < waitDeadline &&
                (totalReceived < 12 || webhookDisp.getWebhookDispatchStats().in_flight_total > 0)
            ) {
                await new Promise((r) => setTimeout(r, 25));
            }
            assert.equal(
                totalReceived,
                12,
                `Expected all 12 queued webhooks to deliver cleanly, got ${totalReceived}`
            );
            assert.ok(maxInFlight <= 5, `Expected max in-flight per tenant <= 5, observed ${maxInFlight}`);

            // 2. Bounded queue overflow drops excess dispatches and tracks counts
            webhookDisp.resetWebhookDispatchStats();
            totalReceived = 0;
            maxInFlight = 0;
            process.env.WEBHOOK_MAX_CONCURRENCY_PER_TENANT = "1";
            process.env.WEBHOOK_QUEUE_MAX_SIZE = "4";

            for (let i = 0; i < 10; i++) {
                webhookDisp.dispatchWebhookEvent(
                    { tenant_id: tid, event: "circuit.tripped", payload: { burst: i } },
                    { maxRetries: 1, allowLoopback: true, allowedPorts: [port] }
                );
            }
            const statsImmediate = webhookDisp.getWebhookDispatchStats();
            assert.equal(
                statsImmediate.dropped_total,
                6,
                `Expected 6 overflow drops from queue_max=4, got ${statsImmediate.dropped_total}`
            );
            assert.equal(statsImmediate.dropped_by_tenant[tid], 6);

            const waitDeadline2 = Date.now() + 3000;
            while (Date.now() < waitDeadline2 && totalReceived < 4) {
                await new Promise((r) => setTimeout(r, 25));
            }
            await new Promise((r) => setTimeout(r, 100));
            assert.equal(
                totalReceived,
                4,
                `Expected exactly 4 queued webhooks delivered, got ${totalReceived}`
            );
            assert.equal(maxInFlight, 1);
        } finally {
            db.prepare("DELETE FROM webhooks WHERE id = ?").run(whId);
            if (prevConc === undefined) delete process.env.WEBHOOK_MAX_CONCURRENCY_PER_TENANT;
            else process.env.WEBHOOK_MAX_CONCURRENCY_PER_TENANT = prevConc;
            if (prevQueue === undefined) delete process.env.WEBHOOK_QUEUE_MAX_SIZE;
            else process.env.WEBHOOK_QUEUE_MAX_SIZE = prevQueue;
            if (prevKek === undefined) delete process.env.AGENTGUARD_WEBHOOK_KEK;
            else process.env.AGENTGUARD_WEBHOOK_KEK = prevKek;
            await new Promise<void>((r) => slowSrv.close(() => r()));
        }
    });

    it("includes only the SSRF block category and never resolved IP or hostname in SSRF/health_check/webhook error messages", async () => {
        const { McpServer } = await import("@modelcontextprotocol/sdk/server/mcp.js");
        const { healthCheckTool } = await import("../src/tools/healthCheck.js");
        const { createWebhookAsync, validateWebhookUrl, deliverWebhookWithRetry, listWebhookDeliveries } =
            await import("../src/utils/webhookDispatcher.js");
        const { createTenant } = await import("../src/utils/apiKeyStore.js");
        const { encryptWebhookSecret } = await import("../src/utils/webhookCrypto.js");
        const schemaMod: any = await import("../src/db/schema.js");
        const db = schemaMod.default;

        const targetHost = "secret-internal.corp.example";
        const privateIp = "10.42.99.7";
        const origResolve4 = dns.resolve4;
        const origResolve6 = dns.resolve6;

        try {
            dns.resolve4 = async () => [privateIp];
            dns.resolve6 = async () => [];

            // 1. Direct resolveAndValidateTarget
            await assert.rejects(
                () => resolveAndValidateTarget(targetHost),
                (err: any) => {
                    assert.ok(err instanceof SSRFBlockError);
                    assert.equal(err.category, "ipv4_private");
                    assert.match(err.message, /ipv4_private/);
                    assert.equal(
                        err.message.includes(privateIp),
                        false,
                        `SSRF error leaked IP: ${err.message}`
                    );
                    assert.equal(
                        err.message.includes(targetHost),
                        false,
                        `SSRF error leaked hostname: ${err.message}`
                    );
                    return true;
                }
            );

            // 2. health_check tool invocation
            const mcp = new McpServer({ name: "test", version: "1.0.0" });
            healthCheckTool(mcp);
            const registeredTool = (mcp as any)._registeredTools["health_check"];
            const toolRes = await registeredTool.handler(
                {
                    url: `http://${targetHost}/status`,
                    expected_status: 200,
                    timeout_ms: 1000,
                    include_headers: false,
                },
                {}
            );
            const body = JSON.parse(toolRes.content[0].text);
            assert.equal(body.healthy, false);
            assert.equal(body.blocked_category, "ipv4_private");
            assert.match(body.message, /ipv4_private/);
            assert.equal(
                body.message.includes(privateIp),
                false,
                `health_check message leaked IP: ${body.message}`
            );
            assert.equal(
                body.message.includes(targetHost),
                false,
                `health_check message leaked hostname: ${body.message}`
            );

            // 3. Webhook static validation, creation, and delivery error_message
            assert.throws(
                () => validateWebhookUrl("http://localhost/hook"),
                (err: any) => {
                    assert.ok(err instanceof SSRFBlockError);
                    assert.match(err.message, /hostname_reserved/);
                    assert.equal(
                        err.message.includes("localhost"),
                        false,
                        `Webhook error leaked host: ${err.message}`
                    );
                    return true;
                }
            );

            const tid = `ssrf-redact-${Date.now()}`;
            createTenant({ tenant_id: tid, name: "Redaction Test", plan: "pro" });
            await assert.rejects(
                () => createWebhookAsync({ tenant_id: tid, url: `https://${targetHost}/hook` }),
                (err: any) => {
                    assert.ok(err instanceof SSRFBlockError);
                    assert.match(err.message, /ipv4_private/);
                    assert.equal(
                        err.message.includes(privateIp),
                        false,
                        `Webhook error leaked IP: ${err.message}`
                    );
                    assert.equal(
                        err.message.includes(targetHost),
                        false,
                        `Webhook error leaked hostname: ${err.message}`
                    );
                    return true;
                }
            );

            const whId = `wh_redact_${Date.now()}`;
            const prevKek = process.env.AGENTGUARD_WEBHOOK_KEK;
            process.env.AGENTGUARD_WEBHOOK_KEK = "redact-test-kek-0001";
            try {
                db.prepare(
                    `INSERT INTO webhooks (id, tenant_id, url, secret, events_json, is_active, created_at)
                     VALUES (?, ?, ?, ?, ?, 1, ?)`
                ).run(
                    whId,
                    tid,
                    `https://${targetHost}/hook`,
                    encryptWebhookSecret("whsec_test_123", whId),
                    JSON.stringify(["circuit.tripped"]),
                    new Date().toISOString()
                );

                const ok = await deliverWebhookWithRetry(
                    {
                        id: whId,
                        tenant_id: tid,
                        url: `https://${targetHost}/hook`,
                        secret: encryptWebhookSecret("whsec_test_123", whId),
                        events: ["circuit.tripped"],
                        is_active: true,
                        created_at: new Date().toISOString(),
                    },
                    "circuit.tripped",
                    { test: true },
                    { maxRetries: 1, retryDelaysMs: [10] }
                );
                assert.equal(ok, false);
                const deliveries = listWebhookDeliveries(tid, 5).filter((d) => d.webhook_id === whId);
                assert.equal(deliveries.length, 1);
                const dMsg = deliveries[0].error_message || "";
                assert.match(dMsg, /ipv4_private/);
                assert.equal(dMsg.includes(privateIp), false, `Delivery error leaked IP: ${dMsg}`);
                assert.equal(dMsg.includes(targetHost), false, `Delivery error leaked hostname: ${dMsg}`);
            } finally {
                db.prepare("DELETE FROM webhook_deliveries WHERE webhook_id = ?").run(whId);
                db.prepare("DELETE FROM webhooks WHERE id = ?").run(whId);
                if (prevKek === undefined) delete process.env.AGENTGUARD_WEBHOOK_KEK;
                else process.env.AGENTGUARD_WEBHOOK_KEK = prevKek;
            }
        } finally {
            dns.resolve4 = origResolve4;
            dns.resolve6 = origResolve6;
        }
    });
});
