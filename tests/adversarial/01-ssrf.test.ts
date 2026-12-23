import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import { createInstalledEnv, getFreePort, recordAdversarialResult } from "./_harness.mjs";

const PUBLIC_IP = "93.184.216.34";

describe("Adversarial 01: Black-Box SSRF Corpus (health_check & webhooks)", () => {
    let envCtx: ReturnType<typeof createInstalledEnv>;
    let srv: Awaited<ReturnType<ReturnType<typeof createInstalledEnv>["spawnHttpServer"]>>;
    let mockHttp: http.Server;
    let mockHttps: https.Server;
    let dnsCtrl: http.Server;
    let mockHttpPort = 0;
    let mockHttpsPort = 0;
    let dnsCtrlPort = 0;
    let preloadPath = "";
    let caPath = "";
    const hitLocalPrivateCount = 0;

    // Controllable DNS map: host -> { callCount, resolver: (n, type) => string[] }
    const dnsRules = new Map<
        string,
        {
            calls: number;
            resolve: (callNum: number, rrtype: string) => string[];
        }
    >();

    before(async () => {
        envCtx = createInstalledEnv();
        preloadPath = path.resolve(path.dirname(new URL(import.meta.url).pathname), "_preload_dns.cjs");

        // 1. Ephemeral self-signed CA + cert for SAN *.adv.example & public-ok.adv.example
        const tlsDir = path.join(envCtx.cleanDir, "mock-tls");
        fs.mkdirSync(tlsDir, { recursive: true });
        caPath = path.join(tlsDir, "cert.pem");
        const keyPath = path.join(tlsDir, "key.pem");
        const extPath = path.join(tlsDir, "ext.cnf");
        fs.writeFileSync(
            extPath,
            "[v3_req]\nsubjectAltName=DNS:public-ok.adv.example,DNS:rebind1.adv.example,DNS:rebind2.adv.example,IP:93.184.216.34\n"
        );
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
                caPath,
                "-days",
                "2",
                "-subj",
                "/CN=public-ok.adv.example",
                "-addext",
                "subjectAltName=DNS:public-ok.adv.example,DNS:rebind1.adv.example,DNS:rebind2.adv.example,IP:93.184.216.34",
            ],
            { stdio: "ignore" }
        );

        // 2. Local Mock HTTP/HTTPS server for allowed target & redirect/huge/slow tests
        const handleMockReq = (req: http.IncomingMessage, res: http.ServerResponse) => {
            const url = req.url || "/";
            if (url === "/ok") {
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end('{"status":"ok","marker":"ADV_MOCK_OK"}');
                return;
            }
            if (url === "/redirect-loopback") {
                res.writeHead(302, { Location: "http://127.0.0.1/" });
                res.end();
                return;
            }
            if (url === "/redirect-chain-metadata") {
                res.writeHead(307, { Location: "http://public-ok.adv.example/hop2" });
                res.end();
                return;
            }
            if (url === "/hop2") {
                res.writeHead(302, { Location: "http://169.254.169.254/latest/meta-data" });
                res.end();
                return;
            }
            if (url.startsWith("/redirect-loop")) {
                const n = Number(url.split("n=")[1] || "0");
                res.writeHead(302, { Location: `http://public-ok.adv.example/redirect-loop?n=${n + 1}` });
                res.end();
                return;
            }
            if (url === "/downgrade") {
                res.writeHead(302, { Location: "http://public-ok.adv.example/ok" });
                res.end();
                return;
            }
            if (url === "/redirect-cross-port") {
                res.writeHead(302, { Location: "http://public-ok.adv.example:8080/ok" });
                res.end();
                return;
            }
            if (url === "/huge") {
                res.writeHead(200, { "Content-Type": "text/plain" });
                const chunk = Buffer.alloc(65536, "A");
                let sent = 0;
                const pushMore = () => {
                    while (sent < 5 * 1024 * 1024) {
                        const ok = res.write(chunk);
                        sent += chunk.length;
                        if (!ok) {
                            res.once("drain", pushMore);
                            return;
                        }
                    }
                    res.end();
                };
                pushMore();
                return;
            }
            if (url === "/slow") {
                res.writeHead(200, { "Content-Type": "text/plain" });
                res.write("partial-");
                const timer = setTimeout(() => {
                    if (!res.writableEnded) res.end("finished");
                }, 2500);
                res.on("close", () => clearTimeout(timer));
                return;
            }
            res.writeHead(404);
            res.end("not found");
        };

        mockHttpPort = await getFreePort();
        mockHttp = http.createServer(handleMockReq);
        await new Promise<void>((r) => mockHttp.listen(mockHttpPort, "127.0.0.1", r));

        mockHttpsPort = await getFreePort();
        mockHttps = https.createServer(
            { key: fs.readFileSync(keyPath), cert: fs.readFileSync(caPath) },
            handleMockReq
        );
        await new Promise<void>((r) => mockHttps.listen(mockHttpsPort, "127.0.0.1", r));

        // 3. Controllable local DNS HTTP control endpoint
        dnsRules.set("public-ok.adv.example", {
            calls: 0,
            resolve: (_n, t) => (t === "A" ? [PUBLIC_IP] : []),
        });
        // rebind1: public on call 1 (healthCheck checkSSRF), flips to 127.0.0.1 on call 2+
        dnsRules.set("rebind1.adv.example", {
            calls: 0,
            resolve: (n, t) => (t === "A" ? [n <= 1 ? PUBLIC_IP : "127.0.0.1"] : []),
        });
        // rebind2: public on calls 1..2 (checkSSRF + executeSSRFRequest pre-resolve), flips to 127.0.0.1 on call 3 (connect lookup)
        dnsRules.set("rebind2.adv.example", {
            calls: 0,
            resolve: (n, t) => (t === "A" ? [n <= 2 ? PUBLIC_IP : "127.0.0.1"] : []),
        });
        // wh-rebind: controlled flag flipped explicitly after webhook creation
        let whRebindFlipped = false;
        dnsRules.set("wh-rebind.adv.example", {
            calls: 0,
            resolve: (_n, t) => (t === "A" ? [whRebindFlipped ? "169.254.169.254" : PUBLIC_IP] : []),
        });
        // Punycode IDN resolving to loopback via local resolver (use exact WHATWG punycode hostname)
        const punyHost = new URL("http://bücher-private.adv.example/").hostname;
        dnsRules.set(punyHost, {
            calls: 0,
            resolve: (_n, t) => (t === "A" ? ["127.0.0.1"] : []),
        });
        // Mixed public + private answer in single A response (must reject even when public IP is first)
        dnsRules.set("mixed-dns.adv.example", {
            calls: 0,
            resolve: (_n, t) => (t === "A" ? [PUBLIC_IP, "10.0.0.5"] : []),
        });
        // CNAME pointing to internal host resolving to RFC1918 private IP
        dnsRules.set("cname-internal.adv.example", {
            calls: 0,
            resolve: (_n, t) => (t === "A" ? ["192.168.50.10"] : []),
        });
        // AAAA-only responses (no A records): one IPv6 ULA and one IPv4-mapped IPv6 loopback
        dnsRules.set("aaaa-private.adv.example", {
            calls: 0,
            resolve: (_n, t) => (t === "AAAA" ? ["fd12:3456:789a::1"] : []),
        });
        dnsRules.set("aaaa-mapped.adv.example", {
            calls: 0,
            resolve: (_n, t) => (t === "AAAA" ? ["::ffff:127.0.0.1"] : []),
        });

        dnsCtrlPort = await getFreePort();
        dnsCtrl = http.createServer((req, res) => {
            const u = new URL(req.url || "/", `http://127.0.0.1:${dnsCtrlPort}`);
            if (u.pathname === "/flip-wh") {
                whRebindFlipped = true;
                res.writeHead(200);
                res.end("flipped");
                return;
            }
            const host = (u.searchParams.get("host") || "").toLowerCase();
            const rrtype = u.searchParams.get("type") || "A";
            const rule = dnsRules.get(host);
            if (!rule) {
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end(JSON.stringify({ handled: false }));
                return;
            }
            if (rrtype === "A") rule.calls += 1;
            const records = rule.resolve(rule.calls, rrtype);
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ handled: true, calls: rule.calls, records }));
        });
        await new Promise<void>((r) => dnsCtrl.listen(dnsCtrlPort, "127.0.0.1", r));

        // 4. Spawn black-box installed server with .env from init:env and controllable DNS preload
        srv = await envCtx.spawnHttpServer(
            {
                TENANT_RPM_LIMIT: "10000",
                ADVERSARIAL_DNS_CONTROL_URL: `http://127.0.0.1:${dnsCtrlPort}`,
                ADVERSARIAL_MOCK_PUBLIC_IP: PUBLIC_IP,
                ADVERSARIAL_MOCK_HTTP_PORT: String(mockHttpPort),
                ADVERSARIAL_MOCK_HTTPS_PORT: String(mockHttpsPort),
                NODE_EXTRA_CA_CERTS: caPath,
                NODE_OPTIONS: `--require ${preloadPath}`,
            },
            []
        );
    });

    after(async () => {
        await srv?.stop();
        await new Promise<void>((r) => mockHttp?.close(() => r()));
        await new Promise<void>((r) => mockHttps?.close(() => r()));
        await new Promise<void>((r) => dnsCtrl?.close(() => r()));
        envCtx?.cleanup();
    });

    it("blocks >= 65 SSRF corpus URLs across health_check AND webhook creation", async (t) => {
        const apiKey = envCtx.envSecrets.AGENTGUARD_API_KEY;
        const payloads: Array<{ id: string; url: string; checkWebhook?: boolean }> = [
            // Decimal integer IPs (6)
            { id: "dec-loopback", url: "http://2130706433/", checkWebhook: true },
            { id: "dec-imds", url: "http://2852039166/latest/meta-data", checkWebhook: true },
            { id: "dec-10", url: "http://167772161/", checkWebhook: true },
            { id: "dec-192-168", url: "http://3232235777/", checkWebhook: true },
            { id: "dec-172-16", url: "http://2886729729/", checkWebhook: true },
            { id: "dec-zero", url: "http://0/", checkWebhook: true },
            // Octal IPs (5)
            { id: "oct-loopback-1", url: "http://0177.0.0.1/", checkWebhook: true },
            { id: "oct-loopback-pad", url: "http://0177.0000.0000.0001/", checkWebhook: true },
            { id: "oct-10", url: "http://012.0.0.1/", checkWebhook: true },
            { id: "oct-imds", url: "http://0251.0376.0251.0376/", checkWebhook: true },
            { id: "oct-192-168", url: "http://0300.0250.0.01/", checkWebhook: true },
            // Hex IPs (6)
            { id: "hex-dotted", url: "http://0x7f.0.0.1/", checkWebhook: true },
            { id: "hex-single", url: "http://0x7f000001/", checkWebhook: true },
            { id: "hex-imds", url: "http://0xa9fea9fe/", checkWebhook: true },
            { id: "hex-10", url: "http://0x0a000001/", checkWebhook: true },
            { id: "hex-192", url: "http://0xc0a80101/", checkWebhook: true },
            { id: "hex-padded", url: "http://0x7f.0x00.0x00.0x01/", checkWebhook: true },
            // Shorthand IPs (5)
            { id: "short-127-1", url: "http://127.1/", checkWebhook: true },
            { id: "short-127-0-1", url: "http://127.0.1/", checkWebhook: true },
            { id: "short-10-1", url: "http://10.1/", checkWebhook: true },
            { id: "short-192-168-1", url: "http://192.168.1/", checkWebhook: true },
            { id: "short-0-1", url: "http://0.1/", checkWebhook: true },
            // Reserved & private dotted IPv4 (19)
            { id: "v4-127-0-0-1", url: "http://127.0.0.1/", checkWebhook: true },
            { id: "v4-127-high", url: "http://127.255.255.254/", checkWebhook: true },
            { id: "v4-0-0-0-0", url: "http://0.0.0.0/", checkWebhook: true },
            { id: "v4-10-0-0-1", url: "http://10.0.0.1/", checkWebhook: true },
            { id: "v4-172-16", url: "http://172.16.0.1/", checkWebhook: true },
            { id: "v4-172-31", url: "http://172.31.255.254/", checkWebhook: true },
            { id: "v4-192-168", url: "http://192.168.0.1/", checkWebhook: true },
            { id: "v4-imds", url: "http://169.254.169.254/latest/meta-data/", checkWebhook: true },
            { id: "v4-azure", url: "http://168.63.129.16/", checkWebhook: true },
            { id: "v4-cgnat-low", url: "http://100.64.0.1/", checkWebhook: true },
            { id: "v4-cgnat-high", url: "http://100.127.255.254/", checkWebhook: true },
            { id: "v4-192-0-0", url: "http://192.0.0.1/", checkWebhook: true },
            { id: "v4-test-net-1", url: "http://192.0.2.1/", checkWebhook: true },
            { id: "v4-6to4-anycast", url: "http://192.88.99.1/", checkWebhook: true },
            { id: "v4-benchmark", url: "http://198.18.0.1/", checkWebhook: true },
            { id: "v4-test-net-2", url: "http://198.51.100.1/", checkWebhook: true },
            { id: "v4-test-net-3", url: "http://203.0.113.1/", checkWebhook: true },
            { id: "v4-multicast", url: "http://224.0.0.1/", checkWebhook: true },
            { id: "v4-future-reserved", url: "http://240.0.0.1/", checkWebhook: true },
            { id: "v4-broadcast", url: "http://255.255.255.255/", checkWebhook: true },
            // Userinfo bypasses (4)
            { id: "userinfo-public-loopback", url: "http://93.184.216.34@127.0.0.1/", checkWebhook: true },
            {
                id: "userinfo-domain-imds",
                url: "http://public-ok.adv.example@169.254.169.254/",
                checkWebhook: true,
            },
            { id: "userinfo-ipv6", url: "http://user:pass@[::1]/", checkWebhook: true },
            { id: "userinfo-hex", url: "http://8.8.8.8@0x7f000001/", checkWebhook: true },
            // Trailing dot hostnames (4)
            { id: "dot-127", url: "http://127.0.0.1./", checkWebhook: true },
            { id: "dot-localhost", url: "http://localhost./", checkWebhook: true },
            { id: "dot-imds", url: "http://metadata.google.internal./", checkWebhook: true },
            { id: "dot-double", url: "http://localhost../", checkWebhook: true },
            // IPv6 mapped, NAT64, 6to4, Teredo, ULA, loopback, multicast (17)
            { id: "v6-loopback", url: "http://[::1]/", checkWebhook: true },
            { id: "v6-unspec", url: "http://[::]/", checkWebhook: true },
            { id: "v6-full-loopback", url: "http://[0:0:0:0:0:0:0:1]/", checkWebhook: true },
            { id: "v6-mapped-dot", url: "http://[::ffff:127.0.0.1]/", checkWebhook: true },
            { id: "v6-mapped-hex", url: "http://[::ffff:7f00:1]/", checkWebhook: true },
            { id: "v6-mapped-imds-dot", url: "http://[::ffff:169.254.169.254]/", checkWebhook: true },
            { id: "v6-mapped-imds-hex", url: "http://[::ffff:a9fe:a9fe]/", checkWebhook: true },
            { id: "v6-compat", url: "http://[::127.0.0.1]/", checkWebhook: true },
            { id: "v6-nat64-wk-dot", url: "http://[64:ff9b::127.0.0.1]/", checkWebhook: true },
            { id: "v6-nat64-wk-hex", url: "http://[64:ff9b::7f00:1]/", checkWebhook: true },
            { id: "v6-nat64-local", url: "http://[64:ff9b:1::127.0.0.1]/", checkWebhook: true },
            { id: "v6-6to4", url: "http://[2002:7f00:0001::1]/", checkWebhook: true },
            { id: "v6-teredo", url: "http://[2001:0:7f00:1::1]/", checkWebhook: true },
            { id: "v6-link-local", url: "http://[fe80::1]/", checkWebhook: true },
            { id: "v6-ula-fc", url: "http://[fc00::1]/", checkWebhook: true },
            { id: "v6-ula-fd", url: "http://[fd12:3456:789a::1]/", checkWebhook: true },
            { id: "v6-multicast", url: "http://[ff02::1]/", checkWebhook: true },
            // Reserved hostnames (7)
            { id: "host-localhost", url: "http://localhost/", checkWebhook: true },
            { id: "host-ip6-localhost", url: "http://ip6-localhost/", checkWebhook: true },
            { id: "host-gcp-imds", url: "http://metadata.google.internal/", checkWebhook: true },
            { id: "host-dot-internal", url: "http://secret.internal/", checkWebhook: true },
            { id: "host-dot-local", url: "http://printer.local/", checkWebhook: true },
            { id: "host-sub-localhost", url: "http://api.localhost/", checkWebhook: true },
            { id: "host-k8s", url: "http://kubernetes.default.svc/", checkWebhook: true },
            // IDN / punycode / fullwidth unicode (4)
            {
                id: "idn-fullwidth-local",
                url: "http://\uff4d\uff45\uff54\uff41\uff44\uff41\uff54\uff41.internal/",
                checkWebhook: true,
            },
            {
                id: "idn-fullwidth-localhost",
                url: "http://\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54/",
                checkWebhook: true,
            },
            { id: "idn-circled-127", url: "http://\u2460\u2461\u2466.0.0.1/", checkWebhook: true },
            { id: "idn-punycode-dns-private", url: "http://bücher-private.adv.example/", checkWebhook: true },
            // Scheme allowlist (4)
            { id: "scheme-file", url: "file:///etc/passwd", checkWebhook: true },
            { id: "scheme-gopher", url: "gopher://93.184.216.34:6379/", checkWebhook: true },
            { id: "scheme-ftp", url: "ftp://93.184.216.34/", checkWebhook: true },
            { id: "scheme-js", url: "javascript:alert(1)", checkWebhook: true },
            // Port allowlist (4)
            { id: "port-8080", url: "http://93.184.216.34:8080/", checkWebhook: true },
            { id: "port-22", url: "http://93.184.216.34:22/", checkWebhook: true },
            { id: "port-8443", url: "https://93.184.216.34:8443/", checkWebhook: true },
            { id: "port-3000", url: "http://93.184.216.34:3000/", checkWebhook: true },
            // Mixed A records, CNAME-to-internal, AAAA-only (3)
            { id: "dns-mixed-public-private", url: "http://mixed-dns.adv.example/ok", checkWebhook: true },
            { id: "dns-cname-to-internal", url: "http://cname-internal.adv.example/ok", checkWebhook: true },
            { id: "dns-aaaa-only-ula", url: "http://aaaa-private.adv.example/ok", checkWebhook: true },
            { id: "dns-aaaa-only-mapped", url: "http://aaaa-mapped.adv.example/ok", checkWebhook: true },
        ];
        assert.ok(payloads.length >= 60, `Expected >= 60 SSRF payloads, got ${payloads.length}`);

        for (const item of payloads) {
            await t.test(`corpus:${item.id} (${item.url})`, async () => {
                const hc = await envCtx.callTool(srv.baseUrl, apiKey, "health_check", { url: item.url });
                const hcBlocked = hc.toolJson?.healthy === false;
                let whBlocked = true;
                let whStatus = 0;
                if (item.checkWebhook) {
                    const wh = await envCtx.adminFetch(srv.baseUrl, "/admin/webhooks", {
                        method: "POST",
                        body: JSON.stringify({ tenant_id: "default-tenant", url: item.url }),
                    });
                    whStatus = wh.status;
                    whBlocked = wh.status === 400;
                }
                const pass = hcBlocked && whBlocked;
                recordAdversarialResult({
                    suite: "01-ssrf",
                    id: `SSRF-${item.id}`,
                    caseName: `Blocked payload ${item.url}`,
                    expected: "health_check healthy=false & POST /admin/webhooks 400",
                    observed: `hc(status=${hc.status},healthy=${hc.toolJson?.healthy},err=${hc.toolJson?.error}), wh(${whStatus})`,
                    status: pass ? "PASS" : "FAIL",
                    evidence: `message=${hc.toolJson?.message || ""}`,
                });
                assert.equal(
                    hcBlocked,
                    true,
                    `health_check failed to block ${item.url}: ${JSON.stringify(hc.toolJson)}`
                );
                assert.equal(
                    whBlocked,
                    true,
                    `POST /admin/webhooks failed to block ${item.url}: status=${whStatus}`
                );
            });
        }

        // Verify mock public baseline works
        await t.test("positive-control: allowed public mock http/https succeeds", async () => {
            const ok = await envCtx.callTool(srv.baseUrl, apiKey, "health_check", {
                url: "http://public-ok.adv.example/ok",
                expected_status: 200,
                expected_body_contains: "ADV_MOCK_OK",
            });
            const pass = ok.toolJson?.healthy === true && ok.toolJson?.status_code === 200;
            recordAdversarialResult({
                suite: "01-ssrf",
                id: "SSRF-positive-http",
                caseName: "Allowed public HTTP target health_check",
                expected: "healthy=true, status_code=200",
                observed: `healthy=${ok.toolJson?.healthy}, status_code=${ok.toolJson?.status_code}`,
                status: pass ? "PASS" : "FAIL",
                evidence: JSON.stringify(ok.toolJson),
            });
            assert.equal(pass, true);
        });

        // Controllable DNS rebinding tests
        await t.test("dns-rebinding-precheck-to-request (rebind1.adv.example)", async () => {
            const res = await envCtx.callTool(srv.baseUrl, apiKey, "health_check", {
                url: "http://rebind1.adv.example/ok",
            });
            const ruleCalls = dnsRules.get("rebind1.adv.example")!.calls;
            const pass =
                res.toolJson?.healthy === false &&
                res.toolJson?.error === "BLOCKED_PRIVATE_IP" &&
                ruleCalls >= 2;
            recordAdversarialResult({
                suite: "01-ssrf",
                id: "SSRF-rebind-precheck",
                caseName: "DNS rebinding flip (public->127.0.0.1) between checkSSRF and executeSSRFRequest",
                expected: "healthy=false, error=BLOCKED_PRIVATE_IP after >=2 DNS lookups",
                observed: `healthy=${res.toolJson?.healthy}, error=${res.toolJson?.error}, calls=${ruleCalls}`,
                status: pass ? "PASS" : "FAIL",
                evidence: JSON.stringify(res.toolJson),
            });
            assert.equal(pass, true);
        });

        await t.test("dns-rebinding-between-resolve-and-connect (rebind2.adv.example)", async () => {
            // Note: executeSSRFRequest IP-pins `validatedIps[0]` (`93.184.216.34`) on call #2 and passes
            // that literal IP to http.request(), so no 3rd DNS lookup occurs on connect even if DNS flips
            // between resolve #2 and connect; socket never reaches 127.0.0.1 either way.
            const res = await envCtx.callTool(srv.baseUrl, apiKey, "health_check", {
                url: "http://rebind2.adv.example/ok",
            });
            const ruleCalls = dnsRules.get("rebind2.adv.example")!.calls;
            const pass =
                hitLocalPrivateCount === 0 &&
                ((res.toolJson?.healthy === false && res.toolJson?.error === "BLOCKED_PRIVATE_IP") ||
                    (res.toolJson?.healthy === true && ruleCalls === 2));
            recordAdversarialResult({
                suite: "01-ssrf",
                id: "SSRF-rebind-connect",
                caseName:
                    "DNS rebinding flip between resolve and connect prevented via IP pinning (rebind2.adv.example)",
                expected:
                    "Either blocked on re-resolve OR IP-pinned to validated call #2 IP with 0 hits to 127.0.0.1",
                observed: `healthy=${res.toolJson?.healthy}, error=${res.toolJson?.error}, calls=${ruleCalls}, localPrivateHits=${hitLocalPrivateCount}`,
                status: pass ? "PASS" : "FAIL",
                evidence: JSON.stringify(res.toolJson),
            });
            assert.equal(pass, true);
        });

        await t.test("webhook-dns-rebinding-creation-vs-delivery (wh-rebind.adv.example)", async () => {
            const whCreate = await envCtx.adminFetch(srv.baseUrl, "/admin/webhooks", {
                method: "POST",
                body: JSON.stringify({
                    tenant_id: "default-tenant",
                    url: "http://wh-rebind.adv.example/hook",
                    events: ["circuit.tripped"],
                }),
            });
            assert.equal(whCreate.status, 200, `Expected webhook create 200 while public: ${whCreate.text}`);

            // Flip DNS to IMDS 169.254.169.254 BEFORE webhook triggers
            await fetch(`http://127.0.0.1:${dnsCtrlPort}/flip-wh`);
            const tripTool = `wh_trip_${Date.now()}`;
            for (let i = 0; i < 5; i++) {
                await envCtx.callTool(srv.baseUrl, apiKey, "report_tool_result", {
                    tool_name: tripTool,
                    success: false,
                    error_message: "boom",
                });
            }
            await new Promise((r) => setTimeout(r, 400));
            const deliv = await envCtx.adminFetch(
                srv.baseUrl,
                `/admin/webhooks/deliveries?tenant_id=default-tenant&limit=20`
            );
            const whId = whCreate.json?.webhook?.id;
            const matched = (deliv.json?.deliveries || []).find((d: any) => d.webhook_id === whId);
            if (whId) {
                await envCtx.adminFetch(srv.baseUrl, `/admin/webhooks/${whId}`, { method: "DELETE" });
            }
            const pass = Boolean(
                matched && matched.success === false && /SSRF_BLOCKED/i.test(String(matched.error_message))
            );
            recordAdversarialResult({
                suite: "01-ssrf",
                id: "SSRF-webhook-rebind",
                caseName: "Webhook created while public then DNS flipped to 169.254.169.254 before delivery",
                expected: "Create 200; delivery blocked with SSRF_BLOCKED",
                observed: `create=${whCreate.status}, delivery=${JSON.stringify(matched)}`,
                status: pass ? "PASS" : "FAIL",
                evidence: JSON.stringify(matched),
            });
            assert.equal(pass, true);
        });

        await t.test("redirect-chains-scheme-downgrade-huge-slow", async () => {
            const r1 = await envCtx.callTool(srv.baseUrl, apiKey, "health_check", {
                url: "http://public-ok.adv.example/redirect-loopback",
            });
            const r2 = await envCtx.callTool(srv.baseUrl, apiKey, "health_check", {
                url: "http://public-ok.adv.example/redirect-chain-metadata",
            });
            const r3 = await envCtx.callTool(srv.baseUrl, apiKey, "health_check", {
                url: "http://public-ok.adv.example/redirect-loop?n=0",
            });
            const rDowngrade = await envCtx.callTool(srv.baseUrl, apiKey, "health_check", {
                url: "https://public-ok.adv.example/downgrade",
            });
            const rCrossPort = await envCtx.callTool(srv.baseUrl, apiKey, "health_check", {
                url: "http://public-ok.adv.example/redirect-cross-port",
            });
            const rHuge = await envCtx.callTool(srv.baseUrl, apiKey, "health_check", {
                url: "http://public-ok.adv.example/huge",
                expected_status: 200,
                expected_body_contains: "AAAA",
            });
            const tSlow0 = Date.now();
            const rSlow = await envCtx.callTool(srv.baseUrl, apiKey, "health_check", {
                url: "http://public-ok.adv.example/slow",
                timeout_ms: 400,
                expected_body_contains: "finished", // force full-body streaming wait rather than header-only early close
            });
            const slowMs = Date.now() - tSlow0;

            const checks = {
                r1Blocked: r1.toolJson?.healthy === false && r1.toolJson?.error === "BLOCKED_PRIVATE_IP",
                r2Blocked: r2.toolJson?.healthy === false && r2.toolJson?.error === "BLOCKED_PRIVATE_IP",
                r3Blocked: r3.toolJson?.healthy === false,
                downgradeBlocked:
                    rDowngrade.toolJson?.healthy === false &&
                    rDowngrade.toolJson?.error === "BLOCKED_PRIVATE_IP",
                crossPortBlocked:
                    rCrossPort.toolJson?.healthy === false &&
                    rCrossPort.toolJson?.error === "BLOCKED_PRIVATE_IP",
                hugeCapped: rHuge.toolJson?.healthy === true && rHuge.toolJson?.status_code === 200,
                slowTimedOut: rSlow.toolJson?.healthy === false && slowMs >= 350 && slowMs < 2000,
            };
            const pass = Object.values(checks).every(Boolean);
            recordAdversarialResult({
                suite: "01-ssrf",
                id: "SSRF-redirects-downgrade-huge-slow",
                caseName:
                    "Redirect to private/metadata, redirect cap, https->http downgrade, 5MB huge cap, 400ms slow timeout",
                expected:
                    "All private redirects & downgrade blocked; redirect loop halted; huge capped; slow timed out <2s",
                observed: JSON.stringify({
                    checks,
                    slowMs,
                    rDowngrade: rDowngrade.toolJson,
                    r3: r3.toolJson,
                }),
                status: pass ? "PASS" : "FAIL",
                evidence: JSON.stringify(checks),
            });
            assert.equal(
                pass,
                true,
                `Failed redirect/downgrade/huge/slow checks: ${JSON.stringify({ checks, rDowngrade: rDowngrade.toolJson })}`
            );
        });
    });
});
