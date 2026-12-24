/* eslint-disable @typescript-eslint/no-require-imports */
/* global require, process, URL, global */
"use strict";
/**
 * Test-only preload loaded into black-box AgentGuard child processes via NODE_OPTIONS.
 * Connects to a local controllable DNS HTTP endpoint (ADVERSARIAL_DNS_CONTROL_URL) so
 * black-box SSRF & DNS-rebinding tests can deterministically flip A/AAAA records
 * from public IPs to private IPs between pre-resolution and socket connect, and maps
 * designated test-mock public IPs (e.g. 93.184.216.34) on port 80/443 to local mock HTTP/HTTPS ports.
 */

const dns = require("node:dns");
const http = require("node:http");
const net = require("node:net");

const CONTROL_URL = process.env.ADVERSARIAL_DNS_CONTROL_URL || "";
const MOCK_PUBLIC_IP = process.env.ADVERSARIAL_MOCK_PUBLIC_IP || "93.184.216.34";
const MOCK_HTTP_PORT = Number.parseInt(process.env.ADVERSARIAL_MOCK_HTTP_PORT || "0", 10);
const MOCK_HTTPS_PORT = Number.parseInt(process.env.ADVERSARIAL_MOCK_HTTPS_PORT || "0", 10);
const GC_PORT = Number.parseInt(process.env.ADVERSARIAL_GC_PORT || "0", 10);

function queryLocalResolver(host, rrtype) {
    return new Promise((resolve, reject) => {
        if (!CONTROL_URL) return reject(new Error("NO_CONTROL_URL"));
        const u = new URL(CONTROL_URL);
        const req = http.request(
            {
                hostname: "127.0.0.1",
                port: Number(u.port),
                path: `/resolve?host=${encodeURIComponent(host)}&type=${encodeURIComponent(rrtype)}`,
                method: "GET",
            },
            (res) => {
                let data = "";
                res.setEncoding("utf8");
                res.on("data", (c) => {
                    data += c;
                });
                res.on("end", () => {
                    try {
                        resolve(JSON.parse(data));
                    } catch (e) {
                        reject(e);
                    }
                });
            }
        );
        req.on("error", reject);
        req.end();
    });
}

if (CONTROL_URL) {
    const origResolve4 = dns.promises.resolve4.bind(dns.promises);
    const origResolve6 = dns.promises.resolve6.bind(dns.promises);
    const origLookup = dns.lookup.bind(dns);
    const origPromLookup = dns.promises.lookup.bind(dns.promises);

    dns.promises.resolve4 = async (hostname, ...rest) => {
        const clean = String(hostname).toLowerCase().replace(/\.+$/, "");
        if (clean.endsWith(".adv.example") || clean.startsWith("xn--")) {
            const resp = await queryLocalResolver(clean, "A");
            if (resp && resp.handled) {
                if (resp.records && resp.records.length > 0) return resp.records;
                const err = new Error(`queryA ENODATA ${hostname}`);
                err.code = "ENODATA";
                throw err;
            }
        }
        return origResolve4(hostname, ...rest);
    };

    dns.promises.resolve6 = async (hostname, ...rest) => {
        const clean = String(hostname).toLowerCase().replace(/\.+$/, "");
        if (clean.endsWith(".adv.example") || clean.startsWith("xn--")) {
            const resp = await queryLocalResolver(clean, "AAAA");
            if (resp && resp.handled) {
                if (resp.records && resp.records.length > 0) return resp.records;
                const err = new Error(`queryAaaa ENODATA ${hostname}`);
                err.code = "ENODATA";
                throw err;
            }
        }
        return origResolve6(hostname, ...rest);
    };

    dns.promises.lookup = async (hostname, opts) => {
        const clean = String(hostname).toLowerCase().replace(/\.+$/, "");
        if (clean.endsWith(".adv.example") || clean.startsWith("xn--")) {
            const resp = await queryLocalResolver(clean, "A");
            if (resp && resp.handled && resp.records && resp.records.length > 0) {
                if (opts && typeof opts === "object" && opts.all) {
                    return resp.records.map((ip) => ({ address: ip, family: net.isIPv6(ip) ? 6 : 4 }));
                }
                const ip = resp.records[0];
                return { address: ip, family: net.isIPv6(ip) ? 6 : 4 };
            }
        }
        return origPromLookup(hostname, opts);
    };

    dns.lookup = (hostname, opts, cb) => {
        if (typeof opts === "function") {
            cb = opts;
            opts = {};
        }
        const clean = String(hostname).toLowerCase().replace(/\.+$/, "");
        if (clean.endsWith(".adv.example") || clean.startsWith("xn--")) {
            queryLocalResolver(clean, "A")
                .then((resp) => {
                    if (resp && resp.handled && resp.records && resp.records.length > 0) {
                        if (opts && opts.all) {
                            cb(
                                null,
                                resp.records.map((ip) => ({ address: ip, family: net.isIPv6(ip) ? 6 : 4 }))
                            );
                        } else {
                            const ip = resp.records[0];
                            cb(null, ip, net.isIPv6(ip) ? 6 : 4);
                        }
                    } else {
                        origLookup(hostname, opts, cb);
                    }
                })
                .catch(() => origLookup(hostname, opts, cb));
            return;
        }
        origLookup(hostname, opts, cb);
    };
}

if (MOCK_HTTP_PORT > 0 || MOCK_HTTPS_PORT > 0) {
    const origConnect = net.Socket.prototype.connect;
    net.Socket.prototype.connect = function patchedConnect(...args) {
        const target = Array.isArray(args[0]) ? args[0][0] : args[0];
        if (target && typeof target === "object") {
            const h = String(target.host || target.hostname || "").toLowerCase();
            const port = Number(target.port);
            if (h === MOCK_PUBLIC_IP && port === 80 && MOCK_HTTP_PORT > 0) {
                target.host = "127.0.0.1";
                if ("hostname" in target) target.hostname = "127.0.0.1";
                target.port = MOCK_HTTP_PORT;
                delete target.lookup;
            } else if (h === MOCK_PUBLIC_IP && port === 443 && MOCK_HTTPS_PORT > 0) {
                target.host = "127.0.0.1";
                if ("hostname" in target) target.hostname = "127.0.0.1";
                target.port = MOCK_HTTPS_PORT;
                delete target.lookup;
            }
        }
        return origConnect.apply(this, args);
    };
}

if (GC_PORT > 0) {
    const gcServer = http.createServer((req, res) => {
        if (req.url === "/gc" && req.method === "POST") {
            if (typeof global.gc === "function") {
                global.gc();
            }
            const mem = process.memoryUsage();
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
                JSON.stringify({
                    heapUsed: mem.heapUsed,
                    heapTotal: mem.heapTotal,
                    rss: mem.rss,
                    external: mem.external,
                })
            );
            return;
        }
        res.writeHead(404);
        res.end();
    });
    gcServer.listen(GC_PORT, "127.0.0.1");
    gcServer.unref();
}
