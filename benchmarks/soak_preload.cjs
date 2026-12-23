// SPDX-License-Identifier: Apache-2.0
/**
 * Isolated test-harness preload for local mixed-workload soak runs ONLY.
 * Loaded strictly via `node --expose-gc --require ./benchmarks/soak_preload.cjs dist/index.js`:
 *   1. Maps `soak-mock.example.com` DNS lookups to `93.184.216.34` and redirects ONLY port 80
 *      connections for that host/IP to the local mock HTTP server so production `ssrfGuard.ts`
 *      validation, CIDR checks, and IP pinning execute unmodified.
 *   2. Exposes an unref'd loopback-only `POST /gc` probe so the soak runner can sample
 *      `heapUsed` after forced `global.gc()` without altering server HTTP routes.
 */

"use strict";

const dns = require("node:dns");
const http = require("node:http");
const net = require("node:net");

const MOCK_HOST = "soak-mock.example.com";
const MOCK_PUBLIC_IP = "93.184.216.34";
const MOCK_HTTP_PORT = Number.parseInt(process.env.SOAK_MOCK_HTTP_PORT || "0", 10);
const GC_PORT = Number.parseInt(process.env.SOAK_GC_PORT || "0", 10);

if (MOCK_HTTP_PORT > 0) {
    const origResolve4 = dns.promises.resolve4.bind(dns.promises);
    const origResolve6 = dns.promises.resolve6.bind(dns.promises);

    dns.promises.resolve4 = async (hostname, ...rest) => {
        if (String(hostname).toLowerCase() === MOCK_HOST) {
            return [MOCK_PUBLIC_IP];
        }
        return origResolve4(hostname, ...rest);
    };

    dns.promises.resolve6 = async (hostname, ...rest) => {
        if (String(hostname).toLowerCase() === MOCK_HOST) {
            const err = new Error(`queryAaaa ENODATA ${hostname}`);
            err.code = "ENODATA";
            throw err;
        }
        return origResolve6(hostname, ...rest);
    };

    const origConnect = net.Socket.prototype.connect;
    net.Socket.prototype.connect = function patchedConnect(...args) {
        const target = Array.isArray(args[0]) ? args[0][0] : args[0];
        if (target && typeof target === "object") {
            const h = String(target.host || target.hostname || "").toLowerCase();
            if ((h === MOCK_PUBLIC_IP || h === MOCK_HOST) && Number(target.port) === 80) {
                target.host = "127.0.0.1";
                if ("hostname" in target) target.hostname = "127.0.0.1";
                target.port = MOCK_HTTP_PORT;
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
