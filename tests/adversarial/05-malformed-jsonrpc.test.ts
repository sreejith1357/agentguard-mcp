import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { createInstalledEnv, recordAdversarialResult } from "./_harness.mjs";

function makeNestedObj(depth: number): Record<string, unknown> {
    let cur: any = { leaf: 1 };
    for (let i = 1; i < depth; i++) {
        cur = { nested: cur };
    }
    return cur;
}

function sendRawHttp(
    port: number,
    rawRequest: Buffer,
    abruptCloseAfterMs?: number
): Promise<{ raw: string; closedAbruptly: boolean }> {
    return new Promise((resolve) => {
        const sock = net.connect(port, "127.0.0.1", () => {
            sock.write(rawRequest);
            if (abruptCloseAfterMs !== undefined) {
                setTimeout(() => {
                    sock.destroy();
                    resolve({ raw: "", closedAbruptly: true });
                }, abruptCloseAfterMs);
            }
        });
        let raw = "";
        sock.setEncoding("utf8");
        sock.on("data", (d) => {
            raw += d;
        });
        sock.on("end", () => resolve({ raw, closedAbruptly: false }));
        sock.on("error", () => resolve({ raw, closedAbruptly: true }));
        setTimeout(() => {
            sock.destroy();
            resolve({ raw, closedAbruptly: true });
        }, 5000).unref();
    });
}

describe("Adversarial 05: Malformed JSON-RPC, Large Batches, Depth, Raw Fuzz & Abrupt Disconnects", () => {
    let envCtx: ReturnType<typeof createInstalledEnv>;
    let srv: Awaited<ReturnType<ReturnType<typeof createInstalledEnv>["spawnHttpServer"]>>;
    let highQuotaKey = "";

    let tid = "";

    before(async () => {
        envCtx = createInstalledEnv();
        srv = await envCtx.spawnHttpServer({
            RATE_LIMIT_MAX: "50000",
            TENANT_RPM_LIMIT: "10000",
            PROTOCOL_RPM_LIMIT: "10000",
        });

        tid = `mal-${Date.now()}`;
        await envCtx.adminFetch(srv.baseUrl, "/admin/tenants", {
            method: "POST",
            body: JSON.stringify({ tenant_id: tid, name: "Malformed Corp", plan: "team" }),
        });
        highQuotaKey = (
            await envCtx.adminFetch(srv.baseUrl, "/admin/api-keys", {
                method: "POST",
                body: JSON.stringify({ tenant_id: tid, name: "mal-key" }),
            })
        ).json.api_key;
    });

    after(async () => {
        await srv?.stop();
        envCtx?.cleanup();
    });

    it("handles 1,000-item JSON-RPC batch cleanly with 400 BATCH_TOO_LARGE before consuming any quota", async () => {
        const usageBefore = await envCtx.adminFetch(srv.baseUrl, `/admin/usage?tenant_id=${tid}`);
        const callsBefore = Number(usageBefore.json?.total_calls ?? 0);

        const batch = Array.from({ length: 1000 }, (_, i) => ({
            jsonrpc: "2.0",
            id: i,
            method: "tools/call",
            params: { name: "validate_tool_response", arguments: { data: { idx: i } } },
        }));
        const t0 = Date.now();
        const res = await fetch(`${srv.baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${highQuotaKey}`,
            },
            body: JSON.stringify(batch),
        });
        const text = await res.text();
        const elapsedMs = Date.now() - t0;
        const ready = await fetch(`${srv.baseUrl}/readyz`);
        const usageAfter = await envCtx.adminFetch(srv.baseUrl, `/admin/usage?tenant_id=${tid}`);
        const callsAfter = Number(usageAfter.json?.total_calls ?? -1);

        const pass =
            res.status === 400 &&
            text.includes("BATCH_TOO_LARGE") &&
            callsAfter === callsBefore &&
            ready.status === 200 &&
            elapsedMs < 5000;
        recordAdversarialResult({
            suite: "05-malformed-jsonrpc",
            id: "MAL-BATCH-1000",
            caseName: "1,000-item tools/call JSON-RPC batch rejected before quota/RPM metering",
            expected: "HTTP 400 (BATCH_TOO_LARGE), quota delta=0, /readyz=200, <5s",
            observed: `status=${res.status}, quotaDelta=${callsAfter - callsBefore}, readyz=${ready.status}, elapsedMs=${elapsedMs}, body=${text.trim()}`,
            status: pass ? "PASS" : "FAIL",
            evidence: `elapsedMs=${elapsedMs}, quotaDelta=${callsAfter - callsBefore}, body=${text.trim()}`,
        });
        assert.equal(pass, true);
    });

    it("enforces JSON depth limit (63 allowed vs 65 rejected 400 JSON_DEPTH_EXCEEDED)", async () => {
        const depth63 = await fetch(`${srv.baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${highQuotaKey}`,
            },
            body: JSON.stringify({
                jsonrpc: "2.0",
                id: 63,
                method: "tools/call",
                params: { name: "validate_tool_response", arguments: { data: makeNestedObj(58) } },
            }),
        });
        await depth63.text();

        const depth65 = await fetch(`${srv.baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${highQuotaKey}`,
            },
            body: JSON.stringify({
                jsonrpc: "2.0",
                id: 65,
                method: "tools/call",
                params: { name: "validate_tool_response", arguments: { data: makeNestedObj(64) } },
            }),
        });
        const json65 = await depth65.json();
        const pass =
            depth63.status === 200 && depth65.status === 400 && json65.error === "JSON_DEPTH_EXCEEDED";
        recordAdversarialResult({
            suite: "05-malformed-jsonrpc",
            id: "MAL-DEPTH-63-65",
            caseName: "JSON depth 63 allowed vs depth 65 rejected 400 JSON_DEPTH_EXCEEDED",
            expected: "depth63=200, depth65=400 (JSON_DEPTH_EXCEEDED)",
            observed: `depth63=${depth63.status}, depth65=${depth65.status}, err=${json65?.error}`,
            status: pass ? "PASS" : "FAIL",
            evidence: JSON.stringify(json65),
        });
        assert.equal(pass, true);
    });

    it("survives invalid UTF-8, duplicate keys, huge IDs, unknown methods, and 20 abrupt disconnects with sane p99", async () => {
        // 1. Invalid UTF-8 bytes
        const badUtf8Body = Buffer.concat([
            Buffer.from('{"jsonrpc":"2.0","id":1,"method":"tools/list","pad":"', "utf8"),
            Buffer.from([0xff, 0xfe, 0xfd, 0x80]),
            Buffer.from('"}', "utf8"),
        ]);
        const utf8RawReq = Buffer.concat([
            Buffer.from(
                `POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:${srv.port}\r\nAuthorization: Bearer ${highQuotaKey}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: ${badUtf8Body.length}\r\nConnection: close\r\n\r\n`,
                "utf8"
            ),
            badUtf8Body,
        ]);
        const utf8Res = await sendRawHttp(srv.port, utf8RawReq);

        // 2. Duplicate keys raw JSON
        const dupJson =
            '{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list","method":"tools/call","params":{"name":"get_circuit_state","arguments":{"tool_name":"dup"}}}';
        const dupRes = await fetch(`${srv.baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${highQuotaKey}`,
            },
            body: dupJson,
        });
        await dupRes.text();

        // 3. Huge IDs (numeric extreme, negative extreme, 100KB string ID)
        const hugeIdRes1 = await fetch(`${srv.baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${highQuotaKey}`,
            },
            body: JSON.stringify({ jsonrpc: "2.0", id: 1e308, method: "tools/list" }),
        });
        await hugeIdRes1.text();
        const hugeIdRes2 = await fetch(`${srv.baseUrl}/mcp`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
                Authorization: `Bearer ${highQuotaKey}`,
            },
            body: JSON.stringify({ jsonrpc: "2.0", id: "x".repeat(100_000), method: "tools/list" }),
        });
        await hugeIdRes2.text();

        // 4. Unknown / prototype methods
        const badMethods = ["nonexistent/method", "__proto__", "constructor", "", null];
        const badMethodStatuses: number[] = [];
        for (const m of badMethods) {
            const r = await fetch(`${srv.baseUrl}/mcp`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json, text/event-stream",
                    Authorization: `Bearer ${highQuotaKey}`,
                },
                body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: m, params: {} }),
            });
            await r.text();
            badMethodStatuses.push(r.status);
        }

        // 5. Abrupt TCP disconnects mid-request (20 RST sockets)
        const partial = Buffer.from(
            `POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:${srv.port}\r\nAuthorization: Bearer ${highQuotaKey}\r\nContent-Type: application/json\r\nContent-Length: 5000\r\n\r\n{"jsonrpc":"2.0"`,
            "utf8"
        );
        await Promise.all(Array.from({ length: 20 }, () => sendRawHttp(srv.port, partial, 5)));

        // 6. Measure post-fuzz health and 50-call p99 latency
        const latencies: number[] = [];
        let okAfter = 0;
        for (let i = 0; i < 50; i++) {
            const t0 = performance.now();
            const r = await envCtx.callTool(srv.baseUrl, highQuotaKey, "get_circuit_state", {
                tool_name: "post-fuzz",
            });
            latencies.push(performance.now() - t0);
            if (r.status === 200) okAfter += 1;
        }
        latencies.sort((a, b) => a - b);
        const p50 = +latencies[Math.floor(latencies.length * 0.5)].toFixed(2);
        const p99 = +latencies[Math.floor(latencies.length * 0.99)].toFixed(2);
        const readyAfter = await fetch(`${srv.baseUrl}/readyz`);

        const noServer500OnBadMethods = badMethodStatuses.every((s) => s < 500);
        const pass =
            readyAfter.status === 200 &&
            okAfter === 50 &&
            p99 < 250 &&
            noServer500OnBadMethods &&
            dupRes.status < 500 &&
            hugeIdRes1.status < 500 &&
            hugeIdRes2.status < 500;

        recordAdversarialResult({
            suite: "05-malformed-jsonrpc",
            id: "MAL-FUZZ-AND-RST",
            caseName: "Invalid UTF-8, duplicate keys, huge IDs, unknown methods, 20 TCP RSTs + post-fuzz p99",
            expected: "No 500 crashes, /readyz=200, 50/50 post-fuzz calls ok, p99 < 250ms",
            observed: `readyz=${readyAfter.status}, okAfter=${okAfter}/50, p50=${p50}ms, p99=${p99}ms, dup=${dupRes.status}, huge=${hugeIdRes1.status}/${hugeIdRes2.status}, badMethods=${badMethodStatuses.join(",")}`,
            status: pass ? "PASS" : "FAIL",
            evidence: `utf8FirstLine=${utf8Res.raw.split(/\r?\n/)[0] || "closed"}`,
        });
        assert.equal(pass, true);
    });
});
