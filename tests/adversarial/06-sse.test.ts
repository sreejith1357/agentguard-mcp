import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createInstalledEnv, recordAdversarialResult } from "./_harness.mjs";

async function openSseStream(
    baseUrl: string,
    token: string
): Promise<{ sessionId: string; close: () => void }> {
    const ac = new AbortController();
    const res = await fetch(`${baseUrl}/sse`, {
        headers: { Authorization: `Bearer ${token}` },
        signal: ac.signal,
    });
    if (res.status !== 200) {
        await res.body?.cancel().catch(() => {});
        throw Object.assign(new Error(`SSE status ${res.status}`), { status: res.status });
    }
    const reader = res.body!.getReader();
    const dec = new TextDecoder();
    let buf = "";
    let sessionId = "";
    while (!sessionId) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        const m = buf.match(/sessionId=([a-zA-Z0-9-]+)/);
        if (m) sessionId = m[1];
    }
    // Keep draining stream cleanly in background so backpressure doesn't stall
    (async () => {
        try {
            while (true) {
                const { done } = await reader.read();
                if (done) break;
            }
        } catch {
            /* aborted on close */
        }
    })();
    return {
        sessionId,
        close: () => {
            ac.abort();
        },
    };
}

describe("Adversarial 06: SSE Guessing, Cross-Tenant /messages, Per-Tenant Cap & Idle Reaper", () => {
    let envCtx: ReturnType<typeof createInstalledEnv>;
    let srv: Awaited<ReturnType<ReturnType<typeof createInstalledEnv>["spawnHttpServer"]>>;
    let tidA = "";
    let tidB = "";
    let keyA1 = "";
    let keyA2 = "";
    let keyB = "";

    before(async () => {
        envCtx = createInstalledEnv();
        srv = await envCtx.spawnHttpServer({
            RATE_LIMIT_MAX: "50000",
            TENANT_RPM_LIMIT: "10000",
            SSE_SESSION_IDLE_MS: "10000", // minimum allowed idle window (reaper interval runs every 60s)
        });

        tidA = `sse-a-${Date.now()}`;
        tidB = `sse-b-${Date.now()}`;
        await envCtx.adminFetch(srv.baseUrl, "/admin/tenants", {
            method: "POST",
            body: JSON.stringify({ tenant_id: tidA, name: "SSE A", plan: "pro" }),
        });
        await envCtx.adminFetch(srv.baseUrl, "/admin/tenants", {
            method: "POST",
            body: JSON.stringify({ tenant_id: tidB, name: "SSE B", plan: "pro" }),
        });
        keyA1 = (
            await envCtx.adminFetch(srv.baseUrl, "/admin/api-keys", {
                method: "POST",
                body: JSON.stringify({ tenant_id: tidA, name: "sse-a1" }),
            })
        ).json.api_key;
        keyA2 = (
            await envCtx.adminFetch(srv.baseUrl, "/admin/api-keys", {
                method: "POST",
                body: JSON.stringify({ tenant_id: tidA, name: "sse-a2" }),
            })
        ).json.api_key;
        keyB = (
            await envCtx.adminFetch(srv.baseUrl, "/admin/api-keys", {
                method: "POST",
                body: JSON.stringify({ tenant_id: tidB, name: "sse-b" }),
            })
        ).json.api_key;
    });

    after(async () => {
        await srv?.stop();
        envCtx?.cleanup();
    });

    it("rejects session-id guesses (404), cross-tenant & same-tenant wrong-key /messages (403), and enforces 20-session per-tenant cap (503)", async () => {
        const sA = await openSseStream(srv.baseUrl, keyA1);
        const extraStreams: Array<{ close: () => void }> = [sA];
        try {
            // 1. Session-ID guessing
            const guesses = [
                crypto.randomUUID(),
                "00000000-0000-4000-8000-000000000000",
                "../etc/passwd",
                "__proto__",
            ];
            const guessStatuses: number[] = [];
            for (const g of guesses) {
                const r = await fetch(`${srv.baseUrl}/messages?sessionId=${encodeURIComponent(g)}`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json", Authorization: `Bearer ${keyA1}` },
                    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
                });
                guessStatuses.push(r.status);
            }

            // 2. Cross-tenant & same-tenant wrong-credential POST /messages
            const crossRes = await fetch(`${srv.baseUrl}/messages?sessionId=${sA.sessionId}`, {
                method: "POST",
                headers: { "Content-Type": "application/json", Authorization: `Bearer ${keyB}` },
                body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
            });
            const sameTenantOtherKeyRes = await fetch(`${srv.baseUrl}/messages?sessionId=${sA.sessionId}`, {
                method: "POST",
                headers: { "Content-Type": "application/json", Authorization: `Bearer ${keyA2}` },
                body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" }),
            });

            // 3. Per-tenant cap (default MAX_SSE_SESSIONS_PER_TENANT = 20): already 1 open -> open 19 more -> 21st gets 503
            for (let i = 0; i < 19; i++) {
                extraStreams.push(await openSseStream(srv.baseUrl, keyA1));
            }
            let capStatus = 200;
            try {
                const overflow = await openSseStream(srv.baseUrl, keyA1);
                extraStreams.push(overflow);
            } catch (err: any) {
                capStatus = err?.status || 0;
            }
            // Meanwhile Tenant B must still be allowed to open a stream
            const sB = await openSseStream(srv.baseUrl, keyB);
            extraStreams.push(sB);

            const pass =
                guessStatuses.every((s) => s === 404) &&
                crossRes.status === 403 &&
                sameTenantOtherKeyRes.status === 403 &&
                capStatus === 503 &&
                Boolean(sB.sessionId);
            recordAdversarialResult({
                suite: "06-sse",
                id: "SSE-AUTH-CAP",
                caseName:
                    "Session guessing (404), cross-tenant/wrong-key /messages (403), and per-tenant 20 cap (503)",
                expected: "guesses=404, cross=403, wrongKeySameTenant=403, 21stTenantA=503, TenantB=200",
                observed: `guesses=${guessStatuses.join(",")}, cross=${crossRes.status}, wrongKey=${sameTenantOtherKeyRes.status}, cap=${capStatus}, bOk=${Boolean(sB.sessionId)}`,
                status: pass ? "PASS" : "FAIL",
                evidence: JSON.stringify({
                    guessStatuses,
                    cross: crossRes.status,
                    wrongKey: sameTenantOtherKeyRes.status,
                    capStatus,
                }),
            });
            assert.equal(pass, true);
        } finally {
            for (const s of extraStreams) s.close();
            await new Promise((r) => setTimeout(r, 150));
        }
    });

    const runSlowSseReaper = process.env.ADVERSARIAL_SLOW === "true";

    it(
        "reaps idle SSE sessions after SSE_SESSION_IDLE_MS + 60s reaper sweep interval",
        {
            skip: !runSlowSseReaper
                ? "Slow test (71s idle-reaper wait); set ADVERSARIAL_SLOW=true to run"
                : false,
        },
        async () => {
            const idleStream = await openSseStream(srv.baseUrl, keyB);
            try {
                const beforeReap = await fetch(`${srv.baseUrl}/messages?sessionId=${idleStream.sessionId}`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json", Authorization: `Bearer ${keyB}` },
                    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
                });
                assert.ok(beforeReap.status === 200 || beforeReap.status === 202);

                // Reaper runs every 60,000ms and checks (now - lastActivityAt > 10,000ms).
                // Do NOT send POST /messages while waiting because POST /messages refreshes lastActivityAt!
                await new Promise((r) => setTimeout(r, 71_000));
                const probe = await fetch(`${srv.baseUrl}/messages?sessionId=${idleStream.sessionId}`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json", Authorization: `Bearer ${keyB}` },
                    body: JSON.stringify({ jsonrpc: "2.0", id: 99, method: "tools/list" }),
                });
                const reapedStatus = probe.status;
                const pass = reapedStatus === 404;
                recordAdversarialResult({
                    suite: "06-sse",
                    id: "SSE-IDLE-REAPER",
                    caseName:
                        "Idle SSE session reaped automatically without client close (SSE_SESSION_IDLE_MS=10000)",
                    expected: "POST /messages returns 404 after idle timeout + 60s reaper tick",
                    observed: `beforeReap=${beforeReap.status}, afterWait=${reapedStatus}`,
                    status: pass ? "PASS" : "FAIL",
                    evidence: `sessionId=${idleStream.sessionId}, reapedStatus=${reapedStatus}`,
                });
                assert.equal(pass, true);
            } finally {
                idleStream.close();
            }
        }
    );
});
