#!/usr/bin/env node
/* global process, console, Buffer */
/**
 * Copyright 2026 Sreejith
 * SPDX-License-Identifier: Apache-2.0
 *
 * Minimal AgentGuard MCP `v2` webhook receiver with replay-window and event-id deduplication.
 *
 * Usage:
 *   WEBHOOK_SECRET=whsec_... PORT=4000 node examples/webhook_receiver.mjs
 */
import crypto from "node:crypto";
import http from "node:http";

const PORT = Number.parseInt(process.env.PORT || "4000", 10);
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || "";
const TOLERANCE_SEC = 300;
const seenEventIds = new Set();

function verifyV2Header(rawBody, sigHeader, secret) {
    if (!sigHeader || !secret) return false;
    const parts = Object.fromEntries(
        sigHeader.split(",").map((kv) => {
            const idx = kv.indexOf("=");
            return idx > 0 ? [kv.slice(0, idx).trim(), kv.slice(idx + 1).trim()] : ["", ""];
        })
    );
    const ts = Number.parseInt(parts.t || "", 10);
    const v2Sig = parts.v2 || "";
    if (!Number.isFinite(ts) || !/^[0-9a-f]{64}$/i.test(v2Sig)) return false;

    const nowSec = Math.floor(Date.now() / 1000);
    if (Math.abs(nowSec - ts) > TOLERANCE_SEC) return false;

    const expectedHex = crypto.createHmac("sha256", secret).update(`${ts}.${rawBody}`).digest("hex");
    return crypto.timingSafeEqual(Buffer.from(expectedHex, "hex"), Buffer.from(v2Sig.toLowerCase(), "hex"));
}

const server = http.createServer((req, res) => {
    if (req.method !== "POST") {
        res.writeHead(405).end("Method Not Allowed");
        return;
    }
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
        const rawBody = Buffer.concat(chunks).toString("utf8");
        const sigHeader = String(req.headers["x-agentguard-signature"] || "");
        const eventId = String(req.headers["x-agentguard-event-id"] || "");

        if (!verifyV2Header(rawBody, sigHeader, WEBHOOK_SECRET)) {
            res.writeHead(401, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Invalid v2 webhook signature" }));
            return;
        }
        if (eventId && seenEventIds.has(eventId)) {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ deduplicated: true, eventId }));
            return;
        }
        if (eventId) {
            seenEventIds.add(eventId);
            if (seenEventIds.size > 10_000) seenEventIds.clear();
        }
        const event = JSON.parse(rawBody);
        console.log("[webhook_receiver] Verified v2 event:", eventId || event.event_id, event.event);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
    });
});

server.listen(PORT, "127.0.0.1", () => {
    console.log(`[webhook_receiver] Listening on http://127.0.0.1:${PORT}/webhook`);
});
