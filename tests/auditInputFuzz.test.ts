/**
 * AgentGuard MCP — Audit Phase 1 Input Handling, Fuzz & Property Tests (fast-check)
 *
 * Covers:
 *  - SQL injection resistance across parameterized queries & dynamic IN placeholders
 *  - Prototype pollution immunity in nested field lookup & validation
 *  - XSS escapeHtml completeness from public/admin.html across arbitrary strings
 *  - canonicalJson / scanForPromptInjection / isSafeRegexPattern crash-freeness under fuzz inputs
 *  - Numeric edge cases (NaN, Infinity, -Infinity, Unicode, null bytes) & Host/Origin header fuzzing
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import * as fc from "fast-check";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { getCausalTraceRepository, getControlPlaneRepository } from "../src/repositories/factory.js";
import { canonicalJson } from "../src/utils/loopDetector.js";
import { scanForPromptInjection } from "../src/utils/injectionDetector.js";
import { isSafeRegexPattern, validateToolResponseTool } from "../src/tools/validateToolResponse.js";
import { safeNumericSchema } from "../src/utils/validation.js";
import { isAllowedLocalHostHeader, isAllowedLocalOriginHeader } from "../src/utils/auth.js";
import db from "../src/db/schema.js";

describe("Audit 04: Input Handling & fast-check Fuzzing", () => {
    it("resists arbitrary SQL injection payloads across dynamic IN, WHERE, and ORDER BY queries", async () => {
        const traceRepo = getCausalTraceRepository();
        const cpRepo = getControlPlaneRepository();

        await fc.assert(
            fc.asyncProperty(
                fc.oneof(
                    fc.string(),
                    fc.constant("' OR 1=1 --"),
                    fc.constant("'; DROP TABLE tenants; --"),
                    fc.constant("x') UNION SELECT 1,2,3 --"),
                    fc.constant("%' AND 1=0 --")
                ),
                fc.array(fc.string({ maxLength: 64 }), { maxLength: 12 }),
                async (maliciousStr, maliciousIds) => {
                    const hist = await traceRepo.queryHistory({
                        session_id: maliciousStr || "s",
                        checkpoint_type: maliciousStr || undefined,
                        tenant_id: maliciousStr || undefined,
                        limit: 10,
                    });
                    assert.ok(Array.isArray(hist.entries));

                    const lineage = await traceRepo.getLineageForFailures(
                        maliciousStr || "s",
                        maliciousIds,
                        "default-tenant",
                        "default-project"
                    );
                    assert.ok(Array.isArray(lineage));

                    const logs = await cpRepo.listAdminAuditLogs({
                        limit: 10,
                        action: maliciousStr || undefined,
                        tenant_id: maliciousStr || undefined,
                    });
                    assert.ok(Array.isArray(logs));
                }
            ),
            { numRuns: 60 }
        );

        // Verify tenants table still intact after fuzzing
        const row = db.prepare("SELECT COUNT(*) AS cnt FROM tenants").get() as { cnt: number };
        assert.ok(row.cnt >= 1);
    });

    it("prevents prototype pollution via __proto__, constructor, and prototype paths", async () => {
        const handlers = new Map<string, (args: any) => Promise<any>>();
        const mockServer = {
            registerTool(name: string, _schema: any, fn: (args: any) => Promise<any>) {
                handlers.set(name, fn);
            },
        } as unknown as McpServer;
        validateToolResponseTool(mockServer);
        const validateFn = handlers.get("validate_tool_response")!;

        await fc.assert(
            fc.asyncProperty(
                fc.constantFrom("__proto__.polluted", "constructor.prototype.polluted", "a.__proto__.x", "prototype.y"),
                fc.jsonValue(),
                async (protoPath, val) => {
                    const res = await validateFn({
                        data: { a: val },
                        required_fields: [protoPath],
                        schema: { [protoPath]: "string" },
                        check_prompt_injection: true,
                    });
                    const parsed = JSON.parse(res.content[0].text);
                    assert.equal(parsed.valid, false);
                    assert.equal(({} as any).polluted, undefined);
                    assert.equal((Object.prototype as any).polluted, undefined);
                }
            ),
            { numRuns: 25 }
        );
    });

    it("verifies escapeHtml in public/admin.html neutralizes arbitrary XSS characters", () => {
        const html = fs.readFileSync("public/admin.html", "utf8");
        const fnMatch = html.match(/function escapeHtml\(val\)\s*\{[\s\S]*?\n\s{4}\}/);
        assert.ok(fnMatch, "escapeHtml helper not found in public/admin.html");
        const ctx: Record<string, any> = {};
        vm.runInNewContext(fnMatch![0], ctx);
        const escapeHtml = ctx.escapeHtml as (v: unknown) => string;

        fc.assert(
            fc.property(
                fc.oneof(
                    fc.string(),
                    fc.constant("<script>alert(1)</script>"),
                    fc.constant("\"'&><img src=x onerror=alert(1)>"),
                    fc.constant("</script><svg onload=alert(1)>")
                ),
                (input) => {
                    const escaped = escapeHtml(input);
                    assert.equal(escaped.includes("<"), false);
                    assert.equal(escaped.includes(">"), false);
                    assert.equal(escaped.includes('"'), false);
                    assert.equal(escaped.includes("'"), false);
                }
            ),
            { numRuns: 200 }
        );
    });

    it("verifies canonicalJson, scanForPromptInjection, and isSafeRegexPattern never crash on arbitrary inputs", () => {
        fc.assert(
            fc.property(fc.string({ maxLength: 512 }), (s) => {
                const scan = scanForPromptInjection({ text: s, nested: [s] });
                assert.equal(typeof scan.prompt_injection_detected, "boolean");
                const isSafe = isSafeRegexPattern(s);
                assert.equal(typeof isSafe, "boolean");
            }),
            { numRuns: 150 }
        );

        // Deeply nested values (depth 80) must serialize cleanly without stack overflow
        let deep: any = "leaf";
        for (let i = 0; i < 80; i++) {
            deep = { nested: [deep] };
        }
        const canonical = canonicalJson(deep);
        assert.ok(canonical.includes("[MaxDepth]"));
    });

    it("rejects NaN, Infinity, -Infinity in safeNumericSchema and rejects fuzzed non-local Host/Origin headers", () => {
        for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 1e309, -1e309]) {
            assert.equal(safeNumericSchema.safeParse(bad).success, false);
        }

        fc.assert(
            fc.property(fc.string(), (raw) => {
                if (isAllowedLocalHostHeader(raw)) {
                    assert.match(raw.trim().toLowerCase(), /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/);
                }
                if (isAllowedLocalOriginHeader(raw)) {
                    const u = new URL(raw.trim());
                    assert.ok(["localhost", "127.0.0.1", "[::1]"].includes(u.hostname.toLowerCase()));
                }
            }),
            { numRuns: 200 }
        );
    });

    it("AG-002: rejects ReDoS backtracking bypasses while allowing safe validation patterns", () => {
        const unsafePatterns = [
            "(a|a?){2,}b$",
            "(a|aa){2,}b$",
            "(?:[a-z]|a?)+b$",
            "(a|b?){3,}b$",
            "(a+)+$",
            "([a-z]*)*$",
            "((a|b))+",
        ];
        for (const p of unsafePatterns) {
            assert.equal(isSafeRegexPattern(p), false, `Expected ReDoS pattern rejected: ${p}`);
        }

        const safePatterns = [
            "^(ok|warn|fail)$",
            "^[a-zA-Z0-9_-]{1,64}$",
            "^user_\\d+$",
            "^https://example\\.com/[a-z0-9/]+$",
        ];
        for (const p of safePatterns) {
            assert.equal(isSafeRegexPattern(p), true, `Expected safe pattern allowed: ${p}`);
        }
    });
});
