/**
 * AgentGuard MCP — Unit Tests: Circuit Breaker State Machine & Env Config
 */

import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { circuitBreakerTools } from "../src/tools/circuitBreaker.js";
import { tenantContextStorage } from "../src/utils/auth.js";
import {
    upsertCircuitAsync,
    getCircuitAsync,
    tryTransitionOpenToHalfOpenAsync,
} from "../src/utils/circuitStore.js";

const TEST_TENANT = {
    tenant_id: "default-tenant",
    project_id: "default-project",
    env: "development",
    rate_limit: 10000,
};

describe("Circuit Breaker State Machine & Configuration", () => {
    const origThresh = process.env.CIRCUIT_FAILURE_THRESHOLD;
    const origCooldown = process.env.CIRCUIT_COOLDOWN_SECONDS;
    const origSuccessThresh = process.env.CIRCUIT_SUCCESS_THRESHOLD;
    const origHalfOpenTimeout = process.env.CIRCUIT_HALF_OPEN_TIMEOUT_SECONDS;

    afterEach(() => {
        if (origThresh === undefined) delete process.env.CIRCUIT_FAILURE_THRESHOLD;
        else process.env.CIRCUIT_FAILURE_THRESHOLD = origThresh;
        if (origCooldown === undefined) delete process.env.CIRCUIT_COOLDOWN_SECONDS;
        else process.env.CIRCUIT_COOLDOWN_SECONDS = origCooldown;
        if (origSuccessThresh === undefined) delete process.env.CIRCUIT_SUCCESS_THRESHOLD;
        else process.env.CIRCUIT_SUCCESS_THRESHOLD = origSuccessThresh;
        if (origHalfOpenTimeout === undefined) delete process.env.CIRCUIT_HALF_OPEN_TIMEOUT_SECONDS;
        else process.env.CIRCUIT_HALF_OPEN_TIMEOUT_SECONDS = origHalfOpenTimeout;
    });

    function createToolCaller() {
        const handlers = new Map<string, (args: any) => Promise<any>>();
        const mockServer = {
            registerTool(name: string, _schema: any, fn: (args: any) => Promise<any>) {
                handlers.set(name, fn);
            },
        } as unknown as McpServer;
        circuitBreakerTools(mockServer);
        return async (name: string, args: any) =>
            tenantContextStorage.run(TEST_TENANT, async () => {
                const res = await handlers.get(name)!(args);
                return JSON.parse(res.content[0].text);
            });
    }

    it("reads CIRCUIT_FAILURE_THRESHOLD and transitions CLOSED -> OPEN -> HALF_OPEN -> CLOSED", async () =>
        tenantContextStorage.run(TEST_TENANT, async () => {
            process.env.CIRCUIT_FAILURE_THRESHOLD = "2";
            process.env.CIRCUIT_COOLDOWN_SECONDS = "10";
            const call = createToolCaller();
            const toolName = `cb_sm_${Date.now()}`;

            const r1 = await call("report_tool_result", {
                tool_name: toolName,
                success: false,
                error_message: "503 Service Unavailable",
                response_time_ms: 120,
            });
            assert.equal(r1.current_state, "CLOSED");
            assert.equal(r1.failure_threshold, 2);

            const r2 = await call("report_tool_result", {
                tool_name: toolName,
                success: false,
                error_message: "503 Service Unavailable",
                response_time_ms: 140,
            });
            assert.equal(r2.current_state, "OPEN");
            assert.equal(r2.action_taken, "circuit_opened");

            // Verify last_error & response_time_ms persisted
            const persisted = await getCircuitAsync(toolName);
            assert.equal(persisted?.last_error, "503 Service Unavailable");
            assert.equal(persisted?.last_response_time_ms, 140);

            // Simulate elapsed cooldown -> auto-transition to HALF_OPEN
            await upsertCircuitAsync(toolName, {
                opened_at: new Date(Date.now() - 15_000).toISOString(),
            });
            const stateHalf = await call("get_circuit_state", { tool_name: toolName, check_cooldown: true });
            assert.equal(stateHalf.state, "HALF_OPEN");

            // Probe success -> CLOSED
            const r3 = await call("report_tool_result", { tool_name: toolName, success: true });
            assert.equal(r3.current_state, "CLOSED");
            assert.equal(r3.action_taken, "circuit_closed");
        }));

    it("reopens stale HALF_OPEN probes after CIRCUIT_HALF_OPEN_TIMEOUT_SECONDS", async () =>
        tenantContextStorage.run(TEST_TENANT, async () => {
            process.env.CIRCUIT_HALF_OPEN_TIMEOUT_SECONDS = "5";
            const call = createToolCaller();
            const toolName = `cb_stale_ho_${Date.now()}`;

            await upsertCircuitAsync(toolName, {
                state: "HALF_OPEN",
                failure_count: 5,
                success_count: 3,
                half_opened_at: new Date(Date.now() - 20_000).toISOString(),
            });

            const state = await call("get_circuit_state", { tool_name: toolName, check_cooldown: true });
            assert.equal(state.state, "OPEN");
        }));

    it("preserves historical success_count on manual reset by default", async () =>
        tenantContextStorage.run(TEST_TENANT, async () => {
            const call = createToolCaller();
            const toolName = `cb_reset_${Date.now()}`;

            await upsertCircuitAsync(toolName, {
                state: "OPEN",
                failure_count: 5,
                success_count: 42,
            });

            const resetRes = await call("reset_circuit", {
                tool_name: toolName,
                reason: "Upstream recovered",
            });
            assert.equal(resetRes.reset, true);
            assert.equal(resetRes.current_state, "CLOSED");
            assert.equal(resetRes.success_count_preserved, 42);
        }));

    it("requires CIRCUIT_SUCCESS_THRESHOLD consecutive successes in HALF_OPEN even with prior success_count", async () =>
        tenantContextStorage.run(TEST_TENANT, async () => {
            process.env.CIRCUIT_SUCCESS_THRESHOLD = "3";
            const call = createToolCaller();
            const toolName = `cb_ho_multi_${Date.now()}`;

            await upsertCircuitAsync(toolName, {
                state: "HALF_OPEN",
                failure_count: 5,
                success_count: 100,
                half_open_success_count: 0,
                half_opened_at: new Date().toISOString(),
            });

            const s1 = await call("report_tool_result", { tool_name: toolName, success: true });
            assert.equal(s1.current_state, "HALF_OPEN");
            assert.equal(s1.action_taken, "half_open_probe_recorded");

            const s2 = await call("report_tool_result", { tool_name: toolName, success: true });
            assert.equal(s2.current_state, "HALF_OPEN");

            const s3 = await call("report_tool_result", { tool_name: toolName, success: true });
            assert.equal(s3.current_state, "CLOSED");
            assert.equal(s3.action_taken, "circuit_closed");
        }));

    it("does not skip or reset failure tracking when error_message contains SQL keywords", async () =>
        tenantContextStorage.run(TEST_TENANT, async () => {
            process.env.CIRCUIT_FAILURE_THRESHOLD = "2";
            const call = createToolCaller();
            const toolName = `cb_sql_err_${Date.now()}`;

            const f1 = await call("report_tool_result", {
                tool_name: toolName,
                success: false,
                error_message: "SQL syntax error near SELECT * FROM users",
            });
            assert.equal(f1.failure_count, 1);
            assert.equal(f1.current_state, "CLOSED");

            const f2 = await call("report_tool_result", {
                tool_name: toolName,
                success: false,
                error_message: "syntax error near WHERE",
            });
            assert.equal(f2.failure_count, 2);
            assert.equal(f2.current_state, "OPEN");
        }));

    it("elects only a single atomic HALF_OPEN probe under concurrent cooldown transitions", async () =>
        tenantContextStorage.run(TEST_TENANT, async () => {
            const toolName = `cb_atomic_probe_${Date.now()}`;
            const past = new Date(Date.now() - 120_000).toISOString();
            await upsertCircuitAsync(toolName, {
                state: "OPEN",
                failure_count: 5,
                opened_at: past,
            });

            const [t1, t2] = await Promise.all([
                tryTransitionOpenToHalfOpenAsync(toolName, 60),
                tryTransitionOpenToHalfOpenAsync(toolName, 60),
            ]);
            const transitionedCount = [t1.transitioned, t2.transitioned].filter(Boolean).length;
            assert.equal(transitionedCount, 1);
            const current = await getCircuitAsync(toolName);
            assert.equal(current?.state, "HALF_OPEN");
        }));

    it("persists reset_circuit reason to admin_audit_logs and supports read-only peek mode in get_circuit_state (check_cooldown=false never leases)", async () =>
        tenantContextStorage.run(TEST_TENANT, async () => {
            const fs = await import("node:fs");
            const dbMod: any = await import("../src/db/schema.js");
            const db = dbMod.default?.default ?? dbMod.default;
            process.env.CIRCUIT_FAILURE_THRESHOLD = "2";
            process.env.CIRCUIT_COOLDOWN_SECONDS = "10";

            const call = createToolCaller();
            const toolName = `cb_peek_audit_${Date.now()}`;
            await call("report_tool_result", { tool_name: toolName, success: false, error_message: "down" });
            await call("report_tool_result", { tool_name: toolName, success: false, error_message: "down" });

            // Fast-forward opened_at past cooldown
            await upsertCircuitAsync(toolName, {
                opened_at: new Date(Date.now() - 30_000).toISOString(),
            });

            // Read-only peek (check_cooldown: false) must NOT transition OPEN -> HALF_OPEN or lease
            const peek1 = await call("get_circuit_state", { tool_name: toolName, check_cooldown: false });
            assert.equal(peek1.state, "OPEN");
            assert.equal(peek1.read_only_peek, true);
            assert.equal(peek1.probe_leased, false);
            assert.equal((await getCircuitAsync(toolName))?.state, "OPEN");

            // Active check (check_cooldown: true) now transitions and leases
            const active = await call("get_circuit_state", { tool_name: toolName, check_cooldown: true });
            assert.equal(active.state, "HALF_OPEN");
            assert.equal(active.probe_leased, true);

            // Reset with explicit reason -> persisted to admin_audit_logs
            const resetReason = `Upstream payment gateway restored ${Date.now()}`;
            const resetRes = await call("reset_circuit", { tool_name: toolName, reason: resetReason });
            assert.equal(resetRes.reset, true);
            assert.equal(resetRes.reason, resetReason);

            const auditRow = db
                .prepare(
                    "SELECT action, tenant_id, details FROM admin_audit_logs WHERE action = 'RESET_CIRCUIT' AND details LIKE ? ORDER BY rowid DESC LIMIT 1"
                )
                .get(`%${toolName}%`) as { action: string; tenant_id: string; details: string } | undefined;
            assert.ok(auditRow, "Expected reset_circuit to persist an audit log row");
            assert.equal(auditRow.tenant_id, TEST_TENANT.tenant_id);
            assert.ok(
                auditRow.details.includes(resetReason),
                `Expected persisted audit details to include reason, got: ${auditRow.details}`
            );

            const readme = fs.readFileSync("README.md", "utf8");
            assert.match(readme, /check_cooldown.*false|read-only peek/i);
        }));
});
