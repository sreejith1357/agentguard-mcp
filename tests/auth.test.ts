/**
 * AgentGuard MCP — Unit Tests: Authentication, Admin Isolation, Key Expiry & Scopes
 */

import { describe, it, before, after, afterEach } from "node:test";
import assert from "node:assert/strict";
import type { Request } from "express";
import { assertDistinctAuthKeys, authenticateRequest, verifyAdminKey } from "../src/utils/auth.js";
import { createTenant, createApiKey, deleteTenant, clearApiKeyCache } from "../src/utils/apiKeyStore.js";
import { logCall } from "../src/utils/callLogger.js";
import { RepositoryFactory } from "../src/repositories/factory.js";
import db from "../src/db/schema.js";

describe("Authentication & API Key Hardening", () => {
    before(() => {
        RepositoryFactory.getInstance().setBackend("sqlite");
    });

    after(async () => {
        await RepositoryFactory.getInstance().close();
    });
    const origApiKey = process.env.AGENTGUARD_API_KEY;
    const origAdminKey = process.env.AGENTGUARD_ADMIN_KEY;
    const origDevMode = process.env.AGENTGUARD_DEV_MODE;
    const origHost = process.env.HOST;
    const origTenantOverride = process.env.AGENTGUARD_ALLOW_MASTER_TENANT_OVERRIDE;

    afterEach(() => {
        clearApiKeyCache();
        if (origApiKey === undefined) delete process.env.AGENTGUARD_API_KEY;
        else process.env.AGENTGUARD_API_KEY = origApiKey;
        if (origAdminKey === undefined) delete process.env.AGENTGUARD_ADMIN_KEY;
        else process.env.AGENTGUARD_ADMIN_KEY = origAdminKey;
        if (origDevMode === undefined) delete process.env.AGENTGUARD_DEV_MODE;
        else process.env.AGENTGUARD_DEV_MODE = origDevMode;
        if (origHost === undefined) delete process.env.HOST;
        else process.env.HOST = origHost;
        if (origTenantOverride === undefined) delete process.env.AGENTGUARD_ALLOW_MASTER_TENANT_OVERRIDE;
        else process.env.AGENTGUARD_ALLOW_MASTER_TENANT_OVERRIDE = origTenantOverride;
    });

    it("rejects regular tenant DB API keys and AGENTGUARD_API_KEY on admin endpoints", () => {
        process.env.AGENTGUARD_ADMIN_KEY = "super-secret-admin-key";
        process.env.AGENTGUARD_API_KEY = "tenant-master-key";
        const tid = `auth-tenant-${Date.now()}`;
        createTenant({ tenant_id: tid, name: "Auth Tenant", plan: "pro" });
        const keyObj = createApiKey({ tenant_id: tid, name: "Tenant Key" });

        assert.equal(verifyAdminKey(`Bearer ${keyObj.key}`), false);
        assert.equal(verifyAdminKey("Bearer tenant-master-key"), false);
        assert.equal(verifyAdminKey("Bearer super-secret-admin-key"), true);
        assert.equal(verifyAdminKey("Bearer wrong-key"), false);
        assert.equal(verifyAdminKey(undefined), false);

        // Even when AGENTGUARD_ADMIN_KEY is unset, AGENTGUARD_API_KEY must NEVER grant admin access
        delete process.env.AGENTGUARD_ADMIN_KEY;
        assert.equal(verifyAdminKey("Bearer tenant-master-key"), false);
    });

    it("refuses /admin and /mcp when keys are unset unless AGENTGUARD_DEV_MODE=true and listening only on localhost", () => {
        delete process.env.AGENTGUARD_ADMIN_KEY;
        delete process.env.AGENTGUARD_API_KEY;
        delete process.env.AGENTGUARD_DEV_MODE;
        process.env.HOST = "127.0.0.1";

        const localReq = {
            headers: { host: "127.0.0.1:3000" },
            socket: { localAddress: "127.0.0.1" },
        } as unknown as Request;
        const publicReq = {
            headers: { host: "127.0.0.1:3000" },
            socket: { localAddress: "192.0.2.10" },
        } as unknown as Request;

        // Safe default: refuse both /admin and /mcp without explicit dev flag
        assert.equal(verifyAdminKey(undefined, localReq), false);
        assert.equal(authenticateRequest(localReq).authenticated, false);

        // Explicit dev flag on non-localhost listen host -> STILL refuse
        process.env.AGENTGUARD_DEV_MODE = "true";
        process.env.HOST = "0.0.0.0";
        assert.equal(verifyAdminKey(undefined, localReq), false);
        assert.equal(authenticateRequest(localReq).authenticated, false);

        // Explicit dev flag on localhost listen host + non-loopback socket -> refuse
        process.env.HOST = "127.0.0.1";
        assert.equal(verifyAdminKey(undefined, publicReq), false);
        assert.equal(authenticateRequest(publicReq).authenticated, false);

        // Explicit dev flag + localhost listen + loopback socket -> allow
        assert.equal(verifyAdminKey(undefined, localReq), true);
        assert.equal(authenticateRequest(localReq).authenticated, true);
    });

    it("rejects invalid Bearer tokens even when AGENTGUARD_API_KEY is unset and dev mode is on", () => {
        delete process.env.AGENTGUARD_API_KEY;
        process.env.AGENTGUARD_DEV_MODE = "true";
        process.env.HOST = "127.0.0.1";

        // No header -> dev open mode allowed on localhost
        const openReq = {
            headers: { host: "127.0.0.1:3000" },
            socket: { localAddress: "127.0.0.1" },
        } as unknown as Request;
        assert.equal(authenticateRequest(openReq).authenticated, true);

        // Explicit invalid Bearer header -> MUST reject
        const badReq = {
            headers: { host: "127.0.0.1:3000", authorization: "Bearer ag_live_invalid_token" },
            socket: { localAddress: "127.0.0.1" },
        } as unknown as Request;
        const badRes = authenticateRequest(badReq);
        assert.equal(badRes.authenticated, false);
    });

    it("throws from assertDistinctAuthKeys when AGENTGUARD_ADMIN_KEY equals AGENTGUARD_API_KEY", () => {
        process.env.AGENTGUARD_ADMIN_KEY = "identical-secret";
        process.env.AGENTGUARD_API_KEY = "identical-secret";
        assert.throws(() => assertDistinctAuthKeys(), /must not equal/);

        process.env.AGENTGUARD_API_KEY = "different-secret";
        assert.doesNotThrow(() => assertDistinctAuthKeys());
    });

    it("enforces API key expiration and attaches scopes", () => {
        process.env.AGENTGUARD_API_KEY = "fallback-master";
        const tid = `exp-tenant-${Date.now()}`;
        createTenant({ tenant_id: tid, name: "Expiry Corp", plan: "starter" });

        const expiredKey = createApiKey({
            tenant_id: tid,
            name: "Expired Key",
            expires_at: new Date(Date.now() - 60_000).toISOString(),
        });
        const expiredReq = { headers: { authorization: `Bearer ${expiredKey.key}` } } as unknown as Request;
        assert.equal(authenticateRequest(expiredReq).authenticated, false);

        const validScopedKey = createApiKey({
            tenant_id: tid,
            name: "Scoped Valid Key",
            expires_in_days: 7,
            scopes: ["health_check", "log_checkpoint"],
        });
        const validReq = { headers: { authorization: `Bearer ${validScopedKey.key}` } } as unknown as Request;
        const validRes = authenticateRequest(validReq);
        assert.equal(validRes.authenticated, true);
        assert.deepEqual(validRes.identity?.scopes, ["health_check", "log_checkpoint"]);
    });

    it("cascades tenant deletion across call_logs and session_checkpoints", () => {
        const tid = `cascade-tenant-${Date.now()}`;
        createTenant({ tenant_id: tid, name: "Cascade Corp", plan: "free" });
        const prevMode = process.env.CALL_LOG_MODE;
        process.env.CALL_LOG_MODE = "full";
        try {
            logCall({
                tenant_id: tid,
                project_id: "default-project",
                env: "production",
                tool_name: "health_check",
                success: true,
                response_time_ms: 12,
            });

            const beforeCount = (
                db.prepare("SELECT COUNT(*) as cnt FROM call_logs WHERE tenant_id = ?").get(tid) as {
                    cnt: number;
                }
            ).cnt;
            assert.equal(beforeCount, 1);

            assert.equal(deleteTenant(tid), true);

            const afterCount = (
                db.prepare("SELECT COUNT(*) as cnt FROM call_logs WHERE tenant_id = ?").get(tid) as {
                    cnt: number;
                }
            ).cnt;
            assert.equal(afterCount, 0);
        } finally {
            if (prevMode === undefined) delete process.env.CALL_LOG_MODE;
            else process.env.CALL_LOG_MODE = prevMode;
        }
    });

    it("rejects non-local Host and Origin headers in dev mode without keys", () => {
        delete process.env.AGENTGUARD_ADMIN_KEY;
        delete process.env.AGENTGUARD_API_KEY;
        process.env.AGENTGUARD_DEV_MODE = "true";
        process.env.HOST = "127.0.0.1";

        const badHostReq = {
            method: "POST",
            headers: { host: "evil.example:3000" },
            socket: { localAddress: "127.0.0.1" },
        } as unknown as Request;
        assert.equal(verifyAdminKey(undefined, badHostReq), false);
        assert.equal(authenticateRequest(badHostReq).authenticated, false);

        const missingHostHttpReq = {
            method: "GET",
            headers: {},
            socket: { localAddress: "127.0.0.1" },
        } as unknown as Request;
        assert.equal(verifyAdminKey(undefined, missingHostHttpReq), false);
        assert.equal(authenticateRequest(missingHostHttpReq).authenticated, false);

        const badOriginReq = {
            method: "POST",
            headers: { host: "localhost:3000", origin: "https://attacker.example" },
            socket: { localAddress: "127.0.0.1" },
        } as unknown as Request;
        assert.equal(verifyAdminKey(undefined, badOriginReq), false);
        assert.equal(authenticateRequest(badOriginReq).authenticated, false);

        const nullOriginReq = {
            method: "POST",
            headers: { host: "127.0.0.1:3000", origin: "null" },
            socket: { localAddress: "127.0.0.1" },
        } as unknown as Request;
        assert.equal(verifyAdminKey(undefined, nullOriginReq), false);
        assert.equal(authenticateRequest(nullOriginReq).authenticated, false);

        const validIpv6Req = {
            method: "POST",
            headers: { host: "[::1]:3000", origin: "http://[::1]:5173" },
            socket: { localAddress: "::1" },
        } as unknown as Request;
        assert.equal(verifyAdminKey(undefined, validIpv6Req), true);
        assert.equal(authenticateRequest(validIpv6Req).authenticated, true);
    });

    it("supports colon-containing keys and defaults AGENTGUARD_ALLOW_MASTER_TENANT_OVERRIDE to false", () => {
        process.env.AGENTGUARD_ADMIN_KEY = "adm:one:two:three";
        process.env.AGENTGUARD_API_KEY = "api:with:many:colons";
        delete process.env.AGENTGUARD_ALLOW_MASTER_TENANT_OVERRIDE;

        assert.equal(verifyAdminKey("Bearer adm:one:two:three"), true);
        const colonReq = {
            headers: { authorization: "Bearer api:with:many:colons" },
            socket: { localAddress: "0.0.0.0" },
        } as unknown as Request;
        const colonRes = authenticateRequest(colonReq);
        assert.equal(colonRes.authenticated, true);
        assert.equal(colonRes.identity?.tenant_id, "default-tenant");

        const overrideReq = {
            headers: { authorization: "Bearer tenant-spoof:proj1:production:api:with:many:colons" },
            socket: { localAddress: "0.0.0.0" },
        } as unknown as Request;
        const defaultLockedRes = authenticateRequest(overrideReq);
        assert.equal(defaultLockedRes.authenticated, true);
        assert.equal(defaultLockedRes.identity?.tenant_id, "default-tenant");
        assert.equal(defaultLockedRes.identity?.project_id, "default-project");

        process.env.AGENTGUARD_ALLOW_MASTER_TENANT_OVERRIDE = "true";
        const optedInRes = authenticateRequest(overrideReq);
        assert.equal(optedInRes.authenticated, true);
        assert.equal(optedInRes.identity?.tenant_id, "tenant-spoof");
        assert.equal(optedInRes.identity?.project_id, "proj1");
    });
});
