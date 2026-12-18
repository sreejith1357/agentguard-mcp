/**
 * AgentGuard MCP — Clean Tarball Real-Client End-to-End Tests
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { runRealClientE2e } from "../scripts/real-client-e2e.mjs";

describe("Real-Client E2E (Packed Tarball + npx bin + Official MCP SDK)", () => {
    it("installs packed tarball cleanly and executes tools over stdio and Streamable HTTP", async () => {
        const res = await runRealClientE2e();
        assert.equal(res.stdioToolCount, 12);
    });
});
