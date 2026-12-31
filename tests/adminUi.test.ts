// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP — Unit Tests: Admin Console Frontend (`public/admin.js`)
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

interface MockClassList {
    add(cls: string): void;
    remove(cls: string): void;
    contains(cls: string): boolean;
}

interface MockElement {
    id: string;
    value: string;
    innerHTML: string;
    innerText: string;
    textContent: string;
    classList: MockClassList;
    addEventListener(event: string, fn: (...args: unknown[]) => void): void;
}

function createMockElement(id: string): MockElement {
    const classes = new Set<string>(id === "errorAlert" || id === "authModal" ? ["hidden"] : []);
    return {
        id,
        value: "",
        innerHTML: "",
        innerText: "",
        textContent: "",
        classList: {
            add(cls: string) {
                classes.add(cls);
            },
            remove(cls: string) {
                classes.delete(cls);
            },
            contains(cls: string) {
                return classes.has(cls);
            },
        },
        addEventListener() {
            // no-op for unit harness
        },
    };
}

function loadAdminSandbox(fetchImpl: (...args: unknown[]) => Promise<unknown>) {
    const code = fs.readFileSync(path.resolve("public/admin.js"), "utf8");
    const elements = new Map<string, MockElement>();
    const listeners = new Map<string, ((...args: unknown[]) => void)[]>();
    const storage = new Map<string, string>();

    const getEl = (id: string): MockElement => {
        let el = elements.get(id);
        if (!el) {
            el = createMockElement(id);
            elements.set(id, el);
        }
        return el;
    };

    const documentMock = {
        getElementById: getEl,
        querySelectorAll: () => [],
        addEventListener(event: string, fn: (...args: unknown[]) => void) {
            const arr = listeners.get(event) ?? [];
            arr.push(fn);
            listeners.set(event, arr);
        },
    };

    const context: Record<string, unknown> = {
        window: { location: { origin: "http://127.0.0.1:3000" } },
        document: documentMock,
        sessionStorage: {
            getItem: (k: string) => storage.get(k) ?? null,
            setItem: (k: string, v: string) => storage.set(k, v),
            removeItem: (k: string) => storage.delete(k),
        },
        fetch: fetchImpl,
        alert: () => {},
        confirm: () => true,
        encodeURIComponent,
        decodeURIComponent,
        Promise,
        Set,
        Map,
        Array,
        Object,
        Number,
        String,
        Date,
        JSON,
        Error,
        console,
        setInterval: () => 0,
        setTimeout: () => 0,
    };

    vm.createContext(context);
    vm.runInContext(code, context);

    return {
        context,
        getEl,
        listeners,
        fetchData: context.fetchData as () => Promise<void>,
        renderKeysTable: context.renderKeysTable as (list: unknown[]) => void,
        renderTenantsTable: context.renderTenantsTable as (
            list: unknown[],
            usageMap?: Record<string, unknown>
        ) => void,
        handleResetCircuit: context.handleResetCircuit as (
            name: string,
            tenantId: string,
            projectId: string
        ) => Promise<void>,
    };
}

describe("Admin Console UI (public/admin.js)", () => {
    it("marks status Disconnected and shows errorAlert when backend is unreachable", async () => {
        const sandbox = loadAdminSandbox(async () => {
            throw new TypeError("Failed to fetch");
        });

        await sandbox.fetchData();

        const indicator = sandbox.getEl("syncIndicator").textContent;
        const alertBox = sandbox.getEl("errorAlert");
        assert.ok(
            indicator.includes("Disconnected"),
            `Expected Disconnected status when offline, got "${indicator}"`
        );
        assert.equal(
            alertBox.classList.contains("hidden"),
            false,
            "Expected #errorAlert to be visible when offline"
        );
    });

    it("does not display Live status when all admin API responses fail with non-401 HTTP errors", async () => {
        const sandbox = loadAdminSandbox(async () => ({
            ok: false,
            status: 500,
            statusText: "Internal Server Error",
            json: async () => ({ error: "server failure" }),
        }));

        await sandbox.fetchData();

        const indicator = sandbox.getEl("syncIndicator").textContent;
        const alertBox = sandbox.getEl("errorAlert");
        assert.equal(
            indicator.includes("Live"),
            false,
            `Should not show Live status on HTTP 500 failures, got "${indicator}"`
        );
        assert.equal(
            alertBox.classList.contains("hidden"),
            false,
            "Expected #errorAlert to be visible on HTTP 500 failures"
        );
    });

    it("renders empty scopes [] as No access instead of All tools and escapes XSS in key/tenant tables", () => {
        const sandbox = loadAdminSandbox(async () => ({ ok: true, status: 200, json: async () => ({}) }));

        sandbox.renderKeysTable([
            {
                id: "k1",
                prefix: "ag_empty",
                name: "empty-scopes-key",
                tenant_id: "t1",
                scopes: [],
                created_at: "2026-12-23T00:00:00.000Z",
                last_used_at: null,
            },
            {
                id: "k2",
                prefix: "ag_all",
                name: "unrestricted-key",
                tenant_id: "t1",
                scopes: null,
                created_at: "2026-12-23T00:00:00.000Z",
                last_used_at: null,
            },
        ]);

        const keysHtml = sandbox.getEl("apiKeysTableBody").innerHTML;
        assert.ok(keysHtml.includes("No access"), "Empty scopes array [] must render 'No access'");
        assert.ok(keysHtml.includes("All tools"), "Unrestricted null scopes must render 'All tools'");

        sandbox.renderTenantsTable(
            [
                {
                    tenant_id: "xss-probe",
                    name: '<img src=x onerror="window.__ag_xss=1">',
                    plan: "pro",
                    status: "active",
                    monthly_quota: 1000,
                    notes: "",
                },
            ],
            {}
        );

        const tenantsHtml = sandbox.getEl("tenantsTableBody").innerHTML;
        assert.equal(tenantsHtml.includes("<img"), false, "Raw HTML tags must be escaped in tenant table");
        assert.ok(tenantsHtml.includes("&lt;img"), "Expected escaped &lt;img entity in tenant table");
    });

    it("URL-encodes circuitName inside handleResetCircuit when called directly", async () => {
        const requestedUrls: string[] = [];
        const sandbox = loadAdminSandbox(async (url: unknown) => {
            requestedUrls.push(String(url));
            return { ok: true, status: 200, json: async () => ({}) };
        });

        await sandbox.handleResetCircuit("acme/prod/payments", "t1", "p1");
        assert.ok(
            requestedUrls.some((u) => u.endsWith("/admin/circuits/acme%2Fprod%2Fpayments/reset")),
            `Expected URL-encoded circuit path, got: ${requestedUrls.join(", ")}`
        );
    });

    it("exports the filtered audit rows as CSV without formulas, and as unchanged JSON", async () => {
        const files: { name: string; type: string; text: string }[] = [];
        const logs = [
            {
                created_at: "2026-12-30T10:00:00.000Z",
                action: "KEY_REVOKED",
                tenant_id: "acme",
                details: '=HYPERLINK("https://example.com","open"), first\nsecond',
                ip_address: "127.0.0.1",
            },
            {
                created_at: "2026-12-30T11:00:00.000Z",
                action: "KEY_REVOKED",
                tenant_id: "@acme",
                details: null,
            },
            { created_at: "2026-12-30T12:00:00.000Z", action: "TENANT_CREATED", tenant_id: "globex" },
        ];
        const sandbox = loadAdminSandbox(async (url: unknown) => ({
            ok: true,
            status: 200,
            json: async () =>
                String(url).endsWith("/admin/audit-logs")
                    ? { audit_logs: logs }
                    : { calls_by_tool: [{ tool_name: "-cmd", count: 3 }] },
        }));
        let content = { type: "", text: "" };
        Object.assign(sandbox.context, {
            Blob: function (parts: string[], options: { type: string }) {
                content = { type: options.type, text: parts.join("") };
            },
            URL: { createObjectURL: () => "blob:test", revokeObjectURL: () => {} },
        });
        (sandbox.context.document as Record<string, unknown>).createElement = () => ({
            download: "",
            click() {
                files.push({ name: this.download, ...content });
            },
        });
        const exportTable = sandbox.context.exportTable as (table: string, format: string) => void;

        sandbox.getEl("searchAuditInput").value = "key_revoked";
        await sandbox.fetchData();
        assert.equal(sandbox.getEl("auditTableBody").innerHTML.includes("globex"), false);

        exportTable("audit", "csv");
        exportTable("audit", "json");
        exportTable("usage", "csv");

        assert.match(files[0].name, /^agentguard-audit-\d{4}-\d{2}-\d{2}\.csv$/);
        assert.equal(
            files[0].text,
            "\uFEFFcreated_at,action,tenant_id,details,ip_address\r\n" +
                "2026-12-30T10:00:00.000Z,KEY_REVOKED,acme," +
                '"\'=HYPERLINK(""https://example.com"",""open""), first\nsecond",127.0.0.1\r\n' +
                "2026-12-30T11:00:00.000Z,KEY_REVOKED,'@acme,,\r\n"
        );
        assert.match(files[1].name, /\.json$/);
        assert.deepEqual(JSON.parse(files[1].text), logs.slice(0, 2));
        assert.equal(files[2].text, "\uFEFFtool_name,count\r\n'-cmd,3\r\n");
    });

    it("filters the audit table on every change of the search text, also without a key", () => {
        const sandbox = loadAdminSandbox(async () => ({ ok: true, status: 200, json: async () => ({}) }));
        const search = sandbox.getEl("searchAuditInput");
        const handlers = new Map<string, (...args: unknown[]) => void>();
        search.addEventListener = (event, fn) => void handlers.set(event, fn);
        for (const fn of sandbox.listeners.get("DOMContentLoaded") ?? []) fn();
        vm.runInContext(
            'allAuditCache = [{ action: "A", tenant_id: "acme" }, { action: "B", tenant_id: "globex" }]',
            sandbox.context
        );

        search.value = "acme";
        handlers.get("input")?.();

        const html = sandbox.getEl("auditTableBody").innerHTML;
        assert.ok(html.includes("acme"));
        assert.equal(html.includes("globex"), false);
    });

    it("has export buttons for both tables and no inline scripts or event handlers", () => {
        const html = fs.readFileSync(path.resolve("public/admin.html"), "utf8");
        for (const table of ["usage", "audit"]) {
            for (const format of ["csv", "json"]) {
                assert.ok(
                    html.includes(`data-action="export" data-table="${table}" data-format="${format}"`)
                );
            }
        }
        assert.doesNotMatch(html, /<[^>]*\son\w+\s*=/i);
        assert.doesNotMatch(html, /<script(?![^>]*\ssrc=)/i);
    });
});
