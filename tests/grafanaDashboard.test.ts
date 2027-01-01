import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const DASHBOARD_PATH = path.resolve("deploy/grafana/agentguard-dashboard.json");

const EXPORTED_METRICS = new Set([
    "agentguard_uptime_seconds",
    "agentguard_mcp_calls_total",
    "agentguard_call_log_failures_total",
    "agentguard_mcp_response_time_ms",
    "agentguard_mcp_tool_calls_total",
    "agentguard_circuits_total",
    "agentguard_mcp_server_creations_total",
    "agentguard_mcp_server_reuses_total",
    "agentguard_mcp_server_pool_available",
]);

interface DashboardTarget {
    datasource?: { type?: string; uid?: string };
    expr?: string;
}

interface DashboardPanel {
    id: number;
    title: string;
    datasource?: { type?: string; uid?: string };
    targets?: DashboardTarget[];
}

interface DashboardJson {
    __inputs?: Array<{ name?: string; type?: string; pluginId?: string }>;
    panels?: DashboardPanel[];
}

test("Grafana dashboard JSON is valid, binds DS_PROMETHEUS, and queries only exported metrics", () => {
    const raw = fs.readFileSync(DASHBOARD_PATH, "utf8");
    const dashboard = JSON.parse(raw) as DashboardJson;

    assert.ok(Array.isArray(dashboard.__inputs), "Dashboard must declare __inputs");
    const promInput = dashboard.__inputs.find(
        (i) => i.name === "DS_PROMETHEUS" && i.pluginId === "prometheus"
    );
    assert.ok(promInput, "Dashboard must define DS_PROMETHEUS input");

    assert.ok(Array.isArray(dashboard.panels) && dashboard.panels.length >= 5);
    const allExprs: string[] = [];

    for (const panel of dashboard.panels) {
        assert.equal(
            panel.datasource?.uid,
            "${DS_PROMETHEUS}",
            `Panel '${panel.title}' must bind to \${DS_PROMETHEUS}`
        );
        assert.ok(Array.isArray(panel.targets) && panel.targets.length > 0);
        for (const target of panel.targets) {
            assert.equal(
                target.datasource?.uid,
                "${DS_PROMETHEUS}",
                `Target in panel '${panel.title}' must bind to \${DS_PROMETHEUS}`
            );
            assert.ok(typeof target.expr === "string" && target.expr.length > 0);
            allExprs.push(target.expr);

            const metricMatches = target.expr.match(/agentguard_[a-z0-9_]+/g) ?? [];
            assert.ok(metricMatches.length > 0, `Expected agentguard_* metric in expr: ${target.expr}`);
            for (const metric of metricMatches) {
                assert.ok(EXPORTED_METRICS.has(metric), `Unknown AgentGuard metric '${metric}' in dashboard`);
            }
        }
    }

    assert.ok(
        allExprs.some((expr) => expr.includes('state="OPEN"') && expr.includes("vector(0)")),
        "OPEN circuit panel query must fall back to vector(0) when zero OPEN circuits remain"
    );
    assert.doesNotMatch(raw, /Bearer\s+[A-Za-z0-9._-]+|ag_live_|AGENTGUARD_ADMIN_KEY=/);
});
