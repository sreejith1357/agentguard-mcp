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

const APPROVED_EXPRESSIONS = new Set([
    "rate(agentguard_mcp_calls_total[5m])",
    'agentguard_mcp_response_time_ms{quantile="0.5"}',
    'agentguard_mcp_response_time_ms{quantile="0.95"}',
    'agentguard_mcp_response_time_ms{quantile="0.99"}',
    'sum(agentguard_circuits_total{state="CLOSED"}) or vector(0)',
    'sum(agentguard_circuits_total{state="HALF_OPEN"}) or vector(0)',
    'sum(agentguard_circuits_total{state="OPEN"}) or vector(0)',
    "rate(agentguard_call_log_failures_total[5m])",
    "agentguard_mcp_server_pool_available",
    "agentguard_uptime_seconds",
]);

const VALID_QUANTILES = new Set(["0.5", "0.95", "0.99"]);
const VALID_CIRCUIT_STATES = new Set(["CLOSED", "HALF_OPEN", "OPEN"]);

function hasBalancedDelimiters(expr: string): boolean {
    const pairs: Record<string, string> = { "(": ")", "[": "]", "{": "}" };
    const closers = new Set(Object.values(pairs));
    const stack: string[] = [];
    let inQuotes = false;

    for (let i = 0; i < expr.length; i += 1) {
        const ch = expr[i];
        if (ch === '"' && expr[i - 1] !== "\\") {
            inQuotes = !inQuotes;
            continue;
        }
        if (inQuotes) continue;
        if (ch in pairs) {
            stack.push(pairs[ch]);
        } else if (closers.has(ch)) {
            if (stack.pop() !== ch) return false;
        }
    }
    return !inQuotes && stack.length === 0;
}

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

test("Grafana dashboard JSON is valid, binds DS_PROMETHEUS, and uses valid approved PromQL queries", () => {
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
            assert.ok(
                hasBalancedDelimiters(target.expr),
                `Malformed PromQL delimiters in expr: ${target.expr}`
            );
            assert.ok(
                APPROVED_EXPRESSIONS.has(target.expr),
                `Unexpected or unapproved PromQL expr: ${target.expr}`
            );
            allExprs.push(target.expr);

            const metricMatches = target.expr.match(/agentguard_[a-z0-9_]+/g) ?? [];
            assert.ok(metricMatches.length > 0, `Expected agentguard_* metric in expr: ${target.expr}`);
            for (const metric of metricMatches) {
                assert.ok(EXPORTED_METRICS.has(metric), `Unknown AgentGuard metric '${metric}' in dashboard`);
            }

            for (const m of target.expr.matchAll(/quantile="([^"]+)"/g)) {
                assert.ok(
                    VALID_QUANTILES.has(m[1]),
                    `Unsupported quantile '${m[1]}' in expr: ${target.expr}`
                );
            }
            for (const m of target.expr.matchAll(/state="([^"]+)"/g)) {
                assert.ok(
                    VALID_CIRCUIT_STATES.has(m[1]),
                    `Unsupported circuit state '${m[1]}' in expr: ${target.expr}`
                );
            }
        }
    }

    assert.ok(
        allExprs.includes('sum(agentguard_circuits_total{state="OPEN"}) or vector(0)'),
        "OPEN circuit panel query must aggregate with sum(...) and fall back to vector(0)"
    );
    assert.doesNotMatch(raw, /Bearer\s+[A-Za-z0-9._-]+|ag_live_|AGENTGUARD_ADMIN_KEY=/);
});
