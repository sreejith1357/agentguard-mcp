/**
 * AgentGuard MCP — Audit Phase 1 Algorithm, State Machine & Graph Tests
 *
 * Covers:
 *  - EMA mean and variance comparison against Finch (2009) online EWMA reference
 *  - Zero-variance regime shift (Winsorization self-degradation), fractional [0,1] stddev=1.0 blind spot,
 *    tiny samples, NaN/Infinity/negative inputs, divide-by-zero z-score handling, concurrent SQLite writes
 *  - Circuit breaker full state machine under fake timers (CLOSED -> OPEN -> HALF_OPEN -> CLOSED,
 *    HALF_OPEN -> OPEN, stale HALF_OPEN recovery), concurrent probe behavior, restart persistence, reset races
 *  - Recursive CTE & causalChain graph: cycle termination, cross-tenant vs cross-session parent isolation,
 *    depth < 100 silent truncation & root inversion, MAX_GRAPH_NODES=2000 truncation (off-by-one 1999 nodes)
 *  - fast-check property-based tests for EMA and circuit transition invariants
 */

import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import * as fc from "fast-check";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import db from "../src/db/schema.js";
import { RepositoryFactory } from "../src/repositories/factory.js";
import { tenantContextStorage } from "../src/utils/auth.js";
import {
    computeNextBaselineRow,
    recordAndUpdateBaselineAtomicAsync,
    clearMetricCache,
} from "../src/utils/metricStore.js";
import {
    computeNextCircuitRow,
    upsertCircuitAsync,
    getCircuitAsync,
    clearCircuitCache,
} from "../src/utils/circuitStore.js";
import { safeNumericSchema } from "../src/utils/validation.js";
import { adaptiveBaselineTools } from "../src/tools/adaptiveBaseline.js";
import { detectAnomalyTool } from "../src/tools/detectAnomaly.js";
import { circuitBreakerTools } from "../src/tools/circuitBreaker.js";
import { causalChainTools } from "../src/tools/causalChain.js";
import { logCheckpointTool } from "../src/tools/logCheckpoint.js";
import { getCausalTraceRepository } from "../src/repositories/factory.js";

function createToolHarness() {
    const handlers = new Map<string, (args: Record<string, any>) => Promise<any>>();
    const mockServer = {
        registerTool(name: string, _cfg: unknown, fn: (args: Record<string, any>) => Promise<any>) {
            handlers.set(name, fn);
        },
        tool(name: string, _desc: string, _schema: unknown, fn: (args: Record<string, any>) => Promise<any>) {
            handlers.set(name, fn);
        },
    } as unknown as McpServer;

    adaptiveBaselineTools(mockServer);
    detectAnomalyTool(mockServer);
    circuitBreakerTools(mockServer);
    causalChainTools(mockServer);
    logCheckpointTool(mockServer);

    return {
        async call(name: string, args: Record<string, any>) {
            const fn = handlers.get(name);
            assert.ok(fn, `Missing registered tool: ${name}`);
            const res = await fn(args);
            const text = res?.content?.[0]?.text ?? "{}";
            return { raw: res, data: JSON.parse(text) };
        },
    };
}

function finchEwmaReference(
    values: number[],
    windowSize: number
): { mean: number; variance: number; stddev: number } {
    const alpha = 2 / (windowSize + 1);
    let mean = values[0];
    let variance = 0;
    for (let i = 1; i < values.length; i++) {
        const diff = values[i] - mean;
        const incr = alpha * diff;
        mean += incr;
        variance = (1 - alpha) * (variance + diff * incr);
    }
    return { mean, variance, stddev: Math.sqrt(variance) };
}

function withTenant<T>(tenantId: string, projectId: string, fn: () => Promise<T>): Promise<T> {
    db.prepare(
        "INSERT OR IGNORE INTO tenants (tenant_id, name, plan, monthly_quota, status, created_at) VALUES (?, ?, 'pro', 500000, 'active', ?)"
    ).run(tenantId, tenantId, new Date().toISOString());
    return tenantContextStorage.run(
        {
            tenant_id: tenantId,
            project_id: projectId,
            env: "development",
            rate_limit: 10000,
        },
        fn
    );
}

const TENANT_NS = `audit05-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

after(() => {
    clearMetricCache();
    clearCircuitCache();
    db.prepare("DELETE FROM metric_observations WHERE tenant_id LIKE ?").run(`${TENANT_NS}%`);
    db.prepare("DELETE FROM metric_baselines WHERE tenant_id LIKE ?").run(`${TENANT_NS}%`);
    db.prepare("DELETE FROM circuit_breakers WHERE tenant_id LIKE ?").run(`${TENANT_NS}%`);
    db.prepare("DELETE FROM session_checkpoints WHERE tenant_id LIKE ?").run(`${TENANT_NS}%`);
    db.prepare("DELETE FROM tenants WHERE tenant_id LIKE ?").run(`${TENANT_NS}%`);
});

describe("Audit 05: Adaptive Baseline & Anomaly Detection Algorithms", () => {
    before(() => {
        RepositoryFactory.getInstance().setBackend("sqlite");
    });

    after(async () => {
        await RepositoryFactory.getInstance().close();
    });
    it("AG-039: matches Finch EWMA mean and variance (with 1-alpha factor) exactly", () => {
        const windowSize = 20;
        const series = Array.from({ length: 40 }, (_, i) => 50 + Math.sin(i * 0.4) * 3);

        const ref = finchEwmaReference(series, windowSize);
        let row: any = undefined;
        for (const v of series) {
            const step = computeNextBaselineRow(row, {
                tenant_id: TENANT_NS,
                project_id: "p1",
                metricName: "ema_cmp",
                value: v,
                requestedWindowSize: windowSize,
                defaultWindowSize: 20,
                outlierSigmaFactor: 4.0,
                minActiveSamples: 50,
                staleDays: 7,
            });
            assert.equal(step.is_winsorized, false);
            row = step.row;
        }

        assert.ok(Math.abs(row.ema_mean - ref.mean) < 1e-12, "EMA mean should match Finch reference");
        assert.ok(
            Math.abs(row.ema_variance - ref.variance) < 1e-12,
            `EMA variance (${row.ema_variance}) should match Finch reference (${ref.variance})`
        );
    });

    it("AG-040: uses sliding-window outlier ratio so regime shifts recover and late outlier bursts still trigger degraded", async () => {
        const tools = createToolHarness();
        const tid = `${TENANT_NS}-baseline`;

        await withTenant(tid, "p1", async () => {
            // 1. Constant baseline -> transient regime shift temporarily degrades, then recovers once sliding window fills with normal points
            for (let i = 0; i < 5; i++) {
                await tools.call("record_observation", {
                    metric_name: "flat_shift",
                    value: 100,
                    window_size: 20,
                });
            }
            for (let i = 0; i < 6; i++) {
                await tools.call("record_observation", {
                    metric_name: "flat_shift",
                    value: 200,
                    window_size: 20,
                });
            }
            const base = (await tools.call("get_learned_baseline", { metric_name: "flat_shift" })).data;
            assert.equal(base.status, "degraded");
            assert.ok(base.winsorized_count >= 4);

            // Sustained post-shift observations dilute the sliding outlier window below 30%, restoring healthy status
            for (let i = 0; i < 10; i++) {
                await tools.call("record_observation", {
                    metric_name: "flat_shift",
                    value: 200,
                    window_size: 20,
                });
            }
            const recovered = (await tools.call("get_learned_baseline", { metric_name: "flat_shift" })).data;
            assert.equal(
                recovered.status,
                "learning",
                "Baseline should recover from degraded once shifted values fill sliding window"
            );
            for (let i = 0; i < 35; i++) {
                await tools.call("record_observation", {
                    metric_name: "flat_shift",
                    value: 200,
                    window_size: 20,
                });
            }
            const detAfter = (await tools.call("detect_anomaly", { metric_name: "flat_shift", value: 200 }))
                .data;
            assert.equal(detAfter.error, undefined);
            assert.equal(detAfter.anomaly_detected, false);

            // 2. Late outlier burst after 50 clean samples must degrade via sliding window even though cumulative ratio is < 30%
            for (let i = 0; i < 50; i++) {
                await tools.call("record_observation", {
                    metric_name: "late_poison",
                    value: 100 + (i % 3),
                    window_size: 20,
                });
            }
            for (let i = 0; i < 8; i++) {
                await tools.call("record_observation", {
                    metric_name: "late_poison",
                    value: 10000,
                    window_size: 20,
                });
            }
            const poisoned = (await tools.call("get_learned_baseline", { metric_name: "late_poison" })).data;
            assert.equal(poisoned.status, "degraded");
            const detPoisoned = (
                await tools.call("detect_anomaly", { metric_name: "late_poison", value: 100 })
            ).data;
            assert.equal(detPoisoned.error, "BASELINE_DEGRADED");

            // 3. Fractional [0,1] error rate uses epsilon floor (1e-6) instead of 1.0, detecting spike accurately
            for (let i = 0; i < 55; i++) {
                await tools.call("record_observation", {
                    metric_name: "err_rate_01",
                    value: 0.01 + (i % 3) * 0.001,
                    window_size: 20,
                });
            }
            const fracDet = (
                await tools.call("detect_anomaly", {
                    metric_name: "err_rate_01",
                    value: 0.99,
                    sensitivity: "high",
                })
            ).data;
            assert.ok(
                fracDet.baseline_summary.stddev < 0.01,
                `Expected sub-0.01 stddev, got ${fracDet.baseline_summary.stddev}`
            );
            assert.equal(fracDet.anomaly_detected, true);
            assert.ok(fracDet.z_score > 100);
        });
    });

    it("handles tiny samples, divide-by-zero zero-variance baselines, negatives, and NaN/Infinity inputs", async () => {
        const tools = createToolHarness();
        const tid = `${TENANT_NS}-edges`;

        await withTenant(tid, "p1", async () => {
            // Tiny single-element baseline [5] sets stddev=0 -> +-INF z-score
            const singleSame = (
                await tools.call("detect_anomaly", { metric_name: "m_single", value: 5, baseline: [5] })
            ).data;
            assert.equal(singleSame.z_score, 0);
            assert.equal(singleSame.anomaly_detected, false);

            const singleDiff = (
                await tools.call("detect_anomaly", { metric_name: "m_single", value: 5.01, baseline: [5] })
            ).data;
            assert.equal(singleDiff.z_score, Number.MAX_SAFE_INTEGER);
            assert.match(singleDiff.verdict, /\+INF/);
            assert.equal(singleDiff.anomaly_detected, true);

            // Constant manual baseline -> 0 vs +INF z-score
            const sameZeroVar = (
                await tools.call("detect_anomaly", {
                    metric_name: "m_const",
                    value: 5,
                    baseline: [5, 5, 5],
                })
            ).data;
            assert.equal(sameZeroVar.z_score, 0);
            assert.equal(sameZeroVar.anomaly_detected, false);

            const spikeZeroVar = (
                await tools.call("detect_anomaly", {
                    metric_name: "m_const",
                    value: 5.5,
                    baseline: [5, 5, 5],
                })
            ).data;
            assert.equal(spikeZeroVar.z_score, Number.MAX_SAFE_INTEGER);
            assert.match(spikeZeroVar.verdict, /\+INF/);
            assert.equal(spikeZeroVar.anomaly_detected, true);

            // Negative values
            const neg = (
                await tools.call("detect_anomaly", {
                    metric_name: "m_neg",
                    value: -100,
                    baseline: [-10, -11, -9, -10, -10.5],
                    sensitivity: "medium",
                })
            ).data;
            assert.equal(neg.anomaly_detected, true);

            // MCP Zod boundary rejects NaN and Infinity via safeNumericSchema
            assert.equal(safeNumericSchema.safeParse(Number.NaN).success, false);
            assert.equal(safeNumericSchema.safeParse(Number.POSITIVE_INFINITY).success, false);

            // AG-041: detectNumeric rejects NaN and Infinity even if called directly past Zod validation
            for (const [val, base] of [
                [Number.NaN, [1, 2, 3]],
                [Number.POSITIVE_INFINITY, [1, 2, 3]],
                [2, [1, Number.NaN, 3]],
            ] as Array<[number, number[]]>) {
                const invalidCall = await tools.call("detect_anomaly", {
                    metric_name: "m_nan",
                    value: val,
                    baseline: base,
                });
                assert.equal(invalidCall.data?.error, "Error", `Expected error envelope for value=${val}`);
                assert.match(String(invalidCall.data?.message || ""), /INVALID_NUMERIC_INPUT/);
            }

            // NaN input to computeNextBaselineRow produces NaN mean (caller relies on Zod validation)
            const nanBaseline = computeNextBaselineRow(undefined, {
                tenant_id: tid,
                project_id: "p1",
                metricName: "m_nan",
                value: Number.NaN,
                defaultWindowSize: 20,
                outlierSigmaFactor: 3.5,
                minActiveSamples: 50,
                staleDays: 7,
            });
            assert.ok(Number.isNaN(nanBaseline.row.ema_mean));
        });
    });

    it("prevents lost updates under concurrent SQLite baseline writes", async () => {
        const tid = `${TENANT_NS}-conc`;
        await withTenant(tid, "p1", async () => {
            await Promise.all(
                Array.from({ length: 20 }, (_, i) =>
                    recordAndUpdateBaselineAtomicAsync({
                        metricName: "conc_metric",
                        value: 100 + i,
                        requestedWindowSize: 20,
                        defaultWindowSize: 20,
                        outlierSigmaFactor: 3.5,
                        minActiveSamples: 50,
                        staleDays: 7,
                        tenantId: tid,
                        projectId: "p1",
                    })
                )
            );
        });

        const row = db
            .prepare(
                "SELECT observation_count FROM metric_baselines WHERE tenant_id = ? AND project_id = ? AND metric_name = ?"
            )
            .get(tid, "p1", "conc_metric") as { observation_count: number };
        assert.equal(row.observation_count, 20);
    });

    it("satisfies EMA monotonicity and non-negativity properties under fast-check", () => {
        fc.assert(
            fc.property(
                fc.integer({ min: 2, max: 50 }),
                fc.array(fc.double({ min: 90, max: 110, noNaN: true, noDefaultInfinity: true }), {
                    minLength: 10,
                    maxLength: 30,
                }),
                (windowSize, values) => {
                    const ref = finchEwmaReference(values, windowSize);
                    let row: any = undefined;
                    for (const v of values) {
                        row = computeNextBaselineRow(row, {
                            tenant_id: "prop",
                            project_id: "prop",
                            metricName: "prop",
                            value: v,
                            requestedWindowSize: windowSize,
                            defaultWindowSize: 20,
                            outlierSigmaFactor: 3.5,
                            minActiveSamples: 50,
                            staleDays: 7,
                        }).row;
                    }
                    assert.ok(Number.isFinite(row.ema_mean));
                    assert.ok(row.ema_variance >= 0);
                    assert.equal(row.observation_count, values.length);
                    assert.ok((row.outlier_window ?? "").length <= Math.min(Math.max(windowSize, 10), 100));
                    if (row.winsorized_count === 0) {
                        assert.ok(Math.abs(row.ema_mean - ref.mean) < 1e-9);
                        assert.ok(Math.abs(row.ema_variance - ref.variance) < 1e-9);
                    }
                }
            ),
            { numRuns: 100 }
        );

        // AG-040 property: sliding outlier window evicts stale outliers after windowSize consecutive steady points
        fc.assert(
            fc.property(
                fc.integer({ min: 10, max: 30 }),
                fc.double({ min: 10, max: 500, noNaN: true, noDefaultInfinity: true }),
                (windowSize, steadyVal) => {
                    let row: any = undefined;
                    for (let i = 0; i < 5; i++) {
                        row = computeNextBaselineRow(row, {
                            tenant_id: "prop",
                            project_id: "prop",
                            metricName: "prop_sw",
                            value: steadyVal,
                            requestedWindowSize: windowSize,
                            defaultWindowSize: windowSize,
                            outlierSigmaFactor: 4.0,
                            minActiveSamples: 50,
                            staleDays: 7,
                        }).row;
                    }
                    // Inject shock far larger than 4*0.05*|steadyVal|, then follow with windowSize*2 steady observations
                    for (let i = 0; i < 6; i++) {
                        row = computeNextBaselineRow(row, {
                            tenant_id: "prop",
                            project_id: "prop",
                            metricName: "prop_sw",
                            value: steadyVal * 3 + 100,
                            requestedWindowSize: windowSize,
                            defaultWindowSize: windowSize,
                            outlierSigmaFactor: 4.0,
                            minActiveSamples: 50,
                            staleDays: 7,
                        }).row;
                    }
                    for (let i = 0; i < windowSize * 2; i++) {
                        row = computeNextBaselineRow(row, {
                            tenant_id: "prop",
                            project_id: "prop",
                            metricName: "prop_sw",
                            value: steadyVal * 3 + 100,
                            requestedWindowSize: windowSize,
                            defaultWindowSize: windowSize,
                            outlierSigmaFactor: 4.0,
                            minActiveSamples: 50,
                            staleDays: 7,
                        }).row;
                    }
                    assert.notEqual(row.status, "degraded");
                }
            ),
            { numRuns: 50 }
        );
    });
});

describe("Audit 05: Circuit Breaker State Machine & Concurrency", () => {
    it("walks full CLOSED -> OPEN -> HALF_OPEN -> OPEN -> HALF_OPEN -> CLOSED state machine with fake timers and persistence", async (t) => {
        const tools = createToolHarness();
        const tid = `${TENANT_NS}-cb-sm`;
        t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });

        try {
            await withTenant(tid, "p1", async () => {
                // CLOSED -> OPEN after default FAILURE_THRESHOLD (5) consecutive errors
                for (let i = 0; i < 5; i++) {
                    await tools.call("report_tool_result", {
                        tool_name: "svc_sm",
                        success: false,
                        error_message: `err-${i}`,
                    });
                }
                let st = (
                    await tools.call("get_circuit_state", { tool_name: "svc_sm", check_cooldown: true })
                ).data;
                assert.equal(st.state, "OPEN");

                // Persistence across simulated restart (clear in-memory cache)
                clearCircuitCache();
                const persisted = await getCircuitAsync("svc_sm", tid, "p1");
                assert.equal(persisted?.state, "OPEN");
                assert.equal(persisted?.failure_count, 5);
                assert.equal(persisted?.last_error, "err-4");

                // Before cooldown (default 60s): stays OPEN
                t.mock.timers.tick(30_000);
                st = (await tools.call("get_circuit_state", { tool_name: "svc_sm", check_cooldown: true }))
                    .data;
                assert.equal(st.state, "OPEN");

                // After cooldown (> 60s): transitions OPEN -> HALF_OPEN
                t.mock.timers.tick(35_000);
                st = (await tools.call("get_circuit_state", { tool_name: "svc_sm", check_cooldown: true }))
                    .data;
                assert.equal(st.state, "HALF_OPEN");

                // Failure in HALF_OPEN immediately re-opens circuit
                await tools.call("report_tool_result", {
                    tool_name: "svc_sm",
                    success: false,
                    error_message: "probe-fail",
                });
                st = (await tools.call("get_circuit_state", { tool_name: "svc_sm", check_cooldown: true }))
                    .data;
                assert.equal(st.state, "OPEN");

                // Recover to HALF_OPEN, then exceed stale HALF_OPEN timeout (default 120s) -> falls back to OPEN
                t.mock.timers.tick(65_000);
                st = (await tools.call("get_circuit_state", { tool_name: "svc_sm", check_cooldown: true }))
                    .data;
                assert.equal(st.state, "HALF_OPEN");

                t.mock.timers.tick(125_000);
                st = (await tools.call("get_circuit_state", { tool_name: "svc_sm", check_cooldown: true }))
                    .data;
                assert.equal(st.state, "OPEN");

                // Final recovery OPEN -> HALF_OPEN -> CLOSED via default SUCCESS_THRESHOLD (1) success
                t.mock.timers.tick(65_000);
                st = (await tools.call("get_circuit_state", { tool_name: "svc_sm", check_cooldown: true }))
                    .data;
                assert.equal(st.state, "HALF_OPEN");

                await tools.call("report_tool_result", { tool_name: "svc_sm", success: true });
                st = (await tools.call("get_circuit_state", { tool_name: "svc_sm", check_cooldown: true }))
                    .data;
                assert.equal(st.state, "CLOSED");
                assert.equal(st.failure_count, 0);

                // Multi-success threshold unit check on computeNextCircuitRow (successThreshold=2)
                const halfOpen = computeNextCircuitRow(
                    {
                        tenant_id: tid,
                        project_id: "p1",
                        name: "svc_multi",
                        state: "HALF_OPEN",
                        failure_count: 5,
                        success_count: 0,
                        half_open_success_count: 0,
                        last_failure_at: null,
                        last_success_at: null,
                        opened_at: null,
                        half_opened_at: new Date().toISOString(),
                        last_error: null,
                        last_response_time_ms: null,
                        updated_at: new Date().toISOString(),
                    },
                    {
                        tenant_id: tid,
                        project_id: "p1",
                        name: "svc_multi",
                        success: true,
                        failureThreshold: 5,
                        successThreshold: 2,
                    }
                );
                assert.equal(halfOpen.currentState, "HALF_OPEN");
                const closedAfterTwo = computeNextCircuitRow(halfOpen.row, {
                    tenant_id: tid,
                    project_id: "p1",
                    name: "svc_multi",
                    success: true,
                    failureThreshold: 5,
                    successThreshold: 2,
                });
                assert.equal(closedAfterTwo.currentState, "CLOSED");
            });
        } finally {
            t.mock.timers.reset();
        }
    });

    it("AG-023: grants single probe_leased token on concurrent HALF_OPEN transitions (and documents reset_circuit race)", async () => {
        const tools = createToolHarness();
        const tid = `${TENANT_NS}-cb-race`;

        await withTenant(tid, "p1", async () => {
            await upsertCircuitAsync("probe_svc", {
                state: "OPEN",
                failure_count: 5,
                opened_at: new Date(Date.now() - 65_000).toISOString(),
            });

            // Concurrent callers: exactly one receives the HALF_OPEN probe lease; others are told to wait
            const results = await Promise.all([
                tools.call("get_circuit_state", { tool_name: "probe_svc", check_cooldown: true }),
                tools.call("get_circuit_state", { tool_name: "probe_svc", check_cooldown: true }),
                tools.call("get_circuit_state", { tool_name: "probe_svc", check_cooldown: true }),
            ]);
            assert.deepEqual(
                results.map((r) => r.data.state),
                ["HALF_OPEN", "HALF_OPEN", "HALF_OPEN"]
            );
            const leased = results.filter((r) => r.data.probe_leased === true);
            const waiting = results.filter(
                (r) => r.data.probe_leased === false && r.data.probe_in_flight === true
            );
            assert.equal(
                leased.length,
                1,
                "Expected strictly one caller to acquire the HALF_OPEN probe lease"
            );
            assert.equal(
                waiting.length,
                2,
                "Expected concurrent callers to be blocked from stampeding HALF_OPEN"
            );
            assert.match(leased[0].data.recommendation, /call once/i);
            assert.match(waiting[0].data.recommendation, /already in flight/i);

            // AG-042: atomic reset_circuit does not lose a concurrent failure report across an async read/upsert gap
            await upsertCircuitAsync("reset_race_svc", {
                state: "CLOSED",
                failure_count: 4,
            });
            await Promise.all([
                tools.call("reset_circuit", {
                    tool_name: "reset_race_svc",
                    reason: "manual",
                    reset_counters: false,
                }),
                tools.call("report_tool_result", { tool_name: "reset_race_svc", success: false }),
            ]);
            const afterRace = await getCircuitAsync("reset_race_svc");
            assert.equal(afterRace?.state, "CLOSED");
            assert.equal(
                afterRace?.failure_count,
                1,
                "Atomic reset_circuit must not lose concurrent failure count after reset"
            );

            const cbMod: any = await import("../src/utils/circuitStore.js");
            assert.equal(
                typeof cbMod.resetCircuitAtomicAsync,
                "function",
                "Expected resetCircuitAtomicAsync export"
            );
        });
    });

    it("preserves circuit breaker invariants over arbitrary event sequences under fast-check", () => {
        fc.assert(
            fc.property(
                fc.integer({ min: 1, max: 6 }),
                fc.integer({ min: 1, max: 5 }),
                fc.array(fc.boolean(), { minLength: 1, maxLength: 50 }),
                (failureThreshold, successThreshold, events) => {
                    let row: any = undefined;
                    for (const success of events) {
                        row = computeNextCircuitRow(row, {
                            tenant_id: "prop",
                            project_id: "prop",
                            name: "prop",
                            success,
                            failureThreshold,
                            successThreshold,
                        }).row;
                        assert.ok(["CLOSED", "OPEN", "HALF_OPEN"].includes(row.state));
                        assert.ok(row.failure_count >= 0);
                        assert.ok(row.success_count >= 0);
                        if (row.state === "OPEN") {
                            assert.ok(typeof row.opened_at === "string" && row.opened_at.length > 0);
                        }
                    }
                }
            ),
            { numRuns: 100 }
        );
    });
});

describe("Audit 05: Recursive CTE & Causal Chain Graph Analysis", () => {
    it("AG-021: isolates tenants and sessions via CTE predicate, and handles cycles safely", async () => {
        const repo = getCausalTraceRepository();
        const tools = createToolHarness();
        const tidA = `${TENANT_NS}-cte-A`;
        const tidB = `${TENANT_NS}-cte-B`;

        await withTenant(tidA, "p1", async () => {
            await repo.append("sess-shared", {
                id: `${TENANT_NS}-cp-A-root`,
                checkpoint_type: "tool_call",
                content: "Secret in tenant A / sess-A",
                created_at: "2026-01-01T00:00:01Z",
            });
            await repo.append("sess-A", {
                id: `${TENANT_NS}-cp-same-tenant-secret`,
                checkpoint_type: "tool_call",
                content: "Secret in sess-A same tenant",
                created_at: "2026-01-01T00:00:01Z",
            });
            await repo.append("sess-B", {
                id: `${TENANT_NS}-cp-same-tenant-leaf`,
                checkpoint_type: "error",
                status: "failure",
                content: "Leaf error in sess-B",
                parent_checkpoint_id: `${TENANT_NS}-cp-same-tenant-secret`,
                created_at: "2026-01-01T00:00:02Z",
            });

            // Cross-session leak within same tenant+project must be blocked by CTE c.session_id predicate
            const crossSessionLineage = await repo.getLineageForFailures("sess-B", [
                `${TENANT_NS}-cp-same-tenant-leaf`,
            ]);
            assert.equal(
                crossSessionLineage.some((r: any) => r.session_id === "sess-A"),
                false
            );
            assert.equal(crossSessionLineage.length, 1);

            // Cycle termination (2-node cycle created via UPDATE)
            await repo.append("sess-cyc", {
                id: `${TENANT_NS}-cyc-1`,
                checkpoint_type: "tool_call",
                content: "cycle node 1",
                created_at: "2026-01-01T00:00:01Z",
            });
            await repo.append("sess-cyc", {
                id: `${TENANT_NS}-cyc-2`,
                checkpoint_type: "error",
                status: "failure",
                content: "cycle node 2",
                parent_checkpoint_id: `${TENANT_NS}-cyc-1`,
                created_at: "2026-01-01T00:00:02Z",
            });
            db.prepare(
                "UPDATE session_checkpoints SET parent_checkpoint_id = ? WHERE checkpoint_id = ? AND tenant_id = ?"
            ).run(`${TENANT_NS}-cyc-2`, `${TENANT_NS}-cyc-1`, tidA);

            const cycRes = (
                await tools.call("analyze_causality", {
                    session_id: "sess-cyc",
                    failed_checkpoint_ids: [`${TENANT_NS}-cyc-2`],
                    include_graph: false,
                    include_downstream: false,
                })
            ).data;
            assert.match(cycRes.analysis_summary, /Circular parent references detected/i);
        });

        // Cross-tenant parent link blocked even when both tenants share the same session_id ("sess-shared")
        await withTenant(tidB, "p1", async () => {
            await repo.append("sess-shared", {
                id: `${TENANT_NS}-cp-B-shared-leaf`,
                checkpoint_type: "error",
                status: "failure",
                content: "Tenant B error referencing Tenant A root under identical session_id",
                parent_checkpoint_id: `${TENANT_NS}-cp-A-root`,
                created_at: "2026-01-01T00:00:03Z",
            });
            const isolatedLineage = await repo.getLineageForFailures("sess-shared", [
                `${TENANT_NS}-cp-B-shared-leaf`,
            ]);
            assert.equal(isolatedLineage.length, 1);
            assert.equal(isolatedLineage[0].id, `${TENANT_NS}-cp-B-shared-leaf`);
        });
    });

    it("AG-022: detects truncated CTE lineage, tie-breaks toward deepest ancestor, and fills MAX_GRAPH_NODES=2000", async () => {
        const repo = getCausalTraceRepository();
        const tools = createToolHarness();
        const tid = `${TENANT_NS}-cte-scale`;

        await withTenant(tid, "p1", async () => {
            // 105-node chain: c105-0 -> ... -> c105-104
            for (let i = 0; i < 105; i++) {
                await repo.append("sess-105", {
                    id: `${TENANT_NS}-c105-${i}`,
                    checkpoint_type: i === 0 ? "tool_call" : i === 104 ? "error" : "reasoning",
                    status: i === 104 ? "failure" : "success",
                    content: i === 0 ? "true root" : i === 104 ? "leaf error" : `step ${i}`,
                    parent_checkpoint_id: i === 0 ? undefined : `${TENANT_NS}-c105-${i - 1}`,
                    created_at: new Date(1700000000000 + i * 1000).toISOString(),
                });
            }
            const lineage = await repo.getLineageForFailures("sess-105", [`${TENANT_NS}-c105-104`]);
            assert.equal(lineage.length, 101);
            assert.equal(
                lineage.some((r: any) => r.id === `${TENANT_NS}-c105-0`),
                false
            );

            const analysis = (
                await tools.call("analyze_causality", {
                    session_id: "sess-105",
                    failed_checkpoint_ids: [`${TENANT_NS}-c105-104`],
                    include_graph: false,
                    include_downstream: false,
                })
            ).data;
            // Tie-breaks toward deepest known ancestor (c105-4) and signals lineage_truncated explicitly
            assert.equal(analysis.lineage_truncated, true);
            assert.equal(analysis.root_cause_candidate.checkpoint_id, `${TENANT_NS}-c105-4`);
            assert.equal(analysis.root_cause_candidate.is_root_node, false);

            // Large graph (> 2000 nodes) with include_graph: true
            const prevSessCap = process.env.MAX_CHECKPOINTS_PER_SESSION;
            process.env.MAX_CHECKPOINTS_PER_SESSION = "2500";
            try {
                for (let i = 0; i < 2050; i++) {
                    await repo.append("sess-2050", {
                        id: `${TENANT_NS}-g2050-${i}`,
                        checkpoint_type: i === 2049 ? "error" : "reasoning",
                        status: i === 2049 ? "failure" : "success",
                        content: `n${i}`,
                        created_at: new Date(1700001000000 + i * 1000).toISOString(),
                    });
                }
                const largeRes = (
                    await tools.call("analyze_causality", {
                        session_id: "sess-2050",
                        failed_checkpoint_ids: [`${TENANT_NS}-g2050-2049`],
                        include_graph: true,
                        include_downstream: true,
                    })
                ).data;
                assert.equal(largeRes.graph_truncated, true);
                assert.equal(largeRes.max_graph_nodes, 2000);
                assert.equal(Object.keys(largeRes.graph).length, 2000);
            } finally {
                if (prevSessCap === undefined) delete process.env.MAX_CHECKPOINTS_PER_SESSION;
                else process.env.MAX_CHECKPOINTS_PER_SESSION = prevSessCap;
            }
        });
    });

    it("evicts oldest whole sessions first, enforces MAX_CHECKPOINTS_PER_SESSION=500, sets lineage_truncated without error, and preserves loop detection", async () => {
        const repo = getCausalTraceRepository();
        const tools = createToolHarness();
        const tid = `${TENANT_NS}-eviction`;
        const prevSessCap = process.env.MAX_CHECKPOINTS_PER_SESSION;
        const prevTenantCap = process.env.MAX_CHECKPOINTS_PER_TENANT;

        try {
            await withTenant(tid, "p1", async () => {
                // 1. Default MAX_CHECKPOINTS_PER_SESSION = 500
                delete process.env.MAX_CHECKPOINTS_PER_SESSION;
                delete process.env.MAX_CHECKPOINTS_PER_TENANT;
                for (let i = 0; i < 505; i++) {
                    await repo.append("sess-default-500", {
                        id: crypto.randomUUID(),
                        checkpoint_type: "reasoning",
                        content: `default step ${i}`,
                        created_at: new Date(1700100000000 + i * 1000).toISOString(),
                    });
                }
                assert.equal(await repo.countRecords("sess-default-500"), 500);

                // Reset by using a fresh tenant scope for tight deterministic eviction tests
            });

            const tid2 = `${TENANT_NS}-eviction-tight`;
            await withTenant(tid2, "p1", async () => {
                // 2. Per-session cap = 10 -> analyze_causality with evicted root AND evicted failure id sets lineage_truncated and never errors
                process.env.MAX_CHECKPOINTS_PER_SESSION = "10";
                process.env.MAX_CHECKPOINTS_PER_TENANT = "100";
                const chainIds: string[] = [];
                for (let i = 0; i < 15; i++) {
                    const id = crypto.randomUUID();
                    chainIds.push(id);
                    await repo.append("sess-chain-evict", {
                        id,
                        checkpoint_type: i === 14 ? "error" : "reasoning",
                        status: i === 14 ? "failure" : "success",
                        content: `chain step ${i}`,
                        parent_checkpoint_id: i === 0 ? undefined : chainIds[i - 1],
                        created_at: new Date(1700200000000 + i * 1000).toISOString(),
                    });
                }
                assert.equal(await repo.countRecords("sess-chain-evict"), 10);

                const leafRes = (
                    await tools.call("analyze_causality", {
                        session_id: "sess-chain-evict",
                        failed_checkpoint_ids: [chainIds[14]],
                    })
                ).data;
                assert.equal(leafRes.error, undefined);
                assert.equal(leafRes.lineage_truncated, true);
                assert.equal(leafRes.root_cause_candidate.checkpoint_id, chainIds[5]);
                assert.equal(leafRes.root_cause_candidate.is_root_node, false);

                // Queried failure itself was evicted while newer checkpoints remain in the session
                const evictedFailRes = (
                    await tools.call("analyze_causality", {
                        session_id: "sess-chain-evict",
                        failed_checkpoint_ids: [chainIds[0]],
                    })
                ).data;
                assert.equal(evictedFailRes.error, undefined);
                assert.equal(evictedFailRes.lineage_truncated, true);
                assert.equal(evictedFailRes.failed_checkpoints_found, 0);

                // 3. Whole-session eviction on MAX_CHECKPOINTS_PER_TENANT drops oldest whole sessions first
                const tid3 = `${TENANT_NS}-whole-sess`;
                await withTenant(tid3, "p1", async () => {
                    process.env.MAX_CHECKPOINTS_PER_SESSION = "50";
                    process.env.MAX_CHECKPOINTS_PER_TENANT = "12";
                    const oldIds: string[] = [];
                    for (let i = 0; i < 5; i++) {
                        const id = crypto.randomUUID();
                        oldIds.push(id);
                        await repo.append("sess-oldest", {
                            id,
                            checkpoint_type: "reasoning",
                            content: `old ${i}`,
                            created_at: new Date(1700300000000 + i * 1000).toISOString(),
                        });
                    }
                    for (let i = 0; i < 5; i++) {
                        await repo.append("sess-mid", {
                            id: crypto.randomUUID(),
                            checkpoint_type: "reasoning",
                            content: `mid ${i}`,
                            created_at: new Date(1700300100000 + i * 1000).toISOString(),
                        });
                    }
                    // Adding 5 more pushes tenant total to 15 > 12 -> must drop ALL 5 rows of sess-oldest intact!
                    for (let i = 0; i < 5; i++) {
                        await repo.append("sess-newest", {
                            id: crypto.randomUUID(),
                            checkpoint_type: "reasoning",
                            content: `new ${i}`,
                            created_at: new Date(1700300200000 + i * 1000).toISOString(),
                        });
                    }
                    assert.equal(
                        await repo.countRecords("sess-oldest"),
                        0,
                        "Oldest whole session must be dropped intact"
                    );
                    assert.equal(
                        await repo.countRecords("sess-mid"),
                        5,
                        "Newer session sess-mid must stay intact"
                    );
                    assert.equal(
                        await repo.countRecords("sess-newest"),
                        5,
                        "Active session sess-newest must stay intact"
                    );

                    const evictedWholeRes = (
                        await tools.call("analyze_causality", {
                            session_id: "sess-oldest",
                            failed_checkpoint_ids: [oldIds[4]],
                        })
                    ).data;
                    assert.equal(evictedWholeRes.error, undefined);
                    assert.equal(evictedWholeRes.lineage_truncated, true);
                });

                // 4. Loop detection after oldest checkpoints are evicted
                process.env.MAX_CHECKPOINTS_PER_SESSION = "10";
                process.env.MAX_CHECKPOINTS_PER_TENANT = "100";
                for (let i = 0; i < 2; i++) {
                    await tools.call("log_checkpoint", {
                        session_id: "sess-loop-evict",
                        checkpoint_type: "tool_call",
                        content: "early repeated payload",
                        tool_name: "fetch_user",
                        tool_input: { id: 1 },
                    });
                }
                // Fill 10 unique entries to evict both early steps
                for (let i = 0; i < 10; i++) {
                    await tools.call("log_checkpoint", {
                        session_id: "sess-loop-evict",
                        checkpoint_type: "reasoning",
                        content: `distinct step ${i}`,
                    });
                }
                // 3rd occurrence of "early repeated payload" must NOT false-trigger loop because the first 2 were evicted
                const afterEvictNonLoop = (
                    await tools.call("log_checkpoint", {
                        session_id: "sess-loop-evict",
                        checkpoint_type: "tool_call",
                        content: "early repeated payload",
                        tool_name: "fetch_user",
                        tool_input: { id: 1 },
                    })
                ).data;
                assert.equal(afterEvictNonLoop.logged, true);
                assert.equal(afterEvictNonLoop.loop_detected, false);

                // Repeating 2 more times within retained window DOES detect loop cleanly
                await tools.call("log_checkpoint", {
                    session_id: "sess-loop-evict",
                    checkpoint_type: "tool_call",
                    content: "early repeated payload",
                    tool_name: "fetch_user",
                    tool_input: { id: 1 },
                });
                const loopHit = (
                    await tools.call("log_checkpoint", {
                        session_id: "sess-loop-evict",
                        checkpoint_type: "tool_call",
                        content: "early repeated payload",
                        tool_name: "fetch_user",
                        tool_input: { id: 1 },
                    })
                ).data;
                assert.equal(loopHit.logged, true);
                assert.equal(loopHit.loop_detected, true);
                assert.equal(loopHit.loop_type, "exact_repeat");
            });
        } finally {
            if (prevSessCap === undefined) delete process.env.MAX_CHECKPOINTS_PER_SESSION;
            else process.env.MAX_CHECKPOINTS_PER_SESSION = prevSessCap;
            if (prevTenantCap === undefined) delete process.env.MAX_CHECKPOINTS_PER_TENANT;
            else process.env.MAX_CHECKPOINTS_PER_TENANT = prevTenantCap;
        }
    });
});
