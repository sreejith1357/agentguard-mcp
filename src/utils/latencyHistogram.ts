// SPDX-License-Identifier: Apache-2.0
/**
 * AgentGuard MCP — Latency Histogram Helper for `call_log_hourly_rollup`
 *
 * Maintains fixed logarithmically spaced millisecond buckets (`h_0`..`h_22`) in
 * `call_log_hourly_rollup` so p50/p95/p99 latency percentiles reflect 100% of calls
 * regardless of `CALL_LOG_MODE` sampling or raw `call_logs` truncation.
 */

export const LATENCY_HISTOGRAM_BOUNDS_MS = [
    1, 2, 5, 10, 20, 35, 50, 75, 100, 150, 200, 300, 400, 500, 750, 1000, 1500, 2500, 5000, 10000, 30000,
    60000,
] as const;

export const LATENCY_HISTOGRAM_BUCKET_COUNT = LATENCY_HISTOGRAM_BOUNDS_MS.length + 1; // 23 buckets

export const LATENCY_HISTOGRAM_COLUMNS: readonly string[] = Array.from(
    { length: LATENCY_HISTOGRAM_BUCKET_COUNT },
    (_, i) => `h_${i}`
);

export const LATENCY_HISTOGRAM_COLUMN_DEFS_SQLITE: string = LATENCY_HISTOGRAM_COLUMNS.map(
    (c) => `${c} INTEGER NOT NULL DEFAULT 0`
).join(",\n                    ");

export const LATENCY_HISTOGRAM_COLUMN_DEFS_PG: string = LATENCY_HISTOGRAM_COLUMNS.map(
    (c) => `${c} BIGINT NOT NULL DEFAULT 0`
).join(",\n    ");

export const LATENCY_HISTOGRAM_SUM_SELECT_SQL: string = LATENCY_HISTOGRAM_COLUMNS.map(
    (c) => `COALESCE(SUM(${c}), 0) AS ${c}`
).join(",\n                    ");

export const LATENCY_HISTOGRAM_UPSERT_UPDATE_SQL: string = LATENCY_HISTOGRAM_COLUMNS.map(
    (c) => `${c} = call_log_hourly_rollup.${c} + excluded.${c}`
).join(",\n            ");

export const LATENCY_HISTOGRAM_UPSERT_UPDATE_PG_SQL: string = LATENCY_HISTOGRAM_COLUMNS.map(
    (c) => `${c} = call_log_hourly_rollup.${c} + EXCLUDED.${c}`
).join(",\n                ");

export function getLatencyBucketIndex(responseTimeMs: number | null | undefined): number {
    if (responseTimeMs === null || responseTimeMs === undefined) return -1;
    if (!Number.isFinite(responseTimeMs) || responseTimeMs < 0) return -1;
    for (let i = 0; i < LATENCY_HISTOGRAM_BOUNDS_MS.length; i++) {
        if (responseTimeMs <= LATENCY_HISTOGRAM_BOUNDS_MS[i]) {
            return i;
        }
    }
    return LATENCY_HISTOGRAM_BOUNDS_MS.length;
}

export function buildHistogramInsertVector(responseTimeMs: number | null | undefined): number[] {
    const vec = new Array<number>(LATENCY_HISTOGRAM_BUCKET_COUNT).fill(0);
    const idx = getLatencyBucketIndex(responseTimeMs);
    if (idx >= 0) {
        vec[idx] = 1;
    }
    return vec;
}

export function extractHistogramCounts(row: Record<string, unknown> | undefined): number[] {
    if (!row) return new Array<number>(LATENCY_HISTOGRAM_BUCKET_COUNT).fill(0);
    return LATENCY_HISTOGRAM_COLUMNS.map((col) => {
        const n = Number(row[col] ?? 0);
        return Number.isFinite(n) && n > 0 ? n : 0;
    });
}

/**
 * Computes an interpolated percentile (`0..100`) from cumulative histogram bucket counts,
 * matching Prometheus `histogram_quantile` linear interpolation within each enclosing bucket.
 */
export function computeHistogramPercentile(counts: readonly number[], percentile: number): number {
    let total = 0;
    for (let i = 0; i < counts.length; i++) {
        total += Math.max(0, Number(counts[i] || 0));
    }
    if (total <= 0) return 0;

    const p = Math.min(100, Math.max(0, percentile));
    const targetRank = (p / 100) * total;
    if (targetRank <= 0) return 0;

    let cumulative = 0;
    for (let i = 0; i < LATENCY_HISTOGRAM_BUCKET_COUNT; i++) {
        const bucketCount = Math.max(0, Number(counts[i] || 0));
        const nextCumulative = cumulative + bucketCount;
        if (bucketCount > 0 && nextCumulative >= targetRank) {
            const lower = i === 0 ? 0 : LATENCY_HISTOGRAM_BOUNDS_MS[i - 1];
            if (i >= LATENCY_HISTOGRAM_BOUNDS_MS.length) {
                return LATENCY_HISTOGRAM_BOUNDS_MS[LATENCY_HISTOGRAM_BOUNDS_MS.length - 1];
            }
            const upper = LATENCY_HISTOGRAM_BOUNDS_MS[i];
            const fraction = (targetRank - cumulative) / bucketCount;
            return Number((lower + (upper - lower) * fraction).toFixed(2));
        }
        cumulative = nextCumulative;
    }

    return LATENCY_HISTOGRAM_BOUNDS_MS[LATENCY_HISTOGRAM_BOUNDS_MS.length - 1];
}

export function buildLatencyHistogramBackfillExprSql(
    bucketIndex: number,
    dialect: "sqlite" | "postgres"
): string {
    const colName = `h_${bucketIndex}`;
    const thenOne = dialect === "postgres" ? "1::bigint" : "1";
    const castZero = dialect === "postgres" ? "0::bigint" : "0";
    if (bucketIndex === 0) {
        return `SUM(CASE WHEN response_time_ms IS NOT NULL AND response_time_ms >= 0 AND response_time_ms <= ${LATENCY_HISTOGRAM_BOUNDS_MS[0]} THEN ${thenOne} ELSE ${castZero} END) AS ${colName}`;
    }
    if (bucketIndex < LATENCY_HISTOGRAM_BOUNDS_MS.length) {
        const prev = LATENCY_HISTOGRAM_BOUNDS_MS[bucketIndex - 1];
        const curr = LATENCY_HISTOGRAM_BOUNDS_MS[bucketIndex];
        return `SUM(CASE WHEN response_time_ms IS NOT NULL AND response_time_ms > ${prev} AND response_time_ms <= ${curr} THEN ${thenOne} ELSE ${castZero} END) AS ${colName}`;
    }
    const last = LATENCY_HISTOGRAM_BOUNDS_MS[LATENCY_HISTOGRAM_BOUNDS_MS.length - 1];
    return `SUM(CASE WHEN response_time_ms IS NOT NULL AND response_time_ms > ${last} THEN ${thenOne} ELSE ${castZero} END) AS ${colName}`;
}
