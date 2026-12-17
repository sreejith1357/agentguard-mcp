# Audit 08 — Documentation Claims, OSS Governance, Code Hygiene & Load Testing

**Branch:** `audit/phase1`  
**Scope:** [`README.md`](file:///home/sreejith/agentguard-mcp/README.md), [`docs/admin_console_guide.md`](file:///home/sreejith/agentguard-mcp/docs/admin_console_guide.md), [`SECURITY.md`](file:///home/sreejith/agentguard-mcp/SECURITY.md), [`LICENSE`](file:///home/sreejith/agentguard-mcp/LICENSE), [`CHANGELOG.md`](file:///home/sreejith/agentguard-mcp/CHANGELOG.md), `src/`, `public/`, `sdk/python/`, [`load-test/soak_audit.mjs`](file:///home/sreejith/agentguard-mcp/load-test/soak_audit.mjs)

---

## 1. Documentation & Marketing Claims Verification

| Claim / Term & Source | Status | Observed Evidence | Recommended Rewording / Action |
| --- | --- | --- | --- |
| *"Zero-config SQLite (WAL mode with 64MB mmap)"* — [`README.md:59`](file:///home/sreejith/agentguard-mcp/README.md#L59) | **FALSE** | [`src/db/schema.ts:42-51`](file:///home/sreejith/agentguard-mcp/src/db/schema.ts#L42-L51) sets `journal_mode = WAL`, `timeout = 5000`, `auto_vacuum = INCREMENTAL` (broken order), `foreign_keys = ON`. `mmap_size` is **never set** anywhere in `src/`. | Remove `"with 64MB mmap"` unless `PRAGMA mmap_size` is actually configured and verified. |
| *"Append-only audit logger"* / *"An immutable, append-only security log"* — [`README.md:60`](file:///home/sreejith/agentguard-mcp/README.md#L60), [`docs/admin_console_guide.md:190`](file:///home/sreejith/agentguard-mcp/docs/admin_console_guide.md#L190) | **FALSE** | [`sqliteRepository.ts:1257`](file:///home/sreejith/agentguard-mcp/src/repositories/sqliteRepository.ts#L1257) and `postgresRepository.ts:1788` execute `DELETE FROM admin_audit_logs WHERE created_at < ?` every 6h (`AUDIT_LOG_TTL_DAYS`), with zero WORM controls, DB triggers, or cryptographic hash chaining. | Reword to *"TTL-pruned administrative audit log"* or implement append-only DB triggers + hash-chaining. |
| *"Generates a cryptographically strong 256-bit API key"* — [`docs/admin_console_guide.md:130`](file:///home/sreejith/agentguard-mcp/docs/admin_console_guide.md#L130) | **FALSE** | Audited in `03-auth-tenancy.md`: key generator uses `crypto.randomBytes(24)` = **`192` bits** (`ag_live_` + 48 hex chars). | Reword to `192-bit` (or upgrade `randomBytes(24)` to `randomBytes(32)`). |
| *"HALF_OPEN ... allows 1 test call through"* — [`docs/admin_console_guide.md:163`](file:///home/sreejith/agentguard-mcp/docs/admin_console_guide.md#L163) | **FALSE** | Audited in [`05-algorithms.md`](file:///home/sreejith/agentguard-mcp/docs/audit/05-algorithms.md) (`F-ALG-06`): `get_circuit_state` emits `HALF_OPEN` probe prompt to all concurrent callers simultaneously (no single-probe lease). | Implement an atomic single-probe lease or clarify *"multiple concurrent callers may probe during `HALF_OPEN`"*. |
| *"Average database response time (typically < 10ms thanks to SQLite WAL mode)"* & *"Sub-millisecond p50, p95, and p99 latency under concurrent load"* — [`docs/admin_console_guide.md:59`](file:///home/sreejith/agentguard-mcp/docs/admin_console_guide.md#L59), [`load-test/benchmark_hotpath.mjs:4-5`](file:///home/sreejith/agentguard-mcp/load-test/benchmark_hotpath.mjs#L4-L5) | **PARTIAL (Unbenchmarked over HTTP & Soak)** | `benchmark_hotpath.mjs` measures only in-memory L1 cache `getCircuit()`. Real HTTP `POST /mcp` load test (`16` conns, `10s`) measured **`p50 = 22ms`, `p95 = 46ms`, `p99 = 50ms`** (**above 10ms**). Sustained 30-min soak & full-table-scan maintenance contention are **UNVERIFIED**. | Clarify `<1ms` applies strictly to L1 cache lookups; report real HTTP `p50`/`p95`/`p99` (`22ms`/`46ms`/`50ms`) after reusing `McpServer`. |
| *"All API keys associated with this tenant will instantly return 403 Forbidden"* — [`docs/admin_console_guide.md:115`](file:///home/sreejith/agentguard-mcp/docs/admin_console_guide.md#L115) | **PARTIAL** | `verifyApiKeyByHash` requires `t.status = 'active'` and returns `null` -> HTTP **`401 Unauthorized`** (not `403`). Immediate locally via `invalidateCachedKeysForTenant`, up to **`30s`** lag on secondary Postgres nodes (`CACHE_TTL_MS = 30000`). | Reword to *"return `401 Unauthorized` (immediate locally; <=30s across Postgres replicas)"*. |
| *"v3.2.0 Enterprise"* / *"Production-grade reliability and security control plane"* — [`README.md:5`](file:///home/sreejith/agentguard-mcp/README.md#L5), [`package.json:4`](file:///home/sreejith/agentguard-mcp/package.json#L4) | **PARTIAL** | Strong controls exist (SSRF pinning, HMAC signing, fail-closed `/admin`, SHA-256 keys, multi-tenant SQL predicates), but High findings remain (`F-AT-01`, `F-IN-01`, `F-REL-01..03`, `F-REL-06`, `F-SUP-01`, live PG `UNVERIFIED`). | Remediate Phase 1–2 findings before removing beta/self-hosted caveats. |
| *"Signature-based prompt injection detection"* & fail-closed key separation — [`README.md:50, 107-109`](file:///home/sreejith/agentguard-mcp/README.md#L50), [`SECURITY.md`](file:///home/sreejith/agentguard-mcp/SECURITY.md) | **TRUE** | Verified in `tests/auth.test.ts`, `tests/serverProcess.test.ts`, and [`04-input.md`](file:///home/sreejith/agentguard-mcp/docs/audit/04-input.md). | Accurate as written. |
| *"Air-gapped"*, *"SOC2"*, *"zero-trust"*, *"ACID"*, *"VPC-native"* | **ABSENT** (`0` hits in repo docs; **FALSE** if claimed) | Verified via `grep`: none appear in `README.md`, `SECURITY.md`, or `docs/admin_console_guide.md`. None are satisfied today (no SOC2 audit, no mTLS/SPIFFE zero-trust, Postgres `deleteTenantCascade` is non-ACID `F-REL-05`, npm audit blocked offline). | Do not advertise until supporting controls and attestations exist. |

---

## 2. OSS, Governance & Operational Documentation Checklist

| Artifact | Status | Details & Gap Analysis |
| --- | --- | --- |
| `LICENSE` | Present (**MIT**) | MIT allows proprietary relicensing without patent grant; **recommendation: migrate to Apache-2.0 with `NOTICE`** before external enterprise adoption. |
| [`SECURITY.md`](file:///home/sreejith/agentguard-mcp/SECURITY.md) | Present | Documents vulnerability reporting (`sjith310@gmail.com`) and security model accurately (matches v3.2.0 rules). |
| [`CHANGELOG.md`](file:///home/sreejith/agentguard-mcp/CHANGELOG.md) | Present | Tracks versions through `3.2.0` including Breaking Changes. |
| [`.github/workflows/ci.yml`](file:///home/sreejith/agentguard-mcp/.github/workflows/ci.yml) | Present (Upgraded in Prompt 07) | Added lint/typecheck, Node 20/22 matrix + coverage thresholds, CodeQL, dependency review, `npm audit`, CycloneDX SBOM, Gitleaks, Docker+Trivy (CI execution **UNVERIFIED** locally). |
| `CONTRIBUTING.md` | **Missing** | No contributor guide, local dev setup, PR expectations, or test/build rules. |
| `CODE_OF_CONDUCT.md` | **Missing** | No Contributor Covenant or moderation contact. |
| `.github/ISSUE_TEMPLATE/` & `PULL_REQUEST_TEMPLATE.md` | **Missing** | No bug report, security advisory routing, or PR verification templates. |
| `.github/CODEOWNERS` & `dependabot.yml` | **Missing** | No automatic reviewer assignment or automated dependency update PRs. |
| Release workflow (`.github/workflows/release.yml`) | **Missing** | No automated signed npm/PyPI/Docker release & provenance attestation workflow (OIDC / SLSA). |
| Threat Model (`STRIDE`) | **Missing** | No formal STRIDE analysis per trust boundary (stdio vs `/mcp` vs `/sse` vs `/admin` vs webhook egress). |
| Configuration Reference | **Incomplete** | Audit 01 cataloged `~42` env vars in `src/`; `README.md` documents only `~7`. |

---

## 3. Code Hygiene Scan (`src/`, `public/`, `sdk/python/`)

- **`TODO` / `FIXME` / `XXX` / `HACK` comments:** `0` found across `src/`, `public/admin.html`, and `sdk/python/agentguard/`.
- **`console.log` statements:** `0` debug leftover `console.log` calls in tool/util logic; only intentional startup banner/shutdown messages in [`src/index.ts:1173-1255`](file:///home/sreejith/agentguard-mcp/src/index.ts#L1173-L1255) (`--stdio` mode writes only `console.error`).
- **Dead / Unreferenced Exported Symbols (`src/`):** Static scan found **`17` exported functions/constants with `0` references anywhere in `src/` or `tests/`** (`extractRpcCalls`, `getCircuitThresholds`, `updateTenantStatus`, `logAdminAction`, `isLoopbackAddress`, `getPrometheusMetrics`, `deleteCircuitAsync`, `computeCheckpointFingerprint`, `computeToolParamFingerprint`, `recordObservationAsync`, `upsertBaselineAsync`, `clearRateLimitStateAsync`, `getMonthlyCallCountAsync`, `checkTenantRateLimit`, `createSSRFLookup`, `createSSRFSafeAgents`, `validateWebhookUrl`, `validateWebhookEvents`) plus `~20` synchronous legacy wrappers referenced solely by tests. Baseline unused-parameter & unchecked-index issues remain in 6 files (`01-baseline.md`).

---

## 4. Load Test (`autocannon`) & Memory Profile

- **Harness Added:** [`load-test/soak_audit.mjs`](file:///home/sreejith/agentguard-mcp/load-test/soak_audit.mjs) (defaults to `DURATION_SECONDS=1800` for 30-minute soak with `/proc/<pid>/status` RSS sampling).
- **Pre-fix note on [`load-test/benchmark.mjs`](file:///home/sreejith/agentguard-mcp/load-test/benchmark.mjs):** Running unauthenticated `POST /mcp` against a seeded `.env` server returns **`401` (`7957.8 rps`, `p50 = 1ms`)** unless distinct `AGENTGUARD_API_KEY` + raised `RATE_LIMIT_MAX` are provided and `non2xx === 0` is asserted.
- **Measured Authenticated 10-Second Baseline (`16` connections, `POST /mcp` `detect_anomaly`, `200 OK`):**
  - **Requests:** `5,746` total (`574.6 req/s` mean), `errors: 0`, `timeouts: 0`, `non2xx: 0`
  - **Latency:** **`p50 = 22 ms`**, `p90 = 37 ms`, **`p95 = 46 ms`**, **`p99 = 50 ms`**, `max = 101 ms`
  - **Server RSS Trajectory:** `100.84 MB` (`t=0s`) -> `378.66 MB` (`2s`) -> `435.01 MB` (`4s`) -> `436.58 MB` (`10s`) (**+335.7 MB RSS growth in 10s**; each stateless `POST /mcp` instantiates a new `McpServer` + `StreamableHTTPServerTransport` at [`src/index.ts:554-555`](file:///home/sreejith/agentguard-mcp/src/index.ts#L554-L555)).
- **30-Minute Continuous Soak (`1800s`):** **UNVERIFIED** in this time-bounded session (run `npm run build && node load-test/soak_audit.mjs` in CI/staging to capture full 30-minute RSS trend).

---

## 5. Audit 08 Findings

### F-DOC-01 (Medium, CWE-1059) — Materially Inaccurate Technical Claims in User Docs
- **Locations:** [`README.md:59-60`](file:///home/sreejith/agentguard-mcp/README.md#L59-L60), [`docs/admin_console_guide.md:59, 115, 130, 163, 190`](file:///home/sreejith/agentguard-mcp/docs/admin_console_guide.md#L59-L190)
- **Detail:** Docs claim `64MB mmap`, `immutable` audit logs, `256-bit` API keys, `1 test call` in `HALF_OPEN`, `403` on suspended tenants, and `< 10ms` DB/control-plane latency — all contradicted by code and runtime measurements above.
- **Proposed Fix:** Align docs with actual implementation (or implement `mmap_size`, 256-bit keys, immutable audit triggers, single-probe lease) and remove unverified latency claims.

### F-DOC-02 (Medium, CWE-400 / Performance) — Per-Request `McpServer` Allocation Inflates RSS (`+335.7 MB` in `10s`) & P99 Latency (`50ms`)
- **Locations:** [`src/index.ts:218-330, 554-555`](file:///home/sreejith/agentguard-mcp/src/index.ts#L554-L555), [`load-test/soak_audit.mjs`](file:///home/sreejith/agentguard-mcp/load-test/soak_audit.mjs)
- **Detail:** Every stateless `POST /mcp` call invokes `createMcpServer()` allocating a fresh Zod/MCP tool schema registry, pushing RSS from `100.84 MB` to `436.58 MB` across `5,746` requests (`p50=22ms`, `p99=50ms`).
- **Proposed Fix:** Benchmark stateless singleton/pooled `McpServer` reuse or cached schema compilation and verify 30-minute heap/RSS stability via `load-test/soak_audit.mjs`.

### F-DOC-03 (Low) — Missing OSS Governance, Release Automation, STRIDE Threat Model & Full Config Docs
- **Locations:** Repository root & `.github/`
- **Detail:** Lacks `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue/PR templates, `CODEOWNERS`, `dependabot.yml`, signed release workflow, STRIDE threat model, full ~42-variable env reference, and Apache-2.0 (`+ NOTICE`) license protection.
- **Proposed Fix:** Add missing OSS governance/security files, release provenance workflow, STRIDE doc, complete `.env` reference, and consider Apache-2.0 relicensing.

### F-DOC-04 (Low) — `17` Unreferenced Exported Symbols & Unchecked TypeScript Strict Flags
- **Locations:** [`01-baseline.md`](file:///home/sreejith/agentguard-mcp/docs/audit/01-baseline.md#L83-L84), `src/middleware/requestLogger.ts:113`, `src/utils/ssrfGuard.ts:365`, plus 17 unused exports listed in Section 3
- **Proposed Fix:** Prune unused exports, remove legacy sync shims once tests migrate to `*Async` APIs, and fix `--noUnusedParameters` + `--noUncheckedIndexedAccess` errors.
