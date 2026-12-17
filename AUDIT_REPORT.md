# AgentGuard MCP (`v3.2.0`) — Consolidated Phase 1 Audit Report (`audit/phase1`)

## 1. SYSTEM SNAPSHOT
- **Purpose & As-Built Architecture:** MCP control-plane server exposing 12 safety/reliability tools (`health_check`, `validate_tool_response`, `log_checkpoint`, `detect_anomaly`, `get_session_history`, `report_tool_result`, `get_circuit_state`, `reset_circuit`, `analyze_causality`, `record_observation`, `get_learned_baseline`, `reset_baseline`) over Streamable HTTP (`/mcp`), Legacy SSE (`/sse` + `/messages`), stdio (`--stdio`), an inline Admin Console SPA (`public/admin.html` at `/admin`), and a Python HTTP SDK (`sdk/python`). Requests carry tenant identity through `AsyncLocalStorage`, enforcing SHA-256 API keys, per-minute buckets, monthly quotas, and tool scopes.
- **2-Level Repository Tree:**
  - Root: `package.json`, `package-lock.json`, `tsconfig.json`, `Dockerfile`, `docker-compose.yml`, `.dockerignore`, `railway.json`, `LICENSE`, `SECURITY.md`, `CHANGELOG.md`, `README.md`, `.env.example`, `server.json`, `mcp.json`, `glama.json`, `smithery.yaml`, `AUDIT_REPORT.md`
  - Code & Infra: `src/{db,index.ts,middleware,repositories,tools,types,utils}`, `public/admin.html`, `sdk/python`, `tests/` (17 suites), `load-test/` (3 scripts), `docs/{admin_console_guide.md,audit}`, `.github/workflows`, `data/` (`26` `.jsonl` files)
- **Runtime & Key Dependencies:** Node.js `v24.18.0` (`engines: >=22`), TypeScript `7.0.2` (`strict: true`, `Node16`), Express `5.2.1`, `@modelcontextprotocol/sdk` `1.32.2` (`^1.30.0`), `better-sqlite3` `13.0.3`, `pg` `8.23.1` (`^8.16.0`), `zod` `4.6.7` (`^4.6.5`), `helmet` `8.3.0`, `express-rate-limit` `8.7.0`, `autocannon` `9.0.0`, `fast-check` `5.0.1`, Python SDK `agentguard-mcp-sdk` (`httpx>=0.24.0`, `pydantic>=2.0.0`).
- **Storage Backends:** Dual `RepositoryFactory`: default `sqlite` (`better-sqlite3` WAL, `timeout=5000`, `foreign_keys=ON`) and optional `postgres` (`pg.Pool` max `20`, L1 cache `2000ms`, schema initialized lazily on connect). Live PG runtime is UNVERIFIED here.
- **Ports & Env Vars:** HTTP binds `HOST` (`127.0.0.1` in dev mode, `0.0.0.0` otherwise) on `PORT` (`3000`); ~42 env vars spanning auth (`AGENTGUARD_ADMIN_KEY`, `AGENTGUARD_API_KEY`, `AGENTGUARD_DEV_MODE`), DB (`STORAGE_BACKEND`, `AGENTGUARD_DB_PATH`, `DATABASE_URL`, `PG_POOL_MAX`), HTTP (`CORS_ORIGIN`, `TRUST_PROXY`, `MAX_SSE_SESSIONS`), and thresholds (`RATE_LIMIT_MAX`, `CIRCUIT_*`, `EMA_*`, `*_TTL_DAYS`).

---

## 2. GATE RESULTS

| Gate | Command / Check | Status | Result & Exact Numbers | Reason / Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Build** | `npm run build` (`tsc`) | **PASS** | Exit `0`; compiles cleanly to `dist/` | `tsconfig.json` (`strict: true`) |
| **Lint** | `which eslint biome` / `tsc --noUnusedParameters` | **FAIL** | Missing linter config (`package.json`); `2` unused-param & `39` unchecked-index TS errors (`01-baseline.md`) | No ESLint/Biome configured |
| **Typecheck** | `tsc --noEmit` | **PASS** | Exit `0` (`0` errors under project `tsconfig.json`) | `--noUncheckedIndexedAccess` fails (`39`) |
| **Tests (SQLite)** | `npm test` | **PASS** | **`114/114` pass**, `0` fail, `0` skipped (`41` suites); Python SDK: **`5/5` pass** | Includes 5 new audit suites; mock PG: `5/5` pass |
| **Tests (Postgres)** | `STORAGE_BACKEND=postgres` (`108`-test baseline) | **FAIL** | `54` pass, `50` fail, `4` cancelled | Offline `127.0.0.1:59999`; PG not installed |
| **Coverage %** | `node --import tsx --test --experimental-test-coverage` | **PASS** | **`84.89%` lines, `76.42%` branches, `77.55%` funcs** (`80/70/75` gate exited `0`) | Excluding `dist/**` and `tests/**` |
| **npm audit** | `npm audit --json` | **NOT RUN** | HTTP `403 Forbidden` (no vulnerability counts) | Offline sandbox blocks `registry.npmjs.org` |
| **Secret Scan** | `gitleaks` / `trufflehog` (CLI) | **NOT RUN** | Binaries absent locally; local regex over `37` commits flagged `agentguard.db` & `scratch/` | Wired in `.github/workflows/ci.yml` |
| **CodeQL / Semgrep** | `codeql` / `semgrep` CLIs | **NOT RUN** | Neither CLI installed locally | CodeQL added to `.github/workflows/ci.yml` |
| **Docker / Trivy** | `docker` / `trivy` CLIs | **NOT RUN** | Neither CLI installed locally | Wired in `.github/workflows/ci.yml` |
| **Load Test** | `DURATION_SECONDS=10 node load-test/soak_audit.mjs` | **PARTIAL** | `5,746` reqs (`574.6 rps`), **`p50=22ms, p95=46ms, p99=50ms`**, `0` errors; RSS `100.84 -> 436.58 MB` | 10s run passed; **30m soak NOT RUN** |

---

## 3. FINDINGS TABLE

*(Sorted Critical -> High -> Medium -> Low; `0` Critical, `7` High, `25` Medium, `14` Low = `46` total)*

| ID | Area | Severity | CWE | File:line | One-line description | Reproduced? (Y/N + test name) | Proposed fix | Effort |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **AG-001** | Auth/Tenancy | **High** | CWE-636 | `src/utils/auth.ts:177-194`, `src/index.ts:534`, `src/middleware/requestLogger.ts:56` | Missing `AsyncLocalStorage` context silently falls back to `default-tenant` in HTTP mode | Y (`docs/audit/03-auth-tenancy.md` repro) | Gate `default-tenant` to stdio mode; throw `MissingTenantContextError` in HTTP | S |
| **AG-002** | Input/ReDoS | **High** | CWE-1333 | `src/tools/validateToolResponse.ts:31-42` | `isSafeRegexPattern` bypassed by `(a\|a?){2,}b$`, freezing event loop >4s on 22 chars | Y (`docs/audit/04-input.md` repro + MCP call) | Replace regex heuristics with AST validator or linear-time `re2` | M |
| **AG-003** | SQLite Storage | **High** | CWE-400 | `src/db/schema.ts:42-48`, `src/repositories/sqliteRepository.ts:1270-1276` | `journal_mode=WAL` runs before `auto_vacuum=INCREMENTAL`, keeping `auto_vacuum=0`; no WAL checkpoint | Y (`auditDataReliability.test.ts`: `auto_vacuum=NONE`) | Set `auto_vacuum=INCREMENTAL` before WAL/schema creation; add WAL checkpoints | S |
| **AG-004** | Health Probes | **High** | CWE-703 | `src/repositories/factory.ts:123-136`, `src/index.ts:1067-1141` | SQLite `getDatabaseHealth()` never queries DB (`healthy: true` after `db.close()`); no `/readyz` drain | Y (`auditDataReliability.test.ts`: `SQLite health check`) | Query `SELECT 1` for SQLite health; add `/livez` & `/readyz` `503` drain flag | S |
| **AG-005** | Retention/Lock | **High** | CWE-400 | `src/repositories/sqliteRepository.ts:1253-1268`, `src/db/schema.ts:184-272` | Unbounded `metric_observations`/`call_logs` growth; full-scan retention `DELETE`s; no `SQLITE_BUSY` retry | Y (`auditDataReliability.test.ts`: `EXPLAIN QUERY PLAN` & `BUSY`) | Index retention timestamps, batch `LIMIT` deletes, retry transient `SQLITE_BUSY` | M |
| **AG-006** | Migrations | **High** | CWE-1188 | `src/db/schema.ts:139-146,208-216,404`, `src/repositories/postgresRepository.ts:321` | Legacy upgrades wipe rows via `DROP TABLE`; `schema_migrations` non-gating and unused on Postgres | Y (`auditDataReliability.test.ts`: `DROP TABLE migration`) | Use transactional versioned copy-and-swap migrations on both backends | M |
| **AG-007** | Supply Chain | **High** | CWE-312 | Git commits `2eac2a9..21d7803` (`agentguard.db`, `scratch/*`) | Full git history retains up to `9.77 MB` SQLite binary DB snapshots and scratch scripts | Y (`07-supply-chain.md`: `git log --stat agentguard.db`) | Scrub history with `git filter-repo`; rotate any historical credentials | M |
| **AG-008** | SSRF | **Medium** | CWE-918 | `src/utils/ssrfGuard.ts:168-179`, `src/utils/webhookDispatcher.ts:62` | Trailing-dot hostnames (`localhost.`, `metadata.google.internal.`) bypass static blocklist | Y (`02-ssrf.md` `F-SSRF-01` repro) | Strip trailing dots `.replace(/\.+$/, "")`; resolve DNS on webhook creation | S |
| **AG-009** | SSRF/TLS | **Medium** | CWE-319 | `src/utils/ssrfGuard.ts:560-587` | `https://` -> `http://` redirects allowed, leaking custom headers and `307`/`308` bodies plaintext | Y (`auditSsrfWebhooks.test.ts` + `02-ssrf.md`) | Block HTTPS-to-HTTP protocol downgrades by default | S |
| **AG-010** | SSRF/DoS | **Medium** | CWE-400 | `src/utils/ssrfGuard.ts:490,527-550` | Oversized bodies aren't stream-aborted; idle socket timeout resets on slow trickle (`909ms`/`250ms`) | Y (`02-ssrf.md` `F-SSRF-05` repro) | Call `res.destroy()`/`req.destroy()` at cap; enforce total deadline timer | S |
| **AG-011** | Admin API | **Medium** | CWE-20 | `src/index.ts:807,900-1046`, `src/repositories/sqliteRepository.ts:261` | Repeated `?tenant_id=a&tenant_id=b` throws 500 `RangeError` stack on `/admin/circuits` | Y (`01.md` `F-01` repro) | Validate single-string query params (`400` on arrays) & catch errors | S |
| **AG-012** | Admin API | **Medium** | CWE-400 | `src/index.ts:955-958`, `src/utils/webhookDispatcher.ts:208` | Negative `?limit=-1` bypasses SQLite row cap on `/admin/webhooks/deliveries` | Y (`01.md` `F-02` repro) | Clamp `limit` to `[1, 1000]` in route and store | S |
| **AG-013** | Rate Limiting | **Medium** | CWE-636 | `sqliteRepository.ts:957-959`, `postgresRepository.ts:1509`, `rateLimiter.ts:63-83` | `consumeRateLimitUnit` and `getMonthlyCallCount` fail **open** on DB errors (`allowed: true`) | Y (`01.md` `F-03` mock outage repro) | Add bounded in-memory fallback limiter / configurable fail-closed mode | M |
| **AG-014** | Checkpoints | **Medium** | CWE-400 | `src/tools/logCheckpoint.ts:53-55,84-86,143-171` | Unbounded `metadata`/`tool_input` permit ~2 MB blobs (`x10,000`); non-atomic PG loop check | Y (`01.md` `F-04` repro; PG race UNVERIFIED) | Enforce serialized JSON byte/key/depth limits & transactional loop check | M |
| **AG-015** | Quotas | **Medium** | CWE-362 | `src/utils/rateLimiter.ts:68-84,174`, `src/index.ts:199` | Monthly quota TOCTOU race (`5s` cache + post-handler insert) lets parallel calls pass `1004/1000` | Y (`03-auth-tenancy.md` `F-AT-02` repro) | Reserve quota atomically in DB bucket at request ingress | M |
| **AG-016** | Transport | **Medium** | CWE-400 | `src/index.ts:446` | `express.json({ limit: "2mb" })` has no nesting depth limit (`1500`-deep JSON accepted `200`) | Y (`03-auth-tenancy.md` `F-AT-03` repro) | Reject JSON depth `> 64` with `400 JSON_DEPTH_EXCEEDED` | S |
| **AG-017** | Admin Auth | **Medium** | CWE-307 | `src/index.ts:715-723`, `src/utils/apiKeyStore.ts:45` | `/admin` allows `120 req/min/IP` with no failed-auth lockout; multi-node key cache `30s` revocation lag | Y (`03-auth-tenancy.md` `F-AT-04` repro) | Add failed-attempt `skipSuccessfulRequests` limiter & reduce cache TTL | S |
| **AG-018** | Validation | **Medium** | CWE-20 | `validateToolResponse.ts:46-59`, `detectAnomaly.ts:248`, `getSessionHistory.ts:57` | Missing `.finite()` on custom `min`/`max` rules and missing `.max()` item/string bounds in schemas | Y (Inspection + schema checks in `04-input.md`) | Add `.finite()` and bounded array/key/string `.max()` limits | S |
| **AG-019** | Logging/Errors | **Medium** | CWE-117 | `src/index.ts:375-377,444,573-1059` | Unvalidated `X-Request-ID` allows `\t` log injection; bad URI params return HTML error stacks | Y (`04-input.md` `F-IN-03` repro) | Validate `X-Request-ID` regex `^[A-Za-z0-9._-]{1,64}$`; add JSON error middleware | S |
| **AG-020** | Algorithms | **Medium** | CWE-682 | `src/tools/detectAnomaly.ts:338`, `src/utils/metricStore.ts:74` | Hard-coded `stddev >= 1.0` floor masks 99x spikes on `[0, 1]` fractional metrics | Y (`auditAlgorithms.test.ts`: `fractional [0,1]`) | Use relative tolerance + `1e-6` epsilon instead of `1.0` floor | S |
| **AG-021** | Multi-Tenancy | **Medium** | CWE-639 | `sqliteRepository.ts:716`, `postgresRepository.ts:1221`, `schema.ts:98` | Recursive CTE omits `AND c.session_id = ?`, leaking parent checkpoints across sessions | Y (`auditAlgorithms.test.ts`: `cross-session parent leak`) | Filter `c.session_id = ?` in recursive step and scope FKs per tenant/session | S |
| **AG-022** | Algorithms | **Medium** | CWE-682 | `sqliteRepository.ts:716`, `src/tools/causalChain.ts:62,209-221` | `depth < 100` truncation silently drops root & inverts selection to return leaf error as root cause | Y (`auditAlgorithms.test.ts`: `depth<100 CTE truncation`) | Flag `lineage_truncated`, check `!node` before push, prefer deepest ancestor | S |
| **AG-023** | Circuit Breaker | **Medium** | CWE-362 | `src/tools/circuitBreaker.ts:179-203`, `src/utils/circuitStore.ts:127-148` | `HALF_OPEN` lacks single-probe lease; concurrent `get_circuit_state` calls stampede downstream | Y (`auditAlgorithms.test.ts`: `HALF_OPEN concurrent probe`) | Grant atomic single `probe_leased` token during `OPEN -> HALF_OPEN` | M |
| **AG-024** | Concurrency | **Medium** | CWE-362 | `src/utils/metricStore.ts:138-147`, `src/utils/circuitStore.ts:111-147` | Non-atomic `get` + `upsert` fallbacks lose concurrent updates if repo omits atomic tx method | N (PG runtime UNVERIFIED; inspection) | Require atomic transactional methods across all repository implementations | M |
| **AG-025** | Reliability | **Medium** | CWE-248 | `postgresRepository.ts:248-275`, `src/index.ts:1193-1267` | `pg.Pool` lacks `"error"` listener & `statement_timeout`; no `unhandledRejection` hook or HTTP timeouts | Y (`auditDataReliability.test.ts`: `bounded pool defaults`) | Register `pool.on("error")`, `statement_timeout`, HTTP timeouts, `unhandledRejection` | S |
| **AG-026** | Transactions/FK | **Medium** | CWE-362 | `postgresRepository.ts:1422-1434`, `src/db/schema.ts:97-272` | Postgres `deleteTenantCascade` runs 10 un-transacted queries; 7 tenant tables lack `tenant_id` FK | Y (`auditDataReliability.test.ts`: `deleteTenantCascade`, `FK`) | Wrap cascade in `runInTransaction`; add `tenant_id` FKs where appropriate | M |
| **AG-027** | Configuration | **Medium** | CWE-1188 | `src/repositories/factory.ts:44-55`, `src/index.ts:1169-1188` | Typo `STORAGE_BACKEND` silently uses SQLite; Postgres connect unawaited & bad `PORT` crashes late | Y (`auditDataReliability.test.ts`: `typo_db` & `06` repros) | Validate env w/ Zod upfront; `await pgPool.connect()` before listening | S |
| **AG-028** | Containers | **Medium** | CWE-829 | `Dockerfile:2,19,22,29,48`, `.dockerignore:1-6` | Unpinned `node:22-slim`, extra `curl` binary for healthcheck, `.dockerignore` omits `.git`/`tests`/`*.db*` | N (No `docker`/`trivy` locally; static inspection) | Pin base SHA256 digest, use Node `fetch()` healthcheck, harden `.dockerignore` | S |
| **AG-029** | Supply Chain | **Medium** | CWE-1357 | `sdk/python/pyproject.toml:22-25`, `package.json:43-51,77` | Unpinned Python `>=` deps; `esbuild` script outside `allowScripts`; `better-sqlite3` conflicts w/ Node 20 | Y (`07-supply-chain.md` lockfile + `01-baseline.md`) | Pin Python deps w/ hashes, decide `engines.node`, add linter + `allowScripts` | M |
| **AG-030** | CI/CD | **Medium** | CWE-1104 | `.github/workflows/ci.yml` | Prior CI lacked CodeQL, dep review, `npm audit`, SBOM, secret scan, Docker/Trivy (**updated; GHA UNVERIFIED**) | Y (`07-supply-chain.md`; CI execution UNVERIFIED) | Verify newly added `.github/workflows/ci.yml` jobs on GitHub Actions | M |
| **AG-031** | Documentation | **Medium** | CWE-1059 | `README.md:59-60`, `docs/admin_console_guide.md:59-190` | Docs make false technical claims (`64MB mmap`, `immutable` logs, `256-bit` keys, `1 test call`, `<10ms`) | Y (`08-claims-oss.md` claim checks) | Reword docs to match code or implement missing features | S |
| **AG-032** | Performance | **Medium** | CWE-400 | `src/index.ts:218-330,554-555`, `load-test/soak_audit.mjs` | Per-request `createMcpServer()` balloons RSS `100.8 -> 436.6 MB` over 10s (`p50=22ms, p99=50ms`) | Y (`soak_audit.mjs` 10s run; 30m UNVERIFIED) | Reuse stateless `McpServer` schema instance; run 30-min soak | M |
| **AG-033** | Info Disclosure | **Low** | CWE-200 | `src/index.ts:1067-1141,509` | Unauthenticated `/health` and `GET /mcp` expose cross-tenant totals, open circuits, and tools | Y (`01.md` `F-05` repro) | Restrict unauth `/health` to `{ status, healthy }` | S |
| **AG-034** | SSRF | **Low** | CWE-918 | `src/utils/ssrfGuard.ts:182,274` | Direct `getSSRFBlockCategory`/`isPrivateOrReservedIP` return `null` on integer/octal/hex IP strings | Y (`02-ssrf.md` `F-SSRF-02` repro) | Canonicalize non-URL strings inside helper | S |
| **AG-035** | SSRF | **Low** | CWE-918 | `src/utils/ssrfGuard.ts:450-465`, `webhookDispatcher.ts:50-71` | Outbound HTTP requests permit non-HTTP ports (`:22`, `:6379`) | Y (`02-ssrf.md` `F-SSRF-04` repro) | Default allowlist to `80, 443` unless overridden | S |
| **AG-036** | Webhooks | **Low** | CWE-294 | `src/utils/webhookDispatcher.ts:62,115,274,285` | HMAC `v1` omits header `t=` timestamp; webhook secrets stored plaintext in DB | Y (`02-ssrf.md` `F-WH-01/02` repro) | Sign `${t}.${body}` and encrypt `webhooks.secret` at rest | M |
| **AG-037** | CORS/Transport | **Low** | CWE-942 | `src/index.ts:433-442,555,620` | Unset `CORS_ORIGIN` defaults `*` in non-prod keyed mode; SDK DNS rebind flag unset when keyed | Y (`03-auth-tenancy.md` `F-AT-05`) | Default `CORS_ORIGIN=false` across all environments | S |
| **AG-038** | Admin UI/CSP | **Low** | CWE-693 | `src/index.ts:739-742`, `public/admin.html` | `/admin` CSP permits `'unsafe-inline'` scripts/handlers and `http:/https:` `connect-src` | Y (Inspection in `04-input.md` `F-IN-04`) | Externalize script to `/admin/app.js` and lock CSP to `'self'` | M |
| **AG-039** | Algorithms | **Low** | CWE-682 | `src/utils/metricStore.ts:87-89` | EMA variance omits `(1 - alpha)` factor, inflating stationary variance by `1/(1-alpha)` | Y (`auditAlgorithms.test.ts`: `Finch EWMA mean`) | Multiply incremental variance by `(1 - alpha)` | S |
| **AG-040** | Algorithms | **Low** | CWE-682 | `src/utils/metricStore.ts:74-84` | Regime shift after zero-variance warmup trips `>30%` Winsorization into `BASELINE_DEGRADED` | Y (`auditAlgorithms.test.ts`: `regime-shift`) | Use sliding-window outlier tracking instead of cumulative ratio | M |
| **AG-041** | Algorithms | **Low** | CWE-20 | `src/tools/detectAnomaly.ts:87-97,128` | Direct `NaN` reaching `detectNumeric` returns `{ anomaly_detected: false, severity: "critical" }` | Y (`auditAlgorithms.test.ts`: `tiny samples & NaN`) | Guard `Number.isFinite` inside `detectNumeric` | S |
| **AG-042** | Concurrency | **Low** | CWE-362 | `src/tools/circuitBreaker.ts:263-284` | Non-atomic `reset_circuit` read-then-upsert overwrites concurrent failure trip back to `CLOSED` | Y (`auditAlgorithms.test.ts`: `reset_circuit race`) | Add atomic repository `resetCircuit` transaction | S |
| **AG-043** | Algorithms | **Low** | CWE-682 | `src/tools/causalChain.ts:151-166` | Overlap between failed node & tail slice caps `analyze_causality` graph at `1999` not `2000` | Y (`auditAlgorithms.test.ts`: `MAX_GRAPH_NODES=2000`) | Fill `preserved` in reverse until size reaches `2000` | S |
| **AG-044** | Backups | **Low** | CWE-362 | Repo-wide (`06-data-reliability.md` `F-REL-08`) | No online SQLite WAL snapshot utility (`db.backup()` / `VACUUM INTO`) or Postgres restore runbook | N (Verified absent via repo grep) | Add online SQLite backup CLI & PG restore runbook | M |
| **AG-045** | OSS Governance | **Low** | — | Repo root & `.github/` (`08-claims-oss.md`) | Missing `CONTRIBUTING`, `CODE_OF_CONDUCT`, issue/PR templates, `CODEOWNERS`, Dependabot, STRIDE doc | Y (Directory & file audit in `08-claims-oss.md`) | Add OSS templates, STRIDE model, full config ref, Apache-2.0 | M |
| **AG-046** | Code Hygiene | **Low** | — | `src/` (`01-baseline.md`, `08-claims-oss.md`) | `17` dead exported symbols (`0` refs), `2` unused params, `39` `--noUncheckedIndexedAccess` errors | Y (`tsc` checks + AST export scan in `08-claims-oss.md`) | Remove dead exports/shims and resolve strict TS flags | M |

---

## 4. CRITICAL AND HIGH DETAIL

*(0 Critical findings identified; 7 High findings detailed below.)*

### AG-001 — Missing `AsyncLocalStorage` Tenant Context Fails Open to `"default-tenant"`
- **Excerpt (`src/utils/auth.ts:177-193`):**
  ```ts
  export function getTenantContext(): TenantIdentity {
      const active = tenantContextStorage.getStore();
      if (active) return active;

      const stdioScopesRaw = process.env.AGENTGUARD_STDIO_SCOPES?.trim();
      const stdioScopes = stdioScopesRaw
          ? stdioScopesRaw.split(",").map((s) => s.trim()).filter(Boolean)
          : undefined;

      return {
          tenant_id: process.env.AGENTGUARD_STDIO_TENANT_ID?.trim() || "default-tenant",
          project_id: process.env.AGENTGUARD_STDIO_PROJECT_ID?.trim() || "default-project",
          env: process.env.NODE_ENV === "production" ? "production" : "development",
          rate_limit: 10000,
          ...(stdioScopes && stdioScopes.length > 0 ? { scopes: stdioScopes } : {}),
      };
  }
  ```
- **Reproduction:** Recorded in `docs/audit/03-auth-tenancy.md` (`REPRO_MISSING_ALS_CONTEXT`): invoking `getTenantContext()` outside `tenantContextStorage.run(...)` returned `{"tenant_id":"default-tenant","project_id":"default-project"}`; similarly `POST /mcp` (`src/index.ts:534`) initializes `baseCtx` to `"default-tenant"` if `req.tenantIdentity` is absent.
- **Impact:** Any async context loss across callbacks/promises or misconfigured HTTP middleware silently routes operations into `default-tenant` data and quotas instead of failing closed.
- **Recommended Fix:** Restrict the `"default-tenant"` fallback exclusively to explicit stdio transport mode (`MCP_TRANSPORT=stdio` / `--stdio`), throw a typed `MissingTenantContextError` whenever HTTP mode calls `getTenantContext()` without an active `AsyncLocalStorage` store, and reject `POST /mcp` at ingress if `req.tenantIdentity` is undefined.

### AG-002 — ReDoS Heuristic Bypass in `validate_tool_response` (`isSafeRegexPattern`)
- **Excerpt (`src/tools/validateToolResponse.ts:31-42`):**
  ```ts
  export function isSafeRegexPattern(pattern: string): boolean {
      if (!pattern || pattern.length > 256) return false;
      // Reject backreferences (\1..\9) and lookbehinds
      if (/\\[1-9]|(?<!\\)\(\?<[=!]/.test(pattern)) return false;
      // Reject nested quantifiers: quantified group containing inner quantifier, e.g. (a+)+, (\w*)*, ([a-z]+){2,}
      if (/\([^)]*(?:[+*]|\{\d+,?\d*\})[^)]*\)(?:[+*?]|\{\d+,?\d*\})/.test(pattern)) return false;
      // Reject adjacent / stacked quantifiers like a++, a*+, a**
      if (/(?:[+*]|\{\d+,?\d*\})\s*[+*]/.test(pattern)) return false;
      // Reject quantified alternation groups with overlapping branches: (a|b)+ with quantifiers or wildcards inside
      if (/\([^)]*\|[^)]*\)(?:[+*]|\{\d+,\})/.test(pattern) && /[.*+]/.test(pattern)) return false;
      return true;
  }
  ```
- **Reproduction:** Recorded in `docs/audit/04-input.md` (`F-IN-01`): calling `isSafeRegexPattern("(a|a?){2,}b$")` returns `true` (line 36 omits `?`, line 40 checks only `[.*+]`), and executing `validate_tool_response` or `.test("aaaaaaaaaaaaaaaaaaaaaac")` froze Node's event loop for `4,113 ms` on 22 characters and exceeded `10s` on 28 characters.
- **Impact:** Any scoped tenant caller passing custom `rules[].pattern` to `validate_tool_response` can trigger single-threaded CPU exhaustion across all tenants sharing the Node.js instance.
- **Recommended Fix:** Replace heuristic regex-over-regex filtering with a linear-time regex engine (`re2` / WASM RE2) or an AST-based star-height/ambiguity verifier.

### AG-003 — Broken SQLite `auto_vacuum=INCREMENTAL` Ordering & Zero WAL Checkpointing
- **Excerpt (`src/db/schema.ts:39-51`):**
  ```ts
  const db = new Database(DB_PATH);

  // WAL mode for concurrent read performance and crash safety
  db.pragma("journal_mode = WAL");

  // Busy timeout of 5000ms for concurrent writer safety
  db.pragma("timeout = 5000");

  // Incremental auto-vacuum mode to keep storage bounded without full locks
  db.pragma("auto_vacuum = INCREMENTAL");

  // Enforce relational integrity on all foreign key constraints
  db.pragma("foreign_keys = ON");
  ```
- **Reproduction:** Test `"verifies WAL, busy_timeout, foreign_keys and reproduces auto_vacuum=NONE bug leaving freed pages unreclaimed"` in `tests/auditDataReliability.test.ts` inserts 2,000 old `call_logs` rows (`421,888` bytes), deletes all 2,000 rows via `runDatabaseMaintenance()`, and confirms `PRAGMA auto_vacuum` is `0` (`NONE`) and file size remains `421,888` bytes.
- **Impact:** `PRAGMA incremental_vacuum` inside maintenance reclaims zero disk space because enabling `WAL` initializes database header state before `auto_vacuum = INCREMENTAL` executes, while missing `wal_checkpoint` calls permit unbounded `-wal` growth under continuous load.
- **Recommended Fix:** Apply `db.pragma("auto_vacuum = INCREMENTAL")` before setting `journal_mode = WAL` on new databases, run a one-time `VACUUM` migration when existing DBs report `auto_vacuum === 0`, and invoke bounded `PRAGMA wal_checkpoint(PASSIVE)` / `TRUNCATE` inside maintenance.

### AG-004 — False-Positive SQLite Health Check & Missing Readiness Drain
- **Excerpt (`src/repositories/factory.ts:123-136`):**
  ```ts
      public async getDatabaseHealth(): Promise<IDatabaseHealth> {
          if (this.backend === "postgres" && this.pgPool) {
              return this.pgPool.checkHealth();
          }

          const start = performance.now();
          const latency_ms = Number((performance.now() - start).toFixed(2));
          return {
              healthy: true,
              backend: "sqlite",
              connection_pooled: false,
              latency_ms,
          };
      }
  ```
- **Reproduction:** Test `"reproduces false-positive SQLite health check after db.close()..."` in `tests/auditDataReliability.test.ts` initializes `RepositoryFactory`, closes the underlying `better-sqlite3` handle (`localDb.close()`), calls `factory.getDatabaseHealth()`, and observes `{ healthy: true, backend: "sqlite", latency_ms: 0 }`.
- **Impact:** Container orchestrators polling `/health` continue routing traffic to broken SQLite instances (closed handle, disk full, read-only volume) and receive `200 OK` instead of `503` during `SIGTERM` shutdown draining.
- **Recommended Fix:** Execute `db.prepare("SELECT 1").get()` inside `getDatabaseHealth()` for SQLite (returning `healthy: false` on error), add dedicated lightweight `/livez` and `/readyz` endpoints, and fail readiness immediately with `503` once `SIGTERM` initiates drain.

### AG-005 — Unbounded Telemetry Growth & Full-Table-Scan Retention Deletes Without `SQLITE_BUSY` Retry
- **Excerpt (`src/repositories/sqliteRepository.ts:1252-1268`):**
  ```ts
      }): ControlPlaneMaintenanceResult {
          const deleted = db.transaction(() => {
              const cp = db.prepare(`DELETE FROM session_checkpoints WHERE created_at < ?`).run(cutoffs.sessionCutoff);
              const obs = db.prepare(`DELETE FROM metric_observations WHERE recorded_at < ?`).run(cutoffs.sessionCutoff);
              const calls = db.prepare(`DELETE FROM call_logs WHERE called_at < ?`).run(cutoffs.callLogCutoff);
              const audit = db.prepare(`DELETE FROM admin_audit_logs WHERE created_at < ?`).run(cutoffs.auditCutoff);
              const whd = db.prepare(`DELETE FROM webhook_deliveries WHERE delivered_at < ?`).run(cutoffs.sessionCutoff);
              const rl = db.prepare(`DELETE FROM rate_limit_buckets WHERE window_start < ?`).run(cutoffs.rateBucketCutoffMs);
              return { checkpoints: cp.changes, observations: obs.changes, ... };
          })();
  ```
- **Reproduction:** Tests `"verifies indexed hot paths vs full table scans in runMaintenance via EXPLAIN QUERY PLAN"` and `"confirms partial tenant_id FK enforcement and SQLITE_BUSY throw under exclusive writer contention"` in `tests/auditDataReliability.test.ts` prove `SCAN call_logs`, `SCAN metric_observations`, `SCAN webhook_deliveries`, `SCAN session_checkpoints`, and uncaught `SQLITE_BUSY` under writer lock contention.
- **Impact:** `metric_observations` and `call_logs` grow unboundedly between 6-hour sweeps (`SESSION_TTL_DAYS=30`, `CALL_LOG_TTL_DAYS=90`), and unbatched single-transaction full table scans lock out concurrent tool writes beyond the 5000ms busy timeout.
- **Recommended Fix:** Create leading indexes on retention timestamp columns (`called_at`, `recorded_at`, `created_at`, `delivered_at`, `window_start`), batch retention deletes in bounded chunks (e.g., 5,000 rows per iteration), cap retained observations per metric, and add jittered retry logic for `SQLITE_BUSY`.

### AG-006 — Destructive `DROP TABLE` Migrations & Non-Versioned Postgres Schema Upgrades
- **Excerpt (`src/db/schema.ts:138-147`):**
  ```ts
      // Check if circuit_breakers needs migration (e.g. primary key update)
      try {
          const cbInfo = db.prepare(`PRAGMA table_info(circuit_breakers)`).all() as { name: string; pk: number }[];
          if (cbInfo.length > 0) {
              const hasTenant = cbInfo.some((c) => c.name === "tenant_id");
              if (!hasTenant) {
                  db.exec(`DROP TABLE circuit_breakers;`);
              }
          }
      } catch { /* ignore */ }
  ```
- **Reproduction:** Test `"reproduces destructive DROP TABLE migration wiping legacy circuit_breakers rows"` in `tests/auditDataReliability.test.ts` seeds an `OPEN` circuit (`failure_count: 7`) into a pre-tenant `circuit_breakers` table, initializes `src/db/schema.ts`, and verifies `0` rows survive. Sibling logic exists at `schema.ts:208-216` (`metric_baselines`), while `POSTGRES_SCHEMA_SQL` (`postgresRepository.ts:321-324`) never records versions in `schema_migrations` or runs `ALTER TABLE` upgrades.
- **Impact:** Upgrading an older database silently destroys circuit breaker and baseline history, while PostgreSQL deployments lack idempotent column evolution across releases.
- **Recommended Fix:** Implement ordered, idempotent, transactional migrations keyed by `schema_migrations` on both SQLite and PostgreSQL, preserving rows via temporary table copy-and-rename instead of `DROP TABLE`.

### AG-007 — Multi-Megabyte SQLite Database & Scratch Scripts Retained in Git History
- **Excerpt (`git log --all --stat` & commit `ecfe95d` evidence in `docs/audit/07-supply-chain.md`):**
  ```text
  e9f79a4 fix: harden security...   | agentguard.db | Bin 167936 -> 0 bytes
  21d7803 Publish version 3.1.2     | agentguard.db | Bin 159744 -> 167936 bytes
  9555f26 Clean workspace           | agentguard.db | Bin 151552 -> 159744 bytes
  e8c699d Admin panel ... v3.1.0    | agentguard.db | Bin 9777152 -> 151552 bytes
  ecfe95d Separate Admin Console    | agentguard.db | Bin 9027584 -> 9777152 bytes
  ecfe95d Separate Admin Console    | scratch/debug_call.cjs, scratch/test_v3_local.{js,cjs}
  ```
- **Reproduction:** Verified in `docs/audit/07-supply-chain.md` via `git log --all --stat --oneline -- agentguard.db` and `git show --stat ecfe95d`.
- **Impact:** Although deleted from `HEAD` at `e9f79a4`, any clone retains 11 historical commits carrying up to `9.77 MB` snapshots of `agentguard.db` plus old scratch scripts, risking exposure of historical local/test keys, webhooks, or tenant records.
- **Recommended Fix:** Purge `agentguard.db` and `scratch/` from full git history using `git filter-repo`, force-push rewritten history once coordinated with contributors, rotate any real credentials present during that development period, and gate commits via `gitleaks` in CI.

---

## 5. CLAIMS VS REALITY

| Claim | Where stated | TRUE / PARTIAL / FALSE | Evidence | Suggested wording |
| :--- | :--- | :--- | :--- | :--- |
| Zero-config SQLite (WAL mode with 64MB mmap) | `README.md:59` | **FALSE** | `src/db/schema.ts:42-51` sets WAL, `timeout=5000`, broken `auto_vacuum`, FK `ON`; `mmap_size` is never set. | Zero-config SQLite (WAL mode, 5s busy timeout, relational FK enforcement). |
| Append-only / immutable security audit log | `README.md:60`, `docs/admin_console_guide.md:190` | **FALSE** | `runMaintenance` deletes rows (`sqliteRepository.ts:1257`, `postgresRepository.ts:1788`); no DB triggers or hash-chaining. | TTL-retained administrative audit log (`AUDIT_LOG_TTL_DAYS`). |
| Generates a cryptographically strong 256-bit API key | `docs/admin_console_guide.md:130` | **FALSE** | `apiKeyStore.ts` generates `crypto.randomBytes(24)` = `192` bits (`ag_live_` + 48 hex chars). | Generates a cryptographically random 192-bit API key (`256-bit` after upgrade). |
| `HALF_OPEN` allows 1 test call through | `docs/admin_console_guide.md:163` | **FALSE** | `auditAlgorithms.test.ts` proves concurrent `get_circuit_state` calls all receive `HALF_OPEN` probe prompts (`AG-023`). | Transitions `OPEN -> HALF_OPEN` after cooldown so callers can test recovery (implement single-probe lease first). |
| Avg DB response `< 10ms` / Sub-ms p50/p95/p99 latency | `docs/admin_console_guide.md:59`, `load-test/benchmark_hotpath.mjs:4-5` | **PARTIAL** | `<1ms` holds only for in-memory L1 `getCircuit()` cache; 10s HTTP `POST /mcp` load test measured `p50=22ms, p95=46ms, p99=50ms`. | Sub-millisecond latency for L1 cache reads; ~22ms p50 / ~50ms p99 for stateless HTTP `/mcp` calls. |
| Suspending tenant instantly returns `403 Forbidden` | `docs/admin_console_guide.md:115` | **PARTIAL** | `verifyApiKeyByHash` returns `null` -> HTTP **`401 Unauthorized`**; immediate locally, up to `30s` lag on PG replicas. | Suspending a tenant returns `401 Unauthorized` (immediate locally, <=30s across Postgres replicas). |
| Signature-based prompt injection & fail-closed keys | `README.md:50,107-109`, `SECURITY.md` | **TRUE** | Verified by `auditInputFuzz.test.ts`, `auth.test.ts`, and `serverProcess.test.ts`. | Accurate as written. |
| `v3.2.0 Enterprise` / Production-grade reliability | `README.md:5`, `package.json:4` | **PARTIAL** | Core security controls pass tests, but 7 High findings (`AG-001`..`AG-007`) and live PG verification remain open. | Accurate once Release Blockers in Section 8 are resolved. |
| Air-gapped, SOC2, zero-trust, ACID, VPC-native | Not present in docs | **ABSENT** (`FALSE` if claimed) | Verified 0 matches via `grep`; no SOC2 audit, no mTLS/SPIFFE, PG cascade non-ACID, npm audit offline blocked. | Do not claim without supporting compliance/architecture controls. |

---

## 6. WHAT WORKS WELL
- **SSRF CIDR & IP-Pinning Controls:** All required special-use IPv4/IPv6 ranges (`0.0.0.0/8`, `::ffff:7f00:1`, `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `2001::/32`, `192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4`, metadata), DNS rebinding TOCTOU flips, TLS SAN/SNI pinning, redirect auth stripping, and `HTTP_PROXY` bypass immunity passed (`tests/auditSsrfWebhooks.test.ts` all 5 `it()` cases + `tests/ssrf.test.ts` all 15 `it()` cases).
- **Strict Auth & Two-Tenant IDOR Isolation:** Key-role separation (`AGENTGUARD_ADMIN_KEY` != `AGENTGUARD_API_KEY`), scoped rejection across single/batch/SSE transports, exact-credential SSE `/messages` binding, localhost Host/Origin gating, cookie-free admin console, and Tenant A vs Tenant B IDOR isolation across all 12 tools & 17 admin routes passed (`tests/serverProcess.test.ts`, `tests/auth.test.ts`, `tests/tenant.test.ts`, `tests/auditAuthTenancy.test.ts`).
- **SQL Injection & Prototype Pollution Defense:** Parameterized queries (`?` / `$n`), dynamic `IN`, and `escapeHtml` in `public/admin.html` resisted `fast-check` fuzzing and stored XSS payloads, and `validate_tool_response` blocked `__proto__` / `constructor.prototype` pollution (`tests/auditInputFuzz.test.ts` all 5 `it()` cases).
- **Core Stateful Engine (SQLite Atomic Paths & State Machine):** Circuit breaker state transitions (`CLOSED -> OPEN -> HALF_OPEN -> CLOSED`, stale `HALF_OPEN` recovery, restart reload via SQLite), SQLite concurrent baseline atomic writes (`20/20` count), `fast-check` EMA/circuit invariants, and webhook HMAC retries passed (`tests/auditAlgorithms.test.ts`, `tests/circuitBreaker.test.ts`, `tests/baseline.test.ts`, `tests/webhooks.test.ts`, `tests/tools.test.ts`, `tests/cache.test.ts`).

---

## 7. NOT TESTED / UNVERIFIED
- **Live PostgreSQL Engine (`STORAGE_BACKEND=postgres`):** `psql`, `postgres`, and `docker` are not installed locally. Mocked SQL tests passed `5/5` (`tests/postgres.test.ts`), while running the `108`-test baseline against offline `127.0.0.1:59999` resulted in `54` pass, `50` fail, `4` cancelled. Real concurrency, `FOR UPDATE` locking, PG query plans, PG RLS/SQLSTATE errors, and multi-node 30s cache propagation remain **UNVERIFIED**.
- **External Security & Container Scanners:** `npm audit` was blocked (`403 Forbidden` offline sandbox), and `gitleaks`, `trufflehog`, `codeql`, `semgrep`, `trivy`, `syft`, `@cyclonedx/cyclonedx-npm`, and `docker` are absent locally. Full execution in `.github/workflows/ci.yml` is **UNVERIFIED**.
- **Python SDK Build & Full 30-Minute Soak:** `python3 -m build --no-isolation sdk/python` lacked offline `setuptools` (`01-baseline.md`), and `load-test/soak_audit.mjs` ran a 10s sample (`30m` continuous soak memory stability and wall-clock `30m` SSE reaper expiration remain **UNVERIFIED**).
- **Live Dual-Stack Public IPv6 & `NODE_USE_ENV_PROXY`:** Not tested against external hosts (forbidden by audit rules).

---

## 8. RELEASE BLOCKERS

### Batch 1 — Fail-Closed Context, Input DoS & Tenancy Isolation
1. **AG-001** (High): Enforce fail-closed `getTenantContext()` in HTTP mode (remove `default-tenant` fallback outside stdio).
2. **AG-002** (High): Replace `isSafeRegexPattern` heuristics with `re2` or AST validator to eliminate event-loop ReDoS.
3. **AG-021** (Medium): Add `AND c.session_id = ?` (`$3` in Postgres) to the recursive CTE and tighten checkpoint FKs.
4. **AG-015** (Medium): Move monthly quota increment into atomic ingress transaction to eliminate TOCTOU overruns.

### Batch 2 — SQLite Durability, Health Probes & Safe Migrations
5. **AG-003** (High): Fix `auto_vacuum=INCREMENTAL` initialization order + one-time `VACUUM` migration + periodic WAL checkpoints.
6. **AG-004** (High): Query `SELECT 1` in SQLite `getDatabaseHealth()`; split `/livez` and `/readyz` returning `503` on shutdown drain.
7. **AG-005** (High): Index retention timestamps, batch `maintenance` deletes, cap `metric_observations`, and retry transient `SQLITE_BUSY`.
8. **AG-006** (High): Replace `DROP TABLE` upgrades with versioned copy-and-rename migrations gated by `schema_migrations` across SQLite & Postgres.
9. **AG-026** (Medium): Wrap `PostgresControlPlaneRepository.deleteTenantCascade` inside `runInTransaction` and add missing tenant FKs.

### Batch 3 — History Scrubbing & Outbound SSRF Hardening
10. **AG-007** (High): Scrub `agentguard.db` and `scratch/` from git history (`git filter-repo`), rotate historical secrets, and verify clean CI scans (`gitleaks`, `npm audit`, `CodeQL`, `Trivy`).
11. **AG-008** (Medium): Strip trailing root dots in `getSSRFBlockCategory` and validate webhook DNS resolution on creation.
12. **AG-009** (Medium): Reject HTTPS-to-HTTP redirect protocol downgrades by default in `executeSSRFRequest`.
13. **AG-010** (Medium): Destroy oversized SSRF streams at `maxBodyBytes` and enforce total wall-clock deadline timers.

### Batch 4 — Algorithm Correctness, Live Postgres & Docs Alignment
14. **AG-020** (Medium): Replace `1.0` stddev floor with relative + `1e-6` epsilon so `[0, 1]` fractional metrics trigger anomaly alerts.
15. **AG-022** (Medium): Flag CTE `depth < 100` truncation, guard `!node` before push, and tie-break `analyze_causality` toward deepest ancestor.
16. **AG-023** (Medium): Grant a single atomic `probe_leased` token on `OPEN -> HALF_OPEN` transitions to prevent probe stampedes.
17. **AG-032** (Medium): Reuse stateless `McpServer` schema allocations to stop `+335 MB/10s` RSS growth, execute full 30-min soak, and run full test suite against live PostgreSQL.
18. **AG-031** (Medium): Reword `README.md` / `docs/admin_console_guide.md` (`64MB mmap`, `immutable`, `256-bit`, `1 test call`, `403`, `<10ms`) to match verified runtime behavior.

---

## 9. OPEN QUESTIONS FOR THE MAINTAINER
1. **License Choice:** Will you switch `LICENSE` from `MIT` to `Apache-2.0` (with a `NOTICE` file) before public enterprise promotion for explicit patent protection?
2. **Supported Node Versions:** Should `.github/workflows/ci.yml` drop Node `20` and enforce `>=22` (matching `package.json`, `better-sqlite3@13.0.3`, and `fast-check@5.0.1`), or downgrade dependencies to support Node `20` LTS?
3. **Failure Mode Policy:** When DB/rate-limiter persistence throws an outage error (`AG-013`), should requests fail **closed** (`503`/`429`), use an in-memory per-instance fallback window, or expose `RATE_LIMIT_FAIL_MODE=closed|fallback`?
4. **Outbound Proxy & Port Policy:** Should `ssrfGuard.ts` continue ignoring `HTTP_PROXY`/`HTTPS_PROXY` directly (`AG-008`..`AG-010`), and should outbound ports be restricted to `80, 443` by default?
5. **Audit Log Retention vs Immutability:** Should `admin_audit_logs` remain TTL-prunable (`AUDIT_LOG_TTL_DAYS`), or become truly append-only/immutable via DB triggers and hash-chaining?
6. **Public Health Telemetry:** Should `GET /health` be stripped to minimal `{ status, healthy }` unauthenticated and cross-tenant usage/circuit counts moved exclusively to `/admin/health`?
