# AgentGuard MCP — Principal Security & Full-Stack E2E Audit Report

- **Branch**: `audit/full-e2e-test`
- **Target Version**: `4.0.0` (`agentguard-mcp-server` npm package & `agentguard-mcp-sdk` Python SDK)
- **Audit Scope**: Phases 1–7 of [`docs/AUDIT_PLAN.md`](AUDIT_PLAN.md) and atomic fix ledger [`PRD_AUDIT.md`](../PRD_AUDIT.md)
- **Execution Environment**: Node `v24.18.0`, npm `11.16.0`, Python `3.14.10`, offline sandboxed verification harness + authenticated `coderabbit_coderabbit` Remote MCP

---

## 1. Executive Summary & Readiness Score

- **Readiness Classification**: **Production-Ready for Single-Node SQLite Deployments; Staging-Gated for Live PostgreSQL & Container Builds**
- **Rationale**:
  - Core backend security and guardrail behavior (multi-tenant isolation, SHA-256 constant-time key verification, SSRF socket pinning & CIDR filtering, linear-time/bounded-worker ReDoS regex guards, HMAC `v2` + AES-256-GCM AAD webhook encryption, atomic monthly quota reservations, and hash-chained audit logging) passed **214/214 unit/integration tests twice in a row** (`45` suites), **155/156 black-box adversarial tests** (`10` suites, `1` PostgreSQL-only suite skipped), **7/7 Python SDK unit tests**, `npm audit` (`0` vulnerabilities across `290` packages after non-breaking `hono` patch `4.13.23 -> 4.13.28`), `npm run verify:action-pins` (`50/50` GitHub Actions SHAs verified), `npm run demo -- --fast`, and an end-to-end live Python SDK test against an ephemeral loopback HTTP server.
  - During Phase 4–6 audit and Ralph Loop execution (`PRD_AUDIT.md`), **1 Major**, **2 Medium**, and **1 Low** container-hardening defects were fixed cleanly: Admin Console fixes in [`public/admin.js`](../public/admin.js) covered by **4 automated DOM/behavior regression tests** in [`tests/adminUi.test.ts`](../tests/adminUi.test.ts), plus scoped volume ownership in [`Dockerfile`](../Dockerfile).
  - Live PostgreSQL (`psql`), live Docker builds/Trivy image scans, Python `pip-audit`/`ruff`/`bandit`/`pytest`, local `coderabbit` CLI, and live Chrome DevTools rendering remain **BLOCKED / NOT TESTED** locally due to missing host binaries/services or unavailable Chrome DevTools port and must pass in GitHub Actions / host verification before final public release tagging.

---

## 2. Pass / Fail / Warn / Not-Tested Matrix

| Layer | Component | Status | Evidence Summary |
|---|---|---|---|
| **1. MCP Server & 12 Tools** | `src/index.ts`, `src/tools/*`, `--stdio`, `/mcp`, `/sse`, `/messages` | **PASS** | `npm test` `214/214` (x2), `test:adversarial` `155/156` (off-tarball MCP + batch + SSE checks), live Python SDK E2E across all 12 tools. |
| **2. Storage (SQLite WAL)** | `src/db/schema.ts`, `src/db/migrations.ts`, `sqliteRepository.ts` | **PASS** | WAL mode, `auto_vacuum = INCREMENTAL`, idempotent `schema_migrations`, double `npm test` with `mkdtempSync` DBs (`0` leaks). |
| **2. Storage (PostgreSQL)** | `src/repositories/postgresRepository.ts`, transactional migrations | **WARN / NOT TESTED LIVE** | Static parameterization check clean (`$1..$N`); mocked PG schema unit suite passed; live `postgres:16` (`test:adversarial:pg` / `Adversarial 11`) **SKIPPED / NOT TESTED** (no local `psql`/Docker). |
| **3. Security & Auth** | `auth.ts`, `apiKeyStore.ts`, `rateLimiter.ts`, `webhookCrypto.ts`, `ssrfGuard.ts` | **PASS / PARTIAL** | `timingSafeEqual`, LRU `keyCache` (10k), `RATE_LIMIT_FAIL_MODE=closed`, `enc:v2:` AAD webhook secrets, HMAC `v2`, SSRF CIDR & IP-pinning, `npm audit` (`0` CVEs across `290` packages) passed; `pip-audit` **NOT TESTED**. |
| **4. Admin Console UI** | `public/admin.html`, `public/admin.js`, `public/admin.css` | **PASS (after fix) / NOT TESTED LIVE** | Fixed `fetchData()` offline/`5xx` false `"Live"` indicator, `scopes: []` `"No access"` badge, and `handleResetCircuit` URL encoding (`tests/adminUi.test.ts`: `4/4`). Live Chrome DevTools **BLOCKED** (`DevToolsActivePort` ENOENT). |
| **4. React Landing Page** | Frontend marketing site | **N/A (NOT PRESENT)** | No React landing page exists in the repository; `public/` serves only the vanilla JS/CSS/HTML Admin Console. |
| **5. Python SDK & Packaging** | `sdk/python/`, `package.json`, `dist/`, wheels/tarballs | **PASS** | `npm run build` (`51` npm pack files, `20` Python sdist entries, `11` wheel entries), `compileall` clean, Python `unittest` `7/7`, live `AgentGuardClient` & `AsyncAgentGuardClient` E2E verified. |
| **6. Container & Deploy** | `Dockerfile`, `deploy/docker-compose.yml`, `deploy/k8s/agentguard.yaml` | **PASS (static) / NOT TESTED RUNTIME** | SHA-pinned base image, non-root `USER node`, Node `HEALTHCHECK`, strict `.dockerignore`; `Dockerfile:41` scoped to `chown -R node:node /app/data`. Runtime `docker build`/`up`/Trivy **NOT TESTED**. |
| **7. Repo Hygiene & Static** | `eslint`, `tsc`, `prettier`, `check-consistency`, `check-versions`, CodeRabbit MCP | **PASS / WARN** | `0` lint errors (`60` `no-explicit-any` warnings `<=71`), strict `tsc` unused checks clean, `check:consistency` `0` errors, `0` tracked `.env`/`.db` secrets. CodeRabbit hosted repo shows `0` deep scans and no `.coderabbit.yaml`. |

---

## 3. Prioritized Findings Table

| ID | Severity | Component | Location | Root Cause | Impact | Status & Exact Remediation |
|---|---|---|---|---|---|---|
| **AUD-001** | **Major** | Admin Console JS | [`public/admin.js`](../public/admin.js) (`L135-157`) | `fetchData()` wrapped all 6 `fetch()` calls in `.catch(() => null)` and did not throw or halt when all requests failed or returned HTTP `>=400`. | When the server went offline or returned HTTP `500`/`403`, `#errorAlert` stayed hidden and `#syncIndicator` falsely rendered `● Live`. | **FIXED** (`AUDIT-001`): Throws `Server unreachable` when all requests return `null` (`● Disconnected`), flags full/partial HTTP failures (`● Error` / `● Degraded`), and verified in [`tests/adminUi.test.ts`](../tests/adminUi.test.ts). |
| **AUD-002** | **Medium** | Admin Console JS | [`public/admin.js`](../public/admin.js) (`L370-376`) | `renderKeysTable()` fell back to `All tools` whenever `k.scopes` was not a non-empty array (`Array.isArray(k.scopes) && k.scopes.length > 0`). | Stored keys with legacy `scopes: []` enforce zero access (`403`) on the backend but were misleadingly displayed as `All tools`. | **FIXED** (`AUDIT-001`): Renders `[]` as `No access`, `null`/`undefined` as `All tools`, and verifies XSS escaping in [`tests/adminUi.test.ts`](../tests/adminUi.test.ts). |
| **AUD-003** | **Medium** | Admin Console JS | [`public/admin.js`](../public/admin.js) (`L423-429`, `L645-648`) | Delegated click handler pre-encoded `data-circuit` before passing it to `handleResetCircuit(circuitName, ...)`, which concatenated `${circuitName}` raw into fetch URLs. | Direct invocations or `/` in circuit names broke route matching unless pre-encoded by callers. | **FIXED** (`AUDIT-001`): Moved `encodeURIComponent(circuitName)` into `handleResetCircuit()` cleanly; verified in [`tests/adminUi.test.ts`](../tests/adminUi.test.ts). |
| **AUD-004** | **Medium** | CodeRabbit / History | [`PRD.md`](../PRD.md) (`TASK-009`–`010`) | Public GitHub repo (`sreejith1357/agentguard-mcp`) has `0` hosted scans and no `.coderabbit.yaml`. Git history (`f11cd19`..`21d7803`, deleted in `e9f79a4`) includes historical `agentguard.db` blobs (`10` `api_keys`, `3` `tenants`, `0` `webhooks`) and `ecfe95d`..`9555f26` `scratch/*` scripts with hardcoded test key literals. | Hosted CodeRabbit uses `chill` defaults; historical commits on the public remote expose legacy dev key literals and snapshots unless rotated or history-rewritten. | **PARTIAL (`TASK-010` audited)**: Local `git` history cataloged without printing secrets. Maintainer must rotate any reused dev credentials or rewrite history, set noreply git email, and run host `coderabbit config --agent --generate`. |
| **AUD-005** | **Medium** | TypeScript Types | `src/index.ts`, `postgresRepository.ts`, `sqliteRepository.ts`, `migrations.ts`, `requestLogger.ts` | Legacy `60` `@typescript-eslint/no-explicit-any` warnings tolerated by `--max-warnings=71`. | Reduces static type strictness at HTTP transport and SQL row boundaries. | **OPEN** (Backlog): Replace remaining `any` signatures with `unknown` / typed DB row interfaces and lower `--max-warnings` toward `0`. |
| **AUD-006** | **Low** | Container Hardening | [`Dockerfile`](../Dockerfile) (`L41`) | `chown -R node:node /app` granted write ownership over `/app/dist` and `/app/node_modules` to non-root `node`. | In standalone non-read-only container runs, non-root `node` could mutate compiled app code or dependencies. | **FIXED**: Scoped ownership to `mkdir -p /app/data && chown -R node:node /app/data` so only the SQLite data mount is writable by `node`. |
| **AUD-007** | **Low** | K8s / Railway Config | [`deploy/k8s/agentguard.yaml`](../deploy/k8s/agentguard.yaml) (`L24-40`) | Manifest hardcodes image tag `:4.0.0` and `STORAGE_BACKEND=postgres`, requiring image publish + PostgreSQL secret setup prior to deploy. | First-time cluster apply fails image pull until `v4.0.0` image is pushed and `agentguard-secrets` provisioned. | **OPEN** (Release step): Publish multi-arch `:4.0.0` container image or document Kustomize/Helm tag override in [`deploy/README.md`](../deploy/README.md). |
| **AUD-008** | **Info** | Audit Scope Gap | `public/` | Spec mentioned a React landing page and Playwright/Chrome DevTools browser rendering. | No React landing page exists in the repo; Chrome remote debugging (`DevToolsActivePort`) was unavailable in this environment. | **RECORDED**: Update external test plans to target `public/admin.{html,js,css}` and run browser QA in a desktop/CI browser environment. |

---

## 4. Test Coverage & Verification Evidence

All verification commands below ran cleanly **after** the final edits to [`public/admin.js`](../public/admin.js) and [`tests/adminUi.test.ts`](../tests/adminUi.test.ts):

| Check | Exact Command | Outcome | Counts / Notes |
|---|---|---|---|
| ESLint & TypeScript | `npm run lint` | **PASS** (exit `0`) | `0` errors, `60` warnings (budget `<= 71`), `tsc --noEmit` clean |
| Strict Unused Check | `npx --no-install tsc --noEmit --noUnusedLocals --noUnusedParameters` | **PASS** (exit `0`) | Clean (`STRICT_TSC_OK`) |
| Prettier Format | `npm run format:check` | **PASS** (exit `0`) | All `src/**/*.ts` and `tests/**/*.ts` files formatted |
| Build & Pack Verification | `npm run build` | **PASS** (exit `0`) | `npm pack OK (51 files)`, `python sdist OK (20 entries)`, `python wheel OK (11 entries)` |
| Manifest Version Check | `npm run check:versions` | **PASS** (exit `0`) | `16` manifest/tag version references match `4.0.0` |
| Repo Consistency Check | `npm run check:consistency` | **PASS** (exit `0`) | `0` errors (`12` external links skipped without `--check-external`) |
| Unit & Integration Suite (Run 1) | `npm test` | **PASS** (exit `0`) | `214` tests across `45` suites: `214` pass, `0` fail, `0` skipped |
| Unit & Integration Suite (Run 2) | `npm test` | **PASS** (exit `0`) | `214` tests across `45` suites: `214` pass, `0` fail (confirms temp DB isolation) |
| Black-Box Tarball Adversarial Suite | `npm run test:adversarial` | **PASS** (exit `0`) | `156` tests across `10` suites: `155` pass, `0` fail, `1` skipped (`Adversarial 11` PG); subtest slow SSE reaper skipped without `ADVERSARIAL_SLOW=true` |
| Python SDK Unit Suite | `PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v` | **PASS** (exit `0`) | `7` tests ran in `0.574s`, `OK` |
| Python SDK Bytecode Check | `python3 -m compileall -q sdk/python/agentguard sdk/python/tests` | **PASS** (exit `0`) | Clean compile |
| Live Python SDK Ephemeral E2E | In-process `dist/index.js` loopback HTTP + `AgentGuardClient` / `AsyncAgentGuardClient` | **PASS** (exit `0`) | Verified 401 rejection, SSRF loopback block, prompt injection (`critical`), circuit breaker (`OPEN` -> `CLOSED`), loop detection (`parameter_repetition`), history/causality (`4` entries), anomaly z-score (`160.4393`), learned baseline lifecycle, async client, and `v2` webhook verification |
| npm Dependency Audit | `npm audit fix --ignore-scripts && npm audit` | **PASS** (exit `0`) | `found 0 vulnerabilities` across `290` audited packages (after patching `hono` `4.13.23 -> 4.13.28`) |
| GitHub Actions SHA Pin Check | `npm run verify:action-pins` | **PASS** (exit `0`) | `50/50` workflow action SHAs verified against GitHub tags (`0` mismatches, `0` unverified) |
| 60-Second Guardrail Demo | `npm run demo -- --fast` | **PASS** (exit `0`) | Verified `circuit=OPEN`, `v2` webhook delivery (`v2HmacValid=true`), and `parameter_repetition` loop detection |
| Chrome DevTools `/admin` Live UI | `browser` subagent vs ephemeral `127.0.0.1:34567/admin` | **BLOCKED / NOT TESTED** | `DevToolsActivePort` ENOENT (Chrome remote debugging unavailable) |
| `postgres:16`, `docker`, Trivy, `pip-audit`, `bandit`, `ruff`, `pytest`, local `coderabbit` CLI | Environment capability probes | **BLOCKED / NOT TESTED** | Binaries/daemons not installed locally or `gh` CLI unauthenticated |

---

## 5. Quick Wins vs. Strategic Roadmap

### Quick Wins (< 1 Hour)
1. **Run Remote CI Verification Gates**: Push `audit/full-e2e-test` (or merge PR checks) to verify `test-postgres`, `adversarial-postgres`, `docker-scan` (Trivy), `codeql`, and `npm audit` on GitHub Actions where PostgreSQL 16 and Docker exist.
2. **Add `.coderabbit.yaml` & Run `coderabbit review --agent`**: Generate and validate repository review settings on host (`PRD.md` `TASK-009`), then run a full branch review.
3. **Live Chrome DevTools Verification**: Start Chrome with remote debugging enabled on host and execute the `/admin` XSS + tenant CRUD walkthrough interactively.

### Strategic Roadmap (Pre-Launch & v4.1)
1. **Public Git History Scrub (`PRD.md` `TASK-010`)**: Confirm whether historical `.db`/scratch commits on `sreejith1357/agentguard-mcp` exposed test/dev data and finalize `1.0.0` vs `4.0.0` versioning (`TASK-007`, `TASK-008`).
2. **Type-Safety Debt Reduction**: Eliminate remaining `60` `no-explicit-any` warnings in `src/index.ts` and repository adapters so `--max-warnings=0` holds.
3. **Optional Enforcing Proxy (`ROADMAP.md` / `TASK-012`)**: Build an inline gateway example translating `OPEN` circuit states and `loop_detected` verdicts into automatic downstream blocks.
4. **Official TypeScript Client SDK & Observability Pack (`TASK-013`, `TASK-014`)**: Publish TS client parity with `sdk/python` and Grafana dashboard templates backed by `/admin/metrics`.
