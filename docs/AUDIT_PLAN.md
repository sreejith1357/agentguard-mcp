# Full E2E Security & QA Audit Plan (`agentguard-mcp`)

**Branch:** `audit/full-e2e-test`  
**Date:** `2026-12-23`  
**Role:** Principal Security & Staff Full-Stack QA Engineer  
**Safety Policy:** Test/mock environment variables and temporary `mkdtempSync` SQLite DBs only; zero reads/prints/commits of real `.env` secrets or live `agentguard.db`; do not pass `--use-credits` to CodeRabbit; max 2 Ralph Loop retries per `PRD_AUDIT.md` task; auto-fix Critical/Major findings only after approval.

---

## 1. Detected Capabilities & Tool Matrix

| Capability | Status in Environment | How It Will Be Used |
| :--- | :--- | :--- |
| Git Isolation | **Ready** (`audit/full-e2e-test`) | Isolated worktree branch; no pushes to `main` |
| Node / TS Toolchain | **Ready** (`Node v24.18.0`, `npm 11.16.0`, `eslint`, `prettier`, `tsc`, `node:test`, `fast-check`) | Static analysis, unit/integration suites (`210+` tests), packed-tarball adversarial suite (`155` SQLite cases) |
| Python Runtime | **Ready** (`Python 3.14.10`, `unittest`, `compileall`, `build`, `httpx==0.28.1`) | SDK unit/E2E verification, bytecode check, sdist/wheel packaging audit |
| GSD Local Runtime | **Ready** (`.agent/`, `.planning/`, `gsd-tools.cjs`) | Atomic phase execution tracking |
| Ralph Loop | **Ready** (`AGENTS.md`, `scripts/ralph.mjs`) | Will generate `PRD_AUDIT.md` for missing regression tests (`<= 2` iterations/task) |
| CodeRabbit Remote MCP | **Ready** (`coderabbit_coderabbit`, authenticated for `sreejith1357/agentguard-mcp`) | Repository config, security posture, and PR inspection |
| Browser Automation | **Ready** (`browser` subagent via Chrome DevTools) | Live `/admin` console UI rendering, XSS verification, network/console error inspection |
| `@21st-dev/magic` MCP | **Registered** | UI MCP available (unused for backend/security tests) |
| `coderabbit` CLI | **Missing** (`command not found`) | Cannot run local `coderabbit review --agent` inside sandbox unless installed/logged in on host |
| `pytest`, `ruff`, `bandit`, `pip-audit`, `safety`, `playwright` | **Missing** (`command not found` / module absent) | Python tests run via stdlib `unittest`; Playwright UI tests substituted by `browser` subagent; ask user before installing optional Python QA packages |
| `docker`, `psql`, outbound `npm audit` | **Blocked / Missing** (`docker`/`psql` absent; `npm audit` returned `403` offline) | Static Dockerfile/Compose/PG SQL/mock-pool audits run locally; live Docker & PG runtime marked `NOT TESTED` unless executed on host/CI |

> [!NOTE]
> **Repository Frontend Scope Finding:** No React landing page directory exists in this workspace (`ls` confirms only the Vanilla JS Admin Console under `public/admin.{html,js,css}`). Phase 4 will audit `public/admin.*` both statically and live via the `browser` subagent, and record the absent React landing page explicitly in the audit matrix.

---

## 2. Phased Audit & Test Execution Plan

### Phase 1: Baseline & Static Hygiene (Current Phase)
- Confirm branch isolation (`audit/full-e2e-test`), repository inventory, tool availability, and produce `docs/AUDIT_PLAN.md`.

### Phase 2: MCP Server, Transports & 12 Tools (`src/index.ts`, `src/tools/`, `src/utils/validation.ts`)
- Verify JSON schemas, boundary checks (depth `64`, batch cap `100`, payload byte/key caps, regex 5-rule / 100ms budget, 256 KB scan cap), `isError: true` error responses, and tool failure markers across `--stdio`, `/mcp`, and `/sse`.
- Execute `npm test` (core tool + protocol tests) and `npm run test:adversarial` (`05-malformed-jsonrpc`, `06-sse`).

### Phase 3: Storage, Migrations & Dual-Backend Parity (`src/db/`, `src/repositories/`)
- Audit SQLite WAL mode (`auto_vacuum=INCREMENTAL`, `busy_timeout=5000`, `foreign_keys=ON`), transaction rollback safety, versioned `schema_migrations` (`3.2.5`–`3.3.0`), per-tenant/session caps, and `EXPLAIN QUERY PLAN` plans.
- Inspect `PostgresControlPlaneRepository`, `PostgresCircuitBreakerRepository`, and `PostgresBaselineRepository` SQL queries for SQL injection safety, advisory locking, pool timeouts, index parity with SQLite, and transaction boundaries (`mock` pool tests + static review; flag live PG runtime as host/CI-only).

### Phase 4: Security, Auth, Rate Limiting, SSRF & Webhooks (`src/utils/`, `src/middleware/`)
- **API Keys & Multi-Tenancy:** Verify SHA-256 hashing, timing-safe token comparisons (`crypto.timingSafeEqual`), `keyCache` LRU eviction, revocation, `MissingTenantContextError` fail-closed isolation, structured bearer spoofing (`401`), empty scopes (`400`/`403`), and `AGENTGUARD_ADMIN_KEY !== AGENTGUARD_API_KEY`.
- **Rate Limiting & Quotas:** Audit sliding-window RPM (`RATE_LIMIT_FAIL_MODE=closed`) and atomic `tenant_monthly_quotas` UPSERT under concurrent load (`04-quota-race`, `auditAuthTenancy`).
- **Webhooks & SSRF:** Audit `v2`/`v1` HMAC signing, timestamp replay window, AES-256-GCM AAD key encryption, DNS pinning (`64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `192.0.0.0/24`, ports `80`/`443`, `https->http` downgrade block).
- **Static Secret & Dependency Checks:** Run license audit, regex secret/PII checks (`check:consistency`), and log `npm audit` / `pip-audit` offline block accurately unless host network is approved.

### Phase 5: Frontend Admin Console & Live UI Verification (`public/admin.{html,css,js}`)
- Static audit of DOM rendering (`escapeHtml` / `innerHTML` / `textContent` usage, CSP `'unsafe-inline'` absence, `Bearer` admin key storage in `sessionStorage`/`localStorage` or memory, CRUD error states).
- Start an isolated local server with ephemeral test keys and a fresh temp SQLite DB, then drive `/admin` via the `browser` subagent (Chrome DevTools) to verify layout, console errors, network API calls, tenant/API-key/circuit CRUD flows, and XSS resistance.

### Phase 6: Python SDK, Packaging, Docker & Repository Hygiene
- Build and verify npm tarball (`51` files) and Python `sdist`/`wheel` (`scripts/check-packaging.mjs`, `PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v`).
- Run a live Python SDK client smoke test (`AgentGuardClient` / `AsyncAgentGuardClient` + webhook `verify_webhook_signature`) against an isolated temp server.
- Audit `Dockerfile`, `deploy/docker-compose.yml`, `.dockerignore`, `.gitignore`, `SECURITY.md`, `.github/workflows/*`, and check git history metadata considerations (`sreejith1357/agentguard-mcp` public repo).

### Phase 7: Gap Remediation (`PRD_AUDIT.md` + Ralph Loop), Review & Final Report
- Record any newly discovered test gaps in `PRD_AUDIT.md` and run up to 2 Ralph Loop iterations per gap to add regression tests (and fix any **Critical** / **Major** defects cleanly, re-running full suites).
- Run `coderabbit` review checks where available (or document host CLI prerequisite) and deliver the final report in `docs/AGENTGUARD_AUDIT_REPORT.md` + executive summary in chat.

---

## 3. Items Requiring Confirmation Before Proceeding
1. **Execution of Phases 2–7:** Confirm you want me to proceed on branch `audit/full-e2e-test` (including spawning temporary loopback test servers, running Chrome DevTools `browser` checks against `/admin`, creating `PRD_AUDIT.md`, and fixing any **Critical**/**Major** bugs found).
2. **Optional Python/Host Tools:** `pytest`, `ruff`, `bandit`, `pip-audit`, and `coderabbit` CLI are not currently installed in this environment. Do you want to proceed using Node/Python stdlib `unittest` + `check:consistency` + Chrome DevTools (`browser` subagent) offline, or will you install any of those packages on your host first?
