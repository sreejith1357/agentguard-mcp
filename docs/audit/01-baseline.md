# Baseline Inventory & Verification (`docs/audit/01-baseline.md`)

- **Branch**: `audit/phase1`
- **Runtime / Toolchain**: Node.js `v24.18.0`, npm `11.16.0`, TypeScript `7.0.2` (`./node_modules/.bin/tsc`), engine constraint `node >=22`
- **Package**: `agentguard-mcp-server@3.2.0` (`type: "commonjs"`, `main: "dist/index.js"`, `bin`: `agentguard-mcp-server`, `agentguard-mcp`)

---

## 1. Repository Tree Inventory

- `src/`: `db/schema.ts`, `index.ts`, `middleware/requestLogger.ts`, `repositories/{factory,interfaces,postgresRepository,sqliteRepository}.ts`, `tools/{adaptiveBaseline,causalChain,circuitBreaker,detectAnomaly,getSessionHistory,healthCheck,logCheckpoint,validateToolResponse}.ts`, `types/index.ts`, `utils/{apiKeyStore,auditLogger,auth,callLogger,circuitStore,injectionDetector,loopDetector,maintenance,metricStore,rateLimiter,response,ssrfGuard,storage,validation,webhookDispatcher}.ts`
- `public/`: `admin.html`
- `sdk/python/`: `pyproject.toml`, `README.md`, `agentguard/{__init__,client,async_client}.py`, `tests/test_sdk.py`
- `tests/` (`12` TypeScript test files, `84` `it()` cases total):
  - `ssrf.test.ts` (`15`), `storage.test.ts` (`8`), `tenant.test.ts` (`5`), `baseline.test.ts` (`5`), `cache.test.ts` (`5`), `repository.test.ts` (`6`), `tools.test.ts` (`16`), `auth.test.ts` (`8`), `circuitBreaker.test.ts` (`6`), `webhooks.test.ts` (`3`), `postgres.test.ts` (`5`), `serverProcess.test.ts` (`2`)
- `docs/`: `admin_console_guide.md`, `audit/01.md`
- `load-test/`: `benchmark.mjs`, `benchmark_hotpath.mjs`
- Infrastructure & manifests: `Dockerfile`, `docker-compose.yml`, `.dockerignore`, `railway.json`, `.github/workflows/ci.yml`, `.env.example`, `package.json`, `package-lock.json`, `tsconfig.json`, `server.json`, `mcp.json`, `glama.json`, `smithery.yaml`, `CHANGELOG.md`, `LICENSE`, `README.md`, `SECURITY.md`
- Local runtime artifacts present in workspace root (untracked/ignored data): `agentguard.db`, `data/*.jsonl` (`26` legacy audit/test files), `.env` (not read)

---

## 2. Scripts, Ports, Docker & Environment Variables

### `package.json` Scripts
- `dev`: `npx tsx src/index.ts`
- `dev:stdio`: `npx tsx src/index.ts --stdio`
- `build`: `tsc`
- `start`: `node dist/index.js`
- `start:stdio`: `node dist/index.js --stdio`
- `benchmark`: `node load-test/benchmark.mjs`
- `test`: `AGENTGUARD_DB_PATH=/tmp/agentguard-test.db node --import tsx --test --test-concurrency=1 tests/**/*.test.ts`

### Ports & Bindings
- HTTP Server (`src/index.ts:1186-1187`): `PORT` defaults to `3000`; `HOST` defaults to `127.0.0.1` when `AGENTGUARD_DEV_MODE=true`, otherwise `0.0.0.0`.
- `Dockerfile`: multi-stage `node:22-slim`, compiles `better-sqlite3`, prunes dev deps, runs as `USER node`, `EXPOSE 3000`, `VOLUME ["/app/data"]`, `AGENTGUARD_DB_PATH=/app/data/agentguard.db`, `HEALTHCHECK` on `http://localhost:${PORT:-3000}/health`.
- `docker-compose.yml`: exposes `3000:3000`, default `HOST=${HOST:-0.0.0.0}`, optional `postgres` profile (`postgres:16-alpine`, default connection URL fallback `postgres://localhost:5432/agentguard`).
- `railway.json`: `DOCKERFILE` builder, `node dist/index.js`, healthcheck `/health` (`30s` timeout).

### Environment Variables Referenced in `src/`
- **Server / Auth / HTTP**: `PORT`, `HOST`, `NODE_ENV`, `MCP_TRANSPORT`, `AGENTGUARD_ADMIN_KEY`, `AGENTGUARD_API_KEY`, `AGENTGUARD_DEV_MODE`, `AGENTGUARD_ALLOW_MASTER_TENANT_OVERRIDE`, `AGENTGUARD_STDIO_TENANT_ID`, `AGENTGUARD_STDIO_PROJECT_ID`, `AGENTGUARD_STDIO_SCOPES`, `CORS_ORIGIN`, `TRUST_PROXY`, `MAX_SSE_SESSIONS`, `SSE_SESSION_IDLE_MS`
- **Database & Caching**: `STORAGE_BACKEND`, `AGENTGUARD_DB_PATH`, `DB_PATH`, `DATABASE_URL`, `POSTGRES_URL`, `PG_POOL_MAX`, `PGSSLMODE`, `DATABASE_SSL`, `DATABASE_SSL_REJECT_UNAUTHORIZED`, `PG_L1_CACHE_TTL_MS`
- **Governance / Maintenance / Tuning**: `RATE_LIMIT_MAX`, `TENANT_RPM_LIMIT`, `RATE_LIMIT_RPM`, `MAX_CHECKPOINTS`, `SESSION_TTL_DAYS`, `CALL_LOG_TTL_DAYS`, `AUDIT_LOG_TTL_DAYS`, `CIRCUIT_FAILURE_THRESHOLD`, `CIRCUIT_COOLDOWN_SECONDS`, `CIRCUIT_SUCCESS_THRESHOLD`, `CIRCUIT_HALF_OPEN_TIMEOUT_SECONDS`, `EMA_WINDOW_SIZE`, `BASELINE_MIN_ACTIVE_SAMPLES`, `BASELINE_STALE_DAYS`

---

## 3. Lockfile & npm Registry Verification

`package-lock.json` (`104K`) is present and verified against `package.json` via `npm ci --dry-run --cache /tmp/npm-cache` (`up to date in 341ms`, `0` drift errors; 1 warning: `esbuild@0.28.2` has install scripts not listed in `allowScripts`). Every declared dependency and devDependency range was verified live against `registry.npmjs.org` (`npm view <pkg>@<range> version --json`):

| Section | Package | `package.json` Range | `package-lock.json` Version | Latest Matching Version on npm | Matching Versions |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `dependencies` | `@modelcontextprotocol/sdk` | `^1.30.0` | `1.32.2` | `1.32.2` | `6` (Exists) |
| `dependencies` | `better-sqlite3` | `^13.0.3` | `13.0.3` | `13.2.0` | `3` (Exists) |
| `dependencies` | `cors` | `^2.8.6` | `2.8.6` | `2.8.6` | `1` (Exists) |
| `dependencies` | `dotenv` | `^18.0.4` | `18.0.4` | `18.0.10` | `7` (Exists) |
| `dependencies` | `express` | `^5.2.1` | `5.2.1` | `5.3.0` | `2` (Exists) |
| `dependencies` | `express-rate-limit` | `^8.7.0` | `8.7.0` | `8.7.6` | `7` (Exists) |
| `dependencies` | `helmet` | `^8.3.0` | `8.3.0` | `8.3.1` | `2` (Exists) |
| `dependencies` | `morgan` | `^1.12.1` | `1.12.1` | `1.12.1` | `1` (Exists) |
| `dependencies` | `pg` | `^8.16.0` | `8.23.1` | `8.23.1` | `14` (Exists) |
| `dependencies` | `zod` | `^4.6.5` | `4.6.7` | `4.6.7` | `3` (Exists) |
| `devDependencies` | `@types/better-sqlite3` | `^9.6.0` | `9.6.0` | `9.6.0` | `1` (Exists) |
| `devDependencies` | `@types/cors` | `^2.8.19` | `2.8.19` | `2.8.19` | `1` (Exists) |
| `devDependencies` | `@types/express` | `^5.0.6` | `5.0.6` | `5.0.6` | `1` (Exists) |
| `devDependencies` | `@types/morgan` | `^1.9.10` | `1.9.10` | `1.9.10` | `1` (Exists) |
| `devDependencies` | `@types/node` | `^22.20.3` | `22.20.3` | `22.20.8` | `6` (Exists) |
| `devDependencies` | `@types/pg` | `^8.15.6` | `8.23.1` | `8.23.1` | `11` (Exists) |
| `devDependencies` | `autocannon` | `^9.0.0` | `9.0.0` | `9.0.0` | `1` (Exists) |
| `devDependencies` | `tsx` | `^4.23.13` | `4.23.13` | `4.23.16` | `4` (Exists) |
| `devDependencies` | `typescript` | `^7.0.2` | `7.0.2` | `7.0.2` | `1` (Exists) |

---

## 4. Check Results (Install, Build, Lint, Strict Typecheck, Tests & Coverage)

| Check | Command | Exit / Result | Exact Details / Failures |
| :--- | :--- | :--- | :--- |
| **Install / Lockfile** | `npm ci --dry-run --cache /tmp/npm-cache` | `0` (Pass w/ warn) | `up to date in 341ms`; warn: `esbuild@0.28.2` install script not in `allowScripts` |
| **Build** | `npm run build` (`tsc`) | `0` (Pass) | Built `dist/` under `tsconfig.json` (`strict: true`, `Node16`) |
| **Lint** | `which eslint eslint_d biome prettier` | Missing (`N/A`) | No `lint` script in `package.json` and no linter binary installed |
| **Default Strict Typecheck** | `./node_modules/.bin/tsc --noEmit` | `0` (Pass) | Zero errors under configured `tsconfig.json` (`strict: true`) |
| **Unused Params Typecheck** | `./node_modules/.bin/tsc --noEmit --noUnusedLocals --noUnusedParameters` | `2` (Fail: `2` errors) | `src/middleware/requestLogger.ts:113` (`req` unused), `src/utils/ssrfGuard.ts:365` (`opts` unused) |
| **Unchecked Index Typecheck** | `./node_modules/.bin/tsc --noEmit --strict --noImplicitReturns --noFallthroughCasesInSwitch --noUncheckedIndexedAccess` | `2` (Fail: `39` errors) | `39` errors across `6` files: `src/index.ts` (`6`), `postgresRepository.ts` (`4`), `sqliteRepository.ts` (`1`), `detectAnomaly.ts` (`4`), `auth.ts` (`7`), `ssrfGuard.ts` (`17`) |
| **TS Tests + Coverage** | `AGENTGUARD_DB_PATH=/tmp/agentguard-cov.db node --import tsx --test --experimental-test-coverage --test-concurrency=1 tests/**/*.test.ts` | `0` (`84/84` Pass) | `33` suites, `84` pass, `0` fail, `0` skipped (`11696.6ms`); combined coverage: `62.12%` lines, `66.90%` branches, `59.85%` funcs (`src/` per-file line % ranges `62.93%–100.00%`; `dist/` artifacts pulled combined % down) |
| **Python SDK Tests** | `PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v` | `0` (`5/5` Pass) | `5` tests passed in `0.561s`; **UNVERIFIED**: `python3 -m build --no-isolation sdk/python` fails locally without `setuptools` |

---

## 5. Actionable Baseline Gaps Found

1. **Missing Lint Configuration (`package.json`, Low)**: No linter (`eslint`/`biome`) or `lint` script exists; CI (`.github/workflows/ci.yml`) runs build and tests without lint or unused-symbol checks.
2. **Unused Parameters & Indexed Access Errors (`src/middleware/requestLogger.ts:113`, `src/utils/ssrfGuard.ts:365`, plus 6 files, Low)**: `--noUnusedParameters` flags 2 unused parameters (`TS6133`), and `--noUncheckedIndexedAccess` flags `39` array/param indexing sites (`TS2532`/`TS18048`/`TS2345`).
3. **`esbuild` Allow-Scripts Warning (`package.json:76-78`, Low)**: `npm ci --dry-run` warns that `esbuild@0.28.2` (transitive via `tsx`) is not covered in `allowScripts`.
4. **Coverage Signal Dilution (`node --experimental-test-coverage`, Low)**: Running coverage without `--test-coverage-exclude="dist/**"` includes compiled `dist/` files alongside `src/`, lowering aggregate line coverage to `62.12%`.
