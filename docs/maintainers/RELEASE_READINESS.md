# Release Readiness Report — `agentguard-mcp-server` (`v4.0.0`)

**Date:** `2026-12-23`  
**Workspace Branch:** `chore/cleanup` (`HEAD` commit `adddd39` + uncommitted consistency checks & wording updates)  
**Environment:** Linux, Node.js `v24.18.0`, npm, Python 3.12 (`httpx==0.28.1`), offline sandbox (no Docker daemon, no PostgreSQL server, outbound registry/HTTP blocked by sandbox policy)

> [!NOTE]
> Nothing was published or pushed (`npm publish`, `twine upload`, `git push`, `git tag`).

---

## 1. Release Gate Summary

| Gate / Check | Exact Command | Result | Date | Notes / Evidence |
| :--- | :--- | :--- | :--- | :--- |
| Lint & Typecheck | `npm run lint` | **PASS** | 2026-12-23 | `eslint src tests --max-warnings=71 && tsc --noEmit` — `0` errors, `71` pre-existing warnings (`@typescript-eslint/no-explicit-any` / unused test imports). |
| Code Formatting | `npm run format:check` | **PASS** | 2026-12-23 | `prettier --check "src/**/*.ts" "tests/**/*.ts"` — all matched files pass Prettier style. |
| Build & Bundle | `npm run build` | **PASS** | 2026-12-23 | `tsc` compiled cleanly; `scripts/check-packaging.mjs` verified npm pack (`51` files), Python sdist (`20` entries), Python wheel (`11` entries). |
| Version Sync | `npm run check:versions` | **PASS** | 2026-12-23 | `OK: All 16 manifest/tag version references match 4.0.0.` |
| Packaging Check | `npm run check:packaging` | **PASS** | 2026-12-23 | `npm pack OK (51 files)`, `python sdist OK (20 entries)`, `python wheel OK (11 entries)`. |
| Consistency Gate | `npm run check:consistency` | **PASS** | 2026-12-23 | Executed twice cleanly (`0` errors). Env vars, versions, tools (`12`), relative Markdown links/anchors, banned phrases, pack allowlist, SPDX headers verified. Emitted `WARN` for `12` unprobed external URLs (`--check-external` not run online). |
| Unit & Integration Suite | `rm -f /tmp/agentguard-test.db* && npm test` | **PASS** | 2026-12-23 | `210` tests passed, `0` failed, `0` skipped (`44` suites, `min 180`). *(Note: prior run against a dirty reused `/tmp/agentguard-test.db` hit `6 !== 3` row accumulation in `aggregates ADMIN_AUTH_FAILED audit logs`; clean `/tmp/agentguard-test.db*` passes cleanly.)* |
| Adversarial Suite (SQLite) | `npm run test:adversarial` | **PASS (1 slow subtest & PG suite skipped)** | 2026-12-23 | `155` passed, `0` failed, `1` top-level skipped (`Adversarial 11`, requires `STORAGE_BACKEND=postgres`), plus `1` slow subtest skipped in suite `06` (`reaps idle SSE sessions`, requires `ADVERSARIAL_SLOW=true`). Harness ran in `installMode=tarball-offline-seeded` (`strict=false`). |
| Python SDK Tests | `PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v` | **PASS** | 2026-12-23 | `7` tests ran (`0.565s`), `OK` (sync/async clients, retries, all 12 tools, v1/v2 webhooks, error handling). |
| Live Demo Script (`--fast`) | `npm run demo -- --fast` | **PASS** | 2026-12-23 | Started loopback server, registered webhook, tripped `web_search` circuit to `OPEN` on failure `#5`, fired & verified v2 webhook HMAC, detected `parameter_repetition` loop at step `3`/`4`. |
| Dependency Vulnerability Audit | `npm audit` | **NOT RUN** | 2026-12-23 | `403 Forbidden`: sandbox policy blocks outbound `POST` to `https://registry.npmjs.org/-/npm/v1/security/advisories/bulk`. |
| Dependency License Audit | Node `package-lock.json` (`315` packages) + Python `importlib.metadata` | **PASS** | 2026-12-23 | See [Section 2](#2-dependency-license-check). Zero GPL/LGPL/AGPL dependencies found; all Node and direct Python dependencies are permissive. |
| Tarball Pack & Clean-Dir Install (Network) | `npm pack` -> `npm install ./agentguard-mcp-server-4.0.0.tgz` in clean temp dir | **NOT RUN (network blocked)** / **PASS (offline-seeded)** | 2026-12-23 | `npm pack` succeeded (`51` files, `160.1 kB` packed, `771.3 kB` unpacked). True registry-resolved `npm install` in an empty directory failed with `ENOTCACHED` (`helmet-8.3.1.tgz` absent offline; no registry access). With offline-seeded `node_modules`, README Option A (covered by `08-fresh-clone.test.ts`), Option B (`/livez`, `/readyz`, `/health`, `/mcp tools/list` returning `12` tools), and Option C (`AGENTGUARD_DEV_MODE=true`, `log_checkpoint`, expected `WARNING` stderr) all passed. |
| Clean Export (`git archive HEAD`) | `git archive HEAD \| tar -x -C /tmp/agentguard-release` | **PASS (2 archive-state caveats)** | 2026-12-23 | See [Section 3](#3-clean-export-tmpagentguard-release-headless-head-adddd39). `165` files (`2.5M` / `2,228,003` bytes), no `.git`. `npm ci --offline` installed `289` packages; `lint`, `format:check`, `build`, `npm test` (`210/210`), and Python SDK tests (`7/7`) all passed. Secret scan flagged personal maintainer email in `HEAD` (`adddd39`, already remediated in uncommitted `chore/cleanup` working tree). |
| Adversarial Suite (Postgres) | `npm run test:adversarial:pg` | **NOT RUN** | 2026-12-23 | No PostgreSQL service/binary (`psql` missing, no running DB instance in sandbox). |
| PostgreSQL Unit/Integration Suite | `STORAGE_BACKEND=postgres ...` | **NOT RUN** | 2026-12-23 | No PostgreSQL instance available in sandbox; requires CI Postgres 16 service container. |
| Docker Image Build & Compose Stack | `docker build` / `docker compose -f deploy/docker-compose.yml up` | **NOT RUN** | 2026-12-23 | No `docker` binary/daemon available inside sandbox. |
| External Link HTTP Probe | `node scripts/check-consistency.mjs --check-external` | **NOT RUN** | 2026-12-23 | Outbound network disabled by sandbox policy (`12` external links syntax-checked only). |

---

## 2. Dependency License Check

### Node.js (`package-lock.json` — `315` resolved packages)

| License SPDX Expression | Package Count | Scope / Classification |
| :--- | :---: | :--- |
| `MIT` | `261` | Permissive |
| `ISC` | `18` | Permissive |
| `Apache-2.0` | `16` | Permissive |
| `BSD-2-Clause` | `8` | Permissive |
| `BSD-3-Clause` | `6` | Permissive |
| `BlueOak-1.0.0` | `5` | Permissive |
| `(MIT AND Zlib)` | `1` | Permissive (`pako@1.0.11`, `dev: true`, `optional: false`) |

No GPL, LGPL, AGPL, SSPL, or `UNLICENSED` npm dependencies were found.

### Python SDK Runtime Dependencies (`sdk/python/pyproject.toml`)

Direct dependency: `httpx==0.28.1` (`BSD-3-Clause`). Transitive packages inspected via `importlib.metadata`:

| Package | Version | License | Permissive? |
| :--- | :--- | :--- | :--- |
| `httpx` | `0.28.1` | `BSD-3-Clause` | Yes |
| `httpcore` | `1.0.9` | `BSD-3-Clause` | Yes |
| `idna` | `3.18` | `BSD-3-Clause` | Yes |
| `anyio` | `4.13.0` | `MIT` | Yes |
| `h11` | `0.16.0` | `MIT` | Yes |
| `certifi` | `2026.1.4` | `MPL-2.0` | Transitive dependency of `httpx` (depended on, not bundled) |

All runtime and development dependencies are compatible with Apache-2.0 distribution; no copyleft bundles or `UNLICENSED` packages are present.

---

## 3. Clean Export (`/tmp/agentguard-release`, `HEAD` `adddd39`)

- **Command:** `git archive HEAD | tar -x -C /tmp/agentguard-release`
- **File Count & Size:** `165` tracked files, total `2.5M` (`2,228,003` bytes prior to `npm ci`), verified no `.git` directory present.
- **Archive Secret / Email / Path Scan (Regex Audit):**
  - `PRIVATE_KEY`, `HIGH_ENTROPY_PREFIX` (`sk_live_`, `ghp_`, `AKIA`, `xox*`, `ag_*`), `ABS_HOME_PATH` (`/home/...`, `/Users/...`): `0` matches.
  - `EMAIL`: `9` lines matched across `HEAD` (`adddd39`):
    - **Actionable finding in `HEAD` (`adddd39`):** maintainer personal `@gmail.com` address present in [CODE_OF_CONDUCT.md](../../CODE_OF_CONDUCT.md#L37), [package.json](../../package.json#L5), and [sdk/python/pyproject.toml](../../sdk/python/pyproject.toml#L14). *(Already removed in the uncommitted `chore/cleanup` working tree changes and verified clean by `npm run check:consistency`.)*
    - **Harmless placeholders/fixtures (`6` lines):** `@acmecorp.com` / `@globex.com` in `docs/admin_console_guide.md` (`L90`, `L226`) and `public/admin.html` (`L146`), plus test fixtures in `tests/auditAuthTenancy.test.ts` (`L1502`, `L1541`) and `tests/auditHardening.test.ts` (`L1415`).
  - `HARDCODED_PASSWORD`: `29` matches across `sdk/python/README.md` (`"your-agentguard-api-key"`, `"whsec_..."`), `sdk/python/tests/test_sdk.py`, and `tests/*.test.ts` — all dummy test/example fixtures, zero real credentials.
- **Suite Verification from Clean Export (`/tmp/agentguard-release`):**
  - `npm ci --offline` (using local npm cache): **PASS** (`added 289 packages`, exit `0`).
  - `npm run lint`: **PASS** (`0` errors, `71` warnings).
  - `npm run format:check`: **PASS**.
  - `npm run build`: **PASS** (`npm pack OK (51 files)`, Python sdist `20`, wheel `11`).
  - `npm test`: **PASS** (`210/210` across `44` suites).
  - `PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v`: **PASS** (`7/7`).
  - `npm run test:adversarial`: `154` passed, `1` skipped (`Adversarial 11`, Postgres), and `1` expected failure in `tests/adversarial/08-fresh-clone.test.ts` (`git clone --no-hardlinks /tmp/agentguard-release` fails because clean `git archive` exports have no `.git` repository).

---

## 4. Blocking Items Before Tagging `v4.0.0`

1. **Commit working-tree fixes on `chore/cleanup` (or cherry-pick onto target release branch):** `HEAD` (`adddd39`) still contains the maintainer personal email in `package.json`, `CODE_OF_CONDUCT.md`, and `sdk/python/pyproject.toml`, plus the env-doc/wording/SPDX fixes validated by [scripts/check-consistency.mjs](../../scripts/check-consistency.mjs). Commit or merge those updates before creating any release archive or tag.
2. **Online & Infrastructure CI Verification:** In GitHub Actions (where Docker, PostgreSQL 16, `npm audit`, and registry `npm install` run), verify green runs for `Consistency` (`--check-external`), `test-postgres`, `adversarial-postgres`, `Docker` build/Trivy/compose persistence, `npm audit`, and strict online tarball install (`tests/adversarial/08-fresh-clone.test.ts`).
