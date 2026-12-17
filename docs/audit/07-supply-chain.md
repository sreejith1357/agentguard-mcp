# Audit 07 — Supply Chain, Container Security & CI Pipeline

**Branch:** `audit/phase1`  
**Scope:** [`package.json`](file:///home/sreejith/agentguard-mcp/package.json), [`package-lock.json`](file:///home/sreejith/agentguard-mcp/package-lock.json), [`sdk/python/pyproject.toml`](file:///home/sreejith/agentguard-mcp/sdk/python/pyproject.toml), [`Dockerfile`](file:///home/sreejith/agentguard-mcp/Dockerfile), [`.dockerignore`](file:///home/sreejith/agentguard-mcp/.dockerignore), [`.github/workflows/ci.yml`](file:///home/sreejith/agentguard-mcp/.github/workflows/ci.yml), full git history (`37` commits)

---

## 1. Execution Status & UNVERIFIED External Scanners

| Check / Tool | Local Execution Result | Status |
| --- | --- | --- |
| Lockfile integrity & registry origins | `233/233` packages (`118` prod, `115` dev) have `sha512` `integrity` digests from `https://registry.npmjs.org/` | Verified locally |
| License inventory (`package-lock.json` + `node_modules`) | `MIT` (`191`), `Apache-2.0` (`23`), `ISC` (`12`), `BSD-2-Clause` (`3`), `BSD-3-Clause` (`3`), `(MIT AND Zlib)` (`1`); `0` copyleft/unknown | Verified locally |
| Full git history regex secret & artifact scan (`37` commits) | Flagged committed binary `agentguard.db` across commits prior to `e9f79a4` and `scratch/*.{js,cjs}` in `ecfe95d` | Verified locally |
| TypeScript & Coverage threshold verification (Node `v24.18.0`) | `tsc --noEmit` (`0` errors); coverage (`--test-coverage-lines=80 --test-coverage-branches=70 --test-coverage-functions=75`): **`84.89%` lines, `76.42%` branches, `77.55%` funcs** (`EXIT=0`) | Verified locally |
| `npm audit --json` | Returned `403 Forbidden` (`POST /-/npm/v1/security/advisories/bulk` blocked by sandbox policy) | **UNVERIFIED** (configured in CI) |
| `gitleaks` / `trufflehog` | Neither binary installed locally (`which: no gitleaks / trufflehog`) | **UNVERIFIED** (`gitleaks-action@v2` added to CI) |
| `CodeQL` / `Semgrep` | Neither CLI installed locally (`which: no codeql / semgrep`) | **UNVERIFIED** (`codeql-action@v3` added to CI) |
| `CycloneDX SBOM` (`@cyclonedx/cyclonedx-npm` / `syft`) | Neither CLI installed locally (`which: no syft / cyclonedx-npm`) | **UNVERIFIED** (added to CI artifact upload) |
| `Docker` build & `Trivy` image scan | Neither `docker` nor `trivy` installed locally (`which: no docker / trivy`) | **UNVERIFIED** (`build-push-action` + `trivy-action` added to CI) |

---

## 2. Dependency, License & Python SDK Analysis

- **Node Dependency Tree (`package-lock.json`):** `233` locked entries (`118` production, `115` dev), `0` missing integrity hashes, `0` non-registry URLs (`git:` / `http:` / file tarballs).
- **License Distribution:** 100% OSI permissive licenses (`MIT`, `Apache-2.0`, `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `MIT AND Zlib`); **0** `GPL`, `AGPL`, `SSPL`, or unknown licenses.
- **Node Engine Compatibility (`package.json:25-27`):** `package.json` declares `"engines": { "node": ">=22" }`, `better-sqlite3@13.0.3` (prod) declares `engines.node >= 22`, and `fast-check@5.0.1` (dev) declares `engines.node >= 22.12.0`. Running `test-matrix` on Node `20` in CI will emit `EBADENGINE` warnings and risks native ABI build/runtime failures with `better-sqlite3@13.0.3` and `fast-check@5.0.1`.

---

## 3. Findings

### F-SUP-01 (High, CWE-312 / CWE-200) — Multi-Megabyte SQLite Database & Scratch Scripts Retained in Git History
- **Location:** Git history commits `2eac2a9..21d7803` (`agentguard.db`, peak `9,777,152` bytes in `ecfe95d`), `ecfe95d` (`scratch/debug_call.cjs`, `scratch/test_usage_api.js`, `scratch/test_v3_local.{js,cjs}`), removed from working tree only at `e9f79a4`
- **Detail:** Although `HEAD` (`e9f79a4`) deleted `agentguard.db` (`CLEAN_IN_HEAD`), `git log --all` still stores full SQLite binary snapshots (`5.4 MB` -> `9.77 MB` -> `167 KB`) across 11 commits plus scratch test scripts (`HARDCODED_KEY` & `PG_CRED_URI` regex hits in `.env.example`, `tests/auth.test.ts`, and `scratch/`). Anyone cloning the repo can extract historical SQLite state from earlier refs.
- **Reproduction:** Command `git log --all --stat --oneline -- agentguard.db` confirmed `agentguard.db | Bin 9027584 -> 9777152 bytes` in commit `ecfe95d`.
- **Proposed Fix:** Scrub `agentguard.db` and `scratch/` from git history (`git filter-repo`), rotate any real API/admin/webhook secrets that ever existed in historical DB snapshots, and keep `gitleaks` enabled on push/PR.

### F-SUP-02 (Medium, CWE-829 / CWE-1357) — Mutable Docker Base Tag & Unnecessary `curl` Attack Surface
- **Location:** [`Dockerfile:2, 19, 22, 29, 48-49`](file:///home/sreejith/agentguard-mcp/Dockerfile#L2-L49), [`.dockerignore:1-6`](file:///home/sreejith/agentguard-mcp/.dockerignore#L1-L6)
- **Detail:**
  - Positive controls: multi-stage build compiles `better-sqlite3` in `builder`, prunes dev deps, runs as non-root `USER node`, defines `HEALTHCHECK` and persistent `/app/data` volume.
  - Gaps: `FROM node:22-slim` is unpinned (no `@sha256:...` digest), allowing floating upstream base drift; `runner` installs `curl` via `apt-get` (`line 29`) solely for `HEALTHCHECK`, expanding runtime OS packages and CVE surface when `node -e "fetch(...)"` could probe `/health`; [`Dockerfile:19`](file:///home/sreejith/agentguard-mcp/Dockerfile#L19) uses deprecated `npm prune --production`; [`.dockerignore`](file:///home/sreejith/agentguard-mcp/.dockerignore) omits `.git`, `agentguard.db*`, `tests/`, `docs/`, `scratch/`, and `sdk/`.
- **Reproduction:** Static inspection of `Dockerfile:1-51` and `.dockerignore:1-6`; live `docker build` / Trivy scan is **UNVERIFIED** locally.
- **Proposed Fix:** Pin `node:22-slim@sha256:<digest>`, replace `curl` + `apt-get install` with a Node `fetch()` `HEALTHCHECK`, use `npm prune --omit=dev`, and expand `.dockerignore` to exclude `.git`, `tests`, `docs`, `sdk`, and `*.db*`.

### F-SUP-03 (Medium, CWE-1357) — Unpinned Python SDK Dependencies, Missing `allowScripts` Coverage, & No Linter
- **Location:** [`sdk/python/pyproject.toml:22-25`](file:///home/sreejith/agentguard-mcp/sdk/python/pyproject.toml#L22-L25), [`package.json:43-51, 77-79`](file:///home/sreejith/agentguard-mcp/package.json#L43-L79)
- **Detail:**
  - `sdk/python/pyproject.toml` uses unbounded `>=` constraints (`httpx>=0.24.0`, `pydantic>=2.0.0`) with no lockfile or hashes.
  - `package.json:77-79` whitelists `better-sqlite3@13.0.3` in `allowScripts`, omitting transitive `esbuild@0.28.2` (`hasInstallScript: true`, reported in `01-baseline.md`).
  - `package.json` has no `lint` script or ESLint/Biome config, and `tsc --noEmit --noUnusedLocals --noUnusedParameters` still fails on 2 pre-existing unused parameters (`01-baseline.md`).
- **Reproduction:** Lockfile scan returned `hasScripts: [{ esbuild@0.28.2, dev: true }, { fsevents@2.3.3, dev: true }]`; `ls .eslintrc* eslint.config*` confirmed no linter config.
- **Proposed Fix:** Add ESLint/Biome + `npm run lint` to `package.json`, add `esbuild` decision or disable unneeded lifecycle scripts (`--ignore-scripts` except `better-sqlite3`), and generate hash-pinned requirements/lockfile for `sdk/python`.

### F-SUP-04 (Medium, CWE-1104) — Previous CI Workflow Lacked Security Scanning, Coverage Gates, & PR Dependency Review (**Fixed in `.github/workflows/ci.yml`**)
- **Location:** [`.github/workflows/ci.yml`](file:///home/sreejith/agentguard-mcp/.github/workflows/ci.yml)
- **Detail:** Prior CI ran only a single `build-and-test` job on Node 22 + Python tests without least-privilege workflow `permissions`, typecheck/lint separation, CodeQL, dependency review, `npm audit`, SBOM generation, secret scanning, coverage gates, or Docker/Trivy scanning. Updated `.github/workflows/ci.yml` adds all 7 jobs (`lint-and-typecheck`, `test-matrix` [Node 20/22 + Node 22 coverage gate `80%/70%/75%` + Python SDK], `codeql`, `dependency-review`, `supply-chain-audit`, `secret-scan`, `docker-build-and-scan`). *(Execution on GitHub Actions runners is **UNVERIFIED** locally.)*
