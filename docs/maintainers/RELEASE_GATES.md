# Release Gates Report (Historical Phase-2 Audit Snapshot)

Historical verification snapshot of phase-2 release gates prior to `v4.0.0` tagging (`Node v24.18.0`, `engines.node: ">=22"`).
Only gates executed directly in this session are marked **PASS**; external CI jobs and deferred runs are marked **UNVERIFIED (CI)** or **PENDING** explicitly.

---

## 1. Automated Verification Gates

| Gate | Command / Check | Status | Exact Observed Result | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **TypeScript Build** | `npm run build` (`tsc`) | **PASS** | Exit `0` | Zero compilation errors under `strict: true` |
| **Lint / Typecheck** | `npm run lint` (`tsc --noEmit`) | **PASS** | Exit `0` | Clean under project `tsconfig.json` |
| **Strict Unused Hygiene** | `tsc --noEmit --noUnusedLocals --noUnusedParameters` | **PASS** | Exit `0` | Zero unused locals, params, or dead test-flagged exports |
| **Node.js Test Suite (SQLite)** | `AGENTGUARD_DB_PATH=/tmp/agentguard-test.db node --import tsx --test --test-concurrency=1 tests/**/*.test.ts` | **PASS** | **`148` pass, `0` fail, `0` skipped** across `43` suites | Includes audit pruning checkpoint anchor & export-hash tests |
| **Code Coverage** | `node --import tsx --test --experimental-test-coverage --test-coverage-exclude="dist/**" --test-coverage-exclude="tests/**" --test-coverage-lines=80 --test-coverage-branches=70 --test-coverage-functions=75 --test-concurrency=1 tests/**/*.test.ts` | **PASS** | **`86.99%` lines**, **`78.49%` branches**, **`84.31%` functions** | Exceeds `80% / 70% / 75%` CI thresholds *(measured prior to final e2e/crypto doc commits)* |
| **Python SDK Suite** | `PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v` | **PASS** | **`7` pass, `0` fail** | Covers 12 tools, v2/v1 webhooks, non-JSON HTTP error safety |
| **Dependency Vulnerabilities** | `npm audit --json` | **PASS** | **`0` vulnerabilities** (`0` critical, `0` high, `0` moderate, `0` low, `0` info across `233` deps) | Executed live against npm advisory endpoint |
| **Clean-Clone & Container Build/Run** | `git clone` -> `npm ci` -> `npm test` -> `podman build` -> `podman run` -> `/livez`, `/readyz`, `/health` | **PASS** | Clone tests **`147/147` pass**; `/livez`, `/readyz`, `/health` all **`200`** | `docker` absent (`podman` used; OCI ignores `HEALTHCHECK`); README Quick Start assumes published `npx` unless `npm ci && npm run build && npm start` |
| **30m Idle `--expose-gc` Soak** | `DURATION_SECONDS=1800` (6 x 5m intervals, 16 conns, forced GC + DB telemetry) | **PASS** | `0` errors; RPS `419.2 -> 95.7`; `p50=37->166ms`, `p97.5=67->184ms`, `p99=85->194ms` | Forced-GC `heapUsed` flat (`20.68 -> 21.70 MB`); RSS plateaued `278.6 -> 350.4 MB`; `call_logs` grew `0 -> 324,842` rows (`.db` `73.91 MB`, `-wal` `3.984 MB`), driving `O(N)` `COUNT(*)` in `consumeMonthlyQuotaUnit` |
| **PostgreSQL 16 Full Suite** | `STORAGE_BACKEND=postgres npm test` | **UNVERIFIED (CI)** | PostgreSQL service unavailable locally | Configured in `.github/workflows/ci.yml` (`test-postgres` job) |
| **CodeQL / Gitleaks / Dep Review** | `.github/workflows/ci.yml` (`codeql`, `supply-chain`, `dependency-review`) | **UNVERIFIED (CI)** | CLIs not installed locally | Configured in CI on PRs/`main`/`fix/**` |
| **Docker Build / Trivy / SBOM** | `docker build` + `trivy` + `@cyclonedx/cyclonedx-npm` | **UNVERIFIED (CI)** | `docker`/`trivy` CLIs absent locally; Dockerfile base pinned to SHA256 digest (`node:22-slim`) | Configured in `.github/workflows/ci.yml` (`supply-chain`, `docker-scan`) |

---

## 2. Audit Findings Disposition (`AG-001` – `AG-046`)

- **Fixed & Covered by Regression Tests (45 findings)**:
  - **Tenancy, Auth & Quotas**: `AG-001`, `AG-013`, `AG-015`, `AG-017`, `AG-021`, `AG-037`, `AG-038`
  - **Input, Validation, ReDoS & Info Disclosure**: `AG-002`, `AG-011`, `AG-012`, `AG-014`, `AG-016`, `AG-018`, `AG-019`, `AG-033`, `AG-041`
  - **SSRF & Webhooks**: `AG-008`, `AG-009`, `AG-010`, `AG-034`, `AG-035`, `AG-036`
  - **Storage, Migrations, Reliability & Backups**: `AG-003`, `AG-004`, `AG-005`, `AG-006`, `AG-024`, `AG-025`, `AG-026`, `AG-027`, `AG-044`
  - **Algorithms & Pooling**: `AG-020`, `AG-022`, `AG-023`, `AG-032` *(30m soak verified)*, `AG-039`, `AG-040`, `AG-042`, `AG-043`
  - **Supply Chain, CI, Docs & Hygiene**: `AG-028`, `AG-029`, `AG-030` *(workflow verified structurally; live GHA pending push)*, `AG-031`, `AG-045`, `AG-046`
- **Partially Mitigated / Open Maintainer Action (`AG-007`)**:
  - `.gitignore` and `.dockerignore` now block `*.db*`, `scratch/`, and `data/*.jsonl` from future commits and images.
  - Historical commits prior to hardening remain in git object history pending maintainer approval for a history rewrite (`git filter-repo`) and credential rotation.

---

## 3. Release Sign-Off Notes

1. Merge/push to GitHub Actions to confirm **PostgreSQL 16 (`test-postgres`)**, **CodeQL**, **Gitleaks**, **CycloneDX SBOM**, and **Docker + Trivy** gates pass remotely.
2. Package manifests have since been bumped to **`4.0.0`** (per SemVer breaking changes documented in `CHANGELOG.md`).
3. Decide whether to purge historical `agentguard.db` blobs (`AG-007`) via `git filter-repo` before public release.
