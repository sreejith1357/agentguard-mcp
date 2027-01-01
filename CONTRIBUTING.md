# Contributing to AgentGuard MCP Server

Thank you for contributing to AgentGuard MCP Server! Please read this guide before opening an issue or pull request.

## Prerequisites

- **Node.js `>=22`** (matches `engines.node` and CI)
- **npm** (`npm ci` installs locked dependencies; run `npm audit` cleanly)
- **Python `>=3.10`** if modifying or testing `sdk/python`
- **PostgreSQL 16** (optional locally; required to run Postgres integration and adversarial multi-instance suites outside CI)

## Local Development Setup

```bash
git clone https://github.com/sreejith1357/agentguard-mcp.git
cd agentguard-mcp
npm ci
npm run build
```

Run verification checks before submitting changes:

```bash
# Lint, formatting, and strict typecheck
npm run lint
npm run format:check
npx tsc --noEmit --noUnusedLocals --noUnusedParameters

# Fast unit & integration suite (<3 minutes, >=180 tests required)
npm test

# Black-box adversarial suite against packed tarball (SQLite, >=140 checks required)
npm run test:adversarial

# Include the 71s SSE idle-reaper wait when touching SSE session expiry
ADVERSARIAL_SLOW=true npm run test:adversarial

# Black-box adversarial suite against PostgreSQL 16 (requires STORAGE_BACKEND=postgres + DATABASE_URL)
DATABASE_URL=postgresql://postgres:agentguard_ci_password@127.0.0.1:5432/agentguard npm run test:adversarial:pg

# Manual 30-minute mixed-workload soak benchmark (not run in default test scripts)
npm run soak:adversarial
```

If touching the Python SDK:

```bash
PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v
```

## Starter Issues, Templates & Roadmap

- Looking for places to start? Browse live [`good first issue`](https://github.com/sreejith1357/agentguard-mcp/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) tickets (each with target files, acceptance criteria, and test commands) or read [docs/GOOD_FIRST_ISSUES.md](docs/GOOD_FIRST_ISSUES.md) for the curated starter index and local workflow.
- See [ROADMAP.md](ROADMAP.md) for upcoming work and `.github/DISCUSSIONS.md` for GitHub Discussions categories.
- Use the forms under [.github/ISSUE_TEMPLATE/](.github/ISSUE_TEMPLATE/) when filing bugs or proposing enhancements.

## Coding & Security Standards

- **License & Headers**: Contributions are licensed under Apache-2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)). Keep SPDX headers (`// SPDX-License-Identifier: Apache-2.0`) on TypeScript source files under `src/`.
- **Strict TypeScript**: Avoid unused locals/parameters and `any` where typed schemas exist.
- **Validation & Security**:
  - Never weaken SSRF CIDR blocks, tenant isolation checks (`MissingTenantContextError`), fail-closed rate limiting, or CSP restrictions.
  - Validate user/MCP inputs with Zod bounds and finite numeric checks.
  - Never commit databases (`*.db`), real API keys, webhook secrets, or `.env` files.
- **Tests**: Add a regression test for every bug fix or behavior change under `tests/`. Match test placement: fast unit/integration tests under `tests/*.test.ts` and packed-tarball black-box attack/stress cases under `tests/adversarial/*.test.ts`.
- **Documentation Accuracy**: Keep claims in `README.md`, `SECURITY.md`, and `docs/` aligned with verified implementation behavior. AgentGuard tools are advisory unless invoked through an enforcing MCP proxy/gateway.

## Pull Request Process

1. Branch from `main` using a descriptive branch name (`fix/...`, `feat/...`, `docs/...`).
2. Complete the checklist in [PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md).
3. Ensure CI gates (`Lint & Typecheck`, `Test Matrix`, `Full Suite (PostgreSQL 16)`, `Adversarial Suite (SQLite)`, `Adversarial Suite (PostgreSQL 16)`, `Real-Client E2E`, `CodeQL SAST`, `npm audit`, `Gitleaks`, `Trivy`, `Docker Compose Persistence E2E`) pass. Both adversarial CI jobs are required for releases via `scripts/verify-release-ci.mjs`.
4. Security-sensitive changes require maintainer review via [CODEOWNERS](.github/CODEOWNERS).

## Reporting Security Issues

Do **not** report security vulnerabilities through public GitHub issues. Follow the responsible disclosure process in [SECURITY.md](SECURITY.md).
