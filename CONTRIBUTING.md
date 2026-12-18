# Contributing to AgentGuard MCP Server

Thank you for contributing to AgentGuard MCP Server! Please read this guide before opening an issue or pull request.

## Prerequisites

- **Node.js `>=22`** (matches `engines.node` and CI)
- **npm** (`npm ci` installs locked dependencies; run `npm audit` cleanly)
- **Python `>=3.10`** if modifying or testing `sdk/python`
- **PostgreSQL 16** (optional locally; required to run Postgres storage integration tests outside CI)

## Local Development Setup

```bash
git clone https://github.com/sreejith1357/agentguard-mcp.git
cd agentguard-mcp
npm ci
npm run build
```

Run verification checks before submitting changes:

```bash
npm run lint
npx tsc --noEmit --noUnusedLocals --noUnusedParameters
npm test
```

If touching the Python SDK:

```bash
PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v
```

## Coding & Security Standards

- **License & Headers**: Contributions are licensed under Apache-2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)). Keep SPDX headers (`// SPDX-License-Identifier: Apache-2.0`) on TypeScript source files under `src/`.
- **Strict TypeScript**: Avoid unused locals/parameters and `any` where typed schemas exist.
- **Validation & Security**:
  - Never weaken SSRF CIDR blocks, tenant isolation checks (`MissingTenantContextError`), fail-closed rate limiting, or CSP restrictions.
  - Validate user/MCP inputs with Zod bounds and finite numeric checks.
  - Never commit databases (`*.db`), real API keys, webhook secrets, or `.env` files.
- **Tests**: Add a regression test for every bug fix or behavior change under `tests/`.
- **Documentation Accuracy**: Keep claims in `README.md`, `SECURITY.md`, and `docs/` aligned with verified implementation behavior. AgentGuard tools are advisory unless invoked through an enforcing MCP proxy/gateway.

## Pull Request Process

1. Branch from `main` using a descriptive branch name (`fix/...`, `feat/...`, `docs/...`).
2. Complete the checklist in [PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md).
3. Ensure CI gates (`build`, `lint`, `test`, `test-postgres`, `CodeQL`, `dependency-review`, `npm audit`, `gitleaks`, `trivy`) pass.
4. Security-sensitive changes require maintainer review via [CODEOWNERS](.github/CODEOWNERS).

## Reporting Security Issues

Do **not** report security vulnerabilities through public GitHub issues. Follow the responsible disclosure process in [SECURITY.md](SECURITY.md).
