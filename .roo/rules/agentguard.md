# Roo Code Project Rules — AgentGuard MCP

Always read [AGENTS.md](../../AGENTS.md) and [PRD.md](../../PRD.md) before editing any code.

## Implementation & Testing Workflow
1. Edit ONLY what the selected `PRD.md` task or user request specifies; keep changes surgical and avoid unrequested refactoring.
2. Never introduce banned marketing/detection claims, personal emails, or local home paths flagged by `scripts/check-consistency.mjs`.
3. Add `// SPDX-License-Identifier: Apache-2.0` at the top of any new `.ts` or `.mjs` file under `src/` or `scripts/`, and use `node:` prefixes for Node built-ins.
4. Keep SQLite (`src/repositories/sqliteRepository.ts`) and PostgreSQL (`src/repositories/postgresRepository.ts`) schemas, migrations, and behaviors symmetric.
5. After every edit, run in order:
   - `npm run lint`
   - `npm run format:check`
   - `npm run build`
   - `npm run check:consistency`
   - `npm test`
   - `PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v` (if touching Python SDK or tool schemas)
6. Never read, print, or commit `.env`, `*.db*`, secrets, or real API keys.
