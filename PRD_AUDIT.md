# PRD_AUDIT.md — AgentGuard MCP E2E Audit Fix & Test Gap Ledger

Atomic remediation and test-gap ledger executed via bounded Ralph Loop iterations (max 2 iterations per item) on isolated branch `audit/full-e2e-test`.

## Scope & Rules
- Fix **Critical** and **Major** defects discovered during Phases 2–6.
- Add deterministic regression tests before/alongside every fix (`node:test`).
- Preserve all `AGENTS.md` invariants (`eslint`, `prettier`, `tsc --noEmit`, `check:consistency`, `check:versions`, `npm test`, `test:adversarial`, Python SDK tests).

## Audit Fix & Gap Tasks
- [x] **AUDIT-001**: Fix `public/admin.js` Major UI state bugs — (a) `fetchData()` masking total network disconnect / HTTP server errors behind `.catch(() => null)` and falsely displaying `● Live`, (b) `renderKeysTable()` displaying `"All tools"` for empty `scopes: []` (which enforces `403` zero access on the backend), and (c) fragile pre-encoding in `handleResetCircuit` click delegation; add unit/DOM regression test suite `tests/adminUi.test.ts`.
- [x] **AUDIT-002**: Verify `public/admin.js` DOM XSS escaping, Admin UI live auth-modal & error handling paths, and validate clean pass across `lint`, `format:check`, `build`, `check:versions`, `check:consistency`, `npm test`, `test:adversarial`, and Python SDK tests.
