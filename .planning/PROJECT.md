# AgentGuard MCP

## What This Is

Self-hosted Model Context Protocol (MCP) server built on Node.js `>=22` and TypeScript providing **12 advisory guardrail tools** across stdio, Streamable HTTP (`/mcp`), and legacy SSE (`/sse`), plus a Python client SDK (`sdk/python/`) and `/admin` governance console.
It detects execution loops, SSRF/DNS-rebinding risks, signature-based prompt injection patterns, circuit-breaker failures, and metric anomalies with dual SQLite (WAL) and PostgreSQL 16 backends.

## Core Value

Give AI agent hosts and orchestrators reliable, low-latency advisory telemetry with fail-closed multi-tenant isolation, atomic monthly quotas, tamper-evident audit logging, and strict test/supply-chain verification.

## Requirements

### Validated

- ✓ 12 registered MCP tools (`health_check`, `validate_tool_response`, `log_checkpoint`, `get_session_history`, `analyze_causality`, `report_tool_result`, `get_circuit_state`, `reset_circuit`, `record_observation`, `detect_anomaly`, `get_learned_baseline`, `reset_baseline`) with `210` unit/integration tests and `155` adversarial black-box checks passing on SQLite.
- ✓ Fail-closed tenant context (`MissingTenantContextError` outside `--stdio`), separate admin vs tenant credentials, empty-scope `403` enforcement, and `503 Retry-After` store outage handling.
- ✓ SSRF DNS pinning & IPv4/IPv6 filtering, `v2` + optional `v1` webhook signing, AES-256-GCM AAD webhook secret encryption, and SHA-256 audit hash chaining with HMAC-SHA256 pruning checkpoints.
- ✓ Automated repository consistency gate (`scripts/check-consistency.mjs`), per-run `mkdtempSync` DB test isolation, and separated maintainer docs in `docs/maintainers/`.

### Active

- [ ] Pre-release maintainer sign-off: finalize copyright holder wording (`LICENSE`/`NOTICE`), reconcile target release version and `CHANGELOG.md`, and complete public GitHub history review.
- [ ] Host CLI verification: configure CodeRabbit CLI (`.coderabbit.yaml` + local `coderabbit review --agent`) and run remote CI Postgres 16 / Docker / `npm audit` gates.
- [ ] v4.1 roadmap enhancements: optional inline enforcing proxy wrapper, official TypeScript client SDK, and Grafana/Prometheus observability pack.

### Out of Scope

- Inline traffic blocking inside AgentGuard core without a downstream proxy or orchestrator — AgentGuard tools are explicitly advisory.
- Semantic ML prompt-injection classifiers requiring GPU inference — `validate_tool_response` remains deterministic and signature-based (256 KB scan cap).

## Context

- Active branch: `chore/cleanup` (`03814cc`..`7956285` committed cleanup steps 0–5).
- Public GitHub repository: `sreejith1357/agentguard-mcp` (connected to `coderabbit_coderabbit` MCP).
- Local workflow stack installed: GSD (`.agent/` + `.planning/`), Ralph Loop (`PRD.md`, `AGENTS.md`, `npm run ralph`), Roo Code rules (`.roo/rules/agentguard.md`), and CodeRabbit MCP (`coderabbit_coderabbit`).

## Constraints

- **Runtime**: Node.js `>=22` and CommonJS TypeScript output in `dist/`; Python `>=3.10` SDK in `sdk/python/`.
- **Security**: Keep `AGENTGUARD_ADMIN_KEY` distinct from `AGENTGUARD_API_KEY`; enforce SSRF pins, HMAC signatures, and `re2`/worker ReDoS caps cleanly.
- **Verification**: All edits must keep `npm run lint`, `npm run format:check`, `npm run build`, `npm run check:consistency`, `npm test`, and `npm run test:adversarial` green.

## Key Decisions

| Decision | Rationale | Outcome |
|----------|-----------|---------|
| Advisory-only MCP server design | Separates stateful telemetry from inline proxy enforcement | ✓ Good |
| Local `.agent/` GSD install + `.planning/` specs | Enables offline GSD CLI tools inside sandbox without home-dir dependencies | ✓ Active |
| Dual `AGENTS.md` + `PRD.md` + `scripts/ralph.mjs` | Unified instructions and checklist loop shared across GSD, Roo Code, Ralph Loop, and CodeRabbit | ✓ Active |

---
*Last updated: 2026-12-23 after initializing GSD, Ralph Loop, Roo Code rules, and CodeRabbit checks*
