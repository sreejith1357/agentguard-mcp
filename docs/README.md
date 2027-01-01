# AgentGuard MCP Documentation Index

| Document | Audience | Contents |
| :--- | :--- | :--- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Developers & Architects | Request lifecycle, transport layer (`stdio`/`/mcp`/`/sse`), repository backends, concurrency & caching model. |
| [DEMO.md](DEMO.md) | First-time evaluators | 60-second scripted walkthrough showing circuit trip -> webhook delivery -> loop detection (`npm run demo`). |
| [CONFIG_REFERENCE.md](CONFIG_REFERENCE.md) | Operators | Complete environment variables reference (`PORT`, keys, DB paths, limits, retention TTLs, webhook KEK, audit keys). |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Security engineers | STRIDE threat analysis across HTTP/SSE transports, SSRF/DNS rebinding, ReDoS, quotas, and audit chains. |
| [SECURITY_AUDIT_SUMMARY.md](SECURITY_AUDIT_SUMMARY.md) | Reviewers | Consolidated security hardening history and audit verification milestones. |
| [RUNBOOK_BACKUP_RESTORE.md](RUNBOOK_BACKUP_RESTORE.md) | SRE / Ops | Online SQLite WAL backup (`npm run backup`), PostgreSQL `pg_dump`/restore procedures, and audit key rotation. |
| [admin_console_guide.md](admin_console_guide.md) | Operators | Using `/admin` for tenant governance, scoped API keys, circuit resets, webhooks, and audit logs. |
| [UPGRADING.md](UPGRADING.md) | Existing users | Breaking changes and upgrade/rollback notes from `v3.x` to `v4.0.0`. |
| [GOOD_FIRST_ISSUES.md](GOOD_FIRST_ISSUES.md) | Contributors | Curated index linking to open starter issues, roadmap epics, and quick contributor verification steps. |

## Maintainer Verification Checklists

| Document | Audience | Contents |
| :--- | :--- | :--- |
| [maintainers/ADVERSARIAL_RESULTS.md](maintainers/ADVERSARIAL_RESULTS.md) | Security & Maintainers | Packed-tarball black-box adversarial corpus, multi-instance Postgres tests, and soak telemetry. |
| [maintainers/AGENTGUARD_AUDIT_REPORT.md](maintainers/AGENTGUARD_AUDIT_REPORT.md) | Security & Maintainers | Full-stack E2E security/functionality audit report, verification matrix, and release backlog. |
| [maintainers/RELEASE_GATES.md](maintainers/RELEASE_GATES.md) | Maintainers | Historical Phase-2 audit verification checklist. |
| [maintainers/RELEASE_READINESS.md](maintainers/RELEASE_READINESS.md) | Maintainers | Pre-release gate ledger, dependency licenses, clean export verification, and NOT RUN items. |
| [maintainers/GITHUB_SETTINGS.md](maintainers/GITHUB_SETTINGS.md) | Maintainers | Exact GitHub Settings checklist (default branch, branch protection, environments, Dependabot, security, Discussions). |
| [maintainers/SECURITY_REVIEW_REQUEST.md](maintainers/SECURITY_REVIEW_REQUEST.md) | Security & Maintainers | Ready-to-open GitHub issue template requesting external human security review on core security modules. |
| [maintainers/LAUNCH_GUIDE.md](maintainers/LAUNCH_GUIDE.md) | Maintainers | Clean history reset, npm OIDC RC flow, GHCR/registry publish steps, and honest public launch copy. |
