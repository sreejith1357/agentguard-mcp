# Security Audit Summary

AgentGuard MCP `4.0.0` completed a full multi-phase security and reliability audit and hardening program (`46` Phase 1 findings tracked across auth/multi-tenancy, SSRF/webhooks, ReDoS/input validation, algorithms, dual SQLite/PostgreSQL storage, supply chain, and observability, followed by targeted pre-release hardening).

## Key Security & Reliability Outcomes

- **Fail-Closed Auth & Tenant Isolation**: Enforced explicit `AsyncLocalStorage` tenant scoping across all HTTP MCP transports (`MissingTenantContextError` on missing context; `"default-tenant"` restricted strictly to `--stdio`), separated admin vs. tenant keys, refused `AGENTGUARD_DEV_MODE=true` with proxy forwarding headers (`X-Forwarded-*`), enforced empty-scope rejection, and added JSON depth (`64`) + `X-Request-ID` validation + `503 Retry-After` (`RATE_LIMIT_STORE_UNAVAILABLE`) on closed-mode rate-limit store outages.
- **SSRF & Webhook Security**: Trailing-dot normalization, DNS validation on webhook creation, `80`/`443` default port allowlist, HTTPS→HTTP redirect block, stream-aborted body size limits and total request deadline, AES-256-GCM AAD-bound webhook secret encryption at rest (`enc:v2:` with `AGENTGUARD_WEBHOOK_KEK`), dual `v2`+`v1` webhook signing with `requireV2` + `event_id` replay protection, and bounded per-tenant webhook dispatch concurrency/queueing.
- **Input & ReDoS Protection**: Linear-time `re2` / `re2-wasm` execution with an isolated `worker_threads` hard-timeout fallback (`terminate()`), capped regex rules and total regex time per request, `.finite()` / `.max()` Zod schema bounds, and externalized Admin Console scripts without `'unsafe-inline'` CSP.
- **Data Integrity & Supply Chain**: Transactional versioned migrations (`schema_migrations`) on both SQLite and PostgreSQL without destructive `DROP TABLE` resets, atomic monthly quota counters (`tenant_monthly_quotas`), hourly analytics rollups (`call_log_hourly_rollup`), tamper-evident SHA-256 audit hash chaining with HMAC-SHA256 signed pruning checkpoints (`audit:verify`, `audit:rotate`, `audit:export-hash`), online SQLite backup CLI, ESLint + Prettier + strict `tsc`, SHA-pinned GitHub Actions, CodeQL, Trivy, and CycloneDX SBOM generation.

## References

- [SECURITY.md](../SECURITY.md) — Vulnerability disclosure, supported versions, and security model
- [docs/UPGRADING.md](UPGRADING.md) — `4.0.0` breaking changes, key requirements, and rollback guidance
- [docs/CONFIG_REFERENCE.md](CONFIG_REFERENCE.md) — Runtime environment variables and safe defaults
- [docs/THREAT_MODEL.md](THREAT_MODEL.md) — STRIDE threat model
