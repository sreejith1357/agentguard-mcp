# AgentGuard MCP

<div align="center">

# AgentGuard MCP (v4.0.0)

**Self-hosted MCP server providing advisory guardrail tools that detect execution loops, circuit-breaker failures, SSRF targets, and signature-based risks with multi-tenant observability**

[![npm version](https://img.shields.io/npm/v/agentguard-mcp-server.svg?color=cb3837&style=flat-square)](https://www.npmjs.com/package/agentguard-mcp-server)
[![PyPI version](https://img.shields.io/pypi/v/agentguard-mcp-sdk.svg?color=3775a9&style=flat-square)](https://pypi.org/project/agentguard-mcp-sdk/)
[![MCP Spec](https://img.shields.io/badge/MCP_Spec-1.30.0-purple.svg?style=flat-square)](https://modelcontextprotocol.io)
[![Glama MCP server](https://glama.ai/mcp/servers/sreejith1357/agentguard-mcp/badges/score.svg)](https://glama.ai/mcp/servers/sreejith1357/agentguard-mcp)
[![Docker Ready](https://img.shields.io/badge/Docker-Ready-2496ed.svg?style=flat-square)](Dockerfile)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg?style=flat-square)](LICENSE)

[Quickstart](#60-second-quickstart) • [Docs](docs/README.md) • [12 Tools](#the-12-mcp-tools) • [Architecture](#architecture) • [Threat Model](#threat-model-summary) • [Comparison](#comparison-with-alternatives) • [Security](SECURITY.md)

---

</div>

## Honest Pitch

AgentGuard MCP is a self-hosted Model Context Protocol server offering **advisory guardrail tools for MCP agents** — pre-flight SSRF checks, circuit breakers, execution loop detection, schema/signature payload scanning, adaptive metric anomaly detection, and multi-tenant quotas/audit logging. It is **not a proxy**: it does not sit inline between an agent and arbitrary downstream servers unless you place an enforcing proxy or orchestrator in front of it (`advisory unless used behind a proxy`). Here is what it cannot do: it cannot force an uncooperative LLM to obey a `trip` or `loop_detected` response on its own, its prompt-injection checks are signature-based (capped at 256 KB per call, not semantic ML classification), and SQLite mode is strictly single-node with no built-in HA.

---

## 60-Second Quickstart

Requires **Node.js `>=22`**. Run `npm run demo` (described in [docs/README.md](docs/README.md)) to watch a live loop-and-circuit trip with webhook delivery in under a minute.

> [!IMPORTANT]
> **Fail-Closed Auth Defaults (v4.0.0)**:
> - `AGENTGUARD_ADMIN_KEY` (`>= 32` chars in production, for `/admin`) and `AGENTGUARD_API_KEY` (for `/mcp`, `/sse`, `/messages`) **must be distinct**. Startup refuses identical keys.
> - Production (`NODE_ENV=production`) requires `AGENTGUARD_WEBHOOK_KEK` (32-byte hex/base64) and `AGENTGUARD_AUDIT_KEY` unless `AGENTGUARD_ALLOW_INSECURE=true` is explicitly set.
> - Unauthenticated requests fail closed (`401`) unless loopback-only dev mode (`AGENTGUARD_DEV_MODE=true` with `HOST=127.0.0.1`) is enabled.

```bash
# Option A (Recommended): Source clone with `npm run init:env` (mode-0600 `.env` with fresh 32-byte hex keys)
# Note: `npm ci` and uncached `npx` require npm registry connectivity unless a local cache is populated.
git clone https://github.com/sreejith1357/agentguard-mcp.git
cd agentguard-mcp
npm ci && npm run build
npm run init:env
HOST=127.0.0.1 npm start

# Option B: Production npx run with all 4 distinct production keys
NODE_ENV=production \
AGENTGUARD_ADMIN_KEY=$(openssl rand -hex 32) \
AGENTGUARD_API_KEY=$(openssl rand -hex 32) \
AGENTGUARD_WEBHOOK_KEK=$(openssl rand -hex 32) \
AGENTGUARD_AUDIT_KEY=$(openssl rand -hex 32) \
npx agentguard-mcp-server

# Option C: Local loopback dev mode without `.env` (emits expected WARNING lines on stderr)
AGENTGUARD_DEV_MODE=true HOST=127.0.0.1 npx agentguard-mcp-server

# Option D: Docker container or Compose (`deploy/docker-compose.yml`) with generated `.env`
docker run -p 3000:3000 --env-file .env ghcr.io/sreejith1357/agentguard-mcp:4.0.0
# or: docker compose --env-file .env -f deploy/docker-compose.yml up -d --build
```

> **Startup Notes, Storage Paths & Network**:
> - Running Option C without `.env` intentionally prints `[AgentGuard] WARNING` lines on `stderr` for unset `AGENTGUARD_WEBHOOK_KEK` / `AGENTGUARD_AUDIT_KEY`; use `npm run init:env` to silence them.
> - `src/db/schema.ts` reads `AGENTGUARD_DB_PATH` (preferred) with fallback to `DB_PATH`, defaulting to `./agentguard.db` (or `/app/data/agentguard.db` in Docker Compose). Set `STORAGE_BACKEND=postgres` and `DATABASE_URL=...` for multi-instance PostgreSQL 16 deployments.
> - `npm ci` and uncached `npx` require network registry connectivity when packages are not already cached locally.
> - Try the 60-second end-to-end demo locally against dev mode: `npm run demo` (see [docs/README.md](docs/README.md)).

### MCP Client (`stdio`) Snippet

```json
{
  "mcpServers": {
    "agentguard": {
      "command": "npx",
      "args": ["-y", "agentguard-mcp-server", "--stdio"],
      "env": {
        "RATE_LIMIT_MAX": "5000"
      }
    }
  }
}
```
*(Optional stdio controls: `AGENTGUARD_STDIO_SCOPES` and `AGENTGUARD_STDIO_TENANT_ID`.)*

---

## The 12 MCP Tools

| # | Tool | Module | Summary | Key Inputs |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `health_check` | Core Security | SSRF-guarded HTTP/HTTPS probe resolving & pinning public DNS before checking status, latency, and optional body text. | `url`, `expected_status`, `expected_body_contains`, `timeout_ms` |
| 2 | `validate_tool_response` | Core Security | Validates JSON shape, required fields, timestamp freshness, custom regex rules (optional `re2` or timeout-killed `worker_threads`, 5 rules / 100ms budget), and signature-based injection patterns (256 KB scan cap). | `data`, `schema`, `required_fields`, `max_age_seconds`, `pattern_rules` |
| 3 | `log_checkpoint` | Loop Detection | Persists agent step checkpoints (scoped by tenant/project/session) and detects exact/near-duplicate loop patterns. | `session_id`, `checkpoint_type`, `content`, `tool_name`, `tool_input`, `tags` |
| 4 | `get_session_history` | Trajectory | Retrieves filtered checkpoints for a session ordered chronologically. | `session_id`, `limit`, `checkpoint_type`, `tags` |
| 5 | `analyze_causality` | Causal Graph | Traverses same-session `parent_checkpoint_id` chains via recursive CTE to report deepest ancestors (`lineage_truncated` flagged cleanly past depth 100 / 2,000 nodes). | `session_id`, `failed_checkpoint_ids` |
| 6 | `report_tool_result` | Circuit Grid | Records downstream success/failure latency and trips circuit to `OPEN` after consecutive failure threshold. | `tool_name`, `success`, `error_message`, `response_time_ms` |
| 7 | `get_circuit_state` | Circuit Grid | Queries breaker state (`CLOSED` / `OPEN` / `HALF_OPEN`); grants atomic single-probe lease on cooldown or runs as a read-only peek with `check_cooldown=false`. | `tool_name`, `check_cooldown` |
| 8 | `reset_circuit` | Circuit Grid | Atomically resets circuit to `CLOSED` and logs state transitions with `reason` in the audit trail. | `tool_name`, `reason`, `reset_counters` |
| 9 | `record_observation` | Anomaly Engine | Updates Finch (2009) online EMA mean/variance (`(1 - alpha)` variance scaling) with bounded history. | `metric_name`, `value` |
| 10 | `detect_anomaly` | Anomaly Engine | Computes Z-scores with relative `1e-6` epsilon floor and sliding-window outlier ratio (`degraded` recovery on inliers). | `metric_name`, `value`, `baseline`, `sensitivity` |
| 11 | `get_learned_baseline` | Anomaly Engine | Returns EMA mean, standard deviation, status, sample count, and optional recent observations. | `metric_name`, `include_recent_observations` |
| 12 | `reset_baseline` | Anomaly Engine | Soft-resets or deletes learned statistical baseline metrics per tenant/project/metric. | `metric_name`, `hard_delete` |

---

## Architecture

```
   +-----------------------+         MCP (stdio / POST /mcp / GET /sse)         +-----------------------------------------+
   | AI Agent / Host       | -------------------------------------------------> |            AgentGuard MCP Server         |
   | (Optional Enforcing   | <------------------------------------------------- |                                         |
   |  Proxy / Orchestrator)|        Advisory JSON Verdicts & Telemetry          |  +-----------------------------------+  |
   +-----------------------+                                                    |  | Auth & Multi-Tenant Governance    |  |
                                                                                |  | - SHA-256 keys, scopes, RPM quota |  |
   +-----------------------+        Bearer ADMIN_KEY (CSP, no inline JS)        |  | - Per-project cap & batch limits  |  |
   | Operator Browser / CI | -------------------------------------------------> |  +-----------------------------------+  |
   | (/admin Web Console)  |                                                    |  | Guardrail Engine (12 Tools)       |  |
   +-----------------------+                                                    |  | - SSRF guard + IP pinning         |  |
                                                                                |  | - re2 / worker regex + 256KB scan |  |
                                                                                |  | - Loop fingerprint + Recursive CTE|  |
                                                                                |  | - Atomic circuit lease + EMA      |  |
                                                                                |  +-----------------------------------+  |
                                                                                |  | Dispatcher & Audit Chaining       |  |
                                                                                |  | - AES-256-GCM webhooks (v2 HMAC)  |  |
                                                                                |  | - Tamper-evident audit SHA-256    |  |
                                                                                |  +-----------------------------------+  |
                                                                                +--------------------+--------------------+
                                                                                                     |
                                                                              +----------------------+----------------------+
                                                                              v                                             v
                                                                 +--------------------------+                +--------------------------+
                                                                 | SQLite (WAL Mode)        |       OR       | PostgreSQL 16            |
                                                                 | Single-node local file   |                | Multi-instance shared DB |
                                                                 | (AGENTGUARD_DB_PATH)     |                | Advisory locks & pooling |
                                                                 +--------------------------+                +--------------------------+
```

---

## Threat Model Summary

Full analysis lives in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and operational boundaries in [SECURITY.md](SECURITY.md).

| Surface | Key Threats | Controls Implemented |
| :--- | :--- | :--- |
| HTTP / SSE Transport | Missing tenant fallback, cross-tenant IDOR, SSE hijacking, batch quota bypass, DoS | Fail-closed `MissingTenantContextError` (`default-tenant` stdio-only), credential-bound SSE `/messages` (`403`), per-tenant SSE cap (`503`), batch limit enforced pre-quota (`400`), JSON depth cap `64`, Zod bounds |
| Outbound Probes & Webhooks | DNS rebinding TOCTOU, IPv4/v6 transition SSRF, scheme downgrade, key leaks | Pre-resolve + socket IP pinning, blocks loopback/RFC1918/CGNAT/IMDS/`64:ff9b::/96`/`64:ff9b:1::/48`/`2002::/16`/`192.0.0.0/24`, port `80`/`443` default, AES-256-GCM AAD secrets, `v2` `${t}.${body}` HMAC |
| Input & Regex Rules | ReDoS backtracking, oversized text CPU DoS, Admin UI XSS | Optional linear-time `re2` or worker timeout termination (`5` rules / `100ms` cap), `256 KB` injection scan cap (`scan_truncated`), strict CSP (external `/admin/app.js`) |
| Multi-Tenant Quotas & Audit | Parallel quota overshoot, silent audit tampering | Atomic SQL `INSERT ... ON CONFLICT DO UPDATE WHERE count + excluded <= quota`, tamper-evident SHA-256 hash chain + HMAC-signed pruning checkpoints |

---

## Comparison with Alternatives

| Capability | AgentGuard MCP | Intercepting MCP Proxies / Gateways | LLM Observability (Langfuse / Helicone) | ML Guardrails (LlamaGuard / Lakera) |
| :--- | :--- | :--- | :--- | :--- |
| **Hard inline blocking without agent cooperation** | No *(requires external proxy/orchestrator)* | **Yes** *(terminates or rewrites traffic inline)* | No | Inline only when placed in prompt pipeline |
| **Stateful MCP tools (circuit breakers, loops, EMA baselines)** | **Yes** *(built-in, SQLite/Postgres)* | Rare *(usually stateless rules)* | Traces/evals only *(no circuit grid)* | No |
| **Prompt injection detection method** | Signature-based (`validate_tool_response`, deterministic, `0` GPU needed) | Varies | Eval/trace scoring | **Semantic ML classifiers** |
| **Multi-tenant API keys, scopes & atomic quotas** | **Yes** | Yes | Usage metering | SaaS API keys |
| **Self-hosted footprint** | Single Node >=22 service + SQLite/PG | Proxy service | Collector + DB + UI | GPU inference or external API |

Use **AgentGuard MCP** when you want an open, self-hosted stateful guardrail server your agent framework or proxy can query natively via MCP. Pair it with an **intercepting proxy** if you require mandatory network enforcement against untrusted agents, and add an **ML classifier** if you need semantic natural-language injection detection.

---

## Admin Console & SDKs

- **Admin Console (`/admin`)**: Real-time usage histograms, tenant quotas/suspensions, scoped & expiring API keys, circuit reset controls, webhook configuration, and tamper-evident audit logs.
- **Python SDK (`agentguard-mcp-sdk`)**: `pip install agentguard-mcp-sdk` (supports sync/async MCP tool calls and `verify_webhook_signature(..., require_v2=True)` — see [`sdk/python/`](sdk/python)).
- **Node/TS**: Standard `@modelcontextprotocol/sdk` client over `stdio`, Streamable HTTP (`/mcp`), or SSE (`/sse`).

---

## How This Was Built

AgentGuard MCP was developed with AI assistance and verified across multiple layers:
- Fast unit and integration suite (`npm test` — `tests/*.test.ts`),
- Static analysis and supply-chain checks (`eslint`, strict `tsc --noEmit --noUnusedLocals --noUnusedParameters`, Prettier, CodeQL, Gitleaks, CycloneDX SBOM, Trivy),
- Packed-tarball black-box adversarial suite (`npm run test:adversarial` on SQLite and `npm run test:adversarial:pg` on PostgreSQL 16 in CI, covering SSRF corpora, auth matrices, cross-tenant fuzzing, 200-way quota races, crash recovery after `kill -9`, and multi-instance concurrency), indexed in [docs/README.md](docs/README.md).

**Call for Independent Security Review**: Automated suites and AI-assisted reviews are not a substitute for independent human scrutiny. If you audit the SSRF guard, authentication boundaries, cryptographic webhook/audit storage, or parser limits and find an edge case or bypass, please report it privately via [SECURITY.md](SECURITY.md) or share hardening feedback in GitHub Discussions.

---

## Ecosystem & License

- **npm**: [`agentguard-mcp-server`](https://www.npmjs.com/package/agentguard-mcp-server) • **PyPI**: [`agentguard-mcp-sdk`](https://pypi.org/project/agentguard-mcp-sdk/) • **Glama**: [AgentGuard MCP](https://glama.ai/mcp/servers/sreejith1357/agentguard-mcp) (browse tools, score, and [MCP Inspector](https://glama.ai/mcp/inspector)) • **Metadata**: [`server.json`](server.json), [`glama.json`](glama.json), [`smithery.yaml`](smithery.yaml)
- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md), the documentation index in [docs/README.md](docs/README.md) (including starter issues and runbooks), runnable integrations in [examples/](examples/), deployment manifests in [deploy/](deploy/), and [ROADMAP.md](ROADMAP.md).
- **License**: Apache License 2.0 ([LICENSE](LICENSE) and [NOTICE](NOTICE)). Created by **Sreejith** ([@sreejith1357](https://github.com/sreejith1357)).
