# AgentGuard MCP

<div align="center">

# 🛡️ AgentGuard MCP (v3.2.0)

**Self-hosted MCP server providing advisory guardrail tools that detect execution loops, circuit-breaker failures, anomalies, and signature-based risks with multi-tenant observability**

[![npm version](https://img.shields.io/npm/v/agentguard-mcp-server.svg?color=cb3837&style=flat-square)](https://www.npmjs.com/package/agentguard-mcp-server)
[![PyPI version](https://img.shields.io/pypi/v/agentguard-mcp-sdk.svg?color=3775a9&style=flat-square)](https://pypi.org/project/agentguard-mcp-sdk/)
[![MCP Spec](https://img.shields.io/badge/MCP_Spec-1.30.0-purple.svg?style=flat-square)](https://modelcontextprotocol.io)
[![Docker Ready](https://img.shields.io/badge/Docker-Ready-2496ed.svg?style=flat-square)](Dockerfile)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg?style=flat-square)](LICENSE)

[Features](#-key-features) • [Architecture](#-architectural-design) • [Quick Start](#-quick-start) • [Admin Console](#-admin-console) • [MCP Tools](#-mcp-tool-reference) • [SDKs](#-python--node-sdks) • [Version History](#-version-evolution)

---

</div>

## 📌 Executive Summary

Most AI agent observability platforms operate purely **after the fact**—logging telemetry 10 minutes after an autonomous agent loops endlessly, burns API tokens, or processes corrupted tool outputs.

**AgentGuard MCP** provides an **observability and governance control plane** for Model Context Protocol (MCP) agents. Through standard MCP tool protocol primitives and lightweight SDK client wrappers, agents and execution orchestrators pre-flight external tool health, validate response data schemas, track reasoning trajectories, and isolate cascading API failures.

> [!NOTE]
> **Enforcement Model**: AgentGuard's MCP tools (`health_check`, `validate_tool_response`, `log_checkpoint`, `detect_anomaly`, `get_circuit_state`, etc.) are **advisory unless used behind a proxy** or gateway that enforces their verdicts in the request path. When paired with an intercepting proxy/orchestrator, decisions are enforced before downstream calls execute.

```
                  ┌────────────────────────────────────────────────────────┐
                  │                 AGENTGUARD CONTROL PLANE               │
                  │                                                        │
   AI AGENT       │  ┌──────────────────┐    ┌──────────────────────────┐  │     EXTERNAL APIs
 ┌──────────┐     │  │  SSRF & Security │    │  Circuit Breaker Grid    │  │    ┌──────────────┐
 │          │────▶│  │  Sanitization    │───▶│  (CLOSED/OPEN/HALF_OPEN) │──┼───▶│ Search / DB /│
 │ Autonomous│    │  └──────────────────┘    └──────────────────────────┘  │    │ External MCP │
 │  Agent   │     │            │                           │               │    └──────────────┘
 └──────────┘     │            ▼                           ▼               │
                  │  ┌──────────────────┐    ┌──────────────────────────┐  │
                  │  │  Loop & Anomaly  │    │  Multi-Tenant Quotas &   │  │
                  │  │  Detection       │    │  Audit Trail Logging     │  │
                  │  └──────────────────┘    └──────────────────────────┘  │
                  └────────────────────────────────────────────────────────┘
```

---

## ✨ Key Features (Fully Implemented & Test-Verified)

### 🛡️ Advisory Guardrail Tools
* **Infinite Loop & Trajectory Checkpointing**: Real-time detection of duplicate parameter patterns and recursive execution loops (`log_checkpoint`).
* **Schema & Output Sanitization**: Validates tool payload structures, custom regex rules (using optional native linear-time `re2` when available, or an isolated Node `worker_threads` fallback killed at `REGEX_WORKER_TIMEOUT_MS`, bounded to 5 pattern rules / 100ms total regex budget per call), data freshness, and performs **signature-based** prompt injection detection (deterministic regex, delimiter, Unicode smuggling, and base64-decoded pattern matching capped at 256 KB of scanned text per call with `scan_truncated` reporting — not an ML semantic classifier) (`validate_tool_response`).
* **Statistical Anomaly Detection**: Calculates Z-scores and Finch (2009) online Exponential Moving Averages (EMA mean & `(1 - alpha)`-scaled variance) with a `1e-6` relative epsilon floor for fractional `[0, 1]` metrics and sliding-window outlier-ratio tracking (`>30%` recent outliers marks `degraded` and auto-recovers once sustained inliers flush the window) (`detect_anomaly`, `record_observation`).

### ⚡ Circuit Breaker Reliability Grid
* **Automated Failure Isolation**: Automatically trips breakers from `CLOSED` to `OPEN` after 5 consecutive tool failures (`report_tool_result`, `get_circuit_state`).
* **Canary Recovery Testing**: Atomically transitions `OPEN` → `HALF_OPEN` after cooldown, granting a single `probe_leased` token while telling concurrent callers to wait, and supports transactional `reset_circuit` recovery.

### 🏢 Multi-Tenant Security & Storage Tier
* **Hashed Token Authentication**: Supports tenant-scoped Bearer tokens with SHA-256 key hashing in database storage (`apiKeyStore.ts`).
* **Dual Database Architecture**: Zero-config SQLite (WAL mode, 5s busy timeout, incremental auto-vacuum, relational FK enforcement) + production PostgreSQL repository abstraction (`sqliteRepository.ts`, `postgresRepository.ts`).
* **Security Audit Trail**: Tamper-evident, SHA-256 hash-chained administrative audit log (`prev_hash` → `entry_hash`, TTL-pruned per `AUDIT_LOG_TTL_DAYS`, verified via `npm run audit:verify`) capturing administrative events, tenant updates, and IP addresses (`auditLogger.ts`).

### 🖥️ Admin Console & Webhook Dispatcher
* **Live Administration Web UI**: Standalone browser application available at `/admin` for real-time tenant subscription management, key generation, circuit resets, and audit log inspection.
* **Webhook Alerting**: Asynchronous event dispatcher firing HTTP POST alerts (`circuit.tripped`, `anomaly.detected`, `quota.warning`) to external monitoring endpoints.

---

## 🛠️ Complete MCP Tool Reference (12 Registered Tools)

AgentGuard exposes **12 purpose-built MCP tools** divided into four operational modules:

### 1. Core Governance & Security Module
| Tool | Description | Key Inputs |
| :--- | :--- | :--- |
| `health_check` | Probes HTTP/HTTPS target health and response latency before tool invocation. | `url`, `expected_status`, `timeout_ms` |
| `validate_tool_response` | Inspects tool output data for schema types, required fields, freshness, and signature-based prompt injection patterns. | `data`, `schema`, `required_fields`, `max_age_seconds` |
| `log_checkpoint` | Records agent reasoning step and checks trajectory history for infinite loops. | `session_id`, `checkpoint_type`, `content`, `tags` |
| `detect_anomaly` | Evaluates observed metrics against baseline statistics using Z-score outlier detection. | `value`, `baseline`, `metric_name`, `sensitivity` |
| `get_session_history` | Retrieves full persistent session trajectory with type, timestamp, and tag filters. | `session_id`, `limit`, `checkpoint_type`, `tags` |

### 2. Circuit Breaker Grid Module
| Tool | Description | Key Inputs |
| :--- | :--- | :--- |
| `report_tool_result` | Reports tool call success or failure to update circuit failure counters. | `tool_name`, `success`, `error_message` |
| `get_circuit_state` | Queries current pre-flight breaker state (`CLOSED`, `OPEN`, `HALF_OPEN`); pass `check_cooldown=false` for a read-only peek that never transitions state or leases a probe. | `tool_name`, `check_cooldown` |
| `reset_circuit` | Atomically resets a circuit back to `CLOSED` without clobbering concurrent failure trips, persisting any supplied `reason` in the audit log. | `tool_name`, `reason`, `reset_counters` |

### 3. Causal Chain Analysis Module
| Tool | Description | Key Inputs |
| :--- | :--- | :--- |
| `analyze_causality` | Traverses same-session parent links via recursive CTE to pinpoint deepest ancestors (flagging `lineage_truncated` beyond depth 100 and preserving up to 2,000 nodes). | `session_id`, `failed_checkpoint_ids` |

### 4. Adaptive Baseline Learning Module
| Tool | Description | Key Inputs |
| :--- | :--- | :--- |
| `record_observation` | Feeds numeric metric samples into the online Exponential Moving Average (EMA) engine. | `metric_name`, `value` |
| `get_learned_baseline` | Fetches computed statistical mean, standard deviation, and sample count baselines. | `metric_name`, `include_recent_observations` |
| `reset_baseline` | Resets or soft-deletes learned statistical baselines for a target metric. | `metric_name`, `hard_delete` |

---

## 🚀 Quick Start

### 1. Run the MCP Server (Requires Node.js >= 22)

> [!IMPORTANT]
> **Fail-Closed Security Rules (v3.2.0+)**:
> - `AGENTGUARD_ADMIN_KEY` (for `/admin`) and `AGENTGUARD_API_KEY` (for `/mcp` & `/sse`) **must be distinct secrets**. The server **refuses to start** if both are set to the same value, and tenant-facing keys never grant `/admin` access.
> - When keys are unset, `/admin`, `/mcp`, `/sse`, and `/messages` **refuse unauthenticated access (`401`)** by default. For local development without keys, set **both** `AGENTGUARD_DEV_MODE=true` and `HOST=127.0.0.1` (loopback-only).

```bash
# Option A: Local Development via npx (loopback-only unauthenticated dev mode)
AGENTGUARD_DEV_MODE=true HOST=127.0.0.1 npx agentguard-mcp-server

# Option B: Production via npx with distinct keys
AGENTGUARD_ADMIN_KEY=$(openssl rand -hex 32) \
AGENTGUARD_API_KEY=$(openssl rand -hex 32) \
npx agentguard-mcp-server

# Option C: Run via Docker Container (keys required; must be distinct)
docker run -p 3000:3000 \
  -e AGENTGUARD_ADMIN_KEY=$(openssl rand -hex 32) \
  -e AGENTGUARD_API_KEY=$(openssl rand -hex 32) \
  sreejith1357/agentguard-mcp

# Option D: Run from a fresh source clone (before npm publish / local development)
npm ci && npm run build
AGENTGUARD_DEV_MODE=true HOST=127.0.0.1 npm start
```

> **SQLite Database Path & Secrets Setup**: `src/db/schema.ts` reads `AGENTGUARD_DB_PATH` (preferred) and falls back to `DB_PATH` (defaulting to `./agentguard.db` locally or `/app/data/agentguard.db` in Docker/Compose). For Docker Compose or production, run `npm run init:env` to generate a mode-`0600` `.env` with fresh 32-byte hex keys (`AGENTGUARD_API_KEY`, `AGENTGUARD_ADMIN_KEY`, `AGENTGUARD_WEBHOOK_KEK`, `AGENTGUARD_AUDIT_KEY`).

### 2. Configure Claude Desktop (`claude_desktop_config.json`)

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
*(In `--stdio` mode, you can optionally scope tools with `AGENTGUARD_STDIO_SCOPES` and set `AGENTGUARD_STDIO_TENANT_ID`.)*

---

## 🐍 Python & Node SDKs

### Python SDK (`agentguard-mcp-sdk`)

```bash
pip install agentguard-mcp-sdk
```

```python
from agentguard import AgentGuardClient

client = AgentGuardClient(
    base_url="http://localhost:3000",
    api_key="ag_live_your_api_key_here"
)

# 1. Pre-flight Circuit Check
circuit = client.check_circuit("weather_api")
if circuit.get("state") == "OPEN":
    print("⚡ Circuit is OPEN! Activating fallback strategy.")

# 2. Checkpoint Trajectory
checkpoint = client.log_checkpoint(
    session_id="sess_1029",
    step_index=1,
    tool_name="web_search",
    tool_input={"query": "mcp security"}
)

if checkpoint.get("loop_detected"):
    print("⚠️ Loop detected! Halting execution.")
```

---

## 🖥️ Admin Web Console (`/admin`)

Access the built-in management UI at `http://localhost:3000/admin`:

* **Analytics**: Real-time tool call distribution and execution volume.
* **Tenant Governance**: Manage customer slugs, subscription plans (`Free`, `Starter`, `Pro`, `Team`), monthly quotas, and account suspensions.
* **API Keys**: Generate live Bearer tokens (`ag_live_...`) with optional tool scopes, expiration windows, copy helpers, and key revocation.
* **Circuit Grid**: Live monitor for tool circuit statuses with manual override reset buttons.
* **Webhooks**: Configure real-time HTTP POST notification endpoints.
* **Audit Trail**: Filterable security audit logs capturing administrative actions and request IP addresses.

---

## 📜 Version Evolution

| Version | Architectural Focus | Key Additions |
| :--- | :--- | :--- |
| **v1.0.0** | Core MCP Safety Tools | `health_check`, `validate_tool_response`, `log_checkpoint`, `detect_anomaly`, `get_session_history`. |
| **v2.0.0 / v2.1.0** | Dynamic Reliability Engine | SQLite persistence, Circuit Breakers (`report_tool_result`, `get_circuit_state`), Causal BFS Analysis, and EMA Adaptive Baselines. |
| **v3.0.0 / v3.2.0** | Multi-Tenant SaaS Control Plane | SQLite WAL + PostgreSQL dual repository architecture, Standalone Admin Console (`/admin`), SHA-256 API Key hashing, fail-closed auth defaults with strict key separation, per-tool transport governance, Webhook Dispatcher, and tamper-evident Audit Logger. |

---

## 🌐 Ecosystem Registries

* 📦 **NPM Registry**: [`agentguard-mcp-server`](https://www.npmjs.com/package/agentguard-mcp-server)
* 🐍 **PyPI Registry**: [`agentguard-mcp-sdk`](https://pypi.org/project/agentguard-mcp-sdk/)
* 📋 **Official MCP Standard Metadata**: [`server.json`](server.json)
* 🛠️ **Smithery.ai**: [`smithery.yaml`](smithery.yaml)
* 🦙 **Glama.ai**: [`glama.json`](glama.json)
* 🌐 **MCP.so / Mcpize**: [`mcp.json`](mcp.json)

---

## 📜 License & Author

Distributed under the **Apache License 2.0** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)). Created by **Sreejith** ([@sreejith1357](https://github.com/sreejith1357)).
