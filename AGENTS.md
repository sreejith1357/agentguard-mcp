# AGENTS.md — AgentGuard MCP Working Rules

Shared operating specification for AI coding, planning, loop, and review tools (**Antigravity**, **GSD**, **Ralph Loop**, **Roo Code**, **CodeRabbit**) working in this repository.

---

## 1. Project Identity & Scope
- **Package**: `agentguard-mcp-server` (`Node.js >= 22`, TypeScript CJS output to `dist/`) and Python client SDK (`sdk/python/`, `agentguard-mcp-sdk`).
- **Role**: Self-hosted MCP server providing **12 advisory guardrail tools** (`health_check`, `validate_tool_response`, `log_checkpoint`, `get_session_history`, `analyze_causality`, `report_tool_result`, `get_circuit_state`, `reset_circuit`, `record_observation`, `detect_anomaly`, `get_learned_baseline`, `reset_baseline`).
- **Advisory Boundary**: AgentGuard returns structured verdicts and telemetry; it is **not** an inline blocking proxy unless placed behind an enforcing gateway or host orchestrator. Prompt injection detection is signature-based (256 KB scan cap), and SQLite mode is single-node only.

## 2. Architecture & Directory Map
- `src/index.ts` — Express + MCP transports (`--stdio`, Streamable HTTP `/mcp`, legacy `/sse` + `/messages`), probes (`/livez`, `/readyz`, `/health`), Admin Console `/admin/*`.
- `src/tools/` — Implementation of the 12 registered MCP tools (`REGISTERED_TOOL_NAMES` in `src/utils/validation.ts`).
- `src/repositories/` — Storage abstraction (`factory.ts`, `interfaces.ts`, `sqliteRepository.ts`, `postgresRepository.ts`). Keep SQLite and PostgreSQL schema/migrations symmetric.
- `src/db/` — Versioned idempotent SQLite migrations (`schema.ts`, `migrations.ts`) using `node:fs` / `node:path` imports.
- `src/utils/` — Fail-closed auth/scopes (`auth.ts`, `apiKeyStore.ts`), SSRF socket pinning (`ssrfGuard.ts`), `v2` webhook signing & AES-256-GCM KEK encryption (`webhookCrypto.ts`, `webhookDispatcher.ts`), SHA-256 tamper-evident audit chain (`auditHash.ts`, `auditLogger.ts`, `verifyAuditLog.ts`, `rotateAuditKey.ts`), quota/RPM metering (`rateLimiter.ts`), and `re2`/worker regex runner (`injectionDetector.ts`, `validateToolResponse.ts`).
- `tests/` — Unit/integration suite (`tests/*.test.ts`) and black-box tarball suite (`tests/adversarial/*.test.ts`).
- `.planning/` — GSD specifications (`PROJECT.md`, `ROADMAP.md`, `STATE.md`).
- `PRD.md` — Ordered task checklist executed by Ralph Loop (`npm run ralph`).

## 3. Non-Negotiable Engineering & Security Invariants
1. **Fail-Closed Tenancy**: Never reintroduce a `"default-tenant"` fallback inside HTTP request paths (`getTenantContext()` throws `MissingTenantContextError` outside `--stdio`). Keep `AGENTGUARD_ALLOW_MASTER_TENANT_OVERRIDE` defaulting to `"false"`.
2. **Auth & Admin Separation**: `AGENTGUARD_ADMIN_KEY` must never equal `AGENTGUARD_API_KEY`. SSE `/messages` must bind to exact caller API key identity. Empty scope arrays (`[]`) mean zero access (`403`).
3. **SSRF & Webhooks**: Resolve DNS before connect, pin validated public IPs, block private/reserved/NAT64/6to4/metadata ranges, default to ports `80`/`443`, block `https -> http` redirects, keep AES-256-GCM AAD binding on webhook secrets, and preserve dual `v2` + optional `v1` HMAC signing.
4. **Test DB Isolation**: Never hardcode shared `/tmp/*.db` paths across runs. Use `fs.mkdtempSync(path.join(os.tmpdir(), ...))` and remove temp directories in `finally`/`after`.
5. **Repo Consistency Rules** (enforced by `scripts/check-consistency.mjs`):
   - Every source file under `src/` and `scripts/` MUST carry `// SPDX-License-Identifier: Apache-2.0`.
   - Every env var read in `src/` MUST match `docs/CONFIG_REFERENCE.md` and `.env.example` bidirectionally.
   - Avoid all compliance/exaggerated marketing terms, detection overclaims, personal email addresses, and user-home filesystem paths enforced by `scripts/check-consistency.mjs`.
   - Built-in Node modules in new/edited TypeScript/ESM files MUST use `node:` prefixes.
   - Keep `npm pack --dry-run` strictly matching the allowlist (`dist/`, `public/`, root manifests, `LICENSE`, `NOTICE`, `README.md`).

## 4. Mandatory Verification Commands
Before committing any change, run all local gates from the repository root:
- `npm run lint` (`eslint src tests --max-warnings=71 && tsc --noEmit`)
- `npm run format:check` (`prettier --check`)
- `npm run build` (`tsc && node scripts/check-packaging.mjs`)
- `npm run check:versions`
- `npm run check:consistency`
- `npm test` (run cleanly twice if touching test setup, DB paths, or migrations)
- `npm run test:adversarial` (packed-tarball black-box suite)
- `PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v` (when touching Python SDK, webhooks, or tool schemas)

## 5. Secrets & Git Hygiene
- Never commit `.env`, `*.db*`, `backups/`, `REVIEW_PACK_*`, `dist-npm/`, or `.agent/`.
- Never read or print real secrets or tokens from `.env`.
- Run `coderabbit review --agent` (once CodeRabbit CLI is installed and authenticated on your host terminal) or CodeRabbit MCP checks on PRs before merging.
