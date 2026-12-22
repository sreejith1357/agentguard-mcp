# Security Policy

## Supported Versions

Only the current release series receives security updates and vulnerability patches.

| Version | Supported | Security Updates |
| :--- | :--- | :--- |
| `4.0.x` | Yes | Active maintenance & security fixes |
| `< 4.0.0` | No | Unsupported — upgrade to `4.0.x` using [docs/UPGRADING.md](docs/UPGRADING.md) |

## Reporting a Vulnerability

If you discover a security vulnerability in AgentGuard MCP (including SSRF bypasses, authentication flaws, XSS in the Admin Console, ReDoS vectors, or prompt-injection evasion), **do not open a public GitHub issue**.

Report vulnerabilities privately through **GitHub Security Advisories**:
- Repository → **Security** → **Advisories** → **Report a vulnerability**

### Response Targets

| Stage | Target SLA |
| :--- | :--- |
| Initial acknowledgement | Within 48 hours |
| Triage & severity assessment | Within 5 business days |
| Critical / High remediation or advisory | Within 14 days (coordination for embargoed releases when needed) |

## Security Model


- **SSRF & DNS Rebinding Protection**: `health_check` and webhook delivery pre-resolve A/AAAA DNS records, block private/loopback/CGNAT/link-local/cloud-metadata/NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), Teredo (`2001::/32`), and 6to4 (`2002::/16`, `192.88.99.0/24`) CIDRs, restrict outbound ports to `80` / `443` by default, block HTTPS→HTTP redirect downgrades, strip credentials on cross-origin HTTP redirects, enforce total request deadlines and stream-abort response size caps, and pin socket connections to validated IPs with SNI preservation.
- **Authentication Isolation (Fail-Closed)**: Administrative routes (`/admin/*`) strictly require `AGENTGUARD_ADMIN_KEY`, and `/mcp` / `/sse` / `/messages` refuse unauthenticated traffic unless `AGENTGUARD_DEV_MODE=true` is explicitly enabled on loopback-only listeners (`127.0.0.1` / `::1`) without forwarding headers (`X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`) and with local `Host`/`Origin` enforcement. Tenant database API keys and `AGENTGUARD_API_KEY` never grant `/admin` access, and server startup refuses identical keys. HTTP request execution always fails closed (`MissingTenantContextError`) if explicit `AsyncLocalStorage` tenant context is missing; `"default-tenant"` fallback exists exclusively for explicit `--stdio` mode.
- **API Key Storage & Governance**: Keys are hashed with SHA-256 prior to persistence, cached in a bounded LRU (max 10,000 entries, periodic expiry sweep), support optional expiration (`expires_at`), and enforce non-empty tool-level scopes (`scopes`) across all transports including JSON-RPC batches and SSE `/messages`.
- **Signature-Based Prompt Injection & Linear-Time ReDoS Safeguards**: Injection scanning inspects JSON payloads up to depth 24 along with percent-encoded and base64-encoded segments using deterministic signature matching (signature-based detection, not semantic ML classification). Total scanned UTF-8 text is capped at **256 KB (262,144 bytes) per call**; payloads exceeding this limit stop further scanning and report `scan_truncated: true` in `security_scan`. Custom validation regex rules execute with linear-time `re2` (optional native dependency) or `re2-wasm`, falling back when unavailable to an isolated `worker_threads` worker with hard timeout and worker termination (`terminate()`), plus per-call caps (256-char pattern limit, at most 5 regex rules per call, 100ms total regex budget per call, and bounded field string lengths).
- **CORS, Headers & UI CSP Defaults**: CORS is disabled (`CORS_ORIGIN=false`) by default in all environments unless explicitly configured (no wildcard `*`), and `TRUST_PROXY` defaults to `false`. The Admin Console serves externalized assets without `'unsafe-inline'` scripts.
- **Webhook Integrity, Secret Encryption & Replay Enforcement (`requireV2` / `event_id`)**: Webhook secrets (`webhooks.secret`) are encrypted at rest with AES-256-GCM using a 32-byte KEK (`AGENTGUARD_WEBHOOK_KEK`, required in `NODE_ENV=production`) bound to the webhook row `id` via AAD (`enc:v2:`). Outbound webhook payloads carry a unique UUID `event_id` (and `X-AgentGuard-Event-Id` header) for receiver deduplication and are signed with HMAC-SHA256 over `${t}.${body}` (`X-AgentGuard-Signature-Version: v2`, `X-AgentGuard-Signature: t=...,v2=...`). Legacy `v1` is body-only and allows a captured `v1` signature paired with a forged `t`; receivers should pass `requireV2 = true` (`verifyWebhookSignature(..., requireV2=true)`) or `require_v2=True` in the Python SDK (`verify_webhook_signature`) once upgraded to reject `v1`-only and `v1`-downgrade requests.
- **Tamper-Evident Administrative Audit Log & Tail-Truncation Boundary**: `admin_audit_logs` records are SHA-256 hash-chained (`prev_hash` → `entry_hash`). When retention pruning (`AUDIT_LOG_TTL_DAYS`) removes older rows, the last pruned `entry_hash` is saved as the genesis anchor in `audit_chain_checkpoints`, hashed (`checkpoint_hash = SHA-256([prev_checkpoint_hash, last_pruned_id, last_pruned_created_at, last_pruned_entry_hash, pruned_count, updated_at])`), and signed via `HMAC-SHA256(AGENTGUARD_AUDIT_KEY, checkpoint_hash)` so `npm run audit:verify` continues validating surviving rows and rejects forged or stripped checkpoint signatures. In `NODE_ENV=production`, `AGENTGUARD_AUDIT_KEY` is required (pruning, rotation, and checkpoint verification fail closed if unset). To rotate the audit signing key cleanly with zero downtime, set `AGENTGUARD_AUDIT_KEY=<new_key>` alongside `AGENTGUARD_AUDIT_PREVIOUS_KEY=<old_key>` (verification accepts either key during rollout), run `npm run audit:rotate` to sign/re-sign stored checkpoints with the new key, then remove `AGENTGUARD_AUDIT_PREVIOUS_KEY`. However, **tail truncation** (an attacker with DB write access deleting the newest entries or rewriting both the log and local checkpoint table) is **only detectable against an externally stored checkpoint or exported latest hash** (`npm run audit:export-hash`).
- **Build & Install Script Policy (`allowScripts`)**: The `allowScripts` block in `package.json` is a declarative LavaMoat-compatible lifecycle policy documenting that only native/optional addon packages (`better-sqlite3`, `re2`) are intended to execute install scripts while `esbuild` and `fsevents` are explicitly marked `false`. Standard `npm ci` does not enforce `allowScripts` natively; in untrusted environments run `npm ci --ignore-scripts` or enforce with `@lavamoat/allow-scripts`.

