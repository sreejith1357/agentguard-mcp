# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in AgentGuard MCP (including SSRF bypasses, authentication flaws, XSS in the Admin Console, or prompt-injection evasion), please report it responsibly by contacting the maintainer via GitHub Security Advisories or `sjith310@gmail.com` rather than opening a public issue.

## Security Model

- **SSRF & DNS Rebinding Protection**: `health_check` and webhook delivery pre-resolve A/AAAA DNS records, block private/loopback/CGNAT/link-local/cloud-metadata/NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), Teredo (`2001::/32`), and 6to4 (`2002::/16`, `192.88.99.0/24`) CIDRs, pin socket connections to validated IPs with SNI preservation, strip credentials on cross-origin HTTP redirects, and re-validate every redirect hop.
- **Authentication Isolation (Fail-Closed)**: Administrative routes (`/admin/*`) strictly require `AGENTGUARD_ADMIN_KEY`, and `/mcp` / `/sse` / `/messages` refuse unauthenticated traffic unless `AGENTGUARD_DEV_MODE=true` is explicitly enabled on loopback-only listeners (`127.0.0.1` / `::1`) with local `Host`/`Origin` enforcement. Tenant database API keys and `AGENTGUARD_API_KEY` never grant `/admin` access, and server startup refuses identical keys.
- **API Key Storage & Governance**: Keys are hashed with SHA-256 prior to persistence and support optional expiration (`expires_at`) and tool-level scopes (`scopes`) enforced across all transports including JSON-RPC batches and SSE `/messages`.
- **Signature-Based Prompt Injection & ReDoS Safeguards**: Injection scanning inspects JSON payloads up to depth 24 along with percent-encoded and base64-encoded segments using deterministic signature matching (signature-based detection, not semantic ML classification). Custom validation rules reject unsafe backtracking/nested-quantifier regexes and bound scanned string lengths.
- **CORS & Proxy Defaults**: CORS is disabled (`CORS_ORIGIN=false`) by default in all environments unless explicitly configured (no wildcard `*`), and `TRUST_PROXY` defaults to `false` unless explicitly configured.
- **Webhook Integrity**: Outbound webhook payloads are signed with HMAC-SHA256 over `${t}.${body}` (`X-AgentGuard-Signature-Version: v2`, `X-AgentGuard-Signature: t=...,v2=...`), while receiver verification helpers retain backward-compatible `v1` support during migration.

