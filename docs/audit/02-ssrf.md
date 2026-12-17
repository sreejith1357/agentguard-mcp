# Audit 02: SSRF Guard, `health_check` & Webhook Dispatcher (`docs/audit/02-ssrf.md`)

- **Branch**: `audit/phase1`
- **Scope**: `src/utils/ssrfGuard.ts`, `src/tools/healthCheck.ts`, `src/utils/webhookDispatcher.ts`
- **Added Audit Tests**: `tests/auditSsrfWebhooks.test.ts` (all tests use local mock DNS, HTTP, HTTPS/SNI TLS, and Proxy servers; zero external hosts contacted).

---

## 1. Matrix of Verified Protections & Audit Findings

| Area | Tested Vector / Mechanism | Observed Result | Test / Reproduction Evidence |
| :--- | :--- | :--- | :--- |
| **DNS Rebinding (TOCTOU)** | Mixed public + `127.0.0.1` A/AAAA records; 2nd-lookup flip to `127.0.0.1` | **Blocked** (`SSRFBlockError` on `resolveAndValidateTarget` and `executeSSRFRequest`) | `tests/auditSsrfWebhooks.test.ts`, `tests/ssrf.test.ts` |
| **Pinned-IP + Host/SNI + TLS** | Local TLS server w/ SAN `DNS:pinned-tls.test,IP:127.0.0.1` | **Verified** (`DEPTH_ZERO_SELF_SIGNED_CERT` untrusted; `SNI=pinned-tls.test`, `Host=pinned-tls.test:<port>` w/ trusted CA) | `tests/auditSsrfWebhooks.test.ts` |
| **CIDR Blocks** | `0.0.0.0/8`, `::ffff:7f00:1`, `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `2001::/32`, `192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4`, `192.88.99.0/24` | **Blocked** by `getSSRFBlockCategory` | `tests/auditSsrfWebhooks.test.ts`, `tests/ssrf.test.ts` |
| **URL Bypasses** | `http://2130706433/`, `http://0177.0.0.1/`, `http://0x7f000001/`, `http://public.example@127.0.0.1/`, IDN `http://bücher.example/` | URL parser normalizes decimal/octal/hex/userinfo before hostname check (**Blocked**); IDN -> Punycode `xn--bcher-kva.example` | `tests/auditSsrfWebhooks.test.ts` |
| **Non-URL Integer/Hex/Octal** | Direct `getSSRFBlockCategory("2130706433" / "0177.0.0.1" / "0x7f000001" / "127.1")` | **Returns `null`** (Low / Defense-in-depth gap) | Verified below (`F-SSRF-02`) |
| **Trailing Dot Hostnames** | `localhost.`, `metadata.google.internal.`, `app.local.`, `svc.internal.` | **Returns `null`**; `createWebhook` accepts `http://metadata.google.internal./latest` (**Medium**) | Verified below (`F-SSRF-01`) |
| **Redirects** | Redirect cap (`TOO_MANY_REDIRECTS`), loopback/metadata re-validation, `Authorization`/`Cookie` stripping, `302` POST->GET | Enforced; **HTTPS -> HTTP downgrade permitted** (**Medium**) | `tests/auditSsrfWebhooks.test.ts` & `F-SSRF-03` |
| **Schemes & Ports** | `file:`, `ftp:`, `gopher:` blocked; custom ports (`:22`, `:6379`) | Non-HTTP(S) blocked; **arbitrary TCP ports accepted** (**Low**) | `tests/auditSsrfWebhooks.test.ts` & `F-SSRF-04` |
| **Body & Time Caps** | `maxBodyBytes` truncation & stalled server `timeoutMs` | Truncates `body` & aborts idle sockets; **does not destroy stream at `maxBodyBytes` & uses idle (not wall-clock) timeout** (**Medium**) | `tests/auditSsrfWebhooks.test.ts` & `F-SSRF-05` |
| **Proxy Env Vars** | `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` pointed at local HTTP proxy | **Immune** (`executeSSRFRequest` custom `http.Agent` connects directly; `proxyHit === false`) | `tests/auditSsrfWebhooks.test.ts` |
| **Webhooks (`webhookDispatcher.ts`)** | SSRF guard parity, HMAC signing, replay protection, retries, secret storage | Uses `executeSSRFRequest` on delivery; signs `body` only (**header `t=` unsigned**), stores `whsec_` plaintext in DB | `tests/auditSsrfWebhooks.test.ts`, `tests/webhooks.test.ts` & `F-WH-01`/`F-WH-02` |

- **Verification Command**: `npm run build && npm test` passed **`89/89`** tests across `34` suites (`0` failed, `0` skipped).
- **UNVERIFIED**: Live external IPv6 dual-stack routing over real public NICs and `NODE_USE_ENV_PROXY=1` interaction with `undici`/Node global `fetch` (only `executeSSRFRequest` using custom `http.Agent` was tested locally).

---

## 2. Detailed Findings

### F-SSRF-01: Trailing-Dot Hostnames Bypass Static Blocklist & Webhook Creation Guard
- **Severity**: Medium
- **CWE**: CWE-918 (Server-Side Request Forgery), CWE-20
- **Locations**:
  - `src/utils/ssrfGuard.ts:168-179` (`getSSRFBlockCategory`)
  - `src/utils/webhookDispatcher.ts:62, 104, 133` (`validateWebhookUrl`)
- **Details**: `lowerHost = cleanHost.toLowerCase()` does not trim trailing DNS root dots (`.`). Consequently, `localhost.`, `metadata.google.internal.`, `app.local.`, and `svc.internal.` return `null` from `getSSRFBlockCategory`, allowing `createWebhook` to register webhooks targeting trailing-dot internal/metadata names (delivery-time DNS resolution still inspects resolved IPs).
- **Reproduction Command & Output**:
  ```text
  localhost.                   => null
  metadata.google.internal.    => null
  app.local.                   => null
  svc.internal.                => null
  WEBHOOK_TRAILING_DOT_ACCEPTED: wh_ff0a39ee59dfc9ea http://metadata.google.internal./latest
  ```
- **Proposed Fix**: Normalize `const lowerHost = cleanHost.toLowerCase().replace(/\.+$/, "");` in `getSSRFBlockCategory` and call `resolveAndValidateTarget(parsed.hostname)` inside `createWebhookAsync` when validating live webhook URLs.

---

### F-SSRF-02: Non-Dotted IPv4 Forms Bypass Direct `getSSRFBlockCategory` / `isPrivateOrReservedIP`
- **Severity**: Low
- **CWE**: CWE-918
- **Locations**: `src/utils/ssrfGuard.ts:182` (`net.isIPv4(cleanHost)`), `src/utils/ssrfGuard.ts:274` (`isPrivateOrReservedIP`)
- **Details**: `new URL(...)` normalizes `http://2130706433/`, `http://0177.0.0.1/`, and `http://0x7f000001/` to `127.0.0.1`, so `executeSSRFRequest`, `healthCheck`, and `validateWebhookUrl` block them. However, exported helpers `getSSRFBlockCategory` and `isPrivateOrReservedIP` rely solely on `net.isIPv4()`, returning `null`/`false` if called directly with decimal, octal, hex, or shorthand IPv4 strings.
- **Reproduction Command & Output**:
  ```text
  2130706433                   => null
  0177.0.0.1                   => null
  0x7f000001                   => null
  127.1                        => null
  ```
- **Proposed Fix**: Canonicalize single-string hostnames in `getSSRFBlockCategory` via `new URL("http://" + cleanHost)` (guarded against `@`/:) or explicit IPv4 integer/octal/hex parser.

---

### F-SSRF-03: HTTPS -> HTTP Redirect Scheme Downgrade Preserves Custom Headers & `307`/`308` Bodies
- **Severity**: Medium
- **CWE**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **Locations**: `src/utils/ssrfGuard.ts:560-587` (`executeSSRFRequest` redirect loop)
- **Details**: When an `https://` target returns a `307` (or `302`) redirect to `http://`, `executeSSRFRequest` strips only `Authorization`, `Cookie`, and `Proxy-Authorization` headers and follows the downgrade to plaintext HTTP, sending custom headers (`X-Webhook-Token`, `X-AgentGuard-Signature`, etc.) and `307`/`308` POST bodies unencrypted.
- **Reproduction Command & Output**:
  ```text
  # https://custom-safe.test:<port>/start (307 -> http://custom-safe.test:<port>/hook):
  OUT:{"status":200,...,"url":"http://custom-safe.test:45493/hook","redirectsFollowed":1}
  SEEN_SNI: custom-safe.test DOWNGRADED_METHOD: POST DOWNGRADED_HDR: secret-hdr DOWNGRADED_BODY: {"sensitive":true}
  ```
- **Proposed Fix**: Reject `https:` -> `http:` protocol downgrades during redirect handling unless explicitly opted in (`allowSchemeDowngrade: false` default).

---

### F-SSRF-04: Unrestricted Destination TCP Ports Permit Non-HTTP Service Probing
- **Severity**: Low
- **CWE**: CWE-918
- **Locations**: `src/utils/ssrfGuard.ts:450-465`, `src/utils/webhookDispatcher.ts:50-71`
- **Details**: Only URL schemes (`http:`, `https:`) are checked; arbitrary ports (e.g., `:22`, `:25`, `:6379`) are permitted in `health_check`, `executeSSRFRequest`, and `createWebhook`.
- **Reproduction Command & Output**:
  ```text
  WEBHOOK_PORT_6379_ACCEPTED: wh_a39f79ff9d9fd869 https://example.com:6379/redis
  ```
- **Proposed Fix**: Add configurable port allowlisting (e.g., `80, 443` or rejecting well-known privileged service ports in production unless `ALLOWED_HTTP_PORTS` overrides).

---

### F-SSRF-05: Unaborted Oversized Response Stream & Per-Hop Idle Timeout (Slow-Drip Bypass)
- **Severity**: Medium
- **CWE**: CWE-400 (Uncontrolled Resource Consumption)
- **Locations**: `src/utils/ssrfGuard.ts:490, 527-533, 547-550`
- **Details**:
  1. When response payload exceeds `maxBodyBytes`, `ssrfGuard.ts:528` stops appending to `chunks` but does **not** abort `req`/`res`, allowing a server to stream hundreds of kilobytes/megabytes while consuming socket bandwidth.
  2. `timeout` in `http.request` (`line 490`) is an **inactivity** socket timeout reset per packet and per redirect hop, rather than a total deadline. A trickle response emitting bytes every `150ms` ran `909ms` under `timeoutMs: 250`.
- **Reproduction Command & Output**:
  ```text
  BIG_BODY_SERVER_END: sent=262144 aborted=false
  BIG_BODY_CLIENT_CAPTURED_LEN: 64

  # 5 x 150ms trickle ticks under timeoutMs: 250:
  SLOW_DRIP_ELAPSED_MS: 909 STATUS: 200 BODY_LEN: 29
  ```
- **Proposed Fix**: Call `res.destroy()` / `req.destroy()` once `totalBytes >= maxBodyBytes` (when `captureBody` is used) and enforce an overall `AbortController`/deadline timer across total redirect + stream duration (`deadline = start + timeoutMs`).

---

### F-WH-01 & F-WH-02: Webhook Guard Timing, Unsigned `t=` Header Timestamp & Plaintext Secret Storage
- **Severity**: Low / Informational (Design Hardening)
- **CWE**: CWE-294 (Authentication Bypass by Capture-replay), CWE-256 (Plaintext Storage of a Password/Secret)
- **Locations**:
  - `src/utils/webhookDispatcher.ts:62, 104` (`createWebhook` only checks static `getSSRFBlockCategory`, skipping DNS `resolveAndValidateTarget`)
  - `src/utils/webhookDispatcher.ts:274, 285` (`X-AgentGuard-Signature: t=${timestamp},v1=${signature}` where HMAC covers `body` only, not `${timestamp}.${body}`)
  - `src/utils/webhookDispatcher.ts:115` & `src/db/schema.ts` (plaintext `webhooks.secret` in DB; `listWebhooks` masks as `whsec_XXXX...`, exposing 4 random hex characters at `webhookDispatcher.ts:96`)
- **Details**: At delivery time, `deliverWebhookWithRetry` uses `executeSSRFRequest` (`allowLoopback: false`, `maxRedirects: 2`), so SSRF redirects/rebinds are blocked on dispatch. However, webhook creation does not pre-resolve DNS, `t=` in `X-AgentGuard-Signature` is omitted from HMAC input (requiring receivers to parse JSON `body.timestamp` rather than trusting header `t=`), and webhook secrets are stored unencrypted in SQLite/PostgreSQL.
- **Proposed Fix**: Sign `${timestamp}.${body}` in `v1` (while keeping backward compatibility or versioning `v2`), validate DNS on `createWebhookAsync` when strict mode is active, and optionally encrypt `webhooks.secret` at rest with an envelope key (`AGENTGUARD_WEBHOOK_KEK`).
