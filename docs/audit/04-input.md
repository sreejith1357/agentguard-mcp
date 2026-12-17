# Audit 04: Input Handling, Injection, XSS, CSP & Fuzzing (`docs/audit/04-input.md`)

- **Branch**: `audit/phase1`
- **Dev Tooling Added**: `fast-check` in `package.json` (`devDependencies`)
- **Added Audit Tests**: `tests/auditInputFuzz.test.ts` (`npm run build && npm test`: **`97/97`** tests passing across `36` suites).

---

## 1. Control Verification & Fuzzing Matrix

| Area | Tested Vectors / Mechanisms | Observed Result | Evidence |
| :--- | :--- | :--- | :--- |
| **SQL Injection (`sqliteRepository.ts`, `postgresRepository.ts`, `schema.ts`)** | `fast-check` SQLi fuzzing across `queryHistory`, dynamic `IN (${placeholders})` in `getLineageForFailures`, `listAdminAuditLogs`, `listApiKeys`, static `ORDER BY` | **No SQLi found** (all values bound via `?` / `$n`; dynamic `ORDER BY` uses hardcoded literals only) | `tests/auditInputFuzz.test.ts`, `sqliteRepository.ts:660-715`, `postgresRepository.ts:1160-1215` |
| **Prototype Pollution** | `__proto__.polluted`, `constructor.prototype.polluted`, `a.__proto__.x` in `validate_tool_response` + `fast-check` fuzzing | **Blocked** (`FORBIDDEN_PROTO_KEYS` + `Object.hasOwn`; `Object.prototype` clean) | `tests/auditInputFuzz.test.ts`, `validateToolResponse.ts:24, 68-80` |
| **Stored / Reflected XSS (`public/admin.html`)** | Stored `<img src=x onerror=alert(1)>` & `</script><svg onload=alert(1)>` in tenant `name`/`notes`; `fast-check` over `escapeHtml` | **`escapeHtml` neutralizes `<`, `>`, `"`, `'` across all table/modal render sinks**; weak `/admin` CSP (`F-IN-04`) | `tests/auditInputFuzz.test.ts`, `public/admin.html:639-647` |
| **Path Traversal** | `/admin` static `path.resolve(__dirname, "..", "public", "admin.html")`; `session_id` parameterized in SQL | **No traversal sink** (`data/*.jsonl` replaced by SQL tables) | `src/index.ts:738`, `src/utils/storage.ts` |
| **ReDoS (`validate_tool_response`, `injectionDetector`)** | `(a\|a?){2,}b$`, `(a\|aa){2,}b$`, `injectionDetector` `"system "` loops | **Bypass found** (`isSafeRegexPattern` passes `(a\|a?){2,}b$` -> `4113ms` CPU freeze on 22 chars, **`F-IN-01`**); `injectionDetector` completed in `1ms` | Live repro (`F-IN-01`) |
| **Zod Schema Gaps (`NaN`/`Infinity`/Bounds)** | `safeNumericSchema` rejects `NaN`/`Infinity`; tool & admin schemas checked for bounds | **Several unbounded fields & non-finite `min`/`max` found** (`F-IN-02`) | `src/tools/`, `src/index.ts` (`F-IN-02`) |
| **CSP / Helmet** | Global `helmet()` vs `/admin` custom CSP (`src/index.ts:393, 741`) | Global routes protected by `helmet()`; `/admin` relaxes CSP with `'unsafe-inline'` (`F-IN-04`) | `src/index.ts:393, 739-742` |
| **Header / Log Injection & Error Leaks** | `X-Request-ID` w/ `\t` & control bytes; percent-param `%E0%A4%A` | **Tab/log injection & HTML error/stack leaks reproduced** (`F-IN-03`) | Live repro (`F-IN-03`) |
| **Loop / Injection Fuzzing** | `fast-check` over `canonicalJson` (depth 80), `scanForPromptInjection`, `isSafeRegexPattern`, Host/Origin parsers | **0 crashes / 0 stack overflows** across all fuzz runs | `tests/auditInputFuzz.test.ts` |

- **UNVERIFIED**: Live external PostgreSQL SQLSTATE error string leakage behavior on unhandled constraint/runtime errors (`POSTGRES_URL` not connected).

---

## 2. Detailed Findings

### F-IN-01: ReDoS Heuristic Bypass in `validate_tool_response` Causes Multi-Second Event-Loop Blocking
- **Severity**: High
- **CWE**: CWE-1333 (Inefficient Regular Expression Complexity / ReDoS)
- **Locations**: `src/tools/validateToolResponse.ts:31-42` (`isSafeRegexPattern`), `src/tools/validateToolResponse.ts:289-298` (`new RegExp(rule.pattern).test(strValue)`)
- **Details**: `isSafeRegexPattern` inspects patterns with regex heuristics that miss nested/optional backtracking inside alternations when `{m,}` brace quantifiers or `?` are used:
  1. Line `36` checks `[+*]` inside `(...)`, missing `a?` inside `(a|a?){2,}b$`.
  2. Line `40` rejects `(x|y)+` ONLY when `/[.*+]/` is present, missing brace quantifiers `{2,}` (`(a|aa){2,}b$`, `(a|a?){2,}b$`).
  Passing `(a|a?){2,}b$` blocked Node's single-threaded event loop for `4,113 ms` on just 22 chars and `> 10s` on 28 chars.
- **Reproduction Command & Output**:
  ```text
  REDOS_CHECK: pat=(a|aa){2,}b$  | isSafe=true | timeMs=315  | m=false
  REDOS_CHECK: pat=(a|a?){2,}b$  | isSafe=true | timeMs=4113 | m=false
  # (a|a?)+b$ on 28 chars exceeded 10s execution budget before cancellation.
  # Live MCP tool call validate_tool_response with (a|aa){2,}b$ (32 chars):
  POST /mcp 200 - - 112.297 ms
  LIVE_MCP_REDOS_32_MS: 139 STATUS: 200
  ```
- **Proposed Fix**: Validate custom patterns with a linear-time regex safety checker / safe-regex AST validator (or `re2` native/WASM linear-time regex engine) instead of incomplete regex-over-regex heuristics.

---

### F-IN-02: Unbounded String/Array/Record Inputs & Missing `.finite()` in Zod Schemas
- **Severity**: Medium
- **CWE**: CWE-20 (Improper Input Validation), CWE-400 (Uncontrolled Resource Consumption)
- **Locations**:
  - `src/tools/validateToolResponse.ts:46-47` (`CustomRuleSchema.min`/`max` lack `.finite()`)
  - `src/tools/validateToolResponse.ts:55-59, 327, 335` (`data`, `required_fields`, `schema` keys lack max item/string lengths)
  - `src/tools/detectAnomaly.ts:248` (`z.array(z.string()).min(1).max(1000)` lacks per-element `.max()`)
  - `src/tools/getSessionHistory.ts:57` (`tags: z.array(z.string().min(1))` lacks array `.max()` and item `.max()`)
  - `src/index.ts:796, 803` (`CreateApiKeyBodySchema.expires_at` & `CreateWebhookBodySchema.events` lack `.max()` caps)
- **Details**: While Express caps total body size at `2 MB`, individual fields lack per-field bounds (e.g., `required_fields` with tens of thousands of strings, or `baseline` strings up to `1.9 MB` sliced only later inside `detectString`), enabling unnecessary CPU/memory churn prior to business logic.
- **Proposed Fix**: Add explicit `.finite()` on `CustomRuleSchema.min`/`max`, bounded `.max()` on arrays/keys/strings across `validateToolResponse`, `detectAnomaly`, `getSessionHistory`, and `/admin` schemas (`events: .max(16)`, `expires_at: .max(64)`).

---

### F-IN-03: Log / Header Injection via `X-Request-ID`, Verbose Error Messages & Missing Express Error Handler
- **Severity**: Medium
- **CWE**: CWE-117 (Improper Output Neutralization for Logs), CWE-209 (Generation of Error Message Containing Sensitive Information)
- **Locations**:
  - `src/index.ts:375-377, 444` (`req.headers["x-request-id"]`, `res.setHeader("X-Request-ID", requestId)`, `morgan` format `:req[x-request-id]`)
  - `src/index.ts:573, 704, 896, 931, 977, 1035, 1059` (`error instanceof Error ? error.message : String(error)`)
  - `src/index.ts` (no Express 4-arg error middleware `app.use((err, req, res, next) => ...)`)
- **Details**:
  1. Arbitrary caller-supplied `X-Request-ID` values (including tabs `\t` or malformed values) are reflected in HTTP response headers and written verbatim into `morgan` logs (`[req-id: id-1\tINJECTED]`). Note that CRLF/ESC chars trigger Node's `ERR_INVALID_CHAR` synchronously in middleware if sent via raw TCP, crashing request handling cleanly into Express's default HTML error handler.
  2. Sending malformed URL params (`/admin/circuits/%E0%A4%A/reset`) falls through to Express's default error handler returning `<pre>Bad Request</pre>` HTML and printing stack traces to stderr; explicit `catch` handlers forward raw `err.message`.
- **Reproduction Command & Output**:
  ```text
  GET /health?foo=bar%0d%0aFakeEntry:injected 200 981 - 2.154 ms [req-id: id-1\tINJECTED]
  LOG_HEADER_CHECK: status=200 xreq="id-1\tINJECTED"

  POST /admin/circuits/%E0%A4%A/reset 400 138 - 0.899 ms
  ERR_LEAK_CHECK: 400 <!DOCTYPE html>...<pre>Bad Request</pre>
  URIError: Failed to decode param '%E0%A4%A' at decodeURIComponent...
  ```
- **Proposed Fix**: Strictly validate `X-Request-ID` against `/^[A-Za-z0-9._-]{1,64}$/` (otherwise generate `randomUUID()`), strip/escape control characters in log details, map internal exceptions to opaque error codes/messages, and install a final JSON Express error middleware `(err, req, res, _next)`.

---

### F-IN-04: Weakened CSP Directives on `/admin` Console HTML
- **Severity**: Low
- **CWE**: CWE-693 (Protection Mechanism Failure), CWE-79
- **Locations**: `src/index.ts:739-742` (`Content-Security-Policy` for `GET /admin`), `public/admin.html` (inline `<script>` & `<style>` / `onsubmit="..."` / `onkeyup="..."`)
- **Details**: While all rendered database fields (`tenant.name`, `notes`, `apiKeys`, `audit_logs`, `webhooks`, `circuits`) are properly HTML-escaped via `escapeHtml` (`public/admin.html:639-647`) and click/change buttons use delegated `data-action` handlers, `GET /admin` weakens Helmet's CSP with `script-src 'self' 'unsafe-inline'; script-src-attr 'unsafe-inline'; connect-src 'self' http: https:`. Any future DOM XSS bug would not be mitigated by CSP script blocking or exfiltration restrictions.
- **Proposed Fix**: Move the inline `<script>` in `public/admin.html` into a served external asset (`/admin/app.js` or nonce-protected script), eliminate inline HTML `onsubmit`/`onkeyup`/`onclick` attributes, remove `'unsafe-inline'`, and restrict `connect-src` to `'self'`.
