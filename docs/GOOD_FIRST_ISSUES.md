# Good First Issues (12 Scoped Starter Tasks)

Each starter issue below is self-contained, preserves multi-tenant security invariants, and maps to existing test suites so contributors can get a clean green build quickly.

---

### 1. Add JSON Summary Flag (`--json`) to `scripts/demo.mjs`
- **Files to touch**: `scripts/demo.mjs`, `docs/DEMO.md`
- **Acceptance criteria**:
  - `node scripts/demo.mjs --fast --json` prints machine-readable JSON summarizing circuit transitions, webhook `v2` HMAC verification status, and loop detection result while exiting `0`.
  - Default human-readable demo output remains unchanged.
- **Test hint**: Run `node scripts/demo.mjs --fast --json | node -e 'const d=JSON.parse(require("fs").readFileSync(0,"utf8")); if(!d.loop_detected || d.circuit_state!=="OPEN") process.exit(1);'` and verify non-zero failure is avoided.

### 2. Support `requireV2` Default Toggle via Env Var (`WEBHOOK_REQUIRE_V2`) in Receiver Helpers
- **Files to touch**: `src/utils/webhookDispatcher.ts`, `sdk/python/agentguard/webhooks.py`, `docs/CONFIG_REFERENCE.md`
- **Acceptance criteria**:
  - Both Node `verifyWebhookSignature` and Python `verify_webhook_signature` continue honoring explicit boolean arguments while allowing strict default behavior via documented config/helpers without breaking existing `v1+v2` callers.
- **Test hint**: Extend `tests/webhooks.test.ts` and `sdk/python/tests/test_sdk.py` (`test_v2_verification_and_v1_backward_compat`).

### 3. Add Latency Bucket Histogram Sanity Diagnostic to `npm run benchmark` / `benchmarks/`
- **Files to touch**: `src/utils/latencyHistogram.ts`, `tests/auditDataReliability.test.ts`
- **Acceptance criteria**:
  - Export a helper returning human-readable bucket labels alongside boundary ms values (`getHistogramBucketRanges()`), ensuring computed percentiles match bucket midpoints cleanly.
- **Test hint**: Add an assertion to `tests/auditDataReliability.test.ts` checking strictly monotonic bucket bounds and complete coverage of `[0, Infinity)`.

### 4. Export CSV / JSON Download Button in Admin Console Usage & Audit Tables
- **Files to touch**: `public/admin.js`, `public/admin.html`, `public/admin.css`
- **Acceptance criteria**:
  - Add an interactive download button in the Admin UI using `Blob` + safe `textContent` CSV escaping (mitigating formula injection `=`, `+`, `-`, `@` cell prefixes) without adding any inline `<script>` or `onclick=` attributes (preserving strict CSP).
- **Test hint**: Verify CSP rules and zero inline event handlers in `tests/auditInputFuzz.test.ts` and `tests/auditHardening.test.ts`.

### 5. Surface Clear Non-Root / Permission Hint on `backup.ts` `EACCES` Errors
- **Files to touch**: `src/utils/backup.ts`, `tests/auditHardening.test.ts`
- **Acceptance criteria**:
  - Catch `EACCES` / `EPERM` when creating destination backups and append an actionable hint naming directory ownership and `--force`/path checks without exposing sensitive internal environment vars.
- **Test hint**: Add a mocked permission-error unit test in `tests/auditHardening.test.ts`.

### 6. Add Additional Base64-Padded & URL-Encoded Signature Cases to Injection Scanner
- **Files to touch**: `src/utils/injectionDetector.ts`, `tests/tools.test.ts`, `tests/auditInputFuzz.test.ts`
- **Acceptance criteria**:
  - Extend test vectors covering multi-layer percent encoding and URL-safe base64 (`-`/`_`) payloads within the 256 KB scan budget, keeping false positives zero on normal JSON API responses.
- **Test hint**: Run `npx tsx --test tests/tools.test.ts tests/auditInputFuzz.test.ts`.

### 7. Add `--verify` Flag to `npm run audit:export-hash` to Cross-Check Against Local DB Head
- **Files to touch**: `src/utils/exportAuditHash.ts`, `tests/auditHardening.test.ts`
- **Acceptance criteria**:
  - Support `node dist/utils/exportAuditHash.js --expected-hash <sha256>` exiting `0` on match and non-zero with a clear mismatch message when external anchor differs (tail-truncation check).
- **Test hint**: Add a unit test in `tests/auditHardening.test.ts` verifying both match and truncated-tail mismatch exit codes.

### 8. Add Custom Port Range Option Check & Boundary Tests for `ALLOWED_HTTP_PORTS`
- **Files to touch**: `src/utils/ssrfGuard.ts`, `tests/ssrf.test.ts`
- **Acceptance criteria**:
  - Reject out-of-range ports (`<= 0` or `> 65535`) or non-numeric entries in `ALLOWED_HTTP_PORTS` deterministically with clear validation warnings or safe fallback to `80, 443`.
- **Test hint**: Run `npx tsx --test tests/ssrf.test.ts tests/auditSsrfWebhooks.test.ts`.

### 9. Add `reset_baseline` & `get_learned_baseline` Examples to Python SDK Async Suite
- **Files to touch**: `sdk/python/agentguard/client.py` (if helper aliases missing), `sdk/python/tests/test_sdk.py`
- **Acceptance criteria**:
  - Ensure `AsyncAgentGuardClient` covers parity methods for all 12 registered MCP tools and passes `unittest` mock-server tests.
- **Test hint**: Run `PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v`.

### 10. Validate `loopDetector` Fingerprint Stability Across Key Ordering Permutations
- **Files to touch**: `src/utils/loopDetector.ts`, `tests/tools.test.ts`
- **Acceptance criteria**:
  - Confirm `{ a: 1, b: 2 }` and `{ b: 2, a: 1 }` in `tool_input` normalize to the identical loop fingerprint across nested objects while still ignoring `step_index`, timestamps, and `request_id`.
- **Test hint**: Add a property or permutation test in `tests/tools.test.ts`.

### 11. Check `scripts/check-versions.mjs` Coverage Against Newly Added Package Manifests
- **Files to touch**: `scripts/check-versions.mjs`, `tests/auditHardening.test.ts`
- **Acceptance criteria**:
  - Include a unit test confirming `check-versions.mjs` fails fast if any manifest (`package.json`, `mcp.json`, `server.json`, `glama.json`, `sdk/python/pyproject.toml`) drifts out of sync.
- **Test hint**: Run `npm run check:versions` and `npx tsx --test tests/auditHardening.test.ts`.

### 12. Add Adversarial Test Case for Concurrent `HALF_OPEN` Probe Release After `reset_circuit`
- **Files to touch**: `tests/circuitBreaker.test.ts`, `tests/auditAlgorithms.test.ts`
- **Acceptance criteria**:
  - Verify that if an active `HALF_OPEN` probe lease is held and `reset_circuit` transitions back to `CLOSED`, subsequent `get_circuit_state` calls return `CLOSED` cleanly and clear stale probe state across both SQLite and mocked PostgreSQL executors.
- **Test hint**: Run `npx tsx --test tests/circuitBreaker.test.ts tests/auditAlgorithms.test.ts`.
