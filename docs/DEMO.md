# 60-Second Advisory Guardrail Demo

This walkthrough demonstrates AgentGuard MCP detecting a cascading failure and an infinite agent loop in local dev mode:

1. An agent calls a failing downstream tool (`web_search`) 5 times via `report_tool_result`.
2. The circuit breaker trips to `OPEN` and dispatches an HMAC-SHA256 `v2`-signed `circuit.tripped` webhook.
3. Calling `get_circuit_state` returns `state: "OPEN"` (`should_execute: false`).
4. When the agent ignores the open circuit and repeats identical `tool_input` parameters across steps, `log_checkpoint` returns `loop_detected: true` (`parameter_repetition`).

---

## Run Locally in One Command (`npm run demo`)

```bash
npm run build
npm run demo
```

Pass `--fast` to skip theatrical delays when verifying output automatically:

```bash
node scripts/demo.mjs --fast
```

### Example Output

```text
=== AgentGuard MCP — 60-Second Advisory Guardrail Demo ===

[1/5] Server ready at http://127.0.0.1:34125 (AGENTGUARD_DEV_MODE=true, SQLite demo DB)
[2/5] Registered webhook wh_... for event "circuit.tripped"

[3/5] Agent calls failing tool "web_search" 5 times:
      failure #1 -> state=CLOSED failures=1
      failure #2 -> state=CLOSED failures=2
      failure #3 -> state=CLOSED failures=3
      failure #4 -> state=CLOSED failures=4
      failure #5 -> state=OPEN failures=5
      webhook fired -> eventId=... v2HmacValid=true

[4/5] Pre-flight check: get_circuit_state("web_search") -> state=OPEN retryIn=60s recommendation="🔴 Circuit is OPEN — do not call this tool"

[5/5] Agent ignores failure and retries identical "log_checkpoint" steps:
      step=1 -> loop_detected=false loop_type=none repeat_count=1
      step=2 -> loop_detected=false loop_type=none repeat_count=1
      step=3 -> loop_detected=true loop_type=parameter_repetition repeat_count=3
      step=4 -> loop_detected=true loop_type=parameter_repetition repeat_count=4

=== Demo complete: circuit=OPEN, webhook=delivered+verified(v2), loop=detected ===
```

*(Because AgentGuard MCP is advisory, notice Step 5 still runs when the agent ignores the `OPEN` circuit — your host/orchestrator or proxy checks `state === "OPEN"` and `loop_detected === true` to halt execution.)*

---

## Terminal Recording Script

Capture a clean shareable recording using either `asciinema` or the standard POSIX `script` utility:

### Option 1: `asciinema` (`demo.cast`)

```bash
#!/usr/bin/env bash
set -euo pipefail

npm run build
asciinema rec --overwrite --title "AgentGuard MCP 60s Demo" demo.cast -c "npm run demo"
```

### Option 2: POSIX `script` (`demo.typescript` + timing file)

```bash
#!/usr/bin/env bash
set -euo pipefail

npm run build
script -q -T demo.timing -c "npm run demo" demo.typescript
# Replay anytime with:
# scriptreplay -t demo.timing -s demo.typescript
```
