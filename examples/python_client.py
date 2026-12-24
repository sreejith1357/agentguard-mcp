#!/usr/bin/env python3
"""
Minimal AgentGuard MCP Python SDK example.

Run against a local AgentGuard server (`npm run init:env && HOST=127.0.0.1 npm start`
or `AGENTGUARD_DEV_MODE=true HOST=127.0.0.1 npm start`):

    AGENTGUARD_API_KEY=... python3 examples/python_client.py
"""
import os
from agentguard import AgentGuardClient


def main() -> None:
    base_url = os.environ.get("AGENTGUARD_URL", "http://127.0.0.1:3000")
    api_key = os.environ.get("AGENTGUARD_API_KEY")

    with AgentGuardClient(base_url=base_url, api_key=api_key) as client:
        # 1. Pre-flight check before calling an external tool
        circuit = client.get_circuit_state("search_web")
        print("Circuit state:", circuit.get("state"))
        if circuit.get("state") == "OPEN":
            print("Circuit OPEN — skipping downstream call")
            return

        # 2. Record trajectory checkpoint to catch repeating loops
        cp = client.log_checkpoint(
            session_id="example-session-1",
            checkpoint_type="tool_call",
            step_index=1,
            tool_name="search_web",
            tool_input={"query": "mcp guardrails"},
            content="Searching MCP documentation",
        )
        print("Loop detected:", cp.get("loop_detected"))

        # 3. Validate downstream tool payload before handing it back to the LLM
        validation = client.validate_tool_response(
            data={"title": "MCP Overview", "updated_at": "2026-12-22T12:00:00Z"},
            required_fields=["title"],
            check_prompt_injection=True,
        )
        print("Validation passed:", validation.get("valid"))


if __name__ == "__main__":
    main()
