#!/usr/bin/env python3
"""Copy-ready guarded tool execution loop for the AgentGuard Python SDK.

Run offline without a server:

    python3 examples/python_agent_wrapper.py --offline

For a live server, set AGENTGUARD_API_KEY and optionally AGENTGUARD_URL.
"""
from __future__ import annotations

import argparse
import json
import os
import time
from collections.abc import Callable
from typing import Any

import httpx

from agentguard import AgentGuardClient


def install_offline_transport(client: AgentGuardClient) -> None:
    """Serve deterministic MCP responses so the example works without a server."""

    def handler(request: httpx.Request) -> httpx.Response:
        call = json.loads(request.content)
        name = call["params"]["name"]
        result: dict[str, Any] = {
            "get_circuit_state": {"state": "CLOSED"},
            "log_checkpoint": {"checkpoint_id": "offline-checkpoint", "loop_detected": False},
            "validate_tool_response": {"valid": True},
            "report_tool_result": {"recorded": True},
        }.get(name, {})
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": call["id"], "result": {"content": [{"text": json.dumps(result)}]}},
            request=request,
        )

    client.close()
    client._client = httpx.Client(
        transport=httpx.MockTransport(handler), headers=client.headers, timeout=client.timeout
    )


def run_guarded_tool(
    client: AgentGuardClient,
    tool_name: str,
    tool_input: dict[str, Any],
    invoke: Callable[[], Any],
) -> Any:
    """Run one callable through circuit, checkpoint, validation, and reporting guards."""
    circuit = client.get_circuit_state(tool_name)
    state = circuit.get("state")
    allowed = state == "CLOSED" or (state == "HALF_OPEN" and circuit.get("probe_leased") is True)
    if not allowed:
        raise RuntimeError(f"circuit blocks execution for {tool_name}: {circuit}")

    checkpoint = client.log_checkpoint(
        session_id="wrapper-example",
        checkpoint_type="tool_call",
        step_index=1,
        tool_name=tool_name,
        tool_input=tool_input,
        content=f"Calling {tool_name}",
    )
    if checkpoint.get("loop_detected"):
        raise RuntimeError(f"execution loop detected for {tool_name}: {checkpoint}")

    started = time.perf_counter()
    try:
        response = invoke()
        validation = client.validate_tool_response(
            data=response, required_fields=["result"], check_prompt_injection=True, tool_name=tool_name
        )
        if not validation.get("valid", False):
            raise RuntimeError(f"tool response rejected: {validation}")
    except Exception as exc:
        try:
            client.report_tool_result(
                tool_name,
                success=False,
                error_message=str(exc)[:500],
                response_time_ms=(time.perf_counter() - started) * 1000,
            )
        except Exception as report_exc:
            print(f"Warning: failed to report tool error for {tool_name}: {report_exc}")
        raise
    else:
        client.report_tool_result(
            tool_name, success=True, response_time_ms=(time.perf_counter() - started) * 1000
        )
        return response


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="use an in-memory HTTPX transport")
    args = parser.parse_args()

    client = AgentGuardClient(
        base_url=os.environ.get("AGENTGUARD_URL", "http://127.0.0.1:3000"),
        api_key=os.environ.get("AGENTGUARD_API_KEY"),
    )
    if args.offline:
        install_offline_transport(client)

    with client:
        result = run_guarded_tool(
            client,
            "search_web",
            {"query": "MCP guardrails"},
            lambda: {"result": "MCP Overview", "updated_at": "2026-12-22T12:00:00Z"},
        )
        print("Guarded tool result:", result)


if __name__ == "__main__":
    main()
