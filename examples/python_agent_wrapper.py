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
import sys
import time
import uuid
from collections.abc import Callable
from typing import Any

import httpx

from agentguard import AgentGuardClient, AgentGuardError


def install_offline_transport(client: AgentGuardClient) -> None:
    """Serve deterministic MCP responses so the example works without a server."""

    def handler(request: httpx.Request) -> httpx.Response:
        call = json.loads(request.content)
        name = call["params"]["name"]
        result: dict[str, Any] = {
            "log_checkpoint": {
                "logged": True,
                "checkpoint_id": "offline-checkpoint",
                "loop_detected": False,
            },
            "get_circuit_state": {"state": "CLOSED"},
            "validate_tool_response": {"valid": True},
            "report_tool_result": {"recorded": True, "current_state": "CLOSED"},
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


def _safe_report_result(
    client: AgentGuardClient,
    tool_name: str,
    success: bool,
    response_time_ms: float,
    error_message: str | None = None,
) -> None:
    try:
        res = client.report_tool_result(
            tool_name,
            success=success,
            error_message=error_message[:500] if error_message else None,
            response_time_ms=response_time_ms,
        )
    except (AgentGuardError, httpx.HTTPError, ValueError) as report_exc:
        print(f"Warning: failed to report tool result for {tool_name}: {report_exc}", file=sys.stderr)
        return
    if not isinstance(res, dict) or "current_state" not in res:
        print(f"Warning: unexpected report_tool_result payload for {tool_name}: {res}", file=sys.stderr)


def run_guarded_tool(
    client: AgentGuardClient,
    session_id: str,
    tool_name: str,
    tool_input: dict[str, Any],
    invoke: Callable[[], Any],
    step_index: int = 1,
    required_fields: list[str] | None = None,
) -> Any:
    """Run one callable through checkpoint, circuit, validation, and reporting guards."""
    if not session_id:
        raise ValueError("session_id must be a non-empty string reused across the agent run")

    # Check loops before probing/leasing HALF_OPEN circuit state.
    checkpoint = client.log_checkpoint(
        session_id=session_id,
        checkpoint_type="tool_call",
        step_index=step_index,
        tool_name=tool_name,
        tool_input=tool_input,
        content=f"Calling {tool_name}",
    )
    if checkpoint.get("logged") is not True:
        raise RuntimeError(f"checkpoint logging failed for {tool_name}: {checkpoint}")
    if checkpoint.get("loop_detected"):
        raise RuntimeError(f"execution loop detected for {tool_name}: {checkpoint}")

    circuit = client.get_circuit_state(tool_name)
    state = circuit.get("state")
    allowed = state == "CLOSED" or (state == "HALF_OPEN" and circuit.get("probe_leased") is True)
    if not allowed:
        raise RuntimeError(f"circuit blocks execution for {tool_name}: {circuit}")

    started = time.perf_counter()
    try:
        response = invoke()
    except Exception as exc:
        _safe_report_result(
            client,
            tool_name,
            success=False,
            response_time_ms=(time.perf_counter() - started) * 1000,
            error_message=str(exc),
        )
        raise

    elapsed_ms = (time.perf_counter() - started) * 1000
    if response is None:
        _safe_report_result(
            client,
            tool_name,
            success=False,
            response_time_ms=elapsed_ms,
            error_message="tool returned None response",
        )
        raise RuntimeError(f"tool returned None response for {tool_name}")

    # Withhold unvalidated output without blaming the downstream tool if AgentGuard validation errors.
    try:
        validation = client.validate_tool_response(
            data=response,
            required_fields=required_fields,
            check_prompt_injection=True,
            tool_name=tool_name,
        )
    except (AgentGuardError, httpx.HTTPError, ValueError) as val_exc:
        raise RuntimeError(f"validation service unavailable for {tool_name}: {val_exc}") from val_exc

    valid = validation.get("valid") if isinstance(validation, dict) else None
    if not isinstance(valid, bool):
        raise RuntimeError(f"invalid validation response for {tool_name}: {validation}")
    if not valid:
        _safe_report_result(
            client,
            tool_name,
            success=False,
            response_time_ms=elapsed_ms,
            error_message=f"tool response rejected: {validation}",
        )
        raise RuntimeError(f"tool response rejected: {validation}")

    _safe_report_result(client, tool_name, success=True, response_time_ms=elapsed_ms)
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

    session_id = f"wrapper-{uuid.uuid4().hex[:12]}"
    with client:
        result = run_guarded_tool(
            client,
            session_id,
            "search_web",
            {"query": "MCP guardrails"},
            lambda: {"result": "MCP Overview", "updated_at": "2026-12-22T12:00:00Z"},
            step_index=1,
            required_fields=["result"],
        )
        print("Guarded tool result:", result)


if __name__ == "__main__":
    main()
