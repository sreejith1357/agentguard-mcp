import asyncio
import hashlib
import hmac
import json
import os
import unittest
from typing import List, Tuple
from unittest.mock import patch

import httpx

from agentguard import AgentGuardClient, AgentGuardError, AsyncAgentGuardClient, __version__, verify_webhook_signature


def _mcp_json_response(payload: dict, status_code: int = 200) -> httpx.Response:
    return httpx.Response(
        status_code,
        headers={"Content-Type": "application/json"},
        json={"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": json.dumps(payload)}]}},
    )


def _mcp_sse_response(payload: dict) -> httpx.Response:
    rpc = {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": json.dumps(payload)}]}}
    body = f"event: message\ndata: {json.dumps(rpc)}\n\n"
    return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, text=body)


class TestAgentGuardSyncClient(unittest.TestCase):
    def test_version_matches_release(self) -> None:
        self.assertEqual(__version__, "4.0.0")

    def test_all_twelve_tools_and_sse_parsing(self) -> None:
        recorded: List[Tuple[str, dict, dict]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            name = body["params"]["name"]
            args = body["params"]["arguments"]
            recorded.append((name, args, dict(request.headers)))
            if name == "get_circuit_state":
                return _mcp_sse_response({"tool_name": args["tool_name"], "state": "CLOSED"})
            return _mcp_json_response({"ok": True, "tool": name})

        client = AgentGuardClient(base_url="http://localhost:3000", api_key="ag_live_test123")
        client._client = httpx.Client(transport=httpx.MockTransport(handler), headers=client.headers)
        try:
            self.assertEqual(client.health_check(url="https://example.com")["tool"], "health_check")
            self.assertEqual(client.validate_tool_response({"a": 1}, tool_name="x")["tool"], "validate_tool_response")
            self.assertEqual(client.log_checkpoint("sess-1", tool_name="search")["tool"], "log_checkpoint")
            self.assertEqual(client.get_session_history("sess-1", limit=10)["tool"], "get_session_history")
            self.assertEqual(client.analyze_causality("sess-1", ["uuid-1"])["tool"], "analyze_causality")
            self.assertEqual(client.report_tool_result("stripe", True, response_time_ms=12.5)["tool"], "report_tool_result")
            self.assertEqual(client.get_circuit_state("stripe")["state"], "CLOSED")
            self.assertEqual(client.check_circuit("stripe")["state"], "CLOSED")
            self.assertEqual(client.reset_circuit("stripe", reason="recovered")["tool"], "reset_circuit")
            self.assertEqual(client.detect_anomaly(120, "latency_ms", baseline=[100, 102])["tool"], "detect_anomaly")
            self.assertEqual(client.record_observation("latency_ms", 99.5)["tool"], "record_observation")
            self.assertEqual(client.get_learned_baseline("latency_ms")["tool"], "get_learned_baseline")
            self.assertEqual(client.reset_baseline("latency_ms")["tool"], "reset_baseline")
        finally:
            client.close()

        called_names = {entry[0] for entry in recorded}
        self.assertEqual(
            called_names,
            {
                "health_check",
                "validate_tool_response",
                "log_checkpoint",
                "get_session_history",
                "analyze_causality",
                "report_tool_result",
                "get_circuit_state",
                "reset_circuit",
                "detect_anomaly",
                "record_observation",
                "get_learned_baseline",
                "reset_baseline",
            },
        )
        self.assertEqual(recorded[0][2].get("authorization"), "Bearer ag_live_test123")

    def test_auth_rate_limit_and_5xx_retry(self) -> None:
        attempts = {"count": 0}

        def retry_handler(_request: httpx.Request) -> httpx.Response:
            attempts["count"] += 1
            if attempts["count"] == 1:
                return httpx.Response(503, json={"error": "Service Unavailable"})
            return _mcp_json_response({"state": "CLOSED"})

        client = AgentGuardClient(base_url="http://localhost:3000", max_retries=2)
        client._client = httpx.Client(transport=httpx.MockTransport(retry_handler), headers=client.headers)
        try:
            res = client.get_circuit_state("stripe")
            self.assertEqual(res["state"], "CLOSED")
            self.assertEqual(attempts["count"], 2)
        finally:
            client.close()

        for status_code in (401, 403, 429):
            err_client = AgentGuardClient(base_url="http://localhost:3000", max_retries=0)
            err_client._client = httpx.Client(
                transport=httpx.MockTransport(lambda _r, sc=status_code: httpx.Response(sc, json={"message": "denied"})),
                headers=err_client.headers,
            )
            try:
                with self.assertRaises(AgentGuardError):
                    err_client.get_circuit_state("stripe")
            finally:
                err_client.close()


class TestAgentGuardAsyncClient(unittest.TestCase):
    def test_async_client_and_retries(self) -> None:
        async def run_test() -> None:
            calls = {"n": 0}

            async def async_handler(request: httpx.Request) -> httpx.Response:
                calls["n"] += 1
                if calls["n"] == 1:
                    raise httpx.ConnectTimeout("timeout")
                body = json.loads(request.content.decode("utf-8"))
                return _mcp_sse_response({"tool": body["params"]["name"], "healthy": True})

            async with AsyncAgentGuardClient(base_url="http://localhost:3000", api_key="ag_live_async", max_retries=2) as client:
                await client.aclose()
                client._client = httpx.AsyncClient(transport=httpx.MockTransport(async_handler), headers=client.headers)
                res = await client.health_check(target_url="https://example.com")
                self.assertTrue(res["healthy"])
                self.assertEqual(calls["n"], 2)

        asyncio.run(run_test())

    def test_validate_raw_response_alias_and_non_idempotent_no_retry(self) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            body = json.loads(request.content.decode("utf-8"))
            if body["params"]["name"] == "validate_tool_response":
                return _mcp_json_response({"safe": True, "echo": body["params"]["arguments"]["data"]})
            return httpx.Response(503, json={"message": "temporary upstream error"})

        client = AgentGuardClient(base_url="http://localhost:3000", api_key="ag_live_test", max_retries=2)
        client._client.close()
        client._client = httpx.Client(transport=httpx.MockTransport(handler), headers=client.headers)
        try:
            # raw_response works without passing positional data
            val = client.validate_tool_response(raw_response={"hello": "world"})
            self.assertTrue(val["safe"])
            self.assertEqual(val["echo"], {"hello": "world"})

            # Omitting both data and raw_response raises ValueError
            with self.assertRaises(ValueError):
                client.validate_tool_response()

            # Mutating tool calls (report_tool_result & log_checkpoint) must not blindly retry on 5xx
            calls["n"] = 0
            with self.assertRaises(AgentGuardError):
                client.report_tool_result("stripe", success=False)
            self.assertEqual(calls["n"], 1)

            calls["n"] = 0
            with self.assertRaises(AgentGuardError):
                client.log_checkpoint("sess-no-retry", tool_name="fetch")
            self.assertEqual(calls["n"], 1)
        finally:
            client.close()


class TestWebhookSignatureVerification(unittest.TestCase):
    @patch.dict(os.environ)
    def test_require_v2_env_default_and_overrides(self) -> None:
        secret = "whsec_python_test_key"
        body = "{}"
        now = 1_700_000_000
        v1 = hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()
        v2 = hmac.new(secret.encode(), f"{now}.{body}".encode(), hashlib.sha256).hexdigest()
        legacy = f"v1={v1}"

        os.environ.pop("WEBHOOK_REQUIRE_V2", None)
        self.assertTrue(verify_webhook_signature(body, legacy, secret))

        os.environ["WEBHOOK_REQUIRE_V2"] = "true"
        self.assertFalse(verify_webhook_signature(body, legacy, secret))
        self.assertTrue(verify_webhook_signature(body, f"t={now},v2={v2}", secret, now_seconds=now))
        self.assertTrue(verify_webhook_signature(body, legacy, secret, require_v2=False))

        os.environ["WEBHOOK_REQUIRE_V2"] = "false"
        self.assertTrue(verify_webhook_signature(body, legacy, secret))
        self.assertFalse(verify_webhook_signature(body, legacy, secret, require_v2=True))

        os.environ["WEBHOOK_REQUIRE_V2"] = "1"
        self.assertTrue(verify_webhook_signature(body, legacy, secret))
        os.environ["WEBHOOK_REQUIRE_V2"] = " TrUe "
        self.assertFalse(verify_webhook_signature(body, legacy, secret, require_v2=None))

    @patch.dict(os.environ, WEBHOOK_REQUIRE_V2="false")
    def test_v2_verification_and_v1_backward_compat(self):
        secret = "whsec_python_test_key"
        body = json.dumps({"event": "circuit.tripped", "data": {"tool": "search"}})
        now_sec = 1_700_000_000
        sig_v2 = hmac.new(secret.encode("utf-8"), f"{now_sec}.{body}".encode("utf-8"), hashlib.sha256).hexdigest()
        sig_legacy_v1 = hmac.new(secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha256).hexdigest()

        # Valid v2 with version header
        self.assertTrue(
            verify_webhook_signature(
                body,
                f"t={now_sec},v2={sig_v2}",
                secret,
                signature_version="v2",
                tolerance_seconds=300,
                now_seconds=now_sec + 60,
            )
        )
        # Tampered timestamp rejected
        self.assertFalse(
            verify_webhook_signature(
                body,
                f"t={now_sec + 1},v2={sig_v2}",
                secret,
                signature_version="v2",
                tolerance_seconds=300,
                now_seconds=now_sec + 60,
            )
        )
        # Expired replay rejected
        self.assertFalse(
            verify_webhook_signature(
                body,
                f"t={now_sec},v2={sig_v2}",
                secret,
                signature_version="v2",
                tolerance_seconds=300,
                now_seconds=now_sec + 301,
            )
        )
        # Version downgrade mismatch rejected when X-AgentGuard-Signature-Version is v2
        self.assertFalse(
            verify_webhook_signature(
                body,
                f"t={now_sec},v1={sig_v2}",
                secret,
                signature_version="v2",
                tolerance_seconds=300,
                now_seconds=now_sec,
            )
        )
        # Backward-compatible v1 (timestamped and legacy body-only)
        self.assertTrue(
            verify_webhook_signature(
                body,
                f"t={now_sec},v1={sig_v2}",
                secret,
                tolerance_seconds=300,
                now_seconds=now_sec + 60,
            )
        )
        self.assertTrue(
            verify_webhook_signature(
                body,
                f"v1={sig_legacy_v1}",
                secret,
                signature_version="v1",
                tolerance_seconds=300,
                now_seconds=now_sec + 60,
            )
        )
        # Dual default outbound header (`t=...,v2=...,v1=...`) passes both v2 and v1 verifiers
        dual_header = f"t={now_sec},v2={sig_v2},v1={sig_legacy_v1}"
        self.assertTrue(
            verify_webhook_signature(
                body,
                dual_header,
                secret,
                signature_version="v2",
                tolerance_seconds=300,
                now_seconds=now_sec + 60,
            )
        )
        self.assertTrue(
            verify_webhook_signature(
                body,
                dual_header,
                secret,
                signature_version="v1",
                tolerance_seconds=300,
                now_seconds=now_sec + 60,
            )
        )
        forged_v1_header = f"t={now_sec},v1={sig_legacy_v1}"
        self.assertTrue(
            verify_webhook_signature(
                body,
                forged_v1_header,
                secret,
                tolerance_seconds=300,
                now_seconds=now_sec,
            )
        )
        self.assertFalse(
            verify_webhook_signature(
                body,
                forged_v1_header,
                secret,
                tolerance_seconds=300,
                now_seconds=now_sec,
                require_v2=True,
            )
        )
        self.assertFalse(
            verify_webhook_signature(
                body,
                dual_header,
                secret,
                signature_version="v1",
                tolerance_seconds=300,
                now_seconds=now_sec,
                require_v2=True,
            )
        )
        self.assertTrue(
            verify_webhook_signature(
                body,
                dual_header,
                secret,
                signature_version="v2",
                tolerance_seconds=300,
                now_seconds=now_sec,
                require_v2=True,
            )
        )

    def test_plain_text_proxy_403_raises_agentguard_error(self):
        client = AgentGuardClient(base_url="http://localhost:3000", api_key="ag_live_test", max_retries=0)
        client._client.close()
        client._client = httpx.Client(
            transport=httpx.MockTransport(lambda req: httpx.Response(403, text="Port 3000 not allowed for HTTP")),
            headers=client.headers,
        )
        try:
            with self.assertRaises(AgentGuardError) as ctx:
                client.get_circuit_state("weather_api")
            self.assertIn("Port 3000 not allowed for HTTP", str(ctx.exception))
        finally:
            client.close()


if __name__ == "__main__":
    unittest.main()
