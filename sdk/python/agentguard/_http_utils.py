"""Shared HTTP response helpers for AgentGuard sync and async clients."""

import httpx


def extract_error_message(response: httpx.Response) -> str:
    """Safely extract an error message from JSON or plain-text HTTP error bodies."""
    try:
        data = response.json()
        if isinstance(data, dict) and data.get("message"):
            return str(data["message"])
    except Exception:
        pass
    text = (response.text or "").strip()
    return text[:200] if text else f"HTTP {response.status_code}"
