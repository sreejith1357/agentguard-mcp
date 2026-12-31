"""
Webhook signature verification helpers for AgentGuard MCP (v2 + v1 fallback).
"""

import hashlib
import hmac
import os
import re
import time
from typing import Dict, Optional, Union

_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def verify_webhook_signature(
    body: Union[str, bytes],
    signature_header: str,
    secret: str,
    signature_version: Optional[str] = None,
    tolerance_seconds: int = 300,
    now_seconds: Optional[int] = None,
    require_v2: Optional[bool] = None,
) -> bool:
    """
    Verify an incoming AgentGuard webhook signature (`X-AgentGuard-Signature`).

    - v2 (`X-AgentGuard-Signature-Version: v2`, `t=<unix>,v2=<hex>`): HMAC-SHA256 over ``f"{t}.{body}"``.
    - v1 (`t=<unix>,v1=<hex>` or legacy `v1=<hex>`): accepted only when ``require_v2`` is False and
      ``signature_version`` is omitted or ``"v1"``. Enable ``require_v2=True`` in production once
      migrated to block legacy v1 signature replay with forged timestamps.

    If ``require_v2`` is omitted or None, ``WEBHOOK_REQUIRE_V2=true`` requires v2.
    """
    if not signature_header or not secret:
        return False

    if require_v2 is None:
        require_v2 = os.environ.get("WEBHOOK_REQUIRE_V2", "").strip().lower() == "true"

    req_version = signature_version.strip().lower() if signature_version else None
    if req_version is not None and req_version not in ("v1", "v2"):
        return False
    if require_v2 and req_version == "v1":
        return False

    body_text = body.decode("utf-8") if isinstance(body, (bytes, bytearray)) else body
    parts: Dict[str, str] = {}
    for segment in signature_header.split(","):
        if "=" not in segment:
            continue
        k, v = segment.split("=", 1)
        parts[k.strip()] = v.strip()

    now_val = int(time.time()) if now_seconds is None else int(now_seconds)
    t_str = parts.get("t", "")
    has_timestamp = len(t_str) > 0
    timestamp_valid = False
    if has_timestamp and t_str.isdigit():
        timestamp_valid = abs(now_val - int(t_str)) <= tolerance_seconds

    secret_bytes = secret.encode("utf-8")

    if "v2" in parts and (require_v2 or req_version != "v1"):
        sig_v2 = parts["v2"]
        if not timestamp_valid or not _HEX_64_RE.match(sig_v2):
            return False
        expected_v2 = hmac.new(secret_bytes, f"{t_str}.{body_text}".encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig_v2.lower(), expected_v2)

    if require_v2 or req_version == "v2":
        return False

    sig_v1 = parts.get("v1", "")
    if not sig_v1 or not _HEX_64_RE.match(sig_v1):
        return False

    if has_timestamp:
        if not timestamp_valid:
            return False
        expected_ts_v1 = hmac.new(secret_bytes, f"{t_str}.{body_text}".encode("utf-8"), hashlib.sha256).hexdigest()
        if hmac.compare_digest(sig_v1.lower(), expected_ts_v1):
            return True
        expected_body_v1 = hmac.new(secret_bytes, body_text.encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig_v1.lower(), expected_body_v1)

    expected_legacy_v1 = hmac.new(secret_bytes, body_text.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig_v1.lower(), expected_legacy_v1)
