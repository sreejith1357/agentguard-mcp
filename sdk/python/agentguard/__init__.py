"""
AgentGuard MCP Python SDK v4.0.1
Official sync & async Python client library for AgentGuard MCP server endpoints.
"""

from .client import AgentGuardClient, AgentGuardError
from .async_client import AsyncAgentGuardClient
from .webhooks import verify_webhook_signature

__version__ = "4.0.1"
__all__ = ["AgentGuardClient", "AsyncAgentGuardClient", "AgentGuardError", "verify_webhook_signature"]
