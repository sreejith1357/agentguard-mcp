"""
AgentGuard MCP Python SDK v3.2.0
Official sync & async Python client library for AgentGuard MCP server endpoints.
"""

from .client import AgentGuardClient, AgentGuardError
from .async_client import AsyncAgentGuardClient
from .webhooks import verify_webhook_signature

__version__ = "3.2.0"
__all__ = ["AgentGuardClient", "AsyncAgentGuardClient", "AgentGuardError", "verify_webhook_signature"]
