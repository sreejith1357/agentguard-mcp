# AgentGuard MCP Client & Integration Examples

Copy-ready configurations and runnable client examples for connecting AI hosts and webhook listeners to AgentGuard MCP (`v4.0.1`):

- [claude_desktop_config.json](claude_desktop_config.json) — Claude Desktop `stdio` client config (`npx agentguard-mcp-server --stdio`).
- [cursor_mcp.json](cursor_mcp.json) — Cursor Streamable HTTP MCP config (`/mcp` with Bearer token).
- [vscode_mcp.json](vscode_mcp.json) — VS Code MCP workspace config (`.vscode/mcp.json` format).
- [python_client.py](python_client.py) — Python `AgentGuardClient` wrapper checking circuits, checkpointing steps, and validating payloads.
- [webhook_receiver.mjs](webhook_receiver.mjs) — Standalone Node.js HTTP receiver verifying HMAC-SHA256 `v2` (`${t}.${body}`) signatures and deduplicating `X-AgentGuard-Event-Id`.
- [python_agent_wrapper.py](python_agent_wrapper.py) — a copy-ready guarded `run_guarded_tool(...)` loop with circuit pre-flight, checkpointing, response validation, result reporting, and an `--offline` HTTPX mock.
