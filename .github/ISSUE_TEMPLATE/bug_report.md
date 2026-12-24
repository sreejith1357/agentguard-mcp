---
name: Bug report
about: Report a reproducible bug in AgentGuard MCP Server or SDKs
title: "[Bug]: "
labels: bug
assignees: ''
---

## Describe the Bug
A clear and concise description of what happened vs. what you expected.

## Reproduction Steps
1. Environment / backend (`sqlite` or `postgres`, Node version, OS)
2. Configuration (sanitized env vars — **never** include API keys, admin keys, or DB URLs with credentials)
3. Exact request, CLI command, or test case triggering the issue
4. Observed output / HTTP status / stack trace

## Relevant Logs or Tests
```text
Paste sanitized logs here
```

## Severity / Impact
- [ ] Crash / data corruption
- [ ] Incorrect tool output
- [ ] Minor / cosmetic

*(If this is a security vulnerability, close this draft and report privately via [SECURITY.md](../../SECURITY.md).)*
