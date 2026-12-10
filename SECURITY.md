# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.5.x   | :white_check_mark: |
| < 0.5.0 | :x:                |

## Reporting a Vulnerability or Scanner Bypass

If you discover a security vulnerability in `agent-sec-audit` itself (such as arbitrary code execution when parsing untrusted files, SARIF injection, or path traversal) or a critical rule-evasion technique (such as a novel Unicode smuggling encoding or Codex/MCP command-injection vector) that requires coordinated disclosure:

1. **Do not open a public GitHub issue** for active zero-day bypasses.
2. Submit a report via GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" under the repository's **Security** tab).
3. Include a minimal sanitized reproduction payload (`AGENTS.md`, `.codex/config.toml`, `mcp.json`, or tool snippet), affected `agent-sec-audit` version, and expected CWE / OWASP LLM classification.

We aim to acknowledge reports within 48 hours and ship regression tests alongside fixes.
