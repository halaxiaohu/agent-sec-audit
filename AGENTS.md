# AGENTS.md — Coding Agent Instructions for `agent-sec-audit`

## Project Overview
`agent-sec-audit` is a zero-dependency Python static & semantic security analyzer for AI Coding Agents (`AGENTS.md`, `SKILL.md`, `CLAUDE.md`, `.codex/config.toml`), Model Context Protocol (`mcp.json`) server configurations, and Python/TypeScript LLM tool definitions.

## Architecture
- `src/agent_sec_audit/models.py`: Core data structures (`Rule`, `Finding`, `Severity`, `Category`, `ScanResult`).
- `src/agent_sec_audit/rules.py`: Built-in rule catalog (`ASA-001` through `ASA-016`) mapped to CWE and OWASP LLM Top 10 (2025).
- `src/agent_sec_audit/scanners/`:
  - `mcp_scanner.py`: Audits MCP JSON configurations (`mcp.json`, `claude_desktop_config.json`, VS Code `mcp` blocks) for hardcoded secrets, unpinned packages, root filesystem mounts, raw shell wrappers, and plaintext HTTP endpoints.
  - `codex_toml_scanner.py`: Audits OpenAI Codex CLI configurations (`.codex/config.toml`, `codex.toml`) across Python 3.9–3.13 for unsafe `sandbox_mode` / `approval_policy` settings (`ASA-016`) and `[mcp_servers.*]` risks.
  - `markdown_scanner.py`: Audits agent instruction files and Markdown docs for Unicode Tag smuggling, Bidi overrides, HTML comment prompt injections (masking code examples), exfiltration vectors, and sandbox evasion flags.
  - `code_scanner.py`: Python AST & JS/TS static analyzer for unsafe shell execution, `eval`, SSRF, unsafe deserialization, and hardcoded tokens in LLM tool functions.
  - `engine.py`: File discovery, `.asaignore` / `--exclude` filtering, and scan orchestration.
- `src/agent_sec_audit/llm_auditor.py`: Optional OpenAI API semantic triage (`--llm-audit`) using strict `json_schema` Structured Outputs with native reasoning-model (`o3-mini`, `o4-mini`, `o1`, `gpt-5`) support.
- `src/agent_sec_audit/reporters.py`: Console text, JSON, and SARIF v2.1.0 formatters.

## Development & Verification Commands
Run all unit & regression tests before submitting changes:
```bash
python -m unittest discover -s tests -v
```

Run Ruff linting and package build checks:
```bash
ruff check src tests
python -m build
```

Run a full-repository dogfooding self-audit (must produce 0 findings):
```bash
python -m agent_sec_audit scan . --fail-on LOW
```

## Guidelines for Adding New Rules
1. Register the `Rule` metadata in `src/agent_sec_audit/rules.py` with an incremental `ASA-XXX` identifier, CWE mapping, and OWASP LLM category.
2. Implement detection in the appropriate scanner module under `src/agent_sec_audit/scanners/`.
3. Add both positive (vulnerable) and negative (benign/false-positive guard) test cases in `tests/test_scanners.py`.
