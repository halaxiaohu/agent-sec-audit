# Changelog

All notable changes to `agent-sec-audit` are documented in this file.

## [0.5.0] - 2026-12-10
### Added
- **OpenAI Codex CLI Configuration Scanner (`ASA-016` & TOML MCP support)**: Audits `.codex/config.toml` (and `codex.toml`) across Python 3.9–3.13 with zero external dependencies, flagging `sandbox_mode = "danger-full-access"`, `approval_policy = "never"`, and insecure `[mcp_servers.*]` definitions.
- **Path Exclusions (`.asaignore` & `--exclude`)**: Added `.asaignore` discovery and `--exclude` / `--no-ignore` CLI options so repositories can exclude intentional test fixtures while dogfooding full-repository scans in CI.
- **Strict OpenAI Structured Outputs & Reasoning Model Support**: Upgraded `--llm-audit` to use strict `json_schema` Structured Outputs, added native compatibility for OpenAI reasoning models (`o3-mini`, `o4-mini`, `o1`, `gpt-5`) that disallow `temperature`, and emitted SARIF v2.1.0 `suppressions` entries for verified false positives.
- **Expanded JS/TS Tool Analysis**: Added dynamic `fetch`/`axios` SSRF checks (`ASA-013`), `spawn(..., { shell: true })` checks (`ASA-011`), and single-line comment filtering for `.ts`/`.js`/`.mjs` files.
- **PyPI Trusted Publishing & Community Templates**: Added OIDC PyPI publishing workflow (`publish-pypi.yml`), Ruff lint + package build CI checks, Contributor Covenant Code of Conduct, and structured Issue/PR templates.

### Fixed
- Eliminated false positives on human documentation (`README.md`, `CHANGELOG.md`) by scoping agent-directive rules (`ASA-008`..`ASA-010`) to dedicated agent instruction files by default (configurable via `--all-markdown`) and masking inline/fenced code examples before matching HTML comment overrides (`ASA-007`).
- Preserved argument boundaries in the composite GitHub Action (`action.yml`) using Bash argument arrays and added Ubuntu 24.04 runner pinning for Python 3.9 CI compatibility.

## [0.4.2] - 2026-10-31
### Added
- **OpenAI Semantic Security Auditor (`--llm-audit`)**: Optional second-stage triage using OpenAI API to verify static findings and generate minimal remediation patches.
- **Unicode Tag Smuggling Detection (`ASA-006`)**: Automatically decodes hidden ASCII payloads embedded via Unicode Tag characters (`U+E0000`..`U+E007F`) in `AGENTS.md` and `SKILL.md`.
- **SARIF v2.1.0 Reporter (`--format sarif`)**: Native integration with GitHub Code Scanning and Security advisories.

### Fixed
- Improved scoped npm package version parsing (`@scope/pkg@x.y.z`) in `ASA-002` to prevent false positives on pinned MCP servers.

## [0.3.0] - 2026-10-31
### Added
- **Agent Sandbox Bypass Rule (`ASA-008`)**: Detects instructions or scripts invoking sandbox bypass flags or disabling `.git/hooks`.
- **Markdown Image Exfiltration Detection (`ASA-009`)**: Flags external image tags interpolating environment variables or tokens.
- Added composite `action.yml` for one-step GitHub Actions integration.

## [0.2.0] - 2026-10-31
### Added
- **Python AST Tool Scanner (`ASA-011`..`ASA-015`)**: Detects `subprocess(..., shell=True)`, `eval()`/`exec()`, unvalidated SSRF in agent web-fetch tools, and `pickle.loads()` deserialization.
- Added inline `# asa-ignore` comment suppression support.

## [0.1.0] - 2026-10-31
### Added
- Initial release featuring MCP configuration auditing (`ASA-001`..`ASA-005`) for `mcp.json` and `claude_desktop_config.json`.
