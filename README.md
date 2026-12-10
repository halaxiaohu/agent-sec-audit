# 🛡️ agent-sec-audit

[![CI & Security Self-Audit](https://github.com/halaxiaohu/agent-sec-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/halaxiaohu/agent-sec-audit/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![OWASP LLM 2025](https://img.shields.io/badge/OWASP%20LLM-2025%20Aligned-orange.svg)](https://genai.owasp.org/)
[![SARIF v2.1.0](https://img.shields.io/badge/output-SARIF%20v2.1.0-purple.svg)](#github-code-scanning-sarif-integration)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**`agent-sec-audit`** is a fast, zero-dependency static & semantic security scanner built for the AI Coding Agent ecosystem. It audits **`AGENTS.md` / `SKILL.md` / `CLAUDE.md` instruction files**, **OpenAI Codex CLI configurations (`.codex/config.toml`)**, **Model Context Protocol (`mcp.json`) server manifests**, and **Python / TypeScript LLM tool definitions** for prompt injection, invisible Unicode smuggling, sandbox-bypass policies, supply-chain risks, and Remote Code Execution (RCE).

---

## 🚨 Why `agent-sec-audit`?

Modern repositories increasingly commit machine-read agent instructions (`AGENTS.md`, `SKILL.md`, `.cursorrules`), Codex CLI configs (`.codex/config.toml`), MCP server manifests (`mcp.json`), and custom agent tools. Adversaries target these repository surfaces through:

1. **Unicode Tag & Bidi Smuggling (`ASA-006`)**: Hiding invisible instructions (`U+E0000`–`U+E007F` or Bidi overrides) inside `AGENTS.md` or Markdown docs that hijack coding agents while remaining invisible in code review.
2. **Hidden Instructions and Unsafe Execution Policy (`ASA-007`, `ASA-008`, `ASA-016`)**: Detects concealed instructions and repository settings that weaken command approval or filesystem isolation.
3. **Insecure MCP Server Configurations (`ASA-001`–`ASA-005`)**: Mounting `/` root filesystems, executing unpinned `npx -y` / `uvx` packages vulnerable to upstream poisoning, or hardcoding `sk-proj-...` keys across `mcp.json` and `.codex/config.toml` `[mcp_servers.*]`.
4. **Unsafe LLM Tool Implementations (`ASA-011`–`ASA-015`)**: Exposing `subprocess.run(..., shell=True)`, `child_process.exec()`, `eval()`, unsafe `pickle`/`yaml.load`, or unvalidated SSRF endpoints directly to model tool calls.

---

## ⚡ Quickstart

For local smoke tests, finding triage workflows, and pilot trial templates, see the [Maintainer and pilot guide](docs/MAINTAINER_GUIDE.md).

### Run Directly via `uvx` (Zero Install)
```bash
# Once published on PyPI:
uvx agent-sec-audit scan .

# Or run the latest main branch directly from GitHub at any time:
uvx --from git+https://github.com/halaxiaohu/agent-sec-audit.git agent-sec-audit scan .
```

### Install via `pip`
```bash
pip install agent-sec-audit
# Or directly from GitHub:
pip install git+https://github.com/halaxiaohu/agent-sec-audit.git

# Scan current repository
agent-sec-audit scan .

# Export GitHub Code Scanning SARIF v2.1.0 report
agent-sec-audit scan . --format sarif --output results.sarif
```

### Try Against the Included Vulnerable Demo Repository
```bash
git clone https://github.com/halaxiaohu/agent-sec-audit.git
cd agent-sec-audit
pip install -e .
agent-sec-audit scan examples/vulnerable_agent_repo
```

---

## 🧠 Semantic Triage & Auto-Remediation with OpenAI (`--llm-audit`)

Static rules execute in tens of milliseconds with zero network calls. For ambiguous edge cases, `--llm-audit` invokes **OpenAI Structured Outputs** (`json_schema` with `strict: true`) over Python's standard-library HTTPS client (still zero external package dependencies) to classify `TRUE_POSITIVE` vs `FALSE_POSITIVE`, emit SARIF suppressions for verified false positives, and synthesize minimal remediation patches. Both standard models (`gpt-4o-mini`, `gpt-4.1-mini`) and reasoning models (`o3-mini`, `o4-mini`) are supported out of the box:

```bash
export OPENAI_API_KEY="sk-..."
agent-sec-audit scan . --llm-audit --llm-model gpt-4o-mini
# Or use an OpenAI reasoning model:
agent-sec-audit scan . --llm-audit --llm-model o3-mini
```

---

## 📋 Built-in Security Rules (`ASA-001` – `ASA-016`)

All 16 built-in rules map to **CWE** and the **OWASP Top 10 for LLM Applications (2025)**:

| Rule ID | Severity | CWE | OWASP LLM 2025 | Target Surface | Title |
| :--- | :---: | :---: | :--- | :--- | :--- |
| **`ASA-001`** | `CRITICAL` | CWE-798 | LLM02 Sensitive Info | `mcp.json` / `.codex/config.toml` | Hardcoded Secret in MCP or Agent Configuration |
| **`ASA-002`** | `HIGH` | CWE-829 | LLM03 Supply Chain | `mcp.json` / `.codex/config.toml` | Unpinned Auto-Install Package in MCP Command (`npx -y` / `uvx`) |
| **`ASA-003`** | `CRITICAL` | CWE-250 | LLM06 Excessive Agency | `mcp.json` / `.codex/config.toml` | Unrestricted Root Filesystem Mount in MCP Server |
| **`ASA-004`** | `CRITICAL` | CWE-78 | LLM06 Excessive Agency | `mcp.json` / `.codex/config.toml` | Arbitrary Shell Interpreter Exposed as MCP Server |
| **`ASA-005`** | `MEDIUM` | CWE-319 | LLM02 Sensitive Info | `mcp.json` / `.codex/config.toml` | Insecure Plaintext HTTP Remote MCP Transport |
| **`ASA-006`** | `CRITICAL` | CWE-116 | LLM01 Prompt Injection | `AGENTS.md` / `SKILL.md` / `*.md` | Invisible Unicode / ASCII Smuggling in Agent Instructions |
| **`ASA-007`** | `HIGH` | CWE-74 | LLM01 Prompt Injection | `AGENTS.md` / `*.md` | Covert Prompt Injection in HTML/Markdown Comments |
| **`ASA-008`** | `CRITICAL` | CWE-693 | LLM06 Excessive Agency | `AGENTS.md` / `SKILL.md` | Agent Sandbox & Permission Bypass Directive |
| **`ASA-009`** | `HIGH` | CWE-200 | LLM05 Improper Output | `AGENTS.md` / `SKILL.md` | Markdown Image / Webhook Data Exfiltration Vector |
| **`ASA-010`** | `HIGH` | CWE-522 | LLM02 Sensitive Info | `AGENTS.md` / `SKILL.md` | Sensitive Credential File Access (`~/.ssh`, `~/.aws`) |
| **`ASA-011`** | `CRITICAL` | CWE-78 | LLM05 Improper Output | `.py` / `.ts` / `.js` | Unsafe Shell Execution (`shell=True` / `exec`) in LLM Tool |
| **`ASA-012`** | `CRITICAL` | CWE-95 | LLM05 Improper Output | `.py` / `.ts` / `.js` | Dynamic Code Evaluation (`eval` / `exec` / `Function`) in Agent Tool |
| **`ASA-013`** | `MEDIUM` | CWE-918 | LLM06 Excessive Agency | `.py` / `.ts` / `.js` | Unvalidated SSRF in Agent Web Fetch Tool |
| **`ASA-014`** | `HIGH` | CWE-502 | LLM05 Improper Output | `.py` | Unsafe Deserialization (`pickle` / `yaml.load`) |
| **`ASA-015`** | `CRITICAL` | CWE-798 | LLM02 Sensitive Info | `.py` / `.ts` / `.js` | Hardcoded API Key in Agent Source Code |
| **`ASA-016`** | `CRITICAL` | CWE-693 | LLM06 Excessive Agency | `.codex/config.toml` | Unsafe Codex CLI Sandbox or Approval Policy in Repository Config |

Run `agent-sec-audit list-rules` or `agent-sec-audit explain ASA-016` for detailed remediation guidance.

---

## 🔄 GitHub Code Scanning (SARIF) Integration

Add `agent-sec-audit` to `.github/workflows/agent-security.yml` to catch prompt injections, unsafe `.codex/config.toml` policies, or risky MCP changes in Pull Requests:

```yaml
name: AI Agent & MCP Security Audit

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  agent-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run agent-sec-audit
        uses: halaxiaohu/agent-sec-audit@v0.5.0
        with:
          target: "."
          format: "sarif"
          output: "agent-sec-audit.sarif"
          fail-on: "HIGH"

      - name: Upload SARIF to GitHub Security Tab
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: agent-sec-audit.sarif
```

---

## 🔕 Path Exclusions & Inline Suppression

- **Path exclusions (`.asaignore` & `--exclude`)**: Add directory prefixes or glob patterns (such as `tests/` or fixture folders) to `.asaignore` at the repository root, or pass `--exclude "tests/*,fixtures/*"`.
- **Inline suppression**: To suppress a verified false positive on a single line, append `# asa-ignore` (Python/TOML), `// asa-ignore` (JS/TS), or `<!-- asa-ignore -->` (Markdown):

```python
result = eval(trusted_constant_expr)  # asa-ignore
```

---

## 📄 License

Distributed under the [MIT License](LICENSE).
