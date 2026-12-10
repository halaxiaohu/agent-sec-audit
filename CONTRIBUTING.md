# Contributing to `agent-sec-audit`

Thank you for helping secure the AI Coding Agent, Codex, and Model Context Protocol (MCP) ecosystem!

By participating in this project, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).

## How to Contribute

### 1. Reporting False Positives or Proposing Rules
- Found a benign file or pattern flagged as a false positive? Open a [Bug or False Positive Report](https://github.com/halaxiaohu/agent-sec-audit/issues/new/choose) with a sanitized reproduction snippet.
- Proposing a new rule? Open a [New Security Rule Proposal](https://github.com/halaxiaohu/agent-sec-audit/issues/new/choose) including both a vulnerable payload and a safe counter-example.
- Discovered an active security vulnerability or scanner evasion technique? Follow our private disclosure process in [SECURITY.md](SECURITY.md).

### 2. Local Development Setup
```bash
git clone https://github.com/halaxiaohu/agent-sec-audit.git
cd agent-sec-audit
pip install -e ".[dev]"
```

### 3. Running Tests, Linting & Self-Audit
Before opening a Pull Request, ensure all checks pass cleanly:
```bash
ruff check src tests
python -m unittest discover -s tests -v
agent-sec-audit scan . --fail-on LOW
```
