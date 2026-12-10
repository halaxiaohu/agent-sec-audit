# Maintainer and pilot guide

Use this guide to run a reproducible local check, review findings for false positives, and record pilot evaluations honestly. Synthetic fixture runs verify tool behavior; they do not demonstrate third-party adoption.

## Run a local smoke test

Start from a tagged release or record the exact commit SHA before comparing outputs. `agent-sec-audit` requires Python 3.9 or newer and has zero runtime package dependencies:

```bash
python -m pip install -e .
agent-sec-audit --version
```

Verify that a full dogfood scan on the repository root exits cleanly (using `.asaignore` to skip intentional vulnerable fixtures) and that scanning the vulnerable demo directory produces structured JSON and SARIF v2.1.0 output:

```bash
agent-sec-audit scan . --fail-on LOW
agent-sec-audit scan examples/vulnerable_agent_repo --format json --fail-on NONE
agent-sec-audit scan examples/vulnerable_agent_repo --format sarif --output pilot-results.sarif --fail-on NONE
```

You can also test a clean synthetic fixture in an isolated scratch directory:

```bash
python -c "from pathlib import Path; p = Path('pilot-fixture'); p.mkdir(exist_ok=True); (p / 'AGENTS.md').write_text('# Project notes\n\nRun the unit test suite before opening a pull request.\n', encoding='utf-8')"
agent-sec-audit scan pilot-fixture --format json --fail-on LOW
```

Keep initial smoke runs limited to deterministic static checks (omit `--llm-audit` unless deliberately testing OpenAI Structured Outputs triage).

## Triage findings before changing CI thresholds

1. Inspect the rule documentation with `agent-sec-audit explain RULE_ID` (for example, `agent-sec-audit explain ASA-016`).
2. For a benign false positive or parser defect, file a sanitized report in the [issue tracker](https://github.com/halaxiaohu/agent-sec-audit/issues). Never include live secrets, private repository URLs, or confidential code.
3. For a scanner security vulnerability or active evasion bypass, follow the [private reporting instructions](../SECURITY.md).
4. Prefer fixing overly broad rule patterns over adding broad suppressions. When a narrow inline suppression (`# asa-ignore`, `// asa-ignore`, or `<!-- asa-ignore -->`) is appropriate, document why on the adjacent line.

## Keep a maintenance & pilot record

When evaluating `agent-sec-audit` against real repositories containing `AGENTS.md`, `SKILL.md`, `.codex/config.toml`, or `mcp.json`, record:

| Field | What to record |
| --- | --- |
| Relationship | Maintainer-run pilot, contributor-run pilot, or independent external adoption |
| Scope | Target repository (if public/shareable) or synthetic fixture, commit SHA, and surfaces present |
| Reproduction | `agent-sec-audit` version, Python & OS version, exact CLI flags, report format |
| Outcome | Files scanned, true positives confirmed, false positives identified, and resulting rule fixes or upstream PRs |
| Limits | What was out of scope (e.g., runtime dynamic MCP behavior) and whether artifacts can be shared publicly |

Always label maintainer-run trials explicitly as maintainer-run pilots; list independent adoption separately and only when verifiable.
