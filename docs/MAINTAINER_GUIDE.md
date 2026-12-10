# Maintainer and pilot guide

Use this guide to run a first local check, review findings, and record what was verified. The example below uses a synthetic fixture. It does not demonstrate production coverage or third-party adoption.

## Run a local smoke test

Start from a released version or a checkout of a release tag. Record the version and commit before comparing results. The current package requires Python 3.9 or newer. For a source checkout with the build requirements already installed, this command installs the local package without fetching build dependencies:

```bash
python -m pip install --no-build-isolation --no-deps -e .
agent-sec-audit --version
```

From a scratch directory, create a fixture containing one plain Markdown file:

```bash
python -c "from pathlib import Path; p = Path('pilot-fixture'); p.mkdir(); (p / 'AGENTS.md').write_text('# Project notes\n\nKeep documentation concise and run the normal test suite before a release.\n', encoding='utf-8')"
agent-sec-audit scan pilot-fixture --format json --fail-on NONE
agent-sec-audit scan pilot-fixture --format sarif --output pilot-results.sarif --fail-on NONE
```

Create the fixture in a fresh scratch directory so it does not overwrite an existing file. Keep the first run limited to local static checks and omit optional network-backed modes. Check the report for the number of files scanned and the findings; the `NONE` threshold makes this an observational run, so an exit code of zero alone is not evidence that no findings exist. A clean fixture checks that the scan and reports work, not that another repository is secure.

## Triage findings before changing thresholds

1. Record the rule ID, version, file type, and why the result looks correct or incorrect. Use `agent-sec-audit explain RULE_ID` to look up the rule, substituting the actual ID.
2. For a benign false positive or non-security defect, use the [issue tracker](https://github.com/halaxiaohu/agent-sec-audit/issues). Include a sanitized sample. Do not include credentials, private paths, or confidential code.
3. For a security defect, follow the [private reporting instructions](../SECURITY.md). Keep security-sensitive details out of public issues, report files, and commit messages.
4. If a verified false positive needs a suppression, keep it as narrow as possible and record the reason. Review suppressions again when affected files change.

## Keep a maintenance record

Use the [contributing guide](../CONTRIBUTING.md) for the repository's checks. Record the actual commands, platform and Python version, outcomes, and any failures that were not investigated. Link the relevant pull request or check run. Update the [changelog](../CHANGELOG.md) when a change affects users, and link the [release](https://github.com/halaxiaohu/agent-sec-audit/releases) when it is published.

## Record a pilot

| Field | What to record |
| --- | --- |
| Relationship | Maintainer-run, contributor-run, or independently run |
| Scope | Repository or synthetic fixture, commit, and file types included |
| Reproduction | Tool version, Python and OS, baseline command, report format |
| Outcome | Files scanned, findings reviewed, false positives, follow-up issues |
| Limits | What was not tested and whether results can be shared |

Call a run on this repository or on synthetic fixtures a maintainer-run or contributor-run pilot, as applicable. List independent use separately, and only when it is verifiable and shareable.
