## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of Change

- [ ] New or updated security detection rule (`ASA-XXX`)
- [ ] False-positive reduction / parser accuracy fix
- [ ] CLI, SARIF reporter, or GitHub Action update
- [ ] Documentation / pilot verification record

## Verification Checklist

- [ ] Added both positive (vulnerable) and negative (benign/safe) unit tests in `tests/test_scanners.py`
- [ ] `python -m unittest discover -s tests -v` passes locally
- [ ] `agent-sec-audit scan . --fail-on LOW` reports 0 findings on the repository root
- [ ] `ruff check src tests` passes with 0 lint errors
