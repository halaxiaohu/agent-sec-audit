from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

from agent_sec_audit.models import Finding

SYSTEM_PROMPT = """You are a senior AI Security Engineer auditing findings from `agent-sec-audit`.
Given a static security finding from an AI Coding Agent file (Codex config.toml, MCP config, AGENTS.md/SKILL.md, or tool code),
evaluate whether the finding is a genuine security risk (`TRUE_POSITIVE`) or benign (`FALSE_POSITIVE`).
Return a JSON object matching the requested schema with:
- "verdict": "TRUE_POSITIVE" or "FALSE_POSITIVE"
- "confidence": "HIGH", "MEDIUM", or "LOW"
- "explanation": concise 1-2 sentence contextual risk analysis
- "suggested_patch": concrete one-line or short snippet fix
"""

TRIAGE_RESPONSE_SCHEMA: Dict[str, Any] = {
    "type": "json_schema",
    "json_schema": {
        "name": "security_finding_triage",
        "strict": True,
        "schema": {
            "type": "object",
            "properties": {
                "verdict": {
                    "type": "string",
                    "enum": ["TRUE_POSITIVE", "FALSE_POSITIVE"],
                },
                "confidence": {
                    "type": "string",
                    "enum": ["HIGH", "MEDIUM", "LOW"],
                },
                "explanation": {"type": "string"},
                "suggested_patch": {"type": "string"},
            },
            "required": ["verdict", "confidence", "explanation", "suggested_patch"],
            "additionalProperties": False,
        },
    },
}

REASONING_MODEL_PREFIXES = ("o1", "o3", "o4", "gpt-5")


def is_reasoning_model(model_name: str) -> bool:
    """
    OpenAI reasoning models (o1, o3-mini, o4-mini, gpt-5*) reject sampling parameters
    like `temperature` with HTTP 400.
    """
    normalized = model_name.strip().lower().rsplit("/", 1)[-1]
    return normalized.startswith(REASONING_MODEL_PREFIXES)


def build_chat_completion_payload(
    finding: Finding,
    model: str,
    use_strict_json_schema: bool = True,
) -> Dict[str, Any]:
    user_payload = {
        "rule_id": finding.rule_id,
        "title": finding.title,
        "category": finding.category.value,
        "file_path": finding.file_path,
        "line_number": finding.line_number,
        "snippet": finding.snippet,
        "static_message": finding.message,
    }

    role = "developer" if is_reasoning_model(model) else "system"
    body: Dict[str, Any] = {
        "model": model,
        "response_format": TRIAGE_RESPONSE_SCHEMA if use_strict_json_schema else {"type": "json_object"},
        "messages": [
            {"role": role, "content": SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(user_payload)},
        ],
    }
    if not is_reasoning_model(model):
        body["temperature"] = 0.0
    return body


def _post_completion(endpoint: str, api_key: str, body: Dict[str, Any]) -> Dict[str, Any]:
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:  # asa-ignore
        return json.loads(resp.read().decode("utf-8"))


def audit_findings_with_openai(
    findings: List[Finding],
    api_key: Optional[str] = None,
    model: str = "gpt-4o-mini",
    base_url: Optional[str] = None,
    max_findings: int = 10,
) -> None:
    """
    Enriches up to `max_findings` Finding objects in-place using OpenAI Structured Outputs (`json_schema`).
    Automatically adapts parameters for reasoning models (`o3-mini`, `o4-mini`, `o1`, `gpt-5`) and falls back
    to `json_object` if a custom OpenAI-compatible endpoint does not implement strict JSON Schema.
    """
    resolved_key = api_key or os.environ.get("OPENAI_API_KEY")
    if not resolved_key:
        raise RuntimeError(
            "OPENAI_API_KEY environment variable is required when running with --llm-audit."
        )

    effective_base = (base_url or os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").strip()
    endpoint = f"{effective_base.rstrip('/')}/chat/completions"
    parsed_url = urllib.parse.urlparse(endpoint)
    if parsed_url.scheme not in ("https", "http") or not parsed_url.netloc:
        raise ValueError(f"Invalid OpenAI base URL: {effective_base}")

    use_strict_schema = True

    for finding in findings[:max_findings]:
        body = build_chat_completion_payload(
            finding,
            model=model,
            use_strict_json_schema=use_strict_schema,
        )
        try:
            try:
                resp_data = _post_completion(endpoint, resolved_key, body)
            except urllib.error.HTTPError as http_err:
                if http_err.code == 400 and use_strict_schema:
                    use_strict_schema = False
                    fallback_body = build_chat_completion_payload(
                        finding,
                        model=model,
                        use_strict_json_schema=False,
                    )
                    resp_data = _post_completion(endpoint, resolved_key, fallback_body)
                else:
                    raise

            content = resp_data["choices"][0]["message"]["content"]
            parsed = json.loads(content)
            finding.llm_verdict = str(parsed.get("verdict", "TRUE_POSITIVE"))
            finding.llm_confidence = str(parsed.get("confidence", "MEDIUM"))
            finding.llm_explanation = str(parsed.get("explanation", ""))
            finding.llm_suggested_patch = str(parsed.get("suggested_patch", ""))
        except (urllib.error.URLError, KeyError, IndexError, json.JSONDecodeError, TimeoutError) as exc:
            finding.llm_verdict = "ERROR"
            finding.llm_confidence = None
            finding.llm_explanation = f"OpenAI semantic audit request failed: {exc}"
