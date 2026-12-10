from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from agent_sec_audit.models import Finding
from agent_sec_audit.scanners.mcp_scanner import (
    audit_mcp_server_entry,
    find_line_number,
    make_config_finding,
)

try:
    import tomllib as _stdlib_tomllib  # Python 3.11+
except ImportError:  # pragma: no cover - used on Python 3.9 and 3.10
    _stdlib_tomllib = None  # type: ignore[assignment]

UNSAFE_SANDBOX_MODES = {"danger-full-access"}
UNSAFE_APPROVAL_POLICIES = {"never"}


def _strip_toml_comment(raw: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(raw):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return raw[:idx].strip()
    return raw.strip()


def _parse_toml_value(val_str: str) -> Any:
    text = val_str.strip()
    if not text:
        return ""
    if text.lower() == "true":
        return True
    if text.lower() == "false":
        return False
    if (text.startswith('"') and text.endswith('"')) or (text.startswith("'") and text.endswith("'")):
        try:
            return ast.literal_eval(text)
        except (ValueError, SyntaxError):
            return text[1:-1]
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        try:
            parsed_list = ast.literal_eval(text)
            if isinstance(parsed_list, list):
                return parsed_list
        except (ValueError, SyntaxError):
            pass
        return [_parse_toml_value(part) for part in inner.split(",") if part.strip()]
    if text.startswith("{") and text.endswith("}"):
        inner = text[1:-1].strip()
        result: Dict[str, Any] = {}
        if not inner:
            return result
        for pair in inner.split(","):
            if "=" in pair:
                k, v = pair.split("=", 1)
                result[k.strip().strip("\"'")] = _parse_toml_value(v)
        return result
    try:
        return int(text)
    except ValueError:
        return text


def _split_section_path(header: str) -> List[str]:
    parts: List[str] = []
    for token in re.findall(r'"[^"]+"|\'[^\']+\'|[^.]+', header):
        cleaned = token.strip().strip("\"'")
        if cleaned:
            parts.append(cleaned)
    return parts


def _parse_toml_fallback(raw_text: str) -> Dict[str, Any]:
    """
    Lightweight zero-dependency TOML parser fallback for Python 3.9/3.10 covering
    Codex CLI config.toml constructs (tables, nested tables, arrays, inline tables, strings, bools).
    """
    root: Dict[str, Any] = {}
    current_table: Dict[str, Any] = root
    pending_key: Optional[str] = None
    pending_buf: List[str] = []

    for raw_line in raw_text.splitlines():
        cleaned = _strip_toml_comment(raw_line)
        if not cleaned:
            continue

        if pending_key is not None:
            pending_buf.append(cleaned)
            joined = " ".join(pending_buf)
            if joined.count("[") <= joined.count("]"):
                current_table[pending_key] = _parse_toml_value(joined)
                pending_key = None
                pending_buf = []
            continue

        if cleaned.startswith("[") and cleaned.endswith("]") and not cleaned.startswith("[["):
            section_expr = cleaned[1:-1].strip()
            current_table = root
            for part in _split_section_path(section_expr):
                nxt = current_table.setdefault(part, {})
                if not isinstance(nxt, dict):
                    nxt = {}
                    current_table[part] = nxt
                current_table = nxt
            continue

        if "=" in cleaned:
            key_raw, val_raw = cleaned.split("=", 1)
            key = key_raw.strip().strip("\"'")
            val_str = val_raw.strip()
            if val_str.startswith("[") and val_str.count("[") > val_str.count("]"):
                pending_key = key
                pending_buf = [val_str]
            else:
                current_table[key] = _parse_toml_value(val_str)

    return root


def load_toml_document(raw_text: str) -> Optional[Dict[str, Any]]:
    if _stdlib_tomllib is not None:
        try:
            parsed = _stdlib_tomllib.loads(raw_text)
            return parsed if isinstance(parsed, dict) else None
        except Exception:
            return None
    try:
        return _parse_toml_fallback(raw_text)
    except Exception:
        return None


def _check_codex_execution_policy(
    scope_label: str,
    table: Dict[str, Any],
    file_str: str,
    lines: List[str],
) -> List[Finding]:
    findings: List[Finding] = []

    def _not_suppressed(needle: str) -> bool:
        line_no = find_line_number(lines, needle)
        if 1 <= line_no <= len(lines):
            return "asa-ignore" not in lines[line_no - 1]
        return True

    sandbox_mode = table.get("sandbox_mode")
    if isinstance(sandbox_mode, str) and sandbox_mode.strip().lower() in UNSAFE_SANDBOX_MODES:
        if _not_suppressed(sandbox_mode):
            findings.append(
                make_config_finding(
                    "ASA-016",
                    file_str,
                    lines,
                    sandbox_mode,
                    f"Codex configuration ({scope_label}) sets `sandbox_mode = \"{sandbox_mode}\"`, disabling host filesystem and network sandboxing.",
                )
            )

    approval_policy = table.get("approval_policy")
    if isinstance(approval_policy, str) and approval_policy.strip().lower() in UNSAFE_APPROVAL_POLICIES:
        if _not_suppressed("approval_policy"):
            findings.append(
                make_config_finding(
                    "ASA-016",
                    file_str,
                    lines,
                    "approval_policy",
                    f"Codex configuration ({scope_label}) sets `approval_policy = \"{approval_policy}\"`, allowing silent execution without user confirmation.",
                )
            )

    return findings


def scan_codex_toml_file(path: Path) -> List[Finding]:
    """
    Scans OpenAI Codex CLI configuration files (`.codex/config.toml` or `codex.toml`)
    for unsafe sandbox/approval policies (`ASA-016`) and insecure `[mcp_servers.*]` definitions (`ASA-001`..`ASA-005`).
    """
    findings: List[Finding] = []
    try:
        raw_text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings

    lines = raw_text.splitlines()
    file_str = str(path)
    data = load_toml_document(raw_text)
    if not isinstance(data, dict):
        return findings

    # 1. Top-level Codex execution policy checks
    findings.extend(_check_codex_execution_policy("root", data, file_str, lines))

    # 2. Profile-scoped Codex execution policy checks ([profiles.<name>])
    profiles = data.get("profiles")
    if isinstance(profiles, dict):
        for profile_name, profile_cfg in profiles.items():
            if isinstance(profile_cfg, dict):
                findings.extend(
                    _check_codex_execution_policy(f"profile '{profile_name}'", profile_cfg, file_str, lines)
                )
                prof_mcp = profile_cfg.get("mcp_servers")
                if isinstance(prof_mcp, dict):
                    for srv_name, srv_cfg in prof_mcp.items():
                        if isinstance(srv_cfg, dict):
                            findings.extend(
                                audit_mcp_server_entry(f"{profile_name}.{srv_name}", srv_cfg, file_str, lines)
                            )

    # 3. Top-level [mcp_servers.<name>] definitions
    mcp_servers = data.get("mcp_servers")
    if isinstance(mcp_servers, dict):
        for server_name, cfg in mcp_servers.items():
            if isinstance(cfg, dict):
                findings.extend(audit_mcp_server_entry(str(server_name), cfg, file_str, lines))

    return findings
