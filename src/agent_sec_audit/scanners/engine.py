from __future__ import annotations

import fnmatch
import os
import time
from pathlib import Path
from typing import Iterable, List, Optional, Set

from agent_sec_audit.models import Finding, ScanResult
from agent_sec_audit.scanners.code_scanner import scan_python_code_file
from agent_sec_audit.scanners.codex_toml_scanner import scan_codex_toml_file
from agent_sec_audit.scanners.markdown_scanner import (
    AGENT_INSTRUCTION_FILENAMES,
    scan_markdown_or_instruction_file,
)
from agent_sec_audit.scanners.mcp_scanner import scan_mcp_config_file

DEFAULT_IGNORED_DIRS: Set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "dist",
    "build",
    ".egg-info",
}

MCP_CONFIG_FILENAMES: Set[str] = {
    "mcp.json",
    ".mcp.json",
    "mcp_config.json",
    "claude_desktop_config.json",
    "cline_mcp_settings.json",
    "roo_mcp_settings.json",
}

CODE_EXTENSIONS: Set[str] = {".py", ".ts", ".js", ".mjs", ".cjs"}


def _is_mcp_json_file(path: Path) -> bool:
    name_lower = path.name.lower()
    if name_lower in MCP_CONFIG_FILENAMES:
        return True
    if path.suffix.lower() == ".json" and "mcp" in name_lower:
        return True
    return False


def _is_codex_toml_file(path: Path) -> bool:
    name_lower = path.name.lower()
    if name_lower in ("codex.toml", ".codex.toml"):
        return True
    if name_lower == "config.toml":
        parent_names = {p.lower() for p in path.parts[:-1]}
        if ".codex" in parent_names or "codex" in parent_names:
            return True
    return False


def _is_instruction_or_markdown_file(path: Path) -> bool:
    name_lower = path.name.lower()
    if name_lower in AGENT_INSTRUCTION_FILENAMES:
        return True
    if path.suffix.lower() in (".md", ".mdc", ".prompt"):
        return True
    return False


def load_ignore_patterns(root: Path) -> List[str]:
    """
    Loads `.asaignore` glob/prefix patterns from `root` if present.
    """
    ignore_file = root / ".asaignore"
    if not ignore_file.is_file():
        return []
    patterns: List[str] = []
    try:
        for raw_line in ignore_file.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            patterns.append(stripped.replace("\\", "/"))
    except OSError:
        pass
    return patterns


def _matches_exclude_patterns(rel_posix: str, patterns: List[str]) -> bool:
    for pat in patterns:
        norm = pat.strip("/")
        if not norm:
            continue
        if rel_posix == norm or rel_posix.startswith(norm + "/"):
            return True
        if fnmatch.fnmatch(rel_posix, pat) or fnmatch.fnmatch(rel_posix, norm):
            return True
        if fnmatch.fnmatch(Path(rel_posix).name, pat):
            return True
    return False


def iter_target_files(
    root: Path,
    extra_ignore_dirs: Optional[Iterable[str]] = None,
    exclude_patterns: Optional[Iterable[str]] = None,
    respect_asaignore: bool = True,
) -> Iterable[Path]:
    if root.is_file():
        yield root
        return

    ignored_dirs = set(DEFAULT_IGNORED_DIRS)
    if extra_ignore_dirs:
        ignored_dirs.update(extra_ignore_dirs)

    patterns: List[str] = []
    if respect_asaignore:
        patterns.extend(load_ignore_patterns(root))
    if exclude_patterns:
        patterns.extend(p.replace("\\", "/") for p in exclude_patterns if p.strip())

    root_resolved = root.resolve()

    for dirpath, dirnames, filenames in os.walk(root):
        kept_dirs: List[str] = []
        for d in dirnames:
            if d in ignored_dirs or d.endswith(".egg-info"):
                continue
            candidate_dir = (Path(dirpath) / d).resolve()
            try:
                rel_dir = candidate_dir.relative_to(root_resolved).as_posix()
            except ValueError:
                rel_dir = d
            if patterns and _matches_exclude_patterns(rel_dir, patterns):
                continue
            kept_dirs.append(d)
        dirnames[:] = sorted(kept_dirs)

        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            try:
                rel_file = fpath.resolve().relative_to(root_resolved).as_posix()
            except ValueError:
                rel_file = fname
            if patterns and _matches_exclude_patterns(rel_file, patterns):
                continue

            if (
                _is_codex_toml_file(fpath)
                or _is_mcp_json_file(fpath)
                or _is_instruction_or_markdown_file(fpath)
                or fpath.suffix.lower() in CODE_EXTENSIONS
            ):
                yield fpath


def scan_path(
    target: Path,
    disabled_rules: Optional[Set[str]] = None,
    extra_ignore_dirs: Optional[Iterable[str]] = None,
    exclude_patterns: Optional[Iterable[str]] = None,
    respect_asaignore: bool = True,
    treat_all_markdown_as_instructions: bool = False,
) -> ScanResult:
    start_time = time.perf_counter()
    disabled = {r.upper() for r in (disabled_rules or set())}
    findings: List[Finding] = []
    files_scanned = 0

    for file_path in iter_target_files(
        target,
        extra_ignore_dirs=extra_ignore_dirs,
        exclude_patterns=exclude_patterns,
        respect_asaignore=respect_asaignore,
    ):
        files_scanned += 1
        file_findings: List[Finding] = []

        if _is_codex_toml_file(file_path):
            file_findings.extend(scan_codex_toml_file(file_path))
        elif _is_mcp_json_file(file_path):
            file_findings.extend(scan_mcp_config_file(file_path))
        elif _is_instruction_or_markdown_file(file_path):
            file_findings.extend(
                scan_markdown_or_instruction_file(
                    file_path,
                    treat_all_markdown_as_instructions=treat_all_markdown_as_instructions,
                )
            )
        elif file_path.suffix.lower() in CODE_EXTENSIONS:
            file_findings.extend(scan_python_code_file(file_path))

        for f in file_findings:
            if f.rule_id.upper() not in disabled:
                findings.append(f)

    findings.sort(key=lambda x: (-x.severity.rank, x.file_path, x.line_number))
    elapsed_ms = (time.perf_counter() - start_time) * 1000.0

    return ScanResult(
        target_path=str(target),
        files_scanned=files_scanned,
        findings=findings,
        duration_ms=round(elapsed_ms, 2),
    )
