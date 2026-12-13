#!/usr/bin/env python3
"""
SAST source scan tools — wire Phase-24 SASTEngine into tool_registry/full_scan.

Background:
- sast_engine.py already implements AST/taint rules for Python/Java/JS/Go.
- tool_registry only auto-discovers tools_*.py @tool functions, so the engine was
  previously a capability island (exists, tested, but never mass-scanned).
- This wrapper makes SAST reachable from sentinel_full_scan mass_scan stage
  (apk_path-only signature) and from direct source/directory scans.

Honesty:
- backend_status=real when findings or clean scan complete.
- mode=ast when tree-sitter language packs parse; mode=regex_fallback otherwise.
- Never invent findings beyond engine output.
"""

from __future__ import annotations

import logging
import os
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(
        name: Optional[Any] = None, *, args_schema: Optional[Any] = None
    ):  # type -> Any: ignore[misc]
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


# Extensions scanned from APK workspace / source trees.
_SOURCE_EXTS = {".py", ".java", ".js", ".jsx", ".mjs", ".ts", ".tsx", ".go", ".kt", ".kts"}
# c171: APK 扫描文件数上限扩容（默认 200 → 10000，env flag SENTINEL_APK_SCAN_MAX_FILES 可覆盖）
_MAX_FILES = int(os.environ.get("SENTINEL_APK_SCAN_MAX_FILES", "10000"))
_MAX_FILE_BYTES = 512 * 1024


class ScanApkSourceSastInput(BaseModel):
    apk_path: str = Field(
        description="APK path; SAST scans decompiled/workspace sources if present"
    )
    max_files: int = Field(default=_MAX_FILES, description="Max source files to scan")


class ScanSourcePathSastInput(BaseModel):
    source_path: str = Field(description="Source file or directory to SAST-scan")
    language: Optional[str] = Field(default=None, description="Optional language override")
    max_files: int = Field(
        default=_MAX_FILES, description="Max source files when path is a directory"
    )


def _finding_to_dict(finding: Any) -> Dict[str, Any]:
    if hasattr(finding, "to_dict"):
        d = finding.to_dict()
    else:
        d = {
            "rule_id": getattr(finding, "rule_id", ""),
            "message": getattr(finding, "message", str(finding)),
            "severity": str(getattr(getattr(finding, "severity", None), "value", "medium")),
        }
    # Normalize for full_scan extractors: severity + cwe + file:line evidence.
    loc = d.get("location") or {}
    file_path = loc.get("file", "") if isinstance(loc, dict) else ""
    line = loc.get("line", 0) if isinstance(loc, dict) else 0
    cwe_list = d.get("cwe") or []
    cwe = cwe_list[0] if isinstance(cwe_list, list) and cwe_list else ""
    sev = d.get("severity", "medium")
    if hasattr(sev, "value"):
        sev = sev.value
    return {
        **d,
        "title": d.get("rule_name") or d.get("rule_id") or "SAST finding",
        "severity": str(sev).lower(),
        "cwe": cwe,
        "cwe_id": cwe,
        "file_path": file_path,
        "line": line,
        "evidence": f"{file_path}:{line}" if file_path else d.get("message", ""),
    }


def _scan_path(path: Path, language: Optional[str], max_files: int) -> Dict[str, Any]:
    from src.analyzers_unified.ai.agentic_workflow.sast_engine import (
        Language,
        create_engine,
        detect_language,
    )

    engine = create_engine()
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    files_scanned = 0
    mode = "ast"
    used_fallback = False

    def _consume_result(result: Any) -> None:
        nonlocal files_scanned, used_fallback
        files_scanned += int(getattr(result, "files_scanned", 0) or 0)
        for err in getattr(result, "errors", []) or []:
            errors.append(str(err))
            if "using_regex_fallback" in str(err):
                used_fallback = True
        for f in getattr(result, "findings", []) or []:
            findings.append(_finding_to_dict(f))

    if path.is_file():
        lang = None
        if language:
            try:
                lang = Language(language)
            except Exception:
                lang = detect_language(path)
        result = engine.scan_file(path, language=lang)
        _consume_result(result)
    elif path.is_dir():
        count = 0
        for fpath in sorted(path.rglob("*")):
            if not fpath.is_file():
                continue
            if fpath.suffix.lower() not in _SOURCE_EXTS:
                continue
            if any(
                part in {"node_modules", ".git", "__pycache__", "venv", ".venv", "build", "dist"}
                for part in fpath.parts
            ):
                continue
            try:
                if fpath.stat().st_size > _MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            lang = None
            if language:
                try:
                    lang = Language(language)
                except Exception:
                    lang = None
            result = engine.scan_file(fpath, language=lang)
            _consume_result(result)
            count += 1
            if count >= max_files:
                errors.append(f"max_files_reached:{max_files}")
                break
    else:
        return {
            "success": False,
            "error": f"Path not found: {path}",
            "backend_status": "unavailable",
            "findings": [],
        }

    if used_fallback:
        mode = "regex_fallback"

    # Dedup by fingerprint/title+file+line
    seen = set()
    unique = []
    for f in findings:
        key = (
            f.get("fingerprint")
            or f"{f.get('rule_id')}:{f.get('file_path')}:{f.get('line')}:{f.get('message')}"
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)

    return {
        "success": True,
        "backend_status": "real",
        "mode": mode,
        "files_scanned": files_scanned,
        "findings_count": len(unique),
        "findings": unique,
        "errors": errors[:20],
        "supported_languages": [getattr(x, "value", str(x)) for x in engine.supported_languages],
    }


def _candidate_source_roots(apk_path: str) -> List[Path]:
    roots: List[Path] = []
    try:
        from src.analyzers_unified.ai.agentic_workflow.tools_shared import SharedWorkspace

        ws = SharedWorkspace.get_workspace(apk_path)
        if ws:
            roots.append(Path(ws))
            apktool = Path(ws) / "_apktool_decoded"
            if apktool.is_dir():
                roots.append(apktool)
            # common decompiler output dirs if present
            for name in ("jadx_out", "decompiled", "sources", "java_src", "smali"):
                p = Path(ws) / name
                if p.is_dir():
                    roots.append(p)
    except Exception as e:
        logger.debug("workspace resolve failed: %s", e)

    # Always allow scanning embedded text-ish assets from the APK itself as last resort
    # by extracting only .java/.js/.py/.kt entries into a temp sibling if no workspace sources.
    return roots


@tool("scan_apk_source_sast", args_schema=ScanApkSourceSastInput)
@standardize_tool_output
def scan_apk_source_sast(apk_path: str, max_files: int = _MAX_FILES) -> Dict[str, Any]:
    """SAST-scan source artifacts associated with an APK (workspace / decompiled sources).

    mass_scan compatible (apk_path only). Uses Phase-24 SASTEngine with AST when
    tree-sitter language packs are available, otherwise deterministic regex fallback.
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {
            "success": False,
            "error": f"APK not found: {apk_path}",
            "backend_status": "unavailable",
            "findings": [],
        }

    roots = _candidate_source_roots(apk_path)
    # Prefer roots that actually contain source files.
    chosen: Optional[Path] = None
    for root in roots:
        for f in root.rglob("*"):
            if f.is_file() and f.suffix.lower() in _SOURCE_EXTS:
                chosen = root
                break
        if chosen is not None:
            break

    if chosen is None:
        # Fallback: scan embedded text sources inside the APK zip (rare but real for hybrid apps)
        embedded_hits = 0
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                for name in zf.namelist():
                    if Path(name).suffix.lower() in _SOURCE_EXTS:
                        embedded_hits += 1
                        if embedded_hits >= 3:
                            break
        except Exception:
            embedded_hits = 0
        if embedded_hits == 0:
            return {
                "success": True,
                "backend_status": "real",
                "mode": "no_source",
                "files_scanned": 0,
                "findings_count": 0,
                "findings": [],
                "errors": ["no_decompiled_or_embedded_source_found"],
                "apk_path": apk_path,
            }
        # Extract only source-like members into workspace and scan.
        try:
            from src.analyzers_unified.ai.agentic_workflow.tools_shared import SharedWorkspace

            ws = Path(SharedWorkspace.get_workspace(apk_path)) / "_embedded_sources"
            ws.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(apk_path, "r") as zf:
                n = 0
                for name in zf.namelist():
                    if Path(name).suffix.lower() not in _SOURCE_EXTS:
                        continue
                    # path containment
                    target = (ws / name).resolve()
                    if not str(target).startswith(str(ws.resolve())):
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(zf.read(name)[:_MAX_FILE_BYTES])
                    n += 1
                    if n >= max_files:
                        break
            chosen = ws
        except Exception as e:
            return {
                "success": False,
                "error": f"embedded source extract failed: {e}",
                "backend_status": "unavailable",
                "findings": [],
            }

    out = _scan_path(chosen, language=None, max_files=max_files)
    out["apk_path"] = apk_path
    out["source_root"] = str(chosen)
    return out


@tool("scan_source_path_sast", args_schema=ScanSourcePathSastInput)
@standardize_tool_output
def scan_source_path_sast(
    source_path: str,
    language: Optional[str] = None,
    max_files: int = _MAX_FILES,
) -> Dict[str, Any]:
    """SAST-scan a source file or directory with Phase-24 SASTEngine."""
    if not source_path:
        return {
            "success": False,
            "error": "source_path required",
            "backend_status": "unavailable",
            "findings": [],
        }
    path = Path(source_path)
    out = _scan_path(path, language=language, max_files=max_files)
    out["source_path"] = source_path
    return out
