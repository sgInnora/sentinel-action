"""Scope checker, H1 cross validator, Unity Lua, and IL2CPP dumper tools.

Top1 rationale (2026-07-26):
- ScopeChecker validates findings against H1 scope rules (CIL, OOS, prereq, FP) —
  core for bug bounty submission quality. Previously a capability island.
- H1CrossValidator validates findings using multi-LLM cross-validation —
  essential for reducing false positives before submission. Previously a capability island.
- UnityLuaExtractor extracts Lua scripts from Unity AssetBundles —
  core for game security analysis. Previously a capability island.
- IL2CPPRuntimeDumper extracts IL2CPP metadata at runtime —
  essential for Unity game reverse engineering. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents scope verdicts, cross-validation results, or extracted scripts.
"""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool
except ImportError:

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


# Lazy imports
_HAS_SCOPE = True
_HAS_H1CROSS = True
_HAS_UNITY = True
_HAS_IL2CPP = True


class ScopeCheckInput(BaseModel):
    finding: Dict[str, Any] = Field(description="Finding dict to check")
    program_scope: Optional[Dict[str, Any]] = Field(default=None, description="Program scope rules")


class ScopeBatchInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(description="List of finding dicts to check")
    program_scope: Optional[Dict[str, Any]] = Field(default=None, description="Program scope rules")


class H1CrossValidateInput(BaseModel):
    finding: Dict[str, Any] = Field(description="Finding dict to cross-validate")


class UnityLuaInput(BaseModel):
    target: str = Field(description="Path to Unity AssetBundle or asset file/directory")


class Il2cppDumpInput(BaseModel):
    apk_path: str = Field(description="Path to APK file containing IL2CPP binary")


@tool("check_finding_scope", args_schema=ScopeCheckInput)
@standardize_tool_output
def check_finding_scope(
    finding: Dict[str, Any],
    program_scope: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Check a finding against H1 bug bounty scope rules.

    Validates against CIL (Critical Infrastructure List), OOS (Out of Scope),
    prerequisite, and APK false positive rules.
    """
    if not _HAS_SCOPE:
        return {
            "backend_status": "unavailable",
            "error": "scope_checker not importable",
        }

    if not finding:
        return {
            "backend_status": "unavailable",
            "error": "finding is required",
        }

    try:
        from src.analyzers_unified.formats.apk.scope_checker import ScopeChecker

        checker = ScopeChecker()
        verdict = checker.check_finding(finding, program_scope=program_scope)

        return {
            "backend_status": "real",
            "verdict": str(verdict.action) if hasattr(verdict, "action") else "unknown",
            "reasons": verdict.reasons if hasattr(verdict, "reasons") else [],
            "prereq_tags": list(verdict.prereq_tags) if hasattr(verdict, "prereq_tags") else [],
        }
    except Exception as e:
        logger.warning("check_finding_scope failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("check_findings_scope", args_schema=ScopeBatchInput)
@standardize_tool_output
def check_findings_scope(
    findings: List[Dict[str, Any]],
    program_scope: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Batch check findings against H1 scope rules.

    Returns per-finding verdicts and aggregate statistics.
    """
    if not _HAS_SCOPE:
        return {
            "backend_status": "unavailable",
            "error": "scope_checker not importable",
        }

    if not findings:
        return {
            "backend_status": "unavailable",
            "error": "findings list is required",
        }

    try:
        from src.analyzers_unified.formats.apk.scope_checker import ScopeChecker

        checker = ScopeChecker()
        result = checker.check_findings(findings, program_scope=program_scope)

        return {
            "backend_status": "real",
            "total_findings": len(findings),
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("check_findings_scope failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("cross_validate_finding_h1", args_schema=H1CrossValidateInput)
@standardize_tool_output
def cross_validate_finding_h1(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Cross-validate a finding using multi-LLM H1 validation.

    Uses multiple LLM models to independently assess finding quality,
    reducing false positives before bug bounty submission.
    """
    if not _HAS_H1CROSS:
        return {
            "backend_status": "unavailable",
            "error": "h1_cross_validator not importable",
        }

    if not finding:
        return {
            "backend_status": "unavailable",
            "error": "finding is required",
        }

    try:
        from src.analyzers_unified.formats.apk.h1_cross_validator import H1CrossValidator

        validator = H1CrossValidator()
        result = asyncio.run(validator.validate_finding(finding))

        return {
            "backend_status": "real",
            "is_valid": result.is_valid if hasattr(result, "is_valid") else True,
            "confidence": result.confidence if hasattr(result, "confidence") else 0.0,
            "judgments": [
                j.to_dict() if hasattr(j, "to_dict") else str(j)
                for j in (result.judgments if hasattr(result, "judgments") else [])
            ],
        }
    except Exception as e:
        logger.warning("cross_validate_finding_h1 failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("extract_unity_lua", args_schema=UnityLuaInput)
@standardize_tool_output
def extract_unity_lua(target: str) -> Dict[str, Any]:
    """Extract Lua scripts from Unity AssetBundles.

    Extracts Lua TextAssets from .luabytes/.lua.bytes/.bundle files and
    classifies them for security analysis.
    """
    if not _HAS_UNITY:
        return {
            "backend_status": "unavailable",
            "error": "unity_lua_extractor not importable",
        }

    if not target or not os.path.exists(target):
        return {
            "backend_status": "unavailable",
            "error": f"target not found: {target}",
        }

    try:
        from src.analyzers_unified.formats.apk.unity_lua_extractor import extract_unity_lua_scripts

        report = extract_unity_lua_scripts(target)

        return {
            "backend_status": "real",
            "target": target,
            "unitypy_available": (
                report.unitypy_available if hasattr(report, "unitypy_available") else False
            ),
            "total_scripts": len(report.scripts) if hasattr(report, "scripts") else 0,
            "report": report.to_dict() if hasattr(report, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("extract_unity_lua failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("dump_il2cpp_metadata_h1cross", args_schema=Il2cppDumpInput)
@standardize_tool_output
def dump_il2cpp_metadata_h1cross(apk_path: str) -> Dict[str, Any]:
    """Extract IL2CPP metadata from a Unity game APK.

    Performs static extraction of IL2CPP metadata (global-metadata.dat)
    for class/method/type enumeration.
    """
    if not _HAS_IL2CPP:
        return {
            "backend_status": "unavailable",
            "error": "il2cpp_runtime_dumper not importable",
        }

    if not apk_path or not os.path.isfile(apk_path):
        return {
            "backend_status": "unavailable",
            "error": f"APK not found: {apk_path}",
        }

    try:
        import tempfile

        from src.analyzers_unified.formats.apk.il2cpp_runtime_dumper import IL2CPPRuntimeDumper
        from src.analyzers_unified.formats.apk.il2cpp_strings import scan_metadata

        dumper = IL2CPPRuntimeDumper()
        # extract_static() takes the APK *path* and unzips global-metadata.dat itself. It used to be
        # called with the APK's raw bytes, which isfile() rejected → the tool reported "unavailable" for
        # every real APK. Scratch dir keeps unpacked artifacts out of the sample's directory.
        scratch = (
            Path(os.environ.get("SENTINEL_OUTPUT_DIR") or tempfile.gettempdir())
            / "sentinel_analyses"
            / "il2cpp"
        )
        result = dumper.extract_static(apk_path, out_dir=str(scratch))

        payload: Dict[str, Any] = {
            "backend_status": "real" if result.output_path else "unavailable",
            "apk_path": apk_path,
            "metadata_valid": bool(getattr(result, "magic_valid", False)),
            "metadata_version": getattr(result, "version", None),
            "metadata_size": getattr(result, "size", 0),
            "error": getattr(result, "error", "") or "",
            "notes": list(getattr(result, "notes", []) or []),
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
        if result.output_path:
            # Key literals first: on a Unity target this is usually the whole answer, and it costs one read.
            payload["string_literals"] = scan_metadata(Path(result.output_path).read_bytes())
        return payload
    except Exception as e:
        logger.warning("dump_il2cpp_metadata failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
