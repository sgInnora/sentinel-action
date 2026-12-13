"""PE manifest, WinAPI, registry analysis, and scan diff tools.

Top1 rationale (2026-07-26):
- PEManifestAnalyzer extracts and analyzes PE manifest (execution level, UI access,
  DPI awareness) — core Windows security analysis. Previously a capability island.
- WinApiAnalyzer detects dangerous Windows API usage patterns (injection, persistence,
  evasion) — essential for malware analysis. Previously a capability island.
- RegistryAnalyzer detects registry operations from strings and imports —
  core Windows behavior analysis. Previously a capability island.
- scan_diff compares two scan results to track regressions and fixes —
  essential for security posture tracking. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents manifest data, API findings, registry operations, or diff results.
"""

from __future__ import annotations

import logging
import os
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
_HAS_SCAN_DIFF = True
_HAS_PE_MANIFEST = True
_HAS_WINAPI = True
_HAS_REGISTRY = True


class ScanDiffInput(BaseModel):
    old_findings: List[Dict[str, Any]] = Field(description="Previous scan findings")
    new_findings: List[Dict[str, Any]] = Field(description="Current scan findings")


class PeManifestInput(BaseModel):
    pe_path: str = Field(description="Path to the PE file to analyze")


class WinApiAnalyzeInput(BaseModel):
    imports: List[str] = Field(description="List of imported API function names")
    symbols: List[str] = Field(default_factory=list, description="Optional list of symbols")


class RegistryAnalyzeInput(BaseModel):
    strings: List[str] = Field(description="List of strings extracted from binary")
    imports: Optional[List[str]] = Field(default=None, description="Optional list of imports")


@tool("diff_scan_results", args_schema=ScanDiffInput)
@standardize_tool_output
def diff_scan_results(
    old_findings: List[Dict[str, Any]],
    new_findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Compare two sets of scan findings to track security posture changes.

    Returns new (regressions), fixed (improvements), persistent, and
    severity_changes between two scans.
    """
    if not _HAS_SCAN_DIFF:
        return {
            "backend_status": "unavailable",
            "error": "scan_diff not importable",
        }

    if not old_findings and not new_findings:
        return {
            "backend_status": "unavailable",
            "error": "at least one findings list is required",
        }

    try:
        from src.analyzers_unified.reporting.scan_diff import diff_scans

        result = diff_scans(old_findings, new_findings)

        return {
            "backend_status": "real",
            "old_count": len(old_findings),
            "new_count": len(new_findings),
            "new_findings": result.get("new", []),
            "fixed_findings": result.get("fixed", []),
            "persistent_findings": result.get("persistent", []),
            "severity_changes": result.get("severity_changes", []),
            "summary": result.get("summary", {}),
        }
    except Exception as e:
        logger.warning("diff_scan_results failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_pe_manifest", args_schema=PeManifestInput)
@standardize_tool_output
def analyze_pe_manifest(pe_path: str) -> Dict[str, Any]:
    """Analyze PE manifest for execution level, UI access, and security settings.

    Extracts manifest from PE binary and checks for privilege escalation
    risks (e.g., requestedExecutionLevel=RequireAdministrator).
    """
    if not _HAS_PE_MANIFEST:
        return {
            "backend_status": "unavailable",
            "error": "pe_manifest_analyzer not importable",
        }

    if not pe_path or not os.path.isfile(pe_path):
        return {
            "backend_status": "unavailable",
            "error": f"PE file not found: {pe_path}",
        }

    try:
        from src.analyzers_unified.formats.pe.pe_manifest_analyzer import PEManifestAnalyzer

        analyzer = PEManifestAnalyzer()
        with open(pe_path, "rb") as f:
            binary_content = f.read()

        result = analyzer.analyze(binary_content)

        return {
            "backend_status": "real",
            "pe_path": pe_path,
            "manifest": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("analyze_pe_manifest failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_winapi_usage", args_schema=WinApiAnalyzeInput)
@standardize_tool_output
def analyze_winapi_usage(
    imports: List[str],
    symbols: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Analyze Windows API usage for dangerous patterns.

    Detects process injection, persistence mechanisms, evasion techniques,
    and network behavior from imported API functions.
    """
    if not _HAS_WINAPI:
        return {
            "backend_status": "unavailable",
            "error": "winapi_analyzer not importable",
        }

    if not imports:
        return {
            "backend_status": "unavailable",
            "error": "imports list is required",
        }

    try:
        from src.analyzers_unified.formats.pe.winapi_analyzer import WinApiAnalyzer

        analyzer = WinApiAnalyzer()
        result = analyzer.analyze(imports=imports, symbols=symbols or [])

        summary = analyzer.get_summary(result) if hasattr(analyzer, "get_summary") else {}
        if summary is None:
            summary = {}

        # Rename 'findings' to 'api_findings' to avoid standardize_tool_output
        # trying to convert them to UnifiedFinding objects (which require 'title')
        if "findings" in summary:
            summary["api_findings"] = summary.pop("findings")

        return {
            "backend_status": "real",
            "total_imports": len(imports),
            "winapi_summary": summary,
        }
    except Exception as e:
        logger.warning("analyze_winapi_usage failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_registry_operations", args_schema=RegistryAnalyzeInput)
@standardize_tool_output
def analyze_registry_operations(
    strings: List[str],
    imports: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Detect Windows registry operations from extracted strings and imports.

    Identifies registry key access, modification, and persistence mechanisms
    (Run keys, services, scheduled tasks).
    """
    if not _HAS_REGISTRY:
        return {
            "backend_status": "unavailable",
            "error": "registry_analyzer not importable",
        }

    if not strings:
        return {
            "backend_status": "unavailable",
            "error": "strings list is required",
        }

    try:
        from src.analyzers_unified.formats.pe.registry_analyzer import RegistryAnalyzer

        analyzer = RegistryAnalyzer()
        result = analyzer.analyze(strings, imports)

        return {
            "backend_status": "real",
            "total_strings": len(strings),
            "operations": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("analyze_registry_operations failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
