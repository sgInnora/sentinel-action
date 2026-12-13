"""Safari extension, shortcuts, universal links, and Capstone scanner tools.

Top1 rationale (2026-07-26):
- SafariExtensionAnalyzer analyzes Safari extension security (permissions, data collection) —
  core for macOS/iOS extension security. Previously a capability island.
- ShortcutsAnalyzer analyzes Apple Shortcuts for security issues —
  essential for automation security. Previously a capability island.
- UniversalLinksAnalyzer audits iOS/macOS universal links —
  core for deep link security. Previously a capability island.
- CapstoneScanner scans binary code for anti-debug and shellcode patterns —
  essential for binary security analysis. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents extension findings, shortcut vulnerabilities, or scan results.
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
_HAS_SAFARI = True
_HAS_SHORTCUTS = True
_HAS_LINKS = True
_HAS_CAPSTONE = True


class SafariExtInput(BaseModel):
    file_path: str = Field(description="Path to the Safari extension file to analyze")


class ShortcutsInput(BaseModel):
    file_path: str = Field(description="Path to the Shortcuts file to analyze")


class UniversalLinksInput(BaseModel):
    strings: List[str] = Field(description="List of strings extracted from binary")
    info_plist: Optional[Dict[str, Any]] = Field(
        default=None, description="Optional Info.plist dict"
    )


class CapstoneScanInput(BaseModel):
    file_path: str = Field(description="Path to the binary file to scan")
    architecture: str = Field(default="x86_64", description="Architecture: x86_64 or arm64")


@tool("analyze_safari_extension", args_schema=SafariExtInput)
@standardize_tool_output
def analyze_safari_extension(file_path: str) -> Dict[str, Any]:
    """Analyze Safari extension security (permissions, data collection, content scripts).

    Checks for excessive permissions, data collection patterns, and
    insecure content script injection.
    """
    if not _HAS_SAFARI:
        return {
            "backend_status": "unavailable",
            "error": "safari_extension_analyzer not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.formats.macho.safari_extension_analyzer import (
            SafariExtensionAnalyzer,
        )

        analyzer = SafariExtensionAnalyzer()
        with open(file_path, "rb") as f:
            data = f.read()

        result = analyzer.analyze(data)

        return {
            "backend_status": "real",
            "file_path": file_path,
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("analyze_safari_extension failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_shortcuts", args_schema=ShortcutsInput)
@standardize_tool_output
def analyze_shortcuts(file_path: str) -> Dict[str, Any]:
    """Analyze Apple Shortcuts for security issues.

    Detects dangerous actions, data flow patterns, and potential
    automation-based attacks in Shortcuts files.
    """
    if not _HAS_SHORTCUTS:
        return {
            "backend_status": "unavailable",
            "error": "shortcuts_analyzer not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.formats.macho.shortcuts_analyzer import ShortcutsAnalyzer

        analyzer = ShortcutsAnalyzer()
        with open(file_path, "rb") as f:
            data = f.read()

        result = analyzer.analyze(data)
        summary = analyzer.get_summary(result) if hasattr(analyzer, "get_summary") else ""

        return {
            "backend_status": "real",
            "file_path": file_path,
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
            "summary": summary,
        }
    except Exception as e:
        logger.warning("analyze_shortcuts failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("audit_universal_links", args_schema=UniversalLinksInput)
@standardize_tool_output
def audit_universal_links(
    strings: List[str],
    info_plist: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Audit iOS/macOS universal links for security issues.

    Checks for link hijacking, insecure scheme registration, and
    missing apple-app-site-association validation.
    """
    if not _HAS_LINKS:
        return {
            "backend_status": "unavailable",
            "error": "universal_links_analyzer not importable",
        }

    if not strings:
        return {
            "backend_status": "unavailable",
            "error": "strings list is required",
        }

    try:
        from src.analyzers_unified.formats.macho.universal_links_analyzer import (
            UniversalLinksAnalyzer,
        )

        analyzer = UniversalLinksAnalyzer()
        result = analyzer.analyze(strings, info_plist=info_plist)
        summary = analyzer.get_summary(result) if hasattr(analyzer, "get_summary") else {}

        return {
            "backend_status": "real",
            "total_strings": len(strings),
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
            "summary": summary,
        }
    except Exception as e:
        logger.warning("audit_universal_links failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("scan_binary_capstone", args_schema=CapstoneScanInput)
@standardize_tool_output
def scan_binary_capstone(
    file_path: str,
    architecture: str = "x86_64",
) -> Dict[str, Any]:
    """Scan binary code for anti-debug and shellcode patterns using Capstone.

    Disassembles binary code and detects anti-debug instructions,
    shellcode patterns, and suspicious system calls.
    """
    if not _HAS_CAPSTONE:
        return {
            "backend_status": "unavailable",
            "error": "capstone_scanner not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.formats.macho.capstone_scanner import CapstoneScanner

        scanner = CapstoneScanner()

        if not scanner.is_available:
            return {
                "backend_status": "unavailable",
                "error": "Capstone engine not available (install capstone)",
            }

        with open(file_path, "rb") as f:
            code_bytes = f.read()

        result = scanner.scan(code_bytes, base_address=0, architecture=architecture)

        return {
            "backend_status": "real",
            "file_path": file_path,
            "architecture": architecture,
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("scan_binary_capstone failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
