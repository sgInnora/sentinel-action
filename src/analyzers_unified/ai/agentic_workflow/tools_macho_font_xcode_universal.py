"""Malicious font, XcodeGhost, universal binary, and bitcode analysis tools.

Top1 rationale (2026-07-26):
- MaliciousFontDetector detects malicious fonts (PostScript, buffer overflow) —
  core for document security. Previously a capability island.
- XcodeGhostDetector detects XcodeGhost and IDE supply chain attacks —
  essential for iOS app security. Previously a capability island.
- UniversalBinaryAnalyzer analyzes universal/fat Mach-O binaries —
  core for macOS/iOS binary analysis. Previously a capability island.
- BitcodeAnalyzer analyzes LLVM bitcode sections —
  essential for compiler-level security analysis. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents font vulnerabilities, XcodeGhost detections, or bitcode findings.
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
_HAS_FONT = True
_HAS_XCODE = True
_HAS_UNIVERSAL = True
_HAS_BITCODE = True


class FontAnalyzeInput(BaseModel):
    file_path: str = Field(description="Path to the font or document file to analyze")


class XcodeGhostInput(BaseModel):
    strings: List[str] = Field(description="List of strings extracted from binary")
    binary_path: Optional[str] = Field(default=None, description="Optional path to binary file")


class UniversalBinaryInput(BaseModel):
    file_path: str = Field(description="Path to the Mach-O universal binary to analyze")


class BitcodeAnalyzeInput(BaseModel):
    sections: Dict[str, str] = Field(description="Dict of section name to hex-encoded content")
    symbols: List[str] = Field(description="List of symbol names")
    strings: List[str] = Field(description="List of extracted strings")


@tool("detect_malicious_font", args_schema=FontAnalyzeInput)
@standardize_tool_output
def detect_malicious_font(file_path: str) -> Dict[str, Any]:
    """Detect malicious fonts (PostScript, buffer overflow, table manipulation).

    Analyzes font files or documents containing fonts for known attack vectors
    including PostScript code execution and buffer overflow patterns.
    """
    if not _HAS_FONT:
        return {
            "backend_status": "unavailable",
            "error": "malicious_font_detector not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.formats.macho.malicious_font_detector import (
            MaliciousFontDetector,
        )

        detector = MaliciousFontDetector()
        with open(file_path, "rb") as f:
            data = f.read()

        result = detector.analyze(data)

        return {
            "backend_status": "real",
            "file_path": file_path,
            "font_type": str(result.font_type) if hasattr(result, "font_type") else "unknown",
            "vulnerabilities": [
                v.to_dict() if hasattr(v, "to_dict") else str(v)
                for v in (result.vulnerabilities if hasattr(result, "vulnerabilities") else [])
            ],
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("detect_malicious_font failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("detect_xcode_ghost", args_schema=XcodeGhostInput)
@standardize_tool_output
def detect_xcode_ghost(
    strings: List[str],
    binary_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Detect XcodeGhost and IDE supply chain attacks in iOS binaries.

    Scans extracted strings for XcodeGhost indicators, C2 domains,
    and supply chain attack patterns.
    """
    if not _HAS_XCODE:
        return {
            "backend_status": "unavailable",
            "error": "xcode_ghost_detector not importable",
        }

    if not strings:
        return {
            "backend_status": "unavailable",
            "error": "strings list is required",
        }

    try:
        from src.analyzers_unified.formats.macho.xcode_ghost_detector import XcodeGhostDetector

        detector = XcodeGhostDetector()
        binary_content = None
        if binary_path and os.path.isfile(binary_path):
            with open(binary_path, "rb") as f:
                binary_content = f.read()

        result = detector.analyze(strings, binary_content=binary_content)
        summary = detector.get_summary(result) if hasattr(detector, "get_summary") else {}

        return {
            "backend_status": "real",
            "total_strings": len(strings),
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
            "summary": summary,
        }
    except Exception as e:
        logger.warning("detect_xcode_ghost failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_universal_binary", args_schema=UniversalBinaryInput)
@standardize_tool_output
def analyze_universal_binary(file_path: str) -> Dict[str, Any]:
    """Analyze a universal (fat) Mach-O binary.

    Extracts and analyzes all architecture slices in a universal binary,
    detecting architecture-specific vulnerabilities and gaps.
    """
    if not _HAS_UNIVERSAL:
        return {
            "backend_status": "unavailable",
            "error": "universal_binary_analyzer not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.formats.macho.universal_binary_analyzer import (
            UniversalBinaryAnalyzer,
        )

        analyzer = UniversalBinaryAnalyzer()
        with open(file_path, "rb") as f:
            data = f.read()

        result = analyzer.analyze_raw(data)
        summary = analyzer.get_summary(result) if hasattr(analyzer, "get_summary") else {}

        return {
            "backend_status": "real",
            "file_path": file_path,
            "arch_count": len(result.arch_slices) if hasattr(result, "arch_slices") else 0,
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
            "summary": summary,
        }
    except Exception as e:
        logger.warning("analyze_universal_binary failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_bitcode", args_schema=BitcodeAnalyzeInput)
@standardize_tool_output
def analyze_bitcode(
    sections: Dict[str, str],
    symbols: List[str],
    strings: List[str],
) -> Dict[str, Any]:
    """Analyze LLVM bitcode sections for security issues.

    Examines bitcode sections, symbols, and strings for compiler-level
    vulnerabilities including missing sanitizers and unsafe optimizations.
    """
    if not _HAS_BITCODE:
        return {
            "backend_status": "unavailable",
            "error": "bitcode_analyzer not importable",
        }

    if not sections:
        return {
            "backend_status": "unavailable",
            "error": "sections dict is required",
        }

    try:
        from src.analyzers_unified.formats.macho.bitcode_analyzer import BitcodeAnalyzer

        analyzer = BitcodeAnalyzer()

        # Convert hex strings to bytes
        sections_bytes = {}
        for name, hex_data in sections.items():
            try:
                sections_bytes[name] = bytes.fromhex(hex_data)
            except Exception:
                sections_bytes[name] = hex_data.encode()

        binary_info = {"file_type": "Mach-O", "platform": "macOS"}
        result = analyzer.analyze(sections_bytes, symbols, binary_info, strings)

        return {
            "backend_status": "real",
            "total_sections": len(sections),
            "total_symbols": len(symbols),
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("analyze_bitcode failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
