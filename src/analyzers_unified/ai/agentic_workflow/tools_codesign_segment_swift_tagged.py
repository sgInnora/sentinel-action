"""Code sign verifier, segment auditor, Swift PWT, and tagged pointer tools.

Top1 rationale (2026-07-26):
- CodeSignVerifier parses and verifies Apple code signatures —
  core for iOS/macOS app integrity. Previously a capability island.
- MachOSegmentAuditor audits segment permissions (W^X violations) —
  essential for Mach-O security. Previously a capability island.
- SwiftPWTAnalyzer analyzes Swift Protocol Witness Tables —
  core for Swift reverse engineering. Previously a capability island.
- TaggedPointerAnalyzer analyzes tagged pointers and PAC status —
  essential for ARM64 security analysis. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents code sign results, segment violations, or pointer findings.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict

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
_HAS_CODESIGN = True
_HAS_SEGMENT = True
_HAS_SWIFT_PWT = True
_HAS_TAGGED = True


class CodeSignInput(BaseModel):
    file_path: str = Field(description="Path to the Mach-O binary to verify")


class SegmentAuditInput(BaseModel):
    file_path: str = Field(description="Path to the Mach-O binary to audit")


class SwiftPWTInput(BaseModel):
    file_path: str = Field(description="Path to the Swift binary to analyze")


class TaggedPointerInput(BaseModel):
    file_path: str = Field(description="Path to the ARM64 binary to analyze")


@tool("verify_code_signature", args_schema=CodeSignInput)
@standardize_tool_output
def verify_code_signature(file_path: str) -> Dict[str, Any]:
    """Verify Apple code signature in a Mach-O binary.

    Parses the code signature blob, extracts entitlements, and validates
    the certificate chain and code directory.
    """
    if not _HAS_CODESIGN:
        return {
            "backend_status": "unavailable",
            "error": "codesign_verifier not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.formats.macho.codesign_verifier import CodeSignVerifier

        verifier = CodeSignVerifier()
        with open(file_path, "rb") as f:
            data = f.read()

        result = verifier.verify_from_macho(data)
        summary = verifier.get_summary(result) if hasattr(verifier, "get_summary") else {}

        return {
            "backend_status": "real",
            "file_path": file_path,
            "is_signed": result.is_signed if hasattr(result, "is_signed") else False,
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
            "summary": summary,
        }
    except Exception as e:
        logger.warning("verify_code_signature failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("audit_macho_segments", args_schema=SegmentAuditInput)
@standardize_tool_output
def audit_macho_segments(file_path: str) -> Dict[str, Any]:
    """Audit Mach-O segment permissions for W^X violations.

    Checks for segments with both write and execute permissions,
    missing stack canaries, and other segment-level security issues.
    """
    if not _HAS_SEGMENT:
        return {
            "backend_status": "unavailable",
            "error": "macho_segment_auditor not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.formats.macho.macho_segment_auditor import MachOSegmentAuditor

        auditor = MachOSegmentAuditor()
        result = auditor.audit_file(file_path)
        summary = auditor.get_summary(result) if hasattr(auditor, "get_summary") else {}

        return {
            "backend_status": "real",
            "file_path": file_path,
            "wx_violations": len(result.wx_violations) if hasattr(result, "wx_violations") else 0,
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
            "summary": summary,
        }
    except Exception as e:
        logger.warning("audit_macho_segments failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_swift_pwt", args_schema=SwiftPWTInput)
@standardize_tool_output
def analyze_swift_pwt(file_path: str) -> Dict[str, Any]:
    """Analyze Swift Protocol Witness Tables in a binary.

    Extracts protocol conformances, witness table entries, and dispatch
    types for Swift reverse engineering and security analysis.
    """
    if not _HAS_SWIFT_PWT:
        return {
            "backend_status": "unavailable",
            "error": "swift_pwt_analyzer not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.formats.macho.swift_pwt_analyzer import SwiftPWTAnalyzer

        analyzer = SwiftPWTAnalyzer()
        with open(file_path, "rb") as f:
            data = f.read()

        result = analyzer.analyze(data)
        summary = analyzer.get_summary(result) if hasattr(analyzer, "get_summary") else {}

        return {
            "backend_status": "real",
            "file_path": file_path,
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
            "summary": summary,
        }
    except Exception as e:
        logger.warning("analyze_swift_pwt failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_tagged_pointers", args_schema=TaggedPointerInput)
@standardize_tool_output
def analyze_tagged_pointers(file_path: str) -> Dict[str, Any]:
    """Analyze tagged pointers and PAC status in an ARM64 binary.

    Detects tagged pointer types, PAC (Pointer Authentication) status,
    and ISA pointer obfuscation for ARM64 security analysis.
    """
    if not _HAS_TAGGED:
        return {
            "backend_status": "unavailable",
            "error": "tagged_pointer_analyzer not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.formats.macho.tagged_pointer_analyzer import (
            TaggedPointerAnalyzer,
        )

        analyzer = TaggedPointerAnalyzer()
        with open(file_path, "rb") as f:
            data = f.read()

        result = analyzer.analyze(data)
        summary = analyzer.get_summary(result) if hasattr(analyzer, "get_summary") else {}

        return {
            "backend_status": "real",
            "file_path": file_path,
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
            "summary": summary,
        }
    except Exception as e:
        logger.warning("analyze_tagged_pointers failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
