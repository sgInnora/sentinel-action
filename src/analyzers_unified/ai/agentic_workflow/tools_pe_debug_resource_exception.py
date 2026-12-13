"""PE debug info, resource extraction, and exception handler analysis tools.

Top1 rationale (2026-07-26):
- PEDebugExtractor extracts debug directory info (PDB paths, CodeView, debug types) —
  core for malware attribution and build provenance. Previously a capability island.
- PEResourceExtractor extracts embedded resources (icons, version info, manifests,
  dialogs) — essential for malware analysis. Previously a capability island.
- ExceptionHandlerAnalyzer detects SEH/VEH handlers that may be used for
  anti-debugging or control flow hijacking. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents debug info, resource data, or exception handler findings.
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
_HAS_DEBUG = True
_HAS_RESOURCE = True
_HAS_EXCEPTION = True


class PeDebugInput(BaseModel):
    pe_path: str = Field(description="Path to the PE file to analyze")


class PeResourceInput(BaseModel):
    pe_path: str = Field(description="Path to the PE file to extract resources from")


class PeExceptionInput(BaseModel):
    pe_path: str = Field(description="Path to the PE file to analyze for exception handlers")


@tool("extract_pe_debug_info", args_schema=PeDebugInput)
@standardize_tool_output
def extract_pe_debug_info(pe_path: str) -> Dict[str, Any]:
    """Extract debug information from a PE file.

    Analyzes debug directories for PDB paths, CodeView records, and debug type
    information. Useful for malware attribution and build provenance.
    """
    if not _HAS_DEBUG:
        return {
            "backend_status": "unavailable",
            "error": "pe_debug_extractor not importable",
        }

    if not pe_path or not os.path.isfile(pe_path):
        return {
            "backend_status": "unavailable",
            "error": f"PE file not found: {pe_path}",
        }

    try:
        from src.analyzers_unified.formats.pe.pe_debug_extractor import PEDebugExtractor

        extractor = PEDebugExtractor()
        with open(pe_path, "rb") as f:
            data = f.read()

        result = extractor.extract(data=data)
        summary = extractor.get_summary(result) if hasattr(extractor, "get_summary") else {}

        return {
            "backend_status": "real",
            "pe_path": pe_path,
            "debug_summary": summary if summary else {},
        }
    except Exception as e:
        logger.warning("extract_pe_debug_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("extract_pe_resources", args_schema=PeResourceInput)
@standardize_tool_output
def extract_pe_resources(pe_path: str) -> Dict[str, Any]:
    """Extract embedded resources from a PE file.

    Extracts icons, version info, manifests, dialogs, string tables, and
    other embedded resources. Useful for malware analysis and digital forensics.
    """
    if not _HAS_RESOURCE:
        return {
            "backend_status": "unavailable",
            "error": "pe_resource_extractor not importable",
        }

    if not pe_path or not os.path.isfile(pe_path):
        return {
            "backend_status": "unavailable",
            "error": f"PE file not found: {pe_path}",
        }

    try:
        from src.analyzers_unified.formats.pe.pe_resource_extractor import PEResourceExtractor

        extractor = PEResourceExtractor()
        result = extractor.extract_file(pe_path)
        summary = extractor.get_summary(result) if hasattr(extractor, "get_summary") else {}

        return {
            "backend_status": "real",
            "pe_path": pe_path,
            "resource_summary": summary if summary else {},
        }
    except Exception as e:
        logger.warning("extract_pe_resources failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_pe_exception_handlers", args_schema=PeExceptionInput)
@standardize_tool_output
def analyze_pe_exception_handlers(pe_path: str) -> Dict[str, Any]:
    """Analyze exception handlers in a PE file.

    Detects SEH (Structured Exception Handler) and VEH (Vectored Exception Handler)
    registrations that may be used for anti-debugging or control flow hijacking.
    """
    if not _HAS_EXCEPTION:
        return {
            "backend_status": "unavailable",
            "error": "exception_handler_analyzer not importable",
        }

    if not pe_path or not os.path.isfile(pe_path):
        return {
            "backend_status": "unavailable",
            "error": f"PE file not found: {pe_path}",
        }

    try:
        from src.analyzers_unified.formats.pe.exception_handler_analyzer import (
            ExceptionHandlerAnalyzer,
        )

        analyzer = ExceptionHandlerAnalyzer()
        with open(pe_path, "rb") as f:
            binary_content = f.read()

        result = analyzer.analyze(binary_content)

        return {
            "backend_status": "real",
            "pe_path": pe_path,
            "exception_result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("analyze_pe_exception_handlers failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
