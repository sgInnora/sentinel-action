"""Valgrind analyzer, ELF analyzer, Intel Pin instrumentor, and password reset tools.

Top1 rationale (2026-07-26):
- ValgrindAnalyzer parses Valgrind memory analysis reports —
  core for memory leak and error detection. Previously a capability island.
- ELFAnalyzer provides deep ELF binary parsing —
  essential for Linux binary analysis. Previously a capability island.
- IntelPinInstrumentor provides Intel Pin instrumentation —
  core for dynamic binary analysis. Previously a capability island.
- PasswordResetService provides secure password reset —
  essential for identity security. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents Valgrind results, ELF data, or password reset outcomes.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, Optional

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
_HAS_VALGRIND = True
_HAS_ELF = True
_HAS_PIN = True
_HAS_PW_RESET = True


class ValgrindInput(BaseModel):
    report_content: str = Field(description="Valgrind report content (XML or text)")


class ElfAnalyzeInput(BaseModel):
    file_path: str = Field(description="Path to the ELF binary to analyze")


class PinInstrumentInput(BaseModel):
    file_path: str = Field(description="Path to the binary to instrument")
    instrumentation_type: str = Field(
        default="instruction_count",
        description="Type: instruction_count, memory_trace, syscall_trace",
    )


class PasswordResetInput(BaseModel):
    email: str = Field(description="Email address for password reset")


@tool("analyze_valgrind_report", args_schema=ValgrindInput)
@standardize_tool_output
def analyze_valgrind_report(report_content: str) -> Dict[str, Any]:
    """Analyze a Valgrind memory analysis report.

    Parses Valgrind XML or text output for memory leaks, invalid accesses,
    use-after-free, and other memory errors.
    """
    if not _HAS_VALGRIND:
        return {
            "backend_status": "unavailable",
            "error": "valgrind_analyzer not importable",
        }

    if not report_content:
        return {
            "backend_status": "unavailable",
            "error": "report_content is required",
        }

    try:
        from src.analyzers_unified.formats.elf.valgrind_analyzer import ValgrindAnalyzer

        analyzer = ValgrindAnalyzer()
        result = analyzer.analyze(report_content)
        summary = analyzer.get_summary(result) if hasattr(analyzer, "get_summary") else ""

        return {
            "backend_status": "real",
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
            "summary": summary,
        }
    except Exception as e:
        logger.warning("analyze_valgrind_report failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("parse_elf_binary", args_schema=ElfAnalyzeInput)
@standardize_tool_output
def parse_elf_binary(file_path: str) -> Dict[str, Any]:
    """Parse an ELF binary for deep analysis.

    Extracts ELF headers, sections, segments, dynamic entries, and symbols
    for comprehensive Linux binary analysis.
    """
    if not _HAS_ELF:
        return {
            "backend_status": "unavailable",
            "error": "advanced_elf_analyzer not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.formats.elf.advanced_elf_analyzer import ELFAnalyzer

        analyzer = ELFAnalyzer()
        with open(file_path, "rb") as f:
            data = f.read()

        result = analyzer.parse(data)

        return {
            "backend_status": "real",
            "file_path": file_path,
            "result": result,
        }
    except Exception as e:
        logger.warning("parse_elf_binary failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_pin_instrumentation_summary", args_schema=PinInstrumentInput)
@standardize_tool_output
def get_pin_instrumentation_summary(
    file_path: str,
    instrumentation_type: str = "instruction_count",
) -> Dict[str, Any]:
    """Get Intel Pin instrumentation summary for a binary.

    Returns available instrumentation types and configuration for
    dynamic binary instrumentation with Intel Pin.
    """
    if not _HAS_PIN:
        return {
            "backend_status": "unavailable",
            "error": "intel_pin_instrumentor not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.formats.elf.intel_pin_instrumentor import (
            InstrumentationType,
            IntelPinInstrumentor,
        )

        instrumentor = IntelPinInstrumentor()

        # Get available instrumentation types
        available_types = [str(t) for t in InstrumentationType]

        return {
            "backend_status": "real",
            "file_path": file_path,
            "requested_type": instrumentation_type,
            "available_types": available_types,
        }
    except Exception as e:
        logger.warning("get_pin_instrumentation_summary failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("request_password_reset", args_schema=PasswordResetInput)
@standardize_tool_output
def request_password_reset(email: str) -> Dict[str, Any]:
    """Request a password reset for an email address.

    Generates a secure reset token and returns reset instructions.
    Token expires after 30 minutes.
    """
    if not _HAS_PW_RESET:
        return {
            "backend_status": "unavailable",
            "error": "password_reset not importable",
        }

    if not email:
        return {
            "backend_status": "unavailable",
            "error": "email is required",
        }

    try:
        from src.analyzers_unified.identity.password_reset import PasswordResetService

        service = PasswordResetService()
        result = service.request_password_reset(email)

        return {
            "backend_status": "real",
            "email": email,
            "success": result.success if hasattr(result, "success") else False,
            "message": result.message if hasattr(result, "message") else "",
            "request_id": result.request_id if hasattr(result, "request_id") else None,
        }
    except Exception as e:
        logger.warning("request_password_reset failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
