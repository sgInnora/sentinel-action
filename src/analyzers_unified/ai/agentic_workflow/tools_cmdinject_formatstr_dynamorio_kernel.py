"""Command injection, format string, DynamoRIO, and kernel module analysis tools.

Top1 rationale (2026-07-26):
- CommandInjectionDetector detects command injection vulnerabilities —
  core for binary exploitation. Previously a capability island.
- FormatStringDetector detects format string vulnerabilities —
  essential for memory corruption analysis. Previously a capability island.
- DynamoRIOAnalyzer analyzes DynamoRIO instrumentation reports —
  core for dynamic binary instrumentation. Previously a capability island.
- KernelModuleAnalyzer analyzes Linux kernel modules (.ko) —
  essential for kernel security. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents injection findings, format string vulns, or kernel hooks.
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
_HAS_CMD_INJECT = True
_HAS_FORMAT_STR = True
_HAS_DYNAMORIO = True
_HAS_KERNEL = True


class CmdInjectInput(BaseModel):
    disasm_content: str = Field(description="Disassembly text to analyze")
    strings: List[str] = Field(default_factory=list, description="Optional extracted strings")


class FormatStrInput(BaseModel):
    disasm_content: str = Field(description="Disassembly text to analyze")
    strings: List[str] = Field(default_factory=list, description="Optional extracted strings")


class DynamoRIOInput(BaseModel):
    report_content: str = Field(description="DynamoRIO report content to analyze")


class KernelModuleInput(BaseModel):
    file_path: str = Field(description="Path to the .ko kernel module file to analyze")


@tool("detect_command_injection", args_schema=CmdInjectInput)
@standardize_tool_output
def detect_command_injection(
    disasm_content: str,
    strings: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Detect command injection vulnerabilities in disassembled code.

    Identifies dangerous function calls (system, popen, exec), shell
    invocations, and environment variable risks.
    """
    if not _HAS_CMD_INJECT:
        return {
            "backend_status": "unavailable",
            "error": "command_injection_detector not importable",
        }

    if not disasm_content:
        return {
            "backend_status": "unavailable",
            "error": "disasm_content is required",
        }

    try:
        from src.analyzers_unified.formats.elf.command_injection_detector import (
            CommandInjectionDetector,
        )

        detector = CommandInjectionDetector()
        result = detector.analyze(disasm_content, strings=strings or [])

        return {
            "backend_status": "real",
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("detect_command_injection failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("detect_format_string_vulns", args_schema=FormatStrInput)
@standardize_tool_output
def detect_format_string_vulns(
    disasm_content: str,
    strings: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Detect format string vulnerabilities in disassembled code.

    Identifies dangerous format function usage (printf, sprintf), user-controlled
    format strings, and dangerous format specifiers (%n, %s).
    """
    if not _HAS_FORMAT_STR:
        return {
            "backend_status": "unavailable",
            "error": "format_string_detector not importable",
        }

    if not disasm_content:
        return {
            "backend_status": "unavailable",
            "error": "disasm_content is required",
        }

    try:
        from src.analyzers_unified.formats.elf.format_string_detector import FormatStringDetector

        detector = FormatStringDetector()
        result = detector.analyze(disasm_content, strings=strings or [])

        return {
            "backend_status": "real",
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("detect_format_string_vulns failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_dynamorio_report", args_schema=DynamoRIOInput)
@standardize_tool_output
def analyze_dynamorio_report(report_content: str) -> Dict[str, Any]:
    """Analyze a DynamoRIO instrumentation report.

    Parses DynamoRIO output for memory violations, thread races, code coverage,
    hotspots, and API call sequences.
    """
    if not _HAS_DYNAMORIO:
        return {
            "backend_status": "unavailable",
            "error": "dynamorio_analyzer not importable",
        }

    if not report_content:
        return {
            "backend_status": "unavailable",
            "error": "report_content is required",
        }

    try:
        from src.analyzers_unified.formats.elf.dynamorio_analyzer import DynamoRIOAnalyzer

        analyzer = DynamoRIOAnalyzer()
        result = analyzer.analyze(report_content)
        summary = analyzer.get_summary(result) if hasattr(analyzer, "get_summary") else ""

        return {
            "backend_status": "real",
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
            "summary": summary,
        }
    except Exception as e:
        logger.warning("analyze_dynamorio_report failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_kernel_module", args_schema=KernelModuleInput)
@standardize_tool_output
def analyze_kernel_module(file_path: str) -> Dict[str, Any]:
    """Analyze a Linux kernel module (.ko) for security issues.

    Extracts module info, kernel symbols, and detects suspicious hook
    patterns (syscall table modification, function hooking).
    """
    if not _HAS_KERNEL:
        return {
            "backend_status": "unavailable",
            "error": "kernel_module_analyzer not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.formats.elf.kernel_module_analyzer import KernelModuleAnalyzer

        analyzer = KernelModuleAnalyzer()
        result = analyzer.analyze_file(file_path)
        summary = analyzer.get_summary(result) if hasattr(analyzer, "get_summary") else {}

        return {
            "backend_status": "real",
            "file_path": file_path,
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
            "summary": summary,
        }
    except Exception as e:
        logger.warning("analyze_kernel_module failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
