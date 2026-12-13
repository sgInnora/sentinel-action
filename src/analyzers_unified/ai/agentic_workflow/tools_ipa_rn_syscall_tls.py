"""IPA analyzer, React Native analyzer, syscall chain, and TLS analyzer tools.

Top1 rationale (2026-07-26):
- IPAAnalyzer analyzes iOS IPA files — core for iOS app security. Previously a capability island.
- ReactNativeAnalyzer analyzes React Native apps — essential for hybrid app security.
  Previously a capability island.
- SyscallChainAnalyzer analyzes syscall usage from symbols/disassembly —
  core for binary behavior analysis. Previously a capability island.
- TLSAnalyzer analyzes Thread Local Storage callbacks —
  essential for malware detection (TLS callbacks are a common persistence mechanism).
  Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents IPA findings, React Native results, syscall chains, or TLS issues.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, List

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
_HAS_IPA = True
_HAS_RN = True
_HAS_SYSCALL = True
_HAS_TLS = True


class IpaAnalyzeInput(BaseModel):
    ipa_path: str = Field(description="Path to the IPA file to analyze")


class ReactNativeInput(BaseModel):
    file_path: str = Field(description="Path to the APK or JS bundle to analyze")


class SyscallAnalyzeInput(BaseModel):
    symbols: List[str] = Field(description="List of symbol names to analyze")
    arch: str = Field(default="x86_64", description="Architecture: x86_64 or aarch64")


class TlsAnalyzeInput(BaseModel):
    file_path: str = Field(description="Path to the binary file to analyze")


@tool("analyze_ipa", args_schema=IpaAnalyzeInput)
@standardize_tool_output
def analyze_ipa(ipa_path: str) -> Dict[str, Any]:
    """Analyze an iOS IPA file for security vulnerabilities.

    Extracts and analyzes the app binary, Info.plist, embedded provisioning
    profile, and embedded frameworks for security issues.
    """
    if not _HAS_IPA:
        return {
            "backend_status": "unavailable",
            "error": "ipa_analyzer not importable",
        }

    if not ipa_path or not os.path.isfile(ipa_path):
        return {
            "backend_status": "unavailable",
            "error": f"IPA not found: {ipa_path}",
        }

    try:
        from src.analyzers_unified.formats.ios.ipa_analyzer import IPAAnalyzer

        analyzer = IPAAnalyzer()
        result = analyzer.analyze_file(ipa_path)

        return {
            "backend_status": "real",
            "ipa_path": ipa_path,
            "result": result,
        }
    except Exception as e:
        logger.warning("analyze_ipa failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_react_native_app", args_schema=ReactNativeInput)
@standardize_tool_output
def analyze_react_native_app(file_path: str) -> Dict[str, Any]:
    """Analyze a React Native app for security vulnerabilities.

    Analyzes JavaScript bundles, native bridges, and React Native
    specific security patterns.
    """
    if not _HAS_RN:
        return {
            "backend_status": "unavailable",
            "error": "react_native_analyzer not importable",
        }

    if not file_path or not os.path.exists(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.formats.react_native_analyzer import ReactNativeAnalyzer

        analyzer = ReactNativeAnalyzer()
        result = analyzer.analyze(file_path)

        return {
            "backend_status": "real",
            "file_path": file_path,
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("analyze_react_native_app failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_syscall_chain", args_schema=SyscallAnalyzeInput)
@standardize_tool_output
def analyze_syscall_chain(
    symbols: List[str],
    arch: str = "x86_64",
) -> Dict[str, Any]:
    """Analyze syscall usage from symbols for security behavior.

    Detects dangerous syscall chains, privilege escalation patterns,
    and anti-debugging techniques from symbol names.
    """
    if not _HAS_SYSCALL:
        return {
            "backend_status": "unavailable",
            "error": "syscall_analyzer not importable",
        }

    if not symbols:
        return {
            "backend_status": "unavailable",
            "error": "symbols list is required",
        }

    try:
        from src.analyzers_unified.formats.elf.syscall_analyzer import SyscallChainAnalyzer

        analyzer = SyscallChainAnalyzer(arch=arch)
        result = analyzer.analyze_from_symbols(symbols)

        return {
            "backend_status": "real",
            "total_symbols": len(symbols),
            "arch": arch,
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("analyze_syscall_chain failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_tls_callbacks", args_schema=TlsAnalyzeInput)
@standardize_tool_output
def analyze_tls_callbacks(file_path: str) -> Dict[str, Any]:
    """Analyze Thread Local Storage (TLS) callbacks in a binary.

    TLS callbacks are a common malware persistence and anti-debugging
    mechanism. Detects suspicious TLS callback registrations.
    """
    if not _HAS_TLS:
        return {
            "backend_status": "unavailable",
            "error": "tls_analyzer not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.formats.elf.tls_analyzer import TLSAnalyzer

        analyzer = TLSAnalyzer()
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
        logger.warning("analyze_tls_callbacks failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
