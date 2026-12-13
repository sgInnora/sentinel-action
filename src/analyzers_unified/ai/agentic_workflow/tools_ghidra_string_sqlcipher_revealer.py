"""Ghidra bridge, string extractor, SQLCipher hooks, and revealer adapter tools.

Top1 rationale (2026-07-26):
- GhidraBridge provides Ghidra headless analyzer integration —
  core for deep binary analysis. Previously a capability island.
- StringExtractor extracts and classifies strings from APKs —
  essential for security analysis. Previously a capability island.
- SQLCipherHookManager generates SQLCipher crypto hooks —
  core for database key capture. Previously a capability island.
- RevealerAdapterWrapper provides safe revealer adapter access —
  essential for binary analysis tool integration. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents Ghidra results, string data, crypto keys, or adapter info.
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
_HAS_GHIDRA = True
_HAS_STRING = True
_HAS_SQLCIPHER = True
_HAS_REVEALER = True


class GhidraAnalyzeInput(BaseModel):
    binary_path: str = Field(description="Path to the binary to analyze with Ghidra")


class StringExtractInput(BaseModel):
    apk_path: str = Field(description="Path to the APK file to extract strings from")


class SQLCipherHookInput(BaseModel):
    pass


class RevealerAdapterInput(BaseModel):
    pass


@tool("analyze_binary_ghidra", args_schema=GhidraAnalyzeInput)
@standardize_tool_output
def analyze_binary_ghidra(binary_path: str) -> Dict[str, Any]:
    """Analyze a binary using Ghidra headless analyzer.

    Provides deep binary analysis including function discovery,
    cross-references, and crypto constant detection.
    """
    if not _HAS_GHIDRA:
        return {
            "backend_status": "unavailable",
            "error": "ghidra_bridge not importable",
        }

    if not binary_path or not os.path.isfile(binary_path):
        return {
            "backend_status": "unavailable",
            "error": f"binary not found: {binary_path}",
        }

    try:
        from src.analyzers_unified.static_analyzer.ghidra_bridge import GhidraBridge

        bridge = GhidraBridge()
        result = bridge.analyze_binary(binary_path)

        return {
            "backend_status": "real",
            "binary_path": binary_path,
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("analyze_binary_ghidra failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("extract_apk_strings", args_schema=StringExtractInput)
@standardize_tool_output
def extract_apk_strings(apk_path: str) -> Dict[str, Any]:
    """Extract and classify strings from an APK file.

    Extracts URLs, emails, IPs, Firebase URLs, API keys, and other
    security-relevant strings from APK files.
    """
    if not _HAS_STRING:
        return {
            "backend_status": "unavailable",
            "error": "string_analyzer not importable",
        }

    if not apk_path or not os.path.isfile(apk_path):
        return {
            "backend_status": "unavailable",
            "error": f"APK not found: {apk_path}",
        }

    try:
        from src.analyzers_unified.static_analyzer.android.string_analyzer import StringExtractor

        extractor = StringExtractor()
        result = extractor.extract_from_apk(apk_path)

        return {
            "backend_status": "real",
            "apk_path": apk_path,
            "result": result,
        }
    except Exception as e:
        logger.warning("extract_apk_strings failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("generate_sqlcipher_hooks", args_schema=SQLCipherHookInput)
@standardize_tool_output
def generate_sqlcipher_hooks() -> Dict[str, Any]:
    """Generate SQLCipher crypto hook scripts for key capture.

    Generates Frida hooks for SQLCipher key derivation, PRAGMA commands,
    and Android Keystore integration for database key extraction.
    """
    if not _HAS_SQLCIPHER:
        return {
            "backend_status": "unavailable",
            "error": "sqlcipher_hooks not importable",
        }

    try:
        from src.analyzers_unified.dynamic_analyzer.android_dynamic.crypto_hooks.sqlcipher_hooks import (
            SQLCipherHookManager,
        )

        manager = SQLCipherHookManager()
        hook_script = manager.generate_comprehensive_hook()

        return {
            "backend_status": "real",
            "hook_script_length": len(hook_script) if hook_script else 0,
            "hook_script": hook_script[:10000] if hook_script else "",
            "description": "SQLCipher comprehensive crypto hook for key capture",
        }
    except Exception as e:
        logger.warning("generate_sqlcipher_hooks failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("check_revealer_adapters", args_schema=RevealerAdapterInput)
@standardize_tool_output
def check_revealer_adapters() -> Dict[str, Any]:
    """Check revealer adapter availability for binary analysis.

    Returns adapter availability status for various binary analysis
    tools (radare2, angr, etc.) integrated through the revealer framework.
    """
    if not _HAS_REVEALER:
        return {
            "backend_status": "unavailable",
            "error": "revealer_adapters not importable",
        }

    try:
        from src.analyzers_unified.adapters.revealer_adapters import test_adapter_availability

        result = test_adapter_availability()

        return {
            "backend_status": "real",
            "adapter_status": result,
        }
    except Exception as e:
        logger.warning("check_revealer_adapters failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
