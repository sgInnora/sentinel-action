"""Triton DSE, enhanced file type detection, and AVD-Frida integration tools.

Top1 rationale (2026-07-26):
- TritonDSEExecutor performs multi-path symbolic execution (DSE) on binary code —
  a core vulnerability research capability. Previously a capability island.
- EnhancedFileTypeDetector detects file types using magic bytes, extensions, and
  signatures — foundational for analysis routing. Previously a capability island.
- AVDFridaIntegration orchestrates full APK dynamic analysis with Frida hooks —
  core mobile security workflow. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the dependency/file is missing.
- Never invents DSE results, file types, or dynamic analysis findings.
"""

from __future__ import annotations

import asyncio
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
_HAS_DSE = True
_HAS_FILETYPE = True
_HAS_AVD_FRIDA = True


class DseExploreInput(BaseModel):
    code_hex: str = Field(description="Hex-encoded machine code to explore")
    base_addr: int = Field(default=0x1000, description="Base address for code mapping")
    symbolic_register: str = Field(default="rdi", description="Register to symbolize as input")
    max_paths: int = Field(default=128, description="Maximum paths to explore")
    timeout: float = Field(default=30.0, description="Wall-clock timeout in seconds")


class FileTypeDetectInput(BaseModel):
    file_path: str = Field(description="Path to the file to detect type")


class AvdFridaAnalyzeInput(BaseModel):
    apk_path: str = Field(description="Path to the APK file to analyze dynamically")
    package_name: Optional[str] = Field(
        default=None, description="Optional package name to analyze"
    )


@tool("explore_binary_dse", args_schema=DseExploreInput)
@standardize_tool_output
def explore_binary_dse(
    code_hex: str,
    base_addr: int = 0x1000,
    symbolic_register: str = "rdi",
    max_paths: int = 128,
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """Explore binary code paths via multi-path symbolic execution (Triton DSE).

    Performs dynamic symbolic execution on raw machine code to discover
    feasible execution paths and coverage. Requires triton-library (Linux x86_64).
    """
    if not _HAS_DSE:
        return {
            "backend_status": "unavailable",
            "error": "triton_dse not importable",
        }

    if not code_hex:
        return {
            "backend_status": "unavailable",
            "error": "code_hex is required",
        }

    try:
        from src.analyzers_unified.binary.symbolic_execution.triton_dse import TritonDSExecutor

        executor = TritonDSExecutor(arch="x86_64")

        if not executor.is_available():
            return {
                "backend_status": "unavailable",
                "error": "Triton DSE backend unavailable — install triton-library (Linux x86_64 only)",
            }

        code = bytes.fromhex(code_hex)
        result = executor.explore(
            code=code,
            base_addr=base_addr,
            symbolic_register=symbolic_register,
            max_paths=max_paths,
            timeout=timeout,
        )

        return {
            "backend_status": "real",
            "paths_explored": result.paths_explored if hasattr(result, "paths_explored") else 0,
            "coverage": result.coverage if hasattr(result, "coverage") else 0,
            "covered_addresses": (
                list(result.covered_addresses)[:1000]
                if hasattr(result, "covered_addresses")
                else []
            ),
            "result_dict": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("explore_binary_dse failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("detect_file_type", args_schema=FileTypeDetectInput)
@standardize_tool_output
def detect_file_type(file_path: str) -> Dict[str, Any]:
    """Detect the type of a file using magic bytes, extensions, and signatures.

    Supports APK, ELF, PE, Mach-O, DEX, ZIP, and many other formats.
    Uses multi-method detection: extension, magic bytes, and signature analysis.
    """
    if not _HAS_FILETYPE:
        return {
            "backend_status": "unavailable",
            "error": "enhanced_file_type_detector not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.binary.utils.enhanced_file_type_detector import (
            EnhancedFileTypeDetector,
        )

        detector = EnhancedFileTypeDetector()
        file_type = detector.detect_type(file_path)
        supported_types = detector.get_supported_types()

        return {
            "backend_status": "real",
            "file_path": file_path,
            "detected_type": file_type,
            "supported_types": supported_types,
        }
    except Exception as e:
        logger.warning("detect_file_type failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_apk_dynamically", args_schema=AvdFridaAnalyzeInput)
@standardize_tool_output
def analyze_apk_dynamically(
    apk_path: str,
    package_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Perform full dynamic analysis of an APK using AVD + Frida integration.

    Orchestrates: AVD setup, APK installation, Frida hook deployment,
    app launch, interaction, and result collection.
    """
    if not _HAS_AVD_FRIDA:
        return {
            "backend_status": "unavailable",
            "error": "avd_frida_integration not importable",
        }

    if not apk_path or not os.path.isfile(apk_path):
        return {
            "backend_status": "unavailable",
            "error": f"APK not found: {apk_path}",
        }

    try:
        from src.analyzers_unified.core.dynamic_analysis.avd_frida_integration import (
            AVDFridaIntegration,
            DynamicAnalysisConfig,
        )

        integration = AVDFridaIntegration()
        config = DynamicAnalysisConfig()
        if package_name:
            config.package_name = package_name

        result = asyncio.run(integration.analyze_apk_dynamically(apk_path, config=config))

        return {
            "backend_status": "real",
            "apk_path": apk_path,
            "analysis_result": result,
        }
    except Exception as e:
        logger.warning("analyze_apk_dynamically failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
