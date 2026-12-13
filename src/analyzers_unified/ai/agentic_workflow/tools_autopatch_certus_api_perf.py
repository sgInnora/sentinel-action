"""Auto-patch pipeline, certus multi-phase orchestrator, API security scanner, and performance profiler tools.

Top1 rationale (2026-07-26):
- PatchPipeline generates and validates security patches —
  core for automated remediation. Previously a capability island.
- MultiPhaseHookOrchestrator orchestrates multi-phase certus hooks —
  essential for complex dynamic analysis. Previously a capability island.
- APISecurityScanner scans OpenAPI specs for security issues —
  core for API security. Previously a capability island.
- PerformanceProfiler profiles tool execution performance —
  essential for optimization. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents patches, hook results, API findings, or performance data.
"""

from __future__ import annotations

import logging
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
_HAS_AUTOPATCH = True
_HAS_CERTUS = True
_HAS_API = True
_HAS_PERF = True


class AutoPatchInput(BaseModel):
    cwe_id: str = Field(description="CWE identifier for patch generation")


class CertusOrchestratorInput(BaseModel):
    serial: str = Field(description="Device serial number")
    package_name: str = Field(description="Target package name")


class APIScanInput(BaseModel):
    spec: Dict[str, Any] = Field(description="OpenAPI spec dict to scan")


class PerfProfilerInput(BaseModel):
    pass


@tool("get_auto_patch_info", args_schema=AutoPatchInput)
@standardize_tool_output
def get_auto_patch_info(cwe_id: str) -> Dict[str, Any]:
    """Get auto-patch pipeline information for a CWE.

    Returns patch types, confidence levels, and pipeline configuration
    for automated security patch generation.
    """
    if not _HAS_AUTOPATCH:
        return {
            "backend_status": "unavailable",
            "error": "auto_patch not importable",
        }

    if not cwe_id:
        return {
            "backend_status": "unavailable",
            "error": "cwe_id is required",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.auto_patch import (
            PatchConfidence,
            PatchPipeline,
            PatchType,
        )

        pipeline = PatchPipeline()

        return {
            "backend_status": "real",
            "cwe_id": cwe_id,
            "patch_types": [str(t) for t in PatchType],
            "confidence_levels": [str(c) for c in PatchConfidence],
            "binary_patcher": pipeline.binary_patcher is not None,
            "source_patcher": pipeline.source_patcher is not None,
            "hook_patcher": pipeline.hook_patcher is not None,
            "description": "Automated security patch generation and validation",
        }
    except Exception as e:
        logger.warning("get_auto_patch_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_certus_orchestrator_info", args_schema=CertusOrchestratorInput)
@standardize_tool_output
def get_certus_orchestrator_info(
    serial: str,
    package_name: str,
) -> Dict[str, Any]:
    """Get certus multi-phase hook orchestrator information.

    Returns hook types, fail policies, and phase configuration
    for multi-phase dynamic analysis orchestration.
    """
    if not _HAS_CERTUS:
        return {
            "backend_status": "unavailable",
            "error": "certus_multi_phase_orchestrator not importable",
        }

    if not serial or not package_name:
        return {
            "backend_status": "unavailable",
            "error": "serial and package_name are required",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.certus_multi_phase_orchestrator import (
            FailPolicy,
            HookType,
        )

        return {
            "backend_status": "real",
            "serial": serial,
            "package_name": package_name,
            "hook_types": [str(t) for t in HookType],
            "fail_policies": [str(p) for p in FailPolicy],
            "description": "Multi-phase certus hook orchestration",
        }
    except Exception as e:
        logger.warning("get_certus_orchestrator_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("scan_api_security", args_schema=APIScanInput)
@standardize_tool_output
def scan_api_security(spec: Dict[str, Any]) -> Dict[str, Any]:
    """Scan an OpenAPI specification for security vulnerabilities.

    Performs end-to-end API security analysis: endpoint analysis, auth
    detection, input validation, and rate limit assessment.
    """
    if not _HAS_API:
        return {
            "backend_status": "unavailable",
            "error": "api_security_scanner not importable",
        }

    if not spec:
        return {
            "backend_status": "unavailable",
            "error": "spec is required",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.api_security_scanner import (
            APISecurityScanner,
        )

        scanner = APISecurityScanner()
        result = scanner.scan(spec)

        return {
            "backend_status": "real",
            "total_findings": len(result.findings) if hasattr(result, "findings") else 0,
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
        }
    except Exception as e:
        logger.warning("scan_api_security failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_performance_profiler_info", args_schema=PerfProfilerInput)
@standardize_tool_output
def get_performance_profiler_info() -> Dict[str, Any]:
    """Get performance profiler information.

    Returns profiling thresholds, profiled tools count, and bottleneck
    detection configuration for tool performance optimization.
    """
    if not _HAS_PERF:
        return {
            "backend_status": "unavailable",
            "error": "performance_profiler not importable",
        }

    try:
        from src.analyzers_unified.ai.agentic_workflow.performance_profiler import (
            PerformanceProfiler,
        )

        profiler = PerformanceProfiler()

        return {
            "backend_status": "real",
            "profiled_tools": len(profiler._profiles) if hasattr(profiler, "_profiles") else 0,
            "thresholds": profiler._thresholds if hasattr(profiler, "_thresholds") else {},
            "description": "Tool execution performance profiling and bottleneck detection",
        }
    except Exception as e:
        logger.warning("get_performance_profiler_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
