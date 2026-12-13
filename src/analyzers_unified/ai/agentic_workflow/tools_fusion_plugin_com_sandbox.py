"""Analysis fusion engine, plugin registry, COM interface, and process sandbox tools.

Top1 rationale (2026-07-26):
- AnalysisFusionEngine fuses static+dynamic+security+advanced results —
  core for unified analysis. Previously a capability island.
- PluginRegistry manages plugin registration and discovery —
  essential for extensible architecture. Previously a capability island.
- COMInterfaceAnalyzer analyzes COM interface security —
  core for Windows component security. Previously a capability island.
- ProcessSandbox provides process-level script execution sandbox —
  essential for safe dynamic analysis. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents fusion results, plugin info, COM findings, or sandbox output.
"""

from __future__ import annotations

import asyncio
import logging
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
_HAS_FUSION = True
_HAS_REGISTRY = True
_HAS_COM = True
_HAS_SANDBOX = True


class FusionInput(BaseModel):
    static_results: Dict[str, Any] = Field(description="Static analysis results")
    dynamic_results: Dict[str, Any] = Field(
        default_factory=dict, description="Dynamic analysis results"
    )
    security_results: Dict[str, Any] = Field(
        default_factory=dict, description="Security check results"
    )
    advanced_results: Dict[str, Any] = Field(
        default_factory=dict, description="Advanced analysis results"
    )


class PluginRegistryInput(BaseModel):
    pass


class ComInterfaceInput(BaseModel):
    strings: list = Field(description="List of strings extracted from binary")
    imports: Optional[Dict[str, list]] = Field(default=None, description="Optional imports dict")


class SandboxRunInput(BaseModel):
    script: str = Field(description="Python script to execute in sandbox")


@tool("fuse_analysis_results", args_schema=FusionInput)
@standardize_tool_output
def fuse_analysis_results(
    static_results: Dict[str, Any],
    dynamic_results: Optional[Dict[str, Any]] = None,
    security_results: Optional[Dict[str, Any]] = None,
    advanced_results: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Fuse multiple analysis results into unified findings.

    Combines static, dynamic, security, and advanced analysis results
    with source weighting and deduplication.
    """
    if not _HAS_FUSION:
        return {
            "backend_status": "unavailable",
            "error": "analysis_fusion_engine not importable",
        }

    if not static_results:
        return {
            "backend_status": "unavailable",
            "error": "static_results is required",
        }

    try:
        from src.analyzers_unified.comprehensive.analysis_fusion_engine import AnalysisFusionEngine

        engine = AnalysisFusionEngine()
        result = asyncio.run(
            engine.fuse(
                static_results,
                dynamic_results or {},
                security_results or {},
                advanced_results or {},
            )
        )

        return {
            "backend_status": "real",
            "result": result,
        }
    except Exception as e:
        logger.warning("fuse_analysis_results failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_plugin_registry_info", args_schema=PluginRegistryInput)
@standardize_tool_output
def get_plugin_registry_info() -> Dict[str, Any]:
    """Get plugin registry information.

    Returns registered plugin classes, their types, and enabled status.
    """
    if not _HAS_REGISTRY:
        return {
            "backend_status": "unavailable",
            "error": "plugin_registry not importable",
        }

    try:
        from src.analyzers_unified.plugins.plugin_registry import PluginRegistry

        registry = PluginRegistry()
        all_classes = registry.get_all_plugin_classes()
        enabled_classes = registry.get_enabled_plugin_classes()

        return {
            "backend_status": "real",
            "total_plugins": len(all_classes),
            "enabled_plugins": len(enabled_classes),
            "plugin_names": [getattr(c, "__name__", str(c)) for c in all_classes],
        }
    except Exception as e:
        logger.warning("get_plugin_registry_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("analyze_com_interfaces", args_schema=ComInterfaceInput)
@standardize_tool_output
def analyze_com_interfaces(
    strings: list,
    imports: Optional[Dict[str, list]] = None,
) -> Dict[str, Any]:
    """Analyze COM interface security in a PE binary.

    Detects dangerous COM interface registrations, CLSID references,
    and method risks from extracted strings and imports.
    """
    if not _HAS_COM:
        return {
            "backend_status": "unavailable",
            "error": "com_interface_analyzer not importable",
        }

    if not strings:
        return {
            "backend_status": "unavailable",
            "error": "strings list is required",
        }

    try:
        from src.analyzers_unified.formats.pe.com_interface_analyzer import COMInterfaceAnalyzer

        analyzer = COMInterfaceAnalyzer()
        result = analyzer.analyze_from_data({"strings": strings, "imports": imports or {}})
        summary = analyzer.get_summary(result) if hasattr(analyzer, "get_summary") else {}

        return {
            "backend_status": "real",
            "total_strings": len(strings),
            "result": result.to_dict() if hasattr(result, "to_dict") else {},
            "summary": summary,
        }
    except Exception as e:
        logger.warning("analyze_com_interfaces failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("run_sandboxed_script", args_schema=SandboxRunInput)
@standardize_tool_output
def run_sandboxed_script(script: str) -> Dict[str, Any]:
    """Run a Python script in a process-level sandbox.

    Executes the script in an isolated subprocess with resource limits
    (memory, CPU, timeout) and AST validation for dangerous imports.
    """
    if not _HAS_SANDBOX:
        return {
            "backend_status": "unavailable",
            "error": "process_sandbox not importable",
        }

    if not script:
        return {
            "backend_status": "unavailable",
            "error": "script is required",
        }

    try:
        from src.analyzers_unified.exploit.sandbox.process_sandbox import ProcessSandbox

        sandbox = ProcessSandbox()

        if not sandbox.is_available():
            return {
                "backend_status": "unavailable",
                "error": "Process sandbox not available",
            }

        result = sandbox.run(script)

        return {
            "backend_status": "real",
            "status": str(result.status) if hasattr(result, "status") else "unknown",
            "output": result.output if hasattr(result, "output") else "",
            "error": result.error if hasattr(result, "error") else "",
            "duration_seconds": (
                result.duration_seconds if hasattr(result, "duration_seconds") else 0
            ),
        }
    except Exception as e:
        logger.warning("run_sandboxed_script failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
