"""Integration manager, plugin manager, and model hot-reload tools.

Top1 rationale (2026-07-26):
- IntegrationManager provides unified binary analysis across all formats (PE/ELF/Mach-O/APK)
  with tool selection — core platform orchestration. Previously a capability island.
- PluginManager discovers and loads binary analysis plugins for different file formats —
  essential for extensibility. Previously a capability island.
- ModelHotReload manages AI model lifecycle with hot-reload support —
  core AI infrastructure. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents analysis results, plugin info, or model status.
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
_HAS_INTEGRATION = True
_HAS_PLUGIN_MGR = True
_HAS_HOT_RELOAD = True


class IntegrationAnalyzeInput(BaseModel):
    file_path: str = Field(description="Path to the binary file to analyze")
    analyze_type: str = Field(default="basic", description="Analysis type: basic, deep, security")
    tools: List[str] = Field(default_factory=list, description="Tools to use: ghidra, mobsf, all")


class PluginInfoInput(BaseModel):
    format_type: Optional[str] = Field(
        default=None, description="Optional format filter: pe, apk, elf"
    )


class ModelReloadInput(BaseModel):
    model_name: str = Field(description="Name of the model to reload")


class ModelListInput(BaseModel):
    pass


@tool("analyze_binary_integrated", args_schema=IntegrationAnalyzeInput)
@standardize_tool_output
def analyze_binary_integrated(
    file_path: str,
    analyze_type: str = "basic",
    tools: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Analyze a binary file using the integration manager.

    Supports all major binary formats (PE, ELF, Mach-O, APK) with
    configurable analysis depth and tool selection.
    """
    if not _HAS_INTEGRATION:
        return {
            "backend_status": "unavailable",
            "error": "integration_manager not importable",
        }

    if not file_path or not os.path.isfile(file_path):
        return {
            "backend_status": "unavailable",
            "error": f"file not found: {file_path}",
        }

    try:
        from src.analyzers_unified.binary.integrations.integration_manager import IntegrationManager

        manager = IntegrationManager()
        options = {
            "analyze_type": analyze_type,
            "tools": tools or ["all"],
        }
        result = manager.analyze_binary(file_path, options=options)

        return {
            "backend_status": "real",
            "file_path": file_path,
            "analyze_type": analyze_type,
            "result": result,
        }
    except Exception as e:
        logger.warning("analyze_binary_integrated failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_plugin_info", args_schema=PluginInfoInput)
@standardize_tool_output
def get_plugin_info(format_type: Optional[str] = None) -> Dict[str, Any]:
    """Get information about available binary analysis plugins.

    Discovers and lists all available plugins for different file formats
    (PE, APK, ELF, etc.). Optionally filter by format type.
    """
    if not _HAS_PLUGIN_MGR:
        return {
            "backend_status": "unavailable",
            "error": "plugin_manager not importable",
        }

    try:
        from src.analyzers_unified.binary.plugins.plugin_manager import PluginManager

        manager = PluginManager()
        manager.discover_plugins()
        formats = manager.get_available_formats()
        info = manager.get_plugin_info(format_type=format_type)

        return {
            "backend_status": "real",
            "available_formats": formats,
            "plugin_info": info,
        }
    except Exception as e:
        logger.warning("get_plugin_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("list_registered_models", args_schema=ModelListInput)
@standardize_tool_output
def list_registered_models() -> Dict[str, Any]:
    """List all registered AI models with their status.

    Returns model names, versions, status (loaded/unloaded/error),
    and metrics (if available).
    """
    if not _HAS_HOT_RELOAD:
        return {
            "backend_status": "unavailable",
            "error": "model_hot_reload not importable",
        }

    try:
        from src.analyzers_unified.binary.model_hot_reload import ModelHotReloader

        manager = ModelHotReloader()
        models = manager.get_all_models()

        return {
            "backend_status": "real",
            "total_models": len(models),
            "models": [
                {
                    "name": m.name if hasattr(m, "name") else str(m),
                    "status": str(m.status) if hasattr(m, "status") else "unknown",
                    "version": m.version if hasattr(m, "version") else None,
                }
                for m in models
            ],
        }
    except Exception as e:
        logger.warning("list_registered_models failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("reload_ai_model", args_schema=ModelReloadInput)
@standardize_tool_output
def reload_ai_model(model_name: str) -> Dict[str, Any]:
    """Hot-reload an AI model without restarting the service.

    Useful for updating models in production without downtime.
    Returns the new model status after reload.
    """
    if not _HAS_HOT_RELOAD:
        return {
            "backend_status": "unavailable",
            "error": "model_hot_reload not importable",
        }

    if not model_name:
        return {
            "backend_status": "unavailable",
            "error": "model_name is required",
        }

    try:
        from src.analyzers_unified.binary.model_hot_reload import ModelHotReloader

        manager = ModelHotReloader()
        success = manager.reload_model(model_name)

        return {
            "backend_status": "real",
            "model_name": model_name,
            "reloaded": success,
        }
    except Exception as e:
        logger.warning("reload_ai_model failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
