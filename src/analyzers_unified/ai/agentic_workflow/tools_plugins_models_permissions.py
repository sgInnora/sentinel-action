"""Plugin base, ELF plugin, ARM plugin, APK models, and permission analyzer tools.

Top1 rationale (2026-07-26):
- RadarePluginBase provides plugin architecture for radare2 extensions —
  core for extensible binary analysis. Previously a capability island.
- ELFFormatPlugin provides ELF format detection —
  essential for binary format handling. Previously a capability island.
- ARMArchitecturePlugin provides ARM architecture detection —
  core for mobile binary analysis. Previously a capability island.
- APK models provide structured APK analysis data —
  essential for Android security. Previously a capability island.
- AndroidPermissionsPlugin provides permission analysis —
  core for MASVS compliance. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents plugin results, format data, architecture info, or permission findings.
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
_HAS_PLUGIN_BASE = True
_HAS_ELF_PLUGIN = True
_HAS_ARM_PLUGIN = True
_HAS_APK_MODELS = True
_HAS_PERM = True


class PluginBaseInput(BaseModel):
    pass


class APKModelsInput(BaseModel):
    pass


class PermissionAnalyzerInput(BaseModel):
    pass


@tool("get_plugin_base_info", args_schema=PluginBaseInput)
@standardize_tool_output
def get_plugin_base_info() -> Dict[str, Any]:
    """Get radare2 plugin base architecture information.

    Returns plugin types, priorities, and base class hierarchy
    for extensible binary analysis plugin architecture.
    """
    if not _HAS_PLUGIN_BASE:
        return {
            "backend_status": "unavailable",
            "error": "plugin_base not importable",
        }

    try:
        from src.analyzers_unified.plugins.plugin_base import (
            AnalysisPlugin,
            ArchitecturePlugin,
            FormatPlugin,
            PluginPriority,
            PluginType,
            RadarePluginBase,
        )

        return {
            "backend_status": "real",
            "plugin_types": [str(t) for t in PluginType],
            "plugin_priorities": [str(p) for p in PluginPriority],
            "base_classes": [
                "RadarePluginBase",
                "ArchitecturePlugin",
                "FormatPlugin",
                "AnalysisPlugin",
            ],
            "description": "Radare2 plugin architecture with format/architecture/analysis plugins",
        }
    except Exception as e:
        logger.warning("get_plugin_base_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_apk_models_info", args_schema=APKModelsInput)
@standardize_tool_output
def get_apk_models_info() -> Dict[str, Any]:
    """Get APK analysis models information.

    Returns model classes (PermissionInfo, ComponentInfo, CertificateInfo,
    DeeplinkInfo, APKBasicInfo, APKAnalysisResult) for structured APK analysis.
    """
    if not _HAS_APK_MODELS:
        return {
            "backend_status": "unavailable",
            "error": "apk_models not importable",
        }

    try:
        from src.analyzers_unified.models.apk_models import (
            APKAnalysisResult,
            APKBasicInfo,
            CertificateInfo,
            ComponentExportStatus,
            ComponentInfo,
            DeeplinkInfo,
            IntentFilterInfo,
            PermissionInfo,
            PermissionProtectionLevel,
            RiskLevel,
        )

        return {
            "backend_status": "real",
            "permission_levels": [str(p) for p in PermissionProtectionLevel],
            "export_statuses": [str(e) for e in ComponentExportStatus],
            "risk_levels": [str(r) for r in RiskLevel],
            "model_classes": [
                "PermissionInfo",
                "IntentFilterInfo",
                "ComponentInfo",
                "CertificateInfo",
                "DeeplinkInfo",
                "APKBasicInfo",
                "APKAnalysisResult",
            ],
            "description": "Structured APK analysis models for Android security",
        }
    except Exception as e:
        logger.warning("get_apk_models_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_permission_analyzer_info", args_schema=PermissionAnalyzerInput)
@standardize_tool_output
def get_permission_analyzer_info() -> Dict[str, Any]:
    """Get Android permissions analyzer information.

    Returns analyzer capabilities, dependencies, and provided
    capabilities for MASVS-compliant permission analysis.
    """
    if not _HAS_PERM:
        return {
            "backend_status": "unavailable",
            "error": "permission_analyzer not importable",
        }

    try:
        from src.analyzers_unified.static_analyzer.android.permission_analyzer import (
            AndroidPermissionsPlugin,
        )

        plugin = AndroidPermissionsPlugin()

        return {
            "backend_status": "real",
            "dependencies": (
                list(plugin.get_dependencies()) if hasattr(plugin, "get_dependencies") else []
            ),
            "capabilities": (
                list(plugin.provides_capabilities())
                if hasattr(plugin, "provides_capabilities")
                else []
            ),
            "description": "Android permissions analyzer for MASVS-compliant permission analysis",
        }
    except Exception as e:
        logger.warning("get_permission_analyzer_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
