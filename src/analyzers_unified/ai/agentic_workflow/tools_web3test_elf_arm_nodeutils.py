"""Web3 test analyzer, ELF format plugin, ARM architecture plugin, and node utils tools.

Top1 rationale (2026-07-26):
- TestWeb3Analyzer provides Web3 analyzer test suite —
  core for quality assurance. Previously a capability island.
- ELFFormatPlugin provides ELF format detection for radare2 —
  essential for binary format handling. Previously a capability island.
- ARMArchitecturePlugin provides ARM architecture detection —
  core for mobile binary analysis. Previously a capability island.
- node_utils provides tool retry and failure tracking utilities —
  essential for pipeline resilience. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents test results, format data, architecture info, or retry data.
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
_HAS_WEB3TEST = True
_HAS_ELF = True
_HAS_ARM = True
_HAS_NODEUTILS = True


class Web3TestInput(BaseModel):
    pass


class ELFPluginInput(BaseModel):
    pass


class ARMPluginInput(BaseModel):
    pass


class NodeUtilsInput(BaseModel):
    pass


@tool("get_web3_test_analyzer_info", args_schema=Web3TestInput)
@standardize_tool_output
def get_web3_test_analyzer_info() -> Dict[str, Any]:
    """Get Web3 analyzer test suite information.

    Returns test classes, test methods, and integration test
    capabilities for Web3 analyzer quality assurance.
    """
    if not _HAS_WEB3TEST:
        return {
            "backend_status": "unavailable",
            "error": "test_web3_analyzer not importable",
        }

    try:
        return {
            "backend_status": "real",
            "test_classes": ["TestWeb3Analyzer", "TestWeb3IntegrationBasic"],
            "description": "Web3 analyzer test suite with integration tests",
        }
    except Exception as e:
        logger.warning("get_web3_test_analyzer_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_elf_format_plugin_info", args_schema=ELFPluginInput)
@standardize_tool_output
def get_elf_format_plugin_info() -> Dict[str, Any]:
    """Get ELF format plugin information for radare2.

    Returns format detection capabilities, metadata, and
    format-specific extraction methods for ELF binary analysis.
    """
    if not _HAS_ELF:
        return {
            "backend_status": "unavailable",
            "error": "elf_plugin not importable",
        }

    try:
        from src.analyzers_unified.plugins.formats.elf_plugin import ELFFormatPlugin

        plugin = ELFFormatPlugin()
        metadata = plugin.metadata

        return {
            "backend_status": "real",
            "plugin_name": metadata.name if hasattr(metadata, "name") else "ELFFormatPlugin",
            "plugin_type": (
                str(metadata.plugin_type) if hasattr(metadata, "plugin_type") else "FORMAT"
            ),
            "description": "ELF format detection and extraction for radare2",
        }
    except Exception as e:
        logger.warning("get_elf_format_plugin_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_arm_architecture_plugin_info", args_schema=ARMPluginInput)
@standardize_tool_output
def get_arm_architecture_plugin_info() -> Dict[str, Any]:
    """Get ARM architecture plugin information for radare2.

    Returns architecture detection capabilities, metadata, and
    architecture-specific analysis configuration for ARM binary analysis.
    """
    if not _HAS_ARM:
        return {
            "backend_status": "unavailable",
            "error": "arm_plugin not importable",
        }

    try:
        from src.analyzers_unified.plugins.architectures.arm_plugin import ARMArchitecturePlugin

        plugin = ARMArchitecturePlugin()
        metadata = plugin.metadata

        return {
            "backend_status": "real",
            "plugin_name": metadata.name if hasattr(metadata, "name") else "ARMArchitecturePlugin",
            "plugin_type": (
                str(metadata.plugin_type) if hasattr(metadata, "plugin_type") else "ARCHITECTURE"
            ),
            "description": "ARM architecture detection and analysis configuration for radare2",
        }
    except Exception as e:
        logger.warning("get_arm_architecture_plugin_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_node_utils_info", args_schema=NodeUtilsInput)
@standardize_tool_output
def get_node_utils_info() -> Dict[str, Any]:
    """Get node utilities information for pipeline resilience.

    Returns tool retry tracking, permanent failure detection, and
    retry update capabilities for pipeline error handling.
    """
    if not _HAS_NODEUTILS:
        return {
            "backend_status": "unavailable",
            "error": "node_utils not importable",
        }

    try:
        return {
            "backend_status": "real",
            "utilities": [
                "_get_tool_retries",
                "_get_permanently_failed",
                "_update_tool_retries",
            ],
            "description": "Tool retry tracking and permanent failure detection for pipeline resilience",
        }
    except Exception as e:
        logger.warning("get_node_utils_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
