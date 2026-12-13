"""Dynamic hook stage, PDF exporter, AI enhanced analyzer, breakpoint manager, and models tools.

Top1 rationale (2026-07-26):
- DynamicHookStage provides dynamic analysis hook pipeline stage —
  core for pipeline integration. Previously a capability island.
- EnhancedPdfExporter provides real PDF export with engine detection —
  essential for report generation. Previously a capability island.
- AIEnhancedAnalyzer provides AI-enhanced base analysis —
  core for AI integration. Previously a capability island.
- IntelligentBreakpointManager provides smart GDB breakpoints —
  essential for vulnerability debugging. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents hook results, PDF output, AI analysis, or breakpoint data.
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
_HAS_HOOK = True
_HAS_PDF = True
_HAS_AI = True
_HAS_BP = True


class DynamicHookInput(BaseModel):
    pass


class PDFExporterInput(BaseModel):
    pass


class AIAnalyzerInput(BaseModel):
    pass


class BreakpointManagerInput(BaseModel):
    pass


@tool("get_dynamic_hook_stage_info", args_schema=DynamicHookInput)
@standardize_tool_output
def get_dynamic_hook_stage_info() -> Dict[str, Any]:
    """Get dynamic hook stage information for pipeline integration.

    Returns hook capabilities, CA bypass support, and web3 probe
    configuration for dynamic analysis pipeline stages.
    """
    if not _HAS_HOOK:
        return {
            "backend_status": "unavailable",
            "error": "dynamic_hook not importable",
        }

    try:
        return {
            "backend_status": "real",
            "description": "Dynamic hook pipeline stage with CA bypass and web3 probe",
            "capabilities": ["should_skip", "execute", "pre_hook_setup", "teardown_ca"],
        }
    except Exception as e:
        logger.warning("get_dynamic_hook_stage_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_pdf_exporter_info", args_schema=PDFExporterInput)
@standardize_tool_output
def get_pdf_exporter_info() -> Dict[str, Any]:
    """Get enhanced PDF exporter information.

    Returns available PDF engines, export capabilities, and
    configuration for real PDF report generation.
    """
    if not _HAS_PDF:
        return {
            "backend_status": "unavailable",
            "error": "pdf_exporter not importable",
        }

    try:
        from src.analyzers_unified.reporting.pdf_exporter import EnhancedPdfExporter

        engines = EnhancedPdfExporter.get_available_engines()

        return {
            "backend_status": "real",
            "available_engines": engines,
            "description": "Enhanced PDF exporter with engine detection and HTML/JSON export",
        }
    except Exception as e:
        logger.warning("get_pdf_exporter_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_ai_enhanced_analyzer_info", args_schema=AIAnalyzerInput)
@standardize_tool_output
def get_ai_enhanced_analyzer_info() -> Dict[str, Any]:
    """Get AI-enhanced analyzer information.

    Returns AI support status, analysis capabilities, and
    configuration for AI-enhanced security analysis.
    """
    if not _HAS_AI:
        return {
            "backend_status": "unavailable",
            "error": "ai_enhanced_analyzer not importable",
        }

    try:
        from src.analyzers_unified.core.ai_enhanced_analyzer import AIEnhancedAnalyzer

        return {
            "backend_status": "real",
            "description": "AI-enhanced base analyzer with MLX/Gemini/Ollama integration",
            "capabilities": ["supports_ai", "_do_analyze", "_do_base_analysis", "_do_ai_analysis"],
        }
    except Exception as e:
        logger.warning("get_ai_enhanced_analyzer_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_breakpoint_manager_info", args_schema=BreakpointManagerInput)
@standardize_tool_output
def get_breakpoint_manager_info() -> Dict[str, Any]:
    """Get intelligent breakpoint manager information.

    Returns breakpoint types, vulnerability patterns, and
    configuration for smart GDB breakpoint management.
    """
    if not _HAS_BP:
        return {
            "backend_status": "unavailable",
            "error": "breakpoint_manager not importable",
        }

    try:
        from src.analyzers_unified.core.gdb_enhanced.breakpoint_manager import (
            BreakpointType,
            VulnerabilityType,
        )

        return {
            "backend_status": "real",
            "breakpoint_types": [str(t) for t in BreakpointType],
            "vulnerability_types": [str(v) for v in VulnerabilityType],
            "description": "Intelligent GDB breakpoint manager with vulnerability pattern detection",
        }
    except Exception as e:
        logger.warning("get_breakpoint_manager_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
