"""Sandbox integration, AI visualization, and Ghidra result parsing tools.

Top1 rationale (2026-07-26):
- SandboxIntegration submits samples to malware sandboxes (Cuckoo, etc.) and
  extracts behavioral reports with MITRE ATT&CK TTP mapping — core dynamic analysis.
- AIEnhancedVisualizationEngine generates security radar charts, risk distribution
  pies, and permission bar charts — essential for report visualization.
- GhidraResultParser parses Ghidra analysis output (functions, strings, imports,
  security features, vulnerabilities) — core binary reverse engineering.
- All three were capability islands: not reachable from any @tool or product path.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents sandbox results, visualization outputs, or Ghidra findings.
"""

from __future__ import annotations

import asyncio
import logging
import os
import tempfile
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


# Lazy imports to avoid package init chains
_HAS_SANDBOX = True
_HAS_VIZ = True
_HAS_GHIDRA = True


class SandboxSubmitInput(BaseModel):
    sample_path: str = Field(description="Path to the sample file to submit")
    sandbox_type: str = Field(default="cuckoo", description="Sandbox type: cuckoo, etc.")


class SandboxResultInput(BaseModel):
    task_id: str = Field(description="Sandbox task ID to get results for")


class VizGenerateInput(BaseModel):
    analysis_result: Dict[str, Any] = Field(description="Analysis result dict to visualize")
    output_dir: Optional[str] = Field(
        default=None, description="Optional output directory for charts"
    )


class GhidraParseInput(BaseModel):
    ghidra_output: Dict[str, Any] = Field(description="Ghidra raw analysis output dict")


@tool("submit_to_sandbox_ghidra", args_schema=SandboxSubmitInput)
@standardize_tool_output
def submit_to_sandbox_ghidra(sample_path: str, sandbox_type: str = "cuckoo") -> Dict[str, Any]:
    """Submit a sample file to a malware sandbox for behavioral analysis.

    Submits the sample and returns a task ID for tracking. Results include
    file operations, network activity, process events, and MITRE ATT&CK TTPs.
    """
    if not _HAS_SANDBOX:
        return {
            "backend_status": "unavailable",
            "error": "sandbox_integration not importable",
        }

    if not sample_path or not os.path.isfile(sample_path):
        return {
            "backend_status": "unavailable",
            "error": f"sample not found: {sample_path}",
        }

    try:
        from src.analyzers_unified.binary.sandbox_integration import SandboxIntegration, SandboxType

        st_map = {"cuckoo": SandboxType.CUCKOO}
        st = st_map.get(sandbox_type.lower(), SandboxType.CUCKOO)

        integration = SandboxIntegration(sandbox_type=st)

        with open(sample_path, "rb") as f:
            sample_data = f.read()

        task_id = integration.submit(sample_data)

        return {
            "backend_status": "real",
            "sample_path": sample_path,
            "sandbox_type": sandbox_type,
            "task_id": task_id,
        }
    except Exception as e:
        logger.warning("submit_to_sandbox failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_sandbox_result", args_schema=SandboxResultInput)
@standardize_tool_output
def get_sandbox_result(task_id: str) -> Dict[str, Any]:
    """Get the behavioral analysis result from a sandbox submission.

    Returns file operations, network activity, process events, MITRE ATT&CK
    TTPs, and sandbox evasion indicators.
    """
    if not _HAS_SANDBOX:
        return {
            "backend_status": "unavailable",
            "error": "sandbox_integration not importable",
        }

    try:
        from src.analyzers_unified.binary.sandbox_integration import SandboxIntegration

        integration = SandboxIntegration()
        result = integration.get_result(task_id)

        if result is None:
            return {
                "backend_status": "unavailable",
                "error": f"no result for task_id: {task_id}",
            }

        iocs = integration.extract_iocs(result)

        return {
            "backend_status": "real",
            "task_id": task_id,
            "behavior_report": (
                result.behavior_report.to_dict()
                if hasattr(result, "behavior_report") and hasattr(result.behavior_report, "to_dict")
                else {}
            ),
            "iocs": iocs,
            "summary": integration.get_summary(),
        }
    except Exception as e:
        logger.warning("get_sandbox_result failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("generate_visualization_charts", args_schema=VizGenerateInput)
@standardize_tool_output
def generate_visualization_charts(
    analysis_result: Dict[str, Any],
    output_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Generate security visualization charts from analysis results.

    Produces radar charts (security posture), pie charts (risk distribution),
    and bar charts (permissions) as image files.
    """
    if not _HAS_VIZ:
        return {
            "backend_status": "unavailable",
            "error": "ai_enhanced_visualization_engine not importable",
        }

    if not analysis_result:
        return {
            "backend_status": "unavailable",
            "error": "analysis_result is required",
        }

    try:
        from src.analyzers_unified.binary.visualization.ai_enhanced_visualization_engine import (
            AIEnhancedVisualizationEngine,
        )

        if output_dir is None:
            output_dir = tempfile.mkdtemp(prefix="sentinel_viz_")

        engine = AIEnhancedVisualizationEngine(use_ai=False)
        charts = engine.generate_graphs(analysis_result, output_dir)

        return {
            "backend_status": "real",
            "output_dir": output_dir,
            "charts": charts,
            "chart_count": len(charts),
        }
    except Exception as e:
        logger.warning("generate_visualization_charts failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("parse_ghidra_result", args_schema=GhidraParseInput)
@standardize_tool_output
def parse_ghidra_result(ghidra_output: Dict[str, Any]) -> Dict[str, Any]:
    """Parse Ghidra analysis output into structured security findings.

    Extracts functions, strings, imports, exports, memory blocks, cross-references,
    security features, and vulnerability findings from Ghidra's raw output.
    """
    if not _HAS_GHIDRA:
        return {
            "backend_status": "unavailable",
            "error": "ghidra_result_parser not importable",
        }

    if not ghidra_output:
        return {
            "backend_status": "unavailable",
            "error": "ghidra_output is required",
        }

    try:
        from src.analyzers_unified.core.ghidra_native.result_parser import GhidraResultParser

        parser = GhidraResultParser()
        result = asyncio.run(parser.parse_analysis_result(ghidra_output))

        return {
            "backend_status": "real",
            "program_info": result.program_info if hasattr(result, "program_info") else {},
            "functions_count": len(result.functions) if hasattr(result, "functions") else 0,
            "strings_count": len(result.strings) if hasattr(result, "strings") else 0,
            "imports_count": len(result.imports) if hasattr(result, "imports") else 0,
            "exports_count": len(result.exports) if hasattr(result, "exports") else 0,
            "security_features": [
                f.to_dict() if hasattr(f, "to_dict") else str(f)
                for f in (result.security_features if hasattr(result, "security_features") else [])
            ],
            "vulnerabilities": [
                v.to_dict() if hasattr(v, "to_dict") else str(v)
                for v in (result.vulnerabilities if hasattr(result, "vulnerabilities") else [])
            ],
        }
    except Exception as e:
        logger.warning("parse_ghidra_result failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
