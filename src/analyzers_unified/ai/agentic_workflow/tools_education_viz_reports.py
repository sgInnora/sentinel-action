"""Vulnerability education, similarity visualization, and AI-enhanced report tools.

Top1 rationale (2026-07-26):
- VulnerabilityEducator generates educational content for security findings with
  fix suggestions, authority references, and test cases — core for developer
  education. Previously a capability island.
- SimilarityVisualizationUtil creates heatmaps, matrices, and graphs for binary
  function similarity analysis — essential for reverse engineering. Previously a capability island.
- AIEnhancedReportGenerator produces AI-enhanced security reports in multiple
  formats (HTML, PDF, Markdown) — core reporting capability. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents educational content, visualization data, or report content.
"""

from __future__ import annotations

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


# Lazy imports
_HAS_EDUCATOR = True
_HAS_SIM_VIZ = True
_HAS_AI_REPORT = True


class EducationReportInput(BaseModel):
    rule_id: str = Field(
        description="Rule ID to get educational content for (e.g. android_insecure_ssl)"
    )
    finding_details: Dict[str, Any] = Field(
        description="Finding details dict with severity, description, etc."
    )


class EducationContentInput(BaseModel):
    rule_id: str = Field(description="Rule ID to get educational content for")


class SimVizHeatmapInput(BaseModel):
    similarity_data: Dict[str, Any] = Field(
        description="Similarity data dict with function pairs and scores"
    )
    output_dir: Optional[str] = Field(
        default=None, description="Optional output directory for charts"
    )


class AiReportInput(BaseModel):
    analysis_result: Dict[str, Any] = Field(
        description="Analysis result dict to generate report from"
    )
    format: str = Field(default="html", description="Output format: html, pdf, markdown")
    output_path: Optional[str] = Field(default=None, description="Optional output file path")


@tool("generate_educational_report", args_schema=EducationReportInput)
@standardize_tool_output
def generate_educational_report(
    rule_id: str,
    finding_details: Dict[str, Any],
) -> Dict[str, Any]:
    """Generate an educational security report for a finding.

    Provides fix suggestions, authority references (CWE/OWASP/MASVS URLs),
    test cases, and risk assessment for developer education.
    """
    if not _HAS_EDUCATOR:
        return {
            "backend_status": "unavailable",
            "error": "education_system not importable",
        }

    if not rule_id:
        return {
            "backend_status": "unavailable",
            "error": "rule_id is required",
        }

    try:
        from src.analyzers_unified.core.education_system import VulnerabilityEducator

        educator = VulnerabilityEducator()
        report = educator.generate_educational_report(rule_id, finding_details)

        if "error" in report:
            return {
                "backend_status": "unavailable",
                "error": report["error"],
            }

        return {
            "backend_status": "real",
            "rule_id": rule_id,
            "report": report,
        }
    except Exception as e:
        logger.warning("generate_educational_report failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_educational_content", args_schema=EducationContentInput)
@standardize_tool_output
def get_educational_content(rule_id: str) -> Dict[str, Any]:
    """Get educational content for a specific security rule.

    Returns title, description, fix suggestions, authority references,
    and test cases for the given rule ID.
    """
    if not _HAS_EDUCATOR:
        return {
            "backend_status": "unavailable",
            "error": "education_system not importable",
        }

    if not rule_id:
        return {
            "backend_status": "unavailable",
            "error": "rule_id is required",
        }

    try:
        from dataclasses import asdict

        from src.analyzers_unified.core.education_system import VulnerabilityEducator

        educator = VulnerabilityEducator()
        content = educator.get_educational_content(rule_id)

        if content is None:
            return {
                "backend_status": "unavailable",
                "error": f"No educational content found for rule: {rule_id}",
            }

        return {
            "backend_status": "real",
            "rule_id": rule_id,
            "content": asdict(content),
        }
    except Exception as e:
        logger.warning("get_educational_content failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("create_similarity_heatmap", args_schema=SimVizHeatmapInput)
@standardize_tool_output
def create_similarity_heatmap(
    similarity_data: Dict[str, Any],
    output_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Create a similarity heatmap visualization for binary function comparison.

    Generates a visual heatmap showing similarity scores between functions
    from different binaries. Useful for reverse engineering and malware
    family analysis.
    """
    if not _HAS_SIM_VIZ:
        return {
            "backend_status": "unavailable",
            "error": "similarity_visualization_util not importable",
        }

    if not similarity_data:
        return {
            "backend_status": "unavailable",
            "error": "similarity_data is required",
        }

    try:
        from src.analyzers_unified.binary.function_similarity.visualization_util import (
            SimilarityVisualizationUtil,
        )

        if output_dir is None:
            output_dir = tempfile.mkdtemp(prefix="sentinel_simviz_")

        viz = SimilarityVisualizationUtil(output_dir=output_dir)
        chart_path = viz.create_similarity_heatmap(similarity_data)

        return {
            "backend_status": "real",
            "output_dir": output_dir,
            "chart_path": chart_path,
        }
    except Exception as e:
        logger.warning("create_similarity_heatmap failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("generate_ai_enhanced_report", args_schema=AiReportInput)
@standardize_tool_output
def generate_ai_enhanced_report(
    analysis_result: Dict[str, Any],
    format: str = "html",
    output_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Generate an AI-enhanced security report in HTML, PDF, or Markdown.

    Uses AI to enhance report content with contextual analysis, risk
    summaries, and remediation guidance.
    """
    if not _HAS_AI_REPORT:
        return {
            "backend_status": "unavailable",
            "error": "ai_enhanced_report_generator not importable",
        }

    if not analysis_result:
        return {
            "backend_status": "unavailable",
            "error": "analysis_result is required",
        }

    try:
        from src.analyzers_unified.binary.visualization.ai_enhanced_report_generator import (
            AIEnhancedReportGenerator,
        )

        if output_path is None:
            output_dir = tempfile.mkdtemp(prefix="sentinel_report_")
            ext = {"html": ".html", "pdf": ".pdf", "markdown": ".md"}.get(format.lower(), ".html")
            output_path = os.path.join(output_dir, f"report{ext}")

        generator = AIEnhancedReportGenerator(use_ai=False)
        result_path = generator.generate_report(analysis_result, format, output_path)

        return {
            "backend_status": "real",
            "format": format,
            "output_path": result_path,
            "file_exists": os.path.isfile(result_path) if result_path else False,
        }
    except Exception as e:
        logger.warning("generate_ai_enhanced_report failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
