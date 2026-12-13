"""CVSS 3.1 score estimation tools from CWE IDs.

Top1 rationale (2026-07-26):
- CVSS scoring is a core deliverable of every security product report.
- cvss_estimator.py has NVD-statistical CWE-to-CVSS mappings but was not
  reachable from any @tool or product path (capability island).
- Wiring it makes CVSS enrichment available to full_scan, SaaS, and API paths.

Honesty contract:
- backend_status=real when the CWE is in the NVD statistical table.
- backend_status=unavailable when the CWE is unknown — never invents a score.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List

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


try:
    from src.analyzers_unified.reporting.cvss_estimator import (
        enrich_findings_with_cvss,
        estimate_cvss_details,
    )

    _HAS_CVSS_ENGINE = True
except ImportError as e:
    _HAS_CVSS_ENGINE = False
    logger.debug("cvss_estimator engine unavailable: %s", e)


class CvssEstimateInput(BaseModel):
    cwe_id: str = Field(description="CWE identifier, e.g. CWE-78 or 78")


class CvssEnrichInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(
        description="List of finding dicts; each may have cwe_id or cwe field"
    )


@tool("estimate_cvss_score", args_schema=CvssEstimateInput)
@standardize_tool_output
def estimate_cvss_score(cwe_id: str) -> Dict[str, Any]:
    """Estimate CVSS 3.1 base score from a CWE ID using NVD statistical data.

    Returns score, severity_label, attack_vector, and impact_type.
    Returns backend_status=unavailable for unknown CWEs — never invents a score.
    """
    if not _HAS_CVSS_ENGINE:
        return {
            "backend_status": "unavailable",
            "error": "cvss_estimator engine not importable",
            "score": None,
        }

    try:
        details = estimate_cvss_details(cwe_id)
        if details["score"] is None:
            return {
                "backend_status": "unavailable",
                "cwe_id": cwe_id,
                "score": None,
                "severity_label": "unknown",
                "reason": f"CWE {cwe_id} not in NVD statistical table",
            }
        return {
            "backend_status": "real",
            "cwe_id": cwe_id,
            "score": details["score"],
            "severity_label": details["severity_label"],
            "attack_vector": details["attack_vector"],
            "impact_type": details["impact_type"],
        }
    except Exception as e:
        logger.warning("estimate_cvss_score failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
            "score": None,
        }


@tool("enrich_findings_with_cvss", args_schema=CvssEnrichInput)
@standardize_tool_output
def enrich_findings_with_cvss_tool(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Add cvss_score and cvss_severity to each finding dict based on its CWE.

    Enriches findings in-place and returns the enriched list with statistics.
    Findings with unknown CWEs are left unmodified (no invented scores).
    """
    if not _HAS_CVSS_ENGINE:
        return {
            "backend_status": "unavailable",
            "error": "cvss_estimator engine not importable",
            "enriched_count": 0,
        }

    try:
        enriched = enrich_findings_with_cvss(findings)
        enriched_count = sum(1 for f in enriched if f.get("cvss_score") is not None)
        return {
            "backend_status": "real",
            "total_findings": len(enriched),
            "enriched_count": enriched_count,
            "findings": enriched,
        }
    except Exception as e:
        logger.warning("enrich_findings_with_cvss failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
            "enriched_count": 0,
        }
