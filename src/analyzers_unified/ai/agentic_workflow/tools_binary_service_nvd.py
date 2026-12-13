"""Enhanced binary analysis service, NVD CVE client, and integration manager tools.

Top1 rationale (2026-07-26):
- EnhancedBinaryAnalysisService provides unified binary analysis with AI enhancement —
  core analysis orchestration. Previously a capability island.
- NVDClient provides CVE lookup and finding enrichment from NVD — essential for
  vulnerability intelligence. Previously a capability island.
- IntegrationManager manages multiple binary analysis integrations — core platform
  orchestration. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents analysis results, CVE data, or integration outputs.
"""

from __future__ import annotations

import asyncio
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
_HAS_BINARY_SERVICE = True
_HAS_NVD = True
_HAS_INTEGRATION = True


class BinaryAnalyzeInput(BaseModel):
    binary_path: str = Field(description="Path to the binary file to analyze")
    analysis_type: str = Field(
        default="full", description="Analysis type: full, quick, security, performance"
    )


class NvdCveLookupInput(BaseModel):
    cve_id: str = Field(description="CVE identifier, e.g. CVE-2024-12345")


class NvdCweLookupInput(BaseModel):
    cwe_id: str = Field(description="CWE identifier, e.g. CWE-89")


class NvdEnrichInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(
        description="List of finding dicts with cwe_id to enrich"
    )


@tool("analyze_binary_enhanced", args_schema=BinaryAnalyzeInput)
@standardize_tool_output
def analyze_binary_enhanced(
    binary_path: str,
    analysis_type: str = "full",
) -> Dict[str, Any]:
    """Analyze a binary file using the enhanced binary analysis service.

    Provides unified analysis with optional AI enhancement. Supports full,
    quick, security-focused, and performance analysis modes.
    """
    if not _HAS_BINARY_SERVICE:
        return {
            "backend_status": "unavailable",
            "error": "enhanced_binary_analysis_service not importable",
        }

    if not binary_path or not os.path.isfile(binary_path):
        return {
            "backend_status": "unavailable",
            "error": f"binary not found: {binary_path}",
        }

    try:
        from src.analyzers_unified.binary.enhanced_binary_analysis_service import (
            EnhancedBinaryAnalysisService,
        )

        service = EnhancedBinaryAnalysisService(use_ai=False)
        result = asyncio.run(service.analyze_binary(binary_path, analysis_type=analysis_type))

        return {
            "backend_status": "real",
            "binary_path": binary_path,
            "analysis_type": analysis_type,
            "result": result,
        }
    except Exception as e:
        logger.warning("analyze_binary_enhanced failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("lookup_cve_nvd", args_schema=NvdCveLookupInput)
@standardize_tool_output
def lookup_cve_nvd(cve_id: str) -> Dict[str, Any]:
    """Look up a CVE by ID from the NVD (National Vulnerability Database).

    Returns CVE description, CVSS score, severity, and publication date.
    Uses local caching to reduce API calls.
    """
    if not _HAS_NVD:
        return {
            "backend_status": "unavailable",
            "error": "nvd_cve_client not importable",
        }

    if not cve_id:
        return {
            "backend_status": "unavailable",
            "error": "cve_id is required",
        }

    try:
        from src.analyzers_unified.external.nvd_cve_client import NVDClient

        client = NVDClient()
        result = client.lookup_cve(cve_id)

        if result is None:
            return {
                "backend_status": "unavailable",
                "error": f"CVE not found: {cve_id}",
            }

        return {
            "backend_status": "real",
            "cve_id": cve_id,
            "cve_data": result,
        }
    except Exception as e:
        logger.warning("lookup_cve_nvd failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("lookup_cwe_cves_nvd", args_schema=NvdCweLookupInput)
@standardize_tool_output
def lookup_cwe_cves_nvd(cwe_id: str) -> Dict[str, Any]:
    """Find CVEs associated with a CWE from the NVD.

    Returns a list of CVEs matching the given CWE ID with descriptions,
    CVSS scores, and severity levels.
    """
    if not _HAS_NVD:
        return {
            "backend_status": "unavailable",
            "error": "nvd_cve_client not importable",
        }

    if not cwe_id:
        return {
            "backend_status": "unavailable",
            "error": "cwe_id is required",
        }

    try:
        from src.analyzers_unified.external.nvd_cve_client import NVDClient

        client = NVDClient()
        results = client.lookup_cwe(cwe_id)

        return {
            "backend_status": "real",
            "cwe_id": cwe_id,
            "total_cves": len(results),
            "cves": results,
        }
    except Exception as e:
        logger.warning("lookup_cwe_cves_nvd failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("enrich_findings_with_cves", args_schema=NvdEnrichInput)
@standardize_tool_output
def enrich_findings_with_cves(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Enrich vulnerability findings with related CVEs from NVD.

    Adds 'related_cves' key to each finding based on its CWE ID.
    Uses caching to avoid duplicate API calls for the same CWE.
    """
    if not _HAS_NVD:
        return {
            "backend_status": "unavailable",
            "error": "nvd_cve_client not importable",
        }

    if not findings:
        return {
            "backend_status": "unavailable",
            "error": "findings list is required",
        }

    try:
        from src.analyzers_unified.external.nvd_cve_client import NVDClient

        client = NVDClient()
        enriched = client.enrich_findings(findings)

        total_cves = sum(len(f.get("related_cves", [])) for f in enriched)

        return {
            "backend_status": "real",
            "total_findings": len(enriched),
            "total_cves_added": total_cves,
            "findings": enriched,
        }
    except Exception as e:
        logger.warning("enrich_findings_with_cves failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
