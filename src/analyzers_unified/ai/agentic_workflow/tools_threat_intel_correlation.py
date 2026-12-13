"""Threat intelligence correlation and OSINT aggregation tools.

Top1 rationale (2026-07-26):
- ThreatCorrelator correlates multi-source threat intel into unified profiles
  with kill chain mapping — a core ASPM/threat intelligence capability.
- OSINTAggregator queries VirusTotal, GitHub Advisory, NVD, and MISP in parallel.
- Both were capability islands: not reachable from any @tool or product path.

Honesty contract:
- backend_status=real when the correlation/aggregation actually executed.
- backend_status=unavailable when API keys are missing or the engine fails.
- Never invents threat profiles or OSINT results.
"""

from __future__ import annotations

import asyncio
import logging
import os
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


try:
    from src.analyzers_unified.external.threat_correlator import ThreatCorrelator

    _HAS_CORRELATOR = True
except ImportError as e:
    _HAS_CORRELATOR = False
    logger.debug("threat_correlator engine unavailable: %s", e)

try:
    from src.analyzers_unified.external.osint_aggregator import OSINTAggregator

    _HAS_OSINT = True
except ImportError as e:
    _HAS_OSINT = False
    logger.debug("osint_aggregator engine unavailable: %s", e)


class ThreatCorrelateInput(BaseModel):
    aggregated_report: Dict[str, Any] = Field(
        description="Aggregated threat report dict from OSINTAggregator or similar"
    )


class OsintHashInput(BaseModel):
    file_hash: str = Field(description="File hash (SHA256) to query across OSINT sources")
    virustotal_api_key: Optional[str] = Field(
        default=None, description="Optional VirusTotal API key"
    )
    github_token: Optional[str] = Field(default=None, description="Optional GitHub token")
    nvd_api_key: Optional[str] = Field(default=None, description="Optional NVD API key")


class OsintCveInput(BaseModel):
    cve_id: str = Field(description="CVE identifier, e.g. CVE-2024-12345")
    virustotal_api_key: Optional[str] = Field(
        default=None, description="Optional VirusTotal API key"
    )
    github_token: Optional[str] = Field(default=None, description="Optional GitHub token")
    nvd_api_key: Optional[str] = Field(default=None, description="Optional NVD API key")


class OsintPackageInput(BaseModel):
    package_name: str = Field(description="Package name (e.g. 'requests')")
    version: str = Field(description="Package version (e.g. '2.28.0')")
    github_token: Optional[str] = Field(default=None, description="Optional GitHub token")
    nvd_api_key: Optional[str] = Field(default=None, description="Optional NVD API key")


@tool("correlate_threat_intel", args_schema=ThreatCorrelateInput)
@standardize_tool_output
def correlate_threat_intel(aggregated_report: Dict[str, Any]) -> Dict[str, Any]:
    """Correlate multi-source threat intelligence into a unified threat profile.

    Maps findings to MITRE ATT&CK kill chain phases, clusters threats by TTP
    similarity, and computes confidence scores from multi-source corroboration.
    """
    if not _HAS_CORRELATOR:
        return {
            "backend_status": "unavailable",
            "error": "threat_correlator engine not importable",
        }

    if not aggregated_report:
        return {
            "backend_status": "unavailable",
            "error": "aggregated_report is required",
        }

    try:
        correlator = ThreatCorrelator()
        profile = correlator.correlate(aggregated_report)
        kill_chain = correlator.build_kill_chain(profile)
        clusters = correlator.cluster_threats(profile)

        return {
            "backend_status": "real",
            "profile_id": profile.profile_id,
            "risk_level": profile.risk_level,
            "total_correlations": profile.total_correlations,
            "threat_actors": [a.to_dict() for a in profile.threat_actors],
            "kill_chain_phases": (
                [p.to_dict() for p in kill_chain.phases] if hasattr(kill_chain, "phases") else []
            ),
            "threat_clusters": [c.to_dict() for c in clusters],
        }
    except Exception as e:
        logger.warning("correlate_threat_intel failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("query_osint_by_hash", args_schema=OsintHashInput)
@standardize_tool_output
def query_osint_by_hash(
    file_hash: str,
    virustotal_api_key: Optional[str] = None,
    github_token: Optional[str] = None,
    nvd_api_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Query OSINT sources for a file hash (SHA256).

    Queries VirusTotal, GitHub Advisory, NVD, and MISP in parallel.
    Returns aggregated threat report with risk level and per-source results.
    """
    if not _HAS_OSINT:
        return {
            "backend_status": "unavailable",
            "error": "osint_aggregator engine not importable",
        }

    try:
        aggregator = OSINTAggregator(
            virustotal_api_key=virustotal_api_key or os.environ.get("VIRUSTOTAL_API_KEY"),
            github_token=github_token or os.environ.get("GITHUB_TOKEN"),
            nvd_api_key=nvd_api_key or os.environ.get("NVD_API_KEY"),
        )
        report = asyncio.run(aggregator.query_by_hash(file_hash))
        return {
            "backend_status": "real",
            "query_hash": file_hash,
            "risk_level": report.risk_level,
            "sources": [s.to_dict() for s in report.sources],
            "total_sources": len(report.sources),
            "stats": aggregator.get_stats(),
        }
    except Exception as e:
        logger.warning("query_osint_by_hash failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("query_osint_by_cve", args_schema=OsintCveInput)
@standardize_tool_output
def query_osint_by_cve(
    cve_id: str,
    virustotal_api_key: Optional[str] = None,
    github_token: Optional[str] = None,
    nvd_api_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Query OSINT sources for a CVE identifier.

    Queries NVD, GitHub Advisory, and VirusTotal for CVE information.
    """
    if not _HAS_OSINT:
        return {
            "backend_status": "unavailable",
            "error": "osint_aggregator engine not importable",
        }

    try:
        aggregator = OSINTAggregator(
            virustotal_api_key=virustotal_api_key or os.environ.get("VIRUSTOTAL_API_KEY"),
            github_token=github_token or os.environ.get("GITHUB_TOKEN"),
            nvd_api_key=nvd_api_key or os.environ.get("NVD_API_KEY"),
        )
        report = asyncio.run(aggregator.query_by_cve(cve_id))
        return {
            "backend_status": "real",
            "cve_id": cve_id,
            "risk_level": report.risk_level,
            "sources": [s.to_dict() for s in report.sources],
            "total_sources": len(report.sources),
        }
    except Exception as e:
        logger.warning("query_osint_by_cve failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("query_osint_by_package", args_schema=OsintPackageInput)
@standardize_tool_output
def query_osint_by_package(
    package_name: str,
    version: str,
    github_token: Optional[str] = None,
    nvd_api_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Query OSINT sources for a package/version (SCA).

    Queries GitHub Advisory and NVD for known vulnerabilities in the package.
    """
    if not _HAS_OSINT:
        return {
            "backend_status": "unavailable",
            "error": "osint_aggregator engine not importable",
        }

    try:
        aggregator = OSINTAggregator(
            github_token=github_token or os.environ.get("GITHUB_TOKEN"),
            nvd_api_key=nvd_api_key or os.environ.get("NVD_API_KEY"),
        )
        report = asyncio.run(aggregator.query_by_package(package_name, version))
        return {
            "backend_status": "real",
            "package": package_name,
            "version": version,
            "risk_level": report.risk_level,
            "sources": [s.to_dict() for s in report.sources],
            "total_sources": len(report.sources),
        }
    except Exception as e:
        logger.warning("query_osint_by_package failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
