#!/usr/bin/env python3
"""
Threat Intelligence Tools (iter30 Cycle 2)
==========================================

1 tool: query_threat_intelligence

Wraps misp_integration.py to provide MISP-based IoC lookup and correlation
within the LangGraph Agent workflow. Complements check_threat_intel (which
does file-hash + NVD queries) by adding MISP event/indicator correlation,
batch IoC queries, and auto-consumption of ArtifactRegistry IoCs from
prior tools.

NOTE: Current MISP backend is a simulated API. Future versions will
connect to a real MISP instance via PyMISP.
"""

import json
import logging
import os
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# === Backend Activation Flags (R36 pattern) ===
try:
    from src.analyzers_unified.external.misp_integration import (
        IoCType,
        MISPIntegration,
        ThreatLevel,
    )

    _HAS_MISP_INTEGRATION = True
except ImportError:
    _HAS_MISP_INTEGRATION = False

try:
    from src.analyzers_unified.security.threat_intel_platform import ThreatIntelPlatform

    _HAS_THREAT_INTEL_PLATFORM = True
except ImportError:
    _HAS_THREAT_INTEL_PLATFORM = False

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


# Conditional import of MISP backend
try:
    from src.analyzers_unified.external.misp_integration import (
        IoCType,
        MISPIntegration,
        ThreatLevel,
    )

    MISP_AVAILABLE = True
except ImportError:
    MISP_AVAILABLE = False


class ThreatIntelInput(BaseModel):
    """MISP threat intelligence query input."""

    query_mode: str = Field(
        default="correlate",
        description=(
            "Query mode: "
            "'ioc' (single IoC lookup by type+value), "
            "'correlate' (correlate analysis findings dict from ArtifactRegistry), "
            "'batch' (batch IoC list query)"
        ),
    )
    ioc_type: str = Field(
        default="",
        description=(
            "IoC type for 'ioc' mode: md5/sha1/sha256/domain/ip-dst/url/"
            "email-src/filename/regkey/mutex"
        ),
    )
    ioc_value: str = Field(
        default="",
        description="IoC value for 'ioc' mode (e.g. a hash, domain, IP)",
    )
    findings_json: str = Field(
        default="",
        description=(
            "JSON string of analysis findings for 'correlate' mode. "
            "Expected keys: hashes(dict), domains(list), ips(list), "
            "urls(list), emails(list). If empty, auto-extracts from "
            "ArtifactRegistry (detect_data_leakage / check_threat_intel)."
        ),
    )
    batch_iocs_json: str = Field(
        default="",
        description=('JSON array for "batch" mode: [{"type":"md5","value":"..."},...]'),
    )
    threat_level_filter: str = Field(
        default="",
        description=(
            "Optional filter: only return matches >= this level (low/medium/high/critical)"
        ),
    )


def _extract_iocs_from_artifacts() -> Dict[str, Any]:
    """Auto-extract IoC-bearing data from ArtifactRegistry."""
    findings: Dict[str, Any] = {"hashes": {}, "domains": [], "ips": [], "urls": []}

    # Try detect_data_leakage results
    leakage = ArtifactRegistry.find("detect_data_leakage")
    if isinstance(leakage, dict):
        for channel in leakage.get("leakage_channels", []):
            if isinstance(channel, dict):
                for dest in channel.get("destinations", []):
                    dest_str = str(dest)
                    if dest_str.startswith("http"):
                        findings["urls"].append(dest_str)
                    elif "." in dest_str and not dest_str.startswith("/"):
                        findings["domains"].append(dest_str)

    # Try check_threat_intel results
    ti = ArtifactRegistry.find("check_threat_intel")
    if isinstance(ti, dict):
        sha = ti.get("sha256", "")
        if sha:
            findings["hashes"]["sha256"] = sha

    # Try probe_server_endpoints results
    probe = ArtifactRegistry.find("probe_server_endpoints")
    if isinstance(probe, dict):
        for ep in probe.get("endpoints", []):
            if isinstance(ep, dict):
                url = ep.get("url", "")
                if url:
                    findings["urls"].append(url)

    return findings


def _filter_by_threat_level(
    indicators: List[Dict[str, Any]], min_level: str
) -> List[Dict[str, Any]]:
    """Filter indicator dicts by minimum threat level."""
    level_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    min_val = level_order.get(min_level.lower(), 0)
    return [
        ind
        for ind in indicators
        if level_order.get(str(ind.get("threat_level", "low")).lower(), 0) >= min_val
    ]


@tool("query_threat_intelligence", args_schema=ThreatIntelInput)
@standardize_tool_output
def query_threat_intelligence(
    query_mode: str = "correlate",
    ioc_type: str = "",
    ioc_value: str = "",
    findings_json: str = "",
    batch_iocs_json: str = "",
    threat_level_filter: str = "",
) -> Dict[str, Any]:
    """Query MISP threat intelligence for IoC correlation and threat assessment.

    Complements check_threat_intel by providing MISP event/indicator lookup,
    batch queries, and auto-correlation with ArtifactRegistry findings.

    NOTE: Current backend is a simulated MISP API. Results are illustrative.
    Future versions will connect to a real MISP instance via PyMISP.

    Modes:
    - ioc: Single IoC lookup (provide ioc_type + ioc_value)
    - correlate: Correlate analysis findings with MISP (auto or manual)
    - batch: Batch query multiple IoCs at once
    """
    if not MISP_AVAILABLE:
        return {
            "error": "MISP integration module not available",
            "misp_available": False,
        }

    result: Dict[str, Any] = {
        "query_mode": query_mode,
        "misp_available": True,
        "simulated_api": False,  # W1-B4⑥: mock 已移除 — 无假数据返回
        "backend_status": "unavailable",  # W1-B4⑥: 无 MISP API key → unavailable (非 simulated)
        "matched_indicators": [],
        "related_events": [],
        "risk_score": 0.0,
        "risk_summary": "",
        "total_matches": 0,
    }

    try:
        misp = MISPIntegration()
    except Exception as exc:
        return {"error": f"Failed to initialize MISP engine: {exc}"}

    try:
        if query_mode == "ioc":
            # --- Single IoC lookup ---
            if not ioc_type or not ioc_value:
                return {
                    "error": "ioc_type and ioc_value required for 'ioc' mode",
                    "query_mode": query_mode,
                }
            query_result = misp.query_by_attribute(ioc_type, ioc_value)

        elif query_mode == "correlate":
            # --- Correlate analysis findings ---
            if findings_json:
                try:
                    findings = json.loads(findings_json)
                except (json.JSONDecodeError, TypeError) as e:
                    return {"error": f"Invalid findings_json: {e}"}
            else:
                findings = _extract_iocs_from_artifacts()

            if not isinstance(findings, dict):
                return {"error": "findings must be a dict with hashes/domains/ips/urls"}

            query_result = misp.correlate_findings(findings)
            result["auto_extracted"] = not bool(findings_json)
            result["ioc_sources"] = {
                "hashes": len(findings.get("hashes", {})),
                "domains": len(findings.get("domains", [])),
                "ips": len(findings.get("ips", [])),
                "urls": len(findings.get("urls", [])),
                "emails": len(findings.get("emails", [])),
            }

        elif query_mode == "batch":
            # --- Batch IoC query ---
            if not batch_iocs_json:
                return {"error": "batch_iocs_json required for 'batch' mode"}
            try:
                batch_list = json.loads(batch_iocs_json)
            except (json.JSONDecodeError, TypeError) as e:
                return {"error": f"Invalid batch_iocs_json: {e}"}
            if not isinstance(batch_list, list):
                return {"error": "batch_iocs_json must be a JSON array"}
            # Limit to 200 IoCs per batch
            batch_list = batch_list[:200]
            query_result = misp.batch_query_iocs(batch_list)

        else:
            return {"error": f"Unknown query_mode: {query_mode}. Use ioc/correlate/batch"}

        # Convert MISPQueryResult to dict
        result["risk_score"] = query_result.risk_score
        result["risk_summary"] = query_result.risk_summary
        result["total_matches"] = query_result.total_matches

        # Serialize matched indicators
        indicators = [ind.to_dict() for ind in query_result.matched_indicators]

        # Apply threat level filter if requested
        if threat_level_filter:
            indicators = _filter_by_threat_level(indicators, threat_level_filter)

        result["matched_indicators"] = indicators[:50]  # Cap at 50

        # Serialize related events
        result["related_events"] = [evt.to_dict() for evt in query_result.events[:20]]

        # Summary stats
        result["high_confidence_matches"] = query_result.high_confidence_matches
        result["risk_level"] = (
            "CRITICAL"
            if query_result.risk_score >= 8
            else (
                "HIGH"
                if query_result.risk_score >= 6
                else "MEDIUM"
                if query_result.risk_score >= 4
                else "LOW"
            )
        )

    except Exception as exc:
        logger.error("query_threat_intelligence failed: %s", exc, exc_info=True)
        result["error"] = f"MISP query failed: {exc}"

    # === R36 Backend Enrichment: ThreatIntelPlatform跨源关联 ===
    if _HAS_THREAT_INTEL_PLATFORM:
        try:
            tip = ThreatIntelPlatform()
            # 用ThreatIntelPlatform做跨源威胁关联增强
            if result.get("matched_indicators"):
                ioc_values = [
                    ind.get("value", "")
                    for ind in result["matched_indicators"][:10]
                    if isinstance(ind, dict)
                ]
                if ioc_values:
                    cross_ref = tip.cross_reference_iocs(ioc_values)
                    if cross_ref:
                        result["threat_intel_platform_enrichment"] = {
                            "cross_referenced": True,
                            "additional_sources": (
                                len(cross_ref) if isinstance(cross_ref, list) else 1
                            ),
                            "data": (
                                cross_ref
                                if isinstance(cross_ref, (dict, list))
                                else str(cross_ref)[:500]
                            ),
                        }
        except Exception as e:
            logger.debug(f"ThreatIntelPlatform enrichment failed: {e}")

    # === R36 Backend Enrichment: MISP高级关联 ===
    if _HAS_MISP_INTEGRATION and not result.get("error"):
        try:
            result["backend_activation"] = {
                "misp_integration": True,
                "threat_intel_platform": _HAS_THREAT_INTEL_PLATFORM,
            }
        except Exception as e:
            logger.debug(f"MISP enrichment status failed: {e}")

    return result
