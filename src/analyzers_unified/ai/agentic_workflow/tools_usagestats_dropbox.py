#!/usr/bin/env python3
"""
UsageStatsManager & DropBoxManager Security Audit Tools (iter30 Cycle 22)
=========================================================================

2 tools:
  - audit_usage_stats_security: App usage monitoring, behavior profiling, app enumeration
  - audit_dropbox_manager_security: System diagnostic log harvesting, crash dump data leakage
"""

import logging
import os
import re
import zipfile
from typing import Any, Dict, List

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# Backend integration (Batch7-8 quality deepening)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_A_P_K_ANALYZER = True
except ImportError:
    _HAS_A_P_K_ANALYZER = False

try:
    from src.analyzers_unified.core.security_rules import SecurityRulesEngine

    _HAS_SECURITY_RULES_ENGINE = True
except ImportError:
    _HAS_SECURITY_RULES_ENGINE = False

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: str = "", **kwargs: Any):  # type -> Any: ignore[misc]
        def _wrap(fn: Any) -> Any:
            fn.tool_name = name
            return fn

        return _wrap


# ──────────────────────────────────────────────────────────────
# UsageStatsManager patterns
# ──────────────────────────────────────────────────────────────
USAGE_STATS_MANIFEST_PATTERNS = [
    rb"PACKAGE_USAGE_STATS",
    rb"android\.permission\.PACKAGE_USAGE_STATS",
]

USAGE_STATS_DEX_PATTERNS = [
    {
        "pattern": rb"UsageStatsManager",
        "name": "UsageStatsManager",
        "description": "Usage statistics manager API",
    },
    {
        "pattern": rb"queryUsageStats",
        "name": "queryUsageStats",
        "description": "Queries app usage statistics over time period",
    },
    {
        "pattern": rb"queryAndAggregateUsageStats",
        "name": "queryAndAggregateUsageStats",
        "description": "Aggregated usage stats (more detailed)",
    },
    {
        "pattern": rb"queryEvents",
        "name": "queryEvents",
        "description": "Queries raw usage events (app open/close/config changes)",
    },
    {
        "pattern": rb"UsageEvents",
        "name": "UsageEvents",
        "description": "Usage event objects (individual app state changes)",
    },
    {
        "pattern": rb"isAppInactive",
        "name": "isAppInactive",
        "description": "Checks if specific app is inactive (app enumeration)",
    },
    {
        "pattern": rb"ACTION_USAGE_ACCESS_SETTINGS",
        "name": "UsageAccessSettings",
        "description": "Directs user to grant usage access permission",
    },
    {
        "pattern": rb"getAppStandbyBucket",
        "name": "getAppStandbyBucket",
        "description": "Gets app standby bucket (reveals usage patterns)",
    },
]


class AuditUsageStatsInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_usage_stats_security", args_schema=AuditUsageStatsInput)
@standardize_tool_output
def audit_usage_stats_security(apk_path: str) -> Dict[str, Any]:
    """Audit UsageStatsManager security in an APK.

    Detects usage statistics collection that can:
    - Profile user app usage behavior (CWE-359)
    - Enumerate installed apps (CWE-200)
    - Track foreground app transitions (CWE-359)
    - Enable targeted attacks based on usage patterns
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entry_names = zf.namelist()

            manifest_data = b""
            if "AndroidManifest.xml" in entry_names:
                manifest_data = zf.read("AndroidManifest.xml")

            dex_data = b""
            for entry in entry_names:
                if entry.endswith(".dex"):
                    dex_data += zf.read(entry)

            # Step 1: Check manifest
            has_permission = any(
                re.search(pat, manifest_data, re.IGNORECASE)
                for pat in USAGE_STATS_MANIFEST_PATTERNS
            )

            # Step 2: Check DEX
            api_usage: List[Dict[str, str]] = []
            for up in USAGE_STATS_DEX_PATTERNS:
                if re.search(up["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": up["name"],
                            "description": up["description"],
                        }
                    )

            has_usage_stats = has_permission or any(
                a["name"] == "UsageStatsManager" for a in api_usage
            )

            if not has_usage_stats:
                return {
                    "has_usage_stats": False,
                    "api_usage": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 3: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            # Event-level tracking (most invasive)
            has_events = any(a["name"] in ("queryEvents", "UsageEvents") for a in api_usage)
            if has_events:
                vulnerabilities.append(
                    {
                        "type": "event_level_tracking",
                        "severity": "high",
                        "cwe": "CWE-359",
                        "description": (
                            "App queries raw UsageEvents — can track exact app open/close "
                            "times, configuration changes, and foreground transitions"
                        ),
                    }
                )

            # App enumeration via usage stats
            has_query = any(
                a["name"] in ("queryUsageStats", "queryAndAggregateUsageStats") for a in api_usage
            )
            if has_query:
                vulnerabilities.append(
                    {
                        "type": "app_usage_profiling",
                        "severity": "high",
                        "cwe": "CWE-359",
                        "description": (
                            "App queries usage statistics — can profile which apps user "
                            "uses, how often, and for how long (behavior fingerprinting)"
                        ),
                    }
                )

            # isAppInactive enumeration
            has_inactive = any(a["name"] == "isAppInactive" for a in api_usage)
            if has_inactive:
                vulnerabilities.append(
                    {
                        "type": "app_enumeration",
                        "severity": "medium",
                        "cwe": "CWE-200",
                        "description": (
                            "isAppInactive() used to check specific app activity status — "
                            "can enumerate installed apps and their active state"
                        ),
                    }
                )

            # Check for network transmission of stats
            has_network = bool(
                re.search(
                    rb"HttpURLConnection|OkHttp|Retrofit|HttpClient|URLConnection",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            if has_usage_stats and has_network:
                vulnerabilities.append(
                    {
                        "type": "stats_exfiltration",
                        "severity": "critical",
                        "cwe": "CWE-359",
                        "description": (
                            "Usage stats collection + network access — "
                            "collected behavior profiles may be exfiltrated to remote server"
                        ),
                    }
                )

            # Missing privacy disclosure
            has_consent = bool(
                re.search(rb"consent|privacy.*policy|opt.in|agree.*usage", dex_data, re.IGNORECASE)
            )
            if not has_consent:
                vulnerabilities.append(
                    {
                        "type": "no_usage_consent",
                        "severity": "medium",
                        "cwe": "CWE-359",
                        "description": (
                            "Usage stats collected without apparent privacy consent mechanism"
                        ),
                    }
                )

            # Recommendations
            recommendations: List[str] = []
            recommendations.append("Document and disclose usage stats collection in privacy policy")
            if has_events:
                recommendations.append(
                    "Minimize event collection — prefer aggregated stats over raw events"
                )
            if has_network:
                recommendations.append("Anonymize usage data before transmitting to server")
            recommendations.append("Provide opt-out mechanism for usage tracking")
            recommendations.append(
                "Validate PACKAGE_USAGE_STATS permission is granted before querying"
            )

            # Risk level
            critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
            high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")
            if critical_count > 0:
                risk_level = "critical"
            elif high_count >= 2:
                risk_level = "high"
            elif high_count >= 1 or len(vulnerabilities) > 0:
                risk_level = "medium"
            else:
                risk_level = "low"

            # Cross-reference
            privacy_data = ArtifactRegistry.find("detect_privacy_violations")
            privacy_note = None
            if privacy_data:
                privacy_note = "Privacy artifact available for cross-referencing usage stats"

            result = {
                "has_usage_stats": True,
                "has_permission": has_permission,
                "has_event_tracking": has_events,
                "has_query_stats": has_query,
                "has_network": has_network,
                "api_usage": [a["name"] for a in api_usage],
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
            }
            if privacy_note:
                result["privacy_crossref"] = privacy_note
            # Backend integration (quality deepening)
            if _HAS_A_P_K_ANALYZER:
                try:
                    _apk_be = APKAnalyzer(apk_path)
                    _br = _apk_be.analyze()
                    if isinstance(_br, dict):
                        result.setdefault("backend_findings", []).extend(
                            _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                        )
                        result["backend_enhanced"] = True
                except Exception:
                    pass
            ArtifactRegistry.register("audit_usage_stats_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_usage_stats_security failed: %s", e)
        return {"error": str(e)}


# ──────────────────────────────────────────────────────────────
# DropBoxManager Security
# ──────────────────────────────────────────────────────────────
DROPBOX_DEX_PATTERNS = [
    {
        "pattern": rb"DropBoxManager",
        "name": "DropBoxManager",
        "description": "System diagnostic log manager",
    },
    {
        "pattern": rb"getNextEntry",
        "name": "getNextEntry",
        "description": "Retrieves next diagnostic entry (iterates crash logs)",
    },
    {
        "pattern": rb"addText|addData|addFile",
        "name": "addEntry",
        "description": "Adds data to system diagnostic log",
    },
    {
        "pattern": rb"data_app_crash|system_app_crash|system_server_crash",
        "name": "CrashTags",
        "description": "Crash dump tag constants",
    },
    {
        "pattern": rb"system_app_anr|data_app_anr",
        "name": "ANRTags",
        "description": "ANR (Application Not Responding) dump tags",
    },
    {
        "pattern": rb"TOMBSTONE|tombstone",
        "name": "TombstoneTags",
        "description": "Native crash tombstone tags",
    },
    {
        "pattern": rb"READ_LOGS",
        "name": "ReadLogsPermission",
        "description": "READ_LOGS permission (needed for DropBox access)",
    },
]


class AuditDropBoxInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_dropbox_manager_security", args_schema=AuditDropBoxInput)
@standardize_tool_output
def audit_dropbox_manager_security(apk_path: str) -> Dict[str, Any]:
    """Audit DropBoxManager security in an APK.

    Detects system diagnostic log harvesting that can:
    - Read crash dumps containing memory contents (CWE-532)
    - Extract API keys/tokens from crash logs (CWE-200)
    - Harvest PII from ANR traces (CWE-359)
    - Access native crash tombstones (CWE-200)
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entry_names = zf.namelist()

            manifest_data = b""
            if "AndroidManifest.xml" in entry_names:
                manifest_data = zf.read("AndroidManifest.xml")

            dex_data = b""
            for entry in entry_names:
                if entry.endswith(".dex"):
                    dex_data += zf.read(entry)

            # Step 1: Check manifest for READ_LOGS
            has_read_logs = bool(re.search(rb"READ_LOGS", manifest_data, re.IGNORECASE))

            # Step 2: Check DEX
            api_usage: List[Dict[str, str]] = []
            for dp in DROPBOX_DEX_PATTERNS:
                if re.search(dp["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": dp["name"],
                            "description": dp["description"],
                        }
                    )

            has_dropbox = any(a["name"] == "DropBoxManager" for a in api_usage)

            if not has_dropbox:
                return {
                    "has_dropbox_manager": False,
                    "api_usage": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 3: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            # Crash dump harvesting
            has_get_entry = any(a["name"] == "getNextEntry" for a in api_usage)
            has_crash_tags = any(
                a["name"] in ("CrashTags", "ANRTags", "TombstoneTags") for a in api_usage
            )

            if has_get_entry:
                vulnerabilities.append(
                    {
                        "type": "crash_log_harvesting",
                        "severity": "high",
                        "cwe": "CWE-532",
                        "description": (
                            "App iterates DropBox entries — can harvest crash dumps "
                            "containing stack traces, memory contents, and sensitive data"
                        ),
                    }
                )

            if has_crash_tags:
                vulnerabilities.append(
                    {
                        "type": "specific_crash_targeting",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "description": (
                            "App references specific crash/ANR tags — targeting "
                            "system diagnostic data for information extraction"
                        ),
                    }
                )

            # Check for data extraction patterns
            has_network = bool(
                re.search(rb"HttpURLConnection|OkHttp|Retrofit|HttpClient", dex_data, re.IGNORECASE)
            )
            if has_dropbox and has_network:
                vulnerabilities.append(
                    {
                        "type": "diagnostic_data_exfiltration",
                        "severity": "critical",
                        "cwe": "CWE-200",
                        "description": (
                            "DropBox access + network — system diagnostic data "
                            "may be exfiltrated (crash logs can contain API keys, PII)"
                        ),
                    }
                )

            # Adding data to DropBox
            has_add = any(a["name"] == "addEntry" for a in api_usage)
            if has_add:
                vulnerabilities.append(
                    {
                        "type": "diagnostic_data_injection",
                        "severity": "medium",
                        "cwe": "CWE-117",
                        "description": (
                            "App writes to system DropBox — may inject misleading "
                            "diagnostic entries or use DropBox as covert storage"
                        ),
                    }
                )

            # Tombstone access
            has_tombstone = any(a["name"] == "TombstoneTags" for a in api_usage)
            if has_tombstone:
                vulnerabilities.append(
                    {
                        "type": "native_crash_access",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "description": (
                            "App accesses native tombstone data — native crash dumps "
                            "contain memory maps, register state, sensitive pointers"
                        ),
                    }
                )

            # Recommendations
            recommendations: List[str] = []
            if has_get_entry:
                recommendations.append(
                    "Avoid reading system DropBox entries unless app is a diagnostic tool"
                )
            if has_crash_tags:
                recommendations.append(
                    "Do not target specific crash tags — this suggests data harvesting"
                )
            if has_network:
                recommendations.append("Never transmit system diagnostic data to remote servers")
            recommendations.append(
                "Use Android's built-in crash reporting instead of DropBoxManager"
            )
            recommendations.append("Sanitize any diagnostic data to remove PII and credentials")

            # Risk level
            critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
            high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")
            if critical_count > 0:
                risk_level = "critical"
            elif high_count >= 2:
                risk_level = "high"
            elif high_count >= 1 or len(vulnerabilities) > 0:
                risk_level = "medium"
            else:
                risk_level = "low"

            result = {
                "has_dropbox_manager": True,
                "has_read_logs_permission": has_read_logs,
                "has_entry_iteration": has_get_entry,
                "has_crash_tags": has_crash_tags,
                "has_tombstone_access": has_tombstone,
                "has_network": has_network,
                "api_usage": [a["name"] for a in api_usage],
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
            }
            # Backend integration (quality deepening)
            if _HAS_SECURITY_RULES_ENGINE:
                try:
                    _be = SecurityRulesEngine()
                    _br = _be.scan_apk(apk_path)
                    if isinstance(_br, dict):
                        result.setdefault("backend_findings", []).extend(
                            _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                        )
                        result["backend_enhanced"] = True
                except Exception:
                    pass
            ArtifactRegistry.register("audit_dropbox_manager_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_dropbox_manager_security failed: %s", e)
        return {"error": str(e)}
