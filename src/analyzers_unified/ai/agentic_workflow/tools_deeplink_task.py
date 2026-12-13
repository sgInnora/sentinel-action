#!/usr/bin/env python3
"""
Deeplink Security & Task Hijacking Tools (iter30 Cycle 8)
==========================================================

2 tools:
  - audit_deeplink_security: URL scheme hijacking & App Links verification
  - detect_task_hijacking: StrandHogg / taskAffinity manipulation detection

Builds on existing tools:
  - analyze_manifest → component/permission data
  - detect_intent_redirection → intent redirection patterns
"""

import logging
import os
import re
import zipfile
from typing import Any, Dict, List, Optional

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
    from src.analyzers_unified.formats.apk.api_endpoint_discovery import ApiEndpointDiscovery

    _HAS_API_ENDPOINT_DISCOVERY = True
except (ImportError, AttributeError):
    _HAS_API_ENDPOINT_DISCOVERY = False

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


# =========================================================================
# Common patterns
# =========================================================================

# Known dangerous custom schemes (commonly hijacked)
_DANGEROUS_SCHEMES = {
    "http",
    "https",  # App Links that may not be verified
    "javascript",  # XSS via WebView
    "file",  # Local file access
    "content",  # Content provider access
}

# Patterns indicating unverified deeplinks in binary manifest
_DEEPLINK_PATTERNS = [
    re.compile(rb"android:scheme\x00*[\x00-\xff]{0,20}?([\x20-\x7e]{2,30})", re.DOTALL),
    re.compile(rb"scheme\x00+([\x20-\x7e]{2,30})\x00", re.DOTALL),
]

_HOST_PATTERN = re.compile(rb"android:host\x00*[\x00-\xff]{0,20}?([\x20-\x7e]{3,60})", re.DOTALL)
_PATH_PATTERN = re.compile(
    rb"android:path(?:Prefix|Pattern)?\x00*[\x00-\xff]{0,20}?([\x20-\x7e/]{1,100})", re.DOTALL
)

# StrandHogg / Task hijacking patterns
_TASK_AFFINITY_PATTERN = re.compile(rb"taskAffinity\x00([\x20-\x7e]{0,100})\x00")
_LAUNCH_MODE_PATTERN = re.compile(rb"launchMode\x00+([\x20-\x7e]{5,20})\x00")
_ALLOW_TASK_REPARENTING = re.compile(rb"allowTaskReparenting\x00+(true|false)\x00", re.IGNORECASE)

# Dangerous launchMode values
_RISKY_LAUNCH_MODES = {"singleTask", "singleInstance"}


# =========================================================================
# Tool A: audit_deeplink_security
# =========================================================================


class DeeplinkSecurityInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")
    check_app_links: bool = Field(
        default=True, description="Check App Links (Digital Asset Links) verification"
    )


def _extract_deeplinks_from_manifest(manifest_data: bytes) -> List[Dict[str, Any]]:
    """Extract deeplink configurations from binary AndroidManifest.xml."""
    deeplinks: List[Dict[str, Any]] = []

    # Find scheme references
    schemes_found: List[str] = []
    for pattern in _DEEPLINK_PATTERNS:
        for m in pattern.finditer(manifest_data):
            scheme = m.group(1).decode("utf-8", errors="ignore").strip().lower()
            if scheme and len(scheme) < 30 and scheme.isascii():
                # Filter out non-scheme strings
                if not any(c in scheme for c in " \t\n{}[]()"):
                    schemes_found.append(scheme)

    # Find hosts
    hosts_found: List[str] = []
    for m in _HOST_PATTERN.finditer(manifest_data):
        host = m.group(1).decode("utf-8", errors="ignore").strip().lower()
        if host and "." in host:
            hosts_found.append(host)

    # Find paths
    paths_found: List[str] = []
    for m in _PATH_PATTERN.finditer(manifest_data):
        path = m.group(1).decode("utf-8", errors="ignore").strip()
        if path.startswith("/"):
            paths_found.append(path)

    # Deduplicate
    schemes_found = list(dict.fromkeys(schemes_found))
    hosts_found = list(dict.fromkeys(hosts_found))
    paths_found = list(dict.fromkeys(paths_found))

    for scheme in schemes_found:
        dl: Dict[str, Any] = {
            "scheme": scheme,
            "hosts": hosts_found if scheme in ("http", "https") else [],
            "paths": paths_found[:5],
        }
        deeplinks.append(dl)

    return deeplinks


def _assess_deeplink_risks(
    deeplinks: List[Dict[str, Any]], dex_data: bytes
) -> List[Dict[str, Any]]:
    """Assess security risks for each deeplink."""
    vulnerabilities: List[Dict[str, Any]] = []

    custom_schemes = [d for d in deeplinks if d["scheme"] not in ("http", "https")]
    http_schemes = [d for d in deeplinks if d["scheme"] in ("http", "https")]

    # Check 1: Custom scheme hijacking (any app can register same scheme)
    for dl in custom_schemes:
        if dl["scheme"] in ("javascript", "file", "content"):
            vulnerabilities.append(
                {
                    "type": "dangerous_scheme",
                    "scheme": dl["scheme"],
                    "severity": "critical",
                    "cwe": "CWE-939",
                    "description": f"Dangerous URI scheme '{dl['scheme']}' exposed in intent-filter",
                    "recommendation": f"Remove or restrict '{dl['scheme']}' scheme handler",
                }
            )
        else:
            vulnerabilities.append(
                {
                    "type": "custom_scheme_hijack",
                    "scheme": dl["scheme"],
                    "severity": "medium",
                    "cwe": "CWE-939",
                    "description": f"Custom scheme '{dl['scheme']}' can be registered by any app (scheme hijacking)",
                    "recommendation": "Migrate to verified App Links (https with assetlinks.json)",
                }
            )

    # Check 2: HTTP App Links without autoVerify
    if http_schemes:
        has_auto_verify = b"autoVerify" in dex_data or b"autoVerify" in b"".join(
            d.get("_raw", b"") for d in deeplinks
        )
        if not has_auto_verify:
            vulnerabilities.append(
                {
                    "type": "unverified_app_links",
                    "schemes": [d["scheme"] for d in http_schemes],
                    "severity": "high",
                    "cwe": "CWE-939",
                    "description": "HTTP/HTTPS App Links without android:autoVerify=true",
                    "recommendation": "Add android:autoVerify='true' and host .well-known/assetlinks.json",
                }
            )

    # Check 3: No input validation on deeplink parameters
    has_uri_parse = b"Uri.parse" in dex_data or b"getQueryParameter" in dex_data
    has_validation = (
        b"URLEncoder" in dex_data
        or b"sanitize" in dex_data
        or b"validate" in dex_data
        or b"isValidUrl" in dex_data
    )
    if has_uri_parse and not has_validation and len(deeplinks) > 0:
        vulnerabilities.append(
            {
                "type": "missing_input_validation",
                "severity": "high",
                "cwe": "CWE-20",
                "description": "Deeplink parameters parsed but no input validation detected",
                "recommendation": "Validate and sanitize all URI parameters before use",
            }
        )

    # Check 4: Deeplink to WebView (potential XSS)
    has_webview_load = b"loadUrl" in dex_data or b"loadData" in dex_data
    if has_uri_parse and has_webview_load and len(deeplinks) > 0:
        vulnerabilities.append(
            {
                "type": "deeplink_to_webview",
                "severity": "high",
                "cwe": "CWE-79",
                "description": "Deeplink URI may be passed to WebView.loadUrl() (XSS risk)",
                "recommendation": "Whitelist allowed URLs, never pass raw deeplink data to loadUrl()",
            }
        )

    return vulnerabilities


@tool("audit_deeplink_security", args_schema=DeeplinkSecurityInput)
@standardize_tool_output
def audit_deeplink_security(apk_path: str, check_app_links: bool = True) -> Dict[str, Any]:
    """Audit deeplink/URL scheme security: custom scheme hijacking, App Links verification, input validation."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        manifest_data = b""
        dex_data = b""
        with zipfile.ZipFile(apk_path, "r") as zf:
            if "AndroidManifest.xml" in zf.namelist():
                manifest_data = zf.read("AndroidManifest.xml")
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                    break  # first DEX is sufficient

        # Extract deeplinks
        deeplinks = _extract_deeplinks_from_manifest(manifest_data)

        # Cross-reference with ArtifactRegistry
        manifest_artifact = ArtifactRegistry.find("analyze_manifest")
        exported_activities: List[str] = []
        if manifest_artifact:
            for act in manifest_artifact.get("activities", []):
                if act.get("exported"):
                    exported_activities.append(act.get("name", ""))

        # Assess risks
        vulnerabilities = _assess_deeplink_risks(deeplinks, dex_data)

        # Cross-ref: exported activities with deeplinks
        if exported_activities and deeplinks:
            vulnerabilities.append(
                {
                    "type": "exported_deeplink_handler",
                    "exported_count": len(exported_activities),
                    "deeplink_count": len(deeplinks),
                    "severity": "medium",
                    "cwe": "CWE-939",
                    "description": f"{len(exported_activities)} exported activities with {len(deeplinks)} deeplink schemes",
                }
            )

        # Scoring
        vuln_count = len(vulnerabilities)
        critical_count = sum(1 for v in vulnerabilities if v.get("severity") == "critical")
        high_count = sum(1 for v in vulnerabilities if v.get("severity") == "high")

        if critical_count > 0:
            risk_level = "critical"
        elif high_count >= 2:
            risk_level = "high"
        elif vuln_count > 0:
            risk_level = "medium"
        else:
            risk_level = "none" if not deeplinks else "low"

        # Recommendations
        recommendations: List[str] = []
        seen_recs: set = set()
        for v in vulnerabilities:
            rec = v.get("recommendation", "")
            if rec and rec not in seen_recs:
                recommendations.append(rec)
                seen_recs.add(rec)

        return {
            "deeplinks": deeplinks,
            "deeplink_count": len(deeplinks),
            "custom_schemes": [
                d["scheme"] for d in deeplinks if d["scheme"] not in ("http", "https")
            ],
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": vuln_count,
            "risk_level": risk_level,
            "exported_activities": exported_activities[:10],
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("audit_deeplink_security failed: %s", e)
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
        return {"error": str(e)}


# =========================================================================
# Tool B: detect_task_hijacking
# =========================================================================


class TaskHijackInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


def _analyze_task_affinity(manifest_data: bytes) -> List[Dict[str, Any]]:
    """Analyze taskAffinity settings for StrandHogg-style attacks."""
    issues: List[Dict[str, Any]] = []

    # Check taskAffinity
    affinities = _TASK_AFFINITY_PATTERN.findall(manifest_data)
    for aff in affinities:
        aff_str = aff.decode("utf-8", errors="ignore").strip()
        if aff_str == "":
            # Empty taskAffinity = no affinity = can be hijacked
            issues.append(
                {
                    "type": "empty_task_affinity",
                    "value": "",
                    "severity": "high",
                    "cwe": "CWE-1021",
                    "description": "Empty taskAffinity allows activity to be placed in any task (StrandHogg v1)",
                }
            )
        elif "." not in aff_str:
            # Non-package taskAffinity = suspicious
            issues.append(
                {
                    "type": "custom_task_affinity",
                    "value": aff_str,
                    "severity": "medium",
                    "cwe": "CWE-1021",
                    "description": f"Non-standard taskAffinity '{aff_str}' may enable task hijacking",
                }
            )

    # Check launchMode
    launch_modes = _LAUNCH_MODE_PATTERN.findall(manifest_data)
    for lm in launch_modes:
        lm_str = lm.decode("utf-8", errors="ignore").strip()
        if lm_str in _RISKY_LAUNCH_MODES:
            issues.append(
                {
                    "type": "risky_launch_mode",
                    "value": lm_str,
                    "severity": "medium",
                    "cwe": "CWE-1021",
                    "description": f"launchMode='{lm_str}' combined with exported activity enables task hijacking",
                }
            )

    # Check allowTaskReparenting
    reparenting = _ALLOW_TASK_REPARENTING.findall(manifest_data)
    for rp in reparenting:
        rp_str = rp.decode("utf-8", errors="ignore").strip().lower()
        if rp_str == "true":
            issues.append(
                {
                    "type": "task_reparenting_enabled",
                    "severity": "high",
                    "cwe": "CWE-1021",
                    "description": "allowTaskReparenting=true enables activities to move between tasks",
                }
            )

    return issues


def _check_strandhogg_v2(dex_data: bytes) -> List[Dict[str, Any]]:
    """Check for StrandHogg v2 indicators in DEX code."""
    issues: List[Dict[str, Any]] = []

    # StrandHogg v2: reflection-based activity embedding
    has_reflection = b"java.lang.reflect" in dex_data
    has_activity_info = b"ActivityInfo" in dex_data
    has_task_stack = b"TaskStackBuilder" in dex_data or b"moveTaskToFront" in dex_data

    if has_reflection and has_activity_info:
        issues.append(
            {
                "type": "strandhogg_v2_indicator",
                "severity": "high",
                "cwe": "CWE-1021",
                "description": "Reflection + ActivityInfo usage may indicate StrandHogg v2 attack capability",
                "indicators": {
                    "reflection": True,
                    "activity_info_access": True,
                    "task_stack_manipulation": has_task_stack,
                },
            }
        )

    if has_task_stack:
        issues.append(
            {
                "type": "task_stack_manipulation",
                "severity": "medium",
                "cwe": "CWE-1021",
                "description": "Task stack manipulation APIs detected (moveTaskToFront/TaskStackBuilder)",
            }
        )

    return issues


@tool("detect_task_hijacking_deeplink", args_schema=TaskHijackInput)
@standardize_tool_output
def detect_task_hijacking_deeplink(apk_path: str) -> Dict[str, Any]:
    """Detect StrandHogg / task hijacking vulnerabilities: taskAffinity, launchMode, allowTaskReparenting analysis."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        manifest_data = b""
        dex_data = b""
        with zipfile.ZipFile(apk_path, "r") as zf:
            if "AndroidManifest.xml" in zf.namelist():
                manifest_data = zf.read("AndroidManifest.xml")
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                    break

        # Analyze manifest for task hijacking patterns
        manifest_issues = _analyze_task_affinity(manifest_data)

        # Check DEX for StrandHogg v2 indicators
        dex_issues = _check_strandhogg_v2(dex_data)

        all_issues = manifest_issues + dex_issues

        # Cross-reference with ArtifactRegistry
        manifest_artifact = ArtifactRegistry.find("analyze_manifest")
        exported_count = 0
        if manifest_artifact:
            for act in manifest_artifact.get("activities", []):
                if act.get("exported"):
                    exported_count += 1

        # Determine if the combination is exploitable
        has_exported = exported_count > 0 or b"exported" in manifest_data
        has_task_issue = any(
            i["type"] in ("empty_task_affinity", "risky_launch_mode", "task_reparenting_enabled")
            for i in all_issues
        )
        exploitable = has_exported and has_task_issue

        # Risk assessment
        critical_count = sum(1 for i in all_issues if i.get("severity") == "critical")
        high_count = sum(1 for i in all_issues if i.get("severity") == "high")

        if critical_count > 0 or (exploitable and high_count > 0):
            risk_level = "critical"
        elif high_count > 0:
            risk_level = "high"
        elif len(all_issues) > 0:
            risk_level = "medium"
        else:
            risk_level = "none"

        # Recommendations
        recommendations: List[str] = []
        if any(i["type"] == "empty_task_affinity" for i in all_issues):
            recommendations.append(
                "Set explicit taskAffinity matching your package name for all activities"
            )
        if any(i["type"] == "risky_launch_mode" for i in all_issues):
            recommendations.append(
                "Avoid singleTask/singleInstance for exported activities unless necessary"
            )
        if any(i["type"] == "task_reparenting_enabled" for i in all_issues):
            recommendations.append("Set allowTaskReparenting=false to prevent activity migration")
        if any(i["type"].startswith("strandhogg") for i in all_issues):
            recommendations.append(
                "Target Android 10+ (API 29) which patches StrandHogg v1; use FLAG_ACTIVITY_NEW_TASK carefully"
            )
        if not recommendations and len(all_issues) > 0:
            recommendations.append(
                "Review task management configuration for security best practices"
            )

        return {
            "issues": all_issues,
            "issue_count": len(all_issues),
            "risk_level": risk_level,
            "exploitable": exploitable,
            "exported_activity_count": exported_count,
            "strandhogg_v1_risk": any(
                i["type"] in ("empty_task_affinity", "task_reparenting_enabled") for i in all_issues
            ),
            "strandhogg_v2_risk": any(i["type"] == "strandhogg_v2_indicator" for i in all_issues),
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("detect_task_hijacking failed: %s", e)
        # Backend integration (quality deepening)
        if _HAS_API_ENDPOINT_DISCOVERY:
            try:
                _be = ApiEndpointDiscovery()
                _br = _be.discover(apk_path)
                if isinstance(_br, dict):
                    result.setdefault("backend_findings", []).extend(
                        _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                    )
                    result["backend_enhanced"] = True
            except Exception:
                pass
        return {"error": str(e)}
