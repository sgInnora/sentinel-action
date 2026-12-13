#!/usr/bin/env python3
"""
Android Hardening & Intent Security Tools (iter30 Cycle 7)
===========================================================

2 tools:
  - audit_android_hardening: Comprehensive security hardening checklist
  - detect_intent_redirection: Intent redirection vulnerability detection

Builds on existing tools:
  - analyze_manifest → component/permission data
  - detect_data_leakage → basic data leakage patterns
  - analyze_ipc_attack_surface → IPC analysis
"""

import json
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
    from src.analyzers_unified.core.security_rules import SecurityRulesEngine

    _HAS_SECURITY_RULES_ENGINE = True
except ImportError:
    _HAS_SECURITY_RULES_ENGINE = False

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
# Tool A: audit_android_hardening
# =========================================================================

# Hardening checklist items
_HARDENING_CHECKS: List[Dict[str, Any]] = [
    {
        "id": "H-01",
        "name": "debuggable_disabled",
        "category": "build",
        "severity": "critical",
        "description": "App must not be debuggable in production",
        "cwe_id": "CWE-489",
        "check_type": "manifest_attr",
        "pattern": rb"debuggable.*?true",
        "expected": False,  # Should NOT match
    },
    {
        "id": "H-02",
        "name": "backup_disabled",
        "category": "data",
        "severity": "high",
        "description": "Backup should be disabled or controlled via BackupAgent",
        "cwe_id": "CWE-530",
        "check_type": "manifest_attr",
        "pattern": rb"allowBackup.*?true",
        "expected": False,
    },
    {
        "id": "H-03",
        "name": "cleartext_blocked",
        "category": "network",
        "severity": "high",
        "description": "Cleartext HTTP traffic should be blocked",
        "cwe_id": "CWE-319",
        "check_type": "manifest_attr",
        "pattern": rb"usesCleartextTraffic.*?true",
        "expected": False,
    },
    {
        "id": "H-04",
        "name": "min_sdk_adequate",
        "category": "build",
        "severity": "medium",
        "description": "Minimum SDK should be >= 23 (Android 6.0) for runtime permissions",
        "cwe_id": "CWE-749",
        "check_type": "manifest_attr",
        "pattern": rb"minSdkVersion.*?['\"](\d+)['\"]",
        "expected_min": 23,
    },
    {
        "id": "H-05",
        "name": "network_security_config",
        "category": "network",
        "severity": "medium",
        "description": "Network Security Config should be present",
        "cwe_id": "CWE-295",
        "check_type": "file_exists",
        "file_pattern": "res/xml/network_security_config.xml",
    },
    {
        "id": "H-06",
        "name": "certificate_pinning",
        "category": "network",
        "severity": "medium",
        "description": "Certificate pinning should be configured",
        "check_type": "dex_pattern",
        "pattern": rb"pin-set|CertificatePinner|okhttp3.*?CertificatePinner|TrustManager",
    },
    {
        "id": "H-07",
        "name": "root_detection",
        "category": "runtime",
        "severity": "medium",
        "description": "Root detection should be implemented for sensitive apps",
        "check_type": "dex_pattern",
        "pattern": rb"RootBeer|isRooted|checkForRoot|su.*?binary|Superuser\.apk",
    },
    {
        "id": "H-08",
        "name": "obfuscation_applied",
        "category": "build",
        "severity": "low",
        "description": "Code obfuscation (ProGuard/R8) should be applied",
        "check_type": "dex_pattern",
        "pattern": rb"\ba\.\w\.\w\b|\bp\d{3}\b",  # Short obfuscated names
    },
    {
        "id": "H-09",
        "name": "logging_disabled",
        "category": "data",
        "severity": "medium",
        "description": "Production builds should not contain verbose logging",
        "check_type": "dex_pattern",
        "pattern": rb"Log\.d\(|Log\.v\(|BuildConfig\.DEBUG",
    },
    {
        "id": "H-10",
        "name": "webview_safe_settings",
        "category": "runtime",
        "severity": "high",
        "description": "WebView should not enable file access or universal access",
        "check_type": "dex_pattern",
        "pattern": rb"setAllowFileAccess.*?true|setAllowUniversalAccessFromFileURLs.*?true",
    },
]


class HardeningAuditInput(BaseModel):
    """Android hardening audit input."""

    apk_path: str = Field(description="Path to APK file for hardening audit")
    include_recommendations: bool = Field(
        default=True,
        description="Include fix recommendations for each failing check",
    )


@tool("audit_android_hardening", args_schema=HardeningAuditInput)
@standardize_tool_output
def audit_android_hardening(
    apk_path: str,
    include_recommendations: bool = True,
) -> Dict[str, Any]:
    """Comprehensive Android security hardening audit.

    Checks 10 hardening categories:
    H-01: Debuggable flag disabled
    H-02: Backup disabled/controlled
    H-03: Cleartext traffic blocked
    H-04: Minimum SDK >= 23
    H-05: Network Security Config present
    H-06: Certificate pinning configured
    H-07: Root detection implemented
    H-08: Code obfuscation applied
    H-09: Verbose logging disabled
    H-10: WebView safe settings

    Provides a hardening score (0-100) and grade (A-F).
    """
    result: Dict[str, Any] = {
        "apk": os.path.basename(apk_path),
        "checks": [],
        "score": 0,
        "grade": "F",
        "passed": 0,
        "failed": 0,
        "total": len(_HARDENING_CHECKS),
        "categories": {},
    }

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    # Read APK content
    manifest_data = b""
    dex_data = b""
    file_list: List[str] = []

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            file_list = zf.namelist()
            # Read manifest
            for name in file_list:
                if "androidmanifest" in name.lower():
                    try:
                        manifest_data = zf.read(name)
                    except Exception:
                        pass
                    break
            # Read DEX
            for name in file_list:
                if name.endswith(".dex"):
                    try:
                        dex_data += zf.read(name)
                    except Exception:
                        pass
    except (zipfile.BadZipFile, OSError):
        return {"error": f"Cannot read APK: {apk_path}"}

    # Run each check
    passed = 0
    category_scores: Dict[str, List[bool]] = {}

    for check in _HARDENING_CHECKS:
        check_result: Dict[str, Any] = {
            "id": check["id"],
            "name": check["name"],
            "category": check["category"],
            "severity": check["severity"],
            "description": check["description"],
            "cwe_id": check.get("cwe_id", ""),
            "status": "unknown",
        }

        check_type = check["check_type"]

        if check_type == "manifest_attr":
            pattern = re.compile(check["pattern"], re.IGNORECASE)
            match = pattern.search(manifest_data)

            if "expected_min" in check:
                # Numeric check (minSdkVersion)
                if match:
                    try:
                        val = int(match.group(1))
                        if val >= check["expected_min"]:
                            check_result["status"] = "pass"
                            check_result["value"] = val
                        else:
                            check_result["status"] = "fail"
                            check_result["value"] = val
                    except (ValueError, IndexError):
                        check_result["status"] = "unknown"
                else:
                    check_result["status"] = "unknown"
            else:
                # Boolean check (should not match)
                if check.get("expected") is False:
                    check_result["status"] = "fail" if match else "pass"
                else:
                    check_result["status"] = "pass" if match else "fail"

        elif check_type == "file_exists":
            target = check["file_pattern"]
            found = any(target in f for f in file_list)
            check_result["status"] = "pass" if found else "fail"

        elif check_type == "dex_pattern":
            pattern = re.compile(check["pattern"], re.IGNORECASE)
            # For H-08 (obfuscation) and H-06/H-07 (pinning/root): match = pass
            # For H-09 (logging) and H-10 (webview): match = fail
            match = pattern.search(dex_data)
            if check["name"] in ("logging_disabled", "webview_safe_settings"):
                check_result["status"] = "fail" if match else "pass"
            else:
                check_result["status"] = "pass" if match else "fail"

        if check_result["status"] == "pass":
            passed += 1

        # Category tracking
        cat = check["category"]
        if cat not in category_scores:
            category_scores[cat] = []
        category_scores[cat].append(check_result["status"] == "pass")

        if include_recommendations and check_result["status"] == "fail":
            check_result["recommendation"] = _get_recommendation(check["name"])

        result["checks"].append(check_result)

    # Calculate score
    total = len(_HARDENING_CHECKS)
    result["passed"] = passed
    result["failed"] = total - passed
    result["score"] = round(passed / total * 100) if total > 0 else 0

    # Category breakdown
    for cat, scores in category_scores.items():
        cat_passed = sum(1 for s in scores if s)
        result["categories"][cat] = {
            "passed": cat_passed,
            "total": len(scores),
            "percentage": round(cat_passed / len(scores) * 100) if scores else 0,
        }

    # Grade
    score = result["score"]
    if score >= 90:
        result["grade"] = "A"
    elif score >= 70:
        result["grade"] = "B"
    elif score >= 50:
        result["grade"] = "C"
    elif score >= 30:
        result["grade"] = "D"
    else:
        result["grade"] = "F"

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
    return result


def _get_recommendation(check_name: str) -> str:
    """Get fix recommendation for a failing check."""
    recs = {
        "debuggable_disabled": "Set android:debuggable='false' in AndroidManifest.xml or use release build type",
        "backup_disabled": "Set android:allowBackup='false' or implement a custom BackupAgent",
        "cleartext_blocked": "Set android:usesCleartextTraffic='false' and use HTTPS everywhere",
        "min_sdk_adequate": "Raise minSdkVersion to at least 23 for runtime permission support",
        "network_security_config": "Add res/xml/network_security_config.xml with proper trust anchors",
        "certificate_pinning": "Implement certificate pinning via Network Security Config or OkHttp CertificatePinner",
        "root_detection": "Add root detection library (e.g., RootBeer) for sensitive app functionality",
        "obfuscation_applied": "Enable ProGuard/R8 in build.gradle: minifyEnabled true",
        "logging_disabled": "Remove Log.d/v calls or wrap in BuildConfig.DEBUG checks for release builds",
        "webview_safe_settings": "Disable setAllowFileAccess and setAllowUniversalAccessFromFileURLs in WebView",
    }
    return recs.get(check_name, "Review and fix the security configuration")


# =========================================================================
# Tool B: detect_intent_redirection
# =========================================================================

# Intent redirection vulnerability patterns
# getParcelableExtra → startActivity pattern (CVE-2022-20223 class)
_INTENT_REDIR_PATTERNS = {
    "get_intent_extra": {
        "indicators": [
            b"getParcelableExtra",
            b"getParcelable",
            b"getBundleExtra",
            b"getExtras",
        ],
        "description": "Retrieves Intent/Parcelable from extras",
    },
    "launch_from_extra": {
        "indicators": [
            b"startActivity",
            b"startService",
            b"sendBroadcast",
            b"startActivityForResult",
            b"sendOrderedBroadcast",
        ],
        "description": "Launches component with potentially attacker-controlled Intent",
    },
    "pending_intent_creation": {
        "indicators": [
            b"PendingIntent.getActivity",
            b"PendingIntent.getService",
            b"PendingIntent.getBroadcast",
        ],
        "description": "Creates PendingIntent (check FLAG_IMMUTABLE usage)",
    },
}

# Mutable PendingIntent indicators (Android 12+ vulnerability)
_MUTABLE_PI_PATTERNS = [
    b"FLAG_MUTABLE",
    b"FLAG_UPDATE_CURRENT",  # Without FLAG_IMMUTABLE is risky
]

_IMMUTABLE_PI_PATTERN = b"FLAG_IMMUTABLE"


class IntentRedirInput(BaseModel):
    """Intent redirection detection input."""

    apk_path: str = Field(description="Path to APK file for intent redirection analysis")
    check_pending_intents: bool = Field(
        default=True,
        description="Also check PendingIntent mutability (Android 12+ requirement)",
    )


@tool("detect_intent_redirection_hardening", args_schema=IntentRedirInput)
@standardize_tool_output
def detect_intent_redirection_hardening(
    apk_path: str,
    check_pending_intents: bool = True,
) -> Dict[str, Any]:
    """Detect Intent redirection and PendingIntent mutability vulnerabilities.

    Analyzes DEX bytecode for:
    1. Intent redirection: getParcelableExtra → startActivity pattern
       (attacker supplies Intent in extras → app launches arbitrary component)
    2. Mutable PendingIntent: Missing FLAG_IMMUTABLE (Android 12+ requirement)
    3. Unsafe broadcast: sendBroadcast with extras from untrusted source

    These are high-severity vulnerabilities that enable:
    - Arbitrary component launch (privilege escalation)
    - PendingIntent hijacking (notification/alarm spoofing)
    - Data theft via Intent redirect to attacker's Activity
    """
    result: Dict[str, Any] = {
        "apk": os.path.basename(apk_path),
        "intent_redirection_risk": False,
        "redirection_indicators": [],
        "pending_intent_issues": [],
        "risk_level": "none",
        "vulnerability_count": 0,
        "recommendations": [],
    }

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    # Read DEX data
    dex_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    try:
                        dex_data += zf.read(name)
                    except Exception:
                        pass
    except (zipfile.BadZipFile, OSError):
        return {"error": f"Cannot read APK: {apk_path}"}

    if not dex_data:
        return result

    # Step 1: Check for Intent redirection pattern
    has_get_extra = False
    has_launch = False
    get_indicators = []
    launch_indicators = []

    for indicator in _INTENT_REDIR_PATTERNS["get_intent_extra"]["indicators"]:
        if indicator in dex_data:
            has_get_extra = True
            get_indicators.append(indicator.decode("utf-8", errors="replace"))

    for indicator in _INTENT_REDIR_PATTERNS["launch_from_extra"]["indicators"]:
        if indicator in dex_data:
            has_launch = True
            launch_indicators.append(indicator.decode("utf-8", errors="replace"))

    # If both patterns exist, there's a potential redirection
    if has_get_extra and has_launch:
        result["intent_redirection_risk"] = True
        result["redirection_indicators"].append(
            {
                "type": "intent_extra_to_launch",
                "severity": "high",
                "cwe": "CWE-940",
                "description": (
                    "App retrieves Intent from extras and launches components. "
                    "If the source Intent is from an untrusted source (e.g., exported Activity), "
                    "an attacker can redirect the app to launch arbitrary components."
                ),
                "get_methods": get_indicators,
                "launch_methods": launch_indicators,
            }
        )
        result["vulnerability_count"] += 1

    # Step 2: Check exported components from ArtifactRegistry
    manifest = ArtifactRegistry.find("analyze_manifest")
    if isinstance(manifest, dict):
        exported = []
        for comp_type in ("activities", "services", "receivers", "providers"):
            comps = manifest.get(comp_type, [])
            for comp in comps:
                if isinstance(comp, dict) and comp.get("exported"):
                    exported.append(comp.get("name", "unknown"))
        if exported and result["intent_redirection_risk"]:
            result["redirection_indicators"].append(
                {
                    "type": "exported_with_redirect",
                    "severity": "critical",
                    "description": (
                        f"{len(exported)} exported components found. "
                        "Combined with intent redirection, this creates a direct attack vector."
                    ),
                    "exported_count": len(exported),
                }
            )
            result["vulnerability_count"] += 1

    # Step 3: PendingIntent mutability check
    if check_pending_intents:
        has_pi = any(
            ind in dex_data
            for ind in _INTENT_REDIR_PATTERNS["pending_intent_creation"]["indicators"]
        )

        if has_pi:
            has_immutable = _IMMUTABLE_PI_PATTERN in dex_data
            has_mutable = any(p in dex_data for p in _MUTABLE_PI_PATTERNS)

            if has_mutable and not has_immutable:
                result["pending_intent_issues"].append(
                    {
                        "type": "mutable_pending_intent",
                        "severity": "high",
                        "cwe": "CWE-927",
                        "description": (
                            "PendingIntent created with mutable flags but no FLAG_IMMUTABLE. "
                            "On Android 12+, mutable PendingIntents can be hijacked."
                        ),
                    }
                )
                result["vulnerability_count"] += 1
                result["recommendations"].append(
                    "Use PendingIntent.FLAG_IMMUTABLE for all PendingIntents unless mutability is required"
                )
            elif not has_immutable:
                result["pending_intent_issues"].append(
                    {
                        "type": "no_immutable_flag",
                        "severity": "medium",
                        "cwe": "CWE-927",
                        "description": (
                            "PendingIntent created without explicit FLAG_IMMUTABLE. "
                            "Android 12+ requires explicit mutability specification."
                        ),
                    }
                )
                result["vulnerability_count"] += 1

    # Overall risk assessment
    vuln_count = result["vulnerability_count"]
    if vuln_count == 0:
        result["risk_level"] = "none"
    elif vuln_count == 1:
        result["risk_level"] = "medium"
    elif vuln_count == 2:
        result["risk_level"] = "high"
    else:
        result["risk_level"] = "critical"

    if result["intent_redirection_risk"]:
        result["recommendations"].append(
            "Validate all Intents received from extras before passing to startActivity/startService"
        )
        result["recommendations"].append(
            "Use explicit component Intents instead of implicit Intents for internal navigation"
        )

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
    return result
