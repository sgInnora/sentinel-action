#!/usr/bin/env python3
"""
Fragment Injection & Notification Security Tools (iter30 Cycle 13)
==================================================================

2 tools:
  - detect_fragment_injection: Fragment injection via PreferenceActivity/Intent extras
  - audit_notification_security: Notification data leakage on lockscreen/channels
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

# Backend integration (quality deepening)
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
# Tool A: detect_fragment_injection
# =========================================================================

# Fragment injection patterns in DEX
_FRAGMENT_INJECTION_PATTERNS = [
    (
        re.compile(rb"PreferenceActivity\b"),
        "preference_activity",
        "PreferenceActivity found (legacy Fragment injection vector)",
    ),
    (
        re.compile(rb"isValidFragment\b"),
        "is_valid_fragment",
        "isValidFragment() override detected (mitigation)",
    ),
    (
        re.compile(rb"Fragment\.instantiate\b"),
        "fragment_instantiate",
        "Fragment.instantiate() — may load arbitrary Fragment classes",
    ),
    (
        re.compile(rb"getIntent\(\).*?getStringExtra.*?[Ff]ragment"),
        "intent_fragment_extra",
        "Fragment class name loaded from Intent extras",
    ),
    (
        re.compile(rb"Class\.forName.*?Fragment|loadClass.*?Fragment"),
        "dynamic_fragment_load",
        "Dynamic Fragment class loading via reflection",
    ),
]

# Fragment security mitigations
_FRAGMENT_MITIGATIONS = [
    (re.compile(rb"isValidFragment\b"), "is_valid_fragment_override"),
    (re.compile(rb"EXTRA_SHOW_FRAGMENT\b"), "extra_show_fragment_awareness"),
    (re.compile(rb"getCallingPackage\b"), "calling_package_check"),
]

# Exported activities in manifest (binary XML)
_EXPORTED_ACTIVITY_PATTERN = re.compile(
    rb"activity\x00.*?exported\x00.*?(true|false)", re.DOTALL | re.IGNORECASE
)


class FragmentInjectionInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


@tool("detect_fragment_injection", args_schema=FragmentInjectionInput)
@standardize_tool_output
def detect_fragment_injection(apk_path: str) -> Dict[str, Any]:
    """Detect Fragment injection vulnerabilities: PreferenceActivity, dynamic Fragment loading, Intent-based class instantiation."""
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

        vulnerabilities: List[Dict[str, Any]] = []
        detected_patterns: List[Dict[str, Any]] = []

        # Scan for Fragment injection patterns
        has_preference_activity = False
        has_is_valid_fragment = False

        for pattern, name, description in _FRAGMENT_INJECTION_PATTERNS:
            if pattern.search(dex_data):
                detected_patterns.append(
                    {
                        "pattern": name,
                        "description": description,
                    }
                )
                if name == "preference_activity":
                    has_preference_activity = True
                if name == "is_valid_fragment":
                    has_is_valid_fragment = True

        # Check mitigations
        mitigations: Dict[str, bool] = {}
        for pattern, name in _FRAGMENT_MITIGATIONS:
            mitigations[name] = bool(pattern.search(dex_data))

        has_mitigation = any(mitigations.values())

        # PreferenceActivity without isValidFragment = classic injection
        if has_preference_activity and not has_is_valid_fragment:
            vulnerabilities.append(
                {
                    "type": "preference_activity_no_validation",
                    "severity": "high",
                    "cwe": "CWE-470",
                    "description": "PreferenceActivity without isValidFragment() override — allows arbitrary Fragment injection via EXTRA_SHOW_FRAGMENT",
                }
            )

        # Dynamic Fragment loading from Intent
        has_intent_fragment = any(
            p["pattern"] in ("intent_fragment_extra", "dynamic_fragment_load")
            for p in detected_patterns
        )
        if has_intent_fragment and not has_mitigation:
            vulnerabilities.append(
                {
                    "type": "dynamic_fragment_from_intent",
                    "severity": "high",
                    "cwe": "CWE-470",
                    "description": "Fragment class loaded dynamically from Intent extras without validation — class injection risk",
                }
            )

        # Fragment.instantiate without source validation
        has_fragment_instantiate = any(
            p["pattern"] == "fragment_instantiate" for p in detected_patterns
        )
        if has_fragment_instantiate and not has_mitigation:
            vulnerabilities.append(
                {
                    "type": "unvalidated_fragment_instantiate",
                    "severity": "medium",
                    "cwe": "CWE-470",
                    "description": "Fragment.instantiate() used without apparent input validation",
                }
            )

        # Check if exported activities exist (makes Fragment injection exploitable)
        exports = _EXPORTED_ACTIVITY_PATTERN.findall(manifest_data)
        has_exported_activity = any(e.lower() == b"true" for e in exports)

        if vulnerabilities and has_exported_activity:
            for v in vulnerabilities:
                if v["severity"] == "high":
                    v["exploitable_via_export"] = True

        # Cross-reference with manifest artifact
        # c31: find() 返回 {status, data} 外层包装, activities 在内层——
        # 原直接 manifest_artifact.get("activities") 永远拿不到（K59 双层坑同族）
        manifest_data = ArtifactRegistry.find_data("analyze_manifest")
        exported_activity_count = 0
        if manifest_data:
            for act in manifest_data.get("activities", []):
                if act.get("exported"):
                    exported_activity_count += 1

        # Risk assessment
        high_count = sum(1 for v in vulnerabilities if v.get("severity") == "high")
        if high_count > 0 and has_exported_activity:
            risk_level = "critical"
        elif high_count > 0:
            risk_level = "high"
        elif len(vulnerabilities) > 0:
            risk_level = "medium"
        else:
            risk_level = "none"

        recommendations: List[str] = []
        if any(v["type"] == "preference_activity_no_validation" for v in vulnerabilities):
            recommendations.append(
                "Override isValidFragment() in PreferenceActivity to whitelist allowed Fragment classes"
            )
        if any(v["type"] == "dynamic_fragment_from_intent" for v in vulnerabilities):
            recommendations.append(
                "Validate Fragment class names loaded from Intent extras against a whitelist"
            )
        if has_exported_activity and vulnerabilities:
            recommendations.append(
                "Restrict exported activities that host Fragments or add caller verification"
            )

        return {
            "has_preference_activity": has_preference_activity,
            "has_is_valid_fragment": has_is_valid_fragment,
            "has_exported_activity": has_exported_activity,
            "exported_activity_count": exported_activity_count,
            "detected_patterns": detected_patterns,
            "mitigations": mitigations,
            "has_mitigation": has_mitigation,
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "risk_level": risk_level,
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("detect_fragment_injection failed: %s", e)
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
# Tool B: audit_notification_security
# =========================================================================

# Notification patterns in DEX
_NOTIFICATION_PATTERNS = [
    (re.compile(rb"NotificationManager\b"), "notification_manager", "Uses NotificationManager"),
    (
        re.compile(rb"NotificationCompat\b"),
        "notification_compat",
        "Uses NotificationCompat (support library)",
    ),
    (
        re.compile(rb"NotificationChannel\b"),
        "notification_channel",
        "Uses NotificationChannel (API 26+)",
    ),
    (re.compile(rb"\.notify\("), "notify_call", "Calls notify() to display notification"),
]

# Notification security patterns
_NOTIFICATION_SECURITY_CHECKS = [
    (
        re.compile(rb"VISIBILITY_PUBLIC\b"),
        "visibility_public",
        "critical",
        "CWE-200",
        "Notification set to VISIBILITY_PUBLIC — content visible on lockscreen",
    ),
    (
        re.compile(
            rb"setContentText.*?(password|token|pin|secret|card|ssn|credential)", re.IGNORECASE
        ),
        "sensitive_content",
        "high",
        "CWE-200",
        "Notification may contain sensitive data (password/token/PIN)",
    ),
    (
        re.compile(rb"BigTextStyle\b"),
        "big_text_style",
        "medium",
        "CWE-200",
        "BigTextStyle notification — may expose more data on lockscreen",
    ),
    (
        re.compile(rb"addAction.*?(reply|respond|answer)", re.IGNORECASE),
        "direct_reply",
        "medium",
        "CWE-200",
        "Direct reply action — response text may be visible on lockscreen",
    ),
]

# Notification mitigations
_NOTIFICATION_MITIGATIONS = [
    (re.compile(rb"VISIBILITY_PRIVATE\b"), "visibility_private"),
    (re.compile(rb"VISIBILITY_SECRET\b"), "visibility_secret"),
    (re.compile(rb"setPublicVersion\b"), "public_version_set"),
    (re.compile(rb"setLockScreenVisibility\b"), "lockscreen_visibility_set"),
]


class NotificationAuditInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


@tool("audit_notification_security", args_schema=NotificationAuditInput)
@standardize_tool_output
def audit_notification_security(apk_path: str) -> Dict[str, Any]:
    """Audit notification security: lockscreen data exposure, channel visibility, sensitive content in notifications."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        dex_data = b""
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                    break

        # Check if app uses notifications
        notification_usage: List[Dict[str, Any]] = []
        uses_notifications = False
        for pattern, name, description in _NOTIFICATION_PATTERNS:
            if pattern.search(dex_data):
                notification_usage.append(
                    {
                        "pattern": name,
                        "description": description,
                    }
                )
                uses_notifications = True

        if not uses_notifications:
            return {
                "uses_notifications": False,
                "vulnerabilities": [],
                "vulnerability_count": 0,
                "risk_level": "none",
                "mitigations": {},
                "recommendations": [],
            }

        # Check security issues
        vulnerabilities: List[Dict[str, Any]] = []
        for pattern, name, severity, cwe, description in _NOTIFICATION_SECURITY_CHECKS:
            if pattern.search(dex_data):
                vulnerabilities.append(
                    {
                        "type": name,
                        "severity": severity,
                        "cwe": cwe,
                        "description": description,
                    }
                )

        # Check mitigations
        mitigations: Dict[str, bool] = {}
        for pattern, name in _NOTIFICATION_MITIGATIONS:
            mitigations[name] = bool(pattern.search(dex_data))

        has_mitigation = any(mitigations.values())

        # If VISIBILITY_PUBLIC without PRIVATE/SECRET alternative → higher risk
        has_public = any(v["type"] == "visibility_public" for v in vulnerabilities)
        has_private_fallback = mitigations.get("visibility_private", False) or mitigations.get(
            "visibility_secret", False
        )

        if has_public and not has_private_fallback:
            # Upgrade severity if no fallback
            for v in vulnerabilities:
                if v["type"] == "visibility_public":
                    v["no_private_fallback"] = True

        # Check for notification without any visibility setting
        has_notify = any(p["pattern"] == "notify_call" for p in notification_usage)
        has_any_visibility = has_public or has_private_fallback
        if has_notify and not has_any_visibility:
            vulnerabilities.append(
                {
                    "type": "no_visibility_set",
                    "severity": "medium",
                    "cwe": "CWE-200",
                    "description": "Notifications created without explicit visibility setting — defaults may expose content on lockscreen",
                }
            )

        # Cross-reference privacy artifact
        privacy_artifact = ArtifactRegistry.find("detect_privacy_violations")
        sensitive_apis_found = 0
        if privacy_artifact:
            sensitive_apis_found = len(privacy_artifact.get("violations", []))

        # Risk assessment
        critical_count = sum(1 for v in vulnerabilities if v.get("severity") == "critical")
        high_count = sum(1 for v in vulnerabilities if v.get("severity") == "high")

        if critical_count > 0 and not has_mitigation:
            risk_level = "critical"
        elif critical_count > 0 or high_count > 0:
            risk_level = "high"
        elif len(vulnerabilities) > 0:
            risk_level = "medium"
        else:
            risk_level = "low"  # uses notifications but no issues found

        recommendations: List[str] = []
        if any(v["type"] == "visibility_public" for v in vulnerabilities):
            recommendations.append(
                "Use VISIBILITY_PRIVATE or VISIBILITY_SECRET for notifications containing sensitive data"
            )
        if any(v["type"] == "sensitive_content" for v in vulnerabilities):
            recommendations.append(
                "Never include passwords, tokens, or PINs in notification content text"
            )
        if any(v["type"] == "no_visibility_set" for v in vulnerabilities):
            recommendations.append(
                "Explicitly set notification visibility to VISIBILITY_PRIVATE for all notifications"
            )
        if not mitigations.get("public_version_set", False) and has_public:
            recommendations.append(
                "Use setPublicVersion() to provide a redacted notification for lockscreen display"
            )

        return {
            "uses_notifications": True,
            "notification_usage": notification_usage,
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "mitigations": mitigations,
            "has_mitigation": has_mitigation,
            "sensitive_apis_found": sensitive_apis_found,
            "risk_level": risk_level,
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("audit_notification_security failed: %s", e)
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
        return {"error": str(e)}
