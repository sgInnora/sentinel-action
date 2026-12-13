#!/usr/bin/env python3
"""
Gesture Navigation Hijacking & App Hibernation Bypass (iter30 C64)
===================================================================

2 tools:
  - audit_gesture_navigation_hijacking: Detect back gesture interception,
    predictive back callback abuse, overlay+gesture attacks, and navigation
    flow hijacking that traps users.
  - detect_hibernation_bypass: Find app hibernation and unused app restriction
    bypasses via sticky services, alarm clocks, standby bucket manipulation,
    device admin abuse, and persistent background execution.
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

    def tool(name: str = "", **kwargs: Any):  # type -> Any: ignore[misc]
        def _wrap(fn: Any) -> Any:
            fn.tool_name = name
            return fn

        return _wrap


# ──────────────────────────────────────────────────────────────
# Gesture Navigation Hijacking Patterns
# ──────────────────────────────────────────────────────────────

GESTURE_VULN_PATTERNS = {
    "back_callback_intercept": {
        "pattern": rb"OnBackPressedCallback[^\x00]{0,300}(?:handleOnBackPressed|isEnabled\s*=\s*true)",
        "severity": "medium",
        "cwe": "CWE-841",
        "description": "OnBackPressedCallback intercepting back navigation (user escape prevention)",
    },
    "predictive_back_abuse": {
        "pattern": rb"(?:onBackAnimationStart|onBackAnimationProgress|BackEventCompat)[^\x00]{0,300}(?:cancel|consume|block)",
        "severity": "high",
        "cwe": "CWE-841",
        "description": "Predictive back animation callback canceling/blocking user back gesture",
    },
    "overlay_gesture_combo": {
        "pattern": rb"TYPE_APPLICATION_OVERLAY[^\x00]{0,500}(?:GestureDetector|onTouchEvent|setEventsInterceptionEnabled)",
        "severity": "critical",
        "cwe": "CWE-1021",
        "description": "Overlay window with gesture interception (tap/swipe hijacking)",
    },
    "navigation_trap": {
        "pattern": rb"(?:popBackStack|navigateUp|finish\(\))[^\x00]{0,200}(?:return\s+false|cancel|prevent|block)",
        "severity": "high",
        "cwe": "CWE-841",
        "description": "Navigation exit blocked (user trapped in app flow)",
    },
    "fullscreen_gesture_block": {
        "pattern": rb"FLAG_FULLSCREEN[^\x00]{0,300}(?:setSystemUiVisibility|SYSTEM_UI_FLAG_IMMERSIVE_STICKY)",
        "severity": "medium",
        "cwe": "CWE-841",
        "description": "Immersive fullscreen hiding navigation gestures (escape difficulty)",
    },
}

GESTURE_SAFE_PATTERNS = {
    "proper_back_handling": rb"OnBackPressedDispatcher[^\x00]{0,200}(?:addCallback|remove)",
    "predictive_back_enabled": rb"android:enableOnBackInvokedCallback\s*=\s*\"true\"",
    "navigation_component": rb"NavController[^\x00]{0,200}(?:navigate|popBackStack.*true)",
}


class AuditGestureInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectHibernationInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_gesture_navigation_hijacking", args_schema=AuditGestureInput)
@standardize_tool_output
def audit_gesture_navigation_hijacking(apk_path: str) -> Dict[str, Any]:
    """Audit gesture navigation security. Detects back gesture interception,
    predictive back callback abuse, overlay+gesture combo attacks, navigation
    exit trapping, and fullscreen gesture blocking.

    Maps to CWE-841 (Improper Behavioral Workflow), CWE-1021 (Clickjacking).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    manifest_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                elif name == "AndroidManifest.xml":
                    manifest_data = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in GESTURE_VULN_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in GESTURE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data + manifest_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_predictive_back = any(s["pattern"] == "predictive_back_enabled" for s in safe_patterns)
    has_nav_component = any(s["pattern"] == "navigation_component" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_gesture_navigation_hijacking",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_predictive_back": has_predictive_back,
        "has_navigation_component": has_nav_component,
        "vulnerabilities": vulnerabilities,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "vulnerabilities": len(vulnerabilities),
            "safe_patterns": len(safe_patterns),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(v["vulnerability"] == "overlay_gesture_combo" for v in vulnerabilities):
        result["remediation"].append(
            "Never combine TYPE_APPLICATION_OVERLAY with gesture interception; use system dialogs instead"
        )
    if any(v["vulnerability"] == "navigation_trap" for v in vulnerabilities):
        result["remediation"].append(
            "Always allow user to exit via back gesture; never block popBackStack/navigateUp"
        )
    if not has_predictive_back:
        result["remediation"].append(
            "Enable predictive back (enableOnBackInvokedCallback=true) for Android 13+ compatibility"
        )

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
    ArtifactRegistry.register("audit_gesture_navigation_hijacking", result)
    return result


# ──────────────────────────────────────────────────────────────
# App Hibernation Bypass Patterns
# ──────────────────────────────────────────────────────────────

HIBERNATION_VULN_PATTERNS = {
    "sticky_service_persist": {
        "pattern": rb"START_STICKY|START_STICKY_COMPATIBILITY",
        "severity": "medium",
        "cwe": "CWE-284",
        "description": "Sticky service auto-restart (persists across app hibernation)",
    },
    "alarm_clock_wakeup": {
        "pattern": rb"AlarmManager[^\x00]{0,200}setAlarmClock\(",
        "severity": "high",
        "cwe": "CWE-284",
        "description": "AlarmManager.setAlarmClock() wakes device (hibernation bypass)",
    },
    "boot_receiver_persist": {
        "pattern": rb"BOOT_COMPLETED|QUICKBOOT_POWERON|ACTION_LOCKED_BOOT_COMPLETED",
        "severity": "medium",
        "cwe": "CWE-284",
        "description": "Boot receiver auto-starts app (bypasses unused app restrictions)",
    },
    "standby_bucket_abuse": {
        "pattern": rb"(?:setStandbyBucket|STANDBY_BUCKET_ACTIVE|STANDBY_BUCKET_NEVER)",
        "severity": "high",
        "cwe": "CWE-284",
        "description": "Standby bucket manipulation (forces app into active bucket)",
    },
    "device_admin_persist": {
        "pattern": rb"DeviceAdminReceiver[^\x00]{0,300}(?:onEnabled|DEVICE_ADMIN_ENABLED)",
        "severity": "high",
        "cwe": "CWE-250",
        "description": "Device admin registration prevents hibernation/uninstall",
    },
    "exact_alarm_bypass": {
        "pattern": rb"(?:setExactAndAllowWhileIdle|setAndAllowWhileIdle|SCHEDULE_EXACT_ALARM)",
        "severity": "medium",
        "cwe": "CWE-284",
        "description": "Exact alarm bypasses Doze/hibernation restrictions",
    },
}

HIBERNATION_SAFE_PATTERNS = {
    "respects_doze": rb"(?:isIgnoringBatteryOptimizations|ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)",
    "work_manager_proper": rb"WorkManager[^\x00]{0,200}(?:enqueueUniqueWork|OneTimeWorkRequest)",
    "app_standby_aware": rb"(?:getAppStandbyBucket|UsageStatsManager[^\x00]{0,200}isAppInactive)",
}


@tool("detect_hibernation_bypass", args_schema=DetectHibernationInput)
@standardize_tool_output
def detect_hibernation_bypass(apk_path: str) -> Dict[str, Any]:
    """Detect app hibernation and unused app restriction bypasses. Finds
    sticky service persistence, alarm clock wakeups, standby bucket abuse,
    device admin preventing hibernation, and exact alarm Doze bypass.

    Maps to CWE-284 (Improper Access Control), CWE-250 (Unnecessary Privileges).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    manifest_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                elif name == "AndroidManifest.xml":
                    manifest_data = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    combined = manifest_data + dex_data

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in HIBERNATION_VULN_PATTERNS.items():
        if re.search(info["pattern"], combined, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in HIBERNATION_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL):
            safe_patterns.append({"pattern": name})

    has_doze_respect = any(s["pattern"] == "respects_doze" for s in safe_patterns)
    has_standby_aware = any(s["pattern"] == "app_standby_aware" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_hibernation_bypass",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_doze_respect": has_doze_respect,
        "has_standby_aware": has_standby_aware,
        "vulnerabilities": vulnerabilities,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "vulnerabilities": len(vulnerabilities),
            "safe_patterns": len(safe_patterns),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(v["vulnerability"] == "standby_bucket_abuse" for v in vulnerabilities):
        result["remediation"].append(
            "Do not manipulate standby buckets; respect system power management policies"
        )
    if any(v["vulnerability"] == "device_admin_persist" for v in vulnerabilities):
        result["remediation"].append(
            "Only use DeviceAdmin for legitimate MDM; do not abuse for hibernation prevention"
        )
    if any(v["vulnerability"] == "alarm_clock_wakeup" for v in vulnerabilities):
        result["remediation"].append(
            "Use WorkManager for background tasks; avoid AlarmManager.setAlarmClock() for persistence"
        )
    if not has_doze_respect:
        result["remediation"].append(
            "Check isIgnoringBatteryOptimizations() and respect Doze mode constraints"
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
    ArtifactRegistry.register("detect_hibernation_bypass", result)
    return result
