#!/usr/bin/env python3
"""
PendingIntent Security & Screenshot/Screen Recording Protection (iter30 C57)
==============================================================================

2 tools:
  - audit_pending_intent_security: Detect PendingIntent hijacking via mutable
    flags, implicit intents, base intent manipulation, and FLAG_ONE_SHOT
    absence in sensitive operations.
  - audit_screen_capture_protection: Find missing FLAG_SECURE on sensitive
    screens, screen recording API exposure, screenshot callback detection
    gaps, and MediaProjection misuse.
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
    from src.analyzers_unified.formats.apk.api_endpoint_discovery import ApiEndpointDiscovery

    _HAS_API_ENDPOINT_DISCOVERY = True
except (ImportError, AttributeError):
    _HAS_API_ENDPOINT_DISCOVERY = False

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
# PendingIntent Security Patterns
# ──────────────────────────────────────────────────────────────

PENDING_INTENT_VULN_PATTERNS = {
    "mutable_pending_intent": {
        "pattern": rb"PendingIntent\.(?:getActivity|getBroadcast|getService)\([^)]*(?:FLAG_MUTABLE|,\s*0\s*\))",
        "severity": "critical",
        "cwe": "CWE-927",
        "description": "Mutable PendingIntent (hijackable by filling empty fields on Android <12)",
    },
    "implicit_pending_intent": {
        "pattern": rb"PendingIntent\.(?:getActivity|getBroadcast|getService)\([^)]*Intent\([^)]*\)(?!.*setComponent|setClass|setPackage)",
        "severity": "high",
        "cwe": "CWE-927",
        "description": "PendingIntent with implicit Intent (interceptable by malicious apps)",
    },
    "pending_no_oneshot": {
        "pattern": rb"PendingIntent\.(?:getActivity|getBroadcast|getService)\([^)]*(?!FLAG_ONE_SHOT)",
        "severity": "medium",
        "cwe": "CWE-927",
        "description": "PendingIntent without FLAG_ONE_SHOT (replayable)",
    },
    "pending_broadcast_mutable": {
        "pattern": rb"PendingIntent\.getBroadcast\([^)]*FLAG_MUTABLE",
        "severity": "critical",
        "cwe": "CWE-927",
        "description": "Mutable broadcast PendingIntent (highest hijack risk)",
    },
    "alarm_pending_mutable": {
        "pattern": rb"AlarmManager[^\x00]{0,300}PendingIntent(?!.*FLAG_IMMUTABLE)",
        "severity": "high",
        "cwe": "CWE-927",
        "description": "AlarmManager with non-immutable PendingIntent",
    },
    "notification_pending_mutable": {
        "pattern": rb"(?:setContentIntent|addAction|setDeleteIntent)[^\x00]{0,200}PendingIntent(?!.*FLAG_IMMUTABLE)",
        "severity": "high",
        "cwe": "CWE-927",
        "description": "Notification action with non-immutable PendingIntent",
    },
}

PENDING_SAFE_PATTERNS = {
    "flag_immutable": rb"FLAG_IMMUTABLE|PendingIntent\.FLAG_IMMUTABLE",
    "explicit_intent": rb"Intent\([^,]*,\s*\w+\.class\)|setComponent\(|setClassName\(",
    "flag_oneshot": rb"FLAG_ONE_SHOT",
}


class AuditPendingIntentInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditScreenCaptureInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_pending_intent_security", args_schema=AuditPendingIntentInput)
@standardize_tool_output
def audit_pending_intent_security(apk_path: str) -> Dict[str, Any]:
    """Audit PendingIntent usage for security vulnerabilities. Detects mutable
    PendingIntents (FLAG_MUTABLE), implicit intent wrapping, missing FLAG_ONE_SHOT,
    alarm/notification PendingIntent hijacking, and broadcast PendingIntent abuse.

    Maps to CWE-927 (Use of Implicit Intent for Sensitive Communication).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    has_pending_intent = bool(re.search(rb"PendingIntent", dex_data))

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in PENDING_INTENT_VULN_PATTERNS.items():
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
    for name, pattern in PENDING_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data):
            safe_patterns.append({"pattern": name})

    uses_immutable = any(s["pattern"] == "flag_immutable" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 2:
        risk_level = "critical"
    elif critical_count >= 1 or high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_pending_intent_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_pending_intent": has_pending_intent,
        "uses_immutable": uses_immutable,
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

    if not uses_immutable and has_pending_intent:
        result["remediation"].append(
            "Use FLAG_IMMUTABLE for all PendingIntents (required on Android 12+)"
        )
    if any(v["vulnerability"] == "implicit_pending_intent" for v in vulnerabilities):
        result["remediation"].append(
            "Use explicit intents (setComponent/setClass) in PendingIntents; never use implicit intents"
        )
    if any(v["vulnerability"] == "pending_broadcast_mutable" for v in vulnerabilities):
        result["remediation"].append(
            "Never use FLAG_MUTABLE with getBroadcast(); use FLAG_IMMUTABLE + explicit intent"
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
    ArtifactRegistry.register("audit_pending_intent_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# Screen Capture / Screenshot Protection Patterns
# ──────────────────────────────────────────────────────────────

SCREEN_VULN_PATTERNS = {
    "sensitive_no_flag_secure": {
        "pattern": rb"(?:password|pin|otp|creditCard|cvv|ssn)[^\x00]{0,300}(?:EditText|TextInputLayout|TextView)(?!.*FLAG_SECURE)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Sensitive input field without FLAG_SECURE (screenshot/recording capture)",
    },
    "media_projection_start": {
        "pattern": rb"MediaProjection|createVirtualDisplay|MEDIA_PROJECTION_SERVICE|createScreenCaptureIntent",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "MediaProjection API usage (screen recording capability)",
    },
    "surface_view_exposed": {
        "pattern": rb"SurfaceView[^\x00]{0,300}(?:setSecure\(false\)|setZOrderOnTop)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "SurfaceView not secured (content visible to screen capture)",
    },
    "webview_sensitive_no_secure": {
        "pattern": rb"WebView[^\x00]{0,500}(?:password|login|payment|card)(?!.*FLAG_SECURE)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "WebView with sensitive content without FLAG_SECURE",
    },
    "recent_tasks_thumbnail": {
        "pattern": rb"(?:onPause|onStop)(?!.*FLAG_SECURE)(?!.*setExcludeFromRecents)",
        "severity": "low",
        "cwe": "CWE-200",
        "description": "Activity visible in recent tasks thumbnail (sensitive data exposure)",
    },
}

SCREEN_SAFE_PATTERNS = {
    "flag_secure_set": rb"FLAG_SECURE|WindowManager\.LayoutParams\.FLAG_SECURE|getWindow\(\)\.setFlags.*FLAG_SECURE",
    "screenshot_detection": rb"ScreenshotDetector|onScreenCaptured|screenshotCallback|ContentObserver.*screenshot",
    "secure_surface": rb"SurfaceView[^\x00]{0,200}setSecure\(true\)",
}


@tool("audit_screen_capture_protection", args_schema=AuditScreenCaptureInput)
@standardize_tool_output
def audit_screen_capture_protection(apk_path: str) -> Dict[str, Any]:
    """Audit screen capture and screenshot protection. Detects missing
    FLAG_SECURE on sensitive screens, MediaProjection exposure, unprotected
    SurfaceViews, WebView sensitive content without protection, and recent
    tasks thumbnail data leakage.

    Maps to CWE-200 (Information Exposure).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in SCREEN_VULN_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in SCREEN_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_flag_secure = any(s["pattern"] == "flag_secure_set" for s in safe_patterns)
    has_screenshot_detection = any(s["pattern"] == "screenshot_detection" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2 or (high_count >= 1 and not has_flag_secure):
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_screen_capture_protection",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_flag_secure": has_flag_secure,
        "has_screenshot_detection": has_screenshot_detection,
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

    if not has_flag_secure and vulnerabilities:
        result["remediation"].append(
            "Add FLAG_SECURE to all windows displaying sensitive data: getWindow().setFlags(FLAG_SECURE, FLAG_SECURE)"
        )
    if any(v["vulnerability"] == "media_projection_start" for v in vulnerabilities):
        result["remediation"].append(
            "Validate MediaProjection permissions; show persistent notification during screen recording"
        )
    if not has_screenshot_detection:
        result["remediation"].append(
            "Implement screenshot detection callback (API 34+) or ContentObserver for sensitive screens"
        )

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
    ArtifactRegistry.register("audit_screen_capture_protection", result)
    return result
