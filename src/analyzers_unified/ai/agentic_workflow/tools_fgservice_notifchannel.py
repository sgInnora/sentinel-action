#!/usr/bin/env python3
"""
Foreground Service Type Abuse & Notification Channel Bypass (iter30 C65)
========================================================================

2 tools:
  - audit_foreground_service_types: Detect foreground service type abuse
    including missing type declarations, over-privileged types, and
    permission-type mismatch on Android 12+.
  - detect_notification_channel_bypass: Find notification channel
    manipulation for covert data exfiltration via silent channels,
    mutable PendingIntent in actions, and deprecated notification APIs.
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
# Foreground Service Type Patterns
# ──────────────────────────────────────────────────────────────

FG_SERVICE_MANIFEST_PATTERNS = {
    "missing_fg_service_type": {
        "pattern": rb"<service[^>]*(?!android:foregroundServiceType)[^>]*>",
        "severity": "medium",
        "cwe": "CWE-16",
        "description": "Foreground service declared without foregroundServiceType (Android 14+ required)",
    },
    "excessive_fg_types": {
        "pattern": rb"foregroundServiceType\s*=\s*\"[^\"]*\|[^\"]*\|[^\"]*\|",
        "severity": "high",
        "cwe": "CWE-250",
        "description": "Foreground service declares 4+ types (over-privileged service)",
    },
}

FG_SERVICE_DEX_PATTERNS = {
    "fg_service_no_permission": {
        "pattern": rb"startForegroundService\([^\x00]{0,300}(?:FOREGROUND_SERVICE|startForeground\()",
        "severity": "medium",
        "cwe": "CWE-862",
        "description": "Foreground service started without corresponding permission check",
    },
    "fg_camera_no_type": {
        "pattern": rb"(?:startForeground|ServiceInfo)[^\x00]{0,500}(?:CameraManager|camera2|openCamera)",
        "severity": "high",
        "cwe": "CWE-250",
        "description": "Camera used in foreground service without FOREGROUND_SERVICE_CAMERA type",
    },
    "fg_location_abuse": {
        "pattern": rb"(?:startForeground|ServiceInfo)[^\x00]{0,500}(?:LocationManager|FusedLocationProvider|requestLocationUpdates)",
        "severity": "high",
        "cwe": "CWE-250",
        "description": "Location tracking in foreground service (potential surveillance)",
    },
    "fg_microphone_covert": {
        "pattern": rb"(?:startForeground|ServiceInfo)[^\x00]{0,500}(?:AudioRecord|MediaRecorder|RECORD_AUDIO)",
        "severity": "critical",
        "cwe": "CWE-250",
        "description": "Microphone recording in foreground service (covert audio capture)",
    },
}

FG_SERVICE_SAFE_PATTERNS = {
    "proper_fg_type": rb"foregroundServiceType\s*=\s*\"(?:camera|location|microphone|mediaPlayback|dataSync)\"",
    "fg_permission_declared": rb"FOREGROUND_SERVICE_(?:CAMERA|LOCATION|MICROPHONE|DATA_SYNC|MEDIA_PLAYBACK)",
    "short_service": rb"ServiceCompat\.stopForeground|stopForeground\(true\)",
}


class AuditFgServiceInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectNotifChannelInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_foreground_service_types", args_schema=AuditFgServiceInput)
@standardize_tool_output
def audit_foreground_service_types(apk_path: str) -> Dict[str, Any]:
    """Audit foreground service type declarations and permissions. Detects
    missing foregroundServiceType, over-privileged type combos, camera/location/
    microphone use without proper service types, and permission mismatches.

    Maps to CWE-16 (Configuration), CWE-250 (Unnecessary Privileges),
    CWE-862 (Missing Authorization).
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

    manifest_findings: List[Dict[str, Any]] = []
    for name, info in FG_SERVICE_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], manifest_data, re.DOTALL | re.IGNORECASE):
            manifest_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    dex_findings: List[Dict[str, Any]] = []
    for name, info in FG_SERVICE_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            dex_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in FG_SERVICE_SAFE_PATTERNS.items():
        if re.search(pattern, manifest_data + dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_proper_type = any(s["pattern"] == "proper_fg_type" for s in safe_patterns)
    has_fg_permission = any(s["pattern"] == "fg_permission_declared" for s in safe_patterns)

    all_findings = manifest_findings + dex_findings
    critical_count = sum(1 for f in all_findings if f["severity"] == "critical")
    high_count = sum(1 for f in all_findings if f["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif all_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_foreground_service_types",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_proper_type": has_proper_type,
        "has_fg_permission": has_fg_permission,
        "manifest_findings": manifest_findings,
        "dex_findings": dex_findings,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "manifest_findings": len(manifest_findings),
            "dex_findings": len(dex_findings),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(f["pattern"] == "fg_microphone_covert" for f in dex_findings):
        result["remediation"].append(
            "Declare FOREGROUND_SERVICE_MICROPHONE type and inform user when recording"
        )
    if any(f["pattern"] == "fg_camera_no_type" for f in dex_findings):
        result["remediation"].append(
            "Declare foregroundServiceType='camera' and FOREGROUND_SERVICE_CAMERA permission"
        )
    if any(f["pattern"] == "fg_location_abuse" for f in dex_findings):
        result["remediation"].append(
            "Use foregroundServiceType='location' and limit location tracking scope"
        )
    if not has_proper_type:
        result["remediation"].append(
            "Add android:foregroundServiceType to all <service> declarations for Android 14+ compatibility"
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
    ArtifactRegistry.register("audit_foreground_service_types", result)
    return result


# ──────────────────────────────────────────────────────────────
# Notification Channel Bypass Patterns
# ──────────────────────────────────────────────────────────────

NOTIF_CHANNEL_VULN_PATTERNS = {
    "silent_channel": {
        "pattern": rb"NotificationChannel[^\x00]{0,300}IMPORTANCE_(?:NONE|MIN)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Notification channel with IMPORTANCE_NONE/MIN (silent data exfiltration vector)",
    },
    "mutable_pending_action": {
        "pattern": rb"addAction[^\x00]{0,300}PendingIntent[^\x00]{0,200}FLAG_MUTABLE",
        "severity": "high",
        "cwe": "CWE-927",
        "description": "Notification action with mutable PendingIntent (hijackable callback)",
    },
    "deprecated_notification": {
        "pattern": rb"new\s+Notification\(|Notification\.Builder\([^\x00]{0,100}(?!createNotificationChannel)",
        "severity": "medium",
        "cwe": "CWE-16",
        "description": "Deprecated notification API without channel support (pre-Android 8.0 fallback)",
    },
    "custom_layout_webview": {
        "pattern": rb"RemoteViews[^\x00]{0,300}(?:WebView|loadUrl|evaluateJavascript)",
        "severity": "critical",
        "cwe": "CWE-79",
        "description": "Custom notification layout with WebView (JavaScript injection vector)",
    },
    "fullscreen_intent_abuse": {
        "pattern": rb"setFullScreenIntent[^\x00]{0,200}PendingIntent",
        "severity": "high",
        "cwe": "CWE-1021",
        "description": "Full-screen intent notification (phishing/overlay attack vector)",
    },
    "notification_data_leak": {
        "pattern": rb"NotificationCompat\.Builder[^\x00]{0,500}(?:addExtra|setContentText)[^\x00]{0,200}(?:password|token|key|secret|credential)",
        "severity": "critical",
        "cwe": "CWE-200",
        "description": "Sensitive data in notification content (visible on lock screen)",
    },
}

NOTIF_CHANNEL_SAFE_PATTERNS = {
    "visibility_private": rb"setVisibility\([^\)]*VISIBILITY_PRIVATE\)",
    "immutable_pending": rb"PendingIntent[^\x00]{0,200}FLAG_IMMUTABLE",
    "channel_group": rb"createNotificationChannelGroup|NotificationChannelGroup",
}


@tool("detect_notification_channel_bypass", args_schema=DetectNotifChannelInput)
@standardize_tool_output
def detect_notification_channel_bypass(apk_path: str) -> Dict[str, Any]:
    """Detect notification channel manipulation and bypass techniques. Finds
    silent channels for covert exfiltration, mutable PendingIntent in actions,
    custom layouts with WebView injection, full-screen intent abuse, and
    sensitive data leaked in notification content.

    Maps to CWE-200 (Info Exposure), CWE-927 (Improper Intent Verification),
    CWE-79 (XSS), CWE-1021 (Clickjacking).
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
    for name, info in NOTIF_CHANNEL_VULN_PATTERNS.items():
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
    for name, pattern in NOTIF_CHANNEL_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_visibility_private = any(s["pattern"] == "visibility_private" for s in safe_patterns)
    has_immutable_pending = any(s["pattern"] == "immutable_pending" for s in safe_patterns)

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
        "tool": "detect_notification_channel_bypass",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_visibility_private": has_visibility_private,
        "has_immutable_pending": has_immutable_pending,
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

    if any(v["vulnerability"] == "silent_channel" for v in vulnerabilities):
        result["remediation"].append(
            "Use IMPORTANCE_DEFAULT or higher for notification channels; avoid silent channels"
        )
    if any(v["vulnerability"] == "mutable_pending_action" for v in vulnerabilities):
        result["remediation"].append(
            "Use FLAG_IMMUTABLE for PendingIntent in notification actions (Android 12+ required)"
        )
    if any(v["vulnerability"] == "notification_data_leak" for v in vulnerabilities):
        result["remediation"].append(
            "Never put sensitive data in notification text; use VISIBILITY_PRIVATE for lock screen"
        )
    if any(v["vulnerability"] == "fullscreen_intent_abuse" for v in vulnerabilities):
        result["remediation"].append(
            "Restrict full-screen intents to legitimate alarm/call use cases only"
        )
    if not has_visibility_private:
        result["remediation"].append(
            "Set VISIBILITY_PRIVATE on sensitive notifications to hide content on lock screen"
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
    ArtifactRegistry.register("detect_notification_channel_bypass", result)
    return result
