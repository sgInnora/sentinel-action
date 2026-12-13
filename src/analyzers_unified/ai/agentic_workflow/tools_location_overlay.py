#!/usr/bin/env python3
"""
Location Spoofing / Geofencing Security & Screen Overlay Attack (iter30 C91)
============================================================================

2 tools:
  - detect_location_spoofing_risks: Find mock location provider usage,
    GPS spoofing susceptibility, geofence bypass patterns, location data
    without integrity checks, and cached location credential leakage.
  - audit_screen_overlay_attacks: Detect SYSTEM_ALERT_WINDOW abuse,
    TYPE_APPLICATION_OVERLAY phishing, tapjacking via overlay, sensitive
    input without filterTouchesWhenObscured, and clickjacking patterns.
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
# Location Spoofing / Geofencing Patterns
# ──────────────────────────────────────────────────────────────

LOCATION_DEX_PATTERNS = {
    "mock_location_allowed": {
        "pattern": rb"(?:LocationManager|setTestProviderEnabled|addTestProvider|ALLOW_MOCK_LOCATION|Settings\.Secure)[^\x00]{0,300}(?:mock|test|fake|spoof|simulate)",
        "severity": "high",
        "cwe": "CWE-345",
        "description": "Mock location provider not blocked (app accepts GPS data from mock/test providers)",
    },
    "no_location_integrity": {
        "pattern": rb"(?:getLastKnownLocation|requestLocationUpdates|FusedLocationProviderClient|getCurrentLocation)[^\x00]{0,300}(?:latitude|longitude|getLatitude|getLongitude)[^\x00]{0,200}(?!isMockProvider|isFromMockProvider|verify|validate|check)",
        "severity": "high",
        "cwe": "CWE-345",
        "description": "Location data used without integrity verification (no mock provider detection or GPS signal validation)",
    },
    "geofence_bypass": {
        "pattern": rb"(?:Geofence|GeofencingClient|addGeofences|removeGeofences)[^\x00]{0,300}(?:onTransition|GEOFENCE_TRANSITION|enter|exit|dwell)[^\x00]{0,200}(?!verifyLocation|isMock|integrity|authenticate)",
        "severity": "high",
        "cwe": "CWE-602",
        "description": "Geofence relies solely on client-side location (server-side verification missing, spoofable by mock GPS)",
    },
    "location_cache_leak": {
        "pattern": rb"(?:getLastKnownLocation|LocationManager|FusedLocation)[^\x00]{0,300}(?:SharedPreferences|putFloat|putString|SQLite|database|cache|store|save)[^\x00]{0,200}(?:latitude|longitude|location|gps|coord)",
        "severity": "medium",
        "cwe": "CWE-312",
        "description": "Location data cached in plaintext storage (GPS coordinates persisted without encryption)",
    },
    "location_broadcast_leak": {
        "pattern": rb"(?:latitude|longitude|getLatitude|getLongitude|location)[^\x00]{0,300}(?:sendBroadcast|Intent|putExtra|Bundle)[^\x00]{0,200}(?!setPackage|explicit|permission|LocalBroadcast)",
        "severity": "high",
        "cwe": "CWE-927",
        "description": "Location data leaked via implicit broadcast (GPS coordinates sent to all receivers without permission)",
    },
}

LOCATION_SAFE_PATTERNS = {
    "mock_detection": rb"(?:isMockProvider|isFromMockProvider|ALLOW_MOCK_LOCATION|Settings\.Secure\.getString)[^\x00]{0,200}(?:check|detect|block|reject|false)",
    "server_validation": rb"(?:location|latitude|longitude|geofence)[^\x00]{0,200}(?:server|api|verify|backend|validate|POST|request)",
    "location_encryption": rb"(?:latitude|longitude|location|gps)[^\x00]{0,200}(?:encrypt|cipher|AES|SecretKey|KeyStore|hash)",
}


class DetectLocationInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditOverlayInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_location_spoofing_risks", args_schema=DetectLocationInput)
@standardize_tool_output
def detect_location_spoofing_risks(apk_path: str) -> Dict[str, Any]:
    """Detect location spoofing and geofencing security risks. Finds
    mock location provider acceptance, location without integrity checks,
    geofence bypass patterns, plaintext location caching, and location
    data broadcast leakage.

    Maps to CWE-345 (Insufficient Verification), CWE-602 (Client-Side
    Enforcement), CWE-312 (Cleartext Storage), CWE-927 (Implicit Intent).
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
    for name, info in LOCATION_DEX_PATTERNS.items():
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
    for name, pattern in LOCATION_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_mock_detection = any(s["pattern"] == "mock_detection" for s in safe_patterns)
    has_server_validation = any(s["pattern"] == "server_validation" for s in safe_patterns)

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
        "tool": "detect_location_spoofing_risks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_mock_detection": has_mock_detection,
        "has_server_validation": has_server_validation,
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

    if any(v["vulnerability"] == "mock_location_allowed" for v in vulnerabilities):
        result["remediation"].append(
            "Check isMockProvider/isFromMockProvider on all Location objects; reject mock GPS data in security-sensitive flows"
        )
    if any(v["vulnerability"] == "geofence_bypass" for v in vulnerabilities):
        result["remediation"].append(
            "Validate geofence transitions server-side; never rely solely on client LocationManager for access control"
        )
    if any(v["vulnerability"] == "location_broadcast_leak" for v in vulnerabilities):
        result["remediation"].append(
            "Use LocalBroadcastManager or explicit intents for location data; never send coordinates via implicit broadcasts"
        )
    if any(v["vulnerability"] == "no_location_integrity" for v in vulnerabilities):
        result["remediation"].append(
            "Verify location integrity before use: check isMockProvider, GPS signal strength, and compare with cell/WiFi triangulation"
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
    ArtifactRegistry.register("detect_location_spoofing_risks", result)
    return result


# ──────────────────────────────────────────────────────────────
# Screen Overlay Attack Patterns
# ──────────────────────────────────────────────────────────────

OVERLAY_MANIFEST_PATTERNS = {
    "system_alert_window_perm": {
        "pattern": rb"SYSTEM_ALERT_WINDOW",
        "severity": "high",
        "cwe": "CWE-1021",
        "description": "SYSTEM_ALERT_WINDOW permission requested (enables drawing over other apps for phishing overlays)",
    },
}

OVERLAY_DEX_PATTERNS = {
    "type_application_overlay": {
        "pattern": rb"(?:TYPE_APPLICATION_OVERLAY|TYPE_SYSTEM_ALERT|TYPE_SYSTEM_OVERLAY|TYPE_PHONE|WindowManager\.LayoutParams)[^\x00]{0,300}(?:addView|WindowManager|setType|FLAG_NOT_TOUCH_MODAL)",
        "severity": "high",
        "cwe": "CWE-1021",
        "description": "Application overlay window created (TYPE_APPLICATION_OVERLAY used to draw UI over other apps)",
    },
    "overlay_sensitive_input": {
        "pattern": rb"(?:TYPE_APPLICATION_OVERLAY|TYPE_SYSTEM_ALERT|WindowManager)[^\x00]{0,300}(?:password|pin|otp|credential|login|payment|card|EditText|inputType)",
        "severity": "critical",
        "cwe": "CWE-1021",
        "description": "Overlay targets sensitive input fields (phishing overlay captures passwords/PINs/payment data)",
    },
    "no_filter_touches": {
        "pattern": rb"(?:EditText|password|pin|login|payment|otp|credential)[^\x00]{0,300}(?:setOnClickListener|setOnTouchListener|onTouch|onClick)[^\x00]{0,200}(?!filterTouchesWhenObscured|setFilterTouchesWhenObscured|FLAG_WINDOW_IS_OBSCURED)",
        "severity": "high",
        "cwe": "CWE-1021",
        "description": "Sensitive input without filterTouchesWhenObscured (tapjacking via overlay not prevented)",
    },
    "clickjacking_transparent": {
        "pattern": rb"(?:setAlpha\(0|TRANSPARENT|alpha.*0\.0|opacity.*0)[^\x00]{0,300}(?:addView|WindowManager|overlay|TYPE_APPLICATION_OVERLAY)",
        "severity": "critical",
        "cwe": "CWE-1021",
        "description": "Transparent overlay for clickjacking (invisible window captures user taps on underlying app)",
    },
    "overlay_screenshot_capture": {
        "pattern": rb"(?:TYPE_APPLICATION_OVERLAY|TYPE_SYSTEM_ALERT)[^\x00]{0,300}(?:MediaProjection|createScreenCapture|screenshot|captureScreen|getBitmap|drawToBitmap)",
        "severity": "critical",
        "cwe": "CWE-200",
        "description": "Overlay combined with screenshot capture (overlay app records underlying app screen content)",
    },
}

OVERLAY_SAFE_PATTERNS = {
    "filter_touches_enabled": rb"(?:filterTouchesWhenObscured|setFilterTouchesWhenObscured|FLAG_WINDOW_IS_OBSCURED)[^\x00]{0,200}(?:true|enable|set)",
    "overlay_detection": rb"(?:onFilterTouchEventForSecurity|FLAG_WINDOW_IS_OBSCURED|isObscuredBy|overlayDetect)[^\x00]{0,200}(?:block|reject|warn|detect|false)",
    "secure_flag": rb"(?:FLAG_SECURE|setFlags.*FLAG_SECURE|WindowManager\.LayoutParams\.FLAG_SECURE)",
}


@tool("audit_screen_overlay_attacks", args_schema=AuditOverlayInput)
@standardize_tool_output
def audit_screen_overlay_attacks(apk_path: str) -> Dict[str, Any]:
    """Audit screen overlay and tapjacking attack vectors. Detects
    SYSTEM_ALERT_WINDOW abuse, TYPE_APPLICATION_OVERLAY phishing,
    sensitive input without filterTouchesWhenObscured, transparent
    clickjacking overlays, and overlay+screenshot capture combinations.

    Maps to CWE-1021 (Improper Restriction of Rendered UI Layers),
    CWE-200 (Information Exposure).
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
                if name == "AndroidManifest.xml":
                    manifest_data = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    vulnerabilities: List[Dict[str, Any]] = []

    for name, info in OVERLAY_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], manifest_data, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    for name, info in OVERLAY_DEX_PATTERNS.items():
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
    combined = manifest_data + dex_data
    for name, pattern in OVERLAY_SAFE_PATTERNS.items():
        if re.search(pattern, combined, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_filter_touches = any(s["pattern"] == "filter_touches_enabled" for s in safe_patterns)
    has_secure_flag = any(s["pattern"] == "secure_flag" for s in safe_patterns)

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
        "tool": "audit_screen_overlay_attacks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_filter_touches": has_filter_touches,
        "has_secure_flag": has_secure_flag,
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

    if any(v["vulnerability"] == "overlay_sensitive_input" for v in vulnerabilities):
        result["remediation"].append(
            "Set filterTouchesWhenObscured=true on all sensitive input fields; detect and block overlay apps during authentication"
        )
    if any(v["vulnerability"] == "no_filter_touches" for v in vulnerabilities):
        result["remediation"].append(
            "Enable filterTouchesWhenObscured on password/PIN/OTP fields; check FLAG_WINDOW_IS_OBSCURED in onFilterTouchEventForSecurity"
        )
    if any(v["vulnerability"] == "clickjacking_transparent" for v in vulnerabilities):
        result["remediation"].append(
            "Detect transparent overlays via WindowManager; use FLAG_SECURE to prevent screen capture during sensitive operations"
        )
    if any(v["vulnerability"] == "system_alert_window_perm" for v in vulnerabilities):
        result["remediation"].append(
            "Review SYSTEM_ALERT_WINDOW usage; ensure overlay is only used for legitimate purposes like floating widgets, not credential capture"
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
    ArtifactRegistry.register("audit_screen_overlay_attacks", result)
    return result
