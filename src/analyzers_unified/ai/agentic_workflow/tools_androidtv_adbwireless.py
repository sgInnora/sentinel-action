#!/usr/bin/env python3
"""
Android TV Leanback Abuse & ADB Wireless Debugging Exploitation (iter30 C76)
==============================================================================

2 tools:
  - audit_android_tv_leanback_abuse: Detect launcher hijacking via
    CATEGORY_HOME, Leanback overlay persistence, TV input manager
    abuse, HDMI-CEC control exploitation, and content recommendation
    injection.
  - detect_adb_wireless_debug_abuse: Find wireless ADB pairing secret
    leakage, custom debug protocol listeners, ADB state broadcast
    receivers, TCP socket listeners for debug commands, and pairing
    bypass patterns.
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
# Android TV / Leanback Abuse Patterns
# ──────────────────────────────────────────────────────────────

TV_MANIFEST_PATTERNS = {
    "tv_launcher_hijack": {
        "pattern": rb"(?:CATEGORY_HOME|CATEGORY_LEANBACK_LAUNCHER)[^\x00]{0,200}(?:android\.intent\.action\.MAIN|android\.intent\.category\.DEFAULT)",
        "severity": "critical",
        "cwe": "CWE-269",
        "description": "TV launcher hijacking via CATEGORY_HOME (replace system launcher on Android TV)",
    },
    "tv_input_permission": {
        "pattern": rb"android\.permission\.(?:TV_INPUT_HARDWARE|HDMI_CEC|MANAGE_TV_INPUT)",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "TV hardware control permission (HDMI-CEC / TV input manager access)",
    },
    "leanback_feature": {
        "pattern": rb"android\.software\.leanback|android\.hardware\.type\.television",
        "severity": "low",
        "cwe": "CWE-16",
        "description": "Leanback feature declared (Android TV specific app)",
    },
}

TV_DEX_PATTERNS = {
    "tv_input_service_abuse": {
        "pattern": rb"TvInputService[^\x00]{0,300}(?:onCreateSession|onTune|onSetCaptionEnabled|TvInputManager)",
        "severity": "high",
        "cwe": "CWE-284",
        "description": "TvInputService custom implementation (TV channel injection/redirection)",
    },
    "hdmi_cec_control": {
        "pattern": rb"(?:HdmiControlManager|HdmiCecMessage|HdmiClient)[^\x00]{0,300}(?:sendCommand|sendCecCommand|oneTouchPlay)",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "HDMI-CEC command injection (power on/off, input switch, OSD text injection)",
    },
    "tv_recommendation_inject": {
        "pattern": rb"(?:RecommendationExtender|NotificationCompat)[^\x00]{0,300}(?:setContentType|CONTENT_TYPE_MOVIE|WatchNextProgram|PreviewProgram)",
        "severity": "medium",
        "cwe": "CWE-451",
        "description": "TV content recommendation injection (phishing content in TV home row)",
    },
    "tv_overlay_persist": {
        "pattern": rb"(?:TYPE_APPLICATION_OVERLAY|SYSTEM_ALERT_WINDOW)[^\x00]{0,300}(?:CATEGORY_LEANBACK|android\.tv|TvView)",
        "severity": "high",
        "cwe": "CWE-1021",
        "description": "Overlay persistence on TV launcher (block remote control input for ransom)",
    },
}

TV_SAFE_PATTERNS = {
    "tv_restricted_profile": rb"(?:RestrictedProfile|isRestrictedProfile|UserManager)[^\x00]{0,200}(?:isRestricted|DISALLOW_INSTALL_APPS)",
    "tv_parental_control": rb"(?:TvContentRating|setRating|isRatingBlocked)[^\x00]{0,200}(?:check|block|restrict)",
    "tv_input_validation": rb"TvInputManager[^\x00]{0,200}(?:getTvInputInfo|isParentalControlsEnabled)",
}


class AuditTvLeanbackInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectAdbWirelessInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_android_tv_leanback_abuse", args_schema=AuditTvLeanbackInput)
@standardize_tool_output
def audit_android_tv_leanback_abuse(apk_path: str) -> Dict[str, Any]:
    """Audit Android TV and Leanback launcher abuse. Detects launcher hijacking
    via CATEGORY_HOME, TvInputService channel injection, HDMI-CEC command
    injection, TV content recommendation phishing, and overlay persistence
    on TV launcher.

    Maps to CWE-269 (Privilege Management), CWE-284 (Access Control),
    CWE-451 (UI Misrepresentation), CWE-1021 (Improper UI Restriction).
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

    manifest_findings: List[Dict[str, Any]] = []
    for name, info in TV_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], combined, re.DOTALL | re.IGNORECASE):
            manifest_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    dex_findings: List[Dict[str, Any]] = []
    for name, info in TV_DEX_PATTERNS.items():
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
    for name, pattern in TV_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_restricted_profile = any(s["pattern"] == "tv_restricted_profile" for s in safe_patterns)
    has_parental_control = any(s["pattern"] == "tv_parental_control" for s in safe_patterns)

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
        "tool": "audit_android_tv_leanback_abuse",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_restricted_profile": has_restricted_profile,
        "has_parental_control": has_parental_control,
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

    if any(f["pattern"] == "tv_launcher_hijack" for f in manifest_findings):
        result["remediation"].append(
            "Never declare CATEGORY_HOME unless app is a legitimate launcher; use CATEGORY_LEANBACK_LAUNCHER for TV apps"
        )
    if any(f["pattern"] == "hdmi_cec_control" for f in dex_findings):
        result["remediation"].append(
            "Restrict HDMI-CEC commands to user-initiated actions; validate CEC message sources"
        )
    if any(f["pattern"] == "tv_overlay_persist" for f in dex_findings):
        result["remediation"].append(
            "Never use persistent overlays on TV; respect remote control navigation flow"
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
    ArtifactRegistry.register("audit_android_tv_leanback_abuse", result)
    return result


# ──────────────────────────────────────────────────────────────
# ADB Wireless Debugging / Pairing Abuse Patterns
# ──────────────────────────────────────────────────────────────

ADB_VULN_PATTERNS = {
    "adb_pairing_secret_leak": {
        "pattern": rb"(?:AdbManager|adb_wifi|WIRELESS_DEBUG)[^\x00]{0,300}(?:pairingCode|pairingPort|SharedPreferences|getSharedPreferences)",
        "severity": "critical",
        "cwe": "CWE-312",
        "description": "ADB wireless pairing secret stored in SharedPreferences (credential leakage)",
    },
    "debug_tcp_listener": {
        "pattern": rb"(?:ServerSocket|ServerSocketChannel)[^\x00]{0,300}(?:bind|accept|listen)[^\x00]{0,200}(?:5555|debug|adb|shell)",
        "severity": "critical",
        "cwe": "CWE-284",
        "description": "TCP socket listener on debug port (ADB-like remote command execution surface)",
    },
    "adb_state_receiver": {
        "pattern": rb"(?:android\.debug|USB_STATE|ADB_ENABLED|WIRELESS_DEBUG_STATE)[^\x00]{0,300}(?:BroadcastReceiver|onReceive|registerReceiver)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "ADB state change broadcast receiver (detect/exploit debug mode transitions)",
    },
    "debug_bridge_command": {
        "pattern": rb"(?:Runtime\.getRuntime|ProcessBuilder)[^\x00]{0,300}(?:exec|start)[^\x00]{0,200}(?:adb|shell|am start|pm install|dumpsys)",
        "severity": "critical",
        "cwe": "CWE-78",
        "description": "ADB/shell command execution via Runtime.exec (local privilege escalation)",
    },
    "debug_settings_read": {
        "pattern": rb"(?:Settings\.Global|Settings\.Secure)[^\x00]{0,300}(?:ADB_ENABLED|DEVELOPMENT_SETTINGS_ENABLED|WIRELESS_DEBUG)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Debug settings enumeration (detect if ADB/developer options are enabled)",
    },
    "debug_webview_bridge": {
        "pattern": rb"(?:setWebContentsDebuggingEnabled\(true\)|WebView)[^\x00]{0,300}(?:chrome://inspect|devtools|debugger)",
        "severity": "high",
        "cwe": "CWE-489",
        "description": "WebView remote debugging left enabled (Chrome DevTools remote access)",
    },
}

ADB_SAFE_PATTERNS = {
    "debug_detection": rb"(?:Debug\.isDebuggerConnected|isDebuggable|BuildConfig\.DEBUG)[^\x00]{0,200}(?:if|return|throw|exit)",
    "root_detection": rb"(?:su|Superuser|magisk|RootBeer)[^\x00]{0,200}(?:isRooted|checkRoot|detect|which)",
    "adb_disabled_check": rb"(?:ADB_ENABLED|DEVELOPMENT_SETTINGS_ENABLED)[^\x00]{0,200}(?:==\s*0|equals.*false|isDisabled)",
}


@tool("detect_adb_wireless_debug_abuse", args_schema=DetectAdbWirelessInput)
@standardize_tool_output
def detect_adb_wireless_debug_abuse(apk_path: str) -> Dict[str, Any]:
    """Detect ADB wireless debugging and pairing abuse patterns. Finds pairing
    secret leakage, debug TCP socket listeners, ADB state broadcast receivers,
    shell command execution, debug settings enumeration, and WebView remote
    debugging exposure.

    Maps to CWE-312 (Cleartext Storage), CWE-284 (Access Control),
    CWE-78 (Command Injection), CWE-200 (Info Exposure),
    CWE-489 (Active Debug Code).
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
    for name, info in ADB_VULN_PATTERNS.items():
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
    for name, pattern in ADB_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_debug_detection = any(s["pattern"] == "debug_detection" for s in safe_patterns)
    has_root_detection = any(s["pattern"] == "root_detection" for s in safe_patterns)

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
        "tool": "detect_adb_wireless_debug_abuse",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_debug_detection": has_debug_detection,
        "has_root_detection": has_root_detection,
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

    if any(v["vulnerability"] == "adb_pairing_secret_leak" for v in vulnerabilities):
        result["remediation"].append(
            "Never store ADB pairing secrets in SharedPreferences; use Android Keystore for sensitive credentials"
        )
    if any(v["vulnerability"] == "debug_tcp_listener" for v in vulnerabilities):
        result["remediation"].append(
            "Remove TCP debug listeners in release builds; never bind to port 5555 or similar debug ports"
        )
    if any(v["vulnerability"] == "debug_bridge_command" for v in vulnerabilities):
        result["remediation"].append(
            "Never execute shell/adb commands via Runtime.exec; use Android SDK APIs instead"
        )
    if any(v["vulnerability"] == "debug_webview_bridge" for v in vulnerabilities):
        result["remediation"].append(
            "Disable WebView debugging in release builds; guard with BuildConfig.DEBUG check"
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
    ArtifactRegistry.register("detect_adb_wireless_debug_abuse", result)
    return result
