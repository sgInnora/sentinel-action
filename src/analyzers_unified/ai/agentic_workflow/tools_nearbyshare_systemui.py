#!/usr/bin/env python3
"""
Quick Share/Nearby Share Exploitation & System UI/Status Bar Abuse (iter30 C77)
================================================================================

2 tools:
  - detect_nearby_share_exploitation: Find Quick Share/Nearby Share
    unauthorized data exfiltration, GATT descriptor manipulation,
    device spoofing, contact leakage, and unencrypted payload
    interception.
  - audit_system_ui_statusbar_abuse: Detect status bar notification
    spoofing, system icon manipulation, hidden persistent notifications,
    quick settings impersonation, and fullscreen overlay hiding system UI.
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
# Quick Share / Nearby Share Exploitation Patterns
# ──────────────────────────────────────────────────────────────

NEARBY_SHARE_VULN_PATTERNS = {
    "nearby_connections_abuse": {
        "pattern": rb"(?:NearbyConnections|ConnectionsClient|Nearby\.getConnectionsClient)[^\x00]{0,300}(?:startAdvertising|startDiscovery|requestConnection|sendPayload)",
        "severity": "high",
        "cwe": "CWE-319",
        "description": "Nearby Connections API abuse (proximity data exchange without encryption verification)",
    },
    "nearby_share_exfil": {
        "pattern": rb"(?:NearbySharingService|NearbyShare|QUICK_SHARE)[^\x00]{0,300}(?:send|transfer|share|payload)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Quick Share/Nearby Share data exfiltration (file transfer without user awareness)",
    },
    "ble_gatt_intercept": {
        "pattern": rb"(?:BluetoothGatt|BluetoothGattCallback)[^\x00]{0,300}(?:writeDescriptor|readCharacteristic|onCharacteristicChanged)[^\x00]{0,200}(?:ENABLE_NOTIFICATION|CCCD)",
        "severity": "high",
        "cwe": "CWE-319",
        "description": "BLE GATT descriptor manipulation for Nearby Share data interception",
    },
    "device_name_spoof": {
        "pattern": rb"(?:BluetoothAdapter|NearbyConnections)[^\x00]{0,300}(?:setName|getName|getLocalDevice|Strategy\.P2P)",
        "severity": "medium",
        "cwe": "CWE-290",
        "description": "Nearby device name spoofing (impersonate trusted device for social engineering)",
    },
    "contact_share_leak": {
        "pattern": rb"(?:ContactsContract|DISPLAY_NAME|PHONE_NUMBER)[^\x00]{0,300}(?:NearbyConnections|sendPayload|Payload\.fromBytes)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Contact data exfiltration via Nearby Share (harvest contacts during proximity transfer)",
    },
    "wifi_aware_exploit": {
        "pattern": rb"(?:WifiAwareManager|WifiAwareSession|DiscoverySession)[^\x00]{0,300}(?:subscribe|publish|sendMessage|createNetworkSpecifier)",
        "severity": "medium",
        "cwe": "CWE-284",
        "description": "WiFi Aware exploitation for Nearby Share transport (low-level proximity attack)",
    },
}

NEARBY_SHARE_SAFE_PATTERNS = {
    "payload_encryption": rb"(?:Nearby|Connections)[^\x00]{0,200}(?:encrypt|SecretKey|Cipher|AES|GCM)",
    "connection_auth": rb"(?:onConnectionResult|ConnectionInfo)[^\x00]{0,200}(?:getAuthenticationDigits|isIncomingConnection|verify)",
    "share_consent": rb"(?:NearbyShare|transfer)[^\x00]{0,200}(?:acceptConnection|requestPermission|showDialog|consent)",
}


class DetectNearbyShareInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditSystemUiInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_nearby_share_exploitation", args_schema=DetectNearbyShareInput)
@standardize_tool_output
def detect_nearby_share_exploitation(apk_path: str) -> Dict[str, Any]:
    """Detect Quick Share and Nearby Share exploitation patterns. Finds
    proximity data exfiltration, BLE GATT descriptor manipulation,
    device name spoofing, contact leakage via Nearby Share, and WiFi
    Aware transport abuse.

    Maps to CWE-319 (Cleartext Transmission), CWE-200 (Info Exposure),
    CWE-290 (Authentication Bypass by Spoofing), CWE-284 (Access Control).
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
    for name, info in NEARBY_SHARE_VULN_PATTERNS.items():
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
    for name, pattern in NEARBY_SHARE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_encryption = any(s["pattern"] == "payload_encryption" for s in safe_patterns)
    has_connection_auth = any(s["pattern"] == "connection_auth" for s in safe_patterns)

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
        "tool": "detect_nearby_share_exploitation",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_encryption": has_encryption,
        "has_connection_auth": has_connection_auth,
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

    if any(v["vulnerability"] == "nearby_connections_abuse" for v in vulnerabilities):
        result["remediation"].append(
            "Always verify connection authentication digits; encrypt all Nearby Connections payloads"
        )
    if any(v["vulnerability"] == "contact_share_leak" for v in vulnerabilities):
        result["remediation"].append(
            "Never send contacts via Nearby Share without explicit user selection; minimize shared data"
        )
    if any(v["vulnerability"] == "ble_gatt_intercept" for v in vulnerabilities):
        result["remediation"].append(
            "Validate BLE GATT descriptor writes; use authenticated pairing for proximity transfers"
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
    ArtifactRegistry.register("detect_nearby_share_exploitation", result)
    return result


# ──────────────────────────────────────────────────────────────
# System UI / Status Bar Abuse Patterns
# ──────────────────────────────────────────────────────────────

SYSTEMUI_MANIFEST_PATTERNS = {
    "status_bar_permission": {
        "pattern": rb"android\.permission\.(?:STATUS_BAR|EXPAND_STATUS_BAR|STATUS_BAR_SERVICE)",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "Status bar control permission (system UI manipulation capability)",
    },
    "system_ui_tuner": {
        "pattern": rb"com\.android\.systemui\.tuner|WRITE_SECURE_SETTINGS",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "System UI Tuner access (modify system status bar icons and behavior)",
    },
}

SYSTEMUI_DEX_PATTERNS = {
    "notification_icon_spoof": {
        "pattern": rb"(?:NotificationCompat|Notification\.Builder)[^\x00]{0,300}(?:setSmallIcon|setLargeIcon)[^\x00]{0,200}(?:android\.R\.drawable|system_icon|setOngoing\(true\))",
        "severity": "high",
        "cwe": "CWE-451",
        "description": "System notification icon spoofing (impersonate system service notifications)",
    },
    "fullscreen_hide_statusbar": {
        "pattern": rb"(?:FLAG_FULLSCREEN|SYSTEM_UI_FLAG_FULLSCREEN|setSystemUiVisibility)[^\x00]{0,300}(?:HIDE_NAVIGATION|IMMERSIVE|LAYOUT_STABLE)",
        "severity": "medium",
        "cwe": "CWE-1021",
        "description": "Fullscreen mode hiding status bar (prevent user from seeing security indicators)",
    },
    "statusbar_expand_collapse": {
        "pattern": rb"(?:StatusBarManager|expandNotificationsPanel|collapsePanels|expandSettingsPanel)",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "Programmatic status bar expand/collapse (distract user or trigger settings access)",
    },
    "hidden_persistent_notif": {
        "pattern": rb"(?:setOngoing\(true\)|FOREGROUND_SERVICE)[^\x00]{0,300}(?:setPriority.*MIN|setVisibility.*SECRET|IMPORTANCE_MIN)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Hidden persistent notification (invisible ongoing service for covert monitoring)",
    },
    "fake_system_dialog": {
        "pattern": rb"(?:AlertDialog|Dialog)[^\x00]{0,300}(?:setTitle|setMessage)[^\x00]{0,200}(?:android\.R\.style|Theme_DeviceDefault_Dialog|system_update|security_patch)",
        "severity": "high",
        "cwe": "CWE-451",
        "description": "Fake system dialog (impersonate system update/security prompt for credential theft)",
    },
}

SYSTEMUI_SAFE_PATTERNS = {
    "notification_channel_proper": rb"(?:NotificationChannel|createNotificationChannel)[^\x00]{0,200}(?:IMPORTANCE_DEFAULT|IMPORTANCE_HIGH|setDescription)",
    "immersive_confirm": rb"(?:SYSTEM_UI_FLAG_IMMERSIVE_STICKY|WindowInsetsController)[^\x00]{0,200}(?:show|systemBars|OnApplyWindowInsetsListener)",
    "foreground_indicator": rb"(?:startForeground|FOREGROUND_SERVICE)[^\x00]{0,200}(?:IMPORTANCE_LOW|setForegroundServiceType|setSmallIcon)",
}


@tool("audit_system_ui_statusbar_abuse", args_schema=AuditSystemUiInput)
@standardize_tool_output
def audit_system_ui_statusbar_abuse(apk_path: str) -> Dict[str, Any]:
    """Audit System UI and status bar abuse patterns. Detects system
    notification icon spoofing, fullscreen status bar hiding, programmatic
    status bar manipulation, hidden persistent notifications, and fake
    system dialogs for credential theft.

    Maps to CWE-451 (UI Misrepresentation), CWE-269 (Privilege Management),
    CWE-1021 (Improper UI Restriction), CWE-200 (Info Exposure).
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
    for name, info in SYSTEMUI_MANIFEST_PATTERNS.items():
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
    for name, info in SYSTEMUI_DEX_PATTERNS.items():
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
    for name, pattern in SYSTEMUI_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_proper_channel = any(s["pattern"] == "notification_channel_proper" for s in safe_patterns)
    has_fg_indicator = any(s["pattern"] == "foreground_indicator" for s in safe_patterns)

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
        "tool": "audit_system_ui_statusbar_abuse",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_proper_channel": has_proper_channel,
        "has_foreground_indicator": has_fg_indicator,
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

    if any(f["pattern"] == "notification_icon_spoof" for f in dex_findings):
        result["remediation"].append(
            "Use app-specific notification icons; never impersonate system drawable resources"
        )
    if any(f["pattern"] == "fake_system_dialog" for f in dex_findings):
        result["remediation"].append(
            "Never create dialogs that mimic system UI; use app-branded dialogs with clear attribution"
        )
    if any(f["pattern"] == "statusbar_expand_collapse" for f in dex_findings):
        result["remediation"].append(
            "Avoid programmatic status bar manipulation; let the user control notification panel"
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
    ArtifactRegistry.register("audit_system_ui_statusbar_abuse", result)
    return result
