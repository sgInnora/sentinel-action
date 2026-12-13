#!/usr/bin/env python3
"""
DevicePolicyManager & MediaSession Security Audit Tools (iter30 Cycle 32)
=========================================================================

2 tools:
  - audit_device_policy_security: Device admin abuse, ransomware, MDM hijacking, data wipe
  - audit_media_session_security: Media control hijacking, audio eavesdropping, metadata leak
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
# DevicePolicyManager Security Patterns (Android 2.2+ / API 8)
# ──────────────────────────────────────────────────────────────
DEVICE_POLICY_DEX_PATTERNS = [
    {
        "pattern": rb"DevicePolicyManager|admin\.DevicePolicyManager",
        "name": "DevicePolicyManager",
        "description": "Device policy manager service for device administration",
    },
    {
        "pattern": rb"DeviceAdminReceiver|onEnabled|onDisabled|onPasswordChanged",
        "name": "DeviceAdminReceiver",
        "description": "Device admin receiver callbacks",
    },
    {
        "pattern": rb"setDeviceOwner|setProfileOwner|isDeviceOwnerApp",
        "name": "DeviceOwner",
        "description": "Device/profile owner elevation",
    },
    {
        "pattern": rb"wipeData|wipeDevice|WIPE_EXTERNAL_STORAGE|WIPE_RESET_PROTECTION_DATA",
        "name": "DataWipe",
        "description": "Remote data wipe capability",
    },
    {
        "pattern": rb"setCameraDisabled|setScreenCaptureDisabled|setKeyguardDisabledFeatures",
        "name": "DeviceRestriction",
        "description": "Device feature restriction/lockdown",
    },
    {
        "pattern": rb"setApplicationHidden|setPackagesSuspended|enableSystemApp",
        "name": "AppControl",
        "description": "Application visibility and lifecycle control",
    },
    {
        "pattern": rb"setLockTaskPackages|startLockTask|setLockTaskFeatures",
        "name": "LockTask",
        "description": "Lock task (kiosk) mode for screen hijacking",
    },
    {
        "pattern": rb"installCaCert|uninstallCaCert|getInstalledCaCerts|hasCaCertInstalled",
        "name": "CACertControl",
        "description": "CA certificate installation for MitM capability",
    },
    {
        "pattern": rb"BIND_DEVICE_ADMIN|USES_POLICY_FORCE_LOCK|USES_POLICY_WIPE_DATA",
        "name": "AdminPermission",
        "description": "Device admin permission and policy declarations",
    },
]


class AuditDevicePolicyInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_device_policy_security", args_schema=AuditDevicePolicyInput)
@standardize_tool_output
def audit_device_policy_security(apk_path: str) -> Dict[str, Any]:
    """Audit DevicePolicyManager usage for device admin abuse, ransomware,
    MDM hijacking, and data wipe vulnerabilities (CWE-269/250/287).

    Detects:
    - Device owner/profile owner elevation for persistent control
    - Remote data wipe capability (ransomware pattern)
    - Lock task (kiosk) mode for screen hijacking
    - CA certificate installation enabling MitM attacks
    - Application hide/suspend for anti-removal
    - Device feature restriction abuse (camera/keyguard/screen capture)
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_bytes = b""
    manifest_bytes = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_bytes += zf.read(name)
                if name == "AndroidManifest.xml":
                    manifest_bytes = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    if not dex_bytes:
        return {"error": "No DEX files found in APK"}

    # --- pattern scan ---
    pattern_hits: List[Dict[str, Any]] = []
    for pat in DEVICE_POLICY_DEX_PATTERNS:
        matches = list(re.finditer(pat["pattern"], dex_bytes))
        if matches:
            pattern_hits.append(
                {
                    "name": pat["name"],
                    "description": pat["description"],
                    "count": len(matches),
                    "offsets": [m.start() for m in matches[:5]],
                }
            )

    # --- manifest check ---
    manifest_indicators: List[str] = []
    manifest_raw = manifest_bytes.decode("utf-8", errors="replace") if manifest_bytes else ""
    for indicator in [
        "DeviceAdminReceiver",
        "BIND_DEVICE_ADMIN",
        "device_admin",
        "device-admin",
    ]:
        if indicator.lower() in manifest_raw.lower():
            manifest_indicators.append(indicator)

    # --- vulnerability assessment ---
    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "DeviceOwner" in hit_names:
        vulnerabilities.append(
            {
                "id": "device_owner_elevation",
                "severity": "critical",
                "cwe": "CWE-269",
                "title": "Device/Profile Owner Elevation",
                "description": (
                    "App attempts to set itself as device or profile owner, gaining "
                    "unrestricted control over the device including silent app install, "
                    "factory reset protection bypass, and persistent access."
                ),
            }
        )

    if "DataWipe" in hit_names:
        vulnerabilities.append(
            {
                "id": "remote_data_wipe",
                "severity": "critical",
                "cwe": "CWE-269",
                "title": "Remote Data Wipe (Ransomware Pattern)",
                "description": (
                    "App has capability to wipe device data including external storage "
                    "and reset protection data — classic ransomware behavior pattern."
                ),
            }
        )

    if "LockTask" in hit_names:
        vulnerabilities.append(
            {
                "id": "screen_hijack_kiosk",
                "severity": "critical",
                "cwe": "CWE-269",
                "title": "Screen Hijacking via Lock Task Mode",
                "description": (
                    "App uses lock task (kiosk) mode to hijack the device screen, "
                    "preventing user from exiting — enables ransomware lock screen "
                    "or persistent phishing overlay."
                ),
            }
        )

    if "CACertControl" in hit_names:
        vulnerabilities.append(
            {
                "id": "ca_cert_mitm",
                "severity": "critical",
                "cwe": "CWE-295",
                "title": "CA Certificate Installation for MitM",
                "description": (
                    "App installs custom CA certificates enabling interception of all "
                    "HTTPS traffic on the device — complete TLS MitM capability."
                ),
            }
        )

    if "AppControl" in hit_names:
        vulnerabilities.append(
            {
                "id": "app_hide_antiremoval",
                "severity": "high",
                "cwe": "CWE-250",
                "title": "Application Hide/Suspend for Anti-Removal",
                "description": (
                    "App can hide or suspend other applications, potentially removing "
                    "security tools, antivirus, or competing MDM solutions."
                ),
            }
        )

    if "DeviceRestriction" in hit_names:
        vulnerabilities.append(
            {
                "id": "device_restriction_abuse",
                "severity": "high",
                "cwe": "CWE-250",
                "title": "Device Feature Restriction Abuse",
                "description": (
                    "App restricts device features (camera, keyguard, screen capture) "
                    "which can be abused to prevent evidence collection or security monitoring."
                ),
            }
        )

    if "DeviceAdminReceiver" in hit_names and "DevicePolicyManager" in hit_names:
        vulnerabilities.append(
            {
                "id": "full_admin_capability",
                "severity": "high",
                "cwe": "CWE-250",
                "title": "Full Device Admin Capability",
                "description": (
                    "App implements both DeviceAdminReceiver and DevicePolicyManager, "
                    "indicating comprehensive device administration capability "
                    "that resists uninstallation and survives factory reset."
                ),
            }
        )

    if "AdminPermission" in hit_names and not manifest_indicators:
        vulnerabilities.append(
            {
                "id": "undeclared_admin",
                "severity": "medium",
                "cwe": "CWE-862",
                "title": "Undeclared Device Admin Usage",
                "description": (
                    "App references device admin permissions but admin receiver "
                    "not properly declared in manifest — may indicate runtime registration."
                ),
            }
        )

    # --- risk assessment ---
    crit = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high = sum(1 for v in vulnerabilities if v["severity"] == "high")
    if crit > 0:
        risk_level = "critical"
    elif high >= 2:
        risk_level = "high"
    elif high >= 1 or len(vulnerabilities) >= 2:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_device_policy_security",
        "apk_path": apk_path,
        "api_surface": "DevicePolicyManager (API 8+)",
        "pattern_hits": pattern_hits,
        "manifest_indicators": manifest_indicators,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} device policy patterns, "
            f"{len(vulnerabilities)} vulnerabilities ({risk_level} risk)"
        ),
    }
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
    ArtifactRegistry.register("audit_device_policy_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# MediaSession Security Patterns (Android 5.0+ / API 21)
# ──────────────────────────────────────────────────────────────
MEDIA_SESSION_DEX_PATTERNS = [
    {
        "pattern": rb"MediaSession|media\.session\.MediaSession",
        "name": "MediaSession",
        "description": "Media session for playback control",
    },
    {
        "pattern": rb"MediaController|getController|getSessionToken",
        "name": "MediaController",
        "description": "Media controller for remote session manipulation",
    },
    {
        "pattern": rb"MediaBrowser|MediaBrowserService|onGetRoot|onLoadChildren",
        "name": "MediaBrowser",
        "description": "Media browser service for content enumeration",
    },
    {
        "pattern": rb"setMediaButtonReceiver|onMediaButtonEvent|MEDIA_BUTTON",
        "name": "MediaButton",
        "description": "Media button event interception",
    },
    {
        "pattern": rb"AudioRecord|startRecording|getMinBufferSize|RECORD_AUDIO",
        "name": "AudioRecord",
        "description": "Audio recording capability for eavesdropping",
    },
    {
        "pattern": rb"MediaMetadata|setMetadata|getDescription|getMediaUri",
        "name": "MediaMetadata",
        "description": "Media metadata access and manipulation",
    },
    {
        "pattern": rb"setSessionActivity|setExtras|setPlaybackState",
        "name": "SessionManipulation",
        "description": "Session state manipulation for hijacking",
    },
]


class AuditMediaSessionInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_media_session_security", args_schema=AuditMediaSessionInput)
@standardize_tool_output
def audit_media_session_security(apk_path: str) -> Dict[str, Any]:
    """Audit MediaSession/MediaBrowser usage for media control hijacking,
    audio eavesdropping, and metadata leak vulnerabilities (CWE-200/284/862).

    Detects:
    - Audio recording/eavesdropping via hidden media sessions
    - Media browser service content enumeration (library data leak)
    - Media session hijacking for playback manipulation
    - Media button event interception for covert control
    - Metadata extraction revealing user listening habits/content
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_bytes = b""
    manifest_bytes = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_bytes += zf.read(name)
                if name == "AndroidManifest.xml":
                    manifest_bytes = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    if not dex_bytes:
        return {"error": "No DEX files found in APK"}

    # --- pattern scan ---
    pattern_hits: List[Dict[str, Any]] = []
    for pat in MEDIA_SESSION_DEX_PATTERNS:
        matches = list(re.finditer(pat["pattern"], dex_bytes))
        if matches:
            pattern_hits.append(
                {
                    "name": pat["name"],
                    "description": pat["description"],
                    "count": len(matches),
                    "offsets": [m.start() for m in matches[:5]],
                }
            )

    # --- manifest check ---
    manifest_indicators: List[str] = []
    manifest_raw = manifest_bytes.decode("utf-8", errors="replace") if manifest_bytes else ""
    for indicator in [
        "MediaBrowserService",
        "MEDIA_CONTENT_CONTROL",
        "RECORD_AUDIO",
        "BIND_MEDIA_BROWSER_SERVICE",
    ]:
        if indicator.lower() in manifest_raw.lower():
            manifest_indicators.append(indicator)

    # --- vulnerability assessment ---
    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "AudioRecord" in hit_names:
        vulnerabilities.append(
            {
                "id": "audio_eavesdropping",
                "severity": "critical",
                "cwe": "CWE-200",
                "title": "Audio Eavesdropping via Recording API",
                "description": (
                    "App uses AudioRecord API to capture audio from device microphone, "
                    "enabling ambient eavesdropping when combined with media session background access."
                ),
            }
        )

    if "MediaBrowser" in hit_names:
        vulnerabilities.append(
            {
                "id": "media_library_enumeration",
                "severity": "high",
                "cwe": "CWE-200",
                "title": "Media Library Content Enumeration",
                "description": (
                    "App exposes or accesses MediaBrowserService allowing enumeration of "
                    "media library contents, revealing user preferences, listening history, "
                    "and potentially private audio/video files."
                ),
            }
        )

    if "MediaController" in hit_names:
        vulnerabilities.append(
            {
                "id": "media_session_hijack",
                "severity": "high",
                "cwe": "CWE-284",
                "title": "Media Session Control Hijacking",
                "description": (
                    "App obtains MediaController access to manipulate active media sessions "
                    "from other apps — can inject audio, redirect playback, or extract "
                    "session tokens for cross-app access."
                ),
            }
        )

    if "MediaButton" in hit_names:
        vulnerabilities.append(
            {
                "id": "media_button_intercept",
                "severity": "medium",
                "cwe": "CWE-284",
                "title": "Media Button Event Interception",
                "description": (
                    "App intercepts media button hardware events which can be used to "
                    "trigger covert operations when user presses headphone/bluetooth buttons."
                ),
            }
        )

    if "MediaMetadata" in hit_names:
        vulnerabilities.append(
            {
                "id": "metadata_privacy_leak",
                "severity": "medium",
                "cwe": "CWE-200",
                "title": "Media Metadata Privacy Leak",
                "description": (
                    "App accesses media metadata revealing currently playing content, "
                    "album art URIs, and media descriptions across applications."
                ),
            }
        )

    if "SessionManipulation" in hit_names and "MediaSession" in hit_names:
        vulnerabilities.append(
            {
                "id": "session_state_manipulation",
                "severity": "medium",
                "cwe": "CWE-284",
                "title": "Media Session State Manipulation",
                "description": (
                    "App manipulates media session state, extras, and activity — "
                    "can redirect media notifications to phishing activities."
                ),
            }
        )

    # --- risk assessment ---
    crit = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high = sum(1 for v in vulnerabilities if v["severity"] == "high")
    if crit > 0:
        risk_level = "critical"
    elif high >= 2:
        risk_level = "high"
    elif high >= 1 or len(vulnerabilities) >= 2:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_media_session_security",
        "apk_path": apk_path,
        "api_surface": "MediaSession/MediaBrowser (API 21+)",
        "pattern_hits": pattern_hits,
        "manifest_indicators": manifest_indicators,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} media session patterns, "
            f"{len(vulnerabilities)} vulnerabilities ({risk_level} risk)"
        ),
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
    ArtifactRegistry.register("audit_media_session_security", result)
    return result
