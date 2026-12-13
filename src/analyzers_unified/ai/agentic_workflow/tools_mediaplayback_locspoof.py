#!/usr/bin/env python3
"""
Media Playback Injection & Location Provider Spoofing (iter30 C72)
===================================================================

2 tools:
  - audit_media_playback_hijacking: Detect MediaPlayer/AudioFocus
    abuse, SoundPool injection, Bluetooth audio routing bypass,
    and MIDI device spoofing for covert channels.
  - detect_location_provider_spoofing: Find mock location provider
    registration, geofence event injection, GNSS status spoofing,
    and location cache poisoning attacks.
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
# Media Playback / Audio Hijacking Patterns
# ──────────────────────────────────────────────────────────────

MEDIA_MANIFEST_PATTERNS = {
    "media_browser_service": {
        "pattern": rb"android\.media\.browse\.MediaBrowserService|MediaBrowserServiceCompat",
        "severity": "medium",
        "cwe": "CWE-284",
        "description": "MediaBrowserService exposed (external media control surface)",
    },
    "midi_device_service": {
        "pattern": rb"android\.media\.midi\.MidiDeviceService",
        "severity": "medium",
        "cwe": "CWE-514",
        "description": "MIDI device service declared (covert data channel via MIDI)",
    },
}

MEDIA_DEX_PATTERNS = {
    "audio_focus_steal": {
        "pattern": rb"(?:requestAudioFocus|AudioFocusRequest)[^\x00]{0,300}(?:AUDIOFOCUS_GAIN|GAIN_TRANSIENT|abandonAudioFocus)",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "AudioFocus stealing (suppress legitimate playback for phishing overlay)",
    },
    "soundpool_inject": {
        "pattern": rb"SoundPool[^\x00]{0,300}(?:load|play)[^\x00]{0,200}(?:STREAM_NOTIFICATION|STREAM_ALARM|STREAM_RING)",
        "severity": "high",
        "cwe": "CWE-451",
        "description": "SoundPool injection into system streams (notification/alarm spoofing)",
    },
    "bluetooth_audio_route": {
        "pattern": rb"(?:BluetoothA2dp|AudioManager)[^\x00]{0,300}(?:setBluetoothScoOn|startBluetoothSco|setSpeakerphoneOn)",
        "severity": "high",
        "cwe": "CWE-319",
        "description": "Bluetooth audio routing manipulation (force output to spy device)",
    },
    "media_session_hijack": {
        "pattern": rb"MediaSessionCompat|MediaSession[^\x00]{0,300}(?:setCallback|setActive\(true\)|setMediaButtonReceiver)",
        "severity": "medium",
        "cwe": "CWE-269",
        "description": "MediaSession hijacking (intercept media button events from other apps)",
    },
    "audio_record_covert": {
        "pattern": rb"AudioRecord[^\x00]{0,300}(?:startRecording|read\(|getMinBufferSize)[^\x00]{0,200}(?:MIC|VOICE_COMMUNICATION)",
        "severity": "critical",
        "cwe": "CWE-200",
        "description": "Covert audio recording via AudioRecord with microphone source",
    },
}

MEDIA_SAFE_PATTERNS = {
    "audio_focus_proper": rb"AudioFocusRequest\.Builder[^\x00]{0,200}(?:setAcceptsDelayedFocusGain|setOnAudioFocusChangeListener)",
    "media_permission_check": rb"(?:checkSelfPermission|requestPermissions)[^\x00]{0,200}(?:RECORD_AUDIO|MODIFY_AUDIO_SETTINGS)",
    "audio_attribution": rb"(?:setAttributionTag|AudioAttributes\.Builder)[^\x00]{0,200}(?:setUsage|setContentType)",
}


class AuditMediaPlaybackInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectLocationSpoofInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_media_playback_hijacking", args_schema=AuditMediaPlaybackInput)
@standardize_tool_output
def audit_media_playback_hijacking(apk_path: str) -> Dict[str, Any]:
    """Audit media playback and audio hijacking vectors. Detects AudioFocus
    stealing for phishing overlays, SoundPool system stream injection,
    Bluetooth audio routing bypass, MediaSession hijacking, and covert
    audio recording.

    Maps to CWE-269 (Privilege Management), CWE-200 (Info Exposure),
    CWE-319 (Cleartext Transmission), CWE-451 (UI Misrepresentation),
    CWE-514 (Covert Channel).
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
    for name, info in MEDIA_MANIFEST_PATTERNS.items():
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
    for name, info in MEDIA_DEX_PATTERNS.items():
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
    for name, pattern in MEDIA_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_permission_check = any(s["pattern"] == "media_permission_check" for s in safe_patterns)
    has_audio_attribution = any(s["pattern"] == "audio_attribution" for s in safe_patterns)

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
        "tool": "audit_media_playback_hijacking",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_permission_check": has_permission_check,
        "has_audio_attribution": has_audio_attribution,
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

    if any(f["pattern"] == "audio_focus_steal" for f in dex_findings):
        result["remediation"].append(
            "Use AUDIOFOCUS_GAIN_TRANSIENT_MAY_DUCK instead of stealing focus; respect other apps' audio sessions"
        )
    if any(f["pattern"] == "bluetooth_audio_route" for f in dex_findings):
        result["remediation"].append(
            "Never force Bluetooth SCO routing without user consent; validate paired device trust"
        )
    if any(f["pattern"] == "audio_record_covert" for f in dex_findings):
        result["remediation"].append(
            "Show visible indicator when recording audio; use foreground service with microphone type"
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
    ArtifactRegistry.register("audit_media_playback_hijacking", result)
    return result


# ──────────────────────────────────────────────────────────────
# Location Provider Spoofing / Geofence Abuse Patterns
# ──────────────────────────────────────────────────────────────

LOCATION_VULN_PATTERNS = {
    "mock_location_provider": {
        "pattern": rb"(?:addTestProvider|setTestProviderEnabled|setTestProviderLocation)[^\x00]{0,200}(?:LocationManager|GPS_PROVIDER|NETWORK_PROVIDER)",
        "severity": "critical",
        "cwe": "CWE-345",
        "description": "Mock location provider registration (GPS spoofing for geo-locked features)",
    },
    "location_cache_poison": {
        "pattern": rb"(?:getLastKnownLocation|getLastLocation)[^\x00]{0,300}(?:setTestProviderLocation|requestLocationUpdates)",
        "severity": "high",
        "cwe": "CWE-345",
        "description": "Location cache poisoning (inject fake coordinates into last-known cache)",
    },
    "geofence_inject": {
        "pattern": rb"(?:addGeofences|GeofencingRequest|Geofence\.Builder)[^\x00]{0,300}(?:setTransitionTypes|GEOFENCE_TRANSITION_ENTER)",
        "severity": "high",
        "cwe": "CWE-345",
        "description": "Geofence event injection (trigger location-based actions without real movement)",
    },
    "gnss_status_spoof": {
        "pattern": rb"(?:GnssStatus|GnssMeasurementsEvent|registerGnssStatusCallback)[^\x00]{0,200}(?:getSatelliteCount|getCn0DbHz)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "GNSS satellite status enumeration (fingerprint location capabilities)",
    },
    "fused_location_abuse": {
        "pattern": rb"FusedLocationProviderClient[^\x00]{0,300}(?:requestLocationUpdates|getLastLocation)[^\x00]{0,200}(?:PRIORITY_HIGH_ACCURACY|smallestDisplacement)",
        "severity": "medium",
        "cwe": "CWE-359",
        "description": "Fused location high-accuracy tracking without consent indicators",
    },
    "location_exfil": {
        "pattern": rb"(?:getLatitude|getLongitude|getAltitude)[^\x00]{0,300}(?:send|upload|HttpURLConnection|OkHttp|Retrofit)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Location data exfiltration to remote server without user awareness",
    },
}

LOCATION_SAFE_PATTERNS = {
    "mock_detection": rb"(?:isFromMockProvider|isMock|Settings\.Secure)[^\x00]{0,200}(?:ALLOW_MOCK_LOCATION|mock_location)",
    "location_permission_check": rb"(?:checkSelfPermission|requestPermissions)[^\x00]{0,200}(?:ACCESS_FINE_LOCATION|ACCESS_COARSE_LOCATION|ACCESS_BACKGROUND_LOCATION)",
    "location_indicator": rb"(?:foregroundServiceType.*location|FOREGROUND_SERVICE_TYPE_LOCATION|showLocationIndicator)",
}


@tool("detect_location_provider_spoofing", args_schema=DetectLocationSpoofInput)
@standardize_tool_output
def detect_location_provider_spoofing(apk_path: str) -> Dict[str, Any]:
    """Detect location provider spoofing and geofence abuse patterns. Finds
    mock location registration, last-known location cache poisoning,
    geofence event injection, GNSS fingerprinting, high-accuracy tracking
    without indicators, and location data exfiltration.

    Maps to CWE-345 (Insufficient Verification), CWE-200 (Info Exposure),
    CWE-359 (Privacy Violation).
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
    for name, info in LOCATION_VULN_PATTERNS.items():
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
    has_location_indicator = any(s["pattern"] == "location_indicator" for s in safe_patterns)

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
        "tool": "detect_location_provider_spoofing",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_mock_detection": has_mock_detection,
        "has_location_indicator": has_location_indicator,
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

    if any(v["vulnerability"] == "mock_location_provider" for v in vulnerabilities):
        result["remediation"].append(
            "Check isFromMockProvider() on all Location objects; reject mock locations in sensitive flows"
        )
    if any(v["vulnerability"] == "location_exfil" for v in vulnerabilities):
        result["remediation"].append(
            "Show persistent location indicator when tracking; use foregroundServiceType=location"
        )
    if any(v["vulnerability"] == "geofence_inject" for v in vulnerabilities):
        result["remediation"].append(
            "Validate geofence transitions against real GPS data; rate-limit geofence event processing"
        )
    if not has_mock_detection:
        result["remediation"].append(
            "Implement mock location detection using isFromMockProvider() or Settings.Secure checks"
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
    ArtifactRegistry.register("detect_location_provider_spoofing", result)
    return result
