#!/usr/bin/env python3
"""
Geofencing & OverlayManager Security Audit Tools (iter30 Cycle 36)
==================================================================

2 tools:
  - audit_geofencing_security: Location tracking, geofence triggers, proximity surveillance
  - audit_overlay_attack_security: Runtime resource overlay, UI spoofing, clickjacking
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
# Geofencing Security Patterns (Google Play Services / API 12+)
# ──────────────────────────────────────────────────────────────
GEOFENCING_DEX_PATTERNS = [
    {
        "pattern": rb"GeofencingClient|GeofencingApi|addGeofences|removeGeofences",
        "name": "GeofencingClient",
        "description": "Geofencing API for location-triggered actions",
    },
    {
        "pattern": rb"GeofencingRequest|Geofence\.Builder|setCircularRegion",
        "name": "GeofenceBuilder",
        "description": "Geofence region definition and configuration",
    },
    {
        "pattern": rb"GeofencingEvent|getTriggeringGeofences|getGeofenceTransition",
        "name": "GeofenceEvent",
        "description": "Geofence transition event handling",
    },
    {
        "pattern": rb"GEOFENCE_TRANSITION_ENTER|GEOFENCE_TRANSITION_EXIT|GEOFENCE_TRANSITION_DWELL",
        "name": "GeofenceTransition",
        "description": "Geofence transition type constants",
    },
    {
        "pattern": rb"FusedLocationProviderClient|requestLocationUpdates|getLastLocation",
        "name": "FusedLocation",
        "description": "Fused location provider for continuous tracking",
    },
    {
        "pattern": rb"LocationRequest|setPriority|setInterval|setFastestInterval",
        "name": "LocationConfig",
        "description": "Location request configuration for tracking frequency",
    },
    {
        "pattern": rb"ACCESS_BACKGROUND_LOCATION|ACCESS_FINE_LOCATION|ACCESS_COARSE_LOCATION",
        "name": "LocationPermission",
        "description": "Location permission declarations",
    },
]


class AuditGeofencingInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_geofencing_security", args_schema=AuditGeofencingInput)
@standardize_tool_output
def audit_geofencing_security(apk_path: str) -> Dict[str, Any]:
    """Audit Geofencing/FusedLocation usage for location tracking, geofence-triggered
    attacks, and proximity surveillance (CWE-359/200/284).

    Detects:
    - Geofence-triggered malicious actions (phishing at bank, recording at office)
    - Continuous background location tracking for user profiling
    - High-frequency location updates for real-time surveillance
    - Background location access surviving app backgrounding
    - Geofence dwell detection for behavior pattern analysis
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

    pattern_hits: List[Dict[str, Any]] = []
    for pat in GEOFENCING_DEX_PATTERNS:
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

    manifest_indicators: List[str] = []
    manifest_raw = manifest_bytes.decode("utf-8", errors="replace") if manifest_bytes else ""
    for indicator in [
        "ACCESS_FINE_LOCATION",
        "ACCESS_BACKGROUND_LOCATION",
        "ACCESS_COARSE_LOCATION",
    ]:
        if indicator.lower() in manifest_raw.lower():
            manifest_indicators.append(indicator)

    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "GeofencingClient" in hit_names and "GeofenceTransition" in hit_names:
        vulnerabilities.append(
            {
                "id": "geofence_triggered_attack",
                "severity": "critical",
                "cwe": "CWE-284",
                "title": "Geofence-Triggered Malicious Action",
                "description": (
                    "App registers geofences with transition callbacks enabling "
                    "location-triggered attacks — phishing UI when entering bank zone, "
                    "recording activation at sensitive locations, or C2 activation at target."
                ),
            }
        )

    if "FusedLocation" in hit_names and "LocationConfig" in hit_names:
        vulnerabilities.append(
            {
                "id": "continuous_location_tracking",
                "severity": "high",
                "cwe": "CWE-359",
                "title": "Continuous Location Tracking",
                "description": (
                    "App configures fused location with custom interval/priority for "
                    "continuous position tracking — builds complete movement profile "
                    "including home/work locations and daily routines."
                ),
            }
        )

    if "LocationPermission" in hit_names and "ACCESS_BACKGROUND_LOCATION" in [
        i for i in manifest_indicators
    ]:
        vulnerabilities.append(
            {
                "id": "background_location_surveillance",
                "severity": "high",
                "cwe": "CWE-359",
                "title": "Background Location Surveillance",
                "description": (
                    "App requests ACCESS_BACKGROUND_LOCATION enabling persistent "
                    "location tracking even when app is not in foreground — "
                    "stalkerware/spyware surveillance pattern."
                ),
            }
        )

    if "GeofenceBuilder" in hit_names:
        vulnerabilities.append(
            {
                "id": "geofence_zone_definition",
                "severity": "high",
                "cwe": "CWE-200",
                "title": "Custom Geofence Zone Definition",
                "description": (
                    "App creates custom geofence regions around specific locations "
                    "for targeted surveillance — can monitor when user arrives at "
                    "or departs from designated areas."
                ),
            }
        )

    if "GeofenceEvent" in hit_names:
        vulnerabilities.append(
            {
                "id": "geofence_event_harvesting",
                "severity": "medium",
                "cwe": "CWE-200",
                "title": "Geofence Event Data Harvesting",
                "description": (
                    "App processes geofence transition events harvesting entry/exit/dwell "
                    "timestamps for behavioral pattern analysis."
                ),
            }
        )

    if "FusedLocation" in hit_names and "GeofencingClient" not in hit_names:
        vulnerabilities.append(
            {
                "id": "location_only_tracking",
                "severity": "medium",
                "cwe": "CWE-359",
                "title": "Location Tracking Without Geofencing",
                "description": (
                    "App uses fused location provider for position tracking "
                    "without geofencing context — general surveillance capability."
                ),
            }
        )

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
        "tool": "audit_geofencing_security",
        "apk_path": apk_path,
        "api_surface": "GeofencingClient/FusedLocation (GMS)",
        "pattern_hits": pattern_hits,
        "manifest_indicators": manifest_indicators,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} geofencing patterns, "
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
    ArtifactRegistry.register("audit_geofencing_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# OverlayManager / RRO Attack Patterns (Android 8.0+ / API 26)
# ──────────────────────────────────────────────────────────────
OVERLAY_ATTACK_DEX_PATTERNS = [
    {
        "pattern": rb"OverlayManager|om\.OverlayManager|getOverlayInfosForTarget",
        "name": "OverlayManager",
        "description": "Runtime resource overlay manager",
    },
    {
        "pattern": rb"FabricatedOverlay|FabricatedOverlay\.Builder",
        "name": "FabricatedOverlay",
        "description": "Programmatic overlay creation (Android 12+)",
    },
    {
        "pattern": rb"SYSTEM_ALERT_WINDOW|TYPE_APPLICATION_OVERLAY|TYPE_SYSTEM_ALERT",
        "name": "SystemOverlay",
        "description": "System-level overlay window for clickjacking",
    },
    {
        "pattern": rb"WindowManager.*addView|addView.*FLAG_NOT_TOUCHABLE",
        "name": "OverlayWindow",
        "description": "Overlay window creation for UI spoofing",
    },
    {
        "pattern": rb"setOverlayEnabled|registerFabricatedOverlay|setEnabled.*overlay",
        "name": "OverlayControl",
        "description": "Overlay enable/disable control",
    },
    {
        "pattern": rb"filterTouchesWhenObscured|FLAG_WINDOW_IS_OBSCURED",
        "name": "TouchFilter",
        "description": "Touch filtering when obscured (defense detection)",
    },
    {
        "pattern": rb"TYPE_ACCESSIBILITY_OVERLAY|TYPE_INPUT_METHOD|TYPE_TOAST",
        "name": "SpecialOverlay",
        "description": "Special overlay types for stealthy UI injection",
    },
]


class AuditOverlayAttackInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_overlay_attack_security", args_schema=AuditOverlayAttackInput)
@standardize_tool_output
def audit_overlay_attack_security(apk_path: str) -> Dict[str, Any]:
    """Audit overlay/RRO usage for UI spoofing, clickjacking, resource
    replacement, and phishing overlay attacks (CWE-1021/451/693).

    Detects:
    - System overlay window for clickjacking/tapjacking
    - Runtime resource overlay (RRO) for UI element replacement
    - Fabricated overlay for programmatic resource injection
    - Touch filter bypass detection (anti-defense)
    - Special overlay types (accessibility, IME, toast) for stealthy injection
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

    pattern_hits: List[Dict[str, Any]] = []
    for pat in OVERLAY_ATTACK_DEX_PATTERNS:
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

    manifest_indicators: List[str] = []
    manifest_raw = manifest_bytes.decode("utf-8", errors="replace") if manifest_bytes else ""
    for indicator in [
        "SYSTEM_ALERT_WINDOW",
        'android:isStatic="true"',
        "overlay",
    ]:
        if indicator.lower() in manifest_raw.lower():
            manifest_indicators.append(indicator)

    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "SystemOverlay" in hit_names and "OverlayWindow" in hit_names:
        vulnerabilities.append(
            {
                "id": "clickjacking_overlay",
                "severity": "critical",
                "cwe": "CWE-1021",
                "title": "Clickjacking via System Overlay",
                "description": (
                    "App creates system-level overlay windows for clickjacking — "
                    "transparent overlay over banking/payment apps captures tap events "
                    "while user believes they're interacting with legitimate UI."
                ),
            }
        )

    if "FabricatedOverlay" in hit_names:
        vulnerabilities.append(
            {
                "id": "fabricated_overlay_injection",
                "severity": "critical",
                "cwe": "CWE-451",
                "title": "Fabricated Runtime Resource Overlay",
                "description": (
                    "App programmatically creates fabricated overlays (Android 12+) to "
                    "replace system/app resources at runtime — can swap login button "
                    "targets, replace SSL indicators, or modify displayed URLs."
                ),
            }
        )

    if "SystemOverlay" in hit_names:
        vulnerabilities.append(
            {
                "id": "phishing_overlay",
                "severity": "high",
                "cwe": "CWE-451",
                "title": "Phishing Overlay Window",
                "description": (
                    "App uses SYSTEM_ALERT_WINDOW to display overlays on top of other apps — "
                    "enables full-screen phishing UI mimicking banking/payment login screens."
                ),
            }
        )

    if "OverlayManager" in hit_names or "OverlayControl" in hit_names:
        vulnerabilities.append(
            {
                "id": "rro_resource_replacement",
                "severity": "high",
                "cwe": "CWE-693",
                "title": "Runtime Resource Overlay Control",
                "description": (
                    "App manipulates OverlayManager to enable/disable resource overlays, "
                    "potentially replacing system UI strings, icons, or configurations "
                    "to deceive the user."
                ),
            }
        )

    if "TouchFilter" in hit_names:
        vulnerabilities.append(
            {
                "id": "touch_filter_evasion",
                "severity": "high",
                "cwe": "CWE-693",
                "title": "Touch Filter Defense Detection",
                "description": (
                    "App checks for filterTouchesWhenObscured indicating awareness of "
                    "overlay defense mechanisms — may be probing to bypass clickjacking protection."
                ),
            }
        )

    if "SpecialOverlay" in hit_names:
        vulnerabilities.append(
            {
                "id": "stealth_overlay_injection",
                "severity": "medium",
                "cwe": "CWE-1021",
                "title": "Stealth Overlay via Special Window Types",
                "description": (
                    "App uses special overlay types (accessibility, IME, toast) that may "
                    "bypass normal overlay detection and display UI elements stealthily."
                ),
            }
        )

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
        "tool": "audit_overlay_attack_security",
        "apk_path": apk_path,
        "api_surface": "OverlayManager/WindowManager (API 26+)",
        "pattern_hits": pattern_hits,
        "manifest_indicators": manifest_indicators,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} overlay patterns, "
            f"{len(vulnerabilities)} vulnerabilities ({risk_level} risk)"
        ),
    }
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
    ArtifactRegistry.register("audit_overlay_attack_security", result)
    return result
