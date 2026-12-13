#!/usr/bin/env python3
"""
WallpaperService & CompanionDeviceManager Security Audit Tools (iter30 Cycle 21)
================================================================================

2 tools:
  - audit_wallpaper_service_security: Live wallpaper touch interception, surface abuse, persistence
  - audit_companion_device_security: Unauthorized BLE/BT pairing, silent data exfiltration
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

# Backend integration (Batch4-6 quality deepening)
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
# WallpaperService patterns
# ──────────────────────────────────────────────────────────────
WALLPAPER_MANIFEST_PATTERNS = [
    rb"BIND_WALLPAPER",
    rb"android\.service\.wallpaper",
    rb"WallpaperService",
]

WALLPAPER_DEX_PATTERNS = [
    {
        "pattern": rb"WallpaperService",
        "name": "WallpaperService",
        "description": "Extends WallpaperService base class",
    },
    {
        "pattern": rb"onCreateEngine",
        "name": "onCreateEngine",
        "description": "Creates wallpaper engine (persistent surface)",
    },
    {
        "pattern": rb"onTouchEvent|onOffsetsChanged",
        "name": "TouchInterception",
        "description": "Intercepts touch events on wallpaper surface",
    },
    {
        "pattern": rb"SurfaceHolder|surfaceCreated|surfaceChanged",
        "name": "SurfaceHolder",
        "description": "Direct surface access (can draw/capture)",
    },
    {
        "pattern": rb"WallpaperManager",
        "name": "WallpaperManager",
        "description": "Wallpaper system manager",
    },
    {
        "pattern": rb"SensorManager|registerListener|TYPE_ACCELEROMETER|TYPE_GYROSCOPE",
        "name": "SensorAccess",
        "description": "Sensor access from wallpaper service",
    },
    {
        "pattern": rb"Camera|CameraManager|getCameraIdList",
        "name": "CameraAccess",
        "description": "Camera access from wallpaper (highly suspicious)",
    },
    {
        "pattern": rb"System\.loadLibrary|System\.load",
        "name": "NativeLibrary",
        "description": "Native library loading in wallpaper",
    },
]


class AuditWallpaperInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_wallpaper_service_security", args_schema=AuditWallpaperInput)
@standardize_tool_output
def audit_wallpaper_service_security(apk_path: str) -> Dict[str, Any]:
    """Audit WallpaperService security in an APK.

    Detects live wallpaper implementations that can:
    - Intercept touch events pre-dispatch (CWE-300)
    - Access sensors/camera from persistent background surface (CWE-200)
    - Load native libraries in system-level surface (CWE-829)
    - Persist across app switches (CWE-284)
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entry_names = zf.namelist()

            manifest_data = b""
            if "AndroidManifest.xml" in entry_names:
                manifest_data = zf.read("AndroidManifest.xml")

            dex_data = b""
            for entry in entry_names:
                if entry.endswith(".dex"):
                    dex_data += zf.read(entry)

            # Step 1: Check manifest
            has_manifest = any(
                re.search(pat, manifest_data, re.IGNORECASE) for pat in WALLPAPER_MANIFEST_PATTERNS
            )

            # Step 2: Check DEX
            api_usage: List[Dict[str, str]] = []
            for wp in WALLPAPER_DEX_PATTERNS:
                if re.search(wp["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": wp["name"],
                            "description": wp["description"],
                        }
                    )

            has_wallpaper = has_manifest or any(a["name"] == "WallpaperService" for a in api_usage)

            if not has_wallpaper:
                return {
                    "has_wallpaper_service": False,
                    "api_usage": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 3: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            has_touch = any(a["name"] == "TouchInterception" for a in api_usage)
            if has_touch:
                vulnerabilities.append(
                    {
                        "type": "touch_event_interception",
                        "severity": "high",
                        "cwe": "CWE-300",
                        "description": (
                            "Live wallpaper intercepts touch events — can log "
                            "tap coordinates across all apps (keylogger vector)"
                        ),
                    }
                )

            has_sensor = any(a["name"] == "SensorAccess" for a in api_usage)
            if has_sensor:
                vulnerabilities.append(
                    {
                        "type": "sensor_access_in_wallpaper",
                        "severity": "medium",
                        "cwe": "CWE-200",
                        "description": (
                            "Wallpaper accesses device sensors — can infer user "
                            "activity patterns from accelerometer/gyroscope data"
                        ),
                    }
                )

            has_camera = any(a["name"] == "CameraAccess" for a in api_usage)
            if has_camera:
                vulnerabilities.append(
                    {
                        "type": "camera_access_in_wallpaper",
                        "severity": "critical",
                        "cwe": "CWE-200",
                        "description": (
                            "Wallpaper service accesses camera — highly suspicious, "
                            "may capture photos/video from persistent background surface"
                        ),
                    }
                )

            has_native = any(a["name"] == "NativeLibrary" for a in api_usage)
            if has_native:
                vulnerabilities.append(
                    {
                        "type": "native_lib_in_wallpaper",
                        "severity": "high",
                        "cwe": "CWE-829",
                        "description": (
                            "Native library loaded in wallpaper service — "
                            "native code runs in persistent system surface context"
                        ),
                    }
                )

            has_surface = any(a["name"] == "SurfaceHolder" for a in api_usage)
            if has_surface and has_touch:
                vulnerabilities.append(
                    {
                        "type": "persistent_surface_abuse",
                        "severity": "high",
                        "cwe": "CWE-284",
                        "description": (
                            "Wallpaper engine has direct surface access + touch interception — "
                            "persistent overlay that survives app transitions"
                        ),
                    }
                )

            # Check for BIND_WALLPAPER permission
            has_bind = bool(re.search(rb"BIND_WALLPAPER", manifest_data, re.IGNORECASE))
            if has_wallpaper and not has_bind:
                vulnerabilities.append(
                    {
                        "type": "missing_bind_permission",
                        "severity": "medium",
                        "cwe": "CWE-862",
                        "description": ("WallpaperService without BIND_WALLPAPER permission"),
                    }
                )

            # Recommendations
            recommendations: List[str] = []
            if has_touch:
                recommendations.append(
                    "Avoid processing touch events in wallpaper — they receive taps from all apps"
                )
            if has_sensor:
                recommendations.append(
                    "Limit sensor access in wallpaper to strictly visual effects"
                )
            if has_camera:
                recommendations.append(
                    "Camera access in wallpaper is highly suspicious — review thoroughly"
                )
            if has_native:
                recommendations.append(
                    "Audit native libraries loaded in wallpaper for privilege escalation"
                )
            recommendations.append("Ensure BIND_WALLPAPER permission protects the service")

            # Risk level
            critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
            high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")
            if critical_count > 0:
                risk_level = "critical"
            elif high_count >= 2:
                risk_level = "high"
            elif high_count >= 1 or len(vulnerabilities) > 0:
                risk_level = "medium"
            else:
                risk_level = "low"

            result = {
                "has_wallpaper_service": True,
                "has_manifest_declaration": has_manifest,
                "has_touch_interception": has_touch,
                "has_sensor_access": has_sensor,
                "has_camera_access": has_camera,
                "has_native_lib": has_native,
                "api_usage": [a["name"] for a in api_usage],
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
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
            ArtifactRegistry.register("audit_wallpaper_service_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_wallpaper_service_security failed: %s", e)
        return {"error": str(e)}


# ──────────────────────────────────────────────────────────────
# CompanionDeviceManager Security
# ──────────────────────────────────────────────────────────────
COMPANION_MANIFEST_PATTERNS = [
    rb"BIND_COMPANION_DEVICE_SERVICE",
    rb"CompanionDeviceService",
    rb"REQUEST_COMPANION_RUN_IN_BACKGROUND",
    rb"REQUEST_COMPANION_USE_DATA_IN_BACKGROUND",
]

COMPANION_DEX_PATTERNS = [
    {
        "pattern": rb"CompanionDeviceManager",
        "name": "CompanionDeviceManager",
        "description": "Companion device manager API",
    },
    {
        "pattern": rb"\.associate\(",
        "name": "associate",
        "description": "Initiates device association/pairing",
    },
    {
        "pattern": rb"AssociationRequest",
        "name": "AssociationRequest",
        "description": "Association request builder",
    },
    {
        "pattern": rb"BluetoothDeviceFilter|WifiDeviceFilter|BluetoothLeDeviceFilter",
        "name": "DeviceFilter",
        "description": "Device discovery filter configuration",
    },
    {
        "pattern": rb"CompanionDeviceService",
        "name": "CompanionDeviceService",
        "description": "Companion device service implementation",
    },
    {
        "pattern": rb"onDeviceAppeared|onDeviceDisappeared",
        "name": "DevicePresence",
        "description": "Device presence callbacks",
    },
    {
        "pattern": rb"REQUEST_COMPANION_RUN_IN_BACKGROUND",
        "name": "BackgroundPermission",
        "description": "Background execution permission for companion",
    },
    {
        "pattern": rb"REQUEST_COMPANION_USE_DATA_IN_BACKGROUND",
        "name": "BackgroundDataPermission",
        "description": "Background data usage permission for companion",
    },
]


class AuditCompanionDeviceInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_companion_device_security", args_schema=AuditCompanionDeviceInput)
@standardize_tool_output
def audit_companion_device_security(apk_path: str) -> Dict[str, Any]:
    """Audit CompanionDeviceManager security in an APK.

    Detects companion device pairing that can:
    - Silently pair with rogue BLE/BT devices (CWE-287)
    - Bypass runtime Bluetooth permissions (CWE-862)
    - Create persistent background data channels (CWE-319)
    - Spoof trusted companion devices
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entry_names = zf.namelist()

            manifest_data = b""
            if "AndroidManifest.xml" in entry_names:
                manifest_data = zf.read("AndroidManifest.xml")

            dex_data = b""
            for entry in entry_names:
                if entry.endswith(".dex"):
                    dex_data += zf.read(entry)

            # Step 1: Check manifest
            has_manifest = any(
                re.search(pat, manifest_data, re.IGNORECASE) for pat in COMPANION_MANIFEST_PATTERNS
            )

            # Step 2: Check DEX
            api_usage: List[Dict[str, str]] = []
            for cp in COMPANION_DEX_PATTERNS:
                if re.search(cp["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": cp["name"],
                            "description": cp["description"],
                        }
                    )

            has_companion = has_manifest or any(
                a["name"] == "CompanionDeviceManager" for a in api_usage
            )

            if not has_companion:
                return {
                    "has_companion_device": False,
                    "api_usage": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 3: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            # Background permissions
            has_bg_run = any(a["name"] == "BackgroundPermission" for a in api_usage)
            has_bg_data = any(a["name"] == "BackgroundDataPermission" for a in api_usage)

            if has_bg_run and has_bg_data:
                vulnerabilities.append(
                    {
                        "type": "full_background_companion",
                        "severity": "high",
                        "cwe": "CWE-284",
                        "description": (
                            "Companion device has both background execution AND data permissions — "
                            "persistent silent data channel with paired device"
                        ),
                    }
                )
            elif has_bg_run or has_bg_data:
                vulnerabilities.append(
                    {
                        "type": "background_companion_permission",
                        "severity": "medium",
                        "cwe": "CWE-284",
                        "description": (
                            "Companion device requests background permissions — "
                            "can operate silently when app is not in foreground"
                        ),
                    }
                )

            # Device filter analysis
            has_filter = any(a["name"] == "DeviceFilter" for a in api_usage)
            if not has_filter:
                has_associate = any(a["name"] == "associate" for a in api_usage)
                if has_associate:
                    vulnerabilities.append(
                        {
                            "type": "no_device_filter",
                            "severity": "high",
                            "cwe": "CWE-287",
                            "description": (
                                "CompanionDeviceManager.associate() without device filter — "
                                "may pair with any nearby BLE/BT device"
                            ),
                        }
                    )

            # Missing BIND permission
            has_bind = bool(
                re.search(rb"BIND_COMPANION_DEVICE_SERVICE", manifest_data, re.IGNORECASE)
            )
            has_service = any(a["name"] == "CompanionDeviceService" for a in api_usage)
            if has_service and not has_bind:
                vulnerabilities.append(
                    {
                        "type": "missing_bind_permission",
                        "severity": "high",
                        "cwe": "CWE-862",
                        "description": (
                            "CompanionDeviceService without BIND_COMPANION_DEVICE_SERVICE — "
                            "service may be accessible to unauthorized apps"
                        ),
                    }
                )

            # Check for data transfer patterns
            has_transfer = bool(
                re.search(
                    rb"BluetoothSocket|BluetoothGatt|writeCharacteristic|readCharacteristic",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            if has_transfer and has_companion:
                has_encrypt = bool(
                    re.search(rb"encrypt|AES|Cipher|SecretKey", dex_data, re.IGNORECASE)
                )
                if not has_encrypt:
                    vulnerabilities.append(
                        {
                            "type": "unencrypted_companion_transfer",
                            "severity": "high",
                            "cwe": "CWE-319",
                            "description": (
                                "BLE/BT data transfer with companion device without encryption — "
                                "data channel vulnerable to eavesdropping"
                            ),
                        }
                    )

            # Recommendations
            recommendations: List[str] = []
            if not has_filter:
                recommendations.append(
                    "Always use device filters in AssociationRequest to restrict pairing targets"
                )
            if has_bg_run or has_bg_data:
                recommendations.append(
                    "Minimize background permissions — only request if strictly necessary"
                )
            if has_transfer:
                recommendations.append("Encrypt all data transferred to companion devices")
            recommendations.append(
                "Validate companion device identity before exchanging sensitive data"
            )
            recommendations.append(
                "Implement association lifecycle management (disassociate when no longer needed)"
            )

            # Risk level
            critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
            high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")
            if critical_count > 0:
                risk_level = "critical"
            elif high_count >= 2:
                risk_level = "high"
            elif high_count >= 1 or len(vulnerabilities) > 0:
                risk_level = "medium"
            else:
                risk_level = "low"

            result = {
                "has_companion_device": True,
                "has_manifest_declaration": has_manifest,
                "has_background_run": has_bg_run,
                "has_background_data": has_bg_data,
                "has_device_filter": has_filter,
                "has_data_transfer": has_transfer,
                "api_usage": [a["name"] for a in api_usage],
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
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
            ArtifactRegistry.register("audit_companion_device_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_companion_device_security failed: %s", e)
        return {"error": str(e)}
