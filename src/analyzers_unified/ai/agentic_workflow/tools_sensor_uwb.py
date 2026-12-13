#!/usr/bin/env python3
"""
SensorPrivacyManager & UwbManager Security Audit Tools (iter30 Cycle 26)
========================================================================

2 tools:
  - audit_sensor_privacy_security: Sensor privacy bypass, camera/mic monitoring evasion
  - audit_uwb_ranging_security: UWB proximity tracking, unauthorized ranging sessions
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
# SensorPrivacyManager patterns (Android 12+)
# ──────────────────────────────────────────────────────────────
SENSOR_PRIVACY_DEX_PATTERNS = [
    {
        "pattern": rb"SensorPrivacyManager",
        "name": "SensorPrivacyManager",
        "description": "System sensor privacy manager API",
    },
    {
        "pattern": rb"addSensorPrivacyListener|setSensorPrivacyListener",
        "name": "PrivacyListener",
        "description": "Listens for sensor privacy state changes",
    },
    {
        "pattern": rb"isSensorPrivacyEnabled|supportsSensorToggle",
        "name": "PrivacyCheck",
        "description": "Checks sensor privacy toggle state",
    },
    {
        "pattern": rb"TOGGLE_TYPE_CAMERA|TOGGLE_TYPE_MICROPHONE",
        "name": "ToggleType",
        "description": "Camera/microphone privacy toggle constants",
    },
    {
        "pattern": rb"setSensorPrivacy|requiresAuthentication",
        "name": "PrivacyControl",
        "description": "Modifies sensor privacy state",
    },
    {
        "pattern": rb"CameraManager|Camera2|camera\\.open",
        "name": "CameraAccess",
        "description": "Camera hardware access",
    },
    {
        "pattern": rb"AudioRecord|MediaRecorder|microphone",
        "name": "MicAccess",
        "description": "Microphone/audio recording access",
    },
]


class AuditSensorPrivacyInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_sensor_privacy_security", args_schema=AuditSensorPrivacyInput)
@standardize_tool_output
def audit_sensor_privacy_security(apk_path: str) -> Dict[str, Any]:
    """Audit SensorPrivacyManager usage in an APK (Android 12+).

    Detects sensor privacy evasion:
    - Monitoring when user disables camera/mic privacy (CWE-693)
    - Bypassing sensor privacy toggles (CWE-284)
    - Covert camera/mic access timing attacks (CWE-200)
    - Unauthorized sensor privacy state modification (CWE-862)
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

            # Step 1: DEX pattern matching
            api_usage: List[Dict[str, str]] = []
            for sp in SENSOR_PRIVACY_DEX_PATTERNS:
                if re.search(sp["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": sp["name"],
                            "description": sp["description"],
                        }
                    )

            has_sensor_privacy = any(a["name"] == "SensorPrivacyManager" for a in api_usage)

            if not has_sensor_privacy:
                return {
                    "has_sensor_privacy": False,
                    "api_usage": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 2: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            # Privacy listener (monitoring toggle state)
            has_listener = any(a["name"] == "PrivacyListener" for a in api_usage)
            if has_listener:
                vulnerabilities.append(
                    {
                        "type": "privacy_state_monitoring",
                        "severity": "high",
                        "cwe": "CWE-693",
                        "description": (
                            "App monitors sensor privacy toggle state — can detect when "
                            "user re-enables camera/mic to activate covert recording"
                        ),
                    }
                )

            # Listener + camera/mic access (timing attack)
            has_camera = any(a["name"] == "CameraAccess" for a in api_usage)
            has_mic = any(a["name"] == "MicAccess" for a in api_usage)
            if has_listener and (has_camera or has_mic):
                sensor_type = []
                if has_camera:
                    sensor_type.append("camera")
                if has_mic:
                    sensor_type.append("microphone")
                vulnerabilities.append(
                    {
                        "type": "sensor_timing_attack",
                        "severity": "critical",
                        "cwe": "CWE-200",
                        "description": (
                            f"Privacy listener + {'/'.join(sensor_type)} access — "
                            "app waits for privacy toggle off then immediately captures data"
                        ),
                    }
                )

            # Privacy control modification
            has_control = any(a["name"] == "PrivacyControl" for a in api_usage)
            if has_control:
                vulnerabilities.append(
                    {
                        "type": "privacy_toggle_bypass",
                        "severity": "critical",
                        "cwe": "CWE-284",
                        "description": (
                            "App attempts to modify sensor privacy state — may bypass "
                            "user's camera/microphone privacy protection"
                        ),
                    }
                )

            # Privacy check without camera permission
            has_check = any(a["name"] == "PrivacyCheck" for a in api_usage)
            has_cam_perm = bool(
                re.search(rb"android\.permission\.CAMERA", manifest_data, re.IGNORECASE)
            )
            if has_check and not has_cam_perm and not has_camera:
                vulnerabilities.append(
                    {
                        "type": "privacy_state_enumeration",
                        "severity": "medium",
                        "cwe": "CWE-200",
                        "description": (
                            "App checks sensor privacy state without camera/mic permission — "
                            "may be profiling user privacy behavior"
                        ),
                    }
                )

            # Network exfiltration of sensor data
            has_network = bool(
                re.search(
                    rb"OkHttp|HttpURLConnection|Retrofit|URLConnection", dex_data, re.IGNORECASE
                )
            )
            if has_listener and has_network:
                vulnerabilities.append(
                    {
                        "type": "sensor_data_exfiltration",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "description": (
                            "Privacy listener + network — sensor privacy toggle events "
                            "may be reported to remote server for profiling"
                        ),
                    }
                )

            # Recommendations
            recommendations: List[str] = []
            if has_listener:
                recommendations.append(
                    "Justify privacy listener usage — document legitimate use case"
                )
            if has_camera or has_mic:
                recommendations.append(
                    "Respect sensor privacy toggles — do not attempt capture when disabled"
                )
            if has_control:
                recommendations.append("Never programmatically modify sensor privacy state")
            recommendations.append("Show clear user consent before accessing camera/microphone")
            recommendations.append(
                "Audit sensor privacy listener for timing-based activation patterns"
            )
            recommendations.append(
                "Follow Android privacy best practices for hardware sensor access"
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
                "has_sensor_privacy": True,
                "has_listener": has_listener,
                "has_camera": has_camera,
                "has_mic": has_mic,
                "has_privacy_control": has_control,
                "has_network": has_network,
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
            ArtifactRegistry.register("audit_sensor_privacy_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_sensor_privacy_security failed: %s", e)
        return {"error": str(e)}


# ──────────────────────────────────────────────────────────────
# UwbManager (Ultra-Wideband) Security (Android 12+)
# ──────────────────────────────────────────────────────────────
UWB_DEX_PATTERNS = [
    {
        "pattern": rb"UwbManager",
        "name": "UwbManager",
        "description": "Ultra-Wideband manager API",
    },
    {
        "pattern": rb"openRangingSession|RangingSession",
        "name": "RangingSession",
        "description": "UWB ranging session for distance measurement",
    },
    {
        "pattern": rb"RangingParameters|RangingCapabilities",
        "name": "RangingConfig",
        "description": "Ranging parameters and device capabilities",
    },
    {
        "pattern": rb"UWB_RANGING",
        "name": "UwbPermission",
        "description": "UWB ranging permission",
    },
    {
        "pattern": rb"RangingResult|RangingMeasurement",
        "name": "RangingResult",
        "description": "Ranging measurement results (distance/angle)",
    },
    {
        "pattern": rb"DistanceMeasurement|AngleMeasurement|AngleOfArrival",
        "name": "Measurement",
        "description": "Precise distance and angle measurements",
    },
    {
        "pattern": rb"UwbControleeSessionScope|UwbControllerSessionScope",
        "name": "SessionScope",
        "description": "UWB session scope (controlee/controller)",
    },
]


class AuditUwbRangingInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_uwb_ranging_security", args_schema=AuditUwbRangingInput)
@standardize_tool_output
def audit_uwb_ranging_security(apk_path: str) -> Dict[str, Any]:
    """Audit Ultra-Wideband (UWB) ranging security in an APK (Android 12+).

    Detects UWB-related vulnerabilities:
    - Unauthorized proximity tracking via ranging (CWE-200)
    - Persistent ranging sessions for surveillance (CWE-359)
    - Distance/angle data exfiltration (CWE-319)
    - Missing UWB permission checks (CWE-862)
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

            # Step 1: DEX pattern matching
            api_usage: List[Dict[str, str]] = []
            for up in UWB_DEX_PATTERNS:
                if re.search(up["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": up["name"],
                            "description": up["description"],
                        }
                    )

            has_uwb = any(a["name"] == "UwbManager" for a in api_usage)

            if not has_uwb:
                return {
                    "has_uwb": False,
                    "api_usage": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 2: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            # Ranging session (proximity tracking)
            has_ranging = any(a["name"] == "RangingSession" for a in api_usage)
            if has_ranging:
                vulnerabilities.append(
                    {
                        "type": "proximity_tracking",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "description": (
                            "App opens UWB ranging sessions — can precisely track "
                            "distance/angle to nearby devices (cm-level accuracy)"
                        ),
                    }
                )

            # Precise measurements (angle of arrival)
            has_measurement = any(a["name"] == "Measurement" for a in api_usage)
            if has_measurement:
                vulnerabilities.append(
                    {
                        "type": "precise_location",
                        "severity": "high",
                        "cwe": "CWE-359",
                        "description": (
                            "App accesses precise distance/angle measurements — "
                            "enables indoor positioning and movement tracking"
                        ),
                    }
                )

            # Network exfiltration of ranging data
            has_network = bool(
                re.search(
                    rb"OkHttp|HttpURLConnection|Retrofit|URLConnection", dex_data, re.IGNORECASE
                )
            )
            if has_ranging and has_network:
                vulnerabilities.append(
                    {
                        "type": "ranging_data_exfiltration",
                        "severity": "critical",
                        "cwe": "CWE-319",
                        "description": (
                            "UWB ranging + network — proximity/location data may be "
                            "exfiltrated to remote server for surveillance"
                        ),
                    }
                )

            # Controller session scope (can initiate ranging)
            has_controller = any(a["name"] == "SessionScope" for a in api_usage)
            if has_controller:
                vulnerabilities.append(
                    {
                        "type": "uwb_controller",
                        "severity": "medium",
                        "cwe": "CWE-284",
                        "description": (
                            "App acts as UWB controller — can initiate ranging "
                            "sessions to probe nearby devices without their consent"
                        ),
                    }
                )

            # Missing UWB permission
            has_uwb_perm = bool(re.search(rb"UWB_RANGING", manifest_data, re.IGNORECASE))
            if not has_uwb_perm:
                vulnerabilities.append(
                    {
                        "type": "missing_uwb_permission",
                        "severity": "medium",
                        "cwe": "CWE-862",
                        "description": (
                            "UWB API used without UWB_RANGING permission in manifest — "
                            "may attempt to access UWB hardware without authorization"
                        ),
                    }
                )

            # Background ranging
            has_background = bool(
                re.search(
                    rb"FOREGROUND_SERVICE|startForegroundService|BackgroundService",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            if has_ranging and has_background:
                vulnerabilities.append(
                    {
                        "type": "background_ranging",
                        "severity": "high",
                        "cwe": "CWE-359",
                        "description": (
                            "UWB ranging in background/foreground service — persistent "
                            "proximity tracking without user awareness"
                        ),
                    }
                )

            # Recommendations
            recommendations: List[str] = []
            if has_ranging:
                recommendations.append("Limit ranging sessions to active user interaction only")
            if has_measurement:
                recommendations.append(
                    "Minimize precision of distance/angle data stored or transmitted"
                )
            if has_network:
                recommendations.append("Do not transmit raw ranging data to remote servers")
            recommendations.append("Declare UWB_RANGING permission in manifest")
            recommendations.append("Implement user consent before starting UWB ranging sessions")
            recommendations.append("Stop ranging sessions when no longer needed (conserve privacy)")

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
                "has_uwb": True,
                "has_ranging": has_ranging,
                "has_measurement": has_measurement,
                "has_controller": has_controller,
                "has_network": has_network,
                "has_uwb_permission": has_uwb_perm,
                "has_background": has_ranging and has_background,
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
            ArtifactRegistry.register("audit_uwb_ranging_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_uwb_ranging_security failed: %s", e)
        return {"error": str(e)}
