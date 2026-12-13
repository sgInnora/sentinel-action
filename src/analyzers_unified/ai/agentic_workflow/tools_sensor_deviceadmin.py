#!/usr/bin/env python3
"""
Sensor Fusion Covert Channels & Device Admin MDM Abuse (iter30 C66)
====================================================================

2 tools:
  - audit_sensor_covert_channels: Detect accelerometer/gyroscope
    keystroke inference, location de-anonymization via sensor correlation,
    and vibration-based steganographic data exfiltration.
  - audit_device_admin_mdm_abuse: Find DeviceAdminReceiver privilege
    escalation, work profile hijacking, MDM policy interception, and
    factory reset abuse.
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
# Sensor Fusion / Covert Channel Patterns
# ──────────────────────────────────────────────────────────────

SENSOR_VULN_PATTERNS = {
    "accelerometer_keylogger": {
        "pattern": rb"(?:TYPE_ACCELEROMETER|TYPE_LINEAR_ACCELERATION)[^\x00]{0,500}(?:onSensorChanged|SensorEventListener)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Accelerometer continuous monitoring (potential keystroke inference side-channel)",
    },
    "gyroscope_tracking": {
        "pattern": rb"TYPE_GYROSCOPE[^\x00]{0,300}(?:onSensorChanged|registerListener|SENSOR_DELAY_FASTEST)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Gyroscope high-frequency sampling (motion pattern fingerprinting)",
    },
    "magnetometer_location": {
        "pattern": rb"TYPE_MAGNETIC_FIELD[^\x00]{0,300}(?:onSensorChanged|registerListener)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Magnetometer tracking (indoor location inference without GPS permission)",
    },
    "vibration_covert_channel": {
        "pattern": rb"Vibrator[^\x00]{0,300}(?:vibrate\([^\)]*\)|createOneShot|createWaveform)",
        "severity": "high",
        "cwe": "CWE-514",
        "description": "Vibration motor pattern generation (steganographic data exfiltration channel)",
    },
    "sensor_fastest_rate": {
        "pattern": rb"SENSOR_DELAY_FASTEST|SENSOR_DELAY_GAME[^\x00]{0,200}registerListener",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Sensor sampling at maximum rate (unnecessary for normal UX, enables side-channels)",
    },
    "body_sensors_no_fitness": {
        "pattern": rb"BODY_SENSORS[^\x00]{0,500}(?!.*(?:HealthConnect|FitnessOptions|ExerciseClient))(?:SensorManager|TYPE_HEART_RATE)",
        "severity": "high",
        "cwe": "CWE-250",
        "description": "BODY_SENSORS permission without fitness API usage (potential biometric surveillance)",
    },
}

SENSOR_SAFE_PATTERNS = {
    "sensor_rate_limited": rb"SENSOR_DELAY_(?:NORMAL|UI)[^\x00]{0,200}registerListener",
    "activity_recognition": rb"(?:ActivityRecognitionClient|DetectedActivity|ActivityTransition)",
    "sensor_permission_check": rb"(?:checkSelfPermission|requestPermissions)[^\x00]{0,200}BODY_SENSORS",
}


class AuditSensorInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditDeviceAdminInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_sensor_covert_channels", args_schema=AuditSensorInput)
@standardize_tool_output
def audit_sensor_covert_channels(apk_path: str) -> Dict[str, Any]:
    """Audit sensor usage for covert channel and side-channel attacks. Detects
    accelerometer keystroke inference, gyroscope motion fingerprinting,
    magnetometer indoor location tracking, vibration steganography, and
    unnecessary high-frequency sensor sampling.

    Maps to CWE-200 (Info Exposure), CWE-514 (Covert Channel),
    CWE-250 (Unnecessary Privileges).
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

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in SENSOR_VULN_PATTERNS.items():
        if re.search(info["pattern"], combined, re.DOTALL):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in SENSOR_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL):
            safe_patterns.append({"pattern": name})

    has_rate_limited = any(s["pattern"] == "sensor_rate_limited" for s in safe_patterns)
    has_activity_recognition = any(s["pattern"] == "activity_recognition" for s in safe_patterns)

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
        "tool": "audit_sensor_covert_channels",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_rate_limited": has_rate_limited,
        "has_activity_recognition": has_activity_recognition,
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

    if any(v["vulnerability"] == "accelerometer_keylogger" for v in vulnerabilities):
        result["remediation"].append(
            "Use SENSOR_DELAY_NORMAL instead of FASTEST; limit accelerometer to gesture detection only"
        )
    if any(v["vulnerability"] == "vibration_covert_channel" for v in vulnerabilities):
        result["remediation"].append(
            "Limit vibration to user-facing haptic feedback; avoid arbitrary waveform patterns"
        )
    if any(v["vulnerability"] == "body_sensors_no_fitness" for v in vulnerabilities):
        result["remediation"].append(
            "Use Health Connect API for fitness data; remove BODY_SENSORS if not used for health tracking"
        )
    if not has_rate_limited and vulnerabilities:
        result["remediation"].append(
            "Use SENSOR_DELAY_NORMAL or SENSOR_DELAY_UI to reduce side-channel attack surface"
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
    ArtifactRegistry.register("audit_sensor_covert_channels", result)
    return result


# ──────────────────────────────────────────────────────────────
# Device Admin / MDM Abuse Patterns
# ──────────────────────────────────────────────────────────────

DEVICE_ADMIN_MANIFEST_PATTERNS = {
    "device_admin_receiver": {
        "pattern": rb"DeviceAdminReceiver[^\x00]{0,200}BIND_DEVICE_ADMIN",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "DeviceAdminReceiver with BIND_DEVICE_ADMIN (admin privilege escalation vector)",
    },
    "work_profile_bind": {
        "pattern": rb"android\.app\.action\.PROVISION_MANAGED_PROFILE|BIND_WORK_PROFILE_SERVICE",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "Work profile provisioning/binding (enterprise data interception vector)",
    },
}

DEVICE_ADMIN_DEX_PATTERNS = {
    "device_policy_wipe": {
        "pattern": rb"DevicePolicyManager[^\x00]{0,300}(?:wipeData|lockNow|resetPassword)",
        "severity": "critical",
        "cwe": "CWE-269",
        "description": "DevicePolicyManager wipe/lock/reset capability (ransomware/destructive abuse)",
    },
    "disable_uninstall": {
        "pattern": rb"setUninstallBlocked|setPackagesSuspended|DevicePolicyManager[^\x00]{0,200}addUserRestriction",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "Uninstall blocking via device admin (persistence mechanism)",
    },
    "factory_reset_trigger": {
        "pattern": rb"(?:MASTER_CLEAR|wipeData\(0\)|recovery.*--wipe_data)",
        "severity": "critical",
        "cwe": "CWE-400",
        "description": "Factory reset trigger capability (data destruction threat)",
    },
    "mdm_policy_intercept": {
        "pattern": rb"DevicePolicyManager[^\x00]{0,300}(?:getActiveAdmins|isAdminActive|getPasswordMinimumLength)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "MDM policy enumeration (security policy reconnaissance)",
    },
    "keyguard_disable": {
        "pattern": rb"DevicePolicyManager[^\x00]{0,300}(?:setKeyguardDisabled|setKeyguardDisabledFeatures.*DISABLE_KEYGUARD)",
        "severity": "high",
        "cwe": "CWE-287",
        "description": "Keyguard/lockscreen disabled via device admin (authentication bypass)",
    },
}

DEVICE_ADMIN_SAFE_PATTERNS = {
    "admin_consent_ui": rb"createAdminRequestIntent|ACTION_ADD_DEVICE_ADMIN[^\x00]{0,200}(?:putExtra|startActivity)",
    "managed_config": rb"RestrictionsManager|getApplicationRestrictions|ManagedConfiguration",
    "admin_compliance": rb"(?:isDeviceOwnerApp|isProfileOwnerApp)[^\x00]{0,200}(?:check|verify|enforce)",
}


@tool("audit_device_admin_mdm_abuse", args_schema=AuditDeviceAdminInput)
@standardize_tool_output
def audit_device_admin_mdm_abuse(apk_path: str) -> Dict[str, Any]:
    """Audit device administration and MDM API abuse. Detects DeviceAdminReceiver
    privilege escalation, work profile hijacking, factory reset triggers,
    uninstall blocking, keyguard disabling, and MDM policy interception.

    Maps to CWE-269 (Improper Privilege Management), CWE-287 (Improper Auth),
    CWE-400 (Resource Consumption), CWE-200 (Info Exposure).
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
    for name, info in DEVICE_ADMIN_MANIFEST_PATTERNS.items():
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
    for name, info in DEVICE_ADMIN_DEX_PATTERNS.items():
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
    for name, pattern in DEVICE_ADMIN_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_consent_ui = any(s["pattern"] == "admin_consent_ui" for s in safe_patterns)
    has_compliance_check = any(s["pattern"] == "admin_compliance" for s in safe_patterns)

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
        "tool": "audit_device_admin_mdm_abuse",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_consent_ui": has_consent_ui,
        "has_compliance_check": has_compliance_check,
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

    if any(f["pattern"] == "device_policy_wipe" for f in dex_findings):
        result["remediation"].append(
            "Require user confirmation before wipeData(); restrict to legitimate MDM use only"
        )
    if any(f["pattern"] == "disable_uninstall" for f in dex_findings):
        result["remediation"].append(
            "Do not block app uninstall; use proper MDM enrollment if enterprise management required"
        )
    if any(f["pattern"] == "keyguard_disable" for f in dex_findings):
        result["remediation"].append(
            "Never disable keyguard/lockscreen; use biometric prompt for authentication"
        )
    if not has_consent_ui and manifest_findings:
        result["remediation"].append(
            "Show ACTION_ADD_DEVICE_ADMIN intent for user consent before activating admin privileges"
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
    ArtifactRegistry.register("audit_device_admin_mdm_abuse", result)
    return result
