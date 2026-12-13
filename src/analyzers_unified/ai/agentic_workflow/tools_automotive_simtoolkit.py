#!/usr/bin/env python3
"""
Android Automotive Security & SIM Toolkit/RIL Exploitation (iter30 C70)
========================================================================

2 tools:
  - audit_automotive_car_service: Detect CAN bus data injection, vehicle
    service IPC abuse, CarPropertyManager unauthorized access, radio/nav
    hijacking, and infotainment privilege escalation.
  - detect_sim_toolkit_ril_abuse: Find SIM Toolkit command injection,
    USSD/STK session hijacking, RIL socket eavesdropping, baseband
    exploit preparation, and modem version fingerprinting.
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
# Automotive / Car Service Patterns
# ──────────────────────────────────────────────────────────────

AUTOMOTIVE_MANIFEST_PATTERNS = {
    "car_permission_driving": {
        "pattern": rb"android\.car\.permission\.(?:CAR_DRIVING_STATE|CAR_SPEED|CAR_ENERGY)",
        "severity": "critical",
        "cwe": "CWE-269",
        "description": "Car driving state/speed/energy permission (vehicle data access)",
    },
    "car_permission_control": {
        "pattern": rb"android\.car\.permission\.(?:CONTROL_CAR_DOORS|CONTROL_CAR_WINDOWS|CAR_CONTROL_AUDIO)",
        "severity": "critical",
        "cwe": "CWE-269",
        "description": "Car control permission (door/window/audio control capability)",
    },
}

AUTOMOTIVE_DEX_PATTERNS = {
    "car_property_read": {
        "pattern": rb"CarPropertyManager[^\x00]{0,300}(?:getProperty|registerCallback|getPropertyList)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "CarPropertyManager data read (vehicle telemetry extraction)",
    },
    "vehicle_hal_access": {
        "pattern": rb"(?:VehicleHal|IVehicle|android\.hardware\.automotive)[^\x00]{0,300}(?:get|set|subscribe)",
        "severity": "critical",
        "cwe": "CWE-284",
        "description": "Vehicle HAL direct access (CAN bus data injection/extraction vector)",
    },
    "car_audio_hijack": {
        "pattern": rb"CarAudioManager[^\x00]{0,300}(?:requestAudioFocus|setGroupVolume|setFadeTowardFront)",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "Car audio manager manipulation (emergency broadcast muting/navigation hijacking)",
    },
    "car_navigation_inject": {
        "pattern": rb"(?:CarNavigationStatusManager|InstrumentClusterService)[^\x00]{0,300}(?:sendEvent|updateNavigation)",
        "severity": "critical",
        "cwe": "CWE-345",
        "description": "Navigation instruction injection (malicious route replacement)",
    },
    "car_diagnostic_read": {
        "pattern": rb"CarDiagnosticManager[^\x00]{0,300}(?:getFreezeFrame|getLiveFrame|registerListener)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "OBD diagnostic data extraction (engine/emissions data harvesting)",
    },
}

AUTOMOTIVE_SAFE_PATTERNS = {
    "car_ux_restriction": rb"CarUxRestrictions|isRequiresDistractionOptimization|UX_RESTRICTIONS",
    "driving_state_check": rb"CarDrivingStateManager[^\x00]{0,200}(?:getCurrentDrivingState|DRIVING_STATE_PARKED)",
    "car_watchdog": rb"CarWatchdogManager|registerClient|checkIfAlive",
}


class AuditAutomotiveInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectSimToolkitInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_automotive_car_service", args_schema=AuditAutomotiveInput)
@standardize_tool_output
def audit_automotive_car_service(apk_path: str) -> Dict[str, Any]:
    """Audit Android Automotive and car service security. Detects CAN bus
    data injection via VehicleHAL, CarPropertyManager telemetry extraction,
    audio/navigation hijacking, OBD diagnostic harvesting, and car control
    permission abuse.

    Maps to CWE-269 (Privilege Management), CWE-200 (Info Exposure),
    CWE-284 (Access Control), CWE-345 (Insufficient Verification).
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
    for name, info in AUTOMOTIVE_MANIFEST_PATTERNS.items():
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
    for name, info in AUTOMOTIVE_DEX_PATTERNS.items():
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
    for name, pattern in AUTOMOTIVE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_ux_restriction = any(s["pattern"] == "car_ux_restriction" for s in safe_patterns)
    has_driving_check = any(s["pattern"] == "driving_state_check" for s in safe_patterns)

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
        "tool": "audit_automotive_car_service",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_ux_restriction": has_ux_restriction,
        "has_driving_state_check": has_driving_check,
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

    if any(f["pattern"] == "vehicle_hal_access" for f in dex_findings):
        result["remediation"].append(
            "Never access VehicleHAL directly; use CarPropertyManager with minimum required permissions"
        )
    if any(f["pattern"] == "car_navigation_inject" for f in dex_findings):
        result["remediation"].append(
            "Navigation updates must come from verified sources; validate route instructions before display"
        )
    if not has_ux_restriction:
        result["remediation"].append(
            "Check CarUxRestrictions before displaying content; disable interactions while driving"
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
    ArtifactRegistry.register("audit_automotive_car_service", result)
    return result


# ──────────────────────────────────────────────────────────────
# SIM Toolkit / RIL Exploitation Patterns
# ──────────────────────────────────────────────────────────────

SIM_TOOLKIT_VULN_PATTERNS = {
    "stk_command_inject": {
        "pattern": rb"(?:sendEnvelopeCommand|iccTransmitApduLogicalChannel|sendTerminalResponse)",
        "severity": "critical",
        "cwe": "CWE-78",
        "description": "SIM Toolkit envelope/APDU command injection (STK command manipulation)",
    },
    "ussd_intercept": {
        "pattern": rb"(?:sendUssdRequest|TelephonyManager)[^\x00]{0,300}(?:UssdResponseCallback|USSD_RESPONSE)",
        "severity": "high",
        "cwe": "CWE-319",
        "description": "USSD request/response interception (financial transaction theft)",
    },
    "sms_redirect": {
        "pattern": rb"(?:SmsManager|SMS_RECEIVED)[^\x00]{0,300}(?:sendTextMessage|abortBroadcast|setPriority\(999\))",
        "severity": "critical",
        "cwe": "CWE-319",
        "description": "SMS interception/redirection (OTP theft via broadcast priority abuse)",
    },
    "ril_socket_access": {
        "pattern": rb"(?:/dev/socket/rild|vendor\.ril|RIL_REQUEST)[^\x00]{0,200}(?:open|read|write|connect)",
        "severity": "critical",
        "cwe": "CWE-284",
        "description": "RIL socket direct access (baseband command injection/eavesdropping)",
    },
    "modem_fingerprint": {
        "pattern": rb"(?:getBasebandVersion|ro\.baseband|gsm\.version\.baseband)[^\x00]{0,200}(?:get|read|query)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Modem/baseband version fingerprinting (exploit preparation reconnaissance)",
    },
    "icc_id_harvest": {
        "pattern": rb"(?:getSimSerialNumber|getIccId|getSubscriberId|getLine1Number)[^\x00]{0,200}(?:send|upload|store|log)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "SIM identifier harvesting and exfiltration (IMSI/ICCID/phone number theft)",
    },
}

SIM_TOOLKIT_SAFE_PATTERNS = {
    "telephony_permission_check": rb"(?:checkSelfPermission|requestPermissions)[^\x00]{0,200}(?:READ_PHONE_STATE|SEND_SMS)",
    "sms_verification_api": rb"(?:SmsRetrieverClient|SmsVerificationReceiver)[^\x00]{0,200}(?:startSmsRetriever|getHash)",
    "sim_state_check": rb"(?:getSimState|SIM_STATE_READY)[^\x00]{0,200}(?:if|switch|check)",
}


@tool("detect_sim_toolkit_ril_abuse", args_schema=DetectSimToolkitInput)
@standardize_tool_output
def detect_sim_toolkit_ril_abuse(apk_path: str) -> Dict[str, Any]:
    """Detect SIM Toolkit and RIL exploitation patterns. Finds STK command
    injection via APDU, USSD session interception, SMS OTP redirect via
    broadcast priority, RIL socket eavesdropping, modem fingerprinting,
    and SIM identifier harvesting.

    Maps to CWE-78 (Command Injection), CWE-319 (Cleartext Transmission),
    CWE-284 (Access Control), CWE-200 (Info Exposure).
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
    for name, info in SIM_TOOLKIT_VULN_PATTERNS.items():
        if re.search(info["pattern"], combined, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in SIM_TOOLKIT_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_telephony_check = any(s["pattern"] == "telephony_permission_check" for s in safe_patterns)
    has_sms_retriever = any(s["pattern"] == "sms_verification_api" for s in safe_patterns)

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
        "tool": "detect_sim_toolkit_ril_abuse",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_telephony_check": has_telephony_check,
        "has_sms_retriever": has_sms_retriever,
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

    if any(v["vulnerability"] == "stk_command_inject" for v in vulnerabilities):
        result["remediation"].append(
            "Never send raw APDU/envelope commands; use high-level TelephonyManager APIs with proper permissions"
        )
    if any(v["vulnerability"] == "sms_redirect" for v in vulnerabilities):
        result["remediation"].append(
            "Use SMS Retriever API for OTP verification; never intercept SMS broadcasts with high priority"
        )
    if any(v["vulnerability"] == "ril_socket_access" for v in vulnerabilities):
        result["remediation"].append(
            "Do not access RIL sockets directly; use Android telephony framework APIs"
        )
    if any(v["vulnerability"] == "icc_id_harvest" for v in vulnerabilities):
        result["remediation"].append(
            "Minimize SIM identifier collection; use advertising ID or instance ID instead"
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
    ArtifactRegistry.register("detect_sim_toolkit_ril_abuse", result)
    return result
