#!/usr/bin/env python3
"""
Firmware/Verified Boot Security & App Cloning Detection (iter30 C103)
=====================================================================

2 tools:
  - audit_firmware_verified_boot: Detect missing verified boot checks,
    unlocked bootloader tolerance, disabled dm-verity, missing SafetyNet/
    Play Integrity attestation, and custom ROM indicators.
  - detect_app_cloning_risks: Detect vulnerability to app cloning/
    multi-instance attacks (Parallel Space, Dual App, Island), missing
    unique device binding, shared storage path manipulation, and
    unprotected account/session data in cloned environments.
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
# Firmware / Verified Boot Patterns
# ──────────────────────────────────────────────────────────────

FIRMWARE_DEX_PATTERNS = {
    "no_verified_boot_check": {
        "pattern": rb"(?:ro\.boot|ro\.secure|getprop|SystemProperties\.get)[^\x00]{0,300}(?:verifiedboot|verified_boot|dm-verity|avb|vbmeta)[^\x00]{0,200}(?!check|verify|enforce|validate|assert|require)",
        "severity": "high",
        "cwe": "CWE-693",
        "description": "No verified boot validation (app references boot properties but does not verify boot chain integrity; vulnerable to modified OS)",
    },
    "unlocked_bootloader_tolerance": {
        "pattern": rb"(?:bootloader|ro\.oem_unlock|ro\.debuggable|ro\.build\.type)[^\x00]{0,300}(?:unlock|userdebug|eng|1|true|open)[^\x00]{0,200}(?!reject|deny|block|abort|refuse|warn|alert)",
        "severity": "high",
        "cwe": "CWE-693",
        "description": "Unlocked bootloader tolerated (app runs on devices with unlocked bootloader; sensitive data exposed to physical attacks)",
    },
    "disabled_dm_verity": {
        "pattern": rb"(?:dm-verity|dm_verity|verity_mode|verify_mode)[^\x00]{0,300}(?:disable|off|false|skip|bypass|ignore)[^\x00]{0,200}(?!enable|enforcing|strict|on|true)",
        "severity": "high",
        "cwe": "CWE-345",
        "description": "dm-verity disabled or bypassed (disk-level integrity verification not enforced; system partitions can be modified without detection)",
    },
    "no_attestation": {
        "pattern": rb"(?:financial|payment|banking|wallet|crypto|sensitive|auth)[^\x00]{0,300}(?:login|transaction|transfer|verify|check)[^\x00]{0,200}(?!SafetyNet|PlayIntegrity|attestation|Integrity\.request|KeyAttestation|deviceAttest)",
        "severity": "medium",
        "cwe": "CWE-693",
        "description": "No device attestation for sensitive operations (financial/auth operations without SafetyNet/Play Integrity attestation; can run on compromised devices)",
    },
    "custom_rom_indicator": {
        "pattern": rb"(?:ro\.modversion|ro\.cm\.version|ro\.lineage|cyanogenmod|LineageOS|AOSP|custom_rom|modded)[^\x00]{0,300}(?:build|version|system|property)[^\x00]{0,200}(?!detect|block|reject|deny|warn)",
        "severity": "medium",
        "cwe": "CWE-693",
        "description": "Custom ROM indicators present (references to LineageOS/CyanogenMod/custom ROM properties without detection logic)",
    },
}

FIRMWARE_SAFE_PATTERNS = {
    "attestation_check": rb"(?:SafetyNet|PlayIntegrity|KeyAttestation|deviceAttest|Integrity\.request|IntegrityTokenProvider)[^\x00]{0,200}(?:attest|verify|check|request|validate|enforce)",
    "boot_state_check": rb"(?:ro\.boot\.verifiedbootstate|ro\.boot\.flash\.locked|ro\.oem_unlock_supported)[^\x00]{0,200}(?:green|locked|0|false|check|verify|enforce)",
    "hardware_attestation": rb"(?:KeyStore|setAttestationChallenge|KeyProperties\.PURPOSE|attestation|certificate\s*chain)[^\x00]{0,200}(?:generate|attest|verify|check|create)",
}


class AuditFirmwareInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectAppCloneInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_firmware_verified_boot", args_schema=AuditFirmwareInput)
@standardize_tool_output
def audit_firmware_verified_boot(apk_path: str) -> Dict[str, Any]:
    """Audit firmware and verified boot security. Detects missing verified
    boot checks, unlocked bootloader tolerance, disabled dm-verity,
    absent device attestation for sensitive operations, and custom ROM
    indicators without detection.

    Maps to CWE-693 (Protection Mechanism Failure),
    CWE-345 (Insufficient Verification of Data Authenticity).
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
    for name, info in FIRMWARE_DEX_PATTERNS.items():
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
    for name, pattern in FIRMWARE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_attestation = any(s["pattern"] == "attestation_check" for s in safe_patterns)
    has_boot_check = any(s["pattern"] == "boot_state_check" for s in safe_patterns)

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
        "tool": "audit_firmware_verified_boot",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_attestation": has_attestation,
        "has_boot_check": has_boot_check,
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

    if any(v["vulnerability"] == "no_verified_boot_check" for v in vulnerabilities):
        result["remediation"].append(
            "Check ro.boot.verifiedbootstate == 'green' before processing sensitive data; reject orange/red boot states"
        )
    if any(v["vulnerability"] == "unlocked_bootloader_tolerance" for v in vulnerabilities):
        result["remediation"].append(
            "Detect unlocked bootloader via ro.oem_unlock_supported and ro.boot.flash.locked; warn or block on unlocked devices"
        )
    if any(v["vulnerability"] == "disabled_dm_verity" for v in vulnerabilities):
        result["remediation"].append(
            "Verify dm-verity is enforcing via ro.boot.veritymode; do not store sensitive data on unverified partitions"
        )
    if any(v["vulnerability"] == "no_attestation" for v in vulnerabilities):
        result["remediation"].append(
            "Use Play Integrity API or SafetyNet Attestation for financial/auth operations; verify device integrity before transactions"
        )
    if any(v["vulnerability"] == "custom_rom_indicator" for v in vulnerabilities):
        result["remediation"].append(
            "Detect custom ROM properties (ro.modversion/ro.lineage); apply enhanced security measures or restrict sensitive features"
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
    ArtifactRegistry.register("audit_firmware_verified_boot", result)
    return result


# ──────────────────────────────────────────────────────────────
# App Cloning / Multi-Instance Detection Patterns
# ──────────────────────────────────────────────────────────────

APPCLONE_DEX_PATTERNS = {
    "no_clone_detection": {
        "pattern": rb"(?:getFilesDir|getDataDir|getApplicationInfo|dataDir|filesDir)[^\x00]{0,300}(?:path|absolutePath|toString|getPath)[^\x00]{0,200}(?!parallelSpace|dualApp|island|clone|multi|999|secondary|duplicate|check|verify|detect)",
        "severity": "high",
        "cwe": "CWE-384",
        "description": "No app cloning detection (data directory path not validated against clone environments; Parallel Space/Dual App can duplicate sessions)",
    },
    "shared_storage_vulnerable": {
        "pattern": rb"(?:getExternalStorage|Environment\.getExternal|MediaStore|Download|DCIM|Pictures)[^\x00]{0,300}(?:token|session|credential|auth|key|secret|account)[^\x00]{0,200}(?!private|internal|encrypted|cipher|keystore)",
        "severity": "high",
        "cwe": "CWE-922",
        "description": "Sensitive data in shared storage (tokens/credentials accessible from shared external storage; clone apps can read same paths)",
    },
    "no_device_binding": {
        "pattern": rb"(?:login|authenticate|session|token|generateToken|createSession)[^\x00]{0,300}(?:userId|username|password|credential|auth)[^\x00]{0,200}(?!deviceId|fingerprint|ANDROID_ID|hardware|uniqueDevice|binding|bound|device\.id)",
        "severity": "high",
        "cwe": "CWE-384",
        "description": "No unique device binding (authentication not bound to device identity; sessions can be replayed from cloned instances)",
    },
    "duplicate_account_risk": {
        "pattern": rb"(?:SharedPreferences|AccountManager|SQLiteDatabase)[^\x00]{0,300}(?:account|user|login|session|token)[^\x00]{0,200}(?:getString|get|query|load|read)[^\x00]{0,200}(?!uid|deviceId|instanceId|clone|duplicate|check)",
        "severity": "medium",
        "cwe": "CWE-288",
        "description": "Duplicate account risk in cloned environments (account data readable from cloned app without re-authentication)",
    },
    "unprotected_process_name": {
        "pattern": rb"(?:getProcessName|getPackageName|applicationId)[^\x00]{0,300}(?:process|package|application)[^\x00]{0,200}(?!validate|verify|check|compare|match|expected|original|primary)",
        "severity": "medium",
        "cwe": "CWE-346",
        "description": "Unprotected process name (process/package name not validated; clone environments may modify process identity)",
    },
}

APPCLONE_SAFE_PATTERNS = {
    "clone_detection": rb"(?:parallelSpace|dualApp|island|cloneApp|multiInstance|virtualApp|999Apps|LBE|com\.lbe)[^\x00]{0,200}(?:detect|check|block|reject|warn|isCloned|isMultiApp)",
    "device_binding": rb"(?:deviceId|ANDROID_ID|fingerprint|hardwareId|uniqueDevice|deviceBinding|Settings\.Secure)[^\x00]{0,200}(?:bind|associate|link|register|verify|check)",
    "path_validation": rb"(?:getDataDir|getFilesDir|dataDir)[^\x00]{0,200}(?:startsWith|contains|equals|match|validate|verify|check|expected|canonical)",
}


@tool("detect_app_cloning_firmware", args_schema=DetectAppCloneInput)
@standardize_tool_output
def detect_app_cloning_firmware(apk_path: str) -> Dict[str, Any]:
    """Detect app cloning and multi-instance vulnerabilities. Finds
    missing clone detection, shared storage exposure to clones, absent
    device binding, duplicate account risks, and unprotected process
    identity in cloned environments.

    Maps to CWE-384 (Session Fixation), CWE-922 (Insecure Storage of
    Sensitive Information), CWE-288 (Authentication Bypass Using
    Alternate Path), CWE-346 (Origin Validation Error).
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
    for name, info in APPCLONE_DEX_PATTERNS.items():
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
    for name, pattern in APPCLONE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_clone_detection = any(s["pattern"] == "clone_detection" for s in safe_patterns)
    has_device_binding = any(s["pattern"] == "device_binding" for s in safe_patterns)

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
        "tool": "detect_app_cloning_risks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_clone_detection": has_clone_detection,
        "has_device_binding": has_device_binding,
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

    if any(v["vulnerability"] == "no_clone_detection" for v in vulnerabilities):
        result["remediation"].append(
            "Check data directory path for clone indicators (/parallel/, /999/, /dual/); block or warn when running in cloned environment"
        )
    if any(v["vulnerability"] == "shared_storage_vulnerable" for v in vulnerabilities):
        result["remediation"].append(
            "Never store sensitive data in external/shared storage; use app-private encrypted storage with device-bound keys"
        )
    if any(v["vulnerability"] == "no_device_binding" for v in vulnerabilities):
        result["remediation"].append(
            "Bind sessions to device identity (ANDROID_ID/hardware fingerprint); invalidate tokens when device binding changes"
        )
    if any(v["vulnerability"] == "duplicate_account_risk" for v in vulnerabilities):
        result["remediation"].append(
            "Require re-authentication when app instance changes; use device attestation to prevent session cloning"
        )
    if any(v["vulnerability"] == "unprotected_process_name" for v in vulnerabilities):
        result["remediation"].append(
            "Validate package name matches expected value; detect process name modifications by clone environments"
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
    ArtifactRegistry.register("detect_app_cloning_risks", result)
    return result
