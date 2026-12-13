#!/usr/bin/env python3
"""
ADB Backup Extraction & NFC/HCE Payment Security (iter30 C90)
==============================================================

2 tools:
  - audit_adb_backup_extraction: Detect android:allowBackup=true,
    debuggable flag in production, missing BackupAgent encryption,
    backup transport cleartext, and auto-backup of sensitive data
    (SharedPreferences/databases) without exclusion rules.
  - detect_nfc_hce_payment_risks: Find Host Card Emulation (HCE)
    APDU data leakage, contactless payment replay patterns,
    NFC tag injection, unencrypted NFC data exchange, SE access
    without PIN verification, and tap-and-pay without authentication.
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
# ADB Backup Extraction Patterns
# ──────────────────────────────────────────────────────────────

BACKUP_MANIFEST_PATTERNS = {
    "allow_backup_true": {
        "pattern": rb"allowBackup[^>]*(?:true|0x[fF]*1)",
        "severity": "high",
        "cwe": "CWE-921",
        "description": "android:allowBackup=true allows ADB backup extraction of app data (credentials, tokens, databases)",
    },
    "debuggable_production": {
        "pattern": rb"debuggable[^>]*(?:true|0x[fF]*1)",
        "severity": "critical",
        "cwe": "CWE-489",
        "description": "android:debuggable=true in production allows ADB debugging, memory inspection, and data extraction",
    },
}

BACKUP_DEX_PATTERNS = {
    "backup_agent_no_encrypt": {
        "pattern": rb"(?:BackupAgent|BackupAgentHelper|BackupHelper)[^\\x00]{0,300}(?:onBackup|onRestore|performBackup)[^\\x00]{0,200}(?!encrypt|cipher|AES|SecretKey)",
        "severity": "high",
        "cwe": "CWE-311",
        "description": "BackupAgent without encryption (backed-up data transmitted/stored in cleartext)",
    },
    "auto_backup_sensitive": {
        "pattern": rb"(?:fullBackupContent|backup_rules|data_extraction_rules)[^\\x00]{0,300}(?:SharedPreferences|database|files|sharedpref)",
        "severity": "high",
        "cwe": "CWE-921",
        "description": "Auto-backup includes sensitive data directories (SharedPreferences/databases backed up without exclusion)",
    },
    "backup_transport_clear": {
        "pattern": rb"(?:BackupTransport|BackupManager|requestBackup)[^\\x00]{0,300}(?:http:|socket|stream|write|send)[^\\x00]{0,200}(?!https|TLS|SSL|encrypt)",
        "severity": "high",
        "cwe": "CWE-319",
        "description": "Backup transport without encryption (backup data sent over cleartext channel)",
    },
}

BACKUP_SAFE_PATTERNS = {
    "allow_backup_false": rb"allowBackup[^>]*(?:false|0x0+(?:0|\b))",
    "backup_exclusion_rules": rb"(?:fullBackupContent|data_extraction_rules)[^\\x00]{0,200}(?:exclude|doNotBackup|cloud-backup=\"false\")",
    "encrypted_backup": rb"(?:BackupAgent|BackupHelper)[^\\x00]{0,200}(?:encrypt|cipher|AES|SecretKey|KeyStore)",
}


class AuditBackupInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectNfcInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_adb_backup_extraction", args_schema=AuditBackupInput)
@standardize_tool_output
def audit_adb_backup_extraction(apk_path: str) -> Dict[str, Any]:
    """Audit ADB backup extraction vulnerabilities. Detects allowBackup=true,
    debuggable production builds, BackupAgent without encryption,
    auto-backup of sensitive directories, and cleartext backup transport.

    Maps to CWE-921 (Insecure Storage in Backup), CWE-489 (Active Debug),
    CWE-311 (Missing Encryption), CWE-319 (Cleartext Transmission).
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
                if name == "AndroidManifest.xml":
                    manifest_data = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    vulnerabilities: List[Dict[str, Any]] = []

    for name, info in BACKUP_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], manifest_data, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    for name, info in BACKUP_DEX_PATTERNS.items():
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
    if re.search(
        BACKUP_SAFE_PATTERNS["allow_backup_false"], manifest_data, re.DOTALL | re.IGNORECASE
    ):
        safe_patterns.append({"pattern": "allow_backup_false"})
    for name in ("backup_exclusion_rules", "encrypted_backup"):
        combined = manifest_data + dex_data
        if re.search(BACKUP_SAFE_PATTERNS[name], combined, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_backup_disabled = any(s["pattern"] == "allow_backup_false" for s in safe_patterns)
    has_exclusion_rules = any(s["pattern"] == "backup_exclusion_rules" for s in safe_patterns)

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
        "tool": "audit_adb_backup_extraction",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_backup_disabled": has_backup_disabled,
        "has_exclusion_rules": has_exclusion_rules,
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

    if any(v["vulnerability"] == "allow_backup_true" for v in vulnerabilities):
        result["remediation"].append(
            "Set android:allowBackup=false or define strict backup_rules.xml excluding sensitive data directories"
        )
    if any(v["vulnerability"] == "debuggable_production" for v in vulnerabilities):
        result["remediation"].append(
            "Remove android:debuggable=true from release builds; use BuildConfig.DEBUG for debug-only features"
        )
    if any(v["vulnerability"] == "backup_agent_no_encrypt" for v in vulnerabilities):
        result["remediation"].append(
            "Encrypt all BackupAgent data using Android Keystore-derived keys before backup/restore"
        )
    if any(v["vulnerability"] == "auto_backup_sensitive" for v in vulnerabilities):
        result["remediation"].append(
            "Add data_extraction_rules.xml to exclude SharedPreferences and databases from auto-backup"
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
    ArtifactRegistry.register("audit_adb_backup_extraction", result)
    return result


# ──────────────────────────────────────────────────────────────
# NFC / HCE Payment Security Patterns
# ──────────────────────────────────────────────────────────────

NFC_DEX_PATTERNS = {
    "hce_apdu_data_leak": {
        "pattern": rb"(?:HostApduService|processCommandApdu|HostNfcFService)[^\x00]{0,300}(?:getToken|credential|password|cardNumber|pan|cvv|expiry|track)",
        "severity": "critical",
        "cwe": "CWE-200",
        "description": "HCE APDU handler leaks sensitive payment data (card numbers/credentials exposed via NFC APDU responses)",
    },
    "contactless_replay": {
        "pattern": rb"(?:IsoDep|NfcA|NfcB|transceive)[^\x00]{0,300}(?:static|hardcoded|fixed|constant)[^\x00]{0,200}(?:apdu|command|response|nonce)",
        "severity": "critical",
        "cwe": "CWE-294",
        "description": "Contactless payment replay vulnerability (static APDU responses enable transaction replay attacks)",
    },
    "nfc_tag_injection": {
        "pattern": rb"(?:NdefMessage|NdefRecord|NfcAdapter)[^\x00]{0,300}(?:createUri|createMime|createExternal|TNF_)[^\x00]{0,200}(?:intent|startActivity|launch|open|url|uri)",
        "severity": "high",
        "cwe": "CWE-74",
        "description": "NFC tag content triggers actions without validation (malicious NFC tags can launch intents/URLs)",
    },
    "nfc_data_cleartext": {
        "pattern": rb"(?:NfcAdapter|transceive|IsoDep|NfcF)[^\x00]{0,300}(?:write|send|exchange|transmit)[^\x00]{0,200}(?!encrypt|cipher|AES|DES|MAC|CMAC)",
        "severity": "high",
        "cwe": "CWE-319",
        "description": "NFC data exchange without encryption (sensitive data transmitted in cleartext over NFC channel)",
    },
    "se_no_pin_verify": {
        "pattern": rb"(?:SecureElement|OMAPI|SEService|openLogicalChannel)[^\x00]{0,300}(?:transmit|selectApplet|openChannel)[^\x00]{0,200}(?!PIN|pin|verify|authenticate|biometric)",
        "severity": "high",
        "cwe": "CWE-306",
        "description": "Secure Element access without PIN/biometric verification (payment operations without user authentication)",
    },
    "tap_pay_no_auth": {
        "pattern": rb"(?:HostApduService|processCommandApdu|onDeactivated)[^\x00]{0,300}(?:pay|charge|debit|transfer|transaction)[^\x00]{0,200}(?!fingerprint|biometric|PIN|authenticate|confirm)",
        "severity": "critical",
        "cwe": "CWE-306",
        "description": "Tap-and-pay without authentication (contactless payments processed without user confirmation)",
    },
}

NFC_SAFE_PATTERNS = {
    "hce_authentication": rb"(?:HostApduService|processCommandApdu)[^\x00]{0,200}(?:authenticate|biometric|fingerprint|PIN|verify|confirm)",
    "nfc_encryption": rb"(?:transceive|IsoDep|NfcF)[^\x00]{0,200}(?:encrypt|AES|DES|MAC|CMAC|cipher|SecretKey)",
    "ndef_validation": rb"(?:NdefMessage|NdefRecord)[^\x00]{0,200}(?:validate|verify|check|whitelist|allowedUri|trustedDomain)",
}


@tool("detect_nfc_hce_payment_risks", args_schema=DetectNfcInput)
@standardize_tool_output
def detect_nfc_hce_payment_risks(apk_path: str) -> Dict[str, Any]:
    """Detect NFC and Host Card Emulation payment security risks. Finds
    HCE APDU data leakage, contactless payment replay, NFC tag injection,
    cleartext NFC data exchange, SE access without PIN, and tap-and-pay
    without authentication.

    Maps to CWE-200 (Info Exposure), CWE-294 (Authentication Bypass),
    CWE-74 (Injection), CWE-319 (Cleartext), CWE-306 (Missing Auth).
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
    for name, info in NFC_DEX_PATTERNS.items():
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
    for name, pattern in NFC_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_hce_auth = any(s["pattern"] == "hce_authentication" for s in safe_patterns)
    has_nfc_encryption = any(s["pattern"] == "nfc_encryption" for s in safe_patterns)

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
        "tool": "detect_nfc_hce_payment_risks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_hce_auth": has_hce_auth,
        "has_nfc_encryption": has_nfc_encryption,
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

    if any(v["vulnerability"] == "hce_apdu_data_leak" for v in vulnerabilities):
        result["remediation"].append(
            "Never return raw card data in APDU responses; use tokenized values and encrypt all HCE payment data"
        )
    if any(v["vulnerability"] == "contactless_replay" for v in vulnerabilities):
        result["remediation"].append(
            "Use dynamic APDU responses with transaction-specific nonces; never use static/hardcoded APDU data"
        )
    if any(v["vulnerability"] == "nfc_tag_injection" for v in vulnerabilities):
        result["remediation"].append(
            "Validate all NDEF message content before processing; whitelist allowed URI schemes and intent targets"
        )
    if any(v["vulnerability"] == "tap_pay_no_auth" for v in vulnerabilities):
        result["remediation"].append(
            "Require biometric/PIN authentication before processing contactless payment transactions"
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
    ArtifactRegistry.register("detect_nfc_hce_payment_risks", result)
    return result
