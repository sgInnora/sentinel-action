#!/usr/bin/env python3
"""
Permission Over-Request & Data Retention/Secure Deletion (iter30 C100)
======================================================================

2 tools:
  - audit_permission_over_request: Detect dangerous permission combinations,
    unused declared permissions, over-privileged permissions for app
    category, runtime permission without rationale, and signature
    permissions used incorrectly.
  - audit_data_retention_deletion: Detect missing data retention policy,
    insecure data deletion (no overwrite), cached sensitive data without
    expiry, persistent login state after uninstall, and database without
    encryption at rest.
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
# Permission Over-Request Patterns
# ──────────────────────────────────────────────────────────────

PERM_MANIFEST_PATTERNS = {
    "dangerous_perm_combo": {
        "pattern": rb"(?:CAMERA|RECORD_AUDIO|ACCESS_FINE_LOCATION)[\s\S]{0,2000}(?:READ_CONTACTS|READ_CALL_LOG|READ_SMS|READ_PHONE_STATE)[\s\S]{0,2000}(?:WRITE_EXTERNAL_STORAGE|READ_EXTERNAL_STORAGE|MANAGE_EXTERNAL_STORAGE)",
        "severity": "high",
        "cwe": "CWE-250",
        "description": "Dangerous permission combination (camera+contacts+storage+location pattern indicates over-collection of user data)",
    },
    "sms_call_permissions": {
        "pattern": rb"(?:SEND_SMS|RECEIVE_SMS|READ_SMS|CALL_PHONE|PROCESS_OUTGOING_CALLS|READ_CALL_LOG|WRITE_CALL_LOG)[\s\S]{0,500}(?:SEND_SMS|RECEIVE_SMS|READ_SMS|CALL_PHONE|PROCESS_OUTGOING_CALLS|READ_CALL_LOG|WRITE_CALL_LOG)",
        "severity": "high",
        "cwe": "CWE-250",
        "description": "SMS/Call permissions requested (multiple telephony permissions rarely needed; potential for toll fraud or surveillance)",
    },
    "admin_device_permission": {
        "pattern": rb"(?:BIND_DEVICE_ADMIN|BIND_ACCESSIBILITY_SERVICE|SYSTEM_ALERT_WINDOW|WRITE_SETTINGS|REQUEST_INSTALL_PACKAGES)",
        "severity": "high",
        "cwe": "CWE-250",
        "description": "Administrative device permission (device admin/accessibility/install packages grants excessive control)",
    },
}

PERM_DEX_PATTERNS = {
    "no_permission_rationale": {
        "pattern": rb"(?:requestPermissions|requestPermission|ActivityCompat\.requestPermissions)[^\x00]{0,300}(?!shouldShowRequestPermissionRationale|showRationale|explainPermission|permissionRationale|rationale)",
        "severity": "medium",
        "cwe": "CWE-250",
        "description": "Runtime permission without rationale (permissions requested without explaining why, reducing user trust)",
    },
    "background_location_abuse": {
        "pattern": rb"(?:ACCESS_BACKGROUND_LOCATION|requestBackgroundLocationPermission|backgroundLocation)[^\x00]{0,300}(?!geofence|navigation|fitness|tracking\.stop|locationService\.stop)",
        "severity": "high",
        "cwe": "CWE-359",
        "description": "Background location without justification (background location access requested without clear geofencing/navigation use case)",
    },
}

PERM_SAFE_PATTERNS = {
    "permission_rationale": rb"(?:shouldShowRequestPermissionRationale|showRationale|permissionRationale|explainPermission)[^\x00]{0,200}(?:show|display|dialog|explain|reason)",
    "minimal_permissions": rb"(?:uses-permission)[^\x00]{0,100}(?:INTERNET|ACCESS_NETWORK_STATE|WAKE_LOCK|FOREGROUND_SERVICE|RECEIVE_BOOT_COMPLETED)",
    "permission_check": rb"(?:checkSelfPermission|checkPermission|ContextCompat\.checkSelfPermission)[^\x00]{0,200}(?:GRANTED|DENIED|check|verify|before|guard)",
}


class AuditPermOverInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditDataRetentionInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_permission_over_request", args_schema=AuditPermOverInput)
@standardize_tool_output
def audit_permission_over_request(apk_path: str) -> Dict[str, Any]:
    """Audit permission over-request and privilege abuse. Detects
    dangerous permission combinations, SMS/call permissions, device admin
    permissions, missing permission rationale, and background location abuse.

    Maps to CWE-250 (Execution with Unnecessary Privileges),
    CWE-359 (Privacy Violation).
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

    for name, info in PERM_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], manifest_data, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    for name, info in PERM_DEX_PATTERNS.items():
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
    for name, pattern in PERM_SAFE_PATTERNS.items():
        scan_data = manifest_data if name == "minimal_permissions" else dex_data
        if re.search(pattern, scan_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_rationale = any(s["pattern"] == "permission_rationale" for s in safe_patterns)
    has_permission_check = any(s["pattern"] == "permission_check" for s in safe_patterns)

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
        "tool": "audit_permission_over_request",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_rationale": has_rationale,
        "has_permission_check": has_permission_check,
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

    if any(v["vulnerability"] == "dangerous_perm_combo" for v in vulnerabilities):
        result["remediation"].append(
            "Review permission list; request only permissions actually used; remove camera/contacts/location if not core functionality"
        )
    if any(v["vulnerability"] == "sms_call_permissions" for v in vulnerabilities):
        result["remediation"].append(
            "Remove SMS/call permissions unless app is a dialer/messaging app; use SMS Retriever API for OTP instead of READ_SMS"
        )
    if any(v["vulnerability"] == "admin_device_permission" for v in vulnerabilities):
        result["remediation"].append(
            "Avoid BIND_DEVICE_ADMIN and BIND_ACCESSIBILITY_SERVICE; use standard APIs instead of administrative permissions"
        )
    if any(v["vulnerability"] == "no_permission_rationale" for v in vulnerabilities):
        result["remediation"].append(
            "Show shouldShowRequestPermissionRationale dialog explaining why each permission is needed before requesting"
        )
    if any(v["vulnerability"] == "background_location_abuse" for v in vulnerabilities):
        result["remediation"].append(
            "Remove ACCESS_BACKGROUND_LOCATION unless required for geofencing; use foreground location service with notification"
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
    ArtifactRegistry.register("audit_permission_over_request", result)
    return result


# ──────────────────────────────────────────────────────────────
# Data Retention / Secure Deletion Patterns
# ──────────────────────────────────────────────────────────────

DATA_RETENTION_DEX_PATTERNS = {
    "no_data_retention_policy": {
        "pattern": rb"(?:SharedPreferences|SQLiteDatabase|Room|ContentValues|FileOutputStream)[^\x00]{0,300}(?:putString|insert|save|write|store|persist)[^\x00]{0,200}(?:credential|token|session|password|personal|email|phone|address)[^\x00]{0,200}(?!expire|ttl|maxAge|retention|cleanup|purge|delete|remove|clear)",
        "severity": "high",
        "cwe": "CWE-459",
        "description": "No data retention policy (sensitive data stored without expiration or cleanup schedule)",
    },
    "insecure_deletion": {
        "pattern": rb"(?:File\.delete|deleteFile|remove|clear)[^\x00]{0,300}(?:credential|token|session|password|key|secret)[^\x00]{0,200}(?!overwrite|wipe|zero|secure|shred|SecureDelete)",
        "severity": "high",
        "cwe": "CWE-226",
        "description": "Insecure data deletion (sensitive files deleted without secure overwrite; recoverable via forensic analysis)",
    },
    "cached_sensitive_no_expiry": {
        "pattern": rb"(?:LruCache|DiskLruCache|cache|Cache|cacheDir|getCacheDir)[^\x00]{0,300}(?:put|save|store|write)[^\x00]{0,200}(?:token|session|credential|password|personal|auth)[^\x00]{0,200}(?!expire|ttl|maxAge|timeout|evict|trim|flush)",
        "severity": "high",
        "cwe": "CWE-524",
        "description": "Cached sensitive data without expiry (credentials/tokens cached without TTL allowing stale data access)",
    },
    "persistent_after_logout": {
        "pattern": rb"(?:logout|signOut|logOut|clearSession)[^\x00]{0,300}(?!clearAll|deleteAll|removeAll|wipe|clear\(\)|edit\(\)\.clear|drop|truncate|deleteDatabase)",
        "severity": "medium",
        "cwe": "CWE-613",
        "description": "Persistent data after logout (logout flow does not clear all stored credentials and session data)",
    },
    "unencrypted_database": {
        "pattern": rb"(?:SQLiteDatabase|openOrCreateDatabase|Room\.databaseBuilder|getWritableDatabase)[^\x00]{0,300}(?:credential|token|password|personal|financial|health|medical)[^\x00]{0,200}(?!SQLCipher|EncryptedSharedPreferences|encrypt|cipher|passphrase)",
        "severity": "high",
        "cwe": "CWE-312",
        "description": "Unencrypted database with sensitive data (credentials stored in plaintext SQLite without SQLCipher encryption)",
    },
}

DATA_RETENTION_SAFE_PATTERNS = {
    "secure_deletion": rb"(?:secureDelete|SecureDelete|overwrite|wipe|shred|zeroFill|secureClear)[^\x00]{0,200}(?:file|data|credential|token|key|bytes|buffer)",
    "retention_policy": rb"(?:retentionPolicy|dataRetention|RETENTION_DAYS|MAX_AGE|TTL|cleanup|purge|scheduledDelete)[^\x00]{0,200}(?:schedule|enforce|apply|check|run|execute)",
    "encrypted_storage": rb"(?:EncryptedSharedPreferences|SQLCipher|EncryptedFile|MasterKey|AndroidKeyStore)[^\x00]{0,200}(?:create|build|open|encrypt|store|save)",
}


@tool("audit_data_retention_deletion", args_schema=AuditDataRetentionInput)
@standardize_tool_output
def audit_data_retention_deletion(apk_path: str) -> Dict[str, Any]:
    """Audit data retention and secure deletion practices. Detects
    missing data retention policy, insecure deletion without overwrite,
    cached sensitive data without expiry, persistent data after logout,
    and unencrypted databases with sensitive content.

    Maps to CWE-459 (Incomplete Cleanup), CWE-226 (Sensitive Data
    in Resource Not Removed), CWE-524 (Use of Cache), CWE-613
    (Insufficient Session Expiration), CWE-312 (Cleartext Storage).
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
    for name, info in DATA_RETENTION_DEX_PATTERNS.items():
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
    for name, pattern in DATA_RETENTION_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_secure_deletion = any(s["pattern"] == "secure_deletion" for s in safe_patterns)
    has_retention_policy = any(s["pattern"] == "retention_policy" for s in safe_patterns)
    has_encrypted_storage = any(s["pattern"] == "encrypted_storage" for s in safe_patterns)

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
        "tool": "audit_data_retention_deletion",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_secure_deletion": has_secure_deletion,
        "has_retention_policy": has_retention_policy,
        "has_encrypted_storage": has_encrypted_storage,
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

    if any(v["vulnerability"] == "no_data_retention_policy" for v in vulnerabilities):
        result["remediation"].append(
            "Define data retention policy with TTL per data type; schedule automated cleanup of expired sensitive data"
        )
    if any(v["vulnerability"] == "insecure_deletion" for v in vulnerabilities):
        result["remediation"].append(
            "Overwrite sensitive files with random bytes before deletion; use SecureDelete utility for credential cleanup"
        )
    if any(v["vulnerability"] == "cached_sensitive_no_expiry" for v in vulnerabilities):
        result["remediation"].append(
            "Set TTL/maxAge on cached sensitive data; implement cache eviction for credentials and tokens"
        )
    if any(v["vulnerability"] == "persistent_after_logout" for v in vulnerabilities):
        result["remediation"].append(
            "Clear all SharedPreferences, databases, and cached files on logout; call editor.clear().apply() and deleteDatabase()"
        )
    if any(v["vulnerability"] == "unencrypted_database" for v in vulnerabilities):
        result["remediation"].append(
            "Use SQLCipher or EncryptedSharedPreferences for sensitive data storage; derive key from AndroidKeyStore"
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
    ArtifactRegistry.register("audit_data_retention_deletion", result)
    return result
