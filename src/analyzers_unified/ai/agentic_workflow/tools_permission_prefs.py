#!/usr/bin/env python3
"""
Runtime Permission Abuse & SharedPreferences Security (iter30 C48)
===================================================================

2 tools:
  - analyze_runtime_permission_abuse: Detect dangerous permission combinations,
    abnormal request patterns, and privilege escalation chains.
  - audit_shared_preferences_security: Scan for sensitive data stored in
    SharedPreferences without encryption (MODE_WORLD_READABLE, plaintext secrets).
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
# Permission Abuse Patterns
# ──────────────────────────────────────────────────────────────

DANGEROUS_PERMISSIONS = {
    "CAMERA": {
        "pattern": rb"android\.permission\.CAMERA",
        "group": "camera",
        "risk": "surveillance",
    },
    "RECORD_AUDIO": {
        "pattern": rb"android\.permission\.RECORD_AUDIO",
        "group": "microphone",
        "risk": "surveillance",
    },
    "ACCESS_FINE_LOCATION": {
        "pattern": rb"android\.permission\.ACCESS_FINE_LOCATION",
        "group": "location",
        "risk": "tracking",
    },
    "ACCESS_COARSE_LOCATION": {
        "pattern": rb"android\.permission\.ACCESS_COARSE_LOCATION",
        "group": "location",
        "risk": "tracking",
    },
    "READ_CONTACTS": {
        "pattern": rb"android\.permission\.READ_CONTACTS",
        "group": "contacts",
        "risk": "data_theft",
    },
    "WRITE_CONTACTS": {
        "pattern": rb"android\.permission\.WRITE_CONTACTS",
        "group": "contacts",
        "risk": "data_manipulation",
    },
    "READ_SMS": {"pattern": rb"android\.permission\.READ_SMS", "group": "sms", "risk": "otp_theft"},
    "SEND_SMS": {
        "pattern": rb"android\.permission\.SEND_SMS",
        "group": "sms",
        "risk": "premium_sms",
    },
    "READ_CALL_LOG": {
        "pattern": rb"android\.permission\.READ_CALL_LOG",
        "group": "phone",
        "risk": "surveillance",
    },
    "READ_PHONE_STATE": {
        "pattern": rb"android\.permission\.READ_PHONE_STATE",
        "group": "phone",
        "risk": "fingerprinting",
    },
    "READ_EXTERNAL_STORAGE": {
        "pattern": rb"android\.permission\.READ_EXTERNAL_STORAGE",
        "group": "storage",
        "risk": "data_theft",
    },
    "WRITE_EXTERNAL_STORAGE": {
        "pattern": rb"android\.permission\.WRITE_EXTERNAL_STORAGE",
        "group": "storage",
        "risk": "data_manipulation",
    },
    "ACCESS_BACKGROUND_LOCATION": {
        "pattern": rb"android\.permission\.ACCESS_BACKGROUND_LOCATION",
        "group": "location",
        "risk": "persistent_tracking",
    },
    "BODY_SENSORS": {
        "pattern": rb"android\.permission\.BODY_SENSORS",
        "group": "sensors",
        "risk": "health_data",
    },
    "READ_CALENDAR": {
        "pattern": rb"android\.permission\.READ_CALENDAR",
        "group": "calendar",
        "risk": "data_theft",
    },
}

# Dangerous permission combinations (synergistic risk)
DANGEROUS_COMBOS = [
    {
        "perms": {"CAMERA", "RECORD_AUDIO"},
        "name": "av_surveillance",
        "severity": "critical",
        "description": "Audio+Video recording = full surveillance capability",
    },
    {
        "perms": {"ACCESS_FINE_LOCATION", "CAMERA"},
        "name": "location_photo",
        "severity": "high",
        "description": "Geotagged photo capture capability",
    },
    {
        "perms": {"READ_SMS", "SEND_SMS"},
        "name": "sms_full_access",
        "severity": "critical",
        "description": "Full SMS control = OTP interception + premium SMS",
    },
    {
        "perms": {"READ_CONTACTS", "SEND_SMS"},
        "name": "spam_vector",
        "severity": "high",
        "description": "Contact list + SMS sending = spam/phishing vector",
    },
    {
        "perms": {"ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION"},
        "name": "persistent_tracking",
        "severity": "critical",
        "description": "Continuous location tracking even when app is closed",
    },
    {
        "perms": {"READ_SMS", "READ_CALL_LOG", "READ_CONTACTS"},
        "name": "full_comms_access",
        "severity": "critical",
        "description": "Complete communications surveillance",
    },
    {
        "perms": {"CAMERA", "READ_EXTERNAL_STORAGE"},
        "name": "photo_exfil",
        "severity": "high",
        "description": "Camera + storage = photo capture and exfiltration",
    },
    {
        "perms": {"READ_PHONE_STATE", "ACCESS_FINE_LOCATION"},
        "name": "device_tracking",
        "severity": "high",
        "description": "Device fingerprinting + location = persistent tracking",
    },
]

# Permission request code patterns
PERMISSION_REQUEST_PATTERNS = {
    "request_at_launch": {
        "pattern": rb"onCreate[\s\S]{0,1000}requestPermissions",
        "severity": "medium",
        "description": "Permission requested at app launch (suspicious bulk request)",
    },
    "check_permission": {
        "pattern": rb"checkSelfPermission|checkPermission",
        "severity": "info",
        "description": "Permission check before use (good practice)",
    },
    "request_multiple": {
        "pattern": rb"requestPermissions\([^)]*new\s+String\s*\[\s*\]\s*\{[^}]*,[^}]*,",
        "severity": "medium",
        "description": "Multiple permissions requested simultaneously",
    },
    "should_show_rationale": {
        "pattern": rb"shouldShowRequestPermissionRationale",
        "severity": "info",
        "description": "Shows rationale to user (good practice)",
    },
    "permission_result": {
        "pattern": rb"onRequestPermissionsResult",
        "severity": "info",
        "description": "Handles permission result callback",
    },
}


class AnalyzePermissionInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditPrefsInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("analyze_runtime_permission_abuse", args_schema=AnalyzePermissionInput)
@standardize_tool_output
def analyze_runtime_permission_abuse(apk_path: str) -> Dict[str, Any]:
    """Analyze runtime permission request patterns for abuse indicators.
    Detects dangerous permission combinations (surveillance, tracking, data theft),
    bulk permission requests at launch, missing rationale display, and privilege
    escalation chains.

    Maps combinations to specific threat models (AV surveillance, persistent tracking,
    OTP interception, spam vector, etc.).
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

    combined = manifest_data + dex_data

    # Detect requested dangerous permissions
    permissions_found: List[Dict[str, Any]] = []
    perm_names: set = set()
    for name, info in DANGEROUS_PERMISSIONS.items():
        if re.search(info["pattern"], combined):
            permissions_found.append(
                {
                    "permission": name,
                    "group": info["group"],
                    "risk_type": info["risk"],
                }
            )
            perm_names.add(name)

    # Check dangerous combinations
    combos_triggered: List[Dict[str, Any]] = []
    for combo in DANGEROUS_COMBOS:
        if combo["perms"].issubset(perm_names):
            combos_triggered.append(
                {
                    "name": combo["name"],
                    "permissions": sorted(combo["perms"]),
                    "severity": combo["severity"],
                    "description": combo["description"],
                }
            )

    # Permission request patterns
    request_patterns: List[Dict[str, Any]] = []
    for name, info in PERMISSION_REQUEST_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            request_patterns.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "description": info["description"],
                }
            )

    # Check for good practices
    has_rationale = any(p["pattern"] == "should_show_rationale" for p in request_patterns)
    has_check = any(p["pattern"] == "check_permission" for p in request_patterns)
    requests_at_launch = any(p["pattern"] == "request_at_launch" for p in request_patterns)

    # Risk groups
    risk_groups = list({p["risk_type"] for p in permissions_found})

    # Risk assessment
    critical_combos = sum(1 for c in combos_triggered if c["severity"] == "critical")
    high_combos = sum(1 for c in combos_triggered if c["severity"] == "high")

    if critical_combos >= 2 or (critical_combos >= 1 and requests_at_launch):
        risk_level = "critical"
    elif critical_combos >= 1 or high_combos >= 2:
        risk_level = "high"
    elif high_combos >= 1 or len(permissions_found) >= 8:
        risk_level = "medium"
    elif permissions_found:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "analyze_runtime_permission_abuse",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "dangerous_permissions": permissions_found,
        "dangerous_combinations": combos_triggered,
        "request_patterns": request_patterns,
        "has_rationale_display": has_rationale,
        "has_permission_check": has_check,
        "requests_at_launch": requests_at_launch,
        "risk_groups": risk_groups,
        "remediation": [],
        "stats": {
            "dangerous_permissions": len(permissions_found),
            "dangerous_combos": len(combos_triggered),
            "critical_combos": critical_combos,
            "permission_groups": len({p["group"] for p in permissions_found}),
            "risk_types": len(risk_groups),
        },
    }

    if not has_rationale and permissions_found:
        result["remediation"].append(
            "Add shouldShowRequestPermissionRationale() to explain why permissions are needed"
        )
    if requests_at_launch:
        result["remediation"].append(
            "Avoid requesting all permissions at launch; request contextually when needed"
        )
    if combos_triggered:
        result["remediation"].append(
            "Review dangerous permission combinations; minimize to only what's necessary"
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
    ArtifactRegistry.register("analyze_runtime_permission_abuse", result)
    return result


# ──────────────────────────────────────────────────────────────
# SharedPreferences Security Patterns
# ──────────────────────────────────────────────────────────────

PREFS_ACCESS_PATTERNS = {
    "get_prefs": {
        "pattern": rb"getSharedPreferences\(|getDefaultSharedPreferences",
        "type": "access",
    },
    "prefs_edit": {"pattern": rb"\.edit\(\)|SharedPreferences\.Editor", "type": "write"},
    "prefs_commit": {"pattern": rb"\.commit\(\)|\.apply\(\)", "type": "commit"},
}

PREFS_INSECURE_PATTERNS = {
    "mode_world_readable": {
        "pattern": rb"MODE_WORLD_READABLE|Context\.MODE_WORLD_READABLE",
        "severity": "critical",
        "cwe": "CWE-276",
        "description": "SharedPreferences world-readable (deprecated, data accessible by all apps)",
    },
    "mode_world_writable": {
        "pattern": rb"MODE_WORLD_WRITABLE|Context\.MODE_WORLD_WRITABLE",
        "severity": "critical",
        "cwe": "CWE-276",
        "description": "SharedPreferences world-writable (deprecated, data modifiable by all apps)",
    },
    "password_in_prefs": {
        "pattern": rb"(?:putString|getString)\([^)]*(?:password|passwd|pwd|secret)[^)]*\)",
        "severity": "critical",
        "cwe": "CWE-312",
        "description": "Password/secret stored in plaintext SharedPreferences",
    },
    "token_in_prefs": {
        "pattern": rb"(?:putString|getString)\([^)]*(?:token|api[_-]?key|access[_-]?key|auth[_-]?key)[^)]*\)",
        "severity": "high",
        "cwe": "CWE-312",
        "description": "Auth token/API key stored in plaintext SharedPreferences",
    },
    "session_in_prefs": {
        "pattern": rb"(?:putString|getString)\([^)]*(?:session|cookie|jwt|refresh[_-]?token)[^)]*\)",
        "severity": "high",
        "cwe": "CWE-312",
        "description": "Session data stored in plaintext SharedPreferences",
    },
    "pin_in_prefs": {
        "pattern": rb"(?:putString|putInt|getString|getInt)\([^)]*(?:pin|passcode|biometric|fingerprint)[^)]*\)",
        "severity": "critical",
        "cwe": "CWE-312",
        "description": "PIN/passcode stored in SharedPreferences",
    },
    "pii_in_prefs": {
        "pattern": rb"(?:putString|getString)\([^)]*(?:email|phone|address|ssn|date.*birth)[^)]*\)",
        "severity": "medium",
        "cwe": "CWE-312",
        "description": "PII stored in plaintext SharedPreferences",
    },
}

PREFS_SECURE_PATTERNS = {
    "encrypted_prefs": {
        "pattern": rb"EncryptedSharedPreferences|MasterKey|MasterKeys",
        "type": "secure",
    },
    "android_keystore": {"pattern": rb"AndroidKeyStore|KeyGenParameterSpec", "type": "secure"},
    "tink_crypto": {"pattern": rb"com\.google\.crypto\.tink", "type": "secure"},
}


@tool("audit_shared_preferences_security", args_schema=AuditPrefsInput)
@standardize_tool_output
def audit_shared_preferences_security(apk_path: str) -> Dict[str, Any]:
    """Audit SharedPreferences usage for security vulnerabilities. Detects
    plaintext storage of passwords, tokens, PINs, and PII. Checks for deprecated
    MODE_WORLD_READABLE/WRITABLE and absence of EncryptedSharedPreferences.

    Maps to CWE-312 (Cleartext Storage) and CWE-276 (Incorrect Default Permissions).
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

    # Check SharedPreferences usage
    prefs_usage: List[Dict[str, Any]] = []
    has_prefs = False
    for name, info in PREFS_ACCESS_PATTERNS.items():
        matches = re.findall(info["pattern"], dex_data)
        if matches:
            has_prefs = True
            prefs_usage.append(
                {
                    "pattern": name,
                    "type": info["type"],
                    "count": len(matches),
                }
            )

    if not has_prefs:
        result = {
            "tool": "audit_shared_preferences_security",
            "apk_path": apk_path,
            "risk_level": "info",
            "has_shared_preferences": False,
            "prefs_usage": [],
            "insecure_patterns": [],
            "secure_alternatives": [],
            "stats": {"prefs_operations": 0, "insecure_patterns": 0},
            "summary": "No SharedPreferences usage detected",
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
        ArtifactRegistry.register("audit_shared_preferences_security", result)
        return result

    # Scan insecure patterns
    insecure_findings: List[Dict[str, Any]] = []
    for name, info in PREFS_INSECURE_PATTERNS.items():
        matches = re.findall(info["pattern"], dex_data)
        if matches:
            insecure_findings.append(
                {
                    "pattern": name,
                    "count": len(matches),
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    # Check for secure alternatives
    secure_findings: List[Dict[str, Any]] = []
    for name, info in PREFS_SECURE_PATTERNS.items():
        if re.search(info["pattern"], dex_data):
            secure_findings.append(
                {
                    "pattern": name,
                    "type": info["type"],
                }
            )

    uses_encrypted_prefs = any(s["pattern"] == "encrypted_prefs" for s in secure_findings)

    # Risk assessment
    critical_insecure = sum(1 for f in insecure_findings if f["severity"] == "critical")
    high_insecure = sum(1 for f in insecure_findings if f["severity"] == "high")

    if critical_insecure >= 2 or (critical_insecure >= 1 and not uses_encrypted_prefs):
        risk_level = "critical"
    elif critical_insecure >= 1 or high_insecure >= 2:
        risk_level = "high"
    elif high_insecure >= 1 or (insecure_findings and not uses_encrypted_prefs):
        risk_level = "medium"
    elif insecure_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_shared_preferences_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_shared_preferences": True,
        "uses_encrypted_prefs": uses_encrypted_prefs,
        "prefs_usage": prefs_usage,
        "insecure_patterns": insecure_findings,
        "secure_alternatives": secure_findings,
        "remediation": [],
        "stats": {
            "prefs_operations": sum(u["count"] for u in prefs_usage),
            "insecure_patterns": len(insecure_findings),
            "critical_patterns": critical_insecure,
            "secure_alternatives_found": len(secure_findings),
        },
    }

    if not uses_encrypted_prefs and insecure_findings:
        result["remediation"].append(
            "Migrate to EncryptedSharedPreferences (Jetpack Security) for sensitive data"
        )
    if any(
        f["pattern"] in ("mode_world_readable", "mode_world_writable") for f in insecure_findings
    ):
        result["remediation"].append(
            "Remove MODE_WORLD_READABLE/WRITABLE (deprecated since API 17); use MODE_PRIVATE"
        )
    if any(f["pattern"] == "password_in_prefs" for f in insecure_findings):
        result["remediation"].append(
            "Never store passwords in SharedPreferences; use Android Keystore + hash"
        )
    if any(f["pattern"] == "pin_in_prefs" for f in insecure_findings):
        result["remediation"].append(
            "Store PINs using bcrypt/argon2 hash in EncryptedSharedPreferences, not plaintext"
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
    ArtifactRegistry.register("audit_shared_preferences_security", result)
    return result
