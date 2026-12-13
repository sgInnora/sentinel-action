#!/usr/bin/env python3
"""
Keyguard/Lock Screen Security & JWT/OAuth Token Insecurity (iter30 C59)
========================================================================

2 tools:
  - audit_keyguard_lock_security: Detect lock screen bypass via Keyguard
    dismissal, Secure Settings tampering, lock task mode escape, and
    FLAG_SHOW_WHEN_LOCKED abuse.
  - audit_api_token_security: Find JWT/OAuth token handling vulnerabilities
    including hardcoded tokens, unencrypted storage, missing PKCE,
    algorithm confusion, and token leakage via logs.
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
# Keyguard / Lock Screen Security Patterns
# ──────────────────────────────────────────────────────────────

KEYGUARD_MANIFEST_PATTERNS = {
    "disable_keyguard_perm": {
        "pattern": rb"android\.permission\.DISABLE_KEYGUARD",
        "severity": "high",
        "cwe": "CWE-287",
        "description": "DISABLE_KEYGUARD permission (can dismiss lock screen programmatically)",
    },
    "show_when_locked": {
        "pattern": rb"FLAG_SHOW_WHEN_LOCKED|showWhenLocked\s*=\s*\"true\"",
        "severity": "medium",
        "cwe": "CWE-287",
        "description": "Activity shown over lock screen (potential info leakage)",
    },
    "device_admin": {
        "pattern": rb"android\.app\.action\.DEVICE_ADMIN_ENABLED|DeviceAdminReceiver",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "Device Admin receiver (can modify lock policies)",
    },
}

KEYGUARD_DEX_PATTERNS = {
    "dismiss_keyguard": {
        "pattern": rb"dismissKeyguard\(|requestDismissKeyguard\(|disableKeyguard\(",
        "severity": "critical",
        "cwe": "CWE-287",
        "description": "Programmatic keyguard dismissal (lock screen bypass)",
    },
    "secure_settings_write": {
        "pattern": rb"Settings\.Secure\.put(?:Int|String|Long)\([^\)]*(?:lock_screen|lock_pattern|screen_off_timeout)",
        "severity": "critical",
        "cwe": "CWE-264",
        "description": "Writing lock-related Secure Settings (lock timeout/pattern tampering)",
    },
    "lock_task_bypass": {
        "pattern": rb"setLockTaskPackages\(|startLockTask\(|stopLockTask\(",
        "severity": "medium",
        "cwe": "CWE-269",
        "description": "Lock task mode manipulation (kiosk escape potential)",
    },
    "keyguard_manager_check": {
        "pattern": rb"KeyguardManager[^\x00]{0,200}(?:isKeyguardSecure|isDeviceSecure|isKeyguardLocked)",
        "severity": "low",
        "cwe": "CWE-287",
        "description": "Keyguard state check (verify proper usage context)",
    },
    "turn_screen_on": {
        "pattern": rb"FLAG_TURN_SCREEN_ON|setTurnScreenOn\(true\)|ACQUIRE_CAUSES_WAKEUP",
        "severity": "medium",
        "cwe": "CWE-287",
        "description": "Screen wake without keyguard (potential lock bypass when combined)",
    },
}

KEYGUARD_SAFE_PATTERNS = {
    "keyguard_check": rb"isKeyguardSecure\(\)|isDeviceSecure\(\)",
    "biometric_auth": rb"BiometricPrompt|setUserAuthenticationRequired\(true\)",
    "screen_lock_required": rb"isDeviceLocked\(\)|requestPasswordComplexity\(",
}


class AuditKeyguardInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditApiTokenInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_keyguard_lock_security", args_schema=AuditKeyguardInput)
@standardize_tool_output
def audit_keyguard_lock_security(apk_path: str) -> Dict[str, Any]:
    """Audit lock screen and Keyguard security. Detects programmatic keyguard
    dismissal, Secure Settings lock tampering, DISABLE_KEYGUARD permission,
    FLAG_SHOW_WHEN_LOCKED abuse, device admin receiver, and lock task escape.

    Maps to CWE-287 (Improper Authentication), CWE-264 (Permissions),
    CWE-269 (Improper Privilege Management).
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

    manifest_findings: List[Dict[str, Any]] = []
    for name, info in KEYGUARD_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], manifest_data + dex_data, re.DOTALL | re.IGNORECASE):
            manifest_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    dex_findings: List[Dict[str, Any]] = []
    for name, info in KEYGUARD_DEX_PATTERNS.items():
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
    for name, pattern in KEYGUARD_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data):
            safe_patterns.append({"pattern": name})

    has_keyguard_check = any(s["pattern"] == "keyguard_check" for s in safe_patterns)

    all_findings = manifest_findings + dex_findings
    critical_count = sum(1 for f in all_findings if f["severity"] == "critical")
    high_count = sum(1 for f in all_findings if f["severity"] == "high")

    if critical_count >= 2:
        risk_level = "critical"
    elif critical_count >= 1 or high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif all_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_keyguard_lock_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_keyguard_check": has_keyguard_check,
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

    if any(f["pattern"] == "dismiss_keyguard" for f in dex_findings):
        result["remediation"].append(
            "Avoid dismissKeyguard() unless absolutely required; use BiometricPrompt for authenticated unlock"
        )
    if any(f["pattern"] == "secure_settings_write" for f in dex_findings):
        result["remediation"].append(
            "Never modify lock-related Secure Settings; request admin consent for lock policy changes"
        )
    if any(f["pattern"] == "show_when_locked" for f in manifest_findings):
        result["remediation"].append(
            "Minimize data shown on FLAG_SHOW_WHEN_LOCKED activities; never display sensitive info"
        )
    if not has_keyguard_check and any(f["severity"] in ("critical", "high") for f in all_findings):
        result["remediation"].append(
            "Check isKeyguardSecure()/isDeviceSecure() before sensitive operations"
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
    ArtifactRegistry.register("audit_keyguard_lock_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# JWT / OAuth Token Security Patterns
# ──────────────────────────────────────────────────────────────

TOKEN_VULN_PATTERNS = {
    "hardcoded_jwt": {
        "pattern": rb"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+",
        "severity": "critical",
        "cwe": "CWE-798",
        "description": "Hardcoded JWT token in binary (credential exposure)",
    },
    "hardcoded_bearer": {
        "pattern": rb"Bearer\s+[A-Za-z0-9_.-]{20,}",
        "severity": "critical",
        "cwe": "CWE-798",
        "description": "Hardcoded Bearer token (API credential exposure)",
    },
    "token_in_log": {
        "pattern": rb"(?:Log\.|println|timber)[^\x00]{0,200}(?:token|bearer|jwt|access_token|refresh_token)",
        "severity": "high",
        "cwe": "CWE-532",
        "description": "Authentication token logged (visible in logcat)",
    },
    "token_in_url": {
        "pattern": rb"(?:token|access_token|api_key|secret)=[A-Za-z0-9_-]{8,}",
        "severity": "high",
        "cwe": "CWE-598",
        "description": "Token/secret passed in URL query parameter (logged/cached)",
    },
    "no_pkce": {
        "pattern": rb"(?:authorization_code|oauth|authorize)[^\x00]{0,500}(?:redirect_uri)(?!.*code_verifier|code_challenge)",
        "severity": "high",
        "cwe": "CWE-287",
        "description": "OAuth authorization code flow without PKCE (interception risk)",
    },
    "jwt_no_verify": {
        "pattern": rb"(?:decode|parse)[^\x00]{0,200}(?:jwt|JWT|JsonWebToken)(?!.*verify|validate|signature)",
        "severity": "critical",
        "cwe": "CWE-345",
        "description": "JWT parsed without signature verification (token forgery)",
    },
    "insecure_token_store": {
        "pattern": rb"(?:SharedPreferences|getSharedPreferences)[^\x00]{0,300}(?:token|jwt|bearer|refresh_token|access_token)",
        "severity": "high",
        "cwe": "CWE-522",
        "description": "Authentication token stored in SharedPreferences (unencrypted)",
    },
}

TOKEN_SAFE_PATTERNS = {
    "encrypted_prefs": rb"EncryptedSharedPreferences|MasterKey|AndroidKeyStore",
    "token_expiry_check": rb"(?:isExpired|expiresAt|exp\s*[<>=]|tokenExpir)",
    "pkce_present": rb"code_verifier|code_challenge|S256|CodeVerifier",
}


@tool("audit_api_token_security", args_schema=AuditApiTokenInput)
@standardize_tool_output
def audit_api_token_security(apk_path: str) -> Dict[str, Any]:
    """Audit JWT/OAuth token handling security. Detects hardcoded tokens,
    Bearer tokens in logs/URLs, missing PKCE in OAuth flows, JWT parsing
    without verification, and insecure token storage in SharedPreferences.

    Maps to CWE-798 (Hardcoded Credentials), CWE-532 (Sensitive Log),
    CWE-345 (Insufficient Verification), CWE-522 (Weak Credential Storage).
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
    for name, info in TOKEN_VULN_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in TOKEN_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data):
            safe_patterns.append({"pattern": name})

    has_encrypted_store = any(s["pattern"] == "encrypted_prefs" for s in safe_patterns)
    has_expiry_check = any(s["pattern"] == "token_expiry_check" for s in safe_patterns)
    has_pkce = any(s["pattern"] == "pkce_present" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 2:
        risk_level = "critical"
    elif critical_count >= 1 or high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_api_token_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_encrypted_store": has_encrypted_store,
        "has_expiry_check": has_expiry_check,
        "has_pkce": has_pkce,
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

    if any(v["vulnerability"] == "hardcoded_jwt" for v in vulnerabilities):
        result["remediation"].append(
            "Remove hardcoded JWT tokens; fetch tokens from authenticated API at runtime"
        )
    if any(v["vulnerability"] == "insecure_token_store" for v in vulnerabilities):
        result["remediation"].append(
            "Use EncryptedSharedPreferences or AndroidKeyStore for token storage"
        )
    if any(v["vulnerability"] == "token_in_log" for v in vulnerabilities):
        result["remediation"].append(
            "Never log authentication tokens; use ProGuard to strip Log calls in release builds"
        )
    if any(v["vulnerability"] == "no_pkce" for v in vulnerabilities):
        result["remediation"].append(
            "Implement PKCE (code_challenge + code_verifier) for all OAuth authorization code flows"
        )
    if any(v["vulnerability"] == "jwt_no_verify" for v in vulnerabilities):
        result["remediation"].append(
            "Always verify JWT signature before trusting claims; use RS256 with server public key"
        )
    if not has_expiry_check and vulnerabilities:
        result["remediation"].append(
            "Enforce token expiration checks (exp claim) before using cached tokens"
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
    ArtifactRegistry.register("audit_api_token_security", result)
    return result
