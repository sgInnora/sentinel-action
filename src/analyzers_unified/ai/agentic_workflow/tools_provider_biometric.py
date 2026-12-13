#!/usr/bin/env python3
"""
Content Provider Security & Biometric Authentication Bypass (iter30 C56)
=========================================================================

2 tools:
  - audit_content_provider_security: Detect insecure Content Provider
    configurations including exported providers without permissions,
    SQL injection via projection/selection, path traversal in
    openFile(), and grant-uri-permission misuse.
  - detect_biometric_bypass: Find biometric authentication bypass
    vulnerabilities including CryptoObject-less authentication,
    fallback to weak credentials, missing setDeviceCredentialAllowed
    controls, and BiometricPrompt misconfiguration.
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
# Content Provider Security Patterns
# ──────────────────────────────────────────────────────────────

PROVIDER_MANIFEST_PATTERNS = {
    "exported_no_permission": {
        "pattern": rb'<provider[^>]*android:exported\s*=\s*"true"(?!.*(?:readPermission|writePermission|permission))',
        "severity": "critical",
        "cwe": "CWE-926",
        "description": "Exported Content Provider without read/write permissions",
    },
    "grant_uri_all": {
        "pattern": rb'<grant-uri-permission[^>]*android:path\s*=\s*"/"',
        "severity": "critical",
        "cwe": "CWE-926",
        "description": "Grant URI permission on root path (exposes all provider data)",
    },
    "grant_uri_prefix": {
        "pattern": rb"<grant-uri-permission[^>]*android:pathPrefix",
        "severity": "medium",
        "cwe": "CWE-926",
        "description": "Grant URI permission with pathPrefix (broad access scope)",
    },
    "exported_provider": {
        "pattern": rb'<provider[^>]*android:exported\s*=\s*"true"',
        "severity": "medium",
        "cwe": "CWE-926",
        "description": "Content Provider exported (accessible by other apps)",
    },
}

PROVIDER_DEX_PATTERNS = {
    "query_injection": {
        "pattern": rb"query\([^)]*\+|query\([^)]*String\.format|query\([^)]*concat",
        "severity": "critical",
        "cwe": "CWE-89",
        "description": "SQL injection in Content Provider query (concatenated selection)",
    },
    "openfile_traversal": {
        "pattern": rb"openFile\([^\x00]{0,300}(?:getPath|getLastPathSegment)[^\x00]{0,200}(?:File|FileInputStream)(?!.*canonical)",
        "severity": "critical",
        "cwe": "CWE-22",
        "description": "Path traversal in Content Provider openFile() (no canonicalization)",
    },
    "insert_no_validate": {
        "pattern": rb"ContentProvider[^\x00]{0,300}insert\([^\x00]{0,200}ContentValues(?!.*validate|sanitize|check)",
        "severity": "high",
        "cwe": "CWE-20",
        "description": "Content Provider insert without input validation",
    },
    "cursor_sensitive_data": {
        "pattern": rb"(?:MatrixCursor|Cursor)[^\x00]{0,300}(?:password|token|secret|key|ssn)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Sensitive data exposed via Content Provider cursor",
    },
    "file_provider_broad": {
        "pattern": rb'FileProvider[^\x00]{0,300}(?:external-path|root-path)[^\x00]{0,100}path\s*=\s*"[./]"',
        "severity": "high",
        "cwe": "CWE-200",
        "description": "FileProvider with broad root/external path access",
    },
}


class AuditProviderInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectBiometricInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_content_provider_biometric", args_schema=AuditProviderInput)
@standardize_tool_output
def audit_content_provider_biometric(apk_path: str) -> Dict[str, Any]:
    """Audit Content Provider security configurations. Detects exported
    providers without permissions, SQL injection via query concatenation,
    path traversal in openFile(), grant-uri-permission misuse, sensitive
    data exposure via cursors, and broad FileProvider access.

    Maps to CWE-926 (Improper Export), CWE-89 (SQL Injection),
    CWE-22 (Path Traversal), CWE-200 (Info Exposure).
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

    # Manifest patterns
    manifest_findings: List[Dict[str, Any]] = []
    for name, info in PROVIDER_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], manifest_data, re.DOTALL | re.IGNORECASE):
            manifest_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    # DEX patterns
    dex_findings: List[Dict[str, Any]] = []
    for name, info in PROVIDER_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            dex_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    has_provider = bool(re.search(rb"<provider", manifest_data, re.IGNORECASE))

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
        "tool": "audit_content_provider_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_provider": has_provider,
        "manifest_findings": manifest_findings,
        "dex_findings": dex_findings,
        "remediation": [],
        "stats": {
            "manifest_findings": len(manifest_findings),
            "dex_findings": len(dex_findings),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(f["pattern"] == "exported_no_permission" for f in manifest_findings):
        result["remediation"].append(
            "Add readPermission/writePermission to exported Content Providers or set android:exported='false'"
        )
    if any(f["pattern"] == "query_injection" for f in dex_findings):
        result["remediation"].append(
            "Use parameterized queries with selectionArgs; never concatenate user input in SQL"
        )
    if any(f["pattern"] == "openfile_traversal" for f in dex_findings):
        result["remediation"].append(
            "Validate file paths with getCanonicalPath() in openFile(); reject paths containing '..'"
        )
    if any(f["pattern"] == "grant_uri_all" for f in manifest_findings):
        result["remediation"].append(
            "Restrict grant-uri-permission to specific paths; never grant root '/' access"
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
    ArtifactRegistry.register("audit_content_provider_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# Biometric Authentication Bypass Patterns
# ──────────────────────────────────────────────────────────────

BIOMETRIC_USAGE_PATTERNS = {
    "biometric_prompt": {
        "pattern": rb"BiometricPrompt|BiometricManager|FingerprintManager",
        "type": "usage",
    },
    "fingerprint_deprecated": {
        "pattern": rb"FingerprintManager(?!.*BiometricPrompt)",
        "type": "deprecated",
    },
}

BIOMETRIC_VULN_PATTERNS = {
    "no_crypto_object": {
        "pattern": rb"BiometricPrompt\.authenticate\(\s*[^,]*\s*\)(?!.*CryptoObject)",
        "severity": "critical",
        "cwe": "CWE-287",
        "description": "BiometricPrompt.authenticate() without CryptoObject (bypass via Frida trivial)",
    },
    "callback_only_auth": {
        "pattern": rb"onAuthenticationSucceeded[^\x00]{0,300}(?!.*decrypt|cipher|CryptoObject|SecretKey)",
        "severity": "high",
        "cwe": "CWE-287",
        "description": "Biometric success callback without crypto validation (result-only check)",
    },
    "device_credential_fallback": {
        "pattern": rb"setDeviceCredentialAllowed\(true\)|setAllowedAuthenticators[^\x00]{0,100}DEVICE_CREDENTIAL",
        "severity": "medium",
        "cwe": "CWE-287",
        "description": "Biometric fallback to device credential (PIN/pattern may be weak)",
    },
    "weak_pin_fallback": {
        "pattern": rb"(?:KeyguardManager|setDeviceCredentialAllowed)[^\x00]{0,300}(?:isDeviceSecure|isKeyguardSecure)",
        "severity": "medium",
        "cwe": "CWE-521",
        "description": "Device lock check without biometric enforcement (accepts any lock method)",
    },
    "biometric_boolean_check": {
        "pattern": rb"(?:isAuthenticated|authSuccess|biometricResult)\s*=\s*true",
        "severity": "critical",
        "cwe": "CWE-287",
        "description": "Boolean flag for auth state (trivially bypassable via hooking)",
    },
    "fingerprint_deprecated_usage": {
        "pattern": rb"FingerprintManagerCompat|FingerprintManager\.authenticate",
        "severity": "medium",
        "cwe": "CWE-287",
        "description": "Deprecated FingerprintManager (lacks BiometricPrompt security features)",
    },
}

BIOMETRIC_SAFE_PATTERNS = {
    "crypto_object": rb"CryptoObject|BiometricPrompt\.CryptoObject",
    "keystore_bound": rb"setUserAuthenticationRequired\(true\)|setInvalidatedByBiometricEnrollment",
    "strong_biometric": rb"BIOMETRIC_STRONG|BiometricManager\.BIOMETRIC_STRONG",
}


@tool("detect_biometric_bypass", args_schema=DetectBiometricInput)
@standardize_tool_output
def detect_biometric_bypass(apk_path: str) -> Dict[str, Any]:
    """Detect biometric authentication bypass vulnerabilities. Finds
    CryptoObject-less authentication, boolean flag auth state, callback-only
    validation, deprecated FingerprintManager usage, weak credential fallback,
    and missing KeyStore-bound biometric keys.

    Maps to CWE-287 (Improper Authentication), CWE-521 (Weak Password).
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

    # Biometric usage detection
    has_biometric = False
    uses_deprecated = False
    for name, info in BIOMETRIC_USAGE_PATTERNS.items():
        if re.search(info["pattern"], dex_data):
            has_biometric = True
            if info["type"] == "deprecated":
                uses_deprecated = True

    if not has_biometric:
        result = {
            "tool": "detect_biometric_bypass",
            "apk_path": apk_path,
            "risk_level": "info",
            "has_biometric": False,
            "vulnerabilities": [],
            "safe_patterns": [],
            "stats": {"vulnerabilities": 0, "safe_patterns": 0},
            "summary": "No biometric authentication detected",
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
        ArtifactRegistry.register("detect_biometric_bypass", result)
        return result

    # Vulnerability scan
    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in BIOMETRIC_VULN_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    # Safe patterns
    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in BIOMETRIC_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data):
            safe_patterns.append({"pattern": name})

    has_crypto_object = any(s["pattern"] == "crypto_object" for s in safe_patterns)
    has_keystore_bound = any(s["pattern"] == "keystore_bound" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2 or (high_count >= 1 and not has_crypto_object):
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_biometric_bypass",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_biometric": True,
        "uses_deprecated_api": uses_deprecated,
        "has_crypto_object": has_crypto_object,
        "has_keystore_bound": has_keystore_bound,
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

    if not has_crypto_object:
        result["remediation"].append(
            "Use CryptoObject with BiometricPrompt.authenticate() to bind auth to cryptographic operation"
        )
    if any(v["vulnerability"] == "biometric_boolean_check" for v in vulnerabilities):
        result["remediation"].append(
            "Never use boolean flags for auth state; bind authentication to KeyStore-backed crypto operations"
        )
    if uses_deprecated:
        result["remediation"].append(
            "Migrate from FingerprintManager to BiometricPrompt API (added in API 28)"
        )
    if not has_keystore_bound:
        result["remediation"].append(
            "Use setUserAuthenticationRequired(true) on KeyStore keys to require biometric unlock"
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
    ArtifactRegistry.register("detect_biometric_bypass", result)
    return result
