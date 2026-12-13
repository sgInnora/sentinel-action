#!/usr/bin/env python3
"""
Android Security Audit Tools (iter30 Cycle 6)
===============================================

2 tools:
  - detect_accessibility_abuse: AccessibilityService abuse pattern detection
  - audit_biometric_implementation: Android BiometricPrompt/KeyStore security audit

Builds on existing tools:
  - analyze_manifest → component declarations
  - detect_evasion_techniques → basic accessibility_abuse indicator
  - analyze_account_security → authentication analysis
"""

import json
import logging
import os
import re
import zipfile
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# Backend integration: APK analyzer + security rules engine (Batch2)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_APK_ANALYZER = True
except ImportError:
    _HAS_APK_ANALYZER = False

try:
    from src.analyzers_unified.core.security_rules import SecurityRulesEngine

    _HAS_SECURITY_RULES = True
except ImportError:
    _HAS_SECURITY_RULES = False

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


# =========================================================================
# Tool A: detect_accessibility_abuse
# =========================================================================

# AccessibilityService abuse patterns
_A11Y_ABUSE_PATTERNS: Dict[str, Dict[str, Any]] = {
    "screen_capture": {
        "indicators": [
            b"getWindowRoot",
            b"takeScreenshot",
            b"AccessibilityNodeInfo",
            b"getSource",
        ],
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Screen content capture via AccessibilityService — can steal credentials",
    },
    "auto_click": {
        "indicators": [
            b"performAction",
            b"ACTION_CLICK",
            b"ACTION_SCROLL",
            b"performGlobalAction",
        ],
        "severity": "high",
        "cwe": "CWE-862",
        "description": "Automated UI interaction — can perform unauthorized transactions",
    },
    "keylogging": {
        "indicators": [
            b"onAccessibilityEvent",
            b"TYPE_VIEW_TEXT_CHANGED",
            b"TYPE_VIEW_FOCUSED",
            b"getText",
            b"getContentDescription",
        ],
        "severity": "critical",
        "cwe": "CWE-522",
        "description": "Keylogging via text change events — captures user input",
    },
    "overlay_attack": {
        "indicators": [
            b"TYPE_WINDOW_STATE_CHANGED",
            b"getActiveWindow",
            b"getRootInActiveWindow",
            b"SYSTEM_ALERT_WINDOW",
        ],
        "severity": "high",
        "cwe": "CWE-1021",
        "description": "Window overlay attack detection — phishing via fake UI",
    },
    "package_monitoring": {
        "indicators": [
            b"getPackageName",
            b"TYPE_WINDOW_STATE_CHANGED",
            b"packageNames",
        ],
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "App usage monitoring — tracks which apps are opened",
    },
    "notification_sniffing": {
        "indicators": [
            b"TYPE_NOTIFICATION_STATE_CHANGED",
            b"getNotification",
            b"Notification",
            b"getParcelableData",
        ],
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Notification content interception — can read OTP/2FA codes",
    },
}

# Manifest AccessibilityService declaration pattern
_A11Y_SERVICE_XML_PATTERN = re.compile(
    rb"accessibilityservice|BIND_ACCESSIBILITY_SERVICE|accessibility-service",
    re.IGNORECASE,
)


class A11yAbuseInput(BaseModel):
    """AccessibilityService abuse detection input."""

    apk_path: str = Field(description="Path to APK file for accessibility abuse analysis")
    scan_depth: str = Field(
        default="standard",
        description="Scan depth: quick (manifest only) or standard (manifest + DEX bytecode)",
    )


def _scan_dex_for_patterns(apk_path: str) -> Dict[str, List[bytes]]:
    """Scan DEX files in APK for accessibility abuse byte patterns."""
    matched: Dict[str, List[bytes]] = {}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            dex_files = [n for n in zf.namelist() if n.endswith(".dex")]
            for dex_name in dex_files[:5]:  # Limit to 5 DEX files
                try:
                    data = zf.read(dex_name)
                    for pattern_name, pattern_info in _A11Y_ABUSE_PATTERNS.items():
                        hits = []
                        for indicator in pattern_info["indicators"]:
                            if indicator in data:
                                hits.append(indicator)
                        if hits:
                            if pattern_name not in matched:
                                matched[pattern_name] = []
                            matched[pattern_name].extend(hits)
                except Exception:
                    pass
    except (zipfile.BadZipFile, OSError):
        pass

    return matched


@tool("detect_accessibility_abuse", args_schema=A11yAbuseInput)
@standardize_tool_output
def detect_accessibility_abuse(
    apk_path: str,
    scan_depth: str = "standard",
) -> Dict[str, Any]:
    """Detect AccessibilityService abuse patterns in an APK.

    Scans for 6 categories of accessibility abuse:
    1. Screen capture (credential theft)
    2. Auto-click (unauthorized transactions)
    3. Keylogging (input capture)
    4. Overlay attacks (phishing)
    5. Package monitoring (user tracking)
    6. Notification sniffing (OTP interception)

    Goes beyond basic BIND_ACCESSIBILITY_SERVICE detection by analyzing
    actual API usage patterns in DEX bytecode.
    """
    result: Dict[str, Any] = {
        "apk": os.path.basename(apk_path),
        "declares_a11y_service": False,
        "abuse_patterns": [],
        "risk_level": "none",
        "total_patterns_found": 0,
        "recommendations": [],
    }

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    # Step 1: Check manifest for AccessibilityService declaration
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if "androidmanifest" in name.lower() or name == "AndroidManifest.xml":
                    try:
                        data = zf.read(name)
                        if _A11Y_SERVICE_XML_PATTERN.search(data):
                            result["declares_a11y_service"] = True
                    except Exception:
                        pass
                    break
    except (zipfile.BadZipFile, OSError):
        pass

    # Also check ArtifactRegistry for manifest data
    manifest_artifact = ArtifactRegistry.find("analyze_manifest")
    if isinstance(manifest_artifact, dict):
        services = manifest_artifact.get("services", [])
        for svc in services:
            if isinstance(svc, dict):
                intent_filters = svc.get("intent_filters", [])
                for f in intent_filters:
                    if "BIND_ACCESSIBILITY_SERVICE" in str(f):
                        result["declares_a11y_service"] = True
            elif isinstance(svc, str) and "accessibility" in svc.lower():
                result["declares_a11y_service"] = True

    # Step 2: Scan DEX for abuse patterns
    if scan_depth == "standard":
        matched = _scan_dex_for_patterns(apk_path)

        for pattern_name, hits in matched.items():
            pattern_info = _A11Y_ABUSE_PATTERNS[pattern_name]
            unique_hits = list(set(h.decode("utf-8", errors="replace") for h in hits))
            result["abuse_patterns"].append(
                {
                    "pattern": pattern_name,
                    "severity": pattern_info["severity"],
                    "cwe": pattern_info["cwe"],
                    "description": pattern_info["description"],
                    "matched_indicators": unique_hits,
                    "indicator_count": len(unique_hits),
                }
            )

    result["total_patterns_found"] = len(result["abuse_patterns"])

    # Step 3: Risk assessment
    if not result["declares_a11y_service"] and not result["abuse_patterns"]:
        result["risk_level"] = "none"
    elif not result["declares_a11y_service"] and result["abuse_patterns"]:
        result["risk_level"] = "low"
        result["recommendations"].append(
            "Accessibility APIs found but no service declared — may be used legitimately"
        )
    elif result["declares_a11y_service"] and not result["abuse_patterns"]:
        result["risk_level"] = "medium"
        result["recommendations"].append(
            "AccessibilityService declared — verify legitimate use case"
        )
    else:
        severities = [p["severity"] for p in result["abuse_patterns"]]
        if "critical" in severities:
            result["risk_level"] = "critical"
        elif severities.count("high") >= 2:
            result["risk_level"] = "high"
        else:
            result["risk_level"] = "high"
        result["recommendations"].append(
            "AccessibilityService with abuse patterns detected — requires manual review"
        )

    # Backend integration (quality deepening)
    if _HAS_APK_ANALYZER:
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
    return result


# =========================================================================
# Tool B: audit_biometric_implementation
# =========================================================================

# Biometric API patterns
_BIOMETRIC_PATTERNS: Dict[str, Dict[str, Any]] = {
    "biometric_prompt": {
        "indicators": [
            b"BiometricPrompt",
            b"BiometricManager",
            b"authenticate",
        ],
        "api_level": "API 28+",
        "secure": True,
    },
    "fingerprint_manager_deprecated": {
        "indicators": [
            b"FingerprintManager",
            b"FingerprintManagerCompat",
        ],
        "api_level": "API 23-27 (deprecated)",
        "secure": False,
    },
}

# KeyStore integration patterns
_KEYSTORE_PATTERNS: Dict[str, Dict[str, Any]] = {
    "keystore_usage": {
        "indicators": [
            b"AndroidKeyStore",
            b"KeyStore.getInstance",
            b"KeyGenParameterSpec",
        ],
        "description": "Android KeyStore integration",
    },
    "biometric_bound_key": {
        "indicators": [
            b"setUserAuthenticationRequired",
            b"setInvalidatedByBiometricEnrollment",
            b"BiometricPrompt$CryptoObject",
            b"CryptoObject",
        ],
        "description": "Biometric-bound cryptographic key",
    },
    "strong_biometric": {
        "indicators": [
            b"BIOMETRIC_STRONG",
            b"setAllowedAuthenticators",
        ],
        "description": "Strong biometric enforcement (Class 3)",
    },
}

# Biometric weakness indicators
_WEAKNESS_PATTERNS: Dict[str, Dict[str, Any]] = {
    "no_crypto_object": {
        "description": "BiometricPrompt used without CryptoObject — authentication result can be spoofed",
        "severity": "high",
        "cwe": "CWE-287",
    },
    "device_credential_fallback": {
        "indicators": [
            b"DEVICE_CREDENTIAL",
            b"setDeviceCredentialAllowed",
            b"setNegativeButtonText",
        ],
        "description": "Allows device credential (PIN/pattern) fallback — weaker than biometric",
        "severity": "medium",
        "cwe": "CWE-308",
    },
    "deprecated_api": {
        "description": "Uses deprecated FingerprintManager — lacks security improvements",
        "severity": "medium",
        "cwe": "CWE-477",
    },
    "missing_strong_biometric": {
        "description": "Does not enforce BIOMETRIC_STRONG — may accept weak biometrics",
        "severity": "low",
        "cwe": "CWE-308",
    },
}


class BiometricAuditInput(BaseModel):
    """Biometric implementation audit input."""

    apk_path: str = Field(description="Path to APK file for biometric security audit")
    check_keystore: bool = Field(
        default=True,
        description="Also audit KeyStore integration with biometric",
    )


@tool("audit_biometric_implementation", args_schema=BiometricAuditInput)
@standardize_tool_output
def audit_biometric_implementation(
    apk_path: str,
    check_keystore: bool = True,
) -> Dict[str, Any]:
    """Audit Android biometric authentication implementation security.

    Analyzes BiometricPrompt/FingerprintManager usage patterns for:
    1. Deprecated API usage (FingerprintManager vs BiometricPrompt)
    2. Missing CryptoObject (authentication bypass vulnerability)
    3. Device credential fallback (downgrade attack)
    4. KeyStore integration quality (biometric-bound keys)
    5. Strong biometric enforcement (Class 3 requirement)

    Goes beyond basic authentication checks by examining the actual
    biometric implementation quality and identifying bypass vectors.
    """
    result: Dict[str, Any] = {
        "apk": os.path.basename(apk_path),
        "uses_biometric": False,
        "biometric_apis": [],
        "keystore_integration": {},
        "weaknesses": [],
        "score": 0,
        "grade": "N/A",
        "recommendations": [],
    }

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    # Step 1: Scan DEX for biometric patterns
    dex_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            dex_files = [n for n in zf.namelist() if n.endswith(".dex")]
            for dex_name in dex_files[:5]:
                try:
                    dex_data += zf.read(dex_name)
                except Exception:
                    pass
    except (zipfile.BadZipFile, OSError):
        return {"error": f"Cannot read APK: {apk_path}"}

    if not dex_data:
        result["recommendations"].append("No DEX files found in APK")
        return result

    # Step 2: Detect biometric API usage
    uses_modern = False
    uses_deprecated = False

    for api_name, api_info in _BIOMETRIC_PATTERNS.items():
        matched = [ind for ind in api_info["indicators"] if ind in dex_data]
        if matched:
            result["uses_biometric"] = True
            result["biometric_apis"].append(
                {
                    "api": api_name,
                    "api_level": api_info["api_level"],
                    "secure": api_info["secure"],
                    "matched": [m.decode("utf-8", errors="replace") for m in matched],
                }
            )
            if api_info["secure"]:
                uses_modern = True
            else:
                uses_deprecated = True

    if not result["uses_biometric"]:
        result["grade"] = "N/A"
        result["recommendations"].append("No biometric authentication detected in this APK")
        return result

    # Step 3: Check KeyStore integration
    if check_keystore:
        ks_result: Dict[str, Any] = {
            "has_keystore": False,
            "has_biometric_bound_key": False,
            "has_strong_biometric": False,
        }

        for ks_name, ks_info in _KEYSTORE_PATTERNS.items():
            matched = [ind for ind in ks_info["indicators"] if ind in dex_data]
            if matched:
                if ks_name == "keystore_usage":
                    ks_result["has_keystore"] = True
                elif ks_name == "biometric_bound_key":
                    ks_result["has_biometric_bound_key"] = True
                elif ks_name == "strong_biometric":
                    ks_result["has_strong_biometric"] = True

        result["keystore_integration"] = ks_result

    # Step 4: Identify weaknesses
    weaknesses = []
    score = 10  # Start from perfect, deduct for issues

    # Deprecated API
    if uses_deprecated:
        weaknesses.append(
            {
                "weakness": "deprecated_api",
                "severity": "medium",
                "cwe": "CWE-477",
                "description": _WEAKNESS_PATTERNS["deprecated_api"]["description"],
            }
        )
        score -= 2

    # No CryptoObject
    has_crypto = b"CryptoObject" in dex_data
    if not has_crypto and result["uses_biometric"]:
        weaknesses.append(
            {
                "weakness": "no_crypto_object",
                "severity": "high",
                "cwe": "CWE-287",
                "description": _WEAKNESS_PATTERNS["no_crypto_object"]["description"],
            }
        )
        score -= 4
        result["recommendations"].append(
            "Use BiometricPrompt with CryptoObject to prevent authentication bypass"
        )

    # Device credential fallback
    for ind in _WEAKNESS_PATTERNS["device_credential_fallback"]["indicators"]:
        if ind in dex_data:
            weaknesses.append(
                {
                    "weakness": "device_credential_fallback",
                    "severity": "medium",
                    "cwe": "CWE-308",
                    "description": _WEAKNESS_PATTERNS["device_credential_fallback"]["description"],
                }
            )
            score -= 1
            break

    # Missing strong biometric
    ks = result.get("keystore_integration", {})
    if not ks.get("has_strong_biometric") and uses_modern:
        weaknesses.append(
            {
                "weakness": "missing_strong_biometric",
                "severity": "low",
                "cwe": "CWE-308",
                "description": _WEAKNESS_PATTERNS["missing_strong_biometric"]["description"],
            }
        )
        score -= 1

    # No KeyStore
    if not ks.get("has_keystore") and result["uses_biometric"]:
        weaknesses.append(
            {
                "weakness": "no_keystore_integration",
                "severity": "high",
                "cwe": "CWE-522",
                "description": "Biometric authentication without KeyStore — tokens may be stored insecurely",
            }
        )
        score -= 3
        result["recommendations"].append(
            "Integrate Android KeyStore with biometric-bound keys for secure token storage"
        )

    result["weaknesses"] = weaknesses
    result["score"] = max(0, score)

    # Grade
    if score >= 9:
        result["grade"] = "A"
    elif score >= 7:
        result["grade"] = "B"
    elif score >= 5:
        result["grade"] = "C"
    elif score >= 3:
        result["grade"] = "D"
    else:
        result["grade"] = "F"

    # Backend integration (quality deepening)
    if _HAS_SECURITY_RULES:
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
    return result
