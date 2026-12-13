#!/usr/bin/env python3
"""
Picture-in-Picture Data Leakage & Per-App Locale Exploitation (iter30 C71)
===========================================================================

2 tools:
  - audit_pip_multiwindow_leakage: Detect PiP mode data exposure, cross-
    window memory leakage, unprotected lifecycle callbacks, and sensitive
    UI in floating windows.
  - detect_locale_exploitation: Find per-app locale code path injection,
    resource confusion attacks, timezone spoofing, and language tag
    injection in WebView headers.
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
# PiP / Multi-Window Patterns
# ──────────────────────────────────────────────────────────────

PIP_MANIFEST_PATTERNS = {
    "pip_mode_enabled": {
        "pattern": rb"android:supportsPictureInPicture\s*=\s*\"true\"",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "PiP mode enabled (sensitive UI may be visible in floating window)",
    },
    "resizeable_activity": {
        "pattern": rb"android:resizeableActivity\s*=\s*\"true\"",
        "severity": "low",
        "cwe": "CWE-200",
        "description": "Resizeable activity for multi-window (split-screen data exposure)",
    },
}

PIP_DEX_PATTERNS = {
    "pip_sensitive_ui": {
        "pattern": rb"enterPictureInPictureMode[^\x00]{0,500}(?:password|token|credential|cardNumber|pin|secret)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "PiP mode entered with sensitive data on screen (credential exposure)",
    },
    "pip_no_clear": {
        "pattern": rb"onPictureInPictureModeChanged[^\x00]{0,300}(?!.*(?:clearSensitive|hidePassword|setVisibility.*GONE|finish\(\)))",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "PiP mode change callback without clearing sensitive UI elements",
    },
    "multiwindow_no_flag": {
        "pattern": rb"(?:onMultiWindowModeChanged|isInMultiWindowMode)[^\x00]{0,300}(?!.*(?:FLAG_SECURE|setFilterTouchesWhenObscured))",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Multi-window mode without FLAG_SECURE (screen content capturable)",
    },
    "pip_auto_enter": {
        "pattern": rb"setPictureInPictureParams[^\x00]{0,200}(?:setAutoEnterEnabled\(true\)|Builder)",
        "severity": "medium",
        "cwe": "CWE-269",
        "description": "Auto-enter PiP without user action (unexpected floating window persistence)",
    },
}

PIP_SAFE_PATTERNS = {
    "flag_secure_set": rb"(?:FLAG_SECURE|setFlags.*FLAG_SECURE|getWindow.*addFlags.*FLAG_SECURE)",
    "pip_content_clear": rb"onPictureInPictureModeChanged[^\x00]{0,200}(?:clearSensitive|hideContent|setVisibility.*GONE)",
    "multiwindow_guard": rb"isInMultiWindowMode\(\)[^\x00]{0,200}(?:if|finish|restrict|block)",
}


class AuditPipInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectLocaleInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_pip_multiwindow_leakage", args_schema=AuditPipInput)
@standardize_tool_output
def audit_pip_multiwindow_leakage(apk_path: str) -> Dict[str, Any]:
    """Audit Picture-in-Picture and multi-window data leakage. Detects
    sensitive UI exposure in PiP mode, missing content clearing on mode
    change, FLAG_SECURE absence in multi-window, and auto-enter PiP abuse.

    Maps to CWE-200 (Info Exposure), CWE-269 (Privilege Management).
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
    for name, info in PIP_MANIFEST_PATTERNS.items():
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
    for name, info in PIP_DEX_PATTERNS.items():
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
    for name, pattern in PIP_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_flag_secure = any(s["pattern"] == "flag_secure_set" for s in safe_patterns)
    has_content_clear = any(s["pattern"] == "pip_content_clear" for s in safe_patterns)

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
        "tool": "audit_pip_multiwindow_leakage",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_flag_secure": has_flag_secure,
        "has_content_clear": has_content_clear,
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

    if any(f["pattern"] == "pip_sensitive_ui" for f in dex_findings):
        result["remediation"].append(
            "Clear sensitive UI before entering PiP mode; never show credentials in floating window"
        )
    if not has_flag_secure and manifest_findings:
        result["remediation"].append(
            "Set FLAG_SECURE on activities with sensitive data to prevent screen capture in multi-window"
        )
    if any(f["pattern"] == "pip_no_clear" for f in dex_findings):
        result["remediation"].append(
            "Implement onPictureInPictureModeChanged to hide/clear sensitive content"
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
    ArtifactRegistry.register("audit_pip_multiwindow_leakage", result)
    return result


# ──────────────────────────────────────────────────────────────
# Per-App Locale / Language Exploitation Patterns
# ──────────────────────────────────────────────────────────────

LOCALE_VULN_PATTERNS = {
    "locale_code_path": {
        "pattern": rb"(?:setApplicationLocales|getApplicationLocales|LocaleManager)[^\x00]{0,300}(?:loadClass|DexClassLoader|getResources)",
        "severity": "high",
        "cwe": "CWE-94",
        "description": "Per-app locale triggers dynamic class/resource loading (code path injection)",
    },
    "locale_resource_switch": {
        "pattern": rb"(?:Locale\.getDefault|Configuration)[^\x00]{0,300}(?:createConfigurationContext|updateConfiguration)[^\x00]{0,200}(?:getResources|getString)",
        "severity": "medium",
        "cwe": "CWE-345",
        "description": "Resource loading varies by locale (resource confusion attack surface)",
    },
    "timezone_locale_coupled": {
        "pattern": rb"(?:Calendar\.getInstance|TimeZone\.getDefault|SimpleDateFormat)[^\x00]{0,300}(?:Locale\.getDefault|getLanguage)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Timezone/calendar coupled with default locale (timestamp spoofing in financial apps)",
    },
    "webview_language_inject": {
        "pattern": rb"(?:Accept-Language|setRequestProperty)[^\x00]{0,200}(?:Locale\.getDefault|getLanguage|getCountry)",
        "severity": "high",
        "cwe": "CWE-79",
        "description": "WebView Accept-Language header from unsanitized locale (language tag injection)",
    },
    "locale_dependent_crypto": {
        "pattern": rb"(?:SecureRandom|Cipher|KeyGenerator)[^\x00]{0,300}(?:Locale|locale|getLanguage|getCountry)",
        "severity": "high",
        "cwe": "CWE-330",
        "description": "Cryptographic initialization dependent on locale (weak RNG seeding vector)",
    },
}

LOCALE_SAFE_PATTERNS = {
    "locale_sanitized": rb"(?:Locale|locale)[^\x00]{0,200}(?:forLanguageTag|toLanguageTag)[^\x00]{0,200}(?:validate|sanitize|matches)",
    "locale_independent_crypto": rb"(?:SecureRandom|Cipher)[^\x00]{0,200}(?:Locale\.US|Locale\.ROOT|Locale\.ENGLISH)",
    "locale_fallback": rb"(?:getApplicationLocales|LocaleListCompat)[^\x00]{0,200}(?:getDefault|fallback|isEmpty)",
}


@tool("detect_locale_exploitation", args_schema=DetectLocaleInput)
@standardize_tool_output
def detect_locale_exploitation(apk_path: str) -> Dict[str, Any]:
    """Detect per-app locale exploitation patterns. Finds locale-based code
    path injection, resource confusion attacks, timezone spoofing via locale
    coupling, WebView language tag injection, and locale-dependent cryptographic
    initialization.

    Maps to CWE-94 (Code Injection), CWE-345 (Insufficient Verification),
    CWE-79 (XSS), CWE-330 (Insufficient Randomness), CWE-200 (Info Exposure).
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
    for name, info in LOCALE_VULN_PATTERNS.items():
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
    for name, pattern in LOCALE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_sanitized = any(s["pattern"] == "locale_sanitized" for s in safe_patterns)
    has_independent_crypto = any(s["pattern"] == "locale_independent_crypto" for s in safe_patterns)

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
        "tool": "detect_locale_exploitation",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_locale_sanitized": has_sanitized,
        "has_independent_crypto": has_independent_crypto,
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

    if any(v["vulnerability"] == "locale_code_path" for v in vulnerabilities):
        result["remediation"].append(
            "Never use locale to determine code paths or class loading; use feature flags instead"
        )
    if any(v["vulnerability"] == "webview_language_inject" for v in vulnerabilities):
        result["remediation"].append(
            "Sanitize locale before using in HTTP headers; use Locale.toLanguageTag() with validation"
        )
    if any(v["vulnerability"] == "locale_dependent_crypto" for v in vulnerabilities):
        result["remediation"].append(
            "Use Locale.ROOT or Locale.US for cryptographic operations; never depend on default locale"
        )
    if any(v["vulnerability"] == "timezone_locale_coupled" for v in vulnerabilities):
        result["remediation"].append(
            "Use explicit timezone (UTC) for financial timestamps; do not couple with user locale"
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
    ArtifactRegistry.register("detect_locale_exploitation", result)
    return result
