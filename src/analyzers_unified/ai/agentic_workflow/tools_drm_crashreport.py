#!/usr/bin/env python3
"""
Media DRM / Content Protection & Crash Reporting Security (iter30 C105)
=======================================================================

2 tools:
  - audit_media_drm_protection: Detect weak DRM implementation,
    Widevine L3 without L1, cleartext media URLs, no offline license
    protection, and DRM bypass indicators.
  - audit_crash_reporting_security: Detect sensitive data in crash
    reports, unencrypted crash transmission, excessive stack trace
    exposure, PII in crash metadata, and debug symbols in production.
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
# Media DRM / Content Protection Patterns
# ──────────────────────────────────────────────────────────────

DRM_DEX_PATTERNS = {
    "weak_drm_implementation": {
        "pattern": rb"(?:MediaDrm|MediaCrypto|DrmManagerClient|DrmInfo)[^\x00]{0,300}(?:getPropertyString|openSession|getKeyRequest)[^\x00]{0,200}(?!Widevine|PlayReady|FairPlay|ClearKey|securityLevel|L1|SECURITY_LEVEL)",
        "severity": "high",
        "cwe": "CWE-311",
        "description": "Weak DRM implementation (DRM API used without specifying security level or DRM scheme; content protection easily bypassed)",
    },
    "widevine_l3_no_l1": {
        "pattern": rb"(?:Widevine|widevine|com\.widevine)[^\x00]{0,300}(?:L3|SECURITY_LEVEL_3|SW_SECURE|software)[^\x00]{0,200}(?!L1|SECURITY_LEVEL_1|HW_SECURE|TEE|hardware|fallback|degrade)",
        "severity": "high",
        "cwe": "CWE-311",
        "description": "Widevine L3 without L1 upgrade (software-only DRM allows easy key extraction; premium content should require hardware-backed L1)",
    },
    "cleartext_media_url": {
        "pattern": rb"(?:http://)[^\x00]{0,300}(?:\.mp4|\.m3u8|\.mpd|\.ts|\.m4s|\.mp3|\.aac|media|stream|video|audio|content)[^\x00]{0,200}(?!redirect|upgrade|https)",
        "severity": "high",
        "cwe": "CWE-319",
        "description": "Cleartext media URL (media streams fetched over HTTP without TLS; content interceptable and copyable via MITM)",
    },
    "no_offline_license_protection": {
        "pattern": rb"(?:offline|download|cache|persist)[^\x00]{0,300}(?:license|key|drm|content|media|video)[^\x00]{0,200}(?:save|store|write|put|persist)[^\x00]{0,200}(?!encrypt|cipher|keystore|secure|protect|expire|ttl)",
        "severity": "medium",
        "cwe": "CWE-312",
        "description": "No offline license protection (DRM licenses stored locally without encryption; extractable for unauthorized offline playback)",
    },
    "drm_bypass_indicator": {
        "pattern": rb"(?:disableDrm|bypassDrm|noDrm|skipDrm|drmDisabled|DISABLE_DRM|NO_DRM|clearkey\s*only)[^\x00]{0,200}(?:true|enable|flag|config|setting|debug|test)",
        "severity": "critical",
        "cwe": "CWE-693",
        "description": "DRM bypass indicator (code contains flags to disable/bypass DRM; likely debug remnant that disables content protection)",
    },
}

DRM_SAFE_PATTERNS = {
    "hardware_drm": rb"(?:L1|SECURITY_LEVEL_1|HW_SECURE|TEE|TrustZone|hardware\s*drm|hardwareDrm)[^\x00]{0,200}(?:require|enforce|check|verify|prefer|request)",
    "license_encryption": rb"(?:encryptLicense|secureLicense|protectedLicense|EncryptedSharedPreferences|KeyStore)[^\x00]{0,200}(?:license|key|drm|content|media|offline)",
    "secure_media_delivery": rb"(?:https://|ExoPlayer|MediaPlayer|DashMediaSource|HlsMediaSource)[^\x00]{0,200}(?:setDrmSessionManager|DefaultDrmSessionManager|FrameworkMediaDrm|drmCallback)",
}


class AuditMediaDrmInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditCrashReportInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_media_drm_protection", args_schema=AuditMediaDrmInput)
@standardize_tool_output
def audit_media_drm_protection(apk_path: str) -> Dict[str, Any]:
    """Audit media DRM and content protection. Detects weak DRM
    implementation, Widevine L3 without L1 upgrade, cleartext media
    URLs, unprotected offline licenses, and DRM bypass indicators.

    Maps to CWE-311 (Missing Encryption of Sensitive Data),
    CWE-319 (Cleartext Transmission), CWE-312 (Cleartext Storage),
    CWE-693 (Protection Mechanism Failure).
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
    for name, info in DRM_DEX_PATTERNS.items():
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
    for name, pattern in DRM_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_hardware_drm = any(s["pattern"] == "hardware_drm" for s in safe_patterns)
    has_license_encryption = any(s["pattern"] == "license_encryption" for s in safe_patterns)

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
        "tool": "audit_media_drm_protection",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_hardware_drm": has_hardware_drm,
        "has_license_encryption": has_license_encryption,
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

    if any(v["vulnerability"] == "weak_drm_implementation" for v in vulnerabilities):
        result["remediation"].append(
            "Specify DRM scheme (Widevine/PlayReady) and request highest security level; use DefaultDrmSessionManager with proper config"
        )
    if any(v["vulnerability"] == "widevine_l3_no_l1" for v in vulnerabilities):
        result["remediation"].append(
            "Require Widevine L1 (hardware-backed) for premium content; fall back to SD quality for L3-only devices"
        )
    if any(v["vulnerability"] == "cleartext_media_url" for v in vulnerabilities):
        result["remediation"].append(
            "Serve all media over HTTPS; use signed URLs with expiration; enable HDCP for HDMI output protection"
        )
    if any(v["vulnerability"] == "no_offline_license_protection" for v in vulnerabilities):
        result["remediation"].append(
            "Encrypt offline DRM licenses with device-bound keys; set license expiration TTL; use AndroidKeyStore for key storage"
        )
    if any(v["vulnerability"] == "drm_bypass_indicator" for v in vulnerabilities):
        result["remediation"].append(
            "Remove all DRM bypass flags/debug switches from production code; use ProGuard to strip debug-only DRM code paths"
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
    ArtifactRegistry.register("audit_media_drm_protection", result)
    return result


# ──────────────────────────────────────────────────────────────
# Crash Reporting Security Patterns
# ──────────────────────────────────────────────────────────────

CRASH_DEX_PATTERNS = {
    "sensitive_data_in_crash": {
        "pattern": rb"(?:Crashlytics|Sentry|Bugsnag|ACRA|Firebase\.crashlytics|CrashReport)[^\x00]{0,300}(?:setCustomKey|setTag|addBreadcrumb|setExtra|setUserData|putString)[^\x00]{0,200}(?:password|token|secret|apiKey|credential|session|bearer|cookie)[^\x00]{0,200}(?!mask|redact|sanitize|\*\*\*|REDACTED)",
        "severity": "high",
        "cwe": "CWE-532",
        "description": "Sensitive data in crash reports (passwords/tokens/API keys included in crash metadata; sent to third-party crash reporting servers)",
    },
    "unencrypted_crash_transmission": {
        "pattern": rb"(?:CrashReport|errorReport|crashLog|stackTrace|exception)[^\x00]{0,300}(?:send|upload|post|transmit|http://)[^\x00]{0,200}(?!https|encrypt|tls|ssl|secure|cipher)",
        "severity": "high",
        "cwe": "CWE-319",
        "description": "Unencrypted crash report transmission (crash data sent over HTTP without TLS; stack traces and user data interceptable)",
    },
    "excessive_stack_exposure": {
        "pattern": rb"(?:Thread\.currentThread|getStackTrace|printStackTrace|Throwable\.getStackTrace)[^\x00]{0,300}(?:toString|print|log|send|report|upload|display)[^\x00]{0,200}(?!filter|limit|truncate|sanitize|summary|production|release)",
        "severity": "medium",
        "cwe": "CWE-209",
        "description": "Excessive stack trace exposure (full stack traces including internal class names and line numbers exposed in crash reports)",
    },
    "pii_in_crash_metadata": {
        "pattern": rb"(?:setUserId|setUserEmail|setUserName|setUser|identifyUser|recordUser)[^\x00]{0,300}(?:Crashlytics|Sentry|Bugsnag|ACRA|CrashReport|analytics)[^\x00]{0,200}(?!hash|anonymize|pseudonymize|consent|gdpr|opt)",
        "severity": "high",
        "cwe": "CWE-359",
        "description": "PII in crash metadata (user email/name/ID sent to crash reporting service without anonymization; violates GDPR/CCPA)",
    },
    "debug_symbols_production": {
        "pattern": rb"(?:\.debug_info|\.debug_line|\.debug_str|DWARF|debuggable|android:debuggable=\"true\"|BuildConfig\.DEBUG\s*=\s*true)[^\x00]{0,200}(?:release|production|prod|live|dist)",
        "severity": "medium",
        "cwe": "CWE-215",
        "description": "Debug symbols in production (debug info/symbols included in release build; aids reverse engineering and information leakage)",
    },
}

CRASH_SAFE_PATTERNS = {
    "crash_data_sanitization": rb"(?:sanitizeCrash|filterCrash|CrashFilter|SensitiveDataScrubber|BeforeSend|beforeSend|stripSensitive)[^\x00]{0,200}(?:crash|error|exception|report|event|breadcrumb)",
    "consent_based_reporting": rb"(?:crashReportingConsent|userConsent|optIn|gdprConsent|privacyConsent|consentManager)[^\x00]{0,200}(?:crash|report|analytics|tracking|enable|disable)",
    "symbolication_server": rb"(?:proguard|mapping\.txt|dSYM|symbolicate|deobfuscate|retrace)[^\x00]{0,200}(?:upload|server|service|backend|cloud|Crashlytics|Sentry)",
}


@tool("audit_crash_reporting_security", args_schema=AuditCrashReportInput)
@standardize_tool_output
def audit_crash_reporting_security(apk_path: str) -> Dict[str, Any]:
    """Audit crash reporting security practices. Detects sensitive data
    in crash reports, unencrypted crash transmission, excessive stack
    trace exposure, PII in crash metadata, and debug symbols in
    production builds.

    Maps to CWE-532 (Sensitive Info in Log File), CWE-319 (Cleartext
    Transmission), CWE-209 (Error Message Information Exposure),
    CWE-359 (Privacy Violation), CWE-215 (Debug Info Exposure).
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
    for name, info in CRASH_DEX_PATTERNS.items():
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
    for name, pattern in CRASH_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_crash_sanitization = any(s["pattern"] == "crash_data_sanitization" for s in safe_patterns)
    has_consent_reporting = any(s["pattern"] == "consent_based_reporting" for s in safe_patterns)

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
        "tool": "audit_crash_reporting_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_crash_sanitization": has_crash_sanitization,
        "has_consent_reporting": has_consent_reporting,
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

    if any(v["vulnerability"] == "sensitive_data_in_crash" for v in vulnerabilities):
        result["remediation"].append(
            "Never include passwords/tokens/API keys in crash metadata; implement BeforeSend callback to strip sensitive fields"
        )
    if any(v["vulnerability"] == "unencrypted_crash_transmission" for v in vulnerabilities):
        result["remediation"].append(
            "Ensure crash reports are sent over HTTPS only; configure crash SDK to use TLS; reject HTTP endpoints"
        )
    if any(v["vulnerability"] == "excessive_stack_exposure" for v in vulnerabilities):
        result["remediation"].append(
            "Limit stack trace depth in production; use ProGuard mapping for server-side symbolication; strip internal paths"
        )
    if any(v["vulnerability"] == "pii_in_crash_metadata" for v in vulnerabilities):
        result["remediation"].append(
            "Hash or anonymize user identifiers in crash reports; implement GDPR consent before enabling crash reporting"
        )
    if any(v["vulnerability"] == "debug_symbols_production" for v in vulnerabilities):
        result["remediation"].append(
            "Strip debug symbols from release builds; upload mapping files to crash service separately; set debuggable=false"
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
    ArtifactRegistry.register("audit_crash_reporting_security", result)
    return result
