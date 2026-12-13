#!/usr/bin/env python3
"""
Session Management Security & Third-Party SDK Tracker Detection (iter30 C94)
============================================================================

2 tools:
  - audit_session_management_security: Detect session fixation, predictable
    session IDs, missing session timeout, concurrent sessions without
    invalidation, and cookie/token without security flags.
  - detect_third_party_sdk_trackers: Find advertising SDK data collection,
    analytics tracker fingerprints, social SDK data sharing, crash
    reporting with PII, and hidden tracker libraries.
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
# Session Management Security Patterns
# ──────────────────────────────────────────────────────────────

SESSION_DEX_PATTERNS = {
    "session_fixation": {
        "pattern": rb"(?:sessionId|session_id|JSESSIONID|PHPSESSID)[^\x00]{0,300}(?:setHeader|addCookie|putExtra|Intent|SharedPreferences)[^\x00]{0,200}(?!regenerate|invalidate|newSession|rotate)",
        "severity": "critical",
        "cwe": "CWE-384",
        "description": "Session fixation vulnerability (session ID reused after authentication without regeneration)",
    },
    "predictable_session_id": {
        "pattern": rb"(?:sessionId|session_id|token|authToken)[^\x00]{0,300}(?:UUID|Random|Math\.random|System\.currentTimeMillis|hashCode|timestamp|incremental|sequential)",
        "severity": "high",
        "cwe": "CWE-330",
        "description": "Predictable session ID generation (weak randomness source makes session tokens guessable)",
    },
    "no_session_timeout": {
        "pattern": rb"(?:sessionId|session_id|authToken|accessToken|refreshToken)[^\x00]{0,300}(?:SharedPreferences|putString|save|store|persist)[^\x00]{0,200}(?!timeout|expire|ttl|maxAge|validity|duration)",
        "severity": "high",
        "cwe": "CWE-613",
        "description": "Session without timeout (session tokens stored persistently without expiration or TTL enforcement)",
    },
    "concurrent_session_no_kick": {
        "pattern": rb"(?:login|authenticate|signIn|createSession)[^\x00]{0,300}(?:token|session|credential)[^\x00]{0,200}(?!invalidateOther|revokeAll|singleSession|kickOther|forceLogout)",
        "severity": "medium",
        "cwe": "CWE-613",
        "description": "Concurrent sessions without invalidation (multiple active sessions allowed without revoking previous ones)",
    },
    "cookie_no_security_flags": {
        "pattern": rb"(?:Cookie|Set-Cookie|addCookie|setCookie)[^\x00]{0,300}(?:session|token|auth|credential)[^\x00]{0,200}(?!HttpOnly|Secure|SameSite|httponly|secure)",
        "severity": "high",
        "cwe": "CWE-614",
        "description": "Session cookie without security flags (missing HttpOnly/Secure/SameSite exposes cookie to XSS/MITM)",
    },
}

SESSION_SAFE_PATTERNS = {
    "session_regeneration": rb"(?:regenerateSession|invalidate|newSession|rotateToken|refreshSession)[^\x00]{0,200}(?:login|auth|after|success|complete)",
    "secure_random_token": rb"(?:SecureRandom|CSPRNG|KeyGenerator|generateKey)[^\x00]{0,200}(?:session|token|nonce|random)",
    "session_timeout_config": rb"(?:timeout|maxAge|expire|ttl|validity|SESSION_TIMEOUT)[^\x00]{0,200}(?:session|token|minutes|seconds|millis|duration)",
}


class AuditSessionInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectTrackerInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_session_management_security", args_schema=AuditSessionInput)
@standardize_tool_output
def audit_session_management_security(apk_path: str) -> Dict[str, Any]:
    """Audit session management security. Detects session fixation,
    predictable session IDs, missing session timeout, concurrent sessions
    without invalidation, and cookies without security flags.

    Maps to CWE-384 (Session Fixation), CWE-330 (Insufficient Randomness),
    CWE-613 (Insufficient Session Expiration), CWE-614 (Sensitive Cookie).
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
    for name, info in SESSION_DEX_PATTERNS.items():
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
    for name, pattern in SESSION_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_session_regen = any(s["pattern"] == "session_regeneration" for s in safe_patterns)
    has_secure_random = any(s["pattern"] == "secure_random_token" for s in safe_patterns)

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
        "tool": "audit_session_management_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_session_regen": has_session_regen,
        "has_secure_random": has_secure_random,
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

    if any(v["vulnerability"] == "session_fixation" for v in vulnerabilities):
        result["remediation"].append(
            "Regenerate session ID after successful authentication; invalidate the old session token immediately"
        )
    if any(v["vulnerability"] == "predictable_session_id" for v in vulnerabilities):
        result["remediation"].append(
            "Use SecureRandom or KeyGenerator for session token generation; never use Math.random or timestamps"
        )
    if any(v["vulnerability"] == "no_session_timeout" for v in vulnerabilities):
        result["remediation"].append(
            "Enforce session timeout (15-30 min idle, 24h absolute); store expiration alongside tokens and validate on each use"
        )
    if any(v["vulnerability"] == "cookie_no_security_flags" for v in vulnerabilities):
        result["remediation"].append(
            "Set HttpOnly, Secure, and SameSite=Strict flags on all session cookies; use __Host- prefix where possible"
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
    ArtifactRegistry.register("audit_session_management_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# Third-Party SDK Tracker Detection Patterns
# ──────────────────────────────────────────────────────────────

TRACKER_DEX_PATTERNS = {
    "ad_sdk_data_collection": {
        "pattern": rb"(?:com\.google\.android\.gms\.ads|com\.facebook\.ads|com\.applovin|com\.unity3d\.ads|com\.ironsource|com\.mopub|com\.admob)[^\x00]{0,300}(?:collectData|getAdvertisingId|getUserData|deviceInfo|trackEvent)",
        "severity": "high",
        "cwe": "CWE-359",
        "description": "Advertising SDK with data collection (ad network SDK collects device info and user behavior data)",
    },
    "analytics_tracker": {
        "pattern": rb"(?:com\.google\.firebase\.analytics|com\.amplitude|com\.mixpanel|com\.segment|com\.flurry|com\.adjust|com\.appsflyer)[^\x00]{0,300}(?:logEvent|track|identify|setUserId|setUserProperty|screen|pageView)",
        "severity": "medium",
        "cwe": "CWE-359",
        "description": "Analytics tracker SDK present (user behavior and events tracked and sent to third-party analytics servers)",
    },
    "social_sdk_data_share": {
        "pattern": rb"(?:com\.facebook\.FacebookSdk|com\.facebook\.appevents|com\.twitter\.sdk|com\.tencent\.mm\.opensdk|com\.sina\.weibo)[^\x00]{0,300}(?:logEvent|shareData|getUserProfile|getAccessToken|init|activate)",
        "severity": "high",
        "cwe": "CWE-359",
        "description": "Social SDK shares user data (social media SDK sends user profile/activity data to third-party platform)",
    },
    "crash_reporting_pii": {
        "pattern": rb"(?:com\.crashlytics|com\.google\.firebase\.crashlytics|io\.sentry|com\.bugsnag|com\.instabug)[^\x00]{0,300}(?:setUserId|setUserEmail|setCustomKey|logUser|setUser|userData|userInfo)",
        "severity": "high",
        "cwe": "CWE-532",
        "description": "Crash reporting with PII (crash reports include user identity/email data sent to third-party servers)",
    },
    "hidden_tracker_lib": {
        "pattern": rb"(?:com\.umeng|cn\.jpush|com\.igexin|com\.getui|com\.talkingdata|com\.baidu\.mobstat|com\.xiaomi\.push|com\.meizu\.cloud)[^\x00]{0,300}(?:init|register|push|track|collect|report|upload|sync)",
        "severity": "high",
        "cwe": "CWE-359",
        "description": "Hidden tracker/push SDK (Chinese SDK with data collection capabilities often undisclosed in privacy policy)",
    },
}

TRACKER_SAFE_PATTERNS = {
    "consent_management": rb"(?:ConsentManager|UserConsent|GDPR|CMP|consentStatus|optIn|optOut)[^\x00]{0,200}(?:check|request|grant|deny|status|update)",
    "data_anonymization": rb"(?:anonymize|pseudonymize|hash|mask|redact|obfuscate)[^\x00]{0,200}(?:userId|email|phone|identity|pii|personal)",
    "tracker_blocklist": rb"(?:blockTracker|disableAnalytics|optOut|doNotTrack|DNT|setAnalyticsEnabled\(false\))[^\x00]{0,200}(?:init|configure|setup|disable)",
}


@tool("detect_third_party_sdk_trackers", args_schema=DetectTrackerInput)
@standardize_tool_output
def detect_third_party_sdk_trackers(apk_path: str) -> Dict[str, Any]:
    """Detect third-party SDK trackers and data collection. Finds
    advertising SDK data collection, analytics tracker fingerprints,
    social SDK data sharing, crash reporting with PII, and hidden
    tracker libraries.

    Maps to CWE-359 (Privacy Violation), CWE-532 (Log Info Exposure).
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
    for name, info in TRACKER_DEX_PATTERNS.items():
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
    for name, pattern in TRACKER_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_consent_mgmt = any(s["pattern"] == "consent_management" for s in safe_patterns)
    has_anonymization = any(s["pattern"] == "data_anonymization" for s in safe_patterns)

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
        "tool": "detect_third_party_sdk_trackers",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_consent_mgmt": has_consent_mgmt,
        "has_anonymization": has_anonymization,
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

    if any(v["vulnerability"] == "ad_sdk_data_collection" for v in vulnerabilities):
        result["remediation"].append(
            "Implement CMP consent management before ad SDK initialization; only load ads after explicit user opt-in"
        )
    if any(v["vulnerability"] == "crash_reporting_pii" for v in vulnerabilities):
        result["remediation"].append(
            "Remove setUserId/setUserEmail from crash reports; use anonymized identifiers for crash attribution"
        )
    if any(v["vulnerability"] == "hidden_tracker_lib" for v in vulnerabilities):
        result["remediation"].append(
            "Audit all third-party SDKs for data collection; disclose trackers in privacy policy per GDPR/CCPA requirements"
        )
    if any(v["vulnerability"] == "social_sdk_data_share" for v in vulnerabilities):
        result["remediation"].append(
            "Limit social SDK data sharing to explicitly consented data; disable auto-logging of app events"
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
    ArtifactRegistry.register("detect_third_party_sdk_trackers", result)
    return result
