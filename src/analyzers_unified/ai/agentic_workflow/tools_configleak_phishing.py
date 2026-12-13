#!/usr/bin/env python3
"""
Configuration Leak & Social Engineering / Phishing Detection (iter30 C107)
=========================================================================

2 tools:
  - detect_config_leak_risks: Detect hardcoded server URLs, exposed
    BuildConfig secrets, debug/staging endpoints in production, leaked
    environment variables, and internal IP addresses in code.
  - detect_social_engineering_risks: Detect phishing URL patterns,
    fake login page indicators, credential harvesting via WebView,
    SMS phishing (smishing) vectors, and overlay-based credential theft.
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

# Backend integration: APK analyzer + API endpoint discovery (Batch3)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_APK_ANALYZER = True
except ImportError:
    _HAS_APK_ANALYZER = False

try:
    from src.analyzers_unified.formats.apk.api_endpoint_discovery import ApiEndpointDiscovery

    _HAS_API_DISCOVERY = True
except (ImportError, AttributeError):
    _HAS_API_DISCOVERY = False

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
# Configuration Leak Patterns
# ──────────────────────────────────────────────────────────────

CONFIGLEAK_DEX_PATTERNS = {
    "hardcoded_server_url": {
        "pattern": rb"(?:https?://)[^\x00]{5,100}(?:\.internal\.|\.local\.|\.dev\.|\.staging\.|\.test\.|localhost|127\.0\.0\.1|10\.\d|192\.168\.|172\.(?:1[6-9]|2\d|3[01]))[^\x00]{0,200}(?:api|server|endpoint|backend|service|host)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Hardcoded internal server URL (internal/staging/dev server addresses exposed in production APK; reveals infrastructure topology)",
    },
    "buildconfig_secret_leak": {
        "pattern": rb"(?:BuildConfig|build_config|buildConfig)[^\x00]{0,200}(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|CLIENT_SECRET|SIGNING_KEY|AUTH_TOKEN)[^\x00]{0,200}(?!null|empty|\"\"|\"\"|PLACEHOLDER|TODO|CHANGE_ME)",
        "severity": "critical",
        "cwe": "CWE-798",
        "description": "BuildConfig secret leak (API keys/secrets embedded in BuildConfig fields; extractable by decompiling APK)",
    },
    "debug_endpoint_production": {
        "pattern": rb"(?:/debug|/test|/staging|/dev|/internal|/admin|/swagger|/graphiql|/playground)[^\x00]{0,300}(?:api|endpoint|url|server|host|base)[^\x00]{0,200}(?!if\s*\(BuildConfig\.DEBUG|if\s*\(!release|isDebug|test\s*only|remove|disabled)",
        "severity": "high",
        "cwe": "CWE-489",
        "description": "Debug/staging endpoint in production (test/admin/swagger endpoints accessible in release build; exposes internal APIs)",
    },
    "leaked_env_variables": {
        "pattern": rb"(?:System\.getenv|ProcessBuilder|Runtime\.exec)[^\x00]{0,200}(?:AWS_|AZURE_|GCP_|GOOGLE_|FIREBASE_|STRIPE_|TWILIO_|SENDGRID_|DATABASE_URL|REDIS_URL|MONGO_URI)[^\x00]{0,200}(?!mock|test|fake|stub|placeholder)",
        "severity": "high",
        "cwe": "CWE-526",
        "description": "Leaked environment variable references (cloud provider/database/API credentials referenced via environment variables; may leak in process dumps)",
    },
    "internal_ip_exposure": {
        "pattern": rb"(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})[^\x00]{0,200}(?:port|:(?:\d{2,5})|server|host|connect|socket|database|redis|mongo|mysql|postgres)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Internal IP address exposed (private network addresses with port numbers in code; reveals internal infrastructure layout)",
    },
}

CONFIGLEAK_SAFE_PATTERNS = {
    "config_server": rb"(?:RemoteConfig|ConfigService|AppConfig|configServer|featureFlag)[^\x00]{0,200}(?:fetch|load|refresh|update|remote|server|api)",
    "build_variant_check": rb"(?:BuildConfig\.DEBUG|BuildConfig\.BUILD_TYPE|isRelease|isDebug|BuildConfig\.FLAVOR)[^\x00]{0,200}(?:if|switch|check|guard|when|assert)",
    "secret_manager": rb"(?:SecretManager|KeyVault|ParameterStore|SecretsManager|Vault\.read|getSecret)[^\x00]{0,200}(?:fetch|get|load|retrieve|read|access)",
}


class DetectConfigLeakInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectSocialEngInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_config_leak_risks", args_schema=DetectConfigLeakInput)
@standardize_tool_output
def detect_config_leak_risks(apk_path: str) -> Dict[str, Any]:
    """Detect configuration leak and hardcoded endpoint risks. Finds
    hardcoded internal server URLs, BuildConfig secret leaks, debug
    endpoints in production, environment variable references, and
    internal IP address exposure.

    Maps to CWE-200 (Information Exposure), CWE-798 (Hardcoded
    Credentials), CWE-489 (Active Debug Code), CWE-526 (Sensitive
    Info in Environment Variables).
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
    for name, info in CONFIGLEAK_DEX_PATTERNS.items():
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
    for name, pattern in CONFIGLEAK_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_config_server = any(s["pattern"] == "config_server" for s in safe_patterns)
    has_build_variant_check = any(s["pattern"] == "build_variant_check" for s in safe_patterns)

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
        "tool": "detect_config_leak_risks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_config_server": has_config_server,
        "has_build_variant_check": has_build_variant_check,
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

    if any(v["vulnerability"] == "hardcoded_server_url" for v in vulnerabilities):
        result["remediation"].append(
            "Use build flavors to configure server URLs per environment; strip internal/staging URLs from release builds via ProGuard"
        )
    if any(v["vulnerability"] == "buildconfig_secret_leak" for v in vulnerabilities):
        result["remediation"].append(
            "Never store API keys in BuildConfig; use server-side key proxy or Android KeyStore; rotate any exposed keys immediately"
        )
    if any(v["vulnerability"] == "debug_endpoint_production" for v in vulnerabilities):
        result["remediation"].append(
            "Guard debug/admin endpoints with BuildConfig.DEBUG check; use ProGuard to remove debug-only code paths from release"
        )
    if any(v["vulnerability"] == "leaked_env_variables" for v in vulnerabilities):
        result["remediation"].append(
            "Do not reference cloud credentials via environment variables in mobile apps; use server-side API proxy for cloud services"
        )
    if any(v["vulnerability"] == "internal_ip_exposure" for v in vulnerabilities):
        result["remediation"].append(
            "Remove internal IP addresses from production code; use DNS names and build-time configuration for environment-specific URLs"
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
    ArtifactRegistry.register("detect_config_leak_risks", result)
    return result


# ──────────────────────────────────────────────────────────────
# Social Engineering / Phishing Detection Patterns
# ──────────────────────────────────────────────────────────────

PHISHING_DEX_PATTERNS = {
    "phishing_url_pattern": {
        "pattern": rb"(?:https?://)[^\x00]{5,200}(?:login|signin|verify|account|secure|update|confirm|bank|paypal|apple)[^\x00]{0,100}(?:\.tk|\.ml|\.ga|\.cf|\.gq|\.xyz|\.top|\.buzz|\.icu|bit\.ly|tinyurl|t\.co)[^\x00]{0,100}(?!whitelist|trusted|official|legitimate)",
        "severity": "high",
        "cwe": "CWE-451",
        "description": "Phishing URL pattern detected (URLs combining login/banking keywords with suspicious TLDs; potential credential harvesting)",
    },
    "fake_login_indicator": {
        "pattern": rb"(?:WebView|loadUrl|loadData)[^\x00]{0,300}(?:login|signin|password|credential|username|email|phone)[^\x00]{0,200}(?:form|input|submit|post|send)[^\x00]{0,200}(?!shouldOverrideUrlLoading|certificate|whitelist|domain\s*check|SafeBrowsing)",
        "severity": "high",
        "cwe": "CWE-451",
        "description": "Fake login page indicator (WebView loading login form without URL validation; can display phishing pages that mimic legitimate login)",
    },
    "credential_harvest_webview": {
        "pattern": rb"(?:evaluateJavascript|addJavascriptInterface|onPageFinished)[^\x00]{0,300}(?:password|credential|token|cookie|session|input\[type)[^\x00]{0,200}(?:extract|get|steal|capture|collect|harvest|send|post)[^\x00]{0,200}(?!sanitize|validate|encrypt|hash|safe)",
        "severity": "critical",
        "cwe": "CWE-522",
        "description": "Credential harvesting via WebView (JavaScript injected to extract passwords/tokens from web pages; classic phishing technique)",
    },
    "sms_phishing_vector": {
        "pattern": rb"(?:SmsManager|sendTextMessage|sendMultipartTextMessage|SEND_SMS)[^\x00]{0,300}(?:http|url|link|click|verify|confirm|update|urgent|expire|suspend|account)[^\x00]{0,200}(?!user\s*consent|opt\s*in|permission|rationale)",
        "severity": "high",
        "cwe": "CWE-451",
        "description": "SMS phishing (smishing) vector (app sends SMS with URLs containing urgency/account keywords; potential smishing campaign capability)",
    },
    "overlay_credential_theft": {
        "pattern": rb"(?:TYPE_APPLICATION_OVERLAY|SYSTEM_ALERT_WINDOW|WindowManager\.LayoutParams)[^\x00]{0,300}(?:password|login|pin|credential|auth|bank|payment)[^\x00]{0,200}(?:input|edittext|form|field|capture)[^\x00]{0,200}(?!permission\s*check|canDrawOverlays|Settings\.ACTION)",
        "severity": "critical",
        "cwe": "CWE-1021",
        "description": "Overlay-based credential theft (system alert overlay positioned over login forms to capture credentials; classic banking trojan technique)",
    },
}

PHISHING_SAFE_PATTERNS = {
    "safe_browsing": rb"(?:SafeBrowsing|enableSafeBrowsing|WebSettings\.setSafeBrowsingEnabled|SafeBrowsingResponse)[^\x00]{0,200}(?:enable|true|init|start|check|verify)",
    "url_whitelist": rb"(?:whitelist|allowedDomains|trustedDomains|domainVerification|urlFilter|SafeUrlChecker)[^\x00]{0,200}(?:check|verify|validate|match|contains|allow|domain)",
    "anti_overlay": rb"(?:filterTouchesWhenObscured|setFilterTouchesWhenObscured|FLAG_WINDOW_IS_OBSCURED|onFilterTouchEventForSecurity)[^\x00]{0,200}(?:true|enable|set|filter|block|detect)",
}


@tool("detect_social_engineering_risks", args_schema=DetectSocialEngInput)
@standardize_tool_output
def detect_social_engineering_risks(apk_path: str) -> Dict[str, Any]:
    """Detect social engineering and phishing vulnerabilities. Finds
    phishing URL patterns, fake login page indicators, credential
    harvesting via WebView, SMS phishing vectors, and overlay-based
    credential theft.

    Maps to CWE-451 (User Interface Misrepresentation), CWE-522
    (Insufficiently Protected Credentials), CWE-1021 (Improper
    Restriction of Rendered UI Layers).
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
    for name, info in PHISHING_DEX_PATTERNS.items():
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
    for name, pattern in PHISHING_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_safe_browsing = any(s["pattern"] == "safe_browsing" for s in safe_patterns)
    has_url_whitelist = any(s["pattern"] == "url_whitelist" for s in safe_patterns)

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
        "tool": "detect_social_engineering_risks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_safe_browsing": has_safe_browsing,
        "has_url_whitelist": has_url_whitelist,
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

    if any(v["vulnerability"] == "phishing_url_pattern" for v in vulnerabilities):
        result["remediation"].append(
            "Enable Google Safe Browsing API; validate all URLs against domain whitelist; block suspicious TLDs in WebView navigation"
        )
    if any(v["vulnerability"] == "fake_login_indicator" for v in vulnerabilities):
        result["remediation"].append(
            "Implement shouldOverrideUrlLoading to verify login page domains; use Chrome Custom Tabs instead of WebView for auth flows"
        )
    if any(v["vulnerability"] == "credential_harvest_webview" for v in vulnerabilities):
        result["remediation"].append(
            "Never inject JavaScript to extract form data; use proper OAuth/OIDC flows; sandbox WebView JavaScript interfaces"
        )
    if any(v["vulnerability"] == "sms_phishing_vector" for v in vulnerabilities):
        result["remediation"].append(
            "Require user consent before sending SMS with URLs; avoid urgency language; validate URLs against official domain list"
        )
    if any(v["vulnerability"] == "overlay_credential_theft" for v in vulnerabilities):
        result["remediation"].append(
            "Set filterTouchesWhenObscured=true on sensitive input fields; detect overlays before showing login forms"
        )

    # Backend integration (quality deepening)
    if _HAS_API_DISCOVERY:
        try:
            _be = ApiEndpointDiscovery()
            _br = _be.discover(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("detect_social_engineering_risks", result)
    return result
