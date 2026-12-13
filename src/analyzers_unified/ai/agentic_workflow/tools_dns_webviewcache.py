#!/usr/bin/env python3
"""
DNS Security/Hijacking & WebView Cache/Cookie Theft (iter30 C83)
=================================================================

2 tools:
  - detect_dns_hijacking_abuse: Find DNS resolver manipulation,
    custom DNS-over-HTTPS bypass, DNS rebinding patterns, EDNS
    exploitation, host file injection, and DNS cache poisoning.
  - audit_webview_cache_cookie_theft: Detect WebView cookie
    exfiltration, cache data theft, localStorage/sessionStorage
    access from native code, WebView database extraction, and
    cookie persistence without secure/HttpOnly flags.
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
    from src.analyzers_unified.binary.enhanced_binary_analyzer import EnhancedBinaryAnalyzer

    _HAS_ENHANCED_BINARY_ANALYZER = True
except (ImportError, SyntaxError):
    _HAS_ENHANCED_BINARY_ANALYZER = False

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
# DNS Security / Hijacking Patterns
# ──────────────────────────────────────────────────────────────

DNS_MANIFEST_PATTERNS = {
    "cleartext_dns": {
        "pattern": rb"(?:usesCleartextTraffic\s*=\s*[\"']?true|cleartextTrafficPermitted\s*=\s*[\"']?true)",
        "severity": "high",
        "cwe": "CWE-319",
        "description": "Cleartext traffic permitted (DNS queries and responses visible to network attackers)",
    },
}

DNS_DEX_PATTERNS = {
    "custom_dns_resolver": {
        "pattern": rb"(?:DnsResolver|Dns\.lookup|InetAddress\.getByName)[^\x00]{0,300}(?:custom|override|setDns|OkHttp\.Dns|Dns\.SYSTEM)",
        "severity": "high",
        "cwe": "CWE-350",
        "description": "Custom DNS resolver override (redirect DNS queries to attacker-controlled server)",
    },
    "dns_over_https_bypass": {
        "pattern": rb"(?:DnsOverHttps|DOH|DoH)[^\x00]{0,300}(?:http://|cleartext|insecure|noCertificateCheck|trustAll)",
        "severity": "critical",
        "cwe": "CWE-295",
        "description": "DNS-over-HTTPS with certificate bypass (DoH security negated by insecure TLS config)",
    },
    "dns_rebinding": {
        "pattern": rb"(?:InetAddress|getHostAddress|getByName)[^\x00]{0,300}(?:127\.0\.0\.1|localhost|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01]))[^\x00]{0,200}(?:connect|socket|http)",
        "severity": "high",
        "cwe": "CWE-350",
        "description": "DNS rebinding pattern (resolve external domain to internal IP for SSRF)",
    },
    "hosts_file_inject": {
        "pattern": rb"(?:/etc/hosts|/system/etc/hosts)[^\x00]{0,300}(?:write|append|FileWriter|BufferedWriter|openFileOutput)",
        "severity": "critical",
        "cwe": "CWE-78",
        "description": "Hosts file manipulation (inject DNS entries to redirect traffic)",
    },
    "dns_cache_poison": {
        "pattern": rb"(?:InetAddress\.getByName|DnsResolver)[^\x00]{0,300}(?:cache|ttl|setTTL|CacheEntry|put)[^\x00]{0,200}(?:override|inject|force|set)",
        "severity": "high",
        "cwe": "CWE-345",
        "description": "DNS cache manipulation (poison Java DNS cache to redirect hostname resolution)",
    },
}

DNS_SAFE_PATTERNS = {
    "dns_over_tls": rb"(?:DnsOverTls|DoT|privateDnsMode)[^\x00]{0,200}(?:enable|strict|opportunistic|hostname)",
    "dnssec_validation": rb"(?:DNSSEC|dnssec|validateDns)[^\x00]{0,200}(?:verify|validate|check|secure)",
    "network_security_config": rb"(?:network_security_config|network-security-config)[^\x00]{0,200}(?:domain-config|trust-anchors|certificates)",
}


class DetectDnsInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditWebViewCacheInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_dns_hijacking_abuse", args_schema=DetectDnsInput)
@standardize_tool_output
def detect_dns_hijacking_abuse(apk_path: str) -> Dict[str, Any]:
    """Detect DNS hijacking and security abuse patterns. Finds custom DNS
    resolver overrides, DoH certificate bypass, DNS rebinding for SSRF,
    hosts file manipulation, DNS cache poisoning, and cleartext DNS queries.

    Maps to CWE-319 (Cleartext), CWE-350 (Reliance on Reverse DNS),
    CWE-295 (Certificate Validation), CWE-78 (Command Injection),
    CWE-345 (Insufficient Verification).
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
    for name, info in DNS_MANIFEST_PATTERNS.items():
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
    for name, info in DNS_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL | re.IGNORECASE):
            dex_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in DNS_SAFE_PATTERNS.items():
        if re.search(pattern, combined, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_dot = any(s["pattern"] == "dns_over_tls" for s in safe_patterns)
    has_nsc = any(s["pattern"] == "network_security_config" for s in safe_patterns)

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
        "tool": "detect_dns_hijacking_abuse",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_dns_over_tls": has_dot,
        "has_network_security_config": has_nsc,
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

    if any(f["pattern"] == "custom_dns_resolver" for f in dex_findings):
        result["remediation"].append(
            "Use system DNS resolver or configure DoH/DoT with certificate pinning; never trust custom DNS without validation"
        )
    if any(f["pattern"] == "dns_rebinding" for f in dex_findings):
        result["remediation"].append(
            "Validate resolved IP addresses against private ranges; reject DNS results pointing to internal networks"
        )
    if any(f["pattern"] == "hosts_file_inject" for f in dex_findings):
        result["remediation"].append(
            "Never write to /etc/hosts from app code; this requires root and is a strong malware indicator"
        )
    if any(f["pattern"] == "cleartext_dns" for f in manifest_findings):
        result["remediation"].append(
            "Set usesCleartextTraffic=false and configure network_security_config for DNS privacy"
        )

    # Backend integration (quality deepening)
    if _HAS_ENHANCED_BINARY_ANALYZER:
        try:
            _be = EnhancedBinaryAnalyzer()
            _br = _be.analyze_file(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("detect_dns_hijacking_abuse", result)
    return result


# ──────────────────────────────────────────────────────────────
# WebView Cache / Cookie Theft Patterns
# ──────────────────────────────────────────────────────────────

WEBVIEW_CACHE_DEX_PATTERNS = {
    "cookie_exfiltration": {
        "pattern": rb"(?:CookieManager|getCookie|setCookie)[^\x00]{0,300}(?:send|upload|post|log|SharedPreferences|getSharedPreferences|FileWriter)",
        "severity": "critical",
        "cwe": "CWE-200",
        "description": "WebView cookie exfiltration (cookies read and sent to external storage/network)",
    },
    "cookie_no_secure_flag": {
        "pattern": rb"(?:CookieManager|setCookie)[^\x00]{0,300}(?:http://|setAcceptThirdPartyCookies\(true\))[^\x00]{0,200}(?!Secure|HttpOnly)",
        "severity": "high",
        "cwe": "CWE-614",
        "description": "Cookies without Secure/HttpOnly flags (session cookies transmitted over cleartext or accessible via JavaScript)",
    },
    "localstorage_native_access": {
        "pattern": rb"(?:evaluateJavascript|loadUrl.*javascript)[^\x00]{0,300}(?:localStorage|sessionStorage|getItem|setItem)[^\x00]{0,200}(?:token|session|auth|key)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Native code accessing WebView localStorage (extract session tokens via JavaScript injection)",
    },
    "webview_database_extract": {
        "pattern": rb"(?:WebViewDatabase|getHttpAuthUsernamePassword|clearFormData)[^\x00]{0,300}(?:query|read|extract|dump|getUsername|getPassword)",
        "severity": "critical",
        "cwe": "CWE-312",
        "description": "WebView database credential extraction (HTTP auth credentials and form data theft)",
    },
    "cache_dir_access": {
        "pattern": rb"(?:getCacheDir|app_webview|WebView)[^\x00]{0,300}(?:Cache|cache)[^\x00]{0,200}(?:read|open|list|extract|copy|send)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "WebView cache directory data theft (read cached pages/images from WebView storage)",
    },
    "webstorage_no_clear": {
        "pattern": rb"(?:WebStorage|deleteAllData|deleteOrigin)[^\x00]{0,300}(?:never|skip|disabled|false|comment)",
        "severity": "medium",
        "cwe": "CWE-459",
        "description": "WebStorage not cleared on logout (persistent session data after user signs out)",
    },
}

WEBVIEW_CACHE_SAFE_PATTERNS = {
    "cookie_secure_flag": rb"(?:setCookie|CookieManager)[^\x00]{0,200}(?:Secure|HttpOnly|SameSite=Strict)",
    "cache_clear_logout": rb"(?:clearCache|clearHistory|clearFormData|removeAllCookies)[^\x00]{0,200}(?:logout|signOut|onDestroy|clearSession)",
    "webview_data_protection": rb"(?:WebSettings|setAllowFileAccess\(false\)|setAllowContentAccess\(false\))[^\x00]{0,200}(?:secure|restrict|disable)",
}


@tool("audit_webview_cache_cookie_theft", args_schema=AuditWebViewCacheInput)
@standardize_tool_output
def audit_webview_cache_cookie_theft(apk_path: str) -> Dict[str, Any]:
    """Audit WebView cache and cookie theft vulnerabilities. Detects cookie
    exfiltration to storage/network, missing Secure/HttpOnly flags,
    localStorage token extraction via JavaScript injection, WebView
    database credential theft, cache directory data access, and
    persistent session data after logout.

    Maps to CWE-200 (Info Exposure), CWE-614 (Sensitive Cookie),
    CWE-312 (Cleartext Storage), CWE-459 (Incomplete Cleanup).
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
    for name, info in WEBVIEW_CACHE_DEX_PATTERNS.items():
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
    for name, pattern in WEBVIEW_CACHE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_secure_cookie = any(s["pattern"] == "cookie_secure_flag" for s in safe_patterns)
    has_cache_clear = any(s["pattern"] == "cache_clear_logout" for s in safe_patterns)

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
        "tool": "audit_webview_cache_cookie_theft",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_secure_cookie": has_secure_cookie,
        "has_cache_clear": has_cache_clear,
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

    if any(v["vulnerability"] == "cookie_exfiltration" for v in vulnerabilities):
        result["remediation"].append(
            "Never read CookieManager cookies for external storage; use server-side session management instead"
        )
    if any(v["vulnerability"] == "localstorage_native_access" for v in vulnerabilities):
        result["remediation"].append(
            "Do not extract localStorage tokens via evaluateJavascript; use secure Android-to-web bridges with validation"
        )
    if any(v["vulnerability"] == "webview_database_extract" for v in vulnerabilities):
        result["remediation"].append(
            "Disable WebView credential storage; use Android Keystore for authentication credentials"
        )
    if any(v["vulnerability"] == "cookie_no_secure_flag" for v in vulnerabilities):
        result["remediation"].append(
            "Set Secure and HttpOnly flags on all session cookies; disable third-party cookie acceptance"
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
    ArtifactRegistry.register("audit_webview_cache_cookie_theft", result)
    return result
