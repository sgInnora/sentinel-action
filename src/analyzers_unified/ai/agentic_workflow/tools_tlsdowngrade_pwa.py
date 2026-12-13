#!/usr/bin/env python3
"""
TLS Protocol Downgrade & PWA/Service Worker Security (iter30 C110)
==================================================================

2 tools:
  - detect_tls_protocol_downgrade: Detect TLS protocol downgrade attacks,
    SSLv3/TLSv1.0 tolerance, HTTP cleartext fallback, insecure
    renegotiation, and MITM downgrade vulnerability.
  - audit_pwa_service_worker_security: Audit Progressive Web App and
    Service Worker security risks including cache poisoning, unvalidated
    fetch interception, scope hijack, insecure update, and XSS in worker.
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
# TLS Protocol Downgrade Patterns
# ──────────────────────────────────────────────────────────────

TLSDOWN_DEX_PATTERNS = {
    "sslv3_tlsv1_allowed": {
        "pattern": rb"(?:SSLv3|TLSv1\.0|TLSv1(?!\.)|SSLv2Hello|SSL_RSA|TLS_RSA)[^\x00]{0,300}(?:setEnabledProtocols|SSLContext\.getInstance|createSocket|connect|handshake)[^\x00]{0,200}(?!disable|remove|exclude|deny|reject|block)",
        "severity": "critical",
        "cwe": "CWE-327",
        "description": "Deprecated TLS protocol allowed (SSLv3/TLSv1.0 enabled; vulnerable to POODLE/BEAST attacks enabling session hijacking)",
    },
    "http_cleartext_fallback": {
        "pattern": rb"(?:http://|cleartext|usesCleartextTraffic|CLEARTEXT)[^\x00]{0,300}(?:fallback|retry|redirect|downgrade|alternate|backup)[^\x00]{0,200}(?:connect|fetch|request|load|open)[^\x00]{0,200}(?!block|deny|reject|prevent|error|throw|exception)",
        "severity": "high",
        "cwe": "CWE-319",
        "description": "HTTP cleartext fallback (HTTPS failure triggers fallback to unencrypted HTTP; enables trivial MITM interception)",
    },
    "insecure_renegotiation": {
        "pattern": rb"(?:renegotiation|renegotiate|rehandshake|SSLSession\.invalidate)[^\x00]{0,300}(?:allow|enable|permit|accept|support|unsafe|legacy)[^\x00]{0,200}(?!secure|safe|RFC5746|extendedMasterSecret|disable)",
        "severity": "high",
        "cwe": "CWE-757",
        "description": "Insecure TLS renegotiation (allows unsafe renegotiation without RFC 5746; enables plaintext injection via renegotiation attack)",
    },
    "mitm_downgrade_vulnerable": {
        "pattern": rb"(?:TLS_FALLBACK|fallback|downgrade|negotiat)[^\x00]{0,300}(?:cipher|protocol|version|suite)[^\x00]{0,200}(?:accept|allow|lower|minimum|any|all|AUTO)[^\x00]{0,200}(?!SCSV|signaling|reject|deny|minimum_tls_1_2|TLSv1\.2|TLSv1\.3)",
        "severity": "high",
        "cwe": "CWE-757",
        "description": "MITM protocol downgrade (no TLS_FALLBACK_SCSV; attacker can force lower protocol version via connection manipulation)",
    },
    "weak_key_exchange": {
        "pattern": rb"(?:DH_anon|ECDH_anon|NULL|EXPORT|RC4|DES(?!ede)|MD5withRSA|DHE_.*512|RSA_.*1024)[^\x00]{0,300}(?:cipher|suite|key|exchange|algorithm|encrypt)[^\x00]{0,200}(?!remove|exclude|disable|block|deny|deprecated)",
        "severity": "critical",
        "cwe": "CWE-326",
        "description": "Weak key exchange/cipher (anonymous DH, NULL cipher, EXPORT-grade, or RC4/DES; trivially breakable encryption)",
    },
}

TLSDOWN_SAFE_PATTERNS = {
    "tls13_enforced": rb"(?:TLSv1\.3|TLS_AES_256_GCM|TLS_CHACHA20|TLS_AES_128_GCM)[^\x00]{0,200}(?:only|required|minimum|enforce|setEnabledProtocols|getInstance)",
    "certificate_transparency": rb"(?:CertificateTransparency|SCT|SignedCertificateTimestamp|CTPolicy|CTVerifier)[^\x00]{0,200}(?:enable|verify|check|enforce|require)",
    "strong_cipher_only": rb"(?:GCM|CHACHA20|AES_256|ECDHE)[^\x00]{0,200}(?:only|required|whitelist|allowlist|setEnabledCipherSuites)",
}


class DetectTlsDowngradeInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditPwaSecurityInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_tls_protocol_downgrade", args_schema=DetectTlsDowngradeInput)
@standardize_tool_output
def detect_tls_protocol_downgrade(apk_path: str) -> Dict[str, Any]:
    """Detect TLS protocol downgrade vulnerabilities. Finds SSLv3/TLSv1.0
    tolerance, HTTP cleartext fallback, insecure renegotiation, MITM
    downgrade, and weak key exchange/cipher selection.

    Maps to CWE-327 (Broken Crypto Algorithm), CWE-319 (Cleartext
    Transmission), CWE-757 (Algorithm Downgrade), CWE-326 (Weak Encryption).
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
    for name, info in TLSDOWN_DEX_PATTERNS.items():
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
    for name, pattern in TLSDOWN_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_tls13 = any(s["pattern"] == "tls13_enforced" for s in safe_patterns)
    has_ct = any(s["pattern"] == "certificate_transparency" for s in safe_patterns)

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
        "tool": "detect_tls_protocol_downgrade",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_tls13": has_tls13,
        "has_ct": has_ct,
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

    if any(v["vulnerability"] == "sslv3_tlsv1_allowed" for v in vulnerabilities):
        result["remediation"].append(
            "Enforce TLSv1.2+ minimum; remove SSLv3/TLSv1.0/TLSv1.1 from enabled protocols; use SSLContext.getInstance('TLSv1.3')"
        )
    if any(v["vulnerability"] == "http_cleartext_fallback" for v in vulnerabilities):
        result["remediation"].append(
            "Never fallback to HTTP on TLS failure; set android:usesCleartextTraffic=false; fail-closed on certificate errors"
        )
    if any(v["vulnerability"] == "insecure_renegotiation" for v in vulnerabilities):
        result["remediation"].append(
            "Disable unsafe renegotiation; require RFC 5746 secure renegotiation; enable Extended Master Secret extension"
        )
    if any(v["vulnerability"] == "mitm_downgrade_vulnerable" for v in vulnerabilities):
        result["remediation"].append(
            "Implement TLS_FALLBACK_SCSV signaling; enforce minimum TLSv1.2; reject any protocol version below configured minimum"
        )
    if any(v["vulnerability"] == "weak_key_exchange" for v in vulnerabilities):
        result["remediation"].append(
            "Remove all anonymous, NULL, EXPORT, RC4, DES ciphers; use only ECDHE+AES-GCM or CHACHA20; enforce 2048+ bit DH parameters"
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
    ArtifactRegistry.register("detect_tls_protocol_downgrade", result)
    return result


# ──────────────────────────────────────────────────────────────
# PWA / Service Worker Security Patterns
# ──────────────────────────────────────────────────────────────

PWA_DEX_PATTERNS = {
    "sw_cache_poisoning": {
        "pattern": rb"(?:ServiceWorker|serviceWorker|CacheStorage|caches\.open|cache\.put|cache\.add)[^\x00]{0,300}(?:fetch|request|response|intercept|match)[^\x00]{0,200}(?!integrity|hash|validate|verify|checksum|signature|SRI)",
        "severity": "high",
        "cwe": "CWE-345",
        "description": "Service Worker cache poisoning (cached responses served without integrity validation; attacker can inject malicious content via network)",
    },
    "unvalidated_fetch_intercept": {
        "pattern": rb"(?:onfetch|addEventListener.*fetch|FetchEvent|respondWith)[^\x00]{0,300}(?:new Response|Response\.redirect|caches\.match|fetch\()[^\x00]{0,200}(?!origin|same-origin|cors|validate|verify|whitelist|allowlist)",
        "severity": "high",
        "cwe": "CWE-346",
        "description": "Unvalidated fetch interception (Service Worker intercepts requests without origin validation; enables phishing/credential theft via response manipulation)",
    },
    "sw_scope_hijack": {
        "pattern": rb"(?:navigator\.serviceWorker|ServiceWorkerRegistration|register)[^\x00]{0,300}(?:scope|/\"|/')[^\x00]{0,200}(?!restrictive|specific|limited|\/app\/|\/api\/)",
        "severity": "medium",
        "cwe": "CWE-284",
        "description": "Service Worker scope too broad (registered at root scope; compromised worker controls all app paths including auth/payment pages)",
    },
    "insecure_sw_update": {
        "pattern": rb"(?:ServiceWorker|serviceWorker|sw\.js|service-worker)[^\x00]{0,300}(?:update|install|activate|skipWaiting|claim)[^\x00]{0,200}(?!version|hash|integrity|checksum|signature|verify|validate|SRI)",
        "severity": "medium",
        "cwe": "CWE-494",
        "description": "Insecure Service Worker update (SW updated without integrity verification; MITM can inject malicious worker code during update)",
    },
    "xss_in_worker_context": {
        "pattern": rb"(?:importScripts|eval|Function\(|setTimeout.*string|setInterval.*string)[^\x00]{0,300}(?:ServiceWorker|Worker|SharedWorker|worker)[^\x00]{0,200}(?!trusted|sanitize|CSP|nonce|strict|safe)",
        "severity": "critical",
        "cwe": "CWE-79",
        "description": "XSS in worker context (dynamic script execution in Service Worker via importScripts/eval; enables persistent XSS with full app control)",
    },
}

PWA_SAFE_PATTERNS = {
    "subresource_integrity": rb"(?:integrity|SRI|subresourceIntegrity|sha256-|sha384-|sha512-)[^\x00]{0,200}(?:check|verify|validate|enforce|require|script|link|import)",
    "csp_worker_policy": rb"(?:Content-Security-Policy|CSP|worker-src|script-src)[^\x00]{0,200}(?:strict|nonce|self|none|report|unsafe-inline.*ban|block)",
    "sw_version_control": rb"(?:CACHE_VERSION|SW_VERSION|PRECACHE_MANIFEST|workbox|revision|hash)[^\x00]{0,200}(?:version|update|precache|manifest|integrity)",
}


@tool("audit_pwa_service_worker_security", args_schema=AuditPwaSecurityInput)
@standardize_tool_output
def audit_pwa_service_worker_security(apk_path: str) -> Dict[str, Any]:
    """Audit PWA and Service Worker security. Detects cache poisoning,
    unvalidated fetch interception, scope hijack, insecure updates,
    and XSS in worker context.

    Maps to CWE-345 (Insufficient Verification), CWE-346 (Origin
    Validation Error), CWE-284 (Access Control), CWE-494 (Download
    Without Integrity), CWE-79 (XSS).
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
    for name, info in PWA_DEX_PATTERNS.items():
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
    for name, pattern in PWA_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_sri = any(s["pattern"] == "subresource_integrity" for s in safe_patterns)
    has_csp = any(s["pattern"] == "csp_worker_policy" for s in safe_patterns)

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
        "tool": "audit_pwa_service_worker_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_sri": has_sri,
        "has_csp": has_csp,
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

    if any(v["vulnerability"] == "sw_cache_poisoning" for v in vulnerabilities):
        result["remediation"].append(
            "Validate cached responses with Subresource Integrity (SRI); use cache-busting version hashes; verify response origin before caching"
        )
    if any(v["vulnerability"] == "unvalidated_fetch_intercept" for v in vulnerabilities):
        result["remediation"].append(
            "Validate request origin in fetch handler; use same-origin policy; whitelist allowed URLs for SW interception"
        )
    if any(v["vulnerability"] == "sw_scope_hijack" for v in vulnerabilities):
        result["remediation"].append(
            "Restrict Service Worker scope to minimum required paths; avoid root-level registration; use Service-Worker-Allowed header"
        )
    if any(v["vulnerability"] == "insecure_sw_update" for v in vulnerabilities):
        result["remediation"].append(
            "Verify Service Worker integrity on update via hash comparison; use Workbox precaching with revision hashes; implement updatefound checks"
        )
    if any(v["vulnerability"] == "xss_in_worker_context" for v in vulnerabilities):
        result["remediation"].append(
            "Never use eval/Function() in workers; avoid dynamic importScripts; enforce strict CSP with worker-src directive; use nonce-based script loading"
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
    ArtifactRegistry.register("audit_pwa_service_worker_security", result)
    return result
