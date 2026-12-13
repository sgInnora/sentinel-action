#!/usr/bin/env python3
"""
Certificate Transparency & Zip Path Traversal Detection (iter30 C55)
=====================================================================

2 tools:
  - audit_certificate_transparency: Detect certificate validation bypasses,
    missing certificate pinning, custom TrustManagers that accept all certs,
    hostname verifier bypasses, and CT log enforcement gaps.
  - detect_zip_path_traversal: Find ZipSlip/path traversal vulnerabilities
    in zip extraction, archive decompression without path validation,
    and file overwrite via crafted archive entries.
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
# Certificate Transparency Patterns
# ──────────────────────────────────────────────────────────────

CERT_VULN_PATTERNS = {
    "trust_all_certs": {
        "pattern": rb"X509TrustManager[^\x00]{0,300}checkServerTrusted[^\x00]{0,200}(?:return|//|/\*)",
        "severity": "critical",
        "cwe": "CWE-295",
        "description": "Custom TrustManager that accepts all certificates (MitM vulnerable)",
    },
    "hostname_verifier_bypass": {
        "pattern": rb"HostnameVerifier[^\x00]{0,200}(?:return true|ALLOW_ALL|verify.*return true)",
        "severity": "critical",
        "cwe": "CWE-297",
        "description": "Hostname verifier bypass (accepts any hostname for any cert)",
    },
    "ssl_error_proceed": {
        "pattern": rb"onReceivedSslError[^\x00]{0,200}handler\.proceed|SslErrorHandler.*proceed",
        "severity": "critical",
        "cwe": "CWE-295",
        "description": "WebView SSL error handler proceeds on error (ignores cert validation)",
    },
    "no_cert_pinning": {
        "pattern": rb"(?:OkHttp|Retrofit|HttpsURLConnection)(?!.*CertificatePinner)(?!.*NetworkSecurityConfig)",
        "severity": "high",
        "cwe": "CWE-295",
        "description": "HTTPS client without certificate pinning (interception risk)",
    },
    "cleartext_traffic": {
        "pattern": rb'cleartextTrafficPermitted\s*=\s*"true"|usesCleartextTraffic.*true',
        "severity": "high",
        "cwe": "CWE-319",
        "description": "Cleartext traffic permitted (HTTP data interception)",
    },
    "self_signed_allowed": {
        "pattern": rb"(?:SSLContext\.getInstance|TrustManagerFactory)[^\x00]{0,300}(?:InsecureTrustManager|TrustAllCerts|NullTrustManager)",
        "severity": "critical",
        "cwe": "CWE-295",
        "description": "Self-signed certificate acceptance via custom trust manager",
    },
    "weak_tls_version": {
        "pattern": rb'SSLContext\.getInstance\([^)]*"(?:SSL|TLS|TLSv1(?:\.0)?)"',
        "severity": "high",
        "cwe": "CWE-326",
        "description": "Weak TLS version (SSL/TLS 1.0 vulnerable to POODLE/BEAST)",
    },
}

CERT_SAFE_PATTERNS = {
    "cert_pinner": rb"CertificatePinner|certificatePinner|sha256/",
    "network_security_config": rb"network_security_config|NetworkSecurityConfig|<domain-config",
    "ct_enforcement": rb"certificateTransparency|CertificateTransparency|SCT",
}


class AuditCertTransInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectZipPathInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_certificate_transparency", args_schema=AuditCertTransInput)
@standardize_tool_output
def audit_certificate_transparency(apk_path: str) -> Dict[str, Any]:
    """Audit certificate validation and transparency enforcement. Detects
    TrustManager bypasses, hostname verifier overrides, SSL error proceeding,
    missing certificate pinning, cleartext traffic, weak TLS versions, and
    self-signed certificate acceptance.

    Maps to CWE-295 (Improper Cert Validation), CWE-297 (Improper Host Validation),
    CWE-319 (Cleartext Transmission), CWE-326 (Inadequate Encryption Strength).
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

    combined = dex_data + manifest_data

    # Vulnerability scan
    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in CERT_VULN_PATTERNS.items():
        if re.search(info["pattern"], combined, re.DOTALL | re.IGNORECASE):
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
    for name, pattern in CERT_SAFE_PATTERNS.items():
        if re.search(pattern, combined, re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_cert_pinning = any(s["pattern"] == "cert_pinner" for s in safe_patterns)
    has_nsc = any(s["pattern"] == "network_security_config" for s in safe_patterns)
    has_ct = any(s["pattern"] == "ct_enforcement" for s in safe_patterns)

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
        "tool": "audit_certificate_transparency",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_cert_pinning": has_cert_pinning,
        "has_network_security_config": has_nsc,
        "has_ct_enforcement": has_ct,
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

    if any(v["vulnerability"] == "trust_all_certs" for v in vulnerabilities):
        result["remediation"].append(
            "Remove custom TrustManagers; use system default or NetworkSecurityConfig for cert validation"
        )
    if any(v["vulnerability"] == "hostname_verifier_bypass" for v in vulnerabilities):
        result["remediation"].append(
            "Remove ALLOW_ALL hostname verifier; use default strict hostname verification"
        )
    if not has_cert_pinning:
        result["remediation"].append(
            "Implement certificate pinning via OkHttp CertificatePinner or NetworkSecurityConfig <pin-set>"
        )
    if any(v["vulnerability"] == "weak_tls_version" for v in vulnerabilities):
        result["remediation"].append(
            "Enforce TLS 1.2+ minimum: SSLContext.getInstance('TLSv1.2') or 'TLSv1.3'"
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
    ArtifactRegistry.register("audit_certificate_transparency", result)
    return result


# ──────────────────────────────────────────────────────────────
# Zip Path Traversal Patterns
# ──────────────────────────────────────────────────────────────

ZIP_VULN_PATTERNS = {
    "zipslip_no_check": {
        "pattern": rb"ZipEntry[^\x00]{0,300}getName\(\)[^\x00]{0,300}(?:File|FileOutputStream|OutputStream)(?!.*(?:contains\(\"\.\.\"|startsWith|canonical))",
        "severity": "critical",
        "cwe": "CWE-22",
        "description": "Zip entry name used in file path without traversal check (ZipSlip)",
    },
    "zipentry_direct_file": {
        "pattern": rb"ZipEntry[^\x00]{0,200}getName\(\)[^\x00]{0,100}new File\(",
        "severity": "high",
        "cwe": "CWE-22",
        "description": "Zip entry name passed directly to File constructor",
    },
    "tar_extraction_unsafe": {
        "pattern": rb"TarArchiveEntry|TarInputStream[^\x00]{0,300}getName\(\)[^\x00]{0,200}File",
        "severity": "high",
        "cwe": "CWE-22",
        "description": "Tar archive extraction without path validation",
    },
    "gzip_no_limit": {
        "pattern": rb"GZIPInputStream[^\x00]{0,300}(?:read|write)(?!.*(?:limit|max|size))",
        "severity": "medium",
        "cwe": "CWE-409",
        "description": "GZIP decompression without size limit (zip bomb risk)",
    },
    "intent_zip_extract": {
        "pattern": rb"getIntent\(\)[^\x00]{0,300}(?:ZipInputStream|ZipFile|ZipEntry)",
        "severity": "high",
        "cwe": "CWE-22",
        "description": "Zip extraction from intent data (untrusted archive source)",
    },
    "download_extract": {
        "pattern": rb"(?:DownloadManager|HttpURLConnection|OkHttp)[^\x00]{0,500}(?:ZipInputStream|ZipFile|unzip)",
        "severity": "high",
        "cwe": "CWE-22",
        "description": "Downloaded archive extracted without integrity/path validation",
    },
}

ZIP_SAFE_PATTERNS = {
    "canonical_path_check": rb"getCanonicalPath|getCanonicalFile|toRealPath",
    "traversal_check": rb'contains\(\s*"\.\."|\.\.\\/|startsWith.*getAbsolutePath',
    "size_limit": rb"(?:MAX_SIZE|maxSize|sizeLimit|totalSize)[^\x00]{0,100}(?:>|>=|throw|reject)",
}


@tool("detect_zip_path_traversal_cert", args_schema=DetectZipPathInput)
@standardize_tool_output
def detect_zip_path_traversal_cert(apk_path: str) -> Dict[str, Any]:
    """Detect ZipSlip and archive path traversal vulnerabilities. Finds
    unsafe zip/tar extraction without path validation, file overwrite via
    crafted archive entries, zip bomb risk, and untrusted archive sources
    (intent data, downloads).

    Maps to CWE-22 (Path Traversal), CWE-409 (Improper Handling of
    Highly Compressed Data).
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

    # Vulnerability scan
    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in ZIP_VULN_PATTERNS.items():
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
    for name, pattern in ZIP_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_zip_usage = bool(re.search(rb"ZipInputStream|ZipFile|ZipEntry", dex_data))
    has_canonical_check = any(s["pattern"] == "canonical_path_check" for s in safe_patterns)
    has_traversal_check = any(s["pattern"] == "traversal_check" for s in safe_patterns)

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
        "tool": "detect_zip_path_traversal",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_zip_usage": has_zip_usage,
        "has_canonical_check": has_canonical_check,
        "has_traversal_check": has_traversal_check,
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

    if vulnerabilities and not has_canonical_check:
        result["remediation"].append(
            "Validate zip entry paths with getCanonicalPath(); reject entries containing '..'"
        )
    if any(v["vulnerability"] == "gzip_no_limit" for v in vulnerabilities):
        result["remediation"].append(
            "Set decompression size limits to prevent zip bomb attacks (e.g., max 100MB extracted)"
        )
    if any(
        v["vulnerability"] in ("intent_zip_extract", "download_extract") for v in vulnerabilities
    ):
        result["remediation"].append(
            "Verify archive integrity (checksum/signature) before extraction from untrusted sources"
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
    ArtifactRegistry.register("detect_zip_path_traversal", result)
    return result
