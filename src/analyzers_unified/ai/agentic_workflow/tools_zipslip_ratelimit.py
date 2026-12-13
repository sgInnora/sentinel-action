#!/usr/bin/env python3
"""
Zip Slip / Archive Extraction & Rate Limiting / Brute Force (iter30 C97)
========================================================================

2 tools:
  - detect_zip_slip_archive_risks: Detect unsafe archive extraction allowing
    path traversal (Zip Slip), arbitrary file overwrite, symlink following,
    and decompression bombs.
  - audit_rate_limiting_bruteforce: Detect missing rate limiting on
    authentication, absent account lockout, no CAPTCHA on sensitive
    endpoints, retry without backoff, and OTP brute force exposure.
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
    from src.analyzers_unified.formats.apk.api_endpoint_discovery import ApiEndpointDiscovery

    _HAS_API_ENDPOINT_DISCOVERY = True
except (ImportError, AttributeError):
    _HAS_API_ENDPOINT_DISCOVERY = False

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
# Zip Slip / Archive Extraction Patterns
# ──────────────────────────────────────────────────────────────

ZIPSLIP_DEX_PATTERNS = {
    "zip_path_traversal": {
        "pattern": rb"(?:ZipEntry|ZipInputStream|ZipFile|JarEntry|JarInputStream)[^\x00]{0,300}(?:getName|getEntry|entries)[^\x00]{0,200}(?:FileOutputStream|write|extract|copy|transfer)[^\x00]{0,200}(?!contains\(\"\.\.\"\)|startsWith|canonical|normalize|sanitize)",
        "severity": "critical",
        "cwe": "CWE-22",
        "description": "Zip Slip path traversal (archive entries with ../ not validated before extraction, allowing arbitrary file overwrite)",
    },
    "tar_path_traversal": {
        "pattern": rb"(?:TarArchiveEntry|TarInputStream|GzipInputStream|tar\.gz|\.tar)[^\x00]{0,300}(?:getName|extract|read|decompress)[^\x00]{0,200}(?:FileOutputStream|write|copy)[^\x00]{0,200}(?!canonical|normalize|sanitize|contains\(\"\.\.\"\))",
        "severity": "critical",
        "cwe": "CWE-22",
        "description": "Tar archive path traversal (tar entries with ../ not sanitized before file write)",
    },
    "symlink_following": {
        "pattern": rb"(?:ZipEntry|TarArchiveEntry|JarEntry)[^\x00]{0,300}(?:isSymbolicLink|isLink|symlink|SYMLINK)[^\x00]{0,200}(?:extract|resolve|follow|read|copy)[^\x00]{0,200}(?!reject|skip|ignore|block|check)",
        "severity": "high",
        "cwe": "CWE-59",
        "description": "Symlink following in archive extraction (symbolic links in archives resolved to arbitrary paths)",
    },
    "decompression_bomb": {
        "pattern": rb"(?:ZipInputStream|GZIPInputStream|InflaterInputStream|decompress)[^\x00]{0,300}(?:read|extract|inflate|getNextEntry)[^\x00]{0,200}(?!maxSize|limit|threshold|SIZE_LIMIT|MAX_ENTRY|checkSize|ratio)",
        "severity": "high",
        "cwe": "CWE-409",
        "description": "No decompression bomb protection (archive extraction without size limits enables DoS via zip bomb)",
    },
    "arbitrary_file_write": {
        "pattern": rb"(?:getExternalStorage|getCacheDir|getFilesDir|openFileOutput)[^\x00]{0,300}(?:ZipEntry|archive|download|receive)[^\x00]{0,200}(?:write|save|store|create)[^\x00]{0,200}(?!validate|sanitize|whitelist|allowedPath)",
        "severity": "high",
        "cwe": "CWE-73",
        "description": "Arbitrary file write from archive (downloaded/received archives extracted to app storage without path validation)",
    },
}

ZIPSLIP_SAFE_PATTERNS = {
    "path_validation": rb"(?:canonical|canonicalPath|normalize|getCanonicalPath|toRealPath)[^\x00]{0,200}(?:startsWith|contains|check|validate|compare|destinationDir)",
    "size_limit": rb"(?:MAX_SIZE|SIZE_LIMIT|maxEntrySize|maxDecompressed|threshold|ratio)[^\x00]{0,200}(?:check|validate|exceed|limit|abort|close)",
    "entry_sanitize": rb"(?:sanitize|cleanPath|removeDotDot|validateEntry|filterEntry)[^\x00]{0,200}(?:zipEntry|tarEntry|archiveEntry|getName|path)",
}


class DetectZipSlipInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditRateLimitInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_zip_slip_archive_risks", args_schema=DetectZipSlipInput)
@standardize_tool_output
def detect_zip_slip_archive_risks(apk_path: str) -> Dict[str, Any]:
    """Detect Zip Slip and archive extraction vulnerabilities. Finds
    path traversal in zip/tar extraction, symlink following, decompression
    bombs, and arbitrary file write from archives.

    Maps to CWE-22 (Path Traversal), CWE-59 (Symlink Following),
    CWE-409 (Decompression Bomb), CWE-73 (External File Control).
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
    for name, info in ZIPSLIP_DEX_PATTERNS.items():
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
    for name, pattern in ZIPSLIP_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_path_validation = any(s["pattern"] == "path_validation" for s in safe_patterns)
    has_size_limit = any(s["pattern"] == "size_limit" for s in safe_patterns)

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
        "tool": "detect_zip_slip_archive_risks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_path_validation": has_path_validation,
        "has_size_limit": has_size_limit,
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

    if any(v["vulnerability"] == "zip_path_traversal" for v in vulnerabilities):
        result["remediation"].append(
            "Validate archive entry names with getCanonicalPath; reject entries containing ../ or absolute paths before extraction"
        )
    if any(v["vulnerability"] == "tar_path_traversal" for v in vulnerabilities):
        result["remediation"].append(
            "Sanitize tar entry names; ensure extracted path starts with intended destination directory via canonical path comparison"
        )
    if any(v["vulnerability"] == "decompression_bomb" for v in vulnerabilities):
        result["remediation"].append(
            "Enforce size limits on archive extraction (max total size and per-entry size); abort on compression ratio > 100:1"
        )
    if any(v["vulnerability"] == "symlink_following" for v in vulnerabilities):
        result["remediation"].append(
            "Skip or reject symbolic link entries in archives; never resolve symlinks during extraction"
        )
    if any(v["vulnerability"] == "arbitrary_file_write" for v in vulnerabilities):
        result["remediation"].append(
            "Whitelist allowed extraction paths; validate destination against app-private directory before writing"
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
    ArtifactRegistry.register("detect_zip_slip_archive_risks", result)
    return result


# ──────────────────────────────────────────────────────────────
# Rate Limiting / Brute Force Protection Patterns
# ──────────────────────────────────────────────────────────────

RATELIMIT_DEX_PATTERNS = {
    "no_login_rate_limit": {
        "pattern": rb"(?:login|authenticate|signIn|verifyPassword)[^\x00]{0,300}(?:HttpURLConnection|OkHttpClient|Retrofit|Volley|send|post|request)[^\x00]{0,200}(?!rateLimit|throttle|delay|backoff|cooldown|attempt|maxRetries)",
        "severity": "high",
        "cwe": "CWE-307",
        "description": "No rate limiting on login endpoint (authentication requests not throttled, enabling credential brute forcing)",
    },
    "no_account_lockout": {
        "pattern": rb"(?:login|authenticate|verifyPassword|checkCredential)[^\x00]{0,300}(?:fail|error|incorrect|invalid|wrong)[^\x00]{0,200}(?!lockout|lock|block|suspend|disable|freeze|maxAttempts|failedAttempts)",
        "severity": "high",
        "cwe": "CWE-307",
        "description": "No account lockout after failed attempts (accounts not locked after repeated authentication failures)",
    },
    "otp_brute_force": {
        "pattern": rb"(?:OTP|otp|verificationCode|smsCode|pinCode|twoFactor|2FA)[^\x00]{0,300}(?:verify|validate|check|confirm|submit)[^\x00]{0,200}(?!rateLimit|throttle|maxAttempts|expire|timeout|lockout|delay)",
        "severity": "critical",
        "cwe": "CWE-307",
        "description": "OTP brute force possible (OTP verification without rate limit or max attempt cap; 4-6 digit codes easily brute forced)",
    },
    "no_captcha_sensitive": {
        "pattern": rb"(?:register|signup|createAccount|resetPassword|forgotPassword)[^\x00]{0,300}(?:HttpURLConnection|OkHttpClient|Retrofit|post|submit|request)[^\x00]{0,200}(?!captcha|reCAPTCHA|hCaptcha|turnstile|challenge|humanVerify)",
        "severity": "medium",
        "cwe": "CWE-804",
        "description": "No CAPTCHA on sensitive endpoint (registration/password reset without bot protection enables automation abuse)",
    },
    "retry_no_backoff": {
        "pattern": rb"(?:retry|retryCount|attempt|loop|while)[^\x00]{0,300}(?:authenticate|login|verify|request|send)[^\x00]{0,200}(?!exponentialBackoff|backoff|delay|sleep|Thread\.sleep|wait|incremental)",
        "severity": "medium",
        "cwe": "CWE-799",
        "description": "Retry without exponential backoff (failed requests retried immediately without progressive delay)",
    },
}

RATELIMIT_SAFE_PATTERNS = {
    "rate_limiting": rb"(?:rateLimit|rateLimiter|throttle|RateLimitInterceptor|TokenBucket|SlidingWindow)[^\x00]{0,200}(?:check|apply|enforce|intercept|limit|acquire|tryAcquire)",
    "account_lockout": rb"(?:lockout|accountLock|maxAttempts|failedAttempts|lockDuration|LOCK_THRESHOLD)[^\x00]{0,200}(?:lock|block|suspend|disable|freeze|increment|check)",
    "backoff_strategy": rb"(?:exponentialBackoff|backoff|RetryPolicy|retryWithDelay|progressiveDelay)[^\x00]{0,200}(?:retry|wait|sleep|delay|calculate|apply)",
}


@tool("audit_rate_limiting_bruteforce", args_schema=AuditRateLimitInput)
@standardize_tool_output
def audit_rate_limiting_bruteforce(apk_path: str) -> Dict[str, Any]:
    """Audit rate limiting and brute force protection. Detects missing
    rate limiting on login, absent account lockout, OTP brute force
    exposure, no CAPTCHA on sensitive endpoints, and retry without
    exponential backoff.

    Maps to CWE-307 (Brute Force), CWE-804 (Guessable CAPTCHA),
    CWE-799 (Improper Interaction Frequency).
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
    for name, info in RATELIMIT_DEX_PATTERNS.items():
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
    for name, pattern in RATELIMIT_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_rate_limiting = any(s["pattern"] == "rate_limiting" for s in safe_patterns)
    has_account_lockout = any(s["pattern"] == "account_lockout" for s in safe_patterns)
    has_backoff = any(s["pattern"] == "backoff_strategy" for s in safe_patterns)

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
        "tool": "audit_rate_limiting_bruteforce",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_rate_limiting": has_rate_limiting,
        "has_account_lockout": has_account_lockout,
        "has_backoff": has_backoff,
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

    if any(v["vulnerability"] == "no_login_rate_limit" for v in vulnerabilities):
        result["remediation"].append(
            "Implement server-side rate limiting on authentication endpoints (max 5 attempts per minute per IP/account)"
        )
    if any(v["vulnerability"] == "no_account_lockout" for v in vulnerabilities):
        result["remediation"].append(
            "Lock accounts after 5 consecutive failed login attempts; require CAPTCHA or email verification to unlock"
        )
    if any(v["vulnerability"] == "otp_brute_force" for v in vulnerabilities):
        result["remediation"].append(
            "Limit OTP verification to 3 attempts per code; enforce code expiration (5 min) and progressive delay between attempts"
        )
    if any(v["vulnerability"] == "no_captcha_sensitive" for v in vulnerabilities):
        result["remediation"].append(
            "Add reCAPTCHA/hCaptcha/Turnstile to registration and password reset forms to prevent automated abuse"
        )
    if any(v["vulnerability"] == "retry_no_backoff" for v in vulnerabilities):
        result["remediation"].append(
            "Implement exponential backoff for failed requests (1s, 2s, 4s, 8s...); add jitter to prevent thundering herd"
        )

    # Backend integration (quality deepening)
    if _HAS_API_ENDPOINT_DISCOVERY:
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
    ArtifactRegistry.register("audit_rate_limiting_bruteforce", result)
    return result
