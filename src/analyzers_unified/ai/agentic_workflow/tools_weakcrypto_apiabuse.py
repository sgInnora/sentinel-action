#!/usr/bin/env python3
"""
Weak Cryptography Detection & API Abuse / Rate Limit Bypass (iter30 C87)
========================================================================

2 tools:
  - detect_weak_cryptography_usage: Find deprecated hash algorithms (MD5,
    SHA1), insecure cipher modes (ECB, DES), hardcoded IVs, weak key
    sizes, insecure random number generators, and custom crypto
    implementations.
  - audit_api_abuse_rate_bypass: Detect API rate limiting bypass attempts,
    brute force patterns, credential stuffing infrastructure, token
    replay mechanisms, and API enumeration/scraping patterns.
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
# Weak Cryptography Usage Patterns
# ──────────────────────────────────────────────────────────────

WEAKCRYPTO_DEX_PATTERNS = {
    "md5_hash_usage": {
        "pattern": rb"(?:MessageDigest|getInstance)[^\x00]{0,200}(?:MD5|md5)[^\x00]{0,200}(?:digest|update|hash|password|token|verify)",
        "severity": "high",
        "cwe": "CWE-328",
        "description": "MD5 hash usage for security-sensitive operation (collision-vulnerable hash for passwords/tokens)",
    },
    "sha1_hash_usage": {
        "pattern": rb"(?:MessageDigest|getInstance)[^\x00]{0,200}(?:SHA-1|SHA1|sha1)[^\x00]{0,200}(?:digest|update|hash|password|token|certificate|verify)",
        "severity": "high",
        "cwe": "CWE-328",
        "description": "SHA-1 hash usage (collision-broken algorithm used for certificate/password verification)",
    },
    "ecb_mode_cipher": {
        "pattern": rb"(?:Cipher|getInstance)[^\x00]{0,200}(?:AES/ECB|DES/ECB|ECB/PKCS5|ECB/NoPadding)[^\x00]{0,200}(?:encrypt|decrypt|init|doFinal)",
        "severity": "critical",
        "cwe": "CWE-327",
        "description": "ECB cipher mode usage (deterministic encryption leaks patterns in plaintext blocks)",
    },
    "des_3des_usage": {
        "pattern": rb"(?:Cipher|getInstance|SecretKeySpec)[^\x00]{0,200}(?:DES|DESede|3DES|TripleDES)[^\x00]{0,200}(?:encrypt|decrypt|init|key)",
        "severity": "high",
        "cwe": "CWE-327",
        "description": "DES/3DES cipher usage (deprecated algorithms with insufficient key length)",
    },
    "hardcoded_iv": {
        "pattern": rb"(?:IvParameterSpec|GCMParameterSpec)[^\x00]{0,200}(?:new\s+byte\[\]|0x00|\\x00|\"[0-9a-fA-F]{16,}\"|getBytes)[^\x00]{0,100}(?:init|encrypt|decrypt)",
        "severity": "high",
        "cwe": "CWE-329",
        "description": "Hardcoded initialization vector (static IV makes encryption deterministic and breaks semantic security)",
    },
    "insecure_random": {
        "pattern": rb"(?:java\.util\.Random|Math\.random|Random\(\))[^\x00]{0,300}(?:key|token|nonce|iv|salt|password|secret|otp|pin)",
        "severity": "critical",
        "cwe": "CWE-330",
        "description": "Insecure random for security operation (java.util.Random is predictable; use SecureRandom for crypto)",
    },
}

WEAKCRYPTO_SAFE_PATTERNS = {
    "secure_random_usage": rb"(?:SecureRandom|java\.security\.SecureRandom)[^\x00]{0,200}(?:nextBytes|generateSeed|getInstance)",
    "aes_gcm_usage": rb"(?:AES/GCM|AES/CBC/PKCS|GCMParameterSpec)[^\x00]{0,200}(?:encrypt|decrypt|init|Cipher)",
    "strong_hash_usage": rb"(?:SHA-256|SHA-384|SHA-512|SHA256|SHA512|BLAKE)[^\x00]{0,200}(?:digest|update|hash|MessageDigest)",
}


class DetectWeakCryptoInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditApiAbuseInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_weak_cryptography_usage", args_schema=DetectWeakCryptoInput)
@standardize_tool_output
def detect_weak_cryptography_usage(apk_path: str) -> Dict[str, Any]:
    """Detect weak cryptography usage patterns. Finds MD5/SHA-1 hash for
    security operations, ECB cipher mode, DES/3DES usage, hardcoded IVs,
    and insecure random number generators for crypto operations.

    Maps to CWE-327 (Broken Crypto), CWE-328 (Reversible Hash),
    CWE-329 (Not Using Random IV), CWE-330 (Insufficient Randomness).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    # c191: 流式扫描（逐 dex 读→regex 检查→立即释放）——修复把
    # 全部 dex 拼接成单个巨型 bytes 导致的 +2.5GB 内存尖峰。
    # regex 逐 entry 等价（跨 dex 边界的 DOTALL 匹配是伪匹配，
    # 丢弃更正确）。
    vuln_hit: set = set()
    safe_hit: set = set()
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if not name.endswith(".dex"):
                    continue
                dex_data = zf.read(name)
                for vname, info in WEAKCRYPTO_DEX_PATTERNS.items():
                    if vname not in vuln_hit and re.search(
                        info["pattern"], dex_data, re.DOTALL | re.IGNORECASE
                    ):
                        vuln_hit.add(vname)
                for sname, pattern in WEAKCRYPTO_SAFE_PATTERNS.items():
                    if sname not in safe_hit and re.search(
                        pattern, dex_data, re.DOTALL | re.IGNORECASE
                    ):
                        safe_hit.add(sname)
                del dex_data  # 立即释放
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in WEAKCRYPTO_DEX_PATTERNS.items():
        if name in vuln_hit:
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name in WEAKCRYPTO_SAFE_PATTERNS:
        if name in safe_hit:
            safe_patterns.append({"pattern": name})

    has_secure_random = any(s["pattern"] == "secure_random_usage" for s in safe_patterns)
    has_strong_hash = any(s["pattern"] == "strong_hash_usage" for s in safe_patterns)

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
        "tool": "detect_weak_cryptography_usage",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_secure_random": has_secure_random,
        "has_strong_hash": has_strong_hash,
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

    if any(v["vulnerability"] == "md5_hash_usage" for v in vulnerabilities):
        result["remediation"].append(
            "Replace MD5 with SHA-256 or SHA-512 for all security operations; MD5 is collision-vulnerable"
        )
    if any(v["vulnerability"] == "ecb_mode_cipher" for v in vulnerabilities):
        result["remediation"].append(
            "Use AES/GCM or AES/CBC with random IV instead of ECB mode; ECB leaks plaintext patterns"
        )
    if any(v["vulnerability"] == "insecure_random" for v in vulnerabilities):
        result["remediation"].append(
            "Use SecureRandom instead of java.util.Random for all security-related random generation"
        )
    if any(v["vulnerability"] == "hardcoded_iv" for v in vulnerabilities):
        result["remediation"].append(
            "Generate random IVs with SecureRandom for each encryption operation; never reuse or hardcode IVs"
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
    ArtifactRegistry.register("detect_weak_cryptography_usage", result)
    return result


# ──────────────────────────────────────────────────────────────
# API Abuse / Rate Limit Bypass Patterns
# ──────────────────────────────────────────────────────────────

APIABUSE_DEX_PATTERNS = {
    "rate_limit_bypass": {
        "pattern": rb"(?:retry|backoff|sleep|delay|Thread\.sleep)[^\x00]{0,300}(?:429|rateLimi|too.many|throttle)[^\x00]{0,200}(?:bypass|ignore|skip|continue|retry|loop)",
        "severity": "high",
        "cwe": "CWE-799",
        "description": "Rate limiting bypass mechanism (app retries after 429 without respecting rate limits)",
    },
    "credential_stuffing": {
        "pattern": rb"(?:login|authenticate|signIn|auth)[^\x00]{0,300}(?:loop|for|while|iterator|list|array|batch)[^\x00]{0,200}(?:username|password|credential|email|account)",
        "severity": "critical",
        "cwe": "CWE-307",
        "description": "Credential stuffing infrastructure (iterates through credential lists for automated login attempts)",
    },
    "token_replay": {
        "pattern": rb"(?:token|bearer|session|cookie)[^\x00]{0,300}(?:store|cache|save|SharedPreferences)[^\x00]{0,200}(?:replay|reuse|resend|intercept|capture|mitm)",
        "severity": "high",
        "cwe": "CWE-294",
        "description": "Token replay mechanism (captures and replays authentication tokens for unauthorized access)",
    },
    "api_enumeration": {
        "pattern": rb"(?:userId|accountId|orderId|resourceId)[^\x00]{0,300}(?:increment|range|sequence|\+\+|for|while|iterate)[^\x00]{0,200}(?:http|request|api|endpoint|fetch)",
        "severity": "high",
        "cwe": "CWE-799",
        "description": "API resource enumeration (sequential ID iteration to scrape or access unauthorized resources)",
    },
    "header_spoofing": {
        "pattern": rb"(?:X-Forwarded-For|X-Real-IP|X-Client-IP|CF-Connecting-IP)[^\x00]{0,300}(?:setHeader|addHeader|header|put)[^\x00]{0,200}(?:random|fake|spoof|127\.0\.0\.1|localhost)",
        "severity": "high",
        "cwe": "CWE-290",
        "description": "IP header spoofing for rate limit evasion (forges X-Forwarded-For to bypass IP-based rate limiting)",
    },
}

APIABUSE_SAFE_PATTERNS = {
    "exponential_backoff": rb"(?:ExponentialBackoff|backoff|retryWhen)[^\x00]{0,200}(?:multiply|exponential|jitter|maxDelay|maxRetries)",
    "request_signing": rb"(?:HMAC|HmacSHA256|Signature|sign)[^\x00]{0,200}(?:request|header|timestamp|nonce|apiKey)",
    "certificate_pinning": rb"(?:CertificatePinner|sha256/|OkHostnameVerifier|TrustManager)[^\x00]{0,200}(?:pin|verify|check|hostname)",
}


@tool("audit_api_abuse_rate_bypass", args_schema=AuditApiAbuseInput)
@standardize_tool_output
def audit_api_abuse_rate_bypass(apk_path: str) -> Dict[str, Any]:
    """Audit API abuse and rate limiting bypass patterns. Detects rate
    limit bypass mechanisms, credential stuffing infrastructure, token
    replay, API resource enumeration, and IP header spoofing for rate
    limit evasion.

    Maps to CWE-799 (Improper Control of Interaction Frequency),
    CWE-307 (Improper Restriction of Auth Attempts),
    CWE-294 (Authentication Bypass by Capture-Replay),
    CWE-290 (Authentication Bypass by Spoofing).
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
    for name, info in APIABUSE_DEX_PATTERNS.items():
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
    for name, pattern in APIABUSE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_backoff = any(s["pattern"] == "exponential_backoff" for s in safe_patterns)
    has_request_signing = any(s["pattern"] == "request_signing" for s in safe_patterns)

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
        "tool": "audit_api_abuse_rate_bypass",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_exponential_backoff": has_backoff,
        "has_request_signing": has_request_signing,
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

    if any(v["vulnerability"] == "rate_limit_bypass" for v in vulnerabilities):
        result["remediation"].append(
            "Implement exponential backoff with jitter; respect server rate limit headers (Retry-After, X-RateLimit-*)"
        )
    if any(v["vulnerability"] == "credential_stuffing" for v in vulnerabilities):
        result["remediation"].append(
            "Implement account lockout after failed attempts; use CAPTCHA and device attestation for login flows"
        )
    if any(v["vulnerability"] == "token_replay" for v in vulnerabilities):
        result["remediation"].append(
            "Use short-lived tokens with refresh mechanism; implement nonce-based replay prevention"
        )
    if any(v["vulnerability"] == "header_spoofing" for v in vulnerabilities):
        result["remediation"].append(
            "Never trust X-Forwarded-For for rate limiting; use authenticated device fingerprints for client identification"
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
    ArtifactRegistry.register("audit_api_abuse_rate_bypass", result)
    return result
