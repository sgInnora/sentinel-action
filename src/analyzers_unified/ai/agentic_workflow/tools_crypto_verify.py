#!/usr/bin/env python3
"""
Crypto Key Extraction & Multi-LLM Verification Tools (iter30 C43 — P0 G-006/G-009)
====================================================================================

2 tools:
  - extract_crypto_materials: Automated discovery of hardcoded keys, IVs, certs,
    and crypto API patterns from DEX/native layers with key vault aggregation
  - verify_findings_consensus: Multi-source vulnerability finding verification with
    confidence scoring based on cross-tool agreement and evidence quality
"""

import base64
import hashlib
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

# Backend integration: crypto analysis engines
try:
    from src.analyzers_unified.binary.crypto_analyzer import CryptoAnalyzer

    _HAS_CRYPTO_ANALYZER = True
except (ImportError, SyntaxError):
    _HAS_CRYPTO_ANALYZER = False

try:
    from src.analyzers_unified.binary.crypto_advanced import AdvancedCryptoAnalyzer

    _HAS_CRYPTO_BACKEND = True
except ImportError:
    _HAS_CRYPTO_BACKEND = False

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
# Crypto Material Detection Patterns
# ──────────────────────────────────────────────────────────────

# Java Crypto API patterns
JAVA_CRYPTO_PATTERNS = [
    {
        "pattern": rb"Cipher\.getInstance\([\"']([A-Z][A-Za-z0-9/]+)[\"']\)",
        "name": "cipher_algorithm",
        "category": "algorithm",
    },
    {
        "pattern": rb"SecretKeySpec\(|SecretKey|javax\.crypto\.spec",
        "name": "secret_key_spec",
        "category": "key_construction",
    },
    {
        "pattern": rb"IvParameterSpec\(|GCMParameterSpec\(",
        "name": "iv_spec",
        "category": "iv_construction",
    },
    {
        "pattern": rb"KeyGenerator\.getInstance|KeyPairGenerator",
        "name": "key_generation",
        "category": "key_generation",
    },
    {
        "pattern": rb"MessageDigest\.getInstance\([\"']([A-Z0-9\-]+)[\"']\)",
        "name": "hash_algorithm",
        "category": "hashing",
    },
    {"pattern": rb"Mac\.getInstance|HmacSHA|HMAC", "name": "mac_algorithm", "category": "mac"},
    {
        "pattern": rb"PBKDF2|PBEKeySpec|SecretKeyFactory",
        "name": "kdf",
        "category": "key_derivation",
    },
    {
        "pattern": rb"KeyStore\.getInstance|\.load\(.*getBytes|\.getKey\(",
        "name": "keystore_access",
        "category": "keystore",
    },
    {
        "pattern": rb"TrustManager|X509TrustManager|SSLContext",
        "name": "ssl_context",
        "category": "ssl",
    },
]

# Native Crypto API patterns (OpenSSL/BoringSSL)
NATIVE_CRYPTO_PATTERNS = [
    {
        "pattern": rb"EVP_EncryptInit|EVP_DecryptInit|EVP_CipherInit",
        "name": "evp_cipher",
        "category": "native_cipher",
    },
    {
        "pattern": rb"AES_set_encrypt_key|AES_set_decrypt_key|AES_cbc_encrypt",
        "name": "aes_direct",
        "category": "native_aes",
    },
    {
        "pattern": rb"RSA_public_encrypt|RSA_private_decrypt|RSA_sign",
        "name": "rsa_ops",
        "category": "native_rsa",
    },
    {
        "pattern": rb"EC_KEY_new|ECDSA_sign|ECDH_compute_key",
        "name": "ec_ops",
        "category": "native_ec",
    },
    {
        "pattern": rb"SHA256_Init|SHA256_Update|SHA256_Final|SHA1_Init",
        "name": "native_hash",
        "category": "native_hash",
    },
    {
        "pattern": rb"RAND_bytes|RAND_pseudo_bytes|arc4random",
        "name": "rng",
        "category": "native_rng",
    },
]

# Hardcoded key/secret patterns
HARDCODED_KEY_PATTERNS = [
    {
        "pattern": rb"(?:secret|key|password|token|apikey|api_key|auth)[\s=:]+[\"']([A-Za-z0-9+/=]{16,})[\"']",
        "name": "generic_secret",
        "category": "hardcoded_key",
        "min_entropy": 3.0,
    },
    {
        "pattern": rb"(?:AES|DES|RSA|SECRET)[\s_]*(?:KEY|key)[\s=:]+[\"']([A-Za-z0-9+/=]{8,})[\"']",
        "name": "crypto_key_literal",
        "category": "hardcoded_key",
        "min_entropy": 3.0,
    },
    {
        "pattern": rb"-----BEGIN (?:RSA |EC |DSA )?(?:PRIVATE|PUBLIC) KEY-----",
        "name": "pem_key",
        "category": "embedded_cert",
    },
    {"pattern": rb"-----BEGIN CERTIFICATE-----", "name": "pem_cert", "category": "embedded_cert"},
    {
        "pattern": rb"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A|MIIB[A-Za-z0-9+/]",
        "name": "der_key_b64",
        "category": "embedded_key",
    },
    {
        "pattern": rb"[\"']([0-9a-fA-F]{32,64})[\"']",
        "name": "hex_key_candidate",
        "category": "hex_key",
        "min_entropy": 3.5,
    },
]

# Weak crypto indicators
WEAK_CRYPTO_PATTERNS = [
    {
        "pattern": rb"DES/|DESede|Blowfish|RC4|RC2",
        "name": "weak_cipher",
        "severity": "high",
        "cwe": "CWE-327",
    },
    {"pattern": rb"ECB\b|/ECB/", "name": "ecb_mode", "severity": "high", "cwe": "CWE-327"},
    {"pattern": rb"MD5|md5", "name": "weak_hash_md5", "severity": "medium", "cwe": "CWE-328"},
    {
        "pattern": rb"SHA-?1\b|SHA1\b",
        "name": "weak_hash_sha1",
        "severity": "medium",
        "cwe": "CWE-328",
    },
    {
        "pattern": rb"NoPadding|PKCS1Padding",
        "name": "weak_padding",
        "severity": "medium",
        "cwe": "CWE-780",
    },
    {
        "pattern": rb"SecureRandom\(\)|new Random\(\)",
        "name": "weak_random",
        "severity": "high",
        "cwe": "CWE-330",
    },
    {
        "pattern": rb"TrustAllCerts|AllowAllHostnames|ALLOW_ALL_HOSTNAME",
        "name": "trust_all",
        "severity": "critical",
        "cwe": "CWE-295",
    },
]


def _shannon_entropy_str(s: str) -> float:
    """Calculate Shannon entropy of a string."""
    import math

    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    return -sum(
        (count / length) * math.log2(count / length) for count in freq.values() if count > 0
    )


class ExtractCryptoInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")
    scan_native: bool = Field(True, description="Also scan native .so libraries")


class VerifyFindingsInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK under analysis")
    min_confidence: float = Field(0.5, description="Minimum confidence threshold (0.0-1.0)")


# ──────────────────────────────────────────────────────────────
# Tool 1: extract_crypto_materials
# ──────────────────────────────────────────────────────────────


@tool("extract_crypto_materials", args_schema=ExtractCryptoInput)
@standardize_tool_output
def extract_crypto_materials(apk_path: str, scan_native: bool = True) -> Dict[str, Any]:
    """Extract ALL cryptographic materials from an APK — hardcoded keys, IVs,
    certificates, algorithm usage, and weak crypto patterns. Builds a key vault
    of discovered materials for downstream analysis.

    Scans:
    - Java Crypto API usage (Cipher, KeySpec, IV, KDF, KeyStore, SSL)
    - Native crypto (OpenSSL/BoringSSL EVP, AES, RSA, EC, SHA)
    - Hardcoded secrets (key literals, PEM certs, hex keys, base64 tokens)
    - Weak crypto indicators (DES, ECB, MD5, SHA1, TrustAllCerts)

    Returns key vault with material fingerprints and weakness assessment.
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    # c145: 流式收集——只记录文件名，内容逐个读（峰值 = 单文件大小，
    # 修复 c143 观察的 +5.7GB 内存尖峰：全量拼接 + scan_data 复制）
    dex_names: List[str] = []
    native_lib_names: List[str] = []
    dex_total = native_total = 0

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for info in zf.infolist():
                if info.filename.endswith(".dex"):
                    dex_names.append(info.filename)
                    dex_total += info.file_size
                elif info.filename.endswith(".so") and scan_native:
                    native_lib_names.append(info.filename)
                    native_total += info.file_size
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    if not dex_names:
        return {"error": "No DEX files found in APK"}

    # Backend integration: Try advanced crypto analyzer
    backend_crypto_findings = []
    if _HAS_CRYPTO_BACKEND:
        try:
            adv_analyzer = AdvancedCryptoAnalyzer()
            adv_result = adv_analyzer.analyze(apk_path)
            if adv_result:
                backend_crypto_findings = (
                    adv_result if isinstance(adv_result, list) else [adv_result]
                )
        except Exception as e:
            logger.debug(f"AdvancedCryptoAnalyzer failed: {e}, continuing with regex")

    # 1. Java Crypto API detection（c145: 逐 dex 流式，不物化 matches）
    java_crypto: List[Dict[str, Any]] = []
    java_counts: Dict[str, int] = {}
    java_samples: Dict[str, List[str]] = {}
    with zipfile.ZipFile(apk_path, "r") as zf:
        for dex_name in dex_names:
            dex_bytes = zf.read(dex_name)
            for pat in JAVA_CRYPTO_PATTERNS:
                n_pat = 0
                for m in re.finditer(pat["pattern"], dex_bytes):
                    n_pat += 1
                    if len(java_samples.setdefault(pat["name"], [])) < 3:
                        java_samples[pat["name"]].append(
                            m.group(0).decode("utf-8", errors="replace")[:100]
                        )
                if n_pat:
                    java_counts[pat["name"]] = java_counts.get(pat["name"], 0) + n_pat
            del dex_bytes
    for pat in JAVA_CRYPTO_PATTERNS:
        cnt = java_counts.get(pat["name"], 0)
        if cnt:
            java_crypto.append(
                {
                    "name": pat["name"],
                    "category": pat["category"],
                    "count": cnt,
                    "samples": java_samples.get(pat["name"], []),
                }
            )

    # 2. Native Crypto detection（c145: 逐 so 流式）
    native_crypto: List[Dict[str, Any]] = []
    native_counts: Dict[str, int] = {}
    if scan_native and native_lib_names:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for so_name in native_lib_names:
                so_bytes = zf.read(so_name)
                for pat in NATIVE_CRYPTO_PATTERNS:
                    n_pat = sum(1 for _ in re.finditer(pat["pattern"], so_bytes))
                    if n_pat:
                        native_counts[pat["name"]] = native_counts.get(pat["name"], 0) + n_pat
                del so_bytes
    for pat in NATIVE_CRYPTO_PATTERNS:
        cnt = native_counts.get(pat["name"], 0)
        if cnt:
            native_crypto.append(
                {
                    "name": pat["name"],
                    "category": pat["category"],
                    "count": cnt,
                }
            )

    # c145: 流式迭代所有扫描文件（dex + so）——替代 scan_data 全量拼接
    def _iter_scan_chunks() -> None:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in dex_names + (native_lib_names if scan_native else []):
                yield zf.read(name)

    # 3. Hardcoded key extraction
    key_vault: List[Dict[str, Any]] = []
    for pat in HARDCODED_KEY_PATTERNS:
        matches = [m for chunk in _iter_scan_chunks() for m in re.finditer(pat["pattern"], chunk)][
            :10
        ]
        for m in matches[:10]:  # Limit to 10 per pattern
            raw_match = m.group(0).decode("utf-8", errors="replace")
            # Extract the captured group if available
            value = (
                m.group(1).decode("utf-8", errors="replace")
                if m.lastindex and m.lastindex >= 1
                else raw_match
            )

            # Entropy check for key candidates
            min_entropy = pat.get("min_entropy", 0)
            entropy = _shannon_entropy_str(value)
            if min_entropy > 0 and entropy < min_entropy:
                continue

            # Generate fingerprint
            fingerprint = hashlib.sha256(value.encode()).hexdigest()[:16]

            key_entry = {
                "pattern_name": pat["name"],
                "category": pat["category"],
                "value_preview": value[:32] + ("..." if len(value) > 32 else ""),
                "value_length": len(value),
                "entropy": round(entropy, 2),
                "fingerprint": fingerprint,
                "offset": m.start(),
                "likely_sensitive": entropy > 3.5 and len(value) >= 16,
            }
            key_vault.append(key_entry)

    # 4. Weak crypto detection
    weak_crypto: List[Dict[str, Any]] = []
    for pat in WEAK_CRYPTO_PATTERNS:
        matches = [m for chunk in _iter_scan_chunks() for m in re.finditer(pat["pattern"], chunk)]
        if matches:
            weak_crypto.append(
                {
                    "name": pat["name"],
                    "severity": pat["severity"],
                    "cwe": pat["cwe"],
                    "count": len(matches),
                    "samples": [
                        m.group(0).decode("utf-8", errors="replace")[:60] for m in matches[:3]
                    ],
                }
            )

    # Risk assessment
    critical_weak = sum(1 for w in weak_crypto if w["severity"] == "critical")
    high_weak = sum(1 for w in weak_crypto if w["severity"] == "high")
    sensitive_keys = sum(1 for k in key_vault if k["likely_sensitive"])

    if critical_weak > 0 or sensitive_keys >= 3:
        risk_level = "critical"
    elif high_weak >= 2 or sensitive_keys >= 1:
        risk_level = "high"
    elif weak_crypto or key_vault:
        risk_level = "medium"
    elif java_crypto:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "extract_crypto_materials",
        "apk_path": apk_path,
        "java_crypto_apis": java_crypto,
        "native_crypto_apis": native_crypto,
        "key_vault": key_vault,
        "weak_crypto": weak_crypto,
        "risk_level": risk_level,
        "stats": {
            "java_api_types": len(java_crypto),
            "native_api_types": len(native_crypto),
            "keys_extracted": len(key_vault),
            "sensitive_keys": sensitive_keys,
            "weak_patterns": len(weak_crypto),
            "native_libs_scanned": len(native_lib_names),
        },
        "summary": (
            f"Crypto audit: {len(java_crypto)} Java APIs, {len(native_crypto)} native APIs, "
            f"{len(key_vault)} keys ({sensitive_keys} sensitive), "
            f"{len(weak_crypto)} weaknesses ({risk_level} risk)"
        ),
    }

    # === R36 Backend Enrichment: CryptoAnalyzer高级密码分析 ===
    if _HAS_CRYPTO_ANALYZER:
        try:
            analyzer = CryptoAnalyzer()
            crypto_assessment = analyzer.assess_crypto_strength(result.get("key_vault", [])[:10])
            if crypto_assessment:
                result["crypto_analyzer_enrichment"] = {
                    "available": True,
                    "assessment": (
                        crypto_assessment
                        if isinstance(crypto_assessment, (dict, list))
                        else str(crypto_assessment)[:500]
                    ),
                }
        except Exception as e:
            logger.debug(f"CryptoAnalyzer enrichment failed: {e}")

    ArtifactRegistry.register("extract_crypto_materials", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tool 2: verify_findings_consensus
# ──────────────────────────────────────────────────────────────

# Evidence quality weights for confidence calculation
EVIDENCE_WEIGHTS = {
    "dex_pattern_match": 0.3,
    "manifest_indicator": 0.2,
    "native_binary_match": 0.35,
    "crypto_key_found": 0.4,
    "runtime_hook_confirm": 0.5,
    "multi_tool_agree": 0.6,
    "cve_database_match": 0.5,
    "behavioral_indicator": 0.3,
}

# Tools whose findings carry higher authority
HIGH_AUTHORITY_TOOLS = {
    "scan_third_party_cve",
    "detect_malware_behavior",
    "analyze_encryption",
    "audit_webview_security",
    "detect_data_leakage",
    "hook_crypto_runtime",
    "execute_frida_dynamic",
    "predict_exploitability",
}


@tool("verify_findings_consensus", args_schema=VerifyFindingsInput)
@standardize_tool_output
def verify_findings_consensus(apk_path: str, min_confidence: float = 0.5) -> Dict[str, Any]:
    """Cross-verify vulnerability findings from multiple tools using
    evidence-quality scoring and tool-agreement consensus. Aggregates
    all ArtifactRegistry results to compute per-finding confidence scores.

    Verification approach:
    - Collects findings from all registered tool artifacts
    - Groups related findings by CWE, vulnerability type, and component
    - Computes confidence based on: tool authority + evidence quality +
      cross-tool agreement + pattern diversity
    - Flags high-confidence findings and marks low-confidence as unverified

    Returns verified findings ranked by confidence with supporting evidence.
    """
    # Collect all tool artifacts that contain vulnerability findings
    all_findings: List[Dict[str, Any]] = []
    tool_sources: List[str] = []

    # Check ArtifactRegistry for all tool results
    registry = ArtifactRegistry._registry  # Direct access for enumeration

    for tool_name, entry in registry.items():
        if not isinstance(entry, dict):
            continue

        # Unwrap ArtifactRegistry storage format: {"data": {...}, "artifact_refs": [...], "timestamp": ...}
        artifact = entry.get("data", entry) if "data" in entry and "timestamp" in entry else entry
        if not isinstance(artifact, dict):
            continue

        # Extract vulnerabilities from various output formats
        vulns = artifact.get("vulnerabilities", [])
        findings = artifact.get("findings", [])
        weak = artifact.get("weak_crypto", [])
        key_vault = artifact.get("key_vault", [])

        source_findings = []

        # Process standard vulnerability lists
        for v in vulns if isinstance(vulns, list) else []:
            if isinstance(v, dict):
                source_findings.append(
                    {
                        "source_tool": tool_name,
                        "finding_type": "vulnerability",
                        "id": v.get("id", v.get("title", "unknown")),
                        "severity": v.get("severity", "info"),
                        "cwe": v.get("cwe", ""),
                        "title": v.get("title", v.get("name", "")),
                        "description": v.get("description", "")[:200],
                        "evidence_type": "dex_pattern_match",
                    }
                )

        # Process security findings
        for f in findings if isinstance(findings, list) else []:
            if isinstance(f, dict):
                source_findings.append(
                    {
                        "source_tool": tool_name,
                        "finding_type": "finding",
                        "id": f.get("id", f.get("title", "unknown")),
                        "severity": f.get("severity", "info"),
                        "cwe": f.get("cwe", ""),
                        "title": f.get("title", f.get("name", "")),
                        "description": f.get("description", "")[:200],
                        "evidence_type": "behavioral_indicator",
                    }
                )

        # Process weak crypto
        for w in weak if isinstance(weak, list) else []:
            if isinstance(w, dict):
                source_findings.append(
                    {
                        "source_tool": tool_name,
                        "finding_type": "weak_crypto",
                        "id": w.get("name", "unknown"),
                        "severity": w.get("severity", "medium"),
                        "cwe": w.get("cwe", "CWE-327"),
                        "title": f"Weak crypto: {w.get('name', '')}",
                        "description": f"Count: {w.get('count', 0)}",
                        "evidence_type": "crypto_key_found",
                    }
                )

        # Process key vault entries
        for k in key_vault if isinstance(key_vault, list) else []:
            if isinstance(k, dict) and k.get("likely_sensitive"):
                source_findings.append(
                    {
                        "source_tool": tool_name,
                        "finding_type": "hardcoded_secret",
                        "id": k.get("fingerprint", "unknown"),
                        "severity": "high",
                        "cwe": "CWE-798",
                        "title": f"Hardcoded secret ({k.get('pattern_name', '')})",
                        "description": f"Entropy: {k.get('entropy', 0)}, length: {k.get('value_length', 0)}",
                        "evidence_type": "crypto_key_found",
                    }
                )

        if source_findings:
            all_findings.extend(source_findings)
            tool_sources.append(tool_name)

    # Group findings by similarity (CWE + severity + finding_type)
    finding_groups: Dict[str, List[Dict[str, Any]]] = {}
    for f in all_findings:
        group_key = f"{f['cwe']}:{f['severity']}:{f['finding_type']}"
        if group_key not in finding_groups:
            finding_groups[group_key] = []
        finding_groups[group_key].append(f)

    # Compute confidence for each finding group
    verified_findings: List[Dict[str, Any]] = []

    for group_key, group_findings in finding_groups.items():
        # Base confidence from evidence type
        evidence_types = {f["evidence_type"] for f in group_findings}
        evidence_score = max(EVIDENCE_WEIGHTS.get(et, 0.1) for et in evidence_types)

        # Tool agreement bonus
        unique_tools = {f["source_tool"] for f in group_findings}
        agreement_score = min(len(unique_tools) * 0.15, 0.45)  # Max 0.45 for 3+ tools

        # High-authority tool bonus
        authority_bonus = 0.1 if any(t in HIGH_AUTHORITY_TOOLS for t in unique_tools) else 0.0

        # Pattern diversity bonus
        diversity_bonus = min(len(evidence_types) * 0.05, 0.15)

        # Final confidence (capped at 0.95)
        confidence = min(evidence_score + agreement_score + authority_bonus + diversity_bonus, 0.95)

        # Take the highest severity from the group
        sev_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        best = max(group_findings, key=lambda f: sev_order.get(f["severity"], 0))

        verified = {
            "group_key": group_key,
            "confidence": round(confidence, 2),
            "verified": confidence >= min_confidence,
            "severity": best["severity"],
            "cwe": best["cwe"],
            "title": best["title"],
            "description": best["description"],
            "finding_type": best["finding_type"],
            "supporting_tools": list(unique_tools),
            "tool_count": len(unique_tools),
            "evidence_types": list(evidence_types),
            "total_occurrences": len(group_findings),
        }
        verified_findings.append(verified)

    # Sort by confidence descending
    verified_findings.sort(key=lambda f: (-f["confidence"], -sev_order.get(f["severity"], 0)))

    # Statistics
    total = len(verified_findings)
    verified_count = sum(1 for f in verified_findings if f["verified"])
    unverified_count = total - verified_count

    critical = sum(1 for f in verified_findings if f["verified"] and f["severity"] == "critical")
    high = sum(1 for f in verified_findings if f["verified"] and f["severity"] == "high")

    result = {
        "tool": "verify_findings_consensus",
        "apk_path": apk_path,
        "min_confidence_threshold": min_confidence,
        "verified_findings": verified_findings,
        "statistics": {
            "total_finding_groups": total,
            "verified": verified_count,
            "unverified": unverified_count,
            "critical_verified": critical,
            "high_verified": high,
            "tools_contributing": len(tool_sources),
            "tool_names": tool_sources,
            "total_raw_findings": len(all_findings),
        },
        "summary": (
            f"Consensus verification: {verified_count}/{total} findings verified "
            f"(≥{min_confidence} confidence), "
            f"{critical} critical + {high} high, "
            f"from {len(tool_sources)} tools"
        ),
    }
    ArtifactRegistry.register("verify_findings_consensus", result)
    return result
