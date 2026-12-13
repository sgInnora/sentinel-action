#!/usr/bin/env python3
"""
KeyStore/Crypto Misconfiguration & Task Hijacking Detection (iter30 C54)
=========================================================================

2 tools:
  - audit_keystore_crypto: Detect Android KeyStore misconfigurations,
    weak cryptographic algorithms, hardcoded keys, insecure key generation,
    and missing key attestation in crypto implementations.
  - detect_task_hijacking: Find task hijacking vulnerabilities including
    taskAffinity manipulation, launchMode singleTask abuse,
    FLAG_ACTIVITY_NEW_TASK misuse, and StrandHogg-style attacks.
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
# KeyStore / Crypto Patterns
# ──────────────────────────────────────────────────────────────

KEYSTORE_PATTERNS = {
    "android_keystore_usage": {
        "pattern": rb"AndroidKeyStore|KeyStore\.getInstance\(|KeyGenParameterSpec",
        "type": "usage",
        "severity": "info",
    },
    "key_pair_generator": {
        "pattern": rb"KeyPairGenerator\.getInstance|KeyGenerator\.getInstance",
        "type": "usage",
        "severity": "info",
    },
    "key_attestation": {
        "pattern": rb"setAttestationChallenge|KEY_ATTESTATION|attestationCertificateChain",
        "type": "safe",
        "severity": "info",
    },
}

CRYPTO_VULN_PATTERNS = {
    "weak_algorithm_des": {
        "pattern": rb'Cipher\.getInstance\([^)]*"DES["/]|Cipher\.getInstance\([^)]*"DESede',
        "severity": "critical",
        "cwe": "CWE-327",
        "description": "DES/3DES used (broken cipher, must use AES-256-GCM)",
    },
    "weak_algorithm_rc4": {
        "pattern": rb'Cipher\.getInstance\([^)]*"RC4|Cipher\.getInstance\([^)]*"ARCFOUR',
        "severity": "critical",
        "cwe": "CWE-327",
        "description": "RC4 used (broken stream cipher)",
    },
    "ecb_mode": {
        "pattern": rb'Cipher\.getInstance\([^)]*"AES/ECB|Cipher\.getInstance\([^)]*"/ECB/"',
        "severity": "high",
        "cwe": "CWE-327",
        "description": "ECB mode used (deterministic encryption, pattern leakage)",
    },
    "weak_hash_md5": {
        "pattern": rb'MessageDigest\.getInstance\([^)]*"MD5"',
        "severity": "high",
        "cwe": "CWE-328",
        "description": "MD5 hash used (collision-vulnerable, not for security)",
    },
    "weak_hash_sha1": {
        "pattern": rb'MessageDigest\.getInstance\([^)]*"SHA-1"',
        "severity": "medium",
        "cwe": "CWE-328",
        "description": "SHA-1 hash used (deprecated for security purposes)",
    },
    "hardcoded_key": {
        "pattern": rb'SecretKeySpec\([^)]*"[A-Za-z0-9+/=]{16,}"',
        "severity": "critical",
        "cwe": "CWE-321",
        "description": "Hardcoded cryptographic key in SecretKeySpec",
    },
    "hardcoded_iv": {
        "pattern": rb'IvParameterSpec\([^)]*"[^"]{8,}"|IvParameterSpec\(new byte\[\]\s*\{[^}]*\}',
        "severity": "high",
        "cwe": "CWE-329",
        "description": "Hardcoded/static IV (initialization vector reuse)",
    },
    "insecure_random": {
        "pattern": rb"java\.util\.Random(?!.*Secure)|new Random\(",
        "severity": "high",
        "cwe": "CWE-330",
        "description": "java.util.Random used for crypto (predictable, use SecureRandom)",
    },
    "no_user_auth_key": {
        "pattern": rb"KeyGenParameterSpec(?!.*setUserAuthenticationRequired\(true\))",
        "severity": "medium",
        "cwe": "CWE-287",
        "description": "KeyStore key without user authentication requirement",
    },
    "key_no_expiry": {
        "pattern": rb"KeyGenParameterSpec(?!.*setKeyValidityEnd|setUserAuthenticationValidityDurationSeconds)",
        "severity": "low",
        "cwe": "CWE-324",
        "description": "KeyStore key without expiry (long-lived keys increase exposure)",
    },
    "pkcs1_padding": {
        "pattern": rb'Cipher\.getInstance\([^)]*"RSA/ECB/PKCS1Padding"',
        "severity": "high",
        "cwe": "CWE-780",
        "description": "RSA with PKCS1 padding (Bleichenbacher oracle attack; use OAEP)",
    },
}


class AuditKeystoreInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectTaskHijackInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_keystore_crypto", args_schema=AuditKeystoreInput)
@standardize_tool_output
def audit_keystore_crypto(apk_path: str) -> Dict[str, Any]:
    """Audit Android KeyStore and cryptographic implementations. Detects
    weak algorithms (DES/RC4/ECB/MD5/SHA-1), hardcoded keys and IVs,
    insecure random number generation, RSA PKCS1 padding, and missing
    KeyStore authentication/attestation.

    Maps to CWE-327 (Broken Crypto), CWE-321 (Hard-coded Key),
    CWE-330 (Insufficient Randomness), CWE-780 (RSA without OAEP).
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

    # KeyStore usage
    usage_findings: List[Dict[str, Any]] = []
    uses_keystore = False
    uses_attestation = False
    for name, info in KEYSTORE_PATTERNS.items():
        if re.search(info["pattern"], dex_data):
            if info["type"] == "usage":
                uses_keystore = True
            if name == "key_attestation":
                uses_attestation = True
            usage_findings.append({"pattern": name, "type": info["type"]})

    # Crypto vulnerabilities
    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in CRYPTO_VULN_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 2:
        risk_level = "critical"
    elif critical_count >= 1 or high_count >= 3:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_keystore_crypto",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "uses_keystore": uses_keystore,
        "uses_attestation": uses_attestation,
        "usage_findings": usage_findings,
        "vulnerabilities": vulnerabilities,
        "remediation": [],
        "stats": {
            "keystore_patterns": len(usage_findings),
            "vulnerabilities": len(vulnerabilities),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(
        v["vulnerability"] in ("weak_algorithm_des", "weak_algorithm_rc4") for v in vulnerabilities
    ):
        result["remediation"].append(
            "Replace DES/RC4 with AES-256-GCM; never use deprecated ciphers"
        )
    if any(v["vulnerability"] == "ecb_mode" for v in vulnerabilities):
        result["remediation"].append("Replace ECB mode with GCM or CBC with random IV")
    if any(v["vulnerability"] == "hardcoded_key" for v in vulnerabilities):
        result["remediation"].append(
            "Never hardcode keys; use Android KeyStore to generate and store keys securely"
        )
    if any(v["vulnerability"] == "insecure_random" for v in vulnerabilities):
        result["remediation"].append(
            "Replace java.util.Random with java.security.SecureRandom for all crypto operations"
        )
    if any(v["vulnerability"] == "pkcs1_padding" for v in vulnerabilities):
        result["remediation"].append(
            "Use RSA/ECB/OAEPWithSHA-256AndMGF1Padding instead of PKCS1Padding"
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
    ArtifactRegistry.register("audit_keystore_crypto", result)
    return result


# ──────────────────────────────────────────────────────────────
# Task Hijacking Patterns
# ──────────────────────────────────────────────────────────────

TASK_HIJACK_MANIFEST = {
    "task_affinity_set": {
        "pattern": rb'android:taskAffinity\s*=\s*"[^"]*"',
        "severity": "high",
        "cwe": "CWE-923",
        "description": "Custom taskAffinity set (StrandHogg-style task injection)",
    },
    "task_affinity_empty": {
        "pattern": rb'android:taskAffinity\s*=\s*""',
        "severity": "info",
        "cwe": "CWE-923",
        "description": "Empty taskAffinity (isolates from default task, defensive)",
    },
    "launch_mode_singletask": {
        "pattern": rb'android:launchMode\s*=\s*"singleTask"',
        "severity": "medium",
        "cwe": "CWE-923",
        "description": "singleTask launchMode (task reparenting risk)",
    },
    "launch_mode_singleinstance": {
        "pattern": rb'android:launchMode\s*=\s*"singleInstance"',
        "severity": "medium",
        "cwe": "CWE-923",
        "description": "singleInstance launchMode (isolated task, may leak info)",
    },
    "allow_task_reparenting": {
        "pattern": rb'android:allowTaskReparenting\s*=\s*"true"',
        "severity": "high",
        "cwe": "CWE-923",
        "description": "allowTaskReparenting=true (activity can move to attacker task)",
    },
    "exported_with_affinity": {
        "pattern": rb'<activity[^>]*android:exported\s*=\s*"true"[^>]*android:taskAffinity|<activity[^>]*android:taskAffinity[^>]*android:exported\s*=\s*"true"',
        "severity": "critical",
        "cwe": "CWE-923",
        "description": "Exported activity with custom taskAffinity (direct StrandHogg target)",
    },
}

TASK_HIJACK_DEX = {
    "flag_new_task": {
        "pattern": rb"FLAG_ACTIVITY_NEW_TASK",
        "severity": "medium",
        "cwe": "CWE-923",
        "description": "FLAG_ACTIVITY_NEW_TASK used (creates separate task stack)",
    },
    "flag_clear_task": {
        "pattern": rb"FLAG_ACTIVITY_CLEAR_TASK[^\x00]{0,100}FLAG_ACTIVITY_NEW_TASK|FLAG_ACTIVITY_NEW_TASK[^\x00]{0,100}FLAG_ACTIVITY_CLEAR_TASK",
        "severity": "high",
        "cwe": "CWE-923",
        "description": "CLEAR_TASK + NEW_TASK combination (replaces entire task stack)",
    },
    "task_stack_builder": {
        "pattern": rb"TaskStackBuilder|addNextIntent|getPendingIntent",
        "severity": "low",
        "cwe": "CWE-923",
        "description": "TaskStackBuilder usage (artificial back stack, review for consistency)",
    },
    "exclude_from_recents": {
        "pattern": rb'android:excludeFromRecents\s*=\s*"true"|FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS',
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Activity hidden from recents (potential stealth behavior)",
    },
}


@tool("detect_task_hijacking", args_schema=DetectTaskHijackInput)
@standardize_tool_output
def detect_task_hijacking(apk_path: str) -> Dict[str, Any]:
    """Detect task hijacking vulnerabilities (StrandHogg-style). Finds
    custom taskAffinity configurations, allowTaskReparenting, singleTask/
    singleInstance launch modes, FLAG_ACTIVITY_NEW_TASK abuse, exported
    activities with custom affinity, and task stack manipulation.

    Maps to CWE-923 (Improper Restriction of Communication Channel),
    CWE-200 (Information Exposure).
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

    # Manifest patterns
    manifest_findings: List[Dict[str, Any]] = []
    for name, info in TASK_HIJACK_MANIFEST.items():
        if re.search(info["pattern"], manifest_data, re.DOTALL | re.IGNORECASE):
            manifest_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    # DEX patterns
    dex_findings: List[Dict[str, Any]] = []
    for name, info in TASK_HIJACK_DEX.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            dex_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    all_findings = manifest_findings + dex_findings
    risk_findings = [f for f in all_findings if f["severity"] not in ("info", "low")]
    critical_count = sum(1 for f in risk_findings if f["severity"] == "critical")
    high_count = sum(1 for f in risk_findings if f["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif risk_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_task_hijacking",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "manifest_findings": manifest_findings,
        "dex_findings": dex_findings,
        "remediation": [],
        "stats": {
            "manifest_findings": len(manifest_findings),
            "dex_findings": len(dex_findings),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(f["pattern"] == "task_affinity_set" for f in manifest_findings):
        result["remediation"].append(
            "Set android:taskAffinity='' (empty) to isolate activities from task injection"
        )
    if any(f["pattern"] == "allow_task_reparenting" for f in manifest_findings):
        result["remediation"].append(
            "Set android:allowTaskReparenting='false' to prevent activity migration to attacker tasks"
        )
    if any(f["pattern"] == "exported_with_affinity" for f in manifest_findings):
        result["remediation"].append(
            "Never export activities with custom taskAffinity; this is a direct StrandHogg target"
        )
    if any(f["pattern"] == "flag_clear_task" for f in dex_findings):
        result["remediation"].append(
            "Avoid CLEAR_TASK+NEW_TASK combination; validate caller identity before clearing task stack"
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
    ArtifactRegistry.register("detect_task_hijacking", result)
    return result
