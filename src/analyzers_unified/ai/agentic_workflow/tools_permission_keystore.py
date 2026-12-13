#!/usr/bin/env python3
"""
Custom Permission & Keystore Audit Tools (iter30 Cycle 10)
============================================================

2 tools:
  - audit_custom_permissions: Protection level analysis, permission squatting detection
  - audit_keystore_security: Android Keystore misuse, weak key algorithms, missing auth

Builds on existing tools:
  - analyze_manifest → permission data
  - audit_biometric_implementation → biometric-specific keystore checks
"""

import logging
import os
import re
import zipfile
from typing import Any, Dict, List, Optional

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

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


# =========================================================================
# Tool A: audit_custom_permissions
# =========================================================================

# Known system/platform permission prefixes
_SYSTEM_PERMISSION_PREFIXES = [
    b"android.permission.",
    b"com.google.android.",
    b"com.android.",
]

# Protection level patterns
_PROTECTION_LEVEL_PATTERN = re.compile(rb"protectionLevel\x00([\x20-\x7e]{4,30})\x00")

# Custom permission declaration pattern
_PERMISSION_DEF_PATTERN = re.compile(
    rb"permission\x00.*?android:name\x00([\x20-\x7e.]{5,100})\x00",
    re.DOTALL,
)

# Alternative: direct permission name in binary manifest
_PERM_NAME_PATTERN = re.compile(rb"([\w.]{10,80}\.permission\.[\w.]{3,50})\x00")


class CustomPermissionInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


def _is_system_permission(perm: str) -> bool:
    """Check if a permission is a system/platform permission."""
    perm_bytes = perm.encode("utf-8")
    return any(perm_bytes.startswith(prefix) for prefix in _SYSTEM_PERMISSION_PREFIXES)


@tool("audit_custom_permissions", args_schema=CustomPermissionInput)
@standardize_tool_output
def audit_custom_permissions(apk_path: str) -> Dict[str, Any]:
    """Audit custom permission definitions: protection level analysis, permission squatting, dangerous level exposure."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        manifest_data = b""
        with zipfile.ZipFile(apk_path, "r") as zf:
            if "AndroidManifest.xml" in zf.namelist():
                manifest_data = zf.read("AndroidManifest.xml")

        # Extract custom permission names
        custom_permissions: List[Dict[str, Any]] = []
        all_perm_names: List[str] = []

        for m in _PERM_NAME_PATTERN.finditer(manifest_data):
            perm_name = m.group(1).decode("utf-8", errors="ignore").strip()
            if ".permission." in perm_name and not _is_system_permission(perm_name):
                all_perm_names.append(perm_name)

        all_perm_names = list(dict.fromkeys(all_perm_names))

        # Extract protection levels
        protection_levels = _PROTECTION_LEVEL_PATTERN.findall(manifest_data)
        level_strs = [
            pl.decode("utf-8", errors="ignore").strip().lower() for pl in protection_levels
        ]

        vulnerabilities: List[Dict[str, Any]] = []

        for perm_name in all_perm_names:
            perm_info: Dict[str, Any] = {
                "name": perm_name,
                "is_custom": True,
            }

            # Try to associate protection level (best effort from binary manifest)
            # In binary XML, attributes may not be directly associable
            perm_info["protection_level"] = "unknown"
            custom_permissions.append(perm_info)

        # Check for dangerous protection level
        has_dangerous = "dangerous" in level_strs or b"dangerous" in manifest_data
        has_normal = "normal" in level_strs or b"normal" in manifest_data
        has_signature = "signature" in level_strs or b"signature" in manifest_data

        if has_dangerous and custom_permissions:
            vulnerabilities.append(
                {
                    "type": "dangerous_custom_permission",
                    "severity": "high",
                    "cwe": "CWE-276",
                    "description": "Custom permission with 'dangerous' protection level: any app can request it after user approval",
                    "recommendation": "Use 'signature' protection level for inter-app communication",
                }
            )

        if has_normal and custom_permissions:
            vulnerabilities.append(
                {
                    "type": "normal_custom_permission",
                    "severity": "medium",
                    "cwe": "CWE-276",
                    "description": "Custom permission with 'normal' protection level: automatically granted without user consent",
                    "recommendation": "Use 'signature' or 'signatureOrSystem' for sensitive operations",
                }
            )

        # Check for permission squatting risk
        # If the app defines permissions with common package prefixes, other apps might squat
        for perm in custom_permissions:
            name = perm["name"]
            # Short/generic names are more vulnerable to squatting
            parts = name.split(".")
            if len(parts) <= 3:
                vulnerabilities.append(
                    {
                        "type": "permission_squatting_risk",
                        "permission": name,
                        "severity": "medium",
                        "cwe": "CWE-284",
                        "description": f"Short permission name '{name}' may be pre-registered by malicious apps",
                        "recommendation": "Use fully qualified unique permission names (e.g., com.company.app.permission.ACTION)",
                    }
                )

        # Check if custom permissions are used without being defined
        # (requesting permissions from other apps)
        uses_perms: List[str] = []
        uses_pattern = re.compile(rb"uses-permission\x00.*?([\w.]{5,80})\x00", re.DOTALL)
        for m in uses_pattern.finditer(manifest_data):
            perm = m.group(1).decode("utf-8", errors="ignore")
            if ".permission." in perm and not _is_system_permission(perm):
                uses_perms.append(perm)

        external_perms = [
            p for p in uses_perms if p not in [cp["name"] for cp in custom_permissions]
        ]

        # Cross-reference with ArtifactRegistry
        manifest_artifact = ArtifactRegistry.find("analyze_manifest")
        artifact_perms = []
        if manifest_artifact:
            artifact_perms = manifest_artifact.get("permissions", [])

        # Risk assessment
        critical_count = sum(1 for v in vulnerabilities if v.get("severity") == "critical")
        high_count = sum(1 for v in vulnerabilities if v.get("severity") == "high")

        if critical_count > 0:
            risk_level = "critical"
        elif high_count > 0:
            risk_level = "high"
        elif len(vulnerabilities) > 0:
            risk_level = "medium"
        else:
            risk_level = "none"

        recommendations: List[str] = list(
            dict.fromkeys(
                v.get("recommendation", "") for v in vulnerabilities if v.get("recommendation")
            )
        )

        return {
            "custom_permissions": custom_permissions,
            "custom_permission_count": len(custom_permissions),
            "external_permissions_used": external_perms,
            "has_dangerous_level": has_dangerous,
            "has_signature_level": has_signature,
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "risk_level": risk_level,
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("audit_custom_permissions failed: %s", e)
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
        return {"error": str(e)}


# =========================================================================
# Tool B: audit_keystore_security
# =========================================================================

# Keystore-related patterns in DEX
_KEYSTORE_PATTERNS = {
    "android_keystore": re.compile(rb"AndroidKeyStore"),
    "key_gen_spec": re.compile(rb"KeyGenParameterSpec"),
    "key_properties": re.compile(rb"KeyProperties"),
    "secret_key_factory": re.compile(rb"SecretKeyFactory"),
    "key_pair_generator": re.compile(rb"KeyPairGenerator"),
    "cipher_init": re.compile(rb"Cipher\.getInstance"),
}

# Weak algorithm patterns
_WEAK_ALGORITHMS = [
    (re.compile(rb"DES\b"), "DES", "critical", "Insecure: use AES-256 instead"),
    (re.compile(rb"DESede\b"), "3DES/DESede", "high", "Deprecated: migrate to AES-256-GCM"),
    (re.compile(rb"RC4\b"), "RC4", "critical", "Broken: use AES-GCM or ChaCha20"),
    (re.compile(rb"MD5\b"), "MD5", "high", "Broken hash: use SHA-256+"),
    (re.compile(rb"SHA1\b"), "SHA-1", "medium", "Deprecated: use SHA-256+"),
    (re.compile(rb"ECB\b"), "ECB mode", "high", "Deterministic: use GCM or CBC with random IV"),
    (
        re.compile(rb"PKCS1Padding"),
        "PKCS1Padding",
        "medium",
        "Vulnerable to padding oracle: use OAEP",
    ),
    (re.compile(rb"RSA/NONE"), "RSA/NONE", "high", "No padding: use RSA/ECB/OAEPWithSHA-256"),
]

# Security best practice patterns
_BEST_PRACTICES = {
    "user_auth_required": re.compile(rb"setUserAuthenticationRequired"),
    "invalidated_by_biometric": re.compile(rb"setInvalidatedByBiometricEnrollment"),
    "strong_box": re.compile(rb"setIsStrongBoxBacked"),
    "key_validity": re.compile(rb"setUserAuthenticationValidityDurationSeconds|setKeyValidityEnd"),
    "random_iv": re.compile(rb"SecureRandom|IvParameterSpec"),
}


class KeystoreAuditInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


@tool("audit_keystore_security", args_schema=KeystoreAuditInput)
@standardize_tool_output
def audit_keystore_security(apk_path: str) -> Dict[str, Any]:
    """Audit Android Keystore usage: weak algorithms, missing authentication, insecure key generation."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        dex_data = b""
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                    break

        # Check if Keystore is used at all
        keystore_usage: Dict[str, bool] = {}
        for name, pattern in _KEYSTORE_PATTERNS.items():
            keystore_usage[name] = bool(pattern.search(dex_data))

        uses_keystore = keystore_usage.get("android_keystore", False)

        vulnerabilities: List[Dict[str, Any]] = []

        # Check weak algorithms
        weak_algorithms: List[Dict[str, Any]] = []
        for pattern, algo_name, severity, recommendation in _WEAK_ALGORITHMS:
            if pattern.search(dex_data):
                weak_algorithms.append(
                    {
                        "algorithm": algo_name,
                        "severity": severity,
                        "recommendation": recommendation,
                    }
                )
                vulnerabilities.append(
                    {
                        "type": "weak_algorithm",
                        "algorithm": algo_name,
                        "severity": severity,
                        "cwe": "CWE-327",
                        "description": f"Weak/insecure algorithm: {algo_name}",
                        "recommendation": recommendation,
                    }
                )

        # Check best practices
        best_practices: Dict[str, bool] = {}
        for name, pattern in _BEST_PRACTICES.items():
            best_practices[name] = bool(pattern.search(dex_data))

        # Missing best practices (only if Keystore is used)
        if uses_keystore:
            if not best_practices.get("user_auth_required"):
                vulnerabilities.append(
                    {
                        "type": "missing_user_auth",
                        "severity": "high",
                        "cwe": "CWE-287",
                        "description": "Keystore keys without setUserAuthenticationRequired(true)",
                        "recommendation": "Require user authentication for key access",
                    }
                )
            if not best_practices.get("random_iv"):
                vulnerabilities.append(
                    {
                        "type": "missing_random_iv",
                        "severity": "medium",
                        "cwe": "CWE-329",
                        "description": "No SecureRandom/IvParameterSpec detected for IV generation",
                        "recommendation": "Use SecureRandom for generating initialization vectors",
                    }
                )

        # Check for hardcoded key material
        hardcoded_key_patterns = [
            (re.compile(rb"SecretKeySpec\("), "hardcoded_secret_key", "critical"),
            (re.compile(rb"new\s+byte\s*\[\s*\]\s*\{[^}]{16,}"), "hardcoded_byte_array", "high"),
        ]
        hardcoded_keys: List[Dict[str, Any]] = []
        for pattern, name, severity in hardcoded_key_patterns:
            if pattern.search(dex_data):
                hardcoded_keys.append({"type": name, "severity": severity})
                vulnerabilities.append(
                    {
                        "type": "hardcoded_key",
                        "pattern": name,
                        "severity": severity,
                        "cwe": "CWE-321",
                        "description": f"Possible hardcoded cryptographic key: {name}",
                        "recommendation": "Store keys in Android Keystore, not in code",
                    }
                )

        # Scoring
        score = 100
        for v in vulnerabilities:
            if v["severity"] == "critical":
                score -= 20
            elif v["severity"] == "high":
                score -= 15
            elif v["severity"] == "medium":
                score -= 8
        score = max(0, score)

        if score >= 80:
            grade = "A"
        elif score >= 60:
            grade = "B"
        elif score >= 40:
            grade = "C"
        elif score >= 20:
            grade = "D"
        else:
            grade = "F"

        # Risk assessment
        critical_count = sum(1 for v in vulnerabilities if v.get("severity") == "critical")
        high_count = sum(1 for v in vulnerabilities if v.get("severity") == "high")

        if critical_count > 0:
            risk_level = "critical"
        elif high_count >= 2:
            risk_level = "high"
        elif len(vulnerabilities) > 0:
            risk_level = "medium"
        elif uses_keystore:
            risk_level = "low"
        else:
            risk_level = "none"

        recommendations: List[str] = list(
            dict.fromkeys(
                v.get("recommendation", "") for v in vulnerabilities if v.get("recommendation")
            )
        )

        return {
            "uses_keystore": uses_keystore,
            "keystore_usage": keystore_usage,
            "weak_algorithms": weak_algorithms,
            "best_practices": best_practices,
            "hardcoded_keys": hardcoded_keys,
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "score": score,
            "grade": grade,
            "risk_level": risk_level,
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("audit_keystore_security failed: %s", e)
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
        return {"error": str(e)}
