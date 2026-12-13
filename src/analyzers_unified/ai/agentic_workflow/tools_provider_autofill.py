#!/usr/bin/env python3
"""
Security Provider & Autofill Security Tools (iter30 Cycle 15)
===============================================================

2 tools:
  - audit_security_provider: GMS ProviderInstaller usage, outdated crypto provider detection
  - audit_autofill_security: Autofill framework misconfiguration, sensitive field exposure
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
# Tool A: audit_security_provider
# =========================================================================

# Security provider patterns
_PROVIDER_PATTERNS = [
    (
        re.compile(rb"ProviderInstaller\b"),
        "provider_installer",
        "GMS ProviderInstaller reference found",
    ),
    (
        re.compile(rb"installIfNeeded\b"),
        "install_if_needed",
        "ProviderInstaller.installIfNeeded() call detected",
    ),
    (
        re.compile(rb"installIfNeededAsync\b"),
        "install_if_needed_async",
        "ProviderInstaller.installIfNeededAsync() call detected",
    ),
    (
        re.compile(rb"Security\.insertProviderAt\b"),
        "insert_provider_at",
        "Manual Security.insertProviderAt() — custom provider installation",
    ),
    (
        re.compile(rb"BouncyCastleProvider\b"),
        "bouncy_castle",
        "BouncyCastle provider explicitly used",
    ),
    (
        re.compile(rb"SpongyCastle\b"),
        "spongy_castle",
        "SpongyCastle provider (Android-specific BouncyCastle fork)",
    ),
]

# Outdated/insecure crypto usage indicating missing provider update
_OUTDATED_CRYPTO_PATTERNS = [
    (
        re.compile(rb"SSLv3\b"),
        "sslv3",
        "critical",
        "SSLv3 protocol reference — vulnerable to POODLE",
    ),
    (
        re.compile(rb"TLSv1\b(?![\.\d])"),
        "tls10",
        "high",
        "TLS 1.0 reference — deprecated, weak cipher suites",
    ),
    (re.compile(rb"TLSv1\.1\b"), "tls11", "medium", "TLS 1.1 reference — deprecated since 2021"),
    (
        re.compile(rb"DES/|DESede/|/DES\b"),
        "des_cipher",
        "high",
        "DES/3DES cipher — weak, use AES instead",
    ),
    (re.compile(rb"RC4\b"), "rc4_cipher", "high", "RC4 cipher — known vulnerabilities"),
    (re.compile(rb"MD5\b"), "md5_hash", "medium", "MD5 hash — collision attacks, use SHA-256+"),
]

# GMS dependency check
_GMS_PATTERNS = [
    (
        re.compile(rb"com\.google\.android\.gms"),
        "gms_dependency",
        "Google Play Services dependency detected",
    ),
    (re.compile(rb"GoogleApiClient\b"), "google_api_client", "GoogleApiClient usage"),
]


class SecurityProviderInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


@tool("audit_security_provider", args_schema=SecurityProviderInput)
@standardize_tool_output
def audit_security_provider(apk_path: str) -> Dict[str, Any]:
    """Audit GMS Security Provider usage: ProviderInstaller patching, outdated crypto protocols, custom provider risks."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        dex_data = b""
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                    break

        vulnerabilities: List[Dict[str, Any]] = []
        provider_findings: List[Dict[str, Any]] = []
        crypto_issues: List[Dict[str, Any]] = []

        # Check security provider patterns
        has_provider_installer = False
        has_install_call = False
        has_gms = False

        for pattern, name, description in _PROVIDER_PATTERNS:
            if pattern.search(dex_data):
                provider_findings.append(
                    {
                        "pattern": name,
                        "description": description,
                    }
                )
                if name == "provider_installer":
                    has_provider_installer = True
                if name in ("install_if_needed", "install_if_needed_async"):
                    has_install_call = True

        # Check GMS dependency
        for pattern, name, description in _GMS_PATTERNS:
            if pattern.search(dex_data):
                has_gms = True
                provider_findings.append(
                    {
                        "pattern": name,
                        "description": description,
                    }
                )

        # Check outdated crypto usage
        for pattern, name, severity, description in _OUTDATED_CRYPTO_PATTERNS:
            if pattern.search(dex_data):
                crypto_issues.append(
                    {
                        "type": name,
                        "severity": severity,
                        "cwe": "CWE-327",
                        "description": description,
                    }
                )

        # Vulnerability analysis
        if has_gms and not has_provider_installer:
            vulnerabilities.append(
                {
                    "type": "missing_provider_installer",
                    "severity": "high",
                    "cwe": "CWE-327",
                    "description": "App uses GMS but does not call ProviderInstaller — crypto provider may be outdated on older devices",
                }
            )

        if has_provider_installer and not has_install_call:
            vulnerabilities.append(
                {
                    "type": "provider_installer_not_called",
                    "severity": "medium",
                    "cwe": "CWE-327",
                    "description": "ProviderInstaller referenced but installIfNeeded() not called — provider may not be updated",
                }
            )

        if not has_gms and not has_provider_installer:
            vulnerabilities.append(
                {
                    "type": "no_provider_update",
                    "severity": "medium",
                    "cwe": "CWE-327",
                    "description": "No GMS Security Provider update mechanism — app relies on device's built-in crypto provider",
                }
            )

        # Add crypto issues as vulnerabilities
        for issue in crypto_issues:
            vulnerabilities.append(issue)

        # Cross-reference with encryption analysis
        crypto_artifact = ArtifactRegistry.find("analyze_encryption")
        weak_algos_count = 0
        if crypto_artifact:
            weak_algos_count = len(crypto_artifact.get("weak_algorithms", []))

        # Risk assessment
        critical_count = sum(1 for v in vulnerabilities if v.get("severity") == "critical")
        high_count = sum(1 for v in vulnerabilities if v.get("severity") == "high")

        if critical_count > 0:
            risk_level = "critical"
        elif high_count >= 2:
            risk_level = "high"
        elif high_count > 0 or len(vulnerabilities) > 2:
            risk_level = "medium"
        elif len(vulnerabilities) > 0:
            risk_level = "low"
        else:
            risk_level = "none"

        recommendations: List[str] = []
        if any(v["type"] == "missing_provider_installer" for v in vulnerabilities):
            recommendations.append(
                "Call ProviderInstaller.installIfNeeded(context) in Application.onCreate() to patch crypto provider"
            )
        if crypto_issues:
            recommendations.append(
                "Replace deprecated protocols (SSLv3/TLS1.0/1.1) with TLS 1.2+ minimum"
            )
        if any(v["type"] in ("des_cipher", "rc4_cipher") for v in vulnerabilities):
            recommendations.append("Replace DES/RC4 ciphers with AES-256-GCM")

        return {
            "has_gms": has_gms,
            "has_provider_installer": has_provider_installer,
            "has_install_call": has_install_call,
            "provider_findings": provider_findings,
            "crypto_issues": crypto_issues,
            "weak_algos_count": weak_algos_count,
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "risk_level": risk_level,
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("audit_security_provider failed: %s", e)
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
        return {"error": str(e)}


# =========================================================================
# Tool B: audit_autofill_security
# =========================================================================

# Autofill-related patterns in DEX
_AUTOFILL_PATTERNS = [
    (re.compile(rb"AutofillManager\b"), "autofill_manager", "Uses AutofillManager API"),
    (re.compile(rb"autofillHints\b"), "autofill_hints", "Uses autofillHints attribute"),
    (
        re.compile(rb"importantForAutofill\b"),
        "important_for_autofill",
        "Uses importantForAutofill attribute",
    ),
    (
        re.compile(rb"AutofillService\b"),
        "autofill_service",
        "Implements or references AutofillService",
    ),
    (re.compile(rb"AUTOFILL_HINT_PASSWORD\b"), "hint_password", "Uses AUTOFILL_HINT_PASSWORD"),
    (
        re.compile(rb"AUTOFILL_HINT_CREDIT_CARD\b"),
        "hint_credit_card",
        "Uses AUTOFILL_HINT_CREDIT_CARD_NUMBER",
    ),
]

# Sensitive input patterns that should have autofill config
_SENSITIVE_INPUT_PATTERNS = [
    (
        re.compile(rb"inputType.*textPassword|TYPE_TEXT_VARIATION_PASSWORD"),
        "password_field",
        "Password input field",
    ),
    (
        re.compile(rb"inputType.*numberPassword|TYPE_NUMBER_VARIATION_PASSWORD"),
        "pin_field",
        "PIN input field",
    ),
    (
        re.compile(rb"creditCard|card_number|cardNumber", re.IGNORECASE),
        "credit_card_field",
        "Credit card input field",
    ),
    (
        re.compile(rb"EditText.*password|password.*EditText", re.IGNORECASE),
        "password_edittext",
        "Password EditText reference",
    ),
]

# Autofill mitigations
_AUTOFILL_MITIGATIONS = [
    (re.compile(rb"IMPORTANT_FOR_AUTOFILL_NO\b"), "autofill_disabled"),
    (
        re.compile(rb"IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS\b"),
        "autofill_disabled_descendants",
    ),
    (re.compile(rb"setImportantForAutofill\b"), "set_important_for_autofill"),
]


class AutofillAuditInput(BaseModel):
    apk_path: str = Field(description="Path to APK file")


@tool("audit_autofill_security", args_schema=AutofillAuditInput)
@standardize_tool_output
def audit_autofill_security(apk_path: str) -> Dict[str, Any]:
    """Audit Android Autofill framework security: sensitive field exposure, autofill service risks, hint misconfiguration."""
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        dex_data = b""
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                    break

        vulnerabilities: List[Dict[str, Any]] = []
        autofill_usage: List[Dict[str, Any]] = []
        sensitive_fields: List[Dict[str, Any]] = []
        uses_autofill = False

        # Check autofill API usage
        for pattern, name, description in _AUTOFILL_PATTERNS:
            if pattern.search(dex_data):
                autofill_usage.append(
                    {
                        "pattern": name,
                        "description": description,
                    }
                )
                uses_autofill = True

        # Check sensitive input fields
        for pattern, name, description in _SENSITIVE_INPUT_PATTERNS:
            if pattern.search(dex_data):
                sensitive_fields.append(
                    {
                        "field_type": name,
                        "description": description,
                    }
                )

        # Check mitigations
        mitigations: Dict[str, bool] = {}
        for pattern, name in _AUTOFILL_MITIGATIONS:
            mitigations[name] = bool(pattern.search(dex_data))

        has_mitigation = any(mitigations.values())

        # Vulnerability analysis
        has_sensitive_fields = len(sensitive_fields) > 0
        has_password_field = any(
            f["field_type"] in ("password_field", "password_edittext") for f in sensitive_fields
        )
        has_credit_card = any(f["field_type"] == "credit_card_field" for f in sensitive_fields)

        if has_sensitive_fields and not uses_autofill and not has_mitigation:
            vulnerabilities.append(
                {
                    "type": "no_autofill_config",
                    "severity": "medium",
                    "cwe": "CWE-200",
                    "description": "Sensitive input fields without explicit autofill configuration — third-party autofill services may capture credentials",
                }
            )

        if has_password_field and not has_mitigation:
            vulnerabilities.append(
                {
                    "type": "password_autofill_exposed",
                    "severity": "high",
                    "cwe": "CWE-200",
                    "description": "Password fields may be exposed to third-party autofill services without restriction",
                }
            )

        if has_credit_card and not has_mitigation:
            vulnerabilities.append(
                {
                    "type": "credit_card_autofill_exposed",
                    "severity": "high",
                    "cwe": "CWE-200",
                    "description": "Credit card fields may be exposed to third-party autofill services",
                }
            )

        # Check for autofill service implementation (app is an autofill provider)
        is_autofill_provider = any(u["pattern"] == "autofill_service" for u in autofill_usage)
        if is_autofill_provider:
            vulnerabilities.append(
                {
                    "type": "autofill_provider",
                    "severity": "medium",
                    "cwe": "CWE-522",
                    "description": "App implements AutofillService — ensure credentials are encrypted and user consent is obtained",
                }
            )

        # Cross-reference with privacy artifact
        privacy_artifact = ArtifactRegistry.find("detect_privacy_violations")
        privacy_violations = 0
        if privacy_artifact:
            privacy_violations = len(privacy_artifact.get("violations", []))

        # Risk assessment
        high_count = sum(1 for v in vulnerabilities if v.get("severity") == "high")
        if high_count >= 2:
            risk_level = "high"
        elif high_count > 0:
            risk_level = "medium"
        elif len(vulnerabilities) > 0:
            risk_level = "low"
        else:
            risk_level = "none"

        recommendations: List[str] = []
        if any(v["type"] == "password_autofill_exposed" for v in vulnerabilities):
            recommendations.append(
                "Set android:importantForAutofill='no' on password fields to prevent third-party autofill capture"
            )
        if any(v["type"] == "credit_card_autofill_exposed" for v in vulnerabilities):
            recommendations.append(
                "Disable autofill for credit card fields or implement AUTOFILL_HINT_CREDIT_CARD_NUMBER with caution"
            )
        if any(v["type"] == "no_autofill_config" for v in vulnerabilities):
            recommendations.append(
                "Explicitly configure importantForAutofill for all sensitive input fields"
            )
        if is_autofill_provider:
            recommendations.append(
                "Encrypt stored credentials and validate requesting app signatures in AutofillService"
            )

        return {
            "uses_autofill": uses_autofill,
            "is_autofill_provider": is_autofill_provider,
            "autofill_usage": autofill_usage,
            "sensitive_fields": sensitive_fields,
            "sensitive_field_count": len(sensitive_fields),
            "mitigations": mitigations,
            "has_mitigation": has_mitigation,
            "privacy_violations": privacy_violations,
            "vulnerabilities": vulnerabilities,
            "vulnerability_count": len(vulnerabilities),
            "risk_level": risk_level,
            "recommendations": recommendations,
        }

    except Exception as e:
        logger.error("audit_autofill_security failed: %s", e)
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
