#!/usr/bin/env python3
"""
KeyChain & Settings Write Security Audit Tools (iter30 Cycle 38)
================================================================

2 tools:
  - audit_keychain_security: Certificate theft, private key extraction, rogue CA install
  - audit_settings_write_security: System/Secure/Global settings tampering, security downgrade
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
# KeyChain Security Patterns (Android 4.0+ / API 14)
# ──────────────────────────────────────────────────────────────
KEYCHAIN_DEX_PATTERNS = [
    {
        "pattern": rb"KeyChain|android\.security\.KeyChain",
        "name": "KeyChainAPI",
        "description": "Android KeyChain API for system-wide credential access",
    },
    {
        "pattern": rb"getPrivateKey|choosePrivateKeyAlias",
        "name": "PrivateKeyAccess",
        "description": "Private key extraction from system KeyChain",
    },
    {
        "pattern": rb"getCertificateChain|getX509Certificate",
        "name": "CertificateAccess",
        "description": "Certificate chain retrieval from KeyChain",
    },
    {
        "pattern": rb"ACTION_INSTALL_CERTIFICATE|installCertificate",
        "name": "CertInstall",
        "description": "Certificate installation trigger",
    },
    {
        "pattern": rb"MANAGE_CA_CERTIFICATES|ACTION_MANAGE_CA_CERTIFICATES",
        "name": "CACertManage",
        "description": "CA certificate management for MITM capability",
    },
    {
        "pattern": rb"createInstallIntent|EXTRA_CERTIFICATE|EXTRA_PKCS12",
        "name": "CertImport",
        "description": "Certificate import mechanism via intent",
    },
    {
        "pattern": rb"isCertInstallerPackage|isKeyAlgorithmSupported",
        "name": "CertProbe",
        "description": "Certificate installer probing and key algorithm enumeration",
    },
]


class AuditKeyChainInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_keychain_security", args_schema=AuditKeyChainInput)
@standardize_tool_output
def audit_keychain_security(apk_path: str) -> Dict[str, Any]:
    """Audit KeyChain usage for private key theft, rogue CA certificate
    installation, and credential extraction (CWE-295/200/345/321).

    Detects:
    - Private key extraction from system-wide KeyChain store
    - Rogue CA certificate installation for MITM interception
    - Certificate chain harvesting for identity impersonation
    - Certificate installer spoofing to inject malicious credentials
    - Key algorithm probing for cryptographic downgrade attacks
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_bytes = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_bytes += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    if not dex_bytes:
        return {"error": "No DEX files found in APK"}

    pattern_hits: List[Dict[str, Any]] = []
    for pat in KEYCHAIN_DEX_PATTERNS:
        matches = list(re.finditer(pat["pattern"], dex_bytes))
        if matches:
            pattern_hits.append(
                {
                    "name": pat["name"],
                    "description": pat["description"],
                    "count": len(matches),
                    "offsets": [m.start() for m in matches[:5]],
                }
            )

    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "PrivateKeyAccess" in hit_names:
        vulnerabilities.append(
            {
                "id": "private_key_theft",
                "severity": "critical",
                "cwe": "CWE-321",
                "title": "Private Key Extraction from KeyChain",
                "description": (
                    "App extracts private keys from system KeyChain store — "
                    "stolen keys enable identity impersonation, TLS interception, "
                    "and digital signature forgery."
                ),
            }
        )

    if "CACertManage" in hit_names or "CertInstall" in hit_names:
        vulnerabilities.append(
            {
                "id": "rogue_ca_installation",
                "severity": "critical",
                "cwe": "CWE-295",
                "title": "Rogue CA Certificate Installation",
                "description": (
                    "App installs or manages CA certificates enabling MITM attacks — "
                    "rogue CA allows intercepting all HTTPS traffic on the device."
                ),
            }
        )

    if "CertificateAccess" in hit_names:
        vulnerabilities.append(
            {
                "id": "certificate_chain_harvesting",
                "severity": "high",
                "cwe": "CWE-200",
                "title": "Certificate Chain Harvesting",
                "description": (
                    "App retrieves certificate chains from KeyChain to harvest "
                    "identity credentials for impersonation or relay attacks."
                ),
            }
        )

    if "CertImport" in hit_names:
        vulnerabilities.append(
            {
                "id": "cert_import_spoofing",
                "severity": "high",
                "cwe": "CWE-345",
                "title": "Certificate Import Intent Spoofing",
                "description": (
                    "App crafts certificate installation intents to inject "
                    "malicious credentials into the system trust store."
                ),
            }
        )

    if "CertProbe" in hit_names:
        vulnerabilities.append(
            {
                "id": "cert_installer_probe",
                "severity": "medium",
                "cwe": "CWE-200",
                "title": "Certificate Installer Probing",
                "description": (
                    "App probes certificate installer identity and supported "
                    "key algorithms for targeted cryptographic attacks."
                ),
            }
        )

    crit = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high = sum(1 for v in vulnerabilities if v["severity"] == "high")
    if crit > 0:
        risk_level = "critical"
    elif high >= 2:
        risk_level = "high"
    elif high >= 1 or len(vulnerabilities) >= 2:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_keychain_security",
        "apk_path": apk_path,
        "api_surface": "KeyChain (API 14+)",
        "pattern_hits": pattern_hits,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} keychain patterns, "
            f"{len(vulnerabilities)} vulnerabilities ({risk_level} risk)"
        ),
    }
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
    ArtifactRegistry.register("audit_keychain_security", result)
    return result


# ──────────────────────────────────────────────────────────────
# Settings Write Security Patterns (Android 1.0+ / API 1)
# ──────────────────────────────────────────────────────────────
SETTINGS_WRITE_DEX_PATTERNS = [
    {
        "pattern": rb"Settings\$System.*put|Settings\.System\.put",
        "name": "SystemSettingsWrite",
        "description": "System settings modification",
    },
    {
        "pattern": rb"Settings\$Secure.*put|Settings\.Secure\.put",
        "name": "SecureSettingsWrite",
        "description": "Secure settings modification (elevated privilege)",
    },
    {
        "pattern": rb"Settings\$Global.*put|Settings\.Global\.put",
        "name": "GlobalSettingsWrite",
        "description": "Global settings modification (device-wide impact)",
    },
    {
        "pattern": rb"ACTION_MANAGE_WRITE_SETTINGS|canWrite\b|WRITE_SETTINGS",
        "name": "WriteSettingsPermission",
        "description": "Write settings permission acquisition",
    },
    {
        "pattern": rb"adb_enabled|install_non_market_apps|development_settings_enabled",
        "name": "DangerousSettings",
        "description": "Security-critical setting keys",
    },
    {
        "pattern": rb"mock_location|location_providers_allowed|network_preference",
        "name": "LocationSettings",
        "description": "Location/network settings for tracking manipulation",
    },
    {
        "pattern": rb"WRITE_SECURE_SETTINGS|android\.permission\.WRITE_SECURE_SETTINGS",
        "name": "SecureWritePermission",
        "description": "Secure settings write permission (system-level)",
    },
]


class AuditSettingsWriteInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_settings_write_security", args_schema=AuditSettingsWriteInput)
@standardize_tool_output
def audit_settings_write_security(apk_path: str) -> Dict[str, Any]:
    """Audit Settings write operations for security downgrade, ADB enabling,
    sideload permission, and location spoofing (CWE-284/200/400/269).

    Detects:
    - Security-critical setting modification (ADB, sideloading, dev mode)
    - Secure settings tampering via elevated permissions
    - Global settings modification affecting all users/profiles
    - Location provider manipulation for GPS spoofing
    - Write settings permission abuse for device compromise
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_bytes = b""
    manifest_bytes = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_bytes += zf.read(name)
                if name == "AndroidManifest.xml":
                    manifest_bytes = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    if not dex_bytes:
        return {"error": "No DEX files found in APK"}

    pattern_hits: List[Dict[str, Any]] = []
    for pat in SETTINGS_WRITE_DEX_PATTERNS:
        matches = list(re.finditer(pat["pattern"], dex_bytes))
        if matches:
            pattern_hits.append(
                {
                    "name": pat["name"],
                    "description": pat["description"],
                    "count": len(matches),
                    "offsets": [m.start() for m in matches[:5]],
                }
            )

    manifest_indicators: List[str] = []
    manifest_raw = manifest_bytes.decode("utf-8", errors="replace") if manifest_bytes else ""
    for indicator in [
        "WRITE_SETTINGS",
        "WRITE_SECURE_SETTINGS",
        "CHANGE_CONFIGURATION",
    ]:
        if indicator.lower() in manifest_raw.lower():
            manifest_indicators.append(indicator)

    vulnerabilities: List[Dict[str, Any]] = []
    hit_names = {h["name"] for h in pattern_hits}

    if "DangerousSettings" in hit_names:
        vulnerabilities.append(
            {
                "id": "security_setting_downgrade",
                "severity": "critical",
                "cwe": "CWE-269",
                "title": "Security-Critical Settings Modification",
                "description": (
                    "App modifies security-critical settings (ADB enable, sideload "
                    "permission, dev mode) — enables remote debugging, untrusted "
                    "app installation, and development feature exposure."
                ),
            }
        )

    if "SecureSettingsWrite" in hit_names or "SecureWritePermission" in hit_names:
        vulnerabilities.append(
            {
                "id": "secure_settings_tampering",
                "severity": "critical",
                "cwe": "CWE-284",
                "title": "Secure Settings Write Abuse",
                "description": (
                    "App writes to Settings.Secure namespace requiring system-level "
                    "privilege — indicates rooted device exploitation or system app "
                    "impersonation for security bypass."
                ),
            }
        )

    if "GlobalSettingsWrite" in hit_names:
        vulnerabilities.append(
            {
                "id": "global_settings_modification",
                "severity": "high",
                "cwe": "CWE-284",
                "title": "Device-Wide Global Settings Modification",
                "description": (
                    "App modifies Settings.Global affecting all users and profiles — "
                    "can disable network restrictions, modify data limits, or alter "
                    "device-wide behavior."
                ),
            }
        )

    if "LocationSettings" in hit_names:
        vulnerabilities.append(
            {
                "id": "location_settings_manipulation",
                "severity": "high",
                "cwe": "CWE-200",
                "title": "Location Provider Settings Manipulation",
                "description": (
                    "App manipulates location-related settings for GPS spoofing, "
                    "mock location injection, or disabling location providers "
                    "to evade geofencing controls."
                ),
            }
        )

    if "SystemSettingsWrite" in hit_names:
        vulnerabilities.append(
            {
                "id": "system_settings_write",
                "severity": "medium",
                "cwe": "CWE-400",
                "title": "System Settings Write Access",
                "description": (
                    "App writes to Settings.System namespace which can modify "
                    "display, sound, and input configurations — may be used "
                    "for DoS or user experience degradation."
                ),
            }
        )

    if "WriteSettingsPermission" in hit_names:
        vulnerabilities.append(
            {
                "id": "write_settings_permission_abuse",
                "severity": "medium",
                "cwe": "CWE-269",
                "title": "Write Settings Permission Acquisition",
                "description": (
                    "App requests ACTION_MANAGE_WRITE_SETTINGS or checks canWrite — "
                    "gateway permission for all settings modification attacks."
                ),
            }
        )

    crit = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high = sum(1 for v in vulnerabilities if v["severity"] == "high")
    if crit > 0:
        risk_level = "critical"
    elif high >= 2:
        risk_level = "high"
    elif high >= 1 or len(vulnerabilities) >= 2:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_settings_write_security",
        "apk_path": apk_path,
        "api_surface": "Settings.System/Secure/Global (API 1+)",
        "pattern_hits": pattern_hits,
        "manifest_indicators": manifest_indicators,
        "vulnerabilities": vulnerabilities,
        "risk_level": risk_level,
        "summary": (
            f"Found {len(pattern_hits)} settings write patterns, "
            f"{len(vulnerabilities)} vulnerabilities ({risk_level} risk)"
        ),
    }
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
    ArtifactRegistry.register("audit_settings_write_security", result)
    return result
