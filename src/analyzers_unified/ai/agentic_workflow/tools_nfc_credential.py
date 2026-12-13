#!/usr/bin/env python3
"""
NFC & CredentialManager Security Audit Tools (iter30 Cycle 28)
==============================================================

2 tools:
  - audit_nfc_security: NFC tag injection, NDEF parsing, URL hijacking, data leakage
  - audit_credential_manager_security: Passkey phishing, credential abuse, insecure storage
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

# Backend integration (Batch4-6 quality deepening)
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
# NFC Security Patterns (Android 2.3+ / API 9)
# ──────────────────────────────────────────────────────────────
NFC_DEX_PATTERNS = [
    {
        "pattern": rb"NfcAdapter|NfcManager",
        "name": "NfcAdapter",
        "description": "NFC adapter API for tag reading/writing",
    },
    {
        "pattern": rb"enableForegroundDispatch|enableReaderMode",
        "name": "ForegroundDispatch",
        "description": "Foreground NFC tag dispatch/reader mode",
    },
    {
        "pattern": rb"NdefMessage|NdefRecord",
        "name": "NdefMessage",
        "description": "NDEF message parsing/creation",
    },
    {
        "pattern": rb"writeNdefMessage|setNdefPushMessage",
        "name": "NdefWrite",
        "description": "Write NDEF data to tag or beam",
    },
    {
        "pattern": rb"android\.nfc\.tech\.Ndef|android\.nfc\.tech\.NdefFormatable",
        "name": "NdefTech",
        "description": "NDEF technology access for tag R/W",
    },
    {
        "pattern": rb"IsoDep|MifareClassic|MifareUltralight|NfcA|NfcB|NfcF|NfcV",
        "name": "TagTech",
        "description": "Low-level NFC tag technology access",
    },
    {
        "pattern": rb"createNdefMessage|createBeamUri|CreateBeamUrisCallback",
        "name": "NfcBeam",
        "description": "Android Beam (NFC P2P data transfer)",
    },
    {
        "pattern": rb"HceService|HostApduService|HostNfcFService",
        "name": "HCE",
        "description": "Host Card Emulation service",
    },
]


class AuditNfcInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_nfc_security", args_schema=AuditNfcInput)
@standardize_tool_output
def audit_nfc_security(apk_path: str) -> Dict[str, Any]:
    """Audit NFC security in an APK (Android 2.3+).

    Detects NFC-related security issues:
    - NDEF tag injection / URL hijacking (CWE-20)
    - Unvalidated NFC data processing (CWE-20)
    - NFC data leakage via Beam/write (CWE-200)
    - HCE credential exposure (CWE-522)
    - Missing NFC permission (CWE-862)
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entry_names = zf.namelist()

            # Read all DEX files
            dex_data = b""
            for entry in entry_names:
                if entry.endswith(".dex"):
                    dex_data += zf.read(entry)

            # Read manifest for permission check
            manifest_data = b""
            for entry in entry_names:
                if entry.endswith("AndroidManifest.xml"):
                    manifest_data = zf.read(entry)
                    break

            # Step 1: DEX pattern matching
            api_usage: List[Dict[str, str]] = []
            for np in NFC_DEX_PATTERNS:
                if re.search(np["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": np["name"],
                            "description": np["description"],
                        }
                    )

            has_nfc = any(a["name"] == "NfcAdapter" for a in api_usage)

            if not has_nfc:
                return {
                    "has_nfc": False,
                    "api_usage": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 2: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            has_foreground = any(a["name"] == "ForegroundDispatch" for a in api_usage)
            has_ndef = any(a["name"] == "NdefMessage" for a in api_usage)
            has_write = any(a["name"] == "NdefWrite" for a in api_usage)
            has_tag_tech = any(a["name"] == "TagTech" for a in api_usage)
            has_beam = any(a["name"] == "NfcBeam" for a in api_usage)
            has_hce = any(a["name"] == "HCE" for a in api_usage)

            # Check NFC permission
            has_nfc_permission = bool(
                re.search(rb"NFC|android\.permission\.NFC", manifest_data, re.IGNORECASE)
            )

            # NDEF tag injection / URL hijacking
            has_url_handling = bool(
                re.search(
                    rb"Uri\.parse|startActivity|ACTION_VIEW|openConnection", dex_data, re.IGNORECASE
                )
            )
            if has_ndef and has_url_handling:
                vulnerabilities.append(
                    {
                        "type": "nfc_tag_injection",
                        "severity": "high",
                        "cwe": "CWE-20",
                        "description": (
                            "App reads NDEF messages and launches URLs/Activities — "
                            "malicious NFC tag can inject arbitrary URIs to phish "
                            "or redirect to malicious content"
                        ),
                    }
                )

            # Unvalidated NDEF data
            has_validation = bool(
                re.search(
                    rb"validateNdef|checkNdef|verifyTag|sanitize|whitelist", dex_data, re.IGNORECASE
                )
            )
            if has_ndef and not has_validation:
                vulnerabilities.append(
                    {
                        "type": "unvalidated_ndef_data",
                        "severity": "medium",
                        "cwe": "CWE-20",
                        "description": (
                            "App processes NDEF data without apparent validation — "
                            "malformed NDEF records may cause parsing errors or injection"
                        ),
                    }
                )

            # NFC data leakage via write/beam
            has_sensitive = bool(
                re.search(
                    rb"password|token|secret|api_key|credential|ssn|credit", dex_data, re.IGNORECASE
                )
            )
            if has_write and has_sensitive:
                vulnerabilities.append(
                    {
                        "type": "nfc_data_leakage",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "description": (
                            "App writes NDEF data and contains sensitive keywords — "
                            "credentials or PII may be written to NFC tag or beamed"
                        ),
                    }
                )

            # Beam data exfiltration
            has_network = bool(
                re.search(
                    rb"OkHttp|HttpURLConnection|Retrofit|URLConnection", dex_data, re.IGNORECASE
                )
            )
            if has_beam and has_network:
                vulnerabilities.append(
                    {
                        "type": "nfc_beam_exfiltration",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "description": (
                            "App uses Android Beam with network — received NFC "
                            "data may be exfiltrated to remote server"
                        ),
                    }
                )

            # HCE credential exposure
            if has_hce:
                vulnerabilities.append(
                    {
                        "type": "hce_credential_exposure",
                        "severity": "critical",
                        "cwe": "CWE-522",
                        "description": (
                            "App implements Host Card Emulation — emulates "
                            "contactless payment/access card, credentials may be "
                            "intercepted by malicious NFC reader"
                        ),
                    }
                )

            # Low-level tag tech access
            if has_tag_tech:
                vulnerabilities.append(
                    {
                        "type": "low_level_tag_access",
                        "severity": "medium",
                        "cwe": "CWE-284",
                        "description": (
                            "App uses low-level NFC tag technology (IsoDep/Mifare) — "
                            "raw tag access may bypass NDEF security controls"
                        ),
                    }
                )

            # Missing NFC permission
            if not has_nfc_permission:
                vulnerabilities.append(
                    {
                        "type": "missing_nfc_permission",
                        "severity": "medium",
                        "cwe": "CWE-862",
                        "description": (
                            "App uses NFC APIs but missing NFC permission in manifest — "
                            "may use reflection or dynamic permission request"
                        ),
                    }
                )

            # Foreground dispatch without lifecycle management
            if has_foreground and not has_beam:
                has_lifecycle = bool(
                    re.search(rb"disableForegroundDispatch|onPause|onStop", dex_data, re.IGNORECASE)
                )
                if not has_lifecycle:
                    vulnerabilities.append(
                        {
                            "type": "persistent_foreground_dispatch",
                            "severity": "medium",
                            "cwe": "CWE-404",
                            "description": (
                                "App enables foreground dispatch without apparent "
                                "lifecycle cleanup — may intercept NFC events "
                                "persistently beyond intended scope"
                            ),
                        }
                    )

            # Recommendations
            recommendations: List[str] = []
            if has_ndef:
                recommendations.append(
                    "Validate all NDEF message content before processing — "
                    "check record type, URI scheme whitelist, data length"
                )
            if has_write:
                recommendations.append("Never write sensitive data (credentials, PII) to NFC tags")
            if has_hce:
                recommendations.append("Encrypt HCE APDU data and implement mutual authentication")
            if has_tag_tech:
                recommendations.append("Prefer NDEF abstraction over raw tag access when possible")
            recommendations.append("Implement NFC data origin validation to prevent tag spoofing")
            recommendations.append("Use setNdefPushCompleteCallback() to confirm data transfer")
            recommendations.append(
                "Disable NFC dispatch in onPause() to prevent background capture"
            )

            # Risk level
            critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
            high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")
            if critical_count > 0:
                risk_level = "critical"
            elif high_count >= 2:
                risk_level = "high"
            elif high_count >= 1 or len(vulnerabilities) > 0:
                risk_level = "medium"
            else:
                risk_level = "low"

            result = {
                "has_nfc": True,
                "has_foreground_dispatch": has_foreground,
                "has_ndef": has_ndef,
                "has_ndef_write": has_write,
                "has_tag_tech": has_tag_tech,
                "has_beam": has_beam,
                "has_hce": has_hce,
                "has_nfc_permission": has_nfc_permission,
                "has_network": has_network,
                "api_usage": [a["name"] for a in api_usage],
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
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
            ArtifactRegistry.register("audit_nfc_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_nfc_security failed: %s", e)
        return {"error": str(e)}


# ──────────────────────────────────────────────────────────────
# CredentialManager Security (Android 14+ / API 34)
# ──────────────────────────────────────────────────────────────
CREDENTIAL_DEX_PATTERNS = [
    {
        "pattern": rb"CredentialManager|CredentialProviderService",
        "name": "CredentialManager",
        "description": "Credential Manager API for unified auth",
    },
    {
        "pattern": rb"getCredential|GetCredentialRequest",
        "name": "GetCredential",
        "description": "Retrieve stored credential (password/passkey)",
    },
    {
        "pattern": rb"createCredential|CreateCredentialRequest",
        "name": "CreateCredential",
        "description": "Create/store new credential",
    },
    {
        "pattern": rb"PublicKeyCredential|Fido2|webauthn|passkey",
        "name": "Passkey",
        "description": "FIDO2/WebAuthn passkey support",
    },
    {
        "pattern": rb"PasswordCredential|SignInPassword",
        "name": "PasswordCredential",
        "description": "Password-based credential",
    },
    {
        "pattern": rb"CredentialOption|GetPasswordOption|GetPublicKeyCredentialOption",
        "name": "CredentialOption",
        "description": "Credential request options configuration",
    },
    {
        "pattern": rb"CredentialProviderService|onBeginGetCredentialRequest",
        "name": "CredentialProvider",
        "description": "Custom credential provider service",
    },
]


class AuditCredentialManagerInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_credential_manager_security", args_schema=AuditCredentialManagerInput)
@standardize_tool_output
def audit_credential_manager_security(apk_path: str) -> Dict[str, Any]:
    """Audit CredentialManager usage in an APK (Android 14+).

    Detects credential management security issues:
    - Passkey/FIDO2 phishing via RP ID confusion (CWE-287)
    - Insecure credential storage (CWE-522)
    - Credential provider service abuse (CWE-284)
    - Overly broad credential requests (CWE-250)
    - Credential data exfiltration (CWE-200)
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entry_names = zf.namelist()

            dex_data = b""
            for entry in entry_names:
                if entry.endswith(".dex"):
                    dex_data += zf.read(entry)

            # Step 1: DEX pattern matching
            api_usage: List[Dict[str, str]] = []
            for cp in CREDENTIAL_DEX_PATTERNS:
                if re.search(cp["pattern"], dex_data, re.IGNORECASE):
                    api_usage.append(
                        {
                            "name": cp["name"],
                            "description": cp["description"],
                        }
                    )

            has_credential_mgr = any(a["name"] == "CredentialManager" for a in api_usage)

            if not has_credential_mgr:
                return {
                    "has_credential_manager": False,
                    "api_usage": [],
                    "vulnerabilities": [],
                    "vulnerability_count": 0,
                    "risk_level": "none",
                    "recommendations": [],
                }

            # Step 2: Vulnerabilities
            vulnerabilities: List[Dict[str, Any]] = []

            has_get = any(a["name"] == "GetCredential" for a in api_usage)
            has_create = any(a["name"] == "CreateCredential" for a in api_usage)
            has_passkey = any(a["name"] == "Passkey" for a in api_usage)
            has_password = any(a["name"] == "PasswordCredential" for a in api_usage)
            has_option = any(a["name"] == "CredentialOption" for a in api_usage)
            has_provider = any(a["name"] == "CredentialProvider" for a in api_usage)

            # Passkey phishing via RP ID confusion
            has_network = bool(
                re.search(
                    rb"OkHttp|HttpURLConnection|Retrofit|URLConnection", dex_data, re.IGNORECASE
                )
            )
            if has_passkey and has_network:
                vulnerabilities.append(
                    {
                        "type": "passkey_phishing",
                        "severity": "critical",
                        "cwe": "CWE-287",
                        "description": (
                            "App uses passkeys/FIDO2 with network — potential for "
                            "RP ID confusion attack where malicious server tricks "
                            "user into authenticating to wrong relying party"
                        ),
                    }
                )

            # Password credential in plaintext
            has_encrypt = bool(
                re.search(
                    rb"encrypt|Cipher|AES|EncryptedSharedPreferences|Keystore",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            if has_password and not has_encrypt:
                vulnerabilities.append(
                    {
                        "type": "unencrypted_password_credential",
                        "severity": "high",
                        "cwe": "CWE-522",
                        "description": (
                            "App handles password credentials without apparent "
                            "encryption — passwords may be stored or transmitted "
                            "in plaintext"
                        ),
                    }
                )

            # Custom credential provider service
            if has_provider:
                vulnerabilities.append(
                    {
                        "type": "custom_credential_provider",
                        "severity": "high",
                        "cwe": "CWE-284",
                        "description": (
                            "App implements custom CredentialProviderService — "
                            "acts as credential store, may intercept or manipulate "
                            "user credentials across all apps"
                        ),
                    }
                )

            # Overly broad credential requests
            if has_get and has_option:
                vulnerabilities.append(
                    {
                        "type": "broad_credential_request",
                        "severity": "medium",
                        "cwe": "CWE-250",
                        "description": (
                            "App uses credential options to request credentials — "
                            "overly broad CredentialOption may access credentials "
                            "beyond intended scope"
                        ),
                    }
                )

            # Credential data exfiltration
            if has_get and has_network:
                vulnerabilities.append(
                    {
                        "type": "credential_exfiltration",
                        "severity": "high",
                        "cwe": "CWE-200",
                        "description": (
                            "App retrieves credentials and has network access — "
                            "retrieved passwords/passkeys may be exfiltrated to "
                            "remote server"
                        ),
                    }
                )

            # Create credential without biometric
            has_biometric = bool(
                re.search(
                    rb"BiometricPrompt|fingerprint|FingerprintManager|setUserVerification",
                    dex_data,
                    re.IGNORECASE,
                )
            )
            if has_create and not has_biometric:
                vulnerabilities.append(
                    {
                        "type": "credential_creation_no_biometric",
                        "severity": "medium",
                        "cwe": "CWE-287",
                        "description": (
                            "App creates credentials without biometric verification — "
                            "credential registration may proceed without user presence"
                        ),
                    }
                )

            # Recommendations
            recommendations: List[str] = []
            if has_passkey:
                recommendations.append(
                    "Validate RP ID strictly matches your domain — prevent "
                    "relying party confusion attacks"
                )
            if has_password:
                recommendations.append(
                    "Use EncryptedSharedPreferences or Android Keystore for "
                    "password credential storage"
                )
            if has_provider:
                recommendations.append(
                    "Implement strict access control in CredentialProviderService — "
                    "validate calling package identity"
                )
            recommendations.append(
                "Require user verification (biometric) for credential operations"
            )
            recommendations.append("Use preferImmediatelyAvailableCredentials to avoid phishing")
            recommendations.append("Implement credential request timeout to prevent replay attacks")

            # Risk level
            critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
            high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")
            if critical_count > 0:
                risk_level = "critical"
            elif high_count >= 2:
                risk_level = "high"
            elif high_count >= 1 or len(vulnerabilities) > 0:
                risk_level = "medium"
            else:
                risk_level = "low"

            result = {
                "has_credential_manager": True,
                "has_get_credential": has_get,
                "has_create_credential": has_create,
                "has_passkey": has_passkey,
                "has_password_credential": has_password,
                "has_credential_provider": has_provider,
                "has_encryption": has_encrypt,
                "has_biometric": has_biometric,
                "has_network": has_network,
                "api_usage": [a["name"] for a in api_usage],
                "vulnerabilities": vulnerabilities,
                "vulnerability_count": len(vulnerabilities),
                "risk_level": risk_level,
                "recommendations": recommendations,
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
            ArtifactRegistry.register("audit_credential_manager_security", result)
            return result

    except zipfile.BadZipFile:
        return {"error": f"Invalid ZIP/APK: {apk_path}"}
    except Exception as e:
        logger.error("audit_credential_manager_security failed: %s", e)
        return {"error": str(e)}
