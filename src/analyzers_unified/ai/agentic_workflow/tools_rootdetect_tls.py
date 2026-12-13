#!/usr/bin/env python3
"""
Root/Emulator Detection Quality & TLS/Certificate Security (iter30 C96)
=======================================================================

2 tools:
  - audit_root_emulator_detection: Assess quality of app's root detection,
    emulator detection, Magisk/Zygisk hiding, Frida detection, and
    environment integrity checks.
  - audit_tls_certificate_security: Detect weak TLS versions, insecure
    cipher suites, missing certificate pinning, cleartext traffic,
    and absent certificate transparency / HSTS enforcement.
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
# Root / Emulator Detection Quality Patterns
# ──────────────────────────────────────────────────────────────

ROOT_DETECT_DEX_PATTERNS = {
    "no_root_detection": {
        "pattern": rb"(?:getPackageManager|getApplicationInfo|checkPermission|Runtime\.exec)[^\x00]{0,300}(?:credential|token|payment|banking|wallet|encrypt)[^\x00]{0,200}(?!su\b|Superuser|magisk|root|isRooted|RootBeer|SafetyNet)",
        "severity": "critical",
        "cwe": "CWE-919",
        "description": "No root detection in security-critical app (sensitive operations unprotected against rooted device exploitation)",
    },
    "weak_root_check": {
        "pattern": rb"(?:su\b|/system/xbin/su|/system/bin/su|test-keys|Superuser\.apk)[^\x00]{0,200}(?!magisk|zygisk|MagiskHide|DenyList|SafetyNet|PlayIntegrity|RootBeer|isDeviceSecure)",
        "severity": "high",
        "cwe": "CWE-693",
        "description": "Weak root detection (only checks basic su binary; easily bypassed by Magisk/Zygisk hiding)",
    },
    "no_emulator_detection": {
        "pattern": rb"(?:credential|payment|banking|biometric|authenticate|encrypt|decrypt)[^\x00]{0,300}(?:execute|process|perform|submit|verify)[^\x00]{0,200}(?!emulator|goldfish|ranchu|generic_x86|genymotion|nox|bluestacks|isEmulator)",
        "severity": "high",
        "cwe": "CWE-693",
        "description": "No emulator detection (sensitive operations run unprotected in emulated environments enabling analysis/abuse)",
    },
    "no_frida_detection": {
        "pattern": rb"(?:credential|payment|token|session|encrypt|decrypt|authenticate)[^\x00]{0,300}(?:native|JNI|System\.load|dlopen)[^\x00]{0,200}(?!frida|xposed|substrate|gadget|hooking|inject|lief|ptrace)",
        "severity": "high",
        "cwe": "CWE-693",
        "description": "No Frida/Xposed detection (hooking framework detection absent; allows runtime manipulation of sensitive functions)",
    },
    "debuggable_release": {
        "pattern": rb"(?:android:debuggable)[^\x00]{0,50}(?:true|1)",
        "severity": "critical",
        "cwe": "CWE-489",
        "description": "Debuggable flag enabled in release build (allows attacker to attach debugger and inspect memory/variables)",
    },
}

ROOT_DETECT_SAFE_PATTERNS = {
    "strong_root_detection": rb"(?:RootBeer|rootbeer|SafetyNet|PlayIntegrity|isRooted|checkRoot|detectRoot)[^\x00]{0,200}(?:check|detect|verify|block|exit|finish|reject)",
    "magisk_aware": rb"(?:magisk|MagiskHide|zygisk|DenyList|shamiko)[^\x00]{0,200}(?:detect|check|block|found|present)",
    "emulator_detection": rb"(?:isEmulator|goldfish|ranchu|generic_x86|genymotion|nox|bluestacks|Build\.FINGERPRINT|Build\.MODEL)[^\x00]{0,200}(?:detect|check|block|reject|exit)",
    "frida_detection": rb"(?:frida|xposed|substrate|gadget|re\.frida|fridaserver)[^\x00]{0,200}(?:detect|check|block|found|kill|exit|maps|port|27042)",
    "integrity_attestation": rb"(?:SafetyNet|PlayIntegrity|attestation|integrityVerdict|ctsProfileMatch|basicIntegrity)[^\x00]{0,200}(?:verify|check|attest|validate|request)",
}


class AuditRootDetectInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditTlsCertInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_root_emulator_detection", args_schema=AuditRootDetectInput)
@standardize_tool_output
def audit_root_emulator_detection(apk_path: str) -> Dict[str, Any]:
    """Audit root/emulator detection quality. Assesses whether app detects
    rooted devices (su, Magisk, Zygisk), emulators (Genymotion, Nox,
    BlueStacks), hooking frameworks (Frida, Xposed, Substrate), and
    uses device attestation (SafetyNet/Play Integrity).

    Maps to CWE-919 (Weaknesses in Mobile), CWE-693 (Protection Mechanism
    Failure), CWE-489 (Active Debug Code).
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
                if name == "AndroidManifest.xml":
                    manifest_data = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    scan_data = dex_data + manifest_data

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in ROOT_DETECT_DEX_PATTERNS.items():
        if re.search(info["pattern"], scan_data, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in ROOT_DETECT_SAFE_PATTERNS.items():
        if re.search(pattern, scan_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_root_detection = any(s["pattern"] == "strong_root_detection" for s in safe_patterns)
    has_emulator_detection = any(s["pattern"] == "emulator_detection" for s in safe_patterns)
    has_frida_detection = any(s["pattern"] == "frida_detection" for s in safe_patterns)
    has_attestation = any(s["pattern"] == "integrity_attestation" for s in safe_patterns)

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
        "tool": "audit_root_emulator_detection",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_root_detection": has_root_detection,
        "has_emulator_detection": has_emulator_detection,
        "has_frida_detection": has_frida_detection,
        "has_attestation": has_attestation,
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

    if any(v["vulnerability"] == "no_root_detection" for v in vulnerabilities):
        result["remediation"].append(
            "Integrate RootBeer or Play Integrity API for comprehensive root detection; block sensitive operations on rooted devices"
        )
    if any(v["vulnerability"] == "weak_root_check" for v in vulnerabilities):
        result["remediation"].append(
            "Upgrade from basic su checks to Magisk/Zygisk-aware detection including DenyList bypass; use multi-layer root detection"
        )
    if any(v["vulnerability"] == "no_emulator_detection" for v in vulnerabilities):
        result["remediation"].append(
            "Detect emulators via Build properties (FINGERPRINT/MODEL/HARDWARE), sensor availability, and telephony characteristics"
        )
    if any(v["vulnerability"] == "no_frida_detection" for v in vulnerabilities):
        result["remediation"].append(
            "Detect Frida by scanning /proc/self/maps for frida-agent, checking port 27042, and validating library integrity"
        )
    if any(v["vulnerability"] == "debuggable_release" for v in vulnerabilities):
        result["remediation"].append(
            "Remove android:debuggable=true from release builds; enforce via CI/CD lint checks on AndroidManifest.xml"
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
    ArtifactRegistry.register("audit_root_emulator_detection", result)
    return result


# ──────────────────────────────────────────────────────────────
# TLS / Certificate Security Patterns
# ──────────────────────────────────────────────────────────────

TLS_MANIFEST_PATTERNS = {
    "cleartext_traffic_allowed": {
        "pattern": rb"(?:usesCleartextTraffic|cleartextTrafficPermitted)[\s\S]{0,200}(?:true|1)",
        "severity": "high",
        "cwe": "CWE-319",
        "description": "Cleartext traffic allowed in manifest (HTTP connections permitted, exposing data to network interception)",
    },
}

TLS_DEX_PATTERNS = {
    "weak_tls_version": {
        "pattern": rb"(?:SSLv3|TLSv1\b|TLSv1\.0|TLSv1\.1|SSL_)[^\x00]{0,200}(?:setProtocol|setEnabledProtocols|createSocket|getInstance|getDefault)",
        "severity": "critical",
        "cwe": "CWE-326",
        "description": "Weak TLS version (SSLv3/TLSv1.0/1.1 enabled; vulnerable to POODLE/BEAST/downgrade attacks)",
    },
    "insecure_cipher_suite": {
        "pattern": rb"(?:RC4|DES|3DES|MD5|NULL|EXPORT|anon)[^\x00]{0,200}(?:cipher|Cipher|CipherSuite|setEnabledCipherSuites|SSL_|TLS_)",
        "severity": "high",
        "cwe": "CWE-327",
        "description": "Insecure cipher suite (RC4/DES/3DES/NULL/EXPORT ciphers enabled; cryptographically broken)",
    },
    "trust_all_certificates": {
        "pattern": rb"(?:TrustAllCertificates|AllowAllHostname|ALLOW_ALL_HOSTNAME|X509TrustManager)[^\x00]{0,300}(?:checkServerTrusted|checkClientTrusted|verify)[^\x00]{0,200}(?:return|null|true|empty|void|//)",
        "severity": "critical",
        "cwe": "CWE-295",
        "description": "Trust-all certificate verifier (custom TrustManager accepts any certificate; enables MITM attacks)",
    },
    "no_cert_pinning": {
        "pattern": rb"(?:OkHttpClient|HttpsURLConnection|SSLContext|Retrofit|Volley)[^\x00]{0,300}(?:build|connect|execute|request|send)[^\x00]{0,200}(?!CertificatePinner|pin|sha256|NetworkSecurityConfig|cert-pin)",
        "severity": "high",
        "cwe": "CWE-295",
        "description": "No certificate pinning (HTTPS connections without pinning allow MITM via rogue CA certificates)",
    },
    "hostname_verifier_bypass": {
        "pattern": rb"(?:HostnameVerifier|setHostnameVerifier|ALLOW_ALL)[^\x00]{0,200}(?:return true|verify.*return true|allHostsValid|NoopHostnameVerifier)",
        "severity": "critical",
        "cwe": "CWE-297",
        "description": "Hostname verifier bypass (accepts any hostname; allows connection to attacker-controlled servers)",
    },
}

TLS_SAFE_PATTERNS = {
    "cert_pinning": rb"(?:CertificatePinner|sha256/|network-security-config|pin-set|cert-pin|NetworkSecurityConfig)[^\x00]{0,200}(?:add|pin|build|config|set|verify)",
    "tls13_enforced": rb"(?:TLSv1\.3|TLSv1\.2)[^\x00]{0,200}(?:setProtocol|setEnabledProtocols|default|minimum|only)",
    "ct_enforcement": rb"(?:Certificate.Transparency|CT.log|SCT|Signed.Certificate.Timestamp|expect-ct|certificateTransparency)[^\x00]{0,200}(?:enforce|require|check|verify|enable)",
}


@tool("audit_tls_certificate_security", args_schema=AuditTlsCertInput)
@standardize_tool_output
def audit_tls_certificate_security(apk_path: str) -> Dict[str, Any]:
    """Audit TLS and certificate security. Detects weak TLS versions
    (SSLv3/TLSv1.0/1.1), insecure cipher suites, trust-all certificate
    verifiers, missing certificate pinning, hostname verifier bypass,
    and cleartext traffic allowed.

    Maps to CWE-319 (Cleartext Transmission), CWE-326 (Weak Encryption),
    CWE-327 (Broken Crypto), CWE-295 (Improper Certificate Validation),
    CWE-297 (Improper Host Validation).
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
                if name == "AndroidManifest.xml":
                    manifest_data = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    vulnerabilities: List[Dict[str, Any]] = []

    # Manifest patterns
    for name, info in TLS_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], manifest_data, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    # DEX patterns
    for name, info in TLS_DEX_PATTERNS.items():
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
    for name, pattern in TLS_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_cert_pinning = any(s["pattern"] == "cert_pinning" for s in safe_patterns)
    has_tls13 = any(s["pattern"] == "tls13_enforced" for s in safe_patterns)
    has_ct = any(s["pattern"] == "ct_enforcement" for s in safe_patterns)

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
        "tool": "audit_tls_certificate_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_cert_pinning": has_cert_pinning,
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

    if any(v["vulnerability"] == "weak_tls_version" for v in vulnerabilities):
        result["remediation"].append(
            "Enforce minimum TLSv1.2 (preferably TLSv1.3); disable SSLv3/TLSv1.0/TLSv1.1 in SSLContext configuration"
        )
    if any(v["vulnerability"] == "trust_all_certificates" for v in vulnerabilities):
        result["remediation"].append(
            "Remove custom TrustManager that accepts all certificates; use system default or implement proper certificate validation"
        )
    if any(v["vulnerability"] == "no_cert_pinning" for v in vulnerabilities):
        result["remediation"].append(
            "Implement certificate pinning via OkHttp CertificatePinner or Android network-security-config with pin-set"
        )
    if any(v["vulnerability"] == "hostname_verifier_bypass" for v in vulnerabilities):
        result["remediation"].append(
            "Remove custom HostnameVerifier that returns true for all hosts; use OkHostnameVerifier or system default"
        )
    if any(v["vulnerability"] == "cleartext_traffic_allowed" for v in vulnerabilities):
        result["remediation"].append(
            "Set android:usesCleartextTraffic=false in manifest; define network-security-config with cleartextTrafficPermitted=false"
        )
    if any(v["vulnerability"] == "insecure_cipher_suite" for v in vulnerabilities):
        result["remediation"].append(
            "Remove RC4/DES/3DES/NULL/EXPORT cipher suites; use only AEAD ciphers (AES-GCM, ChaCha20-Poly1305)"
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
    ArtifactRegistry.register("audit_tls_certificate_security", result)
    return result
