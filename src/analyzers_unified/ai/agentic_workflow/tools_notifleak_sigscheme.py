#!/usr/bin/env python3
"""
Notification Content Leak & APK Signature Scheme Weakness (iter30 C113)
=======================================================================

2 tools:
  - detect_notification_content_leak: Detect sensitive data in
    notifications, lockscreen exposure, heads-up notification data leak,
    notification channel misconfiguration, and BigTextStyle credential
    exposure.
  - audit_apk_signature_scheme: Detect weak APK signing (v1-only),
    missing v2/v3 scheme, Janus vulnerability, debug certificate
    in release, and signature rollback attack.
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
# Notification Content Leak Patterns
# ──────────────────────────────────────────────────────────────

NOTIFLEAK_DEX_PATTERNS = {
    "sensitive_notification_content": {
        "pattern": rb"(?:NotificationCompat|Notification\.Builder|setContentText|setContentTitle|setStyle)[^\x00]{0,300}(?:password|token|otp|pin|code|balance|amount|account|ssn|credit.*card)[^\x00]{0,200}(?!mask|redact|hide|truncate|\*\*\*|obfuscate)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Sensitive data in notification content (passwords/OTPs/financial data shown in notification text; visible on lockscreen and notification shade)",
    },
    "lockscreen_notification_exposure": {
        "pattern": rb"(?:VISIBILITY_PUBLIC|setVisibility|lockScreenVisibility)[^\x00]{0,300}(?:notification|Notification|NotificationChannel)[^\x00]{0,200}(?:password|secret|otp|pin|balance|credential|token|message)[^\x00]{0,200}(?!VISIBILITY_SECRET|VISIBILITY_PRIVATE|redact|mask)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Lockscreen notification exposure (sensitive notifications shown on lockscreen with VISIBILITY_PUBLIC; readable without device unlock)",
    },
    "headsup_data_leak": {
        "pattern": rb"(?:setFullScreenIntent|setPriority.*HIGH|IMPORTANCE_HIGH|heads.*up|popup)[^\x00]{0,300}(?:notification|Notification|alert|show)[^\x00]{0,200}(?:password|otp|code|token|balance|amount|transfer|payment)[^\x00]{0,200}(?!redact|mask|hide|generic|placeholder)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Heads-up notification data leak (high-priority notification pops up with sensitive data; visible to shoulder surfers and screen recorders)",
    },
    "notification_channel_misconfig": {
        "pattern": rb"(?:NotificationChannel|createNotificationChannel|IMPORTANCE)[^\x00]{0,300}(?:setShowBadge|enableLights|enableVibration|setSound)[^\x00]{0,200}(?!IMPORTANCE_MIN|IMPORTANCE_LOW|setShowBadge.*false|setLockscreenVisibility.*PRIVATE)",
        "severity": "low",
        "cwe": "CWE-16",
        "description": "Notification channel misconfiguration (channels for sensitive data use default importance; may show content preview without user consent)",
    },
    "bigtext_credential_exposure": {
        "pattern": rb"(?:BigTextStyle|InboxStyle|MessagingStyle|BigPictureStyle)[^\x00]{0,300}(?:bigText|addLine|addMessage|setSummaryText)[^\x00]{0,200}(?:password|token|key|secret|otp|pin|verification|auth.*code|session)[^\x00]{0,200}(?!mask|redact|truncate|\*\*\*|hide)",
        "severity": "high",
        "cwe": "CWE-532",
        "description": "BigTextStyle credential exposure (expanded notification shows full credentials/tokens; persists in notification history and system logs)",
    },
}

NOTIFLEAK_SAFE_PATTERNS = {
    "notification_redaction": rb"(?:VISIBILITY_PRIVATE|VISIBILITY_SECRET|setPublicVersion|redact|mask|obfuscate)[^\x00]{0,200}(?:notification|Notification|lockscreen|sensitive|content)",
    "notification_encryption": rb"(?:encrypt|cipher|secure)[^\x00]{0,200}(?:notification|payload|content|message)[^\x00]{0,200}(?:decrypt|display|show)",
    "sensitive_channel_config": rb"(?:NotificationChannel|IMPORTANCE_MIN|IMPORTANCE_LOW)[^\x00]{0,200}(?:sensitive|private|secure|secret|credential)[^\x00]{0,200}(?:setShowBadge|setLockscreenVisibility)",
}


class DetectNotifLeakInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditSigSchemeInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_notification_content_leak", args_schema=DetectNotifLeakInput)
@standardize_tool_output
def detect_notification_content_leak(apk_path: str) -> Dict[str, Any]:
    """Detect sensitive data exposure through notifications. Finds
    credentials in notification content, lockscreen exposure, heads-up
    data leak, channel misconfiguration, and BigTextStyle credential
    exposure.

    Maps to CWE-200 (Exposure of Sensitive Information), CWE-16
    (Configuration), CWE-532 (Information Exposure Through Log Files).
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
    for name, info in NOTIFLEAK_DEX_PATTERNS.items():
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
    for name, pattern in NOTIFLEAK_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_redaction = any(s["pattern"] == "notification_redaction" for s in safe_patterns)
    has_secure_channel = any(s["pattern"] == "sensitive_channel_config" for s in safe_patterns)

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
        "tool": "detect_notification_content_leak",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_redaction": has_redaction,
        "has_secure_channel": has_secure_channel,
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

    if any(v["vulnerability"] == "sensitive_notification_content" for v in vulnerabilities):
        result["remediation"].append(
            "Never include full passwords/OTPs/card numbers in notification text; use generic messages like 'New verification code received'"
        )
    if any(v["vulnerability"] == "lockscreen_notification_exposure" for v in vulnerabilities):
        result["remediation"].append(
            "Set VISIBILITY_PRIVATE or VISIBILITY_SECRET for sensitive notifications; use setPublicVersion() with redacted content for lockscreen"
        )
    if any(v["vulnerability"] == "headsup_data_leak" for v in vulnerabilities):
        result["remediation"].append(
            "Avoid showing sensitive data in heads-up notifications; use generic titles; show details only when user taps to expand in-app"
        )
    if any(v["vulnerability"] == "notification_channel_misconfig" for v in vulnerabilities):
        result["remediation"].append(
            "Create dedicated low-importance channels for sensitive notifications; set setShowBadge(false); configure appropriate lockscreen visibility"
        )
    if any(v["vulnerability"] == "bigtext_credential_exposure" for v in vulnerabilities):
        result["remediation"].append(
            "Mask sensitive data in expanded notification styles; truncate tokens/codes; never show full credentials in BigTextStyle/InboxStyle"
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
    ArtifactRegistry.register("detect_notification_content_leak", result)
    return result


# ──────────────────────────────────────────────────────────────
# APK Signature Scheme Weakness Patterns
# ──────────────────────────────────────────────────────────────

SIGSCHEME_DEX_PATTERNS = {
    "v1_only_signing": {
        "pattern": rb"(?:META-INF|\.SF|\.RSA|\.DSA|\.EC|CERT\.RSA|MANIFEST\.MF)[^\x00]{0,300}(?:signature|signing|verify|check|validate)[^\x00]{0,200}(?!v2|v3|v4|APK.*Signature.*Scheme|SOURCE_STAMP)",
        "severity": "high",
        "cwe": "CWE-345",
        "description": "V1-only APK signing (JAR signing only; vulnerable to Janus attack CVE-2017-13156 allowing code injection without breaking signature)",
    },
    "missing_v3_rotation": {
        "pattern": rb"(?:v2.*sign|APK.*Signature.*Scheme.*2|apksigner|signingConfig)[^\x00]{0,300}(?:sign|build|release|config)[^\x00]{0,200}(?!v3|rotation|lineage|keyRotation|SigningCertificateLineage)",
        "severity": "medium",
        "cwe": "CWE-324",
        "description": "Missing v3 signature with key rotation (v2 signing without v3 key rotation support; cannot rotate compromised signing keys)",
    },
    "janus_vulnerability": {
        "pattern": rb"(?:classes\.dex|DEX.*header|ZIP.*header|dual.*header)[^\x00]{0,300}(?:inject|prepend|append|modify|manipulate|patch)[^\x00]{0,200}(?:signature|verify|bypass|intact|valid)[^\x00]{0,200}(?!blocked|detect|reject|v2|v3)",
        "severity": "critical",
        "cwe": "CWE-347",
        "description": "Janus vulnerability exposure (APK/DEX dual-header exploitation; malicious code injected while JAR signature remains valid)",
    },
    "debug_certificate_release": {
        "pattern": rb"(?:debug\.keystore|androiddebugkey|CN=Android Debug|SHA1:.*:.*:.*:.*:.*:.*:)[^\x00]{0,300}(?:release|production|play.*store|publish|sign)[^\x00]{0,200}(?!test|staging|development|CI|build.*variant)",
        "severity": "high",
        "cwe": "CWE-798",
        "description": "Debug certificate in release (signed with Android debug keystore; anyone with default debug key can create fake updates)",
    },
    "signature_rollback_attack": {
        "pattern": rb"(?:targetSdkVersion|minSdkVersion)[^\x00]{0,300}(?:18|19|20|21|22|23)[^\x00]{0,200}(?:sign|signature|scheme|verify)[^\x00]{0,200}(?!v2.*enforced|v3.*required|minimum.*sdk.*24|minimum.*sdk.*28)",
        "severity": "medium",
        "cwe": "CWE-757",
        "description": "Signature rollback attack (low targetSdkVersion allows v1-only verification; attacker can repackage APK targeting older Android without v2 enforcement)",
    },
}

SIGSCHEME_SAFE_PATTERNS = {
    "v2_v3_signing": rb"(?:APK.*Signature.*Scheme.*[23]|v2Sign|v3Sign|enableV2Signing|enableV3Signing)[^\x00]{0,200}(?:true|enable|sign|verify|enforce)",
    "key_rotation_lineage": rb"(?:SigningCertificateLineage|keyRotation|rotate.*key|lineage|signingLineage)[^\x00]{0,200}(?:create|add|verify|validate|enforce)",
    "source_stamp": rb"(?:SOURCE_STAMP|sourceStamp|SourceStamp|stamp)[^\x00]{0,200}(?:verify|validate|check|sign|include|enable)",
}


@tool("audit_apk_signature_scheme", args_schema=AuditSigSchemeInput)
@standardize_tool_output
def audit_apk_signature_scheme(apk_path: str) -> Dict[str, Any]:
    """Audit APK signature scheme security. Detects v1-only signing,
    missing v3 key rotation, Janus vulnerability exposure, debug
    certificate in release, and signature rollback attacks.

    Maps to CWE-345 (Insufficient Verification), CWE-324 (Key Past
    Lifetime), CWE-347 (Improper Verification of Cryptographic
    Signature), CWE-798 (Hardcoded Credentials), CWE-757 (Algorithm
    Downgrade).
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
    for name, info in SIGSCHEME_DEX_PATTERNS.items():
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
    for name, pattern in SIGSCHEME_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_v2_v3 = any(s["pattern"] == "v2_v3_signing" for s in safe_patterns)
    has_rotation = any(s["pattern"] == "key_rotation_lineage" for s in safe_patterns)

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
        "tool": "audit_apk_signature_scheme",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_v2_v3": has_v2_v3,
        "has_rotation": has_rotation,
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

    if any(v["vulnerability"] == "v1_only_signing" for v in vulnerabilities):
        result["remediation"].append(
            "Enable APK Signature Scheme v2+v3; use apksigner with --v2-signing-enabled --v3-signing-enabled; minimum v2 for Janus protection"
        )
    if any(v["vulnerability"] == "missing_v3_rotation" for v in vulnerabilities):
        result["remediation"].append(
            "Enable v3 signing with key rotation support; create SigningCertificateLineage for future key rotation; plan key migration strategy"
        )
    if any(v["vulnerability"] == "janus_vulnerability" for v in vulnerabilities):
        result["remediation"].append(
            "Enforce v2+ signature verification; reject APKs with dual DEX/ZIP headers; set minSdkVersion >= 24 to enforce v2 scheme"
        )
    if any(v["vulnerability"] == "debug_certificate_release" for v in vulnerabilities):
        result["remediation"].append(
            "Never sign release APKs with debug.keystore; generate dedicated release keystore; verify signing certificate in CI/CD pipeline"
        )
    if any(v["vulnerability"] == "signature_rollback_attack" for v in vulnerabilities):
        result["remediation"].append(
            "Set minSdkVersion >= 24 to enforce v2 verification; use targetSdkVersion >= 30 for v3 support; validate signature scheme version at runtime"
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
    ArtifactRegistry.register("audit_apk_signature_scheme", result)
    return result
