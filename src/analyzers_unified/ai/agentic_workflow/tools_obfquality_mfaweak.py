#!/usr/bin/env python3
"""
Obfuscation Quality Audit & MFA Weakness Detection (iter30 C108)
================================================================

2 tools:
  - audit_obfuscation_quality: Audit ProGuard/R8 obfuscation quality,
    detect unobfuscated sensitive classes, missing string encryption,
    absent control flow obfuscation, readable package structure, and
    debug metadata in release builds.
  - detect_mfa_weakness: Detect MFA/2FA bypass risks including OTP
    brute-force vulnerability, missing MFA for sensitive operations,
    weak OTP generation, fallback to insecure methods, and client-side
    OTP validation.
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
# Obfuscation Quality Patterns
# ──────────────────────────────────────────────────────────────

OBFQ_DEX_PATTERNS = {
    "unobfuscated_sensitive_class": {
        "pattern": rb"(?:PaymentManager|CryptoHelper|AuthService|SecurityManager|KeyManager|TokenHandler|CredentialStore|PasswordManager|SessionManager|BiometricAuth)[^\x00]{0,200}(?:class|method|field|invoke|new)[^\x00]{0,200}(?!a\.|b\.|c\.|d\.|e\.|obfuscated|renamed|proguard)",
        "severity": "high",
        "cwe": "CWE-693",
        "description": "Unobfuscated sensitive class (security-critical classes retain original names; trivially locatable for reverse engineering attacks)",
    },
    "no_string_encryption": {
        "pattern": rb"(?:password|secret|api_key|token|private_key|encryption_key|master_key|signing_key)[^\x00]{0,200}(?:const|static|final|Ljava/lang/String;)[^\x00]{0,200}(?!decrypt|deobfuscate|cipher|encode|xor|base64|transform)",
        "severity": "high",
        "cwe": "CWE-798",
        "description": "No string encryption (sensitive string literals (keys/passwords) stored as plaintext constants; extractable by simple strings analysis)",
    },
    "readable_package_structure": {
        "pattern": rb"(?:com\.\w{3,}\.(?:security|crypto|auth|payment|billing|license|drm|keystore|certificate))[^\x00]{0,200}(?:class|interface|enum|abstract)[^\x00]{0,200}(?!a\.|b\.|c\.|d\.|obfuscated)",
        "severity": "medium",
        "cwe": "CWE-693",
        "description": "Readable package structure (security-related packages retain descriptive names; reveals app architecture to reverse engineers)",
    },
    "no_control_flow_obfuscation": {
        "pattern": rb"(?:if\s*\(isAdmin|switch\s*\(role|case\s*\"admin\"|accessLevel\s*==|permission\s*==|license\s*==|isPremium|isVip|isPaid)[^\x00]{0,200}(?!opaque|flatten|bogus|trap|dead\s*code|dispatch)",
        "severity": "medium",
        "cwe": "CWE-693",
        "description": "No control flow obfuscation (privilege/license checks use readable branching; easily identifiable and patchable by attackers)",
    },
    "debug_metadata_release": {
        "pattern": rb"(?:SourceFile|LineNumberTable|LocalVariableTable|InnerClasses|EnclosingMethod)[^\x00]{0,300}(?:\.java|\.kt|\.class|kotlin|android\.app|android\.view)[^\x00]{0,200}(?!test|debug|staging)",
        "severity": "medium",
        "cwe": "CWE-215",
        "description": "Debug metadata in release (source file names and line numbers present; aids decompilation and source recovery)",
    },
}

OBFQ_SAFE_PATTERNS = {
    "string_encryption": rb"(?:StringDecryptor|decryptString|deobfuscateString|StringFog|StringProtect|DexGuard|iXGuard)[^\x00]{0,200}(?:decrypt|decode|deobfuscate|unprotect|reveal|restore)",
    "control_flow_flatten": rb"(?:opaquePredicates|controlFlowFlatten|switchDispatch|bogusCode|deadCode|DexGuard|iXGuard|Allatori)[^\x00]{0,200}(?:enable|apply|protect|obfuscate|flatten)",
    "proguard_configured": rb"(?:minifyEnabled|shrinkResources|proguardFiles|R8|proguard-rules|obfuscationDictionary)[^\x00]{0,200}(?:true|enable|apply|getDefaultProguardFile|proguard-android-optimize)",
}


class AuditObfQualityInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectMfaWeakInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_obfuscation_quality", args_schema=AuditObfQualityInput)
@standardize_tool_output
def audit_obfuscation_quality(apk_path: str) -> Dict[str, Any]:
    """Audit obfuscation quality of the APK. Detects unobfuscated
    sensitive classes, missing string encryption, readable package
    structure, absent control flow obfuscation, and debug metadata
    in release builds.

    Maps to CWE-693 (Protection Mechanism Failure), CWE-798
    (Hardcoded Credentials), CWE-215 (Debug Info Exposure).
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
    for name, info in OBFQ_DEX_PATTERNS.items():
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
    for name, pattern in OBFQ_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_string_encryption = any(s["pattern"] == "string_encryption" for s in safe_patterns)
    has_proguard = any(s["pattern"] == "proguard_configured" for s in safe_patterns)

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
        "tool": "audit_obfuscation_quality",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_string_encryption": has_string_encryption,
        "has_proguard": has_proguard,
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

    if any(v["vulnerability"] == "unobfuscated_sensitive_class" for v in vulnerabilities):
        result["remediation"].append(
            "Configure ProGuard/R8 to obfuscate all security-critical classes; use -keep only for necessary public APIs"
        )
    if any(v["vulnerability"] == "no_string_encryption" for v in vulnerabilities):
        result["remediation"].append(
            "Use string encryption (DexGuard/StringFog) for sensitive constants; never store API keys as plaintext string literals"
        )
    if any(v["vulnerability"] == "readable_package_structure" for v in vulnerabilities):
        result["remediation"].append(
            "Enable repackageclasses in ProGuard to flatten package structure; use obfuscation dictionary for class/method names"
        )
    if any(v["vulnerability"] == "no_control_flow_obfuscation" for v in vulnerabilities):
        result["remediation"].append(
            "Apply control flow flattening and opaque predicates to security-critical methods; consider DexGuard for advanced protection"
        )
    if any(v["vulnerability"] == "debug_metadata_release" for v in vulnerabilities):
        result["remediation"].append(
            "Add -renamesourcefileattribute and -keepattributes !SourceFile,!LineNumberTable to ProGuard rules for release builds"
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
    ArtifactRegistry.register("audit_obfuscation_quality", result)
    return result


# ──────────────────────────────────────────────────────────────
# MFA / 2FA Weakness Patterns
# ──────────────────────────────────────────────────────────────

MFA_DEX_PATTERNS = {
    "otp_brute_force": {
        "pattern": rb"(?:verifyOtp|checkOtp|validateOtp|otpVerify|verifyCode|checkCode)[^\x00]{0,300}(?:submit|verify|check|validate|compare)[^\x00]{0,200}(?!rateLimit|throttle|lockout|maxAttempts|cooldown|delay|backoff|block|ban)",
        "severity": "high",
        "cwe": "CWE-307",
        "description": "OTP brute-force vulnerable (OTP verification without rate limiting; 4-6 digit codes can be brute-forced in minutes)",
    },
    "no_mfa_sensitive_ops": {
        "pattern": rb"(?:transfer|withdraw|changePassword|changeEmail|changePhone|deleteAccount|exportData|addBeneficiary)[^\x00]{0,300}(?:execute|submit|confirm|process|complete)[^\x00]{0,200}(?!mfa|twoFactor|2fa|otp|verify|secondFactor|stepUp|reAuth|biometric)",
        "severity": "high",
        "cwe": "CWE-308",
        "description": "No MFA for sensitive operations (high-risk actions like password change/transfer executed without second factor verification)",
    },
    "weak_otp_generation": {
        "pattern": rb"(?:Random|Math\.random|System\.currentTimeMillis|nanoTime)[^\x00]{0,300}(?:otp|code|pin|token|verification)[^\x00]{0,200}(?:generate|create|produce|make)[^\x00]{0,200}(?!SecureRandom|CSPRNG|crypto|HMAC|TOTP|HOTP)",
        "severity": "high",
        "cwe": "CWE-330",
        "description": "Weak OTP generation (OTP codes generated with non-cryptographic random; predictable codes enable account takeover)",
    },
    "insecure_mfa_fallback": {
        "pattern": rb"(?:fallback|bypass|skip|disable)[^\x00]{0,300}(?:mfa|twoFactor|2fa|otp|secondFactor|biometric)[^\x00]{0,200}(?:email|sms|securityQuestion|recoveryCode|backup)[^\x00]{0,200}(?!riskAssess|deviceTrust|anomaly|fraud|verify|confirm)",
        "severity": "high",
        "cwe": "CWE-308",
        "description": "Insecure MFA fallback (MFA bypass allowed via weaker channel like email/SMS without additional risk assessment)",
    },
    "client_side_otp_validation": {
        "pattern": rb"(?:otp|verificationCode|pinCode|twoFactorCode)[^\x00]{0,300}(?:equals|compareTo|==|match)[^\x00]{0,200}(?:local|stored|SharedPreferences|cache|memory)[^\x00]{0,200}(?!server|api|backend|remote|verify)",
        "severity": "critical",
        "cwe": "CWE-602",
        "description": "Client-side OTP validation (OTP compared locally instead of server-side; attacker can extract expected OTP from memory/storage)",
    },
}

MFA_SAFE_PATTERNS = {
    "totp_hotp": rb"(?:TOTP|HOTP|GoogleAuthenticator|Authenticator|TimeBasedOTP|HmacBasedOTP|RFC6238|RFC4226)[^\x00]{0,200}(?:generate|verify|validate|create|init)",
    "server_otp_verify": rb"(?:server|api|backend|remote)[^\x00]{0,200}(?:verify|validate|check|confirm)[^\x00]{0,200}(?:otp|code|token|mfa|2fa|twoFactor)",
    "step_up_auth": rb"(?:stepUpAuth|reAuthenticate|secondFactor|mfaRequired|requireMFA|additionalAuth)[^\x00]{0,200}(?:transfer|withdraw|change|delete|export|sensitive|critical|high\s*risk)",
}


@tool("detect_mfa_weakness", args_schema=DetectMfaWeakInput)
@standardize_tool_output
def detect_mfa_weakness(apk_path: str) -> Dict[str, Any]:
    """Detect multi-factor authentication weaknesses. Finds OTP
    brute-force vulnerability, missing MFA for sensitive operations,
    weak OTP generation, insecure MFA fallback methods, and client-side
    OTP validation.

    Maps to CWE-307 (Improper Restriction of Excessive Authentication
    Attempts), CWE-308 (Use of Single-Factor Authentication), CWE-330
    (Use of Insufficiently Random Values), CWE-602 (Client-Side
    Enforcement of Server-Side Security).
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
    for name, info in MFA_DEX_PATTERNS.items():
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
    for name, pattern in MFA_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_totp = any(s["pattern"] == "totp_hotp" for s in safe_patterns)
    has_server_verify = any(s["pattern"] == "server_otp_verify" for s in safe_patterns)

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
        "tool": "detect_mfa_weakness",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_totp": has_totp,
        "has_server_verify": has_server_verify,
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

    if any(v["vulnerability"] == "otp_brute_force" for v in vulnerabilities):
        result["remediation"].append(
            "Rate-limit OTP verification (max 3-5 attempts); implement exponential backoff; lock account after max attempts"
        )
    if any(v["vulnerability"] == "no_mfa_sensitive_ops" for v in vulnerabilities):
        result["remediation"].append(
            "Require step-up authentication (MFA/biometric) for sensitive operations like transfers, password changes, and data export"
        )
    if any(v["vulnerability"] == "weak_otp_generation" for v in vulnerabilities):
        result["remediation"].append(
            "Use SecureRandom for OTP generation; implement TOTP (RFC 6238) or HOTP (RFC 4226); never use Math.random for security codes"
        )
    if any(v["vulnerability"] == "insecure_mfa_fallback" for v in vulnerabilities):
        result["remediation"].append(
            "Apply risk assessment before allowing MFA fallback; require additional verification for SMS/email fallback; monitor for fraud"
        )
    if any(v["vulnerability"] == "client_side_otp_validation" for v in vulnerabilities):
        result["remediation"].append(
            "Always verify OTP server-side; never store expected OTP on client; use time-limited server-generated tokens"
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
    ArtifactRegistry.register("detect_mfa_weakness", result)
    return result
