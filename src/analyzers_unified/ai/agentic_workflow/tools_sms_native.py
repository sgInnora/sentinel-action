#!/usr/bin/env python3
"""
SMS/USSD Interception & Native Memory Corruption (iter30 C93)
=============================================================

2 tools:
  - detect_sms_ussd_interception: Find SMS OTP interception via
    BroadcastReceiver, USSD code execution, SMS permission abuse,
    SIM-swap detection gaps, and SMS-based 2FA bypass patterns.
  - audit_native_memory_corruption: Detect JNI buffer overflow risks,
    format string vulnerabilities, heap spray patterns, use-after-free
    in native code, and integer overflow in size calculations.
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

    def tool(name: str = "", **kwargs: Any):  # type -> Any: ignore[misc]
        def _wrap(fn: Any) -> Any:
            fn.tool_name = name
            return fn

        return _wrap


# ──────────────────────────────────────────────────────────────
# SMS / USSD Interception Patterns
# ──────────────────────────────────────────────────────────────

SMS_MANIFEST_PATTERNS = {
    "sms_receive_permission": {
        "pattern": rb"(?:RECEIVE_SMS|READ_SMS|SEND_SMS)[\s\S]{0,500}(?:BroadcastReceiver|receiver|intent-filter)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "SMS permissions with BroadcastReceiver (app can intercept incoming SMS including OTP codes)",
    },
}

SMS_DEX_PATTERNS = {
    "sms_otp_intercept": {
        "pattern": rb"(?:SmsMessage|createFromPdu|getMessageBody|pdus|SMS_RECEIVED)[^\x00]{0,300}(?:otp|code|verify|token|pin|password|auth|confirm)",
        "severity": "critical",
        "cwe": "CWE-200",
        "description": "SMS OTP interception (app reads incoming SMS and extracts authentication codes)",
    },
    "ussd_code_execution": {
        "pattern": rb"(?:tel:|CALL_PHONE|ACTION_CALL|ussd|sendUssdRequest|TelephonyManager)[^\x00]{0,300}(?:\*|%23|%2A|#|USSD|MMI|service|forward|divert)",
        "severity": "critical",
        "cwe": "CWE-78",
        "description": "USSD code execution (app can dial USSD codes to forward calls, check balance, or modify SIM settings)",
    },
    "sms_send_abuse": {
        "pattern": rb"(?:SmsManager|sendTextMessage|sendMultipartTextMessage|sendDataMessage)[^\x00]{0,300}(?:premium|shortcode|subscribe|service|charge|pay|donate)",
        "severity": "critical",
        "cwe": "CWE-406",
        "description": "SMS send to premium numbers (app sends SMS to premium/shortcode numbers for unauthorized charges)",
    },
    "sms_broadcast_steal": {
        "pattern": rb"(?:SMS_RECEIVED|WAP_PUSH_RECEIVED|SMS_DELIVER)[^\x00]{0,300}(?:abortBroadcast|setResultCode|RESULT_OK|priority|999|100)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "SMS broadcast hijacking (high-priority receiver aborts SMS broadcast to steal messages from other apps)",
    },
    "sim_swap_no_detect": {
        "pattern": rb"(?:TelephonyManager|getSimSerialNumber|getSubscriberId|getLine1Number|IMSI)[^\x00]{0,300}(?:auth|login|verify|2fa|mfa|otp)[^\x00]{0,200}(?!simSwap|simChange|deviceChange|verify.*sim|check.*sim)",
        "severity": "high",
        "cwe": "CWE-308",
        "description": "SMS-based 2FA without SIM-swap detection (no verification of SIM card change before sending OTP)",
    },
}

SMS_SAFE_PATTERNS = {
    "sms_retriever_api": rb"(?:SmsRetriever|SmsRetrieverClient|startSmsUserConsent|SmsCodeAutofill)[^\x00]{0,200}(?:start|listen|request|consent)",
    "sim_change_detection": rb"(?:simSerialNumber|subscriberId|simSwap|SIM_STATE_CHANGED|onSimChange)[^\x00]{0,200}(?:check|detect|compare|alert|notify|block)",
    "app_hash_verification": rb"(?:AppSignatureHelper|getAppSignatures|SMS_HASH|hashCode)[^\x00]{0,200}(?:verify|validate|match|compare)",
}


class DetectSmsInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditNativeInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_sms_ussd_interception", args_schema=DetectSmsInput)
@standardize_tool_output
def detect_sms_ussd_interception(apk_path: str) -> Dict[str, Any]:
    """Detect SMS/USSD interception and abuse patterns. Finds SMS OTP
    interception, USSD code execution, premium SMS abuse, SMS broadcast
    hijacking, and SMS-based 2FA without SIM-swap detection.

    Maps to CWE-200 (Info Exposure), CWE-78 (OS Command Injection),
    CWE-406 (Insufficient Control), CWE-308 (Single-Factor Auth).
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

    for name, info in SMS_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], manifest_data, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    for name, info in SMS_DEX_PATTERNS.items():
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
    for name, pattern in SMS_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_sms_retriever = any(s["pattern"] == "sms_retriever_api" for s in safe_patterns)
    has_sim_detection = any(s["pattern"] == "sim_change_detection" for s in safe_patterns)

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
        "tool": "detect_sms_ussd_interception",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_sms_retriever": has_sms_retriever,
        "has_sim_detection": has_sim_detection,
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

    if any(v["vulnerability"] == "sms_otp_intercept" for v in vulnerabilities):
        result["remediation"].append(
            "Use SMS Retriever API instead of RECEIVE_SMS permission; migrate to FIDO2/WebAuthn for phishing-resistant 2FA"
        )
    if any(v["vulnerability"] == "ussd_code_execution" for v in vulnerabilities):
        result["remediation"].append(
            "Never allow USSD code execution from untrusted input; validate all tel: URIs and restrict CALL_PHONE permission scope"
        )
    if any(v["vulnerability"] == "sms_send_abuse" for v in vulnerabilities):
        result["remediation"].append(
            "Whitelist allowed SMS destinations; never send to premium/shortcode numbers without explicit user consent"
        )
    if any(v["vulnerability"] == "sim_swap_no_detect" for v in vulnerabilities):
        result["remediation"].append(
            "Detect SIM card changes before SMS-based 2FA; compare SIM serial numbers and alert on unexpected changes"
        )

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
    ArtifactRegistry.register("detect_sms_ussd_interception", result)
    return result


# ──────────────────────────────────────────────────────────────
# Native Memory Corruption Patterns
# ──────────────────────────────────────────────────────────────

NATIVE_DEX_PATTERNS = {
    "jni_buffer_overflow": {
        "pattern": rb"(?:GetByteArrayElements|GetStringUTFChars|GetPrimitiveArrayCritical|NewByteArray)[^\x00]{0,300}(?:memcpy|strcpy|strcat|sprintf|gets|scanf)[^\x00]{0,200}(?!strncpy|strncat|snprintf|memcpy_s|bounds)",
        "severity": "critical",
        "cwe": "CWE-120",
        "description": "JNI buffer overflow risk (unsafe C functions used on JNI-provided buffers without bounds checking)",
    },
    "format_string_native": {
        "pattern": rb"(?:JNI|native|System\.loadLibrary|System\.load)[^\x00]{0,300}(?:printf|fprintf|sprintf|snprintf|syslog|Log)[^\x00]{0,200}(?:userInput|param|arg|getString|getStringUTF)",
        "severity": "high",
        "cwe": "CWE-134",
        "description": "Format string vulnerability in native code (user-controlled input passed to printf-family functions)",
    },
    "heap_spray_pattern": {
        "pattern": rb"(?:malloc|calloc|realloc|new\s|mmap)[^\x00]{0,300}(?:0x[0-9a-fA-F]{4,}|nop|shellcode|payload|spray|slide)[^\x00]{0,200}(?:loop|repeat|fill|memset|copy)",
        "severity": "critical",
        "cwe": "CWE-122",
        "description": "Heap spray pattern in native code (memory allocation pattern consistent with heap spray exploitation technique)",
    },
    "use_after_free": {
        "pattern": rb"(?:free|delete|Release[A-Z])[^\x00]{0,300}(?:use|access|read|write|dereference|call)[^\x00]{0,200}(?:pointer|ptr|ref|object|buffer|handle)",
        "severity": "critical",
        "cwe": "CWE-416",
        "description": "Potential use-after-free in native code (freed memory accessed after deallocation)",
    },
    "integer_overflow_size": {
        "pattern": rb"(?:malloc|calloc|realloc|new\[|allocate|ArrayNew)[^\x00]{0,300}(?:multiply|\*|size\s*\*|count\s*\*|length\s*\*)[^\x00]{0,200}(?!check|overflow|MAX|limit|safe_mul|__builtin_mul)",
        "severity": "high",
        "cwe": "CWE-190",
        "description": "Integer overflow in size calculation (unchecked multiplication for allocation size enables heap overflow)",
    },
}

NATIVE_SAFE_PATTERNS = {
    "bounds_checking": rb"(?:strncpy|strncat|snprintf|memcpy_s|bounds_check|__builtin_object_size|FORTIFY_SOURCE)",
    "asan_enabled": rb"(?:AddressSanitizer|__asan|ASAN|sanitize=address|libasan)",
    "stack_protection": rb"(?:stack-protector|stack_chk_fail|__stack_chk_guard|canary|SSP|fstack-protect)",
}


@tool("audit_native_memory_corruption", args_schema=AuditNativeInput)
@standardize_tool_output
def audit_native_memory_corruption(apk_path: str) -> Dict[str, Any]:
    """Audit native code memory corruption vulnerabilities. Detects JNI
    buffer overflow risks, format string vulnerabilities, heap spray
    patterns, use-after-free, and integer overflow in size calculations.

    Maps to CWE-120 (Buffer Overflow), CWE-134 (Format String),
    CWE-122 (Heap Overflow), CWE-416 (Use After Free), CWE-190 (Integer Overflow).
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
    for name, info in NATIVE_DEX_PATTERNS.items():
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
    for name, pattern in NATIVE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_bounds_checking = any(s["pattern"] == "bounds_checking" for s in safe_patterns)
    has_asan = any(s["pattern"] == "asan_enabled" for s in safe_patterns)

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
        "tool": "audit_native_memory_corruption",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_bounds_checking": has_bounds_checking,
        "has_asan": has_asan,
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

    if any(v["vulnerability"] == "jni_buffer_overflow" for v in vulnerabilities):
        result["remediation"].append(
            "Replace strcpy/memcpy with bounded variants (strncpy/snprintf); validate JNI array lengths before copy operations"
        )
    if any(v["vulnerability"] == "format_string_native" for v in vulnerabilities):
        result["remediation"].append(
            "Never pass user input directly to printf-family functions; use fixed format strings with explicit argument types"
        )
    if any(v["vulnerability"] == "use_after_free" for v in vulnerabilities):
        result["remediation"].append(
            "Set pointers to NULL after free; use smart pointers or RAII patterns; enable AddressSanitizer in debug builds"
        )
    if any(v["vulnerability"] == "integer_overflow_size" for v in vulnerabilities):
        result["remediation"].append(
            "Use safe integer arithmetic (e.g., __builtin_mul_overflow); validate size calculations before allocation"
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
    ArtifactRegistry.register("audit_native_memory_corruption", result)
    return result
