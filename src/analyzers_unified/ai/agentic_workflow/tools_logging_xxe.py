#!/usr/bin/env python3
"""
Sensitive Logging Leakage & Decompression Bomb / XXE (iter30 C88)
=================================================================

2 tools:
  - detect_sensitive_logging_leakage: Find credentials, tokens, PII,
    and financial data logged to Logcat, verbose debug logging in
    production, exception stack traces with sensitive data, and
    third-party SDK excessive logging.
  - audit_decompression_xxe_attacks: Detect zip bomb / decompression
    bomb patterns, XML External Entity (XXE) injection, billion laughs
    XML attack, unsafe XML parser configuration, and archive extraction
    without size limits.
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
    from src.analyzers_unified.formats.apk.api_endpoint_discovery import ApiEndpointDiscovery

    _HAS_API_ENDPOINT_DISCOVERY = True
except (ImportError, AttributeError):
    _HAS_API_ENDPOINT_DISCOVERY = False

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
# Sensitive Logging Leakage Patterns
# ──────────────────────────────────────────────────────────────

LOGGING_DEX_PATTERNS = {
    "credential_logging": {
        "pattern": rb"(?:Log\.|android\.util\.Log|println|print|System\.out)[^\x00]{0,300}(?:password|passwd|secret|credential|apiKey|api_key|privateKey|private_key)",
        "severity": "critical",
        "cwe": "CWE-532",
        "description": "Credentials logged to Logcat (passwords/API keys/private keys visible to any app with READ_LOGS)",
    },
    "token_logging": {
        "pattern": rb"(?:Log\.|android\.util\.Log|println|System\.out)[^\x00]{0,300}(?:token|bearer|jwt|session_id|sessionId|accessToken|refreshToken|auth)",
        "severity": "critical",
        "cwe": "CWE-532",
        "description": "Authentication tokens logged (session tokens/JWT visible in Logcat for session hijacking)",
    },
    "pii_logging": {
        "pattern": rb"(?:Log\.|android\.util\.Log|println|System\.out)[^\x00]{0,300}(?:email|phone|ssn|social_security|credit_card|card_number|address|birth_date|passport)",
        "severity": "high",
        "cwe": "CWE-532",
        "description": "PII logged to Logcat (personal identifiable information exposed in device logs)",
    },
    "verbose_debug_production": {
        "pattern": rb"(?:Log\.v|Log\.d|VERBOSE|DEBUG)[^\x00]{0,300}(?:request|response|body|payload|header|cookie|param)[^\x00]{0,200}(?:http|api|endpoint|url)",
        "severity": "high",
        "cwe": "CWE-532",
        "description": "Verbose/debug logging of HTTP data in production (request/response bodies with sensitive data)",
    },
    "exception_data_leak": {
        "pattern": rb"(?:printStackTrace|Exception|Throwable|catch)[^\x00]{0,300}(?:Log\.|println|System\.out|System\.err)[^\x00]{0,200}(?:getMessage|toString|stackTrace)",
        "severity": "medium",
        "cwe": "CWE-209",
        "description": "Exception details logged (stack traces may reveal internal paths, SQL queries, or credentials)",
    },
}

LOGGING_SAFE_PATTERNS = {
    "proguard_log_strip": rb"(?:-assumenosideeffects|proguard|R8)[^\x00]{0,200}(?:android\.util\.Log|Log\.d|Log\.v|Log\.i)",
    "logging_level_check": rb"(?:isLoggable|BuildConfig\.DEBUG|isDebugMode)[^\x00]{0,200}(?:Log\.|println|verbose|debug)",
    "timber_log_tree": rb"(?:Timber|DebugTree|ReleaseTree|Tree)[^\x00]{0,200}(?:plant|log|tag|message)",
}


class DetectLoggingInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditXxeInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_sensitive_logging_leakage", args_schema=DetectLoggingInput)
@standardize_tool_output
def detect_sensitive_logging_leakage(apk_path: str) -> Dict[str, Any]:
    """Detect sensitive data logging to Logcat. Finds credential logging,
    authentication token exposure, PII in logs, verbose HTTP debug logging,
    and exception stack trace data leakage.

    Maps to CWE-532 (Info Exposure Through Log Files),
    CWE-209 (Error Message Information Leak).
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
    for name, info in LOGGING_DEX_PATTERNS.items():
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
    for name, pattern in LOGGING_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_log_strip = any(s["pattern"] == "proguard_log_strip" for s in safe_patterns)
    has_level_check = any(s["pattern"] == "logging_level_check" for s in safe_patterns)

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
        "tool": "detect_sensitive_logging_leakage",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_log_stripping": has_log_strip,
        "has_level_check": has_level_check,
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

    if any(v["vulnerability"] == "credential_logging" for v in vulnerabilities):
        result["remediation"].append(
            "Never log credentials; use ProGuard/R8 -assumenosideeffects to strip Log calls in release builds"
        )
    if any(v["vulnerability"] == "token_logging" for v in vulnerabilities):
        result["remediation"].append(
            "Remove all token/session logging; use Timber with a no-op ReleaseTree for production"
        )
    if any(v["vulnerability"] == "verbose_debug_production" for v in vulnerabilities):
        result["remediation"].append(
            "Gate verbose logging behind BuildConfig.DEBUG; use OkHttp HttpLoggingInterceptor only in debug builds"
        )
    if any(v["vulnerability"] == "pii_logging" for v in vulnerabilities):
        result["remediation"].append(
            "Audit all Log.* calls for PII; implement data masking for any logged user data"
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
    ArtifactRegistry.register("detect_sensitive_logging_leakage", result)
    return result


# ──────────────────────────────────────────────────────────────
# Decompression Bomb / XXE Attack Patterns
# ──────────────────────────────────────────────────────────────

XXE_DEX_PATTERNS = {
    "xxe_external_entity": {
        "pattern": rb"(?:XMLReader|SAXParser|DocumentBuilder|XMLInputFactory)[^\x00]{0,300}(?:parse|newSAXParser|newDocumentBuilder)[^\x00]{0,200}(?!setFeature.*disallow|FEATURE_SECURE|DISALLOW_DOCTYPE)",
        "severity": "critical",
        "cwe": "CWE-611",
        "description": "XML parser without XXE protection (external entity processing enabled by default in SAX/DOM parsers)",
    },
    "xml_billion_laughs": {
        "pattern": rb"(?:XMLReader|SAXParser|DocumentBuilder)[^\x00]{0,300}(?:DOCTYPE|ENTITY|<!ENTITY|<!DOCTYPE)[^\x00]{0,200}(?:parse|process|read)",
        "severity": "critical",
        "cwe": "CWE-776",
        "description": "XML parser susceptible to billion laughs attack (entity expansion DoS without limits)",
    },
    "zip_bomb_no_limit": {
        "pattern": rb"(?:ZipInputStream|ZipFile|ZipEntry)[^\x00]{0,300}(?:getNextEntry|entries|read|extractAll)[^\x00]{0,200}(?!getSize|totalSize|maxSize|limit|MAX_SIZE)",
        "severity": "high",
        "cwe": "CWE-409",
        "description": "ZIP extraction without size limit (decompression bomb can exhaust memory/disk space)",
    },
    "gzip_bomb": {
        "pattern": rb"(?:GZIPInputStream|GzipSource|Inflater)[^\x00]{0,300}(?:read|inflate|decompress)[^\x00]{0,200}(?:buffer|write|output|save|file)[^\x00]{0,100}(?!limit|max|totalBytes)",
        "severity": "high",
        "cwe": "CWE-409",
        "description": "GZIP decompression without size limit (gzip bomb can exhaust system resources)",
    },
    "unsafe_deserialization": {
        "pattern": rb"(?:ObjectInputStream|readObject|Serializable|Parcelable)[^\x00]{0,300}(?:readObject|readUnshared|deserialize)[^\x00]{0,200}(?:input|stream|socket|intent|bundle)",
        "severity": "critical",
        "cwe": "CWE-502",
        "description": "Unsafe Java deserialization (ObjectInputStream from untrusted source enables arbitrary code execution)",
    },
}

XXE_SAFE_PATTERNS = {
    "xxe_protection": rb"(?:setFeature|FEATURE_SECURE_PROCESSING|DISALLOW_DOCTYPE_DECL|EXTERNAL_GENERAL_ENTITIES)[^\x00]{0,200}(?:true|false|disable|disallow)",
    "zip_size_check": rb"(?:ZipEntry|getSize|totalSize|maxSize|MAX_SIZE|BUFFER_LIMIT)[^\x00]{0,200}(?:check|validate|limit|throw|reject|abort)",
    "json_parser_safe": rb"(?:JsonReader|Gson|Moshi|Jackson|kotlinx\.serialization)[^\x00]{0,200}(?:fromJson|parse|decode|read)",
}


@tool("audit_decompression_xxe_attacks", args_schema=AuditXxeInput)
@standardize_tool_output
def audit_decompression_xxe_attacks(apk_path: str) -> Dict[str, Any]:
    """Audit decompression bomb and XXE attack vulnerabilities. Detects
    XML parsers without XXE protection, billion laughs susceptibility,
    ZIP extraction without size limits, GZIP bomb vulnerability, and
    unsafe Java object deserialization.

    Maps to CWE-611 (XXE), CWE-776 (XML Entity Expansion),
    CWE-409 (Decompression Bomb), CWE-502 (Deserialization).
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
    for name, info in XXE_DEX_PATTERNS.items():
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
    for name, pattern in XXE_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_xxe_protection = any(s["pattern"] == "xxe_protection" for s in safe_patterns)
    has_zip_size_check = any(s["pattern"] == "zip_size_check" for s in safe_patterns)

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
        "tool": "audit_decompression_xxe_attacks",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_xxe_protection": has_xxe_protection,
        "has_zip_size_check": has_zip_size_check,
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

    if any(v["vulnerability"] == "xxe_external_entity" for v in vulnerabilities):
        result["remediation"].append(
            "Set FEATURE_SECURE_PROCESSING and disable external entities on all XML parsers; use JsonReader for data parsing"
        )
    if any(v["vulnerability"] == "zip_bomb_no_limit" for v in vulnerabilities):
        result["remediation"].append(
            "Check ZipEntry.getSize() before extraction; enforce maximum decompressed size and entry count limits"
        )
    if any(v["vulnerability"] == "unsafe_deserialization" for v in vulnerabilities):
        result["remediation"].append(
            "Never deserialize ObjectInputStream from untrusted sources; use JSON/Protobuf instead of Java serialization"
        )
    if any(v["vulnerability"] == "xml_billion_laughs" for v in vulnerabilities):
        result["remediation"].append(
            "Disable DOCTYPE declarations in XML parser; set entity expansion limit via SecurityManager"
        )

    # Backend integration (quality deepening)
    if _HAS_API_ENDPOINT_DISCOVERY:
        try:
            _be = ApiEndpointDiscovery()
            _br = _be.discover(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("audit_decompression_xxe_attacks", result)
    return result
