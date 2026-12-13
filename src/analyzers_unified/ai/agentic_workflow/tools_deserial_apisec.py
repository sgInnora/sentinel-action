#!/usr/bin/env python3
"""
Insecure Deserialization & API Security Misconfiguration (iter30 C99)
=====================================================================

2 tools:
  - detect_insecure_deserialization: Detect unsafe ObjectInputStream,
    Parcelable/Serializable from untrusted sources, custom deserializers
    without type whitelisting, and JSON deserialization with polymorphism.
  - audit_api_security_misconfig: Detect unauthenticated API endpoints,
    GraphQL introspection enabled, sensitive data in responses, verbose
    API error disclosure, and missing request validation.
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
# Insecure Deserialization Patterns
# ──────────────────────────────────────────────────────────────

DESERIAL_DEX_PATTERNS = {
    "unsafe_object_inputstream": {
        "pattern": rb"(?:ObjectInputStream|readObject|readUnshared)[^\x00]{0,300}(?:getInputStream|openConnection|socket|network|Intent|Bundle|getExtra)[^\x00]{0,200}(?!ObjectInputFilter|resolveClass|whitelist|allowedClass|checkClass)",
        "severity": "critical",
        "cwe": "CWE-502",
        "description": "Unsafe ObjectInputStream from untrusted source (Java deserialization without input filtering enables remote code execution)",
    },
    "parcelable_untrusted": {
        "pattern": rb"(?:getParcelableExtra|getParcelable|readParcelable|Parcelable\.Creator)[^\x00]{0,300}(?:getIntent|onReceive|onBind|handleMessage)[^\x00]{0,200}(?!verify|validate|check|instanceof|getClass|expected)",
        "severity": "high",
        "cwe": "CWE-502",
        "description": "Parcelable from untrusted Intent (deserialized Parcelable objects from external Intents without type validation)",
    },
    "serializable_intent_extra": {
        "pattern": rb"(?:getSerializableExtra|getSerializable|Serializable)[^\x00]{0,300}(?:Intent|Bundle|getExtra|onReceive|onActivityResult)[^\x00]{0,200}(?!instanceof|getClass|check|validate|cast)",
        "severity": "high",
        "cwe": "CWE-502",
        "description": "Serializable from external Intent (untrusted Serializable objects can trigger gadget chains on deserialization)",
    },
    "json_polymorphic_deser": {
        "pattern": rb"(?:enableDefaultTyping|activateDefaultTyping|JsonTypeInfo|polymorphicDeserialization|@class|@type)[^\x00]{0,300}(?:ObjectMapper|Gson|JsonParser|deserialize|fromJson|readValue)",
        "severity": "high",
        "cwe": "CWE-502",
        "description": "JSON polymorphic deserialization (type information in JSON payload allows instantiation of arbitrary classes)",
    },
    "custom_deserializer_no_filter": {
        "pattern": rb"(?:readObject|readExternal|readResolve|Externalizable)[^\x00]{0,300}(?:FileInputStream|ByteArrayInputStream|DataInputStream|ObjectInputStream)[^\x00]{0,200}(?!ObjectInputFilter|setObjectInputFilter|whitelist|reject|deny)",
        "severity": "high",
        "cwe": "CWE-502",
        "description": "Custom deserializer without type filter (readObject/readExternal implementation lacks ObjectInputFilter protection)",
    },
}

DESERIAL_SAFE_PATTERNS = {
    "input_filter": rb"(?:ObjectInputFilter|setObjectInputFilter|createFilter|resolveClass)[^\x00]{0,200}(?:whitelist|allowed|reject|deny|filter|check|validate)",
    "type_checking": rb"(?:instanceof|getClass|isAssignableFrom|ClassCastException)[^\x00]{0,200}(?:Parcelable|Serializable|deserialize|readObject|getExtra)",
    "safe_json_config": rb"(?:disableDefaultTyping|deactivateDefaultTyping|@JsonTypeInfo\(NONE\)|setPolymorphicTypeValidator)[^\x00]{0,200}(?:ObjectMapper|configure|build|create)",
}


class DetectDeserialInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditApiSecInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("detect_insecure_deserialization", args_schema=DetectDeserialInput)
@standardize_tool_output
def detect_insecure_deserialization(apk_path: str) -> Dict[str, Any]:
    """Detect insecure deserialization vulnerabilities. Finds unsafe
    ObjectInputStream, Parcelable/Serializable from untrusted sources,
    JSON polymorphic deserialization, and custom deserializers without
    type filtering.

    Maps to CWE-502 (Deserialization of Untrusted Data).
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
    for name, info in DESERIAL_DEX_PATTERNS.items():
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
    for name, pattern in DESERIAL_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_input_filter = any(s["pattern"] == "input_filter" for s in safe_patterns)
    has_type_checking = any(s["pattern"] == "type_checking" for s in safe_patterns)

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
        "tool": "detect_insecure_deserialization",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_input_filter": has_input_filter,
        "has_type_checking": has_type_checking,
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

    if any(v["vulnerability"] == "unsafe_object_inputstream" for v in vulnerabilities):
        result["remediation"].append(
            "Use ObjectInputFilter to whitelist allowed classes for deserialization; never deserialize from untrusted network/Intent sources"
        )
    if any(v["vulnerability"] == "parcelable_untrusted" for v in vulnerabilities):
        result["remediation"].append(
            "Validate Parcelable type with instanceof before use; verify Intent source via CallingUid or exported=false"
        )
    if any(v["vulnerability"] == "serializable_intent_extra" for v in vulnerabilities):
        result["remediation"].append(
            "Replace Serializable with Parcelable for IPC; validate class type before casting deserialized objects"
        )
    if any(v["vulnerability"] == "json_polymorphic_deser" for v in vulnerabilities):
        result["remediation"].append(
            "Disable Jackson default typing; use PolymorphicTypeValidator with strict class whitelist"
        )
    if any(v["vulnerability"] == "custom_deserializer_no_filter" for v in vulnerabilities):
        result["remediation"].append(
            "Add ObjectInputFilter to all ObjectInputStream usage; reject unexpected classes in resolveClass override"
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
    ArtifactRegistry.register("detect_insecure_deserialization", result)
    return result


# ──────────────────────────────────────────────────────────────
# API Security Misconfiguration Patterns
# ──────────────────────────────────────────────────────────────

APISEC_DEX_PATTERNS = {
    "unauthenticated_endpoint": {
        "pattern": rb"(?:HttpURLConnection|OkHttpClient|Retrofit|Volley)[^\x00]{0,300}(?:GET|POST|PUT|DELETE|PATCH|request|send|execute)[^\x00]{0,200}(?!Authorization|Bearer|token|apiKey|session|cookie|authenticate)",
        "severity": "high",
        "cwe": "CWE-306",
        "description": "Unauthenticated API endpoint (HTTP requests sent without authentication headers or tokens)",
    },
    "graphql_introspection": {
        "pattern": rb"(?:graphql|GraphQL|__schema|__type|IntrospectionQuery)[^\x00]{0,300}(?:query|mutation|subscription|execute|post|send)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "GraphQL introspection enabled (schema query not disabled, exposing full API structure to attackers)",
    },
    "sensitive_data_response": {
        "pattern": rb"(?:password|ssn|social_security|credit_card|creditCard|cardNumber|cvv|secret)[^\x00]{0,300}(?:response|body|json|parse|fromJson|getString|getInt)[^\x00]{0,200}(?!mask|redact|filter|remove|strip|hash)",
        "severity": "high",
        "cwe": "CWE-200",
        "description": "Sensitive data in API response (passwords/SSN/card numbers returned in response body without masking)",
    },
    "api_version_exposure": {
        "pattern": rb"(?:X-Powered-By|Server:|api-version|X-API-Version|X-Debug)[^\x00]{0,200}(?:header|setHeader|addHeader|response|send)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "API version/server header exposure (server technology and version disclosed in response headers)",
    },
    "missing_request_validation": {
        "pattern": rb"(?:getParameter|getQueryString|getBody|getInputStream|readBody)[^\x00]{0,300}(?:execute|query|process|handle|save|update|insert|delete)[^\x00]{0,200}(?!validate|sanitize|schema|verify|check|filter|escape)",
        "severity": "high",
        "cwe": "CWE-20",
        "description": "Missing API request validation (user input from request body/parameters used without validation or sanitization)",
    },
}

APISEC_SAFE_PATTERNS = {
    "auth_interceptor": rb"(?:AuthInterceptor|AuthorizationInterceptor|TokenInterceptor|BearerToken)[^\x00]{0,200}(?:intercept|addHeader|setHeader|request|chain)",
    "request_validation": rb"(?:validateRequest|RequestValidator|SchemaValidator|inputValidation|sanitizeInput)[^\x00]{0,200}(?:validate|check|verify|schema|pattern|regex)",
    "response_filter": rb"(?:ResponseFilter|DataMasker|SensitiveDataFilter|redactSensitive|maskFields)[^\x00]{0,200}(?:filter|mask|redact|strip|remove|hide)",
}


@tool("audit_api_security_misconfig", args_schema=AuditApiSecInput)
@standardize_tool_output
def audit_api_security_misconfig(apk_path: str) -> Dict[str, Any]:
    """Audit API security misconfiguration. Detects unauthenticated
    endpoints, GraphQL introspection enabled, sensitive data in responses,
    API version exposure, and missing request validation.

    Maps to CWE-306 (Missing Authentication), CWE-200 (Information
    Exposure), CWE-20 (Improper Input Validation).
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
    for name, info in APISEC_DEX_PATTERNS.items():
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
    for name, pattern in APISEC_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_auth_interceptor = any(s["pattern"] == "auth_interceptor" for s in safe_patterns)
    has_request_validation = any(s["pattern"] == "request_validation" for s in safe_patterns)
    has_response_filter = any(s["pattern"] == "response_filter" for s in safe_patterns)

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
        "tool": "audit_api_security_misconfig",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_auth_interceptor": has_auth_interceptor,
        "has_request_validation": has_request_validation,
        "has_response_filter": has_response_filter,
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

    if any(v["vulnerability"] == "unauthenticated_endpoint" for v in vulnerabilities):
        result["remediation"].append(
            "Add AuthInterceptor to OkHttp/Retrofit chain; require Bearer token or API key for all sensitive endpoints"
        )
    if any(v["vulnerability"] == "graphql_introspection" for v in vulnerabilities):
        result["remediation"].append(
            "Disable GraphQL introspection in production; only allow __schema queries in development builds"
        )
    if any(v["vulnerability"] == "sensitive_data_response" for v in vulnerabilities):
        result["remediation"].append(
            "Implement response data masking; never return full passwords, SSN, or card numbers in API responses"
        )
    if any(v["vulnerability"] == "api_version_exposure" for v in vulnerabilities):
        result["remediation"].append(
            "Remove X-Powered-By and Server headers from API responses; avoid exposing internal API versions"
        )
    if any(v["vulnerability"] == "missing_request_validation" for v in vulnerabilities):
        result["remediation"].append(
            "Validate all API request parameters against schema; sanitize input before database queries or processing"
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
    ArtifactRegistry.register("audit_api_security_misconfig", result)
    return result
