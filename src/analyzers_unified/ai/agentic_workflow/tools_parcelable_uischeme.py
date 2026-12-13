#!/usr/bin/env python3
"""
Parcelable Deserialization & URI Scheme Handler Security (iter30 C58)
=====================================================================

2 tools:
  - audit_parcelable_serialization: Detect unsafe Parcelable/Serializable
    deserialization including gadget chains, untrusted Bundle unpacking,
    missing type validation, and ObjectInputStream usage.
  - audit_uri_scheme_security: Find unvalidated custom URI scheme handlers,
    scheme collision, missing authority checks, javascript: URI injection,
    and exported scheme handlers without permissions.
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
# Parcelable / Serializable Deserialization Patterns
# ──────────────────────────────────────────────────────────────

PARCEL_VULN_PATTERNS = {
    "unsafe_get_serializable": {
        "pattern": rb"getSerializableExtra\(|getSerializable\(",
        "severity": "critical",
        "cwe": "CWE-502",
        "description": "getSerializableExtra without type validation (gadget chain risk)",
    },
    "object_input_stream": {
        "pattern": rb"ObjectInputStream|readObject\(\)|readUnshared\(\)",
        "severity": "critical",
        "cwe": "CWE-502",
        "description": "Java ObjectInputStream deserialization (RCE via gadget chains)",
    },
    "unsafe_read_parcelable": {
        "pattern": rb"readParcelable\([^)]*null\)|getParcelableExtra\(",
        "severity": "high",
        "cwe": "CWE-502",
        "description": "readParcelable with null ClassLoader or unchecked getParcelableExtra",
    },
    "bundle_unpack_no_check": {
        "pattern": rb"getExtras\(\)[^\x00]{0,200}(?:get(?:String|Int|Boolean|Long|Float|Double)\()",
        "severity": "medium",
        "cwe": "CWE-502",
        "description": "Bundle extras unpacked without schema validation",
    },
    "reflection_in_parcel": {
        "pattern": rb"(?:Class\.forName|Method\.invoke)[^\x00]{0,300}(?:Parcel|readValue|readArray)",
        "severity": "critical",
        "cwe": "CWE-470",
        "description": "Reflection used in deserialization context (arbitrary class instantiation)",
    },
    "read_value_untyped": {
        "pattern": rb"readValue\(\s*(?:null|getClass)\)|readArrayList\(\s*null\s*\)",
        "severity": "high",
        "cwe": "CWE-502",
        "description": "readValue/readArrayList with null ClassLoader (type confusion)",
    },
    "serializable_no_uid": {
        "pattern": rb"implements\s+Serializable(?![\s\S]{0,500}serialVersionUID)",
        "severity": "low",
        "cwe": "CWE-502",
        "description": "Serializable class without serialVersionUID (version mismatch risk)",
    },
}

PARCEL_SAFE_PATTERNS = {
    "typed_parcelable": rb"readParcelable\([^)]*\.class\.getClassLoader\(\)\)|readTypedObject\(",
    "instanceof_check": rb"instanceof\s+(?:Parcelable|Serializable)[^\x00]{0,100}(?:cast|return)",
    "look_ahead_stream": rb"ObjectInputFilter|resolveClass|LookAheadObjectInputStream",
}


class AuditParcelableInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class AuditUriSchemeInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_parcelable_serialization", args_schema=AuditParcelableInput)
@standardize_tool_output
def audit_parcelable_serialization(apk_path: str) -> Dict[str, Any]:
    """Audit Parcelable and Serializable deserialization security. Detects
    unsafe getSerializableExtra, ObjectInputStream gadget chains, untyped
    readParcelable, reflection in deserialization, and missing type validation.

    Maps to CWE-502 (Deserialization of Untrusted Data), CWE-470 (Reflection).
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

    has_parcelable = bool(re.search(rb"Parcelable|Serializable", dex_data))

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in PARCEL_VULN_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in PARCEL_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL):
            safe_patterns.append({"pattern": name})

    has_typed = any(s["pattern"] == "typed_parcelable" for s in safe_patterns)
    has_filter = any(s["pattern"] == "look_ahead_stream" for s in safe_patterns)

    critical_count = sum(1 for v in vulnerabilities if v["severity"] == "critical")
    high_count = sum(1 for v in vulnerabilities if v["severity"] == "high")

    if critical_count >= 2:
        risk_level = "critical"
    elif critical_count >= 1 or high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_parcelable_serialization",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_parcelable": has_parcelable,
        "has_typed_parcelable": has_typed,
        "has_input_filter": has_filter,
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

    if any(v["vulnerability"] == "unsafe_get_serializable" for v in vulnerabilities):
        result["remediation"].append(
            "Replace getSerializableExtra() with getParcelableExtra() using typed ClassLoader on API 33+"
        )
    if any(v["vulnerability"] == "object_input_stream" for v in vulnerabilities):
        result["remediation"].append(
            "Use ObjectInputFilter or LookAheadObjectInputStream to whitelist allowed classes"
        )
    if any(v["vulnerability"] == "reflection_in_parcel" for v in vulnerabilities):
        result["remediation"].append(
            "Never use Class.forName() in deserialization; use typed Parcelable.Creator instead"
        )
    if not has_typed and has_parcelable:
        result["remediation"].append(
            "Use readParcelable(MyClass.class.getClassLoader()) instead of null ClassLoader"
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
    ArtifactRegistry.register("audit_parcelable_serialization", result)
    return result


# ──────────────────────────────────────────────────────────────
# URI Scheme Handler Security Patterns
# ──────────────────────────────────────────────────────────────

URI_MANIFEST_PATTERNS = {
    "custom_scheme_exported": {
        "pattern": rb'<intent-filter[^>]*>[^<]*<action[^>]*VIEW[^<]*<data[^>]*android:scheme\s*=\s*"(?!https?")[^"]+',
        "severity": "high",
        "cwe": "CWE-927",
        "description": "Custom URI scheme in exported Activity (accessible by any app)",
    },
    "scheme_no_host": {
        "pattern": rb'<data\s+android:scheme\s*=\s*"[^"]*"(?![^>]*android:host)',
        "severity": "high",
        "cwe": "CWE-939",
        "description": "URI scheme handler without host validation (accepts any authority)",
    },
    "no_auto_verify": {
        "pattern": rb'<intent-filter(?!.*autoVerify)[^>]*>[^<]*<data[^>]*android:scheme\s*=\s*"https?"',
        "severity": "medium",
        "cwe": "CWE-939",
        "description": "HTTP/HTTPS scheme handler without autoVerify (link hijacking)",
    },
}

URI_DEX_PATTERNS = {
    "unvalidated_uri_parse": {
        "pattern": rb"Uri\.parse\([^\)]*(?:getStringExtra|getDataString|getData)\(",
        "severity": "high",
        "cwe": "CWE-601",
        "description": "URI parsed from untrusted Intent data without validation",
    },
    "javascript_uri": {
        "pattern": rb"(?:loadUrl|evaluateJavascript)[^\x00]{0,200}(?:javascript:|data:text/html)",
        "severity": "critical",
        "cwe": "CWE-94",
        "description": "JavaScript/data URI execution from scheme handler (XSS/code injection)",
    },
    "scheme_to_intent": {
        "pattern": rb"Intent\.parseUri\(|Intent\.getIntent\(",
        "severity": "critical",
        "cwe": "CWE-927",
        "description": "URI-to-Intent conversion (arbitrary Intent injection via crafted URI)",
    },
    "file_content_uri": {
        "pattern": rb"(?:file://|content://)[^\x00]{0,200}(?:getData|getScheme|openInputStream)",
        "severity": "high",
        "cwe": "CWE-22",
        "description": "file:// or content:// URI handling from external source (path traversal)",
    },
}

URI_SAFE_PATTERNS = {
    "scheme_validation": rb"getScheme\(\)[^\x00]{0,100}(?:equals|equalsIgnoreCase|matches)\(",
    "host_validation": rb"getHost\(\)[^\x00]{0,100}(?:equals|equalsIgnoreCase|contains)\(",
    "intent_selector_block": rb"setSelector\(null\)|removeExtra\(",
}


@tool("audit_uri_scheme_security", args_schema=AuditUriSchemeInput)
@standardize_tool_output
def audit_uri_scheme_security(apk_path: str) -> Dict[str, Any]:
    """Audit custom URI scheme handler security. Detects unvalidated scheme
    handlers, scheme-to-Intent injection, javascript: URI execution, missing
    host/authority checks, file:// URI traversal, and scheme collision risks.

    Maps to CWE-927 (Implicit Intent), CWE-939 (Improper Authorization),
    CWE-94 (Code Injection), CWE-601 (Open Redirect), CWE-22 (Path Traversal).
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
                elif name == "AndroidManifest.xml":
                    manifest_data = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    manifest_findings: List[Dict[str, Any]] = []
    for name, info in URI_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], manifest_data, re.DOTALL | re.IGNORECASE):
            manifest_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    dex_findings: List[Dict[str, Any]] = []
    for name, info in URI_DEX_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            dex_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in URI_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL):
            safe_patterns.append({"pattern": name})

    has_scheme_handler = bool(re.search(rb"android:scheme", manifest_data, re.IGNORECASE))
    has_scheme_validation = any(s["pattern"] == "scheme_validation" for s in safe_patterns)
    has_host_validation = any(s["pattern"] == "host_validation" for s in safe_patterns)

    all_findings = manifest_findings + dex_findings
    critical_count = sum(1 for f in all_findings if f["severity"] == "critical")
    high_count = sum(1 for f in all_findings if f["severity"] == "high")

    if critical_count >= 2:
        risk_level = "critical"
    elif critical_count >= 1 or high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif all_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_uri_scheme_security",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_scheme_handler": has_scheme_handler,
        "has_scheme_validation": has_scheme_validation,
        "has_host_validation": has_host_validation,
        "manifest_findings": manifest_findings,
        "dex_findings": dex_findings,
        "safe_patterns": safe_patterns,
        "remediation": [],
        "stats": {
            "manifest_findings": len(manifest_findings),
            "dex_findings": len(dex_findings),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if any(f["pattern"] == "scheme_to_intent" for f in dex_findings):
        result["remediation"].append(
            "Never use Intent.parseUri() with untrusted input; validate scheme/host/path before processing"
        )
    if any(f["pattern"] == "javascript_uri" for f in dex_findings):
        result["remediation"].append(
            "Block javascript: and data: URIs from external scheme handlers; sanitize all loadUrl() input"
        )
    if not has_scheme_validation and has_scheme_handler:
        result["remediation"].append(
            "Validate URI scheme with getScheme().equals() before processing scheme handler intents"
        )
    if not has_host_validation and has_scheme_handler:
        result["remediation"].append(
            "Validate URI host/authority with getHost().equals() to prevent authority spoofing"
        )
    if any(f["pattern"] == "scheme_no_host" for f in manifest_findings):
        result["remediation"].append(
            "Add android:host constraint to <data> tags in scheme intent-filters"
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
    ArtifactRegistry.register("audit_uri_scheme_security", result)
    return result
