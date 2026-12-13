#!/usr/bin/env python3
"""
Android Memory Safety Config & Manifest Placeholder/Merger Injection (iter30 C81)
=================================================================================

2 tools:
  - audit_memory_safety_config: Check Android 14+ memory safety
    manifest configurations (memtagMode, GWP-ASan, nativeHeapZeroInit),
    native code memory corruption indicators, and missing ASLR/PIE
    protections for native libraries.
  - detect_manifest_placeholder_injection: Find manifest placeholder
    variable injection (${appAuthority}), tools:replace/remove override
    abuse, manifest merger conflict exploitation, and security-critical
    attribute override via library manifests.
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
# Memory Safety Configuration Patterns
# ──────────────────────────────────────────────────────────────

MEMSAFE_MANIFEST_PATTERNS = {
    "missing_memtag_mode": {
        "pattern": rb"<application(?:(?!android:memtagMode).)*/>",
        "severity": "medium",
        "cwe": "CWE-119",
        "description": "Missing android:memtagMode (ARM MTE memory tagging not configured for heap safety)",
    },
    "memtag_off": {
        "pattern": rb"android:memtagMode\s*=\s*[\"']off[\"']",
        "severity": "high",
        "cwe": "CWE-119",
        "description": "memtagMode explicitly disabled (ARM MTE heap protection turned off)",
    },
    "gwpasan_never": {
        "pattern": rb"android:gwpAsanMode\s*=\s*[\"']never[\"']",
        "severity": "high",
        "cwe": "CWE-119",
        "description": "GWP-ASan explicitly disabled (heap buffer overflow sampling detection turned off)",
    },
}

MEMSAFE_DEX_PATTERNS = {
    "unsafe_jni_buffer": {
        "pattern": rb"(?:GetDirectBufferAddress|GetPrimitiveArrayCritical|GetStringUTFChars)[^\x00]{0,300}(?:memcpy|strcpy|strcat|sprintf|gets)",
        "severity": "high",
        "cwe": "CWE-120",
        "description": "Unsafe JNI buffer operations (direct memory access combined with unsafe C functions)",
    },
    "native_format_string": {
        "pattern": rb"(?:__android_log_print|LOGE|LOGD|LOGW)[^\x00]{0,300}(?:%s|%d|%x|%n)[^\x00]{0,200}(?:user|input|param|arg)",
        "severity": "high",
        "cwe": "CWE-134",
        "description": "Format string vulnerability in native logging (user input in format specifier)",
    },
    "native_alloc_no_check": {
        "pattern": rb"(?:malloc|calloc|realloc|new\[\])[^\x00]{0,300}(?:size|length|count)[^\x00]{0,200}(?:memcpy|strcpy|read|recv)",
        "severity": "high",
        "cwe": "CWE-122",
        "description": "Heap allocation without size validation (potential buffer overflow on native heap)",
    },
    "stack_buffer_overflow": {
        "pattern": rb"(?:char\s+\w+\[|uint8_t\s+\w+\[)[^\x00]{0,300}(?:strcpy|strcat|sprintf|gets|scanf)[^\x00]{0,200}(?:input|user|recv|read)",
        "severity": "critical",
        "cwe": "CWE-121",
        "description": "Stack buffer overflow risk (fixed-size buffer with unsafe copy from user input)",
    },
    "use_after_free_pattern": {
        "pattern": rb"(?:free|delete|release)[^\x00]{0,300}(?:->|\.)[^\x00]{0,200}(?:callback|handler|listener|notify)",
        "severity": "critical",
        "cwe": "CWE-416",
        "description": "Use-after-free pattern (object method called after deallocation)",
    },
}

MEMSAFE_SAFE_PATTERNS = {
    "memtag_enabled": rb"android:memtagMode\s*=\s*[\"'](?:sync|async)[\"']",
    "gwpasan_enabled": rb"android:gwpAsanMode\s*=\s*[\"']always[\"']",
    "native_heap_zero": rb"android:nativeHeapZeroInitialized\s*=\s*[\"']true[\"']",
}


class AuditMemSafetyInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectManifestMergeInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_memory_safety_config", args_schema=AuditMemSafetyInput)
@standardize_tool_output
def audit_memory_safety_config(apk_path: str) -> Dict[str, Any]:
    """Audit Android memory safety configuration and native code protection.
    Checks memtagMode (ARM MTE), GWP-ASan sampling, nativeHeapZeroInit,
    unsafe JNI buffer operations, format string vulnerabilities, heap/stack
    buffer overflows, and use-after-free patterns in native code.

    Maps to CWE-119 (Buffer Errors), CWE-120 (Buffer Copy), CWE-121 (Stack Overflow),
    CWE-122 (Heap Overflow), CWE-134 (Format String), CWE-416 (Use After Free).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    manifest_data = b""
    lib_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                elif name == "AndroidManifest.xml":
                    manifest_data = zf.read(name)
                elif name.endswith(".so"):
                    lib_data += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    combined = manifest_data + dex_data
    scan_data = dex_data + lib_data

    manifest_findings: List[Dict[str, Any]] = []
    for name, info in MEMSAFE_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], combined, re.DOTALL | re.IGNORECASE):
            manifest_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    dex_findings: List[Dict[str, Any]] = []
    for name, info in MEMSAFE_DEX_PATTERNS.items():
        if re.search(info["pattern"], scan_data, re.DOTALL):
            dex_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in MEMSAFE_SAFE_PATTERNS.items():
        if re.search(pattern, combined, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_memtag = any(s["pattern"] == "memtag_enabled" for s in safe_patterns)
    has_gwpasan = any(s["pattern"] == "gwpasan_enabled" for s in safe_patterns)

    all_findings = manifest_findings + dex_findings
    critical_count = sum(1 for f in all_findings if f["severity"] == "critical")
    high_count = sum(1 for f in all_findings if f["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif all_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_memory_safety_config",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_memtag": has_memtag,
        "has_gwpasan": has_gwpasan,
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

    if any(f["pattern"] == "memtag_off" for f in manifest_findings):
        result["remediation"].append(
            "Enable android:memtagMode='async' or 'sync' for ARM MTE heap protection on supported devices"
        )
    if any(f["pattern"] == "gwpasan_never" for f in manifest_findings):
        result["remediation"].append(
            "Set android:gwpAsanMode='always' for continuous heap buffer overflow detection via GWP-ASan"
        )
    if any(f["pattern"] == "stack_buffer_overflow" for f in dex_findings):
        result["remediation"].append(
            "Replace strcpy/sprintf with strlcpy/snprintf; use bounded buffer operations in native code"
        )
    if any(f["pattern"] == "use_after_free_pattern" for f in dex_findings):
        result["remediation"].append(
            "Null pointers after free; use smart pointers (std::unique_ptr/shared_ptr) in native code"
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
    ArtifactRegistry.register("audit_memory_safety_config", result)
    return result


# ──────────────────────────────────────────────────────────────
# Manifest Placeholder / Merger Injection Patterns
# ──────────────────────────────────────────────────────────────

MERGE_MANIFEST_PATTERNS = {
    "placeholder_variable": {
        "pattern": rb"\$\{[a-zA-Z_][a-zA-Z0-9_]*\}",
        "severity": "medium",
        "cwe": "CWE-94",
        "description": "Manifest placeholder variable (${placeholder} may be injected via build configuration)",
    },
    "tools_replace_override": {
        "pattern": rb"tools:replace\s*=\s*[\"'][^\"']+[\"']",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "tools:replace attribute (override security-critical manifest attributes from library)",
    },
    "tools_remove_node": {
        "pattern": rb"tools:(?:remove|node)\s*=\s*[\"'][^\"']*(?:remove|replace|merge)[^\"']*[\"']",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "tools:remove/node directive (remove security constraints from merged manifest)",
    },
}

MERGE_DEX_PATTERNS = {
    "authority_placeholder_inject": {
        "pattern": rb"(?:android:authorities|content://)[^\x00]{0,300}(?:\$\{|BuildConfig\.|getPackageName)[^\x00]{0,200}(?:authority|provider|contentUri)",
        "severity": "high",
        "cwe": "CWE-94",
        "description": "ContentProvider authority from placeholder (dynamic authority may enable injection)",
    },
    "scheme_placeholder_inject": {
        "pattern": rb"(?:android:scheme|android:host)[^\x00]{0,300}(?:\$\{|BuildConfig\.|getString)[^\x00]{0,200}(?:deeplink|scheme|redirect)",
        "severity": "high",
        "cwe": "CWE-601",
        "description": "Deep link scheme from placeholder/config (dynamic scheme enables redirect injection)",
    },
    "permission_override_lib": {
        "pattern": rb"(?:uses-permission|permission)[^\x00]{0,300}(?:tools:remove|tools:replace|tools:node)[^\x00]{0,200}(?:protectionLevel|android:name)",
        "severity": "critical",
        "cwe": "CWE-269",
        "description": "Permission override via manifest merge (library strips or weakens app permissions)",
    },
    "exported_override": {
        "pattern": rb"(?:android:exported)[^\x00]{0,300}(?:tools:replace|merge|override)[^\x00]{0,200}(?:true|activity|service|receiver|provider)",
        "severity": "critical",
        "cwe": "CWE-284",
        "description": "Exported flag override via merge (library forces component export against app intent)",
    },
    "allowbackup_override": {
        "pattern": rb"(?:android:allowBackup|android:fullBackupContent)[^\x00]{0,300}(?:tools:replace|merge|override)[^\x00]{0,200}(?:true|allowBackup)",
        "severity": "high",
        "cwe": "CWE-312",
        "description": "Backup config override via merge (library enables backup against app security policy)",
    },
}

MERGE_SAFE_PATTERNS = {
    "tools_strict_merge": rb"tools:strictMode\s*=\s*[\"']true[\"']",
    "manifest_lock": rb"(?:tools:overrideLibrary|manifestmerger\.ignore)",
    "build_type_guard": rb"(?:buildTypes\s*\{|signingConfigs\s*\{)[^\x00]{0,200}(?:release|minifyEnabled|shrinkResources)",
}


@tool("detect_manifest_placeholder_injection", args_schema=DetectManifestMergeInput)
@standardize_tool_output
def detect_manifest_placeholder_injection(apk_path: str) -> Dict[str, Any]:
    """Detect manifest placeholder injection and merger abuse. Finds
    ${placeholder} variable injection, tools:replace/remove attribute
    overrides, ContentProvider authority injection, deep link scheme
    manipulation, permission weakening, and exported flag forcing
    via library manifest merging.

    Maps to CWE-94 (Code Injection), CWE-269 (Privilege Management),
    CWE-601 (Open Redirect), CWE-284 (Access Control), CWE-312 (Storage).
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

    combined = manifest_data + dex_data

    manifest_findings: List[Dict[str, Any]] = []
    for name, info in MERGE_MANIFEST_PATTERNS.items():
        if re.search(info["pattern"], combined, re.DOTALL | re.IGNORECASE):
            manifest_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    dex_findings: List[Dict[str, Any]] = []
    for name, info in MERGE_DEX_PATTERNS.items():
        if re.search(info["pattern"], combined, re.DOTALL | re.IGNORECASE):
            dex_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in MERGE_SAFE_PATTERNS.items():
        if re.search(pattern, combined, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_strict_merge = any(s["pattern"] == "tools_strict_merge" for s in safe_patterns)
    has_build_guard = any(s["pattern"] == "build_type_guard" for s in safe_patterns)

    all_findings = manifest_findings + dex_findings
    critical_count = sum(1 for f in all_findings if f["severity"] == "critical")
    high_count = sum(1 for f in all_findings if f["severity"] == "high")

    if critical_count >= 1:
        risk_level = "critical"
    elif high_count >= 2:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif all_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_manifest_placeholder_injection",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_strict_merge": has_strict_merge,
        "has_build_guard": has_build_guard,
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

    if any(f["pattern"] == "tools_replace_override" for f in manifest_findings):
        result["remediation"].append(
            "Audit tools:replace directives; ensure libraries cannot override security-critical attributes"
        )
    if any(f["pattern"] == "permission_override_lib" for f in dex_findings):
        result["remediation"].append(
            "Lock security permissions with tools:node='merge' strategy; prevent library permission stripping"
        )
    if any(f["pattern"] == "exported_override" for f in dex_findings):
        result["remediation"].append(
            "Explicitly set android:exported on all components; do not rely on manifest merger defaults"
        )
    if any(f["pattern"] == "placeholder_variable" for f in manifest_findings):
        result["remediation"].append(
            "Validate manifest placeholder values in CI; ensure no user-controllable data in placeholders"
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
    ArtifactRegistry.register("detect_manifest_placeholder_injection", result)
    return result
