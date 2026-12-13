#!/usr/bin/env python3
"""
ART Class Verification Bypass & Shared Memory/SELinux Escape (iter30 C74)
==========================================================================

2 tools:
  - audit_art_class_verification_bypass: Detect ART bytecode verification
    escape via unverified DEX loading, ClassLoader chain manipulation,
    dex2oat config abuse, and AOT/JIT inconsistency exploitation.
  - detect_shared_memory_selinux_escape: Find ashmem race conditions,
    memfd_create privilege escalation, SELinux context bypass via shared
    memory inheritance, and mmap gadgets for sandbox escape.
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

# Backend integration: binary analyzer + function recovery (Batch3)
try:
    from src.analyzers_unified.binary.enhanced_binary_analyzer import EnhancedBinaryAnalyzer

    _HAS_BINARY_ANALYZER = True
except (ImportError, SyntaxError):
    _HAS_BINARY_ANALYZER = False

try:
    from src.analyzers_unified.binary.function_recovery import FunctionRecoveryEngine

    _HAS_FUNCTION_RECOVERY = True
except (ImportError, SyntaxError):
    _HAS_FUNCTION_RECOVERY = False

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
# ART Class Verification / DEX Loading Bypass Patterns
# ──────────────────────────────────────────────────────────────

ART_VULN_PATTERNS = {
    "unverified_dex_load": {
        "pattern": rb"(?:InMemoryDexClassLoader|ByteBuffer)[^\x00]{0,300}(?:loadClass|findClass|DexFile)",
        "severity": "critical",
        "cwe": "CWE-94",
        "description": "In-memory DEX loading bypassing ART class verification (unverified code execution)",
    },
    "classloader_chain_inject": {
        "pattern": rb"(?:DexClassLoader|PathClassLoader|BaseDexClassLoader)[^\x00]{0,300}(?:parent|getParent|loadClass)[^\x00]{0,200}(?:forName|newInstance)",
        "severity": "high",
        "cwe": "CWE-470",
        "description": "ClassLoader chain manipulation (parent delegation bypass for class replacement)",
    },
    "dex2oat_config_abuse": {
        "pattern": rb"(?:dalvik\.vm|dex2oat|pm\.dexopt)[^\x00]{0,200}(?:compiler-filter|verify-none|speed-profile|interpret-only)",
        "severity": "high",
        "cwe": "CWE-693",
        "description": "dex2oat compiler configuration abuse (disable verification via system properties)",
    },
    "reflection_hidden_api": {
        "pattern": rb"(?:getDeclaredMethod|getDeclaredField)[^\x00]{0,300}(?:setAccessible\(true\))[^\x00]{0,200}(?:invoke|get|set)",
        "severity": "medium",
        "cwe": "CWE-284",
        "description": "Hidden API access via reflection with setAccessible bypass (ART restriction evasion)",
    },
    "unsafe_native_bridge": {
        "pattern": rb"(?:sun\.misc\.Unsafe|Unsafe\.getUnsafe|theUnsafe)[^\x00]{0,300}(?:allocateInstance|putObject|getObject|objectFieldOffset)",
        "severity": "critical",
        "cwe": "CWE-119",
        "description": "sun.misc.Unsafe memory manipulation (bypass ART object verification and type safety)",
    },
    "proxy_class_inject": {
        "pattern": rb"(?:Proxy\.newProxyInstance|InvocationHandler)[^\x00]{0,300}(?:invoke|getProxy|ClassLoader)",
        "severity": "medium",
        "cwe": "CWE-470",
        "description": "Dynamic Proxy class injection (intercept method calls via InvocationHandler)",
    },
}

ART_SAFE_PATTERNS = {
    "verified_classloader": rb"(?:PathClassLoader|DexClassLoader)[^\x00]{0,200}(?:verify|checkSignature|validateDex)",
    "hidden_api_check": rb"(?:VMRuntime|hiddenapi)[^\x00]{0,200}(?:getTargetSdkVersion|isHiddenApiExemptionEnabled)",
    "strict_class_verify": rb"(?:dalvik\.vm\.dex2oat-Xms|verify-at-runtime|compiler-filter.*verify)",
}


class AuditArtVerificationInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectSharedMemoryInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


@tool("audit_art_class_verification_bypass", args_schema=AuditArtVerificationInput)
@standardize_tool_output
def audit_art_class_verification_bypass(apk_path: str) -> Dict[str, Any]:
    """Audit ART class verification bypass vectors. Detects in-memory DEX
    loading without verification, ClassLoader chain manipulation, dex2oat
    compiler config abuse, hidden API reflection bypass, sun.misc.Unsafe
    memory manipulation, and dynamic Proxy injection.

    Maps to CWE-94 (Code Injection), CWE-470 (Unsafe Reflection),
    CWE-119 (Buffer Errors), CWE-284 (Access Control), CWE-693 (Protection Bypass).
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
    for name, info in ART_VULN_PATTERNS.items():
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
    for name, pattern in ART_SAFE_PATTERNS.items():
        if re.search(pattern, dex_data, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_verified_loader = any(s["pattern"] == "verified_classloader" for s in safe_patterns)
    has_strict_verify = any(s["pattern"] == "strict_class_verify" for s in safe_patterns)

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
        "tool": "audit_art_class_verification_bypass",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_verified_loader": has_verified_loader,
        "has_strict_verify": has_strict_verify,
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

    if any(v["vulnerability"] == "unverified_dex_load" for v in vulnerabilities):
        result["remediation"].append(
            "Never use InMemoryDexClassLoader with untrusted bytecode; verify DEX integrity before loading"
        )
    if any(v["vulnerability"] == "unsafe_native_bridge" for v in vulnerabilities):
        result["remediation"].append(
            "Remove sun.misc.Unsafe usage; use standard Java APIs for object creation and field access"
        )
    if any(v["vulnerability"] == "classloader_chain_inject" for v in vulnerabilities):
        result["remediation"].append(
            "Validate ClassLoader parent chain integrity; use sealed class hierarchies where possible"
        )
    if any(v["vulnerability"] == "reflection_hidden_api" for v in vulnerabilities):
        result["remediation"].append(
            "Avoid setAccessible(true) on hidden APIs; use public SDK methods or AndroidX alternatives"
        )

    # Backend integration (quality deepening)
    if _HAS_BINARY_ANALYZER:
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
    ArtifactRegistry.register("audit_art_class_verification_bypass", result)
    return result


# ──────────────────────────────────────────────────────────────
# Shared Memory / SELinux Context Escape Patterns
# ──────────────────────────────────────────────────────────────

SHMEM_VULN_PATTERNS = {
    "ashmem_race_condition": {
        "pattern": rb"(?:ashmem_create_region|ASHMEM_SET_SIZE|/dev/ashmem)[^\x00]{0,300}(?:mmap|ioctl|close)",
        "severity": "critical",
        "cwe": "CWE-362",
        "description": "ashmem race condition (use-after-close / TOCTOU shared memory exploitation)",
    },
    "memfd_create_escalation": {
        "pattern": rb"(?:memfd_create|MFD_CLOEXEC|MFD_ALLOW_SEALING)[^\x00]{0,300}(?:ftruncate|mmap|fcntl|F_ADD_SEALS)",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "memfd_create with seal manipulation (shared memory privilege escalation)",
    },
    "binder_shmem_abuse": {
        "pattern": rb"(?:Parcel|IBinder|transact)[^\x00]{0,300}(?:readFileDescriptor|writeFileDescriptor)[^\x00]{0,200}(?:mmap|SharedMemory)",
        "severity": "high",
        "cwe": "CWE-284",
        "description": "Binder file descriptor sharing for shared memory access (cross-process data injection)",
    },
    "mmap_heap_spray": {
        "pattern": rb"(?:mmap|PROT_READ|PROT_WRITE|PROT_EXEC)[^\x00]{0,300}(?:MAP_SHARED|MAP_ANONYMOUS|MAP_FIXED)",
        "severity": "high",
        "cwe": "CWE-119",
        "description": "mmap with executable permissions and fixed address (heap spray / ASLR defeat)",
    },
    "selinux_context_read": {
        "pattern": rb"(?:/proc/self/attr/current|getcon|selinux_android)[^\x00]{0,200}(?:read|fread|fgets|getFileContext)",
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "SELinux context enumeration (security policy reconnaissance for escape planning)",
    },
    "shared_memory_persist": {
        "pattern": rb"SharedMemory[^\x00]{0,300}(?:create|mapReadWrite|mapReadOnly)[^\x00]{0,200}(?:put|write|getBuffer)",
        "severity": "medium",
        "cwe": "CWE-922",
        "description": "SharedMemory API data persistence without access control (cross-app data leak)",
    },
}

SHMEM_SAFE_PATTERNS = {
    "shmem_access_control": rb"SharedMemory[^\x00]{0,200}(?:setProtect|PROT_READ(?!.*PROT_WRITE)|unmap)",
    "selinux_enforce_check": rb"(?:selinux_status|is_selinux_enabled|getenforce)[^\x00]{0,200}(?:enforcing|check|if)",
    "mmap_no_exec": rb"mmap[^\x00]{0,200}(?:PROT_READ|PROT_WRITE)(?!.*PROT_EXEC)",
}


@tool("detect_shared_memory_selinux_escape", args_schema=DetectSharedMemoryInput)
@standardize_tool_output
def detect_shared_memory_selinux_escape(apk_path: str) -> Dict[str, Any]:
    """Detect shared memory exploitation and SELinux context escape patterns.
    Finds ashmem race conditions, memfd_create privilege escalation, Binder
    shared memory abuse, mmap heap spray gadgets, SELinux context enumeration,
    and SharedMemory API data persistence without access control.

    Maps to CWE-362 (Race Condition), CWE-269 (Privilege Management),
    CWE-284 (Access Control), CWE-119 (Buffer Errors), CWE-200 (Info Exposure).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_data = b""
    lib_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
                elif name.endswith(".so"):
                    lib_data += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    combined = dex_data + lib_data

    vulnerabilities: List[Dict[str, Any]] = []
    for name, info in SHMEM_VULN_PATTERNS.items():
        if re.search(info["pattern"], combined, re.DOTALL | re.IGNORECASE):
            vulnerabilities.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    safe_patterns: List[Dict[str, str]] = []
    for name, pattern in SHMEM_SAFE_PATTERNS.items():
        if re.search(pattern, combined, re.DOTALL | re.IGNORECASE):
            safe_patterns.append({"pattern": name})

    has_access_control = any(s["pattern"] == "shmem_access_control" for s in safe_patterns)
    has_selinux_check = any(s["pattern"] == "selinux_enforce_check" for s in safe_patterns)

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
        "tool": "detect_shared_memory_selinux_escape",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_access_control": has_access_control,
        "has_selinux_check": has_selinux_check,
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

    if any(v["vulnerability"] == "ashmem_race_condition" for v in vulnerabilities):
        result["remediation"].append(
            "Use SharedMemory API instead of raw ashmem; protect with proper synchronization primitives"
        )
    if any(v["vulnerability"] == "mmap_heap_spray" for v in vulnerabilities):
        result["remediation"].append(
            "Never use PROT_EXEC with MAP_FIXED; use W^X policy (writable XOR executable)"
        )
    if any(v["vulnerability"] == "binder_shmem_abuse" for v in vulnerabilities):
        result["remediation"].append(
            "Validate file descriptor origin in Binder transactions; use SharedMemory.setProtect() for access control"
        )
    if any(v["vulnerability"] == "selinux_context_read" for v in vulnerabilities):
        result["remediation"].append(
            "Do not expose SELinux context information; avoid reading /proc/self/attr/current in production"
        )

    # Backend integration (quality deepening)
    if _HAS_FUNCTION_RECOVERY:
        try:
            _be = FunctionRecoveryEngine()
            _br = _be.recover(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("detect_shared_memory_selinux_escape", result)
    return result
