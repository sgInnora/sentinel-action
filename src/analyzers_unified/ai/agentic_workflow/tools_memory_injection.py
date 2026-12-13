#!/usr/bin/env python3
"""
Native Memory Safety & Code Injection Detection (iter30 C51)
=============================================================

2 tools:
  - audit_native_memory_safety: Detect heap corruption patterns, unsafe memory
    operations, missing exploit mitigations (RELRO/PIE/NX/Canary), and
    SELinux/seccomp/capability misconfigurations in native .so libraries.
  - detect_code_injection_vectors: Find dynamic library hijacking (unsafe
    dlopen/System.load paths), RPATH/RUNPATH injection, LD_PRELOAD acceptance,
    JNI entry point exposure, and linker namespace violations.
"""

import logging
import os
import re
import struct
import zipfile
from typing import Any, Dict, List

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# Backend integration (Batch7-8 quality deepening)
try:
    from src.analyzers_unified.binary.enhanced_binary_analyzer import EnhancedBinaryAnalyzer

    _HAS_ENHANCED_BINARY_ANALYZER = True
except (ImportError, SyntaxError):
    _HAS_ENHANCED_BINARY_ANALYZER = False

try:
    from src.analyzers_unified.binary.function_recovery import FunctionRecoveryEngine

    _HAS_FUNCTION_RECOVERY_ENGINE = True
except (ImportError, SyntaxError):
    _HAS_FUNCTION_RECOVERY_ENGINE = False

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
# Memory Safety Patterns (native .so binary scanning)
# ──────────────────────────────────────────────────────────────

UNSAFE_MEMORY_PATTERNS = {
    "heap_use_after_free": {
        # c50 FP 收紧（FP 抽样首例）: free 后紧跟 alloc 是常见合法内存管理
        # （realloc 语义/换 buffer）, 字节级启发式无法判「同一指针被解引用」。
        # 收紧: ①realloc 紧邻豁免（realloc 语义） ②severity critical→medium
        # ③描述改需人工确认——真 UAF 判定需 free 后 use 的指针级分析。
        "pattern": rb"free\x00[^\x00]{0,200}(?:malloc|calloc)\x00",
        "severity": "medium",
        "cwe": "CWE-416",
        "description": "Possible use-after-free pattern (free then allocation; requires manual confirmation — adjacent free+realloc is legitimate buffer replacement)",
    },
    "double_free": {
        "pattern": rb"free\x00[^\x00]{0,100}free\x00",
        "severity": "critical",
        "cwe": "CWE-415",
        "description": "Potential double-free: multiple free calls in close proximity",
    },
    "heap_overflow_functions": {
        # c51 降级（FP 抽样第二批产出）: strcpy/sprintf 存在≠溢出——
        # 需目标 buffer 大小与来源分析才能定性; 字节级启发式固有局限。
        "pattern": rb"(?:strcpy|strcat|sprintf|gets|scanf)\x00",
        "severity": "medium",
        "cwe": "CWE-122",
        "description": "Unsafe string function present (requires manual confirmation — presence does not imply overflow; bounds analysis needed)",
    },
    "format_string": {
        # c56 降级（同族启发式审视）: 字符串表相邻 %s 是常规格式化用法——
        # 只有格式串本身来自用户输入才是漏洞, 需数据流定性。
        "pattern": rb"(?:printf|fprintf|sprintf|snprintf|syslog)\x00[^\x00]{0,50}%s",
        "severity": "medium",
        "cwe": "CWE-134",
        "description": "Format string pattern present (requires manual confirmation — %s in format string is common legitimate usage; taint analysis needed)",
    },
    "integer_overflow": {
        # c56 降级（同族启发式审视）: 字符串表相邻≠调用关系——
        # malloc(atoi(x)) 是经典模式但需反汇编确认调用链。
        "pattern": rb"(?:malloc|calloc|realloc)\x00[^\x00]{0,100}(?:atoi|atol|strtol)\x00",
        "severity": "medium",
        "cwe": "CWE-190",
        "description": "Integer overflow pattern present (requires manual confirmation — string table adjacency does not imply call relationship; disassembly needed)",
    },
    "unchecked_return": {
        "pattern": rb"(?:malloc|calloc)\x00(?!.*(?:if|assert|check))",
        "severity": "medium",
        "cwe": "CWE-252",
        "description": "Unchecked allocation return value (NULL dereference risk)",
    },
}

# ELF exploit mitigation checks
ELF_MITIGATIONS = {
    "no_pie": {
        "description": "No PIE (Position Independent Executable) — ASLR ineffective",
        "severity": "high",
        "cwe": "CWE-119",
    },
    "no_nx": {
        "description": "No NX/DEP — stack/heap executable",
        "severity": "critical",
        "cwe": "CWE-119",
    },
    "no_canary": {
        "description": "No stack canary — buffer overflow exploitable",
        "severity": "high",
        "cwe": "CWE-121",
    },
    "no_relro": {
        "description": "No RELRO — GOT overwrite exploitable",
        "severity": "high",
        "cwe": "CWE-119",
    },
    "partial_relro": {
        "description": "Partial RELRO only — GOT partially writable",
        "severity": "medium",
        "cwe": "CWE-119",
    },
}

# Kernel/privilege patterns in DEX
PRIVILEGE_PATTERNS = {
    "selinux_permissive": {
        "pattern": rb"setenforce\s*0|SELinux.*permissive|getenforce",
        "severity": "critical",
        "cwe": "CWE-863",
        "description": "SELinux permissive mode detection/manipulation",
    },
    "seccomp_bypass": {
        "pattern": rb"PR_SET_SECCOMP|SECCOMP_MODE_FILTER|seccomp_rule",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "Seccomp filter manipulation (sandbox escape vector)",
    },
    "capability_abuse": {
        "pattern": rb"CAP_SYS_ADMIN|CAP_SETUID|CAP_NET_RAW|CAP_DAC_OVERRIDE",
        "severity": "high",
        "cwe": "CWE-269",
        "description": "Linux capability abuse (privilege escalation)",
    },
    "root_detection_bypass": {
        "pattern": rb"su\x00|/system/xbin/su|/sbin/su|Superuser\.apk|com\.topjohnwu\.magisk",
        "severity": "medium",
        "cwe": "CWE-250",
        "description": "Root access detection or bypass attempt",
    },
    "prctl_manipulation": {
        "pattern": rb"prctl\x00|PR_SET_DUMPABLE|PR_SET_NO_NEW_PRIVS",
        "severity": "medium",
        "cwe": "CWE-269",
        "description": "Process control manipulation (security boundary adjustment)",
    },
}


class AuditNativeMemoryInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class DetectCodeInjectionInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


def _extract_so_data(apk_path: str) -> bytes:
    """Extract concatenated native .so library data from APK."""
    so_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".so"):
                    so_data += zf.read(name)
    except (zipfile.BadZipFile, OSError):
        pass
    return so_data


def _check_elf_mitigations(so_data: bytes) -> List[Dict[str, Any]]:
    """Check ELF exploit mitigations from binary headers."""
    findings = []
    if len(so_data) < 64:
        return findings

    # Check ELF magic
    if so_data[:4] != b"\x7fELF":
        return findings

    # Check PIE (ET_DYN type = 3 for shared/PIE)
    try:
        e_type = struct.unpack_from("<H", so_data, 16)[0]
        if e_type != 3:  # Not ET_DYN
            findings.append(
                {
                    "mitigation": "no_pie",
                    **ELF_MITIGATIONS["no_pie"],
                }
            )
    except struct.error:
        pass

    # Check for stack canary symbol
    if b"__stack_chk_fail" not in so_data and b"__stack_chk_guard" not in so_data:
        findings.append(
            {
                "mitigation": "no_canary",
                **ELF_MITIGATIONS["no_canary"],
            }
        )

    # Check for NX via GNU_STACK presence
    if b"GNU_STACK" not in so_data:
        # No GNU_STACK section header string = might have executable stack
        findings.append(
            {
                "mitigation": "no_nx",
                **ELF_MITIGATIONS["no_nx"],
            }
        )

    # Check RELRO
    has_relro = b"GNU_RELRO" in so_data
    has_bind_now = b"BIND_NOW" in so_data or b"NOW" in so_data
    if not has_relro:
        findings.append(
            {
                "mitigation": "no_relro",
                **ELF_MITIGATIONS["no_relro"],
            }
        )
    elif not has_bind_now:
        findings.append(
            {
                "mitigation": "partial_relro",
                **ELF_MITIGATIONS["partial_relro"],
            }
        )

    return findings


@tool("audit_native_memory_safety", args_schema=AuditNativeMemoryInput)
@standardize_tool_output
def audit_native_memory_safety(apk_path: str) -> Dict[str, Any]:
    """Audit native .so libraries for memory safety vulnerabilities and exploit
    mitigations. Detects heap corruption patterns (use-after-free, double-free,
    buffer overflow), missing ELF hardening (PIE/NX/Canary/RELRO), and
    SELinux/seccomp/capability privilege escalation vectors.

    Maps to CWE-119 (Buffer Overflow), CWE-416 (Use After Free),
    CWE-415 (Double Free), CWE-269 (Improper Privilege), CWE-863.
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    so_data = b""
    dex_data = b""
    so_count = 0
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".so"):
                    so_data += zf.read(name)
                    so_count += 1
                elif name.endswith(".dex"):
                    dex_data += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    has_native = so_count > 0

    # Memory safety patterns in native code
    memory_vulns: List[Dict[str, Any]] = []
    for name, info in UNSAFE_MEMORY_PATTERNS.items():
        if so_data and re.search(info["pattern"], so_data, re.DOTALL):
            memory_vulns.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    # ELF mitigation checks
    mitigation_findings = _check_elf_mitigations(so_data) if so_data else []

    # Privilege escalation patterns in DEX + native
    privilege_vulns: List[Dict[str, Any]] = []
    combined = so_data + dex_data
    for name, info in PRIVILEGE_PATTERNS.items():
        if re.search(info["pattern"], combined, re.IGNORECASE):
            privilege_vulns.append(
                {
                    "vulnerability": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    all_vulns = memory_vulns + privilege_vulns
    critical_count = sum(1 for v in all_vulns if v["severity"] == "critical")
    high_count = sum(1 for v in all_vulns if v["severity"] == "high")
    mitigation_critical = sum(1 for m in mitigation_findings if m["severity"] == "critical")

    if critical_count >= 2 or (critical_count >= 1 and mitigation_critical >= 1):
        risk_level = "critical"
    elif critical_count >= 1 or high_count >= 3:
        risk_level = "high"
    elif high_count >= 1 or len(mitigation_findings) >= 3:
        risk_level = "medium"
    elif all_vulns or mitigation_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "audit_native_memory_safety",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_native": has_native,
        "native_library_count": so_count,
        "memory_vulnerabilities": memory_vulns,
        "mitigation_findings": mitigation_findings,
        "privilege_vulnerabilities": privilege_vulns,
        "remediation": [],
        "stats": {
            "native_libraries": so_count,
            "memory_vulns": len(memory_vulns),
            "mitigation_gaps": len(mitigation_findings),
            "privilege_vulns": len(privilege_vulns),
            "critical": critical_count + mitigation_critical,
            "high": high_count,
        },
    }

    if memory_vulns:
        result["remediation"].append(
            "Replace unsafe functions (strcpy→strncpy, sprintf→snprintf, gets→fgets)"
        )
    if any(m["mitigation"] == "no_canary" for m in mitigation_findings):
        result["remediation"].append("Enable stack canaries: compile with -fstack-protector-strong")
    if any(m["mitigation"] in ("no_relro", "partial_relro") for m in mitigation_findings):
        result["remediation"].append("Enable full RELRO: compile with -Wl,-z,relro,-z,now")
    if any(v["vulnerability"] == "selinux_permissive" for v in privilege_vulns):
        result["remediation"].append(
            "Remove SELinux permissive mode manipulation; enforce enforcing mode"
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
    ArtifactRegistry.register("audit_native_memory_safety", result)
    return result


# ──────────────────────────────────────────────────────────────
# Code Injection Patterns
# ──────────────────────────────────────────────────────────────

LIBRARY_LOAD_PATTERNS = {
    "system_load_dynamic": {
        "pattern": rb"System\.load\([^)]*\+|System\.load\([^)]*getString|System\.load\([^)]*getPath",
        "severity": "critical",
        "cwe": "CWE-426",
        "description": "System.load() with dynamic/untrusted path (library hijacking)",
    },
    "system_loadlibrary_dynamic": {
        "pattern": rb"System\.loadLibrary\([^)]*\+|System\.loadLibrary\([^)]*getString",
        "severity": "high",
        "cwe": "CWE-426",
        "description": "System.loadLibrary() with dynamic name (library substitution)",
    },
    "runtime_exec_load": {
        "pattern": rb"Runtime\.getRuntime\(\)\.exec\([^)]*(?:ld|dlopen|load)",
        "severity": "critical",
        "cwe": "CWE-78",
        "description": "Runtime.exec with library loading command (code injection)",
    },
}

DLOPEN_PATTERNS = {
    "dlopen_relative": {
        "pattern": rb"dlopen\([^)]*(?!\"/)[^\"]*\"",
        "severity": "high",
        "cwe": "CWE-426",
        "description": "dlopen() with relative path (library search order hijacking)",
    },
    "dlopen_data_dir": {
        "pattern": rb"dlopen\([^)]*(?:/data/|/sdcard/|/storage/)",
        "severity": "critical",
        "cwe": "CWE-426",
        "description": "dlopen() from writable directory (attacker-controlled library)",
    },
    "dlopen_tmp": {
        "pattern": rb"dlopen\([^)]*(?:/tmp/|/cache/)",
        "severity": "critical",
        "cwe": "CWE-426",
        "description": "dlopen() from temp/cache directory (library replacement attack)",
    },
}

INJECTION_ENTRY_PATTERNS = {
    "jni_onload": {
        "pattern": rb"JNI_OnLoad\x00",
        "severity": "info",
        "cwe": "CWE-829",
        "description": "JNI_OnLoad entry point (native initialization hook)",
    },
    "ld_preload": {
        "pattern": rb"LD_PRELOAD|ld\.preload|/etc/ld\.so\.preload",
        "severity": "critical",
        "cwe": "CWE-426",
        "description": "LD_PRELOAD reference (library injection mechanism)",
    },
    "rpath_writable": {
        "pattern": rb"(?:RPATH|RUNPATH)[^\x00]*(?:/data/|/sdcard/|/tmp/|/cache/)",
        "severity": "critical",
        "cwe": "CWE-426",
        "description": "RPATH/RUNPATH pointing to writable directory",
    },
    "unsafe_library_tag": {
        "pattern": rb'uses-library[^>]*android:required\s*=\s*"false"',
        "severity": "medium",
        "cwe": "CWE-829",
        "description": "Optional <uses-library> with required=false (potential hijack target)",
    },
    "dexclassloader": {
        "pattern": rb"DexClassLoader|PathClassLoader|InMemoryDexClassLoader",
        "severity": "high",
        "cwe": "CWE-829",
        "description": "Dynamic class loading (runtime code injection vector)",
    },
    "reflection_load": {
        "pattern": rb"Class\.forName\([^)]*\+|ClassLoader.*loadClass\([^)]*\+",
        "severity": "high",
        "cwe": "CWE-470",
        "description": "Reflective class loading with dynamic name (code injection)",
    },
}


@tool("detect_code_injection_vectors", args_schema=DetectCodeInjectionInput)
@standardize_tool_output
def detect_code_injection_vectors(apk_path: str) -> Dict[str, Any]:
    """Detect code injection vectors including dynamic library hijacking (unsafe
    dlopen/System.load paths), RPATH/RUNPATH injection, LD_PRELOAD acceptance,
    DexClassLoader abuse, reflective loading, and JNI entry point exposure.

    Maps to CWE-426 (Untrusted Search Path), CWE-829 (Untrusted Functionality),
    CWE-470 (Unsafe Reflection), CWE-78 (OS Command Injection).
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    so_data = b""
    dex_data = b""
    manifest_data = b""
    so_count = 0
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".so"):
                    so_data += zf.read(name)
                    so_count += 1
                elif name.endswith(".dex"):
                    dex_data += zf.read(name)
                elif name == "AndroidManifest.xml":
                    manifest_data = zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    # Library loading patterns (DEX)
    load_findings: List[Dict[str, Any]] = []
    for name, info in LIBRARY_LOAD_PATTERNS.items():
        if re.search(info["pattern"], dex_data, re.DOTALL):
            load_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    # dlopen patterns (native)
    dlopen_findings: List[Dict[str, Any]] = []
    for name, info in DLOPEN_PATTERNS.items():
        if so_data and re.search(info["pattern"], so_data, re.DOTALL):
            dlopen_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    # Injection entry points (combined)
    combined = so_data + dex_data + manifest_data
    entry_findings: List[Dict[str, Any]] = []
    for name, info in INJECTION_ENTRY_PATTERNS.items():
        if re.search(info["pattern"], combined, re.DOTALL | re.IGNORECASE):
            entry_findings.append(
                {
                    "pattern": name,
                    "severity": info["severity"],
                    "cwe": info["cwe"],
                    "description": info["description"],
                }
            )

    all_findings = load_findings + dlopen_findings + entry_findings
    # Exclude info-level from risk calculation
    risk_findings = [f for f in all_findings if f["severity"] != "info"]
    critical_count = sum(1 for f in risk_findings if f["severity"] == "critical")
    high_count = sum(1 for f in risk_findings if f["severity"] == "high")

    if critical_count >= 2:
        risk_level = "critical"
    elif critical_count >= 1 or high_count >= 3:
        risk_level = "high"
    elif high_count >= 1:
        risk_level = "medium"
    elif risk_findings:
        risk_level = "low"
    else:
        risk_level = "info"

    result = {
        "tool": "detect_code_injection_vectors",
        "apk_path": apk_path,
        "risk_level": risk_level,
        "has_native": so_count > 0,
        "native_library_count": so_count,
        "library_load_findings": load_findings,
        "dlopen_findings": dlopen_findings,
        "entry_point_findings": entry_findings,
        "remediation": [],
        "stats": {
            "native_libraries": so_count,
            "library_load_issues": len(load_findings),
            "dlopen_issues": len(dlopen_findings),
            "entry_points": len(entry_findings),
            "critical": critical_count,
            "high": high_count,
        },
    }

    if load_findings:
        result["remediation"].append(
            "Use System.loadLibrary() with static library names; never construct paths from external input"
        )
    if dlopen_findings:
        result["remediation"].append(
            "Use absolute paths in dlopen(); never load from /data, /sdcard, /tmp, or /cache directories"
        )
    if any(f["pattern"] == "ld_preload" for f in entry_findings):
        result["remediation"].append(
            "Remove LD_PRELOAD references; use Android linker namespaces for library isolation"
        )
    if any(f["pattern"] == "dexclassloader" for f in entry_findings):
        result["remediation"].append(
            "Validate DEX file integrity before dynamic loading; use APK signature verification"
        )

    # Backend integration (quality deepening)
    if _HAS_FUNCTION_RECOVERY_ENGINE:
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
    ArtifactRegistry.register("detect_code_injection_vectors", result)
    return result
