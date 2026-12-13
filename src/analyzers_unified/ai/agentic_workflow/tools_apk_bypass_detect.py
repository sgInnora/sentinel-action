#!/usr/bin/env python3
"""
APK Bypass Detection Tools (Phase 14)
=======================================

4 tools for detecting and profiling app bypass/detection mechanisms:
  - detect_root_evidence: Detect root/su/Magisk detection mechanisms in APK
  - detect_emulator_evidence: Detect emulator detection mechanisms
  - detect_frida_evidence: Detect Frida/instrumentation detection patterns
  - profile_bypass_surface: Comprehensive bypass surface profiling

Backends: RootDetector, MagiskDetector, EmulatorBypass from
          formats/apk/bypass/detection_bypass_framework.py
"""

import json
import logging
import os
import re
import time
import zipfile
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


# Backend imports
try:
    from src.analyzers_unified.formats.apk.bypass.detection_bypass_framework import (
        MagiskDetector,
        RootDetector,
    )

    _HAS_ROOT_DETECTOR = True
except Exception:
    _HAS_ROOT_DETECTOR = False

try:
    from src.analyzers_unified.formats.apk.bypass.bypass_manager import EmulatorBypass

    _HAS_EMULATOR_BYPASS = True
except Exception:
    _HAS_EMULATOR_BYPASS = False


# Detection string patterns
_ROOT_STRINGS = {
    "su_binary": [
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/vendor/bin/su",
        "/data/local/tmp/su",
    ],
    "superuser_apps": [
        "com.topjohnwu.magisk",
        "com.noshufou.android.su",
        "eu.chainfire.supersu",
        "com.kingroot.kinguser",
        "com.kingo.root",
    ],
    "root_apis": ["Runtime.exec", "ProcessBuilder", "su -c", "which su"],
    "magisk": [".magisk", "magiskd", "magisk.img", "ro.magisk", "MagiskManager"],
    "busybox": ["/system/xbin/busybox", "/system/bin/busybox"],
}

_EMULATOR_STRINGS = {
    "qemu": [
        "goldfish",
        "ranchu",
        "generic_x86",
        "sdk_gphone",
        "vbox86",
        "nox",
        "bluestacks",
        "andy",
        "genymotion",
    ],
    "properties": [
        "ro.hardware.chipname",
        "ro.kernel.qemu",
        "qemu.hw.mainkeys",
        "ro.product.model=sdk",
        "ro.product.device=generic",
    ],
    "files": [
        "/dev/qemu_pipe",
        "/dev/socket/qemud",
        "/dev/goldfish_pipe",
        "/system/lib/libc_malloc_debug_qemu.so",
    ],
    "telephony": ["000000000000000", "15555215554", "310260000000000"],
    "sensors": ["Goldfish", "unknown", "generic"],
}

_FRIDA_STRINGS = {
    "port": ["27042", "27043"],
    "binary": ["frida-server", "frida-gadget", "frida-agent", "libfrida"],
    "memory": ["LIBFRIDA", "gum-js-loop", "gmain", "linjector"],
    "pipe": ["frida-pipe", "/data/local/tmp/frida"],
    "maps": ["/proc/self/maps", "frida", "re.frida.server"],
}

_INTEGRITY_STRINGS = {
    "signature": [
        "signatures",
        "PackageManager.GET_SIGNATURES",
        "getPackageInfo",
        "android.content.pm.Signature",
    ],
    "debuggable": ["android:debuggable", "Debug.isDebuggerConnected", "FLAG_DEBUGGABLE"],
    "installer": ["getInstallerPackageName", "com.android.vending"],
    "safetynet": ["SafetyNet", "SafeBrowsing", "GoogleApiClient", "Attestation"],
    "play_integrity": ["PlayIntegrity", "IntegrityTokenRequest", "IntegrityManager"],
}


class APKBypassInput(BaseModel):
    """Input for APK bypass detection tools."""

    apk_path: str = Field(description="Path to APK file to analyze")
    deep_scan: bool = Field(default=True, description="Scan SO/native libraries too")


def _scan_apk_for_patterns(
    apk_path: str, patterns: Dict[str, List[str]], scan_native: bool = True
) -> Dict[str, Any]:
    """Scan APK DEX and native libs for string patterns."""
    findings = {}
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data = zf.read(name).decode("latin-1", errors="ignore")
                    for category, strings in patterns.items():
                        for s in strings:
                            if s in dex_data:
                                findings.setdefault(category, []).append(
                                    {
                                        "pattern": s,
                                        "source": name,
                                        "type": "dex_string",
                                    }
                                )

                elif scan_native and name.endswith(".so"):
                    try:
                        so_data = zf.read(name)[:131072].decode("latin-1", errors="ignore")
                        for category, strings in patterns.items():
                            for s in strings:
                                if s.lower() in so_data.lower():
                                    findings.setdefault(category, []).append(
                                        {
                                            "pattern": s,
                                            "source": name,
                                            "type": "native_string",
                                        }
                                    )
                    except Exception:
                        pass
    except Exception as e:
        findings["error"] = str(e)

    return findings


# ===================================================================
# Tool 1: Root Detection Evidence
# ===================================================================
@tool(args_schema=APKBypassInput)
@standardize_tool_output
def detect_root_evidence(
    apk_path: str,
    deep_scan: bool = True,
) -> Dict[str, Any]:
    """Detect root/su/Magisk detection mechanisms in APK — identifies
    all anti-root checks the app performs to guide bypass strategy.

    Scans for:
    - su binary path checks (/system/bin/su, /system/xbin/su, etc.)
    - Magisk detection (files, props, processes, daemon socket)
    - Root management app detection (SuperSU, KingRoot, etc.)
    - SafetyNet/Play Integrity API calls
    - Busybox presence checks
    - Runtime.exec("su") / ProcessBuilder patterns
    - Native (JNI) root detection in .so libraries

    Output: Detection coverage map + recommended bypass strategy.
    FULL_PENTEST M25/M29 integration.
    """
    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return json.dumps({"error": f"APK not found: {apk_path}"}, indent=2)

    results = {
        "apk_path": apk_path,
        "detection_mechanisms": {},
        "severity": "none",
        "total_indicators": 0,
        "bypass_strategy": [],
    }

    findings = _scan_apk_for_patterns(apk_path, _ROOT_STRINGS, deep_scan)

    for category, matches in findings.items():
        if category == "error":
            results["scan_error"] = matches
            continue
        results["detection_mechanisms"][category] = {
            "count": len(matches),
            "indicators": matches[:5],
            "has_native": any(m["type"] == "native_string" for m in matches),
        }

    results["total_indicators"] = sum(
        len(v) if isinstance(v, list) else v.get("count", 0)
        for v in findings.values()
        if isinstance(v, (list, dict)) and v != "error"
    )

    # Severity assessment
    if results["total_indicators"] > 15:
        results["severity"] = "heavy"
        results["bypass_strategy"] = [
            "Use Magisk Hide / Shamiko for process-level hiding",
            "Deploy Frida bypass_anti_memory_dump before instrumentation",
            "Consider kernel-level hiding (KernelSU) for advanced checks",
            "Native checks require SO patching or in-memory hooking",
        ]
    elif results["total_indicators"] > 5:
        results["severity"] = "moderate"
        results["bypass_strategy"] = [
            "Standard Magisk Hide should suffice for Java-layer checks",
            "Use Frida to hook Runtime.exec and return false for su checks",
        ]
    elif results["total_indicators"] > 0:
        results["severity"] = "light"
        results["bypass_strategy"] = [
            "Basic Frida hooks can bypass these simple checks",
        ]

    results["elapsed_seconds"] = round(time.time() - start, 2)
    ArtifactRegistry.register("detect_root_evidence", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 2: Emulator Detection Evidence
# ===================================================================
@tool(args_schema=APKBypassInput)
@standardize_tool_output
def detect_emulator_evidence(
    apk_path: str,
    deep_scan: bool = True,
) -> Dict[str, Any]:
    """Detect emulator/VM detection mechanisms in APK — identifies
    anti-emulator checks to enable dynamic analysis bypass.

    Scans for:
    - QEMU/Goldfish/Ranchu hardware strings
    - Build property checks (ro.hardware, ro.product.model=sdk)
    - Device file checks (/dev/qemu_pipe, /dev/goldfish_pipe)
    - Telephony anomalies (IMEI 000000, phone number 15555*)
    - Sensor-based detection (accelerometer/gyroscope absence)
    - BlueStacks/Nox/Genymotion/Andy-specific artifacts

    FULL_PENTEST M25/M29 integration.
    """
    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return json.dumps({"error": f"APK not found: {apk_path}"}, indent=2)

    results = {
        "apk_path": apk_path,
        "detection_mechanisms": {},
        "severity": "none",
        "total_indicators": 0,
        "bypass_strategy": [],
    }

    findings = _scan_apk_for_patterns(apk_path, _EMULATOR_STRINGS, deep_scan)

    for category, matches in findings.items():
        if category == "error":
            results["scan_error"] = matches
            continue
        results["detection_mechanisms"][category] = {
            "count": len(matches),
            "indicators": matches[:5],
            "has_native": any(m["type"] == "native_string" for m in matches),
        }

    results["total_indicators"] = sum(
        len(v) if isinstance(v, list) else v.get("count", 0)
        for v in findings.values()
        if isinstance(v, (list, dict)) and v != "error"
    )

    if results["total_indicators"] > 10:
        results["severity"] = "heavy"
        results["bypass_strategy"] = [
            "Use physical device or KernelSU-patched emulator",
            "Hook Build.* properties via Frida to spoof real device values",
            "Patch sensor returns to simulate accelerometer/gyroscope data",
            "Hook TelephonyManager for IMEI/phone number spoofing",
        ]
    elif results["total_indicators"] > 3:
        results["severity"] = "moderate"
        results["bypass_strategy"] = [
            "Frida hooks for Build properties and TelephonyManager",
            "AVD with Google Play APIs provides better fingerprint",
        ]
    elif results["total_indicators"] > 0:
        results["severity"] = "light"
        results["bypass_strategy"] = ["Basic property spoofing via Frida"]

    results["elapsed_seconds"] = round(time.time() - start, 2)
    ArtifactRegistry.register("detect_emulator_evidence", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 3: Frida/Instrumentation Detection Evidence
# ===================================================================
@tool(args_schema=APKBypassInput)
@standardize_tool_output
def detect_frida_evidence(
    apk_path: str,
    deep_scan: bool = True,
) -> Dict[str, Any]:
    """Detect Frida/instrumentation framework detection mechanisms in APK.

    Scans for anti-Frida countermeasures:
    - Port scanning (27042/27043 default Frida ports)
    - Binary presence checks (frida-server, frida-gadget, frida-agent)
    - Memory signature detection (LIBFRIDA, gum-js-loop, gmain, linjector)
    - /proc/self/maps scanning for frida libraries
    - Named pipe detection (frida-pipe)
    - Native-level detection in .so libraries (hardest to bypass)

    Critical for planning bypass_anti_memory_dump tool configuration.
    FULL_PENTEST M21/M25/M29 integration.
    """
    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return json.dumps({"error": f"APK not found: {apk_path}"}, indent=2)

    results = {
        "apk_path": apk_path,
        "detection_mechanisms": {},
        "severity": "none",
        "total_indicators": 0,
        "native_detection": False,
        "bypass_strategy": [],
    }

    findings = _scan_apk_for_patterns(apk_path, _FRIDA_STRINGS, deep_scan)

    for category, matches in findings.items():
        if category == "error":
            results["scan_error"] = matches
            continue
        has_native = any(m["type"] == "native_string" for m in matches)
        results["detection_mechanisms"][category] = {
            "count": len(matches),
            "indicators": matches[:5],
            "has_native": has_native,
        }
        if has_native:
            results["native_detection"] = True

    results["total_indicators"] = sum(
        len(v) if isinstance(v, list) else v.get("count", 0)
        for v in findings.values()
        if isinstance(v, (list, dict)) and v != "error"
    )

    if results["native_detection"]:
        results["severity"] = "heavy"
        results["bypass_strategy"] = [
            "Use bypass_anti_memory_dump with all 5 layers enabled",
            "Consider Stalker-based code tracing instead of Interceptor",
            "Rename frida-server binary and use non-default port",
            "Use frida-gadget injection via APK patching (no server needed)",
            "For JNI-level detection: SO binary patching or LIEF instrumentation",
        ]
    elif results["total_indicators"] > 5:
        results["severity"] = "moderate"
        results["bypass_strategy"] = [
            "Use bypass_anti_memory_dump with ptrace + maps + anti-frida layers",
            "Use non-default Frida port with --port flag",
            "Delay Frida attach until after anti-Frida init completes",
        ]
    elif results["total_indicators"] > 0:
        results["severity"] = "light"
        results["bypass_strategy"] = [
            "Basic bypass_anti_memory_dump configuration should suffice",
        ]

    results["elapsed_seconds"] = round(time.time() - start, 2)
    ArtifactRegistry.register("detect_frida_evidence", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 4: Comprehensive Bypass Surface Profiling
# ===================================================================
@tool(args_schema=APKBypassInput)
@standardize_tool_output
def profile_bypass_surface(
    apk_path: str,
    deep_scan: bool = True,
) -> Dict[str, Any]:
    """Comprehensive bypass surface profiling — combines root, emulator,
    Frida, and integrity detection into a unified attack surface assessment.

    Profiles ALL detection categories:
    - Root/Magisk detection (su, SuperSU, KingRoot, Magisk Hide)
    - Emulator detection (QEMU, Goldfish, BlueStacks, Nox)
    - Frida/instrumentation detection (port, binary, memory, maps)
    - Integrity checks (signature, debuggable, installer, SafetyNet)
    - Play Integrity API usage

    Produces a prioritized bypass plan with effort estimates.
    FULL_PENTEST M25/M29 master orchestrator.
    """
    start = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return json.dumps({"error": f"APK not found: {apk_path}"}, indent=2)

    results = {
        "apk_path": apk_path,
        "categories": {},
        "overall_severity": "none",
        "total_indicators": 0,
        "native_checks": 0,
        "java_checks": 0,
        "attack_plan": [],
        "estimated_bypass_difficulty": "low",
    }

    # Scan all pattern categories
    all_patterns = {}
    all_patterns.update({"root_" + k: v for k, v in _ROOT_STRINGS.items()})
    all_patterns.update({"emu_" + k: v for k, v in _EMULATOR_STRINGS.items()})
    all_patterns.update({"frida_" + k: v for k, v in _FRIDA_STRINGS.items()})
    all_patterns.update({"integrity_" + k: v for k, v in _INTEGRITY_STRINGS.items()})

    findings = _scan_apk_for_patterns(apk_path, all_patterns, deep_scan)

    # Aggregate by category
    category_counts = {"root": 0, "emulator": 0, "frida": 0, "integrity": 0}
    for key, matches in findings.items():
        if key == "error":
            results["scan_error"] = matches
            continue

        prefix = key.split("_")[0]
        if prefix in category_counts:
            count = len(matches) if isinstance(matches, list) else 0
            category_counts[prefix] += count
            for m in matches if isinstance(matches, list) else []:
                if m.get("type") == "native_string":
                    results["native_checks"] += 1
                else:
                    results["java_checks"] += 1

    results["categories"] = category_counts
    results["total_indicators"] = sum(category_counts.values())

    # Overall severity
    total = results["total_indicators"]
    native = results["native_checks"]

    if total > 30 or native > 10:
        results["overall_severity"] = "extreme"
        results["estimated_bypass_difficulty"] = "expert"
    elif total > 15 or native > 5:
        results["overall_severity"] = "heavy"
        results["estimated_bypass_difficulty"] = "hard"
    elif total > 5:
        results["overall_severity"] = "moderate"
        results["estimated_bypass_difficulty"] = "medium"
    elif total > 0:
        results["overall_severity"] = "light"
        results["estimated_bypass_difficulty"] = "easy"

    # Generate prioritized attack plan
    plan = []
    if category_counts["frida"] > 0:
        plan.append(
            {
                "priority": 1,
                "target": "anti_frida",
                "action": "Deploy bypass_anti_memory_dump FIRST before any instrumentation",
                "indicators": category_counts["frida"],
            }
        )
    if category_counts["root"] > 0:
        plan.append(
            {
                "priority": 2,
                "target": "anti_root",
                "action": "Enable Magisk Hide/Shamiko or hook RootBeer/SafetyNet APIs",
                "indicators": category_counts["root"],
            }
        )
    if category_counts["emulator"] > 0:
        plan.append(
            {
                "priority": 3,
                "target": "anti_emulator",
                "action": "Use physical device or spoof Build properties + sensors",
                "indicators": category_counts["emulator"],
            }
        )
    if category_counts["integrity"] > 0:
        plan.append(
            {
                "priority": 4,
                "target": "integrity_checks",
                "action": "Hook PackageManager.getPackageInfo for signature spoofing",
                "indicators": category_counts["integrity"],
            }
        )

    results["attack_plan"] = plan

    results["elapsed_seconds"] = round(time.time() - start, 2)
    ArtifactRegistry.register("profile_bypass_surface", results)
    return json.dumps(results, indent=2)
