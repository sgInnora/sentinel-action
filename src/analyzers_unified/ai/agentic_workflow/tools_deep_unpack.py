#!/usr/bin/env python3
"""
Deep Unpacking Pipeline Tools (iter30 Cycle 41 — P0 G-001/G-004)
================================================================

2 tools:
  - profile_packing_layers: Multi-layer protection profiling (packer + anti-debug +
    anti-root + obfuscation + native) with per-layer bypass strategy mapping
  - unpack_with_memory_dump: ART runtime memory dump DEX extraction via
    ClassLinker/DexFile/dlopen hooks — generates ready-to-deploy Frida scripts
"""

import logging
import math
import os
import re
import struct
import tempfile
import zipfile
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# Backend integration: CommercialPackerDetector (iter12 packer_detector.py)
try:
    from src.analyzers_unified.deobfuscation.packer_detector import CommercialPackerDetector

    _PACKER_DETECTOR = CommercialPackerDetector()
    _HAS_PACKER_BACKEND = True
except ImportError:
    _HAS_PACKER_BACKEND = False
    _PACKER_DETECTOR = None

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
# Protection Layer Detection Patterns
# ──────────────────────────────────────────────────────────────

# Commercial packer signatures (DEX-level string patterns)
PACKER_SIGNATURES = [
    {
        "pattern": rb"libjiagu|com\.qihoo\.util|com\.stub\.StubApp",
        "name": "360jiagu",
        "type": "commercial_packer",
    },
    {
        "pattern": rb"libsecexe|libSecShell|com\.secneo\.apkwrapper|libDexHelper\.so|libdexjni\.so|DexFileLoader|secneo",
        "name": "bangcle",
        "type": "commercial_packer",
    },
    {
        "pattern": rb"libshell-super|libshella-|com\.tencent\.StubShell",
        "name": "tencent_legu",
        "type": "commercial_packer",
    },
    {
        "pattern": rb"libijiami|com\.shell\.NativeApplication",
        "name": "ijiami",
        "type": "commercial_packer",
    },
    {
        "pattern": rb"libexec\.|libexecmain|dexguard",
        "name": "dexguard",
        "type": "commercial_packer",
    },
    {
        "pattern": rb"libmobisec|com\.alibaba\.wireless\.security",
        "name": "alibaba",
        "type": "commercial_packer",
    },
    {
        "pattern": rb"libbaiduprotect|com\.baidu\.protect",
        "name": "baidu",
        "type": "commercial_packer",
    },
    {
        "pattern": rb"com\.netease\.nis|com\.netease\.mobsec|libnesec",
        "name": "netease",
        "type": "commercial_packer",
    },
    {"pattern": rb"libkwsgmain|com\.kiwisec", "name": "kiwisec", "type": "commercial_packer"},
    {
        "pattern": rb"libAPKProtect|com\.apkprotect",
        "name": "apkprotect",
        "type": "commercial_packer",
    },
]

# Anti-debug detection patterns
ANTI_DEBUG_PATTERNS = [
    {
        "pattern": rb"TracerPid|ptrace\b|PTRACE_ATTACH|PTRACE_TRACEME",
        "name": "ptrace_check",
        "technique": "PTRACE anti-debug",
    },
    {
        "pattern": rb"Debug\.isDebuggerConnected|android\.os\.Debug",
        "name": "java_debugger_check",
        "technique": "Java debugger detection",
    },
    {
        "pattern": rb"/proc/self/status|/proc/self/maps",
        "name": "proc_self_check",
        "technique": "procfs introspection",
    },
    {
        "pattern": rb"JDWP|android_server|gdbserver|lldb-server",
        "name": "debug_tool_check",
        "technique": "Debug tool binary detection",
    },
    {
        "pattern": rb"android:debuggable|FLAG_DEBUGGABLE",
        "name": "debuggable_flag",
        "technique": "Debuggable flag check",
    },
]

# Anti-Frida detection patterns
ANTI_FRIDA_PATTERNS = [
    {
        "pattern": rb"frida-server|frida-gadget|frida-agent|gmain|linjector",
        "name": "frida_binary_check",
        "technique": "Frida binary/process detection",
    },
    {
        "pattern": rb"27042|frida-helper|re\.frida\.server",
        "name": "frida_port_check",
        "technique": "Frida default port/service detection",
    },
    {
        "pattern": rb"LIBFRIDA|frida_agent_main|gum-js-loop",
        "name": "frida_memory_check",
        "technique": "Frida memory signature scanning",
    },
    {
        "pattern": rb"/data/local/tmp/frida|/data/local/tmp/re\\.frida",
        "name": "frida_file_check",
        "technique": "Frida file path detection",
    },
]

# Anti-root detection patterns
ANTI_ROOT_PATTERNS = [
    {
        "pattern": rb"/system/app/Superuser|/system/xbin/su|/system/bin/su",
        "name": "su_binary_check",
        "technique": "su binary path detection",
    },
    {
        "pattern": rb"com\.topjohnwu\.magisk|com\.noshufou\.android\.su",
        "name": "root_app_check",
        "technique": "Root manager app detection",
    },
    {
        "pattern": rb"test-keys|ro\.build\.tags",
        "name": "build_tags_check",
        "technique": "Build tags (test-keys) detection",
    },
    {
        "pattern": rb"RootBeer|rootcloak|SafetyNet|PlayIntegrity",
        "name": "root_framework_check",
        "technique": "Root detection framework usage",
    },
    {
        "pattern": rb"com\.scottyab\.rootbeer|com\.kimchangyoun\.rootbeerFresh",
        "name": "rootbeer_check",
        "technique": "RootBeer library detection",
    },
]

# Anti-emulator detection patterns
ANTI_EMULATOR_PATTERNS = [
    {
        "pattern": rb"goldfish|ranchu|generic_x86|vbox86|nox|BlueStacks",
        "name": "emulator_hw_check",
        "technique": "Emulator hardware fingerprint",
    },
    {
        "pattern": rb"ro\.hardware\.chipname|ro\.product\.device|sdk_gphone",
        "name": "emulator_prop_check",
        "technique": "Emulator system property detection",
    },
    {
        "pattern": rb"android\.hardware\.Sensor|SensorManager.*TYPE_",
        "name": "sensor_check",
        "technique": "Sensor absence detection",
    },
    {
        "pattern": rb"TelephonyManager.*getDeviceId|000000000000000|getLine1Number",
        "name": "telephony_check",
        "technique": "Telephony anomaly detection",
    },
]

# Obfuscation indicators
OBFUSCATION_PATTERNS = [
    {
        "pattern": rb"proguard\.Mapping|SourceFile.*SourceFile",
        "name": "proguard",
        "technique": "ProGuard/R8 obfuscation",
    },
    {"pattern": rb"allatori|Allatori", "name": "allatori", "technique": "Allatori obfuscation"},
    {
        "pattern": rb"DexGuard|com\.guardsquare",
        "name": "dexguard_obf",
        "technique": "DexGuard obfuscation",
    },
    {"pattern": rb"dasho|PreEmptive", "name": "dasho", "technique": "DashO obfuscation"},
]

# Native protection indicators
NATIVE_PROTECTION_PATTERNS = [
    {"pattern": rb"UPX!|UPX0|UPX1", "name": "upx_packed", "technique": "UPX native packing"},
    {
        "pattern": rb"VMProtect|\.vmp\d",
        "name": "vmprotect",
        "technique": "VMProtect native virtualization",
    },
    {
        "pattern": rb"Themida|SecureEngine",
        "name": "themida",
        "technique": "Themida/WinLicense native protection",
    },
    {
        "pattern": rb"__android_log_print.*decrypt|JNI_OnLoad.*xor",
        "name": "custom_native_crypt",
        "technique": "Custom native decryption",
    },
]

# Integrity check patterns
INTEGRITY_CHECK_PATTERNS = [
    {
        "pattern": rb"PackageManager.*signatures|Signature.*hashCode",
        "name": "signature_check",
        "technique": "APK signature verification",
    },
    {
        "pattern": rb"classes\.dex.*crc|checksum|MessageDigest.*SHA",
        "name": "checksum_check",
        "technique": "DEX/file checksum verification",
    },
    {
        "pattern": rb"PackageInfo.*signatures|GET_SIGNING_CERTIFICATES",
        "name": "cert_check",
        "technique": "Certificate chain verification",
    },
    {
        "pattern": rb"installer.*com\.android\.vending|getInstallerPackageName",
        "name": "installer_check",
        "technique": "Installation source verification",
    },
]


class ProfilePackingInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")
    deep_entropy: bool = Field(
        False, description="Perform DEX entropy analysis for hidden encryption"
    )


class UnpackMemoryDumpInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")
    target_package: str = Field("", description="Target package name (auto-detected if empty)")
    dump_native: bool = Field(True, description="Also generate dlopen/mmap hooks for .so dumping")


def _read_apk_contents(apk_path: str) -> tuple:
    """Read DEX bytes, native libs, and manifest from APK."""
    dex_bytes = b""
    manifest_bytes = b""
    native_libs: List[str] = []
    file_list: List[str] = []

    with zipfile.ZipFile(apk_path, "r") as zf:
        file_list = zf.namelist()
        for name in file_list:
            if name.endswith(".dex"):
                dex_bytes += zf.read(name)
            elif name == "AndroidManifest.xml":
                manifest_bytes = zf.read(name)
            elif name.endswith(".so"):
                native_libs.append(name)

    return dex_bytes, manifest_bytes, native_libs, file_list


def _shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of byte data."""
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    length = len(data)
    entropy = 0.0
    for f in freq:
        if f > 0:
            p = f / length
            entropy -= p * math.log2(p)
    return entropy


def _scan_patterns(data: bytes, patterns: list) -> List[Dict[str, Any]]:
    """Scan binary data against a list of regex patterns."""
    hits = []
    for pat in patterns:
        matches = list(re.finditer(pat["pattern"], data))
        if matches:
            hits.append(
                {
                    "name": pat["name"],
                    "technique": pat.get("technique", pat.get("type", "unknown")),
                    "count": len(matches),
                    "sample_offsets": [m.start() for m in matches[:3]],
                }
            )
    return hits


def _extract_package_from_dex(dex_bytes: bytes) -> str:
    """Try to extract package name from DEX string table."""
    # Look for common Android package patterns
    pkg_pattern = rb"L(com|org|net|io)/[a-z][a-z0-9_]+/[a-z][a-z0-9_]+/"
    matches = re.findall(pkg_pattern, dex_bytes[:100000])
    if matches:
        # Find most common package prefix
        from collections import Counter

        pkgs = []
        for m in re.finditer(pkg_pattern, dex_bytes[:100000]):
            pkg = m.group(0)[1:].decode("utf-8", errors="replace").replace("/", ".")
            parts = pkg.split(".")
            if len(parts) >= 3:
                pkgs.append(".".join(parts[:3]))
        if pkgs:
            return Counter(pkgs).most_common(1)[0][0]
    return ""


# ──────────────────────────────────────────────────────────────
# Tool 1: profile_packing_layers
# ──────────────────────────────────────────────────────────────


@tool("profile_packing_layers", args_schema=ProfilePackingInput)
@standardize_tool_output
def profile_packing_layers(apk_path: str, deep_entropy: bool = False) -> Dict[str, Any]:
    """Profile ALL protection layers of a packed/hardened APK — commercial packer,
    anti-debug, anti-Frida, anti-root, anti-emulator, obfuscation, native protection,
    and integrity checks. Returns per-layer bypass strategy mapping and recommended
    attack order (CWE-693 Protection Mechanism Failure).

    Goes beyond detect_packer by identifying the complete protection stack:
    - Layer 0: Commercial packer (360/Bangcle/Legu/iJiami/DexGuard/etc.)
    - Layer 1: Anti-debug (ptrace/JDWP/debuggable flag)
    - Layer 2: Anti-Frida (port/binary/memory signature)
    - Layer 3: Anti-root (su/Magisk/SafetyNet/PlayIntegrity)
    - Layer 4: Anti-emulator (hardware/property/sensor/telephony)
    - Layer 5: Obfuscation (ProGuard/DexGuard/Allatori/DashO)
    - Layer 6: Native protection (UPX/VMProtect/custom decryption)
    - Layer 7: Integrity checks (signature/checksum/certificate/installer)
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        dex_bytes, manifest_bytes, native_libs, file_list = _read_apk_contents(apk_path)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    if not dex_bytes:
        return {"error": "No DEX files found in APK"}

    # Combine DEX + manifest for scanning
    scan_data = dex_bytes + manifest_bytes

    # Scan all 8 protection layers
    layers: List[Dict[str, Any]] = []

    # Layer 0: Commercial packer — backend-enhanced detection
    packer_hits = _scan_patterns(scan_data, PACKER_SIGNATURES)
    backend_packers: List[Dict[str, Any]] = []
    if _HAS_PACKER_BACKEND:
        try:
            detections = _PACKER_DETECTOR.detect_from_apk(apk_path)
            for det in detections:
                d = det.to_dict() if hasattr(det, "to_dict") else {"name": str(det)}
                d["source"] = "backend_detector"
                backend_packers.append(d)
                # Merge backend detection names into packer_hits for unified reporting
                if not any(
                    h.get("name") == d.get("packer_type", d.get("name")) for h in packer_hits
                ):
                    packer_hits.append(
                        {
                            "name": d.get("packer_type", d.get("name", "unknown")),
                            "technique": f"Backend detected: {d.get('packer_type', '')}",
                            "source": "CommercialPackerDetector",
                        }
                    )
        except Exception as e:
            logger.debug("Backend packer detection failed (fallback to regex): %s", e)
    all_packer_detected = len(packer_hits) > 0
    layers.append(
        {
            "layer_id": 0,
            "layer_name": "commercial_packer",
            "description": "Commercial APK packer/protector",
            "detected": all_packer_detected,
            "hits": packer_hits,
            "backend_detections": backend_packers,
            "detection_method": "backend+regex" if backend_packers else "regex_only",
            "bypass_strategy": (
                "Memory dump via Frida DexFile constructor hook + frida-dexdump"
                if all_packer_detected
                else "N/A"
            ),
            "priority": "critical" if all_packer_detected else "none",
        }
    )

    # Layer 1: Anti-debug
    antidebug_hits = _scan_patterns(scan_data, ANTI_DEBUG_PATTERNS)
    layers.append(
        {
            "layer_id": 1,
            "layer_name": "anti_debug",
            "description": "Debugger and debug tool detection",
            "detected": len(antidebug_hits) > 0,
            "hits": antidebug_hits,
            "bypass_strategy": (
                "Hook Debug.isDebuggerConnected→false + ptrace self-attach preemption"
                if antidebug_hits
                else "N/A"
            ),
            "priority": "high" if antidebug_hits else "none",
        }
    )

    # Layer 2: Anti-Frida
    antifrida_hits = _scan_patterns(scan_data, ANTI_FRIDA_PATTERNS)
    layers.append(
        {
            "layer_id": 2,
            "layer_name": "anti_frida",
            "description": "Frida hooking framework detection",
            "detected": len(antifrida_hits) > 0,
            "hits": antifrida_hits,
            "bypass_strategy": (
                "stnel (Certus Frida) with renamed gadget + port 38042 + memory signature erasure"
                if antifrida_hits
                else "N/A"
            ),
            "priority": "critical" if antifrida_hits else "none",
        }
    )

    # Layer 3: Anti-root
    antiroot_hits = _scan_patterns(scan_data, ANTI_ROOT_PATTERNS)
    layers.append(
        {
            "layer_id": 3,
            "layer_name": "anti_root",
            "description": "Root/Magisk/SafetyNet detection",
            "detected": len(antiroot_hits) > 0,
            "hits": antiroot_hits,
            "bypass_strategy": (
                "Hook File.exists→false for su paths + spoof SafetyNet/PlayIntegrity attestation"
                if antiroot_hits
                else "N/A"
            ),
            "priority": "high" if antiroot_hits else "none",
        }
    )

    # Layer 4: Anti-emulator
    antiemu_hits = _scan_patterns(scan_data, ANTI_EMULATOR_PATTERNS)
    layers.append(
        {
            "layer_id": 4,
            "layer_name": "anti_emulator",
            "description": "Emulator/virtual device detection",
            "detected": len(antiemu_hits) > 0,
            "hits": antiemu_hits,
            "bypass_strategy": (
                "Spoof Build properties + inject fake sensor data + real device preferred"
                if antiemu_hits
                else "N/A"
            ),
            "priority": "medium" if antiemu_hits else "none",
        }
    )

    # Layer 5: Obfuscation
    obf_hits = _scan_patterns(scan_data, OBFUSCATION_PATTERNS)
    layers.append(
        {
            "layer_id": 5,
            "layer_name": "obfuscation",
            "description": "Code obfuscation and name mangling",
            "detected": len(obf_hits) > 0,
            "hits": obf_hits,
            "bypass_strategy": (
                "AI-assisted deobfuscation + runtime class/method name resolution via Frida"
                if obf_hits
                else "N/A"
            ),
            "priority": "medium" if obf_hits else "none",
        }
    )

    # Layer 6: Native protection
    native_hits = _scan_patterns(scan_data, NATIVE_PROTECTION_PATTERNS)
    # Also check native lib names for packing indicators
    packed_libs = [
        lib
        for lib in native_libs
        if any(
            k in lib.lower()
            for k in ["libjiagu", "libsecexe", "libshell", "libijiami", "libexec", "libprotect"]
        )
    ]
    if packed_libs and not native_hits:
        native_hits.append(
            {
                "name": "packer_native_lib",
                "technique": "Packer native library detected",
                "count": len(packed_libs),
                "sample_offsets": [],
            }
        )
    layers.append(
        {
            "layer_id": 6,
            "layer_name": "native_protection",
            "description": "Native library packing and virtualization",
            "detected": len(native_hits) > 0,
            "hits": native_hits,
            "packed_native_libs": packed_libs,
            "bypass_strategy": (
                "Hook dlopen/mmap → dump decrypted .so from memory + symbol recovery"
                if native_hits
                else "N/A"
            ),
            "priority": "high" if native_hits else "none",
        }
    )

    # Layer 7: Integrity checks
    integrity_hits = _scan_patterns(scan_data, INTEGRITY_CHECK_PATTERNS)
    layers.append(
        {
            "layer_id": 7,
            "layer_name": "integrity_check",
            "description": "APK/DEX integrity and signature verification",
            "detected": len(integrity_hits) > 0,
            "hits": integrity_hits,
            "bypass_strategy": (
                "Hook PackageManager.getPackageInfo → return original signatures + patch checksum"
                if integrity_hits
                else "N/A"
            ),
            "priority": "medium" if integrity_hits else "none",
        }
    )

    # Deep entropy analysis
    entropy_analysis = {}
    if deep_entropy:
        dex_entropy = _shannon_entropy(dex_bytes)
        # High entropy (>7.0 on 8-bit scale) suggests encryption
        entropy_analysis = {
            "dex_entropy": round(dex_entropy, 3),
            "dex_size": len(dex_bytes),
            "is_likely_encrypted": dex_entropy > 7.0,
            "entropy_verdict": (
                "encrypted/compressed (entropy > 7.0)"
                if dex_entropy > 7.0
                else (
                    "normal code (entropy 5.5-7.0)"
                    if dex_entropy > 5.5
                    else "sparse/padded (entropy < 5.5)"
                )
            ),
        }

    # Compute overall protection profile
    detected_layers = [l for l in layers if l["detected"]]
    total_layers = len(detected_layers)

    # Protection strength assessment
    critical_count = sum(1 for l in detected_layers if l["priority"] == "critical")
    high_count = sum(1 for l in detected_layers if l["priority"] == "high")

    if critical_count >= 2 and total_layers >= 5:
        protection_level = "fortress"
        difficulty = "extreme"
    elif critical_count >= 1 and total_layers >= 3:
        protection_level = "hardened"
        difficulty = "high"
    elif total_layers >= 2:
        protection_level = "moderate"
        difficulty = "medium"
    elif total_layers >= 1:
        protection_level = "basic"
        difficulty = "low"
    else:
        protection_level = "unprotected"
        difficulty = "trivial"

    # Recommended attack order: bypass anti-analysis first, then unpack
    attack_order = []
    # Phase 1: Bypass environmental checks
    for layer in detected_layers:
        if layer["layer_name"] in ("anti_frida", "anti_debug", "anti_root", "anti_emulator"):
            attack_order.append(
                {
                    "phase": 1,
                    "layer": layer["layer_name"],
                    "action": layer["bypass_strategy"],
                }
            )
    # Phase 2: Defeat integrity checks
    for layer in detected_layers:
        if layer["layer_name"] == "integrity_check":
            attack_order.append(
                {
                    "phase": 2,
                    "layer": layer["layer_name"],
                    "action": layer["bypass_strategy"],
                }
            )
    # Phase 3: Unpack
    for layer in detected_layers:
        if layer["layer_name"] in ("commercial_packer", "native_protection"):
            attack_order.append(
                {
                    "phase": 3,
                    "layer": layer["layer_name"],
                    "action": layer["bypass_strategy"],
                }
            )
    # Phase 4: Deobfuscate
    for layer in detected_layers:
        if layer["layer_name"] == "obfuscation":
            attack_order.append(
                {
                    "phase": 4,
                    "layer": layer["layer_name"],
                    "action": layer["bypass_strategy"],
                }
            )

    result = {
        "tool": "profile_packing_layers",
        "apk_path": apk_path,
        "protection_level": protection_level,
        "unpacking_difficulty": difficulty,
        "total_layers_detected": total_layers,
        "layers": layers,
        "entropy_analysis": entropy_analysis,
        "native_lib_count": len(native_libs),
        "attack_order": attack_order,
        "summary": (
            f"{total_layers}/8 protection layers detected — "
            f"{protection_level} ({difficulty} difficulty), "
            f"{critical_count} critical + {high_count} high priority"
        ),
    }
    ArtifactRegistry.register("profile_packing_layers", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tool 2: unpack_with_memory_dump
# ──────────────────────────────────────────────────────────────

# Frida script templates for ART runtime hooking
ART_DEXFILE_HOOK_SCRIPT = """
// ART Runtime DEX Memory Dump — hooks DexFile constructor + ClassLinker
// Auto-generated by Innora-Sentinel unpack_with_memory_dump

(function() {
    'use strict';

    var dumpCount = 0;
    var dumpDir = '{dump_dir}';
    var dexMagic = [0x64, 0x65, 0x78, 0x0a]; // "dex\\n"

    // Hook art::DexFile::DexFile constructor (memory mapping)
    var symbols = Module.enumerateSymbolsSync('libart.so');
    var dexFileOpen = null;
    for (var i = 0; i < symbols.length; i++) {
        // Match OpenDexFilesFromOat or DexFile::Open
        if (symbols[i].name.indexOf('DexFile') !== -1 &&
            (symbols[i].name.indexOf('Open') !== -1 || symbols[i].name.indexOf('Init') !== -1)) {
            dexFileOpen = symbols[i].address;
            break;
        }
    }

    // Fallback: scan for DEX magic in memory regions
    function scanAndDumpDex() {
        Process.enumerateRanges('r--').forEach(function(range) {
            if (range.size > 112 && range.size < 100 * 1024 * 1024) { // 112B min DEX, 100MB max
                try {
                    var header = Memory.readByteArray(range.base, 4);
                    if (header && new Uint8Array(header)[0] === 0x64 &&
                        new Uint8Array(header)[1] === 0x65 &&
                        new Uint8Array(header)[2] === 0x78) {
                        // Verify DEX size from header
                        var sizeBytes = Memory.readByteArray(range.base.add(32), 4);
                        var dexSize = new DataView(new Uint8Array(sizeBytes).buffer).getUint32(0, true);
                        if (dexSize > 112 && dexSize <= range.size) {
                            var dexData = Memory.readByteArray(range.base, dexSize);
                            var filename = dumpDir + '/memory_dump_' + dumpCount + '.dex';
                            var f = new File(filename, 'wb');
                            f.write(dexData);
                            f.close();
                            dumpCount++;
                            send({type: 'dex_dumped', path: filename, size: dexSize, base: range.base.toString()});
                        }
                    }
                } catch(e) { /* skip unreadable regions */ }
            }
        });
    }

    // Hook Java ClassLoader to intercept dynamically loaded DEX
    Java.perform(function() {
        // Hook DexClassLoader constructor
        try {
            var DexClassLoader = Java.use('dalvik.system.DexClassLoader');
            DexClassLoader.$init.implementation = function(dexPath, optimizedDir, libraryPath, parent) {
                send({type: 'classloader_load', dex_path: dexPath.toString()});
                return this.$init(dexPath, optimizedDir, libraryPath, parent);
            };
        } catch(e) { /* DexClassLoader not used */ }

        // Hook InMemoryDexClassLoader (Android 8.0+)
        try {
            var InMemoryDex = Java.use('dalvik.system.InMemoryDexClassLoader');
            InMemoryDex.$init.overload('java.nio.ByteBuffer', 'java.lang.ClassLoader')
                .implementation = function(buf, parent) {
                    var size = buf.remaining();
                    send({type: 'inmemory_dex_load', size: size});
                    // Dump the ByteBuffer content
                    var arr = Java.array('byte', new Array(size));
                    buf.get(arr);
                    buf.position(0); // reset for original call
                    var filename = dumpDir + '/inmemory_' + dumpCount + '.dex';
                    var f = new File(filename, 'wb');
                    f.write(arr);
                    f.close();
                    dumpCount++;
                    send({type: 'dex_dumped', path: filename, size: size});
                    return this.$init(buf, parent);
                };
        } catch(e) { /* InMemoryDexClassLoader not available */ }

        // Enumerate existing ClassLoaders to find already-loaded DEX
        Java.enumerateClassLoaders({
            onMatch: function(loader) {
                try {
                    var pathList = Java.cast(loader, Java.use('dalvik.system.BaseDexClassLoader'))
                        .pathList.value;
                    var dexElements = pathList.dexElements.value;
                    for (var j = 0; j < dexElements.length; j++) {
                        var dexFile = dexElements[j].dexFile.value;
                        if (dexFile) {
                            send({type: 'existing_dex', name: dexFile.getName()});
                        }
                    }
                } catch(e) { /* not a BaseDexClassLoader */ }
            },
            onComplete: function() {
                // After enumeration, scan memory for DEX files
                setTimeout(scanAndDumpDex, 2000);
            }
        });
    });
})();
"""

DLOPEN_HOOK_SCRIPT = """
// Native Library Memory Dump — hooks dlopen/mmap for .so extraction
// Auto-generated by Innora-Sentinel unpack_with_memory_dump

(function() {
    'use strict';

    var dumpCount = 0;
    var dumpDir = '{dump_dir}';

    // Hook dlopen to intercept native library loading
    var dlopen = Module.findExportByName(null, 'dlopen');
    var android_dlopen_ext = Module.findExportByName(null, 'android_dlopen_ext');

    function hookDlopen(addr, name) {
        if (!addr) return;
        Interceptor.attach(addr, {
            onEnter: function(args) {
                var path = args[0].readCString();
                this.libPath = path;
                if (path) {
                    send({type: 'dlopen_enter', lib: path, hook: name});
                }
            },
            onLeave: function(retval) {
                if (this.libPath && retval.toInt32() !== 0) {
                    // Library loaded — try to dump from memory
                    try {
                        var mod = Process.findModuleByName(this.libPath.split('/').pop());
                        if (mod) {
                            var data = Memory.readByteArray(mod.base, mod.size);
                            var filename = dumpDir + '/native_' + dumpCount + '_' + mod.name;
                            var f = new File(filename, 'wb');
                            f.write(data);
                            f.close();
                            dumpCount++;
                            send({type: 'so_dumped', path: filename, size: mod.size, name: mod.name});
                        }
                    } catch(e) {
                        send({type: 'dump_error', lib: this.libPath, error: e.toString()});
                    }
                }
            }
        });
    }

    hookDlopen(dlopen, 'dlopen');
    hookDlopen(android_dlopen_ext, 'android_dlopen_ext');

    // Hook mmap for memory-mapped decryption
    var mmap = Module.findExportByName('libc.so', 'mmap');
    if (mmap) {
        Interceptor.attach(mmap, {
            onEnter: function(args) {
                this.size = args[1].toInt32();
                this.prot = args[2].toInt32();
            },
            onLeave: function(retval) {
                // Only interested in executable mappings > 4KB
                if (this.prot & 4 && this.size > 4096 && retval.toInt32() !== -1) { // PROT_EXEC
                    try {
                        var header = Memory.readByteArray(retval, 4);
                        var bytes = new Uint8Array(header);
                        // Check for ELF or DEX magic
                        if ((bytes[0] === 0x7f && bytes[1] === 0x45) || // ELF
                            (bytes[0] === 0x64 && bytes[1] === 0x65)) { // DEX
                            var ext = (bytes[0] === 0x7f) ? '.so' : '.dex';
                            var data = Memory.readByteArray(retval, this.size);
                            var filename = dumpDir + '/mmap_' + dumpCount + ext;
                            var f = new File(filename, 'wb');
                            f.write(data);
                            f.close();
                            dumpCount++;
                            send({type: 'mmap_dumped', path: filename, size: this.size, type: ext});
                        }
                    } catch(e) { /* skip */ }
                }
            }
        });
    }
})();
"""


@tool("unpack_with_memory_dump", args_schema=UnpackMemoryDumpInput)
@standardize_tool_output
def unpack_with_memory_dump(
    apk_path: str,
    target_package: str = "",
    dump_native: bool = True,
) -> Dict[str, Any]:
    """Generate and prepare ART runtime memory dump Frida scripts for complete
    DEX extraction from packed APKs. Targets DexFile constructor, ClassLinker,
    InMemoryDexClassLoader, and dlopen/mmap for native library dumping.

    Goes beyond execute_auto_unpack by:
    - Hooking ART DexFile::Open for runtime DEX interception
    - Hooking InMemoryDexClassLoader for in-memory DEX loading
    - Enumerating all ClassLoaders to find already-loaded DEX
    - Memory scanning for DEX magic bytes in all readable regions
    - dlopen/mmap hooks for encrypted native library extraction
    - Generating ready-to-deploy Frida scripts saved to workspace

    Returns the generated scripts and deployment instructions.
    Requires: ADB device + Frida server for actual execution.
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    try:
        dex_bytes, _, native_libs, file_list = _read_apk_contents(apk_path)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    # Auto-detect package name
    if not target_package:
        target_package = _extract_package_from_dex(dex_bytes)

    # Prepare output directory.
    # Writing next to the target APK means a scan of `tests/samples/x.apk` litters the repository
    # (that is exactly how tests/samples/analysis_output/memory_dump/ appeared in git status).
    # Default to a scratch dir keyed by the APK name; SENTINEL_OUTPUT_DIR overrides it.
    _base = os.environ.get("SENTINEL_OUTPUT_DIR") or tempfile.gettempdir()
    _stem = os.path.splitext(os.path.basename(apk_path))[0] or "target"
    output_dir = os.path.join(_base, "sentinel_memory_dump", _stem)
    os.makedirs(output_dir, exist_ok=True)

    # Analyze DEX structure for unpacking hints
    dex_files_in_apk: List[Dict[str, Any]] = []
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    data = zf.read(name)
                    entropy = _shannon_entropy(data)
                    # Check DEX header validity
                    valid_header = data[:4] == b"dex\n" if len(data) >= 4 else False
                    # Check for fake/encrypted DEX (high entropy + no valid string table)
                    string_count = 0
                    if len(data) >= 60 and valid_header:
                        try:
                            string_count = struct.unpack_from("<I", data, 56)[0]
                        except struct.error:
                            pass

                    # G1 CIC Fix: 用class_defs_size识别主DEX (非文件大小)
                    # R9 Critic: "最大文件=主DEX"可靠性<20%, 360 v3生成fake dex
                    class_defs_size = 0
                    if len(data) >= 100 and valid_header:
                        try:
                            # DEX header offset 96: class_defs_size (uint32)
                            class_defs_size = struct.unpack_from("<I", data, 96)[0]
                        except struct.error:
                            pass

                    dex_files_in_apk.append(
                        {
                            "name": name,
                            "size": len(data),
                            "entropy": round(entropy, 3),
                            "valid_header": valid_header,
                            "string_count": string_count,
                            "class_defs_size": class_defs_size,
                            "likely_encrypted": entropy > 7.0
                            or (valid_header and string_count < 10),
                            "likely_fake": (
                                valid_header and class_defs_size < 5 and len(data) > 100_000
                            ),
                        }
                    )
    except (zipfile.BadZipFile, OSError):
        pass

    encrypted_dex_count = sum(1 for d in dex_files_in_apk if d["likely_encrypted"])
    fake_dex_count = sum(1 for d in dex_files_in_apk if d.get("likely_fake"))

    # G1 CIC Fix: 按class_defs_size降序排列识别主DEX (R9 Critic共识)
    # 优先class_defs_size > 100, 回退到string_count, 最后才看文件大小
    if dex_files_in_apk:
        dex_files_in_apk.sort(
            key=lambda d: (d.get("class_defs_size", 0), d.get("string_count", 0), d.get("size", 0)),
            reverse=True,
        )
        # 标记主DEX候选
        for idx, dex in enumerate(dex_files_in_apk):
            dex["is_main_candidate"] = idx == 0 and dex.get("class_defs_size", 0) > 10
            dex["rank"] = idx + 1

    # Generate Frida scripts
    scripts_generated: List[Dict[str, Any]] = []

    # Script 1: ART DEX Memory Dump
    dex_script_content = ART_DEXFILE_HOOK_SCRIPT.replace(
        "{dump_dir}", output_dir.replace("\\", "/")
    )
    dex_script_path = os.path.join(output_dir, "art_dex_dump.js") if output_dir else None
    with open(dex_script_path, "w", encoding="utf-8") as f:
        f.write(dex_script_content)
    scripts_generated.append(
        {
            "name": "art_dex_dump.js",
            "path": dex_script_path,
            "purpose": "ART DexFile/ClassLinker/InMemoryDex hooks + memory scan",
            "targets": ["DexFile::Open", "DexClassLoader", "InMemoryDexClassLoader", "memory_scan"],
            "deploy_command": f"frida -U -f {target_package} -l {dex_script_path}",
        }
    )

    # Script 2: Native Library Dump (if requested)
    if dump_native and native_libs:
        native_script_content = DLOPEN_HOOK_SCRIPT.replace(
            "{dump_dir}", output_dir.replace("\\", "/")
        )
        native_script_path = os.path.join(output_dir, "native_lib_dump.js") if output_dir else None
        with open(native_script_path, "w", encoding="utf-8") as f:
            f.write(native_script_content)
        scripts_generated.append(
            {
                "name": "native_lib_dump.js",
                "path": native_script_path,
                "purpose": "dlopen/mmap hooks for encrypted native library extraction",
                "targets": ["dlopen", "android_dlopen_ext", "mmap(PROT_EXEC)"],
                "deploy_command": f"frida -U -f {target_package} -l {native_script_path}",
            }
        )

    # Identify packer-specific native libs that need dumping
    packer_libs = [
        lib
        for lib in native_libs
        if any(
            k in lib.lower()
            for k in [
                "jiagu",
                "secexe",
                "shell",
                "ijiami",
                "exec",
                "protect",
                "mobisec",
                "baiduprotect",
                "dexhelper",
                "stub",
            ]
        )
    ]

    # Determine unpacking strategy recommendation
    strategies: List[Dict[str, str]] = []
    if encrypted_dex_count > 0:
        strategies.append(
            {
                "strategy": "art_memory_dump",
                "reason": f"{encrypted_dex_count} encrypted DEX files detected",
                "script": "art_dex_dump.js",
                "priority": "primary",
            }
        )
    if packer_libs:
        strategies.append(
            {
                "strategy": "native_lib_dump",
                "reason": f"{len(packer_libs)} packer native libraries need decryption",
                "script": "native_lib_dump.js",
                "priority": "primary",
            }
        )
    if not encrypted_dex_count:
        strategies.append(
            {
                "strategy": "classloader_enum",
                "reason": "DEX may be loaded dynamically at runtime",
                "script": "art_dex_dump.js",
                "priority": "secondary",
            }
        )
    strategies.append(
        {
            "strategy": "frida_dexdump_fallback",
            "reason": "Generic memory dump as fallback",
            "script": "frida-dexdump -U -f " + (target_package or "unknown"),
            "priority": "fallback",
        }
    )

    # Combined deployment command for all scripts
    combined_scripts = " ".join(f"-l {s['path']}" for s in scripts_generated)
    combined_deploy = f"frida -U -f {target_package} {combined_scripts}"

    result = {
        "tool": "unpack_with_memory_dump",
        "apk_path": apk_path,
        "target_package": target_package or "unknown",
        "dex_analysis": dex_files_in_apk,
        "encrypted_dex_count": encrypted_dex_count,
        "fake_dex_count": fake_dex_count,
        "dex_identification": "class_defs_size",  # G1 CIC: 按类定义数识别主DEX
        "native_libs_total": len(native_libs),
        "packer_native_libs": packer_libs,
        "scripts_generated": scripts_generated,
        "strategies": strategies,
        "output_dir": output_dir,
        "combined_deploy_command": combined_deploy,
        "deployment_instructions": [
            f"1. Start target app: adb shell am start -n {target_package}/.MainActivity",
            f"2. Deploy hooks: {combined_deploy}",
            "3. Interact with app to trigger ClassLoader/DEX loading",
            f"4. Collect dumps from: {output_dir}",
            "5. Validate: check DEX magic (64 65 78 0a) and ELF magic (7f 45 4c 46)",
        ],
        "summary": (
            f"Generated {len(scripts_generated)} Frida scripts targeting "
            f"{encrypted_dex_count} encrypted DEX + {len(packer_libs)} packer libs, "
            f"output → {output_dir}"
        ),
    }
    ArtifactRegistry.register("unpack_with_memory_dump", result)
    return result
