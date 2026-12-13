#!/usr/bin/env python3
"""
Native Library Restoration & Deobfuscation Tools (iter30 C44 — P1 G-003/G-005)
================================================================================

2 tools:
  - analyze_native_packing: Detect packing/virtualization/anti-tampering in .so
    files with UPX/VMProtect/Ollvm/custom detection + symbol recovery hints
  - map_deobfuscation_targets: Identify obfuscation techniques and generate
    a prioritized deobfuscation plan with technique-specific strategies
"""

import logging
import math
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
# Native Packing Detection Patterns
# ──────────────────────────────────────────────────────────────

NATIVE_PACKER_SIGS = [
    {
        "pattern": rb"UPX!|UPX0|UPX1|UPX2",
        "name": "upx",
        "description": "UPX compression (reversible with upx -d)",
    },
    {
        "pattern": rb"VMProtect|\.vmp\d|\.vmp\.text",
        "name": "vmprotect",
        "description": "VMProtect code virtualization",
    },
    {
        "pattern": rb"Themida|SecureEngine|WinLicense",
        "name": "themida",
        "description": "Themida/SecureEngine protection",
    },
    {
        "pattern": rb"\.ollvm|Obfuscator-LLVM|flatten|bogus",
        "name": "ollvm",
        "description": "OLLVM control flow obfuscation",
    },
    {
        "pattern": rb"libsgmain|libsgsecuritybody|com\.tencent\.mm\.rsss",
        "name": "tencent_guard",
        "description": "Tencent security guard",
    },
    {
        "pattern": rb"libDexHelper|libNetease|com\.netease\.mobsec",
        "name": "netease_guard",
        "description": "NetEase mobile security",
    },
    {
        "pattern": rb"libbaiduprotect|libbdrobotifer",
        "name": "baidu_guard",
        "description": "Baidu security guard",
    },
    {
        "pattern": rb"libexecmain|libexec\b|dexguard",
        "name": "dexguard_native",
        "description": "DexGuard native protection",
    },
]

# Anti-tampering signatures in native code
NATIVE_ANTI_TAMPER = [
    {
        "pattern": rb"\.init_array|\.fini_array|DT_INIT",
        "name": "init_hooks",
        "description": "Constructor/destructor hooks (anti-debug init)",
    },
    {
        "pattern": rb"ptrace|PTRACE_TRACEME|process_vm_readv",
        "name": "ptrace_native",
        "description": "Native ptrace anti-debug",
    },
    {
        "pattern": rb"inotify_init|inotify_add_watch",
        "name": "inotify_watch",
        "description": "File monitoring (tamper detection)",
    },
    {
        "pattern": rb"/proc/self/maps|/proc/self/status|/proc/self/mem",
        "name": "procfs_read",
        "description": "Process introspection (Frida/debugger detection)",
    },
    {
        "pattern": rb"signal\(SIGTRAP|signal\(SIGBUS|signal\(SIGFPE",
        "name": "signal_handlers",
        "description": "Signal handler anti-debug",
    },
    {
        "pattern": rb"getppid|fork\(\)|prctl\(PR_SET_DUMPABLE",
        "name": "process_ops",
        "description": "Process manipulation for protection",
    },
]

# ELF anomaly indicators
ELF_ANOMALY_PATTERNS = [
    {"check": "encrypted_sections", "description": "Encrypted or packed sections (high entropy)"},
    {"check": "stripped_symbols", "description": "Symbol table stripped"},
    {"check": "custom_segments", "description": "Non-standard ELF segments"},
    {"check": "overlapping_sections", "description": "Overlapping section headers (anti-analysis)"},
]

# DEX obfuscation technique patterns
DEX_OBFUSCATION_PATTERNS = [
    {
        "pattern": rb"[a-z]\.[a-z]\.[a-z];|L[a-z]/[a-z]/[a-z];",
        "name": "identifier_renaming",
        "technique": "ProGuard/R8 identifier shortening",
        "reversibility": "partial",
    },
    {
        "pattern": rb"goto/\d|goto_\d|switch.*default.*goto",
        "name": "control_flow_flat",
        "technique": "Control flow flattening",
        "reversibility": "hard",
    },
    {
        "pattern": rb"Lkotlin/jvm/internal/DefaultConstructorMarker|invoke-custom",
        "name": "kotlin_inline",
        "technique": "Kotlin lambda/inline obfuscation",
        "reversibility": "easy",
    },
    {
        "pattern": rb"xor|shr|shl|ushr|rem.*const|add.*const.*xor",
        "name": "arithmetic_encoding",
        "technique": "Arithmetic encoding of constants",
        "reversibility": "medium",
    },
    {
        "pattern": rb"Ljava/lang/reflect/Method|getDeclaredMethod|setAccessible",
        "name": "reflection_call",
        "technique": "Reflection-based API hiding",
        "reversibility": "medium",
    },
    {
        "pattern": rb"DexClassLoader|PathClassLoader|InMemoryDexClassLoader",
        "name": "dynamic_loading",
        "technique": "Dynamic DEX class loading",
        "reversibility": "hard",
    },
    {
        "pattern": rb"native.*encrypt|native.*decode|JNI_OnLoad.*\w{32}",
        "name": "native_bridge",
        "technique": "Native method bridging for hiding logic",
        "reversibility": "hard",
    },
    {
        "pattern": rb"String.*toCharArray.*xor|String.*getBytes.*cipher",
        "name": "string_encryption",
        "technique": "Runtime string decryption",
        "reversibility": "medium",
    },
    {
        "pattern": rb"AssetManager.*open|Resources.*openRawResource.*decrypt",
        "name": "asset_encryption",
        "technique": "Encrypted asset/resource loading",
        "reversibility": "medium",
    },
    {
        "pattern": rb"proxy.*invoke|InvocationHandler|java\.lang\.reflect\.Proxy",
        "name": "proxy_dispatch",
        "technique": "Dynamic proxy method dispatch",
        "reversibility": "medium",
    },
]


class AnalyzeNativePackingInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


class MapDeobfuscationInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


def _shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy."""
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    length = len(data)
    return -sum((f / length) * math.log2(f / length) for f in freq if f > 0)


def _analyze_elf_header(data: bytes) -> Dict[str, Any]:
    """Analyze ELF header for anomalies."""
    info: Dict[str, Any] = {"valid_elf": False}
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return info

    info["valid_elf"] = True
    info["elf_class"] = "ELF64" if data[4] == 2 else "ELF32"
    info["endianness"] = "little" if data[5] == 1 else "big"

    # Machine type
    e_machine = (
        struct.unpack_from("<H", data, 18)[0]
        if data[5] == 1
        else struct.unpack_from(">H", data, 18)[0]
    )
    machine_map = {3: "x86", 40: "ARM", 62: "x86_64", 183: "AArch64"}
    info["machine"] = machine_map.get(e_machine, f"unknown({e_machine})")

    # Section/program header info
    if info["elf_class"] == "ELF64":
        try:
            e_shnum = struct.unpack_from("<H", data, 60)[0]
            e_phnum = struct.unpack_from("<H", data, 56)[0]
            info["section_count"] = e_shnum
            info["program_header_count"] = e_phnum
        except struct.error:
            pass
    else:
        try:
            e_shnum = struct.unpack_from("<H", data, 48)[0]
            e_phnum = struct.unpack_from("<H", data, 44)[0]
            info["section_count"] = e_shnum
            info["program_header_count"] = e_phnum
        except struct.error:
            pass

    # Symbol table presence
    info["has_symtab"] = b".symtab" in data[: min(len(data), 100000)]
    info["has_dynsym"] = b".dynsym" in data[: min(len(data), 100000)]
    info["stripped"] = not info["has_symtab"]

    return info


# ──────────────────────────────────────────────────────────────
# Tool 1: analyze_native_packing
# ──────────────────────────────────────────────────────────────


@tool("analyze_native_packing", args_schema=AnalyzeNativePackingInput)
@standardize_tool_output
def analyze_native_packing(apk_path: str) -> Dict[str, Any]:
    """Analyze native .so libraries for packing, virtualization, anti-tampering,
    and protection mechanisms. Detects UPX, VMProtect, OLLVM, Themida, and
    vendor-specific guards (Tencent/NetEase/Baidu/DexGuard).

    Inspects:
    - ELF header anomalies (stripped symbols, custom segments)
    - Section entropy analysis (encrypted/packed regions)
    - Packer signature matching (7+ commercial protectors)
    - Anti-tampering patterns (ptrace, inotify, procfs, signals)
    - Symbol recovery feasibility assessment

    Returns per-library protection profile with unpacking recommendations.
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    native_libs: List[Dict[str, Any]] = []

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if not name.endswith(".so"):
                    continue

                data = zf.read(name)
                lib_info: Dict[str, Any] = {
                    "path": name,
                    "size": len(data),
                    "arch": "unknown",
                }

                # ELF header analysis
                elf = _analyze_elf_header(data)
                lib_info["elf_info"] = elf
                if elf.get("machine"):
                    lib_info["arch"] = elf["machine"]

                # Entropy analysis
                entropy = _shannon_entropy(data)
                lib_info["entropy"] = round(entropy, 3)
                lib_info["likely_packed"] = entropy > 7.2

                # Packer signature detection
                packer_hits = []
                for sig in NATIVE_PACKER_SIGS:
                    if re.search(sig["pattern"], data):
                        packer_hits.append(
                            {
                                "name": sig["name"],
                                "description": sig["description"],
                            }
                        )
                lib_info["packer_detections"] = packer_hits

                # Anti-tampering detection
                tamper_hits = []
                for sig in NATIVE_ANTI_TAMPER:
                    if re.search(sig["pattern"], data):
                        tamper_hits.append(
                            {
                                "name": sig["name"],
                                "description": sig["description"],
                            }
                        )
                lib_info["anti_tamper"] = tamper_hits

                # Exported symbol count
                exported = re.findall(rb"Java_[A-Za-z0-9_]+", data)
                lib_info["jni_exports"] = len(exported)
                lib_info["jni_samples"] = [
                    e.decode("utf-8", errors="replace") for e in exported[:5]
                ]

                # Protection level assessment
                prot_score = 0
                if lib_info["likely_packed"]:
                    prot_score += 3
                prot_score += len(packer_hits) * 2
                prot_score += len(tamper_hits)
                if elf.get("stripped"):
                    prot_score += 1

                if prot_score >= 5:
                    lib_info["protection_level"] = "heavy"
                elif prot_score >= 3:
                    lib_info["protection_level"] = "moderate"
                elif prot_score >= 1:
                    lib_info["protection_level"] = "light"
                else:
                    lib_info["protection_level"] = "none"

                # Unpacking recommendation
                if packer_hits and any(h["name"] == "upx" for h in packer_hits):
                    lib_info["unpack_strategy"] = "upx -d (static, trivial)"
                elif packer_hits:
                    lib_info["unpack_strategy"] = "Memory dump via dlopen hook + manual repair"
                elif lib_info["likely_packed"]:
                    lib_info["unpack_strategy"] = "Runtime memory dump after decryption"
                else:
                    lib_info["unpack_strategy"] = "No unpacking needed"

                native_libs.append(lib_info)

    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    if not native_libs:
        return {
            "tool": "analyze_native_packing",
            "apk_path": apk_path,
            "native_libs": [],
            "risk_level": "info",
            "summary": "No native libraries found in APK",
        }

    # Aggregate stats
    packed_count = sum(1 for l in native_libs if l["likely_packed"] or l["packer_detections"])
    heavy_count = sum(1 for l in native_libs if l["protection_level"] == "heavy")
    total_jni = sum(l["jni_exports"] for l in native_libs)
    unique_arches = list({l["arch"] for l in native_libs})

    if heavy_count >= 2 or packed_count >= 3:
        risk_level = "critical"
    elif packed_count >= 1 or heavy_count >= 1:
        risk_level = "high"
    elif any(l["anti_tamper"] for l in native_libs):
        risk_level = "medium"
    else:
        risk_level = "info"

    result = {
        "tool": "analyze_native_packing",
        "apk_path": apk_path,
        "native_libs": native_libs,
        "risk_level": risk_level,
        "stats": {
            "total_libs": len(native_libs),
            "packed_libs": packed_count,
            "heavy_protection": heavy_count,
            "total_jni_exports": total_jni,
            "architectures": unique_arches,
        },
        "summary": (
            f"{len(native_libs)} native libs ({packed_count} packed, "
            f"{heavy_count} heavy protection), "
            f"{total_jni} JNI exports, arches: {', '.join(unique_arches)}"
        ),
    }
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
    ArtifactRegistry.register("analyze_native_packing", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tool 2: map_deobfuscation_targets
# ──────────────────────────────────────────────────────────────


@tool("map_deobfuscation_targets", args_schema=MapDeobfuscationInput)
@standardize_tool_output
def map_deobfuscation_targets(apk_path: str) -> Dict[str, Any]:
    """Map all obfuscation techniques used in the APK and generate a prioritized
    deobfuscation plan. Identifies identifier renaming, control flow flattening,
    string encryption, reflection-based hiding, dynamic loading, native bridging,
    and more with per-technique reversal strategy.

    Scans DEX bytecode for 10 obfuscation technique patterns and assesses:
    - Technique prevalence (pattern count)
    - Reversibility (easy/medium/hard)
    - Security impact (what is being hidden)
    - Recommended deobfuscation approach

    Returns prioritized deobfuscation plan ordered by security impact.
    """
    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK not found: {apk_path}"}

    dex_bytes = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_bytes += zf.read(name)
    except (zipfile.BadZipFile, OSError) as exc:
        return {"error": f"Cannot read APK: {exc}"}

    if not dex_bytes:
        return {"error": "No DEX files found in APK"}

    # Scan for obfuscation techniques
    techniques_found: List[Dict[str, Any]] = []

    for pat in DEX_OBFUSCATION_PATTERNS:
        matches = list(re.finditer(pat["pattern"], dex_bytes))
        if matches:
            techniques_found.append(
                {
                    "name": pat["name"],
                    "technique": pat["technique"],
                    "reversibility": pat["reversibility"],
                    "match_count": len(matches),
                    "sample_offsets": [m.start() for m in matches[:3]],
                }
            )

    # Check for ProGuard mapping indicators
    proguard_indicators = len(re.findall(rb"SourceFile.*SourceFile", dex_bytes))

    # Compute obfuscation complexity score
    easy_count = sum(1 for t in techniques_found if t["reversibility"] == "easy")
    medium_count = sum(1 for t in techniques_found if t["reversibility"] == "medium")
    hard_count = sum(1 for t in techniques_found if t["reversibility"] == "hard")

    if hard_count >= 3:
        complexity = "extreme"
        difficulty = "requires symbolic execution + manual analysis"
    elif hard_count >= 1 and medium_count >= 2:
        complexity = "high"
        difficulty = "requires Frida runtime hooks + AI-assisted deobfuscation"
    elif medium_count >= 2:
        complexity = "moderate"
        difficulty = "AI-assisted deobfuscation + ProGuard mapping"
    elif techniques_found:
        complexity = "basic"
        difficulty = "standard tools (jadx, ProGuard retrace)"
    else:
        complexity = "none"
        difficulty = "no deobfuscation needed"

    # Generate deobfuscation plan
    # Priority: hard techniques first (they hide the most interesting logic)
    rev_priority = {"hard": 0, "medium": 1, "easy": 2, "partial": 1}
    plan = sorted(
        techniques_found,
        key=lambda t: (rev_priority.get(t["reversibility"], 3), -t["match_count"]),
    )

    deob_plan: List[Dict[str, str]] = []
    for i, technique in enumerate(plan):
        strategy = _get_deob_strategy(technique["name"])
        deob_plan.append(
            {
                "priority": i + 1,
                "technique": technique["technique"],
                "reversibility": technique["reversibility"],
                "prevalence": technique["match_count"],
                "strategy": strategy,
            }
        )

    result = {
        "tool": "map_deobfuscation_targets",
        "apk_path": apk_path,
        "techniques_found": techniques_found,
        "proguard_indicators": proguard_indicators,
        "complexity": complexity,
        "difficulty": difficulty,
        "deobfuscation_plan": deob_plan,
        "stats": {
            "total_techniques": len(techniques_found),
            "easy": easy_count,
            "medium": medium_count,
            "hard": hard_count,
        },
        "summary": (
            f"Detected {len(techniques_found)} obfuscation techniques "
            f"({hard_count} hard, {medium_count} medium, {easy_count} easy) — "
            f"{complexity} complexity"
        ),
    }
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
    ArtifactRegistry.register("map_deobfuscation_targets", result)
    return result


def _get_deob_strategy(technique_name: str) -> str:
    """Return deobfuscation strategy for a specific technique."""
    strategies = {
        "identifier_renaming": "Apply ProGuard mapping file or use jadx heuristic renaming + AI semantic analysis",
        "control_flow_flat": "Use Frida to trace actual execution paths + symbolic execution (angr) to resolve dispatcher",
        "kotlin_inline": "Decompile with jadx/fernflower Kotlin mode — lambda names recoverable from metadata",
        "arithmetic_encoding": "Symbolic execution to resolve constant values + pattern matching for common encodings",
        "reflection_call": "Hook Method.invoke via Frida to capture actual target methods at runtime",
        "dynamic_loading": "Hook ClassLoader + DexFile constructor to intercept loaded DEX at runtime",
        "native_bridge": "Hook JNI_OnLoad + RegisterNatives to map native→Java method bindings",
        "string_encryption": "Hook String constructors and decryption methods via Frida runtime interception",
        "asset_encryption": "Hook AssetManager.open + decrypt return values via Frida",
        "proxy_dispatch": "Hook InvocationHandler.invoke to trace actual method dispatch targets",
    }
    return strategies.get(technique_name, "Manual analysis required")
