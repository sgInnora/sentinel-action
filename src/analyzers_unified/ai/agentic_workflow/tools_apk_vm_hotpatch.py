#!/usr/bin/env python3
"""
字节码VM引擎检测 + 热修复框架检测 (Alipay APK分析系列 P0)
==========================================================

2 tools:
  - detect_bytecode_vm_engine:   检测自定义字节码虚拟机（AVMP/DexProtect/Bangcle VM/
                                 SecShell-VM/VMP等）
  - detect_hotpatch_framework:   静态检测热修复框架（Tinker/Robust/Sophix/PatchProxy/
                                 AndFix/Amigo/Nuwa）含混淆对抗
"""

import logging
import os
import re
import struct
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

    def tool(name: str = "", **kwargs: Any):  # type -> Any: ignore[misc]
        def _wrap(fn: Any) -> Any:
            fn.tool_name = name
            return fn

        return _wrap


# ──────────────────────────────────────────────────────────────
# Shared helpers
# ──────────────────────────────────────────────────────────────

ELF_MAGIC = b"\x7fELF"


def _extract_strings(data: bytes, min_len: int = 4, max_count: int = 50000) -> List[str]:
    """Extract printable ASCII strings from binary data."""
    results: List[str] = []
    current: List[int] = []
    for b in data:
        if 0x20 <= b < 0x7F:
            current.append(b)
        else:
            if len(current) >= min_len:
                results.append(bytes(current).decode("ascii", errors="replace"))
                if len(results) >= max_count:
                    break
            current = []
    if len(current) >= min_len and len(results) < max_count:
        results.append(bytes(current).decode("ascii", errors="replace"))
    return results


def _scan_dex_bytes(data: bytes, patterns: List[bytes]) -> Dict[bytes, int]:
    """Count occurrences of byte patterns in DEX data."""
    counts: Dict[bytes, int] = {}
    for pat in patterns:
        c = 0
        start = 0
        while True:
            idx = data.find(pat, start)
            if idx == -1:
                break
            c += 1
            start = idx + 1
            if c >= 500:
                break
        if c > 0:
            counts[pat] = c
    return counts


# ──────────────────────────────────────────────────────────────
# Tool 1: detect_bytecode_vm_engine
# ──────────────────────────────────────────────────────────────


class DetectBytecodeVmInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


# VM engine detection patterns
_VM_SO_PATTERNS = {
    # AVMP (Alipay)
    "avmp": {
        "names": [
            b"avmp",
            b"AVMP",
            b"LiteVM",
            b"litevm",
            b"vm_create",
            b"vm_invoke",
            b"vm_destroy",
        ],
        "framework": "AVMP",
    },
    # Generic VM interpreter
    "interpreter": {
        "names": [
            b"bytecode",
            b"opcode",
            b"dispatch_table",
            b"handler_table",
            b"pc_register",
            b"instruction_fetch",
            b"vm_execute",
        ],
        "framework": "Generic VM",
    },
    # VMProtect / VMP
    "vmp": {
        "names": [b"VMProtect", b"vmprotect", b"VMP_INIT", b"code_virtualization"],
        "framework": "VMProtect",
    },
    # DexProtect
    "dexprotect": {"names": [b"dexprotect", b"DexProtect"], "framework": "DexProtect"},
    # Bangcle / SecNeo
    "bangcle": {"names": [b"bangcle", b"Bangcle", b"secneo", b"SecNeo"], "framework": "Bangcle"},
    # iJiami
    "ijiami": {"names": [b"ijiami", b"iJiami"], "framework": "iJiami"},
    # SecShell
    "secshell": {"names": [b"SecShell", b"secshell", b"SecShell-VM"], "framework": "SecShell"},
    # Embedded Lua VM — script engine = dynamic code execution attack surface (CWE-94)
    "lua": {
        "names": [
            b"lua_pcall",
            b"luaL_loadbuffer",
            b"luaL_loadstring",
            b"luaL_newstate",
            b"luaL_openlibs",
            b"lua_setglobal",
            b"lua_getglobal",
            b"luaL_dostring",
            b"luaL_dofile",
            b"\x1bLua",  # LUA_SIGNATURE: precompiled Lua bytecode magic
            b"xlua",
            b"tolua",
            b"slua",
            b"NLua",
        ],
        "framework": "Lua VM",
        "cwe": "CWE-94",
        "script_engine": True,
    },
}

# DEX-level VM patterns (class/method names as UTF-8)
_VM_DEX_PATTERNS = [
    b"Lcom/alibaba/wireless/security/mainplugin/a/a;",  # AVMP obfuscated
    b"LiteVM",
    b"AVMP",
    b"VMInterpreter",
    b"BytecodeRunner",
    b"CodeVirtualizer",
    b"VirtualMachine",
    b"doCommandNative",
    b"vm_create",
    b"vm_invoke",
    b"vm_destroy",
    b"vmIdObj",
    b"Interpreter",
    b"opcodeHandler",
]


@tool("detect_bytecode_vm_engine", args_schema=DetectBytecodeVmInput)
@standardize_tool_output
def detect_bytecode_vm_engine(apk_path: str) -> Dict[str, Any]:
    """检测自定义字节码虚拟机引擎：识别AVMP、DexProtect VM、VMProtect、Bangcle VM、
    SecShell-VM等字节码保护技术。扫描Native库导出符号和DEX字节码中的VM解释器模式。"""

    result: Dict[str, Any] = {
        "apk_path": apk_path,
        "vm_engines_detected": [],
        "interpreter_indicators": [],
        "jni_vm_methods": [],
        "dex_vm_references": [],
        "embedded_script_engines": [],  # CWE-94: Lua/script VM = dynamic code execution surface
        "total_vm_indicators": 0,
        "risk_level": "none",
        "vm_version": None,
        "backend_status": "static",  # static APK zip/string scan (P2-3 tri-state)
    }

    if not os.path.isfile(apk_path):
        result["error"] = f"File not found: {apk_path}"
        ArtifactRegistry.register("detect_bytecode_vm_engine", result)
        return result

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entries = zf.namelist()

            # ── Part A: Scan .so files for VM engine strings ──
            so_files = [e for e in entries if e.startswith("lib/") and e.endswith(".so")]
            engines_found: Dict[str, Dict[str, Any]] = {}

            for so_path in so_files:
                try:
                    so_data = zf.read(so_path)
                except Exception:
                    continue

                # Only scan actual ELF files (skip packed SO)
                scan_data = so_data[: 2 * 1024 * 1024]
                so_strings = _extract_strings(scan_data, min_len=4, max_count=30000)
                so_str_lower = " ".join(so_strings).lower()

                for cat_key, cat_info in _VM_SO_PATTERNS.items():
                    for pat in cat_info["names"]:
                        pat_str = pat.decode("ascii", errors="replace")
                        if pat_str.lower() in so_str_lower:
                            fw_name = cat_info["framework"]
                            if fw_name not in engines_found:
                                engines_found[fw_name] = {
                                    "name": fw_name,
                                    "type": (
                                        "script_engine"
                                        if cat_info.get("script_engine")
                                        else "bytecode_vm"
                                    ),
                                    "evidence_sources": [],
                                    "matched_patterns": [],
                                    "confidence": "medium",
                                }
                                if cat_info.get("cwe"):
                                    engines_found[fw_name]["cwe"] = cat_info["cwe"]
                                    engines_found[fw_name]["rce_risk"] = (
                                        "嵌入式脚本引擎可加载/执行动态字节码; 若脚本来源可控"
                                        "(网络下发/外部可写文件)则构成动态代码执行(CWE-94)攻击面 — "
                                        "需验证脚本加载源与完整性校验, 不等同已确认 RCE"
                                    )
                            if so_path not in engines_found[fw_name]["evidence_sources"]:
                                engines_found[fw_name]["evidence_sources"].append(so_path)
                            if pat_str not in engines_found[fw_name]["matched_patterns"]:
                                engines_found[fw_name]["matched_patterns"].append(pat_str)

                # Check for JNI VM methods in exports
                jni_patterns = [
                    b"doCommandNative",
                    b"vm_create",
                    b"vm_invoke",
                    b"vm_execute",
                    b"Java_com_alibaba",
                    b"one_jni_onload",
                ]
                for pat in jni_patterns:
                    if pat in scan_data:
                        method_name = pat.decode("ascii", errors="replace")
                        result["jni_vm_methods"].append(f"{so_path}:{method_name}")

                # Detect interpreter loop indicators: large function tables
                # Pattern: many consecutive function pointers (typical of opcode dispatch tables)
                consecutive_ptrs = 0
                max_consecutive = 0
                for i in range(0, min(len(so_data), 1024 * 1024) - 8, 8):
                    val = struct.unpack_from("<Q", so_data, i)[0] if len(so_data) > i + 8 else 0
                    if 0x1000 < val < 0xFFFFFFFFFFFF:  # looks like a pointer
                        consecutive_ptrs += 1
                        max_consecutive = max(max_consecutive, consecutive_ptrs)
                    else:
                        consecutive_ptrs = 0
                if max_consecutive > 64:  # 64+ consecutive pointers = likely dispatch table
                    result["interpreter_indicators"].append(
                        {
                            "file": so_path,
                            "pattern": "dispatch_table",
                            "table_size": max_consecutive,
                            "context": f"Found {max_consecutive} consecutive pointer-like values",
                        }
                    )

            # ── Part B: Scan DEX files for VM references ──
            dex_files = [e for e in entries if e.endswith(".dex")]
            for dex_path in dex_files:
                try:
                    dex_data = zf.read(dex_path)
                except Exception:
                    continue

                hits = _scan_dex_bytes(dex_data, _VM_DEX_PATTERNS)
                for pat_bytes, count in hits.items():
                    pat_str = pat_bytes.decode("ascii", errors="replace")
                    result["dex_vm_references"].append(
                        {
                            "dex": dex_path,
                            "pattern": pat_str,
                            "count": count,
                        }
                    )

                    # If we find known VM patterns, add to engines
                    if (
                        b"AVMP" in pat_bytes
                        or b"LiteVM" in pat_bytes
                        or b"doCommandNative" in pat_bytes
                    ):
                        if "AVMP" not in engines_found:
                            engines_found["AVMP"] = {
                                "name": "AVMP",
                                "type": "bytecode_vm",
                                "evidence_sources": [dex_path],
                                "matched_patterns": [pat_str],
                                "confidence": "high",
                            }
                        else:
                            if dex_path not in engines_found["AVMP"]["evidence_sources"]:
                                engines_found["AVMP"]["evidence_sources"].append(dex_path)

            # ── Part C: Check for VM config files ──
            vm_configs = [
                e
                for e in entries
                if any(
                    kw in e.lower()
                    for kw in ["avmp", "litevm", "vmp_config", "vm_config", "bytecode_vm"]
                )
            ]
            for cfg in vm_configs:
                result["interpreter_indicators"].append(
                    {
                        "file": cfg,
                        "pattern": "vm_config_file",
                        "context": f"VM configuration file detected: {cfg}",
                    }
                )

            # ── Compile results ──
            result["vm_engines_detected"] = list(engines_found.values())
            # CWE-94 embedded script engines (Lua etc.): dynamic code execution attack surface
            result["embedded_script_engines"] = [
                {
                    "framework": e["name"],
                    "cwe": e.get("cwe"),
                    "evidence_sources": e["evidence_sources"],
                    "rce_risk": e.get("rce_risk"),
                }
                for e in result["vm_engines_detected"]
                if e.get("cwe")
            ]

            # Upgrade confidence for multi-evidence engines
            for eng in result["vm_engines_detected"]:
                if len(eng["evidence_sources"]) >= 3 or len(eng["matched_patterns"]) >= 3:
                    eng["confidence"] = "high"

            total = (
                len(result["vm_engines_detected"])
                + len(result["interpreter_indicators"])
                + len(result["jni_vm_methods"])
                + len(result["dex_vm_references"])
            )
            result["total_vm_indicators"] = total

            if total == 0:
                result["risk_level"] = "none"
            elif total <= 3:
                result["risk_level"] = "low"
            elif total <= 10:
                result["risk_level"] = "medium"
            elif total <= 25:
                result["risk_level"] = "high"
            else:
                result["risk_level"] = "critical"

    except zipfile.BadZipFile:
        result["error"] = f"Invalid ZIP/APK: {apk_path}"
    except Exception as e:
        result["error"] = str(e)
        logger.error("detect_bytecode_vm_engine failed: %s", e)

    ArtifactRegistry.register("detect_bytecode_vm_engine", result)
    return result


# ──────────────────────────────────────────────────────────────
# Tool 2: detect_hotpatch_framework
# ──────────────────────────────────────────────────────────────


class DetectHotpatchInput(BaseModel):
    apk_path: str = Field(..., description="Path to the APK file")


# Hot-patching framework signatures (DEX-level class/string patterns)
_HOTPATCH_FRAMEWORKS = {
    "Tinker": {
        "patterns": [
            b"com/tencent/tinker",
            b"TinkerPatchService",
            b"TinkerInstaller",
            b"DefaultPatchListener",
            b"TinkerApplication",
            b"TinkerLoader",
        ],
        "config_files": ["assets/tinker_id", "assets/patch_signed.apk", "assets/dex_opt/"],
    },
    "Robust": {
        "patterns": [
            b"com/meituan/robust",
            b"ChangeQuickRedirect",
            b"PatchManipulate",
            b"RobustCallBack",
            b"PatchExecute",
            b"EnhancedRobustChangeQuickRedirect",
        ],
        "config_files": ["assets/robust/", "assets/patch.jar"],
    },
    "Sophix": {
        "patterns": [
            b"com/taobao/sophix",
            b"SophixManager",
            b"SophixStubApplication",
            b"SophixPatchTool",
            b"SophixEntry",
        ],
        "config_files": ["assets/sophix/"],
    },
    "PatchProxy": {
        "patterns": [
            b"PatchProxyResult",
            b"changeQuickRedirect",
            b"ChangeQuickRedirect",
            b"PatchRedirect",
        ],
        "config_files": [],
    },
    "AndFix": {
        "patterns": [
            b"com/alipay/euler",
            b"AndFixManager",
            b"SecurityChecker",
            b"com/alipay/mobile/euler",
        ],
        "config_files": ["assets/apatch/"],
    },
    "Amigo": {
        "patterns": [
            b"me/ele/amigo",
            b"AmigoApplication",
            b"AmigoService",
        ],
        "config_files": ["assets/amigo/"],
    },
    "Nuwa": {
        "patterns": [
            b"cn/jiajixin/nuwa",
            b"NuwaHotFix",
        ],
        "config_files": [],
    },
    "QFix": {
        "patterns": [
            b"com/qunar/qfix",
            b"QFixApplication",
        ],
        "config_files": [],
    },
}

# Obfuscation-resistant patterns: detect interface implementations
_HOTPATCH_INTERFACE_PATTERNS = [
    # Robust pattern: volatile Object field + null check + isSupport/accessDispatch
    b"isSupport",
    b"accessDispatch",
    b"changeQuickRedirect",
    # Generic guard: if (X != null) { X.isSupport(...) }
]


@tool("detect_hotpatch_framework", args_schema=DetectHotpatchInput)
@standardize_tool_output
def detect_hotpatch_framework(apk_path: str) -> Dict[str, Any]:
    """静态检测热修复/热更新框架：识别Tinker、Robust、Sophix、PatchProxy、AndFix等。
    包含混淆对抗检测——通过接口实现模式和方法签名识别经ProGuard/R8混淆的热修复代码。"""

    result: Dict[str, Any] = {
        "apk_path": apk_path,
        "frameworks_detected": [],
        "patch_config_files": [],
        "patch_download_urls": [],
        "changequickredirect_fields": 0,
        "affected_methods_estimate": 0,
        "obfuscation_detected": False,
        "risk_level": "none",
    }

    if not os.path.isfile(apk_path):
        result["error"] = f"File not found: {apk_path}"
        ArtifactRegistry.register("detect_hotpatch_framework", result)
        return result

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entries = zf.namelist()

            # ── Part A: Check for config files ──
            for fw_name, fw_info in _HOTPATCH_FRAMEWORKS.items():
                for cfg_pattern in fw_info.get("config_files", []):
                    for entry in entries:
                        if cfg_pattern.rstrip("/") in entry:
                            result["patch_config_files"].append(
                                {
                                    "framework": fw_name,
                                    "file": entry,
                                }
                            )

            # ── Part B: Scan DEX files ──
            dex_files = [e for e in entries if e.endswith(".dex")]
            frameworks_found: Dict[str, Dict[str, Any]] = {}

            for dex_path in dex_files:
                try:
                    dex_data = zf.read(dex_path)
                except Exception:
                    continue

                # Scan for known framework patterns
                for fw_name, fw_info in _HOTPATCH_FRAMEWORKS.items():
                    hits = _scan_dex_bytes(dex_data, fw_info["patterns"])
                    if hits:
                        total_hits = sum(hits.values())
                        matched = [p.decode("ascii", errors="replace") for p in hits.keys()]
                        if fw_name not in frameworks_found:
                            frameworks_found[fw_name] = {
                                "name": fw_name,
                                "version": None,
                                "evidence": [],
                                "confidence": "medium",
                                "obfuscated": False,
                                "total_hits": 0,
                            }
                        frameworks_found[fw_name]["evidence"].extend(
                            [f"{dex_path}:{m}" for m in matched]
                        )
                        frameworks_found[fw_name]["total_hits"] += total_hits

                # Count ChangeQuickRedirect pattern fields (Robust/PatchProxy indicator)
                cqr_count = dex_data.count(b"changeQuickRedirect")
                cqr_count += dex_data.count(b"ChangeQuickRedirect")
                result["changequickredirect_fields"] += cqr_count

                # Scan for obfuscation-resistant interface patterns
                for pat in _HOTPATCH_INTERFACE_PATTERNS:
                    iface_count = dex_data.count(pat)
                    if iface_count > 10:  # Robust typically patches many methods
                        result["obfuscation_detected"] = True
                        if "Robust" not in frameworks_found and pat in (
                            b"isSupport",
                            b"accessDispatch",
                        ):
                            frameworks_found["Robust (obfuscated)"] = {
                                "name": "Robust (obfuscated)",
                                "version": None,
                                "evidence": [f"{dex_path}:{pat.decode()}_x{iface_count}"],
                                "confidence": "medium",
                                "obfuscated": True,
                                "total_hits": iface_count,
                            }

                # Scan for patch download URLs
                url_patterns = [
                    rb"https?://[a-zA-Z0-9.-]+/[a-zA-Z0-9/._-]*patch",
                    rb"https?://[a-zA-Z0-9.-]+/[a-zA-Z0-9/._-]*hotfix",
                    rb"https?://[a-zA-Z0-9.-]+/[a-zA-Z0-9/._-]*\.apatch",
                ]
                for url_pat in url_patterns:
                    for m in re.finditer(url_pat, dex_data[: 5 * 1024 * 1024]):
                        url = m.group(0).decode("ascii", errors="replace")
                        if url not in result["patch_download_urls"]:
                            result["patch_download_urls"].append(url)

            # ── Compile results ──
            for fw in frameworks_found.values():
                if fw["total_hits"] >= 5:
                    fw["confidence"] = "high"

            result["frameworks_detected"] = list(frameworks_found.values())

            # Estimate affected methods from ChangeQuickRedirect count
            result["affected_methods_estimate"] = result["changequickredirect_fields"]

            total = len(result["frameworks_detected"])
            if total == 0 and result["changequickredirect_fields"] == 0:
                result["risk_level"] = "none"
            elif total <= 1 and result["changequickredirect_fields"] < 10:
                result["risk_level"] = "low"
            elif result["changequickredirect_fields"] < 100:
                result["risk_level"] = "medium"
            elif result["changequickredirect_fields"] < 1000:
                result["risk_level"] = "high"
            else:
                result["risk_level"] = "critical"

    except zipfile.BadZipFile:
        result["error"] = f"Invalid ZIP/APK: {apk_path}"
    except Exception as e:
        result["error"] = str(e)
        logger.error("detect_hotpatch_framework failed: %s", e)

    ArtifactRegistry.register("detect_hotpatch_framework", result)
    return result
