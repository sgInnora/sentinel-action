"""DEX 分析 — 从 tools_core_apk.py 拆分（T6，Cycle 6）。

原文件: tools_core_apk.py（3829 行）→ 拆分为 7 个 ≤1500 行子模块。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations


#!/usr/bin/env python3
"""
Core APK Analysis Tools (iter68 R2-01)\n=====================================\n\n9 tools: init_workspace, analyze_manifest, analyze_native_libs,\nanalyze_dex, detect_packer, decompile_apk, generate_apk_profile,\nscan_hardcoded_secrets, verify_apk_signature
"""

import hashlib
import json
import logging
import math
import os
import re
import shlex
import shutil
import stat
import struct
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)
from src.utils.safe_extract import safe_extract_member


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


# _generic_packer_heuristics 在重构中迁出到 tools_packer_detection.py;
# 此处 re-export 维持 facade 兼容 (外部/测试仍可从 tools_core_apk 导入)
# scan_hardcoded_secrets 原生于 tools_apk_signature; 此处 re-export 维持 facade 兼容
# (外部/E2E 测试从 tools_core_apk 导入, 同 _generic_packer_heuristics 模式)。无循环依赖。
from .tools_apk_signature import scan_hardcoded_secrets  # noqa: F401
from .tools_packer_detection import (
    _generic_packer_heuristics,  # noqa: F401
    _summarize_native_analysis,  # native lib 分析 summary; line ~1216 调用, 缺此 import 致 NameError
)
from .tools_shared import SharedWorkspace, _estimate_obfuscation_level


# =============================================================================
# Backend Activation Flags (R36 pattern — module-level conditional imports)
# =============================================================================

try:
    from src.analyzers_unified.formats.apk.core.manifest_parser import ManifestParser

    _HAS_MANIFEST_PARSER = True
except ImportError:
    _HAS_MANIFEST_PARSER = False

try:
    from src.analyzers_unified.formats.apk.native_code_analyzer import NativeCodeAnalyzer

    _HAS_NATIVE_CODE_ANALYZER = True
except ImportError:
    _HAS_NATIVE_CODE_ANALYZER = False

try:
    from src.analyzers_unified.formats.apk.dex_deep_analyzer import DexDeepAnalyzer

    _HAS_DEX_DEEP_ANALYZER = True
except ImportError:
    _HAS_DEX_DEEP_ANALYZER = False

try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_CORE_APK_ANALYZER = True
except ImportError:
    _HAS_CORE_APK_ANALYZER = False

try:
    from src.analyzers_unified.formats.flutter_analyzer import FlutterAnalyzer

    _HAS_FLUTTER_ANALYZER = True
except ImportError:
    _HAS_FLUTTER_ANALYZER = False

# =============================================================================
# Input Schemas
# =============================================================================


from .apk_input_schemas import DexAnalysisInput  # noqa: F401


@tool("analyze_dex", args_schema=DexAnalysisInput)
@standardize_tool_output
def analyze_dex(
    apk_path: str,
    dex_files: Optional[List[str]] = None,
    analyze_strings: bool = True,
    analyze_classes: bool = True,
    detect_reflection: bool = True,
) -> Dict[str, Any]:
    """
    分析APK中的DEX文件。

    功能包括：
    - Multi-DEX支持
    - 类和方法分析
    - 字符串提取和敏感信息检测
    - 反射调用检测
    """
    try:
        if not Path(apk_path).exists():
            return {"error": f"APK文件不存在: {apk_path}", "success": False}

        # G-76: 使用SharedWorkspace获取已解压的DEX文件
        ws_path = SharedWorkspace.get_workspace(apk_path)
        dex_files_on_disk = sorted(Path(ws_path).glob("*.dex"))

        if not dex_files_on_disk:
            # fallback: 从APK提取
            with zipfile.ZipFile(apk_path, "r") as zf:
                dex_entries = [n for n in zf.namelist() if n.endswith(".dex")]
                for dex_name in sorted(dex_entries):
                    target = Path(ws_path) / dex_name
                    if not target.exists():
                        safe_extract_member(zf, dex_name, ws_path)
            dex_files_on_disk = sorted(Path(ws_path).glob("*.dex"))

        dex_count = len(dex_files_on_disk)
        total_dex_size = sum(f.stat().st_size for f in dex_files_on_disk)

        if total_dex_size > 50_000_000:  # >50MB DEX总量
            # G-76: 大APK限流 — 仅分析前3个DEX(classes.dex/classes2/classes3)
            # 全量读取做regex扫描(regex O(n), ~10MB/s, 不会hang)
            limited_dex = dex_files_on_disk[:3]
            analysis_note = f"大APK优化: 从{dex_count}个DEX({total_dex_size // 1048576}MB)中取前{len(limited_dex)}个regex分析"

            dex_summaries = []
            all_classes = []
            sensitive_strings = []

            for dex_path in limited_dex:
                dex_data = dex_path.read_bytes()
                dex_info = {
                    "file": dex_path.name,
                    "size_bytes": dex_path.stat().st_size,
                }

                # 提取类描述符 (仅[a-zA-Z0-9_$/]字符, 要求含/且≥8字符)
                descriptors = re.findall(rb"L([a-zA-Z0-9_$/]{3,}/[a-zA-Z0-9_$/]{2,});", dex_data)
                class_names = set()
                for d in descriptors:
                    try:
                        name = d.decode("utf-8").replace("/", ".")
                        if not name.startswith(
                            (
                                "android.",
                                "java.",
                                "kotlin.",
                                "androidx.",
                                "dalvik.",
                                "org.apache.",
                                "com.google.android.",
                            )
                        ):
                            class_names.add(name)
                    except UnicodeDecodeError:
                        pass
                dex_info["app_classes"] = len(class_names)
                all_classes.extend(list(class_names)[:500])

                # 敏感字符串 (提取长度≥10的可打印ASCII串)
                strings = re.findall(rb"[\x20-\x7e]{10,300}", dex_data)
                sensitive_kw = [
                    b"password",
                    b"secret",
                    b"token",
                    b"api_key",
                    b"encrypt",
                    b"decrypt",
                    b"http://",
                    b"https://",
                    b"private_key",
                    b"access_key",
                    b"auth",
                ]
                sensitive_count = 0
                for s in strings:
                    s_lower = s.lower()
                    if any(kw in s_lower for kw in sensitive_kw):
                        sensitive_count += 1
                        try:
                            decoded = s.decode("utf-8", errors="replace")[:120]
                            if len(decoded) > 10:
                                sensitive_strings.append(decoded)
                        except Exception:
                            pass
                dex_info["sensitive_string_count"] = sensitive_count
                dex_summaries.append(dex_info)

            big_result = {
                "success": True,
                "apk_path": apk_path,
                "total_dex_count": dex_count,
                "total_dex_size_mb": round(total_dex_size / 1048576, 1),
                "analyzed_count": len(limited_dex),
                "analysis_note": analysis_note,
                "dex_summaries": dex_summaries,
                "total_app_classes": len(set(all_classes)),
                "sample_classes": sorted(set(all_classes))[:50],
                "sensitive_strings": list(set(sensitive_strings))[:100],
            }
            return _enrich_dex_with_dynamic_data(big_result)

        # 小APK: 使用完整MultiDexCoordinator
        from src.analyzers_unified.formats.apk.multidex_coordinator import MultiDexCoordinator

        coordinator = MultiDexCoordinator()
        dex_data_map = {}
        for dex_path in dex_files_on_disk:
            dex_data_map[dex_path.name] = dex_path.read_bytes()

        result = coordinator.analyze_dex_files(dex_data_map=dex_data_map)

        logger.info(f"DEX analysis completed for {apk_path}")
        small_result = {
            "success": True,
            "apk_path": apk_path,
            "total_dex_count": dex_count,
            "analysis_result": result,
        }
        return _enrich_dex_with_dynamic_data(small_result)

    except ImportError as e:
        logger.error(f"Failed to import MultiDexCoordinator: {e}")
        return {"error": f"模块导入失败: {e}", "success": False}
    except Exception as e:
        logger.error(f"DEX analysis failed: {e}", exc_info=True)
        return {"error": f"分析失败: {e!s}", "success": False}


def _enrich_dex_with_dynamic_data(dex_result: Dict[str, Any]) -> Dict[str, Any]:
    """G-139: 从ArtifactRegistry消费trace_api_calls和trace_dynamic_dex_loading结果，
    关联动态分析数据到DEX静态分析，消除动态加载假阴性。

    合并维度:
    1. Native API关联: trace_api_calls的敏感API类别 → DEX中JNI引用交叉检查
    2. 动态类加载: trace_dynamic_dex_loading发现的运行时DEX → 补充静态类列表
    3. 覆盖率估算: 静态分析覆盖 vs 动态发现的实际调用链
    """
    enrichment: Dict[str, Any] = {
        "source": "ArtifactRegistry",
        "api_trace_available": False,
        "dynamic_dex_available": False,
        "jni_boundary_methods": [],
        "dynamically_loaded_classes": [],
        "coverage_gap_indicators": [],
        "static_only_coverage_pct": 100,
    }

    # --- 消费 trace_api_calls ---
    api_artifact = ArtifactRegistry.find("trace_api_calls")
    if api_artifact and isinstance(api_artifact, dict):
        enrichment["api_trace_available"] = True
        api_cats = api_artifact.get("api_calls_by_category", {})
        api_calls = api_artifact.get("api_calls", [])
        suspicious = api_artifact.get("suspicious_sequences", [])

        # 提取JNI边界方法: 有DYNAMIC_LOADING类别说明.so中有dlopen/dlsym
        jni_methods = []
        static_classes = set()
        sample_classes = dex_result.get("sample_classes", [])
        if not sample_classes and isinstance(dex_result.get("analysis_result"), dict):
            sample_classes = dex_result["analysis_result"].get("class_names", [])
        static_classes.update(sample_classes)

        # 找到在native层调用但DEX类列表中可能遗漏的native方法
        for call in api_calls:
            so_name = call.get("so", "")
            cat = call.get("category", "")
            api_name = call.get("api", "")
            if cat in ("DYNAMIC_LOADING", "CRYPTO", "ANTI_ANALYSIS"):
                jni_methods.append(
                    {
                        "so": so_name,
                        "api": api_name,
                        "category": cat,
                        "note": f"Native {cat} call — may bridge to Java via JNI",
                    }
                )

        enrichment["jni_boundary_methods"] = jni_methods[:20]

        # 恶意序列关联
        for seq in suspicious:
            enrichment["coverage_gap_indicators"].append(
                {
                    "type": "suspicious_native_pattern",
                    "pattern": seq.get("pattern", ""),
                    "so": seq.get("so", ""),
                    "severity": seq.get("severity", "medium"),
                    "note": "Native行为模式未在DEX层体现 — 可能存在隐蔽调用链",
                }
            )

        # 覆盖率估算: 有多少native API在DEX层有对应的类引用?
        native_api_count = len(api_calls)
        if native_api_count > 0:
            # 粗略估算: 如果DYNAMIC_LOADING类别存在，说明有部分代码无法通过静态分析覆盖
            dynamic_loading_count = api_cats.get("DYNAMIC_LOADING", 0)
            if dynamic_loading_count > 0:
                gap_ratio = min(30, dynamic_loading_count * 5)  # 每个动态加载API降5%覆盖率
                enrichment["static_only_coverage_pct"] = max(50, 100 - gap_ratio)

    # --- 消费 trace_dynamic_dex_loading ---
    dyn_dex_artifact = ArtifactRegistry.find("trace_dynamic_dex_loading")
    if dyn_dex_artifact and isinstance(dyn_dex_artifact, dict):
        enrichment["dynamic_dex_available"] = True

        # 获取动态发现的类
        dyn_classes = dyn_dex_artifact.get("dynamic_classes", [])
        classloader_calls = dyn_dex_artifact.get("classloader_calls", [])
        hidden_dex_files = dyn_dex_artifact.get("hidden_dex_files", [])

        # 只保留不在静态分析类列表中的类(真正的盲区)
        static_classes = set(dex_result.get("sample_classes", []))
        new_classes = [c for c in dyn_classes if c not in static_classes]
        enrichment["dynamically_loaded_classes"] = new_classes[:30]

        if new_classes:
            enrichment["coverage_gap_indicators"].append(
                {
                    "type": "dynamic_class_loading",
                    "count": len(new_classes),
                    "severity": "high" if len(new_classes) > 10 else "medium",
                    "note": f"{len(new_classes)}个类仅在运行时加载 — 静态分析无法覆盖",
                    "examples": new_classes[:5],
                }
            )

        if hidden_dex_files:
            enrichment["coverage_gap_indicators"].append(
                {
                    "type": "hidden_dex_files",
                    "count": len(hidden_dex_files),
                    "severity": "high",
                    "note": "APK中有加密/隐藏DEX文件 — 需要动态脱壳后重新分析",
                }
            )

        # 更新覆盖率
        if new_classes or hidden_dex_files:
            total_classes = len(static_classes) + len(new_classes)
            if total_classes > 0:
                enrichment["static_only_coverage_pct"] = min(
                    enrichment["static_only_coverage_pct"],
                    round(len(static_classes) / total_classes * 100, 1),
                )

    # --- G-140: 消费 jni_symbol_mapping ---
    jni_artifact = ArtifactRegistry.find("jni_symbol_mapping")
    if jni_artifact and isinstance(jni_artifact, dict):
        std_jni = jni_artifact.get("standard_jni", [])
        reg_natives = jni_artifact.get("register_natives", [])
        enrichment["jni_mapping_available"] = True
        enrichment["jni_standard_count"] = len(std_jni)
        enrichment["jni_register_natives_count"] = len(reg_natives)
        # JNI边界类(Java层有native方法声明,native层有实现)
        jni_classes = list(jni_artifact.get("jni_class_coverage", {}).keys())
        enrichment["jni_boundary_classes"] = jni_classes[:20]
        # 检查DEX中是否有对应类
        unmapped = [j for j in std_jni if not j.get("in_dex", True)]
        if unmapped:
            enrichment["coverage_gap_indicators"].append(
                {
                    "type": "jni_class_not_in_dex",
                    "count": len(unmapped),
                    "severity": "medium",
                    "note": f"{len(unmapped)}个JNI类在native层有实现但DEX类列表中不存在",
                    "examples": [u["java_class"] for u in unmapped[:5]],
                }
            )
    else:
        enrichment["jni_mapping_available"] = False

    dex_result["dynamic_enrichment"] = enrichment
    return dex_result


def _shannon_entropy(data: bytes) -> float:
    """计算Shannon熵 (0.0-8.0, 随机数据≈8.0, 正常代码<6.5)。"""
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


# AES S-box起始字节(用于检测SO中的加密常量)
_AES_SBOX_HEAD = b"\x63\x7c\x77\x7b\xf2\x6b\x6f\xc5"
_AES_SBOX_INV = b"\x52\x09\x6a\xd5\x30\x36\xa5\x38"
_CRYPTO_SYSCALLS = {b"mmap", b"mprotect", b"dlopen", b"dlopenext"}
_STUB_DEX_METHOD_THRESHOLD = 5
_HIGH_ENTROPY_THRESHOLD = 7.2
_DEX_MAGIC = b"dex\n"


def _get_unpack_suggestion(packer_type: str) -> str:
    """根据壳类型给出脱壳建议"""
    suggestions = {
        "ijiami": "建议使用Frida DexClassLoader Hook + 内存dump脱壳",
        "qihoo360": "建议使用Frida Hook loadLibrary + DEX dump, 或FART脱壳",
        "bangbang": "建议使用Frida anti-debug bypass + DexClassLoader Hook",
        "tencent_legu": "建议使用Frida Hook dlopen + 内存搜索DEX magic bytes",
        "secshell": "建议使用Frida内存dump + class枚举",
        "kanxue": "建议使用Frida Hook ArtMethod + 主动调用脱壳",
        "huawei": "建议使用Frida Hook ClassLoader + DEX dump",
        "generic_packer": "建议使用通用Frida内存dump方案: Hook DexFile::OpenMemory",
        "unknown_native_packer": "建议使用Frida Hook linker + ELF段dump分析",
        "baidu": "建议使用Frida Hook loadDex + 内存dump",
        "alibaba": "建议使用FART + Frida Hook ArtMethod::Invoke主动调用",
        "nagain": "建议使用Frida内存搜索DEX035 magic + dump",
        "vmp": "VMP虚拟化保护, 建议使用Frida trace + 指令还原分析",
    }
    return suggestions.get(packer_type, "建议使用Frida通用内存dump脱壳")


# =============================================================================
# Additional Input Schemas
# =============================================================================
