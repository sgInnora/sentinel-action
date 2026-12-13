"""Flutter/跨平台框架分析 — 从 tools_core_apk.py 拆分（T6，Cycle 6）。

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


class FlutterAnalysisInput(BaseModel):
    """analyze_flutter_framework 输入参数"""

    apk_path: str = Field(..., description="APK文件路径")
    workspace_id: str = Field(default="", description="工作空间ID")


@tool("analyze_flutter_framework", args_schema=FlutterAnalysisInput)
@standardize_tool_output
def analyze_flutter_framework(
    apk_path: str,
    workspace_id: str = "",
) -> Dict[str, Any]:
    """Flutter/React Native/Unity等跨平台框架深度分析 — 检测框架类型并提取特定安全信息。

    传统DEX/Native分析对跨平台框架应用效果差:
    - Flutter: Dart AOT编译为libapp.so,传统反编译无法还原业务逻辑
    - React Native: JavaScript打包在assets,需独立分析
    - Unity/IL2CPP: C#→C++→SO,需专用还原工具

    此Tool执行:
    1. 框架指纹识别(Flutter/RN/Unity/Xamarin/Cordova/KMP)
    2. 框架版本与配置提取
    3. 通信桥分析(MethodChannel/JSBridge/JNI)
    4. 框架特定安全检测(SSL Pinning配置/调试模式/混淆程度)
    5. 资产与脚本提取(Dart快照/JS Bundle/IL2CPP metadata)

    最佳使用时机: generate_apk_profile检测到跨平台框架后调用。
    """
    if not Path(apk_path).exists():
        return {"success": False, "error": f"APK文件不存在: {apk_path}"}

    results = {
        "detected_frameworks": [],
        "framework_details": {},
        "communication_bridges": [],
        "security_findings": [],
        "extractable_assets": [],
    }

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            entries = zf.namelist()
            entries_lower = [e.lower() for e in entries]

            # === 框架指纹检测 ===
            frameworks = _detect_cross_platform_frameworks(entries, entries_lower, zf)
            results["detected_frameworks"] = [f["name"] for f in frameworks]

            for fw in frameworks:
                fw_name = fw["name"]
                details = {"version": fw.get("version", "unknown"), "evidence": fw["evidence"]}

                if fw_name == "Flutter":
                    details.update(_analyze_flutter_details(zf, entries, entries_lower))
                elif fw_name == "ReactNative":
                    details.update(_analyze_react_native_details(zf, entries, entries_lower))
                elif fw_name == "Unity":
                    details.update(_analyze_unity_details(zf, entries, entries_lower))

                results["framework_details"][fw_name] = details

            # === 通信桥分析 ===
            bridges = _detect_communication_bridges(zf, entries, entries_lower)
            results["communication_bridges"] = bridges

            # === 安全检测 ===
            findings = _framework_security_check(zf, entries, entries_lower, frameworks)
            results["security_findings"] = findings

            # === 可提取资产 ===
            assets = _list_extractable_assets(entries, entries_lower, frameworks)
            results["extractable_assets"] = assets[:20]

        if not frameworks:
            results["note"] = "未检测到跨平台框架,应用使用原生Android开发"

        # === FlutterAnalyzer深度分析 (后端激活) ===
        if _HAS_FLUTTER_ANALYZER and any(
            f == "Flutter" for f in results.get("detected_frameworks", [])
        ):
            try:
                fa = FlutterAnalyzer()
                flutter_result = fa.analyze(apk_path)
                if flutter_result and flutter_result.is_flutter_app:
                    results["flutter_deep_analysis"] = {
                        "dart_version": getattr(flutter_result, "dart_version", None),
                        "flutter_version": getattr(flutter_result, "flutter_version", None),
                        "is_obfuscated": getattr(flutter_result, "is_obfuscated", None),
                        "has_debug_symbols": getattr(flutter_result, "has_debug_symbols", None),
                        "security_findings": [
                            {
                                "type": f.type if hasattr(f, "type") else str(f),
                                "severity": f.severity if hasattr(f, "severity") else "info",
                                "description": (
                                    f.description if hasattr(f, "description") else str(f)
                                ),
                            }
                            for f in (getattr(flutter_result, "security_findings", None) or [])
                        ][:15],
                    }
                    summary = fa.get_analysis_summary()
                    if summary:
                        results["flutter_deep_analysis"]["summary"] = summary
            except Exception as e:
                logger.debug(f"FlutterAnalyzer enrichment failed: {e}")

        return results

    except Exception as e:
        return {"success": False, "error": f"框架分析失败: {e!s}", "partial_results": results}


def _detect_cross_platform_frameworks(
    entries: List[str], entries_lower: List[str], zf: zipfile.ZipFile
) -> List[Dict[str, Any]]:
    """检测APK中使用的跨平台框架"""
    frameworks = []

    # Flutter检测
    has_flutter = any("libflutter.so" in e for e in entries_lower)
    has_flutter_assets = any("flutter_assets" in e for e in entries_lower)
    if has_flutter or has_flutter_assets:
        evidence = []
        if has_flutter:
            evidence.append("libflutter.so")
        if has_flutter_assets:
            evidence.append("flutter_assets/")
        has_libapp = any("libapp.so" in e and "libflutter" not in e for e in entries_lower)
        if has_libapp:
            evidence.append("libapp.so (Dart AOT)")

        # 尝试获取版本
        version = "unknown"
        for entry in entries:
            if "flutter_assets/version.json" in entry:
                try:
                    data = json.loads(zf.read(entry))
                    version = data.get("frameworkVersion", data.get("version", "unknown"))
                except (json.JSONDecodeError, KeyError):
                    pass

        frameworks.append(
            {
                "name": "Flutter",
                "version": version,
                "evidence": evidence,
            }
        )

    # React Native检测
    has_rn_bundle = any("index.android.bundle" in e for e in entries_lower)
    has_hermes = any("libhermes" in e for e in entries_lower)
    has_rn_so = any("libreactnativejni" in e for e in entries_lower)
    if has_rn_bundle or has_hermes or has_rn_so:
        evidence = []
        if has_rn_bundle:
            evidence.append("index.android.bundle")
        if has_hermes:
            evidence.append("libhermes.so (Hermes JS engine)")
        if has_rn_so:
            evidence.append("libreactnativejni.so")
        frameworks.append(
            {
                "name": "ReactNative",
                "version": "unknown",
                "evidence": evidence,
            }
        )

    # Unity/IL2CPP检测
    has_unity = any("libunity.so" in e for e in entries_lower)
    has_il2cpp = any("libil2cpp.so" in e for e in entries_lower)
    if has_unity or has_il2cpp:
        evidence = []
        if has_unity:
            evidence.append("libunity.so")
        if has_il2cpp:
            evidence.append("libil2cpp.so (IL2CPP)")
        has_metadata = any("global-metadata.dat" in e for e in entries_lower)
        if has_metadata:
            evidence.append("global-metadata.dat")
        frameworks.append(
            {
                "name": "Unity",
                "version": "unknown",
                "evidence": evidence,
            }
        )

    # Xamarin检测
    has_mono = any("libmonosgen" in e for e in entries_lower)
    has_xamarin = any("xamarin" in e for e in entries_lower)
    if has_mono or has_xamarin:
        evidence = []
        if has_mono:
            evidence.append("libmonosgen-2.0.so (Mono runtime)")
        if has_xamarin:
            evidence.append("Xamarin assemblies")
        frameworks.append(
            {
                "name": "Xamarin",
                "version": "unknown",
                "evidence": evidence,
            }
        )

    # Cordova/PhoneGap检测
    has_cordova = any("cordova.js" in e for e in entries_lower)
    has_phonegap = any("phonegap" in e for e in entries_lower)
    if has_cordova or has_phonegap:
        evidence = ["cordova.js" if has_cordova else "PhoneGap assets"]
        frameworks.append(
            {
                "name": "Cordova",
                "version": "unknown",
                "evidence": evidence,
            }
        )

    # Kotlin Multiplatform检测
    has_kmp = any("kotlin-multiplatform" in e or "commonmain" in e.lower() for e in entries)
    if has_kmp:
        frameworks.append(
            {
                "name": "KotlinMultiplatform",
                "version": "unknown",
                "evidence": ["Kotlin Multiplatform markers"],
            }
        )

    return frameworks


def _analyze_flutter_details(
    zf: zipfile.ZipFile, entries: List[str], entries_lower: List[str]
) -> Dict[str, Any]:
    """Flutter框架深度分析"""
    details = {
        "dart_aot": False,
        "dart_snapshot_size_bytes": 0,
        "flutter_plugins": [],
        "debug_mode": False,
        "obfuscation_detected": False,
    }

    # 检测Dart AOT编译
    for entry in entries:
        if "libapp.so" in entry:
            details["dart_aot"] = True
            info = zf.getinfo(entry)
            details["dart_snapshot_size_bytes"] = info.file_size

    # 检测Flutter插件
    for entry in entries:
        if "flutter_assets/" in entry and entry.endswith(".json"):
            try:
                data = json.loads(zf.read(entry))
                if isinstance(data, dict) and "plugins" in str(data):
                    details["flutter_plugins"].append(entry.split("/")[-1])
            except (json.JSONDecodeError, KeyError):
                pass

    # 检测调试模式
    for entry in entries:
        if "flutter_assets/kernel_blob.bin" in entry:
            details["debug_mode"] = True
            break
    for entry in entries:
        if "flutter_assets/vm_snapshot_data" in entry:
            # 存在snapshot说明是release模式
            details["debug_mode"] = False
            break

    # 检测混淆(Dart obfuscation)
    for entry in entries:
        if "libapp.so" in entry:
            try:
                data = zf.read(entry)[:10000]
                # 未混淆的Dart代码通常包含可读类名
                readable = re.findall(rb"[A-Z][a-z]+[A-Z][a-z]+", data)
                details["obfuscation_detected"] = len(readable) < 5
            except (KeyError, OSError):
                pass

    return details


def _analyze_react_native_details(
    zf: zipfile.ZipFile, entries: List[str], entries_lower: List[str]
) -> Dict[str, Any]:
    """React Native框架深度分析"""
    details = {
        "hermes_bytecode": False,
        "bundle_size_bytes": 0,
        "source_map_present": False,
    }

    for entry in entries:
        if "index.android.bundle" in entry:
            info = zf.getinfo(entry)
            details["bundle_size_bytes"] = info.file_size
            try:
                header = zf.read(entry)[:8]
                # Hermes bytecode magic
                if header[:4] == b"\x1f\x8b\x08\x00" or b"HBC" in header[:8]:
                    details["hermes_bytecode"] = True
            except (KeyError, OSError):
                pass

    # Source map
    if any(".map" in e and "bundle" in e for e in entries_lower):
        details["source_map_present"] = True

    return details


def _analyze_unity_details(
    zf: zipfile.ZipFile, entries: List[str], entries_lower: List[str]
) -> Dict[str, Any]:
    """Unity框架深度分析"""
    details = {
        "il2cpp": any("libil2cpp.so" in e for e in entries_lower),
        "mono": any("libmonosgen" in e for e in entries_lower),
        "has_metadata": any("global-metadata.dat" in e for e in entries_lower),
        "metadata_size_bytes": 0,
    }

    for entry in entries:
        if "global-metadata.dat" in entry:
            try:
                info = zf.getinfo(entry)
                details["metadata_size_bytes"] = info.file_size
            except KeyError:
                pass

    return details


def _detect_communication_bridges(
    zf: zipfile.ZipFile, entries: List[str], entries_lower: List[str]
) -> List[Dict[str, str]]:
    """检测跨平台通信桥"""
    bridges = []

    # Flutter MethodChannel
    if any("flutter" in e for e in entries_lower):
        bridges.append(
            {
                "type": "Flutter MethodChannel",
                "risk": "medium",
                "note": "Dart↔Native通信桥,可能传递敏感数据",
            }
        )

    # React Native Bridge
    if any("reactnative" in e or "hermes" in e for e in entries_lower):
        bridges.append(
            {
                "type": "RN Native Bridge",
                "risk": "medium",
                "note": "JS↔Java通信桥,可能暴露Native方法",
            }
        )

    # WebView JavascriptInterface
    # 这由audit_webview_security覆盖,这里仅标记存在
    if any("webview" in e for e in entries_lower):
        bridges.append(
            {
                "type": "WebView JSBridge",
                "risk": "high",
                "note": "WebView↔Native通信(参见audit_webview_security)",
            }
        )

    return bridges


def _framework_security_check(
    zf: zipfile.ZipFile,
    entries: List[str],
    entries_lower: List[str],
    frameworks: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """框架特定安全检测"""
    findings = []

    fw_names = {f["name"] for f in frameworks}

    if "Flutter" in fw_names:
        # Flutter调试模式检测
        if any("kernel_blob.bin" in e for e in entries_lower):
            findings.append(
                {
                    "severity": "high",
                    "finding": "Flutter应用运行在调试模式(kernel_blob.bin存在)",
                    "recommendation": "使用flutter build apk --release构建发布版本",
                }
            )

        # Flutter source map泄露
        if any(".dart.js.map" in e for e in entries_lower):
            findings.append(
                {
                    "severity": "medium",
                    "finding": "Dart source map文件泄露(可还原源码)",
                    "recommendation": "构建时禁用source map或从发布包中移除",
                }
            )

        # Dart未混淆
        for entry in entries:
            if "libapp.so" in entry:
                try:
                    data = zf.read(entry)[:50000]
                    readable = re.findall(rb"[A-Z][a-z]{3,}[A-Z][a-z]{3,}", data)
                    if len(readable) > 20:
                        findings.append(
                            {
                                "severity": "medium",
                                "finding": f"Dart AOT快照未混淆(检测到{len(readable)}个可读类名)",
                                "recommendation": "构建时使用--obfuscate --split-debug-info=",
                            }
                        )
                except (KeyError, OSError):
                    pass

    if "ReactNative" in fw_names:
        # JS Bundle未Hermes编译
        for entry in entries:
            if "index.android.bundle" in entry:
                try:
                    header = zf.read(entry)[:8]
                    if b"HBC" not in header[:8] and header[:4] != b"\x1f\x8b":
                        findings.append(
                            {
                                "severity": "high",
                                "finding": "RN JS Bundle未经Hermes编译(明文JavaScript可直接阅读)",
                                "recommendation": "启用Hermes引擎编译JS为字节码",
                            }
                        )
                except (KeyError, OSError):
                    pass

        # Source Map泄露
        if any(".map" in e for e in entries_lower):
            findings.append(
                {
                    "severity": "high",
                    "finding": "React Native source map文件泄露(可完整还原源码)",
                    "recommendation": "从发布包中移除.map文件",
                }
            )

    if "Unity" in fw_names:
        # global-metadata.dat存在(可用Il2CppDumper还原)
        if any("global-metadata.dat" in e for e in entries_lower):
            findings.append(
                {
                    "severity": "medium",
                    "finding": "Unity global-metadata.dat可被Il2CppDumper解析还原C#类名",
                    "recommendation": "使用IL2CPP代码保护(如CodeGuard)或加密metadata",
                }
            )

    return findings


def _list_extractable_assets(
    entries: List[str],
    entries_lower: List[str],
    frameworks: List[Dict[str, Any]],
) -> List[Dict[str, str]]:
    """列出可提取分析的框架资产"""
    assets = []
    fw_names = {f["name"] for f in frameworks}

    for entry in entries:
        el = entry.lower()
        reason = ""

        if "Flutter" in fw_names:
            if "libapp.so" in el:
                reason = "Dart AOT快照(可用reFlutter/Doldrums分析)"
            elif "flutter_assets/" in el and not el.endswith("/"):
                reason = "Flutter资产文件"

        if "ReactNative" in fw_names:
            if "index.android.bundle" in el:
                reason = "RN JS Bundle(核心业务逻辑)"
            elif el.endswith(".map"):
                reason = "Source Map(可还原完整源码)"

        if "Unity" in fw_names:
            if "global-metadata.dat" in el:
                reason = "Unity IL2CPP元数据(可用Il2CppDumper还原类型)"
            elif "libil2cpp.so" in el:
                reason = "IL2CPP编译后的C#逻辑"

        if reason:
            assets.append({"path": entry, "reason": reason})

    return assets


# =============================================================================
# FP-005: DWARF归因提取 (Developer Attribution)
# =============================================================================

# 开发者路径正则 — 从DWARF调试信息中提取
_DWARF_PATH_PATTERNS = [
    # macOS
    re.compile(r"/Users/(?P<username>[^/\s]+)/"),
    # Linux
    re.compile(r"/home/(?P<username>[^/\s]+)/"),
    # Windows
    re.compile(r"[A-Z]:\\Users\\(?P<username>[^\\]+)\\"),
    # Android Studio 默认
    re.compile(r"/(?:AndroidStudioProjects|StudioProjects)/(?P<project>[^/\s]+)/"),
    # CI/CD 路径 (减分项)
    re.compile(r"/(?:jenkins|github|gitlab|runner)/(?P<ci_system>[^/\s]+)/"),
]

# 已知假名/通用名 (降低归因置信度)
_GENERIC_USERNAMES = {
    "root",
    "admin",
    "administrator",
    "user",
    "runner",
    "builder",
    "ubuntu",
    "vagrant",
    "docker",
    "ci",
    "build",
    "jenkins",
}

# IDE/编译器指纹 (从DWARF编译单元)
_IDE_PATTERNS = {
    "Android Studio": re.compile(r"Android(?:Studio|Gradle|\.)", re.IGNORECASE),
    "Gradle": re.compile(r"gradle|gradlew", re.IGNORECASE),
    "NDK": re.compile(r"android-ndk|ndk-build", re.IGNORECASE),
    "CMake": re.compile(r"cmake", re.IGNORECASE),
    "Visual Studio": re.compile(r"(?:Visual Studio|msvc|MSVC)", re.IGNORECASE),
    "GCC": re.compile(r"(?:gcc|g\+\+|GNU C)", re.IGNORECASE),
    "Clang": re.compile(r"clang", re.IGNORECASE),
}
