"""动态 DEX 加载追踪 — 从 tools_runtime_analysis.py 拆分（T6 收尾，Cycle 10）。

原文件: tools_dynamic/tools_runtime_analysis.py（3112 行）→ 拆分为 6 个 ≤1500 行子模块。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations


#!/usr/bin/env python3
"""Auto-split from tools_dynamic_analysis.py — Dynamic Execution + SSL Pinning + Device Farm + UI Monkey + DEX Tracing + Hotfix (6 tools)"""

import hashlib
import json
import logging
import math
import os
import re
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


from ..tools_attack_pentest import _parse_manifest_internal  # noqa: F401
from ..tools_shared import SharedWorkspace, _extract_package_name
from .tools_frida_scripts import _check_device_health


# R36 Backend activation flags
try:
    from src.analyzers_unified.dynamic_analyzer.auto_dynamic import AutoDynamicAnalyzer

    _HAS_AUTO_DYNAMIC = True
except ImportError:
    _HAS_AUTO_DYNAMIC = False

try:
    from src.analyzers_unified.dynamic_analyzer.android_dynamic.behavior_analyzer import (
        BehaviorPatternAnalyzer,
    )

    _HAS_BEHAVIOR_ANALYZER = True
except ImportError:
    _HAS_BEHAVIOR_ANALYZER = False

try:
    from src.analyzers_unified.dynamic_analyzer.android_dynamic.crypto_hooks.crypto_hook_manager import (
        CryptoHookManager,
    )

    _HAS_CRYPTO_HOOK_MANAGER = True
except ImportError:
    _HAS_CRYPTO_HOOK_MANAGER = False

try:
    from src.analyzers_unified.dynamic_analyzer.wallet_analyzer import WalletSecurityAnalyzer

    _HAS_WALLET_ANALYZER = True
except ImportError:
    _HAS_WALLET_ANALYZER = False

try:
    from src.analyzers_unified.dynamic_analyzer.hook_knowledge_base import HookKnowledgeBase

    _HAS_HOOK_KB = True
except ImportError:
    _HAS_HOOK_KB = False


# =============================================================================
# Frida Dynamic Execution — iter14 新增 (G-28)
# =============================================================================


class DynamicDexTracingInput(BaseModel):
    """trace_dynamic_dex_loading 输入参数"""

    apk_path: str = Field(..., description="APK文件路径")
    workspace_id: str = Field(default="", description="工作空间ID(用于Artifact关联)")


@tool("trace_dynamic_dex_loading", args_schema=DynamicDexTracingInput)
@standardize_tool_output
def trace_dynamic_dex_loading(
    apk_path: str,
    workspace_id: str = "",
) -> Dict[str, Any]:
    """追踪APK运行时动态加载的DEX/JAR文件 — 检测ClassLoader级别的代码注入和热更新。

    Android恶意软件/高级壳保护常使用DexClassLoader/InMemoryDexClassLoader/PathClassLoader
    在运行时动态加载额外DEX文件,绕过静态分析。此Tool检测这些动态加载行为:

    1. 静态分析: 在反编译代码中搜索ClassLoader相关API调用
    2. 资源扫描: 检测APK assets/libs中预置的加密DEX/JAR
    3. Frida Hook脚本: 生成ClassLoader Hook + DEX dump脚本(需设备时执行)
    4. 风险评估: 根据动态加载模式评估安全风险级别

    与execute_auto_unpack的区别:
    - execute_auto_unpack: 针对已知壳的自动脱壳(frida-dexdump/ClassLoader dump)
    - trace_dynamic_dex_loading: 更广泛地追踪所有动态DEX加载行为,
      包括热更新SDK/插件化框架/恶意代码注入等

    最佳使用时机: analyze_manifest/analyze_dex后,发现可疑ClassLoader使用时调用。
    """
    if not Path(apk_path).exists():
        return {"success": False, "error": f"APK文件不存在: {apk_path}"}

    results = {
        "classloader_apis": [],
        "embedded_dex_files": [],
        "dynamic_loading_patterns": [],
        "hot_update_sdks": [],
        "frida_hook_script": "",
        "risk_assessment": {},
    }

    try:
        # === 阶段1: 静态分析 — 搜索ClassLoader API调用 ===
        classloader_patterns = {
            "DexClassLoader": {
                "pattern": r"DexClassLoader|dalvik/system/DexClassLoader",
                "risk": "high",
                "desc": "外部DEX动态加载(文件系统)",
            },
            "InMemoryDexClassLoader": {
                "pattern": r"InMemoryDexClassLoader|dalvik/system/InMemoryDexClassLoader",
                "risk": "critical",
                "desc": "内存DEX加载(无文件落地,极难检测)",
            },
            "PathClassLoader": {
                "pattern": r"PathClassLoader|dalvik/system/PathClassLoader",
                "risk": "medium",
                "desc": "路径DEX加载(可能是正常框架)",
            },
            "BaseDexClassLoader": {
                "pattern": r"BaseDexClassLoader",
                "risk": "medium",
                "desc": "自定义ClassLoader基类",
            },
            "Class.forName": {
                "pattern": r"Class\.forName|java/lang/Class;->forName",
                "risk": "low",
                "desc": "反射类加载(常见但可用于代码隐藏)",
            },
            "loadClass": {
                "pattern": r"loadClass\(|->loadClass",
                "risk": "medium",
                "desc": "动态类加载",
            },
            "defineClass": {
                "pattern": r"defineClass|Unsafe.*defineClass",
                "risk": "critical",
                "desc": "直接字节码注入(高危)",
            },
        }

        # 从APK中提取代码进行搜索
        code_content = ""
        dex_artifacts = ArtifactRegistry.find("analyze_dex")
        decompile_artifacts = ArtifactRegistry.find("decompile_apk")

        if decompile_artifacts and isinstance(decompile_artifacts, dict):
            src_dir = decompile_artifacts.get("output_dir", "")
            if src_dir and os.path.isdir(src_dir):
                # 搜索反编译源码中的ClassLoader使用
                for root, _, files in os.walk(src_dir):
                    for f in files:
                        if f.endswith((".java", ".smali")):
                            fpath = os.path.join(root, f)
                            try:
                                with open(fpath, encoding="utf-8", errors="ignore") as fh:
                                    content = fh.read()
                                    code_content += content + "\n"
                                    if len(code_content) > 5_000_000:
                                        break
                            except OSError:
                                continue
                    if len(code_content) > 5_000_000:
                        break

        if not code_content:
            # 降级: 从APK直接搜索strings
            try:
                with zipfile.ZipFile(apk_path, "r") as zf:
                    for entry in zf.namelist():
                        if entry.endswith(".dex"):
                            dex_data = zf.read(entry)
                            # 搜索DEX中的字符串引用
                            strings = re.findall(rb"[\x20-\x7e]{8,}", dex_data[:2_000_000])
                            code_content += "\n".join(
                                s.decode("ascii", errors="ignore") for s in strings[:5000]
                            )
            except (zipfile.BadZipFile, OSError):
                pass

        # 搜索ClassLoader模式
        for name, info in classloader_patterns.items():
            matches = re.findall(info["pattern"], code_content)
            if matches:
                results["classloader_apis"].append(
                    {
                        "api": name,
                        "count": len(matches),
                        "risk": info["risk"],
                        "description": info["desc"],
                    }
                )

        # === 阶段2: 资源扫描 — 检测预置的加密DEX/JAR ===
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                for entry in zf.namelist():
                    entry_lower = entry.lower()
                    is_suspicious = False
                    reason = ""

                    # 检测隐藏DEX
                    if entry_lower.endswith((".dex", ".jar", ".apk", ".zip")):
                        if "assets/" in entry or "res/raw/" in entry:
                            is_suspicious = True
                            reason = f"预置可执行文件在{entry.split('/')[0]}/目录"

                    # 检测加密DEX(常见扩展名)
                    if entry_lower.endswith((".bin", ".dat", ".enc", ".db", ".cfg")):
                        try:
                            data = zf.read(entry)[:64]
                            # DEX magic: "dex\n"
                            if data[:4] == b"dex\n" or data[:4] == b"\x64\x65\x78\x0a":
                                is_suspicious = True
                                reason = "非DEX扩展名但包含DEX magic bytes"
                            # 高熵值暗示加密
                            elif len(data) >= 32:
                                entropy = _calc_entropy(data)
                                if entropy > 7.5:
                                    is_suspicious = True
                                    reason = f"高熵值({entropy:.2f})暗示加密数据(可能是加密DEX)"
                        except (KeyError, OSError):
                            pass

                    if is_suspicious:
                        _entry_detail = {"path": entry, "reason": reason}
                        try:
                            info = zf.getinfo(entry)
                            _entry_detail["size_bytes"] = info.file_size
                            _entry_detail["compressed_size"] = info.compress_size
                        except KeyError:
                            pass

                        # G-4 Fix: 对高熵assets尝试AES解密
                        if "高熵值" in reason or "加密" in reason:
                            _crypto_keys = ArtifactRegistry.find("hook_crypto_runtime")
                            _secret_keys = ArtifactRegistry.find("scan_hardcoded_secrets")
                            _candidate_keys = []
                            if isinstance(_crypto_keys, dict):
                                for _k in _crypto_keys.get("captured_keys", []):
                                    if isinstance(_k, dict):
                                        _candidate_keys.append(_k.get("key", ""))
                                    elif isinstance(_k, str):
                                        _candidate_keys.append(_k)
                            if isinstance(_secret_keys, dict):
                                for _s in _secret_keys.get("secrets", []):
                                    if isinstance(_s, dict) and _s.get("type", "").startswith(
                                        "aes"
                                    ):
                                        _candidate_keys.append(_s.get("value_preview", ""))

                            if _candidate_keys:
                                try:
                                    from Crypto.Cipher import AES  # nosec B413

                                    _enc_data = zf.read(entry)
                                    for _key_str in _candidate_keys[:5]:
                                        _key_bytes = _key_str.encode("utf-8", errors="ignore")
                                        if len(_key_bytes) not in (16, 24, 32):
                                            _key_bytes = _key_bytes[:16].ljust(16, b"\x00")
                                        for _mode_name, _mode in [
                                            ("ECB", AES.MODE_ECB),
                                            ("CBC", AES.MODE_CBC),
                                        ]:
                                            try:
                                                if _mode == AES.MODE_CBC:
                                                    _iv = _enc_data[:16]
                                                    _cipher = AES.new(_key_bytes, _mode, iv=_iv)
                                                    _dec = _cipher.decrypt(_enc_data[16:80])
                                                else:
                                                    _cipher = AES.new(_key_bytes, _mode)
                                                    _dec = _cipher.decrypt(_enc_data[:64])
                                                if _dec[:4] in (
                                                    b"dex\n",
                                                    b"PK\x03\x04",
                                                    b"\x50\x4b\x03\x04",
                                                ):
                                                    _entry_detail["decryption_success"] = True
                                                    _entry_detail["decryption_mode"] = _mode_name
                                                    _entry_detail["decrypted_magic"] = _dec[
                                                        :4
                                                    ].hex()
                                                    _entry_detail["payload_type"] = (
                                                        "DEX" if _dec[:4] == b"dex\n" else "ZIP/APK"
                                                    )
                                                    break
                                            except Exception:
                                                continue
                                        if _entry_detail.get("decryption_success"):
                                            break
                                except ImportError:
                                    _entry_detail["decryption_note"] = "pycryptodome not available"

                        results["embedded_dex_files"].append(_entry_detail)
        except (zipfile.BadZipFile, OSError):
            pass

        # === 阶段3: 热更新SDK检测 ===
        hot_update_sdks = {
            "tinker": {"pattern": r"com\.tencent\.tinker|tinker_id", "vendor": "Tencent"},
            "sophix": {"pattern": r"com\.taobao\.sophix|SophixManager", "vendor": "Alibaba"},
            "robust": {"pattern": r"com\.meituan\.robust|RobustApkHashUtils", "vendor": "Meituan"},
            "andfix": {"pattern": r"com\.alipay\.euler\.andfix|AndFixManager", "vendor": "Alipay"},
            "nuwa": {"pattern": r"cn\.jiajixin\.nuwa|NuwaApplication", "vendor": "JiaJiXin"},
            "amigo": {"pattern": r"me\.ele\.amigo|Amigo\.work", "vendor": "Ele.me"},
            "dexposed": {
                "pattern": r"com\.taobao\.android\.dexposed|DexposedBridge",
                "vendor": "Alibaba",
            },
            "replugin": {
                "pattern": r"com\.qihoo360\.replugin|RePluginApplication",
                "vendor": "Qihoo360",
            },
            "virtualapk": {"pattern": r"com\.didi\.virtualapk|PluginManager", "vendor": "Didi"},
            "shadow": {"pattern": r"com\.tencent\.shadow|ShadowPluginLoader", "vendor": "Tencent"},
        }

        for sdk_name, sdk_info in hot_update_sdks.items():
            if re.search(sdk_info["pattern"], code_content, re.IGNORECASE):
                results["hot_update_sdks"].append(
                    {
                        "sdk": sdk_name,
                        "vendor": sdk_info["vendor"],
                        "risk": "high" if sdk_name in ("dexposed", "andfix") else "medium",
                        "note": "热更新SDK可绕过应用商店审核直接注入新代码",
                    }
                )

        # === 阶段4: 动态加载模式分析 ===
        patterns = []
        if results["classloader_apis"]:
            critical_apis = [
                a for a in results["classloader_apis"] if a["risk"] in ("critical", "high")
            ]
            if critical_apis:
                patterns.append(
                    {
                        "pattern": "runtime_code_injection",
                        "description": "检测到高危ClassLoader API,应用可在运行时加载任意代码",
                        "apis": [a["api"] for a in critical_apis],
                        "mitigation": "使用Frida Hook DexClassLoader构造函数以dump动态加载的DEX",
                    }
                )

        if results["embedded_dex_files"]:
            patterns.append(
                {
                    "pattern": "embedded_executable_resources",
                    "description": f"检测到{len(results['embedded_dex_files'])}个预置可执行资源",
                    "files": [f["path"] for f in results["embedded_dex_files"][:5]],
                    "mitigation": "提取并反编译预置DEX/JAR文件进行独立分析",
                }
            )

        if results["hot_update_sdks"]:
            patterns.append(
                {
                    "pattern": "hot_update_framework",
                    "description": f"检测到{len(results['hot_update_sdks'])}个热更新SDK",
                    "sdks": [s["sdk"] for s in results["hot_update_sdks"]],
                    "mitigation": "监控热更新补丁下载域名,分析补丁内容",
                }
            )

        results["dynamic_loading_patterns"] = patterns

        # === 阶段5: 生成Frida Hook脚本 ===
        frida_script = _generate_dex_tracing_script()
        results["frida_hook_script"] = frida_script

        # === 阶段6: 风险评估 ===
        risk_score = 0
        risk_factors = []

        for api in results["classloader_apis"]:
            if api["risk"] == "critical":
                risk_score += 30
                risk_factors.append(f"高危API: {api['api']}(×{api['count']})")
            elif api["risk"] == "high":
                risk_score += 20
                risk_factors.append(f"危险API: {api['api']}(×{api['count']})")
            elif api["risk"] == "medium":
                risk_score += 5

        risk_score += len(results["embedded_dex_files"]) * 15
        if results["embedded_dex_files"]:
            risk_factors.append(f"{len(results['embedded_dex_files'])}个预置可执行资源")

        risk_score += len(results["hot_update_sdks"]) * 10
        if results["hot_update_sdks"]:
            risk_factors.append(
                f"热更新SDK: {', '.join(s['sdk'] for s in results['hot_update_sdks'])}"
            )

        risk_score = min(risk_score, 100)

        if risk_score >= 70:
            risk_level = "critical"
        elif risk_score >= 40:
            risk_level = "high"
        elif risk_score >= 15:
            risk_level = "medium"
        else:
            risk_level = "low"

        results["risk_assessment"] = {
            "risk_score": risk_score,
            "risk_level": risk_level,
            "risk_factors": risk_factors,
            "recommendation": (
                "建议使用Frida Hook追踪动态DEX加载并dump加载的代码"
                if risk_score >= 40
                else "动态加载风险较低,常规静态分析已足够"
            ),
        }

        return results

    except Exception as e:
        return {
            "success": False,
            "error": f"动态DEX追踪失败: {e!s}",
            "partial_results": results,
        }


def _calc_entropy(data: bytes) -> float:
    """计算字节数据的Shannon熵"""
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


def _generate_dex_tracing_script() -> str:
    """生成Frida DEX动态加载追踪脚本"""
    return """// iter69: Dynamic DEX Loading Tracer
// Hook所有ClassLoader子类的loadDex/loadClass调用
Java.perform(function() {
    // Hook DexClassLoader构造函数
    var DexClassLoader = Java.use("dalvik.system.DexClassLoader");
    DexClassLoader.$init.overload(
        'java.lang.String', 'java.lang.String',
        'java.lang.String', 'java.lang.ClassLoader'
    ).implementation = function(dexPath, optDir, libPath, parent) {
        console.log("[DEX-TRACE] DexClassLoader: " + dexPath);
        // Dump DEX文件
        try {
            var File = Java.use("java.io.File");
            var f = File.$new(dexPath);
            if (f.exists()) {
                console.log("[DEX-TRACE] Size: " + f.length() + " bytes");
                // 复制DEX到可读目录
                var destPath = "/data/local/tmp/dumped_dex_" + Date.now() + ".dex";
                var src = Java.use("java.io.FileInputStream").$new(f);
                var dst = Java.use("java.io.FileOutputStream").$new(destPath);
                var buf = Java.array('byte', new Array(4096).fill(0));
                var n;
                while ((n = src.read(buf)) > 0) {
                    dst.write(buf, 0, n);
                }
                src.close();
                dst.close();
                console.log("[DEX-TRACE] Dumped to: " + destPath);
            }
        } catch(e) {
            console.log("[DEX-TRACE] Dump failed: " + e);
        }
        return this.$init(dexPath, optDir, libPath, parent);
    };

    // Hook InMemoryDexClassLoader (Android 8+)
    try {
        var InMemoryDexClassLoader = Java.use("dalvik.system.InMemoryDexClassLoader");
        InMemoryDexClassLoader.$init.overload(
            'java.nio.ByteBuffer', 'java.lang.ClassLoader'
        ).implementation = function(buf, parent) {
            console.log("[DEX-TRACE] InMemoryDexClassLoader: buffer size=" + buf.capacity());
            // Dump ByteBuffer内容
            try {
                buf.rewind();
                var bytes = new Array(buf.capacity());
                for (var i = 0; i < buf.capacity(); i++) {
                    bytes[i] = buf.get();
                }
                buf.rewind();
                var destPath = "/data/local/tmp/inmem_dex_" + Date.now() + ".dex";
                var fos = Java.use("java.io.FileOutputStream").$new(destPath);
                fos.write(Java.array('byte', bytes));
                fos.close();
                console.log("[DEX-TRACE] InMemory DEX dumped to: " + destPath);
            } catch(e) {
                console.log("[DEX-TRACE] InMemory dump failed: " + e);
            }
            return this.$init(buf, parent);
        };
    } catch(e) {
        console.log("[DEX-TRACE] InMemoryDexClassLoader not available (Android < 8)");
    }

    // Hook Class.forName for reflection-based loading
    var JavaClass = Java.use("java.lang.Class");
    JavaClass.forName.overload('java.lang.String').implementation = function(name) {
        if (name.indexOf("dex") !== -1 || name.indexOf("plugin") !== -1 ||
            name.indexOf("patch") !== -1 || name.indexOf("hotfix") !== -1) {
            console.log("[DEX-TRACE] Class.forName suspicious: " + name);
        }
        return this.forName(name);
    };

    console.log("[DEX-TRACE] Dynamic DEX loading hooks installed");
});
"""


# =============================================================================
# G-146: 热修复/插件动态代码追踪 (92nd Tool)
# =============================================================================
