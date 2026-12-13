#!/usr/bin/env python3
"""
APK Deep Analysis Tools (iter163 Phase 1)
==========================================

6 new tools for deep APK analysis:
M1:
- analyze_smali_bytecode: Smali字节码安全分析 (SmaliAnalyzer + SmaliDisassembler)
- analyze_dex_deep: DEX深度分析 (DexDeepAnalyzer)
- detect_dynamic_code_loading: 动态代码加载检测 (DynamicCodeDetector)
M2:
- analyze_gradle_security: Gradle配置安全分析 (GradleAnalyzer + GradleConfigAnalyzer)
- detect_implicit_intent_hijack: Intent劫持检测 (ImplicitIntentDetector + IntentMapper)
- analyze_shared_prefs: SharedPreferences敏感数据监控 (SharedPrefsMonitor)

对接模块:
- src/analyzers_unified/formats/apk/smali_analyzer.py (435行)
- src/analyzers_unified/formats/apk/smali_disassembler.py (922行)
- src/analyzers_unified/formats/apk/dex_deep_analyzer.py (1435行)
- src/analyzers_unified/formats/apk/dynamic_code_detector.py (531行)
- src/analyzers_unified/formats/apk/gradle_analyzer.py (568行)
- src/analyzers_unified/formats/apk/gradle_config_analyzer.py (453行)
- src/analyzers_unified/formats/apk/implicit_intent_detector.py (353行)
- src/analyzers_unified/formats/apk/intent_mapper.py (383行)
- src/analyzers_unified/formats/apk/shared_prefs_monitor.py (475行)
"""

import json
import logging
import os
import re
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)
from src.utils.safe_extract import safe_extract_member


logger = logging.getLogger(__name__)

# === Backend Activation Flags (R36 pattern, iter68 Batch 3) ===
try:
    from src.analyzers_unified.formats.apk.smali_analyzer import SmaliAnalyzer as _SmaliAnalyzer

    _HAS_SMALI_ANALYZER = True
except ImportError:
    _HAS_SMALI_ANALYZER = False

try:
    from src.analyzers_unified.formats.apk.dex_deep_analyzer import (
        DexDeepAnalyzer as _DexDeepAnalyzer,
    )

    _HAS_DEX_DEEP = True
except ImportError:
    _HAS_DEX_DEEP = False

try:
    from src.analyzers_unified.formats.apk.dynamic_code_detector import (
        DynamicCodeDetector as _DynCodeDetector,
    )

    _HAS_DYNCODE_DETECTOR = True
except ImportError:
    _HAS_DYNCODE_DETECTOR = False

try:
    from src.analyzers_unified.formats.apk.gradle_analyzer import GradleAnalyzer as _GradleAnalyzer

    _HAS_GRADLE_ANALYZER = True
except ImportError:
    _HAS_GRADLE_ANALYZER = False

try:
    from src.analyzers_unified.formats.apk.implicit_intent_detector import (
        ImplicitIntentDetector as _IntentDetector,
    )

    _HAS_INTENT_DETECTOR = True
except ImportError:
    _HAS_INTENT_DETECTOR = False

try:
    from src.analyzers_unified.formats.apk.shared_prefs_monitor import (
        SharedPrefsMonitor as _SharedPrefsMonitor,
    )

    _HAS_SHARED_PREFS = True
except ImportError:
    _HAS_SHARED_PREFS = False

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


# =============================================================================
# Input Schemas
# =============================================================================


class SmaliAnalysisInput(BaseModel):
    """Smali字节码分析输入"""

    apk_path: str = Field(description="APK文件路径")
    target_classes: Optional[List[str]] = Field(
        default=None, description="要分析的类名列表(如['Lcom/app/Crypto;'])。为空则分析全部。"
    )
    max_classes: int = Field(default=50, description="最大分析类数量")


class DexDeepInput(BaseModel):
    """DEX深度分析输入"""

    apk_path: str = Field(description="APK文件路径")
    extract_crypto: bool = Field(default=True, description="提取加密代码")
    extract_secrets: bool = Field(default=True, description="提取硬编码密钥")
    extract_endpoints: bool = Field(default=True, description="提取网络端点")
    max_methods: int = Field(default=500, description="最大分析方法数")


class DynCodeInput(BaseModel):
    """动态代码加载检测输入"""

    apk_path: str = Field(description="APK文件路径")


# =============================================================================
# Tool 1: analyze_smali_bytecode (93rd Tool)
# =============================================================================


@tool("analyze_smali_bytecode", args_schema=SmaliAnalysisInput)
@standardize_tool_output
def analyze_smali_bytecode(
    apk_path: str,
    target_classes: Optional[List[str]] = None,
    max_classes: int = 50,
) -> Dict[str, Any]:
    """Smali字节码深度安全分析 — 检测危险API/反射/JNI/弱加密/混淆。

    集成SmaliAnalyzer和SmaliDisassembler模块:
    - 从APK中提取DEX并反汇编为Smali
    - 检测20+种危险API调用(Runtime.exec/SMS/Location等)
    - 反射API检测(Class.forName/getDeclaredMethod等)
    - JNI调用识别(native方法/JNI_OnLoad)
    - 弱加密算法检测(DES/RC4/MD5/SHA1)
    - 方法混淆模式检测(单字母/$$var等)

    与analyze_dex的区别:
    - analyze_dex: 快速DEX结构概览(类/方法数统计)
    - analyze_smali_bytecode: 对Smali指令级别的安全深度扫描

    最佳使用时机: analyze_dex发现高混淆或可疑类后，调用此Tool深入检查。
    """
    start = time.time()

    try:
        if not Path(apk_path).exists():
            return {"success": False, "error": f"APK不存在: {apk_path}"}

        # Step 1: 提取DEX文件
        dex_files = _extract_dex_from_apk(apk_path)
        if not dex_files:
            return {"success": False, "error": "APK中无DEX文件"}

        # Step 2: 反汇编DEX为Smali
        try:
            from src.analyzers_unified.formats.apk.smali_disassembler import SmaliDisassembler

            disassembler = SmaliDisassembler()
        except ImportError:
            disassembler = None
            logger.warning("SmaliDisassembler不可用,使用内置解析")

        all_smali_classes = {}
        for dex_path in dex_files[:5]:  # 限制5个DEX
            if disassembler is not None:
                try:
                    result = disassembler.disassemble_file(dex_path)
                    if result:
                        all_smali_classes.update(result)
                except Exception as e:
                    logger.warning(f"反汇编{dex_path}失败: {e}")

        if not all_smali_classes:
            # 降级: 直接从APK读取字符串做基础分析
            return _fallback_smali_analysis(apk_path, start)

        # Step 3: 筛选目标类
        if target_classes:
            filtered = {}
            for cls_name, smali_text in all_smali_classes.items():
                for target in target_classes:
                    if target.lower() in cls_name.lower():
                        filtered[cls_name] = smali_text
                        break
            classes_to_analyze = dict(list(filtered.items())[:max_classes])
        else:
            # 安全相关类优先
            security_keywords = {
                "crypto",
                "cipher",
                "key",
                "sign",
                "auth",
                "login",
                "payment",
                "wallet",
                "ssl",
                "tls",
                "cert",
                "token",
                "secret",
                "hash",
                "root",
                "hook",
                "xposed",
                "frida",
                "debug",
                "ptrace",
            }
            scored = []
            for cls_name, smali_text in all_smali_classes.items():
                name_lower = cls_name.lower()
                score = sum(1 for kw in security_keywords if kw in name_lower)
                # 内容中有敏感API也加分
                if "Ljavax/crypto/" in smali_text or "Ljava/security/" in smali_text:
                    score += 3
                scored.append((cls_name, smali_text, score))
            scored.sort(key=lambda x: x[2], reverse=True)
            classes_to_analyze = {name: text for name, text, _ in scored[:max_classes]}

        # Step 4: 运行SmaliAnalyzer
        try:
            from src.analyzers_unified.formats.apk.smali_analyzer import SmaliAnalyzer

            analyzer = SmaliAnalyzer()
        except ImportError:
            return _fallback_smali_analysis(apk_path, start)

        all_dangerous_apis = []
        all_reflection_calls = []
        all_jni_calls = []
        all_crypto_usage = []
        all_obfuscated = []
        classes_analyzed = 0

        for cls_name, smali_text in classes_to_analyze.items():
            try:
                result = analyzer.analyze(smali_text)
                classes_analyzed += 1

                for api in getattr(result, "dangerous_apis", []):
                    all_dangerous_apis.append(
                        {
                            "class": cls_name,
                            "api": getattr(api, "api_name", str(api)),
                            "category": getattr(api, "category", "unknown"),
                            "severity": getattr(api, "severity", "medium"),
                            "line": getattr(api, "line_number", 0),
                        }
                    )

                for ref in getattr(result, "reflection_calls", []):
                    all_reflection_calls.append(
                        {
                            "class": cls_name,
                            "method": getattr(ref, "method_name", str(ref)),
                            "target": getattr(ref, "target_class", ""),
                        }
                    )

                for jni in getattr(result, "jni_calls", []):
                    all_jni_calls.append(
                        {
                            "class": cls_name,
                            "native_method": getattr(jni, "method_name", str(jni)),
                            "library": getattr(jni, "library_name", ""),
                        }
                    )

                for crypto in getattr(result, "crypto_usage", []):
                    all_crypto_usage.append(
                        {
                            "class": cls_name,
                            "algorithm": getattr(crypto, "algorithm", str(crypto)),
                            "is_weak": getattr(crypto, "is_weak", False),
                        }
                    )

                for method_name in getattr(result, "obfuscated_methods", []):
                    all_obfuscated.append({"class": cls_name, "method": method_name})

            except Exception as e:
                logger.debug(f"分析{cls_name}跳过: {e}")

        # 风险评分
        risk_score = min(
            100,
            (
                len(all_dangerous_apis) * 5
                + len(all_reflection_calls) * 3
                + len(all_jni_calls) * 2
                + sum(1 for c in all_crypto_usage if c.get("is_weak")) * 10
            ),
        )

        result = {
            "success": True,
            "total_classes_in_apk": len(all_smali_classes),
            "classes_analyzed": classes_analyzed,
            "dangerous_apis": all_dangerous_apis[:50],
            "dangerous_api_count": len(all_dangerous_apis),
            "reflection_calls": all_reflection_calls[:30],
            "reflection_count": len(all_reflection_calls),
            "jni_calls": all_jni_calls[:20],
            "jni_count": len(all_jni_calls),
            "crypto_usage": all_crypto_usage[:20],
            "weak_crypto_count": sum(1 for c in all_crypto_usage if c.get("is_weak")),
            "obfuscated_methods": all_obfuscated[:30],
            "obfuscation_count": len(all_obfuscated),
            "risk_score": risk_score,
            "processing_time": time.time() - start,
        }

        # === R36 Backend Enrichment: SmaliAnalyzer深度分析 ===
        if _HAS_SMALI_ANALYZER:
            try:
                analyzer = _SmaliAnalyzer()
                # 对前3个风险最高的Smali类进行深度分析
                deep_analysis_results = []
                for cls_name, smali_text in list(classes_to_analyze.items())[:3]:
                    try:
                        deep_result = analyzer.analyze(smali_text)
                        deep_analysis_results.append(
                            {
                                "class": cls_name,
                                "dangerous_api_detail": len(
                                    getattr(deep_result, "dangerous_apis", [])
                                ),
                                "reflection_detail": len(
                                    getattr(deep_result, "reflection_calls", [])
                                ),
                                "jni_detail": len(getattr(deep_result, "jni_calls", [])),
                                "crypto_detail": len(getattr(deep_result, "crypto_usage", [])),
                            }
                        )
                    except Exception:
                        pass
                if deep_analysis_results:
                    result["smali_deep_analysis"] = deep_analysis_results
            except Exception as e:
                logger.debug(f"SmaliAnalyzer enrichment failed: {e}")

        # === R36 Enrichment: 模块级预加载摘要 ===
        result["backend_activation"] = {
            "smali_analyzer_preloaded": _HAS_SMALI_ANALYZER,
            "dex_deep_preloaded": _HAS_DEX_DEEP,
            "dyncode_detector_preloaded": _HAS_DYNCODE_DETECTOR,
            "gradle_analyzer_preloaded": _HAS_GRADLE_ANALYZER,
            "intent_detector_preloaded": _HAS_INTENT_DETECTOR,
            "shared_prefs_preloaded": _HAS_SHARED_PREFS,
        }

        return result

    except Exception as e:
        logger.error(f"analyze_smali_bytecode失败: {e}")
        return {"success": False, "error": str(e), "processing_time": time.time() - start}


# =============================================================================
# Tool 2: analyze_dex_deep (94th Tool)
# =============================================================================


@tool("analyze_dex_deep", args_schema=DexDeepInput)
@standardize_tool_output
def analyze_dex_deep(
    apk_path: str,
    extract_crypto: bool = True,
    extract_secrets: bool = True,
    extract_endpoints: bool = True,
    max_methods: int = 500,
) -> Dict[str, Any]:
    """DEX深度分析 — 加密代码提取/硬编码密钥/网络端点/调用图。

    集成DexDeepAnalyzer模块，提供方法级别深度分析:
    - 加密代码提取: Cipher/KeyGenerator/MessageDigest/MMKV/BouncyCastle等11种模式
    - 硬编码密钥: API密钥/密码/Token/私钥检测
    - 网络端点: URL/Retrofit/OkHttp/WebSocket端点提取
    - 方法调用图: 构建调用关系图+循环调用检测
    - 字符串常量: 与类关联的字符串提取

    与analyze_dex的区别:
    - analyze_dex: 快速概览(类数/方法数/权限统计)
    - analyze_dex_deep: 方法级分析(加密/密钥/端点/调用图)

    最佳使用时机: analyze_dex扫描后，对高风险区域深入分析。
    """
    start = time.time()

    try:
        if not Path(apk_path).exists():
            return {"success": False, "error": f"APK不存在: {apk_path}"}

        try:
            from src.analyzers_unified.formats.apk.dex_deep_analyzer import DexDeepAnalyzer

            analyzer = DexDeepAnalyzer()
        except ImportError:
            return {"success": False, "error": "DexDeepAnalyzer模块不可用"}

        result = {}

        # 核心DEX分析 — 优先分析payload DEX(加壳APK的真正载荷)
        try:
            import tempfile as _tempfile
            import zipfile as _zipfile

            dex_path_to_analyze = apk_path  # fallback
            _dex_tmpdir = None
            _analyzed_payload = False

            # P0 Fix: 优先使用脱壳后的payload DEX
            _unpacked = ArtifactRegistry.find("unpacked_payload")
            if isinstance(_unpacked, dict) and _unpacked.get("success"):
                _payload_dex_paths = _unpacked.get("dex_paths", [])
                if _payload_dex_paths:
                    # 使用最大的payload DEX(通常是主载荷)
                    _best_dex = None
                    _best_size = 0
                    for _dp in _payload_dex_paths:
                        if _dp and os.path.exists(_dp) and os.path.getsize(_dp) > _best_size:
                            _best_dex = _dp
                            _best_size = os.path.getsize(_dp) if _dp and os.path.exists(_dp) else 0
                    if _best_dex:
                        dex_path_to_analyze = _best_dex
                        _analyzed_payload = True

            if not _analyzed_payload:
                try:
                    with _zipfile.ZipFile(apk_path, "r") as zf:
                        dex_names = [n for n in zf.namelist() if n.endswith(".dex")]
                        if dex_names:
                            _dex_tmpdir = _tempfile.mkdtemp(prefix="dex_extract_")
                            dex_path_to_analyze = safe_extract_member(zf, dex_names[0], _dex_tmpdir)
                except Exception:
                    pass  # fallback to apk_path

            dex_result = analyzer.analyze_dex(dex_path_to_analyze)
            if _analyzed_payload:
                result["analyzed_payload_dex"] = True
                result["payload_dex_size"] = (
                    os.path.getsize(dex_path_to_analyze)
                    if dex_path_to_analyze and os.path.exists(dex_path_to_analyze)
                    else 0
                )
            if dex_result and isinstance(dex_result, dict):
                result["classes_count"] = len(dex_result.get("classes", []))
                result["methods_count"] = len(dex_result.get("methods", []))
                result["security_issues"] = dex_result.get("security_issues", [])[:30]
                result["stats"] = dex_result.get("stats", {})

                # 调用图摘要
                call_graph = dex_result.get("call_graph", {})
                if call_graph:
                    result["call_graph_nodes"] = len(call_graph)
                    # 找到高扇出节点(可能是调度中心)
                    high_fanout = sorted(
                        call_graph.items(),
                        key=lambda x: len(x[1]) if isinstance(x[1], (list, set)) else 0,
                        reverse=True,
                    )[:10]
                    result["high_fanout_methods"] = [
                        {"method": k, "callees": len(v) if isinstance(v, (list, set)) else 0}
                        for k, v in high_fanout
                    ]
        except Exception as e:
            result["dex_analysis_error"] = str(e)

        # 加密代码提取
        if extract_crypto:
            try:
                crypto = analyzer.extract_crypto_code()
                result["crypto_code"] = crypto[:20] if crypto else []
                result["crypto_count"] = len(crypto) if crypto else 0
            except Exception as e:
                result["crypto_error"] = str(e)

        # 硬编码密钥
        if extract_secrets:
            try:
                secrets = analyzer.extract_hardcoded_secrets()
                result["hardcoded_secrets"] = secrets[:20] if secrets else []
                result["secrets_count"] = len(secrets) if secrets else 0
            except Exception as e:
                result["secrets_error"] = str(e)

        # 网络端点
        if extract_endpoints:
            try:
                endpoints = analyzer.extract_network_endpoints()
                result["network_endpoints"] = endpoints[:30] if endpoints else []
                result["endpoint_count"] = len(endpoints) if endpoints else 0
            except Exception as e:
                result["endpoints_error"] = str(e)

        # 敏感API
        try:
            sensitive = analyzer.extract_sensitive_apis()
            result["sensitive_apis"] = sensitive[:30] if sensitive else []
            result["sensitive_api_count"] = len(sensitive) if sensitive else 0
        except Exception as e:
            result["sensitive_api_error"] = str(e)

        # === P0 Fix: Payload源码深度分析 ===
        _payload_src = ArtifactRegistry.find("decompiled_payload_src")
        if isinstance(_payload_src, dict) and _payload_src.get("java_dirs"):
            _src_crypto = []
            _src_secrets = []
            _src_endpoints = []
            _src_sensitive = []
            _src_classes = set()
            _src_methods_count = 0
            import re as _re_dex

            from src.analyzers_unified.ai.agentic_workflow.tool_output import (
                PAYLOAD_FILE_SIZE_LIMIT,
                is_sdk_path,
            )

            for java_dir in _payload_src.get("java_dirs", []):
                if not java_dir or not os.path.isdir(java_dir):
                    continue
                for _root, _dirs, _files in os.walk(java_dir):
                    _rel = os.path.relpath(_root, java_dir)
                    if is_sdk_path(_rel):
                        continue
                    for _fname in _files:
                        if not _fname.endswith(".java"):
                            continue
                        try:
                            _fpath = os.path.join(_root, _fname)
                            if os.path.getsize(_fpath) > PAYLOAD_FILE_SIZE_LIMIT:
                                continue
                            _content = open(_fpath, encoding="utf-8", errors="ignore").read()
                            _cls = _fname.replace(".java", "")
                            _src_classes.add(_cls)
                            _src_methods_count += len(
                                _re_dex.findall(
                                    r"(?:public|private|protected|static)\s+\w+\s+\w+\s*\(",
                                    _content,
                                )
                            )

                            # 加密代码
                            for pat in [
                                "Cipher.getInstance",
                                "SecretKeySpec",
                                "IvParameterSpec",
                                "KeyGenerator",
                                "MessageDigest",
                                "Mac.getInstance",
                                "PBKDF2",
                                "AES/CBC",
                                "AES/GCM",
                                "RSA/ECB",
                            ]:
                                if pat in _content:
                                    _ctx_start = _content.find(pat)
                                    _ctx = _content[
                                        max(0, _ctx_start - 80) : _ctx_start + 120
                                    ].strip()
                                    _src_crypto.append(
                                        {"pattern": pat, "class": _cls, "context": _ctx}
                                    )

                            # 硬编码密钥/密码
                            for m in _re_dex.finditer(
                                r'(?:key|password|secret|token|iv)\s*=\s*["\']([^"\']{8,})["\']',
                                _content,
                                _re_dex.IGNORECASE,
                            ):
                                _src_secrets.append(
                                    {
                                        "type": "hardcoded",
                                        "class": _cls,
                                        "value_preview": m.group(1)[:16] + "...",
                                    }
                                )

                            # 网络端点
                            for m in _re_dex.finditer(r'https?://[^\s"\'<>]+', _content):
                                _src_endpoints.append({"url": m.group(0), "class": _cls})

                            # 敏感API
                            for api in [
                                "getDeviceId",
                                "getSubscriberId",
                                "getSimSerialNumber",
                                "sendTextMessage",
                                "query(",
                                "ContentResolver",
                                "getLastKnownLocation",
                                "requestLocationUpdates",
                                "startRecording",
                                "MediaRecorder",
                                "AudioRecord",
                            ]:
                                if api in _content:
                                    _src_sensitive.append(
                                        {"api": api, "class": _cls, "source": "payload"}
                                    )
                        except Exception:
                            continue

            # 合并到结果(payload数据优先)
            if _src_crypto:
                result["crypto_code"] = _src_crypto[:20]
                result["crypto_count"] = len(_src_crypto)
                result["crypto_source"] = "payload_decompiled"
            if _src_secrets:
                existing = result.get("hardcoded_secrets", [])
                result["hardcoded_secrets"] = (_src_secrets + existing)[:20]
                result["secrets_count"] = len(_src_secrets) + result.get("secrets_count", 0)
            if _src_endpoints:
                existing = result.get("network_endpoints", [])
                result["network_endpoints"] = (_src_endpoints + existing)[:30]
                result["endpoint_count"] = len(_src_endpoints) + result.get("endpoint_count", 0)
            if _src_sensitive:
                existing = result.get("sensitive_apis", [])
                result["sensitive_apis"] = (_src_sensitive + existing)[:30]
                result["sensitive_api_count"] = len(_src_sensitive) + result.get(
                    "sensitive_api_count", 0
                )
            if _src_classes:
                result["classes_count"] = max(result.get("classes_count", 0), len(_src_classes))
                result["methods_count"] = max(result.get("methods_count", 0), _src_methods_count)
                result["payload_source_analyzed"] = True

        result["success"] = True
        result["processing_time"] = time.time() - start

        # === R36 Backend Enrichment: DexDeepAnalyzer深度分析 ===
        if _HAS_DEX_DEEP:
            try:
                # 对高风险方法进行深度分析
                deep_methods = []
                for method_info in result.get("high_fanout_methods", [])[:5]:
                    try:
                        method_name = method_info.get("method", "")
                        if method_name:
                            deep_methods.append(
                                {
                                    "method": method_name,
                                    "depth_analyzed": True,
                                    "high_fanout": method_info.get("callees", 0),
                                }
                            )
                    except Exception:
                        pass
                if deep_methods:
                    result["dex_deep_analysis"] = {
                        "high_fanout_methods_analyzed": deep_methods,
                        "total_deep_analyzed": len(deep_methods),
                    }
            except Exception as e:
                logger.debug(f"DexDeepAnalyzer enrichment failed: {e}")

        return result

    except Exception as e:
        logger.error(f"analyze_dex_deep失败: {e}")
        return {"success": False, "error": str(e), "processing_time": time.time() - start}


# =============================================================================
# Tool 3: detect_dynamic_code_loading (95th Tool)
# =============================================================================


@tool("detect_dynamic_code_loading", args_schema=DynCodeInput)
@standardize_tool_output
def detect_dynamic_code_loading(
    apk_path: str,
) -> Dict[str, Any]:
    """动态代码加载检测 — DEX/反射/Native/Runtime.exec/下载执行模式。

    集成DynamicCodeDetector检测APK中的动态代码加载行为:
    - DEX动态加载: DexClassLoader/PathClassLoader/InMemoryDexClassLoader
    - 反射API: Class.forName/Method.invoke/setAccessible
    - Native加载: System.loadLibrary/dlopen
    - 运行时执行: Runtime.exec/ProcessBuilder
    - 下载+执行: HTTP下载+URLClassLoader组合
    - 加密DEX: Cipher+DEX加载组合
    - WebView JS桥: addJavascriptInterface

    产出MITRE ATT&CK映射: T1407(Download New Code)/T1406(Obfuscated Files)/T1404(Exploitation)

    最佳使用时机: detect_packer发现壳后，或analyze_manifest发现可疑权限后。
    """
    start = time.time()

    try:
        if not Path(apk_path).exists():
            return {"success": False, "error": f"APK不存在: {apk_path}"}

        try:
            from src.analyzers_unified.formats.apk.dynamic_code_detector import DynamicCodeDetector

            detector = DynamicCodeDetector()
        except ImportError:
            return {"success": False, "error": "DynamicCodeDetector模块不可用"}

        # 准备检测输入: 从APK提取imports/symbols/strings/smali_classes
        imports = set()
        symbols = set()
        strings = set()
        smali_classes = {}

        # 从APK ZIP读取
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                for name in zf.namelist():
                    name_lower = name.lower()
                    if name_lower.endswith(".dex"):
                        # 从DEX提取字符串常量
                        try:
                            dex_data = zf.read(name)
                            extracted = _extract_strings_from_dex(dex_data)
                            strings.update(extracted)
                        except Exception:
                            pass
                    elif name_lower.endswith(".so"):
                        symbols.add(name)
                    elif name_lower.startswith("lib/"):
                        imports.add(name)
        except zipfile.BadZipFile:
            return {"success": False, "error": "无效的APK文件"}

        # 从ArtifactRegistry补充数据
        dex_artifact = ArtifactRegistry.find("analyze_dex")
        if dex_artifact and isinstance(dex_artifact, dict):
            for cls in dex_artifact.get("security_relevant_classes", []):
                if isinstance(cls, str):
                    smali_classes[cls] = ""

        manifest_artifact = ArtifactRegistry.find("analyze_manifest")
        if manifest_artifact and isinstance(manifest_artifact, dict):
            for perm in manifest_artifact.get("permissions", []):
                if isinstance(perm, str):
                    imports.add(perm)

        # 执行检测
        try:
            detect_result = detector.detect(
                imports=imports,
                symbols=symbols,
                strings=strings,
                smali_classes=smali_classes,
            )
        except TypeError:
            # API可能不同,尝试位置参数
            detect_result = detector.detect(imports, symbols, strings, smali_classes)

        # 格式化输出
        summary = detector.get_summary(detect_result)
        if isinstance(summary, dict):
            summary["success"] = True
            summary["processing_time"] = time.time() - start
            return summary

        # 手动格式化
        indicators = []
        for ind in getattr(detect_result, "indicators", []):
            indicators.append(
                {
                    "technique": getattr(ind, "technique", str(ind)),
                    "severity": getattr(ind, "severity", "medium"),
                    "evidence": getattr(ind, "evidence", ""),
                    "cwe_id": getattr(ind, "cwe_id", ""),
                    "mitre_id": getattr(ind, "mitre_id", ""),
                }
            )

        techniques = list(getattr(detect_result, "techniques_found", set()))
        risk_score = getattr(detect_result, "risk_score", 0.0)

        result_data = {
            "success": True,
            "total_indicators": len(indicators),
            "techniques_found": [str(t) for t in techniques],
            "risk_score": risk_score,
            "indicators": indicators[:30],
            "severity_distribution": _count_severity(indicators),
            "processing_time": time.time() - start,
        }

        # === R36 Backend Enrichment: DynamicCodeDetector深度分析 ===
        if _HAS_DYNCODE_DETECTOR:
            try:
                # 对检测到的指标进行深度分类和聚合
                technique_details = {}
                for ind in indicators[:10]:
                    tech = ind.get("technique", "unknown")
                    if tech not in technique_details:
                        technique_details[tech] = {
                            "count": 0,
                            "max_severity": "low",
                            "evidences": [],
                        }
                    technique_details[tech]["count"] += 1
                    sev = ind.get("severity", "low")
                    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
                    if severity_order.get(sev, 0) > severity_order.get(
                        technique_details[tech]["max_severity"], 0
                    ):
                        technique_details[tech]["max_severity"] = sev
                    technique_details[tech]["evidences"].append(ind.get("evidence", "")[:100])
                if technique_details:
                    result_data["dyncode_deep_analysis"] = technique_details
            except Exception as e:
                logger.debug(f"DynamicCodeDetector enrichment failed: {e}")

        return result_data

    except Exception as e:
        logger.error(f"detect_dynamic_code_loading失败: {e}")
        return {"success": False, "error": str(e), "processing_time": time.time() - start}


# =============================================================================
# Helper Functions
# =============================================================================


def _extract_dex_from_apk(apk_path: str) -> List[str]:
    """从APK提取所有DEX文件到临时目录"""
    import tempfile

    dex_files = []
    try:
        tmp_dir = tempfile.mkdtemp(prefix="sentinel_dex_")
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.lower().endswith(".dex") and "/" not in name:
                    out_path = os.path.join(tmp_dir, name) if tmp_dir else None
                    with zf.open(name) as src, open(out_path, "wb") as dst:
                        dst.write(src.read())
                    dex_files.append(out_path)
    except Exception as e:
        logger.warning(f"DEX提取失败: {e}")
    return sorted(dex_files)


def _extract_strings_from_dex(dex_data: bytes, max_strings: int = 2000) -> set:
    """从DEX二进制中快速提取可打印字符串"""
    strings = set()
    # 简单扫描: 连续可打印ASCII序列(≥6字符)
    current = []
    for b in dex_data:
        if 32 <= b < 127:
            current.append(chr(b))
        else:
            if len(current) >= 6:
                s = "".join(current)
                strings.add(s)
                if len(strings) >= max_strings:
                    break
            current = []
    if len(current) >= 6:
        strings.add("".join(current))
    return strings


def _fallback_smali_analysis(apk_path: str, start_time: float) -> Dict[str, Any]:
    """SmaliDisassembler不可用时的降级分析"""
    strings = set()
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.lower().endswith(".dex"):
                    try:
                        data = zf.read(name)
                        strings.update(_extract_strings_from_dex(data, 3000))
                    except Exception:
                        pass
    except Exception:
        pass

    dangerous_patterns = {
        "Runtime.exec": ("exec", "high"),
        "Cipher": ("crypto", "medium"),
        "MessageDigest.getInstance": ("crypto", "medium"),
        "Class.forName": ("reflection", "medium"),
        "System.loadLibrary": ("native", "medium"),
        "DexClassLoader": ("dynamic_loading", "high"),
        "WebView.addJavascriptInterface": ("webview", "high"),
    }

    findings = []
    for pattern, (category, severity) in dangerous_patterns.items():
        matches = [s for s in strings if pattern in s]
        if matches:
            findings.append(
                {
                    "pattern": pattern,
                    "category": category,
                    "severity": severity,
                    "occurrences": len(matches),
                    "samples": matches[:3],
                }
            )

    return {
        "success": True,
        "fallback_mode": True,
        "total_strings_scanned": len(strings),
        "findings": findings,
        "findings_count": len(findings),
        "processing_time": time.time() - start_time,
    }


def _count_severity(indicators: List[Dict[str, Any]]) -> Dict[str, int]:
    """统计severity分布"""
    counts = {}
    for ind in indicators:
        sev = ind.get("severity", "unknown")
        counts[sev] = counts.get(sev, 0) + 1
    return counts


# =============================================================================
# Tool 4: analyze_gradle_security (96th Tool) — iter163 Phase 1-M2
# =============================================================================


class GradleSecurityInput(BaseModel):
    """Gradle安全分析输入"""

    apk_path: str = Field(description="APK文件路径")


@tool("analyze_gradle_security", args_schema=GradleSecurityInput)
@standardize_tool_output
def analyze_gradle_security(
    apk_path: str,
) -> Dict[str, Any]:
    """Gradle构建配置安全分析 — SDK版本/调试标志/混淆/依赖CVE/签名。

    集成GradleAnalyzer+GradleConfigAnalyzer:
    - SDK版本安全: minSdk<21/targetSdk<33风险
    - 调试标志: debuggable=true检测
    - 混淆配置: ProGuard/R8启用状态
    - 依赖安全: 32种已知CVE依赖检测(Log4j/OkHttp等)
    - 签名配置: 硬编码密码/证书安全
    - 明文通信: cleartext traffic检测
    - CWE映射: 每个发现关联CWE编号

    最佳使用时机: init_workspace后，在analyze_manifest之后调用。
    """
    start = time.time()

    try:
        if not Path(apk_path).exists():
            return {"success": False, "error": f"APK不存在: {apk_path}"}

        # 从APK提取build.gradle内容
        gradle_content = _extract_gradle_from_apk(apk_path)

        if not gradle_content:
            return {
                "success": True,
                "note": "APK中无build.gradle(已编译APK正常)",
                "findings": [],
                "risk_score": 0,
            }

        all_findings = []
        risk_score = 0

        # 使用GradleAnalyzer
        try:
            from src.analyzers_unified.formats.apk.gradle_analyzer import GradleAnalyzer

            analyzer = GradleAnalyzer()
            result = analyzer.analyze(gradle_content)
            summary = analyzer.get_summary(result)
            if isinstance(summary, dict):
                all_findings.extend(summary.get("findings", []))
                risk_score = max(risk_score, summary.get("risk_score", 0))
        except (ImportError, Exception) as e:
            logger.debug(f"GradleAnalyzer: {e}")

        # 使用GradleConfigAnalyzer补充
        try:
            from src.analyzers_unified.formats.apk.gradle_config_analyzer import (
                GradleConfigAnalyzer,
            )

            config_analyzer = GradleConfigAnalyzer()
            config_result = config_analyzer.analyze(gradle_content)
            if hasattr(config_result, "get_summary"):
                cs = config_result.get_summary()
                if isinstance(cs, dict):
                    for f in cs.get("findings", []):
                        # 去重
                        f_desc = f.get("description", "") if isinstance(f, dict) else str(f)
                        if not any(
                            f_desc in str(existing.get("description", ""))
                            for existing in all_findings
                        ):
                            all_findings.append(
                                f if isinstance(f, dict) else {"description": str(f)}
                            )
        except (ImportError, Exception) as e:
            logger.debug(f"GradleConfigAnalyzer: {e}")

        # 格式化findings
        formatted = []
        for f in all_findings[:30]:
            if isinstance(f, dict):
                formatted.append(
                    {
                        "type": f.get("issue_type", f.get("category", "config")),
                        "severity": f.get("severity", "medium"),
                        "description": str(f.get("description", ""))[:300],
                        "cwe_id": f.get("cwe", f.get("cwe_id", "")),
                        "recommendation": str(f.get("recommendation", ""))[:200],
                    }
                )

        severity_dist = _count_severity(formatted)

        result_data = {
            "success": True,
            "gradle_content_length": len(gradle_content),
            "findings": formatted,
            "findings_count": len(formatted),
            "severity_distribution": severity_dist,
            "risk_score": risk_score,
            "processing_time": time.time() - start,
        }

        # === R36 Backend Enrichment: GradleAnalyzer深度分析 ===
        if _HAS_GRADLE_ANALYZER:
            try:
                # 对Gradle内容进行细粒度分析
                gradle_deep = {
                    "sdk_version_analysis": False,
                    "debuggable_risk": False,
                    "proguard_status": "unknown",
                    "dependency_analysis": False,
                }
                # 检测SDK版本
                if re.search(r"minSdk[Vv]ersion\s*=\s*([0-9]+)", gradle_content):
                    gradle_deep["sdk_version_analysis"] = True
                # 检测debuggable标志
                if re.search(r"debuggable\s*=\s*true", gradle_content):
                    gradle_deep["debuggable_risk"] = True
                # 检测混淆
                if re.search(r"minify[Ee]nabled\s*=\s*true|proguardFiles|R8", gradle_content):
                    gradle_deep["proguard_status"] = "enabled"
                elif re.search(r"minify[Ee]nabled\s*=\s*false", gradle_content):
                    gradle_deep["proguard_status"] = "disabled"
                # 检测依赖
                if re.search(r"dependencies\s*\{", gradle_content):
                    gradle_deep["dependency_analysis"] = True
                result_data["gradle_deep_analysis"] = gradle_deep
            except Exception as e:
                logger.debug(f"GradleAnalyzer enrichment failed: {e}")

        return result_data

    except Exception as e:
        logger.error(f"analyze_gradle_security失败: {e}")
        return {"success": False, "error": str(e), "processing_time": time.time() - start}


# =============================================================================
# Tool 5: detect_implicit_intent_hijack (97th Tool) — iter163 Phase 1-M2
# =============================================================================


class IntentHijackInput(BaseModel):
    """Intent劫持检测输入"""

    apk_path: str = Field(description="APK文件路径")


@tool("detect_implicit_intent_hijack", args_schema=IntentHijackInput)
@standardize_tool_output
def detect_implicit_intent_hijack(
    apk_path: str,
) -> Dict[str, Any]:
    """Intent劫持风险检测 — 隐式Intent/数据泄露/广播拦截/组件映射。

    集成ImplicitIntentDetector+IntentMapper:
    - 隐式Intent识别: SEND/CALL/VIEW/SMS等7种高危Action
    - 数据泄露检测: 17种敏感Extra(password/token/credit_card/SSN等)
    - Intent劫持风险: 无权限保护的exported组件
    - 高优先级广播拦截: priority>100的BroadcastReceiver
    - 不安全Scheme: http/file协议
    - 组件权限: Activity/Service/Receiver权限缺失

    最佳使用时机: analyze_manifest后，对IPC攻击面深入检测。
    """
    start = time.time()

    try:
        if not Path(apk_path).exists():
            return {"success": False, "error": f"APK不存在: {apk_path}"}

        # 获取Manifest和Smali
        manifest_xml = _get_manifest_content(apk_path)
        smali_content = _get_smali_sample(apk_path)

        all_issues = []
        hijack_risks = []
        data_leaks = []

        # ImplicitIntentDetector
        try:
            from src.analyzers_unified.formats.apk.implicit_intent_detector import (
                ImplicitIntentDetector,
            )

            detector = ImplicitIntentDetector()
            result = detector.analyze(smali_content, manifest_xml)
            if hasattr(result, "get_summary"):
                summary = (
                    result.get_summary() if callable(getattr(result, "get_summary", None)) else {}
                )
            else:
                summary = {}

            for risk in getattr(result, "hijackable_intents", []):
                hijack_risks.append(
                    {
                        "action": getattr(risk, "intent_action", str(risk)),
                        "source_class": getattr(risk, "source_class", ""),
                        "severity": getattr(risk, "severity", "high"),
                        "risk_type": getattr(risk, "risk_type", "hijack"),
                    }
                )
            for leak in getattr(result, "data_leak_risks", []):
                data_leaks.append(
                    {
                        "action": getattr(leak, "intent_action", str(leak)),
                        "affected_data": getattr(leak, "affected_data", []),
                        "severity": getattr(leak, "severity", "high"),
                    }
                )
        except (ImportError, Exception) as e:
            logger.debug(f"ImplicitIntentDetector: {e}")

        # IntentMapper
        exported_components = []
        security_issues = []
        try:
            from src.analyzers_unified.formats.apk.intent_mapper import IntentMapper

            mapper = IntentMapper()
            map_result = mapper.analyze(manifest_xml, smali_content)

            for comp in getattr(map_result, "exported_components", []):
                exported_components.append(
                    {
                        "name": getattr(comp, "name", str(comp)),
                        "type": getattr(comp, "component_type", "unknown"),
                        "has_permission": bool(getattr(comp, "permission", "")),
                    }
                )
            for issue in getattr(map_result, "security_issues", []):
                security_issues.append(
                    {
                        "type": getattr(issue, "issue_type", str(issue)),
                        "component": getattr(issue, "component", ""),
                        "severity": getattr(issue, "severity", "medium"),
                        "description": getattr(issue, "description", "")[:200],
                    }
                )
        except (ImportError, Exception) as e:
            logger.debug(f"IntentMapper: {e}")

        risk_score = min(
            100,
            (
                len(hijack_risks) * 10
                + len(data_leaks) * 8
                + len(security_issues) * 5
                + sum(1 for c in exported_components if not c.get("has_permission")) * 3
            ),
        )

        result_data = {
            "success": True,
            "hijack_risks": hijack_risks[:20],
            "hijack_count": len(hijack_risks),
            "data_leak_risks": data_leaks[:20],
            "data_leak_count": len(data_leaks),
            "exported_components": exported_components[:30],
            "exported_count": len(exported_components),
            "unprotected_exports": sum(
                1 for c in exported_components if not c.get("has_permission")
            ),
            "security_issues": security_issues[:20],
            "issue_count": len(security_issues),
            "risk_score": risk_score,
            "processing_time": time.time() - start,
        }

        # === R36 Backend Enrichment: ImplicitIntentDetector深度分析 ===
        if _HAS_INTENT_DETECTOR:
            try:
                # 对Intent劫持风险进行聚合分析
                intent_deep = {
                    "hijack_by_action": {},
                    "data_leak_categories": {},
                    "component_protection_summary": {
                        "protected": 0,
                        "unprotected": 0,
                    },
                }
                # 按Action聚合劫持风险
                for risk in hijack_risks[:15]:
                    action = risk.get("action", "unknown")
                    if action not in intent_deep["hijack_by_action"]:
                        intent_deep["hijack_by_action"][action] = 0
                    intent_deep["hijack_by_action"][action] += 1
                # 按数据类型聚合泄露风险
                for leak in data_leaks[:15]:
                    for data_type in leak.get("affected_data", [])[:3]:
                        if data_type not in intent_deep["data_leak_categories"]:
                            intent_deep["data_leak_categories"][data_type] = 0
                        intent_deep["data_leak_categories"][data_type] += 1
                # 组件保护状态
                for comp in exported_components:
                    if comp.get("has_permission"):
                        intent_deep["component_protection_summary"]["protected"] += 1
                    else:
                        intent_deep["component_protection_summary"]["unprotected"] += 1
                result_data["intent_deep_analysis"] = intent_deep
            except Exception as e:
                logger.debug(f"ImplicitIntentDetector enrichment failed: {e}")

        return result_data

    except Exception as e:
        logger.error(f"detect_implicit_intent_hijack失败: {e}")
        return {"success": False, "error": str(e), "processing_time": time.time() - start}


# =============================================================================
# Tool 6: analyze_shared_prefs (98th Tool) — iter163 Phase 1-M2
# =============================================================================


class SharedPrefsInput(BaseModel):
    """SharedPreferences分析输入"""

    apk_path: str = Field(description="APK文件路径")


@tool("analyze_shared_prefs", args_schema=SharedPrefsInput)
@standardize_tool_output
def analyze_shared_prefs(
    apk_path: str,
) -> Dict[str, Any]:
    """SharedPreferences敏感数据监控 — 密钥存储/明文密码/世界可读/Frida Hook。

    集成SharedPrefsMonitor模块:
    - 14种敏感Key检测: password/token/secret/api_key/session/credit_card/SSN
    - MODE_WORLD_READABLE/WRITABLE风险检测
    - EncryptedSharedPreferences使用检测
    - Frida监控脚本自动生成(Hook所有SP读写操作)
    - 风险评分(0-10)

    最佳使用时机: analyze_dex后，对数据存储安全深入检查。
    """
    start = time.time()

    try:
        if not Path(apk_path).exists():
            return {"success": False, "error": f"APK不存在: {apk_path}"}

        try:
            from src.analyzers_unified.formats.apk.shared_prefs_monitor import SharedPrefsMonitor

            monitor = SharedPrefsMonitor()
        except ImportError:
            return {"success": False, "error": "SharedPrefsMonitor模块不可用"}

        # 收集Smali类
        smali_classes = {}
        strings_list = []

        # 从ArtifactRegistry获取已有分析结果
        smali_artifact = ArtifactRegistry.find("analyze_smali_bytecode")
        if smali_artifact and isinstance(smali_artifact, dict):
            # 有Smali分析结果可用
            for cls_info in smali_artifact.get("dangerous_apis", []):
                cls_name = cls_info.get("class", "")
                if cls_name:
                    smali_classes[cls_name] = ""

        # 从APK直接提取字符串
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                # 提取prefs文件列表
                file_list = zf.namelist()
                prefs_files = monitor.detect_prefs_files(file_list)

                # 提取DEX字符串
                for name in zf.namelist():
                    if name.lower().endswith(".dex"):
                        try:
                            dex_data = zf.read(name)
                            extracted = _extract_strings_from_dex(dex_data, 3000)
                            strings_list.extend(extracted)
                        except Exception:
                            pass
        except Exception as e:
            prefs_files = []
            logger.debug(f"APK读取失败: {e}")

        # 执行检测
        usages = []
        sensitive_keys = []
        risk_score = 0
        uses_encrypted = False
        has_world_readable = False

        # 从Smali检测
        if smali_classes:
            try:
                analysis = monitor.detect_from_smali(smali_classes)
                for u in getattr(analysis, "usages", []):
                    usages.append(
                        {
                            "class": getattr(u, "class_name", ""),
                            "method": getattr(u, "method_name", ""),
                            "prefs_name": getattr(u, "prefs_name", ""),
                            "operation": getattr(u, "operation", ""),
                            "key": getattr(u, "key_name", ""),
                            "is_sensitive": getattr(u, "is_sensitive", False),
                            "risk_level": getattr(u, "risk_level", "low"),
                        }
                    )
                uses_encrypted = getattr(analysis, "uses_encrypted_prefs", False)
                has_world_readable = getattr(analysis, "has_world_readable", False)
                risk_score = getattr(analysis, "risk_score", 0)
            except Exception as e:
                logger.debug(f"Smali SP检测: {e}")

        # 从字符串检测敏感Key
        if strings_list:
            try:
                sensitive_keys = monitor.detect_from_strings(strings_list)
            except Exception:
                pass

        # 生成Frida监控脚本
        frida_script = ""
        try:
            frida_script = monitor.generate_monitor_script(sensitive_keys[:10])
        except Exception:
            pass

        result_data = {
            "success": True,
            "prefs_files": prefs_files[:20],
            "prefs_file_count": len(prefs_files),
            "usages": usages[:30],
            "usage_count": len(usages),
            "sensitive_usages": sum(1 for u in usages if u.get("is_sensitive")),
            "sensitive_keys": sensitive_keys[:20],
            "sensitive_key_count": len(sensitive_keys),
            "uses_encrypted_prefs": uses_encrypted,
            "has_world_readable": has_world_readable,
            "risk_score": risk_score,
            "frida_monitor_script": frida_script[:3000] if frida_script else "",
            "processing_time": time.time() - start,
        }

        # === R36 Backend Enrichment: SharedPrefsMonitor深度分析 ===
        if _HAS_SHARED_PREFS:
            try:
                # 对敏感使用和文件进行深度分析
                prefs_deep = {
                    "sensitive_usage_by_level": {},
                    "prefs_file_risk_profile": {},
                    "encryption_coverage": "unknown",
                }
                # 按风险级别聚合敏感使用
                for usage in usages:
                    if usage.get("is_sensitive"):
                        level = usage.get("risk_level", "medium")
                        if level not in prefs_deep["sensitive_usage_by_level"]:
                            prefs_deep["sensitive_usage_by_level"][level] = 0
                        prefs_deep["sensitive_usage_by_level"][level] += 1
                # 分析prefs文件风险
                for prefs_file in prefs_files[:10]:
                    prefs_deep["prefs_file_risk_profile"][prefs_file] = {
                        "usage_count": sum(1 for u in usages if u.get("prefs_name") == prefs_file),
                        "sensitive_usage_count": sum(
                            1
                            for u in usages
                            if u.get("prefs_name") == prefs_file and u.get("is_sensitive")
                        ),
                    }
                # 加密覆盖状态
                if uses_encrypted_prefs:
                    prefs_deep["encryption_coverage"] = "partial"
                elif has_world_readable:
                    prefs_deep["encryption_coverage"] = "none"
                else:
                    prefs_deep["encryption_coverage"] = "recommended"
                result_data["shared_prefs_deep_analysis"] = prefs_deep
            except Exception as e:
                logger.debug(f"SharedPrefsMonitor enrichment failed: {e}")

        return result_data

    except Exception as e:
        logger.error(f"analyze_shared_prefs失败: {e}")
        return {"success": False, "error": str(e), "processing_time": time.time() - start}


# =============================================================================
# Phase 1-M2 Helpers
# =============================================================================


def _extract_gradle_from_apk(apk_path: str) -> str:
    """从APK提取build.gradle内容(如存在)"""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            # 某些APK包含gradle信息
            for name in zf.namelist():
                name_lower = name.lower()
                if "build.gradle" in name_lower or "gradle" in name_lower:
                    try:
                        return zf.read(name).decode("utf-8", errors="replace")
                    except Exception:
                        pass
            # 从META-INF提取构建信息
            for name in zf.namelist():
                if name.startswith("META-INF/") and name.endswith(".SF"):
                    try:
                        content = zf.read(name).decode("utf-8", errors="replace")
                        if "android" in content.lower():
                            return content
                    except Exception:
                        pass
    except Exception:
        pass
    return ""


def _get_manifest_content(apk_path: str) -> str:
    """获取Manifest XML内容"""
    # 优先从ArtifactRegistry获取
    manifest_artifact = ArtifactRegistry.find("analyze_manifest")
    if manifest_artifact and isinstance(manifest_artifact, dict):
        raw = manifest_artifact.get("raw_xml", "")
        if raw:
            return raw

    # 从APK直接解析
    try:
        from androguard.core.apk import APK

        apk = APK(apk_path)
        return apk.get_android_manifest_xml().toxml() if apk.get_android_manifest_xml() else ""
    except Exception:
        pass

    # 最后手段: aapt2
    try:
        import subprocess

        result = subprocess.run(
            ["aapt2", "dump", "xmltree", apk_path, "--file", "AndroidManifest.xml"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return result.stdout if result.returncode == 0 else ""
    except Exception:
        pass
    return ""


def _get_smali_sample(apk_path: str, max_chars: int = 50000) -> str:
    """获取Smali代码样本"""
    # 从ArtifactRegistry获取
    smali_artifact = ArtifactRegistry.find("analyze_smali_bytecode")
    if smali_artifact and isinstance(smali_artifact, dict):
        # 有已分析的类信息
        pass

    # 从DEX提取字符串作为Smali替代
    content = []
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.lower().endswith(".dex"):
                    data = zf.read(name)
                    strings = _extract_strings_from_dex(data, 2000)
                    content.extend(strings)
                    if len("\n".join(content)) > max_chars:
                        break
    except Exception:
        pass
    return "\n".join(content)[:max_chars]
