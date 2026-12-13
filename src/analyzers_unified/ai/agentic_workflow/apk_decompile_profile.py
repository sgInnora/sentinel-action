"""APK 反编译 + Profile 生成 — 从 tools_core_apk.py 拆分（T6，Cycle 6）。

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


class DecompileAPKInput(BaseModel):
    """APK反编译输入参数"""

    apk_path: str = Field(description="APK文件路径")
    extract_crypto: bool = Field(default=True, description="是否提取加密代码")
    extract_apis: bool = Field(default=True, description="是否提取敏感API")
    extract_endpoints: bool = Field(default=True, description="是否提取网络端点")
    extract_secrets: bool = Field(default=True, description="是否提取硬编码密钥")
    class_name: Optional[str] = Field(default=None, description="获取指定类的源码")


@tool("decompile_apk", args_schema=DecompileAPKInput)
@standardize_tool_output
def decompile_apk(
    apk_path: str,
    extract_crypto: bool = True,
    extract_apis: bool = True,
    extract_endpoints: bool = True,
    extract_secrets: bool = True,
    class_name: Optional[str] = None,
) -> Dict[str, Any]:
    """
    反编译APK文件并提取安全信息。

    使用jadx将APK反编译为Java源码，自动提取：
    - 加密相关代码（Cipher, SecretKey, MessageDigest等）
    - 敏感API调用（设备信息、位置、短信、摄像头等）
    - 网络端点（HTTP URL、Retrofit注解、WebSocket等）
    - 硬编码密钥和密码

    结果自动缓存(SHA256+jadx版本)，重复分析无需再次反编译。
    """
    try:
        from src.analyzers_unified.formats.apk.dex_deep_analyzer import DexDeepAnalyzer

        # CIC v20: 检查ArtifactRegistry中是否有unpacked payload DEX
        # 如果存在，优先反编译脱壳后的payload（而非stub loader）
        _unpacked_payload = ArtifactRegistry.find("unpacked_payload")
        _payload_dex_paths = []
        _is_payload_decompile = False
        if isinstance(_unpacked_payload, dict):
            _payload_dex_paths = _unpacked_payload.get("dex_paths", [])
            _payload_dex_paths = [p for p in _payload_dex_paths if os.path.isfile(p)]

        analyzer = DexDeepAnalyzer()

        if _payload_dex_paths:
            # 脱壳后的DEX存在 — 反编译payload而非原始APK
            logger.info(
                f"[decompile_apk] 检测到脱壳payload: {len(_payload_dex_paths)} DEX, "
                f"packer={_unpacked_payload.get('packer_id', 'unknown')}, "
                f"优先反编译payload"
            )
            _is_payload_decompile = True
            # 对每个payload DEX执行反编译并合并结果
            all_crypto = []
            all_apis = []
            all_endpoints = []
            all_secrets = []
            java_dirs = []
            total_java_files = 0
            total_xml_files = 0

            for dex_path in _payload_dex_paths:
                result = analyzer.decompile_apk(dex_path, use_cache=True)
                if result.get("success"):
                    java_dirs.append(result.get("java_dir", ""))
                    stats = result.get("statistics", {})
                    total_java_files += stats.get("java_files", 0)
                    total_xml_files += stats.get("xml_files", 0)
                    all_crypto.extend(result.get("crypto_findings", []))
                    all_apis.extend(result.get("sensitive_apis", []))
                    all_endpoints.extend(result.get("network_endpoints", []))
                    all_secrets.extend(result.get("hardcoded_secrets", []))

            # 同时反编译原始APK获取loader分析
            stub_result = analyzer.decompile_apk(apk_path, use_cache=True)
            if stub_result.get("success"):
                java_dirs.append(stub_result.get("java_dir", ""))
                all_crypto.extend(stub_result.get("crypto_findings", []))
                all_apis.extend(stub_result.get("sensitive_apis", []))
                all_endpoints.extend(stub_result.get("network_endpoints", []))
                all_secrets.extend(stub_result.get("hardcoded_secrets", []))

            output = {
                "success": True,
                "file_size": os.path.getsize(apk_path),
                "cached": False,
                "java_dir": java_dirs[0] if java_dirs else "",
                "all_java_dirs": java_dirs,
                "is_unpacked_payload": True,
                "packer_info": {
                    "id": _unpacked_payload.get("packer_id"),
                    "name": _unpacked_payload.get("packer_name"),
                    "payload_dex_count": len(_payload_dex_paths),
                    "iocs_from_unpack": _unpacked_payload.get("iocs", []),
                },
                "statistics": {
                    "java_files": total_java_files,
                    "xml_files": total_xml_files,
                    "total_crypto": len(all_crypto),
                    "total_sensitive_apis": len(all_apis),
                    "total_endpoints": len(all_endpoints),
                    "total_secrets": len(all_secrets),
                },
            }

            # 注册payload源码目录到ArtifactRegistry供下游工具使用
            if java_dirs:
                ArtifactRegistry.register(
                    "decompiled_payload_src",
                    {
                        "java_dirs": java_dirs,
                        "java_file_count": total_java_files,
                        "is_payload": True,
                    },
                )

            result_crypto = all_crypto
            result_apis = all_apis
            result_endpoints = all_endpoints
            result_secrets = all_secrets
        else:
            # 标准流程: 直接反编译APK
            result = analyzer.decompile_apk(apk_path, use_cache=True)

            if not result.get("success"):
                return {
                    "success": False,
                    "error": result.get("error", "反编译失败"),
                }

            output = {
                "success": True,
                "file_size": result.get("file_size", 0),
                "cached": result.get("cached", False),
                "java_dir": result.get("java_dir"),
                "statistics": result.get("statistics", {}),
            }
            result_crypto = result.get("crypto_findings", [])
            result_apis = result.get("sensitive_apis", [])
            result_endpoints = result.get("network_endpoints", [])
            result_secrets = result.get("hardcoded_secrets", [])

        # 按需提取 (限制输出量，防止Context Window溢出)
        if extract_crypto:
            output["crypto_findings"] = result_crypto[:20]
            output["crypto_count"] = len(result_crypto)

        if extract_apis:
            output["sensitive_apis"] = result_apis[:20]
            output["sensitive_api_count"] = len(result_apis)

        if extract_endpoints:
            output["network_endpoints"] = result_endpoints[:20]
            output["endpoint_count"] = len(result_endpoints)

        if extract_secrets:
            output["hardcoded_secrets"] = result_secrets[:10]
            output["secret_count"] = len(result_secrets)

        # 获取指定类源码
        _java_dir_str = output.get("java_dir", "")
        if class_name and _java_dir_str:
            java_dir = Path(_java_dir_str)
            class_file = class_name.replace(".", "/") + ".java"
            for candidate in java_dir.rglob(class_file.split("/")[-1]):
                try:
                    source = candidate.read_text(encoding="utf-8", errors="ignore")
                    output["source_code"] = source[:3000]
                    break
                except Exception:
                    pass

        return output

    except Exception as e:
        logger.error(f"APK decompilation failed: {e}")
        return {"success": False, "error": str(e)}


# =============================================================================
# Tool 14: generate_report — 结构化安全分析报告生成
# =============================================================================


class APKProfileInput(BaseModel):
    """APK画像生成输入"""

    apk_path: str = Field(description="APK文件路径")


# 已知加固壳签名库 (iter9增强版)
# G-81: 统一指纹识别规则库 (从 fingerprint_rules.py 导入)
from src.analyzers_unified.ai.agentic_workflow.fingerprint_rules import (
    FRAMEWORK_RULES as _FRAMEWORK_SIGNATURES,
)
from src.analyzers_unified.ai.agentic_workflow.fingerprint_rules import (
    OBFUSCATOR_RULES as _OBFUSCATOR_SIGNATURES,
)
from src.analyzers_unified.ai.agentic_workflow.fingerprint_rules import (
    PACKER_RULES as _PACKER_SIGNATURES_V2,
)


# 业务领域关键词映射
_DOMAIN_KEYWORDS = {
    "finance": [
        "payment",
        "wallet",
        "bank",
        "trade",
        "exchange",
        "crypto",
        "bitcoin",
        "ethereum",
        "defi",
        "token",
        "invest",
        "stock",
        "fund",
        "insurance",
        "loan",
        "credit",
        "alipay",
        "wechatpay",
    ],
    "social": [
        "chat",
        "message",
        "social",
        "friend",
        "story",
        "feed",
        "comment",
        "like",
        "share",
        "follow",
        "post",
        "video",
        "live",
        "stream",
        "voice",
        "call",
    ],
    "ecommerce": [
        "shop",
        "cart",
        "order",
        "product",
        "merchant",
        "coupon",
        "delivery",
        "logistics",
        "mall",
    ],
    "travel": [
        "hotel",
        "flight",
        "booking",
        "travel",
        "trip",
        "ticket",
        "map",
        "navigation",
    ],
    "security": [
        "vpn",
        "proxy",
        "encrypt",
        "password",
        "authenticator",
        "2fa",
        "otp",
        "biometric",
    ],
}

# 敏感权限风险等级
_PERMISSION_RISK_MAP = {
    "android.permission.CAMERA": ("high", "可拍照/录像"),
    "android.permission.RECORD_AUDIO": ("high", "可录音"),
    "android.permission.READ_SMS": ("critical", "可读取短信(含验证码)"),
    "android.permission.SEND_SMS": ("critical", "可发送短信(扣费风险)"),
    "android.permission.READ_CONTACTS": ("high", "可读取通讯录"),
    "android.permission.ACCESS_FINE_LOCATION": ("high", "精确定位"),
    "android.permission.ACCESS_COARSE_LOCATION": ("medium", "粗略定位"),
    "android.permission.READ_PHONE_STATE": ("medium", "读取设备标识"),
    "android.permission.WRITE_EXTERNAL_STORAGE": ("medium", "写外部存储"),
    "android.permission.READ_EXTERNAL_STORAGE": ("medium", "读外部存储"),
    "android.permission.READ_CALL_LOG": ("high", "读取通话记录"),
    "android.permission.CALL_PHONE": ("high", "可拨打电话"),
    "android.permission.INSTALL_PACKAGES": ("critical", "可安装应用"),
    "android.permission.REQUEST_INSTALL_PACKAGES": ("high", "可请求安装应用"),
    "android.permission.SYSTEM_ALERT_WINDOW": ("high", "悬浮窗(钓鱼风险)"),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": ("critical", "无障碍服务(可操控UI)"),
    "android.permission.BIND_DEVICE_ADMIN": ("critical", "设备管理员"),
    "android.permission.READ_PHONE_NUMBERS": ("medium", "读取手机号"),
    "android.permission.USE_BIOMETRIC": ("medium", "使用生物识别"),
    "android.permission.POST_NOTIFICATIONS": ("low", "推送通知"),
}


def _calculate_entropy(data: bytes, sample_size: int = 4096) -> float:
    """计算数据熵值 (0-8，越高越可能被加密/压缩)"""
    if not data:
        return 0.0
    sample = data[:sample_size]
    freq = [0] * 256
    for b in sample:
        freq[b] += 1
    length = len(sample)
    entropy = 0.0
    for f in freq:
        if f > 0:
            p = f / length
            entropy -= p * math.log2(p)
    return round(entropy, 3)


@tool("generate_apk_profile", args_schema=APKProfileInput)
@standardize_tool_output
def generate_apk_profile(apk_path: str) -> Dict[str, Any]:
    """
    APK画像生成器(Triage分诊工具)。快速生成APK技术特征画像，
    用于自适应分析策略路由。不做深度反编译，1分钟内完成。

    输出包含:
    - 基础信息 (包名/版本/大小/签名)
    - 技术栈指纹 (Native/React Native/Flutter等)
    - 安全特征 (壳检测/混淆程度/反调试标记)
    - 权限风险评估 (危险权限及其风险等级)
    - 业务领域标签 (金融/社交/电商等)
    - 推荐分析策略 (DEEP_UNPACK/NATIVE_AUDIT/STANDARD_STATIC)
    """
    try:
        if not apk_path or not os.path.exists(apk_path):
            return {"success": False, "error": f"APK文件不存在: {apk_path}"}

        file_size = os.path.getsize(apk_path)
        if file_size < 1024:
            return {"success": False, "error": f"APK文件过小({file_size}B)"}

        profile = {
            "apk_path": apk_path,
            "file_size_bytes": file_size,
            "file_size_mb": round(file_size / (1024 * 1024), 1),
        }

        # ===== 1. 解析APK为ZIP =====
        with zipfile.ZipFile(apk_path, "r") as zf:
            all_entries = zf.namelist()

            # --- 基础文件统计 ---
            dex_files = [e for e in all_entries if e.endswith(".dex")]
            so_files = [e for e in all_entries if e.endswith(".so")]
            asset_files = [e for e in all_entries if e.startswith("assets/")]

            dex_total_size = sum(zf.getinfo(d).file_size for d in dex_files)
            so_total_size = sum(zf.getinfo(s).file_size for s in so_files)
            native_ratio = so_total_size / (dex_total_size + so_total_size + 1)

            profile["file_stats"] = {
                "total_entries": len(all_entries),
                "dex_count": len(dex_files),
                "dex_files": dex_files[:10],  # 最多10个
                "dex_total_size_mb": round(dex_total_size / (1024 * 1024), 1),
                "so_count": len(so_files),
                "so_total_size_mb": round(so_total_size / (1024 * 1024), 1),
                "native_ratio": round(native_ratio, 3),
                "asset_count": len(asset_files),
            }

            # --- 2. 壳检测 (签名匹配) ---
            packer_detected = None
            packer_confidence = 0.0
            packer_indicators = []

            so_names = {os.path.basename(s) for s in so_files}
            for packer_name, sigs in _PACKER_SIGNATURES_V2.items():
                matched_files = [f for f in sigs.get("files", []) if f in so_names]
                if matched_files:
                    # 匹配的文件数 / 特征文件总数
                    conf = len(matched_files) / max(len(sigs["files"]), 1)
                    if conf > packer_confidence:
                        packer_detected = packer_name
                        packer_confidence = conf
                        packer_indicators = matched_files

            # --- 2b. CommercialPackerDetector快速检测(G-73: 与detect_packer一致) ---
            if packer_detected is None:
                try:
                    from src.analyzers_unified.deobfuscation.packer_detector import (
                        CommercialPackerDetector,
                    )

                    cpd = CommercialPackerDetector()
                    cpd_results = cpd.detect_from_apk(apk_path)
                    if cpd_results:
                        best = max(cpd_results, key=lambda d: d.confidence)
                        packer_detected = best.packer_type.value
                        packer_confidence = best.confidence
                        packer_indicators = best.detected_patterns
                except (ImportError, Exception) as e:
                    logger.debug(f"CommercialPackerDetector unavailable in profiler: {e}")
                    # 降级: 通用启发式
                    generic_indicators = []
                    if len(dex_files) == 1 and dex_total_size < 500_000 and len(so_files) > 5:
                        generic_indicators.append("stub_dex_pattern")
                    loader_patterns = {
                        "libstub",
                        "libloader",
                        "libshell",
                        "libprotect",
                        "libsecexe",
                        "libpack",
                    }
                    for sn in so_names:
                        if any(sn.lower().startswith(p) for p in loader_patterns):
                            generic_indicators.append(f"loader_so:{sn}")
                    if generic_indicators:
                        packer_detected = "unknown (heuristic)"
                        packer_confidence = 0.5
                        packer_indicators = generic_indicators

            profile["packer"] = {
                "detected": packer_detected is not None,
                "name": packer_detected,
                "confidence": round(packer_confidence, 2),
                "indicators": packer_indicators,
            }

            # --- 3. 技术栈指纹 ---
            detected_frameworks = []
            for fw_name, fw_sigs in _FRAMEWORK_SIGNATURES.items():
                matched = False
                for f in fw_sigs.get("files", []):
                    if f in so_names:
                        matched = True
                        break
                if not matched:
                    for asset_path in fw_sigs.get("assets", []):
                        if any(e.startswith(asset_path) or e == asset_path for e in all_entries):
                            matched = True
                            break
                if matched:
                    detected_frameworks.append(fw_name)

            profile["frameworks"] = (
                detected_frameworks if detected_frameworks else ["Native Android (Java/Kotlin)"]
            )

            # --- 4. 混淆程度估算 ---
            class_names = []
            for dex_name in dex_files[:3]:  # 只检查前3个DEX
                try:
                    dex_data = zf.read(dex_name)
                    # DEX header: class_defs at offset 96 (4 bytes size + 4 bytes offset)
                    if len(dex_data) > 100 and dex_data[:4] == b"dex\n":
                        # 简单提取类名: 找所有以L开头的UTF-8字符串
                        # 匹配 Lcom/example/Class; 格式的类描述符
                        descriptors = re.findall(
                            rb"L([a-zA-Z0-9_$/]+);",
                            dex_data[: min(len(dex_data), 500000)],  # 前500KB
                        )
                        for d in descriptors:
                            try:
                                name = d.decode("utf-8").replace("/", ".")
                                if not name.startswith(
                                    (
                                        "android.",
                                        "java.",
                                        "kotlin.",
                                        "androidx.",
                                        "com.google.",
                                        "dalvik.",
                                        "org.apache.",
                                    )
                                ):
                                    class_names.append(name)
                            except UnicodeDecodeError:
                                pass
                except Exception:
                    pass

            obfuscation = _estimate_obfuscation_level(class_names)
            profile["obfuscation"] = obfuscation

            # --- 5. DEX熵值 (检测加密DEX) ---
            dex_entropy_info = []
            for dex_name in dex_files[:3]:
                try:
                    dex_data = zf.read(dex_name)
                    entropy = _calculate_entropy(dex_data)
                    is_encrypted = entropy > 7.5  # 高熵 = 可能加密
                    dex_entropy_info.append(
                        {
                            "file": dex_name,
                            "entropy": entropy,
                            "likely_encrypted": is_encrypted,
                        }
                    )
                except Exception:
                    pass
            profile["dex_entropy"] = dex_entropy_info

            # --- 6. AndroidManifest 解析 (二进制AXML) ---
            manifest_info = {"package_name": "unknown", "permissions": [], "components": {}}
            if "AndroidManifest.xml" in all_entries:
                try:
                    manifest_data = zf.read("AndroidManifest.xml")
                    # 尝试用androguard解析二进制AXML
                    try:
                        from androguard.core.axml import AXMLPrinter

                        ap = AXMLPrinter(manifest_data)
                        xml_content = ap.get_xml()
                        if isinstance(xml_content, bytes):
                            xml_content = xml_content.decode("utf-8", errors="replace")
                        root = ET.fromstring(xml_content)
                        ns = "{http://schemas.android.com/apk/res/android}"
                        manifest_info["package_name"] = root.attrib.get("package", "unknown")

                        # 权限提取
                        perms = []
                        for up in root.findall("uses-permission"):
                            perm = up.attrib.get(f"{ns}name", "")
                            if perm:
                                perms.append(perm)
                        manifest_info["permissions"] = perms

                        # 组件统计
                        app = root.find("application")
                        if app is not None:
                            activities = app.findall("activity") + app.findall("activity-alias")
                            services = app.findall("service")
                            receivers = app.findall("receiver")
                            providers = app.findall("provider")

                            exported_count = 0
                            for comp_list in [activities, services, receivers, providers]:
                                for comp in comp_list:
                                    if comp.attrib.get(f"{ns}exported", "").lower() == "true":
                                        exported_count += 1

                            manifest_info["components"] = {
                                "activities": len(activities),
                                "services": len(services),
                                "receivers": len(receivers),
                                "providers": len(providers),
                                "exported_count": exported_count,
                            }
                            manifest_info["debuggable"] = (
                                app.attrib.get(f"{ns}debuggable", "false").lower() == "true"
                            )
                            manifest_info["allow_backup"] = (
                                app.attrib.get(f"{ns}allowBackup", "true").lower() == "true"
                            )
                    except ImportError:
                        # androguard不可用，用基础解析
                        manifest_info["parse_method"] = "basic_binary"
                except Exception as e:
                    manifest_info["parse_error"] = str(e)

            profile["manifest"] = manifest_info

            # --- 7. 权限风险评估 ---
            permission_risks = []
            for perm in manifest_info.get("permissions", []):
                if perm in _PERMISSION_RISK_MAP:
                    risk_level, desc = _PERMISSION_RISK_MAP[perm]
                    permission_risks.append(
                        {
                            "permission": perm.split(".")[-1],
                            "risk": risk_level,
                            "description": desc,
                        }
                    )
            # 按风险等级排序
            risk_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            permission_risks.sort(key=lambda x: risk_order.get(x["risk"], 4))
            profile["permission_risks"] = permission_risks

            # --- 8. 业务领域推断 ---
            domain_scores = {}
            pkg_lower = manifest_info.get("package_name", "").lower()
            # 文件名也参与域推断 (如 "Binance_ BTC, Crypto" → finance)
            apk_filename = os.path.basename(apk_path).lower()
            all_text = (
                pkg_lower
                + " "
                + apk_filename
                + " "
                + " ".join(manifest_info.get("permissions", [])).lower()
            )
            # 加入部分类名
            sample_classes = " ".join(class_names[:200]).lower()
            all_text += " " + sample_classes
            # SO文件名也有信号 (如 libwallet.so → finance)
            so_names_lower = " ".join(os.path.basename(s).lower() for s in so_files[:50])
            all_text += " " + so_names_lower

            for domain, keywords in _DOMAIN_KEYWORDS.items():
                score = sum(1 for kw in keywords if kw in all_text)
                if score > 0:
                    domain_scores[domain] = score

            # 取TOP3
            sorted_domains = sorted(domain_scores.items(), key=lambda x: -x[1])
            profile["domain_tags"] = [d[0] for d in sorted_domains[:3]] or ["general"]

        # ===== 9. 推荐分析策略 =====
        strategy = "STANDARD_STATIC"
        strategy_reason = "标准静态分析"

        # G-79: 巨型APP检测(>100MB 且 10+DEX 或 50+SO)
        is_massive = file_size > 100_000_000 and (len(dex_files) >= 10 or len(so_files) >= 50)

        if is_massive:
            strategy = "MASSIVE_APP"
            strategy_reason = (
                f"巨型APP({profile['file_size_mb']}MB, "
                f"{len(dex_files)} DEX, {len(so_files)} SO)，启用分治降维"
            )
        # 壳检测优先级次高(G-73修复: DEX高熵也触发DEEP_UNPACK)
        elif profile["packer"]["detected"] or any(
            e.get("likely_encrypted") for e in dex_entropy_info
        ):
            strategy = "DEEP_UNPACK"
            if profile["packer"]["detected"]:
                strategy_reason = f"检测到加壳({profile['packer']['name']})，优先脱壳"
            else:
                strategy_reason = "DEX高熵值，可能加密，需动态脱壳"
        elif native_ratio > 0.4:
            strategy = "NATIVE_AUDIT"
            strategy_reason = f"Native代码占比{native_ratio:.0%}，侧重二进制分析"
        elif obfuscation.get("level") in ("heavy",):
            strategy = "DEOBFUSCATE_FIRST"
            strategy_reason = f"重度混淆(score={obfuscation['score']})，需先反混淆"
        elif "finance" in profile.get("domain_tags", []):
            strategy = "FINANCIAL_DEEP"
            strategy_reason = "金融类应用，启用全维度深度分析"

        profile["recommended_strategy"] = {
            "strategy": strategy,
            "reason": strategy_reason,
        }

        # === APKAnalyzer综合画像增强 (后端激活) ===
        if _HAS_CORE_APK_ANALYZER:
            try:
                core_apk = APKAnalyzer()
                if hasattr(core_apk, "_is_valid_apk") and core_apk._is_valid_apk(apk_path):
                    profile["core_apk_analyzer"] = {"available": True}
            except Exception as e:
                logger.debug(f"APKAnalyzer enrichment failed: {e}")

        profile["success"] = True
        logger.info(
            f"APK Profile generated: {manifest_info.get('package_name')} | "
            f"strategy={strategy} | packer={profile['packer']['detected']} | "
            f"frameworks={profile['frameworks']}"
        )
        return profile

    except zipfile.BadZipFile:
        return {"success": False, "error": "不是有效的ZIP/APK文件"}
    except Exception as e:
        logger.error(f"APK profiling failed: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


# =============================================================================
# Hardcoded Secrets Scanner — iter9 新增
# =============================================================================


# 秘密检测正则规则
import math as _math
import re as _re


# 已知良性模式 — 匹配后降级severity或直接跳过
_BENIGN_CONTEXT_PATTERNS = [
    # Android资源引用 (R.string.password_hint 等)
    _re.compile(
        r"R\.(string|id|layout|drawable|style|attr|dimen|color)\.\w*(?:password|secret|token|key)",
        _re.I,
    ),
    # XML属性名/hint (android:hint="Enter password")
    _re.compile(
        r'(?:android:)?(?:hint|label|title|description|contentDescription)\s*=\s*["\'].*(?:password|secret|key)',
        _re.I,
    ),
    # 占位符/示例值
    _re.compile(r"(?:placeholder|example|sample|demo|test|dummy|mock|fake|template)\s*[:=]", _re.I),
    # 常量名声明 (KEY_PASSWORD = "password")
    _re.compile(
        r"(?:KEY_|PREF_|COLUMN_|FIELD_|TAG_|EXTRA_|ARG_|PARAM_)(?:PASSWORD|SECRET|TOKEN|API_KEY)",
        _re.I,
    ),
    # SharedPreferences key名
    _re.compile(
        r'(?:getString|putString|getInt|putInt|edit\(\))\s*\(\s*["\'](?:password|secret|token|key)',
        _re.I,
    ),
    # 日志/调试输出
    _re.compile(
        r"(?:Log\.[dviwea]|logger?\.|print(?:ln)?|System\.out)\s*\(.*(?:password|secret|key)", _re.I
    ),
    # 错误消息/UI提示文本
    _re.compile(
        r'(?:error|warning|info|hint|message|toast|snackbar)\s*[:=]?\s*["\'].*(?:password|secret|key)',
        _re.I,
    ),
]

# entropy阈值: 低于此值的匹配结果降级为info级别
_ENTROPY_THRESHOLDS = {
    "API Key": 3.5,
    "Hardcoded Password/Secret": 3.0,
    "AWS Secret Key": 4.0,
    "Google API Key": 3.5,
    "JWT Token": 3.5,
    "Basic Auth Credentials": 3.0,
    "Slack Token": 3.5,
}

# 无需entropy检查的类型(格式本身就是强指标)
_SKIP_ENTROPY_TYPES = {
    "AWS Access Key ID",
    "Private Key",
    "Firebase Database URL",
    "Internal IP Address",
    "Debug/Localhost URL",
    "URL with Embedded Credentials",
}


# G-190: Android/SDK URL白名单 — 这些URL是框架标准URL, 不是凭证泄露
_URL_WHITELIST = [
    "schemas.android.com",
    "schemas.xmlsoap.org",
    "www.w3.org",
    "ns.adobe.com",
    "maven.google.com",
    "dl.google.com",
    "developer.android.com",
    "play.google.com/store",
    "source.android.com",
    "tools.ietf.org",
    "json-schema.org",
    "purl.org",
]

_SECRET_PATTERNS = [
    # API Keys
    (
        _re.compile(r'(?:api[_-]?key|apikey)\s*[:=]\s*["\']([A-Za-z0-9_\-]{20,})["\']', _re.I),
        "API Key",
        "high",
    ),
    # AWS Access Key
    (_re.compile(r"AKIA[0-9A-Z]{16}"), "AWS Access Key ID", "critical"),
    # AWS Secret Key
    (
        _re.compile(r'(?:aws_secret|secret_key)\s*[:=]\s*["\']([A-Za-z0-9/+=]{40})["\']', _re.I),
        "AWS Secret Key",
        "critical",
    ),
    # Google API Key
    (_re.compile(r"AIza[0-9A-Za-z_-]{35}"), "Google API Key", "high"),
    # Firebase URL
    (_re.compile(r"https://[a-z0-9-]+\.firebaseio\.com"), "Firebase Database URL", "high"),
    # Private Key
    (_re.compile(r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----"), "Private Key", "critical"),
    # Generic Secret
    (
        _re.compile(r'(?:password|passwd|secret|token)\s*[:=]\s*["\']([^\s"\']{8,})["\']', _re.I),
        "Hardcoded Password/Secret",
        "high",
    ),
    # JWT Token
    (
        _re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+"),
        "JWT Token",
        "high",
    ),
    # Base64 encoded credentials
    (_re.compile(r"Basic\s+[A-Za-z0-9+/]{20,}={0,2}"), "Basic Auth Credentials", "high"),
    # Slack Token
    (_re.compile(r"xox[bpors]-[0-9A-Za-z-]{10,}"), "Slack Token", "critical"),
    # Generic URL with credentials
    (_re.compile(r"https?://[^:\s]+:[^@\s]+@[^\s]+"), "URL with Embedded Credentials", "high"),
    # Hardcoded IP addresses (internal)
    (
        _re.compile(
            r"(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})"
        ),
        "Internal IP Address",
        "medium",
    ),
    # Debug URLs
    (
        _re.compile(r"https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::\d+)?"),
        "Debug/Localhost URL",
        "medium",
    ),
]


# === G-3 Fix: 混淆感知密钥扫描 ===
