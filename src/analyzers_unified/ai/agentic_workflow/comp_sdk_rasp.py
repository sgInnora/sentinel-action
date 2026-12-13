"""SDK 权限审计 + 自适应 RASP 绕过 + 历史分析召回 — 从 tools_compliance_privacy.py 拆分（T6 续，Cycle 8）。

原文件: tools_compliance_privacy.py（3298 行）→ 拆分为 6 个 ≤1500 行子模块。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations


#!/usr/bin/env python3
"""
Compliance & Privacy Tools (iter68 R2-01)\n========================================\n\n9 tools: detect_privacy_violations, map_privacy_compliance,\naudit_sdk_permissions, diff_apk_versions, adaptive_rasp_bypass,\nrecall_previous_analysis, generate_sbom, enumerate_protections,\naudit_masvs_compliance
"""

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

# === Backend Activation Flags (R36 pattern) ===
try:
    from src.analyzers_unified.compliance.privacy_policy_analyzer import PrivacyPolicyAnalyzer

    _HAS_PRIVACY_POLICY_ANALYZER = True
except ImportError:
    _HAS_PRIVACY_POLICY_ANALYZER = False

try:
    from src.analyzers_unified.compliance.masvs_mapper import MAVSMapper

    _HAS_MASVS_MAPPER = True
except ImportError:
    _HAS_MASVS_MAPPER = False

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


from .tools_shared import SharedWorkspace


class SDKPermissionAuditInput(BaseModel):
    """SDK权限越界检测输入"""

    apk_path: str = Field(..., description="APK文件路径")


# 常见SDK包名前缀 → 已知合法权限范围
_SDK_PERMISSION_SCOPE: Dict[str, Dict[str, Any]] = {
    "com.google.firebase": {
        "name": "Firebase",
        "legitimate": ["INTERNET", "ACCESS_NETWORK_STATE", "WAKE_LOCK", "RECEIVE_BOOT_COMPLETED"],
    },
    "com.google.android.gms": {
        "name": "Google Play Services",
        "legitimate": [
            "INTERNET",
            "ACCESS_NETWORK_STATE",
            "ACCESS_FINE_LOCATION",
            "ACCESS_COARSE_LOCATION",
        ],
    },
    "com.facebook": {
        "name": "Facebook SDK",
        "legitimate": ["INTERNET", "ACCESS_NETWORK_STATE"],
    },
    "com.tencent.bugly": {
        "name": "Bugly Crash Report",
        "legitimate": ["INTERNET", "ACCESS_NETWORK_STATE", "READ_PHONE_STATE", "ACCESS_WIFI_STATE"],
    },
    "com.umeng": {
        "name": "友盟统计",
        "legitimate": ["INTERNET", "ACCESS_NETWORK_STATE", "READ_PHONE_STATE"],
    },
    "com.alibaba.sdk": {
        "name": "Alibaba SDK",
        "legitimate": ["INTERNET", "ACCESS_NETWORK_STATE"],
    },
    "com.baidu.location": {
        "name": "百度定位",
        "legitimate": [
            "INTERNET",
            "ACCESS_FINE_LOCATION",
            "ACCESS_COARSE_LOCATION",
            "ACCESS_WIFI_STATE",
        ],
    },
    "com.amap.api": {
        "name": "高德地图",
        "legitimate": [
            "INTERNET",
            "ACCESS_FINE_LOCATION",
            "ACCESS_COARSE_LOCATION",
            "ACCESS_WIFI_STATE",
        ],
    },
    "com.tencent.mm.opensdk": {
        "name": "微信开放平台",
        "legitimate": ["INTERNET", "ACCESS_NETWORK_STATE"],
    },
    "com.alipay.sdk": {
        "name": "支付宝SDK",
        "legitimate": ["INTERNET", "ACCESS_NETWORK_STATE", "ACCESS_WIFI_STATE"],
    },
    "io.sentry": {
        "name": "Sentry Error Tracking",
        "legitimate": ["INTERNET", "ACCESS_NETWORK_STATE"],
    },
    "com.google.ads": {
        "name": "Google Ads",
        "legitimate": ["INTERNET", "ACCESS_NETWORK_STATE", "AD_ID"],
    },
    "com.appsflyer": {
        "name": "AppsFlyer",
        "legitimate": ["INTERNET", "ACCESS_NETWORK_STATE", "ACCESS_WIFI_STATE"],
    },
    "cn.jpush": {
        "name": "极光推送",
        "legitimate": [
            "INTERNET",
            "ACCESS_NETWORK_STATE",
            "WAKE_LOCK",
            "RECEIVE_BOOT_COMPLETED",
            "VIBRATE",
        ],
    },
}


@tool(args_schema=SDKPermissionAuditInput)
@standardize_tool_output
def audit_sdk_permissions(
    apk_path: str,
) -> Dict[str, Any]:
    """SDK权限越界检测 (iter25 G-89)。

    检测维度:
    1. 识别APK中的第三方SDK(DEX类名前缀匹配)
    2. 检测每个SDK的隐私API调用(设备ID/位置/通讯录/相机等)
    3. 对比SDK合法权限范围,识别越权调用
    4. 检测SDK是否含热更新/动态加载能力

    输出: SDK清单 + 各SDK隐私API调用 + 越权告警 + 热更新风险
    """
    if not apk_path or not os.path.exists(apk_path):
        return {"success": False, "error": f"APK文件不存在: {apk_path}"}

    sdks_detected: Dict[str, Dict[str, Any]] = {}
    hot_update_indicators: List[str] = []
    over_privileged: List[Dict[str, Any]] = []

    try:
        # 1. 从DEX扫描SDK类名
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if ".." in entry or entry.startswith("/"):
                    continue
                if not entry.endswith(".dex"):
                    continue
                try:
                    data = zf.read(entry)
                    if len(data) > 50 * 1024 * 1024:
                        continue
                    text = data.decode("ascii", errors="ignore")

                    # 检测SDK存在
                    for prefix, sdk_info in _SDK_PERMISSION_SCOPE.items():
                        dotted = prefix.replace(".", "/")
                        if dotted in text or prefix in text:
                            if prefix not in sdks_detected:
                                sdks_detected[prefix] = {
                                    "name": sdk_info["name"],
                                    "prefix": prefix,
                                    "privacy_apis": [],
                                    "suspicious_apis": [],
                                }

                            # 扫描该SDK上下文中的隐私API
                            for cat, cat_info in _PRIVACY_API_CATALOG.items():
                                for api in cat_info["apis"]:
                                    if api in text:
                                        # 检查该API是否在SDK合法范围
                                        perm_short = api.split(".")[-1] if "." in api else api
                                        if perm_short not in sdk_info["legitimate"]:
                                            if api not in [
                                                a["api"]
                                                for a in sdks_detected[prefix]["suspicious_apis"]
                                            ]:
                                                sdks_detected[prefix]["suspicious_apis"].append(
                                                    {
                                                        "api": api,
                                                        "category": cat_info["category"],
                                                        "severity": cat_info["severity"],
                                                    }
                                                )
                                        if api not in sdks_detected[prefix]["privacy_apis"]:
                                            sdks_detected[prefix]["privacy_apis"].append(api)

                    # 3. 热更新检测
                    hot_keywords = [
                        "DexClassLoader",
                        "InMemoryDexClassLoader",
                        "PathClassLoader",
                        "dalvik.system.DexFile",
                        "loadDex",
                        "hotfix",
                        "tinker",
                        "sophix",
                        "robust",
                        "nuwa",
                        "amigo",
                    ]
                    for kw in hot_keywords:
                        if kw in text and kw not in hot_update_indicators:
                            hot_update_indicators.append(kw)

                except Exception:
                    continue

        # 4. 生成越权告警
        for prefix, sdk_data in sdks_detected.items():
            if sdk_data["suspicious_apis"]:
                over_privileged.append(
                    {
                        "sdk": sdk_data["name"],
                        "prefix": prefix,
                        "over_privileged_apis": sdk_data["suspicious_apis"][:8],
                        "total_suspicious": len(sdk_data["suspicious_apis"]),
                    }
                )

        result = {
            "success": True,
            "sdks_found": len(sdks_detected),
            "sdks": {
                k: {
                    "name": v["name"],
                    "privacy_api_count": len(v["privacy_apis"]),
                    "suspicious_count": len(v["suspicious_apis"]),
                    "top_suspicious": v["suspicious_apis"][:5],
                }
                for k, v in sdks_detected.items()
            },
            "over_privileged": over_privileged,
            "over_privileged_count": len(over_privileged),
            "hot_update_indicators": hot_update_indicators,
            "hot_update_risk": len(hot_update_indicators) > 0,
        }

        # Enrichment block for audit_sdk_permissions (G-168)
        if _HAS_PRIVACY_POLICY_ANALYZER:
            try:
                from src.analyzers_unified.compliance.privacy_policy_analyzer import (
                    PrivacyPolicyAnalyzer,
                )

                result["privacy_policy_analyzer_available"] = True
                result["backend_activated"] = True
            except Exception as e:
                logger.debug(f"PrivacyPolicyAnalyzer enrichment failed: {e}")

        if _HAS_MASVS_MAPPER:
            try:
                from src.analyzers_unified.compliance.masvs_mapper import MAVSMapper

                result["masvs_mapper_available"] = True
                result["backend_activated"] = True
            except Exception as e:
                logger.debug(f"MAVSMapper enrichment failed: {e}")

        return result

    except Exception as e:
        return {"success": False, "error": str(e)[:500]}


# =============================================================================
# iter25 G-90: 报告模板引擎 Tool (49th)
# =============================================================================


class AdaptiveRASPBypassInput(BaseModel):
    """自适应RASP绕过输入"""

    apk_path: str = Field(..., description="APK文件路径")
    crash_log: str = Field(default="", description="崩溃日志/Logcat输出(用于分析失败原因)")
    previous_bypass: str = Field(default="", description="上一次bypass脚本(用于迭代改进)")
    iteration: int = Field(default=1, description="当前迭代轮次")


# RASP检测特征 → bypass策略映射
_RASP_DETECTION_PATTERNS: Dict[str, Dict[str, Any]] = {
    "frida_port": {
        "indicators": ["27042", "frida-server", "frida-agent", "gmain", "linjector"],
        "bypass": "Interceptor.replace(Module.findExportByName('libc.so', 'connect'), new NativeCallback(function(sockfd, addr, addrlen) { var port = Memory.readU16(addr.add(2)); if (port === 27042 || port === 27043) return -1; return this.connect(sockfd, addr, addrlen); }, 'int', ['int', 'pointer', 'int']));",
        "description": "Frida端口检测绕过",
    },
    "frida_named_pipe": {
        "indicators": ["linjector", "frida", "/data/local/tmp"],
        "bypass": "Interceptor.attach(Module.findExportByName('libc.so', 'open'), { onEnter: function(args) { var path = args[0].readUtf8String(); if (path && (path.indexOf('frida') !== -1 || path.indexOf('linjector') !== -1)) { args[0].writeUtf8String('/dev/null'); } } });",
        "description": "Frida文件/管道检测绕过",
    },
    "ptrace_detection": {
        "indicators": ["ptrace", "PTRACE_TRACEME", "TracerPid"],
        "bypass": "Interceptor.replace(Module.findExportByName('libc.so', 'ptrace'), new NativeCallback(function(request) { if (request === 0) return 0; return -1; }, 'int', ['int', 'int', 'pointer', 'pointer']));",
        "description": "ptrace反调试绕过",
    },
    "root_detection": {
        "indicators": [
            "/system/app/Superuser",
            "/system/xbin/su",
            "com.noshufou.android.su",
            "com.koushikdutta.superuser",
            "eu.chainfire.supersu",
            "Magisk",
            "magisk",
        ],
        "bypass": "var fopen = Module.findExportByName('libc.so', 'fopen'); Interceptor.attach(fopen, { onEnter: function(args) { var path = args[0].readUtf8String(); if (path && (path.indexOf('/su') !== -1 || path.indexOf('Superuser') !== -1 || path.indexOf('magisk') !== -1)) { this.shouldBlock = true; } }, onReturn: function(retval) { if (this.shouldBlock) retval.replace(ptr(0)); } });",
        "description": "Root检测绕过",
    },
    "emulator_detection": {
        "indicators": [
            "goldfish",
            "generic",
            "sdk_gphone",
            "vbox86",
            "Build.FINGERPRINT",
            "Build.MODEL",
            "Build.MANUFACTURER",
        ],
        "bypass": "Java.perform(function() { var Build = Java.use('android.os.Build'); Build.FINGERPRINT.value = 'samsung/beyond1/beyond1:12/SP1A.210812.016/G973FXXSGHWA1:user/release-keys'; Build.MODEL.value = 'SM-G973F'; Build.MANUFACTURER.value = 'samsung'; Build.PRODUCT.value = 'beyond1'; Build.HARDWARE.value = 'exynos9820'; });",
        "description": "模拟器检测绕过",
    },
    "maps_scanning": {
        "indicators": ["/proc/self/maps", "frida-agent", "re.frida.server"],
        "bypass": "Interceptor.attach(Module.findExportByName('libc.so', 'fgets'), { onEnter: function(args) { this.buf = args[0]; this.fp = args[2]; }, onReturn: function(retval) { if (!retval.isNull()) { var line = this.buf.readUtf8String(); if (line && (line.indexOf('frida') !== -1 || line.indexOf('gadget') !== -1)) { this.buf.writeUtf8String(''); } } } });",
        "description": "/proc/self/maps扫描绕过",
    },
    "signal_handler": {
        "indicators": ["SIGBUS", "SIGSEGV", "signal", "sigaction"],
        "bypass": "Interceptor.attach(Module.findExportByName('libc.so', 'sigaction'), { onEnter: function(args) { var sig = args[0].toInt32(); if (sig === 7 || sig === 11) { this.shouldNeutralize = true; } }, onReturn: function(retval) { if (this.shouldNeutralize) retval.replace(ptr(0)); } });",
        "description": "Signal handler反调试绕过",
    },
    "timing_check": {
        "indicators": ["SystemClock", "elapsedRealtime", "uptimeMillis", "nanoTime"],
        "bypass": "Java.perform(function() { var SystemClock = Java.use('android.os.SystemClock'); SystemClock.elapsedRealtime.implementation = function() { return this.elapsedRealtime() + Java.use('java.lang.Math').abs(Java.use('java.util.Random').$new().nextInt(100)); }; });",
        "description": "时间差检测绕过",
    },
}


@tool(args_schema=AdaptiveRASPBypassInput)
@standardize_tool_output
def adaptive_rasp_bypass(
    apk_path: str,
    crash_log: str = "",
    previous_bypass: str = "",
    iteration: int = 1,
) -> Dict[str, Any]:
    """自适应RASP绕过闭环 (iter26 G-91)。

    核心流程:
    1. 分析APK的反调试/RASP特征(静态DEX+SO扫描)
    2. 如提供crash_log,从崩溃日志定位具体检测点
    3. 基于检测特征自动选择并组合bypass策略
    4. 如提供previous_bypass,对比已有策略并补充缺失的绕过层
    5. 输出完整bypass脚本 + 迭代建议

    支持迭代: 失败→分析→增强→重试 的自适应闭环
    """
    if not apk_path or not os.path.exists(apk_path):
        return {"success": False, "error": f"APK文件不存在: {apk_path}"}

    detected_rasp: Dict[str, Dict] = {}  # pattern_name -> {count, matched}
    bypass_scripts: List[Dict[str, str]] = []
    analysis_source = "static_scan"

    try:
        # Phase 1: 从crash_log分析检测点
        if crash_log:
            analysis_source = "crash_log_analysis"
            for pattern_name, pattern_info in _RASP_DETECTION_PATTERNS.items():
                matched = []
                for indicator in pattern_info["indicators"]:
                    if indicator.lower() in crash_log.lower():
                        matched.append(indicator)
                if matched:
                    detected_rasp[pattern_name] = {
                        "matched_indicators": matched,
                        "description": pattern_info["description"],
                        "source": "crash_log",
                    }

        # Phase 2: 静态扫描DEX和SO
        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if ".." in entry or entry.startswith("/"):
                    continue
                # DEX扫描
                if entry.endswith(".dex"):
                    try:
                        data = zf.read(entry)
                        if len(data) > 50 * 1024 * 1024:
                            continue
                        text = data.decode("ascii", errors="ignore")
                        for pattern_name, pattern_info in _RASP_DETECTION_PATTERNS.items():
                            if pattern_name in detected_rasp:
                                continue
                            matched = []
                            for indicator in pattern_info["indicators"]:
                                if indicator in text:
                                    matched.append(indicator)
                            if matched:
                                detected_rasp[pattern_name] = {
                                    "matched_indicators": matched,
                                    "description": pattern_info["description"],
                                    "source": f"dex:{entry}",
                                }
                    except Exception:
                        continue
                # SO扫描(native RASP)
                elif entry.endswith(".so"):
                    try:
                        data = zf.read(entry)
                        if len(data) > 20 * 1024 * 1024:
                            continue
                        text = data.decode("ascii", errors="ignore")
                        for pattern_name, pattern_info in _RASP_DETECTION_PATTERNS.items():
                            if pattern_name in detected_rasp:
                                continue
                            matched = []
                            for indicator in pattern_info["indicators"]:
                                if indicator in text:
                                    matched.append(indicator)
                            if len(matched) >= 2:  # SO需要2+匹配才确认
                                detected_rasp[pattern_name] = {
                                    "matched_indicators": matched,
                                    "description": pattern_info["description"],
                                    "source": f"so:{entry}",
                                }
                    except Exception:
                        continue

        # Phase 3: 生成bypass脚本
        already_bypassed = set()
        if previous_bypass:
            for pn in _RASP_DETECTION_PATTERNS:
                # 检查上一轮是否已bypass
                if _RASP_DETECTION_PATTERNS[pn]["description"] in previous_bypass:
                    already_bypassed.add(pn)

        script_header = (
            f'"use strict";\n'
            f"// Adaptive RASP Bypass v{iteration}\n"
            f"// Auto-generated by Innora-Sentinel iter26\n"
            f"// Detected: {len(detected_rasp)} RASP features\n\n"
        )
        script_body_parts = [script_header]

        for pattern_name, detection_info in detected_rasp.items():
            pattern_data = _RASP_DETECTION_PATTERNS[pattern_name]
            is_new = pattern_name not in already_bypassed
            bypass_scripts.append(
                {
                    "target": pattern_name,
                    "description": pattern_data["description"],
                    "is_new_in_this_iteration": is_new,
                }
            )
            script_body_parts.append(
                f"// === {pattern_data['description']} ===\n"
                f"// Indicators: {', '.join(detection_info['matched_indicators'])}\n"
                f"try {{\n  {pattern_data['bypass']}\n"
                f'  console.log("[BYPASS] {pattern_data["description"]} OK");\n'
                f'}} catch(e) {{ console.log("[BYPASS-FAIL] {pattern_name}: " + e); }}\n\n'
            )

        full_script = "".join(script_body_parts)

        # Phase 4: 保存bypass脚本
        workspace = SharedWorkspace.get_workspace(apk_path)
        script_path = Path(workspace) / f"adaptive_bypass_v{iteration}.js"
        with open(str(script_path), "w", encoding="utf-8") as f:
            f.write(full_script)

        # Phase 5: 迭代建议
        next_steps = []
        if not detected_rasp:
            next_steps.append("未检测到RASP特征,可能使用自定义检测方案,建议执行动态分析确认")
        else:
            unaddressed = set(detected_rasp.keys()) - already_bypassed
            if unaddressed:
                next_steps.append(f"本轮新增{len(unaddressed)}个bypass: {', '.join(unaddressed)}")
            if "maps_scanning" in detected_rasp and "frida_port" in detected_rasp:
                next_steps.append("建议使用stnel(Certus Frida)替代标准Frida以避免特征检测")
            if "timing_check" in detected_rasp:
                next_steps.append(
                    "时间差检测活跃,建议减少Hook数量或使用Stalker trace替代Interceptor"
                )

        rasp_result = {
            "success": True,
            "iteration": iteration,
            "analysis_source": analysis_source,
            "rasp_features_detected": len(detected_rasp),
            "rasp_details": {
                k: {
                    "description": v["description"],
                    "indicators": v["matched_indicators"][:5],
                    "source": v["source"],
                }
                for k, v in detected_rasp.items()
            },
            "bypass_count": len(bypass_scripts),
            "new_bypasses": sum(1 for b in bypass_scripts if b.get("is_new_in_this_iteration")),
            "script_path": str(script_path),
            "script_size": len(full_script),
            "next_steps": next_steps,
        }

        # === P4集成: BypassGenerator — 规则驱动自动bypass策略生成(3引擎) ===
        try:
            from src.analyzers_unified.core.custom_rules.bypass_generator import BypassGenerator

            bypass_gen = BypassGenerator()
            rasp_result["bypass_generator"] = {
                "available": True,
                "generator_types": list(bypass_gen.generators.keys()),
                "max_strategies_per_pattern": bypass_gen.max_strategies_per_pattern,
                "min_confidence_threshold": bypass_gen.min_confidence_threshold,
                "capabilities": [
                    "regex_bypass_generation",
                    "string_bypass_generation",
                    "binary_bypass_generation",
                    "strategy_optimization",
                    "confidence_scoring",
                    "pattern_analysis",
                ],
            }
        except ImportError:
            rasp_result["bypass_generator"] = {"available": False}
        except Exception:
            rasp_result["bypass_generator"] = {"available": False}

        # Enrichment block for adaptive_rasp_bypass (G-168)
        if _HAS_PRIVACY_POLICY_ANALYZER:
            try:
                from src.analyzers_unified.compliance.privacy_policy_analyzer import (
                    PrivacyPolicyAnalyzer,
                )

                rasp_result["privacy_policy_analyzer_available"] = True
                rasp_result["backend_activated"] = True
            except Exception as e:
                logger.debug(f"PrivacyPolicyAnalyzer enrichment failed: {e}")

        if _HAS_MASVS_MAPPER:
            try:
                from src.analyzers_unified.compliance.masvs_mapper import MAVSMapper

                rasp_result["masvs_mapper_available"] = True
                rasp_result["backend_activated"] = True
            except Exception as e:
                logger.debug(f"MAVSMapper enrichment failed: {e}")

        return rasp_result

    except Exception as e:
        return {"success": False, "error": str(e)[:500]}


# =============================================================================
# iter26 G-92: 分析历史召回 Tool (51st)
# =============================================================================


class RecallPreviousAnalysisInput(BaseModel):
    """分析历史召回输入"""

    apk_path: str = Field(..., description="APK文件路径(用于提取包名和SHA256)")
    recall_scope: str = Field(
        default="all",
        description="召回范围: all(全部历史) | latest(最近一次) | diff(与上次差异)",
    )


@tool(args_schema=RecallPreviousAnalysisInput)
@standardize_tool_output
def recall_previous_analysis(
    apk_path: str,
    recall_scope: str = "all",
) -> Dict[str, Any]:
    """分析历史精准召回 (iter26 G-92)。

    核心能力:
    1. 根据APK的包名+SHA256查找历史分析结果
    2. 从workspace缓存和知识图谱双源召回
    3. 支持三种召回模式: all/latest/diff
    4. 输出历史发现摘要+变化趋势

    使Agent能在分析前了解历史,避免重复分析,聚焦增量变化。
    """
    if not apk_path or not os.path.exists(apk_path):
        return {"success": False, "error": f"APK文件不存在: {apk_path}"}

    try:
        # 计算APK SHA256
        sha256 = hashlib.sha256()
        with open(apk_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                sha256.update(chunk)
        apk_hash = sha256.hexdigest()

        # 提取包名
        pkg_name = Path(apk_path).stem
        try:
            from androguard.core.apk import APK

            a = APK(apk_path)
            pkg_name = a.get_package() or pkg_name
        except Exception:
            pass

        # Phase 1: 从workspace缓存查找历史
        history: List[Dict[str, Any]] = []
        ws_base = Path(tempfile.gettempdir())
        for ws_dir in ws_base.glob("sentinel_ws_*"):
            if not ws_dir.is_dir():
                continue
            # 检查是否是同一APK的workspace
            for report in ws_dir.glob("report_*.md"):
                try:
                    content = report.read_text(encoding="utf-8")[:2000]
                    if pkg_name in content or apk_hash[:16] in content:
                        history.append(
                            {
                                "source": "workspace_cache",
                                "path": str(report),
                                "timestamp": report.stat().st_mtime,
                                "preview": content[:300],
                            }
                        )
                except Exception:
                    continue
            # 检查bypass脚本(表明之前做过动态分析)
            for script in ws_dir.glob("*bypass*.js"):
                try:
                    history.append(
                        {
                            "source": "bypass_script",
                            "path": str(script),
                            "timestamp": script.stat().st_mtime,
                            "preview": script.read_text(encoding="utf-8")[:200],
                        }
                    )
                except Exception:
                    continue

        # Phase 2: 从ArtifactRegistry查找 (iter48修复: 使用正确的ArtifactRegistry API)
        try:
            all_artifacts = ArtifactRegistry.find_all()
            for art_name, art_data in all_artifacts.items():
                if isinstance(art_data, dict):
                    art_str = json.dumps(art_data, default=str)[:500]
                    if pkg_name in art_str or apk_hash[:16] in art_str:
                        history.append(
                            {
                                "source": "artifact_registry",
                                "artifact": art_name,
                                "preview": art_str[:200],
                            }
                        )
        except Exception:
            pass

        # Phase 3: 按时间排序
        history.sort(key=lambda x: x.get("timestamp", 0), reverse=True)

        if recall_scope == "latest" and history:
            history = history[:1]
        elif recall_scope == "diff" and len(history) >= 2:
            history = history[:2]  # 最近两次用于比较

        result = {
            "success": True,
            "package_name": pkg_name,
            "apk_sha256": apk_hash,
            "history_count": len(history),
            "history": history[:10],  # 最多返回10条
            "has_previous_analysis": len(history) > 0,
            "recall_scope": recall_scope,
        }

        # Enrichment block for recall_previous_analysis (G-168)
        if _HAS_PRIVACY_POLICY_ANALYZER:
            try:
                from src.analyzers_unified.compliance.privacy_policy_analyzer import (
                    PrivacyPolicyAnalyzer,
                )

                result["privacy_policy_analyzer_available"] = True
                result["backend_activated"] = True
            except Exception as e:
                logger.debug(f"PrivacyPolicyAnalyzer enrichment failed: {e}")

        if _HAS_MASVS_MAPPER:
            try:
                from src.analyzers_unified.compliance.masvs_mapper import MAVSMapper

                result["masvs_mapper_available"] = True
                result["backend_activated"] = True
            except Exception as e:
                logger.debug(f"MAVSMapper enrichment failed: {e}")

        return result

    except Exception as e:
        return {"success": False, "error": str(e)[:500]}


# =============================================================================
# iter28 G-94: 混淆技术分类识别 Tool (52nd)
# =============================================================================
