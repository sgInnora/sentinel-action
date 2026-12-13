#!/usr/bin/env python3
"""
Adversarial Detection Tools (iter68 R2-01)\n=========================================\n\n2 tools: detect_emerging_threats, detect_evasion_techniques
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

# Backend integration: AI vulnerability prediction + cross-format detection
try:
    from src.analyzers_unified.binary.ai_vuln_predictor import AIVulnPredictor

    _HAS_AI_VULN_PREDICTOR = True
except ImportError:
    _HAS_AI_VULN_PREDICTOR = False

try:
    from src.analyzers_unified.binary.cross_format_vuln_detector import CrossFormatVulnDetector

    _HAS_CROSS_FORMAT = True
except ImportError:
    _HAS_CROSS_FORMAT = False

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


class DetectEmergingThreatsInput(BaseModel):
    """detect_emerging_threats输入参数"""

    workspace_path: str = Field(description="分析工作区路径")
    apk_path: str = Field(default="", description="APK文件路径(可选)")


# 新型威胁模式库
_EMERGING_THREAT_PATTERNS = {
    "supply_chain_poisoning": {
        "name": "供应链投毒",
        "indicators": {
            "dex": [
                "com.appsflyer",
                "com.adjust.sdk",
                "com.facebook.ads",
                "com.google.android.gms.ads",
                "com.unity3d.ads",
            ],
            "suspicious_combos": [
                ("com.appsflyer", "READ_CONTACTS"),
                ("com.adjust", "CAMERA"),
                ("com.facebook.ads", "RECORD_AUDIO"),
            ],
        },
        "description": "第三方SDK请求超出其功能范围的权限(可能被投毒)",
        "severity": "critical",
        "mitre": "T1195.002",
    },
    "steganography": {
        "name": "隐写术载荷",
        "indicators": {
            "suspicious_patterns": [
                "BitmapFactory.decodeByteArray",
                "ImageDecoder",
                "getPixel",
                "setPixel",
                "extractPayload",
                "steganograph",
                "lsb_extract",
                "pixel_data",
            ],
        },
        "description": "图片文件中可能隐藏恶意载荷(像素级隐写/追加数据)",
        "severity": "high",
        "mitre": "T1027.003",
    },
    "covert_channel": {
        "name": "隐蔽信道",
        "indicators": {
            "dex": [
                "DNS_TXT",
                "TXT record",
                "dns.lookup",
                "NsdManager",
                "multicastLock",
                "BluetoothSocket",
                "NFC",
                "Beam",
                "UsbManager",
                "UsbDevice",
                "SensorManager",
                "accelerometer",
            ],
            "patterns": ["beacon", "heartbeat", "c2_url", "command_and_control"],
        },
        "description": "通过DNS/蓝牙/NFC/传感器等非标准信道传输数据",
        "severity": "high",
        "mitre": "T1071.004",
    },
    "accessibility_abuse": {
        "name": "无障碍服务滥用",
        "indicators": {
            "manifest_elements": ["AccessibilityService"],
            "dex": [
                "AccessibilityService",
                "onAccessibilityEvent",
                "performAction",
                "ACTION_CLICK",
                "ACTION_SET_TEXT",
                "getWindowRoot",
                "AccessibilityNodeInfo",
            ],
        },
        "description": "滥用AccessibilityService实现屏幕读取/自动点击/密码窃取",
        "severity": "critical",
        "mitre": "T1546",
    },
    "clipboard_hijack": {
        "name": "剪贴板劫持",
        "indicators": {
            "dex": [
                "ClipboardManager",
                "setPrimaryClip",
                "getPrimaryClip",
                "addPrimaryClipChangedListener",
                "onPrimaryClipChanged",
            ],
            "patterns": ["wallet.*address", "crypto.*address"],
        },
        "description": "监控并替换剪贴板内容(加密货币地址劫持)",
        "severity": "high",
        "mitre": "T1115",
    },
    "notification_exfiltration": {
        "name": "通知窃取",
        "indicators": {
            "manifest_elements": ["NotificationListenerService"],
            "dex": [
                "NotificationListenerService",
                "onNotificationPosted",
                "StatusBarNotification",
                "Notification.EXTRA_TEXT",
            ],
        },
        "description": "通过NotificationListenerService窃取其他应用通知(含OTP/验证码)",
        "severity": "critical",
        "mitre": "T1517",
    },
    "webview_rce": {
        "name": "WebView远程代码执行",
        "indicators": {
            "dex": [
                "addJavascriptInterface",
                "evaluateJavascript",
                "setJavaScriptEnabled",
            ],
            "patterns": ["javascript:.*eval", "loadData.*text/html"],
        },
        "description": "WebView配置不当可能导致JavaScript注入或本地文件读取",
        "severity": "high",
        "mitre": "T1059.007",
    },
    "runtime_plugin": {
        "name": "运行时插件加载",
        "indicators": {
            "dex": [
                "PluginManager",
                "loadPlugin",
                "DroidPlugin",
                "RePlugin",
                "VirtualAPK",
                "Tinker",
                "com.tencent.tinker",
                "com.didi.virtualapk",
                "hotfix",
                "patch",
            ],
        },
        "description": "动态插件框架可在审核后加载恶意代码(绕过应用商店审核)",
        "severity": "high",
        "mitre": "T1608.002",
    },
}


@tool(args_schema=DetectEmergingThreatsInput)
@standardize_tool_output
def detect_emerging_threats(
    workspace_path: str,
    apk_path: str = "",
) -> dict:
    """检测APK中的新型/高级威胁模式。

    iter46 B4: 8类新型威胁检测:
    1. 供应链投毒(SDK权限异常)  2. 隐写术载荷
    3. 隐蔽信道(DNS/BLE/NFC)    4. 无障碍服务滥用
    5. 剪贴板劫持               6. 通知窃取(OTP)
    7. WebView RCE              8. 运行时插件加载
    """
    dex_strings = set()
    native_libs = set()
    permissions = set()
    manifest_services = set()

    # ArtifactRegistry
    dex_data = ArtifactRegistry.find("analyze_dex")
    if isinstance(dex_data, dict):
        for s in dex_data.get("strings", []):
            dex_strings.add(str(s))
        for cls in dex_data.get("classes", []):
            dex_strings.add(str(cls))

    manifest = ArtifactRegistry.find("analyze_manifest")
    if isinstance(manifest, dict):
        for p in manifest.get("permissions", []):
            permissions.add(str(p))
        for svc in manifest.get("services", []):
            svc_name = str(svc.get("name", "")) if isinstance(svc, dict) else str(svc)
            manifest_services.add(svc_name)
        for comp in manifest.get("components", []):
            comp_name = str(comp.get("name", "")) if isinstance(comp, dict) else str(comp)
            manifest_services.add(comp_name)

    native_data = ArtifactRegistry.find("analyze_native_libs")
    if isinstance(native_data, dict):
        for lib in native_data.get("libraries", []):
            lib_name = str(lib.get("name", "")) if isinstance(lib, dict) else str(lib)
            native_libs.add(lib_name)

    # Backend integration: Try AI vulnerability predictor for emerging threats
    if _HAS_AI_VULN_PREDICTOR and apk_path and os.path.isfile(apk_path):
        try:
            predictor = AIVulnPredictor()
            pred_result = predictor.predict(apk_path)
            if pred_result and hasattr(pred_result, "predictions"):
                for pred in pred_result.predictions:
                    if pred.vuln_type and "supply_chain" in str(pred.vuln_type).lower():
                        dex_strings.add(f"AI_PRED_{pred.cwe}")
        except Exception as e:
            logger.debug(f"AIVulnPredictor analysis failed: {e}, continuing with regex")

    # workspace artifacts
    artifacts_dir = os.path.join(workspace_path, "artifacts") if workspace_path else ""
    if artifacts_dir and os.path.isdir(artifacts_dir):
        for fname in os.listdir(artifacts_dir):
            if not fname.endswith(".json"):
                continue
            try:
                with open(os.path.join(artifacts_dir, fname)) as f:
                    adata = json.load(f)
                if isinstance(adata, dict):
                    for s in adata.get("strings", []):
                        dex_strings.add(
                            str(s) if not isinstance(s, dict) else str(s.get("value", ""))
                        )
                    for p in adata.get("permissions", []):
                        permissions.add(str(p))
            except (OSError, json.JSONDecodeError):
                continue

    all_text = " ".join(dex_strings)

    threats = []
    for threat_name, info in _EMERGING_THREAT_PATTERNS.items():
        indicators = info["indicators"]
        hits = []

        for kw in indicators.get("dex", []):
            if kw in all_text:
                hits.append(("dex", kw))

        for elem in indicators.get("manifest_elements", []):
            if any(elem in svc for svc in manifest_services):
                hits.append(("manifest", elem))

        for pat in indicators.get("patterns", []):
            if pat.lower() in all_text.lower():
                hits.append(("pattern", pat))

        for combo in indicators.get("suspicious_combos", []):
            sdk_name, perm = combo
            if sdk_name in all_text and perm in permissions:
                hits.append(("combo", f"{sdk_name}+{perm}"))

        for pat in indicators.get("suspicious_patterns", []):
            if pat in all_text:
                hits.append(("stego_api", pat))

        if hits:
            confidence = min(0.95, 0.25 + 0.15 * len(hits))
            threats.append(
                {
                    "threat_type": threat_name,
                    "name": info["name"],
                    "description": info["description"],
                    "severity": info["severity"],
                    "mitre_id": info["mitre"],
                    "confidence": round(confidence, 2),
                    "indicators_found": [{"type": h[0], "value": h[1]} for h in hits[:10]],
                    "indicator_count": len(hits),
                }
            )

    sev_w = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    threats.sort(key=lambda x: sev_w.get(x["severity"], 0) * x["confidence"], reverse=True)

    if any(t["severity"] == "critical" and t["confidence"] >= 0.6 for t in threats):
        threat_level = "critical"
    elif any(t["severity"] == "high" and t["confidence"] >= 0.5 for t in threats):
        threat_level = "high"
    elif threats:
        threat_level = "moderate"
    else:
        threat_level = "clean"

    result = {
        "success": True,
        "total_threats": len(threats),
        "threat_level": threat_level,
        "severity_distribution": {
            sev: sum(1 for t in threats if t["severity"] == sev)
            for sev in ("critical", "high", "medium", "low")
            if any(t["severity"] == sev for t in threats)
        },
        "threats": threats[:20],
    }

    # === R36 Backend Enrichment: CrossFormatVulnDetector跨格式漏洞检测 ===
    if _HAS_CROSS_FORMAT:
        try:
            detector = CrossFormatVulnDetector()
            cross_findings = detector.detect_cross_format_threats(threats[:10] if threats else [])
            if cross_findings:
                result["cross_format_enrichment"] = {
                    "available": True,
                    "findings": (
                        cross_findings
                        if isinstance(cross_findings, (dict, list))
                        else str(cross_findings)[:500]
                    ),
                }
        except Exception as e:
            logger.debug(f"CrossFormatVulnDetector enrichment failed: {e}")

    return result


# ============================================================================
# iter44 B3: 误报融合 — fuse_findings (77th Tool)
# ============================================================================

# ============================================================================
# iter45 B2: 对抗逃逸检测 — detect_evasion_techniques (78th Tool)
# ============================================================================


class DetectEvasionInput(BaseModel):
    """detect_evasion_techniques输入参数"""

    workspace_path: str = Field(description="分析工作区路径")
    apk_path: str = Field(default="", description="APK文件路径(可选,默认从workspace推断)")


# 逃逸技术分类: 模式名 → {关键词, 描述, MITRE ATT&CK ID, 严重度}
_EVASION_PATTERNS = {
    # ---- 环境感知逃逸 ----
    "timing_check": {
        "keywords": [
            "System.nanoTime",
            "System.currentTimeMillis",
            "SystemClock.elapsedRealtime",
            "uptimeMillis",
            "elapsedRealtime",
            "measureTimeMillis",
        ],
        "context_keywords": ["diff", "delta", "elapsed", "threshold", "timeout"],
        "description": "时间检测: 测量操作耗时识别调试/Hook延迟",
        "mitre": "T1497.003",
        "severity": "medium",
        "category": "timing_evasion",
    },
    "environment_fingerprint": {
        "keywords": [
            "Build.FINGERPRINT",
            "Build.MODEL",
            "Build.MANUFACTURER",
            "Build.PRODUCT",
            "Build.BRAND",
            "Build.HARDWARE",
            "ro.build.display.id",
            "ro.build.version.sdk",
            "getDeviceId",
            "getSubscriberId",
            "getLine1Number",
            "android_id",
            "ANDROID_ID",
        ],
        "context_keywords": ["generic", "unknown", "sdk", "google_sdk", "emulator"],
        "description": "设备指纹: 采集设备信息判断真机/模拟器",
        "mitre": "T1497.001",
        "severity": "low",
        "category": "env_fingerprint",
    },
    "proc_self_check": {
        "keywords": [
            "/proc/self/maps",
            "/proc/self/status",
            "/proc/self/cmdline",
            "/proc/self/exe",
            "/proc/self/fd",
            "/proc/self/mountinfo",
            "TracerPid",
            "/proc/self/mem",
        ],
        "description": "进程自检: 读取/proc/self/下文件检测调试器/Hook",
        "mitre": "T1057",
        "severity": "high",
        "category": "proc_evasion",
    },
    "dynamic_code_loading": {
        "keywords": [
            "DexClassLoader",
            "PathClassLoader",
            "InMemoryDexClassLoader",
            "dalvik.system.DexClassLoader",
            "loadClass",
            "defineClass",
            "ClassLoader.loadClass",
            "BaseDexClassLoader",
        ],
        "context_keywords": ["decrypt", "load", "dex", "odex"],
        "description": "动态代码加载: 运行时加载DEX/Class逃避静态分析",
        "mitre": "T1620",
        "severity": "high",
        "category": "dynamic_loading",
    },
    "reflection_invoke": {
        "keywords": [
            "java.lang.reflect.Method",
            "Method.invoke",
            "getDeclaredMethod",
            "getMethod",
            "setAccessible",
            "java.lang.reflect.Field",
            "getDeclaredField",
        ],
        "context_keywords": ["invoke", "hidden", "internal"],
        "description": "反射调用: 使用反射访问隐藏API或绕过权限检查",
        "mitre": "T1106",
        "severity": "medium",
        "category": "reflection_evasion",
    },
    "native_anti_analysis": {
        "keywords": [
            "ptrace(PTRACE_TRACEME",
            "ptrace(PT_DENY_ATTACH",
            "sysctl",
            "CTL_KERN",
            "KERN_PROC",
            "P_TRACED",
            "inotify_add_watch",
            "getppid",
        ],
        "description": "Native反分析: C/C++层反调试/反追踪",
        "mitre": "T1622",
        "severity": "high",
        "category": "native_evasion",
    },
    "server_side_verification": {
        "keywords": [
            "SafetyNet",
            "Play Integrity",
            "attestation",
            "deviceCheck",
            "app_integrity",
            "device_verify",
            "nonce",
            "jws_result",
            "integrity_token",
        ],
        "description": "服务端验证: 通过服务端API验证设备/应用完整性",
        "mitre": "T1497",
        "severity": "medium",
        "category": "server_verify",
    },
    "code_virtualization": {
        "keywords": [
            "vmp",
            "VirtualApp",
            "VirtualXposed",
            "com.lody.virtual",
            "sandbox",
            "multiAccount",
            "SandHook",
            "epic",
            "vm_protect",
        ],
        "description": "代码虚拟化: VMP/虚拟机保护使逆向困难",
        "mitre": "T1027.002",
        "severity": "high",
        "category": "virtualization",
    },
    "string_encryption": {
        "keywords": [
            "Lcom/",
            "a(",
            "b(",
            "c(",  # 混淆后的短方法名
        ],
        "context_keywords": ["decrypt", "xor", "cipher", "decode", "deobfuscate"],
        "description": "字符串加密: 运行时解密字符串防止静态提取",
        "mitre": "T1027",
        "severity": "medium",
        "category": "string_encrypt",
    },
    "network_evasion": {
        "keywords": [
            "VpnService",
            "isVpnActive",
            "getActiveNetworkInfo",
            "CONNECTIVITY_SERVICE",
            "proxy",
            "ProxyInfo",
            'System.getProperty("http.proxy',
        ],
        "description": "网络逃逸: 检测VPN/代理拒绝运行(防MitM)",
        "mitre": "T1071",
        "severity": "medium",
        "category": "network_evasion",
    },
}


@tool(args_schema=DetectEvasionInput)
@standardize_tool_output
def detect_evasion_techniques(
    workspace_path: str,
    apk_path: str = "",
) -> dict:
    """检测APK中的分析逃逸技术 — 识别应用如何逃避安全分析。

    iter45 B2: 对抗逃逸检测Tool。
    与enumerate_protections的区别:
    - enumerate_protections: 检测保护措施的**存在**
    - detect_evasion_techniques: 分析**行为模式**和**逃逸策略**

    检测10类逃逸技术:
    1. 时间检测(调试延迟)  2. 设备指纹(模拟器识别)
    3. /proc自检(Hook检测)  4. 动态代码加载(逃避静态分析)
    5. 反射调用(隐藏API)    6. Native反分析(ptrace/sysctl)
    7. 服务端验证(SafetyNet) 8. 代码虚拟化(VMP)
    9. 字符串加密(防提取)   10. 网络逃逸(VPN/代理检测)

    输出: 逃逸技术清单+MITRE ATT&CK映射+绕过建议+风险评级
    """
    # ---- 1. 收集分析数据源 ----
    dex_strings = set()
    native_strings = set()
    manifest_data = {}

    # 从ArtifactRegistry获取已有分析结果
    dex_data = ArtifactRegistry.find("analyze_dex")
    if isinstance(dex_data, dict):
        for cls in dex_data.get("classes", []):
            dex_strings.add(str(cls))
        for s in dex_data.get("strings", []):
            dex_strings.add(str(s))

    native_data = ArtifactRegistry.find("analyze_native_libs")
    if isinstance(native_data, dict):
        for lib in native_data.get("libraries", []):
            for func in lib.get("functions", []):
                native_strings.add(str(func))
            for s in lib.get("strings", []):
                native_strings.add(str(s))

    secrets_data = ArtifactRegistry.find("scan_binary_strings")
    if isinstance(secrets_data, dict):
        for s in secrets_data.get("strings", []):
            if isinstance(s, dict):
                native_strings.add(str(s.get("value", "")))
            else:
                native_strings.add(str(s))

    manifest = ArtifactRegistry.find("analyze_manifest")
    if isinstance(manifest, dict):
        manifest_data = manifest

    # 从workspace artifacts补充
    artifacts_dir = os.path.join(workspace_path, "artifacts") if workspace_path else ""
    if artifacts_dir and os.path.isdir(artifacts_dir):
        for fname in os.listdir(artifacts_dir):
            if not fname.endswith(".json"):
                continue
            try:
                with open(os.path.join(artifacts_dir, fname)) as f:
                    adata = json.load(f)
                if isinstance(adata, dict):
                    for s in adata.get("strings", []):
                        dex_strings.add(
                            str(s) if not isinstance(s, dict) else str(s.get("value", ""))
                        )
                    for cls in adata.get("classes", []):
                        dex_strings.add(str(cls))
            except (OSError, json.JSONDecodeError):
                continue

    # === CIC Fix4: 直接APK ZIP扫描降级链 ===
    # 当ArtifactRegistry无数据时(加壳场景), 直接从APK内DEX/SO读取字符串
    if not dex_strings and not native_strings:
        _actual_apk = apk_path or ""
        if not _actual_apk and workspace_path:
            # 从workspace中推断apk路径
            _ws_init = ArtifactRegistry.find("init_workspace")
            if isinstance(_ws_init, dict):
                _actual_apk = _ws_init.get("target_path", "")
        if _actual_apk and os.path.isfile(_actual_apk):
            try:
                import zipfile as _zf

                with _zf.ZipFile(_actual_apk, "r") as zf:
                    for entry in zf.namelist():
                        try:
                            data = zf.read(entry)
                        except Exception:
                            continue
                        if entry.endswith(".dex"):
                            # 提取DEX中可读字符串
                            for m in re.finditer(rb"[\x20-\x7e]{6,}", data):
                                dex_strings.add(m.group().decode("ascii", errors="replace"))
                        elif entry.endswith(".so") and data.startswith(b"\x7fELF"):
                            # Critic修复: 统一6字节阈值减少噪声
                            for m in re.finditer(rb"[\x20-\x7e]{6,}", data):
                                native_strings.add(m.group().decode("ascii", errors="replace"))
                logger.info(
                    f"[detect_evasion] Direct APK scan fallback: "
                    f"dex_strings={len(dex_strings)}, native_strings={len(native_strings)}"
                )
            except Exception as e:
                logger.debug(f"[detect_evasion] Direct APK scan failed: {e}")

    all_strings = dex_strings | native_strings
    all_text = " ".join(all_strings)

    # ---- 2. 模式匹配检测 ----
    detections = []
    category_scores = {}

    for pattern_name, pattern_info in _EVASION_PATTERNS.items():
        hits = []
        for kw in pattern_info["keywords"]:
            # 精确匹配(避免短关键词误报)
            if len(kw) <= 3:
                # 短关键词需要更精确匹配
                if kw in native_strings or kw in dex_strings:
                    hits.append(kw)
            elif kw in all_text:
                hits.append(kw)

        # 上下文关键词增强置信度
        context_hits = []
        for ckw in pattern_info.get("context_keywords", []):
            if ckw.lower() in all_text.lower():
                context_hits.append(ckw)

        if hits:
            confidence = min(0.95, 0.3 + 0.15 * len(hits) + 0.1 * len(context_hits))

            detection = {
                "technique": pattern_name,
                "description": pattern_info["description"],
                "mitre_id": pattern_info["mitre"],
                "severity": pattern_info["severity"],
                "category": pattern_info["category"],
                "confidence": round(confidence, 2),
                "matched_indicators": hits[:10],
                "context_matches": context_hits[:5],
                "indicator_count": len(hits),
            }
            detections.append(detection)

            cat = pattern_info["category"]
            if cat not in category_scores:
                category_scores[cat] = {"score": 0, "techniques": []}
            category_scores[cat]["score"] = max(
                category_scores[cat]["score"],
                round(confidence * 100),
            )
            category_scores[cat]["techniques"].append(pattern_name)

    # ---- 3. 组合模式检测(高级逃逸) ----
    detected_cats = {d["category"] for d in detections}

    # 多层逃逸(3+类别同时存在)
    if len(detected_cats) >= 3:
        detections.append(
            {
                "technique": "multi_layer_evasion",
                "description": f"多层逃逸组合: 同时使用{len(detected_cats)}种逃逸类别,分析难度显著增加",
                "mitre_id": "T1497",
                "severity": "critical",
                "category": "composite",
                "confidence": min(0.95, 0.5 + 0.1 * len(detected_cats)),
                "matched_indicators": sorted(detected_cats),
                "indicator_count": len(detected_cats),
            }
        )

    # 环境感知+动态加载 = 条件逃逸
    if "env_fingerprint" in detected_cats and "dynamic_loading" in detected_cats:
        detections.append(
            {
                "technique": "conditional_behavior",
                "description": "条件行为分歧: 先检测环境指纹,再动态加载不同代码路径(真机/模拟器行为不同)",
                "mitre_id": "T1497.001",
                "severity": "high",
                "category": "composite",
                "confidence": 0.80,
                "matched_indicators": ["env_fingerprint", "dynamic_loading"],
                "indicator_count": 2,
            }
        )

    # ---- 4. 绕过建议 ----
    bypass_recommendations = []
    bypass_map = {
        "timing_evasion": "Hook System.nanoTime/currentTimeMillis返回固定递增值",
        "env_fingerprint": "Frida Hook Build.*字段返回真实设备值(Pixel 6/Samsung S22等)",
        "proc_evasion": "重定向/proc/self/maps读取,过滤frida/xposed相关行",
        "dynamic_loading": "Hook DexClassLoader构造函数,dump加载的DEX到workspace",
        "reflection_evasion": "Frida拦截Method.invoke()调用日志,追踪隐藏API访问",
        "native_evasion": "LD_PRELOAD注入bypass ptrace; 或Frida NativeFunction Hook ptrace返回0",
        "server_verify": "模拟SafetyNet/Play Integrity响应(Magisk DenyList + Universal SafetyNet Fix)",
        "virtualization": "内存dump后使用JEB/IDA Pro分析VMP handler",
        "string_encrypt": "Hook String解密函数批量dump运行时明文字符串",
        "network_evasion": "Hook VpnService.isVpnActive返回false; 代理检测Hook返回null",
        "composite": "建议使用DEEP_UNPACK策略+adaptive_rasp_bypass全链路绕过",
    }
    for d in detections:
        cat = d["category"]
        if cat in bypass_map and bypass_map[cat] not in [
            b["action"] for b in bypass_recommendations
        ]:
            bypass_recommendations.append(
                {
                    "category": cat,
                    "technique": d["technique"],
                    "action": bypass_map[cat],
                    "priority": "high" if d["severity"] in ("critical", "high") else "medium",
                }
            )

    # ---- 5. 风险评级 ----
    sev_weight = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    total_score = sum(
        sev_weight.get(d["severity"], 0) * d.get("confidence", 0.5) for d in detections
    )
    max_possible = len(_EVASION_PATTERNS) * 4 * 0.95  # all critical at 0.95
    evasion_rating = round(total_score / max_possible * 100, 1) if max_possible > 0 else 0

    if evasion_rating >= 70:
        risk_level = "extreme"
        risk_description = "极高逃逸能力 — 多层组合逃逸,需要专业对抗工具链"
    elif evasion_rating >= 40:
        risk_level = "high"
        risk_description = "高逃逸能力 — 多种主动逃逸技术,标准工具可能失效"
    elif evasion_rating >= 20:
        risk_level = "moderate"
        risk_description = "中等逃逸能力 — 常见保护措施,Frida+定制脚本可绕过"
    elif evasion_rating > 0:
        risk_level = "low"
        risk_description = "低逃逸能力 — 基础防护,标准工具即可分析"
    else:
        risk_level = "none"
        risk_description = "无逃逸检测 — 应用未实施分析对抗"

    # 排序: severity × confidence
    detections.sort(
        key=lambda x: sev_weight.get(x["severity"], 0) * x.get("confidence", 0.5),
        reverse=True,
    )

    return {
        "success": True,
        "total_evasion_techniques": len(detections),
        "evasion_rating": evasion_rating,
        "risk_level": risk_level,
        "risk_description": risk_description,
        "severity_distribution": {
            sev: sum(1 for d in detections if d["severity"] == sev)
            for sev in ("critical", "high", "medium", "low")
            if any(d["severity"] == sev for d in detections)
        },
        "category_scores": category_scores,
        "detections": detections[:30],
        "bypass_recommendations": bypass_recommendations[:15],
        "data_sources": {
            "dex_strings": len(dex_strings),
            "native_strings": len(native_strings),
            "has_manifest": bool(manifest_data),
        },
    }
