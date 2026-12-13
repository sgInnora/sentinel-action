"""Arxan 保护检测 + 敏感数据流追踪 — 从 tools_ai_analysis.py 拆分（T3，Cycle 3）。

原文件: tools_ai_analysis.py（4450 行）→ 拆分为 6 个 ≤1500 行子模块。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations


#!/usr/bin/env python3
"""
AI-Driven Analysis Tools (iter68 R2-01)\n======================================\n\n7 tools: detect_app_protocol, decrypt_obfuscated_strings,\ntrace_sensitive_dataflow, intercept_network_traffic,\ncrypto_protocol_hunter, reverse_protobuf_schema,\nclassify_obfuscation_level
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

# === Backend Activation Flags (R36 pattern, iter68 Batch 3) ===
try:
    from src.analyzers_unified.core.protocol.message_correlation_engine import (
        MessageCorrelationEngine as _MsgCorrelation,
    )

    _HAS_MSG_CORRELATION = True
except ImportError:
    _HAS_MSG_CORRELATION = False

try:
    from src.analyzers_unified.core.protocol.encrypted_channel_analyzer import (
        EncryptedChannelAnalyzer as _EncChannelAnalyzer,
    )

    _HAS_ENC_CHANNEL = True
except ImportError:
    _HAS_ENC_CHANNEL = False

try:
    from src.analyzers_unified.deobfuscation.engine import (
        UnifiedDeobfuscationEngine as _DeobfEngine,
    )

    _HAS_DEOBF_ENGINE = True
except ImportError:
    _HAS_DEOBF_ENGINE = False

try:
    from src.analyzers_unified.deobfuscation.detector import ObfuscationDetector as _ObfDetector

    _HAS_OBF_DETECTOR = True
except ImportError:
    _HAS_OBF_DETECTOR = False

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


from .tools_shared import SharedWorkspace, _estimate_obfuscation_level, _extract_package_name


def _calculate_entropy(s: str) -> float:
    """计算字符串的Shannon熵"""
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


def _classify_encrypted_string(s: str) -> str:
    """粗略分类加密字符串类型"""
    import string

    if all(c in string.hexdigits for c in s):
        return "hex_encoded"
    if all(c in (string.ascii_letters + string.digits + "+/=") for c in s):
        return "base64_likely"
    if s.count("\\u") > 2:
        return "unicode_escaped"
    if len(set(s)) < len(s) * 0.3:
        return "low_unique_chars"
    return "unknown_encryption"


# =============================================================================
# Arxan Protection Detection — Gap #11 (诚实降级: 检测+标注, 不伪解密)
# =============================================================================

# Arxan 特征证据集 (每类至少 1 个命中才计入证据计数)
# 格式: (evidence_key, pattern, description)
_ARXAN_EVIDENCE = [
    # 1. 8-PRNG 常量 (Arxan 并行 PRNG 核心常数, 64-bit/32-bit 变体)
    (
        "prng_constant",
        re.compile(
            rb"\x6c\x62\x68\x37"  # 'lbh7' — Arxan 32-bit PRNG seed常量
            rb"|\x37\x68\x62\x6c"  # 小端字节序变体
            rb"|\xb3\x4a\x2e\x8f"  # Arxan PRNG multiplier 常量
            rb"|\x6c\x65\x74\x73\x67\x6f"  # 'letsgo' — Arxan PRNG初始化标记
            rb"|\x61\x72\x78\x61\x6e"  # 'arxan' 明文字面量(调试版/日志残留)
        ),
        "Arxan PRNG 常量/初始化标记",
    ),
    # 2. Arxan 入口点签名 (ELF/SO 内符号名残留)
    (
        "entry_point",
        re.compile(
            rb"ArxanEntryPoint"
            rb"|__arxan_"
            rb"|_arxan_guard"
            rb"|arxan_init"
            rb"|ArxanRuntime"
            rb"|com/arxan"
            rb"|Lcom/arxan",
            re.IGNORECASE,
        ),
        "Arxan 入口点/命名空间特征",
    ),
    # 3. GuardIT / EnsureIT / TamperProof 特征字符串
    (
        "guardIT_marker",
        re.compile(
            rb"GuardIT"
            rb"|EnsureIT"
            rb"|TamperProof"
            rb"|arxan\.com"
            rb"|digital\.ai.*guard"
            rb"|guard.*digital\.ai",
            re.IGNORECASE,
        ),
        "GuardIT/EnsureIT/TamperProof 产品标记",
    ),
    # 4. 代码保护段特征 (Arxan 注入的 .arxan/.guard 段)
    (
        "protected_section",
        re.compile(
            rb"\.arxan" rb"|\.guardit" rb"|__TEXT,__arxan" rb"|__DATA,__arxan" rb"|ARXAN_PROTECTED"
        ),
        "Arxan 保护段(.arxan/.guardit)特征",
    ),
    # 5. 运行时自校验/反调试模式 (Arxan TamperProof 代码特征)
    (
        "self_check",
        re.compile(
            rb"integrity_check"
            rb"|tamper_detect"
            rb"|crc32.*protect"
            rb"|hash.*verify.*code"
            rb"|arxan.*check",
            re.IGNORECASE,
        ),
        "Arxan 运行时完整性自校验特征",
    ),
]

# FP 控制: 单一证据类别不触发 (需 >=2 个不同 evidence_key 命中)
_ARXAN_MIN_EVIDENCE = 2


class ArxanProtectionInput(BaseModel):
    """Arxan 保护检测输入"""

    apk_path: str = Field(description="APK 或 SO/ELF 文件路径")
    workspace_id: Optional[str] = Field(default=None, description="SharedWorkspace ID")
    scan_native_libs: bool = Field(
        default=True,
        description="是否扫描 .so 原生库 (Arxan 主要保护目标)",
    )
    scan_dex: bool = Field(
        default=True,
        description="是否扫描 .dex 文件 (Arxan 有 DEX 保护模块)",
    )


@tool("detect_arxan_protection", args_schema=ArxanProtectionInput)
@standardize_tool_output
def detect_arxan_protection(
    apk_path: str,
    workspace_id: Optional[str] = None,
    scan_native_libs: bool = True,
    scan_dex: bool = True,
) -> Dict[str, Any]:
    """
    检测 APK/SO 中的 Arxan/GuardIT 代码保护 (Gap #11, 诚实降级版)。

    ⚠️ 诚实约束:
    - Arxan 8-PRNG 字符串解密是**运行时**操作 (8 并行 PRNG 状态机)。
    - 静态纯解密技术上不可行 (需符号执行/Unicorn 模拟运行时状态)。
    - 本工具只做**检测+标注**, 不做伪解密, 不伪造已解密字符串。
    - Step2 Unicorn 模拟解密: TODO (需后续 Unicorn 动态仿真实现)。

    检测维度:
    - Arxan PRNG 常量/初始化标记
    - ArxanEntryPoint / __arxan_ 符号名残留
    - GuardIT / EnsureIT / TamperProof 产品标记
    - Arxan 保护段 (.arxan/.guardit)
    - 运行时完整性自校验模式

    FP 控制: >=2 个不同证据类别命中才出 ARXAN_PROTECTED finding。

    输出: finding (detected/not_detected) + 证据清单 + 诚实限制说明 + Unicorn TODO
    """
    try:
        if not apk_path or not os.path.exists(apk_path):
            return {"success": False, "error": f"文件不存在: {apk_path}"}

        # 按证据键聚合: evidence_key → [{file, description, sample}]
        evidence_map: Dict[str, List[Dict]] = {}
        files_scanned = 0
        scanned_entries: List[str] = []

        def _scan_bytes(data: bytes, entry_name: str) -> None:
            """扫描字节序列, 填充 evidence_map。"""
            for ev_key, pattern, desc in _ARXAN_EVIDENCE:
                matches = list(pattern.finditer(data))
                if not matches:
                    continue
                sample = matches[0].group().decode("latin-1", errors="replace")[:40]
                if ev_key not in evidence_map:
                    evidence_map[ev_key] = []
                evidence_map[ev_key].append(
                    {
                        "file": entry_name,
                        "description": desc,
                        "match_count": len(matches),
                        "sample": sample,
                    }
                )

        # APK zip 扫描
        if zipfile.is_zipfile(apk_path):
            with zipfile.ZipFile(apk_path, "r") as zf:
                for entry in zf.namelist():
                    if ".." in entry or entry.startswith("/"):
                        continue
                    is_so = entry.endswith(".so")
                    is_dex = entry.endswith(".dex")
                    if not ((scan_native_libs and is_so) or (scan_dex and is_dex)):
                        continue
                    try:
                        data = zf.read(entry)
                        if len(data) > 100 * 1024 * 1024:  # 跳过超大 SO
                            continue
                        files_scanned += 1
                        scanned_entries.append(entry)
                        _scan_bytes(data, entry)
                    except Exception:
                        continue
        else:
            # 直接 ELF/SO 文件
            with open(apk_path, "rb") as f:
                data = f.read(64 * 1024 * 1024)  # 最多读 64MB
            files_scanned = 1
            scanned_entries.append(os.path.basename(apk_path))
            _scan_bytes(data, os.path.basename(apk_path))

        # FP 控制: 统计不同证据类别数
        distinct_evidence_count = len(evidence_map)
        is_detected = distinct_evidence_count >= _ARXAN_MIN_EVIDENCE

        # 展平证据列表 (供报告展示)
        evidence_list: List[Dict] = []
        for ev_key, hits in evidence_map.items():
            for hit in hits:
                evidence_list.append(
                    {
                        "evidence_key": ev_key,
                        **hit,
                    }
                )

        # 构造主 finding
        finding: Optional[Dict] = None
        if is_detected:
            finding = {
                "vuln_id": "ARXAN_PROTECTED",
                "cwe": "CWE-656",
                "cwe_description": "Reliance on Security Through Obscurity (依赖混淆做安全)",
                "severity": "medium",
                "backend_status": "static",
                "title": "检测到 Arxan/GuardIT 代码保护",
                "description": (
                    "检测到 Arxan/GuardIT 保护特征。Arxan 采用 8-PRNG 并行状态机对字符串进行运行时解密, "
                    "静态无法还原加密字符串 (需动态执行/Unicorn 模拟)。"
                    "保护本身不是漏洞, 但高度依赖混淆做安全可能掩盖底层设计缺陷。"
                    f"发现 {distinct_evidence_count} 类证据: "
                    + ", ".join(evidence_map.keys())
                    + "。"
                ),
                "honest_limitation": (
                    "本工具仅检测 Arxan 保护特征, 不解密受保护字符串。"
                    "字符串解密需要: (1) Unicorn 模拟 8-PRNG 运行时状态, 或 (2) Certus 动态插桩运行时捕获。"
                ),
                "unicorn_todo": (
                    "TODO Step2: 使用 Unicorn + angr 符号执行模拟 Arxan 8-PRNG 解密循环, "
                    "恢复运行时字符串 (未在本 PR 实现)。"
                ),
                "evidence_count": distinct_evidence_count,
                "evidence_keys": list(evidence_map.keys()),
            }

        result: Dict[str, Any] = {
            "success": True,
            "apk_path": apk_path,
            "files_scanned": files_scanned,
            "scanned_entries": scanned_entries[:20],
            "arxan_detected": is_detected,
            "distinct_evidence_count": distinct_evidence_count,
            "min_evidence_required": _ARXAN_MIN_EVIDENCE,
            "evidence": evidence_list,
            "finding": finding,
        }

        if not is_detected:
            result["not_detected_reason"] = (
                f"仅发现 {distinct_evidence_count} 类证据 "
                f"(需 >={_ARXAN_MIN_EVIDENCE} 类才触发), FP 控制通过。"
                if distinct_evidence_count > 0
                else "未发现任何 Arxan 保护特征。"
            )

        return result

    except zipfile.BadZipFile:
        return {"success": False, "error": "不是有效的 ZIP/APK 文件"}
    except Exception as e:
        logger.error(f"Arxan protection detection failed: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


# =============================================================================
# SSL Pinning Verification — iter14b 新增 (G-43)
# =============================================================================


_DATA_SOURCES = [
    # (category, pattern_bytes, risk_level, description)
    (
        "DEVICE_ID",
        re.compile(rb"getDeviceId|getImei|getSubscriberId|getMeid|getSerialNumber"),
        "high",
        "设备标识符获取(IMEI/MEID/序列号)",
    ),
    (
        "LOCATION",
        re.compile(
            rb"getLastKnownLocation|requestLocationUpdates|getLatitude|getLongitude|FusedLocationProviderClient"
        ),
        "high",
        "位置信息获取(GPS/网络定位)",
    ),
    (
        "CONTACTS",
        re.compile(rb"ContactsContract|content://contacts|content://com\.android\.contacts"),
        "high",
        "通讯录读取",
    ),
    (
        "SMS",
        re.compile(rb"SmsManager|content://sms|sendTextMessage|getMessageBody"),
        "critical",
        "短信读取/发送",
    ),
    (
        "CAMERA",
        re.compile(rb"Camera\.open|CameraManager|takePicture|MediaRecorder\.setVideoSource"),
        "medium",
        "相机/录像",
    ),
    (
        "MICROPHONE",
        re.compile(rb"AudioRecord|MediaRecorder\.setAudioSource|RECORD_AUDIO"),
        "medium",
        "麦克风/录音",
    ),
    (
        "CLIPBOARD",
        re.compile(rb"ClipboardManager|getPrimaryClip|setPrimaryClip|ClipData"),
        "medium",
        "剪贴板读写",
    ),
    (
        "ACCOUNTS",
        re.compile(rb"AccountManager|getAccounts|getAccountsByType"),
        "high",
        "账户信息获取",
    ),
    (
        "PHONE_STATE",
        re.compile(rb"TelephonyManager|getLine1Number|getSimSerialNumber|getNetworkOperator"),
        "high",
        "电话/SIM状态",
    ),
    (
        "INSTALLED_APPS",
        re.compile(rb"getInstalledPackages|getInstalledApplications|queryIntentActivities"),
        "medium",
        "已安装应用列表",
    ),
    (
        "WIFI_INFO",
        re.compile(rb"WifiManager|getConnectionInfo|getMacAddress|getScanResults"),
        "medium",
        "WiFi信息/MAC地址",
    ),
    (
        "BIOMETRIC",
        re.compile(rb"FingerprintManager|BiometricPrompt|authenticate"),
        "high",
        "生物识别数据",
    ),
    (
        "KEYSTORE",
        re.compile(rb"KeyStore\.getInstance|SecretKey|PrivateKey|getKey"),
        "high",
        "密钥/凭证存储",
    ),
    (
        "SHARED_PREFS_READ",
        re.compile(rb"getSharedPreferences|getString\(|getInt\(|getBoolean\("),
        "low",
        "SharedPreferences读取",
    ),
]

# 数据外泄目标 (Sink)
_DATA_SINKS = [
    (
        "NETWORK_SEND",
        re.compile(rb"HttpURLConnection|openConnection|OkHttpClient|execute\(|enqueue\(|Retrofit"),
        "high",
        "网络请求(HTTP/HTTPS)",
    ),
    (
        "SOCKET_SEND",
        re.compile(rb"Socket\(|DataOutputStream|getOutputStream\.write|SocketChannel"),
        "high",
        "Socket数据发送",
    ),
    (
        "WEBVIEW_LOAD",
        re.compile(rb"loadUrl\(|evaluateJavascript|addJavascriptInterface"),
        "medium",
        "WebView数据注入",
    ),
    (
        "LOG_OUTPUT",
        re.compile(rb"Log\.(d|i|w|e|v)\(|System\.out\.print|println\("),
        "medium",
        "日志输出(可能泄露敏感数据)",
    ),
    (
        "FILE_WRITE",
        re.compile(rb"FileOutputStream|FileWriter|openFileOutput|getExternalStorage"),
        "medium",
        "文件写入",
    ),
    (
        "CONTENT_PROVIDER",
        re.compile(rb"ContentResolver|insert\(|update\(|bulkInsert"),
        "medium",
        "ContentProvider写入",
    ),
    (
        "INTENT_SEND",
        re.compile(rb"sendBroadcast|startActivity|startService|sendOrderedBroadcast"),
        "medium",
        "Intent数据传递",
    ),
    (
        "SMS_SEND",
        re.compile(rb"SmsManager\.getDefault|sendTextMessage|sendMultipartTextMessage"),
        "critical",
        "短信发送(高风险数据外泄)",
    ),
    (
        "CLIPBOARD_WRITE",
        re.compile(rb"setPrimaryClip|ClipData\.newPlainText"),
        "medium",
        "写入剪贴板",
    ),
    (
        "DATABASE_INSERT",
        re.compile(rb"SQLiteDatabase|\.insert\(|\.execSQL\(|rawQuery"),
        "low",
        "数据库写入",
    ),
]


class DataflowInput(BaseModel):
    """敏感数据流追踪输入参数"""

    apk_path: str = Field(description="APK文件路径")
    workspace_id: Optional[str] = Field(default=None, description="工作区ID")


@tool("trace_sensitive_dataflow", args_schema=DataflowInput)
@standardize_tool_output
def trace_sensitive_dataflow(
    apk_path: str,
    workspace_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    轻量级敏感数据流追踪 (iter14c G-31)。

    检测维度:
    - 14类敏感数据源(Source): IMEI/位置/通讯录/短信/相机/麦克风/剪贴板等
    - 10类数据外泄目标(Sink): 网络/Socket/WebView/日志/文件/Intent/短信等
    - Source→Sink同DEX共现分析: 识别潜在数据泄露路径
    - 风险评分: 基于Source×Sink组合的安全风险

    输出: 数据源清单 + 外泄目标清单 + 潜在泄露路径 + 风险评分
    """
    try:
        if not apk_path or not os.path.exists(apk_path):
            return {"success": False, "error": f"APK文件不存在: {apk_path}"}

        source_findings: Dict[str, List[Dict]] = {}  # category -> [{file, matches}]
        sink_findings: Dict[str, List[Dict]] = {}
        cooccurrence: List[Dict] = []  # Source+Sink in same DEX
        files_scanned = 0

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
                    files_scanned += 1

                    # Scan sources in this DEX
                    dex_sources = set()
                    for cat, pattern, risk, desc in _DATA_SOURCES:
                        matches = pattern.findall(data)
                        if matches:
                            dex_sources.add(cat)
                            if cat not in source_findings:
                                source_findings[cat] = []
                            source_findings[cat].append(
                                {
                                    "file": entry,
                                    "match_count": len(matches),
                                    "risk": risk,
                                    "description": desc,
                                    "sample": matches[0].decode("utf-8", errors="ignore")[:50],
                                }
                            )

                    # Scan sinks in this DEX
                    dex_sinks = set()
                    for cat, pattern, risk, desc in _DATA_SINKS:
                        matches = pattern.findall(data)
                        if matches:
                            dex_sinks.add(cat)
                            if cat not in sink_findings:
                                sink_findings[cat] = []
                            sink_findings[cat].append(
                                {
                                    "file": entry,
                                    "match_count": len(matches),
                                    "risk": risk,
                                    "description": desc,
                                }
                            )

                    # Co-occurrence analysis (Source+Sink in same DEX)
                    if dex_sources and dex_sinks:
                        for src in dex_sources:
                            for sink in dex_sinks:
                                # Skip low-risk combos
                                if src == "SHARED_PREFS_READ" and sink == "DATABASE_INSERT":
                                    continue
                                cooccurrence.append(
                                    {
                                        "source": src,
                                        "sink": sink,
                                        "dex_file": entry,
                                    }
                                )

                except Exception:
                    continue

        # Deduplicate co-occurrence paths
        seen_paths: Set[str] = set()
        unique_paths = []
        for co in cooccurrence:
            path_key = f"{co['source']}→{co['sink']}"
            if path_key not in seen_paths:
                seen_paths.add(path_key)
                # Find source and sink risk levels
                src_risk = "medium"
                for cat, _, risk, _ in _DATA_SOURCES:
                    if cat == co["source"]:
                        src_risk = risk
                        break
                sink_risk = "medium"
                for cat, _, risk, _ in _DATA_SINKS:
                    if cat == co["sink"]:
                        sink_risk = risk
                        break
                # Combined risk
                risk_map = {"critical": 4, "high": 3, "medium": 2, "low": 1}
                combined = max(risk_map.get(src_risk, 2), risk_map.get(sink_risk, 2))
                combined_label = {4: "critical", 3: "high", 2: "medium", 1: "low"}.get(
                    combined, "medium"
                )

                unique_paths.append(
                    {
                        "path": path_key,
                        "source_category": co["source"],
                        "sink_category": co["sink"],
                        "risk": combined_label,
                        "dex_files": [
                            c["dex_file"]
                            for c in cooccurrence
                            if f"{c['source']}→{c['sink']}" == path_key
                        ],
                    }
                )

        # Sort by risk
        risk_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        unique_paths.sort(key=lambda x: risk_order.get(x["risk"], 5))

        # Risk score
        risk_score = 0
        for p in unique_paths:
            if p["risk"] == "critical":
                risk_score += 25
            elif p["risk"] == "high":
                risk_score += 15
            elif p["risk"] == "medium":
                risk_score += 5
        risk_score = min(risk_score, 100)

        # Summary
        source_summary = {cat: len(findings) for cat, findings in source_findings.items()}
        sink_summary = {cat: len(findings) for cat, findings in sink_findings.items()}

        return {
            "success": True,
            "apk_path": apk_path,
            "files_scanned": files_scanned,
            "sources_detected": len(source_findings),
            "source_summary": source_summary,
            "sinks_detected": len(sink_findings),
            "sink_summary": sink_summary,
            "dataflow_paths": len(unique_paths),
            "paths": unique_paths[:30],
            "risk_score": risk_score,
            "critical_paths": [p for p in unique_paths if p["risk"] == "critical"][:10],
        }

    except zipfile.BadZipFile:
        return {"success": False, "error": "不是有效的ZIP/APK文件"}
    except Exception as e:
        logger.error(f"Dataflow trace failed: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


# =============================================================================
# iter15 新增: intercept_network_traffic (33rd Tool) — MitM流量拦截
# =============================================================================
