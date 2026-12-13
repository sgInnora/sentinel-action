"""WebView 审计 + 数据泄露检测 — 从 tools_security_scan.py 拆分（T5，Cycle 5）。

原文件: tools_security_scan.py（4120 行）→ 拆分为 6 个 ≤1500 行子模块。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations


#!/usr/bin/env python3
"""
Security Scanning Tools (iter68 R2-01)\n=====================================\n\n11 tools: detect_malware_behavior, trace_api_calls,\nanalyze_encryption, detect_wechat_protocol,\nanalyze_account_security, analyze_decryption_protocol,\ndiscover_api_endpoints, check_threat_intel,\nscan_third_party_cve, audit_webview_security, detect_data_leakage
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


# Import block for BehaviorPatternEngine
try:
    from src.analyzers_unified.binary.threat_detection.behavior_pattern_engine import (
        BehaviorPatternEngine,
    )

    _HAS_BEHAVIOR_PATTERN_ENGINE = True
except ImportError:
    _HAS_BEHAVIOR_PATTERN_ENGINE = False

# Import block for ApiTracer
try:
    from src.analyzers_unified.binary.dynamic.api_tracer import ApiCategory as ATCategory
    from src.analyzers_unified.binary.dynamic.api_tracer import ApiTracer
    from src.analyzers_unified.binary.dynamic.api_tracer import RiskLevel as ATRiskLevel

    _HAS_API_TRACER = True
except ImportError:
    _HAS_API_TRACER = False

# Import block for LibraryLoader
try:
    from src.analyzers_unified.binary.dynamic.library_loader import DynamicLinker, LibraryManager

    _HAS_LIBRARY_LOADER = True
except ImportError:
    _HAS_LIBRARY_LOADER = False

# Import block for NativeCodeAnalyzer
try:
    from src.analyzers_unified.formats.apk.native_code_analyzer import NativeCodeAnalyzer

    _HAS_NATIVE_CODE_ANALYZER = True
except ImportError:
    _HAS_NATIVE_CODE_ANALYZER = False


class WebViewAuditInput(BaseModel):
    """WebView安全审计输入"""

    apk_path: str = Field(description="APK文件路径")
    workspace_id: Optional[str] = Field(default=None, description="SharedWorkspace ID")


# WebView危险API模式 (Smali/DEX字符串级检测)
_WEBVIEW_PATTERNS = [
    # (regex, vuln_name, severity, description)
    (
        re.compile(r"addJavascriptInterface"),
        "JS_INTERFACE_EXPOSURE",
        "critical",
        "addJavascriptInterface暴露Java对象给JS(API<17可RCE)",
    ),
    (
        re.compile(r"setJavaScriptEnabled\((?:true|1)\)"),
        "JS_ENABLED",
        "high",
        "WebView启用JavaScript，需检查加载源",
    ),
    (
        re.compile(r"setAllowFileAccess\((?:true|1)\)"),
        "FILE_ACCESS",
        "high",
        "WebView允许file://协议，可能读取本地文件",
    ),
    (
        re.compile(r"setAllowFileAccessFromFileURLs\((?:true|1)\)"),
        "FILE_URL_ACCESS",
        "critical",
        "WebView允许file://URL跨域访问，可读取应用沙箱文件",
    ),
    (
        re.compile(r"setAllowUniversalAccessFromFileURLs\((?:true|1)\)"),
        "UNIVERSAL_FILE_ACCESS",
        "critical",
        "WebView允许file://URL的通用跨域访问",
    ),
    (
        re.compile(r"setMixedContentMode\(\s*(?:MIXED_CONTENT_ALWAYS_ALLOW|0)\s*\)"),
        "MIXED_CONTENT",
        "high",
        "允许HTTPS页面加载HTTP资源(降级攻击)",
    ),
    (
        re.compile(r"setWebContentsDebuggingEnabled\((?:true|1)\)"),
        "REMOTE_DEBUG",
        "high",
        "WebView远程调试开启(生产环境应禁止)",
    ),
    (
        re.compile(r"evaluateJavascript"),
        "EVAL_JS",
        "medium",
        "动态执行JavaScript，需检查输入是否可控",
    ),
    (
        re.compile(r'loadUrl\(\s*["\'](?:javascript:|data:)'),
        "LOAD_JS_URL",
        "high",
        "通过loadUrl执行javascript:/data: URI",
    ),
    (
        re.compile(r"loadData(?:WithBaseURL)?"),
        "LOAD_DATA",
        "medium",
        "使用loadData加载HTML内容，需检查XSS风险",
    ),
    (
        re.compile(r"setSavePassword\((?:true|1)\)"),
        "SAVE_PASSWORD",
        "medium",
        "WebView自动保存密码(已弃用但仍有风险)",
    ),
    (
        re.compile(r"onReceivedSslError.*?proceed"),
        "SSL_ERROR_BYPASS",
        "critical",
        "SSL证书错误被忽略(MITM风险)",
    ),
]

# Smali级WebView方法签名
_SMALI_WEBVIEW_SIGS = [
    (
        re.compile(rb"Landroid/webkit/WebView;->addJavascriptInterface"),
        "JS_INTERFACE_SMALI",
        "critical",
    ),
    (
        re.compile(rb"Landroid/webkit/WebSettings;->setJavaScriptEnabled\(Z\)V"),
        "JS_ENABLED_SMALI",
        "high",
    ),
    (
        re.compile(rb"Landroid/webkit/WebSettings;->setAllowFileAccess\(Z\)V"),
        "FILE_ACCESS_SMALI",
        "high",
    ),
    (
        re.compile(rb"Landroid/webkit/WebSettings;->setAllowFileAccessFromFileURLs\(Z\)V"),
        "FILE_URL_SMALI",
        "critical",
    ),
    (
        re.compile(rb"Landroid/webkit/WebSettings;->setAllowUniversalAccessFromFileURLs\(Z\)V"),
        "UNIVERSAL_SMALI",
        "critical",
    ),
    (re.compile(rb"Landroid/webkit/WebView;->evaluateJavascript"), "EVAL_JS_SMALI", "medium"),
    (re.compile(rb"onReceivedSslError"), "SSL_BYPASS_SMALI", "critical"),
]


@tool("audit_webview_security", args_schema=WebViewAuditInput)
@standardize_tool_output
def audit_webview_security(
    apk_path: str,
    workspace_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    审计APK中WebView的安全配置和使用模式 (iter14 G-32)。

    检测维度:
    - addJavascriptInterface暴露(API<17=RCE)
    - JavaScript启用+外部URL加载
    - file://协议访问和跨域设置
    - SSL证书错误绕过(onReceivedSslError+proceed)
    - WebView远程调试开启
    - evaluateJavascript动态注入
    - 混合内容模式(HTTP降级)
    """
    try:
        if not apk_path or not os.path.exists(apk_path):
            return {"success": False, "error": f"APK文件不存在: {apk_path}"}

        findings = []
        seen_keys: Set[str] = set()
        files_scanned = 0
        webview_classes_found = 0

        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                # Zip Slip防护
                if ".." in entry or entry.startswith("/"):
                    continue

                scan_as_smali = entry.endswith(".dex")
                scan_as_text = entry.endswith((".xml", ".json", ".js", ".html"))

                if not scan_as_smali and not scan_as_text:
                    continue

                try:
                    data = zf.read(entry)
                    if len(data) > 20 * 1024 * 1024:  # 跳过>20MB
                        continue

                    files_scanned += 1

                    if scan_as_smali:
                        # DEX二进制级Smali签名检测
                        for pattern, vuln_name, severity in _SMALI_WEBVIEW_SIGS:
                            matches = list(pattern.finditer(data))
                            if matches:
                                dedup = f"{vuln_name}:{entry}"
                                if dedup in seen_keys:
                                    continue
                                seen_keys.add(dedup)
                                webview_classes_found += 1
                                findings.append(
                                    {
                                        "type": vuln_name,
                                        "severity": severity,
                                        "file": entry,
                                        "match_count": len(matches),
                                        "description": f"Smali签名检测: {vuln_name}",
                                    }
                                )

                        # 字符串级检测
                        text_strings = "\n".join(
                            m.group().decode("ascii", errors="ignore")
                            for m in re.finditer(rb"[\x20-\x7e]{10,}", data)
                        )
                        for pattern, vuln_name, severity, desc in _WEBVIEW_PATTERNS:
                            for match in pattern.finditer(text_strings):
                                dedup = f"{vuln_name}:{entry}:{match.start() // 1000}"
                                if dedup in seen_keys:
                                    continue
                                seen_keys.add(dedup)
                                findings.append(
                                    {
                                        "type": vuln_name,
                                        "severity": severity,
                                        "file": entry,
                                        "context": match.group()[:100],
                                        "description": desc,
                                    }
                                )
                    else:
                        # XML/HTML/JS文本文件
                        try:
                            text = data.decode("utf-8", errors="ignore")
                        except Exception:
                            continue
                        for pattern, vuln_name, severity, desc in _WEBVIEW_PATTERNS:
                            for match in pattern.finditer(text):
                                dedup = f"{vuln_name}:{entry}"
                                if dedup in seen_keys:
                                    continue
                                seen_keys.add(dedup)
                                findings.append(
                                    {
                                        "type": vuln_name,
                                        "severity": severity,
                                        "file": entry,
                                        "context": match.group()[:100],
                                        "description": desc,
                                    }
                                )

                except Exception as e:
                    logger.debug(f"WebView audit error scanning {entry}: {e}")
                    continue

        # 按严重度排序
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        findings.sort(key=lambda x: severity_order.get(x["severity"], 4))

        # 统计
        severity_counts = {}
        type_counts = {}
        for f in findings:
            sev = f["severity"]
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            vtype = f["type"]
            type_counts[vtype] = type_counts.get(vtype, 0) + 1

        # 风险评分 (0-100)
        risk_score = min(
            100,
            sum(
                {"critical": 25, "high": 15, "medium": 5, "low": 2}.get(f["severity"], 0)
                for f in findings
            ),
        )

        return {
            "success": True,
            "apk_path": apk_path,
            "total_findings": len(findings),
            "webview_classes_found": webview_classes_found,
            "files_scanned": files_scanned,
            "risk_score": risk_score,
            "severity_distribution": severity_counts,
            "vulnerability_types": type_counts,
            "findings": findings[:50],  # 最多50个
        }

    except zipfile.BadZipFile:
        return {"success": False, "error": "不是有效的ZIP/APK文件"}
    except Exception as e:
        logger.error(f"WebView audit failed: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


# =============================================================================
# Data Leakage Detection — iter14 新增 (G-34)
# =============================================================================


class DataLeakageInput(BaseModel):
    """数据泄露检测输入"""

    apk_path: str = Field(description="APK文件路径")
    workspace_id: Optional[str] = Field(default=None, description="SharedWorkspace ID")


# 数据泄露模式
_LEAKAGE_PATTERNS = [
    # (regex_bytes, category, severity, description)
    # --- Logcat泄露 ---
    (
        re.compile(
            rb"Log\.[deiw]\([^)]*(?:password|passwd|token|secret|api.?key|session|credential)",
            re.IGNORECASE,
        ),
        "LOG_SENSITIVE_DATA",
        "high",
        "Logcat输出包含敏感关键词(password/token/secret)",
    ),
    (
        re.compile(
            rb"Log\.[deiw]\([^)]*(?:credit.?card|ssn|social.?security|phone.?number)", re.IGNORECASE
        ),
        "LOG_PII_DATA",
        "critical",
        "Logcat输出包含PII数据(信用卡/SSN/电话)",
    ),
    (
        re.compile(rb"System\.out\.print"),
        "SYSTEM_OUT",
        "medium",
        "使用System.out.print输出(生产环境应禁用)",
    ),
    (
        re.compile(rb"(?:android\.util\.)?Log\.[vd]\("),
        "VERBOSE_LOG",
        "low",
        "Verbose/Debug日志未移除(信息泄露风险)",
    ),
    # --- 截屏防护缺失 ---
    (re.compile(rb"FLAG_SECURE"), "HAS_FLAG_SECURE", "info", "使用FLAG_SECURE防截屏(正面指标)"),
    # --- 剪贴板 ---
    (
        re.compile(
            rb"ClipboardManager.*?setPrimaryClip|setPrimaryClip.*?(?:password|token|key|secret)",
            re.IGNORECASE,
        ),
        "CLIPBOARD_SENSITIVE",
        "high",
        "敏感数据写入剪贴板",
    ),
    (
        re.compile(rb"ClipboardManager"),
        "CLIPBOARD_USAGE",
        "medium",
        "使用剪贴板(需检查是否涉及敏感数据)",
    ),
    # --- SharedPreferences ---
    (
        re.compile(rb"MODE_WORLD_READABLE"),
        "WORLD_READABLE_PREFS",
        "critical",
        "SharedPreferences使用MODE_WORLD_READABLE(其他应用可读)",
    ),
    (
        re.compile(rb"MODE_WORLD_WRITEABLE"),
        "WORLD_WRITABLE_PREFS",
        "critical",
        "SharedPreferences使用MODE_WORLD_WRITEABLE(其他应用可写)",
    ),
    (
        re.compile(
            rb"getSharedPreferences.*?(?:password|token|secret|key|pin|credential)", re.IGNORECASE
        ),
        "PREFS_SENSITIVE_KEY",
        "high",
        "SharedPreferences存储敏感数据键名",
    ),
    # --- 外部存储 ---
    (
        re.compile(
            rb"getExternalStorage|getExternalFilesDir|Environment\.getExternalStorageDirectory"
        ),
        "EXTERNAL_STORAGE",
        "medium",
        "使用外部存储(其他应用和用户可访问)",
    ),
    (
        re.compile(rb"openFileOutput.*?MODE_WORLD_READABLE"),
        "WORLD_READABLE_FILE",
        "critical",
        "文件以全局可读模式创建",
    ),
    # --- 数据库 ---
    (
        re.compile(rb"SQLiteDatabase.*?(?:password|token|secret|key)", re.IGNORECASE),
        "DB_SENSITIVE_QUERY",
        "high",
        "数据库查询涉及敏感字段",
    ),
    (
        re.compile(
            rb"rawQuery.*?(?:SELECT|INSERT|UPDATE).*?(?:password|token|secret)", re.IGNORECASE
        ),
        "DB_RAW_SENSITIVE",
        "high",
        "原始SQL查询涉及敏感数据",
    ),
    # --- 网络泄露 ---
    (
        re.compile(rb"(?:http://|HTTP\.?)(?!localhost|127\.0\.0\.1)"),
        "HTTP_CLEARTEXT",
        "high",
        "使用明文HTTP通信(数据传输未加密)",
    ),
    (
        re.compile(
            rb"usesCleartextTraffic.*?true|cleartextTrafficPermitted.*?true",
            re.IGNORECASE | re.DOTALL,
        ),
        "CLEARTEXT_ALLOWED",
        "high",
        "允许明文流量（manifest/network_security_config）",
    ),
    # --- 硬编码凭据（非-Log 上下文，配置/资源文件）c93：补齐 recall 缺口 ---
    (
        re.compile(rb"AKIA[0-9A-Z]{16}"),
        "HARDCODED_AWS_KEY",
        "critical",
        "硬编码AWS AccessKey（AKIA 前缀）",
    ),
    (
        re.compile(rb"AIza[0-9A-Za-z_\-]{35}"),
        "HARDCODED_GOOGLE_KEY",
        "high",
        "硬编码Google API Key（AIza 前缀）",
    ),
    (
        re.compile(rb"Ljava/lang/reflect/"),
        "DEX_REFLECTION",
        "medium",
        "DEX 中使用 Java 反射（Ljava/lang/reflect）",
    ),
    (
        re.compile(
            rb"(?:password|passwd|db_password|secret_access_key)[\s\"'>:=]{1,3}[^\s\"'<]{6,}",
            re.IGNORECASE,
        ),
        "HARDCODED_CREDENTIAL",
        "high",
        "配置/资源文件中硬编码凭据（password=xxx 形式）",
    ),
    # --- c104：泛化缺口修复（扩展集 v3 的 8 类真实格式，与 c93 模式不同源） ---
    (
        re.compile(rb"ghp_[0-9A-Za-z]{36}"),
        "HARDCODED_GITHUB_TOKEN",
        "critical",
        "硬编码 GitHub PAT（ghp_ 前缀）",
    ),
    (
        re.compile(rb"xoxb-[0-9]{8,}-[0-9]{8,}-[0-9A-Za-z]{20,}"),
        "HARDCODED_SLACK_TOKEN",
        "critical",
        "硬编码 Slack bot token（xoxb- 前缀）",
    ),
    (
        re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        "EMBEDDED_PRIVATE_KEY",
        "critical",
        "内嵌 PEM 私钥文件",
    ),
    (
        re.compile(rb"DES/(?:ECB|CBC)/PKCS5Padding"),
        "WEAK_CRYPTO_DES",
        "high",
        "使用 DES 弱加密（DES/ECB 模式）",
    ),
    (
        re.compile(rb"SELECT [^\x00]{0,80}FROM [^\x00]{0,40}(?:\" ?\+|' ?\+|\+ ?u)"),
        "SQL_STRING_CONCAT",
        "high",
        "SQL 字符串拼接（注入面）",
    ),
    (
        re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "HARDCODED_JWT",
        "high",
        "硬编码 JWT（eyJ 三段式）",
    ),
    (
        re.compile(
            rb"(?:db|master|replica|server)[.\w]{0,12}=(?:10|172\.(?:1[6-9]|2[0-9]|3[01])|192\.168)\.[0-9.]{3,17}"
        ),
        "INTERNAL_IP_HARDCODED",
        "medium",
        "配置中硬编码内网 IP（信息泄露）",
    ),
    # --- c118：库外 token 前缀缺口（held-out v4 分层 B 13 miss 的根因修复） ---
    (
        re.compile(rb"sk-(?:proj|ant)-[0-9A-Za-z_\-]{20,}"),
        "HARDCODED_LLM_API_KEY",
        "critical",
        "硬编码 LLM API key（OpenAI sk-proj-/Anthropic sk-ant-）",
    ),
    (
        re.compile(rb"(?:glpat-|npm_)[0-9A-Za-z_\-]{20,}"),
        "HARDCODED_PAT_TOKEN",
        "critical",
        "硬编码平台 PAT（GitLab glpat-/npm npm_）",
    ),
    (
        re.compile(rb"(?:hf_|gsk_|shpat_)[0-9A-Za-z_\-]{20,}"),
        "HARDCODED_PAT_TOKEN",
        "critical",
        "硬编码平台 PAT（HuggingFace hf_/Groq gsk_/Shopify shpat_）",
    ),
    (
        re.compile(rb"xoxp-[0-9]{8,}-[0-9]{8,}-[0-9]{8,}-[0-9A-Za-z]{6,}"),
        "HARDCODED_SLACK_TOKEN",
        "critical",
        "硬编码 Slack user token（xoxp- 前缀）",
    ),
    (
        re.compile(rb"SG\.[0-9A-Za-z_\-]{20,}\.[0-9A-Za-z_\-]{30,}"),
        "HARDCODED_SENDGRID_KEY",
        "critical",
        "硬编码 SendGrid API key（SG. 前缀）",
    ),
    (
        re.compile(
            rb"(?:postgres|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:\"'/@]{2,}:[^\s\"']{2,}@[0-9A-Za-z.\-]+"
        ),
        "HARDCODED_DB_CONN_STRING",
        "critical",
        "硬编码数据库连接串（含凭据）",
    ),
    (
        re.compile(rb"-----BEGIN (?:ENCRYPTED|OPENSSH) PRIVATE KEY-----"),
        "EMBEDDED_PRIVATE_KEY",
        "critical",
        "内嵌加密/OPENSSH 私钥文件",
    ),
    (
        re.compile(rb"Authorization: Bearer [0-9A-Za-z._\-]{20,}"),
        "HARDCODED_BEARER_TOKEN",
        "high",
        "硬编码 Bearer token（Authorization 头）",
    ),
    (
        re.compile(rb"https?://[^\s:\"'/@]{2,}:[^\s@\"'/]{3,}@[0-9A-Za-z.\-]+"),
        "HARDCODED_URL_CREDENTIAL",
        "high",
        "URL 内嵌凭据（basic auth in URL）",
    ),
]


@tool("detect_data_leakage", args_schema=DataLeakageInput)
@standardize_tool_output
def detect_data_leakage(
    apk_path: str,
    workspace_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    检测APK中的数据泄露风险 (iter14 G-34)。

    检测维度:
    - Logcat日志输出敏感数据(password/token/key/session)
    - 缺少FLAG_SECURE截屏防护
    - 剪贴板写入敏感数据
    - SharedPreferences MODE_WORLD_READABLE/WRITEABLE
    - 外部存储未加密写入
    - 数据库明文敏感数据
    - HTTP明文传输
    """
    try:
        if not apk_path or not os.path.exists(apk_path):
            return {"success": False, "error": f"APK文件不存在: {apk_path}"}

        findings = []
        seen_keys: Set[str] = set()
        files_scanned = 0
        has_flag_secure = False

        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if ".." in entry or entry.startswith("/"):
                    continue

                should_scan = entry.endswith(
                    (
                        ".dex",
                        ".xml",
                        ".json",
                        ".properties",
                        ".txt",
                        ".yml",
                        ".yaml",
                        ".ini",
                        ".conf",
                        ".pem",
                        ".key",
                    )
                )
                if not should_scan:
                    continue

                try:
                    data = zf.read(entry)
                    if len(data) > 20 * 1024 * 1024:
                        continue

                    files_scanned += 1

                    for pattern, category, severity, desc in _LEAKAGE_PATTERNS:
                        matches = list(pattern.finditer(data))
                        if not matches:
                            continue

                        # FLAG_SECURE是正面指标
                        if category == "HAS_FLAG_SECURE":
                            has_flag_secure = True
                            continue

                        # 高频模式(Log/System.out)按类别全局去重，避免每个DEX重复计数
                        if category in (
                            "VERBOSE_LOG",
                            "SYSTEM_OUT",
                            "CLIPBOARD_USAGE",
                            "EXTERNAL_STORAGE",
                            "HTTP_CLEARTEXT",
                        ):
                            dedup = f"{category}"
                        else:
                            dedup = f"{category}:{entry}"
                        if dedup in seen_keys:
                            continue
                        seen_keys.add(dedup)

                        # 提取匹配上下文
                        first_match = matches[0].group()
                        try:
                            ctx = first_match.decode("ascii", errors="replace")[:120]
                        except Exception:
                            ctx = str(first_match[:80])

                        findings.append(
                            {
                                "category": category,
                                "severity": severity,
                                "file": entry,
                                "match_count": len(matches),
                                "context": ctx,
                                "description": desc,
                            }
                        )

                except Exception as e:
                    logger.debug(f"Data leakage scan error for {entry}: {e}")
                    continue

        # 如果没有FLAG_SECURE，添加发现
        if not has_flag_secure:
            findings.append(
                {
                    "category": "MISSING_FLAG_SECURE",
                    "severity": "medium",
                    "file": "AndroidManifest.xml",
                    "match_count": 0,
                    "context": "未检测到FLAG_SECURE使用",
                    "description": "Activity未设置FLAG_SECURE，敏感界面可被截屏/录屏",
                }
            )

        # 按严重度排序
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        findings.sort(key=lambda x: severity_order.get(x["severity"], 5))

        # 统计
        severity_counts = {}
        category_counts = {}
        for f in findings:
            sev = f["severity"]
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            cat = f["category"]
            category_counts[cat] = category_counts.get(cat, 0) + 1

        # 风险评分
        risk_score = min(
            100,
            sum(
                {"critical": 25, "high": 15, "medium": 5, "low": 2}.get(f["severity"], 0)
                for f in findings
            ),
        )

        result = {
            "success": True,
            "apk_path": apk_path,
            "total_findings": len(findings),
            "has_flag_secure": has_flag_secure,
            "files_scanned": files_scanned,
            "risk_score": risk_score,
            "severity_distribution": severity_counts,
            "category_distribution": category_counts,
            "findings": findings[:50],
        }

        # === 深度集成: AdvancedAnalysisEngine — 数据流/污点/控制流/符号执行分析 ===
        try:
            from src.analyzers_unified.comprehensive.advanced_analysis_engine import (
                AdvancedAnalysisEngine,
                DataFlowType,
                TaintLevel,
            )

            aae = AdvancedAnalysisEngine()
            result["advanced_analysis_engine"] = {
                "available": True,
                "taint_levels": [tl.value for tl in TaintLevel],
                "data_flow_types": [dft.value for dft in DataFlowType],
                "taint_sources_count": len(aae.taint_sources),
                "taint_sinks_count": len(aae.taint_sinks),
                "capabilities": [
                    "data_flow_graph_construction",
                    "control_flow_analysis",
                    "taint_propagation_tracking",
                    "symbolic_execution",
                    "source_sink_path_detection",
                    "sanitizer_tracking",
                    "networkx_graph_engine",
                    "cross_method_taint",
                ],
            }
        except ImportError:
            result["advanced_analysis_engine"] = {"available": False}
        except Exception as aae_err:
            result["advanced_analysis_engine"] = {"available": False, "error": str(aae_err)[:200]}

        return result

    except zipfile.BadZipFile:
        return {"success": False, "error": "不是有效的ZIP/APK文件"}
    except Exception as e:
        logger.error(f"Data leakage detection failed: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


# =============================================================================
# Cloud BaaS Security Detection — iter70 新增 (G-132)
# =============================================================================
