#!/usr/bin/env python3
"""
Source Code Security Audit + Chrome Custom Tabs Security (iter32 P0 + C116)
===========================================================================
- audit_source_code_security: 源码级安全审计(P0 G-101延续, 基于JADX反编译源码)
- audit_custom_tabs_security: Chrome Custom Tabs安全审计(C116)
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
from src.analyzers_unified.ai.agentic_workflow.tools_shared import SharedWorkspace


logger = logging.getLogger(__name__)

# Backend integration (Batch4-6 quality deepening)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_A_P_K_ANALYZER = True
except ImportError:
    _HAS_A_P_K_ANALYZER = False

try:
    from src.analyzers_unified.core.security_rules import SecurityRulesEngine

    _HAS_SECURITY_RULES_ENGINE = True
except ImportError:
    _HAS_SECURITY_RULES_ENGINE = False

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: str = None, **kwargs: Any) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        return decorator


# =============================================================================
# Tool 1: audit_source_code_security (P0 G-101延续 — 源码级安全审计)
# =============================================================================

# Source-code-level security anti-patterns (more precise than DEX byte scanning)
_SOURCE_SECURITY_PATTERNS: Dict[str, Dict[str, Any]] = {
    "insecure_cipher_mode": {
        "pattern": re.compile(
            r'Cipher\.getInstance\s*\(\s*["\']([^"\']*(?:ECB|DES|RC4|Blowfish)[^"\']*)["\']',
            re.IGNORECASE,
        ),
        "severity": "high",
        "cwe": "CWE-327",
        "description": "不安全加密模式 — ECB/DES/RC4/Blowfish用于加密",
    },
    "hardcoded_key_material": {
        "pattern": re.compile(
            r"(?:SecretKeySpec|IvParameterSpec|PBEKeySpec)\s*\(\s*(?:"
            r"(?:new\s+byte\s*\[\s*\]\s*\{[^}]+\})|"
            r'(?:["\'][a-zA-Z0-9+/=]{8,}["\']\.getBytes)|'
            r'(?:"[0-9a-fA-F]{16,}"\.getBytes))',
            re.IGNORECASE,
        ),
        "severity": "critical",
        "cwe": "CWE-321",
        "description": "硬编码密钥材料 — SecretKeySpec/IV使用硬编码字节数组",
    },
    "insecure_random": {
        "pattern": re.compile(
            r"new\s+Random\s*\(|Math\.random\s*\(|java\.util\.Random",
            re.IGNORECASE,
        ),
        "severity": "medium",
        "cwe": "CWE-330",
        "description": "不安全随机数 — 使用java.util.Random而非SecureRandom",
    },
    "sql_concatenation": {
        "pattern": re.compile(
            r"(?:rawQuery|execSQL|compileStatement)\s*\(\s*(?:"
            r'["\'].*?\+\s*\w+|'
            r'String\.format\s*\(\s*["\'].*?%s)',
            re.IGNORECASE,
        ),
        "severity": "critical",
        "cwe": "CWE-89",
        "description": "SQL拼接注入 — rawQuery/execSQL使用字符串拼接构造SQL",
    },
    "path_traversal_file": {
        "pattern": re.compile(
            r"new\s+File\s*\(\s*(?:\w+\s*\+|\w+\.concat|.*getParameter|.*getExtra|.*getString)",
            re.IGNORECASE,
        ),
        "severity": "high",
        "cwe": "CWE-22",
        "description": "路径遍历 — File构造使用外部输入未经路径规范化",
    },
    "empty_catch_security": {
        "pattern": re.compile(
            r"catch\s*\(\s*(?:Exception|Throwable|SecurityException|"
            r"GeneralSecurityException|InvalidKeyException)\s+\w+\s*\)\s*\{\s*\}",
            re.DOTALL,
        ),
        "severity": "medium",
        "cwe": "CWE-390",
        "description": "空catch吞噬安全异常 — 安全相关异常被静默忽略",
    },
    "trust_all_certs": {
        "pattern": re.compile(
            r"(?:TrustAllCerts|AcceptAllCerts|X509TrustManager\s*\(\s*\)\s*\{[^}]*"
            r"checkServerTrusted[^}]*\{\s*\})",
            re.IGNORECASE | re.DOTALL,
        ),
        "severity": "critical",
        "cwe": "CWE-295",
        "description": "信任所有证书 — TrustManager实现不验证服务器证书",
    },
    "hostname_verifier_bypass": {
        "pattern": re.compile(
            r"HostnameVerifier\s*(?:\(\s*\)|=\s*new)\s*.*?\{[^}]*" r"verify[^}]*return\s+true",
            re.IGNORECASE | re.DOTALL,
        ),
        "severity": "critical",
        "cwe": "CWE-297",
        "description": "主机名验证绕过 — HostnameVerifier始终返回true",
    },
    "world_readable_file": {
        "pattern": re.compile(
            r"MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE|" r"openFileOutput\s*\([^)]*(?:1|2|3)\s*\)",
            re.IGNORECASE,
        ),
        "severity": "high",
        "cwe": "CWE-732",
        "description": "全局可读写文件 — MODE_WORLD_READABLE/WRITEABLE文件权限",
    },
    "webview_js_enabled_no_sanitize": {
        "pattern": re.compile(
            r"setJavaScriptEnabled\s*\(\s*true\s*\).*?"
            r"(?:loadUrl\s*\(\s*\w+|loadData\s*\(\s*\w+|evaluateJavascript\s*\(\s*\w+)",
            re.IGNORECASE | re.DOTALL,
        ),
        "severity": "high",
        "cwe": "CWE-79",
        "description": "WebView JS注入 — 启用JavaScript后加载动态内容未过滤",
    },
    "intent_extra_no_validate": {
        "pattern": re.compile(
            r"getIntent\s*\(\s*\)\.get(?:String|Int|Boolean|Parcelable|Serializable)"
            r"Extra\s*\([^)]+\)",
            re.IGNORECASE,
        ),
        "severity": "medium",
        "cwe": "CWE-20",
        "description": "Intent参数未验证 — 从外部Intent获取数据未做类型/范围校验",
    },
    "cleartext_credentials": {
        "pattern": re.compile(
            r'(?:password|passwd|secret|token|apikey|api_key)\s*=\s*["\'][^"\']{4,}["\']',
            re.IGNORECASE,
        ),
        "severity": "critical",
        "cwe": "CWE-798",
        "description": "明文凭证 — 源码中硬编码password/token/apikey",
    },
}


class SourceCodeAuditInput(BaseModel):
    """源码安全审计输入参数"""

    apk_path: str = Field(description="APK文件路径")
    source_dir: str = Field(
        default="", description="JADX反编译输出目录(留空则从ArtifactRegistry获取)"
    )
    max_files: int = Field(default=200, description="最大扫描文件数")


@tool("audit_source_code_security", args_schema=SourceCodeAuditInput)
@standardize_tool_output
def audit_source_code_security(
    apk_path: str,
    source_dir: str = "",
    max_files: int = 200,
) -> Dict[str, Any]:
    """对JADX反编译的Java源码进行深度安全审计(P0 G-101延续)。

    与DEX字节扫描的关键区别:
    - DEX扫描: 检测"是否存在某字符串"(高误报率)
    - 源码审计: 分析"代码如何使用"(上下文感知, 精确定位)

    12种源码级安全反模式:
    - 不安全加密模式(ECB/DES)、硬编码密钥材料
    - SQL拼接注入、路径遍历、空catch安全异常
    - 信任所有证书、主机名验证绕过
    - 全局可读文件、WebView JS注入
    - Intent参数未验证、明文凭证

    最佳使用时机: jadx_decompile_source之后,对反编译源码进行语义安全分析。
    """
    t0 = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK文件不存在: {apk_path}"}

    # Determine source directory
    src_dir = source_dir
    if not src_dir:
        # Try ArtifactRegistry (from jadx_decompile_source)
        jadx_artifact = ArtifactRegistry.find("jadx_decompile_source")
        if jadx_artifact and isinstance(jadx_artifact, dict):
            src_dir = jadx_artifact.get("jadx_output_dir", "") or jadx_artifact.get("java_dir", "")

        # Try decompile_apk artifact as fallback
        if not src_dir:
            decompile_artifact = ArtifactRegistry.find("decompile_apk")
            if decompile_artifact and isinstance(decompile_artifact, dict):
                src_dir = decompile_artifact.get("output_dir", "") or decompile_artifact.get(
                    "java_dir", ""
                )

        # Try workspace
        if not src_dir:
            try:
                ws = SharedWorkspace.get_workspace(apk_path)
            except Exception:
                ws = None
            if ws:
                for candidate in ["jadx_output/sources", "jadx_output", "decompiled/sources"]:
                    cand_path = os.path.join(ws, candidate) if ws else None
                    if cand_path and os.path.isdir(cand_path):
                        src_dir = cand_path
                        break

    if not src_dir or not os.path.isdir(src_dir):
        return {
            "error": "未找到反编译源码目录。请先运行 jadx_decompile_source 或 decompile_apk。",
            "hint": "依赖链: jadx_decompile_source → audit_source_code_security",
        }

    # Scan Java source files
    findings = []
    files_scanned = 0
    total_lines_scanned = 0
    pattern_hit_counts: Dict[str, int] = {k: 0 for k in _SOURCE_SECURITY_PATTERNS}

    for root, _dirs, files in os.walk(src_dir):
        for fname in files:
            if not fname.endswith(".java"):
                continue
            if files_scanned >= max_files:
                break

            fpath = os.path.join(root, fname)
            rel_path = os.path.relpath(fpath, src_dir)

            try:
                with open(fpath, encoding="utf-8", errors="ignore") as f:
                    content = f.read()
            except Exception:
                continue

            files_scanned += 1
            lines = content.count("\n") + 1
            total_lines_scanned += lines

            # Apply each pattern
            for pat_name, pat_info in _SOURCE_SECURITY_PATTERNS.items():
                for match in pat_info["pattern"].finditer(content):
                    # Find line number
                    line_num = content[: match.start()].count("\n") + 1
                    # Extract context (surrounding lines)
                    line_start = content.rfind("\n", 0, match.start()) + 1
                    line_end = content.find("\n", match.end())
                    if line_end == -1:
                        line_end = len(content)
                    context_line = content[line_start:line_end].strip()

                    pattern_hit_counts[pat_name] += 1
                    findings.append(
                        {
                            "pattern": pat_name,
                            "severity": pat_info["severity"],
                            "cwe": pat_info["cwe"],
                            "description": pat_info["description"],
                            "file": rel_path,
                            "line": line_num,
                            "context": context_line[:200],
                            "match": match.group(0)[:100],
                        }
                    )

        if files_scanned >= max_files:
            break

    # Sort by severity
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: severity_order.get(f["severity"], 9))

    # Severity counts
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        severity_counts[f["severity"]] = severity_counts.get(f["severity"], 0) + 1

    # Risk level
    if severity_counts["critical"] > 0:
        risk_level = "critical"
    elif severity_counts["high"] >= 2:
        risk_level = "high"
    elif severity_counts["high"] >= 1 or severity_counts["medium"] >= 3:
        risk_level = "medium"
    elif findings:
        risk_level = "low"
    else:
        risk_level = "info"

    # Build remediation
    remediation = []
    seen = set()
    for f in findings:
        key = f["pattern"]
        if key not in seen:
            seen.add(key)
            remediation.append(f"{f['cwe']}: {f['description']}")

    # Count total candidate files (for coverage declaration)
    total_candidate_files = 0
    for _root, _dirs, _files in os.walk(src_dir):
        for _fname in _files:
            if _fname.endswith(".java"):
                total_candidate_files += 1

    elapsed = round(time.time() - t0, 3)

    result = {
        "risk_level": risk_level,
        "findings": findings[:50],  # Limit output
        "total_findings": len(findings),
        "source_dir": src_dir,
        "stats": {
            "files_scanned": files_scanned,
            "total_candidate_files": total_candidate_files,
            "coverage_pct": (
                round(files_scanned / total_candidate_files * 100, 1)
                if total_candidate_files
                else 0.0
            ),
            "scan_truncated": files_scanned >= max_files,
            "max_files_limit": max_files,
            "total_lines": total_lines_scanned,
            "severity_distribution": severity_counts,
            "pattern_hits": {k: v for k, v in pattern_hit_counts.items() if v > 0},
            "unique_patterns_triggered": sum(1 for v in pattern_hit_counts.values() if v > 0),
        },
        "remediation": remediation,
        "elapsed_seconds": elapsed,
    }

    # Backend integration (quality deepening)
    if _HAS_A_P_K_ANALYZER:
        try:
            _apk_be = APKAnalyzer(apk_path)
            _br = _apk_be.analyze()
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("audit_source_code_security", result)
    return result


# =============================================================================
# Tool 2: audit_custom_tabs_security (C116)
# =============================================================================

CUSTOM_TABS_DEX_PATTERNS: Dict[str, Dict[str, Any]] = {
    "custom_tabs_no_session_binding": {
        "indicators": [
            "CustomTabsIntent",
            "CustomTabsClient",
            "launchUrl",
            "Builder",
            "build",
            "intent",
            "setToolbarColor",
        ],
        "exclude_indicators": ["CustomTabsSession", "newSession", "bindCustomTabsService"],
        "min_matches": 4,
        "severity": "medium",
        "cwe": "CWE-287",
        "description": "Custom Tabs无会话绑定 — 使用CustomTabsIntent但未绑定CustomTabsSession,无法验证浏览器进程",
        "remediation": "使用CustomTabsClient.bindCustomTabsService()建立会话; 通过CustomTabsSession验证浏览器身份",
    },
    "custom_tabs_url_override": {
        "indicators": [
            "CustomTabsIntent",
            "launchUrl",
            "setData",
            "Uri.parse",
            "getIntent",
            "getStringExtra",
            "getExtra",
            "Intent",
        ],
        "min_matches": 5,
        "severity": "high",
        "cwe": "CWE-601",
        "description": "Custom Tabs URL重定向 — 从外部Intent获取URL直接传给Custom Tabs,可能被劫持到钓鱼页面",
        "remediation": "验证URL scheme(仅允许https://); 使用白名单域名校验; 不要从不可信Intent获取URL",
    },
    "custom_tabs_cookie_leak": {
        "indicators": [
            "CustomTabsIntent",
            "CustomTabsSession",
            "Cookie",
            "setCookie",
            "CookieManager",
            "SharedPreferences",
            "token",
            "session",
        ],
        "min_matches": 4,
        "severity": "high",
        "cwe": "CWE-315",
        "description": "Custom Tabs Cookie泄露 — 通过Cookie/SharedPreferences传递会话令牌到Custom Tabs浏览器进程",
        "remediation": "避免通过Cookie传递敏感令牌; 使用Custom Tabs的warmup预连接而非Cookie共享; 会话令牌应通过安全后端渠道传递",
    },
    "custom_tabs_intent_extras_leak": {
        "indicators": [
            "CustomTabsIntent",
            "putExtra",
            "EXTRA_",
            "addDefaultShareMenuItem",
            "setShareState",
            "Intent",
            "extras",
            "Bundle",
        ],
        "min_matches": 4,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "Custom Tabs Intent数据泄露 — Intent extras中携带敏感数据可被浏览器或其他应用读取",
        "remediation": "不在CustomTabsIntent extras中放置敏感数据; 使用Custom Tabs的安全回调机制代替Intent extras",
    },
    "custom_tabs_no_service_verification": {
        "indicators": [
            "CustomTabsClient",
            "bindCustomTabsService",
            "getPackageName",
            "ServiceConnection",
            "onServiceConnected",
            "resolveActivity",
        ],
        "exclude_indicators": ["PackageManager.GET_SIGNATURES", "verifySignature", "getSignatures"],
        "min_matches": 4,
        "severity": "medium",
        "cwe": "CWE-346",
        "description": "Custom Tabs服务未验证 — 绑定Custom Tabs服务时未验证浏览器包签名,可能连接到恶意浏览器",
        "remediation": "使用CustomTabsClient.getPackageName()获取默认浏览器并验证其签名; 维护受信浏览器白名单",
    },
    "custom_tabs_auth_flow_risk": {
        "indicators": [
            "CustomTabsIntent",
            "OAuth",
            "authorize",
            "callback",
            "redirect_uri",
            "code",
            "token",
            "login",
            "auth",
        ],
        "min_matches": 4,
        "severity": "high",
        "cwe": "CWE-384",
        "description": "Custom Tabs OAuth风险 — 通过Custom Tabs执行OAuth流程但缺乏PKCE/状态验证",
        "remediation": "使用AppAuth库处理OAuth; 启用PKCE(code_challenge); 验证state参数防止CSRF; 使用Custom Tabs的会话绑定",
    },
}

_CUSTOM_TABS_SAFE_PATTERNS = {
    "has_session_binding": [
        "CustomTabsSession",
        "newSession",
        "bindCustomTabsService",
    ],
    "has_url_validation": [
        "https://",
        "Uri.parse",
        "scheme",
        "startsWith",
        "whitelist",
        "allowedDomains",
    ],
    "has_pkce": [
        "code_challenge",
        "code_verifier",
        "PKCE",
        "S256",
    ],
}


class CustomTabsSecurityInput(BaseModel):
    """Chrome Custom Tabs安全审计输入参数"""

    apk_path: str = Field(description="APK文件路径")


@tool("audit_custom_tabs_security", args_schema=CustomTabsSecurityInput)
@standardize_tool_output
def audit_custom_tabs_security(
    apk_path: str,
) -> Dict[str, Any]:
    """审计Chrome Custom Tabs的安全配置(C116)。

    Chrome Custom Tabs是Android应用中常见的OAuth/支付/网页浏览入口(40%+应用使用)。
    扫描6种安全风险:
    - 无会话绑定(未验证浏览器进程身份)
    - URL重定向(外部Intent控制目标URL)
    - Cookie泄露(通过Cookie传递会话令牌)
    - Intent数据泄露(extras中携带敏感信息)
    - 服务未验证(未检查浏览器包签名)
    - OAuth流程风险(缺乏PKCE/state验证)

    同时检测安全防护(会话绑定、URL验证、PKCE)。
    """
    t0 = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK文件不存在: {apk_path}"}

    dex_data = b""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for name in zf.namelist():
                if name.endswith(".dex"):
                    dex_data += zf.read(name)
    except Exception as e:
        return {"error": f"无法读取APK: {str(e)[:200]}"}

    if not dex_data:
        return {"error": "APK中无DEX文件"}

    dex_text = dex_data.decode("utf-8", errors="ignore")

    # Check if app uses Custom Tabs at all
    uses_custom_tabs = any(
        ind.lower() in dex_text.lower()
        for ind in ["CustomTabsIntent", "CustomTabsClient", "customtabs", "custom_tabs"]
    )

    if not uses_custom_tabs:
        return {
            "risk_level": "info",
            "vulnerabilities": [],
            "uses_custom_tabs": False,
            "has_session_binding": False,
            "has_url_validation": False,
            "has_pkce": False,
            "remediation": [],
            "stats": {
                "vulnerabilities": 0,
                "severity_distribution": {},
                "custom_tabs_detected": False,
            },
            "elapsed_seconds": round(time.time() - t0, 3),
        }

    vulnerabilities = []
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}

    for vuln_key, vuln_info in CUSTOM_TABS_DEX_PATTERNS.items():
        matched = []
        for ind in vuln_info["indicators"]:
            if ind.lower() in dex_text.lower():
                matched.append(ind)

        # Check exclusions
        excluded = False
        for exc in vuln_info.get("exclude_indicators", []):
            if exc.lower() in dex_text.lower():
                excluded = True
                break

        if len(matched) >= vuln_info["min_matches"] and not excluded:
            sev = vuln_info["severity"]
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            vulnerabilities.append(
                {
                    "vulnerability": vuln_key,
                    "severity": sev,
                    "cwe": vuln_info["cwe"],
                    "description": vuln_info["description"],
                    "matched_indicators": matched,
                    "confidence": min(len(matched) / len(vuln_info["indicators"]), 1.0),
                    "remediation": vuln_info["remediation"],
                }
            )

    # Safe patterns
    has_session = any(
        ind.lower() in dex_text.lower() for ind in _CUSTOM_TABS_SAFE_PATTERNS["has_session_binding"]
    )
    has_url_val = any(
        ind.lower() in dex_text.lower() for ind in _CUSTOM_TABS_SAFE_PATTERNS["has_url_validation"]
    )
    has_pkce = any(
        ind.lower() in dex_text.lower() for ind in _CUSTOM_TABS_SAFE_PATTERNS["has_pkce"]
    )

    if severity_counts.get("critical", 0) > 0:
        risk_level = "critical"
    elif severity_counts.get("high", 0) >= 2:
        risk_level = "high"
    elif severity_counts.get("high", 0) >= 1:
        risk_level = "high" if not has_session else "medium"
    elif severity_counts.get("medium", 0) >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    remediation = []
    seen = set()
    for v in vulnerabilities:
        if v["remediation"] not in seen:
            remediation.append(v["remediation"])
            seen.add(v["remediation"])

    elapsed = round(time.time() - t0, 3)

    result = {
        "risk_level": risk_level,
        "vulnerabilities": vulnerabilities,
        "uses_custom_tabs": True,
        "has_session_binding": has_session,
        "has_url_validation": has_url_val,
        "has_pkce": has_pkce,
        "remediation": remediation,
        "stats": {
            "vulnerabilities": len(vulnerabilities),
            "severity_distribution": severity_counts,
            "custom_tabs_detected": True,
            "safe_patterns_detected": sum([has_session, has_url_val, has_pkce]),
        },
        "elapsed_seconds": elapsed,
    }

    # Backend integration (quality deepening)
    if _HAS_SECURITY_RULES_ENGINE:
        try:
            _be = SecurityRulesEngine()
            _br = _be.scan_apk(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("audit_custom_tabs_security", result)
    return result
