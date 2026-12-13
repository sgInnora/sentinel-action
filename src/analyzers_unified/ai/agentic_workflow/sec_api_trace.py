"""API 调用追踪 + 加密分析 + 微信协议 + 账号安全 + 解密协议 + API 端点发现 — 从 tools_security_scan.py 拆分（T5，Cycle 5）。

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


from .sec_input_schemas import (  # noqa: F401
    AccountSecurityInput,
    APIEndpointInput,
    DecryptionProtocolInput,
    EncryptionAnalysisInput,
    WeChatProtocolInput,
)


@tool("analyze_encryption", args_schema=EncryptionAnalysisInput)
@standardize_tool_output
def analyze_encryption(
    apk_path: str,
    target_classes: Optional[List[str]] = None,
    detect_hardcoded_keys: bool = True,
    analyze_ssl: bool = True,
) -> Dict[str, Any]:
    """
    分析APK中的加密实现。

    功能包括：
    - 加密算法识别（AES, RSA, DES等）
    - 硬编码密钥检测
    - SSL/TLS配置分析
    - 不安全加密实践检测
    """
    if not Path(apk_path).exists():
        return {"error": f"APK文件不存在: {apk_path}", "success": False}

    results = {
        "apk_path": apk_path,
        "crypto_algorithms": [],
        "hardcoded_keys": [],
        "ssl_issues": [],
        "insecure_practices": [],
    }

    # G-76: 使用SharedWorkspace(避免重复解压) + 限制扫描范围
    ws_path = SharedWorkspace.get_workspace(apk_path)
    lib_dir = os.path.join(ws_path, "lib") if ws_path else None

    if lib_dir and os.path.isdir(lib_dir):
        # 仅分析加密相关的核心库(避免全量扫描187个SO超时)
        _CRYPTO_PRIORITY_LIBS = [
            "libwechatnetwork.so",
            "libwechatmm.so",
            "libMMProtocalJni.so",
            "libwechatbase.so",
            "libmarsquic.so",
            "libssl.so",
            "libcrypto.so",
            "libc++_shared.so",
        ]
        crypto_functions = []
        for lib_name in _CRYPTO_PRIORITY_LIBS:
            # 递归搜索(兼容lib/arm64-v8a/子目录)
            found = None
            for p in Path(lib_dir).rglob(lib_name):
                found = p
                break
            if not found:
                continue
            try:
                strings_out = subprocess.check_output(
                    ["strings", "-n", "6", str(found)],
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=15,
                )
                for algo in [
                    "AES",
                    "RSA",
                    "DES",
                    "ChaCha",
                    "SM4",
                    "RC4",
                    "ECDH",
                    "ECDSA",
                    "SHA256",
                    "HMAC",
                    "PBKDF2",
                ]:
                    if algo.lower() in strings_out.lower():
                        crypto_functions.append(
                            {
                                "algorithm": algo,
                                "library": lib_name,
                            }
                        )
            except Exception:
                pass
        results["crypto_algorithms"] = crypto_functions

        # 如果有NativeCodeAnalyzer可用且SO数量合理(<=30),做深度分析
        if _HAS_NATIVE_CODE_ANALYZER:
            try:
                so_count = sum(1 for _ in Path(lib_dir).rglob("*.so"))
                if so_count <= 30:
                    native_analyzer = NativeCodeAnalyzer()
                    native_result = native_analyzer.analyze_native_libs(lib_dir=lib_dir)
                    if native_result and isinstance(native_result, dict):
                        results["crypto_algorithms"].extend(
                            native_result.get("crypto_functions", [])
                        )
                else:
                    results["_note"] = f"跳过深度分析({so_count}个SO超过阈值30),仅分析核心加密库"
            except Exception as e:
                logger.debug(f"NativeCodeAnalyzer跳过: {e}")

    # === P0 Fix: Payload源码加密分析 ===
    # 加壳APK的加密逻辑在payload中,不在SO库里
    _payload_src = ArtifactRegistry.find("decompiled_payload_src")
    if isinstance(_payload_src, dict) and _payload_src.get("java_dirs"):
        import re as _re_enc

        from src.analyzers_unified.ai.agentic_workflow.tool_output import (
            PAYLOAD_FILE_SIZE_LIMIT,
            is_sdk_path,
        )

        _payload_crypto = []
        _payload_keys = []
        _payload_ssl = []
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

                        # 加密算法检测(带上下文)
                        _CRYPTO_PATTERNS = {
                            r'Cipher\.getInstance\s*\(\s*"([^"]+)"': "cipher_init",
                            r"SecretKeySpec\s*\(": "secret_key",
                            r"IvParameterSpec\s*\(": "iv_param",
                            r'KeyGenerator\.getInstance\s*\(\s*"([^"]+)"': "key_gen",
                            r'MessageDigest\.getInstance\s*\(\s*"([^"]+)"': "hash",
                            r'Mac\.getInstance\s*\(\s*"([^"]+)"': "hmac",
                        }
                        for pat, cat in _CRYPTO_PATTERNS.items():
                            for m in _re_enc.finditer(pat, _content):
                                _ctx_start = max(0, m.start() - 60)
                                _ctx = _content[_ctx_start : m.end() + 60].strip()
                                _algo = m.group(1) if m.lastindex else cat
                                _payload_crypto.append(
                                    {
                                        "algorithm": _algo,
                                        "category": cat,
                                        "class": _cls,
                                        "context": _ctx[:200],
                                        "source": "payload_java",
                                    }
                                )

                        # 硬编码密钥检测
                        for m in _re_enc.finditer(
                            r'(?:new\s+SecretKeySpec|\.getBytes\s*\(\s*\))\s*.*?["\']([A-Za-z0-9+/=]{16,})["\']',
                            _content,
                        ):
                            _payload_keys.append(
                                {
                                    "type": "hardcoded_key",
                                    "class": _cls,
                                    "value_preview": m.group(1)[:16] + "...",
                                    "severity": "HIGH",
                                }
                            )
                        # 简单密钥字符串检测
                        for m in _re_enc.finditer(
                            r'(?:key|password|secret)\s*=\s*"([^"]{8,})"',
                            _content,
                            _re_enc.IGNORECASE,
                        ):
                            _payload_keys.append(
                                {
                                    "type": "hardcoded_secret",
                                    "class": _cls,
                                    "value_preview": m.group(1)[:16] + "...",
                                    "severity": "HIGH",
                                }
                            )

                        # 不安全加密实践。severity/cwe_id 必填 — 否则 finding_models
                        # Mode 2(需 severity 或 cwe)与 _parse_sto/_norm 均无法 surface,
                        # 导致 SHA1/ECB/DES 等 findings 全路径静默丢弃。
                        _INSECURE = [
                            ("ECB", "ECB mode is insecure", "high", "CWE-327"),
                            ("DES", "DES is deprecated", "high", "CWE-327"),
                            ("MD5", "MD5 is broken for security", "high", "CWE-327"),
                            ("SHA1", "SHA1 is weak", "high", "CWE-327"),
                            ("NoPadding", "No padding may leak data", "medium", "CWE-325"),
                        ]
                        for insecure_pat, reason, severity, cwe in _INSECURE:
                            if insecure_pat in _content:
                                results["insecure_practices"].append(
                                    {
                                        "pattern": insecure_pat,
                                        "title": f"Insecure crypto: {insecure_pat}",
                                        "reason": reason,
                                        "description": reason,
                                        "severity": severity,
                                        "cwe_id": cwe,
                                        "class": _cls,
                                        "source": "payload",
                                    }
                                )
                    except Exception:
                        continue

        if _payload_crypto:
            results["crypto_algorithms"] = _payload_crypto + results.get("crypto_algorithms", [])
        if _payload_keys:
            results["hardcoded_keys"] = _payload_keys + results.get("hardcoded_keys", [])
        results["payload_crypto_analyzed"] = True

    results["success"] = True
    logger.info(f"Encryption analysis completed for {apk_path}")
    return results


@tool("detect_wechat_protocol", args_schema=WeChatProtocolInput)
@standardize_tool_output
def detect_wechat_protocol(
    apk_path: str,
    analyze_mmtls: bool = True,
    detect_protobuf: bool = True,
) -> Dict[str, Any]:
    """
    检测和分析微信协议相关实现。

    功能包括：
    - MMTLS协议分析
    - Protobuf消息检测
    - 微信SDK识别
    - 通信安全评估
    """
    try:
        from src.analyzers_unified.formats.apk.wechat_protocol_analyzer import (
            WeChatProtocolAnalyzer,
        )

        if not Path(apk_path).exists():
            return {"error": f"APK文件不存在: {apk_path}", "success": False}

        # G-74: 使用SharedWorkspace获取已解压的工作区(避免重复解压)
        ws_path = SharedWorkspace.get_workspace(apk_path)
        lib_dir = os.path.join(ws_path, "lib") if ws_path else None

        analyzer = WeChatProtocolAnalyzer(apk_path=apk_path)
        if lib_dir and os.path.isdir(lib_dir):
            analyzer.set_native_libs_path(lib_dir)

        # 额外扫描DEX字符串中的协议特征
        dex_protocol_hints = _scan_dex_protocol_hints(ws_path)

        result = analyzer.analyze()

        # 合并DEX扫描结果
        if dex_protocol_hints:
            result["dex_hints"] = dex_protocol_hints
            # 如果DEX中发现但native未发现,补充检测结果
            if dex_protocol_hints.get("mmtls_classes") and not result.get("mmtls", {}).get(
                "detected"
            ):
                result["mmtls"]["detected"] = True
                result["mmtls"]["confidence"] = max(result["mmtls"].get("confidence", 0), 0.6)
                result["mmtls"]["features"].extend(dex_protocol_hints.get("mmtls_classes", []))
            if dex_protocol_hints.get("mars_classes") and not result.get("mars", {}).get(
                "detected"
            ):
                result["mars"]["detected"] = True
                result["mars"]["confidence"] = max(result["mars"].get("confidence", 0), 0.6)
                result["mars"]["features"].extend(dex_protocol_hints.get("mars_classes", []))

        logger.info(f"WeChat protocol analysis completed for {apk_path}")
        return {
            "success": True,
            "apk_path": apk_path,
            "analysis_result": result,
        }

    except ImportError as e:
        logger.error(f"Failed to import WeChatProtocolAnalyzer: {e}")
        return {"error": f"模块导入失败: {e}", "success": False}
    except Exception as e:
        logger.error(f"WeChat protocol analysis failed: {e}", exc_info=True)
        return {"error": f"分析失败: {e!s}", "success": False}


def _scan_dex_protocol_hints(ws_path: str) -> Dict[str, Any]:
    """扫描DEX文件中的协议特征类名(G-74: 补充native分析的不足)"""
    hints: Dict[str, Any] = {
        "mmtls_classes": [],
        "mars_classes": [],
        "protobuf_classes": [],
        "payment_classes": [],
        "cgi_endpoints": [],
    }

    # DEX协议特征关键词
    mmtls_patterns = [
        "mmtls",
        "MMTLS",
        "MmTls",
        "MMTLSClient",
        "mmtls_",
        "TlsHandshake",
        "EcdhKeyExchange",
    ]
    mars_patterns = [
        "com.tencent.mars",
        "Mars",
        "Longlink",
        "ShortLink",
        "StnLogic",
        "MarsServiceProxy",
        "NetworkCore",
    ]
    protobuf_patterns = [
        "com.google.protobuf",
        "protobuf",
        "GeneratedMessage",
        "MessageLite",
        "CodedInputStream",
    ]
    payment_patterns = [
        "tenpay",
        "TenPay",
        "WxPay",
        "WXPay",
        "mmpay",
        "PayEncrypt",
        "PaySign",
    ]

    try:
        dex_files = [
            f
            for f in os.listdir(ws_path)
            if f.endswith(".dex") and os.path.isfile(os.path.join(ws_path, f))
        ]

        for dex_file in dex_files[:5]:  # 限制扫描前5个DEX以控制时间
            dex_path = os.path.join(ws_path, dex_file) if ws_path else None
            try:
                strings_out = subprocess.check_output(
                    ["strings", "-n", "8", dex_path],
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=30,
                )

                for pattern in mmtls_patterns:
                    if pattern in strings_out and pattern not in hints["mmtls_classes"]:
                        hints["mmtls_classes"].append(pattern)
                for pattern in mars_patterns:
                    if pattern in strings_out and pattern not in hints["mars_classes"]:
                        hints["mars_classes"].append(pattern)
                for pattern in protobuf_patterns:
                    if pattern in strings_out and pattern not in hints["protobuf_classes"]:
                        hints["protobuf_classes"].append(pattern)
                for pattern in payment_patterns:
                    if pattern in strings_out and pattern not in hints["payment_classes"]:
                        hints["payment_classes"].append(pattern)

                # CGI端点提取
                for line in strings_out.split("\n"):
                    if "/cgi-bin/" in line or "/cgi/" in line:
                        endpoint = line.strip()[:200]
                        if endpoint and endpoint not in hints["cgi_endpoints"]:
                            hints["cgi_endpoints"].append(endpoint)

            except Exception as e:
                logger.debug(f"DEX字符串扫描失败 {dex_file}: {e}")

    except Exception as e:
        logger.debug(f"DEX协议扫描异常: {e}")

    return hints


# =============================================================================
# Helper Functions
# =============================================================================


@tool("analyze_account_security", args_schema=AccountSecurityInput)
@standardize_tool_output
def analyze_account_security(
    apk_path: str,
    detect_device_fingerprint: bool = True,
    detect_behavior_analysis: bool = True,
    analyze_oauth: bool = True,
) -> Dict[str, Any]:
    """
    分析APK的账户安全机制。

    功能包括：
    - 设备指纹检测
    - 行为分析检测
    - OAuth实现分析
    - 第三方登录分析
    - 生物识别集成检测
    """
    try:
        if not Path(apk_path).exists():
            return {"error": f"APK文件不存在: {apk_path}", "success": False}

        from src.analyzers_unified.formats.apk.account_security_analyzer import (
            APKAccountSecurityAnalyzer,
        )

        analyzer = APKAccountSecurityAnalyzer()
        result = analyzer.analyze(apk_path)

        logger.info(f"Account security analysis completed for {apk_path}")
        return {
            "success": True,
            "apk_path": apk_path,
            "analysis_result": result,
        }

    except ImportError as e:
        logger.error(f"Failed to import APKAccountSecurityAnalyzer: {e}")
        return {"error": f"模块导入失败: {e}", "success": False}
    except Exception as e:
        logger.error(f"Account security analysis failed: {e}", exc_info=True)
        return {"error": f"分析失败: {e!s}", "success": False}


@tool("analyze_decryption_protocol", args_schema=DecryptionProtocolInput)
@standardize_tool_output
def analyze_decryption_protocol(
    apk_path: str,
    detect_aes: bool = True,
    detect_rsa: bool = True,
    detect_rc4: bool = True,
    analyze_key_derivation: bool = True,
) -> Dict[str, Any]:
    """
    分析APK的加密协议和密钥管理。

    功能包括：
    - 加密算法识别（AES/DES/RSA/RC4/ChaCha20）
    - 加密模式检测（CBC/GCM/ECB/CTR）
    - 密钥派生函数分析
    - 硬编码密钥检测
    - 自动生成解密脚本
    """
    try:
        if not Path(apk_path).exists():
            return {"error": f"APK文件不存在: {apk_path}", "success": False}

        from src.analyzers_unified.formats.apk.decryption_protocol_analyzer import (
            APKDecryptionAnalyzer,
        )

        analyzer = APKDecryptionAnalyzer()
        result = analyzer.analyze(apk_path)

        logger.info(f"Decryption protocol analysis completed for {apk_path}")
        return {
            "success": True,
            "apk_path": apk_path,
            "analysis_result": result,
        }

    except ImportError as e:
        logger.error(f"Failed to import APKDecryptionAnalyzer: {e}")
        return {"error": f"模块导入失败: {e}", "success": False}
    except Exception as e:
        logger.error(f"Decryption protocol analysis failed: {e}", exc_info=True)
        return {"error": f"分析失败: {e!s}", "success": False}


@tool("discover_api_endpoints", args_schema=APIEndpointInput)
@standardize_tool_output
def discover_api_endpoints(
    apk_path: str,
    detect_retrofit: bool = True,
    detect_okhttp: bool = True,
    detect_volley: bool = True,
    analyze_auth: bool = True,
) -> Dict[str, Any]:
    """
    发现和分析APK的API端点。

    功能包括：
    - HTTP客户端识别（Retrofit/OkHttp/Volley）
    - Base URL推断
    - 端点模式识别
    - 认证机制分析（Bearer/API Key/Basic/OAuth2）
    - 端点风险评估
    """
    try:
        if not Path(apk_path).exists():
            return {"error": f"APK文件不存在: {apk_path}", "success": False}

        from src.analyzers_unified.formats.apk.api_endpoint_discovery import (
            discover_api_endpoints as discover,
        )

        result = discover(apk_path)

        logger.info(f"API endpoint discovery completed for {apk_path}")
        return {
            "success": True,
            "apk_path": apk_path,
            "endpoints": result,
        }

    except ImportError as e:
        logger.error(f"Failed to import API endpoint discovery: {e}")
        return {"error": f"模块导入失败: {e}", "success": False}
    except Exception as e:
        logger.error(f"API endpoint discovery failed: {e}", exc_info=True)
        return {"error": f"分析失败: {e!s}", "success": False}
