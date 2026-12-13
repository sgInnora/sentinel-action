#!/usr/bin/env python3
"""
JADX Source Decompilation + gRPC/MQTT Protocol Security (iter31 P0 + C115)
==========================================================================
- jadx_decompile_source: 直接调用JADX CLI反编译APK为Java源码 (P0 G-101修复)
- detect_grpc_mqtt_protocol_risks: gRPC/MQTT/IoT协议安全检测 (C115)
"""

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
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
    from src.analyzers_unified.binary.enhanced_binary_analyzer import EnhancedBinaryAnalyzer

    _HAS_ENHANCED_BINARY_ANALYZER = True
except (ImportError, SyntaxError):
    _HAS_ENHANCED_BINARY_ANALYZER = False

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
# Tool 1: jadx_decompile_source (P0 G-101 — JADX CLI集成)
# =============================================================================

JADX_BIN = shutil.which("jadx") or "/opt/homebrew/bin/jadx"

# Security-relevant class patterns for prioritizing decompiled output
_SECURITY_CLASS_PATTERNS = [
    (
        re.compile(
            r"javax\.crypto|java\.security|Cipher|SecretKey|MessageDigest|Mac|Signature|KeyGenerator|KeyPairGenerator|KeyStore|BouncyCastle|spongycastle",
            re.I,
        ),
        "crypto",
    ),
    (
        re.compile(
            r"okhttp3|retrofit2|HttpURLConnection|HttpsURLConnection|SSLSocket|TrustManager|X509Certificate|HostnameVerifier|CertificatePinner|OkHttpClient",
            re.I,
        ),
        "network",
    ),
    (
        re.compile(
            r"BiometricPrompt|FingerprintManager|KeyguardManager|Authenticat|LoginActivity|AuthService|TokenManager|SessionManager|OAuth",
            re.I,
        ),
        "authentication",
    ),
    (
        re.compile(
            r"SharedPreferences|SQLiteDatabase|ContentProvider|FileProvider|Room|DataStore|EncryptedSharedPreferences",
            re.I,
        ),
        "storage",
    ),
    (
        re.compile(
            r"BroadcastReceiver|ContentResolver|PendingIntent|bindService|startService|Messenger|AIDL",
            re.I,
        ),
        "ipc",
    ),
    (
        re.compile(
            r"WebView|loadUrl|evaluateJavascript|addJavascriptInterface|WebViewClient|WebChromeClient|shouldOverrideUrlLoading",
            re.I,
        ),
        "webview",
    ),
    (
        re.compile(
            r"PaymentManager|InAppBilling|Purchase|Wallet|Transaction|Transfer|Balance|BillingClient",
            re.I,
        ),
        "payment",
    ),
    (
        re.compile(
            r"Location|Geofence|FusedLocationProvider|GPS|SensorManager|Accelerometer|Camera|MediaRecorder",
            re.I,
        ),
        "sensitive_hardware",
    ),
]

# Maximum source code characters to return per class
_MAX_SOURCE_PER_CLASS = 3000
# Maximum total source to store in artifact
_MAX_ARTIFACT_SOURCE = 50000


class JadxDecompileInput(BaseModel):
    """JADX反编译输入参数"""

    apk_path: str = Field(description="APK文件路径")
    target_classes: str = Field(default="", description="要重点分析的类名(逗号分隔)")
    max_classes: int = Field(default=50, description="返回的最大安全关键类数")
    decompile_resources: bool = Field(default=False, description="是否反编译资源文件")


@tool("jadx_decompile_source", args_schema=JadxDecompileInput)
@standardize_tool_output
def jadx_decompile_source(
    apk_path: str,
    target_classes: str = "",
    max_classes: int = 50,
    decompile_resources: bool = False,
) -> Dict[str, Any]:
    """直接调用JADX CLI反编译APK为完整Java源码(P0 G-101修复)。

    与decompile_apk的关键区别:
    - decompile_apk: 通过DexDeepAnalyzer间接反编译(受限于内部实现)
    - jadx_decompile_source: 直接调用JADX CLI完整反编译,支持源码级LLM分析

    核心能力:
    - 完整Java源码输出(非smali),适合LLM语义理解和代码审计
    - 自动识别8类安全关键类(加密/网络/认证/存储/IPC/WebView/支付/硬件)
    - SHA256+JADX版本缓存,重复分析跳过反编译
    - ArtifactRegistry注册,下游llm_reverse_engineer/llm_vulnerability_scan自动消费

    最佳使用时机: 分析流程首步,为后续所有LLM代码审计提供源码基础。
    """
    t0 = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK文件不存在: {apk_path}"}

    # Check JADX availability
    jadx_bin = shutil.which("jadx") or JADX_BIN
    jadx_available = jadx_bin and os.path.isfile(jadx_bin)

    if not jadx_available:
        return {
            "error": "JADX CLI未安装。请安装: brew install jadx",
            "fallback": "使用 decompile_apk Tool作为替代(通过DexDeepAnalyzer)",
        }

    # Get JADX version
    jadx_version = "unknown"
    try:
        ver_result = subprocess.run(
            [jadx_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        jadx_version = ver_result.stdout.strip() or ver_result.stderr.strip()
        jadx_version = jadx_version.split("\n")[0][:50]
    except Exception:
        pass

    # Compute cache key
    apk_size = os.path.getsize(apk_path)
    with open(apk_path, "rb") as f:
        apk_hash = hashlib.sha256(f.read(min(apk_size, 10 * 1024 * 1024))).hexdigest()[:16]
    cache_key = f"jadx_{apk_hash}_{jadx_version.replace(' ', '_')}"

    # Determine output directory
    try:
        ws = SharedWorkspace.get_workspace(apk_path)
    except Exception:
        ws = None
    if ws:
        output_dir = os.path.join(ws, "jadx_output") if ws else None
    else:
        output_dir = os.path.join(tempfile.gettempdir(), f"sentinel_jadx_{cache_key}")

    # Check cache
    cache_marker = os.path.join(output_dir, ".jadx_cache_done") if output_dir else None
    cached = os.path.isfile(cache_marker)

    if not cached:
        # Run JADX CLI
        os.makedirs(output_dir, exist_ok=True)
        cmd = [jadx_bin, "-d", output_dir, "--threads-count", "4"]

        if not decompile_resources:
            cmd.append("--no-res")

        cmd.append(apk_path)

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300,  # 5 min max
            )

            if result.returncode != 0 and not os.listdir(output_dir):
                return {
                    "error": f"JADX反编译失败(exit {result.returncode})",
                    "stderr": result.stderr[:500] if result.stderr else "",
                }

            # Write cache marker
            Path(cache_marker).write_text(
                json.dumps(
                    {"apk_hash": apk_hash, "jadx_version": jadx_version, "time": time.time()}
                )
            )
        except subprocess.TimeoutExpired:
            return {
                "error": "JADX反编译超时(>300s)。大型APK建议使用MASSIVE_APP策略。",
                "apk_size_mb": round(apk_size / 1024 / 1024, 1),
            }
        except Exception as e:
            return {"error": f"JADX执行异常: {str(e)[:200]}"}

    # Parse decompiled output
    sources_dir = os.path.join(output_dir, "sources") if output_dir else None
    if not sources_dir or not os.path.isdir(sources_dir):
        # JADX may output directly to output_dir
        sources_dir = output_dir

    # Scan all .java files
    java_files = []
    total_lines = 0
    total_classes = 0

    for root, _dirs, files in os.walk(sources_dir):
        for fname in files:
            if fname.endswith(".java"):
                fpath = os.path.join(root, fname)
                rel_path = os.path.relpath(fpath, sources_dir)
                try:
                    size = os.path.getsize(fpath)
                    with open(fpath, encoding="utf-8", errors="ignore") as jf:
                        content = jf.read()
                    lines = content.count("\n") + 1
                    total_lines += lines
                    total_classes += 1

                    # Categorize by security relevance
                    categories = []
                    for pattern, category in _SECURITY_CLASS_PATTERNS:
                        if pattern.search(content):
                            categories.append(category)

                    java_files.append(
                        {
                            "path": rel_path,
                            "size": size,
                            "lines": lines,
                            "categories": categories,
                            "content": content,
                        }
                    )
                except Exception:
                    total_classes += 1

    # Sort by security relevance (more categories = higher priority)
    java_files.sort(key=lambda x: (-len(x["categories"]), -x["lines"]))

    # Filter by target classes if specified
    target_list = (
        [t.strip() for t in target_classes.split(",") if t.strip()] if target_classes else []
    )
    if target_list:
        targeted = [
            f for f in java_files if any(t.lower() in f["path"].lower() for t in target_list)
        ]
        if targeted:
            java_files = targeted + [f for f in java_files if f not in targeted]

    # Build output: security-critical classes
    security_classes = []
    artifact_source_parts = []
    total_artifact_len = 0

    for jf in java_files[:max_classes]:
        entry = {
            "class_path": jf["path"],
            "lines": jf["lines"],
            "categories": jf["categories"],
        }

        # Include source snippet for security-relevant classes
        if jf["categories"]:
            snippet = jf["content"][:_MAX_SOURCE_PER_CLASS]
            if len(jf["content"]) > _MAX_SOURCE_PER_CLASS:
                snippet += f"\n// ... ({jf['lines']} lines total, truncated)"
            entry["source_snippet"] = snippet

            # Accumulate for artifact (limited)
            if total_artifact_len < _MAX_ARTIFACT_SOURCE:
                header = f"// === {jf['path']} ({', '.join(jf['categories'])}) ===\n"
                artifact_source_parts.append(header + jf["content"][:5000])
                total_artifact_len += len(artifact_source_parts[-1])

        security_classes.append(entry)

    # Category statistics
    category_counts = {}
    for jf in java_files:
        for cat in jf["categories"]:
            category_counts[cat] = category_counts.get(cat, 0) + 1

    elapsed = round(time.time() - t0, 2)

    output = {
        "success": True,
        "jadx_version": jadx_version,
        "jadx_output_dir": sources_dir,
        "cached": cached,
        "apk_hash": apk_hash,
        "apk_size_mb": round(apk_size / 1024 / 1024, 1),
        "statistics": {
            "total_classes": total_classes,
            "total_lines": total_lines,
            "security_relevant_classes": sum(1 for jf in java_files if jf["categories"]),
            "category_distribution": category_counts,
        },
        "security_classes": security_classes[:max_classes],
        "elapsed_seconds": elapsed,
    }

    # Register in ArtifactRegistry for downstream tools
    artifact_data = {
        "jadx_output_dir": sources_dir,
        "java_dir": sources_dir,
        "total_classes": total_classes,
        "total_lines": total_lines,
        "security_classes_count": len([jf for jf in java_files if jf["categories"]]),
        "source_code": "\n\n".join(artifact_source_parts) if artifact_source_parts else "",
        "category_distribution": category_counts,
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
    ArtifactRegistry.register("jadx_decompile_source", artifact_data)

    return output


# =============================================================================
# Tool 2: detect_grpc_mqtt_protocol_risks (C115)
# =============================================================================

GRPC_MQTT_DEX_PATTERNS: Dict[str, Dict[str, Any]] = {
    "insecure_grpc_channel": {
        "indicators": [
            "ManagedChannelBuilder",
            "forAddress",
            "usePlaintext",
            "grpc",
            "io.grpc",
            "Channel",
            "Stub",
        ],
        "min_matches": 4,
        "severity": "high",
        "cwe": "CWE-319",
        "description": "gRPC明文通道 — 使用usePlaintext()禁用TLS,数据在传输中未加密",
        "remediation": "移除usePlaintext()调用,配置TLS证书; 使用ManagedChannelBuilder.forAddress().useTransportSecurity()",
    },
    "mqtt_cleartext_broker": {
        "indicators": [
            "MqttClient",
            "MqttConnectOptions",
            "tcp://",
            "mqtt://",
            "paho",
            "hivemq",
            "mosquitto",
            "broker",
            "publish",
            "subscribe",
        ],
        "min_matches": 4,
        "severity": "high",
        "cwe": "CWE-319",
        "description": "MQTT明文传输 — 连接MQTT broker未使用TLS(tcp://而非ssl://)",
        "remediation": "使用ssl://或tls://协议连接broker; 配置SSLSocketFactory; 启用客户端证书认证",
    },
    "mqtt_no_auth": {
        "indicators": [
            "MqttClient",
            "MqttConnectOptions",
            "connect",
            "setUserName",
            "setPassword",
            "anonymous",
            "public",
            "subscribe",
            "topic",
        ],
        "min_matches": 3,
        "severity": "medium",
        "cwe": "CWE-287",
        "description": "MQTT无认证 — MQTT连接未设置用户名/密码,允许匿名访问",
        "remediation": "设置MqttConnectOptions.setUserName/setPassword; 使用客户端证书或OAuth令牌认证",
    },
    "grpc_reflection_exposed": {
        "indicators": [
            "grpc",
            "reflection",
            "ServerReflection",
            "ProtoReflectionService",
            "addService",
            "ServerBuilder",
            "listServices",
            "descriptor",
        ],
        "min_matches": 4,
        "severity": "medium",
        "cwe": "CWE-200",
        "description": "gRPC反射服务暴露 — 生产环境启用Server Reflection允许枚举所有RPC方法",
        "remediation": "在生产build中禁用ProtoReflectionService; 使用ProGuard移除反射相关类",
    },
    "coap_insecure": {
        "indicators": [
            "CoAP",
            "coap://",
            "CoapClient",
            "CoapServer",
            "Californium",
            "constrained",
            "resource",
            "endpoint",
        ],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-319",
        "description": "CoAP明文传输 — 使用coap://而非coaps://(DTLS加密)",
        "remediation": "使用coaps://协议; 配置DTLS(PSK或证书); 启用CoAP块传输安全",
    },
    "amqp_cleartext": {
        "indicators": [
            "amqp://",
            "RabbitMQ",
            "ConnectionFactory",
            "AMQP",
            "exchange",
            "queue",
            "basicPublish",
            "basicConsume",
        ],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-319",
        "description": "AMQP明文传输 — RabbitMQ/AMQP连接未使用TLS加密",
        "remediation": "使用amqps://协议; 配置ConnectionFactory.useSslProtocol(); 启用mTLS",
    },
    "iot_hardcoded_endpoint": {
        "indicators": [
            "mqtt",
            "coap",
            "amqp",
            "broker",
            "iot",
            "device",
            "192.168.",
            "10.0.",
            "172.16.",
            ":1883",
            ":5672",
            ":5683",
        ],
        "min_matches": 3,
        "severity": "high",
        "cwe": "CWE-798",
        "description": "IoT硬编码端点 — 硬编码内网IP/默认端口连接IoT broker",
        "remediation": "使用配置文件或环境变量管理broker地址; 使用DNS-SD服务发现; 避免硬编码端口",
    },
    "protobuf_no_validation": {
        "indicators": [
            "protobuf",
            "proto",
            "parseFrom",
            "mergeFrom",
            "GeneratedMessageV3",
            "CodedInputStream",
            "ByteString",
            "toByteArray",
            "writeTo",
        ],
        "min_matches": 4,
        "severity": "medium",
        "cwe": "CWE-20",
        "description": "Protobuf无验证反序列化 — 直接parseFrom不验证消息完整性",
        "remediation": "解析前验证消息大小和字段完整性; 使用CodedInputStream.setSizeLimit(); 验证必填字段",
    },
}

# Safe patterns indicating proper protocol security
_GRPC_MQTT_SAFE_PATTERNS = {
    "has_tls_config": [
        "useTransportSecurity",
        "SSLSocketFactory",
        "ssl://",
        "tls://",
        "SslContext",
        "TlsChannelCredentials",
        "sslSocketFactory",
    ],
    "has_mtls": [
        "ClientCertificate",
        "clientAuth",
        "mutual",
        "mTLS",
        "KeyManagerFactory",
        "TrustManagerFactory",
        "X509KeyManager",
    ],
    "has_auth_token": [
        "CallCredentials",
        "BearerToken",
        "Authorization",
        "setUserName",
        "setPassword",
        "credential",
    ],
}


class GrpcMqttProtocolInput(BaseModel):
    """gRPC/MQTT协议安全输入参数"""

    apk_path: str = Field(description="APK文件路径")


@tool("detect_grpc_mqtt_protocol_risks", args_schema=GrpcMqttProtocolInput)
@standardize_tool_output
def detect_grpc_mqtt_protocol_risks(
    apk_path: str,
) -> Dict[str, Any]:
    """检测gRPC/MQTT/CoAP/AMQP等IoT协议的安全风险(C115)。

    扫描APK DEX字节中的IoT/微服务协议使用模式:
    - gRPC明文通道(usePlaintext)、反射服务暴露
    - MQTT明文传输(tcp://)、无认证连接
    - CoAP无DTLS、AMQP明文
    - IoT硬编码端点(内网IP/默认端口)
    - Protobuf无验证反序列化

    同时检测安全防护(TLS配置、mTLS、认证令牌)。
    """
    t0 = time.time()

    if not apk_path or not os.path.isfile(apk_path):
        return {"error": f"APK文件不存在: {apk_path}"}

    # Read all DEX data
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

    # Scan for vulnerability patterns
    vulnerabilities = []
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}

    for vuln_key, vuln_info in GRPC_MQTT_DEX_PATTERNS.items():
        matched_indicators = []
        for indicator in vuln_info["indicators"]:
            if indicator.lower() in dex_text.lower():
                matched_indicators.append(indicator)

        if len(matched_indicators) >= vuln_info["min_matches"]:
            severity = vuln_info["severity"]
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
            vulnerabilities.append(
                {
                    "vulnerability": vuln_key,
                    "severity": severity,
                    "cwe": vuln_info["cwe"],
                    "description": vuln_info["description"],
                    "matched_indicators": matched_indicators,
                    "confidence": min(len(matched_indicators) / len(vuln_info["indicators"]), 1.0),
                    "remediation": vuln_info["remediation"],
                }
            )

    # Check safe patterns
    has_tls = any(
        ind.lower() in dex_text.lower() for ind in _GRPC_MQTT_SAFE_PATTERNS["has_tls_config"]
    )
    has_mtls = any(ind.lower() in dex_text.lower() for ind in _GRPC_MQTT_SAFE_PATTERNS["has_mtls"])
    has_auth = any(
        ind.lower() in dex_text.lower() for ind in _GRPC_MQTT_SAFE_PATTERNS["has_auth_token"]
    )

    # Determine risk level
    if severity_counts.get("critical", 0) > 0:
        risk_level = "critical"
    elif severity_counts.get("high", 0) >= 2:
        risk_level = "high"
    elif severity_counts.get("high", 0) >= 1:
        risk_level = "high" if not has_tls else "medium"
    elif severity_counts.get("medium", 0) >= 1:
        risk_level = "medium"
    elif vulnerabilities:
        risk_level = "low"
    else:
        risk_level = "info"

    # Build remediation list
    remediation = []
    seen_remediation = set()
    for v in vulnerabilities:
        rem = v["remediation"]
        if rem not in seen_remediation:
            remediation.append(rem)
            seen_remediation.add(rem)

    if not remediation and vulnerabilities:
        remediation.append("审查所有IoT/微服务协议连接,确保使用TLS加密传输")

    elapsed = round(time.time() - t0, 3)

    result = {
        "risk_level": risk_level,
        "vulnerabilities": vulnerabilities,
        "has_tls_config": has_tls,
        "has_mtls": has_mtls,
        "has_auth_token": has_auth,
        "remediation": remediation,
        "stats": {
            "vulnerabilities": len(vulnerabilities),
            "severity_distribution": severity_counts,
            "protocols_detected": list({v["vulnerability"].split("_")[0] for v in vulnerabilities}),
            "safe_patterns_detected": sum([has_tls, has_mtls, has_auth]),
        },
        "elapsed_seconds": elapsed,
    }

    # Backend integration (quality deepening)
    if _HAS_ENHANCED_BINARY_ANALYZER:
        try:
            _be = EnhancedBinaryAnalyzer()
            _br = _be.analyze_file(apk_path)
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register("detect_grpc_mqtt_protocol_risks", result)
    return result
