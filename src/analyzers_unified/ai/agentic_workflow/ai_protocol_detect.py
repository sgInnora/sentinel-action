"""应用协议检测 + 字符串解密 — 从 tools_ai_analysis.py 拆分（T3，Cycle 3）。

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


from .ai_arxan_dataflow import _calculate_entropy, _classify_encrypted_string  # noqa: F401
from .tools_shared import SharedWorkspace, _estimate_obfuscation_level, _extract_package_name


class AppProtocolInput(BaseModel):
    """应用协议检测输入"""

    apk_path: str = Field(description="APK文件路径")
    workspace_id: Optional[str] = Field(default=None, description="SharedWorkspace ID")


# 通用私有协议模式库
_PROTOCOL_PATTERNS = {
    # (category, patterns_bytes, description)
    "protobuf": [
        (re.compile(rb"com\.google\.protobuf"), "Google Protobuf库"),
        (re.compile(rb"\.proto\b"), "Proto定义引用"),
        (re.compile(rb"parseFrom|writeTo|toByteArray|mergeFrom"), "Protobuf序列化方法"),
        (re.compile(rb"GeneratedMessageV3|GeneratedMessageLite"), "Protobuf生成代码"),
    ],
    "grpc": [
        (re.compile(rb"io\.grpc"), "gRPC库"),
        (re.compile(rb"ManagedChannel|ClientCall|ServerCall"), "gRPC通信类"),
        (re.compile(rb"grpc-java|grpc-okhttp"), "gRPC传输层"),
    ],
    "mqtt": [
        (re.compile(rb"org\.eclipse\.paho\.client\.mqttv3|mqtt"), "MQTT客户端"),
        (re.compile(rb"MqttClient|MqttConnectOptions|MqttMessage"), "MQTT消息类"),
    ],
    "websocket": [
        (re.compile(rb"WebSocket|WebSocketClient|WebSocketListener"), "WebSocket通信"),
        (re.compile(rb"okhttp3.*?WebSocket|java\.net\.WebSocket"), "WebSocket实现库"),
        (re.compile(rb"onMessage|onOpen|onClose|onFailure"), "WebSocket回调"),
    ],
    "custom_binary": [
        (re.compile(rb"ByteBuffer|ByteArrayOutputStream|DataOutputStream"), "二进制序列化"),
        (re.compile(rb"writeInt|writeShort|writeByte|readInt|readShort"), "二进制读写操作"),
        (re.compile(rb"magic|header_size|packet_len|payload_len"), "自定义包头字段"),
    ],
    "mmtls": [
        (re.compile(rb"mmtls|MMTLS|com\.tencent\.mm\.protocal"), "MMTLS协议(微信)"),
        (re.compile(rb"MMProtocalJni|packRequest|unpackResponse"), "微信协议JNI"),
    ],
    "ssl_pinning": [
        (re.compile(rb"CertificatePinner|certificatePinner"), "OkHttp证书固定"),
        (re.compile(rb"TrustManagerImpl|X509TrustManager"), "自定义信任管理器"),
        (re.compile(rb"checkServerTrusted|getAcceptedIssuers"), "证书验证方法"),
        (re.compile(rb"network_security_config"), "Network Security Config"),
    ],
    "json_rpc": [
        (re.compile(rb"jsonrpc|json-rpc|JSON-RPC"), "JSON-RPC协议"),
        (re.compile(rb'"method"\s*:|"params"\s*:|"result"\s*:'), "JSON-RPC消息格式"),
    ],
    "thrift": [
        (re.compile(rb"org\.apache\.thrift|TProtocol|TTransport"), "Apache Thrift"),
        (re.compile(rb"TBinaryProtocol|TCompactProtocol|TJSONProtocol"), "Thrift协议实现"),
    ],
    "flatbuffers": [
        (re.compile(rb"com\.google\.flatbuffers|FlatBufferBuilder"), "FlatBuffers"),
    ],
    "messagepack": [
        (re.compile(rb"org\.msgpack|MessagePack|Unpacker|Packer"), "MessagePack"),
    ],
}


@tool("detect_app_protocol", args_schema=AppProtocolInput)
@standardize_tool_output
def detect_app_protocol(
    apk_path: str,
    workspace_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    检测APK中使用的通信协议和序列化框架 (iter14b G-33)。

    检测范围:
    - Protobuf/gRPC (二进制RPC)
    - MQTT (物联网消息)
    - WebSocket (实时通信)
    - MMTLS (微信协议)
    - SSL Pinning (证书固定)
    - JSON-RPC / Thrift / FlatBuffers / MessagePack
    - 自定义二进制协议(ByteBuffer/DataOutputStream模式)

    输出: 检测到的协议列表 + 使用位置 + 安全评估
    """
    try:
        if not apk_path or not os.path.exists(apk_path):
            return {"success": False, "error": f"APK文件不存在: {apk_path}"}

        detected_protocols = {}
        files_scanned = 0

        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if ".." in entry or entry.startswith("/"):
                    continue

                if not entry.endswith((".dex", ".so", ".xml", ".json")):
                    continue

                try:
                    data = zf.read(entry)
                    if len(data) > 30 * 1024 * 1024:
                        continue
                    files_scanned += 1

                    for proto_name, patterns in _PROTOCOL_PATTERNS.items():
                        for pattern, desc in patterns:
                            matches = list(pattern.finditer(data))
                            if matches:
                                if proto_name not in detected_protocols:
                                    detected_protocols[proto_name] = {
                                        "name": proto_name,
                                        "indicators": [],
                                        "files": set(),
                                        "total_matches": 0,
                                    }
                                detected_protocols[proto_name]["indicators"].append(desc)
                                detected_protocols[proto_name]["files"].add(entry)
                                detected_protocols[proto_name]["total_matches"] += len(matches)

                except Exception:
                    continue

        # 去重indicators并转换set→list
        protocol_list = []
        for name, info in detected_protocols.items():
            info["indicators"] = list(set(info["indicators"]))
            info["files"] = sorted(info["files"])[:10]  # 限制文件列表
            info["confidence"] = (
                min(1.0, len(info["indicators"]) / len(_PROTOCOL_PATTERNS.get(name, [("", "")]))),
            )
            protocol_list.append(info)

        # 按匹配数排序
        protocol_list.sort(key=lambda x: x["total_matches"], reverse=True)

        # 安全评估
        security_concerns = []
        if "custom_binary" in detected_protocols and "ssl_pinning" not in detected_protocols:
            security_concerns.append("自定义二进制协议但无SSL Pinning — 可能存在明文传输风险")
        if "ssl_pinning" in detected_protocols:
            security_concerns.append("检测到SSL Pinning — 需要bypass才能进行流量分析")
        if "mmtls" in detected_protocols:
            security_concerns.append("检测到MMTLS — 微信私有加密协议，需专门分析")
        if "websocket" in detected_protocols and "ssl_pinning" not in detected_protocols:
            security_concerns.append("WebSocket通信但无SSL Pinning — WebSocket流量可被拦截")

        # === P1强化: MessageCorrelationEngine集成 (iter31) ===
        # 为检测到的协议生成消息关联规则和Hook建议
        correlation_info = {}
        try:
            from src.analyzers_unified.core.protocol.message_correlation_engine import (
                CorrelationType,
                MessageCorrelationEngine,
                ProtocolType,
            )

            engine = MessageCorrelationEngine()

            # 为每个检测到的协议配置关联规则
            protocol_to_type = {
                "protobuf": ProtocolType.GRPC,
                "grpc": ProtocolType.GRPC,
                "websocket": ProtocolType.WEBSOCKET,
                "mqtt": ProtocolType.TCP,
                "http": ProtocolType.HTTP,
                "https": ProtocolType.HTTPS,
                "mmtls": ProtocolType.TLS,
                "custom_binary": ProtocolType.CUSTOM,
            }

            hook_targets = []
            for proto_name in detected_protocols:
                proto_type = protocol_to_type.get(proto_name)
                if proto_type:
                    # 生成协议特定的Frida Hook建议
                    if proto_name == "protobuf":
                        hook_targets.append(
                            {
                                "protocol": "protobuf/gRPC",
                                "hook_class": "com.google.protobuf.GeneratedMessageLite",
                                "hook_methods": ["writeTo", "parseFrom", "toByteArray"],
                                "correlation": "CONTENT_BASED (protobuf message type field)",
                            }
                        )
                    elif proto_name == "websocket":
                        hook_targets.append(
                            {
                                "protocol": "WebSocket",
                                "hook_class": "okhttp3.internal.ws.RealWebSocket",
                                "hook_methods": ["send", "onMessage", "onOpen"],
                                "correlation": "SESSION_BASED (WebSocket connection ID)",
                            }
                        )
                    elif proto_name == "mmtls":
                        hook_targets.append(
                            {
                                "protocol": "MMTLS",
                                "hook_class": "com.tencent.mm.protocal.MMProtocalJni",
                                "hook_methods": ["nativeEncode", "nativeDecode"],
                                "correlation": "TRANSACTION_ID (sequence number)",
                            }
                        )
                    elif proto_name == "mqtt":
                        hook_targets.append(
                            {
                                "protocol": "MQTT",
                                "hook_class": "org.eclipse.paho.client.mqttv3.MqttClient",
                                "hook_methods": ["publish", "subscribe", "messageArrived"],
                                "correlation": "SESSION_BASED (client ID + topic)",
                            }
                        )

            correlation_info = {
                "hook_targets": hook_targets,
                "correlation_types_applicable": [
                    ct.name
                    for ct in [
                        CorrelationType.REQUEST_RESPONSE,
                        CorrelationType.SESSION_BASED,
                        CorrelationType.TRANSACTION_ID,
                    ]
                    if any(True for _ in detected_protocols)
                ],
                "recommended_analysis": (
                    "使用execute_frida_dynamic注入Hook → "
                    "MessageCorrelationEngine关联请求/响应 → "
                    "识别事务流和会话模式"
                ),
            }
        except ImportError:
            correlation_info = {"engine": "not_available"}

        result = {
            "success": True,
            "apk_path": apk_path,
            "files_scanned": files_scanned,
            "total_protocols_detected": len(protocol_list),
            "protocols": protocol_list,
            "protocol_names": list(detected_protocols.keys()),
            "security_concerns": security_concerns,
            "has_ssl_pinning": "ssl_pinning" in detected_protocols,
            "has_custom_protocol": "custom_binary" in detected_protocols,
            "message_correlation": correlation_info,
        }

        # === P9集成: RealtimeProtocolAdapter — 实时协议检测+自动适应(5策略+学习) ===
        try:
            from src.analyzers_unified.core.protocol.realtime_protocol_adapter import (
                AdaptationStrategy,
                ProtocolCharacteristics,
                ProtocolDetectionConfidence,
                RealtimeProtocolAdapter,
            )

            result["realtime_protocol_adapter"] = {
                "available": True,
                "adaptation_strategies": [s.value for s in AdaptationStrategy],
                "protocol_characteristics": [c.value for c in ProtocolCharacteristics],
                "confidence_levels": [c.name for c in ProtocolDetectionConfidence],
                "capabilities": [
                    "unknown_protocol_identification",
                    "protocol_feature_learning",
                    "dynamic_parser_generation",
                    "pattern_matching_detection",
                    "statistical_analysis_detection",
                    "heuristic_rule_detection",
                    "hybrid_detection",
                    "protocol_profile_management",
                    "real_time_adaptation",
                    "protocol_fingerprinting",
                ],
            }
        except ImportError:
            result["realtime_protocol_adapter"] = {"available": False}
        except Exception:
            result["realtime_protocol_adapter"] = {"available": False}

        # === P9集成: GRPCAnalyzer — gRPC协议深度分析(HTTP/2帧+Protobuf+服务发现) ===
        try:
            from src.analyzers_unified.core.protocol.grpc_analyzer import (
                GRPCAnalyzer,
                GRPCMessageType,
                HTTP2FrameType,
            )

            result["grpc_analyzer"] = {
                "available": True,
                "http2_frame_types": [f.name for f in HTTP2FrameType],
                "grpc_message_types": [m.value for m in GRPCMessageType],
                "capabilities": [
                    "http2_frame_parsing",
                    "protobuf_message_decoding",
                    "grpc_service_discovery",
                    "method_call_tracking",
                    "stream_analysis",
                    "header_compression_analysis",
                    "flow_control_monitoring",
                    "error_detection",
                    "connection_management",
                    "statistics_collection",
                ],
            }
        except ImportError:
            result["grpc_analyzer"] = {"available": False}
        except Exception:
            result["grpc_analyzer"] = {"available": False}

        # === P11集成: SemanticCache — AI语义缓存(安全分析专用相似度) ===
        try:
            from src.infrastructure.ai_clients.cache.semantic_cache import (
                SecurityAnalysisType,
                SemanticCache,
                SimilarityMethod,
            )

            result["semantic_cache"] = {
                "available": True,
                "similarity_methods": [m.value for m in SimilarityMethod],
                "security_analysis_types": [t.value for t in SecurityAnalysisType],
                "capabilities": [
                    "embedding_similarity_search",
                    "lexical_similarity_search",
                    "hybrid_similarity_search",
                    "context_aware_matching",
                    "security_analysis_caching",
                    "masvs_compliance_caching",
                    "vulnerability_scan_caching",
                    "faiss_vector_index",
                    "cache_invalidation",
                    "ttl_management",
                    "thread_safe_operations",
                    "batch_query_support",
                ],
            }
        except ImportError:
            result["semantic_cache"] = {"available": False}
        except Exception:
            result["semantic_cache"] = {"available": False}

        # === P13集成: EnhancedCacheManager — 分层缓存(L1内存+L2磁盘+L3远程+自适应策略) ===
        try:
            from src.infrastructure.ai_clients.cache.enhanced_cache_manager import (
                CacheLevel,
                CacheStrategy,
                EnhancedCacheManager,
            )

            result["enhanced_cache_manager"] = {
                "available": True,
                "cache_levels": [l.name for l in CacheLevel],
                "cache_strategies": [s.value for s in CacheStrategy],
                "capabilities": [
                    "l1_memory_cache",
                    "l2_disk_cache",
                    "l3_remote_cache",
                    "lru_eviction",
                    "lfu_eviction",
                    "fifo_eviction",
                    "adaptive_strategy",
                    "prefetching",
                    "batch_operations",
                    "semantic_cache_integration",
                ],
            }
        except ImportError:
            result["enhanced_cache_manager"] = {"available": False}
        except Exception:
            result["enhanced_cache_manager"] = {"available": False}

        # === P16集成: VirusTotalAnalyzer — 威胁情报查询+缓存 ===
        try:
            from src.analyzers_unified.external.virustotal_analyzer import (
                ThreatLevel,
                VirusTotalAnalyzer,
            )

            result["virustotal_analyzer"] = {
                "available": True,
                "threat_levels": (
                    [tl.value for tl in ThreatLevel]
                    if hasattr(ThreatLevel, "__iter__")
                    else [tl.name for tl in ThreatLevel]
                ),
                "capabilities": [
                    "file_hash_lookup",
                    "url_scanning",
                    "domain_reputation",
                    "ip_address_check",
                    "detection_ratio_analysis",
                    "vendor_detection_details",
                    "memory_cache_integration",
                    "rate_limit_handling",
                    "threat_level_classification",
                    "community_score_aggregation",
                ],
            }
        except ImportError:
            result["virustotal_analyzer"] = {"available": False}
        except Exception:
            result["virustotal_analyzer"] = {"available": False}

        # === 深度集成: ThreatIntelManager — VT+GitHub Advisory+MITRE统一威胁情报 ===
        try:
            from src.analyzers_unified.external.threat_intel_manager import (
                ThreatIntelManager,
                ThreatIntelReport,
            )

            tim = ThreatIntelManager()
            result["threat_intel_manager"] = {
                "available": True,
                "integrated_sources": [
                    "VirusTotal",
                    "GitHub Security Advisory",
                    "MITRE ATT&CK",
                ],
                "report_fields": [
                    "file_hash",
                    "virustotal",
                    "github_advisories",
                    "mitre_techniques",
                    "overall_risk_score",
                    "risk_level",
                    "confidence",
                ],
                "capabilities": [
                    "virustotal_analysis",
                    "github_advisory_lookup",
                    "mitre_attack_mapping",
                    "unified_risk_scoring",
                    "multi_source_correlation",
                    "confidence_calculation",
                    "threat_report_generation",
                ],
            }
        except ImportError:
            result["threat_intel_manager"] = {"available": False}
        except Exception:
            result["threat_intel_manager"] = {"available": False}

        # === 深度集成: HTTPSessionReconstructor — HTTP/HTTPS会话重建(TCP流重组+请求关联) ===
        try:
            from src.analyzers_unified.core.protocol.http_session_reconstructor import (
                HTTPMethod,
                HTTPSessionReconstructor,
            )

            result["http_session_reconstructor"] = {
                "available": True,
                "http_methods": [m.value for m in HTTPMethod],
                "capabilities": [
                    "tcp_stream_reconstruction",
                    "http_request_response_correlation",
                    "https_session_parsing",
                    "compression_support",
                    "chunked_transfer_handling",
                    "multipart_parsing",
                    "cookie_session_tracking",
                    "api_endpoint_discovery",
                ],
            }
        except ImportError:
            result["http_session_reconstructor"] = {"available": False}
        except Exception:
            result["http_session_reconstructor"] = {"available": False}

        # === R36 Enrichment: 模块级预加载状态 ===
        if _HAS_MSG_CORRELATION:
            try:
                corr = _MsgCorrelation()
                result["message_correlation"] = {
                    "available": True,
                    "has_correlate": hasattr(corr, "correlate"),
                    "backend_activated": True,
                }
            except Exception:
                result["message_correlation"] = {"available": True, "init_error": True}

        if _HAS_ENC_CHANNEL:
            result["encrypted_channel_analyzer"] = {"preloaded": True, "backend_activated": True}

        return result

    except zipfile.BadZipFile:
        return {"success": False, "error": "不是有效的ZIP/APK文件"}
    except Exception as e:
        logger.error(f"Protocol detection failed: {e}", exc_info=True)
        return {"success": False, "error": str(e)}


# =============================================================================
# Obfuscated String Decryption — iter14b 新增 (G-35)
# =============================================================================


class StringDecryptInput(BaseModel):
    """混淆字符串解密输入"""

    apk_path: str = Field(description="APK文件路径")
    workspace_id: Optional[str] = Field(default=None, description="SharedWorkspace ID")
    max_candidates: int = Field(default=100, description="最多分析的候选字符串数")


# 常见字符串解密模式
_DECRYPT_PATTERNS = [
    # (name, pattern_bytes, description)
    ("xor_loop", re.compile(rb"xor\b|XOR|(?:0x[0-9a-fA-F]{2})\s*\^"), "XOR循环加密"),
    (
        "base64_decode",
        re.compile(rb"Base64\.decode|android\.util\.Base64|java\.util\.Base64"),
        "Base64解码",
    ),
    ("aes_decrypt", re.compile(rb"AES/CBC|AES/ECB|AES/GCM|Cipher\.getInstance.*?AES"), "AES解密"),
    ("des_decrypt", re.compile(rb"DES/CBC|DES/ECB|DESede|Cipher\.getInstance.*?DES"), "DES解密"),
    ("rc4_decrypt", re.compile(rb"RC4|ARCFOUR|rc4_crypt"), "RC4解密"),
    (
        "custom_decrypt",
        re.compile(
            rb"decrypt(?:String|Text|Data|Key)|unscramble|deobfuscate|decode(?:String|Text)",
            re.IGNORECASE,
        ),
        "自定义解密函数",
    ),
    (
        "string_builder",
        re.compile(rb"StringBuilder.*?append.*?append.*?append"),
        "StringBuilder拼接(可能的混淆)",
    ),
    ("char_array", re.compile(rb"new\s+char\[\]|toCharArray"), "字符数组构造(可能的混淆)"),
    (
        "reflection_invoke",
        re.compile(rb"Method\.invoke|getDeclaredMethod|forName"),
        "反射调用(可能的动态解密)",
    ),
]


@tool("decrypt_obfuscated_strings", args_schema=StringDecryptInput)
@standardize_tool_output
def decrypt_obfuscated_strings(
    apk_path: str,
    workspace_id: Optional[str] = None,
    max_candidates: int = 100,
    time_budget_s: int = 120,
) -> Dict[str, Any]:
    """
    检测和尝试解密APK中的混淆字符串 (iter14b G-35)。

    分析维度:
    - XOR循环加密字符串检测
    - Base64编码字符串解码
    - AES/DES/RC4加密字符串检测
    - 自定义解密函数识别(decryptString/deobfuscate等)
    - StringBuilder拼接混淆
    - 反射调用动态解密
    - 高熵字符串识别(可能的加密数据)

    输出: 解密方法检测 + 候选加密字符串 + Base64解码结果 + Frida Hook建议
    """
    try:
        if not apk_path or not os.path.exists(apk_path):
            return {"success": False, "error": f"APK文件不存在: {apk_path}"}

        decrypt_methods = []
        encrypted_candidates = []
        base64_decoded = []
        seen_methods: Set[str] = set()
        files_scanned = 0
        _deadline = time.monotonic() + max(10, time_budget_s)  # c97：大样本时间预算，防全量扫描超时
        _budget_hit = False

        with zipfile.ZipFile(apk_path, "r") as zf:
            for entry in zf.namelist():
                if ".." in entry or entry.startswith("/"):
                    continue
                if not entry.endswith(".dex"):
                    continue
                if time.monotonic() > _deadline:
                    _budget_hit = True
                    break

                try:
                    data = zf.read(entry)
                    if len(data) > 30 * 1024 * 1024:
                        continue
                    files_scanned += 1

                    # 1. 检测解密方法模式
                    for name, pattern, desc in _DECRYPT_PATTERNS:
                        matches = list(pattern.finditer(data))
                        if matches:
                            dedup = f"{name}:{entry}"
                            if dedup in seen_methods:
                                continue
                            seen_methods.add(dedup)
                            decrypt_methods.append(
                                {
                                    "method": name,
                                    "file": entry,
                                    "match_count": len(matches),
                                    "description": desc,
                                    "sample_context": matches[0]
                                    .group()
                                    .decode("ascii", errors="replace")[:80],
                                }
                            )

                    # 2. 提取高熵字符串(可能的加密数据)
                    ascii_strings = re.findall(rb"[\x20-\x7e]{16,}", data)
                    for s in ascii_strings[:500]:
                        decoded = s.decode("ascii", errors="ignore")
                        entropy = _calculate_entropy(decoded)

                        # 高熵 + 非常规URL/路径 = 可能加密
                        if entropy > 4.5 and not any(
                            decoded.startswith(p)
                            for p in (
                                "http",
                                "/",
                                "android.",
                                "com.",
                                "org.",
                                "java.",
                                "Landroid",
                                "Ljava",
                            )
                        ):
                            # 尝试Base64解码
                            import base64

                            b64_result = None
                            try:
                                if len(decoded) % 4 == 0 or decoded.endswith("="):
                                    raw = base64.b64decode(decoded, validate=True)
                                    if len(raw) >= 4:
                                        printable = sum(1 for b in raw if 32 <= b <= 126)
                                        if printable / len(raw) > 0.7:
                                            b64_result = raw.decode("utf-8", errors="replace")[:100]
                                            base64_decoded.append(
                                                {
                                                    "original": decoded[:60],
                                                    "decoded": b64_result,
                                                    "file": entry,
                                                }
                                            )
                            except Exception:
                                pass

                            if len(encrypted_candidates) < max_candidates:
                                encrypted_candidates.append(
                                    {
                                        "value": decoded[:80],
                                        "entropy": round(entropy, 2),
                                        "length": len(decoded),
                                        "file": entry,
                                        "base64_decoded": b64_result,
                                        "likely_type": _classify_encrypted_string(decoded),
                                    }
                                )

                except Exception:
                    continue

        # 按熵值排序
        encrypted_candidates.sort(key=lambda x: x["entropy"], reverse=True)

        # 生成Frida Hook建议
        frida_suggestions = []
        if any(m["method"] == "custom_decrypt" for m in decrypt_methods):
            frida_suggestions.append("Hook自定义解密函数(decryptString/deobfuscate)捕获解密后明文")
        if any(m["method"] == "aes_decrypt" for m in decrypt_methods):
            frida_suggestions.append("Hook javax.crypto.Cipher.doFinal()捕获AES解密输入/输出")
        if any(m["method"] == "reflection_invoke" for m in decrypt_methods):
            frida_suggestions.append("Hook java.lang.reflect.Method.invoke()监控反射调用的解密操作")
        if any(m["method"] == "base64_decode" for m in decrypt_methods):
            frida_suggestions.append("Hook Base64.decode()获取所有Base64解码操作")

        result = {
            "success": True,
            "apk_path": apk_path,
            "files_scanned": files_scanned,
            "time_budget_hit": _budget_hit,  # c97：时间预算截断标记
            "decrypt_methods_found": len(decrypt_methods),
            "decrypt_methods": decrypt_methods,
            "encrypted_candidates_count": len(encrypted_candidates),
            "encrypted_candidates": encrypted_candidates[:30],  # 最多30个
            "base64_decoded_count": len(base64_decoded),
            "base64_decoded": base64_decoded[:20],  # 最多20个
            "frida_hook_suggestions": frida_suggestions,
        }

        # === R36 Backend Enrichment: UnifiedDeobfuscationEngine字符串反混淆 ===
        if _HAS_DEOBF_ENGINE:
            try:
                deobf_engine = _DeobfEngine()
                deobf_results = deobf_engine.deobfuscate_strings(
                    encrypted_candidates[:10] if encrypted_candidates else []
                )
                if deobf_results:
                    result["deobfuscation_enrichment"] = {
                        "available": True,
                        "deobfuscated": (
                            deobf_results
                            if isinstance(deobf_results, (dict, list))
                            else str(deobf_results)[:500]
                        ),
                    }
            except Exception as e:
                logger.debug(f"UnifiedDeobfuscationEngine enrichment failed: {e}")

        return result

    except zipfile.BadZipFile:
        return {"success": False, "error": "不是有效的ZIP/APK文件"}
    except Exception as e:
        logger.error(f"String decryption analysis failed: {e}", exc_info=True)
        return {"success": False, "error": str(e)}
