"""
ProtocolAnalysisStage - 协议发现与分析
========================================

Stage 5: 从静态分析结果中发现和分析通信协议。
复用 core/protocol/custom_protocol_discovery.py。
新增: 微信MMTLS/Mars协议检测。
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

from ..context import PipelineContext, ProtocolInfo, VulnerabilityInfo
from .base import BasePipelineStage


try:
    from ...core.protocol.custom_protocol_discovery import ProtocolDiscovery

    HAS_PROTOCOL_DISCOVERY = True
except ImportError:
    ProtocolDiscovery = None
    HAS_PROTOCOL_DISCOVERY = False

# 微信协议检测
try:
    from ...formats.apk.wechat_protocol_detector import WeChatProtocolDetector

    HAS_WECHAT_DETECTOR = True
except ImportError:
    WeChatProtocolDetector = None
    HAS_WECHAT_DETECTOR = False

# 协议相关关键词模式

try:
    from ...formats.apk.wechat_protocol_detector import (
        WeChatProtocolDetector,
        detect_wechat_protocols,
    )

    HAS_WECHAT_DETECTOR = True
except ImportError:
    detect_wechat_protocols = None
    WeChatProtocolDetector = None
    HAS_WECHAT_DETECTOR = False
PROTOCOL_PATTERNS = {
    "tls": re.compile(r"(?i)(tls|ssl|handshake|certificate|x509)", re.IGNORECASE),
    "custom_tls": re.compile(r"(?i)(mmtls|custom.?tls|proprietary.?tls)", re.IGNORECASE),
    "protobuf": re.compile(r"(?i)(protobuf|proto|\.proto|varint|wire.?type)", re.IGNORECASE),
    "tlv": re.compile(r"(?i)(tlv|tag.?length.?value|ber|der|asn\.?1)", re.IGNORECASE),
    "json_rpc": re.compile(r"(?i)(json.?rpc|jsonrpc)", re.IGNORECASE),
    "mqtt": re.compile(r"(?i)(mqtt|publish|subscribe|broker)", re.IGNORECASE),
    "websocket": re.compile(r"(?i)(websocket|ws://|wss://|upgrade)", re.IGNORECASE),
}

ENCRYPTION_PATTERNS = {
    "aes": re.compile(r"(?i)(aes|rijndael)", re.IGNORECASE),
    "rsa": re.compile(r"(?i)(rsa|pkcs)", re.IGNORECASE),
    "ecdh": re.compile(r"(?i)(ecdh|curve25519|x25519|secp256)", re.IGNORECASE),
    "chacha": re.compile(r"(?i)(chacha|poly1305)", re.IGNORECASE),
    "sm4": re.compile(r"(?i)(sm[234]|国密)", re.IGNORECASE),
    "des": re.compile(r"(?i)\bdes\b|3des|triple.?des", re.IGNORECASE),
}


class ProtocolAnalysisStage(BasePipelineStage):
    name = "protocol_analysis"
    description = "Protocol discovery and analysis"

    async def execute(self, context: PipelineContext) -> PipelineContext:
        # 使用现有模块
        if HAS_PROTOCOL_DISCOVERY:
            await self._run_protocol_discovery(context)

        # 基于字符串和函数名的协议推断
        await self._infer_protocols_from_context(context)

        # 检测弱加密
        self._detect_weak_crypto(context)

        # 微信协议检测 (P0-2增强)
        if HAS_WECHAT_DETECTOR:
            await self._detect_wechat_protocols(context)

        return context

    async def _detect_wechat_protocols(self, context: PipelineContext) -> None:
        """检测微信私有协议 (MMTLS/Mars)"""
        try:
            # 从strings中检测微信协议
            if context.strings:
                results = detect_wechat_protocols(context.strings)
                for proto in results:
                    context.protocols.append(
                        ProtocolInfo(
                            protocol_name=proto.protocol_name,
                            message_format=proto.details.get("type", "binary"),
                            encryption="MMTLS" if "MMTLS" in proto.protocol_name else "custom",
                            fields=proto.evidence,
                            confidence=proto.confidence,
                        )
                    )
        except Exception as e:
            self.logger.error(f"微信协议检测失败: {e}")

    async def _run_protocol_discovery(self, context: PipelineContext) -> None:
        """使用 CustomProtocolDiscovery 模块。"""
        try:
            discovery = ProtocolDiscovery()
            for binary_path in context.binary_files:
                result = discovery.analyze(binary_path)
                if isinstance(result, dict):
                    protocols = result.get("protocols", [])
                    for proto in protocols:
                        context.protocols.append(
                            ProtocolInfo(
                                protocol_name=proto.get("name", ""),
                                message_format=proto.get("format", ""),
                                encryption=proto.get("encryption", ""),
                                fields=proto.get("fields", []),
                            )
                        )
        except Exception as e:
            self.logger.error(f"Protocol discovery failed: {e}")

    async def _infer_protocols_from_context(self, context: PipelineContext) -> None:
        """基于字符串和函数名推断协议。"""
        all_text = " ".join(context.strings) + " " + " ".join(f.name for f in context.functions)

        detected_protocols = set()
        for proto_name, pattern in PROTOCOL_PATTERNS.items():
            if pattern.search(all_text):
                detected_protocols.add(proto_name)

        detected_encryption = set()
        for enc_name, pattern in ENCRYPTION_PATTERNS.items():
            if pattern.search(all_text):
                detected_encryption.add(enc_name)

        # 创建推断的协议信息
        for proto in detected_protocols:
            existing_names = {p.protocol_name for p in context.protocols}
            if proto not in existing_names:
                context.protocols.append(
                    ProtocolInfo(
                        protocol_name=proto,
                        encryption=", ".join(detected_encryption) if detected_encryption else "",
                        raw_evidence="Inferred from strings/function names",
                    )
                )

        if detected_protocols:
            self.logger.info(f"Detected protocols: {detected_protocols}")
        if detected_encryption:
            self.logger.info(f"Detected encryption: {detected_encryption}")

    def _detect_weak_crypto(self, context: PipelineContext) -> None:
        """检测弱加密算法。"""
        weak_algos = {"des", "md5", "rc4", "sha1"}
        all_text = " ".join(context.strings).lower()

        for algo in weak_algos:
            if algo in all_text:
                context.add_vulnerability(
                    VulnerabilityInfo(
                        vuln_id=f"PROTO-WEAK-{algo.upper()}-001",
                        title=f"Weak cryptographic algorithm detected: {algo.upper()}",
                        severity="MEDIUM" if algo in ("sha1",) else "HIGH",
                        cwe_id="CWE-327",
                        description=f"Usage of weak algorithm {algo.upper()} detected in strings",
                        stage_source="protocol_analysis",
                        confidence=0.6,
                    )
                )

    def _get_result_summary(self, context: PipelineContext) -> str:
        return f"Protocols: {len(context.protocols)}"
