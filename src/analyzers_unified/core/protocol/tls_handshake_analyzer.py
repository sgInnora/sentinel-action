#!/usr/bin/env python3
"""
TLS握手分析器
===============

实现TLS/SSL握手过程的深度分析，包括版本协商、密码套件选择、
证书验证、密钥交换等关键安全信息的提取和分析。

作者: Claude & An Wu
日期: 2025-06-10
版本: 1.0.0
"""

import base64
import datetime
import hashlib
import json
import logging
import ssl
import struct
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa


# 配置日志
logger = logging.getLogger(__name__)


class TLSVersion(Enum):
    """TLS版本枚举"""

    SSL_3_0 = 0x0300
    TLS_1_0 = 0x0301
    TLS_1_1 = 0x0302
    TLS_1_2 = 0x0303
    TLS_1_3 = 0x0304


class TLSContentType(Enum):
    """TLS内容类型"""

    CHANGE_CIPHER_SPEC = 20
    ALERT = 21
    HANDSHAKE = 22
    APPLICATION_DATA = 23


class TLSHandshakeType(Enum):
    """TLS握手消息类型"""

    HELLO_REQUEST = 0
    CLIENT_HELLO = 1
    SERVER_HELLO = 2
    CERTIFICATE = 11
    SERVER_KEY_EXCHANGE = 12
    CERTIFICATE_REQUEST = 13
    SERVER_HELLO_DONE = 14
    CERTIFICATE_VERIFY = 15
    CLIENT_KEY_EXCHANGE = 16
    FINISHED = 20


class TLSAlertLevel(Enum):
    """TLS警告级别"""

    WARNING = 1
    FATAL = 2


class TLSAlertDescription(Enum):
    """TLS警告描述"""

    CLOSE_NOTIFY = 0
    UNEXPECTED_MESSAGE = 10
    BAD_RECORD_MAC = 20
    DECRYPTION_FAILED = 21
    RECORD_OVERFLOW = 22
    DECOMPRESSION_FAILURE = 30
    HANDSHAKE_FAILURE = 40
    NO_CERTIFICATE = 41
    BAD_CERTIFICATE = 42
    UNSUPPORTED_CERTIFICATE = 43
    CERTIFICATE_REVOKED = 44
    CERTIFICATE_EXPIRED = 45
    CERTIFICATE_UNKNOWN = 46
    ILLEGAL_PARAMETER = 47
    UNKNOWN_CA = 48
    ACCESS_DENIED = 49
    DECODE_ERROR = 50
    DECRYPT_ERROR = 51
    EXPORT_RESTRICTION = 60
    PROTOCOL_VERSION = 70
    INSUFFICIENT_SECURITY = 71
    INTERNAL_ERROR = 80
    USER_CANCELED = 90
    NO_RENEGOTIATION = 100
    UNSUPPORTED_EXTENSION = 110


@dataclass
class TLSRecord:
    """TLS记录结构"""

    content_type: int
    version: int
    length: int
    data: bytes
    timestamp: float = field(default_factory=time.time)

    @property
    def content_type_name(self) -> str:
        """获取内容类型名称"""
        type_map = {20: "CHANGE_CIPHER_SPEC", 21: "ALERT", 22: "HANDSHAKE", 23: "APPLICATION_DATA"}
        return type_map.get(self.content_type, f"UNKNOWN({self.content_type})")

    @property
    def version_name(self) -> str:
        """获取版本名称"""
        version_map = {
            0x0300: "SSL 3.0",
            0x0301: "TLS 1.0",
            0x0302: "TLS 1.1",
            0x0303: "TLS 1.2",
            0x0304: "TLS 1.3",
        }
        return version_map.get(self.version, f"UNKNOWN(0x{self.version:04x})")

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "content_type": self.content_type,
            "content_type_name": self.content_type_name,
            "version": self.version,
            "version_name": self.version_name,
            "length": self.length,
            "data_size": len(self.data),
            "timestamp": self.timestamp,
        }


@dataclass
class ClientHello:
    """客户端Hello消息"""

    version: int
    random: bytes
    session_id: bytes = b""
    cipher_suites: List[int] = field(default_factory=list)
    compression_methods: List[int] = field(default_factory=list)
    extensions: Dict[int, bytes] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def get_supported_versions(self) -> List[int]:
        """从扩展中获取支持的版本"""
        # TLS 1.3中，版本在supported_versions扩展中
        supported_versions_ext = self.extensions.get(43)  # supported_versions extension
        if supported_versions_ext:
            versions = []
            try:
                length = supported_versions_ext[0]
                offset = 1
                while offset < len(supported_versions_ext):
                    if offset + 1 < len(supported_versions_ext):
                        version = struct.unpack("!H", supported_versions_ext[offset : offset + 2])[
                            0
                        ]
                        versions.append(version)
                        offset += 2
                    else:
                        break
                return versions
            except Exception:
                pass
        return [self.version]

    def get_server_name(self) -> Optional[str]:
        """从SNI扩展获取服务器名称"""
        sni_ext = self.extensions.get(0)  # server_name extension
        if sni_ext and len(sni_ext) > 5:
            try:
                # 跳过长度字段，获取名称
                name_type = sni_ext[2]
                if name_type == 0:  # hostname
                    name_length = struct.unpack("!H", sni_ext[3:5])[0]
                    if len(sni_ext) >= 5 + name_length:
                        return sni_ext[5 : 5 + name_length].decode("utf-8")
            except Exception:
                pass
        return None

    def get_cipher_suite_names(self) -> List[str]:
        """获取密码套件名称"""
        # 这里应该有一个完整的密码套件映射表
        # 为了简化，只显示一些常见的
        cipher_map = {
            0x1301: "TLS_AES_128_GCM_SHA256",
            0x1302: "TLS_AES_256_GCM_SHA384",
            0x1303: "TLS_CHACHA20_POLY1305_SHA256",
            0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
            0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
        }

        names = []
        for suite in self.cipher_suites:
            name = cipher_map.get(suite, f"UNKNOWN(0x{suite:04x})")
            names.append(name)
        return names

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "version": self.version,
            "version_name": TLSRecord(0, self.version, 0, b"").version_name,
            "random": base64.b64encode(self.random).decode("ascii"),
            "session_id": base64.b64encode(self.session_id).decode("ascii"),
            "cipher_suites": self.cipher_suites,
            "cipher_suite_names": self.get_cipher_suite_names(),
            "compression_methods": self.compression_methods,
            "extensions": {
                k: base64.b64encode(v).decode("ascii") for k, v in self.extensions.items()
            },
            "supported_versions": self.get_supported_versions(),
            "server_name": self.get_server_name(),
            "timestamp": self.timestamp,
        }


@dataclass
class ServerHello:
    """服务器Hello消息"""

    version: int
    random: bytes
    session_id: bytes = b""
    cipher_suite: int = 0
    compression_method: int = 0
    extensions: Dict[int, bytes] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def get_selected_version(self) -> int:
        """获取选择的版本（可能在扩展中）"""
        supported_versions_ext = self.extensions.get(43)
        if supported_versions_ext and len(supported_versions_ext) >= 2:
            return struct.unpack("!H", supported_versions_ext[:2])[0]
        return self.version

    def get_cipher_suite_name(self) -> str:
        """获取选择的密码套件名称"""
        cipher_map = {
            0x1301: "TLS_AES_128_GCM_SHA256",
            0x1302: "TLS_AES_256_GCM_SHA384",
            0x1303: "TLS_CHACHA20_POLY1305_SHA256",
            0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
            0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
        }
        return cipher_map.get(self.cipher_suite, f"UNKNOWN(0x{self.cipher_suite:04x})")

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "version": self.version,
            "version_name": TLSRecord(0, self.version, 0, b"").version_name,
            "selected_version": self.get_selected_version(),
            "random": base64.b64encode(self.random).decode("ascii"),
            "session_id": base64.b64encode(self.session_id).decode("ascii"),
            "cipher_suite": self.cipher_suite,
            "cipher_suite_name": self.get_cipher_suite_name(),
            "compression_method": self.compression_method,
            "extensions": {
                k: base64.b64encode(v).decode("ascii") for k, v in self.extensions.items()
            },
            "timestamp": self.timestamp,
        }


@dataclass
class TLSCertificate:
    """TLS证书信息"""

    raw_data: bytes
    parsed_cert: Optional[x509.Certificate] = None
    subject: str = ""
    issuer: str = ""
    serial_number: str = ""
    not_before: Optional[datetime.datetime] = None
    not_after: Optional[datetime.datetime] = None
    public_key_algorithm: str = ""
    public_key_size: int = 0
    signature_algorithm: str = ""
    extensions: Dict[str, Any] = field(default_factory=dict)
    fingerprint_sha1: str = ""
    fingerprint_sha256: str = ""

    def __post_init__(self) -> None:
        if self.raw_data and not self.parsed_cert:
            self._parse_certificate()

    def _parse_certificate(self) -> None:
        """解析证书"""
        try:
            self.parsed_cert = x509.load_der_x509_certificate(self.raw_data)

            # 基本信息
            self.subject = self.parsed_cert.subject.rfc4514_string()
            self.issuer = self.parsed_cert.issuer.rfc4514_string()
            self.serial_number = str(self.parsed_cert.serial_number)
            self.not_before = self.parsed_cert.not_valid_before
            self.not_after = self.parsed_cert.not_valid_after

            # 公钥信息
            public_key = self.parsed_cert.public_key()
            if isinstance(public_key, rsa.RSAPublicKey):
                self.public_key_algorithm = "RSA"
                self.public_key_size = public_key.key_size
            elif isinstance(public_key, ec.EllipticCurvePublicKey):
                self.public_key_algorithm = "EC"
                self.public_key_size = public_key.curve.key_size
            elif isinstance(public_key, dsa.DSAPublicKey):
                self.public_key_algorithm = "DSA"
                self.public_key_size = public_key.key_size

            # 签名算法
            self.signature_algorithm = self.parsed_cert.signature_algorithm_oid._name

            # 扩展
            self._parse_extensions()

            # 指纹
            self.fingerprint_sha1 = hashlib.sha1(self.raw_data, usedforsecurity=False).hexdigest()
            self.fingerprint_sha256 = hashlib.sha256(self.raw_data).hexdigest()

        except Exception as e:
            logger.error(f"证书解析失败: {e}")

    def _parse_extensions(self) -> None:
        """解析证书扩展"""
        if not self.parsed_cert:
            return

        try:
            # Subject Alternative Name
            try:
                san_ext = self.parsed_cert.extensions.get_extension_for_oid(
                    x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME
                )
                san_names = []
                for name in san_ext.value:
                    if isinstance(name, x509.DNSName):
                        san_names.append(f"DNS:{name.value}")
                    elif isinstance(name, x509.IPAddress):
                        san_names.append(f"IP:{name.value}")
                self.extensions["subject_alternative_name"] = san_names
            except x509.ExtensionNotFound:
                pass

            # Key Usage
            try:
                ku_ext = self.parsed_cert.extensions.get_extension_for_oid(
                    x509.oid.ExtensionOID.KEY_USAGE
                )
                key_usage = []
                if ku_ext.value.digital_signature:
                    key_usage.append("digital_signature")
                if ku_ext.value.key_encipherment:
                    key_usage.append("key_encipherment")
                if ku_ext.value.key_agreement:
                    key_usage.append("key_agreement")
                self.extensions["key_usage"] = key_usage
            except x509.ExtensionNotFound:
                pass

            # Extended Key Usage
            try:
                eku_ext = self.parsed_cert.extensions.get_extension_for_oid(
                    x509.oid.ExtensionOID.EXTENDED_KEY_USAGE
                )
                extended_key_usage = []
                for usage in eku_ext.value:
                    extended_key_usage.append(usage._name)
                self.extensions["extended_key_usage"] = extended_key_usage
            except x509.ExtensionNotFound:
                pass

        except Exception as e:
            logger.error(f"证书扩展解析失败: {e}")

    def is_expired(self) -> bool:
        """检查证书是否过期"""
        if self.not_after:
            return datetime.datetime.now() > self.not_after
        return False

    def is_self_signed(self) -> bool:
        """检查是否自签名证书"""
        return self.subject == self.issuer

    def get_common_name(self) -> Optional[str]:
        """获取Common Name"""
        if self.parsed_cert:
            try:
                cn_attributes = self.parsed_cert.subject.get_attributes_for_oid(
                    x509.oid.NameOID.COMMON_NAME
                )
                if cn_attributes:
                    return cn_attributes[0].value
            except Exception:
                pass
        return None

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "subject": self.subject,
            "issuer": self.issuer,
            "serial_number": self.serial_number,
            "not_before": self.not_before.isoformat() if self.not_before else None,
            "not_after": self.not_after.isoformat() if self.not_after else None,
            "public_key_algorithm": self.public_key_algorithm,
            "public_key_size": self.public_key_size,
            "signature_algorithm": self.signature_algorithm,
            "extensions": self.extensions,
            "fingerprint_sha1": self.fingerprint_sha1,
            "fingerprint_sha256": self.fingerprint_sha256,
            "is_expired": self.is_expired(),
            "is_self_signed": self.is_self_signed(),
            "common_name": self.get_common_name(),
        }


@dataclass
class TLSAlert:
    """TLS警告消息"""

    level: int
    description: int
    timestamp: float = field(default_factory=time.time)

    @property
    def level_name(self) -> str:
        """获取警告级别名称"""
        return (
            "WARNING"
            if self.level == 1
            else "FATAL"
            if self.level == 2
            else f"UNKNOWN({self.level})"
        )

    @property
    def description_name(self) -> str:
        """获取警告描述名称"""
        desc_map = {
            0: "CLOSE_NOTIFY",
            10: "UNEXPECTED_MESSAGE",
            20: "BAD_RECORD_MAC",
            40: "HANDSHAKE_FAILURE",
            42: "BAD_CERTIFICATE",
            43: "UNSUPPORTED_CERTIFICATE",
            44: "CERTIFICATE_REVOKED",
            45: "CERTIFICATE_EXPIRED",
            70: "PROTOCOL_VERSION",
            71: "INSUFFICIENT_SECURITY",
        }
        return desc_map.get(self.description, f"UNKNOWN({self.description})")

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "level": self.level,
            "level_name": self.level_name,
            "description": self.description,
            "description_name": self.description_name,
            "timestamp": self.timestamp,
        }


@dataclass
class TLSHandshakeSession:
    """TLS握手会话"""

    session_id: str
    client_hello: Optional[ClientHello] = None
    server_hello: Optional[ServerHello] = None
    certificates: List[TLSCertificate] = field(default_factory=list)
    alerts: List[TLSAlert] = field(default_factory=list)
    handshake_messages: List[Dict[str, Any]] = field(default_factory=list)
    start_time: float = field(default_factory=time.time)
    end_time: Optional[float] = None
    is_complete: bool = False
    negotiated_version: Optional[int] = None
    negotiated_cipher_suite: Optional[int] = None

    def add_handshake_message(self, msg_type: int, data: bytes) -> None:
        """添加握手消息"""
        message = {
            "type": msg_type,
            "type_name": self._get_handshake_type_name(msg_type),
            "data_size": len(data),
            "timestamp": time.time(),
        }
        self.handshake_messages.append(message)

    def _get_handshake_type_name(self, msg_type: int) -> str:
        """获取握手消息类型名称"""
        type_map = {
            1: "CLIENT_HELLO",
            2: "SERVER_HELLO",
            11: "CERTIFICATE",
            12: "SERVER_KEY_EXCHANGE",
            13: "CERTIFICATE_REQUEST",
            14: "SERVER_HELLO_DONE",
            15: "CERTIFICATE_VERIFY",
            16: "CLIENT_KEY_EXCHANGE",
            20: "FINISHED",
        }
        return type_map.get(msg_type, f"UNKNOWN({msg_type})")

    def complete_handshake(self) -> None:
        """标记握手完成"""
        self.is_complete = True
        self.end_time = time.time()

        # 确定协商的版本和密码套件
        if self.server_hello:
            self.negotiated_version = self.server_hello.get_selected_version()
            self.negotiated_cipher_suite = self.server_hello.cipher_suite

    def get_duration(self) -> Optional[float]:
        """获取握手持续时间"""
        if self.end_time:
            return self.end_time - self.start_time
        return None

    def get_security_analysis(self) -> Dict[str, Any]:
        """获取安全分析结果"""
        analysis = {
            "tls_version_security": self._analyze_tls_version(),
            "cipher_suite_security": self._analyze_cipher_suite(),
            "certificate_security": self._analyze_certificates(),
            "handshake_security": self._analyze_handshake(),
            "overall_score": 0,
        }

        # 计算总体安全评分
        scores = []
        for key, value in analysis.items():
            if key != "overall_score" and isinstance(value, dict) and "score" in value:
                scores.append(value["score"])

        if scores:
            analysis["overall_score"] = sum(scores) / len(scores)

        return analysis

    def _analyze_tls_version(self) -> Dict[str, Any]:
        """分析TLS版本安全性"""
        if not self.negotiated_version:
            return {"score": 0, "issues": ["No version negotiated"]}

        version_scores = {
            0x0300: 10,  # SSL 3.0 - 严重不安全
            0x0301: 30,  # TLS 1.0 - 不安全
            0x0302: 50,  # TLS 1.1 - 有风险
            0x0303: 80,  # TLS 1.2 - 可接受
            0x0304: 100,  # TLS 1.3 - 最安全
        }

        score = version_scores.get(self.negotiated_version, 0)
        issues = []

        if self.negotiated_version <= 0x0301:
            issues.append("Using deprecated TLS version")
        if self.negotiated_version == 0x0300:
            issues.append("SSL 3.0 is critically insecure")

        return {
            "score": score,
            "version": self.negotiated_version,
            "version_name": TLSRecord(0, self.negotiated_version, 0, b"").version_name,
            "issues": issues,
        }

    def _analyze_cipher_suite(self) -> Dict[str, Any]:
        """分析密码套件安全性"""
        if not self.negotiated_cipher_suite:
            return {"score": 0, "issues": ["No cipher suite negotiated"]}

        # 简化的密码套件安全性评估
        secure_suites = {0x1301, 0x1302, 0x1303}  # TLS 1.3 suites
        acceptable_suites = {0xC02F, 0xC030}  # ECDHE suites

        issues = []
        if self.negotiated_cipher_suite in secure_suites:
            score = 100
        elif self.negotiated_cipher_suite in acceptable_suites:
            score = 80
        elif self.negotiated_cipher_suite in {0x002F, 0x0035}:  # RSA suites
            score = 60
            issues.append("RSA key exchange lacks forward secrecy")
        else:
            score = 40
            issues.append("Unknown or potentially weak cipher suite")

        suite_name = ""
        if self.server_hello:
            suite_name = self.server_hello.get_cipher_suite_name()

        return {
            "score": score,
            "cipher_suite": self.negotiated_cipher_suite,
            "cipher_suite_name": suite_name,
            "issues": issues,
        }

    def _analyze_certificates(self) -> Dict[str, Any]:
        """分析证书安全性"""
        if not self.certificates:
            return {"score": 50, "issues": ["No certificates provided"]}

        issues = []
        scores = []

        for cert in self.certificates:
            cert_score = 100

            # 检查过期
            if cert.is_expired():
                cert_score -= 50
                issues.append(f"Certificate expired: {cert.get_common_name()}")

            # 检查自签名
            if cert.is_self_signed():
                cert_score -= 30
                issues.append(f"Self-signed certificate: {cert.get_common_name()}")

            # 检查密钥大小
            if cert.public_key_algorithm == "RSA" and cert.public_key_size < 2048:
                cert_score -= 40
                issues.append(f"Weak RSA key size: {cert.public_key_size}")

            scores.append(max(0, cert_score))

        avg_score = sum(scores) / len(scores) if scores else 0

        return {"score": avg_score, "certificate_count": len(self.certificates), "issues": issues}

    def _analyze_handshake(self) -> Dict[str, Any]:
        """分析握手过程安全性"""
        issues = []
        score = 100

        # 检查握手是否完成
        if not self.is_complete:
            score -= 50
            issues.append("Handshake not completed")

        # 检查是否有警告
        fatal_alerts = [alert for alert in self.alerts if alert.level == 2]
        if fatal_alerts:
            score -= 30
            issues.extend([f"Fatal alert: {alert.description_name}" for alert in fatal_alerts])

        # 检查握手消息顺序
        expected_sequence = [1, 2, 11, 14, 16, 20]  # 简化的预期顺序
        actual_sequence = [msg["type"] for msg in self.handshake_messages]

        if len(actual_sequence) < 4:
            score -= 20
            issues.append("Incomplete handshake sequence")

        return {
            "score": max(0, score),
            "handshake_messages": len(self.handshake_messages),
            "alerts": len(self.alerts),
            "issues": issues,
        }

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "session_id": self.session_id,
            "client_hello": self.client_hello.to_dict() if self.client_hello else None,
            "server_hello": self.server_hello.to_dict() if self.server_hello else None,
            "certificates": [cert.to_dict() for cert in self.certificates],
            "alerts": [alert.to_dict() for alert in self.alerts],
            "handshake_messages": self.handshake_messages,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration": self.get_duration(),
            "is_complete": self.is_complete,
            "negotiated_version": self.negotiated_version,
            "negotiated_cipher_suite": self.negotiated_cipher_suite,
            "security_analysis": self.get_security_analysis(),
        }


class TLSRecordParser:
    """TLS记录解析器"""

    @staticmethod
    def parse_record(data: bytes, offset: int = 0) -> Tuple[Optional[TLSRecord], int]:
        """
        解析TLS记录

        Args:
            data: 原始数据
            offset: 起始偏移量

        Returns:
            (TLSRecord或None, 下一个记录的偏移量)
        """
        if len(data) < offset + 5:
            return None, offset

        try:
            # 解析TLS记录头 (5字节)
            content_type = data[offset]
            version = struct.unpack("!H", data[offset + 1 : offset + 3])[0]
            length = struct.unpack("!H", data[offset + 3 : offset + 5])[0]

            # 检查数据长度
            if len(data) < offset + 5 + length:
                return None, offset

            # 提取记录数据
            record_data = data[offset + 5 : offset + 5 + length]

            record = TLSRecord(
                content_type=content_type, version=version, length=length, data=record_data
            )

            return record, offset + 5 + length

        except Exception as e:
            logger.error(f"TLS记录解析失败: {e}")
            return None, offset

    @staticmethod
    def parse_multiple_records(data: bytes) -> List[TLSRecord]:
        """解析多个TLS记录"""
        records = []
        offset = 0

        while offset < len(data):
            record, new_offset = TLSRecordParser.parse_record(data, offset)
            if record is None or new_offset == offset:
                break

            records.append(record)
            offset = new_offset

        return records


class TLSHandshakeParser:
    """TLS握手解析器"""

    @staticmethod
    def parse_client_hello(data: bytes) -> Optional[ClientHello]:
        """解析客户端Hello消息"""
        try:
            if len(data) < 38:  # 最小ClientHello长度
                return None

            offset = 0

            # 跳过握手消息头 (4字节)
            if data[0] != 1:  # CLIENT_HELLO
                return None
            offset = 4

            # 解析版本 (2字节)
            version = struct.unpack("!H", data[offset : offset + 2])[0]
            offset += 2

            # 解析随机数 (32字节)
            random = data[offset : offset + 32]
            offset += 32

            # 解析会话ID
            if offset >= len(data):
                return None
            session_id_length = data[offset]
            offset += 1

            if offset + session_id_length > len(data):
                return None
            session_id = data[offset : offset + session_id_length]
            offset += session_id_length

            # 解析密码套件
            if offset + 2 > len(data):
                return None
            cipher_suites_length = struct.unpack("!H", data[offset : offset + 2])[0]
            offset += 2

            if offset + cipher_suites_length > len(data):
                return None

            cipher_suites = []
            for i in range(0, cipher_suites_length, 2):
                if offset + i + 2 <= len(data):
                    suite = struct.unpack("!H", data[offset + i : offset + i + 2])[0]
                    cipher_suites.append(suite)
            offset += cipher_suites_length

            # 解析压缩方法
            if offset >= len(data):
                return None
            compression_length = data[offset]
            offset += 1

            if offset + compression_length > len(data):
                return None
            compression_methods = list(data[offset : offset + compression_length])
            offset += compression_length

            # 解析扩展
            extensions = {}
            if offset + 2 <= len(data):
                extensions_length = struct.unpack("!H", data[offset : offset + 2])[0]
                offset += 2

                extensions_end = offset + extensions_length
                while offset + 4 <= extensions_end:
                    ext_type = struct.unpack("!H", data[offset : offset + 2])[0]
                    ext_length = struct.unpack("!H", data[offset + 2 : offset + 4])[0]
                    offset += 4

                    if offset + ext_length <= extensions_end:
                        ext_data = data[offset : offset + ext_length]
                        extensions[ext_type] = ext_data
                        offset += ext_length
                    else:
                        break

            return ClientHello(
                version=version,
                random=random,
                session_id=session_id,
                cipher_suites=cipher_suites,
                compression_methods=compression_methods,
                extensions=extensions,
            )

        except Exception as e:
            logger.error(f"ClientHello解析失败: {e}")
            return None

    @staticmethod
    def parse_server_hello(data: bytes) -> Optional[ServerHello]:
        """解析服务器Hello消息"""
        try:
            if len(data) < 38:
                return None

            offset = 0

            # 跳过握手消息头
            if data[0] != 2:  # SERVER_HELLO
                return None
            offset = 4

            # 解析版本
            version = struct.unpack("!H", data[offset : offset + 2])[0]
            offset += 2

            # 解析随机数
            random = data[offset : offset + 32]
            offset += 32

            # 解析会话ID
            session_id_length = data[offset]
            offset += 1
            session_id = data[offset : offset + session_id_length]
            offset += session_id_length

            # 解析密码套件
            cipher_suite = struct.unpack("!H", data[offset : offset + 2])[0]
            offset += 2

            # 解析压缩方法
            compression_method = data[offset]
            offset += 1

            # 解析扩展
            extensions = {}
            if offset + 2 <= len(data):
                extensions_length = struct.unpack("!H", data[offset : offset + 2])[0]
                offset += 2

                extensions_end = offset + extensions_length
                while offset + 4 <= extensions_end:
                    ext_type = struct.unpack("!H", data[offset : offset + 2])[0]
                    ext_length = struct.unpack("!H", data[offset + 2 : offset + 4])[0]
                    offset += 4

                    if offset + ext_length <= extensions_end:
                        ext_data = data[offset : offset + ext_length]
                        extensions[ext_type] = ext_data
                        offset += ext_length
                    else:
                        break

            return ServerHello(
                version=version,
                random=random,
                session_id=session_id,
                cipher_suite=cipher_suite,
                compression_method=compression_method,
                extensions=extensions,
            )

        except Exception as e:
            logger.error(f"ServerHello解析失败: {e}")
            return None

    @staticmethod
    def parse_certificate(data: bytes) -> List[TLSCertificate]:
        """解析证书消息"""
        certificates = []

        try:
            if len(data) < 7:
                return certificates

            offset = 0

            # 跳过握手消息头
            if data[0] != 11:  # CERTIFICATE
                return certificates
            offset = 4

            # 证书链总长度
            cert_chain_length = struct.unpack("!I", b"\x00" + data[offset : offset + 3])[0]
            offset += 3

            chain_end = offset + cert_chain_length

            while offset + 3 <= chain_end:
                # 单个证书长度
                cert_length = struct.unpack("!I", b"\x00" + data[offset : offset + 3])[0]
                offset += 3

                if offset + cert_length <= chain_end:
                    cert_data = data[offset : offset + cert_length]
                    cert = TLSCertificate(raw_data=cert_data)
                    certificates.append(cert)
                    offset += cert_length
                else:
                    break

        except Exception as e:
            logger.error(f"证书解析失败: {e}")

        return certificates

    @staticmethod
    def parse_alert(data: bytes) -> Optional[TLSAlert]:
        """解析警告消息"""
        try:
            if len(data) >= 2:
                level = data[0]
                description = data[1]
                return TLSAlert(level=level, description=description)
        except Exception as e:
            logger.error(f"Alert解析失败: {e}")

        return None


class TLSHandshakeAnalyzer:
    """TLS握手分析器主类"""

    def __init__(self, max_sessions: int = 1000) -> None:
        """
        初始化TLS握手分析器

        Args:
            max_sessions: 最大会话数
        """
        self.max_sessions = max_sessions
        self.sessions: Dict[str, TLSHandshakeSession] = {}
        self.lock = threading.RLock()

        # 统计信息
        self.stats = {
            "total_sessions": 0,
            "active_sessions": 0,
            "completed_handshakes": 0,
            "failed_handshakes": 0,
            "total_records_processed": 0,
            "total_certificates_processed": 0,
        }

        logger.info("TLS握手分析器初始化完成")

    def process_data(
        self, session_id: str, data: bytes, direction: str = "unknown"
    ) -> List[TLSRecord]:
        """
        处理TLS数据

        Args:
            session_id: 会话ID
            data: TLS数据
            direction: 数据方向 ('client_to_server', 'server_to_client', 'unknown')

        Returns:
            解析的TLS记录列表
        """
        # 解析TLS记录
        records = TLSRecordParser.parse_multiple_records(data)

        if not records:
            return []

        # 获取或创建会话
        session = self._get_or_create_session(session_id)

        # 处理每个记录
        for record in records:
            self._process_record(session, record, direction)
            self.stats["total_records_processed"] += 1

        return records

    def _get_or_create_session(self, session_id: str) -> TLSHandshakeSession:
        """获取或创建TLS会话"""
        with self.lock:
            if session_id not in self.sessions:
                if len(self.sessions) >= self.max_sessions:
                    # 移除最旧的会话
                    oldest_session_id = min(
                        self.sessions.keys(), key=lambda k: self.sessions[k].start_time
                    )
                    del self.sessions[oldest_session_id]

                session = TLSHandshakeSession(session_id=session_id)
                self.sessions[session_id] = session
                self.stats["total_sessions"] += 1
                self.stats["active_sessions"] = len(self.sessions)

                logger.debug(f"创建TLS会话: {session_id}")

            return self.sessions[session_id]

    def _process_record(
        self, session: TLSHandshakeSession, record: TLSRecord, direction: str
    ) -> None:
        """处理TLS记录"""
        if record.content_type == TLSContentType.HANDSHAKE.value:
            self._process_handshake_record(session, record, direction)
        elif record.content_type == TLSContentType.ALERT.value:
            self._process_alert_record(session, record)

    def _process_handshake_record(
        self, session: TLSHandshakeSession, record: TLSRecord, direction: str
    ):
        """处理握手记录"""
        data = record.data
        offset = 0

        while offset < len(data):
            if offset + 4 > len(data):
                break

            # 解析握手消息头
            msg_type = data[offset]
            msg_length = struct.unpack("!I", b"\x00" + data[offset + 1 : offset + 4])[0]

            if offset + 4 + msg_length > len(data):
                break

            msg_data = data[offset : offset + 4 + msg_length]

            # 处理特定的握手消息
            if msg_type == TLSHandshakeType.CLIENT_HELLO.value:
                client_hello = TLSHandshakeParser.parse_client_hello(msg_data)
                if client_hello:
                    session.client_hello = client_hello
                    logger.debug(f"解析ClientHello: {session.session_id}")

            elif msg_type == TLSHandshakeType.SERVER_HELLO.value:
                server_hello = TLSHandshakeParser.parse_server_hello(msg_data)
                if server_hello:
                    session.server_hello = server_hello
                    logger.debug(f"解析ServerHello: {session.session_id}")

            elif msg_type == TLSHandshakeType.CERTIFICATE.value:
                certificates = TLSHandshakeParser.parse_certificate(msg_data)
                session.certificates.extend(certificates)
                self.stats["total_certificates_processed"] += len(certificates)
                logger.debug(f"解析{len(certificates)}个证书: {session.session_id}")

            elif msg_type == TLSHandshakeType.FINISHED.value:
                # 握手完成
                session.complete_handshake()
                self.stats["completed_handshakes"] += 1
                logger.info(f"TLS握手完成: {session.session_id}")

            # 记录握手消息
            session.add_handshake_message(msg_type, msg_data)

            offset += 4 + msg_length

    def _process_alert_record(self, session: TLSHandshakeSession, record: TLSRecord) -> None:
        """处理警告记录"""
        alert = TLSHandshakeParser.parse_alert(record.data)
        if alert:
            session.alerts.append(alert)

            # 如果是致命警告，标记握手失败
            if alert.level == TLSAlertLevel.FATAL.value:
                self.stats["failed_handshakes"] += 1
                logger.warning(f"TLS握手失败 {session.session_id}: {alert.description_name}")

    def get_session(self, session_id: str) -> Optional[TLSHandshakeSession]:
        """获取会话"""
        with self.lock:
            return self.sessions.get(session_id)

    def get_all_sessions(self) -> List[TLSHandshakeSession]:
        """获取所有会话"""
        with self.lock:
            return list(self.sessions.values())

    def get_completed_sessions(self) -> List[TLSHandshakeSession]:
        """获取已完成的会话"""
        with self.lock:
            return [session for session in self.sessions.values() if session.is_complete]

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        with self.lock:
            stats = self.stats.copy()
            stats["active_sessions"] = len(self.sessions)

            # 计算安全统计
            completed_sessions = self.get_completed_sessions()
            if completed_sessions:
                security_scores = []
                tls_versions = defaultdict(int)
                cipher_suites = defaultdict(int)

                for session in completed_sessions:
                    analysis = session.get_security_analysis()
                    security_scores.append(analysis["overall_score"])

                    if session.negotiated_version:
                        version_name = TLSRecord(0, session.negotiated_version, 0, b"").version_name
                        tls_versions[version_name] += 1

                    if session.server_hello:
                        cipher_name = session.server_hello.get_cipher_suite_name()
                        cipher_suites[cipher_name] += 1

                stats["average_security_score"] = sum(security_scores) / len(security_scores)
                stats["tls_versions"] = dict(tls_versions)
                stats["cipher_suites"] = dict(cipher_suites)

            return stats

    def export_session_data(self, session_id: str) -> Optional[Dict[str, Any]]:
        """导出会话数据"""
        session = self.get_session(session_id)
        if session:
            return session.to_dict()
        return None

    def cleanup_old_sessions(self, max_age: int = 3600) -> None:
        """清理旧会话"""
        current_time = time.time()
        to_remove = []

        with self.lock:
            for session_id, session in self.sessions.items():
                session_age = current_time - session.start_time
                if session_age > max_age:
                    to_remove.append(session_id)

            for session_id in to_remove:
                del self.sessions[session_id]

            self.stats["active_sessions"] = len(self.sessions)

        if to_remove:
            logger.info(f"清理了{len(to_remove)}个旧TLS会话")


if __name__ == "__main__":
    # 简单测试
    analyzer = TLSHandshakeAnalyzer()

    # 模拟TLS ClientHello数据 (简化)
    client_hello_data = (
        b"\x16\x03\x01\x00\x96"  # TLS记录头: Handshake, TLS 1.0, Length
        b"\x01\x00\x00\x92"  # 握手消息头: ClientHello, Length
        b"\x03\x03"  # TLS版本: 1.2
        + b"\x00" * 32  # 随机数
        + b"\x00"  # 会话ID长度
        + b"\x00\x08"  # 密码套件长度
        + b"\x13\x01\x13\x02\xc0\x2f\xc0\x30"  # 密码套件
        + b"\x01\x00"  # 压缩方法
        + b"\x00\x00"  # 扩展长度
    )

    records = analyzer.process_data("test_session", client_hello_data, "client_to_server")
    print(f"处理了{len(records)}个TLS记录")

    # 获取会话信息
    session = analyzer.get_session("test_session")
    if session and session.client_hello:
        print(f"ClientHello版本: {session.client_hello.version}")
        print(f"支持的密码套件: {len(session.client_hello.cipher_suites)}")

    print(f"\n统计信息: {analyzer.get_stats()}")
