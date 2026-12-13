"""
Protocol Reverser - 协议逆向引擎

此模块实现协议逆向功能，包括：
- 自定义二进制协议分析
- 加密逻辑检测
- 数据格式识别
- 协议字段提取
- 加密算法识别

技术选型：
- 静态分析：字符串锚点 + 字节序列分析
- 模式匹配：常见协议/加密特征识别
- AI增强：复杂协议推断（预留接口）

作者: Claude
版本: 0.3.7-beta
"""

from __future__ import annotations

import hashlib
import logging
import re
import subprocess
import time
from dataclasses import dataclass, field
from enum import Enum, auto
from pathlib import Path
from typing import Any, Optional


# Optional imports
try:
    from ..dynamic.frida_session_manager import FridaSessionManager
except ImportError:
    FridaSessionManager = None

logger = logging.getLogger("analyzers_unified.protocol_reverser")


# ==================== 枚举定义 ====================


class ProtocolType(Enum):
    """协议类型"""

    HTTP = auto()  # HTTP/HTTPS
    WEBSOCKET = auto()  # WebSocket
    TCP = auto()  # TCP自定义
    UDP = auto()  # UDP自定义
    BINARY = auto()  # 自定义二进制
    PROTOBUF = auto()  # Protocol Buffers
    THRIFT = auto()  # Thrift
    MESSAGE_PACK = auto()  # MessagePack
    JSON = auto()  # JSON
    XML = auto()  # XML
    UNKNOWN = auto()  # 未知


class EncryptionType(Enum):
    """加密类型"""

    NONE = auto()  # 无加密
    AES = auto()  # AES
    DES = auto()  # DES
    RSA = auto()  # RSA
    ECC = auto()  # ECC
    RC4 = auto()  # RC4
    BLOWFISH = auto()  # Blowfish
    CUSTOM = auto()  # 自定义加密
    UNKNOWN = auto()  # 未知


class EncodingType(Enum):
    """编码类型"""

    PLAIN = auto()  # 明文
    BASE64 = auto()  # Base64
    HEX = auto()  # Hex
    URL = auto()  # URL编码
    UTF8 = auto()  # UTF-8
    UTF16 = auto()  # UTF-16
    GBK = auto()  # GBK
    BINARY = auto()  # 二进制


# ==================== 数据类定义 ====================


@dataclass
class ProtocolField:
    """协议字段"""

    name: str
    offset: int
    length: int
    type_hint: str
    possible_values: list[str] = field(default_factory=list)
    confidence: float = 0.8


@dataclass
class EncryptionInfo:
    """加密信息"""

    algorithm: EncryptionType
    key_size: int = 0
    mode: str = ""  # CBC, GCM, ECB, etc.
    location: str = ""  # 类/方法
    confidence: float = 0.8
    indicators: list[str] = field(default_factory=list)


@dataclass
class ProtocolResult:
    """协议分析结果"""

    binary_path: str
    detected_protocols: list[ProtocolType] = field(default_factory=list)
    endpoints: list[dict[str, Any]] = field(default_factory=list)
    encryption: list[EncryptionInfo] = field(default_factory=list)
    encoding: list[EncodingType] = field(default_factory=list)
    fields: list[ProtocolField] = field(default_factory=list)
    analysis_time: float = 0.0
    confidence: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "binary_path": self.binary_path,
            "protocols": [p.name for p in self.detected_protocols],
            "endpoints_count": len(self.endpoints),
            "encryption_count": len(self.encryption),
            "encodings": [e.name for e in self.encoding],
            "fields_count": len(self.fields),
            "analysis_time": self.analysis_time,
            "confidence": self.confidence,
        }


# ==================== 模式定义 ====================


# HTTP协议特征
HTTP_PATTERNS = {
    "http_request": re.compile(rb"(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+/[^\s]*\s+HTTP/"),
    "https": re.compile(rb"HTTPS/1\.[01]"),
    "content_type": re.compile(rb"Content-Type:\s*(application/|text/|image/|audio/|video/)"),
    "user_agent": re.compile(rb"User-Agent:"),
    "authorization": re.compile(rb"Authorization:\s*(Bearer|Basic|Digest)"),
    "cookie": re.compile(rb"Cookie:"),
    "set_cookie": re.compile(rb"Set-Cookie:"),
    "json_content": re.compile(rb"Content-Type:\s*application/json"),
    "form_data": re.compile(rb"Content-Type:\s*application/x-www-form-urlencoded"),
}

# WebSocket协议特征
WEBSOCKET_PATTERNS = {
    "ws_handshake": re.compile(rb"Upgrade:\s*websocket"),
    "ws_key": re.compile(rb"Sec-WebSocket-Key:"),
    "ws_accept": re.compile(rb"Sec-WebSocket-Accept:"),
    "ws_protocol": re.compile(rb"Sec-WebSocket-Protocol:"),
}

# 二进制协议特征
BINARY_PATTERNS = {
    "magic_bytes": re.compile(rb"(\x89PNG\r\n\x1a\n|\xFF\xD8\xFF|MZ|RIFF|ELF)"),
    "length_prefix": re.compile(rb"(\x00\x00\x00\x19|\x19\x00\x00\x00)"),  # 4字节长度前缀
    "varint": re.compile(rb"[\x80-\xFF][\x00-\x7F]"),  # 可变长整数
}

# Protobuf特征
PROTOBUF_PATTERNS = {
    "field_tag": re.compile(rb"[\x08-\x10\x1a-\x20]\x0a"),  # 常见tag+wire_type
    "wire_type_2": re.compile(rb"[\x0a\x12\x1a\x22\x2a\x32]:"),  # length-delimited
    "varint": re.compile(rb"[\x80\x81\x82\x83\x84\x85\x86\x87\x88\x89\x8a\x8b\x8c\x8d\x8e\x8f]"),
}

# 加密算法特征
ENCRYPTION_PATTERNS = {
    "aes": re.compile(rb"Cipher|AES|KeyGenerator|SecretKeySpec", re.I),
    "des": re.compile(rb"DES|KeyGenerator|DESede", re.I),
    "rsa": re.compile(rb"RSACipher|RSAKeyPairGenerator|PKCS1Padding|PKCS1", re.I),
    "ecc": re.compile(rb"EC(C|S)ParameterSpec|KeyPairGenerator.*EC", re.I),
    "rc4": re.compile(rb"RC4|ArcFour", re.I),
    "md5": re.compile(rb"MD5|MessageDigest.*MD", re.I),
    "sha1": re.compile(rb"SHA-?1|MessageDigest.*SHA1", re.I),
    "sha256": re.compile(rb"SHA-?256|MessageDigest.*SHA256|SHA256", re.I),
    "random": re.compile(rb"SecureRandom|Random", re.I),
    "iv": re.compile(rb"getIV|getInitial(ization)?Vector|IvParameterSpec", re.I),
    "gcm": re.compile(rb"GCM|Galois/Counter|Aead", re.I),
    "cbc": re.compile(rb"CBC|CipherBlock", re.I),
    "ecb": re.compile(rb"ECB|NoPadding", re.I),
}

# 编码特征
ENCODING_PATTERNS = {
    "base64": re.compile(rb"Base64|decodeBase64|encodeBase64|getEncoder.*Base64", re.I),
    "hex": re.compile(rb"Hex|encodeHexString|decodeHex|toHexString|StringUtils.*Hex", re.I),
    "url": re.compile(rb"URLEncoder|URLDecoder|encodeURIComponent|decodeURIComponent", re.I),
    "utf8": re.compile(rb"StandardCharsets\.UTF_?8|Charset\.forName.*UTF", re.I),
    "utf16": re.compile(rb"StandardCharsets\.UTF_?16|Charset\.forName.*UTF.*16", re.I),
}


# ==================== 协议逆向器 ====================


class ProtocolReverser:
    """协议逆向器

    负责分析二进制文件中的协议特征、加密算法和编码方式。
    """

    def __init__(self, config: Optional[dict[str, Any]] = None) -> None:
        """初始化协议逆向器

        Args:
            config: 配置字典
        """
        self.config = config or {}
        self._cache: dict[str, ProtocolResult] = {}

    @property
    def frida_manager(self) -> Optional[FridaSessionManager]:
        """获取Frida管理器（延迟加载）"""
        if FridaSessionManager is None:
            return None
        return None  # 预留动态分析接口

    def analyze(self, binary_path: str, use_cache: bool = True) -> ProtocolResult:
        """分析二进制文件中的协议特征

        Args:
            binary_path: 二进制文件路径
            use_cache: 是否使用缓存

        Returns:
            协议分析结果
        """
        if use_cache:
            cache_key = self._get_cache_key(binary_path)
            if cache_key in self._cache:
                logger.debug(f"Using cached result for {binary_path}")
                return self._cache[cache_key]

        start_time = time.time()
        logger.info(f"Analyzing protocols in: {binary_path}")

        # 执行分析
        result = self._analyze_binary(binary_path)

        result.analysis_time = time.time() - start_time

        # 缓存结果
        if use_cache:
            cache_key = self._get_cache_key(binary_path)
            self._cache[cache_key] = result

        logger.info(
            f"Protocol analysis complete: {len(result.detected_protocols)} protocols, "
            f"{len(result.encryption)} encryption methods, "
            f"confidence: {result.confidence:.2f}"
        )

        return result

    def _analyze_binary(self, binary_path: str) -> ProtocolResult:
        """执行二进制分析

        Args:
            binary_path: 二进制文件路径

        Returns:
            协议分析结果
        """
        result = ProtocolResult(binary_path=binary_path)

        # 提取字符串
        strings = self._extract_strings(binary_path)

        # 检测协议类型
        self._detect_protocols(strings, result)

        # 检测加密算法
        self._detect_encryption(strings, result)

        # 检测编码方式
        self._detect_encoding(strings, result)

        # 提取协议字段
        self._extract_fields(strings, result)

        # 计算置信度
        result.confidence = self._calculate_confidence(result)

        return result

    def _extract_strings(self, binary_path: str, min_length: int = 4) -> list[str]:
        """提取字符串

        Args:
            binary_path: 二进制文件路径
            min_length: 最小字符串长度

        Returns:
            字符串列表
        """
        strings = []

        try:
            # 使用 strings 命令
            cmd = ["strings", "-n", str(min_length), binary_path]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

            if result.returncode == 0:
                strings = result.stdout.splitlines()

            # 也尝试提取字节序列中的可打印字符
            try:
                with open(binary_path, "rb") as f:
                    data = f.read(1024 * 1024)  # 限制1MB
                    # 提取连续的ASCII字符串
                    pattern = re.compile(rb"[\x20-\x7E]{6,}")
                    for match in pattern.finditer(data):
                        try:
                            strings.append(match.group().decode("ascii"))
                        except Exception:
                            pass
            except Exception as e:
                logger.warning(f"Failed to read binary data: {e}")

        except FileNotFoundError:
            logger.warning("strings command not found, using fallback")
        except Exception as e:
            logger.error(f"Failed to extract strings: {e}")

        return strings

    def _detect_protocols(self, strings: list[str], result: ProtocolResult) -> None:
        """检测协议类型

        Args:
            strings: 字符串列表
            result: 结果对象
        """
        combined = "\n".join(
            strings
        ).encode(
            "utf-8", "replace"
        )  # AI0DAY_FIX_20260809: PATTERNS 全 rb"" (bytes), combined 须 bytes; 下方 str `in` 检查同步改 b""

        # HTTP检测
        if any(p.search(combined) for p in HTTP_PATTERNS.values()):
            result.detected_protocols.append(ProtocolType.HTTP)

        # WebSocket检测
        if any(p.search(combined) for p in WEBSOCKET_PATTERNS.values()):
            result.detected_protocols.append(ProtocolType.WEBSOCKET)

        # Protobuf检测
        if any(p.search(combined) for p in PROTOBUF_PATTERNS.values()):
            result.detected_protocols.append(ProtocolType.PROTOBUF)

        # JSON检测
        if b"application/json" in combined or b'"{' in combined:
            result.detected_protocols.append(ProtocolType.JSON)

        # XML检测
        if b"<?xml" in combined or b"<root>" in combined:
            result.detected_protocols.append(ProtocolType.XML)

        # 二进制协议检测
        binary_indicators = 0
        if b"0x00" in combined or b"0xFF" in combined:
            binary_indicators += 1
        if any(p.search(combined) for p in BINARY_PATTERNS.values()):
            binary_indicators += 2

        if binary_indicators >= 2:
            result.detected_protocols.append(ProtocolType.BINARY)

    def _detect_encryption(self, strings: list[str], result: ProtocolResult) -> None:
        """检测加密算法

        Args:
            strings: 字符串列表
            result: 结果对象
        """
        combined = "\n".join(
            strings
        ).encode(
            "utf-8", "replace"
        )  # AI0DAY_FIX_20260809: PATTERNS 全 rb"" (bytes), combined 须 bytes; 下方 str `in` 检查同步改 b""

        # AES检测
        if ENCRYPTION_PATTERNS["aes"].search(combined):
            result.encryption.append(
                EncryptionInfo(
                    algorithm=EncryptionType.AES,
                    location="javax.crypto.Cipher",
                    confidence=0.85,
                    indicators=["AES", "Cipher"],
                )
            )

        # RSA检测
        if ENCRYPTION_PATTERNS["rsa"].search(combined):
            result.encryption.append(
                EncryptionInfo(
                    algorithm=EncryptionType.RSA,
                    location="javax.crypto.Cipher",
                    confidence=0.85,
                    indicators=["RSA", "RSACipher"],
                )
            )

        # SHA256检测
        if ENCRYPTION_PATTERNS["sha256"].search(combined):
            result.encryption.append(
                EncryptionInfo(
                    algorithm=EncryptionType.NONE,  # 哈希不是加密
                    key_size=256,
                    location="java.security.MessageDigest",
                    confidence=0.9,
                    indicators=["SHA-256"],
                )
            )

        # 模式检测
        if ENCRYPTION_PATTERNS["gcm"].search(combined):
            for enc in result.encryption:
                if enc.algorithm == EncryptionType.AES:
                    enc.mode = "GCM"
                    enc.indicators.append("GCM")

        if ENCRYPTION_PATTERNS["cbc"].search(combined):
            for enc in result.encryption:
                if enc.algorithm == EncryptionType.AES:
                    enc.mode = "CBC"
                    enc.indicators.append("CBC")

        if ENCRYPTION_PATTERNS["ecb"].search(combined):
            for enc in result.encryption:
                if enc.algorithm == EncryptionType.AES:
                    enc.mode = "ECB"
                    enc.indicators.append("ECB")

    def _detect_encoding(self, strings: list[str], result: ProtocolResult) -> None:
        """检测编码方式

        Args:
            strings: 字符串列表
            result: 结果对象
        """
        combined = "\n".join(
            strings
        ).encode(
            "utf-8", "replace"
        )  # AI0DAY_FIX_20260809: PATTERNS 全 rb"" (bytes), combined 须 bytes; 下方 str `in` 检查同步改 b""

        # Base64检测
        if ENCODING_PATTERNS["base64"].search(combined):
            result.encoding.append(EncodingType.BASE64)

        # Hex编码检测
        if ENCODING_PATTERNS["hex"].search(combined):
            result.encoding.append(EncodingType.HEX)

        # URL编码检测
        if ENCODING_PATTERNS["url"].search(combined):
            result.encoding.append(EncodingType.URL)

        # UTF-8检测
        if ENCODING_PATTERNS["utf8"].search(combined):
            result.encoding.append(EncodingType.UTF8)

    def _extract_fields(self, strings: list[str], result: ProtocolResult) -> None:
        """提取协议字段

        Args:
            strings: 字符串列表
            result: 结果对象
        """
        # 从字符串中推断字段名
        field_indicators = [
            ("user", ["username", "user", "account"]),
            ("password", ["password", "passwd", "pwd"]),
            ("token", ["token", "auth", "session"]),
            ("id", ["id", "uid", "user_id"]),
            ("time", ["time", "timestamp", "date"]),
            ("data", ["data", "payload", "body"]),
        ]

        for name, keywords in field_indicators:
            for keyword in keywords:
                if keyword in [s.lower() for s in strings[:100]]:  # 只检查前100个
                    result.fields.append(
                        ProtocolField(
                            name=name,
                            offset=0,
                            length=0,
                            type_hint="string",
                            confidence=0.7,
                        )
                    )
                    break

    def _calculate_confidence(self, result: ProtocolResult) -> float:
        """计算置信度

        Args:
            result: 协议分析结果

        Returns:
            置信度 (0-1)
        """
        score = 0.0

        # 协议检测贡献
        score += len(result.detected_protocols) * 0.15

        # 加密检测贡献
        score += len(result.encryption) * 0.2

        # 编码检测贡献
        score += len(result.encoding) * 0.1

        # 字段提取贡献
        score += min(len(result.fields) * 0.05, 0.2)

        return min(score, 1.0)

    def _get_cache_key(self, binary_path: str) -> str:
        """获取缓存键

        Args:
            binary_path: 二进制文件路径

        Returns:
            缓存键
        """
        mtime = Path(binary_path).stat().st_mtime
        return hashlib.md5(f"{binary_path}:{mtime}".encode()).hexdigest()  # nosec B324

    def clear_cache(self) -> None:
        """清空缓存"""
        self._cache.clear()

    def get_protocol_summary(self, binary_path: str) -> dict[str, Any]:
        """获取协议摘要

        Args:
            binary_path: 二进制文件路径

        Returns:
            摘要字典
        """
        result = self.analyze(binary_path)
        return {
            "protocols": [p.name for p in result.detected_protocols],
            "encryption": [e.algorithm.name for e in result.encryption],
            "confidence": result.confidence,
        }


# ==================== 导出 ====================

__all__ = [
    "ProtocolReverser",
    "ProtocolResult",
    "ProtocolType",
    "EncryptionType",
    "EncodingType",
    "ProtocolField",
    "EncryptionInfo",
]
