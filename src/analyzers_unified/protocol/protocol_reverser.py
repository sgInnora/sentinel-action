"""
协议逆向与破解模块
==================

提供自定义协议的逆向和分析能力。

功能:
- 协议流量捕获
- 协议字段分析
- 协议状态机推断
- 自动破解辅助
"""

import hashlib
import logging
import re
import struct
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


class ProtocolFormat(Enum):
    """协议格式"""

    TEXT = "text"
    BINARY = "binary"
    MIXED = "mixed"
    JSON = "json"
    XML = "xml"
    PROTOBUF = "protobuf"


class Endianness(Enum):
    """字节序"""

    LITTLE = "little"
    BIG = "big"


@dataclass
class ProtocolField:
    """协议字段"""

    name: str
    offset: int
    size: int
    field_type: str
    endian: Endianness = Endianness.LITTLE
    possible_values: List[Any] = field(default_factory=list)
    description: str = ""


@dataclass
class ProtocolState:
    """协议状态"""

    state_id: str
    transitions: Dict[str, str] = field(default_factory=dict)
    expected_fields: List[str] = field(default_factory=list)


@dataclass
class ProtocolAnalysis:
    """协议分析结果"""

    format: ProtocolFormat
    fields: List[ProtocolField] = field(default_factory=list)
    states: List[ProtocolState] = field(default_factory=list)
    delimiter: Optional[bytes] = None
    length_field: Optional[str] = None
    checksum_fields: List[str] = field(default_factory=list)
    encryption_detected: bool = False
    compression_detected: bool = False
    confidence: float = 0.0


class ProtocolReverse:
    """
    协议逆向工具

    通过流量分析自动推断协议格式。
    """

    def __init__(self) -> None:
        self.samples: List[bytes] = []
        self.analysis: Optional[ProtocolAnalysis] = None

    def add_sample(self, data: bytes, is_request: bool = True) -> None:
        """添加样本"""
        self.samples.append({"data": data, "is_request": is_request, "timestamp": None})

    def analyze(self) -> ProtocolAnalysis:
        """分析协议"""
        if len(self.samples) < 2:
            logger.warning("Need more samples for analysis")
            return ProtocolAnalysis(format=ProtocolFormat.BINARY, confidence=0.0)

        # 检测格式
        format_type = self._detect_format()
        analysis = ProtocolAnalysis(format=format_type, confidence=0.5)

        # 提取字段
        analysis.fields = self._extract_fields()

        # 检测分隔符
        analysis.delimiter = self._detect_delimiter()

        # 检测长度字段
        analysis.length_field = self._detect_length_field()

        # 检测校验和
        analysis.checksum_fields = self._detect_checksum()

        # 推断状态机
        analysis.states = self._infer_state_machine()

        # 检测加密/压缩
        analysis.encryption_detected = self._detect_encryption()
        analysis.compression_detected = self._detect_compression()

        self.analysis = analysis
        return analysis

    def _detect_format(self) -> ProtocolFormat:
        """检测协议格式"""
        samples = [s["data"] for s in self.samples[:10]]

        # 检查是否是JSON
        try:
            import json

            for s in samples[:3]:
                json.loads(s.decode("utf-8"))
            return ProtocolFormat.JSON
        except Exception:
            pass

        # 检查是否是XML
        try:
            from xml.etree import ElementTree

            for s in samples[:3]:
                ElementTree.fromstring(s.decode("utf-8"))
            return ProtocolFormat.XML
        except Exception:
            pass

        # 检查是否文本协议
        text_count = sum(1 for s in samples if all(32 <= b <= 126 or b in [9, 10, 13] for b in s))
        if text_count > len(samples) * 0.8:
            return ProtocolFormat.TEXT

        # 检查二进制特征
        null_bytes = sum(s.count(b"\x00") for s in samples)
        if null_bytes > sum(len(s) for s in samples) * 0.1:
            return ProtocolFormat.BINARY

        return ProtocolFormat.MIXED

    def _extract_fields(self) -> List[ProtocolField]:
        """提取协议字段"""
        fields = []
        samples = [s["data"] for s in self.samples]

        # 简化：分析固定偏移位置
        if len(samples[0]) >= 4:
            for offset in [0, 4, 8, 12]:
                if offset + 4 <= len(samples[0]):
                    # 分析这个位置
                    values = []
                    for s in samples:
                        if offset + 4 <= len(s):
                            try:
                                val = struct.unpack("<I", s[offset : offset + 4])[0]
                                values.append(val)
                            except Exception:
                                pass

                    if values and len(values) == len(samples):
                        # 可能是长度字段
                        if max(values) < 65536:
                            fields.append(
                                ProtocolField(
                                    name=f"field_{offset}",
                                    offset=offset,
                                    size=4,
                                    field_type="uint32",
                                    possible_values=values[:10],
                                )
                            )

        return fields[:20]  # 限制数量

    def _detect_delimiter(self) -> Optional[bytes]:
        """检测分隔符"""
        if len(self.samples) < 2:
            return None

        samples = [s["data"] for s in self.samples]

        # 查找所有样本中相同位置的相同字节
        candidates = Counter()
        for i in range(min(100, len(samples[0]))):
            bytes_at_pos = [s[i : i + 1] for s in samples if i < len(s)]
            if len(set(bytes_at_pos)) == 1 and bytes_at_pos[0] not in [b"\x00"]:
                candidates[bytes_at_pos[0]] += 1

        if candidates:
            return candidates.most_common(1)[0][0]
        return None

    def _detect_length_field(self) -> Optional[str]:
        """检测长度字段"""
        fields = self._extract_fields()

        # 查找可能是长度字段的
        for field in fields:
            if field.field_type == "uint32":
                return field.name

        return None

    def _detect_checksum(self) -> List[str]:
        """检测校验和字段"""
        # 简化实现
        return []

    def _infer_state_machine(self) -> List[ProtocolState]:
        """推断状态机"""
        # 简化实现
        states = []
        return states

    def _detect_encryption(self) -> bool:
        """检测加密"""
        samples = [s for s in self.samplesdata[:5]]

        # 检查熵
        for s in samples:
            entropy = self._calculate_entropy(s)
            if entropy > 7.0:
                return True
        return False

    def _detect_compression(self) -> bool:
        """检测压缩"""
        # 简化实现
        return False

    def _calculate_entropy(self, data: bytes) -> float:
        """计算熵"""
        if not data:
            return 0.0

        counter = Counter(data)
        length = len(data)
        entropy = 0.0

        for count in counter.values():
            probability = count / length
            entropy -= probability * (probability.bit_length() - 1)

        return entropy


class ProtocolCracker:
    """
    协议破解辅助工具

    提供协议分析后的破解辅助。
    """

    def __init__(self, analysis: ProtocolAnalysis) -> None:
        self.analysis = analysis
        self.decryption_keys: List[bytes] = []

    def crack_xor(self, ciphertext: bytes, known_plaintext: bytes) -> Optional[bytes]:
        """XOR破解"""
        if len(ciphertext) != len(known_plaintext):
            return None

        key = bytes(c ^ p for c, p in zip(ciphertext, known_plaintext))
        return key

    def crack_custom(self, ciphertext: bytes) -> Dict[str, Any]:
        """自定义协议破解"""
        results = {"likely_keys": [], "decryption_method": None, "confidence": 0.0}

        # 尝试常见密钥长度
        for key_len in [1, 2, 4, 8, 16, 32]:
            if len(ciphertext) >= key_len:
                # 简化：假设密钥全为0测试
                pass

        return results

    def verify_checksum(self, data: bytes, checksum_field: str) -> bool:
        """验证校验和"""
        # 简化实现
        return True


# 便捷函数
def reverse_protocol(samples: List[bytes]) -> ProtocolAnalysis:
    """
    便捷函数: 逆向协议

    Args:
        samples: 流量样本

    Returns:
        协议分析结果
    """
    reverser = ProtocolReverse()
    for sample in samples:
        reverser.add_sample(sample)
    return reverser.analyze()


__all__ = [
    "ProtocolReverse",
    "ProtocolCracker",
    "ProtocolFormat",
    "Endianness",
    "ProtocolField",
    "ProtocolState",
    "ProtocolAnalysis",
    "reverse_protocol",
]
