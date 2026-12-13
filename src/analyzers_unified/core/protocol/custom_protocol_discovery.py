#!/usr/bin/env python3
"""
自定义协议发现引擎
====================

实现自动发现和分析未知二进制协议的能力。
支持协议格式推断、消息边界检测、结构分析。

作者: Claude & An Wu
日期: 2025-06-10
版本: 1.0.0
"""

import hashlib
import json
import logging
import math
import re
import statistics
import struct
import threading
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 配置日志
logger = logging.getLogger(__name__)


class ProtocolType(Enum):
    """协议类型"""

    TEXT_BASED = auto()  # 文本协议
    BINARY = auto()  # 二进制协议
    MIXED = auto()  # 混合协议
    UNKNOWN = auto()  # 未知协议


class MessagePattern(Enum):
    """消息模式"""

    FIXED_LENGTH = auto()  # 固定长度
    LENGTH_PREFIXED = auto()  # 长度前缀
    DELIMITER_BASED = auto()  # 分隔符分隔
    PATTERN_BASED = auto()  # 模式匹配
    UNKNOWN = auto()  # 未知模式


@dataclass
class ProtocolField:
    """协议字段定义"""

    name: str
    offset: int
    length: int
    field_type: str  # 'uint8', 'uint16', 'uint32', 'string', 'bytes', 'magic'
    description: str = ""
    possible_values: Set[Any] = field(default_factory=set)
    is_constant: bool = False
    confidence: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "offset": self.offset,
            "length": self.length,
            "field_type": self.field_type,
            "description": self.description,
            "possible_values": list(self.possible_values) if self.possible_values else [],
            "is_constant": self.is_constant,
            "confidence": self.confidence,
        }


@dataclass
class ProtocolStructure:
    """协议结构定义"""

    protocol_name: str
    protocol_type: ProtocolType
    message_pattern: MessagePattern
    header_length: Optional[int] = None
    fields: List[ProtocolField] = field(default_factory=list)
    magic_bytes: Optional[bytes] = None
    delimiters: List[bytes] = field(default_factory=list)
    confidence: float = 0.0
    sample_count: int = 0

    def add_field(self, field: ProtocolField) -> None:
        """添加字段"""
        # 检查是否已存在相同位置的字段
        for existing_field in self.fields:
            if existing_field.offset == field.offset:
                # 更新存在的字段
                existing_field.possible_values.update(field.possible_values)
                return

        self.fields.append(field)
        # 按偏移量排序
        self.fields.sort(key=lambda f: f.offset)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "protocol_name": self.protocol_name,
            "protocol_type": self.protocol_type.name,
            "message_pattern": self.message_pattern.name,
            "header_length": self.header_length,
            "fields": [f.to_dict() for f in self.fields],
            "magic_bytes": self.magic_bytes.hex() if self.magic_bytes else None,
            "delimiters": [d.hex() for d in self.delimiters],
            "confidence": self.confidence,
            "sample_count": self.sample_count,
        }


@dataclass
class ProtocolMessage:
    """协议消息"""

    data: bytes
    timestamp: float
    direction: str  # 'client_to_server' or 'server_to_client'
    parsed_fields: Dict[str, Any] = field(default_factory=dict)
    message_type: Optional[str] = None

    @property
    def length(self) -> int:
        return len(self.data)

    def calculate_entropy(self) -> float:
        """计算数据的熔值"""
        if not self.data:
            return 0.0

        # 计算字节频率
        byte_counts = Counter(self.data)
        entropy = 0.0

        for count in byte_counts.values():
            p = count / len(self.data)
            if p > 0:
                entropy -= p * math.log2(p)

        return entropy

    def get_byte_patterns(self) -> List[Tuple[int, int]]:
        """获取字节模式(重复字节序列)"""
        patterns = []

        for length in [2, 4, 8]:  # 检查不同长度的模式
            for i in range(len(self.data) - length + 1):
                pattern = self.data[i : i + length]
                # 查找后续出现
                for j in range(i + length, len(self.data) - length + 1):
                    if self.data[j : j + length] == pattern:
                        patterns.append((i, j))
                        break

        return patterns

    def to_dict(self) -> Dict[str, Any]:
        return {
            "data_length": len(self.data),
            "timestamp": self.timestamp,
            "direction": self.direction,
            "parsed_fields": self.parsed_fields,
            "message_type": self.message_type,
            "entropy": self.calculate_entropy(),
            "data_preview": self.data[:32].hex(),
        }


class ProtocolAnalyzer:
    """协议分析器基类"""

    def __init__(self, min_samples: int = 10) -> None:
        self.min_samples = min_samples
        self.messages: List[ProtocolMessage] = []
        self.statistics: Dict[str, Any] = {}

    def add_message(self, message: ProtocolMessage) -> None:
        """添加消息样本"""
        self.messages.append(message)

    def analyze(self) -> Optional[ProtocolStructure]:
        """分析协议结构"""
        if len(self.messages) < self.min_samples:
            return None

        # 计算基本统计
        self._calculate_statistics()

        # 判断协议类型
        protocol_type = self._detect_protocol_type()

        # 分析消息模式
        message_pattern = self._detect_message_pattern()

        # 创建协议结构
        structure = ProtocolStructure(
            protocol_name=f"custom_protocol_{int(time.time())}",
            protocol_type=protocol_type,
            message_pattern=message_pattern,
            sample_count=len(self.messages),
        )

        # 分析具体结构
        if protocol_type == ProtocolType.BINARY:
            self._analyze_binary_structure(structure)
        elif protocol_type == ProtocolType.TEXT_BASED:
            self._analyze_text_structure(structure)

        # 计算置信度
        structure.confidence = self._calculate_confidence(structure)

        return structure

    def _calculate_statistics(self) -> None:
        """计算消息统计"""
        if not self.messages:
            return

        lengths = [msg.length for msg in self.messages]
        entropies = [msg.calculate_entropy() for msg in self.messages]

        self.statistics = {
            "message_count": len(self.messages),
            "avg_length": statistics.mean(lengths),
            "min_length": min(lengths),
            "max_length": max(lengths),
            "length_variance": statistics.variance(lengths) if len(lengths) > 1 else 0,
            "avg_entropy": statistics.mean(entropies),
            "entropy_variance": statistics.variance(entropies) if len(entropies) > 1 else 0,
        }

    def _detect_protocol_type(self) -> ProtocolType:
        """检测协议类型"""
        text_count = 0
        binary_count = 0

        for message in self.messages:
            # 尝试解码为文本
            try:
                decoded = message.data.decode("utf-8")
                # 检查是否包含可打印字符
                printable_ratio = sum(1 for c in decoded if c.isprintable()) / len(decoded)
                if printable_ratio > 0.8:
                    text_count += 1
                else:
                    binary_count += 1
            except UnicodeDecodeError:
                binary_count += 1

        if text_count > binary_count * 2:
            return ProtocolType.TEXT_BASED
        if binary_count > text_count * 2:
            return ProtocolType.BINARY
        return ProtocolType.MIXED

    def _detect_message_pattern(self) -> MessagePattern:
        """检测消息模式"""
        lengths = [msg.length for msg in self.messages]

        # 检查固定长度
        if len(set(lengths)) == 1:
            return MessagePattern.FIXED_LENGTH

        # 检查长度前缀
        if self._check_length_prefixed():
            return MessagePattern.LENGTH_PREFIXED

        # 检查分隔符
        if self._check_delimiter_based():
            return MessagePattern.DELIMITER_BASED

        return MessagePattern.UNKNOWN

    def _check_length_prefixed(self) -> bool:
        """检查是否为长度前缀模式"""
        # 检查前几个字节是否可能表示长度
        for length_size in [1, 2, 4]:
            matches = 0

            for message in self.messages:
                if len(message.data) < length_size:
                    continue

                # 尝试解析长度字段
                if length_size == 1:
                    declared_length = message.data[0]
                elif length_size == 2:
                    declared_length = struct.unpack("!H", message.data[:2])[0]
                elif length_size == 4:
                    declared_length = struct.unpack("!I", message.data[:4])[0]

                # 检查声明的长度是否匹配
                actual_payload_length = len(message.data) - length_size
                if declared_length == actual_payload_length:
                    matches += 1

            # 如果大部分消息都匹配，认为是长度前缀
            if matches / len(self.messages) > 0.8:
                return True

        return False

    def _check_delimiter_based(self) -> bool:
        """检查是否为分隔符模式"""
        # 常见分隔符
        common_delimiters = [b"\r\n", b"\n", b"\x00", b"\r", b"\x1e", b"\x1f"]

        for delimiter in common_delimiters:
            matches = 0
            for message in self.messages:
                if message.data.endswith(delimiter):
                    matches += 1

            if matches / len(self.messages) > 0.7:
                return True

        return False

    def _analyze_binary_structure(self, structure: ProtocolStructure) -> None:
        """分析二进制协议结构"""
        # 查找魔数字节
        magic_bytes = self._find_magic_bytes()
        if magic_bytes:
            structure.magic_bytes = magic_bytes

        # 分析字段
        self._analyze_binary_fields(structure)

    def _analyze_text_structure(self, structure: ProtocolStructure) -> None:
        """分析文本协议结构"""
        # 查找分隔符
        delimiters = self._find_delimiters()
        structure.delimiters = delimiters

        # 分析文本模式
        self._analyze_text_patterns(structure)

    def _find_magic_bytes(self) -> Optional[bytes]:
        """查找魔数字节"""
        # 检查所有消息的前几个字节
        for length in [1, 2, 4, 8]:
            prefixes = []

            for message in self.messages:
                if len(message.data) >= length:
                    prefixes.append(message.data[:length])

            if prefixes:
                # 检查是否有常见前缀
                prefix_counts = Counter(prefixes)
                most_common = prefix_counts.most_common(1)[0]

                # 如果超过50%的消息有相同前缀，认为是魔数
                if most_common[1] / len(prefixes) > 0.5:
                    return most_common[0]

        return None

    def _find_delimiters(self) -> List[bytes]:
        """查找分隔符"""
        delimiters = []
        common_delimiters = [b"\r\n", b"\n", b"\x00", b"\r", b"\x1e", b"\x1f", b" ", b"\t"]

        for delimiter in common_delimiters:
            count = 0
            for message in self.messages:
                if delimiter in message.data:
                    count += 1

            if count / len(self.messages) > 0.3:
                delimiters.append(delimiter)

        return delimiters

    def _analyze_binary_fields(self, structure: ProtocolStructure) -> None:
        """分析二进制字段"""
        if not self.messages:
            return

        # 确定最小公共长度
        min_length = min(len(msg.data) for msg in self.messages)

        # 分析每个位置的字节
        for offset in range(min_length):
            values = [msg.data[offset] for msg in self.messages]
            unique_values = set(values)

            # 判断字段类型
            if len(unique_values) == 1:
                # 常量字段
                field = ProtocolField(
                    name=f"constant_{offset}",
                    offset=offset,
                    length=1,
                    field_type="uint8",
                    description=f"Constant value at offset {offset}",
                    possible_values=unique_values,
                    is_constant=True,
                    confidence=1.0,
                )
                structure.add_field(field)
            elif len(unique_values) <= 10:
                # 枚举字段
                field = ProtocolField(
                    name=f"enum_{offset}",
                    offset=offset,
                    length=1,
                    field_type="uint8",
                    description=f"Enumeration field at offset {offset}",
                    possible_values=unique_values,
                    is_constant=False,
                    confidence=0.8,
                )
                structure.add_field(field)

        # 分析多字节字段
        self._analyze_multibyte_fields(structure)

    def _analyze_multibyte_fields(self, structure: ProtocolStructure) -> None:
        """分析多字节字段"""
        # 检查常见的多字节字段位置
        for offset in range(0, min(len(msg.data) for msg in self.messages) - 1, 2):
            # 检查是否为16位字段
            if self._check_uint16_field(offset):
                field = ProtocolField(
                    name=f"uint16_{offset}",
                    offset=offset,
                    length=2,
                    field_type="uint16",
                    description=f"16-bit integer at offset {offset}",
                    confidence=0.7,
                )
                structure.add_field(field)

        for offset in range(0, min(len(msg.data) for msg in self.messages) - 3, 4):
            # 检查是否为32位字段
            if self._check_uint32_field(offset):
                field = ProtocolField(
                    name=f"uint32_{offset}",
                    offset=offset,
                    length=4,
                    field_type="uint32",
                    description=f"32-bit integer at offset {offset}",
                    confidence=0.7,
                )
                structure.add_field(field)

    def _check_uint16_field(self, offset: int) -> bool:
        """检查是否为16位字段"""
        values = []
        for msg in self.messages:
            if len(msg.data) >= offset + 2:
                value = struct.unpack("!H", msg.data[offset : offset + 2])[0]
                values.append(value)

        if not values:
            return False

        # 检查值的合理性
        max_val = max(values)
        min_val = min(values)

        # 如果值的范围合理，可能是整数字段
        return max_val > min_val and max_val < 65536

    def _check_uint32_field(self, offset: int) -> bool:
        """检查是否为32位字段"""
        values = []
        for msg in self.messages:
            if len(msg.data) >= offset + 4:
                value = struct.unpack("!I", msg.data[offset : offset + 4])[0]
                values.append(value)

        if not values:
            return False

        max_val = max(values)
        min_val = min(values)

        return max_val > min_val and max_val < 4294967296

    def _analyze_text_patterns(self, structure: ProtocolStructure) -> None:
        """分析文本模式"""
        # 查找常见的文本模式
        patterns = {
            "http_request": rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS)\s",
            "http_response": rb"^HTTP/\d\.\d\s\d{3}",
            "json": rb"^\s*[\{\[]",
            "xml": rb"^\s*<\?xml",
            "key_value": rb"\w+\s*[=:]\s*\w+",
        }

        for pattern_name, pattern in patterns.items():
            matches = 0
            for message in self.messages:
                try:
                    if re.search(pattern, message.data):
                        matches += 1
                except Exception:
                    continue

            if matches / len(self.messages) > 0.7:
                field = ProtocolField(
                    name=f"text_pattern_{pattern_name}",
                    offset=0,
                    length=-1,  # 可变长度
                    field_type="string",
                    description=f"Text pattern: {pattern_name}",
                    confidence=0.8,
                )
                structure.add_field(field)

    def _calculate_confidence(self, structure: ProtocolStructure) -> float:
        """计算协议结构的置信度"""
        confidence_factors = []

        # 样本数量因子
        sample_factor = min(len(self.messages) / 50.0, 1.0)
        confidence_factors.append(sample_factor)

        # 字段识别因子
        if structure.fields:
            field_factor = sum(f.confidence for f in structure.fields) / len(structure.fields)
            confidence_factors.append(field_factor)

        # 模式识别因子
        if structure.message_pattern != MessagePattern.UNKNOWN:
            confidence_factors.append(0.8)

        # 特征识别因子
        if structure.magic_bytes or structure.delimiters:
            confidence_factors.append(0.9)

        return statistics.mean(confidence_factors) if confidence_factors else 0.0


class CustomProtocolDiscovery:
    """自定义协议发现主类"""

    def __init__(self, min_samples: int = 10, max_protocols: int = 100) -> None:
        self.min_samples = min_samples
        self.max_protocols = max_protocols

        # 协议分析器管理
        self.analyzers: Dict[str, ProtocolAnalyzer] = {}
        self.discovered_protocols: List[ProtocolStructure] = []

        # 统计信息
        self.stats = {
            "total_sessions": 0,
            "analyzed_sessions": 0,
            "discovered_protocols": 0,
            "total_messages": 0,
        }

        # 线程安全
        self.lock = threading.RLock()

        logger.info("自定义协议发现引擎初始化完成")

    def add_session_data(
        self, session_id: str, data: bytes, direction: str, timestamp: float = None
    ):
        """添加会话数据"""
        if timestamp is None:
            timestamp = time.time()

        with self.lock:
            # 获取或创建分析器
            if session_id not in self.analyzers:
                if len(self.analyzers) >= self.max_protocols:
                    # 移除最旧的分析器
                    oldest_session = min(
                        self.analyzers.keys(), key=lambda k: len(self.analyzers[k].messages)
                    )
                    self._finalize_analyzer(oldest_session)

                self.analyzers[session_id] = ProtocolAnalyzer(self.min_samples)
                self.stats["total_sessions"] += 1

            # 添加消息
            message = ProtocolMessage(data=data, timestamp=timestamp, direction=direction)

            self.analyzers[session_id].add_message(message)
            self.stats["total_messages"] += 1

            # 检查是否可以进行分析
            if len(self.analyzers[session_id].messages) >= self.min_samples:
                self._try_analyze_session(session_id)

    def _try_analyze_session(self, session_id: str) -> None:
        """尝试分析会话"""
        analyzer = self.analyzers.get(session_id)
        if not analyzer:
            return

        try:
            structure = analyzer.analyze()
            if structure and structure.confidence > 0.5:
                self.discovered_protocols.append(structure)
                self.stats["discovered_protocols"] += 1
                self.stats["analyzed_sessions"] += 1

                logger.info(
                    f"发现新协议: {structure.protocol_name}, 置信度: {structure.confidence:.2f}"
                )

                # 移除已分析的会话
                self._finalize_analyzer(session_id)
        except Exception as e:
            logger.error(f"协议分析失败: {e}")

    def _finalize_analyzer(self, session_id: str) -> None:
        """完成分析器"""
        if session_id in self.analyzers:
            del self.analyzers[session_id]

    def get_discovered_protocols(self) -> List[ProtocolStructure]:
        """获取已发现的协议"""
        with self.lock:
            return self.discovered_protocols.copy()

    def get_protocol_by_confidence(self, min_confidence: float = 0.7) -> List[ProtocolStructure]:
        """按置信度获取协议"""
        with self.lock:
            return [p for p in self.discovered_protocols if p.confidence >= min_confidence]

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        with self.lock:
            stats = self.stats.copy()
            stats["active_analyzers"] = len(self.analyzers)
            return stats

    def force_analyze_all(self) -> None:
        """强制分析所有会话"""
        with self.lock:
            session_ids = list(self.analyzers.keys())
            for session_id in session_ids:
                self._try_analyze_session(session_id)

    def export_protocols(self) -> Dict[str, Any]:
        """导出发现的协议"""
        with self.lock:
            return {
                "discovered_protocols": [p.to_dict() for p in self.discovered_protocols],
                "stats": self.get_stats(),
                "export_time": time.time(),
            }

    def cleanup_low_confidence_protocols(self, min_confidence: float = 0.3) -> None:
        """清理低置信度协议"""
        with self.lock:
            before_count = len(self.discovered_protocols)
            self.discovered_protocols = [
                p for p in self.discovered_protocols if p.confidence >= min_confidence
            ]
            after_count = len(self.discovered_protocols)

            if before_count > after_count:
                logger.info(f"清理了{before_count - after_count}个低置信度协议")


if __name__ == "__main__":
    # 简单测试
    discovery = CustomProtocolDiscovery(min_samples=5)

    # 模拟一些自定义协议数据
    test_data = [
        b"\x12\x34\x00\x08hello123",  # 二进制协议模拟
        b"\x12\x34\x00\x06world!",
        b"\x12\x34\x00\x04test",
        b"\x12\x34\x00\x07example",
        b"\x12\x34\x00\x05abcde",
    ]

    # 添加测试数据
    for i, data in enumerate(test_data):
        discovery.add_session_data("test_session", data, "client_to_server", time.time() + i)

    # 强制分析
    discovery.force_analyze_all()

    # 查看结果
    protocols = discovery.get_discovered_protocols()
    print(f"发现了{len(protocols)}个协议")

    for protocol in protocols:
        print(f"\n协议: {protocol.protocol_name}")
        print(f"类型: {protocol.protocol_type.name}")
        print(f"模式: {protocol.message_pattern.name}")
        print(f"置信度: {protocol.confidence:.2f}")
        print(f"字段数: {len(protocol.fields)}")
        if protocol.magic_bytes:
            print(f"魔数字节: {protocol.magic_bytes.hex()}")

    print(f"\n统计信息: {discovery.get_stats()}")
