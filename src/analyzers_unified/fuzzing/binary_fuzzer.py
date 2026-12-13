"""
二进制协议模糊测试框架
======================

提供自定义二进制协议的自动化模糊测试能力。

功能:
- 二进制协议解析
- 协议字段变异
- 响应异常检测
- 协议逆向辅助
"""

import hashlib
import logging
import random
import struct
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


class ProtocolType(Enum):
    """协议类型"""

    RAW = "raw"
    LENGTH_PREFIXED = "length_prefixed"
    DELIMITER = "delimiter"
    FIXED_STRUCTURE = "fixed_structure"
    CUSTOM = "custom"


class FieldType(Enum):
    """字段类型"""

    UINT8 = "uint8"
    UINT16 = "uint16"
    UINT32 = "uint32"
    UINT64 = "uint64"
    INT8 = "int8"
    INT16 = "int16"
    INT32 = "int32"
    INT64 = "int64"
    FLOAT = "float"
    DOUBLE = "double"
    STRING = "string"
    BYTES = "bytes"
    RAW = "raw"


@dataclass
class ProtocolField:
    """协议字段定义"""

    name: str
    field_type: FieldType
    offset: int
    size: int
    endian: str = "little"  # little/big
    is_variable: bool = False
    depends_on: Optional[str] = None


@dataclass
class ProtocolTemplate:
    """协议模板"""

    name: str
    protocol_type: ProtocolType
    fields: List[ProtocolField]
    delimiter: Optional[bytes] = None
    length_field: Optional[str] = None


@dataclass
class FuzzMutation:
    """变异操作"""

    field_name: str
    mutation_type: str
    original_value: Any
    fuzzed_value: Any


class BinaryProtocolFuzzer:
    """
    二进制协议模糊测试器

    支持多种二进制协议格式的变异测试。
    """

    # 变异策略
    MUTATION_STRATEGIES = [
        "random_byte",
        "bit_flip",
        "boundary_value",
        "integer_overflow",
        "string_overflow",
        "null_byte",
        "duplicate",
        "remove_field",
        "swap_fields",
        "random_value",
    ]

    def __init__(self, template: ProtocolTemplate, target_host: str, target_port: int) -> None:
        self.template = template
        self.target_host = target_host
        self.target_port = target_port
        self.results: List[Dict] = []

    def fuzz(self, iterations: int = 1000, callback: Optional[Callable] = None) -> List[Dict]:
        """
        执行模糊测试

        Args:
            iterations: 迭代次数
            callback: 每个请求的回调函数

        Returns:
            结果列表
        """
        for i in range(iterations):
            # 生成变异
            mutations = self._generate_mutations()

            # 构建数据包
            packet = self._build_packet(mutations)

            # 发送并收集结果
            result = self._send_and_analyze(packet, mutations)
            self.results.append(result)

            if callback:
                callback(result)

            if result.get("is_crash"):
                logger.info(f"Crash detected at iteration {i}")

        return self.results

    def _generate_mutations(self) -> List[FuzzMutation]:
        """生成随机变异"""
        mutations = []
        num_mutations = random.randint(1, 3)

        for _ in range(num_mutations):
            field = random.choice(self.template.fields)
            strategy = random.choice(self.MUTATION_STRATEGIES)

            mutation = FuzzMutation(
                field_name=field.name,
                mutation_type=strategy,
                original_value=None,
                fuzzed_value=self._mutate_value(field, strategy),
            )
            mutations.append(mutation)

        return mutations

    def _mutate_value(self, field: ProtocolField, strategy: str) -> Any:
        """根据字段类型和策略生成变异值"""
        if field.field_type in [FieldType.UINT8, FieldType.UINT16, FieldType.UINT32]:
            if strategy == "random_byte":
                return random.randint(0, 255)
            if strategy == "boundary_value":
                return random.choice([0, 1, 127, 128, 255])
            if strategy == "integer_overflow":
                return random.choice([0xFFFFFFFF, 0xFFFF, 256])

        elif field.field_type == FieldType.STRING:
            if strategy == "string_overflow":
                return "A" * random.randint(100, 1000)
            if strategy == "null_byte":
                return "A\x00B"
            if strategy == "random_value":
                return "".join(random.choices(string.ascii_letters, k=random.randint(1, 100)))

        elif field.field_type == FieldType.BYTES:
            if strategy == "random_byte":
                return bytes([random.randint(0, 255) for _ in range(field.size)])
            if strategy == "bit_flip":
                data = b"\x00" * field.size
                flip_pos = random.randint(0, len(data) - 1)
                return data[:flip_pos] + bytes([random.randint(1, 255)]) + data[flip_pos + 1 :]

        return None

    def _build_packet(self, mutations: List[FuzzMutation]) -> bytes:
        """构建数据包"""
        packet = bytearray()

        # 简化实现：基于字段顺序构建
        for field in self.template.fields:
            # 查找该字段的变异
            mutation = next((m for m in mutations if m.field_name == field.name), None)

            if mutation and mutation.fuzzed_value is not None:
                value = mutation.fuzzed_value
            else:
                value = self._get_default_value(field)

            # 序列化值
            packet.extend(self._serialize_value(value, field.field_type, field.endian))

        return bytes(packet)

    def _get_default_value(self, field: ProtocolField) -> Any:
        """获取字段默认值"""
        if field.field_type == FieldType.UINT8:
            return 0
        if field.field_type == FieldType.UINT16:
            return 0
        if field.field_type == FieldType.UINT32:
            return 0
        if field.field_type == FieldType.STRING:
            return ""
        if field.field_type == FieldType.BYTES:
            return b"\x00" * field.size
        return None

    def _serialize_value(self, value: Any, field_type: FieldType, endian: str) -> bytes:
        """序列化值到字节"""
        prefix = "<" if endian == "little" else ">"

        if field_type == FieldType.UINT8:
            return struct.pack("B", value)
        if field_type == FieldType.UINT16:
            return struct.pack(f"{prefix}H", value)
        if field_type == FieldType.UINT32:
            return struct.pack(f"{prefix}I", value)
        if field_type == FieldType.UINT64:
            return struct.pack(f"{prefix}Q", value)
        if field_type == FieldType.STRING:
            return value.encode("utf-8") + b"\x00"
        if field_type == FieldType.BYTES:
            return value

        return b""

    def _send_and_analyze(self, packet: bytes, mutations: List[FuzzMutation]) -> Dict:
        """发送并分析响应"""
        # 简化实现
        result = {
            "packet": packet.hex(),
            "mutations": [(m.field_name, m.mutation_type) for m in mutations],
            "is_crash": False,
            "response": None,
        }

        # 实际应该使用socket发送
        # try:
        #     sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        #     sock.connect((self.target_host, self.target_port))
        #     sock.send(packet)
        #     response = sock.recv(4096)
        #     # 分析响应...
        # except Exception as e:
        #     result["is_crash"] = True
        #     result["error"] = str(e)

        return result


class ProtocolReverser:
    """
    协议逆向辅助工具

    通过流量分析帮助逆向未知协议。
    """

    def __init__(self) -> None:
        self.samples: List[bytes] = []

    def add_sample(self, data: bytes) -> None:
        """添加样本"""
        self.samples.append(data)

    def analyze(self) -> Dict[str, Any]:
        """
        分析样本，尝试推断协议结构

        Returns:
            协议分析结果
        """
        if not self.samples:
            return {"error": "No samples"}

        results = {
            "sample_count": len(self.samples),
            "min_length": min(len(s) for s in self.samples),
            "max_length": max(len(s) for s in self.samples),
            "common_prefix": self._find_common_prefix(),
            "common_suffix": self._find_common_suffix(),
            "length_pattern": self._analyze_length_pattern(),
            "delimiter_candidates": self._find_delimiters(),
            "integer_candidates": self._find_integers(),
        }

        return results

    def _find_common_prefix(self) -> bytes:
        """查找公共前缀"""
        if not self.samples:
            return b""

        prefix = self.samples[0]
        for sample in self.samples[1:]:
            while prefix and not sample.startswith(prefix):
                prefix = prefix[:-1]
            if not prefix:
                break

        return prefix

    def _find_common_suffix(self) -> bytes:
        """查找公共后缀"""
        if not self.samples:
            return b""

        suffix = self.samples[0]
        for sample in self.samples[1:]:
            while suffix and not sample.endswith(suffix):
                suffix = suffix[1:]
            if not suffix:
                break

        return suffix

    def _analyze_length_pattern(self) -> Optional[Dict]:
        """分析长度字段模式"""
        # 检查是否有固定位置的长度字段
        return None

    def _find_delimiters(self) -> List[bytes]:
        """查找可能的分隔符"""
        delimiter_counts: Dict[bytes, int] = {}

        for sample in self.samples:
            for i in range(len(sample)):
                byte = sample[i : i + 1]
                # 常见分隔符
                if byte in [b"\x00", b"\x01", b"\x02", b"\n", b"\r", b",", b";", b":", b"|"]:
                    delimiter_counts[byte] = delimiter_counts.get(byte, 0) + 1

        # 返回出现次数最多的
        sorted_delims = sorted(delimiter_counts.items(), key=lambda x: x[1], reverse=True)
        return [d[0] for d in sorted_delims[:5]]

    def _find_integers(self) -> List[Dict]:
        """查找可能的整数字段"""
        candidates = []

        # 简化实现：检查固定偏移位置的4字节值
        if len(self.samples[0]) >= 4:
            for offset in [0, 4, 8]:
                values = []
                for sample in self.samples:
                    if len(sample) > offset + 4:
                        try:
                            val = struct.unpack("<I", sample[offset : offset + 4])[0]
                            values.append(val)
                        except Exception:
                            pass

                if values and len(values) == len(self.samples):
                    candidates.append(
                        {
                            "offset": offset,
                            "values": values[:10],  # 前10个值
                            "likely_length": all(0 <= v <= 0xFFFF for v in values),
                        }
                    )

        return candidates


# 便捷函数
def create_tcp_fuzzer(
    protocol_def: Dict, target_host: str, target_port: int
) -> BinaryProtocolFuzzer:
    """
    创建TCP协议模糊测试器
    """
    fields = []
    for name, spec in protocol_def.get("fields", {}).items():
        fields.append(
            ProtocolField(
                name=name,
                field_type=FieldType(spec.get("type", "uint32")),
                offset=spec.get("offset", 0),
                size=spec.get("size", 4),
                endian=spec.get("endian", "little"),
            )
        )

    template = ProtocolTemplate(
        name=protocol_def.get("name", "custom"),
        protocol_type=ProtocolType(protocol_def.get("type", "raw")),
        fields=fields,
    )

    return BinaryProtocolFuzzer(template, target_host, target_port)


__all__ = [
    "BinaryProtocolFuzzer",
    "ProtocolReverser",
    "ProtocolType",
    "FieldType",
    "ProtocolField",
    "ProtocolTemplate",
    "create_tcp_fuzzer",
]
