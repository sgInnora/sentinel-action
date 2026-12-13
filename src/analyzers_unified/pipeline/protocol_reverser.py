"""
ProtocolReverser - 未知协议主动逆向引擎
=========================================

从二进制中主动还原未知协议格式。分析 pack/unpack 函数的参数结构，
提取 magic bytes、TLV 格式、字段定义，生成协议规格文档。
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .context import FunctionInfo, PipelineContext, ProtocolInfo


logger = logging.getLogger(__name__)

try:
    from src.analyzers_unified.adapters.radare2.pool import get_pooled_r2

    HAS_R2PIPE = True
except ImportError:
    get_pooled_r2 = None
    HAS_R2PIPE = False


@dataclass
class ProtocolField:
    """协议字段定义。"""

    name: str
    offset: int
    size: int
    field_type: str = "bytes"  # uint32, uint16, bytes, string, varint
    description: str = ""
    possible_values: List[Any] = field(default_factory=list)


@dataclass
class ProtocolSpec:
    """协议规格。"""

    name: str = ""
    magic_bytes: bytes = b""
    header_size: int = 0
    fields: List[ProtocolField] = field(default_factory=list)
    encryption_algorithms: List[str] = field(default_factory=list)
    compression_algorithms: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "magic_bytes": self.magic_bytes.hex() if self.magic_bytes else "",
            "header_size": self.header_size,
            "fields": [
                {
                    "name": f.name,
                    "offset": f.offset,
                    "size": f.size,
                    "type": f.field_type,
                    "description": f.description,
                }
                for f in self.fields
            ],
            "encryption": self.encryption_algorithms,
            "compression": self.compression_algorithms,
        }

    def to_kaitai_struct(self) -> str:
        """生成 Kaitai Struct 格式定义（.ksy）。"""
        lines = [
            "meta:",
            f"  id: {self.name.lower().replace(' ', '_')}",
            "  endian: le",
            "seq:",
        ]
        for f in self.fields:
            type_map = {
                "uint32": "u4",
                "uint16": "u2",
                "uint8": "u1",
                "int32": "s4",
                "int16": "s2",
            }
            ksy_type = type_map.get(f.field_type, f"bytes({f.size})")
            lines.append(f"  - id: {f.name}")
            lines.append(f"    type: {ksy_type}")
            if f.description:
                lines.append(f"    doc: {f.description}")
        return "\n".join(lines)


# 常见协议结构模式
STRUCT_PATTERNS = {
    "header_size": re.compile(r"(?:header[_\s]?size|hdr[_\s]?len|head[_\s]?length)", re.IGNORECASE),
    "body_size": re.compile(
        r"(?:body[_\s]?size|data[_\s]?len|payload[_\s]?length|content[_\s]?length)", re.IGNORECASE
    ),
    "magic": re.compile(r"(?:magic|signature|sync[_\s]?word)", re.IGNORECASE),
    "checksum": re.compile(r"(?:checksum|crc|hash|digest)", re.IGNORECASE),
    "version": re.compile(r"(?:version|ver|proto[_\s]?ver)", re.IGNORECASE),
    "encrypt_algo": re.compile(
        r"(?:encrypt[_\s]?algo|cipher[_\s]?type|enc[_\s]?method)", re.IGNORECASE
    ),
    "compress_algo": re.compile(
        r"(?:compress[_\s]?algo|comp[_\s]?type|zip[_\s]?method)", re.IGNORECASE
    ),
}


class ProtocolReverser:
    """主动式协议逆向引擎。"""

    def __init__(self) -> None:
        self.logger = logging.getLogger("protocol_reverser")

    async def reverse_protocol(self, context: PipelineContext) -> List[ProtocolSpec]:
        """从分析上下文中逆向协议。"""
        specs = []

        # 方法 1: 从字符串推断
        string_spec = self._infer_from_strings(context)
        if string_spec:
            specs.append(string_spec)

        # 方法 2: 从 pack/unpack 函数分析
        if HAS_R2PIPE and context.binary_files:
            for binary_path in context.binary_files:
                func_spec = await self._analyze_pack_functions(binary_path, context)
                if func_spec:
                    specs.append(func_spec)

        # 方法 3: 从常量推断字段
        const_spec = self._infer_from_constants(context)
        if const_spec:
            specs.append(const_spec)

        self.logger.info(f"Reversed {len(specs)} protocol specs")
        return specs

    def _infer_from_strings(self, context: PipelineContext) -> Optional[ProtocolSpec]:
        """从字符串中推断协议结构。"""
        spec = ProtocolSpec(name="inferred_protocol")

        for s in context.strings:
            for field_name, pattern in STRUCT_PATTERNS.items():
                if pattern.search(s):
                    spec.evidence.append(f"String match '{field_name}': {s[:80]}")

        # 检测加密算法
        enc_keywords = {"AES", "DES", "RSA", "ECDH", "SM4", "ChaCha", "AES-GCM"}
        for s in context.strings:
            for kw in enc_keywords:
                if kw.lower() in s.lower():
                    if kw not in spec.encryption_algorithms:
                        spec.encryption_algorithms.append(kw)

        # 检测压缩算法
        comp_keywords = {"zlib", "zstd", "lz4", "deflate", "gzip", "brotli"}
        for s in context.strings:
            for kw in comp_keywords:
                if kw.lower() in s.lower():
                    if kw not in spec.compression_algorithms:
                        spec.compression_algorithms.append(kw)

        if spec.evidence or spec.encryption_algorithms:
            return spec
        return None

    async def _analyze_pack_functions(
        self, binary_path: str, context: PipelineContext
    ) -> Optional[ProtocolSpec]:
        """分析 pack/unpack 函数提取协议结构。"""
        pack_funcs = [
            f
            for f in context.functions
            if any(kw in f.name.lower() for kw in ("pack", "encode", "serialize", "marshal"))
        ]

        if not pack_funcs:
            return None

        spec = ProtocolSpec(name="binary_protocol")

        try:
            with get_pooled_r2(binary_path) as r2:
                for func in pack_funcs[:5]:
                    # 分析函数反汇编
                    disasm = r2.cmd(f"pdf @ {func.address}")
                    if disasm:
                        fields = self._extract_fields_from_disasm(disasm, func.name)
                        for f in fields:
                            if f.name not in {ef.name for ef in spec.fields}:
                                spec.fields.append(f)
                        spec.evidence.append(f"Analyzed function: {func.name}")
        except Exception as e:
            self.logger.error(f"r2 analysis failed: {e}")

        if spec.fields:
            return spec
        return None

    def _extract_fields_from_disasm(self, disasm: str, func_name: str) -> List[ProtocolField]:
        """从反汇编中提取协议字段。"""
        fields = []

        # 模式: str [addr], "field_name" → 字符串引用表示调试信息
        str_refs = re.findall(r"str\.([\w.]+)", disasm)
        for ref in str_refs:
            for field_name, pattern in STRUCT_PATTERNS.items():
                if pattern.search(ref):
                    fields.append(
                        ProtocolField(
                            name=field_name,
                            offset=len(fields) * 4,
                            size=4,
                            field_type="uint32",
                            description=f"Inferred from string ref: {ref}",
                        )
                    )

        # 模式: 常量赋值 (mov reg, 0xNNNN) 可能是 magic bytes
        magic_matches = re.findall(r"mov\s+\w+,\s+(0x[0-9a-fA-F]+)", disasm)
        for magic in magic_matches:
            val = int(magic, 16)
            if 0x1000 <= val <= 0xFFFFFFFF and val not in (0xFFFFFFFF,):
                try:
                    magic_bytes = val.to_bytes(4, "little")
                    if not any(f.name == "magic" for f in fields):
                        fields.insert(
                            0,
                            ProtocolField(
                                name="magic",
                                offset=0,
                                size=4,
                                field_type="uint32",
                                description=f"Magic bytes: {magic}",
                                possible_values=[magic],
                            ),
                        )
                except OverflowError:
                    pass

        return fields

    def _infer_from_constants(self, context: PipelineContext) -> Optional[ProtocolSpec]:
        """从函数标签和常量推断。"""
        protocol_funcs = [f for f in context.functions if "protocol" in f.tags]
        if not protocol_funcs:
            return None

        spec = ProtocolSpec(name="function_inferred_protocol")

        # 基于函数名推断字段
        for func in protocol_funcs:
            name_lower = func.name.lower()
            if "header" in name_lower:
                spec.evidence.append(f"Header function: {func.name}")
            if "body" in name_lower or "payload" in name_lower:
                spec.evidence.append(f"Body function: {func.name}")
            if "checksum" in name_lower or "crc" in name_lower:
                spec.evidence.append(f"Checksum function: {func.name}")

        if spec.evidence:
            return spec
        return None
