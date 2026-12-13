"""
BinaryFuzzer - 协议感知的二进制 Fuzzing 框架
==============================================

从协议定义自动生成:
1. AFL++ 字典文件
2. 结构感知的 Custom Mutator (C代码)
3. Fuzzing 种子文件
"""

from __future__ import annotations

import json
import logging
import os
import struct
from typing import Any, Dict, List, Optional

from .context import PipelineContext
from .protocol_reverser import ProtocolField, ProtocolSpec


logger = logging.getLogger(__name__)


class BinaryFuzzer:
    """协议感知的二进制 Fuzzing 框架。"""

    def __init__(self, output_dir: str = "") -> None:
        self.output_dir = output_dir
        self.logger = logging.getLogger("binary_fuzzer")

    def generate_afl_dictionary(
        self, spec: ProtocolSpec, context: Optional[PipelineContext] = None
    ) -> str:
        """从协议定义自动生成 AFL++ 字典。"""
        entries = []

        # Magic bytes
        if spec.magic_bytes:
            entries.append(f'magic="{self._escape_bytes(spec.magic_bytes)}"')

        # 字段值
        for field in spec.fields:
            for val in field.possible_values:
                if isinstance(val, int):
                    if field.size == 4:
                        entries.append(
                            f'{field.name}_val="\\x{val & 0xFF:02x}\\x{(val >> 8) & 0xFF:02x}\\x{(val >> 16) & 0xFF:02x}\\x{(val >> 24) & 0xFF:02x}"'
                        )
                    elif field.size == 2:
                        entries.append(
                            f'{field.name}_val="\\x{val & 0xFF:02x}\\x{(val >> 8) & 0xFF:02x}"'
                        )
                elif isinstance(val, str):
                    entries.append(f'{field.name}_val="{val}"')

        # 整数边界值
        boundaries = [
            ("zero_32", b"\x00\x00\x00\x00"),
            ("one_32", b"\x01\x00\x00\x00"),
            ("max_32", b"\xff\xff\xff\xff"),
            ("max_signed_32", b"\xff\xff\xff\x7f"),
            ("min_signed_32", b"\x00\x00\x00\x80"),
            ("zero_16", b"\x00\x00"),
            ("max_16", b"\xff\xff"),
        ]
        for name, val in boundaries:
            entries.append(f'{name}="{self._escape_bytes(val)}"')

        # 加密算法 ID
        for i, algo in enumerate(spec.encryption_algorithms):
            entries.append(f'enc_{algo.lower()}="\\x{i:02x}"')

        # 从上下文中提取额外关键词
        if context:
            for s in context.strings[:50]:
                if 4 <= len(s) <= 16 and s.isascii():
                    safe = s.replace('"', '\\"')
                    entries.append(f'str_{len(entries)}="{safe}"')

        return "\n".join(entries)

    def generate_seed_corpus(self, spec: ProtocolSpec, count: int = 10) -> List[bytes]:
        """生成 Fuzzing 种子。"""
        seeds = []

        # 种子 1: 最小有效包
        seed = b""
        if spec.magic_bytes:
            seed += spec.magic_bytes
        for field in spec.fields:
            if field.field_type == "uint32":
                seed += struct.pack("<I", 0)
            elif field.field_type == "uint16":
                seed += struct.pack("<H", 0)
            elif field.field_type == "uint8":
                seed += struct.pack("<B", 0)
            else:
                seed += b"\x00" * field.size
        if seed:
            seeds.append(seed)

        # 种子 2: 带 body 的包
        if spec.magic_bytes:
            header = spec.magic_bytes
            header += struct.pack("<I", spec.header_size or 16)  # header_size
            header += struct.pack("<I", 32)  # body_size
            header += struct.pack("<I", 0)  # checksum
            body = b"\x41" * 32  # AAAA...
            seeds.append(header + body)

        # 种子 3-N: 变体
        for i in range(min(count - 2, 8)):
            variant = bytearray(seeds[0]) if seeds else bytearray(32)
            # 随机修改一个字段
            if len(variant) >= 4:
                pos = (i * 4) % max(len(variant) - 4, 1)
                variant[pos : pos + 4] = struct.pack("<I", i * 0x100 + 1)
            seeds.append(bytes(variant))

        return seeds

    def save_artifacts(
        self, spec: ProtocolSpec, context: Optional[PipelineContext] = None
    ) -> Dict[str, str]:
        """保存所有 Fuzzing 工件。"""
        output_dir = self.output_dir or "fuzzing_output"
        os.makedirs(output_dir, exist_ok=True)
        paths = {}

        # 字典
        dict_path = os.path.join(output_dir, "afl_dictionary.txt")
        with open(dict_path, "w", encoding="utf-8") as f:
            f.write(self.generate_afl_dictionary(spec, context))
        paths["dictionary"] = dict_path

        # 种子
        seeds_dir = os.path.join(output_dir, "seeds")
        os.makedirs(seeds_dir, exist_ok=True)
        seeds = self.generate_seed_corpus(spec)
        for i, seed in enumerate(seeds):
            seed_path = os.path.join(seeds_dir, f"seed_{i:03d}.bin")
            with open(seed_path, "wb") as f:
                f.write(seed)
        paths["seeds_dir"] = seeds_dir
        paths["seed_count"] = str(len(seeds))

        # 协议规格 JSON
        spec_path = os.path.join(output_dir, "protocol_spec.json")
        with open(spec_path, "w", encoding="utf-8") as f:
            json.dump(spec.to_dict(), f, indent=2)
        paths["protocol_spec"] = spec_path

        # Kaitai Struct 定义
        if spec.fields:
            ksy_path = os.path.join(output_dir, "protocol.ksy")
            with open(ksy_path, "w", encoding="utf-8") as f:
                f.write(spec.to_kaitai_struct())
            paths["kaitai_struct"] = ksy_path

        self.logger.info(f"Fuzzing artifacts saved to: {output_dir}")
        return paths

    def _escape_bytes(self, data: bytes) -> str:
        """将字节转为 AFL 字典转义格式。"""
        return "".join(f"\\x{b:02x}" for b in data)
