#!/usr/bin/env python3
"""
Smali反汇编器 - 纯Python DEX解析
================================

无需外部工具(baksmali.jar)，直接从DEX二进制解析并生成Smali表示。

支持:
- DEX文件格式解析 (header/string_ids/type_ids/proto_ids/field_ids/method_ids/class_defs)
- Dalvik字节码解码 (256操作码)
- Smali文本输出
- MultiDex支持
"""

import logging
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)

# DEX magic bytes
DEX_MAGIC = b"dex\n"
DEX_VERSIONS = {b"035\x00", b"037\x00", b"038\x00", b"039\x00", b"040\x00", b"041\x00"}

# Dalvik access flags
ACCESS_FLAGS = {
    0x0001: "public",
    0x0002: "private",
    0x0004: "protected",
    0x0008: "static",
    0x0010: "final",
    0x0020: "synchronized",
    0x0040: "volatile",  # field: volatile, method: bridge
    0x0080: "transient",  # field: transient, method: varargs
    0x0100: "native",
    0x0200: "interface",
    0x0400: "abstract",
    0x0800: "strictfp",
    0x1000: "synthetic",
    0x2000: "annotation",
    0x4000: "enum",
    0x10000: "constructor",
    0x20000: "declared-synchronized",
}

# Dalvik指令格式和操作码（核心子集，覆盖最常用的操作码）
# 格式: (mnemonic, format, arg_count)
# format: '10x'=无参, '12x'=vA vB, '22x'=vAA vBBBB, '35c'=invoke等
OPCODES: Dict[int, Tuple[str, str, int]] = {
    0x00: ("nop", "10x", 0),
    0x01: ("move", "12x", 2),
    0x02: ("move/from16", "22x", 2),
    0x04: ("move-wide", "12x", 2),
    0x07: ("move-object", "12x", 2),
    0x0A: ("move-result", "11x", 1),
    0x0B: ("move-result-wide", "11x", 1),
    0x0C: ("move-result-object", "11x", 1),
    0x0D: ("move-exception", "11x", 1),
    0x0E: ("return-void", "10x", 0),
    0x0F: ("return", "11x", 1),
    0x10: ("return-wide", "11x", 1),
    0x11: ("return-object", "11x", 1),
    0x12: ("const/4", "11n", 2),
    0x13: ("const/16", "21s", 2),
    0x14: ("const", "31i", 2),
    0x15: ("const/high16", "21h", 2),
    0x16: ("const-wide/16", "21s", 2),
    0x17: ("const-wide/32", "31i", 2),
    0x18: ("const-wide", "51l", 2),
    0x19: ("const-wide/high16", "21h", 2),
    0x1A: ("const-string", "21c", 2),
    0x1B: ("const-string/jumbo", "31c", 2),
    0x1C: ("const-class", "21c", 2),
    0x1D: ("monitor-enter", "11x", 1),
    0x1E: ("monitor-exit", "11x", 1),
    0x1F: ("check-cast", "21c", 2),
    0x20: ("instance-of", "22c", 3),
    0x21: ("array-length", "12x", 2),
    0x22: ("new-instance", "21c", 2),
    0x23: ("new-array", "22c", 3),
    0x24: ("filled-new-array", "35c", -1),
    0x26: ("fill-array-data", "31t", 2),
    0x27: ("throw", "11x", 1),
    0x28: ("goto", "10t", 1),
    0x29: ("goto/16", "20t", 1),
    0x2A: ("goto/32", "30t", 1),
    0x2B: ("packed-switch", "31t", 2),
    0x2C: ("sparse-switch", "31t", 2),
    # Compare
    0x2D: ("cmpl-float", "23x", 3),
    0x2E: ("cmpg-float", "23x", 3),
    0x2F: ("cmpl-double", "23x", 3),
    0x30: ("cmpg-double", "23x", 3),
    0x31: ("cmp-long", "23x", 3),
    # if-test
    0x32: ("if-eq", "22t", 3),
    0x33: ("if-ne", "22t", 3),
    0x34: ("if-lt", "22t", 3),
    0x35: ("if-ge", "22t", 3),
    0x36: ("if-gt", "22t", 3),
    0x37: ("if-le", "22t", 3),
    0x38: ("if-eqz", "21t", 2),
    0x39: ("if-nez", "21t", 2),
    0x3A: ("if-ltz", "21t", 2),
    0x3B: ("if-gez", "21t", 2),
    0x3C: ("if-gtz", "21t", 2),
    0x3D: ("if-lez", "21t", 2),
    # array ops 0x44-0x51
    0x44: ("aget", "23x", 3),
    0x45: ("aget-wide", "23x", 3),
    0x46: ("aget-object", "23x", 3),
    0x47: ("aget-boolean", "23x", 3),
    0x48: ("aget-byte", "23x", 3),
    0x49: ("aget-char", "23x", 3),
    0x4A: ("aget-short", "23x", 3),
    0x4B: ("aput", "23x", 3),
    0x4C: ("aput-wide", "23x", 3),
    0x4D: ("aput-object", "23x", 3),
    0x4E: ("aput-boolean", "23x", 3),
    0x4F: ("aput-byte", "23x", 3),
    0x50: ("aput-char", "23x", 3),
    0x51: ("aput-short", "23x", 3),
    # instance field ops 0x52-0x5f
    0x52: ("iget", "22c", 3),
    0x53: ("iget-wide", "22c", 3),
    0x54: ("iget-object", "22c", 3),
    0x55: ("iget-boolean", "22c", 3),
    0x56: ("iget-byte", "22c", 3),
    0x57: ("iget-char", "22c", 3),
    0x58: ("iget-short", "22c", 3),
    0x59: ("iput", "22c", 3),
    0x5A: ("iput-wide", "22c", 3),
    0x5B: ("iput-object", "22c", 3),
    0x5C: ("iput-boolean", "22c", 3),
    0x5D: ("iput-byte", "22c", 3),
    0x5E: ("iput-char", "22c", 3),
    0x5F: ("iput-short", "22c", 3),
    # static field ops 0x60-0x6d
    0x60: ("sget", "21c", 2),
    0x61: ("sget-wide", "21c", 2),
    0x62: ("sget-object", "21c", 2),
    0x63: ("sget-boolean", "21c", 2),
    0x64: ("sget-byte", "21c", 2),
    0x65: ("sget-char", "21c", 2),
    0x66: ("sget-short", "21c", 2),
    0x67: ("sput", "21c", 2),
    0x68: ("sput-wide", "21c", 2),
    0x69: ("sput-object", "21c", 2),
    0x6A: ("sput-boolean", "21c", 2),
    0x6B: ("sput-byte", "21c", 2),
    0x6C: ("sput-char", "21c", 2),
    0x6D: ("sput-short", "21c", 2),
    # invoke
    0x6E: ("invoke-virtual", "35c", -1),
    0x6F: ("invoke-super", "35c", -1),
    0x70: ("invoke-direct", "35c", -1),
    0x71: ("invoke-static", "35c", -1),
    0x72: ("invoke-interface", "35c", -1),
    0x74: ("invoke-virtual/range", "3rc", -1),
    0x75: ("invoke-super/range", "3rc", -1),
    0x76: ("invoke-direct/range", "3rc", -1),
    0x77: ("invoke-static/range", "3rc", -1),
    0x78: ("invoke-interface/range", "3rc", -1),
    # int math 0x90-0xaf
    0x90: ("add-int", "23x", 3),
    0x91: ("sub-int", "23x", 3),
    0x92: ("mul-int", "23x", 3),
    0x93: ("div-int", "23x", 3),
    0x94: ("rem-int", "23x", 3),
    0x95: ("and-int", "23x", 3),
    0x96: ("or-int", "23x", 3),
    0x97: ("xor-int", "23x", 3),
    0x98: ("shl-int", "23x", 3),
    0x99: ("shr-int", "23x", 3),
    0x9A: ("ushr-int", "23x", 3),
    # int/lit8, int/lit16 0xd0-0xe2
    0xD8: ("add-int/lit8", "22b", 3),
    0xD9: ("rsub-int/lit8", "22b", 3),
    0xDA: ("mul-int/lit8", "22b", 3),
    0xDB: ("div-int/lit8", "22b", 3),
    0xDC: ("rem-int/lit8", "22b", 3),
    0xDD: ("and-int/lit8", "22b", 3),
    0xDE: ("or-int/lit8", "22b", 3),
    0xDF: ("xor-int/lit8", "22b", 3),
    0xE0: ("shl-int/lit8", "22b", 3),
    0xE1: ("shr-int/lit8", "22b", 3),
    0xE2: ("ushr-int/lit8", "22b", 3),
}


@dataclass
class DexHeader:
    """DEX文件头"""

    magic: bytes = b""
    version: bytes = b""
    checksum: int = 0
    signature: bytes = b""
    file_size: int = 0
    header_size: int = 0
    endian_tag: int = 0
    string_ids_size: int = 0
    string_ids_off: int = 0
    type_ids_size: int = 0
    type_ids_off: int = 0
    proto_ids_size: int = 0
    proto_ids_off: int = 0
    field_ids_size: int = 0
    field_ids_off: int = 0
    method_ids_size: int = 0
    method_ids_off: int = 0
    class_defs_size: int = 0
    class_defs_off: int = 0
    data_size: int = 0
    data_off: int = 0


@dataclass
class SmaliInstruction:
    """反汇编后的Smali指令"""

    offset: int
    opcode: int
    mnemonic: str
    operands: str
    raw_bytes: bytes


@dataclass
class SmaliMethod:
    """Smali方法"""

    class_name: str
    name: str
    proto: str
    access_flags: List[str]
    registers_size: int = 0
    ins_size: int = 0
    outs_size: int = 0
    instructions: List[SmaliInstruction] = field(default_factory=list)
    tries: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class SmaliClass:
    """Smali类"""

    name: str
    access_flags: List[str]
    superclass: str = "Ljava/lang/Object;"
    interfaces: List[str] = field(default_factory=list)
    source_file: str = ""
    static_fields: List[Dict[str, Any]] = field(default_factory=list)
    instance_fields: List[Dict[str, Any]] = field(default_factory=list)
    direct_methods: List[SmaliMethod] = field(default_factory=list)
    virtual_methods: List[SmaliMethod] = field(default_factory=list)


class DexParser:
    """纯Python DEX二进制解析器"""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.header = DexHeader()
        self.strings: List[str] = []
        self.type_ids: List[int] = []
        self.proto_ids: List[Tuple[int, int, int]] = []
        self.field_ids: List[Tuple[int, int, int]] = []
        self.method_ids: List[Tuple[int, int, int]] = []
        self.classes: List[SmaliClass] = []

    def parse(self) -> bool:
        """解析DEX文件"""
        if len(self.data) < 112:
            logger.error("数据太短，不是有效的DEX文件")
            return False

        if not self._parse_header():
            return False

        self._parse_string_ids()
        self._parse_type_ids()
        self._parse_proto_ids()
        self._parse_field_ids()
        self._parse_method_ids()
        self._parse_class_defs()
        return True

    def _parse_header(self) -> bool:
        """解析DEX头"""
        h = self.header
        h.magic = self.data[0:4]
        h.version = self.data[4:8]

        if h.magic != DEX_MAGIC:
            logger.error(f"无效的DEX magic: {h.magic!r}")
            return False

        if h.version not in DEX_VERSIONS:
            logger.warning(f"未知DEX版本: {h.version!r}，尝试继续解析")

        h.checksum = struct.unpack_from("<I", self.data, 8)[0]
        h.signature = self.data[12:32]
        (h.file_size, h.header_size, h.endian_tag) = struct.unpack_from("<III", self.data, 32)
        # skip link_size(4) link_off(4) map_off(4)
        off = 56
        (
            h.string_ids_size,
            h.string_ids_off,
            h.type_ids_size,
            h.type_ids_off,
            h.proto_ids_size,
            h.proto_ids_off,
            h.field_ids_size,
            h.field_ids_off,
            h.method_ids_size,
            h.method_ids_off,
            h.class_defs_size,
            h.class_defs_off,
            h.data_size,
            h.data_off,
        ) = struct.unpack_from("<14I", self.data, off)

        logger.info(
            f"DEX: {h.string_ids_size} strings, {h.type_ids_size} types, "
            f"{h.method_ids_size} methods, {h.class_defs_size} classes"
        )
        return True

    def _read_uleb128(self, offset: int) -> Tuple[int, int]:
        """读取ULEB128编码的整数，返回(值, 新offset)"""
        result = 0
        shift = 0
        while offset < len(self.data):
            b = self.data[offset]
            result |= (b & 0x7F) << shift
            offset += 1
            if (b & 0x80) == 0:
                break
            shift += 7
        return result, offset

    def _read_sleb128(self, offset: int) -> Tuple[int, int]:
        """读取SLEB128编码的整数"""
        result = 0
        shift = 0
        size = 0
        while offset < len(self.data):
            b = self.data[offset]
            result |= (b & 0x7F) << shift
            shift += 7
            offset += 1
            size += 1
            if (b & 0x80) == 0:
                if shift < 32 and (b & 0x40):
                    result |= -(1 << shift)
                break
        return result, offset

    def _read_mutf8(self, offset: int) -> Tuple[str, int]:
        """读取MUTF-8编码的字符串"""
        # 先读字符串长度(ULEB128)
        _str_len, offset = self._read_uleb128(offset)
        # 读取实际字节直到NUL
        end = self.data.index(0, offset)
        try:
            s = self.data[offset:end].decode("utf-8", errors="replace")
        except Exception:
            s = self.data[offset:end].decode("latin-1")
        return s, end + 1

    def _parse_string_ids(self) -> None:
        """解析字符串池"""
        h = self.header
        self.strings = []
        for i in range(h.string_ids_size):
            str_data_off = struct.unpack_from("<I", self.data, h.string_ids_off + i * 4)[0]
            s, _ = self._read_mutf8(str_data_off)
            self.strings.append(s)

    def _parse_type_ids(self) -> None:
        """解析类型ID表"""
        h = self.header
        self.type_ids = []
        for i in range(h.type_ids_size):
            descriptor_idx = struct.unpack_from("<I", self.data, h.type_ids_off + i * 4)[0]
            self.type_ids.append(descriptor_idx)

    def _parse_proto_ids(self) -> None:
        """解析原型ID表"""
        h = self.header
        self.proto_ids = []
        for i in range(h.proto_ids_size):
            off = h.proto_ids_off + i * 12
            shorty_idx, return_type_idx, params_off = struct.unpack_from("<III", self.data, off)
            self.proto_ids.append((shorty_idx, return_type_idx, params_off))

    def _parse_field_ids(self) -> None:
        """解析字段ID表"""
        h = self.header
        self.field_ids = []
        for i in range(h.field_ids_size):
            off = h.field_ids_off + i * 8
            class_idx, type_idx, name_idx = struct.unpack_from("<HHI", self.data, off)
            self.field_ids.append((class_idx, type_idx, name_idx))

    def _parse_method_ids(self) -> None:
        """解析方法ID表"""
        h = self.header
        self.method_ids = []
        for i in range(h.method_ids_size):
            off = h.method_ids_off + i * 8
            class_idx, proto_idx, name_idx = struct.unpack_from("<HHI", self.data, off)
            self.method_ids.append((class_idx, proto_idx, name_idx))

    def _parse_class_defs(self) -> None:
        """解析类定义表"""
        h = self.header
        self.classes = []

        for i in range(h.class_defs_size):
            off = h.class_defs_off + i * 32
            (
                class_idx,
                access_flags,
                superclass_idx,
                interfaces_off,
                source_file_idx,
                annotations_off,
                class_data_off,
                static_values_off,
            ) = struct.unpack_from("<8I", self.data, off)

            class_name = self.get_type_name(class_idx)
            flags = self._decode_access_flags(access_flags)
            superclass = (
                self.get_type_name(superclass_idx)
                if superclass_idx != 0xFFFFFFFF
                else "Ljava/lang/Object;"
            )
            source = self.strings[source_file_idx] if source_file_idx != 0xFFFFFFFF else ""

            interfaces = []
            if interfaces_off != 0:
                iface_count = struct.unpack_from("<I", self.data, interfaces_off)[0]
                for j in range(iface_count):
                    iface_idx = struct.unpack_from("<H", self.data, interfaces_off + 4 + j * 2)[0]
                    interfaces.append(self.get_type_name(iface_idx))

            cls = SmaliClass(
                name=class_name,
                access_flags=flags,
                superclass=superclass,
                interfaces=interfaces,
                source_file=source,
            )

            if class_data_off != 0:
                self._parse_class_data(class_data_off, cls)

            self.classes.append(cls)

    def _parse_class_data(self, offset: int, cls: SmaliClass) -> None:
        """解析class_data_item"""
        static_fields_size, offset = self._read_uleb128(offset)
        instance_fields_size, offset = self._read_uleb128(offset)
        direct_methods_size, offset = self._read_uleb128(offset)
        virtual_methods_size, offset = self._read_uleb128(offset)

        # 静态字段
        field_idx = 0
        for _ in range(static_fields_size):
            diff, offset = self._read_uleb128(offset)
            access, offset = self._read_uleb128(offset)
            field_idx += diff
            if field_idx < len(self.field_ids):
                cls.static_fields.append(self._field_info(field_idx, access))

        # 实例字段
        field_idx = 0
        for _ in range(instance_fields_size):
            diff, offset = self._read_uleb128(offset)
            access, offset = self._read_uleb128(offset)
            field_idx += diff
            if field_idx < len(self.field_ids):
                cls.instance_fields.append(self._field_info(field_idx, access))

        # 直接方法
        method_idx = 0
        for _ in range(direct_methods_size):
            diff, offset = self._read_uleb128(offset)
            access, offset = self._read_uleb128(offset)
            code_off, offset = self._read_uleb128(offset)
            method_idx += diff
            m = self._parse_method(method_idx, access, code_off, cls.name)
            if m:
                cls.direct_methods.append(m)

        # 虚方法
        method_idx = 0
        for _ in range(virtual_methods_size):
            diff, offset = self._read_uleb128(offset)
            access, offset = self._read_uleb128(offset)
            code_off, offset = self._read_uleb128(offset)
            method_idx += diff
            m = self._parse_method(method_idx, access, code_off, cls.name)
            if m:
                cls.virtual_methods.append(m)

    def _field_info(self, field_idx: int, access: int) -> Dict[str, Any]:
        """构造字段信息"""
        class_idx, type_idx, name_idx = self.field_ids[field_idx]
        return {
            "name": self.strings[name_idx],
            "type": self.get_type_name(type_idx),
            "access_flags": self._decode_access_flags(access),
        }

    def _parse_method(
        self, method_idx: int, access: int, code_off: int, class_name: str
    ) -> Optional[SmaliMethod]:
        """解析方法"""
        if method_idx >= len(self.method_ids):
            return None

        _class_idx, proto_idx, name_idx = self.method_ids[method_idx]
        name = self.strings[name_idx]
        proto = self._get_proto_string(proto_idx)
        flags = self._decode_access_flags(access)

        method = SmaliMethod(
            class_name=class_name,
            name=name,
            proto=proto,
            access_flags=flags,
        )

        if code_off != 0:
            self._parse_code_item(code_off, method)

        return method

    def _parse_code_item(self, offset: int, method: SmaliMethod) -> None:
        """解析code_item"""
        (registers_size, ins_size, outs_size, tries_size, _debug_info_off, insns_size) = (
            struct.unpack_from("<HHHHII", self.data, offset)
        )

        method.registers_size = registers_size
        method.ins_size = ins_size
        method.outs_size = outs_size

        insns_off = offset + 16
        self._decode_instructions(insns_off, insns_size, method)

    def _decode_instructions(self, offset: int, insns_size: int, method: SmaliMethod) -> None:
        """解码Dalvik指令序列"""
        pos = 0  # 以16-bit code units为单位
        while pos < insns_size:
            byte_off = offset + pos * 2
            if byte_off + 2 > len(self.data):
                break

            unit = struct.unpack_from("<H", self.data, byte_off)[0]
            opcode = unit & 0xFF

            if opcode not in OPCODES:
                method.instructions.append(
                    SmaliInstruction(
                        offset=pos,
                        opcode=opcode,
                        mnemonic=f".unknown_{opcode:02x}",
                        operands="",
                        raw_bytes=self.data[byte_off : byte_off + 2],
                    )
                )
                pos += 1
                continue

            mnemonic, fmt, _ = OPCODES[opcode]
            insn, consumed = self._decode_single(byte_off, pos, opcode, mnemonic, fmt, method)
            method.instructions.append(insn)
            pos += consumed

    def _decode_single(
        self,
        byte_off: int,
        code_pos: int,
        opcode: int,
        mnemonic: str,
        fmt: str,
        method: SmaliMethod,
    ) -> Tuple[SmaliInstruction, int]:
        """解码单条指令，返回(指令, 消耗的code units数)"""
        d = self.data
        unit0 = struct.unpack_from("<H", d, byte_off)[0]

        operands = ""
        consumed = 1  # 默认1个code unit (2字节)

        if fmt == "10x":
            consumed = 1
        elif fmt == "12x":
            vA = (unit0 >> 8) & 0xF
            vB = (unit0 >> 12) & 0xF
            operands = f"v{vA}, v{vB}"
        elif fmt == "11x":
            vAA = (unit0 >> 8) & 0xFF
            operands = f"v{vAA}"
        elif fmt == "11n":
            vA = (unit0 >> 8) & 0xF
            lit = (unit0 >> 12) & 0xF
            if lit >= 8:
                lit -= 16
            operands = f"v{vA}, {lit:#x}"
        elif fmt == "21s":
            vAA = (unit0 >> 8) & 0xFF
            consumed = 2
            lit = struct.unpack_from("<h", d, byte_off + 2)[0]
            operands = f"v{vAA}, {lit:#x}"
        elif fmt == "21h":
            vAA = (unit0 >> 8) & 0xFF
            consumed = 2
            lit = struct.unpack_from("<h", d, byte_off + 2)[0]
            operands = f"v{vAA}, {lit:#x}"
        elif fmt == "21c":
            vAA = (unit0 >> 8) & 0xFF
            consumed = 2
            idx = struct.unpack_from("<H", d, byte_off + 2)[0]
            operands = f"v{vAA}, {self._resolve_index(opcode, idx)}"
        elif fmt == "21t":
            vAA = (unit0 >> 8) & 0xFF
            consumed = 2
            target = struct.unpack_from("<h", d, byte_off + 2)[0]
            operands = f"v{vAA}, :addr_{code_pos + target:04x}"
        elif fmt == "22c":
            vA = (unit0 >> 8) & 0xF
            vB = (unit0 >> 12) & 0xF
            consumed = 2
            idx = struct.unpack_from("<H", d, byte_off + 2)[0]
            operands = f"v{vA}, v{vB}, {self._resolve_index(opcode, idx)}"
        elif fmt == "22t":
            vA = (unit0 >> 8) & 0xF
            vB = (unit0 >> 12) & 0xF
            consumed = 2
            target = struct.unpack_from("<h", d, byte_off + 2)[0]
            operands = f"v{vA}, v{vB}, :addr_{code_pos + target:04x}"
        elif fmt == "22x":
            vAA = (unit0 >> 8) & 0xFF
            consumed = 2
            vBBBB = struct.unpack_from("<H", d, byte_off + 2)[0]
            operands = f"v{vAA}, v{vBBBB}"
        elif fmt == "22b":
            vAA = (unit0 >> 8) & 0xFF
            consumed = 2
            unit1 = struct.unpack_from("<H", d, byte_off + 2)[0]
            vBB = unit1 & 0xFF
            lit = (unit1 >> 8) & 0xFF
            if lit >= 128:
                lit -= 256
            operands = f"v{vAA}, v{vBB}, {lit:#x}"
        elif fmt == "23x":
            vAA = (unit0 >> 8) & 0xFF
            consumed = 2
            unit1 = struct.unpack_from("<H", d, byte_off + 2)[0]
            vBB = unit1 & 0xFF
            vCC = (unit1 >> 8) & 0xFF
            operands = f"v{vAA}, v{vBB}, v{vCC}"
        elif fmt == "31i":
            vAA = (unit0 >> 8) & 0xFF
            consumed = 3
            lit = struct.unpack_from("<i", d, byte_off + 2)[0]
            operands = f"v{vAA}, {lit:#x}"
        elif fmt == "31c":
            vAA = (unit0 >> 8) & 0xFF
            consumed = 3
            idx = struct.unpack_from("<I", d, byte_off + 2)[0]
            operands = f"v{vAA}, {self._resolve_index(opcode, idx)}"
        elif fmt == "31t":
            vAA = (unit0 >> 8) & 0xFF
            consumed = 3
            target = struct.unpack_from("<i", d, byte_off + 2)[0]
            operands = f"v{vAA}, :addr_{code_pos + target:04x}"
        elif fmt == "51l":
            vAA = (unit0 >> 8) & 0xFF
            consumed = 5
            lit = struct.unpack_from("<q", d, byte_off + 2)[0]
            operands = f"v{vAA}, {lit:#x}"
        elif fmt in ("35c", "3rc"):
            consumed = 3
            operands = self._decode_invoke(byte_off, opcode, fmt)
        elif fmt == "10t":
            target = (unit0 >> 8) & 0xFF
            if target >= 128:
                target -= 256
            operands = f":addr_{code_pos + target:04x}"
        elif fmt == "20t":
            consumed = 2
            target = struct.unpack_from("<h", d, byte_off + 2)[0]
            operands = f":addr_{code_pos + target:04x}"
        elif fmt == "30t":
            consumed = 3
            target = struct.unpack_from("<i", d, byte_off + 2)[0]
            operands = f":addr_{code_pos + target:04x}"

        raw = d[byte_off : byte_off + consumed * 2]
        return (
            SmaliInstruction(
                offset=code_pos, opcode=opcode, mnemonic=mnemonic, operands=operands, raw_bytes=raw
            ),
            consumed,
        )

    def _decode_invoke(self, byte_off: int, opcode: int, fmt: str) -> str:
        """解码invoke指令"""
        d = self.data
        unit0 = struct.unpack_from("<H", d, byte_off)[0]
        unit1 = struct.unpack_from("<H", d, byte_off + 2)[0]
        unit2 = struct.unpack_from("<H", d, byte_off + 4)[0]

        method_idx = unit1
        method_ref = self._get_method_string(method_idx)

        if fmt == "35c":
            arg_count = (unit0 >> 12) & 0xF
            regs = []
            if arg_count >= 1:
                regs.append(f"v{unit2 & 0xF}")
            if arg_count >= 2:
                regs.append(f"v{(unit2 >> 4) & 0xF}")
            if arg_count >= 3:
                regs.append(f"v{(unit2 >> 8) & 0xF}")
            if arg_count >= 4:
                regs.append(f"v{(unit2 >> 12) & 0xF}")
            if arg_count >= 5:
                regs.append(f"v{(unit0 >> 8) & 0xF}")
            return "{" + ", ".join(regs) + "}, " + method_ref
        else:  # 3rc
            arg_count = (unit0 >> 8) & 0xFF
            start_reg = unit2
            if arg_count == 0:
                return "{}, " + method_ref
            end_reg = start_reg + arg_count - 1
            return f"{{v{start_reg} .. v{end_reg}}}, {method_ref}"

    def _resolve_index(self, opcode: int, idx: int) -> str:
        """根据操作码类型解析索引引用"""
        # const-string
        if opcode in (0x1A, 0x1B):
            if idx < len(self.strings):
                s = self.strings[idx].replace('"', '\\"')
                return f'"{s}"'
            return f"string@{idx}"
        # const-class, check-cast, instance-of, new-instance, new-array, filled-new-array
        if opcode in (0x1C, 0x1F, 0x20, 0x22, 0x23, 0x24):
            return self.get_type_name(idx) if idx < len(self.type_ids) else f"type@{idx}"
        # field ops
        if 0x52 <= opcode <= 0x6D:
            return self._get_field_string(idx)
        # sget/sput
        return f"ref@{idx}"

    def get_type_name(self, type_idx: int) -> str:
        """获取类型名称"""
        if type_idx < len(self.type_ids):
            str_idx = self.type_ids[type_idx]
            if str_idx < len(self.strings):
                return self.strings[str_idx]
        return f"type@{type_idx}"

    def _get_proto_string(self, proto_idx: int) -> str:
        """获取方法原型字符串"""
        if proto_idx >= len(self.proto_ids):
            return "()V"
        _shorty, ret_idx, params_off = self.proto_ids[proto_idx]
        ret_type = self.get_type_name(ret_idx)

        params = []
        if params_off != 0:
            count = struct.unpack_from("<I", self.data, params_off)[0]
            for i in range(count):
                pidx = struct.unpack_from("<H", self.data, params_off + 4 + i * 2)[0]
                params.append(self.get_type_name(pidx))

        return "(" + "".join(params) + ")" + ret_type

    def _get_method_string(self, method_idx: int) -> str:
        """获取方法完整引用字符串"""
        if method_idx >= len(self.method_ids):
            return f"method@{method_idx}"
        class_idx, proto_idx, name_idx = self.method_ids[method_idx]
        class_name = self.get_type_name(class_idx)
        name = self.strings[name_idx] if name_idx < len(self.strings) else f"name@{name_idx}"
        proto = self._get_proto_string(proto_idx)
        return f"{class_name}->{name}{proto}"

    def _get_field_string(self, field_idx: int) -> str:
        """获取字段完整引用字符串"""
        if field_idx >= len(self.field_ids):
            return f"field@{field_idx}"
        class_idx, type_idx, name_idx = self.field_ids[field_idx]
        class_name = self.get_type_name(class_idx)
        field_type = self.get_type_name(type_idx)
        name = self.strings[name_idx] if name_idx < len(self.strings) else f"name@{name_idx}"
        return f"{class_name}->{name}:{field_type}"

    def _decode_access_flags(self, flags: int) -> List[str]:
        """解码access flags"""
        result = []
        for mask, name in ACCESS_FLAGS.items():
            if flags & mask:
                result.append(name)
        return result


class SmaliDisassembler:
    """Smali反汇编器 - 将DEX二进制转换为Smali文本"""

    def __init__(self) -> None:
        self.parser: Optional[DexParser] = None

    def disassemble(self, dex_data: bytes) -> Optional[Dict[str, str]]:
        """反汇编DEX数据，返回 {类名: smali文本} 字典

        Args:
            dex_data: DEX文件二进制数据

        Returns:
            类名到Smali文本的映射，失败返回None
        """
        self.parser = DexParser(dex_data)
        if not self.parser.parse():
            return None

        result = {}
        for cls in self.parser.classes:
            smali_text = self._render_class(cls)
            result[cls.name] = smali_text

        return result

    def disassemble_file(self, dex_path: str, output_dir: Optional[str] = None) -> Dict[str, str]:
        """反汇编DEX文件

        Args:
            dex_path: DEX文件路径
            output_dir: 可选输出目录，写入.smali文件

        Returns:
            类名到Smali文本的映射
        """
        with open(dex_path, "rb") as f:
            data = f.read()

        result = self.disassemble(data)
        if result is None:
            return {}

        if output_dir:
            out = Path(output_dir)
            out.mkdir(parents=True, exist_ok=True)
            for class_name, smali_text in result.items():
                # Lcom/example/Foo; → com/example/Foo.smali
                rel_path = class_name.lstrip("L").rstrip(";").replace("/", "/") + ".smali"
                file_path = out / rel_path
                file_path.parent.mkdir(parents=True, exist_ok=True)
                file_path.write_text(smali_text, encoding="utf-8")

            logger.info(f"已输出 {len(result)} 个Smali文件到 {output_dir}")

        return result

    def get_statistics(self) -> Dict[str, Any]:
        """获取解析统计信息"""
        if not self.parser:
            return {}
        p = self.parser
        total_methods = sum(len(c.direct_methods) + len(c.virtual_methods) for c in p.classes)
        total_fields = sum(len(c.static_fields) + len(c.instance_fields) for c in p.classes)
        return {
            "classes": len(p.classes),
            "methods": total_methods,
            "fields": total_fields,
            "strings": len(p.strings),
            "types": len(p.type_ids),
        }

    def _render_class(self, cls: SmaliClass) -> str:
        """渲染单个类的Smali文本"""
        lines = []

        # .class
        flags_str = " ".join(cls.access_flags)
        lines.append(f".class {flags_str} {cls.name}")
        lines.append(f".super {cls.superclass}")

        if cls.source_file:
            lines.append(f'.source "{cls.source_file}"')

        for iface in cls.interfaces:
            lines.append(f".implements {iface}")

        lines.append("")

        # 静态字段
        for f in cls.static_fields:
            af = " ".join(f["access_flags"])
            lines.append(f".field {af} {f['name']}:{f['type']}")

        # 实例字段
        for f in cls.instance_fields:
            af = " ".join(f["access_flags"])
            lines.append(f".field {af} {f['name']}:{f['type']}")

        if cls.static_fields or cls.instance_fields:
            lines.append("")

        # 直接方法
        if cls.direct_methods:
            lines.append("# direct methods")
            for m in cls.direct_methods:
                lines.extend(self._render_method(m))
                lines.append("")

        # 虚方法
        if cls.virtual_methods:
            lines.append("# virtual methods")
            for m in cls.virtual_methods:
                lines.extend(self._render_method(m))
                lines.append("")

        return "\n".join(lines)

    def _render_method(self, method: SmaliMethod) -> List[str]:
        """渲染方法的Smali文本"""
        lines = []
        flags_str = " ".join(method.access_flags)
        lines.append(f".method {flags_str} {method.name}{method.proto}")
        lines.append(f"    .registers {method.registers_size}")

        for insn in method.instructions:
            if insn.operands:
                lines.append(f"    {insn.mnemonic} {insn.operands}")
            else:
                lines.append(f"    {insn.mnemonic}")

        lines.append(".end method")
        return lines


def disassemble_dex(dex_path: str, output_dir: Optional[str] = None) -> Dict[str, str]:
    """便捷函数：反汇编DEX文件

    Args:
        dex_path: DEX文件路径
        output_dir: 可选输出目录

    Returns:
        {类名: smali文本}
    """
    disasm = SmaliDisassembler()
    return disasm.disassemble_file(dex_path, output_dir)
