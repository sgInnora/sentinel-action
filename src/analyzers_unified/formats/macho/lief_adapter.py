"""
LIEF Adapter for MachO Analysis
=================================

提供LIEF库的抽象封装，支持:
- 优雅降级到纯Python解析
- 统一的Mach-O访问接口
- 惰性加载与缓存
"""

from __future__ import annotations

import struct
import threading
from dataclasses import dataclass, field
from typing import List, Optional


# LIEF可选导入
try:
    import lief

    LIEF_AVAILABLE = True
except ImportError:
    lief = None
    LIEF_AVAILABLE = False


@dataclass
class MachOSymbol:
    """符号信息"""

    name: str
    address: int = 0
    size: int = 0
    is_external: bool = False


@dataclass
class MachOSection:
    """段信息"""

    name: str
    segment_name: str
    virtual_address: int
    size: int
    offset: int
    permissions: int
    flags: int = 0


@dataclass
class MachOSegment:
    """Segment信息"""

    name: str
    virtual_address: int
    virtual_size: int
    file_offset: int
    file_size: int
    permissions: int
    sections: List[MachOSection] = field(default_factory=list)


@dataclass
class MachOParseResult:
    """解析结果"""

    is_valid: bool = False
    is_fat: bool = False
    is_64bit: bool = False
    arch: str = "unknown"
    cpu_type: int = 0
    entrypoint: int = 0
    segments: List[MachOSegment] = field(default_factory=list)
    sections: List[MachOSection] = field(default_factory=list)
    symbols: List[MachOSymbol] = field(default_factory=list)
    libraries: List[str] = field(default_factory=list)
    raw_data: bytes = b""
    parse_source: str = "none"  # "lief" or "native"
    errors: List[str] = field(default_factory=list)


class LIEFBackend:
    """LIEF解析后端"""

    def __init__(self) -> None:
        self._lock = threading.Lock()

    @property
    def is_available(self) -> bool:
        return LIEF_AVAILABLE

    def parse(self, data: bytes) -> MachOParseResult:
        if not LIEF_AVAILABLE:
            return MachOParseResult(is_valid=False, errors=["LIEF not available"])

        result = MachOParseResult(parse_source="lief")

        try:
            with self._lock:
                binary = lief.MachO.parse(raw=list(data))

                if binary is None:
                    result.errors.append("LIEF failed to parse binary")
                    return result

                # Fat Binary处理
                if isinstance(binary, list):
                    result.is_fat = True
                    if len(binary) > 0:
                        binary = binary[0]
                    else:
                        result.errors.append("Fat binary empty")
                        return result

                result.is_valid = True
                result.is_64bit = (
                    binary.header.cpu_type == 0x01000007  # x86_64
                    or binary.header.cpu_type == 0x0100000C  # ARM64
                )

                result.cpu_type = int(binary.header.cpu_type)
                result.arch = self._cpu_type_to_arch(result.cpu_type)

                # 入口点
                main_cmd = binary.get_command(lief.MachO.LOAD_COMMAND_TYPES.MAIN)
                if main_cmd:
                    result.entrypoint = main_cmd.entrypoint

                # Segments
                for seg in binary.segments:
                    macho_seg = MachOSegment(
                        name=seg.name,
                        virtual_address=seg.virtual_address,
                        virtual_size=seg.virtual_size,
                        file_offset=seg.file_offset,
                        file_size=seg.file_size,
                        permissions=seg.init_protection,
                    )

                    for sect in seg.sections:
                        section = MachOSection(
                            name=sect.name,
                            segment_name=seg.name,
                            virtual_address=sect.virtual_address,
                            size=sect.size,
                            offset=sect.offset,
                            permissions=seg.init_protection,
                        )
                        macho_seg.sections.append(section)
                        result.sections.append(section)

                    result.segments.append(macho_seg)

                # Libraries
                for lib in binary.libraries:
                    result.libraries.append(lib.name)

                result.raw_data = data

        except Exception as e:
            result.errors.append(f"LIEF error: {e!s}")

        return result

    @staticmethod
    def _cpu_type_to_arch(cpu_type: int) -> str:
        """CPU类型转架构名"""
        ARCH_MAP = {
            7: "i386",
            0x01000007: "x86_64",
            12: "arm",
            0x0100000C: "arm64",
            0x0200000C: "arm64e",
        }
        return ARCH_MAP.get(cpu_type & 0xFFFFFFFF, f"cpu_{cpu_type:#x}")


class NativeBackend:
    """纯Python解析后端（降级方案）"""

    MH_MAGIC = 0xFEEDFACE
    MH_CIGAM = 0xCEFAEDFE
    MH_MAGIC_64 = 0xFEEDFACF
    MH_CIGAM_64 = 0xCFFAEDFE

    def is_available(self) -> bool:
        return True

    def parse(self, data: bytes) -> MachOParseResult:
        result = MachOParseResult(parse_source="native")

        if len(data) < 32:
            result.errors.append("Data too small")
            return result

        magic = struct.unpack_from("<I", data, 0)[0]

        if magic == self.MH_CIGAM:
            endian = ">"
            magic = self.MH_MAGIC
        elif magic == self.MH_CIGAM_64:
            endian = ">"
            magic = self.MH_MAGIC_64
        elif magic in (self.MH_MAGIC, self.MH_MAGIC_64):
            endian = "<"
        else:
            result.errors.append(f"Invalid magic: {magic:#x}")
            return result

        result.is_valid = True
        result.is_64bit = magic == self.MH_MAGIC_64

        header_size = 32 if result.is_64bit else 28

        try:
            cpu_type = struct.unpack_from(f"{endian}I", data, 4)[0]
            result.cpu_type = cpu_type
            result.arch = self._cpu_type_to_arch(cpu_type)

            # LC_SEGMENT / LC_SEGMENT_64
            offset = header_size
            max_iterations = min(100, len(data) // 8)

            for _ in range(max_iterations):
                if offset + 8 > len(data):
                    break

                cmd = struct.unpack_from(f"{endian}I", data, offset)[0]
                cmdsize = struct.unpack_from(f"{endian}I", data, offset + 4)[0]

                if cmdsize < 8 or cmdsize > len(data) - offset:
                    break

                if cmd == 0x1:  # LC_SEGMENT
                    seg = self._parse_segment_32(data, offset, endian)
                    if seg:
                        result.segments.append(seg)
                        result.sections.extend(seg.sections)
                elif cmd == 0x19:  # LC_SEGMENT_64
                    seg = self._parse_segment_64(data, offset, endian)
                    if seg:
                        result.segments.append(seg)
                        result.sections.extend(seg.sections)
                elif cmd == 0x80000028:  # LC_MAIN
                    if offset + 24 <= len(data):
                        result.entrypoint = struct.unpack_from(f"{endian}Q", data, offset + 8)[0]

                offset += cmdsize

            result.raw_data = data

        except Exception as e:
            result.errors.append(f"Parse error: {e!s}")

        return result

    def _parse_segment_32(self, data: bytes, offset: int, endian: str) -> Optional[MachOSegment]:
        if offset + 56 > len(data):
            return None

        name = data[offset + 8 : offset + 24].rstrip(b"\x00").decode("utf-8", errors="replace")
        vmaddr = struct.unpack_from(f"{endian}I", data, offset + 24)[0]
        vmsize = struct.unpack_from(f"{endian}I", data, offset + 28)[0]
        fileoff = struct.unpack_from(f"{endian}I", data, offset + 32)[0]
        filesize = struct.unpack_from(f"{endian}I", data, offset + 36)[0]
        initprot = struct.unpack_from(f"{endian}I", data, offset + 44)[0]
        nsects = struct.unpack_from(f"{endian}I", data, offset + 48)[0]

        segment = MachOSegment(
            name=name,
            virtual_address=vmaddr,
            virtual_size=vmsize,
            file_offset=fileoff,
            file_size=filesize,
            permissions=initprot,
        )

        sect_offset = offset + 56
        for _ in range(min(nsects, 50)):
            if sect_offset + 68 > len(data):
                break
            sect_name = (
                data[sect_offset : sect_offset + 16]
                .rstrip(b"\x00")
                .decode("utf-8", errors="replace")
            )
            sect_seg = (
                data[sect_offset + 16 : sect_offset + 32]
                .rstrip(b"\x00")
                .decode("utf-8", errors="replace")
            )
            sect_addr = struct.unpack_from(f"{endian}I", data, sect_offset + 32)[0]
            sect_size = struct.unpack_from(f"{endian}I", data, sect_offset + 36)[0]
            sect_file_offset = struct.unpack_from(f"{endian}I", data, sect_offset + 40)[0]

            segment.sections.append(
                MachOSection(
                    name=sect_name,
                    segment_name=sect_seg,
                    virtual_address=sect_addr,
                    size=sect_size,
                    offset=sect_file_offset,
                    permissions=initprot,
                )
            )
            sect_offset += 68

        return segment

    def _parse_segment_64(self, data: bytes, offset: int, endian: str) -> Optional[MachOSegment]:
        if offset + 72 > len(data):
            return None

        name = data[offset + 8 : offset + 24].rstrip(b"\x00").decode("utf-8", errors="replace")
        vmaddr = struct.unpack_from(f"{endian}Q", data, offset + 24)[0]
        vmsize = struct.unpack_from(f"{endian}Q", data, offset + 32)[0]
        fileoff = struct.unpack_from(f"{endian}Q", data, offset + 40)[0]
        filesize = struct.unpack_from(f"{endian}Q", data, offset + 48)[0]
        initprot = struct.unpack_from(f"{endian}I", data, offset + 60)[0]
        nsects = struct.unpack_from(f"{endian}I", data, offset + 64)[0]

        segment = MachOSegment(
            name=name,
            virtual_address=vmaddr,
            virtual_size=vmsize,
            file_offset=fileoff,
            file_size=filesize,
            permissions=initprot,
        )

        sect_offset = offset + 72
        for _ in range(min(nsects, 50)):
            if sect_offset + 80 > len(data):
                break
            sect_name = (
                data[sect_offset : sect_offset + 16]
                .rstrip(b"\x00")
                .decode("utf-8", errors="replace")
            )
            sect_seg = (
                data[sect_offset + 16 : sect_offset + 32]
                .rstrip(b"\x00")
                .decode("utf-8", errors="replace")
            )
            sect_addr = struct.unpack_from(f"{endian}Q", data, sect_offset + 32)[0]
            sect_size = struct.unpack_from(f"{endian}Q", data, sect_offset + 40)[0]
            sect_file_offset = struct.unpack_from(f"{endian}Q", data, sect_offset + 48)[0]

            segment.sections.append(
                MachOSection(
                    name=sect_name,
                    segment_name=sect_seg,
                    virtual_address=sect_addr,
                    size=sect_size,
                    offset=sect_file_offset,
                    permissions=initprot,
                )
            )
            sect_offset += 80

        return segment

    @staticmethod
    def _cpu_type_to_arch(cpu_type: int) -> str:
        ARCH_MAP = {
            7: "i386",
            0x01000007: "x86_64",
            12: "arm",
            0x0100000C: "arm64",
            0x0200000C: "arm64e",
        }
        return ARCH_MAP.get(cpu_type & 0xFFFFFFFF, f"cpu_{cpu_type:#x}")


class MachOParser:
    """Mach-O解析器（统一入口）

    优先使用LIEF，失败时降级到纯Python解析
    """

    def __init__(self) -> None:
        self.lief_backend = LIEFBackend()
        self.native_backend = NativeBackend()

    def parse(self, data: bytes) -> MachOParseResult:
        """解析Mach-O数据"""
        # 优先使用LIEF
        if self.lief_backend.is_available:
            result = self.lief_backend.parse(data)
            if result.is_valid:
                return result
            # LIEF失败，尝试降级

        # 降级到纯Python解析
        return self.native_backend.parse(data)

    @property
    def backend_info(self) -> dict:
        """获取后端信息"""
        return {
            "lief_available": LIEF_AVAILABLE,
            "primary_backend": "lief" if LIEF_AVAILABLE else "native",
        }
