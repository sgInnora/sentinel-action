#!/usr/bin/env python3
"""
Android resources.arsc 解析器
============================

纯Python解析Android二进制资源表(resources.arsc)，无需aapt/aapt2。

支持:
- ResTable / ResStringPool / ResTable_package 全结构解析
- 多配置(locale/density/screen)资源解析
- 资源ID→值映射
- 字符串池(UTF-8/UTF-16)解码
- ResTable_typeSpec / ResTable_type 完整解析
"""

import logging
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)

# ─── Chunk types ──────────────────────────────────────────────────

RES_NULL_TYPE = 0x0000
RES_STRING_POOL_TYPE = 0x0001
RES_TABLE_TYPE = 0x0002
RES_XML_TYPE = 0x0003
RES_TABLE_PACKAGE_TYPE = 0x0200
RES_TABLE_TYPE_TYPE = 0x0201
RES_TABLE_TYPE_SPEC_TYPE = 0x0202
RES_TABLE_LIBRARY_TYPE = 0x0203

# String pool flags
SORTED_FLAG = 1 << 0
UTF8_FLAG = 1 << 8

# ResTable_entry flags
FLAG_COMPLEX = 0x0001
FLAG_PUBLIC = 0x0002

# Res_value types
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12
TYPE_INT_COLOR_ARGB8 = 0x1C
TYPE_INT_COLOR_RGB8 = 0x1D
TYPE_INT_COLOR_ARGB4 = 0x1E
TYPE_INT_COLOR_RGB4 = 0x1F

VALUE_TYPE_NAMES = {
    TYPE_NULL: "null",
    TYPE_REFERENCE: "reference",
    TYPE_ATTRIBUTE: "attribute",
    TYPE_STRING: "string",
    TYPE_FLOAT: "float",
    TYPE_DIMENSION: "dimension",
    TYPE_FRACTION: "fraction",
    TYPE_INT_DEC: "int_dec",
    TYPE_INT_HEX: "int_hex",
    TYPE_INT_BOOLEAN: "boolean",
    TYPE_INT_COLOR_ARGB8: "color_argb8",
    TYPE_INT_COLOR_RGB8: "color_rgb8",
    TYPE_INT_COLOR_ARGB4: "color_argb4",
    TYPE_INT_COLOR_RGB4: "color_rgb4",
}

# Android resource type names (standard)
RESOURCE_TYPE_NAMES = {
    1: "attr",
    2: "id",
    3: "style",
    4: "string",
    5: "dimen",
    6: "color",
    7: "array",
    8: "drawable",
    9: "layout",
    10: "anim",
    11: "animator",
    12: "interpolator",
    13: "transition",
    14: "xml",
    15: "raw",
    16: "menu",
    17: "mipmap",
    18: "font",
    19: "bool",
    20: "integer",
    21: "plurals",
}


# ─── Data classes ─────────────────────────────────────────────────


@dataclass
class ChunkHeader:
    """资源块头"""

    type: int
    header_size: int
    size: int


@dataclass
class ResConfig:
    """资源配置 (简化版)"""

    size: int = 0
    mcc: int = 0
    mnc: int = 0
    language: str = ""
    region: str = ""
    orientation: int = 0
    density: int = 0
    screen_width: int = 0
    screen_height: int = 0
    sdk_version: int = 0

    def config_label(self) -> str:
        """生成配置标签 (如 'en-US-hdpi')"""
        parts = []
        if self.language:
            parts.append(self.language)
        if self.region:
            parts.append(self.region)
        density_map = {
            120: "ldpi",
            160: "mdpi",
            240: "hdpi",
            320: "xhdpi",
            480: "xxhdpi",
            640: "xxxhdpi",
        }
        if self.density in density_map:
            parts.append(density_map[self.density])
        elif self.density:
            parts.append(f"{self.density}dpi")
        if self.sdk_version:
            parts.append(f"v{self.sdk_version}")
        return "-".join(parts) if parts else "default"


@dataclass
class ResValue:
    """资源值"""

    size: int
    type: int
    data: int

    def type_name(self) -> str:
        return VALUE_TYPE_NAMES.get(self.type, f"unknown_{self.type:#x}")

    def format_value(self, string_pool: Optional[List[str]] = None) -> str:
        """格式化为可读值"""
        if self.type == TYPE_NULL:
            return "null"
        elif self.type == TYPE_REFERENCE:
            return f"@{self.data:#010x}"
        elif self.type == TYPE_ATTRIBUTE:
            return f"?{self.data:#010x}"
        elif self.type == TYPE_STRING:
            if string_pool and self.data < len(string_pool):
                return string_pool[self.data]
            return f"string@{self.data}"
        elif self.type == TYPE_INT_BOOLEAN:
            return "true" if self.data != 0 else "false"
        elif self.type == TYPE_INT_DEC:
            return str(self.data)
        elif self.type == TYPE_INT_HEX:
            return f"{self.data:#x}"
        elif self.type in (
            TYPE_INT_COLOR_ARGB8,
            TYPE_INT_COLOR_RGB8,
            TYPE_INT_COLOR_ARGB4,
            TYPE_INT_COLOR_RGB4,
        ):
            return f"#{self.data:08x}"
        elif self.type == TYPE_FLOAT:
            import struct as _s

            return str(_s.unpack("<f", _s.pack("<I", self.data))[0])
        return f"{self.data:#x}"


@dataclass
class ResourceEntry:
    """资源条目"""

    resource_id: int
    key_name: str
    value: Optional[ResValue] = None
    config: Optional[ResConfig] = None
    is_complex: bool = False
    map_entries: Dict[int, ResValue] = field(default_factory=dict)


@dataclass
class ResourceType:
    """资源类型"""

    type_id: int
    type_name: str
    entries: List[ResourceEntry] = field(default_factory=list)


@dataclass
class ResourcePackage:
    """资源包"""

    package_id: int
    package_name: str
    type_strings: List[str] = field(default_factory=list)
    key_strings: List[str] = field(default_factory=list)
    types: Dict[int, ResourceType] = field(default_factory=dict)


# ─── Parser ───────────────────────────────────────────────────────


class ArscParser:
    """Android resources.arsc 解析器"""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.global_string_pool: List[str] = []
        self.packages: List[ResourcePackage] = []
        self._resource_map: Dict[int, List[ResourceEntry]] = {}

    def parse(self) -> bool:
        """解析 resources.arsc

        Returns:
            是否解析成功
        """
        if len(self.data) < 12:
            logger.error("数据太短，不是有效的resources.arsc")
            return False

        header = self._read_chunk_header(0)
        if header.type != RES_TABLE_TYPE:
            logger.error(f"无效的ResTable类型: {header.type:#06x}")
            return False

        package_count = struct.unpack_from("<I", self.data, 8)[0]
        logger.info(f"ResTable: {package_count} 个包, 总大小 {header.size} 字节")

        offset = header.header_size
        while offset < header.size and offset < len(self.data):
            chunk = self._read_chunk_header(offset)
            if chunk.size == 0:
                break

            if chunk.type == RES_STRING_POOL_TYPE:
                self.global_string_pool = self._parse_string_pool(offset)
            elif chunk.type == RES_TABLE_PACKAGE_TYPE:
                pkg = self._parse_package(offset, chunk)
                if pkg:
                    self.packages.append(pkg)

            offset += chunk.size

        self._build_resource_map()
        return True

    def get_resources(self, type_name: Optional[str] = None) -> List[ResourceEntry]:
        """获取资源列表

        Args:
            type_name: 资源类型名(如 'string', 'drawable')，None=全部

        Returns:
            资源条目列表
        """
        entries = []
        for pkg in self.packages:
            for tid, rtype in pkg.types.items():
                if type_name is None or rtype.type_name == type_name:
                    entries.extend(rtype.entries)
        return entries

    def get_strings(self) -> Dict[str, str]:
        """获取所有字符串资源 {key_name: value}"""
        result = {}
        for entry in self.get_resources("string"):
            if entry.value and entry.value.type == TYPE_STRING:
                val = entry.value.format_value(self.global_string_pool)
                result[entry.key_name] = val
        return result

    def get_resource_by_id(self, resource_id: int) -> List[ResourceEntry]:
        """按资源ID查询"""
        return self._resource_map.get(resource_id, [])

    def get_statistics(self) -> Dict[str, Any]:
        """获取解析统计"""
        type_counts = {}
        for pkg in self.packages:
            for tid, rtype in pkg.types.items():
                name = rtype.type_name
                type_counts[name] = type_counts.get(name, 0) + len(rtype.entries)

        return {
            "packages": len(self.packages),
            "global_strings": len(self.global_string_pool),
            "resource_types": type_counts,
            "total_entries": sum(type_counts.values()),
        }

    # ─── 内部解析方法 ─────────────────────────────────────────────

    def _read_chunk_header(self, offset: int) -> ChunkHeader:
        """读取块头"""
        if offset + 8 > len(self.data):
            return ChunkHeader(type=0, header_size=0, size=0)
        chunk_type, header_size, size = struct.unpack_from("<HHI", self.data, offset)
        return ChunkHeader(type=chunk_type, header_size=header_size, size=size)

    def _parse_string_pool(self, offset: int) -> List[str]:
        """解析字符串池"""
        d = self.data
        header = self._read_chunk_header(offset)
        if offset + 28 > len(d):
            return []

        (string_count, style_count, flags, strings_start, styles_start) = struct.unpack_from(
            "<5I", d, offset + 8
        )

        is_utf8 = bool(flags & UTF8_FLAG)
        pool_start = offset + header.header_size

        # 读取字符串偏移量表
        offsets = []
        for i in range(string_count):
            if pool_start + i * 4 + 4 > len(d):
                break
            offsets.append(struct.unpack_from("<I", d, pool_start + i * 4)[0])

        # 解析字符串
        strings_data_start = offset + strings_start
        result = []
        for str_off in offsets:
            abs_off = strings_data_start + str_off
            if abs_off >= len(d):
                result.append("")
                continue
            try:
                if is_utf8:
                    s = self._read_utf8_string(abs_off)
                else:
                    s = self._read_utf16_string(abs_off)
                result.append(s)
            except Exception:
                result.append("")

        return result

    def _read_utf8_string(self, offset: int) -> str:
        """读取UTF-8编码的字符串池字符串"""
        d = self.data
        # char_count (1-2 bytes)
        if offset >= len(d):
            return ""
        b0 = d[offset]
        offset += 1
        if b0 & 0x80:
            offset += 1  # 第2字节
        # byte_count (1-2 bytes)
        if offset >= len(d):
            return ""
        b0 = d[offset]
        byte_count = b0 & 0x7F
        offset += 1
        if b0 & 0x80:
            if offset >= len(d):
                return ""
            b1 = d[offset]
            byte_count = ((b0 & 0x7F) << 8) | b1
            offset += 1

        end = min(offset + byte_count, len(d))
        return d[offset:end].decode("utf-8", errors="replace")

    def _read_utf16_string(self, offset: int) -> str:
        """读取UTF-16LE编码的字符串池字符串"""
        d = self.data
        if offset + 2 > len(d):
            return ""
        char_count = struct.unpack_from("<H", d, offset)[0]
        offset += 2
        if char_count & 0x8000:
            if offset + 2 > len(d):
                return ""
            low = struct.unpack_from("<H", d, offset)[0]
            char_count = ((char_count & 0x7FFF) << 16) | low
            offset += 2

        end = min(offset + char_count * 2, len(d))
        return d[offset:end].decode("utf-16-le", errors="replace")

    def _parse_package(self, offset: int, header: ChunkHeader) -> Optional[ResourcePackage]:
        """解析资源包"""
        d = self.data
        if offset + 288 > len(d):
            return None

        pkg_id = struct.unpack_from("<I", d, offset + 8)[0]
        # package name: 128 UTF-16 chars (256 bytes) at offset+12
        name_bytes = d[offset + 12 : offset + 12 + 256]
        # 找到UTF-16的NUL终止符
        pkg_name = ""
        try:
            for i in range(0, len(name_bytes) - 1, 2):
                if name_bytes[i] == 0 and name_bytes[i + 1] == 0:
                    pkg_name = name_bytes[:i].decode("utf-16-le", errors="replace")
                    break
            else:
                pkg_name = name_bytes.decode("utf-16-le", errors="replace").rstrip("\x00")
        except Exception:
            pkg_name = f"package_{pkg_id}"

        (type_strings_off, _last_public_type, key_strings_off, _last_public_key) = (
            struct.unpack_from("<4I", d, offset + 268)
        )

        pkg = ResourcePackage(
            package_id=pkg_id,
            package_name=pkg_name,
        )

        # 解析包内chunk
        pkg_header_size = struct.unpack_from("<H", d, offset + 2)[0]
        inner_offset = offset + pkg_header_size
        pkg_end = offset + header.size

        type_strings_parsed = False
        key_strings_parsed = False

        while inner_offset < pkg_end and inner_offset < len(d):
            chunk = self._read_chunk_header(inner_offset)
            if chunk.size == 0:
                break

            if chunk.type == RES_STRING_POOL_TYPE:
                pool = self._parse_string_pool(inner_offset)
                if not type_strings_parsed:
                    pkg.type_strings = pool
                    type_strings_parsed = True
                elif not key_strings_parsed:
                    pkg.key_strings = pool
                    key_strings_parsed = True

            elif chunk.type == RES_TABLE_TYPE_SPEC_TYPE:
                pass  # typeSpec主要用于配置变更标志，可选

            elif chunk.type == RES_TABLE_TYPE_TYPE:
                self._parse_type(inner_offset, chunk, pkg)

            inner_offset += chunk.size

        return pkg

    def _parse_type(self, offset: int, header: ChunkHeader, pkg: ResourcePackage) -> None:
        """解析ResTable_type"""
        d = self.data
        if offset + 20 > len(d):
            return

        type_id = d[offset + 8]
        entry_count = struct.unpack_from("<I", d, offset + 12)[0]
        entries_start = struct.unpack_from("<I", d, offset + 16)[0]

        # 配置
        config = self._parse_config(offset + 20)

        # 类型名称
        type_name = ""
        if type_id > 0 and type_id <= len(pkg.type_strings):
            type_name = pkg.type_strings[type_id - 1]
        elif type_id in RESOURCE_TYPE_NAMES:
            type_name = RESOURCE_TYPE_NAMES[type_id]
        else:
            type_name = f"type_{type_id}"

        # 初始化类型容器
        if type_id not in pkg.types:
            pkg.types[type_id] = ResourceType(type_id=type_id, type_name=type_name)

        # 读取条目偏移表
        offsets_start = offset + header.header_size
        entries_abs_start = offset + entries_start

        for i in range(entry_count):
            off_pos = offsets_start + i * 4
            if off_pos + 4 > len(d):
                break
            entry_off = struct.unpack_from("<I", d, off_pos)[0]
            if entry_off == 0xFFFFFFFF:
                continue  # NO_ENTRY

            entry_abs = entries_abs_start + entry_off
            entry = self._parse_entry(entry_abs, i, type_id, pkg, config)
            if entry:
                pkg.types[type_id].entries.append(entry)

    def _parse_entry(
        self, offset: int, entry_idx: int, type_id: int, pkg: ResourcePackage, config: ResConfig
    ) -> Optional[ResourceEntry]:
        """解析单个资源条目"""
        d = self.data
        if offset + 8 > len(d):
            return None

        entry_size, entry_flags, key_idx = struct.unpack_from("<HHI", d, offset)
        is_complex = bool(entry_flags & FLAG_COMPLEX)

        # key name
        key_name = ""
        if key_idx < len(pkg.key_strings):
            key_name = pkg.key_strings[key_idx]
        else:
            key_name = f"key_{key_idx}"

        resource_id = (pkg.package_id << 24) | (type_id << 16) | entry_idx

        entry = ResourceEntry(
            resource_id=resource_id,
            key_name=key_name,
            config=config,
            is_complex=is_complex,
        )

        if not is_complex:
            # 简单值: Res_value紧跟entry
            val_offset = offset + entry_size
            if val_offset + 8 <= len(d):
                val_size, _res0, val_type, val_data = struct.unpack_from("<HBBi", d, val_offset)
                entry.value = ResValue(size=val_size, type=val_type, data=val_data)
        else:
            # 复杂值(如 style): parent + count + map_entries
            map_offset = offset + entry_size
            if map_offset + 8 <= len(d):
                _parent, count = struct.unpack_from("<II", d, map_offset)
                map_offset += 8
                for _ in range(count):
                    if map_offset + 12 > len(d):
                        break
                    name_ref, val_size, _res0, val_type, val_data = struct.unpack_from(
                        "<IHBBi", d, map_offset
                    )
                    entry.map_entries[name_ref] = ResValue(
                        size=val_size, type=val_type, data=val_data
                    )
                    map_offset += 12

        return entry

    def _parse_config(self, offset: int) -> ResConfig:
        """解析ResTable_config (简化版)"""
        d = self.data
        config = ResConfig()
        if offset + 4 > len(d):
            return config

        config.size = struct.unpack_from("<I", d, offset)[0]
        if config.size < 28 or offset + 28 > len(d):
            return config

        config.mcc, config.mnc = struct.unpack_from("<HH", d, offset + 4)

        # language & region (2 bytes each)
        lang_bytes = d[offset + 8 : offset + 10]
        region_bytes = d[offset + 10 : offset + 12]
        if lang_bytes != b"\x00\x00":
            config.language = lang_bytes.decode("ascii", errors="replace").rstrip("\x00")
        if region_bytes != b"\x00\x00":
            config.region = region_bytes.decode("ascii", errors="replace").rstrip("\x00")

        config.orientation = d[offset + 12]
        config.density = struct.unpack_from("<H", d, offset + 14)[0]

        if config.size >= 36 and offset + 36 <= len(d):
            config.screen_width, config.screen_height = struct.unpack_from("<HH", d, offset + 28)
            config.sdk_version = struct.unpack_from("<H", d, offset + 32)[0]

        return config

    def _build_resource_map(self) -> None:
        """构建资源ID到条目的映射"""
        self._resource_map = {}
        for pkg in self.packages:
            for tid, rtype in pkg.types.items():
                for entry in rtype.entries:
                    if entry.resource_id not in self._resource_map:
                        self._resource_map[entry.resource_id] = []
                    self._resource_map[entry.resource_id].append(entry)


# ─── 便捷函数 ────────────────────────────────────────────────────


def parse_arsc(data: bytes) -> Optional[ArscParser]:
    """便捷函数：解析 resources.arsc 数据

    Args:
        data: resources.arsc 二进制数据

    Returns:
        ArscParser 实例，失败返回 None
    """
    parser = ArscParser(data)
    if parser.parse():
        return parser
    return None


def parse_arsc_from_apk(apk_path: str) -> Optional[ArscParser]:
    """便捷函数：从APK中提取并解析 resources.arsc

    Args:
        apk_path: APK文件路径

    Returns:
        ArscParser 实例，失败返回 None
    """
    import zipfile

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            if "resources.arsc" not in zf.namelist():
                logger.error("APK中不包含resources.arsc")
                return None
            data = zf.read("resources.arsc")
            return parse_arsc(data)
    except Exception as e:
        logger.error(f"从APK解析resources.arsc失败: {e}")
        return None
