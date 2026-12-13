#!/usr/bin/env python3
"""
PE Resource Extractor (S9: C5 PE资源提取)

纯Python实现的PE资源目录解析和提取引擎。
支持:
- 图标/光标资源提取 (RT_ICON, RT_GROUP_ICON, RT_CURSOR, RT_GROUP_CURSOR)
- 版本信息解析 (RT_VERSION → VS_VERSIONINFO)
- 字符串表提取 (RT_STRING)
- 清单文件 (RT_MANIFEST)
- 自定义资源/RCDATA
- 资源安全风险评估
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# PE Resource Type IDs
# ---------------------------------------------------------------------------


class ResourceType(IntEnum):
    RT_CURSOR = 1
    RT_BITMAP = 2
    RT_ICON = 3
    RT_MENU = 4
    RT_DIALOG = 5
    RT_STRING = 6
    RT_FONTDIR = 7
    RT_FONT = 8
    RT_ACCELERATOR = 9
    RT_RCDATA = 10
    RT_MESSAGETABLE = 11
    RT_GROUP_CURSOR = 12
    RT_GROUP_ICON = 14
    RT_VERSION = 16
    RT_DLGINCLUDE = 17
    RT_PLUGPLAY = 19
    RT_VXD = 20
    RT_ANICURSOR = 21
    RT_ANIICON = 22
    RT_HTML = 23
    RT_MANIFEST = 24


RESOURCE_TYPE_NAMES = {v.value: v.name for v in ResourceType}


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class ResourceEntry:
    """单个资源条目。"""

    type_id: int
    type_name: str
    name_id: Optional[int] = None
    name_str: Optional[str] = None
    language_id: int = 0
    offset: int = 0
    size: int = 0
    data: bytes = b""
    codepage: int = 0


@dataclass
class VersionInfo:
    """PE版本信息。"""

    file_version: str = ""
    product_version: str = ""
    company_name: str = ""
    file_description: str = ""
    internal_name: str = ""
    original_filename: str = ""
    product_name: str = ""
    legal_copyright: str = ""
    legal_trademarks: str = ""
    comments: str = ""
    private_build: str = ""
    special_build: str = ""
    file_flags: int = 0
    file_os: int = 0
    file_type: int = 0
    file_subtype: int = 0
    extra_fields: Dict[str, str] = field(default_factory=dict)


@dataclass
class IconInfo:
    """图标信息。"""

    width: int = 0
    height: int = 0
    color_count: int = 0
    planes: int = 0
    bit_count: int = 0
    data_size: int = 0
    icon_id: int = 0
    data: bytes = b""


@dataclass
class ResourceExtractionResult:
    """资源提取结果。"""

    total_resources: int = 0
    resource_types: Dict[str, int] = field(default_factory=dict)
    version_info: Optional[VersionInfo] = None
    icons: List[IconInfo] = field(default_factory=list)
    strings: Dict[int, str] = field(default_factory=dict)
    manifest: str = ""
    resources: List[ResourceEntry] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    risk_score: float = 0.0
    risk_indicators: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Suspicious resource patterns
# ---------------------------------------------------------------------------

SUSPICIOUS_MANIFEST_PATTERNS = [
    ("requireAdministrator", "high", "Requests admin elevation"),
    ("highestAvailable", "medium", "Requests highest available privileges"),
    ("autoElevate", "high", "Auto-elevation enabled"),
]

SUSPICIOUS_STRING_PATTERNS = [
    "cmd.exe",
    "powershell",
    "wscript",
    "cscript",
    "reg add",
    "reg delete",
    "netsh",
    "schtasks",
    "bitsadmin",
    "certutil",
    "mshta",
    "rundll32",
]


# ---------------------------------------------------------------------------
# PE Resource Extractor
# ---------------------------------------------------------------------------


class PEResourceExtractor:
    """PE资源目录解析和提取引擎。"""

    def __init__(self) -> None:
        self._data: bytes = b""
        self._pe_offset: int = 0
        self._is_pe32_plus: bool = False
        self._section_table: List[dict] = []
        self._resource_rva: int = 0
        self._resource_size: int = 0
        self._resource_file_offset: int = 0

    def extract(self, data: bytes) -> ResourceExtractionResult:
        """从PE二进制数据提取资源。"""
        self._data = data
        result = ResourceExtractionResult()

        if len(data) < 64:
            result.warnings.append("Data too small for PE")
            return result

        # Validate MZ
        if data[:2] != b"MZ":
            result.warnings.append("Not a valid PE file (no MZ)")
            return result

        # Get PE offset
        self._pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if self._pe_offset + 4 > len(data):
            result.warnings.append("Invalid PE offset")
            return result

        # Validate PE signature
        if data[self._pe_offset : self._pe_offset + 4] != b"PE\0\0":
            result.warnings.append("Invalid PE signature")
            return result

        # Parse COFF header
        coff_offset = self._pe_offset + 4
        if coff_offset + 20 > len(data):
            result.warnings.append("Truncated COFF header")
            return result

        num_sections = struct.unpack_from("<H", data, coff_offset + 2)[0]
        optional_header_size = struct.unpack_from("<H", data, coff_offset + 16)[0]

        # Parse optional header to find resource directory
        opt_offset = coff_offset + 20
        if opt_offset + 2 > len(data):
            result.warnings.append("Truncated optional header")
            return result

        magic = struct.unpack_from("<H", data, opt_offset)[0]
        self._is_pe32_plus = magic == 0x20B

        # Data directory offset depends on PE32 vs PE32+
        if self._is_pe32_plus:
            dd_offset = opt_offset + 112  # PE32+ data directory start
        else:
            dd_offset = opt_offset + 96  # PE32 data directory start

        # Resource directory is index 2
        res_dd_offset = dd_offset + 2 * 8  # Each directory entry is 8 bytes
        if res_dd_offset + 8 > len(data):
            result.warnings.append("No resource data directory")
            return result

        self._resource_rva = struct.unpack_from("<I", data, res_dd_offset)[0]
        self._resource_size = struct.unpack_from("<I", data, res_dd_offset + 4)[0]

        if self._resource_rva == 0:
            result.warnings.append("No resource directory")
            return result

        # Parse section table
        section_offset = opt_offset + optional_header_size
        self._section_table = []
        for i in range(num_sections):
            sec_off = section_offset + i * 40
            if sec_off + 40 > len(data):
                break
            name = data[sec_off : sec_off + 8].rstrip(b"\0").decode("ascii", errors="replace")
            virtual_size = struct.unpack_from("<I", data, sec_off + 8)[0]
            virtual_addr = struct.unpack_from("<I", data, sec_off + 12)[0]
            raw_size = struct.unpack_from("<I", data, sec_off + 16)[0]
            raw_offset = struct.unpack_from("<I", data, sec_off + 20)[0]
            self._section_table.append(
                {
                    "name": name,
                    "virtual_size": virtual_size,
                    "virtual_addr": virtual_addr,
                    "raw_size": raw_size,
                    "raw_offset": raw_offset,
                }
            )

        # Convert resource RVA to file offset
        self._resource_file_offset = self._rva_to_offset(self._resource_rva)
        if self._resource_file_offset is None:
            result.warnings.append("Cannot resolve resource RVA")
            return result

        # Parse resource directory tree
        self._parse_resource_directory(self._resource_file_offset, result, depth=0)

        # Post-process: version info, icons, strings, manifest
        for entry in result.resources:
            type_name = RESOURCE_TYPE_NAMES.get(entry.type_id, f"TYPE_{entry.type_id}")
            result.resource_types[type_name] = result.resource_types.get(type_name, 0) + 1

        result.total_resources = len(result.resources)

        # Extract version info
        for entry in result.resources:
            if entry.type_id == ResourceType.RT_VERSION and entry.data:
                result.version_info = self._parse_version_info(entry.data)
                break

        # Extract icons
        for entry in result.resources:
            if entry.type_id == ResourceType.RT_ICON and entry.data:
                icon = self._parse_icon_data(entry)
                if icon:
                    result.icons.append(icon)

        # Extract strings
        for entry in result.resources:
            if entry.type_id == ResourceType.RT_STRING and entry.data:
                strings = self._parse_string_table(entry)
                result.strings.update(strings)

        # Extract manifest
        for entry in result.resources:
            if entry.type_id == ResourceType.RT_MANIFEST and entry.data:
                try:
                    result.manifest = entry.data.decode("utf-8", errors="replace")
                except Exception:
                    result.manifest = entry.data.decode("ascii", errors="replace")
                break

        # Risk assessment
        self._assess_risk(result)

        return result

    def extract_file(self, path: str) -> ResourceExtractionResult:
        """从文件路径提取资源。"""
        with open(path, "rb") as f:
            return self.extract(f.read())

    def get_summary(self, result: ResourceExtractionResult) -> Dict[str, Any]:
        """获取提取结果摘要。"""
        summary: Dict[str, Any] = {
            "total_resources": result.total_resources,
            "resource_types": dict(result.resource_types),
            "has_version_info": result.version_info is not None,
            "icon_count": len(result.icons),
            "string_count": len(result.strings),
            "has_manifest": bool(result.manifest),
            "risk_score": round(result.risk_score, 1),
            "risk_indicators": result.risk_indicators,
            "warnings": result.warnings,
        }
        if result.version_info:
            vi = result.version_info
            summary["version_info"] = {
                "file_version": vi.file_version,
                "product_version": vi.product_version,
                "company_name": vi.company_name,
                "file_description": vi.file_description,
                "product_name": vi.product_name,
                "original_filename": vi.original_filename,
            }
        return summary

    # -----------------------------------------------------------------------
    # Internal: RVA conversion
    # -----------------------------------------------------------------------

    def _rva_to_offset(self, rva: int) -> Optional[int]:
        """Convert RVA to file offset using section table."""
        for sec in self._section_table:
            va = sec["virtual_addr"]
            vs = sec["virtual_size"] or sec["raw_size"]
            if va <= rva < va + vs:
                return rva - va + sec["raw_offset"]
        return None

    # -----------------------------------------------------------------------
    # Internal: Resource directory parsing
    # -----------------------------------------------------------------------

    def _parse_resource_directory(
        self,
        offset: int,
        result: ResourceExtractionResult,
        depth: int,
        type_id: int = 0,
        name_id: Optional[int] = None,
    ) -> None:
        """Recursively parse IMAGE_RESOURCE_DIRECTORY."""
        if depth > 3 or offset + 16 > len(self._data):
            return

        num_named = struct.unpack_from("<H", self._data, offset + 12)[0]
        num_id = struct.unpack_from("<H", self._data, offset + 14)[0]
        total = num_named + num_id

        entries_offset = offset + 16
        for i in range(total):
            entry_off = entries_offset + i * 8
            if entry_off + 8 > len(self._data):
                break

            name_or_id = struct.unpack_from("<I", self._data, entry_off)[0]
            data_or_subdir = struct.unpack_from("<I", self._data, entry_off + 4)[0]

            # Determine current level's ID
            current_id = (
                name_or_id & 0x7FFFFFFF if name_or_id & 0x80000000 == 0 else name_or_id & 0x7FFFFFFF
            )

            if depth == 0:
                current_type_id = current_id
            else:
                current_type_id = type_id

            current_name_id = name_id
            if depth == 1:
                current_name_id = current_id

            language_id = 0
            if depth == 2:
                language_id = current_id

            if data_or_subdir & 0x80000000:
                # Subdirectory
                subdir_offset = self._resource_file_offset + (data_or_subdir & 0x7FFFFFFF)
                self._parse_resource_directory(
                    subdir_offset,
                    result,
                    depth + 1,
                    type_id=current_type_id,
                    name_id=current_name_id,
                )
            else:
                # Data entry
                data_entry_offset = self._resource_file_offset + data_or_subdir
                if data_entry_offset + 16 > len(self._data):
                    continue

                data_rva = struct.unpack_from("<I", self._data, data_entry_offset)[0]
                data_size = struct.unpack_from("<I", self._data, data_entry_offset + 4)[0]
                codepage = struct.unpack_from("<I", self._data, data_entry_offset + 8)[0]

                data_file_offset = self._rva_to_offset(data_rva)
                raw_data = b""
                if data_file_offset is not None and data_file_offset + data_size <= len(self._data):
                    raw_data = self._data[data_file_offset : data_file_offset + data_size]

                type_name = RESOURCE_TYPE_NAMES.get(current_type_id, f"TYPE_{current_type_id}")
                entry = ResourceEntry(
                    type_id=current_type_id,
                    type_name=type_name,
                    name_id=current_name_id,
                    language_id=language_id,
                    offset=data_file_offset or 0,
                    size=data_size,
                    data=raw_data,
                    codepage=codepage,
                )
                result.resources.append(entry)

    # -----------------------------------------------------------------------
    # Internal: Version info parsing
    # -----------------------------------------------------------------------

    def _parse_version_info(self, data: bytes) -> VersionInfo:
        """Parse VS_VERSIONINFO structure."""
        vi = VersionInfo()
        if len(data) < 40:
            return vi

        # Find VS_FIXEDFILEINFO signature (0xFEEF04BD)
        sig_offset = data.find(b"\xbd\x04\xef\xfe")
        if sig_offset >= 0 and sig_offset + 52 <= len(data):
            ffi = data[sig_offset:]
            ms_ver = struct.unpack_from("<I", ffi, 8)[0]
            ls_ver = struct.unpack_from("<I", ffi, 12)[0]
            vi.file_version = f"{ms_ver >> 16}.{ms_ver & 0xFFFF}.{ls_ver >> 16}.{ls_ver & 0xFFFF}"

            ms_prod = struct.unpack_from("<I", ffi, 16)[0]
            ls_prod = struct.unpack_from("<I", ffi, 20)[0]
            vi.product_version = (
                f"{ms_prod >> 16}.{ms_prod & 0xFFFF}.{ls_prod >> 16}.{ls_prod & 0xFFFF}"
            )

            vi.file_flags = struct.unpack_from("<I", ffi, 28)[0]
            vi.file_os = struct.unpack_from("<I", ffi, 32)[0]
            vi.file_type = struct.unpack_from("<I", ffi, 36)[0]
            vi.file_subtype = struct.unpack_from("<I", ffi, 40)[0]

        # Parse StringFileInfo entries
        string_fields = {
            "CompanyName": "company_name",
            "FileDescription": "file_description",
            "InternalName": "internal_name",
            "OriginalFilename": "original_filename",
            "ProductName": "product_name",
            "LegalCopyright": "legal_copyright",
            "LegalTrademarks": "legal_trademarks",
            "Comments": "comments",
            "PrivateBuild": "private_build",
            "SpecialBuild": "special_build",
        }

        for key_name, attr_name in string_fields.items():
            value = self._extract_version_string(data, key_name)
            if value:
                setattr(vi, attr_name, value)

        return vi

    def _extract_version_string(self, data: bytes, key: str) -> str:
        """Extract a named string from version info data."""
        try:
            encoded_key = key.encode("utf-16-le")
            pos = data.find(encoded_key)
            if pos < 0:
                return ""

            # Skip past the key + null terminator
            value_start = pos + len(encoded_key) + 2  # +2 for null terminator
            # Skip DWORD alignment padding (null chars, max 2 UTF-16LE code units)
            skip_limit = min(value_start + 4, len(data) - 1)
            while value_start < skip_limit:
                w = struct.unpack_from("<H", data, value_start)[0]
                if w != 0:
                    break
                value_start += 2

            if value_start >= len(data):
                return ""

            # Read UTF-16LE string until null
            chars = []
            for i in range(value_start, min(len(data) - 1, value_start + 512), 2):
                c = struct.unpack_from("<H", data, i)[0]
                if c == 0:
                    break
                chars.append(chr(c))
            return "".join(chars)
        except Exception:
            return ""

    # -----------------------------------------------------------------------
    # Internal: Icon parsing
    # -----------------------------------------------------------------------

    def _parse_icon_data(self, entry: ResourceEntry) -> Optional[IconInfo]:
        """Parse icon resource data."""
        data = entry.data
        if len(data) < 4:
            return None

        icon = IconInfo(
            data_size=len(data),
            icon_id=entry.name_id or 0,
            data=data,
        )

        # Try to read BITMAPINFOHEADER for dimensions
        if len(data) >= 16:
            header_size = struct.unpack_from("<I", data, 0)[0]
            if header_size >= 40 and len(data) >= 16:
                icon.width = struct.unpack_from("<i", data, 4)[0]
                icon.height = struct.unpack_from("<i", data, 8)[0] // 2  # Icon height is doubled
                icon.planes = struct.unpack_from("<H", data, 12)[0]
                icon.bit_count = struct.unpack_from("<H", data, 14)[0]
                if icon.width < 0:
                    icon.width = abs(icon.width)
                if icon.height < 0:
                    icon.height = abs(icon.height)

        return icon

    # -----------------------------------------------------------------------
    # Internal: String table parsing
    # -----------------------------------------------------------------------

    def _parse_string_table(self, entry: ResourceEntry) -> Dict[int, str]:
        """Parse RT_STRING resource (string table block)."""
        strings = {}
        data = entry.data
        if not data:
            return strings

        # Each string table block contains 16 strings
        # The block ID is entry.name_id (1-based), so string IDs are (name_id-1)*16 + index
        base_id = ((entry.name_id or 1) - 1) * 16
        offset = 0

        for i in range(16):
            if offset + 2 > len(data):
                break
            length = struct.unpack_from("<H", data, offset)[0]
            offset += 2
            if length > 0 and offset + length * 2 <= len(data):
                try:
                    s = data[offset : offset + length * 2].decode("utf-16-le")
                    strings[base_id + i] = s
                except Exception:
                    pass
                offset += length * 2

        return strings

    # -----------------------------------------------------------------------
    # Internal: Risk assessment
    # -----------------------------------------------------------------------

    def _assess_risk(self, result: ResourceExtractionResult) -> None:
        """Assess security risks from resources."""
        score = 0.0

        # Check manifest for elevation requests
        if result.manifest:
            for pattern, severity, desc in SUSPICIOUS_MANIFEST_PATTERNS:
                if pattern in result.manifest:
                    result.risk_indicators.append(f"Manifest: {desc}")
                    score += 2.0 if severity == "high" else 1.0

        # Check strings for suspicious commands
        for sid, s in result.strings.items():
            s_lower = s.lower()
            for pattern in SUSPICIOUS_STRING_PATTERNS:
                if pattern in s_lower:
                    result.risk_indicators.append(f"Suspicious string #{sid}: {pattern}")
                    score += 0.5
                    break  # one per string

        # Large RCDATA might hide embedded PE/scripts
        for entry in result.resources:
            if entry.type_id == ResourceType.RT_RCDATA and entry.size > 50000:
                if entry.data[:2] == b"MZ":
                    result.risk_indicators.append(f"Embedded PE in RCDATA (size={entry.size})")
                    score += 3.0
                elif entry.data[:2] in (b"PK", b"\x1f\x8b"):
                    result.risk_indicators.append(
                        f"Compressed archive in RCDATA (size={entry.size})"
                    )
                    score += 1.5

        # No version info is suspicious for an executable
        if result.version_info is None and result.total_resources > 0:
            result.risk_indicators.append("No version information found")
            score += 0.5

        result.risk_score = min(score, 10.0)
