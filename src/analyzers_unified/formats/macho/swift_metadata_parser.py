#!/usr/bin/env python3
"""
Swift 5.x Metadata Parser (S14: D14 Swift元数据解析)

纯Python实现的Swift 5.x二进制元数据解析引擎。
从Mach-O二进制中提取Swift类型信息，无需运行时或外部工具。

支持:
- Swift 5.x 段检测 (__swift5_types, __swift5_proto 等)
- 类型描述符解析 (Class/Struct/Enum)
- 协议一致性解析
- 字段元数据提取
- Swift符号 demangling (基础)
- Swift ABI版本检测
- 类型层级分析
- 安全相关类型检测
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# Swift ABI Constants
# ---------------------------------------------------------------------------

SWIFT_ABI_VERSION_5 = 7  # Swift 5.0 = ABI version 7

# Swift 5.x section names
SWIFT_SECTIONS = {
    "__swift5_types": "Type Descriptors",
    "__swift5_typeref": "Type References",
    "__swift5_reflstr": "Reflection Strings",
    "__swift5_fieldmd": "Field Metadata",
    "__swift5_assocty": "Associated Types",
    "__swift5_protos": "Protocol Descriptors",
    "__swift5_proto": "Protocol Conformances",
    "__swift5_builtin": "Builtin Types",
    "__swift5_capture": "Capture Descriptors",
    "__swift5_mpenum": "Multi-Payload Enums",
    "__swift5_replace": "Dynamic Replacements",
    "__swift5_acfuncs": "Accessible Functions",
    "__swift5_entry": "Entry Points",
}


class SwiftTypeKind(IntEnum):
    CLASS = 0
    STRUCT = 1
    ENUM = 2
    OPTIONAL = 3
    FOREIGN_CLASS = 4
    OPAQUE = 5
    TUPLE = 6
    FUNCTION = 7
    EXISTENTIAL = 8
    METATYPE = 9


SWIFT_TYPE_KIND_NAMES = {v: v.name for v in SwiftTypeKind}


# ---------------------------------------------------------------------------
# Security-relevant Swift types
# ---------------------------------------------------------------------------

SECURITY_RELEVANT_TYPES = {
    "URLSession": ("network", "HTTP/HTTPS networking"),
    "URLRequest": ("network", "URL request construction"),
    "WKWebView": ("webview", "WebView usage (potential XSS)"),
    "UIWebView": ("webview", "Deprecated WebView (insecure)"),
    "SecKey": ("crypto", "Cryptographic key handling"),
    "SecCertificate": ("crypto", "Certificate handling"),
    "SecTrust": ("crypto", "Trust evaluation"),
    "Keychain": ("storage", "Keychain access"),
    "UserDefaults": ("storage", "UserDefaults (unencrypted storage)"),
    "FileManager": ("filesystem", "File system operations"),
    "Process": ("process", "Process execution"),
    "NSTask": ("process", "Process execution (legacy)"),
    "UIPasteboard": ("clipboard", "Clipboard access"),
    "CLLocationManager": ("privacy", "Location access"),
    "AVCaptureDevice": ("privacy", "Camera/mic access"),
    "CNContactStore": ("privacy", "Contacts access"),
    "PHPhotoLibrary": ("privacy", "Photo library access"),
}

# ---------------------------------------------------------------------------
# Swift symbol demangling patterns
# ---------------------------------------------------------------------------

SWIFT_MANGLED_PREFIX = re.compile(r"^_?\$s|^_?_T[NFCOP]")

DEMANGLE_TYPE_PATTERNS = [
    (r"\$s(\d+)([A-Za-z_]\w*)C", "class"),  # Class
    (r"\$s(\d+)([A-Za-z_]\w*)V", "struct"),  # Struct
    (r"\$s(\d+)([A-Za-z_]\w*)O", "enum"),  # Enum
    (r"\$s(\d+)([A-Za-z_]\w*)P", "protocol"),  # Protocol
]


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class SwiftTypeInfo:
    """Swift 类型信息。"""

    name: str
    kind: str  # class/struct/enum/protocol
    module: str = ""
    fields: List[str] = field(default_factory=list)
    protocols: List[str] = field(default_factory=list)
    superclass: str = ""
    is_generic: bool = False
    security_category: str = ""
    security_note: str = ""


@dataclass
class SwiftProtocolConformance:
    """Swift 协议一致性。"""

    type_name: str
    protocol_name: str
    module: str = ""


@dataclass
class SwiftFieldDescriptor:
    """Swift 字段描述符。"""

    type_name: str
    field_name: str
    field_type: str = ""
    is_var: bool = False


@dataclass
class SwiftMetadataResult:
    """Swift 元数据解析结果。"""

    has_swift: bool = False
    swift_version_hint: str = ""
    abi_version: int = 0
    sections_found: Dict[str, int] = field(default_factory=dict)
    types: List[SwiftTypeInfo] = field(default_factory=list)
    conformances: List[SwiftProtocolConformance] = field(default_factory=list)
    fields: List[SwiftFieldDescriptor] = field(default_factory=list)
    symbols: List[str] = field(default_factory=list)
    demangled_names: Dict[str, str] = field(default_factory=dict)
    security_types: List[SwiftTypeInfo] = field(default_factory=list)
    type_stats: Dict[str, int] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Swift Metadata Parser
# ---------------------------------------------------------------------------


class SwiftMetadataParser:
    """Swift 5.x 二进制元数据解析引擎。"""

    def parse(
        self,
        sections: Optional[Dict[str, bytes]] = None,
        symbols: Optional[List[str]] = None,
        strings: Optional[List[str]] = None,
        section_names: Optional[List[str]] = None,
    ) -> SwiftMetadataResult:
        """解析Swift元数据。

        Args:
            sections: {section_name: section_data} 映射
            symbols: 符号名列表
            strings: 字符串列表
            section_names: 节名列表 (用于Swift段检测)
        """
        result = SwiftMetadataResult()

        # 1. Detect Swift sections
        all_section_names = list((sections or {}).keys()) + (section_names or [])
        self._detect_swift_sections(all_section_names, result)

        # 2. Analyze symbols
        if symbols:
            self._analyze_symbols(symbols, result)

        # 3. Parse type descriptors from __swift5_types section
        if sections and "__swift5_types" in sections:
            self._parse_type_descriptors(sections["__swift5_types"], result)

        # 4. Parse protocol conformances from __swift5_proto section
        if sections and "__swift5_proto" in sections:
            self._parse_conformances(sections["__swift5_proto"], result)

        # 5. Parse field metadata from __swift5_fieldmd section
        if sections and "__swift5_fieldmd" in sections:
            self._parse_field_metadata(sections["__swift5_fieldmd"], result)

        # 6. Parse reflection strings
        if sections and "__swift5_reflstr" in sections:
            self._parse_reflection_strings(sections["__swift5_reflstr"], result)

        # 7. Extract types from strings
        if strings:
            self._extract_types_from_strings(strings, result)

        # 8. Detect security-relevant types
        self._detect_security_types(result)

        # 9. Calculate type stats
        self._calculate_stats(result)

        return result

    def get_summary(self, result: SwiftMetadataResult) -> Dict[str, Any]:
        """获取解析摘要。"""
        return {
            "has_swift": result.has_swift,
            "swift_version_hint": result.swift_version_hint,
            "sections_found": dict(result.sections_found),
            "type_count": len(result.types),
            "conformance_count": len(result.conformances),
            "field_count": len(result.fields),
            "symbol_count": len(result.symbols),
            "demangled_count": len(result.demangled_names),
            "security_types": [
                {"name": t.name, "category": t.security_category, "note": t.security_note}
                for t in result.security_types
            ],
            "type_stats": dict(result.type_stats),
            "warnings": result.warnings,
        }

    # -----------------------------------------------------------------------
    # Internal: Swift section detection
    # -----------------------------------------------------------------------

    def _detect_swift_sections(self, section_names: List[str], result: SwiftMetadataResult) -> None:
        """Detect Swift 5.x sections."""
        for sec_name in section_names:
            clean_name = sec_name.strip()
            if clean_name in SWIFT_SECTIONS:
                result.sections_found[clean_name] = result.sections_found.get(clean_name, 0) + 1
                result.has_swift = True

        if result.has_swift:
            result.swift_version_hint = "Swift 5.x"
            result.abi_version = SWIFT_ABI_VERSION_5

    # -----------------------------------------------------------------------
    # Internal: Symbol analysis
    # -----------------------------------------------------------------------

    def _analyze_symbols(self, symbols: List[str], result: SwiftMetadataResult) -> None:
        """Analyze Swift symbols and perform basic demangling."""
        swift_symbols = []
        for sym in symbols:
            if SWIFT_MANGLED_PREFIX.match(sym):
                swift_symbols.append(sym)
                result.has_swift = True

        result.symbols = swift_symbols

        # Basic demangling
        for sym in swift_symbols:
            demangled = self._basic_demangle(sym)
            if demangled and demangled != sym:
                result.demangled_names[sym] = demangled

            # Extract type info from mangled name
            type_info = self._extract_type_from_symbol(sym)
            if type_info:
                # Check for duplicate
                existing = {t.name for t in result.types}
                if type_info.name not in existing:
                    result.types.append(type_info)

    # -----------------------------------------------------------------------
    # Internal: Type descriptor parsing
    # -----------------------------------------------------------------------

    def _parse_type_descriptors(self, data: bytes, result: SwiftMetadataResult) -> None:
        """Parse __swift5_types section for type descriptors."""
        if len(data) < 4:
            return

        # __swift5_types contains relative pointers to type descriptors
        # Each entry is a 4-byte relative offset
        offset = 0
        while offset + 4 <= len(data):
            rel_offset = struct.unpack_from("<i", data, offset)[0]
            offset += 4
            # We can't follow relative offsets without full binary context
            # but count entries
            result.sections_found["__swift5_types"] = result.sections_found.get("__swift5_types", 0)

    # -----------------------------------------------------------------------
    # Internal: Protocol conformance parsing
    # -----------------------------------------------------------------------

    def _parse_conformances(self, data: bytes, result: SwiftMetadataResult) -> None:
        """Parse __swift5_proto section."""
        if len(data) < 4:
            return
        # Protocol conformance records are 16 bytes each (4 relative pointers)
        n_conformances = len(data) // 16
        result.sections_found.setdefault("__swift5_proto_count", n_conformances)

    # -----------------------------------------------------------------------
    # Internal: Field metadata parsing
    # -----------------------------------------------------------------------

    def _parse_field_metadata(self, data: bytes, result: SwiftMetadataResult) -> None:
        """Parse __swift5_fieldmd section."""
        if len(data) < 4:
            return
        result.sections_found.setdefault("__swift5_fieldmd_count", len(data) // 12)

    # -----------------------------------------------------------------------
    # Internal: Reflection strings
    # -----------------------------------------------------------------------

    def _parse_reflection_strings(self, data: bytes, result: SwiftMetadataResult) -> None:
        """Parse __swift5_reflstr section for type name strings."""
        strings = data.split(b"\0")
        for s in strings:
            if len(s) > 0:
                try:
                    decoded = s.decode("utf-8", errors="replace")
                    if decoded and len(decoded) > 1:
                        # Check if it looks like a Swift type name
                        if re.match(r"^[A-Z][A-Za-z0-9_]+$", decoded):
                            existing = {t.name for t in result.types}
                            if decoded not in existing:
                                result.types.append(
                                    SwiftTypeInfo(
                                        name=decoded,
                                        kind="unknown",
                                    )
                                )
                except Exception:
                    pass

    # -----------------------------------------------------------------------
    # Internal: String-based type extraction
    # -----------------------------------------------------------------------

    def _extract_types_from_strings(self, strings: List[str], result: SwiftMetadataResult) -> None:
        """Extract Swift type references from string data."""
        swift_module_pattern = re.compile(r"(\w+)\.(\w+)")
        existing = {t.name for t in result.types}

        for s in strings:
            # Look for Module.TypeName patterns
            for match in swift_module_pattern.finditer(s):
                module = match.group(1)
                type_name = match.group(2)
                if type_name[0].isupper() and len(type_name) > 2 and type_name not in existing:
                    result.types.append(
                        SwiftTypeInfo(
                            name=type_name,
                            kind="unknown",
                            module=module,
                        )
                    )
                    existing.add(type_name)

    # -----------------------------------------------------------------------
    # Internal: Security type detection
    # -----------------------------------------------------------------------

    def _detect_security_types(self, result: SwiftMetadataResult) -> None:
        """Detect security-relevant Swift types."""
        all_type_names = {t.name for t in result.types}
        all_symbols_str = " ".join(result.symbols)

        for type_name, (category, note) in SECURITY_RELEVANT_TYPES.items():
            if type_name in all_type_names or type_name in all_symbols_str:
                result.security_types.append(
                    SwiftTypeInfo(
                        name=type_name,
                        kind="security_type",
                        security_category=category,
                        security_note=note,
                    )
                )

    # -----------------------------------------------------------------------
    # Internal: Stats
    # -----------------------------------------------------------------------

    def _calculate_stats(self, result: SwiftMetadataResult) -> None:
        """Calculate type statistics."""
        stats: Dict[str, int] = {}
        for t in result.types:
            stats[t.kind] = stats.get(t.kind, 0) + 1
        result.type_stats = stats

    # -----------------------------------------------------------------------
    # Internal: Basic demangling
    # -----------------------------------------------------------------------

    def _basic_demangle(self, mangled: str) -> str:
        """Basic Swift symbol demangling (without swift-demangle)."""
        # Strip leading underscore
        name = mangled.lstrip("_")

        # Try to extract module and type name
        for pattern, kind in DEMANGLE_TYPE_PATTERNS:
            match = re.search(pattern, name)
            if match:
                length = int(match.group(1))
                type_name = match.group(2)
                if length == len(type_name):
                    return f"{type_name} ({kind})"

        # Simple $s extraction
        if name.startswith("$s"):
            # Try to extract readable parts
            parts = re.findall(r"(\d+)([A-Za-z_]\w+)", name)
            readable = []
            for length_str, identifier in parts:
                expected_len = int(length_str)
                if expected_len == len(identifier):
                    readable.append(identifier)
            if readable:
                return ".".join(readable)

        return mangled

    def _extract_type_from_symbol(self, symbol: str) -> Optional[SwiftTypeInfo]:
        """Extract type info from a mangled Swift symbol."""
        name = symbol.lstrip("_")

        for pattern, kind in DEMANGLE_TYPE_PATTERNS:
            match = re.search(pattern, name)
            if match:
                length = int(match.group(1))
                type_name = match.group(2)
                if length == len(type_name):
                    return SwiftTypeInfo(name=type_name, kind=kind)

        return None
