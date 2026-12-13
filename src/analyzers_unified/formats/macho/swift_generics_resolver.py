#!/usr/bin/env python3
"""
Swift Generics Resolver (M29: D14 Swift泛型还原)

纯Python实现的Mach-O Swift泛型类型分析引擎。
从Mach-O二进制中还原Swift泛型类型信息。

支持:
- Swift类型元数据解析
- 泛型参数推断
- 协议见证表(Protocol Witness Table)分析
- 类型擦除检测
- Swift ABI稳定性检查
- 名称解混淆(Swift name demangling)
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class GenericRisk(Enum):
    """泛型分析风险等级。"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ABIStability(Enum):
    """ABI稳定性等级。"""

    STABLE = "stable"
    UNSTABLE = "unstable"
    UNKNOWN = "unknown"


class TypeEraseKind(Enum):
    """类型擦除种类。"""

    EXISTENTIAL = "existential"
    PROTOCOL = "protocol"
    OPAQUE = "opaque"
    GENERIC_CONSTRAINT = "generic_constraint"


class GenericTypeKind(IntEnum):
    """Swift泛型类型种类。"""

    CLASS = 0
    STRUCT = 1
    ENUM = 2
    PROTOCOL = 3
    GENERIC_CLASS = 4
    GENERIC_STRUCT = 5
    GENERIC_ENUM = 6
    TUPLE = 7
    FUNCTION = 8
    METATYPE = 9


GENERIC_TYPE_KIND_NAMES = {v: v.name for v in GenericTypeKind}


# ---------------------------------------------------------------------------
# Swift Runtime Sections
# ---------------------------------------------------------------------------

SWIFT_METADATA_SECTIONS = {
    "__swift5_types": "Type Descriptors",
    "__swift5_typeref": "Type References",
    "__swift5_reflstr": "Reflection Strings",
    "__swift5_fieldmd": "Field Metadata",
    "__swift5_assocty": "Associated Types",
    "__swift5_protos": "Protocol Descriptors",
    "__swift5_proto": "Protocol Conformances",
    "__swift5_capture": "Capture Descriptors",
    "__swift5_mpenum": "Multi-Payload Enums",
    "__swift5_replace": "Dynamic Replacements",
}

# ---------------------------------------------------------------------------
# Known Security-Sensitive Generic Types
# ---------------------------------------------------------------------------

SECURITY_GENERICS = {
    "Array<Equatable>": GenericRisk.MEDIUM,
    "Dictionary<String,Any>": GenericRisk.MEDIUM,
    "Optional<SecKey>": GenericRisk.HIGH,
    "Result<Data,Error>": GenericRisk.LOW,
    "Set<String>": GenericRisk.LOW,
}

# ---------------------------------------------------------------------------
# Swift Name Mangling Patterns
# ---------------------------------------------------------------------------

SWIFT_MANGLED_PREFIX = re.compile(r"^_?\$s|^_?_T[NFCOP]")

MANGLED_PATTERNS = [
    (r"\$s(\d+)([A-Za-z_]\w*)C", "class"),
    (r"\$s(\d+)([A-Za-z_]\w*)V", "struct"),
    (r"\$s(\d+)([A-Za-z_]\w*)O", "enum"),
    (r"\$s(\d+)([A-Za-z_]\w*)P", "protocol"),
]


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class GenericParameter:
    """泛型参数。"""

    name: str
    index: int
    constraint: str = ""
    resolved_type: str = ""
    is_protocol_bound: bool = False


@dataclass
class ProtocolConformance:
    """协议一致性。"""

    protocol_name: str
    type_name: str
    conformance_kind: str = "direct"
    witness_table: str = ""
    is_conditional: bool = False


@dataclass
class ProtocolWitnessTable:
    """协议见证表。"""

    protocol_name: str
    conforming_type: str
    witness_methods: List[str] = field(default_factory=list)
    associated_types: List[str] = field(default_factory=list)
    offset: int = 0


@dataclass
class TypeErasure:
    """类型擦除信息。"""

    original_type: str
    erased_type: str
    erase_kind: TypeEraseKind = TypeEraseKind.EXISTENTIAL
    erased_constraints: List[str] = field(default_factory=list)
    security_impact: str = ""


@dataclass
class SwiftGeneric:
    """Swift泛型定义。"""

    name: str
    generic_params: List[GenericParameter] = field(default_factory=list)
    protocol_conformances: List[ProtocolConformance] = field(default_factory=list)
    witness_tables: List[ProtocolWitnessTable] = field(default_factory=list)
    type_erasures: List[TypeErasure] = field(default_factory=list)
    type_kind: GenericTypeKind = GenericTypeKind.STRUCT
    abi_stability: ABIStability = ABIStability.UNKNOWN
    risk: GenericRisk = GenericRisk.LOW
    is_security_sensitive: bool = False


@dataclass
class SwiftGenericsResolverResult:
    """Swift泛型还原分析结果。"""

    generics: List[SwiftGeneric] = field(default_factory=list)
    type_parameters_found: int = 0
    protocol_conformances_found: int = 0
    witness_tables_found: int = 0
    type_erasures_detected: int = 0
    abi_unstable_generics: List[str] = field(default_factory=list)
    security_sensitive_generics: List[str] = field(default_factory=list)
    demangled_symbols: Dict[str, str] = field(default_factory=dict)
    generic_constraints_violations: List[str] = field(default_factory=list)
    risk_score: float = 0.0
    risk_level: str = "low"
    warnings: List[str] = field(default_factory=list)
    mitre_techniques: Dict[str, str] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Swift Generics Resolver
# ---------------------------------------------------------------------------


class SwiftGenericsResolver:
    """Swift泛型还原分析引擎。"""

    def analyze(
        self,
        strings: Optional[List[str]] = None,
        sections: Optional[List[str]] = None,
        metadata: Optional[bytes] = None,
    ) -> SwiftGenericsResolverResult:
        """分析Swift泛型类型。

        Args:
            strings: 字符串列表
            sections: 节名列表
            metadata: 元数据字节数据

        Returns:
            分析结果
        """
        result = SwiftGenericsResolverResult()

        # 1. Parse metadata sections
        if sections:
            self._detect_metadata_sections(sections, result)

        # 2. Demangle Swift symbols
        if strings:
            self._demangle_symbols(strings, result)

        # 3. Extract generic parameters
        if strings:
            self._extract_generic_parameters(strings, result)

        # 4. Analyze protocol conformances
        if strings:
            self._analyze_protocol_conformances(strings, result)

        # 5. Detect witness tables
        if strings:
            self._detect_witness_tables(strings, result)

        # 6. Check type erasure
        if strings:
            self._check_type_erasure(strings, result)

        # 7. Check ABI stability
        if strings:
            self._check_abi_stability(strings, result)

        # 8. Detect security-sensitive generics
        if strings:
            self._detect_security_sensitive(strings, result)

        # 9. Calculate risk
        self._calculate_risk(result)

        return result

    def analyze_from_data(
        self,
        data: bytes,
    ) -> SwiftGenericsResolverResult:
        """从Mach-O二进制数据分析Swift泛型。"""
        strings = self._extract_strings(data)
        return self.analyze(strings=strings)

    def get_summary(self, result: SwiftGenericsResolverResult) -> Dict[str, Any]:
        """获取分析摘要。"""
        return {
            "generics_found": len(result.generics),
            "type_parameters": result.type_parameters_found,
            "protocol_conformances": result.protocol_conformances_found,
            "witness_tables": result.witness_tables_found,
            "type_erasures": result.type_erasures_detected,
            "abi_unstable_count": len(result.abi_unstable_generics),
            "security_sensitive_count": len(result.security_sensitive_generics),
            "constraint_violations": len(result.generic_constraints_violations),
            "risk_score": round(result.risk_score, 1),
            "risk_level": result.risk_level,
            "demangled_symbols": dict(result.demangled_symbols),
            "warnings": result.warnings,
        }

    # -----------------------------------------------------------------------
    # Internal: Metadata Section Detection
    # -----------------------------------------------------------------------

    def _detect_metadata_sections(
        self, sections: List[str], result: SwiftGenericsResolverResult
    ) -> None:
        """检测Swift元数据节。"""
        for section in sections:
            if section in SWIFT_METADATA_SECTIONS:
                result.warnings.append(f"Swift metadata section detected: {section}")

    # -----------------------------------------------------------------------
    # Internal: Symbol Demangling
    # -----------------------------------------------------------------------

    def _demangle_symbols(self, strings: List[str], result: SwiftGenericsResolverResult) -> None:
        """解混淆Swift符号。"""
        for s in strings:
            if SWIFT_MANGLED_PREFIX.match(s):
                demangled = self._simple_demangle(s)
                if demangled and demangled != s:
                    result.demangled_symbols[s] = demangled

    def _simple_demangle(self, mangled: str) -> Optional[str]:
        """简单的Swift符号解混淆。"""
        for pattern, kind in MANGLED_PATTERNS:
            match = re.search(pattern, mangled)
            if match:
                length_str = match.group(1)
                try:
                    length = int(length_str)
                    name = match.group(2)
                    if len(name) >= length:
                        return f"{name} ({kind})"
                except (ValueError, IndexError):
                    pass
        return None

    # -----------------------------------------------------------------------
    # Internal: Generic Parameter Extraction
    # -----------------------------------------------------------------------

    def _extract_generic_parameters(
        self, strings: List[str], result: SwiftGenericsResolverResult
    ) -> None:
        """提取泛型参数。"""
        # Look for patterns like "T", "U", "Element", etc.
        generic_patterns = re.compile(r"\b[A-Z][a-zA-Z]*(?::\s*\w+)?(?:\s*&\s*\w+)?\b")

        seen_params: Set[str] = set()

        for s in strings:
            if "Generic" in s or "<" in s and ">" in s:
                # Extract type parameters
                matches = generic_patterns.findall(s)
                for match in matches:
                    if match not in seen_params and len(match) <= 20:
                        param = GenericParameter(name=match, index=len(result.generics))
                        seen_params.add(match)
                        result.type_parameters_found += 1

    # -----------------------------------------------------------------------
    # Internal: Protocol Conformance Analysis
    # -----------------------------------------------------------------------

    def _analyze_protocol_conformances(
        self, strings: List[str], result: SwiftGenericsResolverResult
    ) -> None:
        """分析协议一致性。"""
        combined = " ".join(strings)

        # Look for conformance patterns
        conformance_pattern = re.compile(r"(\w+)\s*(?:conforms?|adopts?|implements?)\s*(\w+)")

        for match in conformance_pattern.finditer(combined):
            type_name = match.group(1)
            protocol_name = match.group(2)
            conformance = ProtocolConformance(
                protocol_name=protocol_name,
                type_name=type_name,
            )
            result.protocol_conformances_found += 1

    # -----------------------------------------------------------------------
    # Internal: Witness Table Detection
    # -----------------------------------------------------------------------

    def _detect_witness_tables(
        self, strings: List[str], result: SwiftGenericsResolverResult
    ) -> None:
        """检测协议见证表。"""
        for s in strings:
            if "WitnessTable" in s or "witness_table" in s or "$WT" in s:
                # Extract witness table info
                if "for" in s:
                    parts = s.split("for")
                    if len(parts) >= 2:
                        wt = ProtocolWitnessTable(
                            protocol_name=parts[0].strip()[:50],
                            conforming_type=parts[1].strip()[:50],
                        )
                        result.witness_tables_found += 1

    # -----------------------------------------------------------------------
    # Internal: Type Erasure Detection
    # -----------------------------------------------------------------------

    def _check_type_erasure(self, strings: List[str], result: SwiftGenericsResolverResult) -> None:
        """检查类型擦除。"""
        erasure_patterns = [
            "Existential",
            "Opaque",
            "Any",
            "AnyObject",
            "AnyHashable",
        ]

        for s in strings:
            for pattern in erasure_patterns:
                if pattern in s:
                    result.type_erasures_detected += 1
                    result.warnings.append(f"Type erasure detected: {pattern}")
                    break

    # -----------------------------------------------------------------------
    # Internal: ABI Stability Check
    # -----------------------------------------------------------------------

    def _check_abi_stability(self, strings: List[str], result: SwiftGenericsResolverResult) -> None:
        """检查ABI稳定性。"""
        abi_unstable_markers = [
            "Resilient",
            "LayoutChunk",
            "@frozen",
            "implicitly_nonescaping",
            "__PhantomType__",
        ]

        combined = " ".join(strings)

        for marker in abi_unstable_markers:
            if marker in combined:
                result.abi_unstable_generics.append(marker)
                result.warnings.append(f"ABI unstable marker detected: {marker}")

    # -----------------------------------------------------------------------
    # Internal: Security-Sensitive Generics Detection
    # -----------------------------------------------------------------------

    def _detect_security_sensitive(
        self, strings: List[str], result: SwiftGenericsResolverResult
    ) -> None:
        """检测安全敏感的泛型。"""
        combined = " ".join(strings)

        for generic_type, risk in SECURITY_GENERICS.items():
            if (
                generic_type in combined
                or generic_type.replace("<", "[").replace(">", "]") in combined
            ):
                result.security_sensitive_generics.append(generic_type)
                if risk == GenericRisk.HIGH:
                    result.mitre_techniques["T1056"] = f"Security-sensitive generic: {generic_type}"

    # -----------------------------------------------------------------------
    # Internal: Risk Calculation
    # -----------------------------------------------------------------------

    def _calculate_risk(self, result: SwiftGenericsResolverResult) -> None:
        """计算总体风险分数。"""
        score = 0.0

        # Type erasure risk
        score += result.type_erasures_detected * 0.5

        # ABI unstable risk
        score += len(result.abi_unstable_generics) * 1.5

        # Security-sensitive generics
        score += len(result.security_sensitive_generics) * 1.0

        # Constraint violations
        score += len(result.generic_constraints_violations) * 2.0

        result.risk_score = min(score, 10.0)

        if result.risk_score >= 7.0:
            result.risk_level = "critical"
        elif result.risk_score >= 5.0:
            result.risk_level = "high"
        elif result.risk_score >= 3.0:
            result.risk_level = "medium"
        elif result.risk_score >= 1.0:
            result.risk_level = "low"
        else:
            result.risk_level = "info"

    # -----------------------------------------------------------------------
    # Internal: Utilities
    # -----------------------------------------------------------------------

    def _extract_strings(self, data: bytes, min_length: int = 6) -> List[str]:
        """从二进制数据提取字符串。"""
        strings = []

        # ASCII strings
        current = []
        for byte in data:
            if 0x20 <= byte < 0x7F:
                current.append(chr(byte))
            else:
                if len(current) >= min_length:
                    strings.append("".join(current))
                current = []
        if len(current) >= min_length:
            strings.append("".join(current))

        # UTF-16LE strings
        i = 0
        current_chars = []
        while i + 1 < len(data):
            lo, hi = data[i], data[i + 1]
            if hi == 0 and 0x20 <= lo < 0x7F:
                current_chars.append(chr(lo))
            else:
                if len(current_chars) >= min_length:
                    strings.append("".join(current_chars))
                current_chars = []
            i += 2
        if len(current_chars) >= min_length:
            strings.append("".join(current_chars))

        return strings
