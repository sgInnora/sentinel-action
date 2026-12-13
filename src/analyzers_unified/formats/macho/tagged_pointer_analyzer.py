#!/usr/bin/env python3
"""
Tagged Pointer Analyzer for Objective-C Runtime
================================================

Analysis of Objective-C tagged pointer implementations for security assessment.
Comprehensive analysis including:
- Tagged pointer pattern detection (NSNumber, NSDate, NSString)
- Pointer authentication (PAC) usage detection
- Memory layout security evaluation
- ISA pointer obfuscation detection
- Pointer signing verification
- Tagged pointer encoding/decoding

Tagged Pointer Architecture:
- Inline data storage in pointer values
- 64-bit tagged pointer format
- ISA pointer with obfuscation
- Pointer authentication on ARM64e
- Memory efficiency vs security trade-offs

Security Focus:
- Type confusion attacks
- Heap spray exploitation
- Memory disclosure
- Pointer authentication bypass
- Tagged pointer oracle attacks
"""

from __future__ import annotations

import logging
import re
import struct
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class TaggedPointerType(Enum):
    """Tagged pointer value types."""

    NSNUMBER = "nsnumber"
    NSDATE = "nsdate"
    NSSTRING = "nsstring"
    NSDICTIONARY = "nsdictionary"
    NSARRAY = "nsarray"
    UNKNOWN = "unknown"


class PACStatus(Enum):
    """Pointer Authentication Code status."""

    ENABLED = "enabled"
    DISABLED = "disabled"
    PARTIAL = "partial"
    UNKNOWN = "unknown"


class FindingSeverity(Enum):
    """Finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# ---------------------------------------------------------------------------
# Tagged Pointer Patterns
# ---------------------------------------------------------------------------

TAGGED_POINTER_MARKERS = {
    b"\xfe": "NSTaggedPointerNumber",
    b"\xfd": "NSTaggedPointerDate",
    b"\xfc": "NSTaggedPointerString",
    b"\xfb": "NSTaggedPointerDictionary",
}

UNSAFE_PATTERNS = {
    r"tagged.*pointer.*without.*validation": ("Unvalidated tagged pointer", FindingSeverity.HIGH),
    r"isa.*pointer.*cast": ("ISA pointer type casting", FindingSeverity.MEDIUM),
    r"ptrauth.*bypass": ("Pointer authentication bypass attempt", FindingSeverity.CRITICAL),
    r"obfuscation.*disabled": ("Obfuscation disabled", FindingSeverity.HIGH),
}


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class TaggedPointerValue:
    """Decoded tagged pointer value."""

    pointer_value: int
    pointer_type: TaggedPointerType
    tag_bits: int
    payload: int
    is_tagged: bool
    is_auth_signed: bool = False
    auth_key: str = ""
    offset: int = 0


@dataclass
class ISAPointer:
    """ISA pointer information."""

    raw_value: int
    class_address: int
    has_obfuscation: bool
    obfuscation_key: Optional[int] = None
    pac_enabled: bool = False
    pac_key: str = ""
    runtime_version: str = ""


@dataclass
class SecurityFinding:
    """Single security finding."""

    category: str
    description: str
    severity: FindingSeverity
    pointer_address: int = 0
    evidence: List[str] = field(default_factory=list)
    cwe_id: str = ""
    remediation: str = ""


@dataclass
class TaggedPointerAnalysisResult:
    """Tagged pointer analysis result."""

    tagged_pointers: List[TaggedPointerValue] = field(default_factory=list)
    isa_pointers: List[ISAPointer] = field(default_factory=list)
    findings: List[SecurityFinding] = field(default_factory=list)
    total_tagged: int = 0
    total_isa: int = 0
    pac_status: PACStatus = PACStatus.UNKNOWN
    has_obfuscation: bool = False
    obfuscation_coverage: float = 0.0
    unsafe_patterns_found: int = 0
    memory_safety_score: float = 100.0
    metadata: Dict[str, any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# TaggedPointerAnalyzer Class
# ---------------------------------------------------------------------------


class TaggedPointerAnalyzer:
    """
    Tagged pointer security analyzer for Objective-C runtime.

    Analyzes tagged pointer implementations and ISA pointers for
    memory safety and security issues.
    """

    def __init__(self) -> None:
        """Initialize tagged pointer analyzer."""
        self.logger = logging.getLogger(__name__)
        self.logger.debug("TaggedPointerAnalyzer initialized")

    def analyze(self, binary_content: bytes) -> TaggedPointerAnalysisResult:
        """
        Perform complete tagged pointer security analysis.

        Args:
            binary_content: Binary content

        Returns:
            TaggedPointerAnalysisResult with comprehensive findings
        """
        if not isinstance(binary_content, bytes):
            raise TypeError("binary_content must be bytes")

        result = TaggedPointerAnalysisResult()
        result.metadata["total_size"] = len(binary_content)

        # Detect tagged pointers
        tagged = self._detect_tagged_pointers(binary_content)
        result.tagged_pointers.extend(tagged)
        result.total_tagged = len(tagged)

        # Extract ISA pointers
        isa_ptrs = self._extract_isa_pointers(binary_content)
        result.isa_pointers.extend(isa_ptrs)
        result.total_isa = len(isa_ptrs)

        # Detect pointer authentication
        pac_status = self._detect_pointer_authentication(binary_content)
        result.pac_status = pac_status

        # Check obfuscation
        result.has_obfuscation = any(p.has_obfuscation for p in isa_ptrs)
        if result.total_isa > 0:
            obfuscated = len([p for p in isa_ptrs if p.has_obfuscation])
            result.obfuscation_coverage = obfuscated / result.total_isa

        # Find unsafe patterns
        unsafe_findings = self._find_unsafe_patterns(binary_content, tagged, isa_ptrs)
        result.findings.extend(unsafe_findings)
        result.unsafe_patterns_found = len(unsafe_findings)

        # Memory safety assessment
        type_confusion = self._detect_type_confusion(tagged)
        result.findings.extend(type_confusion)

        # Pointer authentication audit
        pac_findings = self._audit_pointer_authentication(isa_ptrs, pac_status)
        result.findings.extend(pac_findings)

        # Calculate memory safety score
        result.memory_safety_score = self._calculate_safety_score(
            result.has_obfuscation,
            result.pac_status,
            result.unsafe_patterns_found,
        )

        self.logger.info(
            f"Tagged pointer analysis complete: tagged={result.total_tagged}, "
            f"isa={result.total_isa}, findings={len(result.findings)}, "
            f"safety_score={result.memory_safety_score:.1f}"
        )
        return result

    def _detect_tagged_pointers(self, binary_content: bytes) -> List[TaggedPointerValue]:
        """
        Detect tagged pointer values in binary.

        Args:
            binary_content: Binary content

        Returns:
            List of detected tagged pointers
        """
        pointers = []

        # Look for tagged pointer markers
        for i in range(0, len(binary_content) - 7, 8):
            chunk = binary_content[i : i + 8]

            # Check high byte for tagged pointer markers
            high_byte = chunk[-1:] if len(chunk) > 0 else b"\x00"

            if high_byte in TAGGED_POINTER_MARKERS:
                try:
                    ptr_value = struct.unpack("<Q", chunk)[0]

                    # Extract tag bits (bits 60-63)
                    tag_bits = (ptr_value >> 60) & 0xF

                    # Determine type from marker
                    if high_byte == b"\xfe":
                        ptr_type = TaggedPointerType.NSNUMBER
                    elif high_byte == b"\xfd":
                        ptr_type = TaggedPointerType.NSDATE
                    elif high_byte == b"\xfc":
                        ptr_type = TaggedPointerType.NSSTRING
                    else:
                        ptr_type = TaggedPointerType.UNKNOWN

                    # Extract payload (bits 0-59)
                    payload = ptr_value & 0x0FFFFFFFFFFFFFFF

                    # Check for PAC signing
                    is_auth_signed = (ptr_value & (1 << 63)) != 0

                    pointer = TaggedPointerValue(
                        pointer_value=ptr_value,
                        pointer_type=ptr_type,
                        tag_bits=tag_bits,
                        payload=payload,
                        is_tagged=True,
                        is_auth_signed=is_auth_signed,
                        offset=i,
                    )
                    pointers.append(pointer)

                except (struct.error, ValueError) as e:
                    self.logger.debug(f"Failed to parse pointer at {i}: {e}")

        return pointers[:50]  # Limit to first 50 for analysis

    def _extract_isa_pointers(self, binary_content: bytes) -> List[ISAPointer]:
        """
        Extract and analyze ISA pointers.

        Args:
            binary_content: Binary content

        Returns:
            List of ISA pointer information
        """
        isa_pointers = []

        # Look for ISA pointer patterns (typically at object start)
        for i in range(0, len(binary_content) - 7, 8):
            chunk = binary_content[i : i + 8]

            try:
                ptr_value = struct.unpack("<Q", chunk)[0]

                # ISA pointers usually point to high addresses
                if ptr_value > 0x7000000000000000:
                    # Check for obfuscation key (OBJC_ISA_MASK)
                    obfuscation_mask = 0x00007FFFFFFFFFF8
                    has_obfuscation = (ptr_value & ~obfuscation_mask) != 0

                    # Extract class address
                    class_address = ptr_value & obfuscation_mask if has_obfuscation else ptr_value

                    # Check for PAC (bit 63)
                    pac_enabled = (ptr_value & (1 << 63)) != 0

                    isa = ISAPointer(
                        raw_value=ptr_value,
                        class_address=class_address,
                        has_obfuscation=has_obfuscation,
                        pac_enabled=pac_enabled,
                        obfuscation_key=0x00007FFFFFFFFFF8 if has_obfuscation else None,
                    )
                    isa_pointers.append(isa)

            except (struct.error, ValueError):
                pass

        return isa_pointers[:30]  # Limit to first 30

    def _detect_pointer_authentication(self, binary_content: bytes) -> PACStatus:
        """
        Detect pointer authentication usage.

        Args:
            binary_content: Binary content

        Returns:
            PAC status
        """
        try:
            content_str = binary_content.decode("utf-8", errors="ignore")

            # Look for PAC-related strings
            pac_indicators = [
                "ptrauth",
                "authi",
                "authib",
                "pacia",
                "pacib",
            ]

            pac_count = 0
            for indicator in pac_indicators:
                if indicator in content_str.lower():
                    pac_count += 1

            if pac_count >= 3:
                return PACStatus.ENABLED
            if pac_count > 0:
                return PACStatus.PARTIAL
            return PACStatus.DISABLED

        except Exception as e:
            self.logger.debug(f"PAC detection error: {e}")
            return PACStatus.UNKNOWN

    def _find_unsafe_patterns(
        self,
        binary_content: bytes,
        tagged: List[TaggedPointerValue],
        isa: List[ISAPointer],
    ) -> List[SecurityFinding]:
        """
        Find unsafe patterns in tagged pointer usage.

        Args:
            binary_content: Binary content
            tagged: Tagged pointer values
            isa: ISA pointers

        Returns:
            List of findings
        """
        findings = []

        try:
            content_str = binary_content.decode("utf-8", errors="ignore")

            for pattern_str, (desc, severity) in UNSAFE_PATTERNS.items():
                if re.search(pattern_str, content_str, re.IGNORECASE):
                    finding = SecurityFinding(
                        category="unsafe_pattern",
                        description=desc,
                        severity=severity,
                        evidence=[pattern_str],
                        cwe_id="CWE-682",
                    )
                    findings.append(finding)

        except Exception as e:
            self.logger.debug(f"Pattern detection error: {e}")

        # Check for tagged pointers without obfuscation in ISA
        unobfuscated_isa = [p for p in isa if not p.has_obfuscation]
        if unobfuscated_isa:
            finding = SecurityFinding(
                category="missing_obfuscation",
                description=f"{len(unobfuscated_isa)} ISA pointers without obfuscation",
                severity=FindingSeverity.MEDIUM,
                evidence=[f"0x{p.raw_value:016x}" for p in unobfuscated_isa[:3]],
                cwe_id="CWE-200",
            )
            findings.append(finding)

        return findings

    def _detect_type_confusion(self, tagged: List[TaggedPointerValue]) -> List[SecurityFinding]:
        """
        Detect type confusion vulnerabilities.

        Args:
            tagged: Tagged pointer values

        Returns:
            List of findings
        """
        findings = []

        if len(tagged) == 0:
            return findings

        # Check for multiple types in close memory
        type_distribution = {}
        for tp in tagged:
            type_distribution[tp.pointer_type] = type_distribution.get(tp.pointer_type, 0) + 1

        # If many different types mixed, could indicate type confusion
        if len(type_distribution) > 3:
            finding = SecurityFinding(
                category="potential_type_confusion",
                description=f"Multiple tagged pointer types ({len(type_distribution)}) in close memory regions",
                severity=FindingSeverity.MEDIUM,
                evidence=list(type_distribution.keys()),
                cwe_id="CWE-843",
                remediation="Validate pointer types before use, consider runtime type checking",
            )
            findings.append(finding)

        return findings

    def _audit_pointer_authentication(
        self, isa: List[ISAPointer], pac_status: PACStatus
    ) -> List[SecurityFinding]:
        """
        Audit pointer authentication implementation.

        Args:
            isa: ISA pointers
            pac_status: PAC status

        Returns:
            List of audit findings
        """
        findings = []

        if pac_status == PACStatus.DISABLED:
            finding = SecurityFinding(
                category="missing_pac",
                description="Pointer authentication not enabled",
                severity=FindingSeverity.HIGH,
                cwe_id="CWE-1025",
                remediation="Enable pointer authentication on ARM64e platforms",
            )
            findings.append(finding)

        # Check for mixed PAC implementation
        pac_enabled_count = len([p for p in isa if p.pac_enabled])
        if pac_enabled_count > 0 and pac_enabled_count < len(isa):
            finding = SecurityFinding(
                category="inconsistent_pac",
                description=f"Inconsistent PAC usage: {pac_enabled_count}/{len(isa)} pointers authenticated",
                severity=FindingSeverity.MEDIUM,
                cwe_id="CWE-1025",
            )
            findings.append(finding)

        return findings

    def _calculate_safety_score(
        self,
        has_obfuscation: bool,
        pac_status: PACStatus,
        unsafe_patterns: int,
    ) -> float:
        """
        Calculate memory safety score.

        Args:
            has_obfuscation: Whether obfuscation is present
            pac_status: Pointer authentication status
            unsafe_patterns: Number of unsafe patterns found

        Returns:
            Safety score (0-100)
        """
        score = 100.0

        # Deduct for missing obfuscation
        if not has_obfuscation:
            score -= 15.0

        # Deduct for PAC status
        if pac_status == PACStatus.DISABLED:
            score -= 20.0
        elif pac_status == PACStatus.PARTIAL:
            score -= 10.0

        # Deduct for unsafe patterns
        score -= unsafe_patterns * 5.0

        return max(0.0, min(100.0, score))

    # -----------------------------------------------------------------------
    # Helper Methods
    # -----------------------------------------------------------------------

    def get_summary(self, result: TaggedPointerAnalysisResult) -> Dict[str, any]:
        """
        Generate analysis summary.

        Args:
            result: Analysis result

        Returns:
            Summary dictionary
        """
        return {
            "total_tagged_pointers": result.total_tagged,
            "total_isa_pointers": result.total_isa,
            "pac_status": result.pac_status.value,
            "has_obfuscation": result.has_obfuscation,
            "obfuscation_coverage": f"{result.obfuscation_coverage * 100:.1f}%",
            "unsafe_patterns_found": result.unsafe_patterns_found,
            "total_findings": len(result.findings),
            "memory_safety_score": f"{result.memory_safety_score:.1f}",
        }
