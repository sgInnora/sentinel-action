#!/usr/bin/env python3
"""
Rootkit Detection Engine
=========================

Advanced rootkit detection system for binary analysis.
Detects rootkit characteristics including:
- System call table hooking
- Function/IAT hooking (32/64-bit)
- Hidden process techniques (process list manipulation)
- Rootkit family signature matching
- Kernel data structure manipulation
- Bootkit indicators
- Hypervisor-based rootkits

Architecture:
- Pattern-based signature matching
- Structural anomaly detection
- Behavioral indicators analysis
- Risk scoring (0-100)
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Tuple

from src.domain.types import Severity


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class RootkitType(Enum):
    """Rootkit classification types."""

    SYSCALL_HOOK = "syscall_hook"
    FUNCTION_HOOK = "function_hook"
    HIDDEN_PROCESS = "hidden_process"
    KERNEL_MODULE = "kernel_module"
    BOOTKIT = "bootkit"
    HYPERVISOR = "hypervisor"


# ---------------------------------------------------------------------------
# Rootkit Signatures Database
# ---------------------------------------------------------------------------

# Known rootkit family signatures (byte patterns)
ROOTKIT_SIGNATURES = {
    # Encase rootkit family
    "encase": (b"\x4b\x69\x6d\x50\x6f\x6c", "Encase rootkit signature"),
    # Hacker Defender (HxDef)
    "hacker_defender": (b"\x48\x78\x44\x65\x66", "Hacker Defender rootkit"),
    # Invisible Man family
    "invisible_man": (b"\x49\x4d\x52\x4f\x4f\x54", "Invisible Man rootkit"),
    # Sinowal/Zeus rootkit component
    "sinowal": (b"\x5a\x45\x55\x53\x5f\x52\x4f\x4f\x54", "Sinowal/Zeus rootkit"),
    # Alureon/TDL4 bootkit
    "alureon": (b"\x54\x44\x4c\x34", "Alureon/TDL4 bootkit"),
    # Rootkit.NK rootkit family
    "rootkit_nk": (b"\x52\x4b\x4e\x4b", "Rootkit.NK family"),
    # Careto (Equation Group)
    "careto": (b"\x43\x41\x52\x45\x54\x4f", "Careto advanced rootkit"),
}

# System call hooking patterns
SYSCALL_HOOK_PATTERNS = {
    # x86-64 syscall table modification
    "mov_rax_syscall_table": (rb"\x48\xc7\xc0", "MOV RAX, syscall_table"),
    "jmp_syscall_hook": (rb"\xff\xe0", "JMP RAX (syscall redirect)"),
    # x86 int 0x80 hook patterns
    "int_0x80_hook": (rb"\xcd\x80", "INT 0x80 syscall invocation"),
    "iret_hook": (rb"\xcf", "IRET hook indicator"),
    # Indirect jump through modified pointer
    "syscall_table_indirect": (rb"\xff\x14\x25", "Indirect JMP to syscall table"),
}

# Function hooking patterns (32-bit and 64-bit)
FUNCTION_HOOK_PATTERNS = {
    # x86 function prologue modifications
    "jmp_short": (rb"\xeb", "Short JMP (function hook)"),
    "jmp_long": (rb"\xe9", "Long JMP (function hook)"),
    "call_indirect": (rb"\xff\x15", "Indirect CALL (hook vector)"),
    # x64 MOV RAX + JMP patterns
    "mov_rax_jmp": (rb"\x48\xb8[\x00-\xff]{8}\xff\xe0", "MOV RAX; JMP RAX (hook)"),
    # IAT (Import Address Table) hooks
    "iat_hook": (rb"\xff\x25", "Indirect JMP (IAT hook)"),
    # Detour hook (5-byte replacement at function start)
    "detour_hook": (rb"\xe8", "CALL (detour hook)"),
}

# Hidden process detection patterns
HIDDEN_PROCESS_PATTERNS = {
    "unlink_list_entry": (rb"\x48\x8b\x48[\x00-\xff]", "Unlink from process list"),
    "list_manipulation": (rb"\x48\x89\x48[\x00-\xff]", "Modify list pointers"),
    "process_hiding": (rb"\x48\x85\xc0\x74", "Process presence check + jump"),
}

# Kernel manipulation patterns
KERNEL_PATTERNS = {
    "sdt_modification": (rb"\xff\x14\x25[\x00-\xff]{4}", "SDT (Service Descriptor Table) access"),
    "ssdt_hook": (rb"\x48\x8d\x15", "LEA to syscall array (SSDT)"),
    "kernel_module_load": (rb"\x48\xc7\xc7", "Kernel module load indicators"),
    "cr0_disable_wp": (rb"\x0f\x20\xc0\x83", "Disable WP (CR0) - kernel write bypass"),
}

# Bootkit indicators
BOOTKIT_PATTERNS = {
    "master_boot_record": (rb"\x55\xaa", "MBR signature"),
    "vbr_signature": (rb"\x42\x42", "VBR signature"),
    "bootloader_code": (rb"\xfc\x66\x31", "Bootloader entry pattern"),
}

# Hypervisor rootkit patterns
HYPERVISOR_PATTERNS = {
    "vmx_capability": (rb"\x0f\x01\xc1", "VMXON instruction"),
    "vmx_error": (rb"\x0f\x01\xc4", "VMXOFF instruction"),
    "cpuid_modification": (rb"\x0f\xa2", "CPUID instruction (hypervisor detection)"),
}


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class RootkitFinding:
    """Individual rootkit finding."""

    finding_type: RootkitType
    description: str
    severity: Severity
    offset: int = 0
    confidence: float = 0.8
    evidence: List[str] = field(default_factory=list)
    cwe_id: str = ""


@dataclass
class RootkitAnalysisResult:
    """Rootkit analysis result."""

    findings: List[RootkitFinding] = field(default_factory=list)
    rootkit_score: float = 0.0
    is_rootkit: bool = False
    rootkit_types: List[RootkitType] = field(default_factory=list)
    matched_signatures: List[str] = field(default_factory=list)
    analysis_metadata: dict = field(default_factory=dict)


# ---------------------------------------------------------------------------
# RootkitDetector Class
# ---------------------------------------------------------------------------


class RootkitDetector:
    """
    Rootkit detection engine.

    Performs comprehensive rootkit analysis on binary files including
    signature matching, behavioral pattern detection, and risk scoring.
    """

    def __init__(self) -> None:
        """Initialize rootkit detector."""
        self.logger = logging.getLogger(__name__)
        self.logger.debug("RootkitDetector initialized")

    def analyze(self, binary_data: bytes, file_type: str = "elf") -> RootkitAnalysisResult:
        """
        Perform complete rootkit analysis on binary data.

        Args:
            binary_data: Binary file content
            file_type: File format type (elf, pe, macho)

        Returns:
            RootkitAnalysisResult with comprehensive findings
        """
        if not isinstance(binary_data, bytes):
            raise TypeError("binary_data must be bytes")

        result = RootkitAnalysisResult()
        result.analysis_metadata["file_type"] = file_type
        result.analysis_metadata["binary_size"] = len(binary_data)

        # Run all detection methods
        self._detect_syscall_hooking(binary_data, result)
        self._detect_function_hooking(binary_data, result)
        self._detect_hidden_processes(binary_data, result)
        self._detect_rootkit_signatures(binary_data, result)
        self._detect_kernel_manipulation(binary_data, result)
        self._detect_bootkit(binary_data, result)
        self._detect_hypervisor_rootkit(binary_data, result)

        # Calculate overall rootkit score
        result.rootkit_score = self.calculate_rootkit_score(result.findings)
        result.is_rootkit = result.rootkit_score >= 50.0
        result.rootkit_types = list(set(f.finding_type for f in result.findings))

        self.logger.info(
            f"Rootkit analysis complete: score={result.rootkit_score:.1f}, "
            f"findings={len(result.findings)}"
        )
        return result

    def detect_syscall_hooking(self, binary_data: bytes) -> List[RootkitFinding]:
        """
        Detect system call table hooking attempts.

        Args:
            binary_data: Binary file content

        Returns:
            List of syscall hook findings
        """
        findings = []
        result = RootkitAnalysisResult()
        self._detect_syscall_hooking(binary_data, result)
        return result.findings

    def detect_function_hooking(self, binary_data: bytes) -> List[RootkitFinding]:
        """
        Detect function/IAT hooking.

        Args:
            binary_data: Binary file content

        Returns:
            List of function hook findings
        """
        findings = []
        result = RootkitAnalysisResult()
        self._detect_function_hooking(binary_data, result)
        return result.findings

    def detect_hidden_processes(self, binary_data: bytes) -> List[RootkitFinding]:
        """
        Detect hidden process techniques.

        Args:
            binary_data: Binary file content

        Returns:
            List of hidden process findings
        """
        findings = []
        result = RootkitAnalysisResult()
        self._detect_hidden_processes(binary_data, result)
        return result.findings

    def detect_rootkit_signatures(self, binary_data: bytes) -> List[RootkitFinding]:
        """
        Detect known rootkit family signatures.

        Args:
            binary_data: Binary file content

        Returns:
            List of signature match findings
        """
        findings = []
        result = RootkitAnalysisResult()
        self._detect_rootkit_signatures(binary_data, result)
        return result.findings

    def detect_kernel_manipulation(self, binary_data: bytes) -> List[RootkitFinding]:
        """
        Detect kernel data structure manipulation.

        Args:
            binary_data: Binary file content

        Returns:
            List of kernel manipulation findings
        """
        findings = []
        result = RootkitAnalysisResult()
        self._detect_kernel_manipulation(binary_data, result)
        return result.findings

    def calculate_rootkit_score(self, findings: List[RootkitFinding]) -> float:
        """
        Calculate comprehensive rootkit risk score (0-100).

        Args:
            findings: List of rootkit findings

        Returns:
            Risk score (0.0-100.0)
        """
        if not findings:
            return 0.0

        severity_weights = {
            Severity.CRITICAL: 25.0,
            Severity.HIGH: 15.0,
            Severity.MEDIUM: 8.0,
            Severity.LOW: 3.0,
            Severity.INFO: 1.0,
        }

        total_score = 0.0
        for finding in findings:
            weight = severity_weights.get(finding.severity, 0.0)
            confidence_adjustment = weight * finding.confidence
            total_score += confidence_adjustment

        # Normalize to 0-100 scale
        # Cap at 100 to avoid overflow
        return min(100.0, total_score)

    # -----------------------------------------------------------------------
    # Internal Detection Methods
    # -----------------------------------------------------------------------

    def _detect_syscall_hooking(self, binary_data: bytes, result: RootkitAnalysisResult) -> None:
        """Detect system call hooking patterns."""
        for pattern_name, (pattern, description) in SYSCALL_HOOK_PATTERNS.items():
            try:
                matches = list(re.finditer(pattern, binary_data))
                if matches:
                    for match in matches:
                        finding = RootkitFinding(
                            finding_type=RootkitType.SYSCALL_HOOK,
                            description=f"Detected: {description}",
                            severity=Severity.CRITICAL,
                            offset=match.start(),
                            confidence=0.85,
                            evidence=[pattern_name],
                            cwe_id="CWE-697",
                        )
                        result.findings.append(finding)
            except Exception as e:
                self.logger.debug(f"Pattern matching error for {pattern_name}: {e}")

    def _detect_function_hooking(self, binary_data: bytes, result: RootkitAnalysisResult) -> None:
        """Detect function/IAT hooking."""
        for pattern_name, (pattern, description) in FUNCTION_HOOK_PATTERNS.items():
            try:
                matches = list(re.finditer(pattern, binary_data))
                if matches:
                    for match in matches:
                        finding = RootkitFinding(
                            finding_type=RootkitType.FUNCTION_HOOK,
                            description=f"Detected: {description}",
                            severity=Severity.HIGH,
                            offset=match.start(),
                            confidence=0.75,
                            evidence=[pattern_name],
                            cwe_id="CWE-829",
                        )
                        result.findings.append(finding)
            except Exception as e:
                self.logger.debug(f"Pattern matching error for {pattern_name}: {e}")

    def _detect_hidden_processes(self, binary_data: bytes, result: RootkitAnalysisResult) -> None:
        """Detect hidden process techniques."""
        for pattern_name, (pattern, description) in HIDDEN_PROCESS_PATTERNS.items():
            try:
                matches = list(re.finditer(pattern, binary_data))
                if matches:
                    for match in matches:
                        finding = RootkitFinding(
                            finding_type=RootkitType.HIDDEN_PROCESS,
                            description=f"Detected: {description}",
                            severity=Severity.HIGH,
                            offset=match.start(),
                            confidence=0.80,
                            evidence=[pattern_name],
                            cwe_id="CWE-649",
                        )
                        result.findings.append(finding)
            except Exception as e:
                self.logger.debug(f"Pattern matching error for {pattern_name}: {e}")

    def _detect_rootkit_signatures(self, binary_data: bytes, result: RootkitAnalysisResult) -> None:
        """Detect known rootkit signatures."""
        for sig_name, (sig_pattern, description) in ROOTKIT_SIGNATURES.items():
            if sig_pattern in binary_data:
                offset = binary_data.find(sig_pattern)
                finding = RootkitFinding(
                    finding_type=RootkitType.KERNEL_MODULE,
                    description=f"Known signature: {description}",
                    severity=Severity.CRITICAL,
                    offset=offset,
                    confidence=0.95,
                    evidence=[sig_name],
                    cwe_id="CWE-506",
                )
                result.findings.append(finding)
                result.matched_signatures.append(sig_name)
                self.logger.warning(f"Known rootkit signature detected: {sig_name}")

    def _detect_kernel_manipulation(
        self, binary_data: bytes, result: RootkitAnalysisResult
    ) -> None:
        """Detect kernel data structure manipulation."""
        for pattern_name, (pattern, description) in KERNEL_PATTERNS.items():
            try:
                matches = list(re.finditer(pattern, binary_data))
                if matches:
                    for match in matches:
                        finding = RootkitFinding(
                            finding_type=RootkitType.KERNEL_MODULE,
                            description=f"Detected: {description}",
                            severity=Severity.CRITICAL,
                            offset=match.start(),
                            confidence=0.85,
                            evidence=[pattern_name],
                            cwe_id="CWE-697",
                        )
                        result.findings.append(finding)
            except Exception as e:
                self.logger.debug(f"Pattern matching error for {pattern_name}: {e}")

    def _detect_bootkit(self, binary_data: bytes, result: RootkitAnalysisResult) -> None:
        """Detect bootkit indicators."""
        for pattern_name, (pattern, description) in BOOTKIT_PATTERNS.items():
            try:
                matches = list(re.finditer(pattern, binary_data))
                if matches:
                    for match in matches:
                        finding = RootkitFinding(
                            finding_type=RootkitType.BOOTKIT,
                            description=f"Detected: {description}",
                            severity=Severity.CRITICAL,
                            offset=match.start(),
                            confidence=0.70,
                            evidence=[pattern_name],
                            cwe_id="CWE-506",
                        )
                        result.findings.append(finding)
            except Exception as e:
                self.logger.debug(f"Pattern matching error for {pattern_name}: {e}")

    def _detect_hypervisor_rootkit(self, binary_data: bytes, result: RootkitAnalysisResult) -> None:
        """Detect hypervisor-based rootkit indicators."""
        for pattern_name, (pattern, description) in HYPERVISOR_PATTERNS.items():
            try:
                matches = list(re.finditer(pattern, binary_data))
                if matches:
                    for match in matches:
                        finding = RootkitFinding(
                            finding_type=RootkitType.HYPERVISOR,
                            description=f"Detected: {description}",
                            severity=Severity.HIGH,
                            offset=match.start(),
                            confidence=0.65,
                            evidence=[pattern_name],
                            cwe_id="CWE-693",
                        )
                        result.findings.append(finding)
            except Exception as e:
                self.logger.debug(f"Pattern matching error for {pattern_name}: {e}")
