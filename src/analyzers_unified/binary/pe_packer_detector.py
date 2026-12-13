#!/usr/bin/env python3

"""
PE Packer/Protector Detection Engine
====================================

Advanced detection engine for PE executable packers and protectors:
- Signature-based detection (section names, entry point patterns)
- Entropy analysis for packed/encrypted sections
- Import table anomaly detection
- PE overlay detection
- Version detection (UPX, VMProtect v1-v3, etc.)
- .NET protection detection (ConfuserEx, SmartAssembly, Dotfuscator)

Detection Methods:
1. Section Name Matching: Known packer section names (UPX0/1, .vmp0/1, .themida, etc.)
2. Entry Point Analysis: EP signature bytes and located section
3. Entropy Analysis: High entropy (>7.0) indicates compression/encryption
4. Section Permissions: Suspicious combinations (RWX) are strong indicators
5. Import Anomalies: Minimal imports (only LoadLibrary/GetProcAddress)
6. PE Overlay: File size > sum of sections
7. Timestamp Analysis: Suspicious/forged timestamps

Author: Innora-Sentinel Team
Date: 2026-02-13
Version: 1.0.0
"""

import enum
import logging
import math
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


class PackerType(enum.Enum):
    """Enumeration of known PE packer/protector types."""

    # Commercial/Freeware Packers
    UPX = "upx"
    VMPROTECT = "vmprotect"
    THEMIDA = "themida"
    WINLICENSE = "winlicense"
    ASPACK = "aspack"
    PECOMPACT = "pecompact"
    MPRESS = "mpress"
    NSPACK = "nspack"
    PETITE = "petite"
    FSG = "fsg"

    # .NET Protectors
    CONFUSEREX = "confuserex"
    DE4DOT_TARGET = "de4dot_target"
    SMARTASSEMBLY = "smartassembly"
    DOTFUSCATOR = "dotfuscator"

    # Virtualization
    CODE_VIRTUALIZER = "code_virtualizer"

    # Generic Detection
    GENERIC_PACKER = "generic_packer"
    UNKNOWN_PACKER = "unknown_packer"


class PackerConfidence(enum.Enum):
    """Confidence levels for packer detection."""

    HIGH = "high"  # 0.85-1.0
    MEDIUM = "medium"  # 0.60-0.84
    LOW = "low"  # 0.30-0.59


@dataclass
class PackerEvidence:
    """Individual evidence item for packer detection."""

    evidence_type: (
        str  # "section_name", "entropy", "import", "ep_signature", "overlay", "permissions"
    )
    description: str
    confidence_boost: float  # 0.0-0.3 (added to base confidence)
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return asdict(self)


@dataclass
class PackerDetection:
    """Single packer detection result."""

    packer_type: PackerType
    confidence: float  # 0.0-1.0
    version_hint: Optional[str] = None
    evidence: List[PackerEvidence] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        result = asdict(self)
        result["packer_type"] = self.packer_type.value
        result["evidence"] = [e.to_dict() for e in self.evidence]
        return result


@dataclass
class EntropyInfo:
    """Section entropy analysis information."""

    section_name: str
    entropy: float
    size: int
    is_high_entropy: bool = False
    is_suspicious: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return asdict(self)


@dataclass
class ImportAnalysis:
    """Import table analysis."""

    total_dlls: int
    total_imports: int
    suspicious_imports: List[str]
    only_kernel32: bool
    only_system_dlls: bool
    import_ratio: float  # imports / file_size

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return asdict(self)


@dataclass
class PEPackerResult:
    """Complete PE packer analysis result."""

    is_packed: bool
    confidence: float  # Average confidence across detections
    detections: List[PackerDetection] = field(default_factory=list)
    entropy_info: List[EntropyInfo] = field(default_factory=list)
    import_analysis: Optional[ImportAnalysis] = None
    overlay_size: int = 0
    suspicious_permissions: List[str] = field(default_factory=list)
    analysis_time: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        result = asdict(self)
        result["detections"] = [d.to_dict() for d in self.detections]
        result["entropy_info"] = [e.to_dict() for e in self.entropy_info]
        if self.import_analysis:
            result["import_analysis"] = self.import_analysis.to_dict()
        return result


class PEPackerDetector:
    """PE Packer/Protector Detection Engine."""

    def __init__(self) -> None:
        """Initialize detector with signature definitions."""
        self._init_packer_signatures()
        self._init_section_patterns()
        self._init_ep_signatures()

    def _init_packer_signatures(self) -> None:
        """Initialize comprehensive packer signatures."""

        # UPX (Ultimate Packer for eXecutables)
        self.upx_signatures = {
            "section_names": [r"^UPX[0-9]", r"^\.upx", r"^UPX!$"],
            "ep_signatures": [
                b"\x60\xbe\x00\x10\x40",  # UPX v3
                b"\x55\x8b\xec\x83\xec",  # UPX v1/v2
            ],
            "imports_only": False,
            "version_hints": {
                b"\x60\xbe\x00\x10\x40": "3.x",
                b"\x55\x8b\xec\x83\xec": "1.x-2.x",
            },
        }

        # VMProtect
        self.vmprotect_signatures = {
            "section_names": [r"^\.vmp0", r"^\.vmp1", r"^\.vmp2", r"^\.vmprotect"],
            "ep_signatures": [
                b"\x55\x8b\xec\x64\xa1",  # VMProtect common
            ],
            "imports_only": True,
            "version_hints": {
                b"\x55\x8b\xec\x64\xa1": "v1-v3",
            },
        }

        # Themida / WinLicense (Oreans)
        self.themida_signatures = {
            "section_names": [r"^\.themida", r"^\.winlicense", r"^\.oreans"],
            "ep_signatures": [
                b"\x55\x8b\xec\x64\x64\x64",  # Themida pattern
            ],
            "imports_only": True,
            "version_hints": {},
        }

        # ASPack
        self.aspack_signatures = {
            "section_names": [r"^ASPack", r"^\.aspack"],
            "ep_signatures": [
                b"\x55\x8b\xec\x83\xc4\xfc",  # ASPack common
            ],
            "imports_only": True,
            "version_hints": {},
        }

        # PECompact
        self.pecompact_signatures = {
            "section_names": [r"^PECompact", r"^\.pecompact"],
            "ep_signatures": [],
            "imports_only": True,
            "version_hints": {},
        }

        # MPRESS
        self.mpress_signatures = {
            "section_names": [r"^\.mpress", r"^MPRESS"],
            "ep_signatures": [
                b"\x55\x8b\xec\x83\xc4\x80",  # MPRESS pattern
            ],
            "imports_only": True,
            "version_hints": {},
        }

        # NSPack
        self.nspack_signatures = {
            "section_names": [r"^NSPack", r"^\.nspack"],
            "ep_signatures": [],
            "imports_only": True,
            "version_hints": {},
        }

        # PEtite
        self.petite_signatures = {
            "section_names": [r"^PEtite", r"^\.petite"],
            "ep_signatures": [],
            "imports_only": True,
            "version_hints": {},
        }

        # FSG (Fast Self-Generated)
        self.fsg_signatures = {
            "section_names": [r"^FSG", r"^\.fsg"],
            "ep_signatures": [
                b"\x57\x55\x8b\xec\x83",  # FSG pattern
            ],
            "imports_only": True,
            "version_hints": {},
        }

        # .NET Protectors
        self.confuserex_signatures = {
            "section_names": [r"^\.confuser"],
            "ep_signatures": [],
            "imports_only": False,
            "version_hints": {},
        }

        self.smartassembly_signatures = {
            "section_names": [r"^\.smartassembly"],
            "ep_signatures": [],
            "imports_only": False,
            "version_hints": {},
        }

        self.dotfuscator_signatures = {
            "section_names": [r"^\.dotfuscated"],
            "ep_signatures": [],
            "imports_only": False,
            "version_hints": {},
        }

        # Code Virtualizer
        self.code_virtualizer_signatures = {
            "section_names": [r"^\.code_virtualizer"],
            "ep_signatures": [],
            "imports_only": True,
            "version_hints": {},
        }

    def _init_section_patterns(self) -> None:
        """Initialize section pattern matching."""
        self.packer_section_patterns = {
            PackerType.UPX: self.upx_signatures,
            PackerType.VMPROTECT: self.vmprotect_signatures,
            PackerType.THEMIDA: self.themida_signatures,
            PackerType.ASPACK: self.aspack_signatures,
            PackerType.PECOMPACT: self.pecompact_signatures,
            PackerType.MPRESS: self.mpress_signatures,
            PackerType.NSPACK: self.nspack_signatures,
            PackerType.PETITE: self.petite_signatures,
            PackerType.FSG: self.fsg_signatures,
            PackerType.CONFUSEREX: self.confuserex_signatures,
            PackerType.SMARTASSEMBLY: self.smartassembly_signatures,
            PackerType.DOTFUSCATOR: self.dotfuscator_signatures,
            PackerType.CODE_VIRTUALIZER: self.code_virtualizer_signatures,
        }

    def _init_ep_signatures(self) -> None:
        """Initialize entry point signatures."""
        pass  # Already in packer signatures

    def detect(self, pe_info: Dict[str, Any]) -> PEPackerResult:
        """
        Detect packers in PE executable.

        Args:
            pe_info: Dictionary containing PE information:
                - sections: List[Dict] with name, entropy, size, flags, virtual_size
                - entry_point_section: str
                - entry_point_bytes: str (hex format)
                - imports: Dict[str, List[str]]
                - overlay_size: int
                - timestamp: int
                - file_size: int
                - dotnet: bool
                - machine: str ("I386", "AMD64", "ARM64")

        Returns:
            PEPackerResult with all detection information
        """
        result = PEPackerResult(is_packed=False, confidence=0.0)

        # Analyze sections for packer signatures
        detections = self._detect_by_sections(pe_info)

        # Analyze entry point
        detections.extend(self._detect_by_entry_point(pe_info))

        # Analyze entropy
        entropy_info = self._analyze_entropy(pe_info)
        result.entropy_info = entropy_info
        detections.extend(self._detect_by_entropy(entropy_info))

        # Analyze imports
        import_analysis = self._analyze_imports(pe_info)
        result.import_analysis = import_analysis
        detections.extend(self._detect_by_imports(import_analysis))

        # Check permissions
        suspicious_perms = self._check_suspicious_permissions(pe_info)
        result.suspicious_permissions = suspicious_perms
        if suspicious_perms:
            detections.extend(self._detect_by_permissions(suspicious_perms))

        # Check overlay
        overlay_size = pe_info.get("overlay_size", 0)
        result.overlay_size = overlay_size
        if overlay_size > 0:
            detections.extend(self._detect_by_overlay(overlay_size))

        # Check timestamp
        detections.extend(self._detect_by_timestamp(pe_info))

        # Remove duplicates and sort by confidence
        unique_detections = self._deduplicate_detections(detections)
        unique_detections.sort(key=lambda x: x.confidence, reverse=True)

        result.detections = unique_detections
        result.is_packed = len(unique_detections) > 0
        result.confidence = (
            sum(d.confidence for d in unique_detections) / len(unique_detections)
            if unique_detections
            else 0.0
        )

        return result

    def _detect_by_sections(self, pe_info: Dict[str, Any]) -> List[PackerDetection]:
        """Detect packers by section names."""
        detections = []
        sections = pe_info.get("sections", [])

        for section in sections:
            section_name = section.get("name", "").strip()

            for packer_type, sigs in self.packer_section_patterns.items():
                for pattern in sigs["section_names"]:
                    if re.search(pattern, section_name, re.IGNORECASE):
                        evidence = [
                            PackerEvidence(
                                evidence_type="section_name",
                                description=f"Known packer section name: {section_name}",
                                confidence_boost=0.30,
                                details={
                                    "section_name": section_name,
                                    "pattern": pattern,
                                },
                            )
                        ]

                        detection = PackerDetection(
                            packer_type=packer_type,
                            confidence=0.75,
                            evidence=evidence,
                        )
                        detections.append(detection)
                        break

        return detections

    def _detect_by_entry_point(self, pe_info: Dict[str, Any]) -> List[PackerDetection]:
        """Detect packers by entry point signature."""
        detections = []
        ep_bytes_hex = pe_info.get("entry_point_bytes", "")
        ep_section = pe_info.get("entry_point_section", "")

        if not ep_bytes_hex:
            return detections

        # Convert hex string to bytes
        try:
            ep_bytes = bytes.fromhex(ep_bytes_hex.replace(" ", ""))
        except (ValueError, AttributeError):
            return detections

        for packer_type, sigs in self.packer_section_patterns.items():
            for sig_bytes in sigs["ep_signatures"]:
                if ep_bytes.startswith(sig_bytes):
                    evidence = [
                        PackerEvidence(
                            evidence_type="ep_signature",
                            description=f"Entry point matches {packer_type.value} signature",
                            confidence_boost=0.25,
                            details={
                                "ep_section": ep_section,
                                "signature_match": sig_bytes.hex(),
                            },
                        )
                    ]

                    version = sigs["version_hints"].get(sig_bytes)
                    detection = PackerDetection(
                        packer_type=packer_type,
                        confidence=0.70,
                        version_hint=version,
                        evidence=evidence,
                    )
                    detections.append(detection)

        return detections

    def _analyze_entropy(self, pe_info: Dict[str, Any]) -> List[EntropyInfo]:
        """Analyze entropy of sections."""
        entropy_info = []
        sections = pe_info.get("sections", [])

        for section in sections:
            name = section.get("name", "")
            entropy = section.get("entropy", 0.0)
            size = section.get("size", 0)

            info = EntropyInfo(
                section_name=name,
                entropy=entropy,
                size=size,
                is_high_entropy=entropy > 7.0,
                is_suspicious=entropy > 7.5,
            )
            entropy_info.append(info)

        return entropy_info

    def _detect_by_entropy(self, entropy_info: List[EntropyInfo]) -> List[PackerDetection]:
        """Detect packers by high entropy sections."""
        detections = []
        high_entropy_count = sum(1 for e in entropy_info if e.is_high_entropy)

        if high_entropy_count >= 2:
            evidence = [
                PackerEvidence(
                    evidence_type="entropy",
                    description=f"Multiple high-entropy sections ({high_entropy_count}) suggest packing/encryption",
                    confidence_boost=0.15,
                    details={
                        "high_entropy_sections": [
                            {"name": e.section_name, "entropy": e.entropy}
                            for e in entropy_info
                            if e.is_high_entropy
                        ]
                    },
                )
            ]

            detection = PackerDetection(
                packer_type=PackerType.GENERIC_PACKER,
                confidence=0.65,
                evidence=evidence,
            )
            detections.append(detection)

        return detections

    def _analyze_imports(self, pe_info: Dict[str, Any]) -> ImportAnalysis:
        """Analyze import table."""
        imports = pe_info.get("imports", {})
        file_size = pe_info.get("file_size", 1)

        total_dlls = len(imports)
        total_imports = sum(len(apis) for apis in imports.values())

        # Suspicious imports: only LoadLibrary, GetProcAddress, VirtualProtect
        suspicious_imports = []
        kernel32_apis = []
        non_system_dlls = []

        system_dlls = {
            "kernel32.dll",
            "ntdll.dll",
            "msvcrt.dll",
            "advapi32.dll",
            "user32.dll",
            "gdi32.dll",
            "shell32.dll",
            "comdlg32.dll",
            "shlwapi.dll",
            "ole32.dll",
            "oleaut32.dll",
            "comctl32.dll",
            "ws2_32.dll",
            "wininet.dll",
        }

        for dll, apis in imports.items():
            dll_lower = dll.lower()

            if "kernel32" in dll_lower:
                kernel32_apis.extend(apis)
            elif not any(sys_dll in dll_lower for sys_dll in system_dlls):
                non_system_dlls.append(dll)

        # Check for suspicious API patterns
        risky_apis = {"LoadLibraryA", "LoadLibraryW", "GetProcAddress", "VirtualProtect"}
        for dll, apis in imports.items():
            for api in apis:
                if api in risky_apis:
                    suspicious_imports.append(f"{dll}::{api}")

        only_kernel32 = len(imports) <= 1 and "kernel32" in " ".join(imports.keys()).lower()
        # only_system_dlls is True if all imports are from known system DLLs or if imports is empty
        only_system_dlls = len(imports) == 0 or all(
            any(sys_dll in dll.lower() for sys_dll in system_dlls) for dll in imports.keys()
        )

        import_ratio = total_imports / file_size if file_size > 0 else 0

        return ImportAnalysis(
            total_dlls=total_dlls,
            total_imports=total_imports,
            suspicious_imports=suspicious_imports,
            only_kernel32=only_kernel32,
            only_system_dlls=only_system_dlls,
            import_ratio=import_ratio,
        )

    def _detect_by_imports(self, import_analysis: ImportAnalysis) -> List[PackerDetection]:
        """Detect packers by import table anomalies."""
        detections = []

        # Minimal imports (only kernel32 or system DLLs) - but only if there are actual imports
        if import_analysis.total_dlls > 0 and (
            import_analysis.only_kernel32
            or (import_analysis.only_system_dlls and import_analysis.total_dlls <= 2)
        ):
            evidence = [
                PackerEvidence(
                    evidence_type="import",
                    description="Minimal imports (only system DLLs) suggest packing",
                    confidence_boost=0.20,
                    details={
                        "total_dlls": import_analysis.total_dlls,
                        "total_imports": import_analysis.total_imports,
                    },
                )
            ]

            detection = PackerDetection(
                packer_type=PackerType.GENERIC_PACKER,
                confidence=0.60,
                evidence=evidence,
            )
            detections.append(detection)

        # High ratio of risky API imports
        risky_ratio = len(import_analysis.suspicious_imports) / (import_analysis.total_imports + 1)
        if risky_ratio > 0.3:
            evidence = [
                PackerEvidence(
                    evidence_type="import",
                    description=f"High ratio of risky APIs ({risky_ratio:.1%})",
                    confidence_boost=0.15,
                    details={
                        "risky_api_count": len(import_analysis.suspicious_imports),
                        "total_imports": import_analysis.total_imports,
                    },
                )
            ]

            detection = PackerDetection(
                packer_type=PackerType.GENERIC_PACKER,
                confidence=0.55,
                evidence=evidence,
            )
            detections.append(detection)

        return detections

    def _check_suspicious_permissions(self, pe_info: Dict[str, Any]) -> List[str]:
        """Check for suspicious section permissions."""
        suspicious = []
        sections = pe_info.get("sections", [])

        for section in sections:
            flags = section.get("flags", "")
            has_read = "r" in flags.lower()
            has_write = "w" in flags.lower()
            has_execute = "x" in flags.lower()

            # RWX is highly suspicious
            if has_read and has_write and has_execute:
                suspicious.append(f"{section.get('name', 'unknown')}: RWX")

        return suspicious

    def _detect_by_permissions(self, suspicious_perms: List[str]) -> List[PackerDetection]:
        """Detect packers by suspicious permissions."""
        detections = []

        if suspicious_perms:
            evidence = [
                PackerEvidence(
                    evidence_type="permissions",
                    description=f"Suspicious section permissions detected: {', '.join(suspicious_perms[:3])}",
                    confidence_boost=0.25,
                    details={"suspicious_sections": suspicious_perms},
                )
            ]

            detection = PackerDetection(
                packer_type=PackerType.GENERIC_PACKER,
                confidence=0.70,
                evidence=evidence,
            )
            detections.append(detection)

        return detections

    def _detect_by_overlay(self, overlay_size: int) -> List[PackerDetection]:
        """Detect packers by overlay presence."""
        detections = []

        if overlay_size > 0:
            evidence = [
                PackerEvidence(
                    evidence_type="overlay",
                    description=f"PE overlay detected ({overlay_size} bytes) - possible packed data",
                    confidence_boost=0.15,
                    details={"overlay_size": overlay_size},
                )
            ]

            detection = PackerDetection(
                packer_type=PackerType.GENERIC_PACKER,
                confidence=0.55,
                evidence=evidence,
            )
            detections.append(detection)

        return detections

    def _detect_by_timestamp(self, pe_info: Dict[str, Any]) -> List[PackerDetection]:
        """Detect packers by suspicious timestamps."""
        detections = []
        timestamp = pe_info.get("timestamp", 0)

        if timestamp == 0:
            evidence = [
                PackerEvidence(
                    evidence_type="timestamp",
                    description="Zero timestamp (1970-01-01) is suspicious",
                    confidence_boost=0.10,
                    details={"timestamp": timestamp},
                )
            ]

            detection = PackerDetection(
                packer_type=PackerType.GENERIC_PACKER,
                confidence=0.45,
                evidence=evidence,
            )
            detections.append(detection)

        return detections

    def _deduplicate_detections(self, detections: List[PackerDetection]) -> List[PackerDetection]:
        """Remove duplicate packer detections, keeping highest confidence."""
        seen = {}

        for detection in detections:
            packer_key = detection.packer_type.value

            if packer_key not in seen or detection.confidence > seen[packer_key].confidence:
                seen[packer_key] = detection

        return list(seen.values())

    @staticmethod
    def calculate_entropy(data: bytes) -> float:
        """
        Calculate Shannon entropy of binary data.

        Args:
            data: Binary data

        Returns:
            Entropy value (0.0 to 8.0 for bytes)
        """
        if not data:
            return 0.0

        byte_counts = [0] * 256
        for byte in data:
            byte_counts[byte] += 1

        entropy = 0.0
        data_len = len(data)
        for count in byte_counts:
            if count > 0:
                probability = count / data_len
                entropy -= probability * math.log2(probability)

        return entropy
