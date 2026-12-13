#!/usr/bin/env python3

"""
Self-Modifying Code Detector module for Rever-APK.

This module provides detection capabilities for various types of self-modifying code
techniques commonly used in malware, packers, and obfuscated software.
"""

import asyncio
import collections
import enum
import logging
import math
import os
import re
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# Try to import optional dependencies
try:
    import lief

    HAS_LIEF = True
except ImportError:
    HAS_LIEF = False

try:
    from src.analyzers_unified.adapters.radare2.pool import get_pooled_r2

    HAS_R2PIPE = True
except ImportError:
    get_pooled_r2 = None
    HAS_R2PIPE = False

try:
    import capstone

    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False

try:
    from src.analyzers_unified.binary.utils.entropy_calculator import calculate_entropy

    HAS_ENTROPY_CALCULATOR = True
except ImportError:
    HAS_ENTROPY_CALCULATOR = False

# Set up logger
logger = logging.getLogger(__name__)


class CodeModificationType(enum.Enum):
    """Enumeration of different self-modifying code techniques."""

    CODE_PATCHING = "code_patching"  # Modifying existing code in memory
    RUNTIME_GENERATION = "runtime_code_generation"  # Creating new code at runtime
    JIT_COMPILATION = "jit_compilation"  # Just-In-Time compilation
    SELF_DECRYPTION = "self_decryption"  # Encrypted code that decrypts at runtime
    METAMORPHIC_CODE = "metamorphic_code"  # Code that changes its structure at runtime
    UNPACKING = "unpacking"  # Runtime unpacking of packed code
    CODE_INJECTION = "code_injection"  # Injecting code into memory regions
    CODE_TRANSPOSITION = "code_transposition"  # Moving code around in memory
    PROTECTION_MODIFICATION = "protection_modification"  # Changing memory protection at runtime


class ModificationEvidence:
    """Class to store evidence of self-modifying code."""

    def __init__(self, modification_type: CodeModificationType) -> None:
        """Initialize modification evidence."""
        self.modification_type = modification_type
        self.functions: List[str] = []
        self.strings: List[str] = []
        self.patterns: List[str] = []
        self.addresses: Dict[str, int] = {}
        self.entropy: float = 0.0
        self.confidence: float = 0.0
        self.details: Dict[str, Any] = {}
        self.file_path: Optional[str] = None
        self.detection_method: Optional[str] = None

    def add_function(self, function_name: str) -> None:
        """Add function evidence."""
        if function_name not in self.functions:
            self.functions.append(function_name)

    def add_string(self, string_value: str) -> None:
        """Add string evidence."""
        if string_value not in self.strings:
            self.strings.append(string_value)

    def add_pattern(self, pattern: str) -> None:
        """Add pattern evidence."""
        if pattern not in self.patterns:
            self.patterns.append(pattern)

    def add_address(self, name: str, address: int) -> None:
        """Add address evidence."""
        self.addresses[name] = address

    def set_entropy(self, entropy: float) -> None:
        """Set entropy value."""
        self.entropy = entropy

    def set_confidence(self, confidence: float) -> None:
        """Set confidence level for this evidence."""
        self.confidence = max(0.0, min(1.0, confidence))  # Clamp between 0 and 1

    def add_detail(self, key: str, value: Any) -> None:
        """Add detailed information."""
        self.details[key] = value

    def to_dict(self) -> Dict[str, Any]:
        """Convert evidence to dictionary format."""
        return {
            "modification_type": self.modification_type.value,
            "functions": self.functions,
            "strings": self.strings,
            "patterns": self.patterns,
            "addresses": self.addresses,
            "entropy": self.entropy,
            "confidence": self.confidence,
            "details": self.details,
            "file_path": self.file_path,
            "detection_method": self.detection_method,
        }

    def __str__(self) -> str:
        """String representation of the evidence."""
        return (
            f"ModificationEvidence(type={self.modification_type.value}, "
            f"confidence={self.confidence:.2f}, "
            f"functions={len(self.functions)}, "
            f"strings={len(self.strings)}, "
            f"entropy={self.entropy:.4f})"
        )


class SelfModifyingCodeDetector:
    """Detector for various self-modifying code techniques."""

    def __init__(self) -> None:
        """Initialize the self-modifying code detector."""
        self.detected_techniques: List[CodeModificationType] = []
        self.modification_evidence: List[ModificationEvidence] = []

        # Define signature patterns for different code modification techniques
        self._signature_patterns = {
            CodeModificationType.CODE_PATCHING: {
                "functions": [
                    "VirtualProtect",
                    "VirtualProtectEx",
                    "mprotect",
                    "NtProtectVirtualMemory",
                    "memcpy",
                    "memset",
                    "WriteProcessMemory",
                    "RtlMoveMemory",
                ],
                "strings": [
                    "PAGE_EXECUTE_READWRITE",
                    "PAGE_EXECUTE_WRITECOPY",
                    "PROT_EXEC",
                    "PROT_WRITE",
                    "MEM_COMMIT",
                    "MEM_RESERVE",
                ],
                "patterns": [
                    r"VirtualProtect.*memcpy.*VirtualProtect",
                    r"mprotect.*memcpy.*mprotect",
                    r"WriteProcessMemory.*0x.*",
                ],
            },
            CodeModificationType.RUNTIME_GENERATION: {
                "functions": [
                    "VirtualAlloc",
                    "VirtualAllocEx",
                    "mmap",
                    "HeapAlloc",
                    "malloc",
                    "valloc",
                    "WriteProcessMemory",
                    "CreateRemoteThread",
                ],
                "strings": [
                    "PAGE_EXECUTE_READWRITE",
                    "PAGE_EXECUTE_WRITECOPY",
                    "PROT_EXEC",
                    "PROT_WRITE",
                    "MEM_COMMIT",
                    "MEM_RESERVE",
                    "MAP_ANONYMOUS",
                    "MAP_PRIVATE",
                ],
                "patterns": [
                    r"VirtualAlloc.*PAGE_EXECUTE_READWRITE.*memcpy",
                    r"mmap.*PROT_EXEC.*memcpy",
                    r"0x[0-9A-Fa-f]{2}(,\s*0x[0-9A-Fa-f]{2}){5,}",  # Potential shellcode
                ],
            },
            CodeModificationType.JIT_COMPILATION: {
                "functions": [
                    "VirtualAlloc",
                    "mmap",
                    "dlopen",
                    "dlsym",
                    "CreateFileMapping",
                    "MapViewOfFile",
                    "mprotect",
                    "VirtualProtect",
                ],
                "strings": [
                    "JIT",
                    "Just-In-Time",
                    "Compiler",
                    "Compilation",
                    "PROT_EXEC",
                    "MAP_JIT",
                    "RTLD_NOW",
                    "RTLD_LAZY",
                    "PAGE_EXECUTE_READWRITE",
                ],
                "patterns": [
                    r"mmap.*PROT_EXEC.*PROT_WRITE",
                    r"VirtualAlloc.*PAGE_EXECUTE_READWRITE",
                    r"JIT.*Compiler",
                ],
            },
            CodeModificationType.SELF_DECRYPTION: {
                "functions": [
                    "VirtualAlloc",
                    "VirtualProtect",
                    "memcpy",
                    "XOR",
                    "decrypt",
                    "RC4",
                    "AES",
                    "crypt",
                ],
                "strings": [
                    "Decrypt",
                    "Decryption",
                    "Encoder",
                    "Decoder",
                    "XOR",
                    "RC4",
                    "AES",
                    "DES",
                    "Blowfish",
                    "0x[0-9A-Fa-f]+",
                    "key",
                    "iv",
                ],
                "patterns": [
                    r"(?:xor|XOR).*(?:eax|ebx|ecx|edx|esi|edi)",
                    r"(?:for|while).*\^.*(?:0x[0-9A-Fa-f]+)",
                    r"VirtualAlloc.*for.*\^.*\(\)",
                ],
            },
            CodeModificationType.METAMORPHIC_CODE: {
                "functions": [
                    "VirtualAlloc",
                    "mmap",
                    "rand",
                    "random",
                    "srand",
                    "time",
                    "memcpy",
                    "memset",
                    "call",
                ],
                "strings": [
                    "Transform",
                    "Mutation",
                    "Metamorphic",
                    "Variant",
                    "NOP",
                    "sled",
                    "opcode",
                    "instruction",
                ],
                "patterns": [
                    r"rand.*opcode",
                    r"rand.*memcpy.*VirtualAlloc",
                    r"srand.*time.*NOP",
                    r"VirtualAlloc.*PAGE_EXECUTE_READWRITE.*random",
                ],
            },
            CodeModificationType.UNPACKING: {
                "functions": [
                    "VirtualAlloc",
                    "mmap",
                    "LoadLibrary",
                    "GetProcAddress",
                    "dlopen",
                    "dlsym",
                    "inflate",
                    "uncompress",
                    "unpack",
                ],
                "strings": [
                    "Unpacker",
                    "Packer",
                    "Stub",
                    "Decompressor",
                    "Loader",
                    "UPX",
                    "Original",
                    "Compressed",
                    "Unpacking",
                    "Section",
                    "Resource",
                ],
                "patterns": [
                    r"VirtualAlloc.*memcpy.*GetProcAddress",
                    r"LoadLibrary.*GetProcAddress.*call",
                    r"mmap.*PROT_EXEC.*\w+_end - \w+_start",
                ],
            },
            CodeModificationType.PROTECTION_MODIFICATION: {
                "functions": [
                    "VirtualProtect",
                    "VirtualProtectEx",
                    "mprotect",
                    "NtProtectVirtualMemory",
                    "VirtualQueryEx",
                    "VirtualQuery",
                    "GetModuleHandle",
                ],
                "strings": [
                    "PAGE_EXECUTE_READWRITE",
                    "PAGE_EXECUTE_WRITECOPY",
                    "PAGE_READWRITE",
                    "PAGE_EXECUTE",
                    "PAGE_READONLY",
                    "PROT_EXEC",
                    "PROT_WRITE",
                    "PROT_READ",
                ],
                "patterns": [
                    r"VirtualProtect.*PAGE_EXECUTE_READWRITE.*VirtualProtect.*PAGE",
                    r"mprotect.*PROT_EXEC.*PROT_WRITE.*mprotect.*PROT",
                    r"GetModuleHandle.*VirtualProtect",
                ],
            },
        }

        # Minimum function match thresholds for each technique
        self._min_function_matches = {
            CodeModificationType.CODE_PATCHING: 2,
            CodeModificationType.RUNTIME_GENERATION: 2,
            CodeModificationType.JIT_COMPILATION: 2,
            CodeModificationType.SELF_DECRYPTION: 2,
            CodeModificationType.METAMORPHIC_CODE: 2,
            CodeModificationType.UNPACKING: 2,
            CodeModificationType.CODE_INJECTION: 2,
            CodeModificationType.CODE_TRANSPOSITION: 2,
            CodeModificationType.PROTECTION_MODIFICATION: 2,
        }

        # Sections of interest for binary analysis
        self._suspicious_sections = [
            ".text",
            ".code",
            ".data",
            ".idata",
            ".rdata",
            ".bss",
            ".reloc",
            ".rsrc",
            ".upx",
            ".aspack",
            ".vmp",
            ".themida",
            ".pklstb",
            ".ndata",
            ".packed",
            ".protect",
            ".tls",
        ]

        # Common packer signatures
        self._packer_signatures = [
            "UPX",
            "ASPack",
            "PECompact",
            "FSG",
            "ASProtect",
            "Themida",
            "VMProtect",
            "Armadillo",
            "Enigma",
            "Obsidium",
            "Shrinker",
            "MPRESS",
            "Confuser",
            "NsPack",
        ]

    async def analyze_file(self, file_path: str, options: Optional[Dict[str, Any]] = None) -> bool:
        """
        Analyze a file for self-modifying code techniques.

        Args:
            file_path: Path to the file to analyze
            options: Optional analysis options dictionary

        Returns:
            True if any self-modifying code technique was detected, False otherwise
        """
        if not os.path.exists(file_path):
            logger.error(f"File does not exist: {file_path}")
            return False

        # Reset previous analysis results
        self.detected_techniques = []
        self.modification_evidence = []

        # Parse options
        if options is None:
            options = {}

        deep_analysis = options.get("deep_analysis", False)
        include_strings = options.get("include_strings", True)
        min_confidence = options.get("min_confidence", 0.5)
        disassemble = options.get("disassemble", False) and HAS_CAPSTONE
        check_entropy = options.get("check_entropy", True) and HAS_ENTROPY_CALCULATOR

        # Determine file type
        file_type = await self._determine_file_type(file_path)
        logger.info(f"Analyzing file: {file_path} (type: {file_type})")

        # Run appropriate analysis based on file type
        if file_type == "pe":
            detection_result = await self._analyze_pe(
                file_path,
                deep_analysis,
                include_strings,
                min_confidence,
                disassemble,
                check_entropy,
            )
        elif file_type == "elf":
            detection_result = await self._analyze_elf(
                file_path,
                deep_analysis,
                include_strings,
                min_confidence,
                disassemble,
                check_entropy,
            )
        elif file_type == "macho":
            detection_result = await self._analyze_macho(
                file_path,
                deep_analysis,
                include_strings,
                min_confidence,
                disassemble,
                check_entropy,
            )
        elif file_type == "c_source":
            detection_result = await self._analyze_source_code(
                file_path, include_strings, min_confidence
            )
        else:
            logger.warning(f"Unsupported file type for self-modifying code analysis: {file_type}")
            return False

        return len(self.detected_techniques) > 0

    async def _determine_file_type(self, file_path: str) -> str:
        """
        Determine the type of the file for analysis.

        Args:
            file_path: Path to the file

        Returns:
            String indicating file type ('pe', 'elf', 'macho', 'c_source', 'unknown')
        """
        # Check file extension first
        _, ext = os.path.splitext(file_path)
        ext = ext.lower()

        if ext in (".c", ".cpp", ".cc", ".cxx"):
            return "c_source"
        if ext in (".h", ".hpp", ".hxx"):
            return "c_source"

        # Try to use file command
        try:
            file_output = await self._run_command(["file", file_path])

            if "PE32" in file_output or "PE32+" in file_output or "MS Windows" in file_output:
                return "pe"
            if "ELF" in file_output:
                return "elf"
            if "Mach-O" in file_output:
                return "macho"
            if "ASCII" in file_output or "UTF-8" in file_output or "text" in file_output:
                # Check content for C/C++ source code
                with open(file_path, errors="ignore", encoding="utf-8") as f:
                    content = f.read(4096)  # Read first 4KB
                    if "#include" in content or "int main" in content:
                        return "c_source"
        except Exception as e:
            logger.warning(f"Error determining file type using 'file' command: {e}")

        # Try to use LIEF
        if HAS_LIEF:
            try:
                binary = lief.parse(file_path)
                if binary is not None:
                    if isinstance(binary, lief.PE.Binary):
                        return "pe"
                    if isinstance(binary, lief.ELF.Binary):
                        return "elf"
                    if isinstance(binary, lief.MachO.Binary):
                        return "macho"
            except Exception as e:
                logger.warning(f"Error determining file type using LIEF: {e}")

        # Default to 'unknown'
        return "unknown"

    async def _analyze_pe(
        self,
        file_path: str,
        deep_analysis: bool,
        include_strings: bool,
        min_confidence: float,
        disassemble: bool,
        check_entropy: bool,
    ) -> bool:
        """
        Analyze a PE file for self-modifying code techniques.

        Args:
            file_path: Path to the PE file
            deep_analysis: Whether to perform deep analysis
            include_strings: Whether to include strings in analysis
            min_confidence: Minimum confidence threshold
            disassemble: Whether to perform disassembly
            check_entropy: Whether to calculate entropy

        Returns:
            True if any self-modifying code technique was detected, False otherwise
        """
        techniques_detected = False

        # Extract imported functions
        imports = await self._extract_pe_imports(file_path)

        # Extract strings
        strings_list = []
        if include_strings:
            strings_list = await self._extract_strings(file_path)

        # Check for packer signatures
        packer_detected = False
        if include_strings:
            for packer in self._packer_signatures:
                for string in strings_list:
                    if packer.lower() in string.lower():
                        # Create evidence for unpacking
                        evidence = ModificationEvidence(CodeModificationType.UNPACKING)
                        evidence.file_path = file_path
                        evidence.detection_method = "static_analysis"
                        evidence.add_string(string)
                        evidence.add_detail("packer_detected", packer)
                        evidence.set_confidence(
                            0.7
                        )  # Relatively high confidence for packer string match

                        self.detected_techniques.append(CodeModificationType.UNPACKING)
                        self.modification_evidence.append(evidence)
                        techniques_detected = True
                        packer_detected = True
                        break
                if packer_detected:
                    break

        # Check for section entropy if available
        if check_entropy and HAS_LIEF:
            try:
                binary = lief.parse(file_path)
                if binary is not None and isinstance(binary, lief.PE.Binary):
                    for section in binary.sections:
                        # Calculate entropy if content is available
                        if section.content:
                            section_entropy = calculate_entropy(section.content)

                            # High entropy sections (typically > 7.0) might indicate encryption/packing
                            if section_entropy > 7.0:
                                # Create evidence for self-decryption or unpacking
                                evidence = ModificationEvidence(
                                    CodeModificationType.SELF_DECRYPTION
                                )
                                evidence.file_path = file_path
                                evidence.detection_method = "entropy_analysis"
                                evidence.set_entropy(section_entropy)
                                evidence.add_detail("high_entropy_section", section.name)
                                evidence.set_confidence(
                                    min(0.6, (section_entropy - 7.0) / 3.0 + 0.6)
                                )

                                self.detected_techniques.append(
                                    CodeModificationType.SELF_DECRYPTION
                                )
                                self.modification_evidence.append(evidence)
                                techniques_detected = True
            except Exception as e:
                logger.warning(f"Error analyzing PE sections with LIEF: {e}")

        # Check for each modification technique based on imports and strings
        for technique, signatures in self._signature_patterns.items():
            evidence = ModificationEvidence(technique)
            evidence.file_path = file_path
            evidence.detection_method = "static_analysis"

            # Match functions (imports)
            function_matches = 0
            for func in signatures["functions"]:
                if func in imports:
                    evidence.add_function(func)
                    function_matches += 1

            # Match strings
            if include_strings:
                for pattern in signatures["strings"]:
                    for string in strings_list:
                        if pattern.lower() in string.lower():
                            evidence.add_string(string)

            # Calculate confidence based on function matches
            min_functions = self._min_function_matches.get(technique, 2)
            if function_matches >= min_functions:
                # Calculate confidence (more matches = higher confidence)
                base_confidence = 0.5
                match_ratio = function_matches / len(signatures["functions"])
                evidence.set_confidence(base_confidence + (match_ratio * 0.5))

                # If confidence meets threshold, add to detected techniques
                if evidence.confidence >= min_confidence:
                    self.detected_techniques.append(technique)
                    self.modification_evidence.append(evidence)
                    techniques_detected = True

        # If deep analysis is requested and radare2 is available, perform additional analysis
        if deep_analysis and HAS_R2PIPE:
            await self._deep_analyze_with_radare2(file_path)

        return techniques_detected

    async def _analyze_elf(
        self,
        file_path: str,
        deep_analysis: bool,
        include_strings: bool,
        min_confidence: float,
        disassemble: bool,
        check_entropy: bool,
    ) -> bool:
        """
        Analyze an ELF file for self-modifying code techniques.

        Args:
            file_path: Path to the ELF file
            deep_analysis: Whether to perform deep analysis
            include_strings: Whether to include strings in analysis
            min_confidence: Minimum confidence threshold
            disassemble: Whether to perform disassembly
            check_entropy: Whether to calculate entropy

        Returns:
            True if any self-modifying code technique was detected, False otherwise
        """
        techniques_detected = False

        # Extract imported functions
        imports = await self._extract_elf_imports(file_path)

        # Extract strings
        strings_list = []
        if include_strings:
            strings_list = await self._extract_strings(file_path)

        # Check for packer signatures
        packer_detected = False
        if include_strings:
            for packer in self._packer_signatures:
                for string in strings_list:
                    if packer.lower() in string.lower():
                        # Create evidence for unpacking
                        evidence = ModificationEvidence(CodeModificationType.UNPACKING)
                        evidence.file_path = file_path
                        evidence.detection_method = "static_analysis"
                        evidence.add_string(string)
                        evidence.add_detail("packer_detected", packer)
                        evidence.set_confidence(
                            0.7
                        )  # Relatively high confidence for packer string match

                        self.detected_techniques.append(CodeModificationType.UNPACKING)
                        self.modification_evidence.append(evidence)
                        techniques_detected = True
                        packer_detected = True
                        break
                if packer_detected:
                    break

        # Check for section entropy if available
        if check_entropy and HAS_LIEF:
            try:
                binary = lief.parse(file_path)
                if binary is not None and isinstance(binary, lief.ELF.Binary):
                    for section in binary.sections:
                        # Calculate entropy if content is available
                        if section.content:
                            section_entropy = calculate_entropy(section.content)

                            # High entropy sections (typically > 7.0) might indicate encryption/packing
                            if section_entropy > 7.0:
                                # Create evidence for self-decryption or unpacking
                                evidence = ModificationEvidence(
                                    CodeModificationType.SELF_DECRYPTION
                                )
                                evidence.file_path = file_path
                                evidence.detection_method = "entropy_analysis"
                                evidence.set_entropy(section_entropy)
                                evidence.add_detail("high_entropy_section", section.name)
                                evidence.set_confidence(
                                    min(0.6, (section_entropy - 7.0) / 3.0 + 0.6)
                                )

                                self.detected_techniques.append(
                                    CodeModificationType.SELF_DECRYPTION
                                )
                                self.modification_evidence.append(evidence)
                                techniques_detected = True
            except Exception as e:
                logger.warning(f"Error analyzing ELF sections with LIEF: {e}")

        # Check for each modification technique based on imports and strings
        for technique, signatures in self._signature_patterns.items():
            evidence = ModificationEvidence(technique)
            evidence.file_path = file_path
            evidence.detection_method = "static_analysis"

            # Match functions (imports)
            function_matches = 0
            for func in signatures["functions"]:
                if func in imports:
                    evidence.add_function(func)
                    function_matches += 1

            # Match strings
            if include_strings:
                for pattern in signatures["strings"]:
                    for string in strings_list:
                        if pattern.lower() in string.lower():
                            evidence.add_string(string)

            # Calculate confidence based on function matches
            min_functions = self._min_function_matches.get(technique, 2)
            if function_matches >= min_functions:
                # Calculate confidence (more matches = higher confidence)
                base_confidence = 0.5
                match_ratio = function_matches / len(signatures["functions"])
                evidence.set_confidence(base_confidence + (match_ratio * 0.5))

                # If confidence meets threshold, add to detected techniques
                if evidence.confidence >= min_confidence:
                    self.detected_techniques.append(technique)
                    self.modification_evidence.append(evidence)
                    techniques_detected = True

        # If deep analysis is requested and radare2 is available, perform additional analysis
        if deep_analysis and HAS_R2PIPE:
            await self._deep_analyze_with_radare2(file_path)

        return techniques_detected

    async def _analyze_macho(
        self,
        file_path: str,
        deep_analysis: bool,
        include_strings: bool,
        min_confidence: float,
        disassemble: bool,
        check_entropy: bool,
    ) -> bool:
        """
        Analyze a Mach-O file for self-modifying code techniques.

        Args:
            file_path: Path to the Mach-O file
            deep_analysis: Whether to perform deep analysis
            include_strings: Whether to include strings in analysis
            min_confidence: Minimum confidence threshold
            disassemble: Whether to perform disassembly
            check_entropy: Whether to calculate entropy

        Returns:
            True if any self-modifying code technique was detected, False otherwise
        """
        techniques_detected = False

        # Extract imported functions
        imports = await self._extract_macho_imports(file_path)

        # Extract strings
        strings_list = []
        if include_strings:
            strings_list = await self._extract_strings(file_path)

        # Check for packer signatures
        packer_detected = False
        if include_strings:
            for packer in self._packer_signatures:
                for string in strings_list:
                    if packer.lower() in string.lower():
                        # Create evidence for unpacking
                        evidence = ModificationEvidence(CodeModificationType.UNPACKING)
                        evidence.file_path = file_path
                        evidence.detection_method = "static_analysis"
                        evidence.add_string(string)
                        evidence.add_detail("packer_detected", packer)
                        evidence.set_confidence(
                            0.7
                        )  # Relatively high confidence for packer string match

                        self.detected_techniques.append(CodeModificationType.UNPACKING)
                        self.modification_evidence.append(evidence)
                        techniques_detected = True
                        packer_detected = True
                        break
                if packer_detected:
                    break

        # Check for section entropy if available
        if check_entropy and HAS_LIEF:
            try:
                binary = lief.parse(file_path)
                if binary is not None and isinstance(binary, lief.MachO.Binary):
                    for section in binary.sections:
                        # Calculate entropy if content is available
                        if section.content:
                            section_entropy = calculate_entropy(section.content)

                            # High entropy sections (typically > 7.0) might indicate encryption/packing
                            if section_entropy > 7.0:
                                # Create evidence for self-decryption or unpacking
                                evidence = ModificationEvidence(
                                    CodeModificationType.SELF_DECRYPTION
                                )
                                evidence.file_path = file_path
                                evidence.detection_method = "entropy_analysis"
                                evidence.set_entropy(section_entropy)
                                evidence.add_detail("high_entropy_section", section.name)
                                evidence.set_confidence(
                                    min(0.6, (section_entropy - 7.0) / 3.0 + 0.6)
                                )

                                self.detected_techniques.append(
                                    CodeModificationType.SELF_DECRYPTION
                                )
                                self.modification_evidence.append(evidence)
                                techniques_detected = True
            except Exception as e:
                logger.warning(f"Error analyzing MachO sections with LIEF: {e}")

        # Check for each modification technique based on imports and strings
        for technique, signatures in self._signature_patterns.items():
            evidence = ModificationEvidence(technique)
            evidence.file_path = file_path
            evidence.detection_method = "static_analysis"

            # Match functions (imports)
            function_matches = 0
            for func in signatures["functions"]:
                if func in imports:
                    evidence.add_function(func)
                    function_matches += 1

            # Match strings
            if include_strings:
                for pattern in signatures["strings"]:
                    for string in strings_list:
                        if pattern.lower() in string.lower():
                            evidence.add_string(string)

            # Calculate confidence based on function matches
            min_functions = self._min_function_matches.get(technique, 2)
            if function_matches >= min_functions:
                # Calculate confidence (more matches = higher confidence)
                base_confidence = 0.5
                match_ratio = function_matches / len(signatures["functions"])
                evidence.set_confidence(base_confidence + (match_ratio * 0.5))

                # If confidence meets threshold, add to detected techniques
                if evidence.confidence >= min_confidence:
                    self.detected_techniques.append(technique)
                    self.modification_evidence.append(evidence)
                    techniques_detected = True

        # If deep analysis is requested and radare2 is available, perform additional analysis
        if deep_analysis and HAS_R2PIPE:
            await self._deep_analyze_with_radare2(file_path)

        return techniques_detected

    async def _analyze_source_code(
        self, file_path: str, include_strings: bool, min_confidence: float
    ) -> bool:
        """
        Analyze C/C++ source code for self-modifying code techniques.

        Args:
            file_path: Path to the source file
            include_strings: Whether to include strings in analysis
            min_confidence: Minimum confidence threshold

        Returns:
            True if any self-modifying code technique was detected, False otherwise
        """
        techniques_detected = False

        # Read source code
        with open(file_path, errors="ignore", encoding="utf-8") as f:
            source_code = f.read()

        # Check for each modification technique
        for technique, signatures in self._signature_patterns.items():
            evidence = ModificationEvidence(technique)
            evidence.file_path = file_path
            evidence.detection_method = "source_code_analysis"

            # Match functions
            function_matches = 0
            for func in signatures["functions"]:
                pattern = r"\b" + re.escape(func) + r"\s*\("  # Match function call pattern
                if re.search(pattern, source_code):
                    evidence.add_function(func)
                    function_matches += 1

            # Match strings
            if include_strings:
                for pattern in signatures["strings"]:
                    if pattern in source_code:
                        evidence.add_string(pattern)

            # Match patterns (sequence of operations)
            pattern_matches = 0
            for pattern in signatures.get("patterns", []):
                if re.search(pattern, source_code, re.DOTALL):
                    pattern_matches += 1
                    evidence.add_pattern(pattern)

            # Calculate confidence based on function matches and patterns
            min_functions = self._min_function_matches.get(technique, 2)
            if function_matches >= min_functions or pattern_matches > 0:
                # Calculate confidence (more matches = higher confidence)
                base_confidence = 0.5
                match_ratio = function_matches / len(signatures["functions"])
                pattern_boost = min(
                    0.3, pattern_matches * 0.15
                )  # Boost confidence based on patterns

                evidence.set_confidence(base_confidence + (match_ratio * 0.5) + pattern_boost)

                # If confidence meets threshold, add to detected techniques
                if evidence.confidence >= min_confidence:
                    self.detected_techniques.append(technique)
                    self.modification_evidence.append(evidence)
                    techniques_detected = True

        # Special check for byte arrays which might be shellcode
        shellcode_pattern = r"(?:unsigned char|BYTE|DWORD|byte_t|uint8_t)[^=]+=\s*{(?:\s*0x[0-9A-Fa-f]{1,2}(?:,\s*|\s+))+}"
        if re.search(shellcode_pattern, source_code):
            evidence = ModificationEvidence(CodeModificationType.RUNTIME_GENERATION)
            evidence.file_path = file_path
            evidence.detection_method = "source_code_analysis"
            evidence.add_pattern("shellcode_array")
            evidence.set_confidence(0.7)  # High confidence for shellcode array

            self.detected_techniques.append(CodeModificationType.RUNTIME_GENERATION)
            self.modification_evidence.append(evidence)
            techniques_detected = True

        # Check for encryption/decryption patterns
        encryption_pattern = r"(?:for|while)[^{]*{[^}]*(?:\^|\+|-|\*|>>|<<|&|\|)[^}]*}"
        if re.search(encryption_pattern, source_code) and (
            "VirtualAlloc" in source_code or "mmap" in source_code
        ):
            evidence = ModificationEvidence(CodeModificationType.SELF_DECRYPTION)
            evidence.file_path = file_path
            evidence.detection_method = "source_code_analysis"
            evidence.add_pattern("encryption_loop")
            evidence.set_confidence(0.65)  # Moderate confidence for encryption pattern

            self.detected_techniques.append(CodeModificationType.SELF_DECRYPTION)
            self.modification_evidence.append(evidence)
            techniques_detected = True

        return techniques_detected

    async def _extract_pe_imports(self, file_path: str) -> List[str]:
        """
        Extract imports from a PE file.

        Args:
            file_path: Path to the PE file

        Returns:
            List of imported function names
        """
        imports = []

        # Try using LIEF first if available
        if HAS_LIEF:
            try:
                binary = lief.parse(file_path)
                if binary is not None and isinstance(binary, lief.PE.Binary):
                    for imp in binary.imports:
                        for entry in imp.entries:
                            if entry.name:
                                imports.append(entry.name)
                    return imports
            except Exception as e:
                logger.warning(f"Error extracting PE imports using LIEF: {e}")

        # Fall back to using objdump
        try:
            output = await self._run_command(["objdump", "-p", file_path])

            # Parse imports from objdump output
            in_imports = False
            for line in output.splitlines():
                line = line.strip()
                if "Import Address Table" in line or "DLL Name:" in line:
                    in_imports = True
                    continue

                if in_imports and line:
                    parts = line.split()
                    if len(parts) >= 2:
                        # Extract function name (last part)
                        func_name = parts[-1]
                        imports.append(func_name)
        except Exception as e:
            logger.warning(f"Error extracting PE imports using objdump: {e}")

        return imports

    async def _extract_elf_imports(self, file_path: str) -> List[str]:
        """
        Extract imports from an ELF file.

        Args:
            file_path: Path to the ELF file

        Returns:
            List of imported function names
        """
        imports = []

        # Try using LIEF first if available
        if HAS_LIEF:
            try:
                binary = lief.parse(file_path)
                if binary is not None and isinstance(binary, lief.ELF.Binary):
                    for imp in binary.imported_functions:
                        imports.append(imp.name)
                    return imports
            except Exception as e:
                logger.warning(f"Error extracting ELF imports using LIEF: {e}")

        # Fall back to using readelf
        try:
            output = await self._run_command(["readelf", "-s", "--wide", file_path])

            # Parse dynamic symbols
            for line in output.splitlines():
                line = line.strip()
                if "UND" in line and "@" in line:  # Imported functions are usually marked as UND
                    parts = line.split()
                    if len(parts) >= 8:
                        func_name = parts[7].split("@")[0]
                        imports.append(func_name)
        except Exception as e:
            logger.warning(f"Error extracting ELF imports using readelf: {e}")

        return imports

    async def _extract_macho_imports(self, file_path: str) -> List[str]:
        """
        Extract imports from a Mach-O file.

        Args:
            file_path: Path to the Mach-O file

        Returns:
            List of imported function names
        """
        imports = []

        # Try using LIEF first if available
        if HAS_LIEF:
            try:
                binary = lief.parse(file_path)
                if binary is not None and isinstance(binary, lief.MachO.Binary):
                    for lib in binary.libraries:
                        for imp in lib.imported_functions:
                            imports.append(imp.name)
                    return imports
            except Exception as e:
                logger.warning(f"Error extracting MachO imports using LIEF: {e}")

        # Fall back to using otool
        try:
            output = await self._run_command(["otool", "-L", file_path])

            # Parse imports using nm
            nmout = await self._run_command(["nm", "-g", file_path])
            for line in nmout.splitlines():
                line = line.strip()
                if "U" in line:  # Undefined symbols (imports)
                    parts = line.split()
                    if len(parts) >= 2:
                        func_name = parts[1]
                        imports.append(func_name)
        except Exception as e:
            logger.warning(f"Error extracting MachO imports using otool/nm: {e}")

        return imports

    async def _extract_strings(self, file_path: str, min_length: int = 4) -> List[str]:
        """
        Extract strings from a binary file.

        Args:
            file_path: Path to the file
            min_length: Minimum string length

        Returns:
            List of strings
        """
        strings_list = []

        try:
            # Use strings command
            output = await self._run_command(["strings", file_path])

            # Filter strings
            for line in output.splitlines():
                line = line.strip()
                if len(line) >= min_length:
                    strings_list.append(line)
        except Exception as e:
            logger.warning(f"Error extracting strings: {e}")

            # Fall back to manual string extraction
            try:
                with open(file_path, "rb") as f:
                    content = f.read()

                # Find ASCII strings
                ascii_pattern = re.compile(b"[\x20-\x7e]{%d,}" % min_length)
                for match in ascii_pattern.finditer(content):
                    strings_list.append(match.group().decode("ascii", errors="ignore"))

                # Find UTF-16 strings (common in Windows binaries)
                utf16_pattern = re.compile(b"(?:[\x20-\x7e]\x00){%d,}" % min_length)
                for match in utf16_pattern.finditer(content):
                    strings_list.append(match.group().decode("utf-16le", errors="ignore"))
            except Exception as e2:
                logger.error(f"Error in fallback string extraction: {e2}")

        return strings_list

    async def _calculate_entropy(self, data: bytes) -> float:
        """
        Calculate Shannon entropy of data.

        Args:
            data: Bytes to calculate entropy for

        Returns:
            Shannon entropy value (0.0 to 8.0)
        """
        if not data:
            return 0.0

        # Fall back to internal implementation if entropy calculator not available
        if not HAS_ENTROPY_CALCULATOR:
            # Count byte frequencies
            byte_counts = collections.Counter(data)
            entropy = 0.0

            # Calculate Shannon entropy
            for count in byte_counts.values():
                probability = count / len(data)
                entropy -= probability * math.log2(probability)

            return entropy
        return calculate_entropy(data)

    async def _deep_analyze_with_radare2(self, file_path: str) -> None:
        """
        Perform deep analysis using radare2.

        Args:
            file_path: Path to the file
        """
        if not HAS_R2PIPE:
            logger.warning("r2pipe not available for deep analysis")
            return

        try:
            from src.analyzers_unified.adapters.radare2.pool import R2Pool

            _pool = R2Pool.get_instance()
            r2 = _pool.acquire(file_path)

            # Check for self-modifying code patterns
            # 1. Look for VirtualProtect/mprotect usage
            protection_funcs = [
                "VirtualProtect",
                "VirtualProtectEx",
                "mprotect",
                "NtProtectVirtualMemory",
            ]
            for func in protection_funcs:
                refs = r2.cmdj(f"axtj @ sym.imp.{func}")
                if refs and isinstance(refs, list) and len(refs) > 0:
                    # Check if memory is being made executable
                    for ref in refs:
                        if "from" in ref:
                            # Get disassembly around reference
                            disasm = r2.cmd(f"pd 10 @ {ref['from']}")

                            # Look for PAGE_EXECUTE patterns
                            if "PAGE_EXECUTE" in disasm or "PROT_EXEC" in disasm:
                                # Create evidence
                                evidence = ModificationEvidence(
                                    CodeModificationType.PROTECTION_MODIFICATION
                                )
                                evidence.file_path = file_path
                                evidence.detection_method = "dynamic_analysis"
                                evidence.add_function(func)
                                evidence.add_address(f"call_{func}", ref["from"])
                                evidence.add_detail(f"disasm_{ref['from']}", disasm)
                                evidence.set_confidence(
                                    0.75
                                )  # High confidence for explicit protection change

                                # Add to detected techniques
                                if (
                                    CodeModificationType.PROTECTION_MODIFICATION
                                    not in self.detected_techniques
                                ):
                                    self.detected_techniques.append(
                                        CodeModificationType.PROTECTION_MODIFICATION
                                    )
                                    self.modification_evidence.append(evidence)

            # 2. Look for code that writes to memory marked as executable
            memory_write_funcs = ["memcpy", "memset", "WriteProcessMemory", "RtlMoveMemory"]
            for func in memory_write_funcs:
                refs = r2.cmdj(f"axtj @ sym.imp.{func}")
                if refs and isinstance(refs, list) and len(refs) > 0:
                    for ref in refs:
                        if "from" in ref:
                            # Get disassembly around reference
                            disasm = r2.cmd(f"pd -10 @ {ref['from']}")

                            # Look for VirtualAlloc or similar before memory write
                            if (
                                "VirtualAlloc" in disasm
                                or "mmap" in disasm
                                or "PAGE_EXECUTE" in disasm
                                or "PROT_EXEC" in disasm
                            ):
                                # Create evidence
                                evidence = ModificationEvidence(CodeModificationType.CODE_PATCHING)
                                evidence.file_path = file_path
                                evidence.detection_method = "dynamic_analysis"
                                evidence.add_function(func)
                                evidence.add_address(f"call_{func}", ref["from"])
                                evidence.add_detail(f"disasm_{ref['from']}", disasm)
                                evidence.set_confidence(
                                    0.8
                                )  # High confidence for explicit code modification

                                # Add to detected techniques
                                if (
                                    CodeModificationType.CODE_PATCHING
                                    not in self.detected_techniques
                                ):
                                    self.detected_techniques.append(
                                        CodeModificationType.CODE_PATCHING
                                    )
                                    self.modification_evidence.append(evidence)

            # 3. Check for stack or heap code execution (common in shellcode)
            shellcode_patterns = [
                "jmp esp",
                "jmp eax",
                "call esp",
                "call ebx",
                "mov eax, esp",
                "xor eax, eax",
                "push esp; ret",
            ]

            for pattern in shellcode_patterns:
                matches = r2.cmd(f"/c {pattern}")
                if matches and len(matches.strip()) > 0:
                    # Create evidence
                    evidence = ModificationEvidence(CodeModificationType.RUNTIME_GENERATION)
                    evidence.file_path = file_path
                    evidence.detection_method = "dynamic_analysis"
                    evidence.add_pattern(pattern)
                    evidence.add_detail("shellcode_pattern", pattern)
                    evidence.add_detail("matches", matches)
                    evidence.set_confidence(0.7)  # Moderate-high confidence

                    # Add to detected techniques
                    if CodeModificationType.RUNTIME_GENERATION not in self.detected_techniques:
                        self.detected_techniques.append(CodeModificationType.RUNTIME_GENERATION)
                        self.modification_evidence.append(evidence)

            # 4. Look for abnormal code or "weird" instructions
            weird_instructions = r2.cmd("aow")  # Analyze weird instructions
            if weird_instructions and len(weird_instructions.strip()) > 10:  # Arbitrary threshold
                # Create evidence
                evidence = ModificationEvidence(CodeModificationType.METAMORPHIC_CODE)
                evidence.file_path = file_path
                evidence.detection_method = "dynamic_analysis"
                evidence.add_detail("weird_instructions", weird_instructions)
                evidence.set_confidence(0.6)  # Moderate confidence

                # Add to detected techniques
                if CodeModificationType.METAMORPHIC_CODE not in self.detected_techniques:
                    self.detected_techniques.append(CodeModificationType.METAMORPHIC_CODE)
                    self.modification_evidence.append(evidence)

            # Release connection back to pool
            _pool.release(r2)

        except Exception as e:
            logger.error(f"Error in radare2 deep analysis: {e}")

    async def _run_command(self, cmd: List[str]) -> str:
        """
        Run a command asynchronously and return output.

        Args:
            cmd: Command and arguments as list

        Returns:
            Command output as string
        """
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()

            if process.returncode != 0:
                logger.warning(f"Command {cmd} returned non-zero exit code: {process.returncode}")
                logger.debug(f"Stderr: {stderr.decode('utf-8', errors='ignore')}")

            return stdout.decode("utf-8", errors="ignore")
        except Exception as e:
            logger.error(f"Error running command {cmd}: {e}")
            return ""

    def get_results_summary(self) -> Dict[str, Any]:
        """
        Get a summary of detection results.

        Returns:
            Dictionary with detection summary
        """
        detected_types = [t.value for t in self.detected_techniques]

        evidence_summary = []
        for evidence in self.modification_evidence:
            evidence_summary.append(
                {
                    "type": evidence.modification_type.value,
                    "confidence": evidence.confidence,
                    "functions": evidence.functions,
                    "strings_count": len(evidence.strings),
                    "patterns_count": len(evidence.patterns),
                    "entropy": evidence.entropy,
                    "detection_method": evidence.detection_method,
                }
            )

        return {
            "detected_techniques": detected_types,
            "evidence_count": len(self.modification_evidence),
            "evidence_summary": evidence_summary,
        }

    async def generate_report(self, output_format: str = "text") -> str:
        """
        Generate a report of self-modifying code detection results.

        Args:
            output_format: Format of the report ("text", "json", "html")

        Returns:
            Report in specified format
        """
        if not self.detected_techniques:
            if output_format == "json":
                return '{"status": "no_modification_detected", "techniques": []}'
            if output_format == "html":
                return "<html><body><h1>Self-Modifying Code Analysis Report</h1><p>No self-modifying code techniques detected</p></body></html>"
            return (
                "Self-Modifying Code Analysis Report\n\nNo self-modifying code techniques detected"
            )

        if output_format == "json":
            import json

            report_data = {
                "status": "modification_detected",
                "techniques": [t.value for t in self.detected_techniques],
                "evidence": [e.to_dict() for e in self.modification_evidence],
            }

            return json.dumps(report_data, indent=2)

        if output_format == "html":
            html = """
            <html>
            <head>
                <title>Self-Modifying Code Analysis Report</title>
                <style>
                    body { font-family: Arial, sans-serif; margin: 20px; }
                    h1 { color: #d9534f; }
                    h2 { color: #3c5f84; }
                    .evidence { border: 1px solid #ddd; padding: 10px; margin: 10px 0; border-radius: 5px; }
                    .functions { color: #d9534f; }
                    .strings { color: #5cb85c; }
                    .patterns { color: #428bca; }
                    .confidence { font-weight: bold; }
                    .entropy { color: #f0ad4e; }
                </style>
            </head>
            <body>
                <h1>Self-Modifying Code Analysis Report</h1>
                <p>Detection Status: <strong>Self-Modifying Code Detected</strong></p>
                <h2>Detected Techniques:</h2>
                <ul>
            """

            for technique in self.detected_techniques:
                html += f"<li>{technique.value}</li>\n"

            html += "</ul>\n<h2>Evidence Details:</h2>\n"

            for evidence in self.modification_evidence:
                html += f"""
                <div class="evidence">
                    <h3>Technique: {evidence.modification_type.value}</h3>
                    <p class="confidence">Confidence: {evidence.confidence:.2f}</p>
                    <p>Detection Method: {evidence.detection_method}</p>
                """

                if evidence.entropy > 0:
                    html += f'<p class="entropy">Entropy: {evidence.entropy:.4f}</p>\n'

                html += f"<p>File: {evidence.file_path}</p>\n"

                if evidence.functions:
                    html += "<h4>Suspicious Functions:</h4>\n"
                    html += f'<p class="functions">{", ".join(evidence.functions)}</p>\n'

                if evidence.strings:
                    html += f"<h4>Suspicious Strings ({len(evidence.strings)}):</h4>\n"
                    if len(evidence.strings) > 10:
                        html += f'<p class="strings">{", ".join(evidence.strings[:10])}...</p>\n'
                    else:
                        html += f'<p class="strings">{", ".join(evidence.strings)}</p>\n'

                if evidence.patterns:
                    html += f"<h4>Detected Patterns ({len(evidence.patterns)}):</h4>\n"
                    html += f'<p class="patterns">{", ".join(evidence.patterns)}</p>\n'

                html += "</div>\n"

            html += """
            </body>
            </html>
            """

            return html

        # Default text format
        report = "SELF-MODIFYING CODE ANALYSIS REPORT\n"
        report += "====================================\n\n"
        report += "Detection Status: Self-Modifying Code Detected\n\n"
        report += "Detected Techniques:\n"

        for technique in self.detected_techniques:
            report += f"- {technique.value}\n"

        report += "\nEvidence Details:\n"
        report += "----------------\n\n"

        for i, evidence in enumerate(self.modification_evidence, 1):
            report += f"Evidence #{i}:\n"
            report += f"Technique: {evidence.modification_type.value}\n"
            report += f"Confidence: {evidence.confidence:.2f}\n"
            report += f"Detection Method: {evidence.detection_method}\n"

            if evidence.entropy > 0:
                report += f"Entropy: {evidence.entropy:.4f}\n"

            report += f"File: {evidence.file_path}\n"

            if evidence.functions:
                report += f"Suspicious Functions: {', '.join(evidence.functions)}\n"

            if evidence.strings:
                report += f"Suspicious Strings [{len(evidence.strings)}]: "
                if len(evidence.strings) > 5:
                    report += f"{', '.join(evidence.strings[:5])}...\n"
                else:
                    report += f"{', '.join(evidence.strings)}\n"

            if evidence.patterns:
                report += f"Detected Patterns: {', '.join(evidence.patterns)}\n"

            report += "\n"

        return report
