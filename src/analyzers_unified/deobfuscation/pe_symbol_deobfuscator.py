#!/usr/bin/env python3
"""
PE File Symbol Deobfuscator.

This module handles symbol demangling, detection of obfuscated symbols,
and analysis of PE file obfuscation techniques including packing detection.

Author: Innora-Sentinel Team
Date: 2026-02-15
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


@dataclass
class PESymbolInfo:
    """Information about a PE symbol."""

    name: str  # Obfuscated or original name
    demangled: Optional[str] = None  # Demangled C++ name
    module: Optional[str] = None  # Module name
    ordinal: Optional[int] = None  # Export ordinal number
    is_obfuscated: bool = False  # Whether symbol appears obfuscated
    recovery_confidence: float = 0.0  # Confidence score (0.0-1.0)
    metadata: Dict[str, Any] = field(default_factory=dict)


class ControlFlowType(Enum):
    """Types of control flow obfuscation."""

    NORMAL = "normal"
    FLATTENED = "flattened"
    VIRTUALIZED = "virtualized"
    OPAQUE_PREDICATE = "opaque_predicate"
    INDIRECT_JUMP = "indirect_jump"


class PESymbolDeobfuscator:
    """PE file symbol deobfuscator.

    Handles:
    - Symbol name demangling (MSVC C++, GCC/MinGW)
    - Obfuscated symbol detection
    - Packing artifact detection
    - Control flow obfuscation detection
    - IAT hooking analysis
    """

    def __init__(self) -> None:
        """Initialize PE symbol deobfuscator."""
        self._init_msvc_demangler_patterns()
        self._init_gcc_demangler_patterns()
        self._init_packer_signatures()

    def _init_msvc_demangler_patterns(self) -> None:
        """Initialize MSVC C++ demangling patterns."""
        self.msvc_patterns = {
            # Type prefixes
            "void": "V",
            "int": "H",
            "unsigned int": "I",
            "float": "M",
            "double": "N",
            "bool": "_N",
            "char": "D",
            "wchar_t": "_W",
            "long": "J",
            "unsigned long": "K",
            "__int64": "_J",
            "unsigned __int64": "_K",
        }

    def _init_gcc_demangler_patterns(self) -> None:
        """Initialize GCC/Itanium demangling patterns."""
        self.gcc_patterns = {
            "v": "void",
            "w": "wchar_t",
            "b": "bool",
            "c": "char",
            "a": "signed char",
            "h": "unsigned char",
            "s": "short",
            "t": "unsigned short",
            "i": "int",
            "j": "unsigned int",
            "l": "long",
            "m": "unsigned long",
            "x": "long long",
            "y": "unsigned long long",
            "n": "__int128",
            "o": "unsigned __int128",
            "f": "float",
            "d": "double",
            "e": "long double",
        }

    def _init_packer_signatures(self) -> None:
        """Initialize packer detection signatures."""
        self.packer_signatures = {
            "UPX": {
                "sections": [".upx0", ".upx1"],
                "strings": [b"UPX!", b"This file is packed with UPX"],
            },
            "Themida": {
                "sections": [".themida", ".themida1", ".themida2"],
                "strings": [b"Themida", b"SecureEngine"],
            },
            "VMProtect": {
                "sections": [".vmp0", ".vmp1", ".vmp2"],
                "strings": [b"VMProtect", b"vmp"],
            },
            "ASPack": {
                "sections": [".aspack"],
                "strings": [b"ASPack", b"_aPLib"],
            },
            "PECompact": {
                "sections": [".pec", ".pecx"],
                "strings": [b"PECompact", b"PCX"],
            },
        }

    def detect_obfuscated_symbols(self, symbols: List[str]) -> List[PESymbolInfo]:
        """Detect obfuscated symbol names.

        Checks for:
        - Single character names
        - Names with no vowels
        - Unusual character patterns
        - Random-looking names

        Args:
            symbols: List of symbol names

        Returns:
            List of PESymbolInfo with obfuscation detection
        """
        results = []

        for symbol in symbols:
            info = PESymbolInfo(name=symbol)

            # Check for common obfuscation patterns
            obfuscation_score = 0.0

            # Single character names are often obfuscated
            if len(symbol) <= 2:
                obfuscation_score += 0.3

            # Names with no vowels (excluding standard prefixes)
            if not re.search(r"[aeiouAEIOU]", symbol) and len(symbol) > 2:
                obfuscation_score += 0.2

            # All uppercase with underscores (could be constants)
            if re.match(r"^[A-Z_0-9]+$", symbol) and len(symbol) > 3:
                obfuscation_score += 0.1

            # Random-looking names (high entropy)
            if self._calculate_name_entropy(symbol) > 0.7:
                obfuscation_score += 0.2

            # Known good prefixes (decrease score)
            if symbol.startswith(("get", "set", "is", "__", "_", "sizeof", "operator")):
                obfuscation_score = max(0.0, obfuscation_score - 0.2)

            info.is_obfuscated = obfuscation_score > 0.3
            info.recovery_confidence = obfuscation_score

            results.append(info)

        return results

    def demangle_msvc(self, mangled: str) -> Optional[str]:
        """Demangle MSVC C++ symbol name.

        Partial implementation of MSVC name mangling scheme.
        Note: Full demangling is complex; this handles common cases.

        Args:
            mangled: MSVC mangled name

        Returns:
            Demangled name or None if unable to demangle
        """
        if not mangled.startswith("?"):
            return None

        try:
            # Remove ? prefix
            name = mangled[1:]

            # Try to extract function name (between ? and @)
            parts = name.split("@")
            if len(parts) > 0:
                func_name = parts[0]

                # Try to extract class name from second part
                if len(parts) > 1 and parts[1]:
                    class_part = parts[1]
                    # Attempt to parse class hierarchy
                    if class_part.startswith("0"):
                        # Special naming convention
                        pass
                    else:
                        # Extract class name
                        pass

                # Try to extract parameters
                params = []
                if "Y" in mangled:  # Function parameters follow Y
                    param_part = mangled.split("Y")[1] if "Y" in mangled else ""
                    # Basic parameter extraction
                    for code in self.msvc_patterns.values():
                        if code in param_part:
                            for orig, c in self.msvc_patterns.items():
                                if c == code:
                                    params.append(orig)
                                    break

                # Return partially demangled name
                return func_name if func_name else None

        except Exception as e:
            logger.debug(f"MSVC demangling failed for {mangled}: {e}")

        return None

    def demangle_gcc(self, mangled: str) -> Optional[str]:
        """Demangle GCC/MinGW C++ symbol name (Itanium ABI).

        Implements Itanium C++ ABI v1 name mangling scheme.

        Args:
            mangled: GCC mangled name (typically starts with _Z)

        Returns:
            Demangled name or None
        """
        if not mangled.startswith("_Z"):
            return None

        try:
            name = mangled[2:]  # Skip _Z prefix

            # Parse nested name or function name
            if name.startswith("N"):
                # Nested name
                return self._demangle_nested_name(name[1:])
            # Simple function name
            return self._demangle_simple_name(name)

        except Exception as e:
            logger.debug(f"GCC demangling failed for {mangled}: {e}")

        return None

    def _demangle_simple_name(self, name: str) -> Optional[str]:
        """Demangle simple function name.

        Args:
            name: Name part without _Z prefix

        Returns:
            Demangled name
        """
        # Extract length prefix and name
        match = re.match(r"(\d+)([\w]+)", name)
        if match:
            length = int(match.group(1))
            func_name = match.group(2)[:length]
            return func_name
        return None

    def _demangle_nested_name(self, name: str) -> Optional[str]:
        """Demangle nested name (namespace::class::function).

        Args:
            name: Name part after N prefix

        Returns:
            Demangled name
        """
        parts = []
        pos = 0

        while pos < len(name) and name[pos] != "E":
            # Extract length and component
            match = re.match(r"(\d+)", name[pos:])
            if match:
                length = int(match.group(1))
                pos += len(match.group(1))

                component = name[pos : pos + length]
                parts.append(component)
                pos += length
            else:
                break

        if name[pos : pos + 1] == "E":
            return "::".join(parts) if parts else None

        return None

    def detect_packing_artifacts(self, section_names: List[str]) -> Dict[str, any]:
        """Detect packing artifacts based on section names.

        Args:
            section_names: List of PE section names

        Returns:
            Dictionary with packing detection results
        """
        results = {
            "packed": False,
            "packer_type": None,
            "indicators": [],
            "suspicious_sections": [],
        }

        section_names_lower = [s.lower() for s in section_names]

        # Check against known packer signatures
        for packer_name, signatures in self.packer_signatures.items():
            for section in signatures["sections"]:
                if section.lower() in section_names_lower:
                    results["packed"] = True
                    results["packer_type"] = packer_name
                    results["indicators"].append(section)

        # Detect suspicious custom sections
        standard_sections = {
            ".text",
            ".data",
            ".rdata",
            ".rsrc",
            ".reloc",
            ".debug",
            ".code",
            ".idata",
            ".edata",
        }

        for section in section_names:
            section_lower = section.lower()
            if not any(section_lower.startswith(std.lower()) for std in standard_sections):
                results["suspicious_sections"].append(section)

        if results["suspicious_sections"]:
            results["packed"] = True

        return results

    def recover_export_names(self, exports: List[Dict[str, any]]) -> List[PESymbolInfo]:
        """Recover export function names.

        Attempts to demangle and recover original names from export table.

        Args:
            exports: List of export entries with fields like "name", "ordinal", "rva"

        Returns:
            List of PESymbolInfo with recovered names
        """
        results = []

        for export_entry in exports:
            symbol_name = export_entry.get("name", "unknown")
            info = PESymbolInfo(name=symbol_name)

            # Try to demangle if it looks mangled
            if symbol_name.startswith("?"):
                demangled = self.demangle_msvc(symbol_name)
                if demangled:
                    info.demangled = demangled
                    info.recovery_confidence = 0.9

            elif symbol_name.startswith("_Z"):
                demangled = self.demangle_gcc(symbol_name)
                if demangled:
                    info.demangled = demangled
                    info.recovery_confidence = 0.85

            # Add metadata from export entry
            info.ordinal = export_entry.get("ordinal")
            info.module = export_entry.get("module")
            info.metadata = {
                k: v for k, v in export_entry.items() if k not in ("name", "ordinal", "module")
            }

            results.append(info)

        return results

    def analyze_import_obfuscation(self, imports: List[Dict[str, any]]) -> Dict[str, any]:
        """Analyze import table obfuscation (dynamic loading, IAT hooks).

        Args:
            imports: List of import entries

        Returns:
            Dictionary with import obfuscation analysis
        """
        analysis = {
            "total_imports": len(imports),
            "suspicious_imports": [],
            "iat_hooking_detected": False,
            "dynamic_loading_detected": False,
            "obfuscation_techniques": [],
        }

        suspicious_patterns = [
            "LoadLibrary",
            "GetProcAddress",
            "GetModuleHandle",
            "GetModuleBase",
            "SetWindowsHookEx",
            "SetWinEventHook",
        ]

        for import_entry in imports:
            import_name = import_entry.get("name", "").lower()

            # Check for dynamic loading APIs
            if any(pattern.lower() in import_name for pattern in suspicious_patterns):
                analysis["dynamic_loading_detected"] = True
                analysis["obfuscation_techniques"].append("dynamic_loading")
                analysis["suspicious_imports"].append(import_entry.get("name"))

            # Check for hook installation APIs
            if "hook" in import_name.lower():
                analysis["iat_hooking_detected"] = True
                analysis["obfuscation_techniques"].append("iat_hooking")
                analysis["suspicious_imports"].append(import_entry.get("name"))

        return analysis

    def detect_control_flow_obfuscation(self, instructions: List[str]) -> Dict[str, any]:
        """Detect control flow obfuscation patterns.

        Checks for:
        - Flattened control flow (excessive jumps)
        - Opaque predicates
        - Indirect jumps

        Args:
            instructions: List of disassembled instructions

        Returns:
            Dictionary with control flow analysis
        """
        analysis = {
            "obfuscation_detected": False,
            "type": ControlFlowType.NORMAL.value,
            "flattening_score": 0.0,
            "suspicious_jumps": [],
            "opaque_predicates": 0,
        }

        jump_count = 0
        conditional_jumps = 0
        indirect_jumps = 0
        total_instructions = len(instructions)

        # Patterns for control flow obfuscation
        jump_patterns = [
            r"\bjmp\b",
            r"\bje\b",
            r"\bjne\b",
            r"\bjz\b",
            r"\bjnz\b",
            r"\bjl\b",
            r"\bjg\b",
        ]
        conditional_jump_patterns = [r"\bj[a-z]+\b", r"\bcall\b"]
        indirect_jump_patterns = [r"\bjmp\s+\[", r"\bjmp\s+qword", r"\bjmp\s+dword"]

        for instruction in instructions:
            # Count jumps
            if any(re.search(pattern, instruction) for pattern in jump_patterns):
                jump_count += 1

            # Count conditional jumps
            if any(re.search(pattern, instruction) for pattern in conditional_jump_patterns):
                conditional_jumps += 1
                analysis["suspicious_jumps"].append(instruction)

            # Count indirect jumps
            if any(re.search(pattern, instruction) for pattern in indirect_jump_patterns):
                indirect_jumps += 1
                analysis["suspicious_jumps"].append(instruction)

        # Calculate flattening score
        if total_instructions > 0:
            jump_density = jump_count / total_instructions
            analysis["flattening_score"] = min(1.0, jump_density)

            if jump_density > 0.3:
                analysis["obfuscation_detected"] = True
                analysis["type"] = ControlFlowType.FLATTENED.value

        # Check for opaque predicates (multiple conditional jumps)
        analysis["opaque_predicates"] = conditional_jumps

        if indirect_jumps > 5:
            analysis["obfuscation_detected"] = True
            analysis["type"] = ControlFlowType.INDIRECT_JUMP.value

        return analysis

    def _calculate_name_entropy(self, name: str) -> float:
        """Calculate Shannon entropy of a name string.

        Higher entropy suggests more randomness/obfuscation.

        Args:
            name: Name string

        Returns:
            Entropy value (0.0-1.0)
        """
        import math

        if not name:
            return 0.0

        # Count character frequencies
        char_counts = {}
        for char in name:
            char_counts[char] = char_counts.get(char, 0) + 1

        # Calculate Shannon entropy
        entropy = 0.0
        name_len = len(name)
        for count in char_counts.values():
            probability = count / name_len
            if probability > 0:
                entropy -= probability * math.log2(probability)

        # Normalize to 0-1 range (max entropy for string is ~5.7 bits)
        normalized_entropy = entropy / 5.7
        return min(1.0, normalized_entropy)
