#!/usr/bin/env python3

"""
Process Injection Detector module for Rever-APK.

This module provides detection capabilities for various process injection techniques
used by malware and other malicious software.
"""

import asyncio
import enum
import logging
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

# Set up logger
logger = logging.getLogger(__name__)


class ProcessInjectionType(enum.Enum):
    """Enumeration of different process injection techniques."""

    REMOTE_THREAD = "remote_thread_injection"
    DLL_INJECTION = "dll_injection"
    PROCESS_HOLLOWING = "process_hollowing"
    SHELLCODE_INJECTION = "shellcode_injection"
    PTRACE_INJECTION = "ptrace_injection"
    DYLIB_INJECTION = "dylib_injection"
    APC_INJECTION = "apc_injection"
    MAPPING_INJECTION = "mapping_injection"
    THREAD_EXECUTION_HIJACKING = "thread_execution_hijacking"
    HOOK_INJECTION = "hook_injection"
    DETOURS = "detours"
    IAT_HOOKING = "iat_hooking"
    ATOM_BOMBING = "atom_bombing"
    MEMORY_MODULE = "memory_module"


class InjectionEvidence:
    """Class to store evidence of process injection."""

    def __init__(self, injection_type: ProcessInjectionType) -> None:
        """Initialize injection evidence."""
        self.injection_type = injection_type
        self.functions: List[str] = []
        self.strings: List[str] = []
        self.addresses: Dict[str, int] = {}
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

    def add_address(self, name: str, address: int) -> None:
        """Add address evidence."""
        self.addresses[name] = address

    def set_confidence(self, confidence: float) -> None:
        """Set confidence level for this evidence."""
        self.confidence = max(0.0, min(1.0, confidence))  # Clamp between 0 and 1

    def add_detail(self, key: str, value: Any) -> None:
        """Add detailed information."""
        self.details[key] = value

    def to_dict(self) -> Dict[str, Any]:
        """Convert evidence to dictionary format."""
        return {
            "injection_type": self.injection_type.value,
            "functions": self.functions,
            "strings": self.strings,
            "addresses": self.addresses,
            "confidence": self.confidence,
            "details": self.details,
            "file_path": self.file_path,
            "detection_method": self.detection_method,
        }

    def __str__(self) -> str:
        """String representation of the evidence."""
        return (
            f"InjectionEvidence(type={self.injection_type.value}, "
            f"confidence={self.confidence:.2f}, "
            f"functions={len(self.functions)}, "
            f"strings={len(self.strings)})"
        )


class InjectionDetector:
    """Detector for various process injection techniques."""

    def __init__(self) -> None:
        """Initialize the injection detector."""
        self.detected_techniques: List[ProcessInjectionType] = []
        self.injection_evidence: List[InjectionEvidence] = []

        # Define signature patterns for different injection techniques
        self._signature_patterns = {
            ProcessInjectionType.REMOTE_THREAD: {
                "functions": [
                    "CreateRemoteThread",
                    "CreateRemoteThreadEx",
                    "NtCreateThreadEx",
                    "RtlCreateUserThread",
                    "VirtualAllocEx",
                    "WriteProcessMemory",
                    "OpenProcess",
                    "GetProcAddress",
                ],
                "strings": [
                    "kernel32.dll",
                    "ntdll.dll",
                    "PROCESS_ALL_ACCESS",
                    "PAGE_EXECUTE_READWRITE",
                    "MEM_COMMIT",
                    "MEM_RESERVE",
                ],
                "patterns": [
                    r"OpenProcess.*VirtualAllocEx.*WriteProcessMemory.*CreateRemoteThread",
                    r"WriteProcessMemory.*CreateRemoteThread",
                    r"VirtualAllocEx.*WriteProcessMemory",
                ],
            },
            ProcessInjectionType.DLL_INJECTION: {
                "functions": [
                    "LoadLibrary",
                    "LoadLibraryA",
                    "LoadLibraryW",
                    "LoadLibraryEx",
                    "GetProcAddress",
                    "CreateRemoteThread",
                    "VirtualAllocEx",
                    "WriteProcessMemory",
                ],
                "strings": [
                    "kernel32.dll",
                    ".dll",
                    ".so",
                    ".dylib",
                    "LoadLibrary",
                    "GetModuleHandle",
                ],
                "patterns": [
                    r"VirtualAllocEx.*WriteProcessMemory.*LoadLibrary.*CreateRemoteThread",
                    r"GetProcAddress.*LoadLibrary",
                ],
            },
            ProcessInjectionType.PROCESS_HOLLOWING: {
                "functions": [
                    "CreateProcess",
                    "VirtualAllocEx",
                    "WriteProcessMemory",
                    "NtUnmapViewOfSection",
                    "ZwUnmapViewOfSection",
                    "ResumeThread",
                    "SetThreadContext",
                    "GetThreadContext",
                ],
                "strings": [
                    "CREATE_SUSPENDED",
                    "CONTEXT_FULL",
                    "PEB",
                    "ImageBaseAddress",
                    "NtHeaders",
                    "SizeOfImage",
                ],
                "patterns": [
                    r"CreateProcess.*CREATE_SUSPENDED.*UnmapViewOfSection",
                    r"CreateProcess.*CREATE_SUSPENDED.*WriteProcessMemory.*ResumeThread",
                    r"GetThreadContext.*SetThreadContext",
                ],
            },
            ProcessInjectionType.PTRACE_INJECTION: {
                "functions": [
                    "ptrace",
                    "waitpid",
                    "PTRACE_ATTACH",
                    "PTRACE_DETACH",
                    "PTRACE_GETREGS",
                    "PTRACE_SETREGS",
                    "PTRACE_POKETEXT",
                    "PTRACE_POKEDATA",
                    "PTRACE_CONT",
                ],
                "strings": [
                    "PTRACE_ATTACH",
                    "PTRACE_DETACH",
                    "PTRACE_GETREGS",
                    "PTRACE_SETREGS",
                    "PTRACE_POKETEXT",
                    "PTRACE_POKEDATA",
                    "PTRACE_CONT",
                ],
                "patterns": [
                    r"ptrace.*PTRACE_ATTACH.*waitpid.*PTRACE_GETREGS",
                    r"PTRACE_POKETEXT.*PTRACE_DETACH",
                    r"ptrace.*PTRACE_POKETEXT",
                ],
            },
            ProcessInjectionType.DYLIB_INJECTION: {
                "functions": [
                    "task_for_pid",
                    "mach_vm_allocate",
                    "mach_vm_write",
                    "thread_create_running",
                    "mach_vm_protect",
                    "vm_protect",
                    "dlopen",
                    "dlsym",
                    "pthread_create",
                ],
                "strings": [
                    "task_for_pid",
                    "mach_vm_allocate",
                    "mach_vm_write",
                    "thread_create_running",
                    "mach_vm_protect",
                    "vm_protect",
                    ".dylib",
                    "RTLD_LAZY",
                    "RTLD_NOW",
                    "RTLD_GLOBAL",
                ],
                "patterns": [
                    r"task_for_pid.*mach_vm_allocate.*mach_vm_write",
                    r"thread_create_running.*dlopen",
                    r"pthread_create.*dlopen",
                ],
            },
            ProcessInjectionType.APC_INJECTION: {
                "functions": [
                    "QueueUserAPC",
                    "NtQueueApcThread",
                    "VirtualAllocEx",
                    "WriteProcessMemory",
                    "SuspendThread",
                    "ResumeThread",
                ],
                "strings": [
                    "QueueUserAPC",
                    "NtQueueApcThread",
                    "APC_FORCE_THREAD",
                    "NtTestAlert",
                    "SleepEx",
                    "WaitForSingleObjectEx",
                    "INFINITE",
                    "TRUE",
                ],
                "patterns": [
                    r"VirtualAllocEx.*WriteProcessMemory.*QueueUserAPC",
                    r"SuspendThread.*QueueUserAPC.*ResumeThread",
                    r"NtQueueApcThread.*NtTestAlert",
                ],
            },
        }

        # Minimum function match thresholds for each technique
        self._min_function_matches = {
            ProcessInjectionType.REMOTE_THREAD: 3,
            ProcessInjectionType.DLL_INJECTION: 3,
            ProcessInjectionType.PROCESS_HOLLOWING: 3,
            ProcessInjectionType.PTRACE_INJECTION: 2,
            ProcessInjectionType.DYLIB_INJECTION: 3,
            ProcessInjectionType.APC_INJECTION: 2,
            ProcessInjectionType.MAPPING_INJECTION: 2,
            ProcessInjectionType.THREAD_EXECUTION_HIJACKING: 2,
            ProcessInjectionType.HOOK_INJECTION: 2,
            ProcessInjectionType.DETOURS: 2,
            ProcessInjectionType.IAT_HOOKING: 2,
            ProcessInjectionType.ATOM_BOMBING: 2,
            ProcessInjectionType.MEMORY_MODULE: 2,
        }

    async def analyze_file(self, file_path: str, options: Optional[Dict[str, Any]] = None) -> bool:
        """
        Analyze a file for process injection techniques.

        Args:
            file_path: Path to the file to analyze
            options: Optional analysis options dictionary

        Returns:
            True if any injection technique was detected, False otherwise
        """
        if not os.path.exists(file_path):
            logger.error(f"File does not exist: {file_path}")
            return False

        # Reset previous analysis results
        self.detected_techniques = []
        self.injection_evidence = []

        # Parse options
        if options is None:
            options = {}

        deep_analysis = options.get("deep_analysis", False)
        include_strings = options.get("include_strings", True)
        min_confidence = options.get("min_confidence", 0.5)

        # Determine file type
        file_type = await self._determine_file_type(file_path)
        logger.info(f"Analyzing file: {file_path} (type: {file_type})")

        # Run appropriate analysis based on file type
        if file_type == "pe":
            detection_result = await self._analyze_pe(
                file_path, deep_analysis, include_strings, min_confidence
            )
        elif file_type == "elf":
            detection_result = await self._analyze_elf(
                file_path, deep_analysis, include_strings, min_confidence
            )
        elif file_type == "macho":
            detection_result = await self._analyze_macho(
                file_path, deep_analysis, include_strings, min_confidence
            )
        elif file_type == "c_source":
            detection_result = await self._analyze_source_code(
                file_path, include_strings, min_confidence
            )
        else:
            logger.warning(f"Unsupported file type for injection analysis: {file_type}")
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
        self, file_path: str, deep_analysis: bool, include_strings: bool, min_confidence: float
    ) -> bool:
        """
        Analyze a PE file for injection techniques.

        Args:
            file_path: Path to the PE file
            deep_analysis: Whether to perform deep analysis
            include_strings: Whether to include strings in analysis
            min_confidence: Minimum confidence threshold

        Returns:
            True if any injection technique was detected, False otherwise
        """
        techniques_detected = False

        # Extract imports
        imports = await self._extract_pe_imports(file_path)

        # Extract strings
        strings_list = []
        if include_strings:
            strings_list = await self._extract_strings(file_path)

        # Check for each injection technique
        for technique, signatures in self._signature_patterns.items():
            evidence = InjectionEvidence(technique)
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
                    self.injection_evidence.append(evidence)
                    techniques_detected = True

        # If deep analysis is requested and radare2 is available, perform additional analysis
        if deep_analysis and HAS_R2PIPE:
            await self._deep_analyze_with_radare2(file_path)

        return techniques_detected

    async def _analyze_elf(
        self, file_path: str, deep_analysis: bool, include_strings: bool, min_confidence: float
    ) -> bool:
        """
        Analyze an ELF file for injection techniques.

        Args:
            file_path: Path to the ELF file
            deep_analysis: Whether to perform deep analysis
            include_strings: Whether to include strings in analysis
            min_confidence: Minimum confidence threshold

        Returns:
            True if any injection technique was detected, False otherwise
        """
        techniques_detected = False

        # Extract symbols and imports
        imports = await self._extract_elf_imports(file_path)

        # Extract strings
        strings_list = []
        if include_strings:
            strings_list = await self._extract_strings(file_path)

        # Check for each injection technique
        for technique, signatures in self._signature_patterns.items():
            evidence = InjectionEvidence(technique)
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
                    self.injection_evidence.append(evidence)
                    techniques_detected = True

        # If deep analysis is requested and radare2 is available, perform additional analysis
        if deep_analysis and HAS_R2PIPE:
            await self._deep_analyze_with_radare2(file_path)

        return techniques_detected

    async def _analyze_macho(
        self, file_path: str, deep_analysis: bool, include_strings: bool, min_confidence: float
    ) -> bool:
        """
        Analyze a Mach-O file for injection techniques.

        Args:
            file_path: Path to the Mach-O file
            deep_analysis: Whether to perform deep analysis
            include_strings: Whether to include strings in analysis
            min_confidence: Minimum confidence threshold

        Returns:
            True if any injection technique was detected, False otherwise
        """
        techniques_detected = False

        # Extract symbols and imports
        imports = await self._extract_macho_imports(file_path)

        # Extract strings
        strings_list = []
        if include_strings:
            strings_list = await self._extract_strings(file_path)

        # Check for each injection technique
        for technique, signatures in self._signature_patterns.items():
            evidence = InjectionEvidence(technique)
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
                    self.injection_evidence.append(evidence)
                    techniques_detected = True

        # If deep analysis is requested and radare2 is available, perform additional analysis
        if deep_analysis and HAS_R2PIPE:
            await self._deep_analyze_with_radare2(file_path)

        return techniques_detected

    async def _analyze_source_code(
        self, file_path: str, include_strings: bool, min_confidence: float
    ) -> bool:
        """
        Analyze C/C++ source code for injection techniques.

        Args:
            file_path: Path to the source file
            include_strings: Whether to include strings in analysis
            min_confidence: Minimum confidence threshold

        Returns:
            True if any injection technique was detected, False otherwise
        """
        techniques_detected = False

        # Read source code
        with open(file_path, errors="ignore", encoding="utf-8") as f:
            source_code = f.read()

        # Check for each injection technique
        for technique, signatures in self._signature_patterns.items():
            evidence = InjectionEvidence(technique)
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
                    evidence.add_detail("pattern_match", pattern)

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
                    self.injection_evidence.append(evidence)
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
            with get_pooled_r2(file_path) as r2:
                # Get cross references to suspicious functions
                for evidence in self.injection_evidence:
                    for func in evidence.functions:
                        # Get cross references to this function
                        refs = r2.cmdj(f"axtj @ sym.imp.{func}")

                        if refs and isinstance(refs, list):
                            addresses = []
                            for ref in refs:
                                if "from" in ref:
                                    addresses.append(ref["from"])

                                    # Get disassembly around this address
                                    disasm = r2.cmd(f"pd 5 @ {ref['from']}")
                                    evidence.add_detail(f"disasm_{ref['from']}", disasm)

                            if addresses:
                                evidence.add_detail("xrefs", addresses)

                # Check for shellcode patterns
                shellcode_patterns = [
                    "55 8b ec",  # Push EBP; MOV EBP, ESP (function prologue)
                    "c3",  # RET
                    "e8",  # CALL
                    "eb",  # JMP
                    "31 c0",  # XOR EAX, EAX
                    "90 90 90",  # NOP sleds
                ]

                # Search for shellcode patterns
                shellcode_matches = []
                for pattern in shellcode_patterns:
                    matches = r2.cmdj(f"e search.quiet=true; /xj {pattern}")
                    if matches and isinstance(matches, list):
                        for match in matches:
                            if "offset" in match:
                                shellcode_matches.append(match["offset"])

                if shellcode_matches:
                    # Check if we have shellcode injection evidence
                    shellcode_evidence = None
                    for evidence in self.injection_evidence:
                        if evidence.injection_type == ProcessInjectionType.SHELLCODE_INJECTION:
                            shellcode_evidence = evidence
                            break

                    if not shellcode_evidence:
                        # Create new evidence
                        shellcode_evidence = InjectionEvidence(
                            ProcessInjectionType.SHELLCODE_INJECTION
                        )
                        shellcode_evidence.file_path = file_path
                        shellcode_evidence.detection_method = "deep_analysis"
                        shellcode_evidence.set_confidence(0.7)

                        # Add to detected techniques
                        self.detected_techniques.append(ProcessInjectionType.SHELLCODE_INJECTION)
                        self.injection_evidence.append(shellcode_evidence)

                    shellcode_evidence.add_detail("shellcode_addresses", shellcode_matches)

                    # Extract some shellcode samples
                    for addr in shellcode_matches[:3]:  # Limit to first 3 matches
                        disasm = r2.cmd(f"pd 10 @ {addr}")
                        shellcode_evidence.add_detail(f"shellcode_sample_{addr}", disasm)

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
        for evidence in self.injection_evidence:
            evidence_summary.append(
                {
                    "type": evidence.injection_type.value,
                    "confidence": evidence.confidence,
                    "functions": evidence.functions,
                    "strings_count": len(evidence.strings),
                    "detection_method": evidence.detection_method,
                }
            )

        return {
            "detected_techniques": detected_types,
            "evidence_count": len(self.injection_evidence),
            "evidence_summary": evidence_summary,
        }

    async def generate_report(self, output_format: str = "text") -> str:
        """
        Generate a report of injection detection results.

        Args:
            output_format: Format of the report ("text", "json", "html")

        Returns:
            Report in specified format
        """
        if not self.detected_techniques:
            if output_format == "json":
                return '{"status": "no_injection_detected", "techniques": []}'
            if output_format == "html":
                return "<html><body><h1>Injection Analysis Report</h1><p>No injection techniques detected</p></body></html>"
            return "Injection Analysis Report\n\nNo injection techniques detected"

        if output_format == "json":
            import json

            report_data = {
                "status": "injection_detected",
                "techniques": [t.value for t in self.detected_techniques],
                "evidence": [e.to_dict() for e in self.injection_evidence],
            }

            return json.dumps(report_data, indent=2)

        if output_format == "html":
            html = """
            <html>
            <head>
                <title>Injection Analysis Report</title>
                <style>
                    body { font-family: Arial, sans-serif; margin: 20px; }
                    h1 { color: #d9534f; }
                    h2 { color: #3c5f84; }
                    .evidence { border: 1px solid #ddd; padding: 10px; margin: 10px 0; border-radius: 5px; }
                    .functions { color: #d9534f; }
                    .strings { color: #5cb85c; }
                    .confidence { font-weight: bold; }
                </style>
            </head>
            <body>
                <h1>Injection Analysis Report</h1>
                <p>Detection Status: <strong>Injection Detected</strong></p>
                <h2>Detected Techniques:</h2>
                <ul>
            """

            for technique in self.detected_techniques:
                html += f"<li>{technique.value}</li>\n"

            html += "</ul>\n<h2>Evidence Details:</h2>\n"

            for evidence in self.injection_evidence:
                html += f"""
                <div class="evidence">
                    <h3>Technique: {evidence.injection_type.value}</h3>
                    <p class="confidence">Confidence: {evidence.confidence:.2f}</p>
                    <p>Detection Method: {evidence.detection_method}</p>
                    <p>File: {evidence.file_path}</p>
                    <h4>Suspicious Functions:</h4>
                    <p class="functions">{", ".join(evidence.functions)}</p>
                    <h4>Suspicious Strings ({len(evidence.strings)}):</h4>
                    <p class="strings">{", ".join(evidence.strings[:10])}{"..." if len(evidence.strings) > 10 else ""}</p>
                </div>
                """

            html += """
            </body>
            </html>
            """

            return html

        # Default text format
        report = "INJECTION ANALYSIS REPORT\n"
        report += "=======================\n\n"
        report += "Detection Status: Injection Detected\n\n"
        report += "Detected Techniques:\n"

        for technique in self.detected_techniques:
            report += f"- {technique.value}\n"

        report += "\nEvidence Details:\n"
        report += "----------------\n\n"

        for i, evidence in enumerate(self.injection_evidence, 1):
            report += f"Evidence #{i}:\n"
            report += f"Technique: {evidence.injection_type.value}\n"
            report += f"Confidence: {evidence.confidence:.2f}\n"
            report += f"Detection Method: {evidence.detection_method}\n"
            report += f"File: {evidence.file_path}\n"
            report += f"Suspicious Functions: {', '.join(evidence.functions)}\n"

            if evidence.strings:
                report += f"Suspicious Strings [{len(evidence.strings)}]: "
                if len(evidence.strings) > 5:
                    report += f"{', '.join(evidence.strings[:5])}...\n"
                else:
                    report += f"{', '.join(evidence.strings)}\n"

            report += "\n"

        return report
