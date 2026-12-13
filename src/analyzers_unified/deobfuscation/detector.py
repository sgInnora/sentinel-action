#!/usr/bin/env python3
"""
Obfuscation Detection Module for Rever-APK.

This module provides detection for various code obfuscation techniques
commonly used in suspicious and malicious binaries.

Author: Rever-APK Team
Date: 2025-04-06
"""

import asyncio
import enum
import functools
import json
import logging
import os
import platform
import re
import subprocess
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# Configure logging
logger = logging.getLogger("binary_analysis.threat_detection.obfuscation")

# Try to import optional dependencies
try:
    import lief

    HAS_LIEF = True
except ImportError:
    HAS_LIEF = False
    logger.debug("LIEF not available. Some obfuscation detection features will be limited.")

try:
    from src.analyzers_unified.adapters.radare2.pool import R2Pool, get_pooled_r2

    HAS_R2 = True
except ImportError:
    R2Pool = None
    get_pooled_r2 = None
    HAS_R2 = False
    logger.warning("r2pipe not available. Some obfuscation detection features will be limited.")

try:
    import capstone

    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False
    logger.warning("Capstone not available. Some obfuscation detection features will be limited.")


class ObfuscationType(enum.Enum):
    """Enumeration of different code obfuscation techniques."""

    # Control flow obfuscation
    CONTROL_FLOW_FLATTENING = "control_flow_flattening"
    OPAQUE_PREDICATES = "opaque_predicates"
    BOGUS_CONTROL_FLOW = "bogus_control_flow"
    JUMP_TABLE_OBFUSCATION = "jump_table_obfuscation"
    CALL_INDIRECTION = "call_indirection"
    STATIC_CODE_INTERLEAVING = "static_code_interleaving"

    # Data obfuscation
    STRING_ENCRYPTION = "string_encryption"
    API_HASHING = "api_hashing"
    DEAD_CODE_INSERTION = "dead_code_insertion"
    CONSTANT_OBFUSCATION = "constant_obfuscation"
    DATA_ENCODING = "data_encoding"
    DYNAMIC_DATA_GENERATION = "dynamic_data_generation"

    # Code obfuscation
    CODE_VIRTUALIZATION = "code_virtualization"
    INSTRUCTION_SUBSTITUTION = "instruction_substitution"
    METAMORPHIC_CODE = "metamorphic_code"
    CODE_OVERLOADING = "code_overloading"
    POLY_JUNK_CODE = "poly_junk_code"
    ANTI_DISASSEMBLY = "anti_disassembly"

    # Packer-related obfuscation
    CUSTOM_PACKER = "custom_packer"
    MULTI_LAYER_PACKING = "multi_layer_packing"
    RUNTIME_UNPACKING = "runtime_unpacking"
    TAIL_JUMPING = "tail_jumping"
    STOLEN_CODE = "stolen_code"
    IMPORT_ADDRESS_TABLE_HOOKING = "import_address_table_hooking"

    # JavaScript/Script obfuscation
    JS_OBFUSCATION = "js_obfuscation"
    JS_EVAL_OBFUSCATION = "js_eval_obfuscation"
    SCRIPT_CODE_ENCODING = "script_code_encoding"

    # Android-specific obfuscation
    DEX_ENCRYPTION = "dex_encryption"
    CLASS_ENCRYPTION = "class_encryption"
    NATIVE_CODE_HIDING = "native_code_hiding"
    REFLECTION_OBFUSCATION = "reflection_obfuscation"
    DYNAMIC_CLASS_LOADING = "dynamic_class_loading"


@dataclass
class ObfuscationEvidence:
    """Evidence of obfuscation technique detection."""

    technique_type: ObfuscationType
    binary_path: str
    description: str
    confidence: float  # 0.0 to 1.0
    location: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    disassembly: Optional[str] = None
    detection_time: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> Dict[str, Any]:
        """Convert evidence to dictionary."""
        result = asdict(self)
        result["technique_type"] = self.technique_type.value
        return result


class ObfuscationDetector:
    """Detector for code obfuscation techniques in binaries."""

    def __init__(self, deep_analysis: bool = False) -> None:
        """Initialize the obfuscation detector.

        Args:
            deep_analysis: Whether to perform deep analysis using disassembly
        """
        self.deep_analysis = deep_analysis
        self.evidence_list: List[ObfuscationEvidence] = []
        self.current_os = platform.system().lower()

        # Initialize signature dictionaries
        self._init_signatures()

    def _init_signatures(self) -> None:
        """Initialize signature dictionaries for different obfuscation techniques."""
        # String encryption signatures
        self.string_encryption_signatures = [
            rb"decryptString",
            rb"decrypt_string",
            rb"StringDecrypt",
            rb"AES_decrypt",
            rb"RC4",
            rb"Blowfish",
            rb"strncpy\x00",
            rb"memcpy\x00",
            rb"XOR\x00",
            rb"base64_decode",
            rb"base64Decode",
        ]

        # Control flow obfuscation signatures
        self.control_flow_signatures = [
            rb"jmp\s*dword ptr",
            rb"switch\s*\(",
            rb"goto",
            rb"jmp\s*eax",
            rb"jmp\s*rax",
            rb"call\s*\[e.x\]",
            rb"indirect jump",
            rb"DispatcherTable",
        ]

        # Data obfuscation signatures
        self.data_obfuscation_signatures = [
            rb"Encoding",
            rb"Cipher",
            rb"Encrypt",
            rb"hash\x00",
            rb"HashString",
            rb"GetFunctionAddress",
        ]

        # Common packer signatures
        self.packer_signatures = {
            "UPX": [rb"UPX\x00", rb"UPX!", rb"This file is packed with UPX"],
            "VMProtect": [rb"VMProtect", rb"vmp", rb".vmp"],
            "Themida": [rb"Themida", rb"SecureEngine", rb".themida"],
            "ASPack": [rb"ASPack", rb".aspack", rb"_aPLib"],
            "Obsidium": [rb"Obsidium", rb".obsidium"],
            "Enigma": [rb"Enigma", rb".enigma"],
            "PECompact": [rb"PECompact", rb"PCX"],
            "MPRESS": [rb"MPRESS", rb".MPRESS"],
            "Armadillo": [rb"Armadillo", rb"Silicon Realms"],
            "eXPressor": [rb"eXPressor", rb".eXP"],
            "FSG": [rb"FSG", rb"FastSG"],
            "ASProtect": [rb"ASProtect", rb".aspr"],
            "ACProtect": [rb"ACProtect", rb".acprot"],
            "Molebox": [rb"Molebox", rb".molebox"],
        }

        # Anti-disassembly signatures
        self.anti_disassembly_signatures = [
            rb"\xEB\x02",
            rb"\xE9\x02",
            rb"\xEB\xFE",  # Jump tricks
            rb"\xEB\x01\xE9",
            rb"\x74\x01\xEB",  # Conditional jump tricks
            rb"\xFF\xFF\xFF",  # Invalid instructions
            rb"\xE8\x00\x00\x00\x00",  # Call next instruction
        ]

        # JavaScript obfuscation signatures
        self.js_obfuscation_signatures = [
            rb"eval\(",
            rb"String.fromCharCode",
            rb"unescape\(",
            rb"\\u00",
            rb"\\x",
            rb"\|\|!",  # Encoded characters and logic obfuscation
        ]

        # Android obfuscation signatures
        self.android_obfuscation_signatures = [
            rb"DexClassLoader",
            rb"PathClassLoader",
            rb"InMemoryDexClassLoader",
            rb"loadDex",
            rb"loadClass",
            rb"loadLibrary",
            rb"java.lang.reflect",
            rb"Class.forName",
            rb"getDeclaredMethod",
            rb"invoke\x00",
            rb"getMethod\x00",
        ]

    async def analyze_binary(self, binary_path: str) -> List[ObfuscationEvidence]:
        """Analyze a binary file for obfuscation techniques.

        Args:
            binary_path: Path to the binary file

        Returns:
            List of detected obfuscation techniques with evidence
        """
        if not os.path.exists(binary_path):
            logger.error(f"Binary file does not exist: {binary_path}")
            return []

        # Clear previous evidence
        self.evidence_list = []

        # Perform static analysis
        await self._perform_static_analysis(binary_path)

        # Perform deep analysis if enabled
        if self.deep_analysis:
            await self._perform_deep_analysis(binary_path)

        return self.evidence_list

    async def _perform_static_analysis(self, binary_path: str) -> None:
        """Perform static analysis to detect obfuscation techniques.

        Args:
            binary_path: Path to the binary file
        """
        # Read the binary file
        try:
            with open(binary_path, "rb") as f:
                content = f.read()
        except Exception as e:
            logger.error(f"Failed to read binary file: {e}")
            return

        # Check file type
        file_type = await self._get_file_type(binary_path)

        # Basic string pattern matching
        await self._detect_string_encryption(binary_path, content)
        await self._detect_control_flow_obfuscation(binary_path, content)
        await self._detect_data_obfuscation(binary_path, content)
        await self._detect_packers(binary_path, content)
        await self._detect_anti_disassembly(binary_path, content)

        # For JavaScript files
        if file_type and "javascript" in file_type.lower():
            await self._detect_js_obfuscation(binary_path, content)

        # For Android APK/DEX files
        if file_type and ("apk" in file_type.lower() or "dex" in file_type.lower()):
            await self._detect_android_obfuscation(binary_path, content)

    async def _perform_deep_analysis(self, binary_path: str) -> None:
        """Perform deep analysis to detect more complex obfuscation techniques.

        Args:
            binary_path: Path to the binary file
        """
        # Use LIEF for static analysis if available
        if HAS_LIEF:
            await self._analyze_with_lief(binary_path)

        # Use radare2 for disassembly analysis if available
        if HAS_R2:
            await self._analyze_with_radare2(binary_path)

        # Use Capstone for disassembly if available and radare2 is not
        elif HAS_CAPSTONE and not HAS_R2:
            await self._analyze_with_capstone(binary_path)

    async def _get_file_type(self, binary_path: str) -> Optional[str]:
        """Get the file type using the 'file' command.

        Args:
            binary_path: Path to the binary file

        Returns:
            File type string or None on error
        """
        try:
            file_process = await asyncio.create_subprocess_exec(
                "file", binary_path, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, _ = await file_process.communicate()
            file_output = stdout.decode().strip()
            return file_output
        except Exception as e:
            logger.error(f"Failed to determine file type: {e}")
            return None

    async def _detect_string_encryption(self, binary_path: str, content: bytes) -> None:
        """Detect string encryption techniques.

        Args:
            binary_path: Path to the binary file
            content: Binary file content
        """
        for pattern in self.string_encryption_signatures:
            match = re.search(pattern, content)
            if match:
                offset = match.start()
                confidence = 0.7  # Base confidence

                # Increase confidence if multiple patterns are found
                if sum(1 for p in self.string_encryption_signatures if re.search(p, content)) > 1:
                    confidence = 0.85

                self.evidence_list.append(
                    ObfuscationEvidence(
                        technique_type=ObfuscationType.STRING_ENCRYPTION,
                        binary_path=binary_path,
                        description=f"Potential string encryption detected at offset {offset}",
                        confidence=confidence,
                        location=f"Offset: {offset}",
                        metadata={"matched_pattern": str(pattern)},
                    )
                )

    async def _detect_control_flow_obfuscation(self, binary_path: str, content: bytes) -> None:
        """Detect control flow obfuscation techniques.

        Args:
            binary_path: Path to the binary file
            content: Binary file content
        """
        for pattern in self.control_flow_signatures:
            matches = list(re.finditer(pattern, content))
            if matches:
                # Count number of matches to determine density
                match_count = len(matches)

                # If there are many matches, it's likely control flow obfuscation
                if match_count > 5:
                    technique = ObfuscationType.CONTROL_FLOW_FLATTENING
                    confidence = min(
                        0.6 + (match_count * 0.02), 0.9
                    )  # Increase confidence with more matches

                    self.evidence_list.append(
                        ObfuscationEvidence(
                            technique_type=technique,
                            binary_path=binary_path,
                            description=f"Control flow obfuscation detected with {match_count} instances",
                            confidence=confidence,
                            metadata={"match_count": match_count, "pattern": str(pattern)},
                        )
                    )

    async def _detect_data_obfuscation(self, binary_path: str, content: bytes) -> None:
        """Detect data obfuscation techniques.

        Args:
            binary_path: Path to the binary file
            content: Binary file content
        """
        for pattern in self.data_obfuscation_signatures:
            matches = list(re.finditer(pattern, content))
            if matches:
                match_count = len(matches)

                # Determine technique type based on pattern
                if b"hash" in pattern.lower():
                    technique = ObfuscationType.API_HASHING
                elif b"encoding" in pattern.lower() or b"encode" in pattern.lower():
                    technique = ObfuscationType.DATA_ENCODING
                else:
                    technique = ObfuscationType.CONSTANT_OBFUSCATION

                confidence = min(0.6 + (match_count * 0.02), 0.85)

                self.evidence_list.append(
                    ObfuscationEvidence(
                        technique_type=technique,
                        binary_path=binary_path,
                        description=f"Data obfuscation technique detected with {match_count} instances",
                        confidence=confidence,
                        metadata={"match_count": match_count, "pattern": str(pattern)},
                    )
                )

    async def _detect_packers(self, binary_path: str, content: bytes) -> None:
        """Detect known packers.

        Args:
            binary_path: Path to the binary file
            content: Binary file content
        """
        for packer_name, signatures in self.packer_signatures.items():
            for pattern in signatures:
                if re.search(pattern, content):
                    self.evidence_list.append(
                        ObfuscationEvidence(
                            technique_type=ObfuscationType.CUSTOM_PACKER,
                            binary_path=binary_path,
                            description=f"Potential {packer_name} packer detected",
                            confidence=0.85,
                            metadata={"packer": packer_name, "pattern": str(pattern)},
                        )
                    )
                    break  # Found one signature for this packer, no need to check others

    async def _detect_anti_disassembly(self, binary_path: str, content: bytes) -> None:
        """Detect anti-disassembly techniques.

        Args:
            binary_path: Path to the binary file
            content: Binary file content
        """
        for pattern in self.anti_disassembly_signatures:
            matches = list(re.finditer(pattern, content))
            if matches:
                match_count = len(matches)

                if match_count > 3:
                    confidence = min(0.7 + (match_count * 0.03), 0.9)

                    self.evidence_list.append(
                        ObfuscationEvidence(
                            technique_type=ObfuscationType.ANTI_DISASSEMBLY,
                            binary_path=binary_path,
                            description=f"Anti-disassembly techniques detected with {match_count} instances",
                            confidence=confidence,
                            metadata={"match_count": match_count, "pattern": str(pattern)},
                        )
                    )

    async def _detect_js_obfuscation(self, binary_path: str, content: bytes) -> None:
        """Detect JavaScript obfuscation techniques.

        Args:
            binary_path: Path to the binary file
            content: Binary file content
        """
        for pattern in self.js_obfuscation_signatures:
            matches = list(re.finditer(pattern, content))
            if matches:
                match_count = len(matches)

                # Determine specific technique
                if b"eval" in pattern:
                    technique = ObfuscationType.JS_EVAL_OBFUSCATION
                elif b"fromCharCode" in pattern or b"\\u" in pattern:
                    technique = ObfuscationType.SCRIPT_CODE_ENCODING
                else:
                    technique = ObfuscationType.JS_OBFUSCATION

                confidence = min(0.7 + (match_count * 0.02), 0.9)

                self.evidence_list.append(
                    ObfuscationEvidence(
                        technique_type=technique,
                        binary_path=binary_path,
                        description=f"JavaScript obfuscation detected with {match_count} instances",
                        confidence=confidence,
                        metadata={"match_count": match_count, "pattern": str(pattern)},
                    )
                )

    async def _detect_android_obfuscation(self, binary_path: str, content: bytes) -> None:
        """Detect Android-specific obfuscation techniques.

        Args:
            binary_path: Path to the binary file
            content: Binary file content
        """
        for pattern in self.android_obfuscation_signatures:
            matches = list(re.finditer(pattern, content))
            if matches:
                match_count = len(matches)

                # Determine specific technique
                if b"ClassLoader" in pattern or b"loadDex" in pattern:
                    technique = ObfuscationType.DYNAMIC_CLASS_LOADING
                elif b"reflect" in pattern or b"invoke" in pattern:
                    technique = ObfuscationType.REFLECTION_OBFUSCATION
                elif b"loadLibrary" in pattern:
                    technique = ObfuscationType.NATIVE_CODE_HIDING
                else:
                    technique = ObfuscationType.DEX_ENCRYPTION

                confidence = min(0.7 + (match_count * 0.02), 0.9)

                self.evidence_list.append(
                    ObfuscationEvidence(
                        technique_type=technique,
                        binary_path=binary_path,
                        description=f"Android obfuscation detected with {match_count} instances",
                        confidence=confidence,
                        metadata={"match_count": match_count, "pattern": str(pattern)},
                    )
                )

    async def _analyze_with_lief(self, binary_path: str) -> None:
        """Analyze binary using LIEF.

        Args:
            binary_path: Path to the binary file
        """
        try:
            # This is a placeholder for the LIEF analysis implementation
            # Actual implementation will be added in future updates
            binary = lief.parse(binary_path)

            # Check for signs of packing
            if binary.header.has_characteristic(lief.PE.HEADER_CHARACTERISTICS.HIGH_ENTROPY_VA):
                self.evidence_list.append(
                    ObfuscationEvidence(
                        technique_type=ObfuscationType.CUSTOM_PACKER,
                        binary_path=binary_path,
                        description="High entropy virtual address space detected with LIEF",
                        confidence=0.8,
                    )
                )

            # More detailed LIEF analysis will be implemented
        except Exception as e:
            logger.error(f"Error during LIEF analysis: {e}")

    async def _analyze_with_radare2(self, binary_path: str) -> None:
        """Analyze binary using radare2.

        Args:
            binary_path: Path to the binary file
        """
        try:
            _pool = R2Pool.get_instance()
            r2 = _pool.acquire(binary_path)

            # Get functions
            functions = r2.cmdj("aflj")

            if not functions:
                _pool.release(r2)
                return

            # Detect obfuscation in functions
            for func in functions:
                func_name = func.get("name", "")
                func_addr = func.get("offset", 0)

                # Skip standard library functions
                if (
                    func_name.startswith("sym.imp.")
                    or func_name.startswith("loc.")
                    or func_name == "entry0"
                ):
                    continue

                # Analyze function
                r2.cmd(f"s {func_addr}")
                disasm = r2.cmd(f"pdfj @ {func_addr}")

                try:
                    disasm_json = json.loads(disasm)
                    ops = disasm_json.get("ops", [])

                    # Count jumps, calls, and other indicators
                    jump_count = sum(1 for op in ops if "jump" in op)
                    call_count = sum(1 for op in ops if op.get("type") == "call")

                    # Detect control flow obfuscation
                    if jump_count > 20 and len(ops) < 100:
                        self.evidence_list.append(
                            ObfuscationEvidence(
                                technique_type=ObfuscationType.CONTROL_FLOW_FLATTENING,
                                binary_path=binary_path,
                                description=f"Control flow flattening detected in function {func_name}",
                                confidence=0.8,
                                location=f"Function: {func_name}",
                                disassembly=r2.cmd(f"pdf @ {func_addr}"),
                            )
                        )

                    # Detect opaque predicates
                    # Look for conditional jumps that always take the same path
                    if len(ops) > 10:
                        for i in range(len(ops) - 1):
                            if "jump" in ops[i] and ops[i].get("type") == "cjmp":
                                # Check for typical opaque predicate patterns
                                if i > 0 and ops[i - 1].get("type") == "cmov":
                                    self.evidence_list.append(
                                        ObfuscationEvidence(
                                            technique_type=ObfuscationType.OPAQUE_PREDICATES,
                                            binary_path=binary_path,
                                            description=f"Opaque predicate detected in function {func_name}",
                                            confidence=0.75,
                                            location=f"Function: {func_name} at offset {ops[i].get('offset')}",
                                            disassembly=r2.cmd(f"pdf @ {func_addr}"),
                                        )
                                    )
                except json.JSONDecodeError:
                    logger.warning(f"Failed to parse radare2 JSON output for function {func_name}")

            _pool.release(r2)
        except Exception as e:
            logger.error(f"Error during radare2 analysis: {e}")

    async def _analyze_with_capstone(self, binary_path: str) -> None:
        """Analyze binary using Capstone disassembler.

        Args:
            binary_path: Path to the binary file
        """
        try:
            # This is a placeholder for the Capstone analysis implementation
            # Actual implementation will be added in future updates
            # Example code for x86-64:
            with open(binary_path, "rb") as f:
                binary_data = f.read()

            # Determine architecture
            arch = capstone.CS_ARCH_X86
            mode = capstone.CS_MODE_64

            md = capstone.Cs(arch, mode)

            # For now, just disassemble the first 1024 bytes
            for i, (address, size, mnemonic, op_str) in enumerate(
                md.disasm_lite(binary_data[:1024], 0x1000)
            ):
                # Check for unusual instruction patterns
                if mnemonic == "jmp" and "0x" in op_str:
                    # Potential jump obfuscation
                    pass

            # More detailed Capstone analysis will be implemented
        except Exception as e:
            logger.error(f"Error during Capstone analysis: {e}")

    async def generate_report(self, format_type: str = "json") -> str:
        """Generate a report of detected obfuscation techniques.

        Args:
            format_type: Report format type ("json", "html", or "text")

        Returns:
            Report string in the specified format

        Raises:
            ValueError: If format_type is not supported
        """
        if format_type == "json":
            return await self._generate_json_report()
        if format_type == "html":
            return await self._generate_html_report()
        if format_type == "text":
            return await self._generate_text_report()
        raise ValueError(f"Unsupported report format: {format_type}")

    async def _generate_json_report(self) -> str:
        """Generate a JSON report.

        Returns:
            JSON report string
        """
        evidence_dicts = [evidence.to_dict() for evidence in self.evidence_list]

        report = {
            "title": "Code Obfuscation Detection Report",
            "timestamp": datetime.now().isoformat(),
            "evidence_count": len(self.evidence_list),
            "evidence": evidence_dicts,
            "summary": self._generate_summary(),
        }

        return json.dumps(report, indent=2)

    async def _generate_html_report(self) -> str:
        """Generate an HTML report.

        Returns:
            HTML report string
        """
        evidence_html = ""
        for i, evidence in enumerate(self.evidence_list, 1):
            evidence_html += f"""
            <div class="evidence">
                <h3>Evidence #{i}</h3>
                <table>
                    <tr><td><strong>Technique</strong></td><td>{evidence.technique_type.value}</td></tr>
                    <tr><td><strong>Description</strong></td><td>{evidence.description}</td></tr>
                    <tr><td><strong>Confidence</strong></td><td>{evidence.confidence:.2f}</td></tr>
                    <tr><td><strong>Location</strong></td><td>{evidence.location or "N/A"}</td></tr>
                    <tr><td><strong>Detection Time</strong></td><td>{evidence.detection_time}</td></tr>
                </table>
                {f'<pre class="disassembly">{evidence.disassembly}</pre>' if evidence.disassembly else ""}
            </div>
            """

        summary_html = "<ul>"
        for line in self._generate_summary():
            summary_html += f"<li>{line}</li>"
        summary_html += "</ul>"

        return f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Code Obfuscation Detection Report</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; }}
                h1, h2 {{ color: #333; }}
                .evidence {{ margin-bottom: 20px; border: 1px solid #ddd; padding: 10px; }}
                table {{ border-collapse: collapse; width: 100%; }}
                td, th {{ border: 1px solid #ddd; padding: 8px; }}
                tr:nth-child(even) {{ background-color: #f2f2f2; }}
                .disassembly {{ background-color: #f8f8f8; padding: 10px; overflow-x: auto; }}
            </style>
        </head>
        <body>
            <h1>Code Obfuscation Detection Report</h1>
            <p>Report generated on {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
            <h2>Summary</h2>
            {summary_html}
            <h2>Detected Obfuscation Techniques ({len(self.evidence_list)} total)</h2>
            {evidence_html}
        </body>
        </html>
        """

    async def _generate_text_report(self) -> str:
        """Generate a text report.

        Returns:
            Text report string
        """
        lines = ["Code Obfuscation Detection Report", "=" * 40]
        lines.append(f"Report generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")

        lines.append("Summary:")
        lines.extend(self._generate_summary())
        lines.append("")

        lines.append(f"Detected Obfuscation Techniques ({len(self.evidence_list)} total):")
        lines.append("-" * 40)

        for i, evidence in enumerate(self.evidence_list, 1):
            lines.append(f"Evidence #{i}:")
            lines.append(f"  Technique: {evidence.technique_type.value}")
            lines.append(f"  Description: {evidence.description}")
            lines.append(f"  Confidence: {evidence.confidence:.2f}")
            lines.append(f"  Location: {evidence.location or 'N/A'}")
            lines.append(f"  Detection Time: {evidence.detection_time}")
            if evidence.disassembly:
                lines.append("  Disassembly:")
                lines.append("  " + evidence.disassembly.replace("\n", "\n  "))
            lines.append("-" * 40)

        return "\n".join(lines)

    def _generate_summary(self) -> List[str]:
        """Generate a summary of detected obfuscation techniques.

        Returns:
            List of summary lines
        """
        if not self.evidence_list:
            return ["No obfuscation techniques detected."]

        # Group evidence by technique type
        technique_groups = {}
        for evidence in self.evidence_list:
            if evidence.technique_type not in technique_groups:
                technique_groups[evidence.technique_type] = []
            technique_groups[evidence.technique_type].append(evidence)

        # Generate summary lines
        summary = []
        for technique, evidences in technique_groups.items():
            max_confidence = max(e.confidence for e in evidences)
            count = len(evidences)

            confidence_level = (
                "high" if max_confidence >= 0.8 else "medium" if max_confidence >= 0.6 else "low"
            )

            summary.append(
                f"{technique.value}: {count} instance(s) detected with {confidence_level} confidence."
            )

        return summary
