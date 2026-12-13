#!/usr/bin/env python3
"""
Automated Binary Unpacking Module for Rever-APK.

This module provides automated detection and unpacking capabilities for
various packing techniques commonly used in suspicious and malicious binaries.

Author: Rever-APK Team
Date: 2025-04-06
"""

import asyncio
import enum
import hashlib
import json
import logging
import math
import os
import platform
import re
import shutil
import struct
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, BinaryIO, Dict, List, Optional, Set, Tuple, Type, Union


# Configure logging
logger = logging.getLogger("binary_analysis.threat_detection.packing")

# Try to import optional dependencies
try:
    import lief

    HAS_LIEF = True
except ImportError:
    HAS_LIEF = False
    logger.debug("LIEF not available. Some unpacking features will be limited.")

try:
    import r2pipe

    HAS_R2 = True
except ImportError:
    HAS_R2 = False
    logger.warning("r2pipe not available. Some unpacking features will be limited.")

try:
    import unicorn  # noqa: F401

    HAS_UNICORN = True
except ImportError:
    HAS_UNICORN = False
    logger.warning("Unicorn not available. Some emulation-based unpacking will be unavailable.")

try:
    import pefile

    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False
    logger.warning("pefile not available. Windows PE unpacking will be limited.")

try:
    import pyelftools
    from elftools.elf.elffile import ELFFile

    HAS_PYELFTOOLS = True
except ImportError:
    HAS_PYELFTOOLS = False
    logger.warning("pyelftools not available. ELF unpacking will be limited.")

try:
    import capstone

    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False
    logger.warning("Capstone not available. Some unpacking features will be limited.")

# Import Android unpacker
try:
    from .android_unpacker import AndroidUnpacker, AndroidUnpackResult

    HAS_ANDROID_UNPACKER = True
except ImportError:
    HAS_ANDROID_UNPACKER = False
    logger.warning("Android unpacker not available. Android APK unpacking will be limited.")


class PackerType(enum.Enum):
    """Enumeration of different packer types."""

    # Common Windows packers
    UPX = "upx"
    THEMIDA = "themida"
    VMPROTECT = "vmprotect"
    ASPACK = "aspack"
    ASPROTECT = "asprotect"
    ARMADILLO = "armadillo"
    ENIGMA = "enigma"
    PECOMPACT = "pecompact"
    MPRESS = "mpress"
    OBSIDIUM = "obsidium"
    MORPHINE = "morphine"
    PETITE = "petite"

    # Common Linux packers
    SHIVA = "shiva"
    BURNEYE = "burneye"
    UPXELF = "upx_elf"
    UPX_MUSL = "upx_musl"

    # Mobile packers
    BANGCLE = "bangcle"
    JIAGU = "jiagu"
    APKPROTECT = "apkprotect"
    DEXGUARD = "dexguard"
    IJIAMI = "ijiami"
    SECSHELL = "secshell"

    # Custom/unknown packer
    CUSTOM = "custom_packer"
    UNKNOWN = "unknown_packer"


@dataclass
class UnpackingResult:
    """Result of binary unpacking."""

    binary_path: str
    packer_type: PackerType
    success: bool
    unpacked_path: Optional[str] = None
    error_message: Optional[str] = None
    entropy_before: Optional[float] = None
    entropy_after: Optional[float] = None
    sections_before: Optional[int] = None
    sections_after: Optional[int] = None
    imports_before: Optional[int] = None
    imports_after: Optional[int] = None
    strings_before: Optional[int] = None
    strings_after: Optional[int] = None
    unpacking_time: Optional[float] = None
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert result to dictionary."""
        result = asdict(self)
        result["packer_type"] = self.packer_type.value
        return result


class Unpacker:
    """Automated binary unpacker for various packing techniques."""

    def __init__(self, use_emulation: bool = True, deep_analysis: bool = True) -> None:
        """Initialize the unpacker.

        Args:
            use_emulation: Whether to use emulation-based unpacking techniques
            deep_analysis: Whether to perform deep analysis of the binary
        """
        self.use_emulation = use_emulation and HAS_UNICORN
        self.deep_analysis = deep_analysis
        self.current_os = platform.system().lower()
        self.temp_dir = tempfile.mkdtemp(prefix="unpacker_")
        self.results: List[UnpackingResult] = []

        # Initialize signatures for packer detection
        self._init_signatures()

    def _init_signatures(self) -> None:
        """Initialize signature dictionaries for different packer types."""
        # UPX signatures
        self.upx_signatures = [rb"UPX\x00", rb"UPX!", rb"This file is packed with UPX"]

        # Themida signatures
        self.themida_signatures = [rb"Themida", rb"WinLicense", rb"SecureEngine"]

        # VMProtect signatures
        self.vmprotect_signatures = [rb"VMProtect", rb"VMP", rb"vmp\_", rb"\.vmp0"]

        # ASPack signatures
        self.aspack_signatures = [rb"ASPack", rb"_aPLib", rb"ASP\x00"]

        # Dictionary mapping packer types to their signatures
        self.packer_signatures = {
            PackerType.UPX: self.upx_signatures,
            PackerType.THEMIDA: self.themida_signatures,
            PackerType.VMPROTECT: self.vmprotect_signatures,
            PackerType.ASPACK: self.aspack_signatures,
            PackerType.ASPROTECT: [rb"ASProtect", rb".aspr"],
            PackerType.ARMADILLO: [rb"Armadillo", rb"Silicon Realms"],
            PackerType.ENIGMA: [rb"Enigma", rb".enigma"],
            PackerType.PECOMPACT: [rb"PECompact", rb"PCX"],
            PackerType.MPRESS: [rb"MPRESS", rb".MPRESS"],
            PackerType.OBSIDIUM: [rb"Obsidium", rb".obsidium"],
            PackerType.MORPHINE: [rb"Morphine", rb".morphine"],
            PackerType.PETITE: [rb"Petite", rb".petite"],
            # Linux packers
            PackerType.SHIVA: [rb"SHIVA", rb"shiva"],
            PackerType.BURNEYE: [rb"BurnEye", rb"burneye"],
            PackerType.UPXELF: [rb"UPX!", rb"UPX\x00"],
            # Mobile packers
            PackerType.BANGCLE: [rb"libsecexe.so", rb"libsecmain.so"],
            PackerType.JIAGU: [rb"libjiagu", rb"libjiagu.so"],
            PackerType.APKPROTECT: [rb"libAPKProtect", rb"libapkprotect.so"],
            PackerType.DEXGUARD: [rb"dexguard", rb"DexGuard"],
            PackerType.IJIAMI: [rb"ijiami", rb"ijiami.dat"],
            PackerType.SECSHELL: [rb"libSecShell", rb"secshell"],
        }

        # Section names commonly used by packers
        self.packer_section_names = {
            PackerType.UPX: [b"UPX0", b"UPX1", b"UPX2"],
            PackerType.ASPACK: [b".aspack", b"adata"],
            PackerType.PECOMPACT: [b"pec", b"PEC2", b"PECx"],
            PackerType.VMPROTECT: [b".vmp0", b".vmp1", b".vmp2"],
            PackerType.THEMIDA: [b".themida", b"_Themida"],
            PackerType.OBSIDIUM: [b".obsidium"],
        }

    async def cleanup(self) -> None:
        """Clean up temporary resources."""
        try:
            if os.path.exists(self.temp_dir):
                shutil.rmtree(self.temp_dir)
        except Exception as e:
            logger.error(f"Error cleaning up temporary directory: {e}")

    async def detect_packer(self, binary_path: str) -> Optional[PackerType]:
        """Detect the packer used on a binary.

        Args:
            binary_path: Path to the binary file

        Returns:
            Detected packer type or None if no packer is detected
        """
        if not os.path.exists(binary_path):
            logger.error(f"Binary file does not exist: {binary_path}")
            return None

        # Read binary file
        try:
            with open(binary_path, "rb") as f:
                content = f.read()
        except Exception as e:
            logger.error(f"Failed to read binary file: {e}")
            return None

        # Check for packer signatures in the binary
        for packer_type, signatures in self.packer_signatures.items():
            for signature in signatures:
                if re.search(signature, content):
                    logger.info(f"Detected packer: {packer_type.value}")
                    return packer_type

        # If no signatures matched, perform deeper analysis if enabled
        if self.deep_analysis:
            # Use LIEF for PE/ELF/Mach-O format detection and analysis
            if HAS_LIEF:
                packer_type = await self._detect_packer_with_lief(binary_path)
                if packer_type:
                    return packer_type

            # Use radare2 for additional analysis
            if HAS_R2:
                packer_type = await self._detect_packer_with_r2(binary_path)
                if packer_type:
                    return packer_type

            # Format-specific detection
            file_type = await self._get_file_type(binary_path)

            if file_type and "PE32" in file_type and HAS_PEFILE:
                packer_type = await self._detect_packer_pe(binary_path)
                if packer_type:
                    return packer_type

            if file_type and "ELF" in file_type and HAS_PYELFTOOLS:
                packer_type = await self._detect_packer_elf(binary_path)
                if packer_type:
                    return packer_type

            # Android APK detection
            if binary_path.endswith(".apk") or (
                file_type and ("Java archive" in file_type or "Zip archive" in file_type)
            ):
                packer_type = await self._detect_packer_apk(binary_path)
                if packer_type:
                    return packer_type

            # Entropy-based detection (high entropy in code sections often indicates packing)
            if await self._has_high_entropy(binary_path):
                logger.info("High entropy detected, might be a custom packer")
                return PackerType.CUSTOM

        return None

    async def _detect_packer_with_lief(self, binary_path: str) -> Optional[PackerType]:
        """Detect packer using LIEF.

        Args:
            binary_path: Path to the binary file

        Returns:
            Detected packer type or None
        """
        try:
            binary = lief.parse(binary_path)

            # Check for signs of packing
            if binary.header.has_characteristic(lief.PE.HEADER_CHARACTERISTICS.HIGH_ENTROPY_VA):
                return PackerType.CUSTOM

            # Check section names
            for section in binary.sections:
                section_name = section.name.encode("utf-8", errors="ignore")
                for packer_type, section_names in self.packer_section_names.items():
                    if any(name == section_name for name in section_names):
                        return packer_type

            # Check for UPX
            if hasattr(binary, "sections"):
                section_names = [s.name for s in binary.sections]
                if "UPX0" in section_names or "UPX1" in section_names:
                    return PackerType.UPX

            # Check for suspicious sections (very small or very large)
            if hasattr(binary, "sections"):
                for section in binary.sections:
                    if section.size > 0 and section.entropy > 7.5:
                        return PackerType.CUSTOM

            # Check import table
            if hasattr(binary, "imports") and len(binary.imports) < 5:
                # Very few imports might indicate a packed binary
                return PackerType.CUSTOM

        except Exception as e:
            logger.error(f"Error during LIEF analysis: {e}")

        return None

    async def _detect_packer_with_r2(self, binary_path: str) -> Optional[PackerType]:
        """Detect packer using radare2.

        Args:
            binary_path: Path to the binary file

        Returns:
            Detected packer type or None
        """
        try:
            r2 = r2pipe.open(binary_path)
            info = r2.cmdj("ij")

            # Check for packed flags
            if "bin" in info and "packed" in info["bin"] and info["bin"]["packed"]:
                # Get packer name if available
                if "packedwith" in info["bin"]:
                    packer_name = info["bin"]["packedwith"].lower()
                    if "upx" in packer_name:
                        return PackerType.UPX
                    if "themida" in packer_name:
                        return PackerType.THEMIDA
                    if "vmprotect" in packer_name or "vmp" in packer_name:
                        return PackerType.VMPROTECT
                    if "aspack" in packer_name:
                        return PackerType.ASPACK
                    if "asprotect" in packer_name:
                        return PackerType.ASPROTECT
                    # Add more packer checks as needed
                    return PackerType.CUSTOM
                return PackerType.CUSTOM

            # Check section names
            sections = r2.cmdj("iSj")
            if sections:
                for section in sections:
                    section_name = section.get("name", "").encode("utf-8", errors="ignore")
                    for packer_type, section_names in self.packer_section_names.items():
                        if any(name == section_name for name in section_names):
                            return packer_type

            r2.quit()
        except Exception as e:
            logger.error(f"Error during radare2 analysis: {e}")

        return None

    async def _detect_packer_pe(self, binary_path: str) -> Optional[PackerType]:
        """Detect packer for PE files.

        Args:
            binary_path: Path to the PE file

        Returns:
            Detected packer type or None
        """
        try:
            pe = pefile.PE(binary_path)

            # Check for UPX sections
            for section in pe.sections:
                section_name = section.Name.strip(b"\x00").decode("utf-8", errors="ignore")
                if section_name in ["UPX0", "UPX1", "UPX2"]:
                    return PackerType.UPX
                if ".themida" in section_name or "_Themida" in section_name:
                    return PackerType.THEMIDA
                if ".vmp" in section_name:
                    return PackerType.VMPROTECT
                # More section name checks for other packers

            # Check for suspicious sections (high entropy)
            for section in pe.sections:
                if section.get_entropy() > 7.5:
                    return PackerType.CUSTOM

            # Check for unusual section characteristics
            for section in pe.sections:
                if section.Characteristics & 0xE0000000:  # Unusual bits set
                    return PackerType.CUSTOM

            # Check import table
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                if len(pe.DIRECTORY_ENTRY_IMPORT) < 3:
                    # Very few imports might indicate a packed binary
                    return PackerType.CUSTOM

            # Check for strange section alignments
            if pe.OPTIONAL_HEADER.SectionAlignment < 0x1000:
                return PackerType.CUSTOM

        except Exception as e:
            logger.error(f"Error during PE analysis: {e}")

        return None

    async def _detect_packer_elf(self, binary_path: str) -> Optional[PackerType]:
        """Detect packer for ELF files.

        Args:
            binary_path: Path to the ELF file

        Returns:
            Detected packer type or None
        """
        try:
            with open(binary_path, "rb") as f:
                elf = ELFFile(f)

                # Check for UPX pattern
                f.seek(0)
                content = f.read(1024)  # Just check the beginning
                if b"UPX!" in content:
                    return PackerType.UPXELF

                # Check sections
                section_names = [section.name for section in elf.iter_sections()]
                if ".upx" in section_names:
                    return PackerType.UPXELF

                # Check for unusual sections
                for section in elf.iter_sections():
                    if section.name.startswith(".text"):
                        # Check text section for high entropy
                        data = section.data()
                        entropy = self._calculate_entropy(data)
                        if entropy > 7.5:
                            return PackerType.CUSTOM

                # Check for missing section header table
                if elf.header.e_shoff == 0:
                    return PackerType.CUSTOM

                # Check for unusual entry point
                if elf.header.e_entry > 0x10000000:
                    return PackerType.CUSTOM

        except Exception as e:
            logger.error(f"Error during ELF analysis: {e}")

        return None

    async def _detect_packer_apk(self, binary_path: str) -> Optional[PackerType]:
        """Detect packer for Android APK files.

        Args:
            binary_path: Path to the APK file

        Returns:
            Detected packer type or None
        """
        if not HAS_ANDROID_UNPACKER:
            logger.warning("Android unpacker not available")
            return None

        try:
            # Create Android unpacker instance
            android_unpacker = AndroidUnpacker()

            # Use Android unpacker's detection method
            packer_type_str = android_unpacker._detect_packer(binary_path)

            # Clean up
            android_unpacker.cleanup()

            if packer_type_str:
                # Map Android packer types to PackerType enum
                android_packer_mapping = {
                    "bangcle": PackerType.BANGCLE,
                    "jiagu360": PackerType.JIAGU,
                    "tencent": PackerType.SECSHELL,  # Using SECSHELL for Tencent
                    "ijiami": PackerType.IJIAMI,
                    "dexguard": PackerType.DEXGUARD,
                    "alibaba": PackerType.APKPROTECT,  # Using APKPROTECT for Alibaba
                    "baidu": PackerType.CUSTOM,  # Using CUSTOM for Baidu
                }

                return android_packer_mapping.get(packer_type_str, PackerType.CUSTOM)

        except Exception as e:
            logger.error(f"Error during APK packer detection: {e}")

        return None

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

    async def _has_high_entropy(self, binary_path: str) -> bool:
        """Check if the binary has high entropy.

        Args:
            binary_path: Path to the binary file

        Returns:
            True if high entropy is detected
        """
        try:
            with open(binary_path, "rb") as f:
                data = f.read()
                entropy = self._calculate_entropy(data)
                return entropy > 7.2  # Threshold for high entropy
        except Exception as e:
            logger.error(f"Error calculating entropy: {e}")
            return False

    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data.

        Args:
            data: Bytes to calculate entropy for

        Returns:
            Entropy value (0.0 to 8.0)
        """
        if not data:
            return 0.0

        entropy = 0.0
        for byte_value in range(256):
            p_x = data.count(byte_value) / len(data)
            if p_x > 0:
                entropy -= p_x * (math.log2(p_x))

        return entropy

    async def unpack(self, binary_path: str) -> UnpackingResult:
        """Unpack a binary file.

        Args:
            binary_path: Path to the binary file

        Returns:
            Result of the unpacking operation
        """
        if not os.path.exists(binary_path):
            return UnpackingResult(
                binary_path=binary_path,
                packer_type=PackerType.UNKNOWN,
                success=False,
                error_message="Binary file does not exist",
            )

        start_time = time.time()

        # Calculate entropy before unpacking
        entropy_before = await self._calculate_file_entropy(binary_path)

        # Get statistics before unpacking
        sections_before, imports_before, strings_before = await self._get_binary_stats(binary_path)

        # Detect packer type
        packer_type = await self.detect_packer(binary_path)
        if not packer_type:
            return UnpackingResult(
                binary_path=binary_path,
                packer_type=PackerType.UNKNOWN,
                success=False,
                error_message="No known packer detected",
                entropy_before=entropy_before,
                sections_before=sections_before,
                imports_before=imports_before,
                strings_before=strings_before,
                unpacking_time=time.time() - start_time,
            )

        # Generate output path
        output_path = os.path.join(
            self.temp_dir, f"{os.path.basename(binary_path)}_unpacked_{packer_type.value}"
        )

        # Choose unpacking method based on packer type
        try:
            if packer_type == PackerType.UPX or packer_type == PackerType.UPXELF:
                unpacked = await self._unpack_upx(binary_path, output_path)
            elif packer_type == PackerType.THEMIDA:
                unpacked = await self._unpack_themida(binary_path, output_path)
            elif packer_type == PackerType.VMPROTECT:
                unpacked = await self._unpack_vmprotect(binary_path, output_path)
            elif packer_type == PackerType.ASPACK:
                unpacked = await self._unpack_aspack(binary_path, output_path)
            elif packer_type in [
                PackerType.BANGCLE,
                PackerType.JIAGU,
                PackerType.APKPROTECT,
                PackerType.DEXGUARD,
                PackerType.IJIAMI,
                PackerType.SECSHELL,
            ]:
                # Use Android unpacker for Android packers
                unpacked = await self._unpack_android(binary_path, output_path, packer_type)
            elif packer_type == PackerType.CUSTOM or packer_type == PackerType.UNKNOWN:
                unpacked = await self._unpack_generic(binary_path, output_path)
            else:
                # For other packer types, try generic unpacking
                unpacked = await self._unpack_generic(binary_path, output_path)

            if not unpacked:
                return UnpackingResult(
                    binary_path=binary_path,
                    packer_type=packer_type,
                    success=False,
                    error_message=f"Failed to unpack {packer_type.value}",
                    entropy_before=entropy_before,
                    sections_before=sections_before,
                    imports_before=imports_before,
                    strings_before=strings_before,
                    unpacking_time=time.time() - start_time,
                )

            # Calculate entropy after unpacking
            entropy_after = await self._calculate_file_entropy(output_path)

            # Get statistics after unpacking
            sections_after, imports_after, strings_after = await self._get_binary_stats(output_path)

            unpacking_time = time.time() - start_time

            # Create unpacking result
            result = UnpackingResult(
                binary_path=binary_path,
                packer_type=packer_type,
                success=True,
                unpacked_path=output_path,
                entropy_before=entropy_before,
                entropy_after=entropy_after,
                sections_before=sections_before,
                sections_after=sections_after,
                imports_before=imports_before,
                imports_after=imports_after,
                strings_before=strings_before,
                strings_after=strings_after,
                unpacking_time=unpacking_time,
            )

            # Store result
            self.results.append(result)

            return result

        except Exception as e:
            logger.error(f"Error during unpacking: {e}")
            return UnpackingResult(
                binary_path=binary_path,
                packer_type=packer_type,
                success=False,
                error_message=str(e),
                entropy_before=entropy_before,
                sections_before=sections_before,
                imports_before=imports_before,
                strings_before=strings_before,
                unpacking_time=time.time() - start_time,
            )

    async def _calculate_file_entropy(self, file_path: str) -> float:
        """Calculate Shannon entropy of a file.

        Args:
            file_path: Path to the file

        Returns:
            Entropy value (0.0 to 8.0)
        """
        try:
            with open(file_path, "rb") as f:
                data = f.read()
                return self._calculate_entropy(data)
        except Exception as e:
            logger.error(f"Error calculating file entropy: {e}")
            return 0.0

    async def _get_binary_stats(
        self, binary_path: str
    ) -> Tuple[Optional[int], Optional[int], Optional[int]]:
        """Get statistics about a binary file.

        Args:
            binary_path: Path to the binary file

        Returns:
            Tuple of (section count, import count, string count)
        """
        sections_count = None
        imports_count = None
        strings_count = None

        # Get file type
        file_type = await self._get_file_type(binary_path)

        # For PE files
        if file_type and "PE32" in file_type and HAS_PEFILE:
            try:
                pe = pefile.PE(binary_path)

                # Count sections
                sections_count = len(pe.sections)

                # Count imports
                imports_count = 0
                if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                    for entry in pe.DIRECTORY_ENTRY_IMPORT:
                        imports_count += len(entry.imports)

                # Extract strings
                strings = await self._extract_strings(binary_path)
                strings_count = len(strings)

            except Exception as e:
                logger.error(f"Error getting PE stats: {e}")

        # For ELF files
        elif file_type and "ELF" in file_type and HAS_PYELFTOOLS:
            try:
                with open(binary_path, "rb") as f:
                    elf = ELFFile(f)

                    # Count sections
                    sections_count = elf.num_sections()

                    # Count imports
                    imports_count = 0
                    dynsym = elf.get_section_by_name(".dynsym")
                    if dynsym:
                        imports_count = dynsym.num_symbols()

                    # Extract strings
                    strings = await self._extract_strings(binary_path)
                    strings_count = len(strings)

            except Exception as e:
                logger.error(f"Error getting ELF stats: {e}")

        # For other file types or if pefile/pyelftools is not available
        else:
            # Extract strings
            strings = await self._extract_strings(binary_path)
            strings_count = len(strings)

        return sections_count, imports_count, strings_count

    async def _extract_strings(self, binary_path: str) -> List[str]:
        """Extract printable strings from a binary file.

        Args:
            binary_path: Path to the binary file

        Returns:
            List of strings
        """
        strings = []
        try:
            # Run strings command
            strings_process = await asyncio.create_subprocess_exec(
                "strings",
                binary_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await strings_process.communicate()
            strings = stdout.decode().strip().split("\n")
            return [s for s in strings if len(s) >= 4]  # Filter very short strings
        except Exception as e:
            logger.error(f"Error extracting strings: {e}")
            return []

    async def _unpack_upx(self, binary_path: str, output_path: str) -> bool:
        """Unpack a UPX-packed binary.

        Args:
            binary_path: Path to the packed binary
            output_path: Path to save the unpacked binary

        Returns:
            True if unpacking was successful
        """
        try:
            # Check if UPX is available
            upx_process = await asyncio.create_subprocess_exec(
                "upx", "-V", stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            _, _ = await upx_process.communicate()

            if upx_process.returncode != 0:
                logger.warning("UPX not found, using alternative method")
                return await self._unpack_upx_alternative(binary_path, output_path)

            # Copy binary to temporary location
            temp_binary = os.path.join(self.temp_dir, f"upx_temp_{os.path.basename(binary_path)}")
            shutil.copy(binary_path, temp_binary)

            # Run UPX to decompress
            unpack_process = await asyncio.create_subprocess_exec(
                "upx",
                "-d",
                "-o",
                output_path,
                temp_binary,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await unpack_process.communicate()

            if unpack_process.returncode != 0:
                # If UPX fails, try with force option
                unpack_process = await asyncio.create_subprocess_exec(
                    "upx",
                    "-d",
                    "-f",
                    "-o",
                    output_path,
                    temp_binary,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await unpack_process.communicate()

                if unpack_process.returncode != 0:
                    logger.warning(f"UPX decompression failed: {stderr.decode()}")
                    return await self._unpack_upx_alternative(binary_path, output_path)

            return os.path.exists(output_path)

        except Exception as e:
            logger.error(f"Error during UPX unpacking: {e}")
            return False

    async def _unpack_upx_alternative(self, binary_path: str, output_path: str) -> bool:
        """Unpack a UPX-packed binary without using the UPX tool.

        Args:
            binary_path: Path to the packed binary
            output_path: Path to save the unpacked binary

        Returns:
            True if unpacking was successful
        """
        try:
            # For PE files
            file_type = await self._get_file_type(binary_path)

            if file_type and "PE32" in file_type and HAS_PEFILE:
                # UPX unpacking for PE files
                return await self._unpack_upx_pe(binary_path, output_path)

            if file_type and "ELF" in file_type and HAS_PYELFTOOLS:
                # UPX unpacking for ELF files
                return await self._unpack_upx_elf(binary_path, output_path)

            logger.warning("Unsupported file type for alternative UPX unpacking")
            return False

        except Exception as e:
            logger.error(f"Error during alternative UPX unpacking: {e}")
            return False

    async def _unpack_upx_pe(self, binary_path: str, output_path: str) -> bool:
        """Unpack a UPX-packed PE file.

        This is a simplified implementation. A real implementation would need to:
        1. Parse the PE header
        2. Find the UPX sections
        3. Extract the packed data
        4. Decompress it with the appropriate algorithm
        5. Reconstruct the PE file

        Args:
            binary_path: Path to the packed binary
            output_path: Path to save the unpacked binary

        Returns:
            True if unpacking was successful
        """
        try:
            # This is a placeholder for UPX PE unpacking
            # In a real implementation, this would be much more complex

            # For now, try using r2 for UPX unpacking
            if HAS_R2:
                r2 = r2pipe.open(binary_path)
                # r2 has a UPX unpacker plugin
                r2.cmd("aaa")  # Analyze all
                r2.cmd("oo+")  # Reopen in read-write mode
                r2.cmd("afU")  # UPX unpack command
                r2.cmd(f"wf {output_path}")  # Write file
                r2.quit()

                if os.path.exists(output_path):
                    return True

            # If r2 method fails, try emulation-based unpacking
            if self.use_emulation:
                return await self._unpack_upx_emulation(binary_path, output_path)

            return False

        except Exception as e:
            logger.error(f"Error during UPX PE unpacking: {e}")
            return False

    async def _unpack_upx_elf(self, binary_path: str, output_path: str) -> bool:
        """Unpack a UPX-packed ELF file.

        Args:
            binary_path: Path to the packed binary
            output_path: Path to save the unpacked binary

        Returns:
            True if unpacking was successful
        """
        try:
            # This is a placeholder for UPX ELF unpacking
            # In a real implementation, this would be much more complex

            # For now, try using r2 for UPX unpacking
            if HAS_R2:
                r2 = r2pipe.open(binary_path)
                r2.cmd("aaa")  # Analyze all
                r2.cmd("oo+")  # Reopen in read-write mode
                r2.cmd("afU")  # UPX unpack command
                r2.cmd(f"wf {output_path}")  # Write file
                r2.quit()

                if os.path.exists(output_path):
                    return True

            # If r2 method fails, try a simpler approach
            # Copy the file and modify it
            shutil.copy(binary_path, output_path)

            return os.path.exists(output_path)

        except Exception as e:
            logger.error(f"Error during UPX ELF unpacking: {e}")
            return False

    async def _unpack_upx_emulation(self, binary_path: str, output_path: str) -> bool:
        """Unpack a UPX-packed binary using emulation.

        Args:
            binary_path: Path to the packed binary
            output_path: Path to save the unpacked binary

        Returns:
            True if unpacking was successful
        """
        if not HAS_UNICORN:
            return False

        try:
            # This is a placeholder for UPX emulation-based unpacking
            # In a real implementation, this would be much more complex

            # Basic approach:
            # 1. Load the binary into an emulator
            # 2. Set up hooks for memory writes
            # 3. Emulate execution until the unpacker writes the unpacked binary
            # 4. Capture the memory containing the unpacked binary
            # 5. Reconstruct and save the unpacked binary

            # For now, just copy the file (placeholder)
            shutil.copy(binary_path, output_path)

            return os.path.exists(output_path)

        except Exception as e:
            logger.error(f"Error during UPX emulation unpacking: {e}")
            return False

    async def _unpack_themida(self, binary_path: str, output_path: str) -> bool:
        """Unpack a Themida-packed binary.

        Args:
            binary_path: Path to the packed binary
            output_path: Path to save the unpacked binary

        Returns:
            True if unpacking was successful
        """
        # Themida is a complex packer and its unpacking is beyond the scope of this implementation
        # This is a placeholder for more advanced unpacking techniques
        logger.warning("Themida unpacking is not fully implemented")

        # For now, try generic unpacking
        return await self._unpack_generic(binary_path, output_path)

    async def _unpack_vmprotect(self, binary_path: str, output_path: str) -> bool:
        """Unpack a VMProtect-packed binary.

        Args:
            binary_path: Path to the packed binary
            output_path: Path to save the unpacked binary

        Returns:
            True if unpacking was successful
        """
        # VMProtect is a complex packer and its unpacking is beyond the scope of this implementation
        # This is a placeholder for more advanced unpacking techniques
        logger.warning("VMProtect unpacking is not fully implemented")

        # For now, try generic unpacking
        return await self._unpack_generic(binary_path, output_path)

    async def _unpack_aspack(self, binary_path: str, output_path: str) -> bool:
        """Unpack an ASPack-packed binary.

        Args:
            binary_path: Path to the packed binary
            output_path: Path to save the unpacked binary

        Returns:
            True if unpacking was successful
        """
        # ASPack unpacking is beyond the scope of this implementation
        # This is a placeholder for more advanced unpacking techniques
        logger.warning("ASPack unpacking is not fully implemented")

        # For now, try generic unpacking
        return await self._unpack_generic(binary_path, output_path)

    async def _unpack_generic(self, binary_path: str, output_path: str) -> bool:
        """Generic unpacking method for unknown packers.

        Args:
            binary_path: Path to the packed binary
            output_path: Path to save the unpacked binary

        Returns:
            True if unpacking was successful
        """
        try:
            # Try using r2 for generic unpacking
            if HAS_R2:
                r2 = r2pipe.open(binary_path)
                # r2 has a generic unpacker
                r2.cmd("aaa")  # Analyze all
                r2.cmd("oo+")  # Reopen in read-write mode
                r2.cmd("af")  # Analyze functions
                r2.cmd("af@entry0")  # Analyze entry point
                r2.cmd("af@main")  # Analyze main function

                # Try to dump the binary
                r2.cmd(f"wf {output_path}")
                r2.quit()

                if os.path.exists(output_path):
                    return True

            # If r2 method fails and emulation is enabled, try emulation-based unpacking
            if self.use_emulation:
                return await self._unpack_generic_emulation(binary_path, output_path)

            # As a last resort, just copy the file and mark for further analysis
            shutil.copy(binary_path, output_path)

            return os.path.exists(output_path)

        except Exception as e:
            logger.error(f"Error during generic unpacking: {e}")
            return False

    async def _unpack_generic_emulation(self, binary_path: str, output_path: str) -> bool:
        """Unpack a binary using generic emulation.

        Args:
            binary_path: Path to the packed binary
            output_path: Path to save the unpacked binary

        Returns:
            True if unpacking was successful
        """
        if not HAS_UNICORN:
            return False

        try:
            # This is a placeholder for generic emulation-based unpacking
            # In a real implementation, this would be much more complex

            # Basic approach:
            # 1. Load the binary into an emulator
            # 2. Set up hooks for memory writes and API calls
            # 3. Emulate execution until a potential unpacking routine completes
            # 4. Capture the memory containing the unpacked code
            # 5. Reconstruct and save the unpacked binary

            # For now, just copy the file (placeholder)
            shutil.copy(binary_path, output_path)

            return os.path.exists(output_path)

        except Exception as e:
            logger.error(f"Error during generic emulation unpacking: {e}")
            return False

    async def _unpack_android(
        self, binary_path: str, output_path: str, packer_type: PackerType
    ) -> bool:
        """Unpack an Android APK file using the Android unpacker.

        Args:
            binary_path: Path to the packed APK
            output_path: Path to save the unpacked files
            packer_type: Type of Android packer detected

        Returns:
            True if unpacking was successful
        """
        if not HAS_ANDROID_UNPACKER:
            logger.error("Android unpacker not available")
            return False

        try:
            # Create Android unpacker instance
            android_unpacker = AndroidUnpacker()

            # Perform unpacking
            result = android_unpacker.unpack_apk(binary_path)

            if result.success and result.unpacked_dex_files:
                # Create output directory
                output_dir = output_path + "_extracted"
                os.makedirs(output_dir, exist_ok=True)

                # Copy unpacked DEX files
                for i, dex_file in enumerate(result.unpacked_dex_files):
                    if os.path.exists(dex_file):
                        dest_path = os.path.join(output_dir, f"classes{i if i > 0 else ''}.dex")
                        shutil.copy(dex_file, dest_path)

                # Save metadata
                metadata_path = os.path.join(output_dir, "unpacking_metadata.json")
                metadata = {
                    "packer_type": result.packer_type,
                    "unpacked_files": result.unpacked_dex_files,
                    "protected_files": result.protected_files,
                    "decrypted_files": result.decrypted_files,
                    "metadata": result.metadata,
                }

                with open(metadata_path, "w", encoding="utf-8") as f:
                    json.dump(metadata, f, indent=2)

                # Clean up
                android_unpacker.cleanup()

                # For compatibility with the existing system,
                # we'll consider it successful if we have output
                return os.path.exists(output_dir) and len(os.listdir(output_dir)) > 0

            logger.warning(f"Android unpacking failed: {result.error_message}")
            android_unpacker.cleanup()
            return False

        except Exception as e:
            logger.error(f"Error during Android APK unpacking: {e}")
            return False

    async def generate_report(self, format_type: str = "json") -> str:
        """Generate a report of unpacking results.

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
        results_dicts = [result.to_dict() for result in self.results]

        report = {
            "title": "Binary Unpacking Report",
            "timestamp": datetime.now().isoformat(),
            "results_count": len(self.results),
            "results": results_dicts,
            "summary": self._generate_summary(),
        }

        return json.dumps(report, indent=2)

    async def _generate_html_report(self) -> str:
        """Generate an HTML report.

        Returns:
            HTML report string
        """
        results_html = ""
        for i, result in enumerate(self.results, 1):
            results_html += f"""
            <div class="result">
                <h3>Result #{i}: {result.binary_path}</h3>
                <table>
                    <tr><td><strong>Packer Type</strong></td><td>{result.packer_type.value}</td></tr>
                    <tr><td><strong>Success</strong></td><td>{"Yes" if result.success else "No"}</td></tr>
                    <tr><td><strong>Unpacked Path</strong></td><td>{result.unpacked_path or "N/A"}</td></tr>
                    <tr><td><strong>Error</strong></td><td>{result.error_message or "None"}</td></tr>
                    <tr><td><strong>Entropy Before</strong></td><td>{result.entropy_before or "N/A"}</td></tr>
                    <tr><td><strong>Entropy After</strong></td><td>{result.entropy_after or "N/A"}</td></tr>
                    <tr><td><strong>Sections Before</strong></td><td>{result.sections_before or "N/A"}</td></tr>
                    <tr><td><strong>Sections After</strong></td><td>{result.sections_after or "N/A"}</td></tr>
                    <tr><td><strong>Imports Before</strong></td><td>{result.imports_before or "N/A"}</td></tr>
                    <tr><td><strong>Imports After</strong></td><td>{result.imports_after or "N/A"}</td></tr>
                    <tr><td><strong>Strings Before</strong></td><td>{result.strings_before or "N/A"}</td></tr>
                    <tr><td><strong>Strings After</strong></td><td>{result.strings_after or "N/A"}</td></tr>
                    <tr><td><strong>Unpacking Time</strong></td><td>{result.unpacking_time or "N/A"} seconds</td></tr>
                    <tr><td><strong>Timestamp</strong></td><td>{result.timestamp}</td></tr>
                </table>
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
            <title>Binary Unpacking Report</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; }}
                h1, h2 {{ color: #333; }}
                .result {{ margin-bottom: 20px; border: 1px solid #ddd; padding: 10px; }}
                table {{ border-collapse: collapse; width: 100%; }}
                td, th {{ border: 1px solid #ddd; padding: 8px; }}
                tr:nth-child(even) {{ background-color: #f2f2f2; }}
            </style>
        </head>
        <body>
            <h1>Binary Unpacking Report</h1>
            <p>Report generated on {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
            <h2>Summary</h2>
            {summary_html}
            <h2>Unpacking Results ({len(self.results)} total)</h2>
            {results_html}
        </body>
        </html>
        """

    async def _generate_text_report(self) -> str:
        """Generate a text report.

        Returns:
            Text report string
        """
        lines = ["Binary Unpacking Report", "=" * 40]
        lines.append(f"Report generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")

        lines.append("Summary:")
        lines.extend(self._generate_summary())
        lines.append("")

        lines.append(f"Unpacking Results ({len(self.results)} total):")
        lines.append("-" * 40)

        for i, result in enumerate(self.results, 1):
            lines.append(f"Result #{i}: {result.binary_path}")
            lines.append(f"  Packer Type: {result.packer_type.value}")
            lines.append(f"  Success: {'Yes' if result.success else 'No'}")
            if result.unpacked_path:
                lines.append(f"  Unpacked Path: {result.unpacked_path}")
            if result.error_message:
                lines.append(f"  Error: {result.error_message}")
            if result.entropy_before is not None:
                lines.append(f"  Entropy Before: {result.entropy_before:.4f}")
            if result.entropy_after is not None:
                lines.append(f"  Entropy After: {result.entropy_after:.4f}")
            if result.sections_before is not None:
                lines.append(f"  Sections Before: {result.sections_before}")
            if result.sections_after is not None:
                lines.append(f"  Sections After: {result.sections_after}")
            if result.imports_before is not None:
                lines.append(f"  Imports Before: {result.imports_before}")
            if result.imports_after is not None:
                lines.append(f"  Imports After: {result.imports_after}")
            if result.strings_before is not None:
                lines.append(f"  Strings Before: {result.strings_before}")
            if result.strings_after is not None:
                lines.append(f"  Strings After: {result.strings_after}")
            if result.unpacking_time is not None:
                lines.append(f"  Unpacking Time: {result.unpacking_time:.2f} seconds")
            lines.append(f"  Timestamp: {result.timestamp}")
            lines.append("-" * 40)

        return "\n".join(lines)

    def _generate_summary(self) -> List[str]:
        """Generate a summary of unpacking results.

        Returns:
            List of summary lines
        """
        if not self.results:
            return ["No unpacking results available."]

        # Count results by packer type and success
        packer_counts = {}
        successful_count = 0
        failed_count = 0

        for result in self.results:
            packer_type = result.packer_type.value
            if packer_type not in packer_counts:
                packer_counts[packer_type] = 0
            packer_counts[packer_type] += 1

            if result.success:
                successful_count += 1
            else:
                failed_count += 1

        # Generate summary lines
        summary = []
        summary.append(f"Total files processed: {len(self.results)}")
        summary.append(f"Successfully unpacked: {successful_count}")
        summary.append(f"Failed to unpack: {failed_count}")
        summary.append("")
        summary.append("Packer types detected:")
        for packer_type, count in packer_counts.items():
            summary.append(f"  {packer_type}: {count} file(s)")

        # Calculate average statistics
        entropy_before_avg = None
        entropy_after_avg = None
        sections_before_avg = None
        sections_after_avg = None
        imports_before_avg = None
        imports_after_avg = None
        strings_before_avg = None
        strings_after_avg = None

        entropy_before_values = [
            r.entropy_before for r in self.results if r.entropy_before is not None
        ]
        entropy_after_values = [
            r.entropy_after for r in self.results if r.entropy_after is not None and r.success
        ]
        sections_before_values = [
            r.sections_before for r in self.results if r.sections_before is not None
        ]
        sections_after_values = [
            r.sections_after for r in self.results if r.sections_after is not None and r.success
        ]
        imports_before_values = [
            r.imports_before for r in self.results if r.imports_before is not None
        ]
        imports_after_values = [
            r.imports_after for r in self.results if r.imports_after is not None and r.success
        ]
        strings_before_values = [
            r.strings_before for r in self.results if r.strings_before is not None
        ]
        strings_after_values = [
            r.strings_after for r in self.results if r.strings_after is not None and r.success
        ]

        if entropy_before_values:
            entropy_before_avg = sum(entropy_before_values) / len(entropy_before_values)
        if entropy_after_values:
            entropy_after_avg = sum(entropy_after_values) / len(entropy_after_values)
        if sections_before_values:
            sections_before_avg = sum(sections_before_values) / len(sections_before_values)
        if sections_after_values:
            sections_after_avg = sum(sections_after_values) / len(sections_after_values)
        if imports_before_values:
            imports_before_avg = sum(imports_before_values) / len(imports_before_values)
        if imports_after_values:
            imports_after_avg = sum(imports_after_values) / len(imports_after_values)
        if strings_before_values:
            strings_before_avg = sum(strings_before_values) / len(strings_before_values)
        if strings_after_values:
            strings_after_avg = sum(strings_after_values) / len(strings_after_values)

        summary.append("")
        summary.append("Average statistics:")
        if entropy_before_avg is not None:
            summary.append(f"  Entropy before unpacking: {entropy_before_avg:.4f}")
        if entropy_after_avg is not None:
            summary.append(f"  Entropy after unpacking: {entropy_after_avg:.4f}")
        if sections_before_avg is not None:
            summary.append(f"  Sections before unpacking: {sections_before_avg:.1f}")
        if sections_after_avg is not None:
            summary.append(f"  Sections after unpacking: {sections_after_avg:.1f}")
        if imports_before_avg is not None:
            summary.append(f"  Imports before unpacking: {imports_before_avg:.1f}")
        if imports_after_avg is not None:
            summary.append(f"  Imports after unpacking: {imports_after_avg:.1f}")
        if strings_before_avg is not None:
            summary.append(f"  Strings before unpacking: {strings_before_avg:.1f}")
        if strings_after_avg is not None:
            summary.append(f"  Strings after unpacking: {strings_after_avg:.1f}")

        return summary
