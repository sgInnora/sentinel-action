#!/usr/bin/env python3
"""
Specialized Adapter Base Classes
-----------------------------

This module provides specialized base classes for different types of adapters:
- Binary Format Adapters: For analyzing binary file formats (ELF, PE, APK, etc.)
- Dynamic Analysis Adapters: For analyzing runtime behavior
- Decompiler Adapters: For decompiling and analyzing code
"""

import hashlib
import logging
import os
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable
from enum import Enum
from typing import Any, BinaryIO, Dict, List, Optional, Set, Tuple, Union

from src.core.adapters.base_adapter import (
    AdapterCapability,
    AdapterConfig,
    AdapterException,
    BaseAdapter,
    BaseAnalysisResult,
    ResourceNotFoundError,
    UnsupportedOperationError,
    ValidationError,
)


# Configure logging
logger = logging.getLogger(__name__)


class BinaryType(Enum):
    """Types of binary files"""

    UNKNOWN = "unknown"
    ELF = "elf"
    PE = "pe"
    MACHO = "macho"
    APK = "apk"
    JAR = "jar"
    DEX = "dex"
    SO = "so"
    DLL = "dll"
    DYLIB = "dylib"
    CLASS = "class"
    IPA = "ipa"
    XAPK = "xapk"


class Architecture(Enum):
    """CPU architectures"""

    UNKNOWN = "unknown"
    X86 = "x86"
    X86_64 = "x86_64"
    ARM = "arm"
    AARCH64 = "aarch64"
    MIPS = "mips"
    MIPS64 = "mips64"
    PPC = "ppc"
    PPC64 = "ppc64"
    RISCV = "riscv"
    RISCV64 = "riscv64"
    SPARC = "sparc"
    SPARC64 = "sparc64"


class OperatingSystem(Enum):
    """Operating systems"""

    UNKNOWN = "unknown"
    LINUX = "linux"
    WINDOWS = "windows"
    MACOS = "macos"
    IOS = "ios"
    ANDROID = "android"
    BSD = "bsd"
    SOLARIS = "solaris"


class BinaryFormatAdapter(BaseAdapter):
    """
    Base class for binary format adapters

    Binary format adapters analyze the structure of binary files
    without executing them. They can extract information about
    headers, sections, symbols, imports, exports, etc.
    """

    def __init__(self, config: Optional[Union[Dict[str, Any], AdapterConfig]] = None) -> None:
        """
        Initialize binary format adapter

        Args:
            config: Adapter configuration
        """
        super().__init__(config)

        # Supported file types
        self._supported_types = set()

    def get_capabilities(self) -> Set[AdapterCapability]:
        """
        Get capabilities of this adapter

        Returns:
            Set of capabilities
        """
        return {AdapterCapability.STATIC_ANALYSIS, AdapterCapability.BINARY_ANALYSIS}

    def supports_type(self, binary_type: Union[BinaryType, str]) -> bool:
        """
        Check if adapter supports a specific binary type

        Args:
            binary_type: Binary type to check

        Returns:
            True if adapter supports the type, False otherwise
        """
        if isinstance(binary_type, str):
            try:
                binary_type = BinaryType(binary_type.lower())
            except ValueError:
                binary_type = BinaryType.UNKNOWN

        return binary_type in self._supported_types

    def detect_type(self, file_path: str) -> BinaryType:
        """
        Detect binary type of a file

        Args:
            file_path: Path to binary file

        Returns:
            Detected binary type

        Raises:
            ResourceNotFoundError: If file not found
            ValidationError: If file is invalid
        """
        # Check if file exists
        if not os.path.exists(file_path):
            raise ResourceNotFoundError(f"File not found: {file_path}", self.name)

        # Get file extension
        _, ext = os.path.splitext(file_path)
        ext = ext.lower()

        # Try to detect by extension first
        if ext == ".apk":
            return BinaryType.APK
        if ext == ".jar":
            return BinaryType.JAR
        if ext == ".dex":
            return BinaryType.DEX
        if ext == ".so":
            return BinaryType.SO
        if ext == ".dll":
            return BinaryType.DLL
        if ext == ".dylib":
            return BinaryType.DYLIB
        if ext == ".class":
            return BinaryType.CLASS
        if ext == ".ipa":
            return BinaryType.IPA
        if ext == ".xapk":
            return BinaryType.XAPK

        # Read file magic
        try:
            with open(file_path, "rb") as f:
                magic = f.read(4)

                # ELF: 0x7F, 'E', 'L', 'F'
                if magic == b"\x7fELF":
                    return BinaryType.ELF

                # PE: 'MZ'
                if magic[:2] == b"MZ":
                    return BinaryType.PE

                # Mach-O: 0xFE, 0xED, 0xFA, 0xCE or 0xCE, 0xFA, 0xED, 0xFE
                if magic in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe"):
                    return BinaryType.MACHO

                # APK/ZIP: 'PK'
                if magic[:2] == b"PK":
                    # Check if it has AndroidManifest.xml
                    try:
                        result = subprocess.run(
                            ["unzip", "-l", file_path, "AndroidManifest.xml"],
                            capture_output=True,
                            check=False,
                        )
                        if result.returncode == 0:
                            return BinaryType.APK
                        return BinaryType.JAR
                    except Exception:
                        return BinaryType.JAR

                # DEX: 'dex\n'
                elif magic[:4] == b"dex\n":
                    return BinaryType.DEX

                # Class: 0xCA, 0xFE, 0xBA, 0xBE
                elif magic == b"\xca\xfe\xba\xbe":
                    return BinaryType.CLASS

        except Exception as e:
            logger.warning(f"Failed to detect binary type: {e}")

        return BinaryType.UNKNOWN

    def detect_architecture(self, file_path: str) -> Architecture:
        """
        Detect architecture of a binary file

        Args:
            file_path: Path to binary file

        Returns:
            Detected architecture

        Raises:
            ResourceNotFoundError: If file not found
            ValidationError: If file is invalid
        """
        # Check if file exists
        if not os.path.exists(file_path):
            raise ResourceNotFoundError(f"File not found: {file_path}", self.name)

        # Use `file` command to detect architecture
        try:
            result = subprocess.run(
                ["file", "-b", file_path], capture_output=True, check=True, text=True
            )
            output = result.stdout.lower()

            # Detect architecture from output
            if "x86-64" in output or "x86_64" in output or "amd64" in output:
                return Architecture.X86_64
            if "x86" in output or "i386" in output or "i686" in output:
                return Architecture.X86
            if "aarch64" in output or "arm64" in output:
                return Architecture.AARCH64
            if "arm" in output:
                return Architecture.ARM
            if "mips64" in output:
                return Architecture.MIPS64
            if "mips" in output:
                return Architecture.MIPS
            if "powerpc64" in output or "ppc64" in output:
                return Architecture.PPC64
            if "powerpc" in output or "ppc" in output:
                return Architecture.PPC
            if "riscv64" in output:
                return Architecture.RISCV64
            if "riscv" in output:
                return Architecture.RISCV
            if "sparc64" in output:
                return Architecture.SPARC64
            if "sparc" in output:
                return Architecture.SPARC

        except Exception as e:
            logger.warning(f"Failed to detect architecture: {e}")

        return Architecture.UNKNOWN

    def detect_os(self, file_path: str) -> OperatingSystem:
        """
        Detect operating system of a binary file

        Args:
            file_path: Path to binary file

        Returns:
            Detected operating system

        Raises:
            ResourceNotFoundError: If file not found
            ValidationError: If file is invalid
        """
        # Check if file exists
        if not os.path.exists(file_path):
            raise ResourceNotFoundError(f"File not found: {file_path}", self.name)

        # Detect by file type
        binary_type = self.detect_type(file_path)

        if binary_type == BinaryType.APK or binary_type == BinaryType.DEX:
            return OperatingSystem.ANDROID
        if binary_type == BinaryType.IPA:
            return OperatingSystem.IOS
        if binary_type == BinaryType.PE or binary_type == BinaryType.DLL:
            return OperatingSystem.WINDOWS
        if binary_type == BinaryType.MACHO or binary_type == BinaryType.DYLIB:
            return OperatingSystem.MACOS

        # Use `file` command for better detection
        try:
            result = subprocess.run(
                ["file", "-b", file_path], capture_output=True, check=True, text=True
            )
            output = result.stdout.lower()

            # Detect OS from output
            if "linux" in output:
                return OperatingSystem.LINUX
            if "windows" in output:
                return OperatingSystem.WINDOWS
            if "mach-o" in output:
                return OperatingSystem.MACOS
            if "android" in output:
                return OperatingSystem.ANDROID
            if "bsd" in output:
                return OperatingSystem.BSD
            if "solaris" in output:
                return OperatingSystem.SOLARIS

        except Exception as e:
            logger.warning(f"Failed to detect operating system: {e}")

        return OperatingSystem.UNKNOWN

    def get_file_hash(self, file_path: str, algorithm: str = "sha256") -> str:
        """
        Calculate hash of a file

        Args:
            file_path: Path to file
            algorithm: Hash algorithm to use ('md5', 'sha1', 'sha256', 'sha512')

        Returns:
            File hash

        Raises:
            ResourceNotFoundError: If file not found
        """
        # Check if file exists
        if not os.path.exists(file_path):
            raise ResourceNotFoundError(f"File not found: {file_path}", self.name)

        # Select hash algorithm
        hash_algo = None
        if algorithm == "md5":
            hash_algo = hashlib.md5(usedforsecurity=False)
        elif algorithm == "sha1":
            hash_algo = hashlib.sha1(usedforsecurity=False)
        elif algorithm == "sha256":
            hash_algo = hashlib.sha256()
        elif algorithm == "sha512":
            hash_algo = hashlib.sha512()
        else:
            raise ValueError(f"Unsupported hash algorithm: {algorithm}")

        # Calculate hash
        with open(file_path, "rb") as f:
            buffer = f.read(65536)  # Read in 64k chunks
            while buffer:
                hash_algo.update(buffer)
                buffer = f.read(65536)

        return hash_algo.hexdigest()

    def analyze_file(self, file_path: str, **kwargs: Any) -> BaseAnalysisResult:
        """
        Analyze a binary file

        Args:
            file_path: Path to binary file
            **kwargs: Additional analysis parameters

        Returns:
            Analysis result

        Raises:
            ResourceNotFoundError: If file not found
            ValidationError: If file is invalid
            UnsupportedOperationError: If binary type not supported
        """
        # Check if file exists
        if not os.path.exists(file_path):
            raise ResourceNotFoundError(f"File not found: {file_path}", self.name)

        # Detect binary type — pop (非 get): 下方 self.analyze(..., binary_type=binary_type,
        # **kwargs) 会再传 binary_type, 若仍留在 kwargs 则 "got multiple values for keyword
        # argument 'binary_type'" → 任何显式传 binary_type 的 analyze_file 调用必崩。
        binary_type = kwargs.pop("binary_type", None)
        if not binary_type:
            binary_type = self.detect_type(file_path)
        elif isinstance(binary_type, str):
            try:
                binary_type = BinaryType(binary_type.lower())
            except ValueError:
                binary_type = BinaryType.UNKNOWN

        # Check if type is supported
        if not self.supports_type(binary_type):
            raise UnsupportedOperationError(
                f"Binary type {binary_type.value} not supported by {self.name}", self.name
            )

        # Analyze file using the `analyze` method, which will call `_analyze`
        return self.analyze(file_path, binary_type=binary_type, **kwargs)


class DynamicAnalysisAdapter(BaseAdapter):
    """
    Base class for dynamic analysis adapters

    Dynamic analysis adapters analyze binary files by executing them
    in a controlled environment and monitoring their behavior.
    """

    def __init__(self, config: Optional[Union[Dict[str, Any], AdapterConfig]] = None) -> None:
        """
        Initialize dynamic analysis adapter

        Args:
            config: Adapter configuration
        """
        super().__init__(config)

        # Supported analysis types
        self._supported_analyses = set()

    def get_capabilities(self) -> Set[AdapterCapability]:
        """
        Get capabilities of this adapter

        Returns:
            Set of capabilities
        """
        return {
            AdapterCapability.DYNAMIC_ANALYSIS,
            AdapterCapability.MEMORY_ANALYSIS,
            AdapterCapability.FUNCTION_ANALYSIS,
        }

    def supports_analysis(self, analysis_type: str) -> bool:
        """
        Check if adapter supports a specific analysis type

        Args:
            analysis_type: Analysis type to check

        Returns:
            True if adapter supports the analysis, False otherwise
        """
        return analysis_type in self._supported_analyses

    def prepare_environment(self, binary_path: str, **kwargs: Any) -> Dict[str, Any]:
        """
        Prepare environment for dynamic analysis

        Args:
            binary_path: Path to binary to analyze
            **kwargs: Additional parameters

        Returns:
            Dictionary with environment information

        Raises:
            ResourceNotFoundError: If binary not found
            ValidationError: If binary is invalid
        """
        # Check if binary exists
        if not os.path.exists(binary_path):
            raise ResourceNotFoundError(f"Binary not found: {binary_path}", self.name)

        # Create temp directory for analysis
        temp_dir = os.path.join(self.config.temp_dir, "analysis")
        os.makedirs(temp_dir, exist_ok=True)

        # Create target directory for binary
        target_dir = os.path.join(temp_dir, os.path.basename(binary_path))
        os.makedirs(target_dir, exist_ok=True)

        # Copy binary to target directory
        target_path = os.path.join(target_dir, os.path.basename(binary_path))
        shutil.copy2(binary_path, target_path)

        # Set execute permission on binary
        try:
            os.chmod(target_path, 0o755)
        except Exception as e:
            logger.warning(f"Failed to set execute permission on binary: {e}")

        # Return environment information
        return {
            "binary_path": binary_path,
            "target_path": target_path,
            "target_dir": target_dir,
            "temp_dir": temp_dir,
        }

    def cleanup_environment(self, environment: Dict[str, Any]) -> None:
        """
        Clean up environment after dynamic analysis

        Args:
            environment: Environment information from prepare_environment
        """
        # Clean up temporary files
        try:
            temp_dir = environment.get("temp_dir")
            if temp_dir and os.path.exists(temp_dir):
                shutil.rmtree(temp_dir)
        except Exception as e:
            logger.warning(f"Failed to clean up environment: {e}")

    def analyze_binary(self, binary_path: str, **kwargs: Any) -> BaseAnalysisResult:
        """
        Analyze a binary file with dynamic analysis

        Args:
            binary_path: Path to binary file
            **kwargs: Additional analysis parameters

        Returns:
            Analysis result

        Raises:
            ResourceNotFoundError: If binary not found
            ValidationError: If binary is invalid
        """
        # Prepare environment
        environment = self.prepare_environment(binary_path, **kwargs)

        try:
            # Analyze binary using the `analyze` method, which will call `_analyze`
            return self.analyze(environment, **kwargs)
        finally:
            # Clean up environment
            if kwargs.get("keep_environment", False) is not True:
                self.cleanup_environment(environment)


class DecompilerAdapter(BaseAdapter):
    """
    Base class for decompiler adapters

    Decompiler adapters analyze binary files by decompiling them
    to higher-level code (C, Java, etc.) and analyzing the code.
    """

    def __init__(self, config: Optional[Union[Dict[str, Any], AdapterConfig]] = None) -> None:
        """
        Initialize decompiler adapter

        Args:
            config: Adapter configuration
        """
        super().__init__(config)

        # Supported decompilation targets
        self._supported_targets = set()

    def get_capabilities(self) -> Set[AdapterCapability]:
        """
        Get capabilities of this adapter

        Returns:
            Set of capabilities
        """
        return {
            AdapterCapability.DECOMPILATION,
            AdapterCapability.DISASSEMBLY,
            AdapterCapability.CODE_ANALYSIS,
            AdapterCapability.FUNCTION_ANALYSIS,
            AdapterCapability.SYMBOL_RESOLUTION,
        }

    def supports_target(self, target: str) -> bool:
        """
        Check if adapter supports a specific decompilation target

        Args:
            target: Decompilation target to check

        Returns:
            True if adapter supports the target, False otherwise
        """
        return target in self._supported_targets

    def decompile(self, binary_path: str, **kwargs: Any) -> BaseAnalysisResult:
        """
        Decompile a binary file

        Args:
            binary_path: Path to binary file
            **kwargs: Additional decompilation parameters

        Returns:
            Decompilation result

        Raises:
            ResourceNotFoundError: If binary not found
            ValidationError: If binary is invalid
            UnsupportedOperationError: If decompilation target not supported
        """
        # Check if binary exists
        if not os.path.exists(binary_path):
            raise ResourceNotFoundError(f"Binary not found: {binary_path}", self.name)

        # Check if decompilation target is supported
        target = kwargs.get("target", "auto")
        if target != "auto" and not self.supports_target(target):
            raise UnsupportedOperationError(
                f"Decompilation target {target} not supported by {self.name}", self.name
            )

        # Decompile binary using the `analyze` method, which will call `_analyze`
        return self.analyze(binary_path, operation="decompile", **kwargs)

    def disassemble(self, binary_path: str, **kwargs: Any) -> BaseAnalysisResult:
        """
        Disassemble a binary file

        Args:
            binary_path: Path to binary file
            **kwargs: Additional disassembly parameters

        Returns:
            Disassembly result

        Raises:
            ResourceNotFoundError: If binary not found
            ValidationError: If binary is invalid
        """
        # Check if binary exists
        if not os.path.exists(binary_path):
            raise ResourceNotFoundError(f"Binary not found: {binary_path}", self.name)

        # Disassemble binary using the `analyze` method, which will call `_analyze`
        return self.analyze(binary_path, operation="disassemble", **kwargs)

    def analyze_code(self, code_path: str, **kwargs: Any) -> BaseAnalysisResult:
        """
        Analyze decompiled code

        Args:
            code_path: Path to decompiled code
            **kwargs: Additional analysis parameters

        Returns:
            Analysis result

        Raises:
            ResourceNotFoundError: If code not found
            ValidationError: If code is invalid
        """
        # Check if code exists
        if not os.path.exists(code_path):
            raise ResourceNotFoundError(f"Code not found: {code_path}", self.name)

        # Analyze code using the `analyze` method, which will call `_analyze`
        return self.analyze(code_path, operation="analyze_code", **kwargs)
