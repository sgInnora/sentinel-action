"""
Binary Feature Extractor
-----------------------

Tools for extracting features from binary files for vectorization.
"""

import binascii
import hashlib
import logging
import mmap
import os
import re
import struct
import subprocess
from collections.abc import Iterator
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 尝试导入可选依赖
try:
    import numpy as np
except ImportError:
    # Simple implementation if numpy not available
    class NumpyFallback:
        def log2(self, x: Any) -> Any:
            import math

            return math.log2(x)

    np = NumpyFallback()

try:
    import lief

    LIEF_AVAILABLE = True
except ImportError:
    LIEF_AVAILABLE = False

try:
    import r2pipe

    R2PIPE_AVAILABLE = True
except ImportError:
    R2PIPE_AVAILABLE = False

from .models import BinaryFeature, BinaryFeatureSet


# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class FeatureType(Enum):
    """Types of features that can be extracted from binaries"""

    STRING = "string"
    """ASCII/Unicode strings found in the binary"""

    FUNCTION = "function"
    """Function information (name, signature, etc.)"""

    IMPORT = "import"
    """Imported functions/libraries"""

    EXPORT = "export"
    """Exported functions/symbols"""

    HEADER = "header"
    """Header information"""

    SECTION = "section"
    """Binary section information"""

    OPCODE = "opcode"
    """Assembly opcodes"""

    OPCODE_SEQUENCE = "opcode_sequence"
    """Sequences of assembly opcodes"""

    API_CALL = "api_call"
    """API call patterns"""

    ENTROPY = "entropy"
    """Entropy measures of sections or whole file"""

    BYTE_HISTOGRAM = "byte_histogram"
    """Distribution of byte values"""

    NGRAM = "ngram"
    """N-gram features (sequences of bytes)"""

    METADATA = "metadata"
    """General metadata about the binary"""

    CUSTOM = "custom"
    """Custom feature type"""


class BinaryFeatureExtractor:
    """Extracts features from binary files for vectorization"""

    def __init__(
        self,
        binary_path: Optional[str] = None,
        temp_dir: Optional[str] = None,
        feature_types: Optional[List[FeatureType]] = None,
        use_radare2: bool = True,
        use_lief: bool = True,
    ):
        """
        Initialize binary feature extractor

        Args:
            binary_path: Path to binary file (can be set later)
            temp_dir: Directory for temporary files
            feature_types: Types of features to extract
            use_radare2: Whether to use Radare2 for advanced analysis
            use_lief: Whether to use LIEF for binary parsing
        """
        self.binary_path = binary_path
        self.temp_dir = temp_dir or os.path.join(os.getcwd(), "temp")
        self.feature_types = feature_types or list(FeatureType)

        # Check radare2 availability if requested
        self.use_radare2 = use_radare2 and R2PIPE_AVAILABLE
        if use_radare2 and not R2PIPE_AVAILABLE:
            logger.warning(
                "Radare2 requested but r2pipe not available. Some features will be limited."
            )

        # Check LIEF availability if requested
        self.use_lief = use_lief and LIEF_AVAILABLE
        if use_lief and not LIEF_AVAILABLE:
            logger.warning("LIEF requested but not available. Some features will be limited.")

        # Create temp directory if it doesn't exist
        if not os.path.exists(self.temp_dir):
            os.makedirs(self.temp_dir)

        # Radare2 instance (lazy initialized)
        self._r2 = None

        # LIEF parsed binary (lazy initialized)
        self._lief_binary = None

        # File type cache
        self._file_type = None

    def _initialize_radare2(self) -> bool:
        """Initialize Radare2 connection"""
        if not self.use_radare2 or not R2PIPE_AVAILABLE:
            return False

        if not self.binary_path:
            logger.error("No binary path provided for Radare2 analysis")
            return False

        try:
            self._r2 = r2pipe.open(self.binary_path)
            self._r2.cmd("aaa")  # Analyze all
            return True
        except Exception as e:
            logger.error(f"Failed to initialize Radare2: {e}")
            self._r2 = None
            return False

    def _initialize_lief(self) -> bool:
        """Initialize LIEF binary parsing"""
        if not self.use_lief or not LIEF_AVAILABLE:
            return False

        if not self.binary_path:
            logger.error("No binary path provided for LIEF analysis")
            return False

        try:
            self._lief_binary = lief.parse(self.binary_path)
            return True
        except Exception as e:
            logger.error(f"Failed to initialize LIEF: {e}")
            self._lief_binary = None
            return False

    def _close_resources(self) -> None:
        """Close open resources"""
        if self._r2:
            try:
                self._r2.quit()
            except Exception:
                pass
            finally:
                self._r2 = None

    def __del__(self) -> None:
        """Destructor to ensure resources are closed"""
        self._close_resources()

    def set_binary(self, binary_path: str) -> None:
        """
        Set binary file to analyze

        Args:
            binary_path: Path to binary file
        """
        self.binary_path = binary_path
        self._close_resources()
        self._file_type = None
        self._r2 = None
        self._lief_binary = None

    def detect_file_type(self) -> str:
        """
        Detect the type of binary file

        Returns:
            File type string (e.g., 'elf', 'pe', 'apk', 'unknown')
        """
        if self._file_type:
            return self._file_type

        if not self.binary_path or not os.path.exists(self.binary_path):
            raise ValueError(f"Binary file not found: {self.binary_path}")

        # Use file command to detect type
        try:
            result = subprocess.run(
                ["file", "--brief", self.binary_path], capture_output=True, text=True, check=True
            )
            file_output = result.stdout.strip().lower()

            if "elf" in file_output:
                self._file_type = "elf"
            elif "pe32" in file_output or "pe32+" in file_output:
                self._file_type = "pe"
            elif "zip" in file_output and self.binary_path.endswith((".apk", ".APK")):
                self._file_type = "apk"
            elif "mach-o" in file_output:
                self._file_type = "macho"
            elif "dex" in file_output:
                self._file_type = "dex"
            else:
                self._file_type = "unknown"

            return self._file_type

        except Exception as e:
            logger.error(f"Error detecting file type: {e}")

            # Fallback to extension-based detection
            ext = os.path.splitext(self.binary_path)[1].lower()
            if ext == ".so" or ext == ".elf":
                return "elf"
            if ext == ".exe" or ext == ".dll":
                return "pe"
            if ext == ".apk":
                return "apk"
            if ext == ".dex":
                return "dex"
            if ext in [".dylib", ".bundle"]:
                return "macho"
            return "unknown"

    def extract_features(
        self, feature_types: Optional[List[FeatureType]] = None
    ) -> BinaryFeatureSet:
        """
        Extract features from the binary file

        Args:
            feature_types: Types of features to extract (defaults to all)

        Returns:
            Set of extracted features
        """
        if not self.binary_path:
            raise ValueError("Binary path not set")

        if not os.path.exists(self.binary_path):
            raise FileNotFoundError(f"Binary file not found: {self.binary_path}")

        # Detect file type
        file_type = self.detect_file_type()

        # Create feature set
        feature_set = BinaryFeatureSet.create(
            binary_path=self.binary_path,
            file_type=file_type,
            metadata={
                "file_size": os.path.getsize(self.binary_path),
                "extraction_time": datetime.now().isoformat(),
            },
        )

        # Determine which features to extract
        types_to_extract = [
            FeatureType(t.value) if isinstance(t, FeatureType) else FeatureType(t)
            for t in (feature_types or self.feature_types)
        ]

        # Extract metadata features
        if FeatureType.METADATA in types_to_extract:
            self._extract_metadata_features(feature_set)

        # Extract string features
        if FeatureType.STRING in types_to_extract:
            self._extract_string_features(feature_set)

        # Extract header features
        if FeatureType.HEADER in types_to_extract:
            self._extract_header_features(feature_set)

        # Extract section features
        if FeatureType.SECTION in types_to_extract:
            self._extract_section_features(feature_set)

        # Extract import/export features
        if FeatureType.IMPORT in types_to_extract:
            self._extract_import_features(feature_set)

        if FeatureType.EXPORT in types_to_extract:
            self._extract_export_features(feature_set)

        # Extract function features if radare2 is available
        if self.use_radare2 and FeatureType.FUNCTION in types_to_extract:
            if self._initialize_radare2():
                self._extract_function_features(feature_set)

        # Extract opcode and opcode sequence features if radare2 is available
        if self.use_radare2 and (
            FeatureType.OPCODE in types_to_extract
            or FeatureType.OPCODE_SEQUENCE in types_to_extract
        ):
            if self._r2 or self._initialize_radare2():
                if FeatureType.OPCODE in types_to_extract:
                    self._extract_opcode_features(feature_set)
                if FeatureType.OPCODE_SEQUENCE in types_to_extract:
                    self._extract_opcode_sequence_features(feature_set)

        # Extract API call features
        if FeatureType.API_CALL in types_to_extract:
            self._extract_api_call_features(feature_set)

        # Extract entropy features
        if FeatureType.ENTROPY in types_to_extract:
            self._extract_entropy_features(feature_set)

        # Extract byte histogram features
        if FeatureType.BYTE_HISTOGRAM in types_to_extract:
            self._extract_byte_histogram_features(feature_set)

        # Extract n-gram features
        if FeatureType.NGRAM in types_to_extract:
            self._extract_ngram_features(feature_set)

        # Clean up resources
        self._close_resources()

        return feature_set

    def _extract_metadata_features(self, feature_set: BinaryFeatureSet) -> None:
        """
        Extract general metadata about the binary

        Args:
            feature_set: Feature set to update
        """
        if not os.path.exists(self.binary_path):
            return

        # File size
        file_size = os.path.getsize(self.binary_path)
        feature_set.add_feature(
            BinaryFeature.create(
                name="file_size",
                feature_type=FeatureType.METADATA.value,
                value=str(file_size),
                metadata={"size_bytes": file_size},
            )
        )

        # File hash (MD5, SHA1, SHA256)
        md5_hash = self._compute_file_hash(hashlib.md5(usedforsecurity=False))
        sha1_hash = self._compute_file_hash(hashlib.sha1(usedforsecurity=False))
        sha256_hash = self._compute_file_hash(hashlib.sha256())

        feature_set.add_feature(
            BinaryFeature.create(
                name="md5_hash", feature_type=FeatureType.METADATA.value, value=md5_hash
            )
        )

        feature_set.add_feature(
            BinaryFeature.create(
                name="sha1_hash", feature_type=FeatureType.METADATA.value, value=sha1_hash
            )
        )

        feature_set.add_feature(
            BinaryFeature.create(
                name="sha256_hash", feature_type=FeatureType.METADATA.value, value=sha256_hash
            )
        )

        # File type details
        file_type = self.detect_file_type()
        feature_set.add_feature(
            BinaryFeature.create(
                name="file_type", feature_type=FeatureType.METADATA.value, value=file_type
            )
        )

        # Last modified time
        mod_time = os.path.getmtime(self.binary_path)
        feature_set.add_feature(
            BinaryFeature.create(
                name="last_modified",
                feature_type=FeatureType.METADATA.value,
                value=datetime.fromtimestamp(mod_time).isoformat(),
                metadata={"timestamp": mod_time},
            )
        )

    def _compute_file_hash(self, hash_obj: Any) -> str:
        """
        Compute file hash with given hash algorithm

        Args:
            hash_obj: Initialized hash object (e.g., hashlib.md5(usedforsecurity=False))

        Returns:
            Hex digest of the hash
        """
        try:
            with open(self.binary_path, "rb") as f:
                # Read and update hash in chunks to avoid loading large files into memory
                for chunk in iter(lambda: f.read(4096), b""):
                    hash_obj.update(chunk)
            return hash_obj.hexdigest()
        except Exception as e:
            logger.error(f"Error computing file hash: {e}")
            return ""

    def _extract_string_features(
        self, feature_set: BinaryFeatureSet, min_length: int = 4, batch_size: int = 1000
    ) -> None:
        """
        Extract ASCII/Unicode strings from the binary

        Args:
            feature_set: Feature set to update
            min_length: Minimum string length to extract
            batch_size: Number of strings to process in a batch
        """
        try:
            # Use more efficient method for large files
            file_size = os.path.getsize(self.binary_path)
            large_file_threshold = 100 * 1024 * 1024  # 100MB

            if file_size > large_file_threshold:
                logger.info(
                    f"Large file detected ({file_size / (1024 * 1024):.2f} MB), using streaming extraction"
                )
                self._extract_strings_streaming(feature_set, min_length, batch_size)
                return

            # Run strings command with timeout for normal-sized files
            result = subprocess.run(
                ["strings", "-a", "-t", "x", self.binary_path],
                capture_output=True,
                text=True,
                check=True,
                timeout=300,  # 5 minute timeout
            )

            # Process strings in batches
            batch = []
            output_lines = result.stdout.strip().split("\n")

            for line in output_lines:
                if not line.strip():
                    continue

                # Parse offset and string
                parts = line.split(" ", 1)
                if len(parts) != 2:
                    continue

                try:
                    offset = int(parts[0], 16)
                    string_value = parts[1].strip()

                    # Skip if too short
                    if len(string_value) < min_length:
                        continue

                    # Add to batch
                    batch.append((offset, string_value))

                    # Process batch if full
                    if len(batch) >= batch_size:
                        self._add_string_features_batch(feature_set, batch)
                        batch = []

                except ValueError:
                    continue

            # Process remaining batch
            if batch:
                self._add_string_features_batch(feature_set, batch)

        except subprocess.TimeoutExpired:
            logger.warning("Strings command timed out, using streaming extraction instead")
            self._extract_strings_streaming(feature_set, min_length, batch_size)

        except Exception as e:
            logger.error(f"Error extracting strings: {e}")

            # Fallback: basic string extraction without offset info
            try:
                self._extract_strings_fallback(feature_set, min_length, batch_size)
            except Exception as fallback_err:
                logger.error(f"Fallback string extraction failed: {fallback_err}")

    def _add_string_features_batch(
        self, feature_set: BinaryFeatureSet, batch: List[Tuple[int, str]]
    ) -> None:
        """
        Add a batch of string features

        Args:
            feature_set: Feature set to update
            batch: List of (offset, string_value) tuples
        """
        for offset, string_value in batch:
            feature_set.add_feature(
                BinaryFeature.create(
                    name="string",
                    feature_type=FeatureType.STRING.value,
                    value=string_value,
                    offset=offset,
                    size=len(string_value),
                    metadata={"encoding": "ascii"},  # Simplified encoding detection
                )
            )

    def _extract_strings_streaming(
        self, feature_set: BinaryFeatureSet, min_length: int, batch_size: int
    ) -> None:
        """
        Extract strings using streaming to handle large files

        Args:
            feature_set: Feature set to update
            min_length: Minimum string length to extract
            batch_size: Number of strings to process in a batch
        """
        try:
            # Use popen to stream output instead of loading everything into memory
            process = subprocess.Popen(
                ["strings", "-a", "-t", "x", self.binary_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,  # Line buffered
            )

            batch = []
            line_count = 0

            # Process output line by line
            for line in iter(process.stdout.readline, ""):
                line = line.strip()
                if not line:
                    continue

                line_count += 1
                if line_count % 10000 == 0:
                    logger.debug(f"Processed {line_count} strings")

                # Parse offset and string
                parts = line.split(" ", 1)
                if len(parts) != 2:
                    continue

                try:
                    offset = int(parts[0], 16)
                    string_value = parts[1].strip()

                    # Skip if too short
                    if len(string_value) < min_length:
                        continue

                    # Add to batch
                    batch.append((offset, string_value))

                    # Process batch if full
                    if len(batch) >= batch_size:
                        self._add_string_features_batch(feature_set, batch)
                        batch = []

                except ValueError:
                    continue

            # Process remaining batch
            if batch:
                self._add_string_features_batch(feature_set, batch)

            # Wait for process to finish
            process.wait(timeout=10)

        except Exception as e:
            logger.error(f"Streaming string extraction failed: {e}")
            self._extract_strings_fallback(feature_set, min_length, batch_size)

    def _extract_strings_fallback(
        self, feature_set: BinaryFeatureSet, min_length: int, batch_size: int
    ) -> None:
        """
        Fallback string extraction method using memory-mapped files

        Args:
            feature_set: Feature set to update
            min_length: Minimum string length to extract
            batch_size: Number of strings to process in a batch
        """
        try:
            logger.info("Using memory-mapped file for string extraction")
            batch = []
            count = 0

            # Use memory mapping for efficient large file processing
            with open(self.binary_path, "rb") as f:
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    # Extract ASCII strings
                    for match in re.finditer(b"[ -~]{%d,}" % min_length, mm):
                        try:
                            string_value = match.group(0).decode("ascii")
                            offset = match.start()

                            batch.append((offset, string_value))
                            count += 1

                            # Process batch if full
                            if len(batch) >= batch_size:
                                self._add_string_features_batch(feature_set, batch)
                                batch = []

                                if count % 10000 == 0:
                                    logger.debug(f"Processed {count} strings in fallback mode")
                        except Exception:
                            continue

            # Process remaining batch
            if batch:
                self._add_string_features_batch(feature_set, batch)

            logger.info(f"Fallback extraction completed: {count} strings found")

        except Exception as e:
            logger.error(f"Memory-mapped string extraction failed: {e}")

    def _extract_header_features(self, feature_set: BinaryFeatureSet) -> None:
        """
        Extract header information from the binary

        Args:
            feature_set: Feature set to update
        """
        file_type = self.detect_file_type()

        if file_type == "elf" and LIEF_AVAILABLE and self.use_lief:
            # Initialize LIEF if needed
            if not self._lief_binary and not self._initialize_lief():
                return

            try:
                # ELF header information
                header = self._lief_binary.header

                # Machine architecture
                feature_set.add_feature(
                    BinaryFeature.create(
                        name="machine_type",
                        feature_type=FeatureType.HEADER.value,
                        value=str(header.machine_type),
                        metadata={"raw_value": int(header.machine_type)},
                    )
                )

                # ELF file type
                feature_set.add_feature(
                    BinaryFeature.create(
                        name="file_type",
                        feature_type=FeatureType.HEADER.value,
                        value=str(header.file_type),
                        metadata={"raw_value": int(header.file_type)},
                    )
                )

                # Entry point
                feature_set.add_feature(
                    BinaryFeature.create(
                        name="entry_point",
                        feature_type=FeatureType.HEADER.value,
                        value=hex(header.entrypoint),
                        metadata={"raw_value": header.entrypoint},
                    )
                )

                # Other header info as available
                header_dict = {}
                for key in dir(header):
                    if not key.startswith("_") and not callable(getattr(header, key)):
                        try:
                            value = getattr(header, key)
                            if isinstance(value, (int, float, str, bool)) or value is None:
                                header_dict[key] = value
                        except Exception:
                            pass

                # Add as a single feature with rich metadata
                feature_set.add_feature(
                    BinaryFeature.create(
                        name="elf_header",
                        feature_type=FeatureType.HEADER.value,
                        value="ELF header information",
                        metadata=header_dict,
                    )
                )

            except Exception as e:
                logger.error(f"Error extracting ELF header features: {e}")

        elif file_type == "pe" and LIEF_AVAILABLE and self.use_lief:
            # Initialize LIEF if needed
            if not self._lief_binary and not self._initialize_lief():
                return

            try:
                # PE header information
                header = self._lief_binary.header
                optional_header = self._lief_binary.optional_header

                # Machine type
                feature_set.add_feature(
                    BinaryFeature.create(
                        name="machine_type",
                        feature_type=FeatureType.HEADER.value,
                        value=str(header.machine),
                        metadata={"raw_value": int(header.machine)},
                    )
                )

                # Time date stamp
                feature_set.add_feature(
                    BinaryFeature.create(
                        name="time_date_stamp",
                        feature_type=FeatureType.HEADER.value,
                        value=str(header.time_date_stamps),
                        metadata={"raw_value": header.time_date_stamps},
                    )
                )

                # Entry point
                feature_set.add_feature(
                    BinaryFeature.create(
                        name="entry_point",
                        feature_type=FeatureType.HEADER.value,
                        value=hex(optional_header.addressof_entrypoint),
                        metadata={"raw_value": optional_header.addressof_entrypoint},
                    )
                )

                # Other header info
                for key in dir(optional_header):
                    if not key.startswith("_") and not callable(getattr(optional_header, key)):
                        try:
                            value = getattr(optional_header, key)
                            if isinstance(value, (int, float, str, bool)) or value is None:
                                feature_set.add_feature(
                                    BinaryFeature.create(
                                        name=f"pe_opt_header_{key}",
                                        feature_type=FeatureType.HEADER.value,
                                        value=str(value),
                                        metadata={"raw_value": value},
                                    )
                                )
                        except Exception:
                            pass

            except Exception as e:
                logger.error(f"Error extracting PE header features: {e}")

        elif file_type == "macho" and LIEF_AVAILABLE and self.use_lief:
            # Initialize LIEF if needed
            if not self._lief_binary and not self._initialize_lief():
                return

            try:
                # Mach-O header information
                header = self._lief_binary.header

                # CPU type
                feature_set.add_feature(
                    BinaryFeature.create(
                        name="cpu_type",
                        feature_type=FeatureType.HEADER.value,
                        value=str(header.cpu_type),
                        metadata={"raw_value": int(header.cpu_type)},
                    )
                )

                # File type
                feature_set.add_feature(
                    BinaryFeature.create(
                        name="file_type",
                        feature_type=FeatureType.HEADER.value,
                        value=str(header.file_type),
                        metadata={"raw_value": int(header.file_type)},
                    )
                )

                # Other header info
                for key in dir(header):
                    if not key.startswith("_") and not callable(getattr(header, key)):
                        try:
                            value = getattr(header, key)
                            if isinstance(value, (int, float, str, bool)) or value is None:
                                feature_set.add_feature(
                                    BinaryFeature.create(
                                        name=f"macho_header_{key}",
                                        feature_type=FeatureType.HEADER.value,
                                        value=str(value),
                                        metadata={"raw_value": value},
                                    )
                                )
                        except Exception:
                            pass

            except Exception as e:
                logger.error(f"Error extracting Mach-O header features: {e}")

        # Fallback for when LIEF is not available
        else:
            try:
                # Use file command for basic info
                result = subprocess.run(
                    ["file", self.binary_path], capture_output=True, text=True, check=True
                )

                file_output = result.stdout.strip()

                # Add as a feature
                feature_set.add_feature(
                    BinaryFeature.create(
                        name="file_header_info",
                        feature_type=FeatureType.HEADER.value,
                        value=file_output,
                        metadata={"source": "file_command"},
                    )
                )

            except Exception as e:
                logger.error(f"Error extracting header features (fallback): {e}")

    def _extract_section_features(self, feature_set: BinaryFeatureSet) -> None:
        """
        Extract section information from the binary

        Args:
            feature_set: Feature set to update
        """
        file_type = self.detect_file_type()

        if LIEF_AVAILABLE and self.use_lief:
            # Initialize LIEF if needed
            if not self._lief_binary and not self._initialize_lief():
                return

            try:
                # Extract sections based on file type
                sections = []

                if file_type == "elf":
                    sections = self._lief_binary.sections
                elif file_type == "pe":
                    sections = self._lief_binary.sections
                elif file_type == "macho":
                    sections = self._lief_binary.sections

                # Process sections
                for i, section in enumerate(sections):
                    # Basic section info
                    section_data = {
                        "name": section.name,
                        "size": section.size,
                        "virtual_address": (
                            section.virtual_address if hasattr(section, "virtual_address") else None
                        ),
                        "offset": section.offset if hasattr(section, "offset") else None,
                        "entropy": (
                            section.entropy
                            if hasattr(section, "entropy")
                            else self._calculate_entropy(section)
                        ),
                        "flags": str(section.flags) if hasattr(section, "flags") else None,
                    }

                    # Add section as feature
                    feature_set.add_feature(
                        BinaryFeature.create(
                            name=f"section_{section.name}",
                            feature_type=FeatureType.SECTION.value,
                            value=section.name,
                            offset=section.offset if hasattr(section, "offset") else None,
                            size=section.size,
                            metadata=section_data,
                        )
                    )

                    # Calculate and add section entropy as a separate feature
                    entropy = (
                        section.entropy
                        if hasattr(section, "entropy")
                        else self._calculate_entropy(section)
                    )
                    if entropy is not None:
                        feature_set.add_feature(
                            BinaryFeature.create(
                                name=f"section_{section.name}_entropy",
                                feature_type=FeatureType.ENTROPY.value,
                                value=str(entropy),
                                metadata={"section": section.name, "entropy": entropy},
                            )
                        )

            except Exception as e:
                logger.error(f"Error extracting section features: {e}")

        # Fallback for when LIEF is not available, using radare2
        elif self.use_radare2 and R2PIPE_AVAILABLE:
            if not self._r2 and not self._initialize_radare2():
                return

            try:
                # Get sections from radare2
                sections_json = self._r2.cmd("iSj")

                if not sections_json:
                    return

                import json

                sections = json.loads(sections_json)

                for section in sections:
                    # Extract section data
                    section_data = {
                        "name": section.get("name", ""),
                        "size": section.get("size", 0),
                        "vaddr": section.get("vaddr", 0),
                        "paddr": section.get("paddr", 0),
                        "flags": section.get("flags", ""),
                        "type": section.get("type", ""),
                    }

                    # Add section as feature
                    feature_set.add_feature(
                        BinaryFeature.create(
                            name=f"section_{section_data['name']}",
                            feature_type=FeatureType.SECTION.value,
                            value=section_data["name"],
                            offset=section_data["paddr"],
                            size=section_data["size"],
                            metadata=section_data,
                        )
                    )

            except Exception as e:
                logger.error(f"Error extracting section features (radare2): {e}")

    def _calculate_entropy(self, section: Any) -> Optional[float]:
        """
        Calculate Shannon entropy for a binary section

        Args:
            section: Binary section to analyze

        Returns:
            Entropy value or None if calculation fails
        """
        try:
            if hasattr(section, "content"):
                # Get section content
                content = section.content
            else:
                # If no direct content access, try to read from file
                if hasattr(section, "offset") and hasattr(section, "size"):
                    with open(self.binary_path, "rb") as f:
                        f.seek(section.offset)
                        content = f.read(section.size)
                else:
                    return None

            if not content:
                return None

            # Count byte occurrences
            byte_count = {}
            for byte in content:
                if byte in byte_count:
                    byte_count[byte] += 1
                else:
                    byte_count[byte] = 1

            # Calculate entropy
            entropy = 0.0
            total_bytes = len(content)

            for count in byte_count.values():
                probability = count / total_bytes
                entropy -= probability * np.log2(probability)

            return entropy

        except Exception as e:
            logger.error(f"Error calculating entropy: {e}")
            return None

    def _extract_import_features(self, feature_set: BinaryFeatureSet) -> None:
        """
        Extract imported functions/libraries

        Args:
            feature_set: Feature set to update
        """
        file_type = self.detect_file_type()

        if LIEF_AVAILABLE and self.use_lief:
            # Initialize LIEF if needed
            if not self._lief_binary and not self._initialize_lief():
                return

            try:
                imports = []

                # Extract imports based on file type
                if file_type == "elf":
                    # Get dynamic symbols
                    for imp in self._lief_binary.imported_functions:
                        imports.append(
                            {
                                "name": imp.name,
                                "type": "function",
                                "library": imp.library if hasattr(imp, "library") else "",
                            }
                        )

                    # Get imported libraries
                    for lib in self._lief_binary.imported_libraries:
                        imports.append({"name": lib, "type": "library"})

                elif file_type == "pe":
                    # Get imports
                    for imp_lib in self._lief_binary.imports:
                        lib_name = imp_lib.name

                        for entry in imp_lib.entries:
                            imports.append(
                                {
                                    "name": entry.name if entry.name else f"ord_{entry.ordinal}",
                                    "type": "function",
                                    "library": lib_name,
                                    "ordinal": entry.ordinal if hasattr(entry, "ordinal") else None,
                                }
                            )

                elif file_type == "macho":
                    # Get imports
                    for lib in self._lief_binary.libraries:
                        imports.append({"name": lib.name, "type": "library"})

                    # Get imported symbols
                    for imp in self._lief_binary.imported_functions:
                        imports.append(
                            {
                                "name": imp.name,
                                "type": "function",
                                "library": imp.library if hasattr(imp, "library") else "",
                            }
                        )

                # Add imports as features
                for i, imp in enumerate(imports):
                    feature_set.add_feature(
                        BinaryFeature.create(
                            name=f"import_{i}_{imp['name']}",
                            feature_type=FeatureType.IMPORT.value,
                            value=imp["name"],
                            metadata=imp,
                        )
                    )

            except Exception as e:
                logger.error(f"Error extracting import features: {e}")

        # Fallback for when LIEF is not available, using radare2
        elif self.use_radare2 and R2PIPE_AVAILABLE:
            if not self._r2 and not self._initialize_radare2():
                return

            try:
                # Get imports from radare2
                imports_json = self._r2.cmd("iij")

                if not imports_json:
                    return

                import json

                imports = json.loads(imports_json)

                for i, imp in enumerate(imports):
                    imp_data = {
                        "name": imp.get("name", ""),
                        "type": imp.get("type", ""),
                        "ordinal": imp.get("ordinal", 0),
                        "plt": imp.get("plt", 0),
                        "bind": imp.get("bind", ""),
                    }

                    feature_set.add_feature(
                        BinaryFeature.create(
                            name=f"import_{i}_{imp_data['name']}",
                            feature_type=FeatureType.IMPORT.value,
                            value=imp_data["name"],
                            metadata=imp_data,
                        )
                    )

            except Exception as e:
                logger.error(f"Error extracting import features (radare2): {e}")

    def _extract_export_features(self, feature_set: BinaryFeatureSet) -> None:
        """
        Extract exported functions/symbols

        Args:
            feature_set: Feature set to update
        """
        file_type = self.detect_file_type()

        if LIEF_AVAILABLE and self.use_lief:
            # Initialize LIEF if needed
            if not self._lief_binary and not self._initialize_lief():
                return

            try:
                exports = []

                # Extract exports based on file type
                if file_type == "elf":
                    # Get exported symbols
                    for exp in self._lief_binary.exported_functions:
                        exports.append(
                            {
                                "name": exp.name,
                                "type": "function",
                                "address": exp.address if hasattr(exp, "address") else 0,
                            }
                        )

                elif file_type == "pe":
                    # Check if the binary has exports
                    if hasattr(self._lief_binary, "exported_functions"):
                        # Get exported functions
                        for exp in self._lief_binary.exported_functions:
                            exports.append(
                                {
                                    "name": exp.name,
                                    "type": "function",
                                    "address": exp.address if hasattr(exp, "address") else 0,
                                    "ordinal": exp.ordinal if hasattr(exp, "ordinal") else 0,
                                }
                            )

                elif file_type == "macho":
                    # Get exported symbols
                    for exp in self._lief_binary.exported_functions:
                        exports.append(
                            {
                                "name": exp.name,
                                "type": "function",
                                "address": exp.address if hasattr(exp, "address") else 0,
                            }
                        )

                # Add exports as features
                for i, exp in enumerate(exports):
                    feature_set.add_feature(
                        BinaryFeature.create(
                            name=f"export_{i}_{exp['name']}",
                            feature_type=FeatureType.EXPORT.value,
                            value=exp["name"],
                            metadata=exp,
                        )
                    )

            except Exception as e:
                logger.error(f"Error extracting export features: {e}")

        # Fallback for when LIEF is not available, using radare2
        elif self.use_radare2 and R2PIPE_AVAILABLE:
            if not self._r2 and not self._initialize_radare2():
                return

            try:
                # Get exports from radare2
                exports_json = self._r2.cmd("iEj")

                if not exports_json:
                    return

                import json

                exports = json.loads(exports_json)

                for i, exp in enumerate(exports):
                    exp_data = {
                        "name": exp.get("name", ""),
                        "type": exp.get("type", ""),
                        "flagname": exp.get("flagname", ""),
                        "vaddr": exp.get("vaddr", 0),
                        "paddr": exp.get("paddr", 0),
                        "size": exp.get("size", 0),
                    }

                    feature_set.add_feature(
                        BinaryFeature.create(
                            name=f"export_{i}_{exp_data['name']}",
                            feature_type=FeatureType.EXPORT.value,
                            value=exp_data["name"],
                            offset=exp_data["paddr"],
                            size=exp_data["size"],
                            metadata=exp_data,
                        )
                    )

            except Exception as e:
                logger.error(f"Error extracting export features (radare2): {e}")

    def _extract_function_features(self, feature_set: BinaryFeatureSet) -> None:
        """
        Extract function information

        Args:
            feature_set: Feature set to update
        """
        if not self.use_radare2 or not R2PIPE_AVAILABLE:
            return

        if not self._r2 and not self._initialize_radare2():
            return

        try:
            # Get functions
            functions_json = self._r2.cmd("aflj")

            if not functions_json:
                return

            import json

            functions = json.loads(functions_json)

            for i, func in enumerate(functions):
                # Extract function data
                func_data = {
                    "name": func.get("name", ""),
                    "size": func.get("size", 0),
                    "address": func.get("offset", 0),
                    "is_import": func.get("is-import", False),
                    "nargs": func.get("nargs", 0),
                    "nbbs": func.get("nbbs", 0),  # Number of basic blocks
                    "ninstr": func.get("ninstr", 0),  # Number of instructions
                    "noret": func.get("noreturn", False),
                    "is_pure": func.get("is-pure", False),
                    "is_noreturn": func.get("is-noreturn", False),
                    "signature": func.get("signature", ""),
                }

                # Add function as feature
                feature_set.add_feature(
                    BinaryFeature.create(
                        name=f"function_{func_data['name']}",
                        feature_type=FeatureType.FUNCTION.value,
                        value=func_data["name"],
                        offset=func_data["address"],
                        size=func_data["size"],
                        metadata=func_data,
                    )
                )

                # Add signature as separate feature if available
                if func_data["signature"]:
                    feature_set.add_feature(
                        BinaryFeature.create(
                            name=f"function_signature_{func_data['name']}",
                            feature_type=FeatureType.FUNCTION.value,
                            value=func_data["signature"],
                            offset=func_data["address"],
                            metadata={
                                "function": func_data["name"],
                                "signature": func_data["signature"],
                            },
                        )
                    )

        except Exception as e:
            logger.error(f"Error extracting function features: {e}")

    def _extract_opcode_features(
        self, feature_set: BinaryFeatureSet, max_functions: int = 100
    ) -> None:
        """
        Extract assembly opcodes

        Args:
            feature_set: Feature set to update
            max_functions: Maximum number of functions to analyze
        """
        if not self.use_radare2 or not R2PIPE_AVAILABLE:
            return

        if not self._r2 and not self._initialize_radare2():
            return

        try:
            # Get functions
            functions_json = self._r2.cmd("aflj")

            if not functions_json:
                return

            import json

            functions = json.loads(functions_json)

            # Limit number of functions to analyze
            if len(functions) > max_functions:
                functions = functions[:max_functions]

            for func in functions:
                func_name = func.get("name", "")
                func_addr = func.get("offset", 0)

                # Get function disassembly
                disasm = self._r2.cmd(f"pdfj @ {func_addr}")

                if not disasm:
                    continue

                disasm_data = json.loads(disasm)
                ops = disasm_data.get("ops", [])

                for op in ops:
                    opcode = op.get("opcode", "")
                    if not opcode:
                        continue

                    # Extract just the mnemonic (first part of opcode)
                    mnemonic = opcode.split(" ")[0]

                    # Add opcode as feature
                    feature_set.add_feature(
                        BinaryFeature.create(
                            name=f"opcode_{func_name}_{op.get('offset', 0)}",
                            feature_type=FeatureType.OPCODE.value,
                            value=mnemonic,
                            offset=op.get("offset", 0),
                            size=op.get("size", 0),
                            metadata={
                                "function": func_name,
                                "opcode": opcode,
                                "mnemonic": mnemonic,
                                "offset": op.get("offset", 0),
                                "size": op.get("size", 0),
                                "type": op.get("type", ""),
                            },
                        )
                    )

        except Exception as e:
            logger.error(f"Error extracting opcode features: {e}")

    def _extract_opcode_sequence_features(
        self, feature_set: BinaryFeatureSet, sequence_length: int = 5, max_functions: int = 50
    ) -> None:
        """
        Extract sequences of assembly opcodes

        Args:
            feature_set: Feature set to update
            sequence_length: Number of opcodes in a sequence
            max_functions: Maximum number of functions to analyze
        """
        if not self.use_radare2 or not R2PIPE_AVAILABLE:
            return

        if not self._r2 and not self._initialize_radare2():
            return

        try:
            # Get functions
            functions_json = self._r2.cmd("aflj")

            if not functions_json:
                return

            import json

            functions = json.loads(functions_json)

            # Limit number of functions to analyze
            if len(functions) > max_functions:
                functions = functions[:max_functions]

            for func in functions:
                func_name = func.get("name", "")
                func_addr = func.get("offset", 0)

                # Get function disassembly
                disasm = self._r2.cmd(f"pdfj @ {func_addr}")

                if not disasm:
                    continue

                disasm_data = json.loads(disasm)
                ops = disasm_data.get("ops", [])

                # Extract mnemonics
                mnemonics = []
                for op in ops:
                    opcode = op.get("opcode", "")
                    if opcode:
                        # Extract just the mnemonic (first part of opcode)
                        mnemonic = opcode.split(" ")[0]
                        mnemonics.append(
                            {
                                "mnemonic": mnemonic,
                                "offset": op.get("offset", 0),
                                "size": op.get("size", 0),
                            }
                        )

                # Create sequences
                for i in range(len(mnemonics) - sequence_length + 1):
                    sequence = mnemonics[i : i + sequence_length]

                    # Create sequence string
                    sequence_str = " ".join([s["mnemonic"] for s in sequence])

                    # Add sequence as feature
                    feature_set.add_feature(
                        BinaryFeature.create(
                            name=f"opcode_seq_{func_name}_{sequence[0]['offset']}",
                            feature_type=FeatureType.OPCODE_SEQUENCE.value,
                            value=sequence_str,
                            offset=sequence[0]["offset"],
                            size=sum([s["size"] for s in sequence]),
                            metadata={
                                "function": func_name,
                                "sequence": sequence_str,
                                "start_offset": sequence[0]["offset"],
                                "sequence_length": sequence_length,
                            },
                        )
                    )

        except Exception as e:
            logger.error(f"Error extracting opcode sequence features: {e}")

    def _extract_api_call_features(self, feature_set: BinaryFeatureSet) -> None:
        """
        Extract API call patterns

        Args:
            feature_set: Feature set to update
        """
        if not self.use_radare2 or not R2PIPE_AVAILABLE:
            return

        if not self._r2 and not self._initialize_radare2():
            return

        try:
            # Get API calls (cross-references to imports)
            api_calls_json = self._r2.cmd("axtj")

            if not api_calls_json:
                return

            import json

            api_calls = json.loads(api_calls_json)

            for i, call in enumerate(api_calls):
                # Filter to focus on import calls
                if "name" not in call or not call["name"].startswith("imp."):
                    continue

                # Extract API call data
                api_name = call["name"].replace("imp.", "")
                from_func = call.get("fcn_name", "")

                call_data = {
                    "api": api_name,
                    "from_function": from_func,
                    "from_offset": call.get("from", 0),
                    "type": call.get("type", ""),
                }

                # Add API call as feature
                feature_set.add_feature(
                    BinaryFeature.create(
                        name=f"api_call_{i}_{api_name}",
                        feature_type=FeatureType.API_CALL.value,
                        value=api_name,
                        offset=call.get("from", 0),
                        metadata=call_data,
                    )
                )

        except Exception as e:
            logger.error(f"Error extracting API call features: {e}")

    def _extract_entropy_features(
        self, feature_set: BinaryFeatureSet, block_size: int = 1024, max_blocks: int = 1000
    ) -> None:
        """
        Extract entropy measures

        Args:
            feature_set: Feature set to update
            block_size: Size of blocks for entropy calculation
            max_blocks: Maximum number of blocks to analyze (for large files)
        """
        try:
            # Check file size first
            file_size = os.path.getsize(self.binary_path)
            large_file_threshold = 100 * 1024 * 1024  # 100MB

            if file_size > large_file_threshold:
                logger.info(
                    f"Large file detected ({file_size / (1024 * 1024):.2f} MB), using streaming entropy calculation"
                )
                self._extract_entropy_streaming(feature_set, block_size, max_blocks)
                return

            # For smaller files, calculate entropy directly
            with open(self.binary_path, "rb") as f:
                content = f.read()

            whole_entropy = self._calculate_entropy_for_bytes(content)

            # Add whole file entropy as feature
            feature_set.add_feature(
                BinaryFeature.create(
                    name="file_entropy",
                    feature_type=FeatureType.ENTROPY.value,
                    value=str(whole_entropy),
                    metadata={"entropy": whole_entropy, "scope": "whole_file"},
                )
            )

            # Calculate entropy for blocks with limit
            total_blocks = (len(content) + block_size - 1) // block_size

            # If too many blocks, sample evenly throughout the file
            if total_blocks > max_blocks:
                step = total_blocks // max_blocks
                block_indices = range(0, len(content), block_size * step)
            else:
                block_indices = range(0, len(content), block_size)

            for i in block_indices:
                block = content[i : i + block_size]

                if len(block) < block_size / 2:  # Skip small blocks
                    continue

                block_entropy = self._calculate_entropy_for_bytes(block)

                # Add block entropy as feature
                feature_set.add_feature(
                    BinaryFeature.create(
                        name=f"block_entropy_{i}",
                        feature_type=FeatureType.ENTROPY.value,
                        value=str(block_entropy),
                        offset=i,
                        size=len(block),
                        metadata={
                            "entropy": block_entropy,
                            "scope": "block",
                            "block_offset": i,
                            "block_size": len(block),
                        },
                    )
                )

        except Exception as e:
            logger.error(f"Error extracting entropy features: {e}")

    def _extract_entropy_streaming(
        self, feature_set: BinaryFeatureSet, block_size: int, max_blocks: int
    ) -> None:
        """
        Extract entropy using streaming to handle large files

        Args:
            feature_set: Feature set to update
            block_size: Size of blocks for entropy calculation
            max_blocks: Maximum number of blocks to analyze
        """
        try:
            file_size = os.path.getsize(self.binary_path)

            # Calculate whole file entropy using streaming
            byte_count = {}
            total_bytes = 0

            # First pass: count bytes for whole file entropy
            with open(self.binary_path, "rb") as f:
                while True:
                    chunk = f.read(block_size)
                    if not chunk:
                        break

                    for byte in chunk:
                        if byte in byte_count:
                            byte_count[byte] += 1
                        else:
                            byte_count[byte] = 1

                    total_bytes += len(chunk)

            # Calculate entropy
            whole_entropy = 0.0
            for count in byte_count.values():
                probability = count / total_bytes
                whole_entropy -= probability * np.log2(probability)

            # Add whole file entropy as feature
            feature_set.add_feature(
                BinaryFeature.create(
                    name="file_entropy",
                    feature_type=FeatureType.ENTROPY.value,
                    value=str(whole_entropy),
                    metadata={
                        "entropy": whole_entropy,
                        "scope": "whole_file",
                        "file_size": file_size,
                    },
                )
            )

            # Second pass: calculate block entropy for selected blocks
            total_blocks = (file_size + block_size - 1) // block_size

            # If too many blocks, sample evenly throughout the file
            if total_blocks > max_blocks:
                step = total_blocks // max_blocks
                sample_indices = set(i * step for i in range(max_blocks))
            else:
                sample_indices = set(range(total_blocks))

            with open(self.binary_path, "rb") as f:
                for block_idx in range(total_blocks):
                    block = f.read(block_size)

                    if not block:
                        break

                    if block_idx not in sample_indices:
                        continue

                    if len(block) < block_size / 2:  # Skip small blocks
                        continue

                    block_entropy = self._calculate_entropy_for_bytes(block)
                    offset = block_idx * block_size

                    # Add block entropy as feature
                    feature_set.add_feature(
                        BinaryFeature.create(
                            name=f"block_entropy_{offset}",
                            feature_type=FeatureType.ENTROPY.value,
                            value=str(block_entropy),
                            offset=offset,
                            size=len(block),
                            metadata={
                                "entropy": block_entropy,
                                "scope": "block",
                                "block_offset": offset,
                                "block_size": len(block),
                                "block_index": block_idx,
                            },
                        )
                    )

        except Exception as e:
            logger.error(f"Error streaming entropy features: {e}")

    def _calculate_entropy_for_bytes(self, data: bytes) -> float:
        """
        Calculate Shannon entropy for byte data

        Args:
            data: Byte data to analyze

        Returns:
            Entropy value
        """
        if not data:
            return 0.0

        # Count byte occurrences
        byte_count = {}
        for byte in data:
            if byte in byte_count:
                byte_count[byte] += 1
            else:
                byte_count[byte] = 1

        # Calculate entropy
        entropy = 0.0
        total_bytes = len(data)

        for count in byte_count.values():
            probability = count / total_bytes
            entropy -= probability * np.log2(probability)

        return entropy

    def _extract_byte_histogram_features(
        self, feature_set: BinaryFeatureSet, block_size: int = 4096
    ) -> None:
        """
        Extract byte histogram features

        Args:
            feature_set: Feature set to update
            block_size: Size of blocks for histogram calculation
        """
        try:
            # Read file content
            with open(self.binary_path, "rb") as f:
                content = f.read()

            # Calculate whole file histogram
            whole_histogram = [0] * 256
            for byte in content:
                whole_histogram[byte] += 1

            # Normalize histogram
            total_bytes = len(content)
            normalized_histogram = [count / total_bytes for count in whole_histogram]

            # Add whole file histogram as feature
            feature_set.add_feature(
                BinaryFeature.create(
                    name="file_byte_histogram",
                    feature_type=FeatureType.BYTE_HISTOGRAM.value,
                    value="File byte frequency distribution",
                    metadata={"histogram": normalized_histogram, "scope": "whole_file"},
                )
            )

            # Calculate histograms for blocks
            for i in range(0, len(content), block_size):
                block = content[i : i + block_size]

                if len(block) < block_size / 2:  # Skip small blocks
                    continue

                # Calculate block histogram
                block_histogram = [0] * 256
                for byte in block:
                    block_histogram[byte] += 1

                # Normalize histogram
                block_size_actual = len(block)
                normalized_block_histogram = [
                    count / block_size_actual for count in block_histogram
                ]

                # Add block histogram as feature
                feature_set.add_feature(
                    BinaryFeature.create(
                        name=f"block_byte_histogram_{i}",
                        feature_type=FeatureType.BYTE_HISTOGRAM.value,
                        value=f"Byte frequency for block at offset {i}",
                        offset=i,
                        size=block_size_actual,
                        metadata={
                            "histogram": normalized_block_histogram,
                            "scope": "block",
                            "block_offset": i,
                            "block_size": block_size_actual,
                        },
                    )
                )

        except Exception as e:
            logger.error(f"Error extracting byte histogram features: {e}")

    def _extract_ngram_features(
        self,
        feature_set: BinaryFeatureSet,
        n: int = 4,
        max_ngrams: int = 1000,
        min_freq: int = 3,
        max_file_size: int = 50 * 1024 * 1024,
    ) -> None:
        """
        Extract n-gram features (sequences of bytes)

        Args:
            feature_set: Feature set to update
            n: Size of n-grams
            max_ngrams: Maximum number of top n-grams to include
            min_freq: Minimum frequency for n-grams to be included
            max_file_size: Maximum file size to process (bytes)
        """
        try:
            # Check file size first
            file_size = os.path.getsize(self.binary_path)

            # For very large files, use sampling
            if file_size > max_file_size:
                logger.info(
                    f"Large file detected ({file_size / (1024 * 1024):.2f} MB), using sampling for n-grams"
                )
                self._extract_ngram_features_sampled(
                    feature_set, n, max_ngrams, min_freq, max_file_size
                )
                return

            # For manageable files, use memory mapping
            with open(self.binary_path, "rb") as f:
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    # Use Counter for efficient counting
                    from collections import Counter

                    ngram_counter = Counter()
                    ngram_offsets = {}

                    # Process in chunks to avoid excessive memory usage
                    chunk_size = 1024 * 1024  # 1MB chunks

                    for chunk_start in range(0, len(mm), chunk_size):
                        chunk_end = min(chunk_start + chunk_size + n - 1, len(mm))
                        chunk = mm[chunk_start:chunk_end]

                        # Generate n-grams for this chunk
                        for i in range(len(chunk) - n + 1):
                            if chunk_start + i + n > len(mm):
                                break

                            ngram = chunk[i : i + n]
                            ngram_hex = ngram.hex()

                            ngram_counter[ngram_hex] += 1

                            # Store offsets (limited number per n-gram)
                            if ngram_hex not in ngram_offsets:
                                ngram_offsets[ngram_hex] = []

                            if len(ngram_offsets[ngram_hex]) < 10:  # Limit offset storage
                                ngram_offsets[ngram_hex].append(chunk_start + i)

                    # Filter by minimum frequency
                    filtered_ngrams = {k: v for k, v in ngram_counter.items() if v >= min_freq}

                    # Get top n-grams
                    top_ngrams = Counter(filtered_ngrams).most_common(max_ngrams)

                    # Add n-grams as features
                    for i, (ngram_hex, count) in enumerate(top_ngrams):
                        feature_set.add_feature(
                            BinaryFeature.create(
                                name=f"ngram_{n}_{i}",
                                feature_type=FeatureType.NGRAM.value,
                                value=ngram_hex,
                                metadata={
                                    "ngram": ngram_hex,
                                    "count": count,
                                    "offsets": ngram_offsets.get(ngram_hex, [])[:10],
                                    "ngram_size": n,
                                },
                            )
                        )

                    # Add summary feature
                    feature_set.add_feature(
                        BinaryFeature.create(
                            name=f"ngram_{n}_summary",
                            feature_type=FeatureType.NGRAM.value,
                            value=f"Top {len(top_ngrams)} {n}-grams",
                            metadata={
                                "ngram_size": n,
                                "total_unique_ngrams": len(filtered_ngrams),
                                "max_frequency": top_ngrams[0][1] if top_ngrams else 0,
                            },
                        )
                    )

        except Exception as e:
            logger.error(f"Error extracting n-gram features: {e}")

    def _extract_ngram_features_sampled(
        self,
        feature_set: BinaryFeatureSet,
        n: int,
        max_ngrams: int,
        min_freq: int,
        max_file_size: int,
    ) -> None:
        """
        Extract n-gram features using sampling for large files

        Args:
            feature_set: Feature set to update
            n: Size of n-grams
            max_ngrams: Maximum number of top n-grams to include
            min_freq: Minimum frequency for n-grams to be included
            max_file_size: Maximum file size to fully process
        """
        try:
            file_size = os.path.getsize(self.binary_path)

            # Use sampling rate based on file size
            sample_rate = max_file_size / file_size
            logger.info(f"Using sampling rate of {sample_rate:.2%} for n-gram extraction")

            # Use Counter for efficient counting
            from collections import Counter

            ngram_counter = Counter()
            ngram_offsets = {}
            ngram_examples = {}

            # Read file in chunks
            with open(self.binary_path, "rb") as f:
                chunk_size = 1024 * 1024  # 1MB chunks
                offset = 0

                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break

                    # Apply sampling
                    for i in range(0, len(chunk) - n + 1, int(1 / sample_rate)):
                        if i + n <= len(chunk):
                            ngram = chunk[i : i + n]
                            ngram_hex = ngram.hex()

                            ngram_counter[ngram_hex] += 1

                            # Store example of this n-gram
                            if ngram_hex not in ngram_examples:
                                ngram_examples[ngram_hex] = ngram

                            # Store offsets (limited)
                            if ngram_hex not in ngram_offsets:
                                ngram_offsets[ngram_hex] = []

                            if len(ngram_offsets[ngram_hex]) < 10:
                                ngram_offsets[ngram_hex].append(offset + i)

                    offset += len(chunk)

            # Adjust frequency counts based on sampling rate
            for ngram in ngram_counter:
                ngram_counter[ngram] = int(ngram_counter[ngram] / sample_rate)

            # Filter by adjusted minimum frequency
            adjusted_min_freq = max(3, int(min_freq / sample_rate))
            filtered_ngrams = {k: v for k, v in ngram_counter.items() if v >= adjusted_min_freq}

            # Get top n-grams
            top_ngrams = Counter(filtered_ngrams).most_common(max_ngrams)

            # Add n-grams as features
            for i, (ngram_hex, count) in enumerate(top_ngrams):
                feature_set.add_feature(
                    BinaryFeature.create(
                        name=f"ngram_{n}_{i}",
                        feature_type=FeatureType.NGRAM.value,
                        value=ngram_hex,
                        metadata={
                            "ngram": ngram_hex,
                            "count": count,
                            "estimated": True,
                            "sampling_rate": sample_rate,
                            "offsets": ngram_offsets.get(ngram_hex, [])[:10],
                            "ngram_size": n,
                        },
                    )
                )

            # Add summary feature
            feature_set.add_feature(
                BinaryFeature.create(
                    name=f"ngram_{n}_summary",
                    feature_type=FeatureType.NGRAM.value,
                    value=f"Top {len(top_ngrams)} {n}-grams (sampled)",
                    metadata={
                        "ngram_size": n,
                        "total_unique_ngrams": len(filtered_ngrams),
                        "max_frequency": top_ngrams[0][1] if top_ngrams else 0,
                        "sampling_rate": sample_rate,
                        "estimated": True,
                    },
                )
            )

        except Exception as e:
            logger.error(f"Error extracting sampled n-gram features: {e}")
