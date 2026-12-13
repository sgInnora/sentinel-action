#!/usr/bin/env python3

"""
Commercial APK Packer Detector
===============================
Lightweight regex-based detection for commercial packers (iJiami, 360, Bangbang, Tencent LeGu, etc.)
Detects based on:
- Native library names (regex matching)
- DEX string signatures
- AndroidManifest entries
- Generic packer indicators

Author: Innora-Sentinel Team
Date: 2026-02-12
"""

import enum
import logging
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Type

from src.core.logging import get_logger


logger = get_logger(__name__)


class PackerType(enum.Enum):
    """Enumeration of commercial packer types for Android APK."""

    # Commercial Chinese packers
    IJIAMI = "ijiami"
    QIHOO_360 = "qihoo360"
    BANGBANG = "bangbang"
    TENCENT_LEGU = "tencent_legu"
    SECSHELL = "secshell"
    KANXUE = "kanxue"
    HUAWEI = "huawei"

    # Generic packer indicators
    GENERIC_PACKER = "generic_packer"
    UNKNOWN_NATIVE_PACKER = "unknown_native_packer"


@dataclass
class PackerDetectionResult:
    """Result of packer detection analysis."""

    packer_type: PackerType
    confidence: float  # 0.0 to 1.0
    description: str
    indicators: Dict[str, Any] = field(default_factory=dict)
    detected_patterns: List[str] = field(default_factory=list)
    detection_time: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> Dict[str, Any]:
        """Convert detection result to dictionary."""
        result = asdict(self)
        result["packer_type"] = self.packer_type.value
        return result


class CommercialPackerDetector:
    """Detector for commercial Android APK packers using lightweight regex signatures."""

    def __init__(self) -> None:
        """Initialize the packer detector with signature definitions."""
        self._init_signatures()

    def _init_signatures(self) -> None:
        """Initialize signature dictionaries for different packers."""

        # iJiami packer signatures
        self.ijiami_signatures = {
            "native_libs": [
                r"libjiagu\.so",
                r"libexecmain\.so",
                r"libexec\.so",
            ],
            "dex_strings": [
                r"com\.shell\.(?:SuperApplication|NativeApplication|AppEntry)",
                r"jiagu",
                r"libexecmain",
            ],
            "manifest_entries": [r"com\.shell\.", r"jiagu"],
        }

        # 360 加固 packer signatures
        self.qihoo360_signatures = {
            "native_libs": [
                r"libprotectClass(?:-x86)?\.so",
                r"libjiagu(?:_a64)?\.so",
                r"libqihoo360.*\.so",
            ],
            "dex_strings": [
                r"com\.qihoo(?:\.util|360\.replugin)",
                r"com\.qihoo\.util",
                r"com\.qihoo360",
            ],
            "manifest_entries": [r"com\.stub\.StubApp", r"com\.qihoo"],
        }

        # 梆梆加固 packer signatures
        self.bangbang_signatures = {
            "native_libs": [
                r"libDexHelper(?:-x86)?\.so",
                r"libsecexe.*\.so",
                r"libbamb.*\.so",
            ],
            "dex_strings": [
                r"com\.secneo\.apkwrapper",
                r"com\.secneo\.",
            ],
            "manifest_entries": [r"com\.secneo\.apkwrapper\.AW", r"com\.secneo"],
        }

        # 腾讯乐固 packer signatures
        self.tencent_legu_signatures = {
            "native_libs": [
                r"libshell(?:-super)?.*\.so",
                r"libshella-[0-9a-f]+\.so",
                r"libtxApp[a-zA-Z0-9]*\.so",
                r"liblegu\.so",
            ],
            "dex_strings": [
                r"com\.tencent\.StubShell",
                r"com\.tencent\.(?:app|shell)",
            ],
            "manifest_entries": [r"com\.tencent\.StubShell\.TxAppEntry", r"com\.tencent\.shell"],
        }

        # 魅族加固 (SecShell) signatures
        self.secshell_signatures = {
            "native_libs": [
                r"libSecShell\.so",
                r"libmsecsh.*\.so",
            ],
            "dex_strings": [
                r"com\.meizu\.flyme\.shell",
                r"mSecShell",
            ],
            "manifest_entries": [r"com\.meizu\.flyme\.shell"],
        }

        # 看雪加固 (Kanxue) signatures
        self.kanxue_signatures = {
            "native_libs": [
                r"libkxosopatch\.so",
                r"libkxcompat\.so",
                r"libkxtoolkit\.so",
            ],
            "dex_strings": [
                r"com\.kanxue\.",
                r"org\.kxtools\.",
            ],
            "manifest_entries": [r"com\.kanxue"],
        }

        # 华为安全加固 (Huawei HMS) signatures
        self.huawei_signatures = {
            "native_libs": [
                r"libhuawei.*\.so",
                r"libprotector.*\.so",
            ],
            "dex_strings": [
                r"com\.huawei\.hms\.(?:security|protection)",
                r"com\.huawei\.(?:protection|security)",
            ],
            "manifest_entries": [r"com\.huawei\.hms", r"com\.huawei\.protection"],
        }

        # Generic packer indicators (behavior-based)
        self.generic_packer_indicators = {
            # DEX method count patterns
            "single_class_dex": True,
            "empty_dex_methods": True,
            "native_entry_point": True,
            # Manifest patterns
            "stub_application": [
                r"\.Stub.*Application",
                r"\.Shell.*Application",
                r"\.Loader.*Application",
            ],
        }

    def detect_from_apk(self, apk_path: str) -> List[PackerDetectionResult]:
        """
        Detect packers from an APK file.

        Args:
            apk_path: Path to the APK file

        Returns:
            List of PackerDetectionResult objects
        """
        results = []
        apk_path = Path(apk_path)

        if not apk_path.exists():
            logger.warning(f"APK file does not exist: {apk_path}")
            return results

        try:
            import zipfile

            with zipfile.ZipFile(apk_path, "r") as apk_zip:
                # Extract native libraries
                native_libs = self._extract_native_libs(apk_zip)

                # Extract DEX strings
                dex_strings = self._extract_dex_strings(apk_zip)

                # Extract manifest entries
                manifest_entries = self._extract_manifest_entries(apk_zip)

                # Detect packers
                results.extend(
                    self._detect_packer_by_libs(native_libs, dex_strings, manifest_entries)
                )

                # Detect generic indicators
                generic_results = self._detect_generic_indicators(
                    apk_zip, native_libs, manifest_entries
                )
                results.extend(generic_results)

        except Exception as e:
            logger.error(f"Error analyzing APK {apk_path}: {e}", exc_info=True)

        return results

    def detect_from_manifest_and_libs(
        self, manifest_content: str, native_libs: List[str]
    ) -> List[PackerDetectionResult]:
        """
        Detect packers from manifest content and native library list.

        Args:
            manifest_content: AndroidManifest.xml content (string)
            native_libs: List of native library names

        Returns:
            List of PackerDetectionResult objects
        """
        results = []
        dex_strings = []
        manifest_entries = re.findall(r"package|android:name", manifest_content)

        results.extend(self._detect_packer_by_libs(native_libs, dex_strings, manifest_entries))

        return results

    def _extract_native_libs(self, apk_zip: Any) -> List[str]:
        """Extract native library names from APK."""
        libs = []
        for file_info in apk_zip.filelist:
            if file_info.filename.startswith("lib/") and file_info.filename.endswith(".so"):
                libs.append(file_info.filename)
        return libs

    def _extract_dex_strings(self, apk_zip: Any) -> Set[str]:
        """Extract strings from DEX files in APK."""
        dex_strings = set()
        try:
            for file_info in apk_zip.filelist:
                if file_info.filename.endswith(".dex"):
                    dex_data = apk_zip.read(file_info.filename)
                    # Extract printable strings from DEX
                    strings = re.findall(rb"[\x20-\x7e]{4,}", dex_data)
                    for s in strings:
                        try:
                            dex_strings.add(s.decode("utf-8", errors="ignore"))
                        except Exception:
                            pass
        except Exception as e:
            logger.warning(f"Error extracting DEX strings: {e}")

        return dex_strings

    def _extract_manifest_entries(self, apk_zip: Any) -> List[str]:
        """Extract relevant entries from AndroidManifest.xml."""
        entries = []
        try:
            manifest_data = apk_zip.read("AndroidManifest.xml")
            # Extract text fragments that might contain package names
            text_fragments = re.findall(rb"[\w.]+", manifest_data)
            for frag in text_fragments:
                try:
                    entry = frag.decode("utf-8", errors="ignore")
                    if "." in entry and len(entry) > 4:
                        entries.append(entry)
                except Exception:
                    pass
        except Exception as e:
            logger.warning(f"Error extracting manifest entries: {e}")

        return entries

    def _detect_packer_by_libs(
        self, native_libs: List[str], dex_strings: Set[str], manifest_entries: List[str]
    ) -> List[PackerDetectionResult]:
        """
        Detect packers based on native libraries, DEX strings, and manifest entries.

        Args:
            native_libs: List of native library filenames
            dex_strings: Set of strings extracted from DEX
            manifest_entries: List of manifest package entries

        Returns:
            List of detected packers
        """
        results = []

        # Create a combined string for searching
        libs_str = "\n".join(native_libs)
        dex_str = "\n".join(dex_strings)
        manifest_str = "\n".join(manifest_entries)

        # Check each packer type
        packer_checks = [
            (PackerType.IJIAMI, self.ijiami_signatures),
            (PackerType.QIHOO_360, self.qihoo360_signatures),
            (PackerType.BANGBANG, self.bangbang_signatures),
            (PackerType.TENCENT_LEGU, self.tencent_legu_signatures),
            (PackerType.SECSHELL, self.secshell_signatures),
            (PackerType.KANXUE, self.kanxue_signatures),
            (PackerType.HUAWEI, self.huawei_signatures),
        ]

        for packer_type, signatures in packer_checks:
            result = self._check_packer_signatures(
                packer_type, signatures, libs_str, dex_str, manifest_str
            )
            if result:
                results.append(result)

        return results

    def _check_packer_signatures(
        self,
        packer_type: PackerType,
        signatures: Dict[str, List[str]],
        libs_str: str,
        dex_str: str,
        manifest_str: str,
    ) -> Optional[PackerDetectionResult]:
        """
        Check if a packer matches the given signatures.

        Args:
            packer_type: Type of packer to check
            signatures: Signature patterns for this packer
            libs_str: Native libraries string
            dex_str: DEX strings concatenated
            manifest_str: Manifest entries concatenated

        Returns:
            PackerDetectionResult if detected, None otherwise
        """
        detected_patterns = []
        confidence_scores = []

        # Check native libraries
        native_lib_patterns = signatures.get("native_libs", [])
        for pattern in native_lib_patterns:
            matches = re.findall(pattern, libs_str, re.IGNORECASE)
            if matches:
                detected_patterns.extend(matches)
                confidence_scores.append(0.85)  # High confidence for native libs

        # Check DEX strings
        dex_patterns = signatures.get("dex_strings", [])
        for pattern in dex_patterns:
            matches = re.findall(pattern, dex_str, re.IGNORECASE)
            if matches:
                detected_patterns.extend(matches)
                confidence_scores.append(0.70)  # Medium-high confidence for DEX strings

        # Check manifest entries
        manifest_patterns = signatures.get("manifest_entries", [])
        for pattern in manifest_patterns:
            matches = re.findall(pattern, manifest_str, re.IGNORECASE)
            if matches:
                detected_patterns.extend(matches)
                confidence_scores.append(0.75)  # Medium-high confidence for manifest

        if not detected_patterns:
            return None

        # Calculate average confidence
        avg_confidence = sum(confidence_scores) / len(confidence_scores)

        # Remove duplicates while preserving order
        unique_patterns = []
        seen = set()
        for p in detected_patterns:
            if p not in seen:
                unique_patterns.append(p)
                seen.add(p)

        return PackerDetectionResult(
            packer_type=packer_type,
            confidence=min(avg_confidence, 0.95),  # Cap at 0.95 for pattern-based detection
            description=f"Commercial packer {packer_type.value} detected with {len(unique_patterns)} signature(s)",
            indicators={
                "native_libs_found": len(
                    [p for p in unique_patterns if any(x in p.lower() for x in [".so", "lib"])]
                ),
                "dex_strings_found": len(
                    [p for p in unique_patterns if "." in p and ".so" not in p]
                ),
                "manifest_entries_found": len(
                    [p for p in unique_patterns if all(x not in p for x in ["lib", ".so"])]
                ),
            },
            detected_patterns=unique_patterns[:10],  # Limit to first 10
        )

    def _detect_generic_indicators(
        self, apk_zip: Any, native_libs: List[str], manifest_entries: List[str]
    ) -> List[PackerDetectionResult]:
        """
        Detect generic packer indicators.

        Args:
            apk_zip: ZipFile object of APK
            native_libs: List of native libraries
            manifest_entries: List of manifest entries

        Returns:
            List of generic packer detection results
        """
        results = []
        indicators = {}

        # Check for stub application class pattern
        manifest_str = "\n".join(manifest_entries)
        stub_app_patterns = self.generic_packer_indicators["stub_application"]
        stub_matches = []
        for pattern in stub_app_patterns:
            matches = re.findall(pattern, manifest_str, re.IGNORECASE)
            stub_matches.extend(matches)

        if stub_matches:
            indicators["stub_application_detected"] = True
            indicators["stub_patterns"] = list(set(stub_matches))[:5]

        # Check for high ratio of native libraries
        if len(native_libs) > 5:
            indicators["high_native_lib_count"] = len(native_libs)

        # Check for suspicious library names (not standard Android libraries)
        standard_libs = {
            "libc",
            "libm",
            "libdl",
            "libz",
            "liblog",
            "libandroid",
            "libcrypto",
            "libssl",
            "libjnigraphics",
        }
        suspicious_libs = [
            lib for lib in native_libs if not any(std in lib.lower() for std in standard_libs)
        ]
        if len(suspicious_libs) > 0:
            indicators["suspicious_libraries"] = suspicious_libs[:5]

        if indicators:
            results.append(
                PackerDetectionResult(
                    packer_type=PackerType.GENERIC_PACKER,
                    confidence=0.65,
                    description="Generic packer indicators detected",
                    indicators=indicators,
                    detected_patterns=list(indicators.keys()),
                )
            )

        return results

    def detect_dex_method_encryption(self, dex_path: str) -> Optional[PackerDetectionResult]:
        """
        Detect if DEX methods have been encrypted/removed (packer indicator).

        Args:
            dex_path: Path to DEX file

        Returns:
            PackerDetectionResult if encrypted methods detected
        """
        try:
            with open(dex_path, "rb") as f:
                dex_data = f.read()

            # DEX file magic
            if not dex_data.startswith(b"dex\n"):
                return None

            # Check method count at offset 0x48 (4 bytes, little-endian)
            if len(dex_data) < 0x50:
                return None

            method_count = int.from_bytes(dex_data[0x48:0x4C], byteorder="little")

            # Check for unusually low method count relative to file size
            # Normal apps have average ~0.5KB per method
            expected_methods = len(dex_data) // 512
            if method_count < expected_methods // 10 and method_count > 0:
                return PackerDetectionResult(
                    packer_type=PackerType.GENERIC_PACKER,
                    confidence=0.70,
                    description=f"Possible method encryption/removal detected: {method_count} methods in {len(dex_data)} bytes",
                    indicators={
                        "method_count": method_count,
                        "dex_size_bytes": len(dex_data),
                        "ratio": method_count / (len(dex_data) // 512) if dex_data else 0,
                    },
                    detected_patterns=["low_method_count_ratio"],
                )

        except Exception as e:
            logger.warning(f"Error analyzing DEX methods: {e}")

        return None

    def detect_packed_native_code(self, lib_path: str) -> Optional[PackerDetectionResult]:
        """
        Detect if native library shows packing characteristics.

        Args:
            lib_path: Path to native library (.so file)

        Returns:
            PackerDetectionResult if packed characteristics detected
        """
        try:
            with open(lib_path, "rb") as f:
                lib_data = f.read()

            # ELF magic
            if not lib_data.startswith(b"\x7fELF"):
                return None

            # Calculate entropy of sections
            entropy = self._calculate_entropy(lib_data)

            # High entropy can indicate compression/encryption
            if entropy > 7.5:
                return PackerDetectionResult(
                    packer_type=PackerType.GENERIC_PACKER,
                    confidence=0.65,
                    description="Native library shows high entropy characteristic of packing/compression",
                    indicators={
                        "entropy": round(entropy, 2),
                        "file_size": len(lib_data),
                    },
                    detected_patterns=["high_entropy"],
                )

        except Exception as e:
            logger.warning(f"Error analyzing native library: {e}")

        return None

    @staticmethod
    def _calculate_entropy(data: bytes) -> float:
        """
        Calculate Shannon entropy of binary data.

        Args:
            data: Binary data

        Returns:
            Entropy value (0.0 to 8.0 for bytes)
        """
        import math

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

        return entropy  # Shannon entropy ranges from 0 to 8 for bytes
