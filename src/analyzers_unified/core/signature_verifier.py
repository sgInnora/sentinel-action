"""APK Signature Scheme Verifier.

Detects which APK signing schemes (v1 JAR, v2, v3, v4) are present
by inspecting the APK zip structure. Flags v1-only signed APKs as
medium severity due to Janus vulnerability (CVE-2017-13156).

APK Signing Block layout (v2+):
  - Located before the Central Directory
  - Magic: "APK Sig Block 42" (16 bytes) at end of block
  - Contains scheme-specific ID-value pairs:
    v2 = 0x7109871a, v3 = 0xf05368c0, v3.1 = 0x1b93ad61
  - v4 (Incremental) uses a separate .idsig sidecar file, not a block ID
    (0x42726577 in the signing block is verity padding, not v4)
"""

from __future__ import annotations

import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, List, Optional

import structlog


logger = structlog.get_logger(__name__)

# APK Signing Block magic bytes (ASCII "APK Sig Block 42")
APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"

# Scheme ID constants within the APK Signing Block
SCHEME_V2_ID = 0x7109871A
SCHEME_V3_ID = 0xF05368C0
SCHEME_V3_1_ID = 0x1B93AD61
# Note: 0x42726577 is verity padding, NOT v4.
# APK Signature Scheme v4 uses a separate .idsig sidecar file.
VERITY_PADDING_BLOCK_ID = 0x42726577


@dataclass
class SignatureSchemeResult:
    """Result of APK signature scheme detection."""

    v1_jar: bool = False
    v2: bool = False
    v3: bool = False
    v3_1: bool = False
    v4: bool = False
    errors: List[str] = field(default_factory=list)

    @property
    def schemes(self) -> List[str]:
        """Return list of detected scheme names."""
        found = []
        if self.v1_jar:
            found.append("v1 (JAR)")
        if self.v2:
            found.append("v2")
        if self.v3:
            found.append("v3")
        if self.v3_1:
            found.append("v3.1")
        if self.v4:
            found.append("v4")
        return found

    @property
    def v1_only(self) -> bool:
        """True if APK is signed only with v1 (JAR) scheme."""
        return self.v1_jar and not (self.v2 or self.v3 or self.v3_1 or self.v4)


def detect_signature_schemes(apk_path: str | Path) -> SignatureSchemeResult:
    """Detect which APK signature schemes are present.

    Checks:
    - v1 (JAR): META-INF/*.SF + META-INF/*.RSA|DSA|EC files in zip
    - v2/v3/v3.1: Scheme IDs in the APK Signing Block before Central Directory
    - v4 (Incremental): presence of a .idsig sidecar file alongside the APK

    Args:
        apk_path: Path to the APK file.

    Returns:
        SignatureSchemeResult with detected schemes.
    """
    result = SignatureSchemeResult()
    apk_path = Path(apk_path)

    if not apk_path.exists():
        result.errors.append(f"APK not found: {apk_path}")
        return result

    # --- v1 (JAR) detection: look for META-INF signature files ---
    result.v1_jar = _detect_v1_jar(apk_path, result)

    # --- v2/v3/v3.1 detection: parse APK Signing Block ---
    _detect_signing_block_schemes(apk_path, result)

    # --- v4 detection: check for .idsig sidecar file ---
    idsig_path = apk_path.with_suffix(".apk.idsig")
    if not idsig_path.exists():
        # Also try <name>.idsig (same stem, different suffix)
        idsig_path = apk_path.with_suffix(".idsig")
    result.v4 = idsig_path.exists()

    logger.info(
        "apk_signature_schemes_detected",
        apk=apk_path.name,
        schemes=result.schemes,
        v1_only=result.v1_only,
    )
    return result


def _detect_v1_jar(apk_path: Path, result: SignatureSchemeResult) -> bool:
    """Check for v1 JAR signature (META-INF/*.SF + cert file)."""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            names = zf.namelist()
            has_sf = any(n.startswith("META-INF/") and n.upper().endswith(".SF") for n in names)
            has_cert = any(
                n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))
                for n in names
            )
            return has_sf and has_cert
    except (zipfile.BadZipFile, OSError) as e:
        result.errors.append(f"v1 detection failed: {e}")
        return False


def _detect_signing_block_schemes(apk_path: Path, result: SignatureSchemeResult) -> None:
    """Parse APK Signing Block to detect v2/v3/v4 schemes.

    The signing block sits just before the Central Directory.
    Structure:
      - uint64 block_size (at start)
      - ID-value pairs: uint64 pair_size + uint32 id + bytes value
      - uint64 block_size (repeated)
      - 16-byte magic "APK Sig Block 42"
    """
    try:
        with open(apk_path, "rb") as f:
            # Find Central Directory offset from EOCD
            cd_offset = _find_central_directory_offset(f)
            if cd_offset is None:
                result.errors.append("Could not locate Central Directory")
                return

            # The signing block magic is 16 bytes before CD, preceded by uint64 block_size
            # Magic is at cd_offset - 16, block_size_footer at cd_offset - 24
            if cd_offset < 24:
                return  # No room for signing block

            f.seek(cd_offset - 16)
            magic = f.read(16)
            if magic != APK_SIG_BLOCK_MAGIC:
                return  # No signing block present

            # Read block size from footer (just before magic)
            f.seek(cd_offset - 24)
            block_size = struct.unpack("<Q", f.read(8))[0]

            # Signing block starts at cd_offset - 24 - block_size + 8
            # (block_size includes the 8-byte size field at the start)
            block_start = cd_offset - 24 - block_size + 8
            if block_start < 0:
                result.errors.append("Invalid signing block size")
                return

            # Parse ID-value pairs from block_start + 8 to cd_offset - 24
            f.seek(block_start + 8)  # Skip the leading block_size field
            pairs_end = cd_offset - 24

            scheme_ids = _parse_signing_block_ids(f, pairs_end)

            result.v2 = SCHEME_V2_ID in scheme_ids
            result.v3 = SCHEME_V3_ID in scheme_ids
            result.v3_1 = SCHEME_V3_1_ID in scheme_ids
            # v4 is detected via .idsig sidecar, not a block ID

    except (OSError, struct.error) as e:
        result.errors.append(f"Signing block parse failed: {e}")


def _find_central_directory_offset(f: Any) -> Optional[int]:
    """Find the Central Directory offset from the End of Central Directory record.

    EOCD is at most 65535+22 bytes from the end of the file.
    EOCD signature: 0x06054b50
    CD offset is at EOCD+16 (4 bytes, little-endian).
    """
    f.seek(0, 2)
    file_size = f.tell()

    # Search for EOCD signature from the end
    search_start = max(0, file_size - 65557)  # 65535 (max comment) + 22 (EOCD size)
    f.seek(search_start)
    data = f.read()

    eocd_sig = b"\x50\x4b\x05\x06"
    # Search from end to handle comments
    idx = data.rfind(eocd_sig)
    if idx == -1:
        return None

    # CD offset is at EOCD + 16
    eocd_abs = search_start + idx
    f.seek(eocd_abs + 16)
    cd_offset = struct.unpack("<I", f.read(4))[0]
    return cd_offset


def _parse_signing_block_ids(f: Any, pairs_end: int) -> set[int]:
    """Extract all scheme IDs from the signing block's ID-value pairs."""
    ids = set()
    while f.tell() + 12 <= pairs_end:  # Need at least 8 (pair_size) + 4 (id)
        pair_size_data = f.read(8)
        if len(pair_size_data) < 8:
            break
        pair_size = struct.unpack("<Q", pair_size_data)[0]
        if pair_size < 4:
            break

        scheme_id = struct.unpack("<I", f.read(4))[0]
        ids.add(scheme_id)

        # Skip the rest of this pair's value
        remaining = pair_size - 4
        if remaining > 0:
            if f.tell() + remaining > pairs_end:
                break
            f.seek(remaining, 1)

    return ids


def check_janus_vulnerability(
    apk_path: str | Path,
) -> Optional[dict]:
    """Check if APK is vulnerable to Janus (CVE-2017-13156).

    v1-only signed APKs allow prepending a DEX file before the ZIP content,
    which ART treats as valid DEX while the v1 signature remains valid
    (JAR signing only covers ZIP entries, not prepended data).

    Returns a finding dict if vulnerable, None otherwise.
    """
    schemes = detect_signature_schemes(apk_path)

    if schemes.v1_only:
        return {
            "title": "APK signed with v1 (JAR) only — vulnerable to Janus (CVE-2017-13156)",
            "severity": "medium",
            "confidence": "high",
            "cwe_id": "CWE-347",
            "description": (
                f"APK uses only v1 (JAR) signing scheme. "
                f"Detected schemes: {', '.join(schemes.schemes)}. "
                "v1 signatures cover only ZIP entries and do not protect against "
                "prepended data. An attacker can prepend a DEX file that ART "
                "executes instead of the original code, while the v1 signature "
                "remains valid. Fixed by also signing with v2+ scheme."
            ),
            "remediation": (
                "Re-sign the APK with v2 or v3 signing scheme in addition to v1. "
                "Use: apksigner sign --v2-signing-enabled true --v3-signing-enabled true"
            ),
            "evidence": f"Signing schemes: {', '.join(schemes.schemes)}",
            "source_tool": "signature_verifier",
        }

    return None
