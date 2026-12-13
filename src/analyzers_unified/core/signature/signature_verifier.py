#!/usr/bin/env python3

"""
APK签名方案检测器

检测APK使用的签名方案 (v1 JAR, v2, v3, v4):
- v1 (JAR signing): META-INF/*.SF + *.RSA/DSA/EC
- v2: APK Signing Block with ID 0x7109871a
- v3: APK Signing Block with ID 0xf05368c0
- v4: 外部.idsig文件 (本模块不检测, 见idsig_parser.py)

仅使用v1签名的APK存在Janus漏洞 (CVE-2017-13156),
攻击者可在不破坏v1签名的情况下向APK前置DEX payload。

APK Signing Block位于ZIP Central Directory之前:
  [contents] [APK Signing Block] [Central Directory] [EOCD]
Block结构:
  - size_of_block (8 bytes LE)
  - ID-value pairs: id (4 bytes LE) + value
  - size_of_block (8 bytes LE, 重复)
  - magic: "APK Sig Block 42" (16 bytes)
"""

import logging
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set


logger = logging.getLogger(__name__)

# APK Signing Block magic
APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
APK_SIG_BLOCK_MAGIC_LEN = 16
APK_SIG_BLOCK_MIN_SIZE = 32  # 8 (size) + 8 (size) + 16 (magic)

# Signing scheme block IDs
SCHEME_V2_BLOCK_ID = 0x7109871A
SCHEME_V3_BLOCK_ID = 0xF05368C0
SCHEME_V31_BLOCK_ID = 0x1B93AD61  # v3.1 (rotation on T+)

# Known block IDs for context
KNOWN_BLOCK_IDS = {
    SCHEME_V2_BLOCK_ID: "v2",
    SCHEME_V3_BLOCK_ID: "v3",
    SCHEME_V31_BLOCK_ID: "v3.1",
    0x42726577: "verity_padding",
    0x6DFF800D: "dependency_info",
    0x504B4453: "stamp_v1",  # source stamp
    0x504B4453 + 1: "stamp_v2",
}


@dataclass
class SignatureSchemeResult:
    """APK签名方案检测结果."""

    has_v1: bool = False
    has_v2: bool = False
    has_v3: bool = False
    has_v31: bool = False
    has_v4: bool = False  # requires external .idsig check

    v1_signers: List[str] = field(default_factory=list)
    signing_block_ids: Set[int] = field(default_factory=set)

    janus_vulnerable: bool = False
    severity: Optional[str] = None
    cve: Optional[str] = None
    details: str = ""

    @property
    def schemes(self) -> List[str]:
        result = []
        if self.has_v1:
            result.append("v1")
        if self.has_v2:
            result.append("v2")
        if self.has_v3:
            result.append("v3")
        if self.has_v31:
            result.append("v3.1")
        if self.has_v4:
            result.append("v4")
        return result


def detect_signature_schemes(apk_path: str) -> SignatureSchemeResult:
    """检测APK使用的签名方案.

    Args:
        apk_path: APK文件路径

    Returns:
        SignatureSchemeResult with detected schemes and Janus assessment
    """
    result = SignatureSchemeResult()
    path = Path(apk_path)

    if not path.exists():
        result.details = f"File not found: {apk_path}"
        return result

    # Step 1: Check v1 (JAR) signatures in META-INF/
    _detect_v1(path, result)

    # Step 2: Find APK Signing Block and check v2/v3
    _detect_v2_v3(path, result)

    # Step 3: Check for external .idsig (v4)
    idsig_path = path.with_suffix(".apk.idsig")
    if idsig_path.exists():
        result.has_v4 = True

    # Step 4: Assess Janus vulnerability
    _assess_janus(result)

    return result


def _detect_v1(apk_path: Path, result: SignatureSchemeResult) -> None:
    """Detect v1 (JAR) signing by checking META-INF/ for .SF and cert files."""
    try:
        with zipfile.ZipFile(str(apk_path), "r") as zf:
            meta_inf = [n for n in zf.namelist() if n.upper().startswith("META-INF/")]
            sf_files = [n for n in meta_inf if n.upper().endswith(".SF")]
            cert_files = [n for n in meta_inf if n.upper().endswith((".RSA", ".DSA", ".EC"))]
            if sf_files and cert_files:
                result.has_v1 = True
                result.v1_signers = [Path(f).stem for f in cert_files]
    except (zipfile.BadZipFile, OSError) as e:
        logger.warning("Failed to read APK as zip: %s", e)


def _detect_v2_v3(apk_path: Path, result: SignatureSchemeResult) -> None:
    """Detect v2/v3 signing by locating the APK Signing Block.

    The block sits just before the Central Directory:
      [ZIP entries] [Signing Block] [Central Dir] [EOCD]

    We locate EOCD -> get CD offset -> read backwards for the signing block magic.
    """
    try:
        with open(apk_path, "rb") as f:
            # Find EOCD (End of Central Directory)
            # EOCD signature: 0x06054b50, minimum 22 bytes, max comment 65535
            file_size = f.seek(0, 2)
            if file_size < 22:
                return

            search_start = max(0, file_size - 65557)  # 22 + 65535
            search_len = file_size - search_start
            f.seek(search_start)
            data = f.read(search_len)

            # Search backwards for EOCD signature
            eocd_sig = b"\x50\x4b\x05\x06"
            eocd_offset_in_data = data.rfind(eocd_sig)
            if eocd_offset_in_data == -1:
                return

            # Parse EOCD to get Central Directory offset
            eocd_pos = search_start + eocd_offset_in_data
            f.seek(eocd_pos + 16)  # offset to "CD offset" field
            cd_offset = struct.unpack("<I", f.read(4))[0]

            if cd_offset < APK_SIG_BLOCK_MIN_SIZE or cd_offset >= file_size:
                return

            # APK Signing Block magic is the last 16 bytes before CD
            magic_offset = cd_offset - APK_SIG_BLOCK_MAGIC_LEN
            if magic_offset < 0:
                return

            f.seek(magic_offset)
            magic = f.read(APK_SIG_BLOCK_MAGIC_LEN)
            if magic != APK_SIG_BLOCK_MAGIC:
                return

            # Read block size (8 bytes before magic)
            size_offset = magic_offset - 8
            if size_offset < 0:
                return
            f.seek(size_offset)
            block_size = struct.unpack("<Q", f.read(8))[0]

            # Block starts at: cd_offset - block_size - 8 (leading size field)
            block_start = cd_offset - block_size - 8
            if block_start < 0 or block_start >= cd_offset:
                return

            # Read the ID-value pairs
            # Skip the leading 8-byte size, pairs start at block_start + 8
            pairs_start = block_start + 8
            pairs_end = size_offset  # ends before trailing size

            f.seek(pairs_start)
            pairs_data = f.read(pairs_end - pairs_start)

            _parse_signing_block_pairs(pairs_data, result)

    except OSError as e:
        logger.warning("Failed to read APK signing block: %s", e)


def _parse_signing_block_pairs(data: bytes, result: SignatureSchemeResult) -> None:
    """Parse ID-value pairs from the APK Signing Block."""
    offset = 0
    while offset + 12 <= len(data):  # 8 (pair_size) + 4 (id) minimum
        pair_size = struct.unpack_from("<Q", data, offset)[0]
        offset += 8

        if pair_size < 4 or offset + pair_size > len(data):
            break

        block_id = struct.unpack_from("<I", data, offset)[0]
        result.signing_block_ids.add(block_id)

        if block_id == SCHEME_V2_BLOCK_ID:
            result.has_v2 = True
        elif block_id == SCHEME_V3_BLOCK_ID:
            result.has_v3 = True
        elif block_id == SCHEME_V31_BLOCK_ID:
            result.has_v31 = True

        offset += pair_size


def _assess_janus(result: SignatureSchemeResult) -> None:
    """Assess Janus vulnerability (CVE-2017-13156).

    APKs signed only with v1 are vulnerable: an attacker can prepend
    a DEX file to the APK. The ZIP parser reads from the end (ignoring
    the DEX prefix), while ART treats it as a valid DEX. The v1 signature
    only covers ZIP entries, not the file prefix.

    v2+ signatures cover the entire file content, preventing this attack.
    """
    if result.has_v1 and not result.has_v2 and not result.has_v3:
        result.janus_vulnerable = True
        result.severity = "MEDIUM"
        result.cve = "CVE-2017-13156"
        result.details = (
            "APK uses v1 (JAR) signing only. Vulnerable to Janus attack "
            "(CVE-2017-13156): attacker can prepend a DEX payload without "
            "invalidating the v1 signature. Upgrade to v2+ signing."
        )
    elif not result.has_v1 and not result.has_v2 and not result.has_v3:
        result.details = "No signing scheme detected."
    else:
        schemes = ", ".join(result.schemes)
        result.details = f"APK uses signing scheme(s): {schemes}. Not vulnerable to Janus."
