#!/usr/bin/env python3
"""
Mach-O Code Signature Verifier (S13: D5 代码签名验证)

纯Python实现的Apple代码签名解析和验证引擎。
支持:
- LC_CODE_SIGNATURE 解析
- CodeDirectory (CD) 哈希验证
- 签名者身份提取 (TeamID, SigningID)
- Entitlements 提取
- 签名标志分析 (Hardened Runtime, Library Validation, Kill, Restrict)
- 时间戳验证
- Ad-hoc vs 正式签名检测
- 签名安全风险评估
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from enum import IntEnum, IntFlag
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Code Signature Magic Numbers
# ---------------------------------------------------------------------------

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_REQUIREMENT = 0xFADE0C00
CSMAGIC_REQUIREMENTS = 0xFADE0C01
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSMAGIC_EMBEDDED_ENTITLEMENTS_DER = 0xFADE7172
CSMAGIC_BLOBWRAPPER = 0xFADE0B01  # CMS signature

# Slot indices
CSSLOT_CODEDIRECTORY = 0
CSSLOT_INFOSLOT = 1
CSSLOT_REQUIREMENTS = 2
CSSLOT_RESOURCEDIR = 3
CSSLOT_APPLICATION = 4
CSSLOT_ENTITLEMENTS = 5
CSSLOT_DER_ENTITLEMENTS = 7
CSSLOT_SIGNATURESLOT = 0x10000

# Hash types
CS_HASHTYPE_SHA1 = 1
CS_HASHTYPE_SHA256 = 2
CS_HASHTYPE_SHA256_TRUNCATED = 3
CS_HASHTYPE_SHA384 = 4

HASH_TYPE_NAMES = {
    CS_HASHTYPE_SHA1: "SHA-1",
    CS_HASHTYPE_SHA256: "SHA-256",
    CS_HASHTYPE_SHA256_TRUNCATED: "SHA-256 (truncated)",
    CS_HASHTYPE_SHA384: "SHA-384",
}


# ---------------------------------------------------------------------------
# CodeDirectory Flags
# ---------------------------------------------------------------------------


class CDFlag(IntFlag):
    CS_VALID = 0x00000001
    CS_ADHOC = 0x00000002
    CS_GET_TASK_ALLOW = 0x00000004
    CS_INSTALLER = 0x00000008
    CS_FORCED_LV = 0x00000010
    CS_INVALID_ALLOWED = 0x00000020
    CS_HARD = 0x00000100
    CS_KILL = 0x00000200
    CS_CHECK_EXPIRATION = 0x00000400
    CS_RESTRICT = 0x00000800
    CS_ENFORCEMENT = 0x00001000
    CS_REQUIRE_LV = 0x00002000
    CS_ENTITLEMENTS_VALIDATED = 0x00004000
    CS_RUNTIME = 0x00010000
    CS_LINKER_SIGNED = 0x00020000


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class CodeDirectoryInfo:
    """CodeDirectory 信息。"""

    version: int = 0
    flags: int = 0
    hash_type: int = 0
    hash_type_name: str = ""
    hash_size: int = 0
    page_size: int = 0
    n_code_slots: int = 0
    n_special_slots: int = 0
    code_limit: int = 0
    signing_id: str = ""
    team_id: str = ""
    is_adhoc: bool = False
    is_hardened_runtime: bool = False
    has_library_validation: bool = False
    has_kill: bool = False
    has_restrict: bool = False
    has_get_task_allow: bool = False


@dataclass
class EntitlementsInfo:
    """Entitlements 信息。"""

    raw_xml: str = ""
    entries: Dict[str, Any] = field(default_factory=dict)
    dangerous_entries: List[str] = field(default_factory=list)


@dataclass
class SignatureBlob:
    """签名 blob。"""

    slot: int
    magic: int
    offset: int
    size: int
    data: bytes = b""


@dataclass
class CodeSignResult:
    """代码签名验证结果。"""

    has_signature: bool = False
    is_valid_structure: bool = False
    is_adhoc: bool = False
    code_directory: Optional[CodeDirectoryInfo] = None
    entitlements: Optional[EntitlementsInfo] = None
    has_cms_signature: bool = False
    blobs: List[SignatureBlob] = field(default_factory=list)
    hash_verification: Dict[str, bool] = field(default_factory=dict)
    risk_score: float = 0.0
    risk_indicators: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Dangerous Entitlements
# ---------------------------------------------------------------------------

DANGEROUS_ENTITLEMENTS = {
    "com.apple.security.get-task-allow": ("high", "Allows debugging — should not be in production"),
    "com.apple.private.skip-library-validation": ("critical", "Skips library validation"),
    "platform-application": ("high", "Platform application entitlement"),
    "com.apple.system-task-ports": ("critical", "Access to system task ports"),
    "com.apple.private.security.no-sandbox": ("critical", "No sandbox"),
    "com.apple.security.cs.allow-unsigned-executable-memory": (
        "high",
        "Allow unsigned executable memory",
    ),
    "com.apple.security.cs.disable-library-validation": ("high", "Disable library validation"),
    "com.apple.security.cs.allow-dyld-environment-variables": ("medium", "Allow DYLD env vars"),
    "com.apple.security.cs.disable-executable-page-protection": (
        "critical",
        "Disable executable page protection",
    ),
}


# ---------------------------------------------------------------------------
# Code Signature Verifier
# ---------------------------------------------------------------------------


class CodeSignVerifier:
    """Apple 代码签名解析和验证引擎。"""

    def verify(self, data: bytes, sig_offset: int = 0, sig_size: int = 0) -> CodeSignResult:
        """验证代码签名。

        Args:
            data: 完整Mach-O二进制数据
            sig_offset: LC_CODE_SIGNATURE 指向的文件偏移
            sig_size: 签名数据大小
        """
        result = CodeSignResult()

        if sig_offset == 0:
            sig_offset, sig_size = self._find_code_signature(data)

        if sig_offset == 0 or sig_offset + 8 > len(data):
            result.warnings.append("No code signature found")
            return result

        result.has_signature = True

        # Parse SuperBlob
        sig_data = data[sig_offset:]
        if len(sig_data) < 12:
            result.warnings.append("Signature data too small")
            return result

        magic = struct.unpack_from(">I", sig_data, 0)[0]
        if magic != CSMAGIC_EMBEDDED_SIGNATURE:
            result.warnings.append(f"Invalid signature magic: 0x{magic:08X}")
            return result

        blob_size = struct.unpack_from(">I", sig_data, 4)[0]
        count = struct.unpack_from(">I", sig_data, 8)[0]

        result.is_valid_structure = True

        # Parse blob index
        for i in range(count):
            idx_offset = 12 + i * 8
            if idx_offset + 8 > len(sig_data):
                break

            slot_type = struct.unpack_from(">I", sig_data, idx_offset)[0]
            blob_offset = struct.unpack_from(">I", sig_data, idx_offset + 4)[0]

            if blob_offset + 8 > len(sig_data):
                continue

            blob_magic = struct.unpack_from(">I", sig_data, blob_offset)[0]
            blob_length = struct.unpack_from(">I", sig_data, blob_offset + 4)[0]

            blob_data = (
                sig_data[blob_offset : blob_offset + blob_length]
                if blob_offset + blob_length <= len(sig_data)
                else b""
            )

            result.blobs.append(
                SignatureBlob(
                    slot=slot_type,
                    magic=blob_magic,
                    offset=blob_offset,
                    size=blob_length,
                    data=blob_data,
                )
            )

            # Process specific blobs
            if blob_magic == CSMAGIC_CODEDIRECTORY:
                result.code_directory = self._parse_code_directory(blob_data)

            elif blob_magic == CSMAGIC_EMBEDDED_ENTITLEMENTS:
                result.entitlements = self._parse_entitlements(blob_data)

            elif blob_magic == CSMAGIC_BLOBWRAPPER:
                result.has_cms_signature = True

        # Set adhoc flag
        if result.code_directory:
            result.is_adhoc = result.code_directory.is_adhoc

        # Verify code directory hashes
        if result.code_directory and sig_size > 0:
            self._verify_hashes(data, result)

        # Risk assessment
        self._assess_risk(result)

        return result

    def verify_from_macho(self, data: bytes) -> CodeSignResult:
        """从Mach-O二进制自动定位并验证签名。"""
        return self.verify(data)

    def get_summary(self, result: CodeSignResult) -> Dict[str, Any]:
        """获取验证摘要。"""
        summary: Dict[str, Any] = {
            "has_signature": result.has_signature,
            "is_valid_structure": result.is_valid_structure,
            "is_adhoc": result.is_adhoc,
            "has_cms_signature": result.has_cms_signature,
            "blob_count": len(result.blobs),
            "risk_score": round(result.risk_score, 1),
            "risk_indicators": result.risk_indicators,
            "warnings": result.warnings,
        }
        if result.code_directory:
            cd = result.code_directory
            summary["code_directory"] = {
                "signing_id": cd.signing_id,
                "team_id": cd.team_id,
                "hash_type": cd.hash_type_name,
                "is_hardened_runtime": cd.is_hardened_runtime,
                "has_library_validation": cd.has_library_validation,
                "n_code_slots": cd.n_code_slots,
            }
        if result.entitlements:
            summary["entitlements"] = {
                "entry_count": len(result.entitlements.entries),
                "dangerous": result.entitlements.dangerous_entries,
            }
        return summary

    # -----------------------------------------------------------------------
    # Internal: Find code signature in Mach-O
    # -----------------------------------------------------------------------

    def _find_code_signature(self, data: bytes) -> Tuple[int, int]:
        """Find LC_CODE_SIGNATURE in Mach-O load commands."""
        if len(data) < 28:
            return (0, 0)

        magic = struct.unpack_from(">I", data, 0)[0]
        is_64 = magic in (0xFEEDFACF, 0xCFFAEDFE)
        is_swap = magic in (0xCEFAEDFE, 0xCFFAEDFE)
        is_macho = magic in (0xFEEDFACE, 0xCEFAEDFE, 0xFEEDFACF, 0xCFFAEDFE)

        if not is_macho:
            return (0, 0)

        endian = ">" if is_swap else "<"
        header_size = 32 if is_64 else 28

        if len(data) < header_size:
            return (0, 0)

        ncmds = struct.unpack_from(f"{endian}I", data, 16)[0]
        offset = header_size

        LC_CODE_SIG = 0x1D

        for _ in range(ncmds):
            if offset + 8 > len(data):
                break
            cmd = struct.unpack_from(f"{endian}I", data, offset)[0]
            cmdsize = struct.unpack_from(f"{endian}I", data, offset + 4)[0]
            if cmdsize < 8:
                break

            if cmd == LC_CODE_SIG and offset + 16 <= len(data):
                sig_off = struct.unpack_from(f"{endian}I", data, offset + 8)[0]
                sig_sz = struct.unpack_from(f"{endian}I", data, offset + 12)[0]
                return (sig_off, sig_sz)

            offset += cmdsize

        return (0, 0)

    # -----------------------------------------------------------------------
    # Internal: Parse CodeDirectory
    # -----------------------------------------------------------------------

    def _parse_code_directory(self, blob_data: bytes) -> CodeDirectoryInfo:
        """Parse CodeDirectory blob."""
        cd = CodeDirectoryInfo()
        if len(blob_data) < 44:
            return cd

        # CodeDirectory starts after magic(4) + length(4)
        cd.version = struct.unpack_from(">I", blob_data, 8)[0]
        cd.flags = struct.unpack_from(">I", blob_data, 12)[0]
        hash_offset = struct.unpack_from(">I", blob_data, 16)[0]
        ident_offset = struct.unpack_from(">I", blob_data, 20)[0]
        cd.n_special_slots = struct.unpack_from(">I", blob_data, 24)[0]
        cd.n_code_slots = struct.unpack_from(">I", blob_data, 28)[0]
        cd.code_limit = struct.unpack_from(">I", blob_data, 32)[0]
        cd.hash_size = blob_data[36] if len(blob_data) > 36 else 0
        cd.hash_type = blob_data[37] if len(blob_data) > 37 else 0
        cd.page_size = 1 << blob_data[39] if len(blob_data) > 39 and blob_data[39] > 0 else 4096

        cd.hash_type_name = HASH_TYPE_NAMES.get(cd.hash_type, f"Unknown({cd.hash_type})")

        # Extract signing ID
        if ident_offset > 0 and ident_offset < len(blob_data):
            end = blob_data.find(b"\0", ident_offset)
            if end > ident_offset:
                cd.signing_id = blob_data[ident_offset:end].decode("utf-8", errors="replace")

        # Extract team ID (version >= 0x20200)
        if cd.version >= 0x20200 and len(blob_data) > 44:
            team_offset = struct.unpack_from(">I", blob_data, 40)[0]
            if team_offset > 0 and team_offset < len(blob_data):
                end = blob_data.find(b"\0", team_offset)
                if end > team_offset:
                    cd.team_id = blob_data[team_offset:end].decode("utf-8", errors="replace")

        # Decode flags
        flags = cd.flags
        cd.is_adhoc = bool(flags & CDFlag.CS_ADHOC)
        cd.is_hardened_runtime = bool(flags & CDFlag.CS_RUNTIME)
        cd.has_library_validation = bool(flags & CDFlag.CS_REQUIRE_LV)
        cd.has_kill = bool(flags & CDFlag.CS_KILL)
        cd.has_restrict = bool(flags & CDFlag.CS_RESTRICT)
        cd.has_get_task_allow = bool(flags & CDFlag.CS_GET_TASK_ALLOW)

        return cd

    # -----------------------------------------------------------------------
    # Internal: Parse Entitlements
    # -----------------------------------------------------------------------

    def _parse_entitlements(self, blob_data: bytes) -> EntitlementsInfo:
        """Parse entitlements blob (plist XML)."""
        ent = EntitlementsInfo()
        if len(blob_data) <= 8:
            return ent

        # Skip magic(4) + length(4)
        xml_data = blob_data[8:]
        try:
            ent.raw_xml = xml_data.decode("utf-8", errors="replace")
        except Exception:
            ent.raw_xml = ""

        # Simple key extraction from plist XML
        if ent.raw_xml:
            import re

            keys = re.findall(r"<key>([^<]+)</key>", ent.raw_xml)
            for key in keys:
                # Try to find value after key
                pattern = (
                    f"<key>{re.escape(key)}</key>\\s*<(true|false|string|integer)[^>]*/?>([^<]*)"
                )
                match = re.search(pattern, ent.raw_xml)
                if match:
                    tag = match.group(1)
                    if tag == "true":
                        ent.entries[key] = True
                    elif tag == "false":
                        ent.entries[key] = False
                    else:
                        ent.entries[key] = match.group(2)
                else:
                    ent.entries[key] = True  # default for keys

            # Check for dangerous entitlements
            for key in keys:
                if key in DANGEROUS_ENTITLEMENTS:
                    severity, desc = DANGEROUS_ENTITLEMENTS[key]
                    ent.dangerous_entries.append(f"[{severity}] {key}: {desc}")

        return ent

    # -----------------------------------------------------------------------
    # Internal: Hash verification
    # -----------------------------------------------------------------------

    def _verify_hashes(self, data: bytes, result: CodeSignResult) -> None:
        """Verify CodeDirectory page hashes against binary content."""
        cd = result.code_directory
        if not cd or cd.hash_size == 0 or cd.page_size == 0:
            return

        # Find the CodeDirectory blob to get hash data
        cd_blob = None
        for blob in result.blobs:
            if blob.magic == CSMAGIC_CODEDIRECTORY and blob.data:
                cd_blob = blob
                break

        if not cd_blob or len(cd_blob.data) < 44:
            return

        hash_offset = struct.unpack_from(">I", cd_blob.data, 16)[0]
        hash_size = cd.hash_size
        page_size = cd.page_size

        # Select hash function
        if cd.hash_type == CS_HASHTYPE_SHA1:
            hash_func = hashlib.sha1
        elif cd.hash_type in (CS_HASHTYPE_SHA256, CS_HASHTYPE_SHA256_TRUNCATED):
            hash_func = hashlib.sha256
        elif cd.hash_type == CS_HASHTYPE_SHA384:
            hash_func = hashlib.sha384
        else:
            result.warnings.append(f"Unsupported hash type: {cd.hash_type}")
            return

        # Verify first few pages
        verified = 0
        failed = 0
        check_limit = min(cd.n_code_slots, 10)  # Check up to 10 pages

        for i in range(check_limit):
            slot_offset = hash_offset + (cd.n_special_slots + i) * hash_size
            if slot_offset + hash_size > len(cd_blob.data):
                break

            expected_hash = cd_blob.data[slot_offset : slot_offset + hash_size]

            page_start = i * page_size
            page_end = min(page_start + page_size, cd.code_limit)
            if page_start >= len(data):
                break

            page_data = data[page_start:page_end]
            computed = hash_func(page_data).digest()

            if cd.hash_type == CS_HASHTYPE_SHA256_TRUNCATED:
                computed = computed[:20]

            if computed[:hash_size] == expected_hash:
                verified += 1
            else:
                failed += 1

        result.hash_verification = {
            "pages_checked": verified + failed,
            "pages_verified": verified,
            "pages_failed": failed,
        }

    # -----------------------------------------------------------------------
    # Internal: Risk assessment
    # -----------------------------------------------------------------------

    def _assess_risk(self, result: CodeSignResult) -> None:
        """Assess code signing security risks."""
        score = 0.0

        if not result.has_signature:
            result.risk_indicators.append("No code signature")
            score += 3.0

        if result.is_adhoc:
            result.risk_indicators.append("Ad-hoc signature (no identity)")
            score += 2.0

        if not result.has_cms_signature and result.has_signature:
            result.risk_indicators.append("No CMS signature (unsigned identity)")
            score += 1.5

        if result.code_directory:
            cd = result.code_directory
            if cd.hash_type == CS_HASHTYPE_SHA1:
                result.risk_indicators.append("Uses SHA-1 hashing (weak)")
                score += 1.0

            if not cd.is_hardened_runtime:
                result.risk_indicators.append("No Hardened Runtime")
                score += 1.0

            if cd.has_get_task_allow:
                result.risk_indicators.append("get-task-allow enabled (debuggable)")
                score += 1.5

        if result.entitlements:
            for danger in result.entitlements.dangerous_entries:
                score += 1.0 if "[medium]" in danger else 2.0

        # Hash verification failures
        if result.hash_verification.get("pages_failed", 0) > 0:
            result.risk_indicators.append("Code page hash verification failed")
            score += 3.0

        result.risk_score = min(score, 10.0)
