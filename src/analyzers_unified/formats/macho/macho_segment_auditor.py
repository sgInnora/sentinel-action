#!/usr/bin/env python3
"""
Mach-O Segment Permission Auditor (S12: D2 Mach-O段权限审计)

纯Python实现的Mach-O段权限安全审计引擎。
支持:
- W^X (Write XOR Execute) 违规检测
- __PAGEZERO 存在性验证
- 代码签名段检查 (LC_CODE_SIGNATURE)
- PIE (Position Independent Executable) 检测
- Stack 不可执行检测
- 运行时保护标志 (MH_ALLOW_STACK_EXECUTION, MH_NO_HEAP_EXECUTION)
- 段权限策略合规评估
- Hardened Runtime 检测
- RESTRICT 段检测
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Mach-O Constants
# ---------------------------------------------------------------------------

# Magic
MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE

# FAT / universal binary magic (fat headers are always stored big-endian)
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF

# CPU Types
CPU_TYPE_X86 = 7
CPU_TYPE_X86_64 = CPU_TYPE_X86 | 0x01000000
CPU_TYPE_ARM = 12
CPU_TYPE_ARM64 = CPU_TYPE_ARM | 0x01000000

CPU_TYPE_NAMES = {
    CPU_TYPE_X86: "x86",
    CPU_TYPE_X86_64: "x86_64",
    CPU_TYPE_ARM: "arm",
    CPU_TYPE_ARM64: "arm64",
}

# File types
MH_EXECUTE = 2
MH_DYLIB = 6
MH_BUNDLE = 8

# Flags
MH_PIE = 0x200000
MH_ALLOW_STACK_EXECUTION = 0x20000
MH_NO_HEAP_EXECUTION = 0x01000000
MH_HAS_TLV_DESCRIPTORS = 0x800000

# Load commands
LC_SEGMENT = 0x1
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_RPATH = 0x8000001C
LC_LOAD_DYLIB = 0xC

# Segment protection
VM_PROT_READ = 0x01
VM_PROT_WRITE = 0x02
VM_PROT_EXECUTE = 0x04


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class SecurityLevel(Enum):
    SECURE = "secure"
    MODERATE = "moderate"
    WEAK = "weak"
    INSECURE = "insecure"


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class SegmentInfo:
    """段信息。"""

    name: str
    vmaddr: int = 0
    vmsize: int = 0
    fileoff: int = 0
    filesize: int = 0
    maxprot: int = 0
    initprot: int = 0
    nsects: int = 0
    flags: int = 0


@dataclass
class WxViolation:
    """W^X 违规。"""

    segment_name: str
    permissions: str  # e.g. "rwx"
    description: str


@dataclass
class SecurityFeature:
    """安全特性。"""

    name: str
    present: bool
    description: str
    weight: float = 1.0


@dataclass
class MachOAuditResult:
    """审计结果。"""

    arch: str = "unknown"
    is_64bit: bool = False
    file_type: int = 0
    flags: int = 0
    segments: List[SegmentInfo] = field(default_factory=list)
    wx_violations: List[WxViolation] = field(default_factory=list)
    security_features: List[SecurityFeature] = field(default_factory=list)
    has_pagezero: bool = False
    has_pie: bool = False
    has_code_signature: bool = False
    has_hardened_runtime: bool = False
    has_restrict: bool = False
    has_encryption: bool = False
    allows_stack_execution: bool = False
    no_heap_execution: bool = False
    rpath_entries: List[str] = field(default_factory=list)
    dylib_entries: List[str] = field(default_factory=list)
    security_score: float = 0.0
    security_level: SecurityLevel = SecurityLevel.INSECURE
    warnings: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Mach-O Segment Auditor
# ---------------------------------------------------------------------------


class MachOSegmentAuditor:
    """Mach-O段权限安全审计引擎。"""

    def __init__(self) -> None:
        self._data: bytes = b""
        self._is_64bit: bool = False
        self._is_swap: bool = False  # need byte-swapping

    def _select_fat_slice(self, data: bytes, is_64: bool) -> Optional[bytes]:
        """从 FAT/universal 二进制选出最佳 thin slice (优先 arm64)。

        FAT header 与 fat_arch 表恒为 big-endian。arm64 slice 优先, 否则取首个
        offset/size 合法的 slice。
        """
        try:
            nfat = struct.unpack_from(">I", data, 4)[0]
            entries = []
            offset = 8
            for _ in range(min(nfat, 64)):  # cap: 防畸形 nfat
                if is_64:
                    if offset + 32 > len(data):
                        break
                    cputype, _sub, soff, ssize = struct.unpack_from(">iiQQ", data, offset)
                    offset += 32
                else:
                    if offset + 20 > len(data):
                        break
                    cputype, _sub, soff, ssize = struct.unpack_from(">iiII", data, offset)
                    offset += 20
                if 0 < ssize and 0 <= soff and soff + ssize <= len(data):
                    entries.append((cputype, soff, ssize))
            if not entries:
                return None
            # arm64 优先, 否则保持原顺序取首个
            entries.sort(key=lambda e: 0 if e[0] == CPU_TYPE_ARM64 else 1)
            _, soff, ssize = entries[0]
            return data[soff : soff + ssize]
        except Exception:
            return None

    def audit(self, data: bytes) -> MachOAuditResult:
        """审计Mach-O二进制数据。"""
        self._data = data
        result = MachOAuditResult()

        if len(data) < 28:
            result.warnings.append("Data too small for Mach-O header")
            return result

        # FAT / universal binary: pick the best thin slice (prefer arm64) and
        # audit it. Without this, a FAT main executable parses as "not Mach-O"
        # and every hardening flag (has_pie, ...) defaults to False — a false
        # positive for callers that flag missing PIE.
        fat_magic = struct.unpack_from(">I", data, 0)[0]
        if fat_magic in (FAT_MAGIC, FAT_MAGIC_64):
            slice_data = self._select_fat_slice(data, fat_magic == FAT_MAGIC_64)
            if slice_data is not None:
                return self.audit(slice_data)
            result.warnings.append("FAT binary with no usable slice")
            return result

        # Read magic little-endian: a native LE Mach-O (0xFEEDFAC*) then reads as
        # MH_MAGIC*, and a byte-swapped (BE) file reads as MH_CIGAM* → is_swap set
        # correctly. Reading big-endian here inverted the swap flag for every LE
        # binary (all modern arm64/x86_64), corrupting cpu_type/flags/has_pie.
        magic = struct.unpack_from("<I", data, 0)[0]
        if magic in (MH_MAGIC, MH_CIGAM):
            self._is_64bit = False
            self._is_swap = magic == MH_CIGAM
        elif magic in (MH_MAGIC_64, MH_CIGAM_64):
            self._is_64bit = True
            self._is_swap = magic == MH_CIGAM_64
        else:
            result.warnings.append("Not a valid Mach-O file")
            return result

        result.is_64bit = self._is_64bit
        endian = ">" if self._is_swap else "<"

        # Parse Mach-O header
        if self._is_64bit:
            if len(data) < 32:
                result.warnings.append("Truncated Mach-O 64 header")
                return result
            cpu_type = struct.unpack_from(f"{endian}i", data, 4)[0]
            file_type = struct.unpack_from(f"{endian}I", data, 12)[0]
            ncmds = struct.unpack_from(f"{endian}I", data, 16)[0]
            flags = struct.unpack_from(f"{endian}I", data, 24)[0]
            cmd_offset = 32
        else:
            cpu_type = struct.unpack_from(f"{endian}i", data, 4)[0]
            file_type = struct.unpack_from(f"{endian}I", data, 12)[0]
            ncmds = struct.unpack_from(f"{endian}I", data, 16)[0]
            flags = struct.unpack_from(f"{endian}I", data, 24)[0]
            cmd_offset = 28

        result.arch = CPU_TYPE_NAMES.get(cpu_type & 0xFFFFFFFF, f"cpu_{cpu_type}")
        result.file_type = file_type
        result.flags = flags

        # Check flags
        result.has_pie = bool(flags & MH_PIE)
        result.allows_stack_execution = bool(flags & MH_ALLOW_STACK_EXECUTION)
        result.no_heap_execution = bool(flags & MH_NO_HEAP_EXECUTION)

        # Parse load commands
        offset = cmd_offset
        for _ in range(ncmds):
            if offset + 8 > len(data):
                break

            cmd = struct.unpack_from(f"{endian}I", data, offset)[0]
            cmdsize = struct.unpack_from(f"{endian}I", data, offset + 4)[0]

            if cmdsize < 8:
                break

            if cmd in (LC_SEGMENT, LC_SEGMENT_64):
                seg = self._parse_segment(data, offset, endian)
                if seg:
                    result.segments.append(seg)
                    if seg.name == "__PAGEZERO":
                        result.has_pagezero = True
                    if seg.name == "__RESTRICT":
                        result.has_restrict = True

            elif cmd == LC_CODE_SIGNATURE:
                result.has_code_signature = True

            elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
                # Check if encryption is active
                if cmd == LC_ENCRYPTION_INFO_64 and offset + 24 <= len(data):
                    crypt_id = struct.unpack_from(f"{endian}I", data, offset + 20)[0]
                    result.has_encryption = crypt_id != 0
                elif cmd == LC_ENCRYPTION_INFO and offset + 20 <= len(data):
                    crypt_id = struct.unpack_from(f"{endian}I", data, offset + 16)[0]
                    result.has_encryption = crypt_id != 0

            elif cmd == LC_RPATH:
                if offset + 12 <= len(data):
                    path_offset_val = struct.unpack_from(f"{endian}I", data, offset + 8)[0]
                    path_start = offset + path_offset_val
                    if path_start < offset + cmdsize:
                        path_end = data.find(b"\0", path_start, offset + cmdsize)
                        if path_end < 0:
                            path_end = offset + cmdsize
                        rpath = data[path_start:path_end].decode("utf-8", errors="replace")
                        result.rpath_entries.append(rpath)

            elif cmd == LC_LOAD_DYLIB:
                if offset + 12 <= len(data):
                    name_offset_val = struct.unpack_from(f"{endian}I", data, offset + 8)[0]
                    name_start = offset + name_offset_val
                    if name_start < offset + cmdsize:
                        name_end = data.find(b"\0", name_start, offset + cmdsize)
                        if name_end < 0:
                            name_end = offset + cmdsize
                        dylib = data[name_start:name_end].decode("utf-8", errors="replace")
                        result.dylib_entries.append(dylib)

            offset += cmdsize

        # Check for W^X violations
        self._check_wx_violations(result)

        # Assess security
        self._assess_security(result)

        return result

    def audit_file(self, path: str) -> MachOAuditResult:
        """从文件路径审计。"""
        with open(path, "rb") as f:
            return self.audit(f.read())

    def get_summary(self, result: MachOAuditResult) -> Dict[str, Any]:
        """获取审计摘要。"""
        return {
            "arch": result.arch,
            "is_64bit": result.is_64bit,
            "segments": [
                {
                    "name": s.name,
                    "permissions": self._prot_str(s.initprot),
                    "vmsize": s.vmsize,
                }
                for s in result.segments
            ],
            "wx_violations": len(result.wx_violations),
            "has_pagezero": result.has_pagezero,
            "has_pie": result.has_pie,
            "has_code_signature": result.has_code_signature,
            "has_encryption": result.has_encryption,
            "allows_stack_execution": result.allows_stack_execution,
            "no_heap_execution": result.no_heap_execution,
            "rpath_count": len(result.rpath_entries),
            "security_score": round(result.security_score, 1),
            "security_level": result.security_level.value,
            "warnings": result.warnings,
        }

    # -----------------------------------------------------------------------
    # Internal: Segment parsing
    # -----------------------------------------------------------------------

    def _parse_segment(self, data: bytes, offset: int, endian: str) -> Optional[SegmentInfo]:
        """Parse LC_SEGMENT or LC_SEGMENT_64."""
        if self._is_64bit:
            if offset + 72 > len(data):
                return None
            name_bytes = data[offset + 8 : offset + 24]
            vmaddr = struct.unpack_from(f"{endian}Q", data, offset + 24)[0]
            vmsize = struct.unpack_from(f"{endian}Q", data, offset + 32)[0]
            fileoff = struct.unpack_from(f"{endian}Q", data, offset + 40)[0]
            filesize = struct.unpack_from(f"{endian}Q", data, offset + 48)[0]
            maxprot = struct.unpack_from(f"{endian}I", data, offset + 56)[0]
            initprot = struct.unpack_from(f"{endian}I", data, offset + 60)[0]
            nsects = struct.unpack_from(f"{endian}I", data, offset + 64)[0]
            seg_flags = struct.unpack_from(f"{endian}I", data, offset + 68)[0]
        else:
            if offset + 56 > len(data):
                return None
            name_bytes = data[offset + 8 : offset + 24]
            vmaddr = struct.unpack_from(f"{endian}I", data, offset + 24)[0]
            vmsize = struct.unpack_from(f"{endian}I", data, offset + 28)[0]
            fileoff = struct.unpack_from(f"{endian}I", data, offset + 32)[0]
            filesize = struct.unpack_from(f"{endian}I", data, offset + 36)[0]
            maxprot = struct.unpack_from(f"{endian}I", data, offset + 40)[0]
            initprot = struct.unpack_from(f"{endian}I", data, offset + 44)[0]
            nsects = struct.unpack_from(f"{endian}I", data, offset + 48)[0]
            seg_flags = struct.unpack_from(f"{endian}I", data, offset + 52)[0]

        name = name_bytes.rstrip(b"\0").decode("ascii", errors="replace")

        return SegmentInfo(
            name=name,
            vmaddr=vmaddr,
            vmsize=vmsize,
            fileoff=fileoff,
            filesize=filesize,
            maxprot=maxprot,
            initprot=initprot,
            nsects=nsects,
            flags=seg_flags,
        )

    # -----------------------------------------------------------------------
    # Internal: W^X check
    # -----------------------------------------------------------------------

    def _check_wx_violations(self, result: MachOAuditResult) -> None:
        """Check segments for W^X violations."""
        for seg in result.segments:
            if seg.name == "__PAGEZERO":
                continue

            init_wx = (seg.initprot & VM_PROT_WRITE) and (seg.initprot & VM_PROT_EXECUTE)
            max_wx = (seg.maxprot & VM_PROT_WRITE) and (seg.maxprot & VM_PROT_EXECUTE)

            if init_wx:
                result.wx_violations.append(
                    WxViolation(
                        segment_name=seg.name,
                        permissions=self._prot_str(seg.initprot),
                        description=f"Segment {seg.name} has both write and execute (initprot)",
                    )
                )
            elif max_wx:
                result.wx_violations.append(
                    WxViolation(
                        segment_name=seg.name,
                        permissions=self._prot_str(seg.maxprot),
                        description=f"Segment {seg.name} allows W+X via maxprot",
                    )
                )

    # -----------------------------------------------------------------------
    # Internal: Security assessment
    # -----------------------------------------------------------------------

    def _assess_security(self, result: MachOAuditResult) -> None:
        """Assess overall security posture."""
        features = []

        # PIE
        features.append(
            SecurityFeature(
                name="PIE",
                present=result.has_pie,
                description="Position Independent Executable",
                weight=2.0,
            )
        )

        # __PAGEZERO
        features.append(
            SecurityFeature(
                name="PAGEZERO",
                present=result.has_pagezero,
                description="NULL pointer dereference protection",
                weight=1.5,
            )
        )

        # Code Signature
        features.append(
            SecurityFeature(
                name="Code Signature",
                present=result.has_code_signature,
                description="Code signing present",
                weight=2.0,
            )
        )

        # W^X compliance
        wx_compliant = len(result.wx_violations) == 0
        features.append(
            SecurityFeature(
                name="W^X Policy",
                present=wx_compliant,
                description="Write XOR Execute compliance",
                weight=2.0,
            )
        )

        # Stack execution
        no_stack_exec = not result.allows_stack_execution
        features.append(
            SecurityFeature(
                name="Stack NX",
                present=no_stack_exec,
                description="Non-executable stack",
                weight=1.5,
            )
        )

        # Heap NX
        features.append(
            SecurityFeature(
                name="Heap NX",
                present=result.no_heap_execution,
                description="Non-executable heap",
                weight=1.0,
            )
        )

        result.security_features = features

        # Calculate score
        total_weight = sum(f.weight for f in features)
        earned = sum(f.weight for f in features if f.present)
        result.security_score = (earned / total_weight) * 10.0 if total_weight > 0 else 0.0

        # RPATH penalty
        for rp in result.rpath_entries:
            if rp.startswith(".") or rp == "@executable_path/../Frameworks":
                continue
            if "@loader_path" not in rp and "@executable_path" not in rp:
                result.warnings.append(f"Absolute RPATH: {rp}")
                result.security_score = max(0, result.security_score - 0.5)

        result.security_score = min(result.security_score, 10.0)

        # Level
        if result.security_score >= 8.0:
            result.security_level = SecurityLevel.SECURE
        elif result.security_score >= 5.0:
            result.security_level = SecurityLevel.MODERATE
        elif result.security_score >= 3.0:
            result.security_level = SecurityLevel.WEAK
        else:
            result.security_level = SecurityLevel.INSECURE

    # -----------------------------------------------------------------------
    # Helpers
    # -----------------------------------------------------------------------

    @staticmethod
    def _prot_str(prot: int) -> str:
        """Convert protection flags to string."""
        r = "r" if prot & VM_PROT_READ else "-"
        w = "w" if prot & VM_PROT_WRITE else "-"
        x = "x" if prot & VM_PROT_EXECUTE else "-"
        return f"{r}{w}{x}"
