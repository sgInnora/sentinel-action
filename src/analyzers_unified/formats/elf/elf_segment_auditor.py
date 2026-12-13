#!/usr/bin/env python3
"""
ELF 段权限审计器
================

纯 Python 实现的 ELF 段权限安全审计，无需外部工具。

审计能力:
- W^X 违规检测 (段同时具有写+执行权限)
- 可执行栈检测 (PT_GNU_STACK + PF_X)
- RELRO 级别检测 (None/Partial/Full)
- Stack Canary 检测 (__stack_chk_fail)
- NX/DEP 检测
- PIE 检测
- FORTIFY_SOURCE 检测
- RUNPATH/RPATH 安全检测
"""

import logging
import struct
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, BinaryIO, Dict, List, Optional


logger = logging.getLogger(__name__)


# ─── ELF 常量 ─────────────────────────────────────────────────────

ELF_MAGIC = b"\x7fELF"

# ELF class
ELFCLASS32 = 1
ELFCLASS64 = 2

# ELF data encoding
ELFDATA2LSB = 1
ELFDATA2MSB = 2

# ELF type
ET_EXEC = 2
ET_DYN = 3

# Program header types
PT_NULL = 0
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_NOTE = 4
PT_PHDR = 6
PT_GNU_EH_FRAME = 0x6474E550
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PT_GNU_PROPERTY = 0x6474E553  # .note.gnu.property (AArch64 PAC/BTI 等)

# ELF machine (e_machine)
EM_AARCH64 = 0xB7  # 183

# GNU property note
NT_GNU_PROPERTY_TYPE_0 = 5
GNU_PROPERTY_AARCH64_FEATURE_1_AND = 0xC0000000
GNU_PROPERTY_AARCH64_FEATURE_1_BTI = 0x1  # Branch Target Identification
GNU_PROPERTY_AARCH64_FEATURE_1_PAC = 0x2  # Pointer Authentication (return address)

# Android MTE (Memory Tagging Extension) note — .note.android.memtag
# AOSP bionic_asm_note.h: NT_TYPE_IDENT=1 / NT_TYPE_KUSER=3 / NT_TYPE_MEMTAG=4
# (注意: type=1 是 .note.android.ident 的 NT_VERSION, 不可误判为 MEMTAG)
NT_TYPE_MEMTAG = 4
# Android memtag descriptor mode bits (desc 首字节低 2 位)
MEMTAG_LEVEL_MASK = 0x3  # 0=none,1=sync,2=async

# Segment permission flags
PF_X = 0x1  # Execute
PF_W = 0x2  # Write
PF_R = 0x4  # Read

# Dynamic tags
DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_SYMTAB = 6
DT_STRSZ = 10
DT_BIND_NOW = 24
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DT_RUNPATH = 29
DT_RPATH = 15

# DT_FLAGS values
DF_BIND_NOW = 0x8

# DT_FLAGS_1 values
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000


# ─── 数据模型 ─────────────────────────────────────────────────────


class RelroLevel(Enum):
    NONE = "none"
    PARTIAL = "partial"
    FULL = "full"


class SecurityLevel(Enum):
    SECURE = "secure"
    MODERATE = "moderate"
    WEAK = "weak"
    INSECURE = "insecure"


@dataclass
class SegmentInfo:
    """段信息"""

    index: int
    type: int
    type_name: str
    offset: int
    vaddr: int
    paddr: int
    filesz: int
    memsz: int
    flags: int
    flags_str: str
    align: int


@dataclass
class WxViolation:
    """W^X 违规"""

    segment_index: int
    segment_type: str
    vaddr: int
    memsz: int
    flags: str
    description: str


@dataclass
class SecurityFeature:
    """安全特性检测结果"""

    name: str
    enabled: bool
    detail: str
    risk: str  # low/medium/high/critical


@dataclass
class ELFAuditResult:
    """ELF 段权限审计结果"""

    # 基本信息
    elf_class: int = 0  # 32 or 64
    elf_type: int = 0  # ET_EXEC or ET_DYN
    elf_type_name: str = ""
    machine: int = 0
    endian: str = "little"

    # 段信息
    segments: List[SegmentInfo] = field(default_factory=list)
    load_segments: List[SegmentInfo] = field(default_factory=list)

    # W^X 审计
    wx_violations: List[WxViolation] = field(default_factory=list)
    wx_compliant: bool = True

    # 安全特性
    relro: RelroLevel = RelroLevel.NONE
    has_nx: bool = False  # Non-Executable stack
    has_pie: bool = False  # Position Independent Executable
    has_canary: bool = False  # Stack canary (__stack_chk_fail)
    has_fortify: bool = False  # FORTIFY_SOURCE
    has_runpath: bool = False
    has_rpath: bool = False
    runpath_value: str = ""
    rpath_value: str = ""

    # AArch64 硬件缓解 (仅 EM_AARCH64 有意义)
    is_aarch64: bool = False
    has_bti: bool = False  # Branch Target Identification (GNU property)
    has_pac: bool = False  # Pointer Authentication (GNU property)
    has_mte: bool = False  # Memory Tagging Extension (Android note, best-effort)
    aarch64_detail: Dict[str, Any] = field(default_factory=dict)

    # 安全评级
    security_features: List[SecurityFeature] = field(default_factory=list)
    security_level: SecurityLevel = SecurityLevel.INSECURE
    security_score: float = 0.0  # 0.0-10.0


# ─── 段类型名称映射 ──────────────────────────────────────────────

PHDR_TYPE_NAMES = {
    PT_NULL: "PT_NULL",
    PT_LOAD: "PT_LOAD",
    PT_DYNAMIC: "PT_DYNAMIC",
    PT_INTERP: "PT_INTERP",
    PT_NOTE: "PT_NOTE",
    PT_PHDR: "PT_PHDR",
    PT_GNU_EH_FRAME: "PT_GNU_EH_FRAME",
    PT_GNU_STACK: "PT_GNU_STACK",
    PT_GNU_RELRO: "PT_GNU_RELRO",
    PT_GNU_PROPERTY: "PT_GNU_PROPERTY",
}


# ─── 审计引擎 ─────────────────────────────────────────────────────


class ELFSegmentAuditor:
    """ELF 段权限审计器"""

    def __init__(self) -> None:
        self._data: bytes = b""
        self._elf_class: int = 0
        self._endian: str = "<"  # little-endian default
        self._phoff: int = 0
        self._phentsize: int = 0
        self._phnum: int = 0
        self._elf_type: int = 0
        self._machine: int = 0
        self._dynamic_entries: List[tuple] = []
        self._dynstr: bytes = b""
        self._symbols: List[str] = []

    def audit(self, data: bytes) -> ELFAuditResult:
        """审计 ELF 二进制数据

        Args:
            data: ELF 文件的完整二进制数据

        Returns:
            审计结果
        """
        self._data = data
        result = ELFAuditResult()

        if not self._parse_header(result):
            return result

        self._parse_segments(result)
        self._parse_dynamic(result)
        self._check_wx_violations(result)
        self._check_nx(result)
        self._check_relro(result)
        self._check_pie(result)
        self._check_canary(result)
        self._check_fortify(result)
        self._check_rpath(result)
        self._check_aarch64_features(result)
        self._build_security_features(result)
        self._calculate_security_score(result)

        return result

    def audit_file(self, file_path: str) -> ELFAuditResult:
        """审计 ELF 文件

        Args:
            file_path: 文件路径

        Returns:
            审计结果
        """
        try:
            with open(file_path, "rb") as f:
                data = f.read()
            return self.audit(data)
        except Exception as e:
            logger.error(f"读取文件失败: {e}")
            return ELFAuditResult()

    def get_summary(self, result: ELFAuditResult) -> Dict[str, Any]:
        """获取审计摘要"""
        return {
            "elf_class": result.elf_class,
            "elf_type": result.elf_type_name,
            "segments_count": len(result.segments),
            "load_segments": len(result.load_segments),
            "wx_compliant": result.wx_compliant,
            "wx_violations": len(result.wx_violations),
            "relro": result.relro.value,
            "nx": result.has_nx,
            "pie": result.has_pie,
            "canary": result.has_canary,
            "fortify": result.has_fortify,
            "security_level": result.security_level.value,
            "security_score": round(result.security_score, 1),
            "is_aarch64": result.is_aarch64,
            "aarch64": (
                {
                    "pac": result.has_pac,
                    "bti": result.has_bti,
                    "mte": result.has_mte,
                    "detail": result.aarch64_detail,
                }
                if result.is_aarch64
                else None
            ),
            "features": [
                {
                    "name": f.name,
                    "enabled": f.enabled,
                    "risk": f.risk,
                }
                for f in result.security_features
            ],
        }

    # ─── 内部: 解析 ──────────────────────────────────────────

    def _parse_header(self, result: ELFAuditResult) -> bool:
        """解析 ELF 头"""
        if len(self._data) < 52:
            return False
        if self._data[:4] != ELF_MAGIC:
            return False

        # ELF class
        self._elf_class = self._data[4]
        if self._elf_class not in (ELFCLASS32, ELFCLASS64):
            return False
        result.elf_class = 32 if self._elf_class == ELFCLASS32 else 64

        # Endianness
        ei_data = self._data[5]
        if ei_data == ELFDATA2LSB:
            self._endian = "<"
            result.endian = "little"
        elif ei_data == ELFDATA2MSB:
            self._endian = ">"
            result.endian = "big"
        else:
            return False

        # ELF type and machine
        fmt = self._endian
        if self._elf_class == ELFCLASS32:
            e_type, e_machine = struct.unpack_from(f"{fmt}HH", self._data, 16)
            self._phoff = struct.unpack_from(f"{fmt}I", self._data, 28)[0]
            self._phentsize = struct.unpack_from(f"{fmt}H", self._data, 42)[0]
            self._phnum = struct.unpack_from(f"{fmt}H", self._data, 44)[0]
        else:
            e_type, e_machine = struct.unpack_from(f"{fmt}HH", self._data, 16)
            self._phoff = struct.unpack_from(f"{fmt}Q", self._data, 32)[0]
            self._phentsize = struct.unpack_from(f"{fmt}H", self._data, 54)[0]
            self._phnum = struct.unpack_from(f"{fmt}H", self._data, 56)[0]

        self._elf_type = e_type
        self._machine = e_machine
        result.elf_type = e_type
        result.machine = e_machine

        type_names = {0: "ET_NONE", ET_EXEC: "ET_EXEC", ET_DYN: "ET_DYN", 4: "ET_CORE"}
        result.elf_type_name = type_names.get(e_type, f"ET_UNKNOWN({e_type})")

        return True

    def _parse_segments(self, result: ELFAuditResult) -> None:
        """解析程序头表(段)"""
        fmt = self._endian

        for i in range(self._phnum):
            offset = self._phoff + i * self._phentsize
            if offset + self._phentsize > len(self._data):
                break

            if self._elf_class == ELFCLASS32:
                p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = (
                    struct.unpack_from(f"{fmt}IIIIIIII", self._data, offset)
                )
            else:
                p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = (
                    struct.unpack_from(f"{fmt}IIQQQQQQ", self._data, offset)
                )

            flags_str = self._flags_to_str(p_flags)
            type_name = PHDR_TYPE_NAMES.get(p_type, f"0x{p_type:08x}")

            seg = SegmentInfo(
                index=i,
                type=p_type,
                type_name=type_name,
                offset=p_offset,
                vaddr=p_vaddr,
                paddr=p_paddr,
                filesz=p_filesz,
                memsz=p_memsz,
                flags=p_flags,
                flags_str=flags_str,
                align=p_align,
            )
            result.segments.append(seg)

            if p_type == PT_LOAD:
                result.load_segments.append(seg)

    def _parse_dynamic(self, result: ELFAuditResult) -> None:
        """解析 .dynamic 段获取动态信息"""
        fmt = self._endian
        dynamic_seg = None

        for seg in result.segments:
            if seg.type == PT_DYNAMIC:
                dynamic_seg = seg
                break

        if not dynamic_seg:
            return

        # 解析 dynamic entries
        offset = dynamic_seg.offset
        end = offset + dynamic_seg.filesz
        entry_size = 8 if self._elf_class == ELFCLASS32 else 16

        strtab_offset = 0
        strtab_size = 0

        while offset + entry_size <= end and offset + entry_size <= len(self._data):
            if self._elf_class == ELFCLASS32:
                d_tag, d_val = struct.unpack_from(f"{fmt}iI", self._data, offset)
            else:
                d_tag, d_val = struct.unpack_from(f"{fmt}qQ", self._data, offset)

            self._dynamic_entries.append((d_tag, d_val))

            if d_tag == DT_NULL:
                break
            if d_tag == DT_STRTAB:
                strtab_offset = d_val
            if d_tag == DT_STRSZ:
                strtab_size = d_val

            offset += entry_size

        # 获取动态字符串表
        if strtab_offset and strtab_size:
            # strtab_offset 是虚拟地址，需要转换为文件偏移
            file_offset = self._vaddr_to_offset(strtab_offset, result)
            if file_offset is not None and file_offset + strtab_size <= len(self._data):
                self._dynstr = self._data[file_offset : file_offset + strtab_size]

        # 提取符号名（从 .dynsym 节的字符串）
        self._extract_symbol_names(result)

    def _extract_symbol_names(self, result: ELFAuditResult) -> None:
        """从动态字符串表中提取符号名"""
        if not self._dynstr:
            return
        # 简单提取所有以 null 结尾的字符串
        parts = self._dynstr.split(b"\x00")
        self._symbols = []
        for p in parts:
            try:
                s = p.decode("ascii", errors="ignore").strip()
                if s:
                    self._symbols.append(s)
            except Exception:
                pass

    def _vaddr_to_offset(self, vaddr: int, result: ELFAuditResult) -> Optional[int]:
        """将虚拟地址转换为文件偏移"""
        for seg in result.load_segments:
            if seg.vaddr <= vaddr < seg.vaddr + seg.memsz:
                return seg.offset + (vaddr - seg.vaddr)
        return None

    # ─── 内部: 安全检查 ──────────────────────────────────────

    def _check_wx_violations(self, result: ELFAuditResult) -> None:
        """检查 W^X 违规"""
        for seg in result.segments:
            if seg.type == PT_LOAD:
                has_write = bool(seg.flags & PF_W)
                has_exec = bool(seg.flags & PF_X)
                if has_write and has_exec:
                    result.wx_violations.append(
                        WxViolation(
                            segment_index=seg.index,
                            segment_type=seg.type_name,
                            vaddr=seg.vaddr,
                            memsz=seg.memsz,
                            flags=seg.flags_str,
                            description=f"LOAD段 {seg.index} 同时具有写入和执行权限 ({seg.flags_str})",
                        )
                    )

        result.wx_compliant = len(result.wx_violations) == 0

    def _check_nx(self, result: ELFAuditResult) -> None:
        """检查 NX (Non-Executable Stack)"""
        for seg in result.segments:
            if seg.type == PT_GNU_STACK:
                # PT_GNU_STACK 存在且没有 PF_X 标志 = NX 开启
                result.has_nx = not bool(seg.flags & PF_X)
                return

        # 没有 PT_GNU_STACK 段 = 架构默认 (通常 NX)
        result.has_nx = False

    def _check_relro(self, result: ELFAuditResult) -> None:
        """检查 RELRO 级别"""
        has_gnu_relro = False
        has_bind_now = False

        for seg in result.segments:
            if seg.type == PT_GNU_RELRO:
                has_gnu_relro = True
                break

        # 检查 BIND_NOW
        for tag, val in self._dynamic_entries:
            if tag == DT_BIND_NOW:
                has_bind_now = True
            elif tag == DT_FLAGS and (val & DF_BIND_NOW):
                has_bind_now = True
            elif tag == DT_FLAGS_1 and (val & DF_1_NOW):
                has_bind_now = True

        if has_gnu_relro and has_bind_now:
            result.relro = RelroLevel.FULL
        elif has_gnu_relro:
            result.relro = RelroLevel.PARTIAL
        else:
            result.relro = RelroLevel.NONE

    def _check_pie(self, result: ELFAuditResult) -> None:
        """检查 PIE (Position Independent Executable)"""
        if result.elf_type == ET_DYN:
            # ET_DYN 可能是 PIE 或共享库
            # 检查 DT_FLAGS_1 中的 DF_1_PIE 标志
            for tag, val in self._dynamic_entries:
                if tag == DT_FLAGS_1 and (val & DF_1_PIE):
                    result.has_pie = True
                    return
            # 如果是 ET_DYN 但没有 INTERP 段，是共享库
            has_interp = any(s.type == PT_INTERP for s in result.segments)
            result.has_pie = has_interp  # 有解释器 = 可执行, 大概率 PIE
        else:
            result.has_pie = False

    def _check_canary(self, result: ELFAuditResult) -> None:
        """检查 Stack Canary"""
        # 在符号名中查找 __stack_chk_fail
        canary_symbols = ["__stack_chk_fail", "__stack_chk_guard"]
        for sym in self._symbols:
            if sym in canary_symbols:
                result.has_canary = True
                return

        # 备选: 在二进制中直接搜索字符串
        for marker in canary_symbols:
            if marker.encode() in self._data:
                result.has_canary = True
                return

    def _check_fortify(self, result: ELFAuditResult) -> None:
        """检查 FORTIFY_SOURCE"""
        fortify_symbols = [
            "__printf_chk",
            "__fprintf_chk",
            "__sprintf_chk",
            "__snprintf_chk",
            "__vsnprintf_chk",
            "__memcpy_chk",
            "__memmove_chk",
            "__memset_chk",
            "__strcpy_chk",
            "__strncpy_chk",
            "__strcat_chk",
            "__strncat_chk",
        ]
        for sym in self._symbols:
            if sym in fortify_symbols:
                result.has_fortify = True
                return

        # 备选: 在二进制中搜索
        for marker in fortify_symbols[:3]:
            if marker.encode() in self._data:
                result.has_fortify = True
                return

    def _check_rpath(self, result: ELFAuditResult) -> None:
        """检查 RUNPATH/RPATH"""
        for tag, val in self._dynamic_entries:
            if tag == DT_RUNPATH:
                result.has_runpath = True
                if val < len(self._dynstr):
                    end = (
                        self._dynstr.index(b"\x00", val)
                        if b"\x00" in self._dynstr[val:]
                        else len(self._dynstr)
                    )
                    result.runpath_value = self._dynstr[val:end].decode("ascii", errors="ignore")
            elif tag == DT_RPATH:
                result.has_rpath = True
                if val < len(self._dynstr):
                    end = (
                        self._dynstr.index(b"\x00", val)
                        if b"\x00" in self._dynstr[val:]
                        else len(self._dynstr)
                    )
                    result.rpath_value = self._dynstr[val:end].decode("ascii", errors="ignore")

    # ─── 内部: AArch64 硬件缓解 ──────────────────────────────

    def _check_aarch64_features(self, result: ELFAuditResult) -> None:
        """检测 AArch64 硬件缓解 (PAC/BTI via GNU property note; MTE via Android note)。

        仅对 EM_AARCH64 二进制有意义。BTI/PAC 通过标准
        GNU_PROPERTY_AARCH64_FEATURE_1_AND 检测 (可靠)。MTE 通过 Android
        .note.android.memtag note 检测 (best-effort, 运行时实际启用还依赖
        内核/loader, 静态仅能确认编译期标记)。
        """
        if self._machine != EM_AARCH64:
            return
        result.is_aarch64 = True

        # 优先解析 PT_GNU_PROPERTY (权威来源); 同时扫描 PT_NOTE 兜底
        for seg in result.segments:
            if seg.type not in (PT_GNU_PROPERTY, PT_NOTE):
                continue
            if seg.filesz == 0 or seg.offset + seg.filesz > len(self._data):
                continue
            note_blob = self._data[seg.offset : seg.offset + seg.filesz]
            # note 对齐: ELF64 .note.gnu.property 用 8 字节, 普通 note 用 4 字节
            note_align = 8 if (seg.type == PT_GNU_PROPERTY and self._elf_class == ELFCLASS64) else 4
            self._parse_notes(note_blob, note_align, result)

    def _parse_notes(self, data: bytes, note_align: int, result: ELFAuditResult) -> None:
        """遍历 note 段, 分发 GNU property / Android memtag。"""
        fmt = self._endian
        off = 0
        n = len(data)
        while off + 12 <= n:
            namesz, descsz, ntype = struct.unpack_from(f"{fmt}III", data, off)
            off += 12
            if namesz > n - off:
                break
            name = data[off : off + namesz]
            off += (namesz + 3) & ~3  # name 始终 4 字节对齐
            if descsz > n - off:
                break
            desc = data[off : off + descsz]
            off += (descsz + note_align - 1) & ~(note_align - 1)

            name_str = name.rstrip(b"\x00")
            if name_str == b"GNU" and ntype == NT_GNU_PROPERTY_TYPE_0:
                self._parse_gnu_property(desc, result)
            elif name_str == b"Android" and ntype == NT_TYPE_MEMTAG:
                result.has_mte = True
                mode = "unknown"
                if len(desc) >= 1:
                    bits = desc[0] & MEMTAG_LEVEL_MASK  # 描述符首字节即模式位
                    mode = {0: "none", 1: "sync", 2: "async"}.get(bits, "unknown")
                result.aarch64_detail["mte_note"] = f"Android memtag note present (mode={mode})"

    def _parse_gnu_property(self, desc: bytes, result: ELFAuditResult) -> None:
        """解析 GNU program property array, 提取 AArch64 FEATURE_1 (PAC/BTI)。"""
        fmt = self._endian
        off = 0
        n = len(desc)
        # ELF64 property entry 8 字节对齐, ELF32 4 字节
        pad = 8 if self._elf_class == ELFCLASS64 else 4
        while off + 8 <= n:
            pr_type, pr_datasz = struct.unpack_from(f"{fmt}II", desc, off)
            off += 8
            if pr_datasz > n - off:
                break
            pdata = desc[off : off + pr_datasz]
            off += (pr_datasz + pad - 1) & ~(pad - 1)
            if pr_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND and len(pdata) >= 4:
                feat = struct.unpack_from(f"{fmt}I", pdata, 0)[0]
                if feat & GNU_PROPERTY_AARCH64_FEATURE_1_BTI:
                    result.has_bti = True
                    result.aarch64_detail["bti"] = True
                if feat & GNU_PROPERTY_AARCH64_FEATURE_1_PAC:
                    result.has_pac = True
                    result.aarch64_detail["pac"] = True

    # ─── 内部: 评分 ──────────────────────────────────────────

    def _build_security_features(self, result: ELFAuditResult) -> None:
        """构建安全特性列表"""
        result.security_features = [
            SecurityFeature(
                name="RELRO",
                enabled=result.relro != RelroLevel.NONE,
                detail=f"RELRO: {result.relro.value}",
                risk=(
                    "low"
                    if result.relro == RelroLevel.FULL
                    else ("medium" if result.relro == RelroLevel.PARTIAL else "high")
                ),
            ),
            SecurityFeature(
                name="Stack Canary",
                enabled=result.has_canary,
                detail="__stack_chk_fail detected" if result.has_canary else "No stack canary",
                risk="low" if result.has_canary else "high",
            ),
            SecurityFeature(
                name="NX",
                enabled=result.has_nx,
                detail="Non-executable stack" if result.has_nx else "Executable stack",
                risk="low" if result.has_nx else "critical",
            ),
            SecurityFeature(
                name="PIE",
                enabled=result.has_pie,
                detail="Position Independent Executable" if result.has_pie else "No PIE",
                risk="low" if result.has_pie else "medium",
            ),
            SecurityFeature(
                name="FORTIFY",
                enabled=result.has_fortify,
                detail="FORTIFY_SOURCE enabled" if result.has_fortify else "No FORTIFY_SOURCE",
                risk="low" if result.has_fortify else "medium",
            ),
            SecurityFeature(
                name="W^X Policy",
                enabled=result.wx_compliant,
                detail=(
                    f"{len(result.wx_violations)} violations"
                    if not result.wx_compliant
                    else "Compliant"
                ),
                risk="low" if result.wx_compliant else "critical",
            ),
        ]

        if result.has_rpath:
            result.security_features.append(
                SecurityFeature(
                    name="RPATH",
                    enabled=True,
                    detail=f"RPATH: {result.rpath_value}",
                    risk="high",
                )
            )

        # AArch64 硬件缓解特性 (仅 ARM64 二进制)
        if result.is_aarch64:
            result.security_features.append(
                SecurityFeature(
                    name="PAC",
                    enabled=result.has_pac,
                    detail=(
                        "Pointer Authentication (GNU property)"
                        if result.has_pac
                        else "No PAC marking"
                    ),
                    risk="low" if result.has_pac else "medium",
                )
            )
            result.security_features.append(
                SecurityFeature(
                    name="BTI",
                    enabled=result.has_bti,
                    detail=(
                        "Branch Target Identification (GNU property)"
                        if result.has_bti
                        else "No BTI marking"
                    ),
                    risk="low" if result.has_bti else "medium",
                )
            )
            result.security_features.append(
                SecurityFeature(
                    name="MTE",
                    enabled=result.has_mte,
                    detail=(
                        result.aarch64_detail.get("mte_note", "No Android memtag note")
                        if result.has_mte
                        else "No Android memtag note (静态; 运行时启用需内核/loader)"
                    ),
                    risk="low" if result.has_mte else "medium",
                )
            )

    def _calculate_security_score(self, result: ELFAuditResult) -> None:
        """计算安全评分 (0.0=最差, 10.0=最安全)"""
        score = 0.0

        # RELRO (2分)
        if result.relro == RelroLevel.FULL:
            score += 2.0
        elif result.relro == RelroLevel.PARTIAL:
            score += 1.0

        # NX (2分)
        if result.has_nx:
            score += 2.0

        # PIE (2分)
        if result.has_pie:
            score += 2.0

        # Stack Canary (2分)
        if result.has_canary:
            score += 2.0

        # FORTIFY (1分)
        if result.has_fortify:
            score += 1.0

        # W^X 合规 (1分)
        if result.wx_compliant:
            score += 1.0

        # RPATH/RUNPATH 扣分
        if result.has_rpath:
            score -= 0.5

        result.security_score = max(0.0, min(10.0, score))

        # 安全级别
        if score >= 8.0:
            result.security_level = SecurityLevel.SECURE
        elif score >= 5.0:
            result.security_level = SecurityLevel.MODERATE
        elif score >= 3.0:
            result.security_level = SecurityLevel.WEAK
        else:
            result.security_level = SecurityLevel.INSECURE

    @staticmethod
    def _flags_to_str(flags: int) -> str:
        """将标志位转换为字符串表示"""
        parts = []
        if flags & PF_R:
            parts.append("R")
        if flags & PF_W:
            parts.append("W")
        if flags & PF_X:
            parts.append("X")
        return "".join(parts) if parts else "---"
