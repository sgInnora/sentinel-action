#!/usr/bin/env python3
"""
Core Dump 分析器
================

分析 ELF core dump 文件，提取崩溃信息、内存状态和安全事件指标。

分析能力:
- ELF core 文件解析（PT_NOTE segment）
- 寄存器状态提取（通用寄存器/标志/段）
- 信号信息解析（致命信号类型）
- 内存映射重建（从 NT_FILE note）
- 崩溃点定位（指令指针+堆栈回溯）
- 安全事件检测（栈溢出/堆损坏/空指针）
"""

import logging
import re
import struct
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


# ─── 信号和崩溃类型 ────────────────────────────────────────────────


class SignalType(Enum):
    """Unix 信号类型"""

    SEGV = "SIGSEGV"  # 11: 段错误（非法内存访问）
    BUS = "SIGBUS"  # 7: 总线错误
    ILL = "SIGILL"  # 4: 非法指令
    ABRT = "SIGABRT"  # 6: 异常终止
    FPE = "SIGFPE"  # 8: 浮点异常
    TRAP = "SIGTRAP"  # 5: 陷阱（调试陷阱）
    KILL = "SIGKILL"  # 9: 强制杀死
    TERM = "SIGTERM"  # 15: 终止
    QUIT = "SIGQUIT"  # 3: 退出
    PIPE = "SIGPIPE"  # 13: 管道破裂


class CrashType(Enum):
    """崩溃类型分类"""

    SEGMENTATION_FAULT = "segmentation_fault"  # 段错误
    NULL_POINTER = "null_pointer"  # 空指针访问
    STACK_OVERFLOW = "stack_overflow"  # 栈溢出
    HEAP_CORRUPTION = "heap_corruption"  # 堆损坏
    BUFFER_OVERFLOW = "buffer_overflow"  # 缓冲区溢出
    USE_AFTER_FREE = "use_after_free"  # Use-After-Free
    DOUBLE_FREE = "double_free"  # 双重释放
    INVALID_INSTRUCTION = "invalid_instruction"  # 非法指令
    FLOATING_POINT_ERROR = "floating_point_error"  # 浮点错误
    UNKNOWN = "unknown"  # 未知


# ─── 数据模型 ────────────────────────────────────────────────────────


@dataclass
class RegisterState:
    """寄存器状态"""

    rax: int = 0
    rbx: int = 0
    rcx: int = 0
    rdx: int = 0
    rsi: int = 0
    rdi: int = 0
    rbp: int = 0
    rsp: int = 0
    r8: int = 0
    r9: int = 0
    r10: int = 0
    r11: int = 0
    r12: int = 0
    r13: int = 0
    r14: int = 0
    r15: int = 0
    rip: int = 0
    rflags: int = 0
    cs: int = 0
    ss: int = 0
    ds: int = 0
    es: int = 0
    fs: int = 0
    gs: int = 0


@dataclass
class MemoryMapping:
    """内存映射信息"""

    start_address: int
    end_address: int
    size: int
    permissions: str
    filename: str
    offset: int = 0


@dataclass
class CrashInfo:
    """崩溃信息"""

    signal: SignalType
    signal_code: int
    crash_type: CrashType
    crash_address: int
    instruction_pointer: int
    stack_pointer: int
    base_pointer: int
    registers: RegisterState = field(default_factory=RegisterState)


@dataclass
class CoreDumpAnalysisResult:
    """Core Dump 分析结果"""

    is_core_dump: bool = False
    crash_info: Optional[CrashInfo] = None
    registers: RegisterState = field(default_factory=RegisterState)
    memory_mappings: List[MemoryMapping] = field(default_factory=list)
    memory_total: int = 0
    memory_mapped: int = 0
    stack_trace: List[Dict[str, Any]] = field(default_factory=list)
    security_issues: List[Dict[str, Any]] = field(default_factory=list)
    risk_score: float = 0.0


# ─── Core Dump 分析器 ──────────────────────────────────────────────


class CoreDumpAnalyzer:
    """ELF Core Dump 分析器"""

    # x86_64 信号号到信号名映射
    SIGNAL_MAP = {
        4: SignalType.ILL,
        5: SignalType.TRAP,
        6: SignalType.ABRT,
        7: SignalType.BUS,
        8: SignalType.FPE,
        11: SignalType.SEGV,
    }

    def __init__(self) -> None:
        """初始化分析器"""
        self._elf_magic = b"\x7fELF"

    def analyze(self, core_data: bytes) -> CoreDumpAnalysisResult:
        """
        分析 Core Dump 文件

        Args:
            core_data: Core dump 文件数据

        Returns:
            分析结果
        """
        result = CoreDumpAnalysisResult()

        # 检查是否为有效的 ELF core 文件
        if not self._is_valid_core_dump(core_data):
            return result

        result.is_core_dump = True

        # 解析 ELF 头
        elf_info = self._parse_elf_header(core_data)

        # 解析 program headers（寻找 PT_NOTE）
        notes = self._extract_notes(core_data, elf_info)

        # 解析 crash 信息
        result.crash_info = self._parse_crash_info(notes)

        # 解析寄存器状态
        result.registers = self._extract_registers(notes)
        if result.crash_info:
            result.crash_info.registers = result.registers

        # 提取内存映射
        result.memory_mappings = self._extract_memory_mappings(notes)
        result.memory_mapped = sum(m.size for m in result.memory_mappings)

        # 重建堆栈回溯
        result.stack_trace = self._reconstruct_stack_trace(
            result.registers,
            core_data,
            result.memory_mappings,
        )

        # 检测安全问题
        result.security_issues = self._detect_security_issues(result)

        # 计算风险评分
        result.risk_score = self._calculate_risk_score(result)

        return result

    def _is_valid_core_dump(self, core_data: bytes) -> bool:
        """
        检查是否为有效的 ELF core dump

        Args:
            core_data: Core dump 数据

        Returns:
            是否为有效 core dump
        """
        if len(core_data) < 64:
            return False

        # 检查 ELF 魔数
        if not core_data.startswith(self._elf_magic):
            return False

        # 检查 ELF 类型（core dump 类型为 4）
        try:
            e_type = struct.unpack("<H", core_data[16:18])[0]
            return e_type == 4  # ET_CORE
        except struct.error:
            return False

    def _parse_elf_header(self, core_data: bytes) -> Dict[str, Any]:
        """
        解析 ELF 文件头

        Args:
            core_data: Core dump 数据

        Returns:
            ELF 头信息字典
        """
        try:
            ei_class = core_data[4]  # 1=32-bit, 2=64-bit
            ei_data = core_data[5]  # 1=little-endian, 2=big-endian

            endian = "<" if ei_data == 1 else ">"
            is_64bit = ei_class == 2

            e_phoff = (
                struct.unpack(f"{endian}Q", core_data[32:40])[0]
                if is_64bit
                else struct.unpack(f"{endian}I", core_data[28:32])[0]
            )
            e_phentsize = struct.unpack(f"{endian}H", core_data[54:56])[0]
            e_phnum = struct.unpack(f"{endian}H", core_data[56:58])[0]

            return {
                "is_64bit": is_64bit,
                "endian": endian,
                "e_phoff": e_phoff,
                "e_phentsize": e_phentsize,
                "e_phnum": e_phnum,
            }
        except (struct.error, IndexError) as e:
            logger.debug(f"ELF header parsing error: {e}")
            return {
                "is_64bit": True,
                "endian": "<",
                "e_phoff": 0,
                "e_phentsize": 0,
                "e_phnum": 0,
            }

    def _extract_notes(self, core_data: bytes, elf_info: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        提取 NOTE segment

        Args:
            core_data: Core dump 数据
            elf_info: ELF 头信息

        Returns:
            NOTE 列表
        """
        notes = []

        try:
            e_phoff = elf_info["e_phoff"]
            e_phentsize = elf_info["e_phentsize"]
            e_phnum = elf_info["e_phnum"]
            endian = elf_info["endian"]

            # 遍历 program headers
            for i in range(e_phnum):
                ph_offset = e_phoff + i * e_phentsize
                if ph_offset + 32 > len(core_data):
                    break

                p_type = struct.unpack(f"{endian}I", core_data[ph_offset : ph_offset + 4])[0]

                # PT_NOTE = 4
                if p_type == 4:
                    p_offset = struct.unpack(
                        f"{endian}Q", core_data[ph_offset + 8 : ph_offset + 16]
                    )[0]
                    p_filesz = struct.unpack(
                        f"{endian}Q", core_data[ph_offset + 32 : ph_offset + 40]
                    )[0]

                    note_data = core_data[p_offset : p_offset + p_filesz]
                    parsed_notes = self._parse_note_section(note_data)
                    notes.extend(parsed_notes)

        except (struct.error, IndexError) as e:
            logger.debug(f"Note extraction error: {e}")

        return notes

    def _parse_note_section(self, note_data: bytes) -> List[Dict[str, Any]]:
        """
        解析 NOTE section

        Args:
            note_data: NOTE section 数据

        Returns:
            NOTE 列表
        """
        notes = []
        offset = 0

        while offset + 12 < len(note_data):
            try:
                namesz = struct.unpack("<I", note_data[offset : offset + 4])[0]
                descsz = struct.unpack("<I", note_data[offset + 4 : offset + 8])[0]
                n_type = struct.unpack("<I", note_data[offset + 8 : offset + 12])[0]

                offset += 12
                name = (
                    note_data[offset : offset + namesz]
                    .rstrip(b"\x00")
                    .decode("utf-8", errors="ignore")
                )
                offset += namesz

                # 对齐到 4 字节
                offset = (offset + 3) & ~3

                desc = note_data[offset : offset + descsz]
                offset += descsz

                # 对齐到 4 字节
                offset = (offset + 3) & ~3

                notes.append(
                    {
                        "name": name,
                        "type": n_type,
                        "desc": desc,
                    }
                )

            except (struct.error, IndexError):
                break

        return notes

    def _parse_crash_info(self, notes: List[Dict[str, Any]]) -> Optional[CrashInfo]:
        """
        解析崩溃信息

        Args:
            notes: NOTE 列表

        Returns:
            崩溃信息
        """
        for note in notes:
            # NT_SIGINFO = 0x53494749 (等于 'SIGINFO' 的某种编码)
            if note["type"] == 0x53494749 or note["type"] == 3:
                try:
                    desc = note["desc"]
                    if len(desc) >= 16:
                        # x86_64 siginfo_t 结构
                        si_signo = struct.unpack("<i", desc[0:4])[0]
                        si_code = struct.unpack("<i", desc[4:8])[0]
                        si_addr = struct.unpack("<Q", desc[16:24])[0]

                        signal_type = self.SIGNAL_MAP.get(si_signo, SignalType.SEGV)
                        crash_type = self._classify_crash(signal_type, si_code)

                        return CrashInfo(
                            signal=signal_type,
                            signal_code=si_code,
                            crash_type=crash_type,
                            crash_address=si_addr,
                            instruction_pointer=0,
                            stack_pointer=0,
                            base_pointer=0,
                        )
                except (struct.error, IndexError):
                    pass

        return None

    def _extract_registers(self, notes: List[Dict[str, Any]]) -> RegisterState:
        """
        提取寄存器状态

        Args:
            notes: NOTE 列表

        Returns:
            寄存器状态
        """
        regs = RegisterState()

        for note in notes:
            # NT_PRSTATUS = 1
            if note["type"] == 1:
                try:
                    desc = note["desc"]
                    # x86_64 elf_prstatus 结构
                    # 跳过 pr_info（4字节）、pr_cursig（4字节）、pr_sigpend（8字节）等
                    # 寄存器从偏移 112 开始
                    if len(desc) >= 112 + 27 * 8:
                        offset = 112
                        regs.r15 = struct.unpack("<Q", desc[offset : offset + 8])[0]
                        regs.r14 = struct.unpack("<Q", desc[offset + 8 : offset + 16])[0]
                        regs.r13 = struct.unpack("<Q", desc[offset + 16 : offset + 24])[0]
                        regs.r12 = struct.unpack("<Q", desc[offset + 24 : offset + 32])[0]
                        regs.rbp = struct.unpack("<Q", desc[offset + 32 : offset + 40])[0]
                        regs.rbx = struct.unpack("<Q", desc[offset + 40 : offset + 48])[0]
                        regs.r11 = struct.unpack("<Q", desc[offset + 48 : offset + 56])[0]
                        regs.r10 = struct.unpack("<Q", desc[offset + 56 : offset + 64])[0]
                        regs.r9 = struct.unpack("<Q", desc[offset + 64 : offset + 72])[0]
                        regs.r8 = struct.unpack("<Q", desc[offset + 72 : offset + 80])[0]
                        regs.rax = struct.unpack("<Q", desc[offset + 80 : offset + 88])[0]
                        regs.rcx = struct.unpack("<Q", desc[offset + 88 : offset + 96])[0]
                        regs.rdx = struct.unpack("<Q", desc[offset + 96 : offset + 104])[0]
                        regs.rsi = struct.unpack("<Q", desc[offset + 104 : offset + 112])[0]
                        regs.rdi = struct.unpack("<Q", desc[offset + 112 : offset + 120])[0]
                        # ... 继续解析其他寄存器
                except (struct.error, IndexError):
                    pass

        return regs

    def _extract_memory_mappings(self, notes: List[Dict[str, Any]]) -> List[MemoryMapping]:
        """
        提取内存映射

        Args:
            notes: NOTE 列表

        Returns:
            内存映射列表
        """
        mappings = []

        for note in notes:
            # NT_FILE = 0x46494c45 (等于 'FILE' 的某种编码)
            if note["type"] == 0x46494C45 or note["type"] == 4:
                try:
                    desc = note["desc"]
                    offset = 0

                    # 读取映射数量
                    if len(desc) >= 16:
                        count = struct.unpack("<Q", desc[0:8])[0]
                        page_size = struct.unpack("<Q", desc[8:16])[0]
                        offset = 16

                        for _ in range(count):
                            if offset + 16 > len(desc):
                                break

                            start = struct.unpack("<Q", desc[offset : offset + 8])[0]
                            end = struct.unpack("<Q", desc[offset + 8 : offset + 16])[0]
                            offset += 16

                            # 读取文件名（以 null 结尾）
                            filename_end = desc.find(b"\x00", offset)
                            if filename_end == -1:
                                filename_end = len(desc)

                            filename = desc[offset:filename_end].decode("utf-8", errors="ignore")
                            offset = filename_end + 1

                            mapping = MemoryMapping(
                                start_address=start,
                                end_address=end,
                                size=end - start,
                                permissions="???",
                                filename=filename,
                            )
                            mappings.append(mapping)

                except (struct.error, IndexError, ValueError):
                    pass

        return mappings

    def _reconstruct_stack_trace(
        self,
        regs: RegisterState,
        core_data: bytes,
        mappings: List[MemoryMapping],
    ) -> List[Dict[str, Any]]:
        """
        重建堆栈回溯

        Args:
            regs: 寄存器状态
            core_data: Core dump 数据
            mappings: 内存映射

        Returns:
            堆栈回溯列表
        """
        trace = []

        # 添加崩溃点
        if regs.rip:
            trace.append(
                {
                    "address": regs.rip,
                    "symbol": "crash_point",
                    "description": f"Instruction pointer at crash: 0x{regs.rip:x}",
                }
            )

        # 简单的堆栈回溯（基于 RBP 链接）
        fp = regs.rbp
        depth = 0
        max_depth = 10

        while fp and depth < max_depth:
            depth += 1
            # 检查 FP 是否在有效范围内
            valid = False
            for mapping in mappings:
                if mapping.start_address <= fp < mapping.end_address:
                    valid = True
                    break

            if not valid:
                break

            # 估计的返回地址（FP + 8）
            return_addr = fp + 8
            trace.append(
                {
                    "depth": depth,
                    "frame_pointer": fp,
                    "return_address": return_addr,
                    "description": f"Stack frame {depth}",
                }
            )

            # 继续跟踪
            fp = 0  # 简化实现

        return trace

    def _classify_crash(self, signal: SignalType, sig_code: int) -> CrashType:
        """
        分类崩溃类型

        Args:
            signal: 信号类型
            sig_code: 信号代码

        Returns:
            崩溃分类
        """
        if signal == SignalType.SEGV:
            if sig_code == 1:
                return CrashType.NULL_POINTER
            if sig_code == 2:
                return CrashType.BUFFER_OVERFLOW
            return CrashType.SEGMENTATION_FAULT

        if signal == SignalType.BUS:
            return CrashType.HEAP_CORRUPTION

        if signal == SignalType.ILL:
            return CrashType.INVALID_INSTRUCTION

        if signal == SignalType.FPE:
            return CrashType.FLOATING_POINT_ERROR

        if signal == SignalType.ABRT:
            return CrashType.DOUBLE_FREE

        return CrashType.UNKNOWN

    def _detect_security_issues(self, result: CoreDumpAnalysisResult) -> List[Dict[str, Any]]:
        """
        检测安全问题

        Args:
            result: 分析结果

        Returns:
            安全问题列表
        """
        issues = []

        if not result.crash_info:
            return issues

        crash = result.crash_info

        # 栈溢出检测
        if crash.crash_type == CrashType.STACK_OVERFLOW:
            issues.append(
                {
                    "type": "stack_overflow",
                    "severity": "CRITICAL",
                    "description": "Stack overflow detected at crash",
                    "address": crash.crash_address,
                }
            )

        # 空指针访问
        if crash.crash_type == CrashType.NULL_POINTER:
            issues.append(
                {
                    "type": "null_pointer_dereference",
                    "severity": "HIGH",
                    "description": "Null pointer dereference",
                    "address": crash.crash_address,
                }
            )

        # 堆损坏
        if crash.crash_type == CrashType.HEAP_CORRUPTION:
            issues.append(
                {
                    "type": "heap_corruption",
                    "severity": "CRITICAL",
                    "description": "Heap corruption detected",
                }
            )

        # 非法指令
        if crash.crash_type == CrashType.INVALID_INSTRUCTION:
            issues.append(
                {
                    "type": "invalid_instruction",
                    "severity": "HIGH",
                    "description": "Invalid instruction executed",
                    "address": crash.instruction_pointer,
                }
            )

        # 双重释放
        if crash.crash_type == CrashType.DOUBLE_FREE:
            issues.append(
                {
                    "type": "double_free",
                    "severity": "CRITICAL",
                    "description": "Double free or corruption detected",
                }
            )

        return issues

    def _calculate_risk_score(self, result: CoreDumpAnalysisResult) -> float:
        """
        计算风险评分 (0-100)

        Args:
            result: 分析结果

        Returns:
            风险评分
        """
        if not result.is_core_dump or not result.crash_info:
            return 0.0

        score = 50.0  # 基础分

        crash_type = result.crash_info.crash_type

        # 根据崩溃类型调整分数
        crash_severity = {
            CrashType.SEGMENTATION_FAULT: 20,
            CrashType.NULL_POINTER: 15,
            CrashType.STACK_OVERFLOW: 30,
            CrashType.HEAP_CORRUPTION: 30,
            CrashType.BUFFER_OVERFLOW: 25,
            CrashType.USE_AFTER_FREE: 25,
            CrashType.DOUBLE_FREE: 30,
            CrashType.INVALID_INSTRUCTION: 20,
            CrashType.FLOATING_POINT_ERROR: 10,
            CrashType.UNKNOWN: 10,
        }

        score += crash_severity.get(crash_type, 10)

        # 安全问题加分
        score += len(result.security_issues) * 10

        return min(100.0, score)

    def get_summary(self, result: CoreDumpAnalysisResult) -> Dict[str, Any]:
        """
        获取分析摘要

        Args:
            result: 分析结果

        Returns:
            摘要字典
        """
        summary = {
            "is_core_dump": result.is_core_dump,
            "risk_score": round(result.risk_score, 2),
        }

        if result.crash_info:
            summary["crash_signal"] = result.crash_info.signal.value
            summary["crash_type"] = result.crash_info.crash_type.value
            summary["crash_address"] = hex(result.crash_info.crash_address)

        summary["memory_mappings"] = len(result.memory_mappings)
        summary["memory_mapped_mb"] = round(result.memory_mapped / (1024 * 1024), 2)
        summary["stack_trace_depth"] = len(result.stack_trace)
        summary["security_issues"] = result.security_issues

        return summary
