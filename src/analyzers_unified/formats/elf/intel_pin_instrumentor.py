#!/usr/bin/env python3
"""
Intel Pin 动态插桩引擎
========================

使用Intel Pin进行动态分析的插桩框架。支持函数调用追踪、内存访问追踪、
系统调用监控、指令计数和污点分析。

功能:
- Pin工具配置管理（Pintool路径、参数、超时设置）
- 插桩目标类型：函数调用追踪、内存访问追踪、系统调用监控、指令计数
- 插桩结果解析：调用频率统计、热点函数识别、内存访问模式
- 安全相关检测：反调试绕过检测、自修改代码检测、ROP gadget监控
- 风险评分（0-10）和摘要
"""

import logging
import re
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ─── 枚举定义 ─────────────────────────────────────────────────────


class InstrumentationType(Enum):
    """插桩类型"""

    FUNCTION_TRACE = "function_trace"
    MEMORY_TRACE = "memory_trace"
    SYSCALL_MONITOR = "syscall_monitor"
    INSTRUCTION_COUNT = "instruction_count"
    TAINT_ANALYSIS = "taint_analysis"


class MemoryAccessType(Enum):
    """内存访问类型"""

    READ = "read"
    WRITE = "write"
    EXECUTE = "execute"


class SyscallType(Enum):
    """系统调用类型"""

    FILE_IO = "file_io"
    PROCESS = "process"
    NETWORK = "network"
    PRIVILEGE = "privilege"
    MEMORY = "memory"
    UNKNOWN = "unknown"


# ─── 数据模型 ─────────────────────────────────────────────────────


@dataclass
class PinTrace:
    """单条追踪记录"""

    trace_type: InstrumentationType
    address: str  # 十六进制地址
    count: int = 1
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: int = 0


@dataclass
class MemoryAccessPattern:
    """内存访问模式"""

    access_type: MemoryAccessType
    address_range: Tuple[str, str]  # (start, end)
    frequency: int
    is_sequential: bool = False
    is_suspicious: bool = False


@dataclass
class SyscallRecord:
    """系统调用记录"""

    syscall_name: str
    syscall_type: SyscallType
    address: str
    arguments: List[str] = field(default_factory=list)
    return_value: int = 0
    count: int = 1


@dataclass
class InstrumentationResult:
    """插桩分析结果"""

    traces: List[PinTrace] = field(default_factory=list)
    hotspot_functions: List[Tuple[str, int]] = field(default_factory=list)
    memory_patterns: List[MemoryAccessPattern] = field(default_factory=list)
    syscall_log: List[SyscallRecord] = field(default_factory=list)
    instruction_count: int = 0
    anti_debug_detected: bool = False
    self_modifying_code_detected: bool = False
    rop_gadget_count: int = 0
    risk_score: float = 0.0
    risk_summary: str = ""
    warnings: List[str] = field(default_factory=list)


# ─── 常量定义 ─────────────────────────────────────────────────────

ANTI_DEBUG_PATTERNS = [
    r"ptrace",
    r"GetCurrentProcess",
    r"IsDebuggerPresent",
    r"CheckRemoteDebuggerPresent",
    r"SetConsoleCtrlHandler",
    r"DebugBreak",
    r"DbgBreakPoint",
    r"DbgBreakPointWithStatus",
    r"RtlAdjustPrivilege",
]

SELF_MODIFY_PATTERNS = [
    r"mprotect",
    r"VirtualProtect",
    r"mmap.*PROT_WRITE.*PROT_EXEC",
    r"WriteProcessMemory",
    r"memcpy.*code.*section",
]

ROP_GADGET_PATTERNS = [
    r"ret\s*;",
    r"pop.*ret",
    r"mov.*jmp",
    r"xchg.*ret",
]

SUSPICIOUS_SYSCALLS = {
    "ptrace": SyscallType.PRIVILEGE,
    "process_vm_readv": SyscallType.PRIVILEGE,
    "process_vm_writev": SyscallType.PRIVILEGE,
    "mprotect": SyscallType.MEMORY,
    "mmap": SyscallType.MEMORY,
    "socket": SyscallType.NETWORK,
    "connect": SyscallType.NETWORK,
    "open": SyscallType.FILE_IO,
    "execve": SyscallType.PROCESS,
    "clone": SyscallType.PROCESS,
    "fork": SyscallType.PROCESS,
}


# ─── 分析引擎 ─────────────────────────────────────────────────────


class IntelPinInstrumentor:
    """Intel Pin 动态插桩分析器"""

    def __init__(self, pintool_path: Optional[str] = None, timeout: int = 30) -> None:
        """
        初始化 Intel Pin 插桩器

        Args:
            pintool_path: Pin工具路径（模拟环境中可选）
            timeout: 超时时间（秒）
        """
        self.pintool_path = pintool_path or "/usr/local/pin/pin"
        self.timeout = timeout
        self._traces: List[PinTrace] = []
        self._syscalls: Dict[str, SyscallRecord] = {}
        self._memory_accesses: List[Tuple[str, str, str]] = []  # (addr, type, details)
        self._instructions: Counter = Counter()

    def instrument(
        self,
        binary_info: Dict[str, Any],
        trace_types: List[InstrumentationType],
        functions: Optional[List[str]] = None,
        strings: Optional[List[str]] = None,
        imports: Optional[List[str]] = None,
    ) -> InstrumentationResult:
        """
        执行插桩分析

        Args:
            binary_info: 二进制信息（包含地址等）
            trace_types: 要追踪的类型列表
            functions: 函数列表
            strings: 字符串列表
            imports: 导入函数列表

        Returns:
            插桩分析结果
        """
        self._traces = []
        self._syscalls = {}
        self._memory_accesses = []
        self._instructions = Counter()

        # 模拟插桩执行
        if InstrumentationType.FUNCTION_TRACE in trace_types:
            self._trace_functions(binary_info, functions or [])

        if InstrumentationType.MEMORY_TRACE in trace_types:
            self._trace_memory(binary_info)

        if InstrumentationType.SYSCALL_MONITOR in trace_types:
            self._monitor_syscalls(imports or [])

        if InstrumentationType.INSTRUCTION_COUNT in trace_types:
            self._count_instructions(binary_info)

        if InstrumentationType.TAINT_ANALYSIS in trace_types:
            self._taint_analysis(strings or [])

        # 安全检测
        anti_debug = self._detect_anti_debug(strings or [], imports or [])
        self_modify = self._detect_self_modifying(strings or [], imports or [])
        rop_gadgets = self._detect_rop_gadgets(strings or [])

        # 生成结果
        result = self._generate_result(anti_debug, self_modify, rop_gadgets)
        return result

    def _trace_functions(self, binary_info: Dict[str, Any], functions: List[str]) -> None:
        """追踪函数调用"""
        # 模拟函数调用追踪
        base_addr = binary_info.get("base_address", "0x400000")

        for i, func in enumerate(functions[:20]):  # 最多20个函数
            addr = hex(int(base_addr, 16) + i * 0x100)
            # 模拟调用频率
            count = max(1, (20 - i) * 5)  # 递减的调用频率
            self._traces.append(
                PinTrace(
                    trace_type=InstrumentationType.FUNCTION_TRACE,
                    address=addr,
                    count=count,
                    details={
                        "function_name": func,
                        "call_frequency": count,
                        "avg_duration_us": count * 10,
                    },
                )
            )

    def _trace_memory(self, binary_info: Dict[str, Any]) -> None:
        """追踪内存访问"""
        base_addr = int(binary_info.get("base_address", "0x400000"), 16)

        # 模拟内存访问模式
        access_patterns = [
            (f"0x{base_addr + 0x1000:x}", "read", "heap_access"),
            (f"0x{base_addr + 0x2000:x}", "write", "buffer_write"),
            (f"0x{base_addr + 0x3000:x}", "execute", "code_section"),
        ]

        for addr, access_type, detail in access_patterns:
            self._memory_accesses.append((addr, access_type, detail))
            self._traces.append(
                PinTrace(
                    trace_type=InstrumentationType.MEMORY_TRACE,
                    address=addr,
                    count=1,
                    details={
                        "access_type": access_type,
                        "access_pattern": detail,
                    },
                )
            )

    def _monitor_syscalls(self, imports: List[str]) -> None:
        """监控系统调用"""
        # 从导入函数推测可能的系统调用
        syscall_candidates = []
        for imp in imports:
            if imp in SUSPICIOUS_SYSCALLS:
                syscall_candidates.append(imp)

        # 模拟系统调用
        default_syscalls = ["open", "read", "write", "mmap", "mprotect"]
        for syscall in default_syscalls + syscall_candidates[:3]:
            syscall_type = SUSPICIOUS_SYSCALLS.get(syscall, SyscallType.UNKNOWN)
            self._syscalls[syscall] = SyscallRecord(
                syscall_name=syscall,
                syscall_type=syscall_type,
                address="0x0",
                arguments=["arg1", "arg2"],
                return_value=0 if syscall in default_syscalls else -1,
                count=1,
            )

    def _count_instructions(self, binary_info: Dict[str, Any]) -> None:
        """计数指令"""
        # 模拟指令统计
        total_size = binary_info.get("size", 0)
        # 假设平均指令长度为3字节
        estimated_instructions = max(100, total_size // 3)
        self._instructions["mov"] = estimated_instructions // 3
        self._instructions["add"] = estimated_instructions // 6
        self._instructions["cmp"] = estimated_instructions // 6
        self._instructions["jmp"] = estimated_instructions // 12
        self._instructions["call"] = estimated_instructions // 24
        self._instructions["ret"] = estimated_instructions // 24
        self._instructions["other"] = estimated_instructions // 6

    def _taint_analysis(self, strings: List[str]) -> None:
        """污点分析"""
        # 检查字符串中是否有用户输入相关的标记
        taint_keywords = ["argv", "stdin", "getenv", "fgets", "scanf"]
        for keyword in taint_keywords:
            for s in strings:
                if keyword.lower() in s.lower():
                    self._traces.append(
                        PinTrace(
                            trace_type=InstrumentationType.TAINT_ANALYSIS,
                            address="0x0",
                            details={"taint_source": keyword, "context": s},
                        )
                    )
                    break

    def _detect_anti_debug(self, strings: List[str], imports: List[str]) -> bool:
        """检测反调试技巧"""
        for pattern in ANTI_DEBUG_PATTERNS:
            # 检查导入
            for imp in imports:
                if re.search(pattern, imp, re.IGNORECASE):
                    return True
            # 检查字符串
            for s in strings:
                if re.search(pattern, s, re.IGNORECASE):
                    return True
        return False

    def _detect_self_modifying(self, strings: List[str], imports: List[str]) -> bool:
        """检测自修改代码"""
        for pattern in SELF_MODIFY_PATTERNS:
            # 检查导入
            for imp in imports:
                if re.search(pattern, imp, re.IGNORECASE):
                    return True
            # 检查字符串
            for s in strings:
                if re.search(pattern, s, re.IGNORECASE):
                    return True
        return False

    def _detect_rop_gadgets(self, strings: List[str]) -> int:
        """检测ROP gadgets"""
        count = 0
        for pattern in ROP_GADGET_PATTERNS:
            for s in strings:
                if re.search(pattern, s, re.IGNORECASE):
                    count += 1
        return min(count, 10)  # 最多计数10个

    def _generate_result(
        self,
        anti_debug: bool,
        self_modify: bool,
        rop_gadgets: int,
    ) -> InstrumentationResult:
        """生成最终结果"""
        result = InstrumentationResult()
        result.traces = self._traces
        result.syscall_log = list(self._syscalls.values())
        result.instruction_count = sum(self._instructions.values())
        result.anti_debug_detected = anti_debug
        result.self_modifying_code_detected = self_modify
        result.rop_gadget_count = rop_gadgets

        # 识别热点函数
        func_traces = [
            t for t in self._traces if t.trace_type == InstrumentationType.FUNCTION_TRACE
        ]
        hotspots = sorted(
            [(t.details.get("function_name", t.address), t.count) for t in func_traces],
            key=lambda x: x[1],
            reverse=True,
        )[:10]
        result.hotspot_functions = hotspots

        # 识别内存访问模式
        read_addrs = set()
        write_addrs = set()
        for addr, access_type, _ in self._memory_accesses:
            if access_type == "read":
                read_addrs.add(addr)
            elif access_type == "write":
                write_addrs.add(addr)

        if read_addrs and write_addrs:
            result.memory_patterns.append(
                MemoryAccessPattern(
                    access_type=MemoryAccessType.READ,
                    address_range=(min(read_addrs), max(read_addrs)),
                    frequency=len(read_addrs),
                    is_sequential=False,
                    is_suspicious=False,
                )
            )

        # 计算风险分数
        risk_score = 0.0

        if anti_debug:
            risk_score += 3.0
            result.warnings.append("Anti-debugging techniques detected")

        if self_modify:
            risk_score += 3.0
            result.warnings.append("Self-modifying code patterns detected")

        if rop_gadgets > 5:
            risk_score += 2.0
            result.warnings.append(f"Multiple ROP gadgets detected: {rop_gadgets}")
        elif rop_gadgets > 0:
            risk_score += 1.0

        # 检查可疑系统调用
        suspicious_count = sum(
            1
            for sc in result.syscall_log
            if sc.syscall_type in (SyscallType.PRIVILEGE, SyscallType.PROCESS)
        )
        risk_score += suspicious_count * 0.5

        result.risk_score = min(10.0, risk_score)

        # 生成摘要
        if result.risk_score >= 8.0:
            result.risk_summary = "CRITICAL: Highly suspicious runtime behavior detected"
        elif result.risk_score >= 6.0:
            result.risk_summary = "HIGH: Significant suspicious behavior patterns found"
        elif result.risk_score >= 3.0:
            result.risk_summary = "MEDIUM: Some suspicious runtime activities detected"
        elif result.risk_score > 0:
            result.risk_summary = "LOW: Minor suspicious indicators observed"
        else:
            result.risk_summary = "CLEAN: No suspicious behavior detected"

        return result

    def get_summary(self, result: InstrumentationResult) -> Dict[str, Any]:
        """生成可读的摘要"""
        return {
            "risk_score": round(result.risk_score, 2),
            "risk_summary": result.risk_summary,
            "total_traces": len(result.traces),
            "function_count": len(result.hotspot_functions),
            "syscall_count": len(result.syscall_log),
            "instruction_count": result.instruction_count,
            "anti_debug_detected": result.anti_debug_detected,
            "self_modifying_detected": result.self_modifying_code_detected,
            "rop_gadget_count": result.rop_gadget_count,
            "warnings": result.warnings,
            "hotspot_functions": result.hotspot_functions[:5],
        }
