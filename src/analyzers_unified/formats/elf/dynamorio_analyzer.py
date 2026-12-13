#!/usr/bin/env python3
"""
DynamoRIO 动态二进制插桩分析器

分析 DynamoRIO 动态二进制插桩工具的执行追踪结果。
支持指令级追踪、代码覆盖率、内存访问检测、系统调用分析、线程竞争、性能热点等。
"""

import logging
import re
import struct
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


class MemoryAccessType(Enum):
    """内存访问类型"""

    READ = "read"
    WRITE = "write"
    EXECUTE = "execute"


class MemoryViolationType(Enum):
    """内存违规类型"""

    BUFFER_OVERFLOW = "buffer_overflow"
    USE_AFTER_FREE = "use_after_free"
    NULL_DEREFERENCE = "null_dereference"
    OUT_OF_BOUNDS = "out_of_bounds"
    UNINITIALIZED_READ = "uninitialized_read"


class ThreadRaceType(Enum):
    """线程竞争类型"""

    DATA_RACE = "data_race"
    RACE_CONDITION = "race_condition"
    DEADLOCK = "deadlock"


class InstructionType(Enum):
    """指令类型分类"""

    ARITHMETIC = "arithmetic"
    MEMORY_ACCESS = "memory_access"
    CONTROL_FLOW = "control_flow"
    SYSTEM_CALL = "system_call"
    FLOATING_POINT = "floating_point"


@dataclass
class InstructionTrace:
    """指令追踪信息"""

    address: str
    mnemonic: str
    operands: str
    opcode: str
    operand_size: int
    instruction_type: InstructionType
    memory_refs: List[Dict[str, Any]] = field(default_factory=list)
    call_target: Optional[str] = None


@dataclass
class MemoryAccess:
    """内存访问记录"""

    address: str
    value: Optional[str] = None
    access_type: MemoryAccessType = MemoryAccessType.READ
    size: int = 0
    timestamp: int = 0


@dataclass
class MemoryViolation:
    """内存违规发现"""

    violation_type: MemoryViolationType
    address: str
    description: str
    context: Dict[str, Any] = field(default_factory=dict)
    severity: str = "high"


@dataclass
class ThreadInfo:
    """线程信息"""

    thread_id: int
    name: str = ""
    syscalls: List[str] = field(default_factory=list)
    memory_accesses: List[MemoryAccess] = field(default_factory=list)
    shared_memory_addresses: Set[str] = field(default_factory=set)


@dataclass
class ThreadRace:
    """线程竞争发现"""

    race_type: ThreadRaceType
    thread_ids: List[int]
    shared_address: str
    description: str
    context: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CodeCoverageInfo:
    """代码覆盖率信息"""

    total_instructions: int = 0
    executed_instructions: int = 0
    covered_functions: Set[str] = field(default_factory=set)
    uncovered_functions: Set[str] = field(default_factory=set)
    basic_blocks_covered: int = 0
    basic_blocks_total: int = 0

    @property
    def coverage_percentage(self) -> float:
        """覆盖率百分比"""
        if self.executed_instructions == 0:
            return 0.0
        return (
            (self.executed_instructions / self.total_instructions * 100)
            if self.total_instructions > 0
            else 0.0
        )


@dataclass
class HotSpot:
    """性能热点"""

    function_name: str
    address: str
    execution_count: int
    percentage: float
    context: Dict[str, Any] = field(default_factory=dict)


@dataclass
class APICallSequence:
    """API调用序列"""

    sequence: List[str] = field(default_factory=list)
    addresses: List[str] = field(default_factory=list)
    timestamps: List[int] = field(default_factory=list)
    parameters: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class DynamoRIOAnalysis:
    """DynamoRIO 分析结果"""

    instruction_traces: List[InstructionTrace] = field(default_factory=list)
    memory_violations: List[MemoryViolation] = field(default_factory=list)
    thread_races: List[ThreadRace] = field(default_factory=list)
    code_coverage: CodeCoverageInfo = field(default_factory=CodeCoverageInfo)
    hot_spots: List[HotSpot] = field(default_factory=list)
    api_sequences: List[APICallSequence] = field(default_factory=list)
    threads: Dict[int, ThreadInfo] = field(default_factory=dict)
    syscalls_detected: List[str] = field(default_factory=list)
    total_execution_time_ms: float = 0.0

    def get_summary(self) -> str:
        """生成分析摘要"""
        lines = [
            "DynamoRIO 动态分析摘要",
            "=" * 50,
            f"指令追踪数: {len(self.instruction_traces)}",
            f"内存违规: {len(self.memory_violations)}",
            f"代码覆盖率: {self.code_coverage.coverage_percentage:.2f}%",
            f"执行指令: {self.code_coverage.executed_instructions}/{self.code_coverage.total_instructions}",
            f"线程竞争: {len(self.thread_races)}",
            f"活跃线程数: {len(self.threads)}",
            f"性能热点: {len(self.hot_spots)}",
            f"系统调用: {len(self.syscalls_detected)}",
            f"执行时间: {self.total_execution_time_ms:.2f}ms",
        ]
        return "\n".join(lines)


class DynamoRIOAnalyzer:
    """DynamoRIO 动态二进制插桩分析器"""

    def __init__(self) -> None:
        self.logger = logging.getLogger(__name__)

    def analyze(self, report_content: str) -> DynamoRIOAnalysis:
        """分析 DynamoRIO 报告内容

        Args:
            report_content: DynamoRIO 追踪日志内容（XML或文本格式）

        Returns:
            DynamoRIOAnalysis: 分析结果
        """
        result = DynamoRIOAnalysis()

        if not report_content or not isinstance(report_content, str):
            return result

        # 解析指令追踪
        result.instruction_traces = self._parse_instruction_traces(report_content)

        # 检测内存违规
        result.memory_violations = self._detect_memory_violations(report_content)

        # 解析线程信息和竞争
        result.threads = self._parse_thread_info(report_content)
        result.thread_races = self._detect_thread_races(report_content)

        # 计算代码覆盖率
        result.code_coverage = self._calculate_code_coverage(result.instruction_traces)

        # 识别性能热点
        result.hot_spots = self._identify_hot_spots(result.instruction_traces)

        # 分析 API 调用序列
        result.api_sequences = self._extract_api_sequences(result.instruction_traces)

        # 解析系统调用
        result.syscalls_detected = self._extract_syscalls(report_content)

        # 解析执行时间
        result.total_execution_time_ms = self._parse_execution_time(report_content)

        return result

    def _parse_instruction_traces(self, content: str) -> List[InstructionTrace]:
        """解析指令追踪"""
        traces = []

        # 匹配格式: ADDR: MNEMONIC OPERANDS [OPCODE]
        # 按行处理以避免跨行匹配问题
        for line in content.split("\n"):
            line = line.strip()
            if not line or ":" not in line:
                continue

            # 模式: 0x401000: mov rax, rbx [48 89 c3]
            instruction_pattern = r"^([a-f0-9x]+):\s+([a-z0-9]+)\s+(.+?)(?:\s+\[([a-f0-9\s]+)\])?$"

            match = re.match(instruction_pattern, line, re.IGNORECASE)
            if not match:
                continue

            addr, mnemonic, operands, opcode = match.groups()

            instr_type = self._classify_instruction(mnemonic)
            memory_refs = self._extract_memory_refs(operands)
            call_target = self._extract_call_target(mnemonic, operands)

            trace = InstructionTrace(
                address=addr.lower(),
                mnemonic=mnemonic.lower(),
                operands=operands.strip(),
                opcode=opcode.strip() if opcode else "",
                operand_size=self._calculate_operand_size(operands),
                instruction_type=instr_type,
                memory_refs=memory_refs,
                call_target=call_target,
            )
            traces.append(trace)

        return traces

    def _classify_instruction(self, mnemonic: str) -> InstructionType:
        """分类指令类型"""
        mnemonic = mnemonic.lower()

        if mnemonic in ["add", "sub", "mul", "div", "xor", "and", "or", "inc", "dec"]:
            return InstructionType.ARITHMETIC
        if mnemonic in ["mov", "movzx", "movsx", "lea", "push", "pop"]:
            return InstructionType.MEMORY_ACCESS
        if mnemonic in ["jmp", "je", "jne", "jz", "jnz", "call", "ret"]:
            return InstructionType.CONTROL_FLOW
        if mnemonic in ["addsd", "mulsd", "divsd", "subsd"]:
            return InstructionType.FLOATING_POINT
        if mnemonic == "syscall" or mnemonic.startswith("int "):
            return InstructionType.SYSTEM_CALL
        return InstructionType.MEMORY_ACCESS

    def _extract_memory_refs(self, operands: str) -> List[Dict[str, Any]]:
        """提取内存引用"""
        refs = []

        # 匹配 [address] 或 [reg+offset] 等模式
        mem_pattern = r"\[([a-f0-9x+\-]*)\]"

        for match in re.finditer(mem_pattern, operands, re.IGNORECASE):
            ref_str = match.group(1)
            refs.append({"reference": ref_str, "type": "memory", "size": 0})

        return refs

    def _extract_call_target(self, mnemonic: str, operands: str) -> Optional[str]:
        """提取函数调用目标"""
        if mnemonic.lower() == "call":
            # 提取目标地址或函数名
            target = operands.strip()
            if target:
                return target
        return None

    def _calculate_operand_size(self, operands: str) -> int:
        """计算操作数大小"""
        # 简单启发式方法
        if "dword" in operands:
            return 4
        if "qword" in operands:
            return 8
        if "word" in operands:
            return 2
        if "byte" in operands:
            return 1
        return 0

    def _detect_memory_violations(self, content: str) -> List[MemoryViolation]:
        """检测内存违规"""
        violations = []

        # 检测缓冲区溢出特征
        if re.search(r"buffer\s+overflow|bounds\s+check|overrun", content, re.IGNORECASE):
            violations.append(
                MemoryViolation(
                    violation_type=MemoryViolationType.BUFFER_OVERFLOW,
                    address="unknown",
                    description="检测到缓冲区溢出迹象",
                    severity="critical",
                )
            )

        # 检测 UAF 特征
        if re.search(r"use\s+after\s+free|freed|deallocated", content, re.IGNORECASE):
            violations.append(
                MemoryViolation(
                    violation_type=MemoryViolationType.USE_AFTER_FREE,
                    address="unknown",
                    description="检测到释放后使用（UAF）",
                    severity="critical",
                )
            )

        # 检测空指针解引用
        if re.search(r"null\s+pointer|nullptr|0x0", content, re.IGNORECASE):
            violations.append(
                MemoryViolation(
                    violation_type=MemoryViolationType.NULL_DEREFERENCE,
                    address="0x0",
                    description="检测到空指针解引用",
                    severity="high",
                )
            )

        # 检测越界访问
        if re.search(r"out\s+of\s+bounds|boundary|overflow", content, re.IGNORECASE):
            violations.append(
                MemoryViolation(
                    violation_type=MemoryViolationType.OUT_OF_BOUNDS,
                    address="unknown",
                    description="检测到越界内存访问",
                    severity="high",
                )
            )

        return violations

    def _parse_thread_info(self, content: str) -> Dict[int, ThreadInfo]:
        """解析线程信息"""
        threads = {}

        # 匹配线程信息: Thread XXX, Name: YYY
        thread_pattern = r"Thread\s+(\d+)(?:,\s+Name:\s+(\S+))?"

        for match in re.finditer(thread_pattern, content):
            thread_id = int(match.group(1))
            name = match.group(2) or f"Thread-{thread_id}"

            threads[thread_id] = ThreadInfo(thread_id=thread_id, name=name)

        # 如果没有找到线程信息，默认创建一个主线程
        if not threads:
            threads[0] = ThreadInfo(thread_id=0, name="main")

        return threads

    def _detect_thread_races(self, content: str) -> List[ThreadRace]:
        """检测线程竞争"""
        races = []

        # 检测数据竞争特征
        if re.search(r"data\s+race|race\s+condition", content, re.IGNORECASE):
            races.append(
                ThreadRace(
                    race_type=ThreadRaceType.DATA_RACE,
                    thread_ids=[],
                    shared_address="unknown",
                    description="检测到数据竞争",
                    context={"severity": "high"},
                )
            )

        # 检测死锁特征
        if re.search(r"deadlock|circular\s+wait", content, re.IGNORECASE):
            races.append(
                ThreadRace(
                    race_type=ThreadRaceType.DEADLOCK,
                    thread_ids=[],
                    shared_address="unknown",
                    description="检测到潜在死锁",
                    context={"severity": "critical"},
                )
            )

        return races

    def _calculate_code_coverage(self, traces: List[InstructionTrace]) -> CodeCoverageInfo:
        """计算代码覆盖率"""
        coverage = CodeCoverageInfo()

        coverage.total_instructions = len(traces)
        coverage.executed_instructions = len(traces)

        # 统计覆盖的函数
        functions = set()
        for trace in traces:
            if trace.call_target:
                functions.add(trace.call_target)

        coverage.covered_functions = functions

        # 基本块统计（简化版：使用 jmp 指令作为基本块分隔符）
        coverage.basic_blocks_covered = len([t for t in traces if "jmp" in t.mnemonic.lower()])
        coverage.basic_blocks_total = max(coverage.basic_blocks_covered, 1)

        return coverage

    def _identify_hot_spots(self, traces: List[InstructionTrace]) -> List[HotSpot]:
        """识别性能热点"""
        hot_spots = []

        # 统计每个地址的执行次数
        execution_counts: Dict[str, int] = {}
        for trace in traces:
            execution_counts[trace.address] = execution_counts.get(trace.address, 0) + 1

        # 找出执行次数最多的指令
        sorted_addresses = sorted(execution_counts.items(), key=lambda x: x[1], reverse=True)

        total_executions = len(traces)
        for address, count in sorted_addresses[:10]:  # 只取前10个热点
            if count > total_executions * 0.01:  # 至少占 1%
                percentage = (count / total_executions) * 100
                hot_spots.append(
                    HotSpot(
                        function_name=f"func_{address}",
                        address=address,
                        execution_count=count,
                        percentage=percentage,
                    )
                )

        return hot_spots

    def _extract_api_sequences(self, traces: List[InstructionTrace]) -> List[APICallSequence]:
        """提取 API 调用序列"""
        sequences = []

        # 收集所有 call 指令的目标
        api_calls = []
        for i, trace in enumerate(traces):
            if trace.call_target:
                api_calls.append((i, trace.call_target))

        # 构建调用序列
        if api_calls:
            sequence = APICallSequence()
            for idx, target in api_calls:
                sequence.sequence.append(target)
                sequence.addresses.append(traces[idx].address if idx < len(traces) else "")
                sequence.timestamps.append(idx)

            if sequence.sequence:
                sequences.append(sequence)

        return sequences

    def _extract_syscalls(self, content: str) -> List[str]:
        """提取系统调用"""
        syscalls = []

        # 匹配 syscall 或 int XX 模式
        syscall_pattern = r"(?:syscall|int\s+0x[0-9a-f]+)\s+([a-z_0-9]+)?"

        for match in re.finditer(syscall_pattern, content, re.IGNORECASE):
            syscall_name = match.group(1)
            if syscall_name:
                syscalls.append(syscall_name)

        # 移除重复
        return list(set(syscalls))

    def _parse_execution_time(self, content: str) -> float:
        """解析执行时间"""
        # 匹配 Execution time: XXX ms 等模式
        time_pattern = r"execution\s+time[:\s]*(\d+(?:\.\d+)?)\s*(?:ms|milliseconds)"

        match = re.search(time_pattern, content, re.IGNORECASE)
        if match:
            return float(match.group(1))

        return 0.0

    def get_summary(self, analysis: DynamoRIOAnalysis) -> str:
        """获取分析摘要"""
        return analysis.get_summary()
