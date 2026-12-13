#!/usr/bin/env python3
"""
Valgrind 内存分析工具结果解析器

解析 Valgrind 工具集的分析结果，包括：
- Memcheck: 内存泄漏、越界访问、未初始化读取
- Helgrind: 数据竞争、死锁检测
- Callgrind: 性能分析
- Massif: 堆内存使用分析
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from src.domain.types import Severity as SeverityLevel


logger = logging.getLogger(__name__)


class ValgrindTool(Enum):
    """Valgrind 工具类型"""

    MEMCHECK = "memcheck"
    HELGRIND = "helgrind"
    CALLGRIND = "callgrind"
    MASSIF = "massif"


class ErrorKind(Enum):
    """错误类型"""

    # Memcheck
    LEAK_DEFINITE = "leak_definite"
    LEAK_INDIRECT = "leak_indirect"
    LEAK_POSSIBLE = "leak_possible"
    LEAK_REACHABLE = "leak_reachable"
    INVALID_READ = "invalid_read"
    INVALID_WRITE = "invalid_write"
    INVALID_FREE = "invalid_free"
    MISMATCHED_FREE = "mismatched_free"
    USE_AFTER_FREE = "use_after_free"
    UNINITIALIZED_READ = "uninitialized_read"
    UNINITIALIZED_VALUE = "uninitialized_value"
    SYSCALL_PARAM = "syscall_param"

    # Helgrind
    DATA_RACE = "data_race"
    RACE_CONDITION = "race_condition"
    POSSIBLE_RACE = "possible_race"
    LOCK_DEADLOCK = "lock_deadlock"
    LOCK_ACQUIRED_INCORRECTLY = "lock_acquired_incorrectly"
    LOCK_RELEASED_INCORRECTLY = "lock_released_incorrectly"


@dataclass
class StackFrame:
    """调用栈帧"""

    function_name: str
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    instruction_pointer: Optional[str] = None
    object_name: Optional[str] = None


@dataclass
class StackTrace:
    """调用栈追踪"""

    frames: List[StackFrame] = field(default_factory=list)
    depth: int = 0

    def get_top_function(self) -> Optional[str]:
        """获取栈顶函数"""
        return self.frames[0].function_name if self.frames else None


@dataclass
class ValgrindError:
    """Valgrind 检测到的错误"""

    error_id: str
    kind: ErrorKind
    tool: ValgrindTool
    severity: SeverityLevel
    summary: str
    description: str
    aux_text: Optional[str] = None
    stack_trace: Optional[StackTrace] = None
    context: Dict[str, Any] = field(default_factory=dict)
    source_file: Optional[str] = None
    line_number: Optional[int] = None


@dataclass
class LeakInfo:
    """内存泄漏信息"""

    leak_type: ErrorKind  # LEAK_DEFINITE, LEAK_POSSIBLE, etc.
    bytes_leaked: int
    blocks_leaked: int
    stack_trace: Optional[StackTrace] = None
    context: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SuppressedError:
    """被抑制的错误"""

    count: int
    message: str
    suppression_name: str


@dataclass
class SuppressionRule:
    """抑制规则"""

    name: str
    tool: ValgrindTool
    kind: ErrorKind
    pattern: str
    enabled: bool = True
    context: Dict[str, Any] = field(default_factory=dict)


@dataclass
class HeapAllocation:
    """堆分配信息（Massif）"""

    address: str
    size: int
    allocated_at: StackTrace = field(default_factory=StackTrace)
    freed_at: Optional[StackTrace] = None
    is_active: bool = True


@dataclass
class ThreadInfo:
    """线程信息（Helgrind）"""

    thread_id: int
    name: Optional[str] = None
    held_locks: List[str] = field(default_factory=list)
    waited_locks: List[str] = field(default_factory=list)


@dataclass
class ValgrindAnalysis:
    """Valgrind 分析结果"""

    tool: ValgrindTool
    errors: List[ValgrindError] = field(default_factory=list)
    leak_summaries: Dict[str, int] = field(default_factory=dict)
    memory_leaks: List[LeakInfo] = field(default_factory=list)
    suppressions: List[SuppressedError] = field(default_factory=list)
    total_errors: int = 0
    total_leaked_bytes: int = 0
    total_leaked_blocks: int = 0
    suppressions_used: int = 0
    threads: Dict[int, ThreadInfo] = field(default_factory=dict)

    def get_summary(self) -> str:
        """生成分析摘要"""
        lines = [
            f"Valgrind {self.tool.value} 分析摘要",
            "=" * 50,
            f"工具: {self.tool.value}",
            f"检测到的错误: {self.total_errors}",
            f"内存泄漏: {len(self.memory_leaks)}",
            f"泄漏字节: {self.total_leaked_bytes}",
            f"被抑制的错误: {self.suppressions_used}",
        ]

        if self.leak_summaries:
            lines.append("泄漏摘要:")
            for leak_type, count in self.leak_summaries.items():
                lines.append(f"  {leak_type}: {count}")

        return "\n".join(lines)


class ValgrindAnalyzer:
    """Valgrind 内存分析工具结果解析器"""

    def __init__(self) -> None:
        self.logger = logging.getLogger(__name__)

    def analyze(self, report_content: str) -> ValgrindAnalysis:
        """分析 Valgrind 报告内容

        Args:
            report_content: Valgrind XML 或文本报告内容

        Returns:
            ValgrindAnalysis: 分析结果
        """
        result = ValgrindAnalysis(tool=ValgrindTool.MEMCHECK)

        if not report_content or not isinstance(report_content, str):
            return result

        # 检测使用的工具
        result.tool = self._detect_tool(report_content)

        # 解析错误
        result.errors = self._parse_errors(report_content)
        result.total_errors = len(result.errors)

        # 解析内存泄漏
        result.memory_leaks = self._parse_memory_leaks(report_content)
        result.total_leaked_bytes = sum(leak.bytes_leaked for leak in result.memory_leaks)
        result.total_leaked_blocks = sum(leak.blocks_leaked for leak in result.memory_leaks)

        # 计算泄漏摘要
        result.leak_summaries = self._calculate_leak_summaries(result.memory_leaks)

        # 解析被抑制的错误
        result.suppressions = self._parse_suppressions(report_content)
        result.suppressions_used = sum(supp.count for supp in result.suppressions)

        # 解析线程信息（Helgrind）
        if result.tool == ValgrindTool.HELGRIND:
            result.threads = self._parse_helgrind_threads(report_content)

        return result

    def _detect_tool(self, content: str) -> ValgrindTool:
        """检测使用的 Valgrind 工具"""
        content_lower = content.lower()

        if "helgrind" in content_lower or "thread_race" in content_lower:
            return ValgrindTool.HELGRIND
        if "callgrind" in content_lower or "callgrind" in content_lower:
            return ValgrindTool.CALLGRIND
        if "massif" in content_lower or "heap_alloc" in content_lower:
            return ValgrindTool.MASSIF
        return ValgrindTool.MEMCHECK

    def _parse_errors(self, content: str) -> List[ValgrindError]:
        """解析错误信息"""
        errors = []

        # XML 格式错误解析
        error_pattern = r"<error>\s*<unique>([^<]+)</unique>\s*<kind>([^<]+)</kind>\s*<text>([^<]*)</text>\s*(?:<auxwhat>([^<]*)</auxwhat>)?\s*</error>"

        for match in re.finditer(error_pattern, content, re.DOTALL):
            error_id, kind_str, summary, aux_text = match.groups()

            kind = self._parse_error_kind(kind_str)
            severity = self._determine_severity(kind)
            tool = self._detect_tool(content)

            # 提取堆栈跟踪
            stack_trace = self._extract_stack_trace(content, error_id)

            error = ValgrindError(
                error_id=error_id.strip(),
                kind=kind,
                tool=tool,
                severity=severity,
                summary=summary.strip() if summary else kind_str,
                description=f"{kind_str}: {summary}" if summary else kind_str,
                aux_text=aux_text.strip() if aux_text else None,
                stack_trace=stack_trace,
            )
            errors.append(error)

        # 如果没有匹配到 XML 格式，尝试文本格式
        if not errors:
            errors = self._parse_text_format_errors(content)

        return errors

    def _parse_text_format_errors(self, content: str) -> List[ValgrindError]:
        """解析文本格式的错误"""
        errors = []
        seen_errors = set()

        # 文本格式: ==PID== ERROR SUMMARY: XXX error(s) from YYY context(s)
        # 或: ==PID== invalid read of N bytes ...
        error_lines = re.findall(r"==[0-9]+==\s+(.+)", content)

        for i, line in enumerate(error_lines):
            if any(
                k in line.lower()
                for k in [
                    "invalid read",
                    "invalid write",
                    "invalid free",
                    "use after free",
                    "leak",
                    "race",
                    "deadlock",
                    "uninitialized",
                ]
            ):
                kind = self._extract_kind_from_text(line)

                # 避免重复
                line_key = (kind, line)
                if line_key in seen_errors:
                    continue
                seen_errors.add(line_key)

                severity = self._determine_severity(kind)

                error = ValgrindError(
                    error_id=f"err_{i}",
                    kind=kind,
                    tool=self._detect_tool(content),
                    severity=severity,
                    summary=line.strip(),
                    description=line.strip(),
                )
                errors.append(error)

        return errors

    def _parse_error_kind(self, kind_str: str) -> ErrorKind:
        """解析错误类型"""
        kind_str = kind_str.lower().strip()

        kind_map = {
            "leak_definite": ErrorKind.LEAK_DEFINITE,
            "leak_indirect": ErrorKind.LEAK_INDIRECT,
            "leak_possible": ErrorKind.LEAK_POSSIBLE,
            "leak_reachable": ErrorKind.LEAK_REACHABLE,
            "invalid_read": ErrorKind.INVALID_READ,
            "invalid_write": ErrorKind.INVALID_WRITE,
            "invalid_free": ErrorKind.INVALID_FREE,
            "mismatched_free": ErrorKind.MISMATCHED_FREE,
            "use_after_free": ErrorKind.USE_AFTER_FREE,
            "uninitialised_read": ErrorKind.UNINITIALIZED_READ,
            "uninitialised_value": ErrorKind.UNINITIALIZED_VALUE,
            "syscall_param": ErrorKind.SYSCALL_PARAM,
            "thread_race": ErrorKind.DATA_RACE,
            "race_condition": ErrorKind.RACE_CONDITION,
            "lock_deadlock": ErrorKind.LOCK_DEADLOCK,
        }

        return kind_map.get(kind_str, ErrorKind.INVALID_READ)

    def _extract_kind_from_text(self, line: str) -> ErrorKind:
        """从文本行提取错误类型"""
        line_lower = line.lower()

        if "invalid read" in line_lower:
            return ErrorKind.INVALID_READ
        if "invalid write" in line_lower:
            return ErrorKind.INVALID_WRITE
        if "leak" in line_lower:
            if "definite" in line_lower:
                return ErrorKind.LEAK_DEFINITE
            if "indirect" in line_lower:
                return ErrorKind.LEAK_INDIRECT
            if "possible" in line_lower:
                return ErrorKind.LEAK_POSSIBLE
            return ErrorKind.LEAK_DEFINITE
        if "race" in line_lower:
            return ErrorKind.DATA_RACE
        if "deadlock" in line_lower:
            return ErrorKind.LOCK_DEADLOCK
        return ErrorKind.INVALID_READ

    def _determine_severity(self, kind: ErrorKind) -> SeverityLevel:
        """根据错误类型确定严重程度"""
        critical_kinds = {
            ErrorKind.INVALID_READ,
            ErrorKind.INVALID_WRITE,
            ErrorKind.USE_AFTER_FREE,
            ErrorKind.INVALID_FREE,
            ErrorKind.LEAK_DEFINITE,
            ErrorKind.DATA_RACE,
            ErrorKind.LOCK_DEADLOCK,
        }

        high_kinds = {
            ErrorKind.LEAK_INDIRECT,
            ErrorKind.LEAK_POSSIBLE,
            ErrorKind.UNINITIALIZED_READ,
            ErrorKind.UNINITIALIZED_VALUE,
            ErrorKind.MISMATCHED_FREE,
            ErrorKind.RACE_CONDITION,
        }

        if kind in critical_kinds:
            return SeverityLevel.CRITICAL
        if kind in high_kinds:
            return SeverityLevel.HIGH
        return SeverityLevel.MEDIUM

    def _extract_stack_trace(self, content: str, error_id: str) -> Optional[StackTrace]:
        """提取堆栈跟踪"""
        stack_trace = StackTrace()

        # 寻找对应错误 ID 的堆栈信息
        # 格式: <stack><frame>...
        stack_pattern = rf"<error>.*?<unique>{error_id}</unique>.*?<stack>(.*?)</stack>"

        match = re.search(stack_pattern, content, re.DOTALL)
        if match:
            stack_content = match.group(1)

            # 提取帧信息
            frame_pattern = r"<frame>\s*(?:<ip>([^<]*)</ip>)?\s*(?:<fn>([^<]*)</fn>)?\s*(?:<file>([^<]*)</file>)?\s*(?:<line>([^<]*)</line>)?\s*(?:<obj>([^<]*)</obj>)?\s*</frame>"

            for frame_match in re.finditer(frame_pattern, stack_content):
                ip, func, file_path, line, obj = frame_match.groups()

                line_num = None
                if line:
                    try:
                        line_num = int(line)
                    except ValueError:
                        pass

                frame = StackFrame(
                    function_name=func.strip() if func else "unknown",
                    file_path=file_path.strip() if file_path else None,
                    line_number=line_num,
                    instruction_pointer=ip.strip() if ip else None,
                    object_name=obj.strip() if obj else None,
                )
                stack_trace.frames.append(frame)

        stack_trace.depth = len(stack_trace.frames)
        return stack_trace if stack_trace.frames else None

    def _parse_memory_leaks(self, content: str) -> List[LeakInfo]:
        """解析内存泄漏信息"""
        leaks = []

        # 匹配泄漏摘要行: definitely lost: XXX bytes in YYY blocks
        leak_pattern = r"(definitely|indirectly|possibly|reachably)\s+lost:\s+(\d+)\s+bytes?\s+in\s+(\d+)\s+blocks?"

        for match in re.finditer(leak_pattern, content, re.IGNORECASE):
            leak_type_str, bytes_str, blocks_str = match.groups()

            leak_type = {
                "definitely": ErrorKind.LEAK_DEFINITE,
                "indirectly": ErrorKind.LEAK_INDIRECT,
                "possibly": ErrorKind.LEAK_POSSIBLE,
                "reachably": ErrorKind.LEAK_REACHABLE,
            }.get(leak_type_str.lower(), ErrorKind.LEAK_DEFINITE)

            leak = LeakInfo(
                leak_type=leak_type, bytes_leaked=int(bytes_str), blocks_leaked=int(blocks_str)
            )
            leaks.append(leak)

        return leaks

    def _calculate_leak_summaries(self, leaks: List[LeakInfo]) -> Dict[str, int]:
        """计算泄漏摘要"""
        summaries = {}

        for leak in leaks:
            leak_type_name = leak.leak_type.value
            summaries[leak_type_name] = summaries.get(leak_type_name, 0) + leak.bytes_leaked

        return summaries

    def _parse_suppressions(self, content: str) -> List[SuppressedError]:
        """解析被抑制的错误"""
        suppressions = []

        # 匹配: suppressed XXX errors from YYY contexts
        supp_pattern = r"suppressed\s+(\d+)\s+error[s]?(?:.*?from\s+(\d+)\s+context[s]?)?"

        for match in re.finditer(supp_pattern, content, re.IGNORECASE):
            count_str = match.group(1)
            context_str = match.group(2)

            suppressed = SuppressedError(
                count=int(count_str),
                message=(
                    f"{count_str} errors from {context_str} contexts"
                    if context_str
                    else f"{count_str} errors"
                ),
                suppression_name=f"suppression_{int(count_str)}",
            )
            suppressions.append(suppressed)

        return suppressions

    def _parse_helgrind_threads(self, content: str) -> Dict[int, ThreadInfo]:
        """解析 Helgrind 线程信息"""
        threads = {}

        # 匹配线程信息: Thread XXX: ...
        thread_pattern = r"Thread\s+(\d+)(?::\s*(.+?))?(?=Thread|\Z)"

        for match in re.finditer(thread_pattern, content, re.DOTALL):
            thread_id_str, details = match.groups()

            try:
                thread_id = int(thread_id_str)
                thread = ThreadInfo(thread_id=thread_id)

                if details:
                    # 提取线程名称
                    name_match = re.search(r"Name:\s*(\S+)", details)
                    if name_match:
                        thread.name = name_match.group(1)

                    # 提取持有的锁
                    locks = re.findall(r"lock\s+0x([a-f0-9]+)", details, re.IGNORECASE)
                    thread.held_locks = locks

                threads[thread_id] = thread
            except ValueError:
                continue

        return threads

    def get_summary(self, analysis: ValgrindAnalysis) -> str:
        """获取分析摘要"""
        return analysis.get_summary()
