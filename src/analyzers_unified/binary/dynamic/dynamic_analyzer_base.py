#!/usr/bin/env python3

"""
动态分析框架基础模块

此模块定义了动态二进制分析的核心接口和基础实现，支持指令级模拟、
状态跟踪和执行路径分析。作为静态分析的补充，动态分析可以提供更丰富的
运行时行为信息。

作者: Claude
日期: 2025-04-06
"""

import logging
import os
import tempfile
import threading
import time
import uuid
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..core.binary_format_analyzer import BinaryAnalysisResult, BinaryInfo, BinaryType


logger = logging.getLogger("binary_analysis.dynamic")


class ExecutionState(Enum):
    """执行状态枚举"""

    INIT = auto()  # 初始化状态
    RUNNING = auto()  # 执行中
    PAUSED = auto()  # 暂停
    STOPPED = auto()  # 正常停止
    ERROR = auto()  # 错误停止
    TIMEOUT = auto()  # 超时停止


class ExecutionMode(Enum):
    """执行模式枚举"""

    CONCRETE = auto()  # 具体执行模式，使用真实值
    SYMBOLIC = auto()  # 符号执行模式，使用符号值
    HYBRID = auto()  # 混合执行模式，部分使用符号值


class MemoryAccess:
    """内存访问记录"""

    def __init__(
        self,
        address: int,
        size: int,
        value: Optional[bytes] = None,
        is_read: bool = True,
        timestamp: Optional[float] = None,
        instruction_addr: Optional[int] = None,
    ):
        """初始化内存访问记录

        Args:
            address: 访问的内存地址
            size: 访问的字节大小
            value: 内存值(读取或写入)
            is_read: 是否是读取操作
            timestamp: 访问时间戳
            instruction_addr: 执行内存访问的指令地址
        """
        self.address = address
        self.size = size
        self.value = value
        self.is_read = is_read
        self.timestamp = timestamp or time.time()
        self.instruction_addr = instruction_addr

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典

        Returns:
            记录字典
        """
        return {
            "address": hex(self.address),
            "size": self.size,
            "value": self.value.hex() if self.value else None,
            "type": "read" if self.is_read else "write",
            "timestamp": self.timestamp,
            "instruction_addr": hex(self.instruction_addr) if self.instruction_addr else None,
        }


class RegisterAccess:
    """寄存器访问记录"""

    def __init__(
        self,
        register: str,
        value: Any,
        is_read: bool = True,
        timestamp: Optional[float] = None,
        instruction_addr: Optional[int] = None,
    ):
        """初始化寄存器访问记录

        Args:
            register: 寄存器名称
            value: 寄存器值
            is_read: 是否是读取操作
            timestamp: 访问时间戳
            instruction_addr: 执行寄存器访问的指令地址
        """
        self.register = register
        self.value = value
        self.is_read = is_read
        self.timestamp = timestamp or time.time()
        self.instruction_addr = instruction_addr

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典

        Returns:
            记录字典
        """
        # 处理不同类型的值
        if isinstance(self.value, int):
            value_str = hex(self.value)
        elif isinstance(self.value, bytes):
            value_str = self.value.hex()
        else:
            value_str = str(self.value)

        return {
            "register": self.register,
            "value": value_str,
            "type": "read" if self.is_read else "write",
            "timestamp": self.timestamp,
            "instruction_addr": hex(self.instruction_addr) if self.instruction_addr else None,
        }


class ApiCall:
    """API调用记录"""

    def __init__(
        self,
        name: str,
        module: str,
        arguments: Dict[str, Any],
        return_value: Any = None,
        timestamp: Optional[float] = None,
        instruction_addr: Optional[int] = None,
    ):
        """初始化API调用记录

        Args:
            name: API函数名称
            module: 模块名称
            arguments: 参数字典
            return_value: 返回值
            timestamp: 调用时间戳
            instruction_addr: 调用点的指令地址
        """
        self.name = name
        self.module = module
        self.arguments = arguments
        self.return_value = return_value
        self.timestamp = timestamp or time.time()
        self.instruction_addr = instruction_addr

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典

        Returns:
            记录字典
        """
        # 处理参数值
        args_dict = {}
        for arg_name, arg_value in self.arguments.items():
            if isinstance(arg_value, int):
                args_dict[arg_name] = hex(arg_value)
            elif isinstance(arg_value, bytes):
                args_dict[arg_name] = arg_value.hex()
            else:
                args_dict[arg_name] = str(arg_value)

        # 处理返回值
        if isinstance(self.return_value, int):
            ret_value = hex(self.return_value)
        elif isinstance(self.return_value, bytes):
            ret_value = self.return_value.hex()
        else:
            ret_value = str(self.return_value) if self.return_value is not None else None

        return {
            "name": self.name,
            "module": self.module,
            "arguments": args_dict,
            "return_value": ret_value,
            "timestamp": self.timestamp,
            "instruction_addr": hex(self.instruction_addr) if self.instruction_addr else None,
        }


class Instruction:
    """指令记录"""

    def __init__(
        self,
        address: int,
        mnemonic: str,
        operands: str,
        bytes_data: bytes,
        timestamp: Optional[float] = None,
    ):
        """初始化指令记录

        Args:
            address: 指令地址
            mnemonic: 指令助记符
            operands: 操作数字符串
            bytes_data: 指令字节
            timestamp: 执行时间戳
        """
        self.address = address
        self.mnemonic = mnemonic
        self.operands = operands
        self.bytes_data = bytes_data
        self.timestamp = timestamp or time.time()

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典

        Returns:
            记录字典
        """
        return {
            "address": hex(self.address),
            "mnemonic": self.mnemonic,
            "operands": self.operands,
            "bytes": self.bytes_data.hex(),
            "timestamp": self.timestamp,
        }

    def __str__(self) -> str:
        """字符串表示"""
        return f"{hex(self.address)}: {self.mnemonic} {self.operands}"


class ControlFlow:
    """控制流记录"""

    def __init__(
        self,
        from_addr: int,
        to_addr: int,
        flow_type: str,
        condition: Optional[str] = None,
        timestamp: Optional[float] = None,
    ):
        """初始化控制流记录

        Args:
            from_addr: 源地址
            to_addr: 目标地址
            flow_type: 控制流类型(call, jump, ret等)
            condition: 条件描述(对于条件跳转)
            timestamp: 执行时间戳
        """
        self.from_addr = from_addr
        self.to_addr = to_addr
        self.flow_type = flow_type
        self.condition = condition
        self.timestamp = timestamp or time.time()

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典

        Returns:
            记录字典
        """
        return {
            "from": hex(self.from_addr),
            "to": hex(self.to_addr),
            "type": self.flow_type,
            "condition": self.condition,
            "timestamp": self.timestamp,
        }


class ExecutionTrace:
    """执行轨迹"""

    def __init__(self, binary_path: str, mode: ExecutionMode = ExecutionMode.CONCRETE) -> None:
        """初始化执行轨迹

        Args:
            binary_path: 二进制文件路径
            mode: 执行模式
        """
        self.binary_path = binary_path
        self.binary_name = os.path.basename(binary_path)
        self.mode = mode
        self.trace_id = str(uuid.uuid4())
        self.start_time = time.time()
        self.end_time = None

        # 轨迹数据
        self.instructions: List[Instruction] = []
        self.memory_accesses: List[MemoryAccess] = []
        self.register_accesses: List[RegisterAccess] = []
        self.api_calls: List[ApiCall] = []
        self.control_flows: List[ControlFlow] = []

        # 统计信息
        self.instruction_count = 0
        self.memory_read_count = 0
        self.memory_write_count = 0
        self.visited_addresses: Set[int] = set()

        # 状态
        self.state = ExecutionState.INIT

    def add_instruction(self, instruction: Instruction) -> None:
        """添加指令记录

        Args:
            instruction: 指令记录
        """
        self.instructions.append(instruction)
        self.instruction_count += 1
        self.visited_addresses.add(instruction.address)

    def add_memory_access(self, access: MemoryAccess) -> None:
        """添加内存访问记录

        Args:
            access: 内存访问记录
        """
        self.memory_accesses.append(access)
        if access.is_read:
            self.memory_read_count += 1
        else:
            self.memory_write_count += 1

    def add_register_access(self, access: RegisterAccess) -> None:
        """添加寄存器访问记录

        Args:
            access: 寄存器访问记录
        """
        self.register_accesses.append(access)

    def add_api_call(self, call: ApiCall) -> None:
        """添加API调用记录

        Args:
            call: API调用记录
        """
        self.api_calls.append(call)

    def add_control_flow(self, flow: ControlFlow) -> None:
        """添加控制流记录

        Args:
            flow: 控制流记录
        """
        self.control_flows.append(flow)

    def complete(self, state: ExecutionState = ExecutionState.STOPPED) -> None:
        """完成执行轨迹

        Args:
            state: 结束状态
        """
        self.end_time = time.time()
        self.state = state

    def get_duration(self) -> float:
        """获取执行持续时间

        Returns:
            持续时间(秒)
        """
        end = self.end_time or time.time()
        return end - self.start_time

    def get_coverage(self) -> Dict[str, Any]:
        """获取覆盖率信息

        Returns:
            覆盖率字典
        """
        return {
            "instruction_count": self.instruction_count,
            "unique_addresses": len(self.visited_addresses),
            "memory_reads": self.memory_read_count,
            "memory_writes": self.memory_write_count,
            "api_calls": len(self.api_calls),
        }

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典

        Returns:
            轨迹字典
        """
        return {
            "trace_id": self.trace_id,
            "binary_path": self.binary_path,
            "binary_name": self.binary_name,
            "mode": self.mode.name,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration": self.get_duration(),
            "state": self.state.name,
            "coverage": self.get_coverage(),
            "instructions": [
                instr.to_dict() for instr in self.instructions[-100:]
            ],  # 只保留最后100条指令
            "memory_accesses": [
                access.to_dict() for access in self.memory_accesses[-100:]
            ],  # 只保留最后100条
            "api_calls": [call.to_dict() for call in self.api_calls],
            "control_flows": [
                flow.to_dict() for flow in self.control_flows[-100:]
            ],  # 只保留最后100条
        }

    def save(self, output_path: Optional[str] = None) -> str:
        """保存轨迹到文件

        Args:
            output_path: 输出文件路径

        Returns:
            保存的文件路径
        """
        import json

        if not output_path:
            # 创建临时文件或使用默认命名
            filename = f"trace_{self.binary_name}_{self.trace_id[:8]}.json"
            output_path = os.path.join(tempfile.gettempdir(), filename)

        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2, ensure_ascii=False)

        return output_path


class DynamicAnalysisContext:
    """动态分析上下文"""

    def __init__(
        self,
        binary_path: str,
        binary_info: Optional[BinaryInfo] = None,
        static_result: Optional[BinaryAnalysisResult] = None,
        mode: ExecutionMode = ExecutionMode.CONCRETE,
        timeout: Optional[float] = None,
        temp_dir: Optional[str] = None,
    ):
        """初始化分析上下文

        Args:
            binary_path: 二进制文件路径
            binary_info: 二进制文件信息
            static_result: 静态分析结果
            mode: 执行模式
            timeout: 超时时间(秒)
            temp_dir: 临时目录
        """
        self.binary_path = binary_path
        self.binary_info = binary_info
        self.static_result = static_result
        self.mode = mode
        self.timeout = timeout

        # 临时目录
        if temp_dir:
            self.temp_dir = temp_dir
            os.makedirs(temp_dir, exist_ok=True)
        else:
            self.temp_dir = tempfile.mkdtemp(prefix="dynanalysis_")

        # 跟踪和状态
        self.current_trace = ExecutionTrace(binary_path, mode)
        self.traces: List[ExecutionTrace] = []
        self.state = ExecutionState.INIT

        # 线程和锁
        self.execution_thread = None
        self.lock = threading.RLock()
        self.event_callbacks: Dict[str, List[Callable]] = {}

    def add_event_callback(self, event_type: str, callback: Callable) -> None:
        """添加事件回调

        Args:
            event_type: 事件类型
            callback: 回调函数
        """
        with self.lock:
            if event_type not in self.event_callbacks:
                self.event_callbacks[event_type] = []
            self.event_callbacks[event_type].append(callback)

    def trigger_event(self, event_type: str, data: Any = None) -> None:
        """触发事件

        Args:
            event_type: 事件类型
            data: 事件数据
        """
        with self.lock:
            callbacks = self.event_callbacks.get(event_type, [])

        for callback in callbacks:
            try:
                callback(event_type, data)
            except Exception as e:
                logger.error(f"事件回调出错: {e}")

    def start_new_trace(self) -> ExecutionTrace:
        """开始新的执行轨迹

        Returns:
            新的执行轨迹
        """
        with self.lock:
            # 完成当前轨迹
            if self.current_trace and self.current_trace.state == ExecutionState.RUNNING:
                self.current_trace.complete(ExecutionState.STOPPED)
                self.traces.append(self.current_trace)

            # 创建新轨迹
            self.current_trace = ExecutionTrace(self.binary_path, self.mode)
            self.state = ExecutionState.INIT

            return self.current_trace

    def get_all_traces(self) -> List[ExecutionTrace]:
        """获取所有执行轨迹

        Returns:
            轨迹列表
        """
        with self.lock:
            result = self.traces.copy()
            if self.current_trace:
                result.append(self.current_trace)
            return result

    def cleanup(self) -> None:
        """清理临时资源"""
        try:
            import shutil

            shutil.rmtree(self.temp_dir, ignore_errors=True)
        except Exception as e:
            logger.warning(f"清理临时目录失败: {e}")


class DynamicAnalysisResult:
    """动态分析结果"""

    def __init__(
        self, binary_path: str, static_result: Optional[BinaryAnalysisResult] = None
    ) -> None:
        """初始化分析结果

        Args:
            binary_path: 二进制文件路径
            static_result: 静态分析结果
        """
        self.binary_path = binary_path
        self.binary_name = os.path.basename(binary_path)
        self.static_result = static_result
        self.traces: List[ExecutionTrace] = []

        # 分析结果
        self.executed_functions: Dict[int, str] = {}  # 地址 -> 函数名
        self.api_calls: List[ApiCall] = []
        self.memory_map: Dict[int, bytes] = {}  # 地址 -> 内容
        self.strings_accessed: List[Tuple[int, str]] = []  # (地址, 字符串)
        self.suspicious_behaviors: List[Dict[str, Any]] = []

        # 元数据
        self.analysis_time = time.time()
        self.total_instructions = 0
        self.coverage = {}

    def add_trace(self, trace: ExecutionTrace) -> None:
        """添加执行轨迹

        Args:
            trace: 执行轨迹
        """
        self.traces.append(trace)

        # 更新API调用
        self.api_calls.extend(trace.api_calls)

        # 更新总指令数
        self.total_instructions += trace.instruction_count

        # 提取执行过的函数
        if self.static_result and hasattr(self.static_result, "symbols"):
            self._extract_executed_functions(trace)

        # 提取访问过的字符串
        self._extract_strings_accessed(trace)

    def _extract_executed_functions(self, trace: ExecutionTrace) -> None:
        """从轨迹中提取执行过的函数

        Args:
            trace: 执行轨迹
        """
        # 需要静态分析结果中的符号表
        if not self.static_result or not hasattr(self.static_result, "symbols"):
            return

        # 对于每个符号，检查是否有指令落在其地址范围内
        for symbol in self.static_result.symbols:
            if symbol.type != "FUNC" or symbol.size == 0:
                continue

            symbol_start = symbol.address
            symbol_end = symbol.address + symbol.size

            # 检查是否有访问落在此范围内
            for addr in trace.visited_addresses:
                if symbol_start <= addr < symbol_end:
                    self.executed_functions[symbol.address] = symbol.name
                    break

    def _extract_strings_accessed(self, trace: ExecutionTrace) -> None:
        """从轨迹中提取访问过的字符串

        Args:
            trace: 执行轨迹
        """
        # 查找内存读取，尝试解释为字符串
        for access in trace.memory_accesses:
            if not access.is_read or not access.value or len(access.value) < 4:
                continue

            # 尝试解码为字符串
            try:
                # 尝试不同的编码
                for encoding in ["utf-8", "ascii", "utf-16", "utf-32"]:
                    try:
                        string_value = access.value.decode(encoding).rstrip("\x00")
                        if len(string_value) >= 3 and string_value.isprintable():
                            self.strings_accessed.append((access.address, string_value))
                            break
                    except UnicodeDecodeError:
                        continue
            except Exception:
                pass

    def calculate_coverage(self) -> None:
        """计算覆盖率"""
        if not self.static_result:
            return

        # 计算基本块和函数覆盖率
        visited_addrs = set()
        for trace in self.traces:
            visited_addrs.update(trace.visited_addresses)

        # 计算函数覆盖率
        functions_total = 0
        functions_executed = len(self.executed_functions)

        if hasattr(self.static_result, "symbols"):
            for symbol in self.static_result.symbols:
                if symbol.type == "FUNC":
                    functions_total += 1

        function_coverage = (functions_executed / max(1, functions_total)) * 100

        # 更新覆盖率信息
        self.coverage = {
            "instructions_executed": self.total_instructions,
            "unique_addresses": len(visited_addrs),
            "functions_total": functions_total,
            "functions_executed": functions_executed,
            "function_coverage_percent": function_coverage,
        }

    def analyze_behaviors(self) -> None:
        """分析可疑行为"""
        # 分析API调用模式
        self._analyze_api_call_patterns()

        # 分析内存访问模式
        self._analyze_memory_patterns()

        # 分析执行流模式
        self._analyze_execution_flow()

    def _analyze_api_call_patterns(self) -> None:
        """分析API调用模式"""
        # 定义可疑API调用模式
        suspicious_apis = {
            # 文件操作
            "CreateFile": {"description": "创建或打开文件", "severity": "low"},
            "WriteFile": {"description": "写入文件", "severity": "low"},
            "ReadFile": {"description": "读取文件", "severity": "low"},
            "DeleteFile": {"description": "删除文件", "severity": "medium"},
            # 注册表操作
            "RegCreateKey": {"description": "创建注册表键", "severity": "medium"},
            "RegSetValue": {"description": "设置注册表值", "severity": "medium"},
            # 进程和线程操作
            "CreateProcess": {"description": "创建新进程", "severity": "medium"},
            "CreateRemoteThread": {"description": "在远程进程中创建线程", "severity": "high"},
            "OpenProcess": {"description": "打开进程句柄", "severity": "medium"},
            # 内存操作
            "VirtualAlloc": {"description": "分配内存", "severity": "low"},
            "VirtualProtect": {"description": "修改内存保护", "severity": "medium"},
            "WriteProcessMemory": {"description": "写入进程内存", "severity": "high"},
            # 网络操作
            "socket": {"description": "创建网络套接字", "severity": "low"},
            "connect": {"description": "建立网络连接", "severity": "medium"},
            "send": {"description": "发送网络数据", "severity": "medium"},
            "recv": {"description": "接收网络数据", "severity": "medium"},
            # 系统操作
            "system": {"description": "执行系统命令", "severity": "high"},
            "CreateService": {"description": "创建系统服务", "severity": "high"},
        }

        # 检查API调用
        for call in self.api_calls:
            api_name = call.name

            if api_name in suspicious_apis:
                info = suspicious_apis[api_name]

                # 添加可疑行为
                behavior = {
                    "type": "SUSPICIOUS_API",
                    "api_name": api_name,
                    "module": call.module,
                    "description": info["description"],
                    "severity": info["severity"],
                    "address": call.instruction_addr,
                    "arguments": call.arguments,
                }

                # 添加特定API的上下文分析
                if api_name == "CreateFile" and "lpFileName" in call.arguments:
                    filename = call.arguments["lpFileName"]
                    behavior["context"] = f"操作文件: {filename}"

                elif api_name == "RegCreateKey" and "lpSubKey" in call.arguments:
                    key_name = call.arguments["lpSubKey"]
                    behavior["context"] = f"操作注册表键: {key_name}"

                elif api_name == "connect" and "addr" in call.arguments:
                    address = call.arguments["addr"]
                    behavior["context"] = f"连接地址: {address}"

                self.suspicious_behaviors.append(behavior)

    def _analyze_memory_patterns(self) -> None:
        """分析内存访问模式"""
        # 目前实现简单分析，后续可扩展
        for trace in self.traces:
            # 检查是否存在可写可执行内存
            writable_executable = False

            for access in trace.memory_accesses:
                if not access.is_read and access.instruction_addr in trace.visited_addresses:
                    # 写入内存后执行，可能是自修改代码
                    self.suspicious_behaviors.append(
                        {
                            "type": "SELF_MODIFYING_CODE",
                            "description": "检测到可能的自修改代码",
                            "severity": "high",
                            "address": hex(access.address),
                            "write_address": hex(access.address),
                            "execution_address": hex(access.instruction_addr),
                        }
                    )
                    break

    def _analyze_execution_flow(self) -> None:
        """分析执行流模式"""
        # 暂未实现，留作未来扩展
        pass

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典

        Returns:
            结果字典
        """
        return {
            "binary_path": self.binary_path,
            "binary_name": self.binary_name,
            "analysis_time": self.analysis_time,
            "total_instructions": self.total_instructions,
            "coverage": self.coverage,
            "executed_functions": {
                hex(addr): name for addr, name in self.executed_functions.items()
            },
            "api_calls": [call.to_dict() for call in self.api_calls],
            "strings_accessed": [(hex(addr), s) for addr, s in self.strings_accessed],
            "suspicious_behaviors": self.suspicious_behaviors,
            "traces": [trace.to_dict() for trace in self.traces],
        }

    def save(self, output_path: Optional[str] = None) -> str:
        """保存结果到文件

        Args:
            output_path: 输出文件路径

        Returns:
            保存的文件路径
        """
        import json

        if not output_path:
            # 创建临时文件或使用默认命名
            filename = f"dynanalysis_{self.binary_name}_{int(self.analysis_time)}.json"
            output_path = os.path.join(tempfile.gettempdir(), filename)

        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2, ensure_ascii=False)

        return output_path


class DynamicAnalyzer(ABC):
    """动态分析器抽象基类"""

    def __init__(self, name: str) -> None:
        """初始化分析器

        Args:
            name: 分析器名称
        """
        self.name = name
        self.logger = logging.getLogger(f"binary_analysis.dynamic.{name}")

    @abstractmethod
    def can_analyze(self, binary_path: str) -> bool:
        """检查是否可以分析给定的二进制文件

        Args:
            binary_path: 二进制文件路径

        Returns:
            如果可以分析则返回True，否则返回False
        """
        pass

    @abstractmethod
    def create_context(
        self,
        binary_path: str,
        static_result: Optional[BinaryAnalysisResult] = None,
        mode: ExecutionMode = ExecutionMode.CONCRETE,
        timeout: Optional[float] = None,
    ) -> DynamicAnalysisContext:
        """创建分析上下文

        Args:
            binary_path: 二进制文件路径
            static_result: 静态分析结果
            mode: 执行模式
            timeout: 超时时间(秒)

        Returns:
            分析上下文
        """
        pass

    @abstractmethod
    def execute(
        self,
        context: DynamicAnalysisContext,
        entry_point: Optional[int] = None,
        args: Optional[List[str]] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> ExecutionState:
        """执行二进制文件

        Args:
            context: 分析上下文
            entry_point: 入口点地址
            args: 命令行参数
            env: 环境变量

        Returns:
            执行状态
        """
        pass

    @abstractmethod
    def stop(self, context: DynamicAnalysisContext) -> None:
        """停止执行

        Args:
            context: 分析上下文
        """
        pass

    @abstractmethod
    def analyze(
        self,
        binary_path: str,
        static_result: Optional[BinaryAnalysisResult] = None,
        mode: ExecutionMode = ExecutionMode.CONCRETE,
        timeout: Optional[float] = None,
        args: Optional[List[str]] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> DynamicAnalysisResult:
        """分析二进制文件

        Args:
            binary_path: 二进制文件路径
            static_result: 静态分析结果
            mode: 执行模式
            timeout: 超时时间(秒)
            args: 命令行参数
            env: 环境变量

        Returns:
            动态分析结果
        """
        pass

    def analyze_with_hooks(
        self,
        binary_path: str,
        hooks: Dict[int, Callable],
        static_result: Optional[BinaryAnalysisResult] = None,
        mode: ExecutionMode = ExecutionMode.CONCRETE,
        timeout: Optional[float] = None,
    ) -> DynamicAnalysisResult:
        """使用钩子函数分析二进制文件

        Args:
            binary_path: 二进制文件路径
            hooks: 地址到钩子函数的映射
            static_result: 静态分析结果
            mode: 执行模式
            timeout: 超时时间(秒)

        Returns:
            动态分析结果
        """
        # 默认实现，子类可以重写提供实际功能
        raise NotImplementedError("子类必须实现analyze_with_hooks方法")


class DynamicAnalyzerRegistry:
    """动态分析器注册表"""

    def __init__(self) -> None:
        """初始化注册表"""
        self.analyzers: List[DynamicAnalyzer] = []
        self.logger = logging.getLogger("binary_analysis.dynamic.registry")

    def register(self, analyzer: DynamicAnalyzer) -> None:
        """注册分析器

        Args:
            analyzer: 动态分析器
        """
        self.analyzers.append(analyzer)
        self.logger.debug(f"注册动态分析器: {analyzer.name}")

    def get_analyzer(self, binary_path: str) -> Optional[DynamicAnalyzer]:
        """获取适合分析给定文件的分析器

        Args:
            binary_path: 二进制文件路径

        Returns:
            适合的分析器实例，如果没有找到则返回None
        """
        for analyzer in self.analyzers:
            if analyzer.can_analyze(binary_path):
                self.logger.info(f"使用动态分析器 {analyzer.name} 分析 {binary_path}")
                return analyzer

        self.logger.warning(f"未找到适合动态分析 {binary_path} 的分析器")
        return None

    def analyze(
        self,
        binary_path: str,
        static_result: Optional[BinaryAnalysisResult] = None,
        mode: ExecutionMode = ExecutionMode.CONCRETE,
        timeout: Optional[float] = None,
        args: Optional[List[str]] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> Optional[DynamicAnalysisResult]:
        """分析二进制文件

        Args:
            binary_path: 二进制文件路径
            static_result: 静态分析结果
            mode: 执行模式
            timeout: 超时时间(秒)
            args: 命令行参数
            env: 环境变量

        Returns:
            动态分析结果，如果分析失败则返回None
        """
        analyzer = self.get_analyzer(binary_path)
        if not analyzer:
            return None

        try:
            return analyzer.analyze(
                binary_path=binary_path,
                static_result=static_result,
                mode=mode,
                timeout=timeout,
                args=args,
                env=env,
            )
        except Exception as e:
            self.logger.error(f"分析 {binary_path} 时出错: {e!s}")
            import traceback

            self.logger.debug(traceback.format_exc())
            return None


# 创建全局注册表
dynamic_analyzer_registry = DynamicAnalyzerRegistry()
