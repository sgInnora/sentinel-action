#!/usr/bin/env python3
"""
行为分析器模块

此模块提供了AutoGDB的动态行为分析功能，用于跟踪和分析二进制程序的运行时行为。
通过监控函数调用、系统调用和I/O操作，生成详细的行为报告和可视化时间线。
"""

import asyncio
import hashlib
import json
import logging
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union


logger = logging.getLogger(__name__)


# 定义行为类型枚举
class BehaviorType(Enum):
    """行为类型枚举"""

    FUNCTION_CALL = "function_call"  # 函数调用
    SYSTEM_CALL = "system_call"  # 系统调用
    FILE_OPERATION = "file_operation"  # 文件操作
    NETWORK_OPERATION = "network_operation"  # 网络操作
    MEMORY_OPERATION = "memory_operation"  # 内存操作
    PROCESS_OPERATION = "process_operation"  # 进程操作
    LIBRARY_LOAD = "library_load"  # 加载库
    SECURITY_RELATED = "security_related"  # 安全相关行为
    CRYPTO_OPERATION = "crypto_operation"  # 加密操作
    MISC = "misc"  # 其他行为


# 定义行为类别枚举
class BehaviorCategory(Enum):
    """行为类别枚举，用于高级分类"""

    NORMAL = "normal"  # 正常行为
    SUSPICIOUS = "suspicious"  # 可疑行为
    MALICIOUS = "malicious"  # 恶意行为
    UNKNOWN = "unknown"  # 未知行为


# 定义行为风险级别枚举
class RiskLevel(Enum):
    """行为风险级别枚举"""

    NONE = "none"  # 无风险
    LOW = "low"  # 低风险
    MEDIUM = "medium"  # 中等风险
    HIGH = "high"  # 高风险
    CRITICAL = "critical"  # 严重风险


@dataclass
class BehaviorEvent:
    """行为事件数据结构"""

    # 基本信息
    timestamp: float  # 事件时间戳
    address: int  # 指令地址
    type: BehaviorType  # 行为类型
    name: str  # 行为名称（函数名/系统调用名）

    # 分类和风险评估
    category: BehaviorCategory = BehaviorCategory.UNKNOWN  # 行为类别
    risk_level: RiskLevel = RiskLevel.NONE  # 风险级别

    # 上下文信息
    context: Dict[str, Any] = field(default_factory=dict)  # 上下文信息
    call_stack: List[Dict[str, Any]] = field(default_factory=list)  # 调用栈
    arguments: List[Any] = field(default_factory=list)  # 参数列表
    return_value: Any = None  # 返回值
    parent_event_id: Optional[int] = None  # 父事件ID

    # 调试和追踪信息
    thread_id: Optional[int] = None  # 线程ID
    process_id: Optional[int] = None  # 进程ID
    module_name: Optional[str] = None  # 模块名称

    # 唯一标识符
    event_id: Optional[int] = None  # 事件ID

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "address": self.address,
            "type": self.type.value,
            "name": self.name,
            "category": self.category.value,
            "risk_level": self.risk_level.value,
            "context": self.context,
            "call_stack": self.call_stack,
            "arguments": self.arguments,
            "return_value": self.return_value,
            "parent_event_id": self.parent_event_id,
            "thread_id": self.thread_id,
            "process_id": self.process_id,
            "module_name": self.module_name,
        }


@dataclass
class BehaviorPattern:
    """行为模式数据结构，用于模式匹配"""

    name: str  # 模式名称
    description: str  # 模式描述
    types: List[BehaviorType]  # 匹配的行为类型
    pattern: str  # 正则表达式模式
    category: BehaviorCategory  # 行为类别
    risk_level: RiskLevel  # 风险级别
    sequence: bool = False  # 是否要求序列匹配
    threshold: int = 1  # 触发阈值
    context_check: Optional[Callable[[List[BehaviorEvent]], bool]] = None  # 上下文检查函数


class BehaviorAnalyzer:
    """
    行为分析器

    此类实现了对二进制文件执行的行为分析，通过跟踪函数调用、系统调用和I/O操作
    收集程序的运行时行为，并提供行为分类、模式匹配和时间线生成。
    """

    # 系统调用名称映射
    SYSCALL_NAMES = {
        0: "read",
        1: "write",
        2: "open",
        3: "close",
        4: "stat",
        5: "fstat",
        6: "lstat",
        7: "poll",
        8: "lseek",
        9: "mmap",
        10: "mprotect",
        11: "munmap",
        # ... 更多系统调用
    }

    # 危险函数列表
    DANGEROUS_FUNCTIONS = [
        "system",
        "exec",
        "execve",
        "popen",
        "fork",
        "vfork",
        "strcpy",
        "strcat",
        "gets",
        "scanf",
        "sprintf",
        "memcpy",
        "memmove",
        "bcopy",
        "strtok",
    ]

    # 文件操作函数
    FILE_OPERATIONS = [
        "fopen",
        "fread",
        "fwrite",
        "fclose",
        "open",
        "read",
        "write",
        "close",
        "mkdir",
        "rmdir",
        "unlink",
        "rename",
        "chmod",
        "chown",
    ]

    # 网络操作函数
    NETWORK_OPERATIONS = [
        "socket",
        "connect",
        "bind",
        "listen",
        "accept",
        "send",
        "recv",
        "sendto",
        "recvfrom",
        "setsockopt",
        "getpeername",
        "gethostbyname",
        "inet_addr",
        "inet_ntoa",
        "htons",
        "ntohs",
        "htonl",
        "ntohl",
    ]

    # 加密操作函数
    CRYPTO_OPERATIONS = [
        "MD5_Init",
        "SHA1_Init",
        "AES_encrypt",
        "AES_decrypt",
        "RSA_public_encrypt",
        "RSA_private_decrypt",
        "EVP_EncryptInit",
        "EVP_DecryptInit",
        "HMAC",
        "RAND_bytes",
    ]

    def __init__(self, gdb_wrapper: Any, session_id: Optional[Any] = None) -> None:
        """
        初始化行为分析器

        Args:
            gdb_wrapper: GDB包装器实例
            session_id: 会话ID
        """
        self.gdb = gdb_wrapper
        self.session_id = session_id or str(hash(time.time()))[:8]

        # 初始化事件列表、计数器和映射
        self.events: List[BehaviorEvent] = []
        self.event_counter = 0
        self.address_to_function = {}
        self.function_to_address = {}

        # 系统调用映射和追踪
        self.syscall_mappings = {}
        self.syscall_breakpoints = set()

        # 函数调用追踪
        self.traced_functions = set()
        self.function_breakpoints = set()

        # 函数操作分类映射
        self.function_categories = {}

        # 行为模式定义
        self.behavior_patterns: List[BehaviorPattern] = []
        self._load_default_patterns()

        # 会话信息
        self.start_time = None
        self.end_time = None
        self.binary_name = ""
        self.binary_path = ""

        # 标记是否已初始化
        self.initialized = False

        logger.debug(f"Behavior analyzer initialized (session: {self.session_id})")

    def _load_default_patterns(self) -> None:
        """加载默认的行为模式定义"""
        # 命令执行模式
        self.behavior_patterns.append(
            BehaviorPattern(
                name="Command Execution",
                description="程序执行系统命令，可能导致命令注入",
                types=[BehaviorType.FUNCTION_CALL, BehaviorType.SYSTEM_CALL],
                pattern=r"(system|exec|popen|ShellExecute)",
                category=BehaviorCategory.SUSPICIOUS,
                risk_level=RiskLevel.HIGH,
            )
        )

        # 文件读写模式
        self.behavior_patterns.append(
            BehaviorPattern(
                name="Sensitive File Access",
                description="程序访问敏感文件，如密码文件、配置文件等",
                types=[BehaviorType.FILE_OPERATION],
                pattern=r"(passwd|shadow|\.conf|\.ini|\.key|\.pem)",
                category=BehaviorCategory.SUSPICIOUS,
                risk_level=RiskLevel.MEDIUM,
            )
        )

        # 网络连接模式
        self.behavior_patterns.append(
            BehaviorPattern(
                name="Suspicious Network Connection",
                description="程序建立可疑网络连接",
                types=[BehaviorType.NETWORK_OPERATION],
                pattern=r"(connect|socket)\s+.*\s+(tcp|udp)",
                category=BehaviorCategory.SUSPICIOUS,
                risk_level=RiskLevel.MEDIUM,
            )
        )

        # 内存注入模式
        self.behavior_patterns.append(
            BehaviorPattern(
                name="Memory Injection",
                description="程序可能正在执行内存注入",
                types=[BehaviorType.MEMORY_OPERATION],
                pattern=r"(VirtualAlloc|mmap|memcpy)\s+.*\s+(PAGE_EXECUTE|PROT_EXEC)",
                category=BehaviorCategory.MALICIOUS,
                risk_level=RiskLevel.HIGH,
            )
        )

        # 键盘记录模式
        self.behavior_patterns.append(
            BehaviorPattern(
                name="Keylogging Behavior",
                description="程序可能正在记录键盘输入",
                types=[BehaviorType.FUNCTION_CALL],
                pattern=r"(GetAsyncKeyState|GetKeyboardState|RegisterRawInputDevices)",
                category=BehaviorCategory.MALICIOUS,
                risk_level=RiskLevel.HIGH,
            )
        )

        # 防调试检测模式
        self.behavior_patterns.append(
            BehaviorPattern(
                name="Anti-Debug Detection",
                description="程序正在检测调试器存在",
                types=[BehaviorType.FUNCTION_CALL],
                pattern=r"(IsDebuggerPresent|CheckRemoteDebuggerPresent|OutputDebugString)",
                category=BehaviorCategory.SUSPICIOUS,
                risk_level=RiskLevel.MEDIUM,
            )
        )

        # 权限提升模式
        self.behavior_patterns.append(
            BehaviorPattern(
                name="Privilege Escalation",
                description="程序尝试提升权限",
                types=[BehaviorType.FUNCTION_CALL, BehaviorType.SYSTEM_CALL],
                pattern=r"(setuid|setgid|sudo|su|RunAs|AdjustTokenPrivileges)",
                category=BehaviorCategory.SUSPICIOUS,
                risk_level=RiskLevel.HIGH,
            )
        )

        # 持久化模式
        self.behavior_patterns.append(
            BehaviorPattern(
                name="Persistence Mechanism",
                description="程序尝试建立持久化机制",
                types=[BehaviorType.FILE_OPERATION, BehaviorType.FUNCTION_CALL],
                pattern=r"(crontab|/etc/init|/etc/systemd|HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run)",
                category=BehaviorCategory.SUSPICIOUS,
                risk_level=RiskLevel.HIGH,
            )
        )

    async def initialize(self, binary_path: str) -> bool:
        """
        初始化行为分析器

        加载二进制文件，设置断点和跟踪点。

        Args:
            binary_path: 二进制文件路径

        Returns:
            初始化是否成功
        """
        if self.initialized:
            logger.debug("Behavior analyzer already initialized")
            return True

        try:
            logger.info(f"Initializing behavior analyzer for {os.path.basename(binary_path)}")
            self.binary_path = binary_path
            self.binary_name = os.path.basename(binary_path)
            self.start_time = time.time()

            # 加载二进制文件
            if not await self.gdb.load_binary(binary_path):
                logger.error("Failed to load binary file")
                return False

            # 获取函数信息并建立映射
            await self._build_function_maps()

            # 获取系统调用映射
            await self._build_syscall_maps()

            # 初始化函数行为分类
            self._initialize_function_categories()

            self.initialized = True
            logger.info("Behavior analyzer initialized successfully")
            return True

        except Exception as e:
            logger.error(f"Error initializing behavior analyzer: {e!s}")
            return False

    async def _build_function_maps(self) -> None:
        """构建函数地址映射"""
        try:
            # 获取符号表中的函数
            functions = await self.gdb.execute_command("info functions")

            # 解析函数地址和名称
            pattern = r"0x([0-9a-f]+)\s+(\S+)"
            for match in re.finditer(pattern, functions):
                address = int(match.group(1), 16)
                name = match.group(2)
                self.address_to_function[address] = name
                self.function_to_address[name] = address

            logger.debug(f"Built function maps with {len(self.address_to_function)} entries")
        except Exception as e:
            logger.error(f"Error building function maps: {e!s}")

    async def _build_syscall_maps(self) -> None:
        """构建系统调用映射"""
        try:
            # 这里实际实现取决于目标平台和调试器功能
            # 在实际实现中，可能需要通过GDB命令或查询目标系统的系统调用表

            # 简单起见，这里使用预定义的系统调用映射
            self.syscall_mappings = self.SYSCALL_NAMES.copy()

            logger.debug(f"Built syscall maps with {len(self.syscall_mappings)} entries")
        except Exception as e:
            logger.error(f"Error building syscall maps: {e!s}")

    def _initialize_function_categories(self) -> None:
        """初始化函数分类"""
        # 分配函数到对应的行为类型
        for func_name in self.function_to_address.keys():
            if func_name in self.DANGEROUS_FUNCTIONS:
                self.function_categories[func_name] = BehaviorType.SECURITY_RELATED
            elif func_name in self.FILE_OPERATIONS:
                self.function_categories[func_name] = BehaviorType.FILE_OPERATION
            elif func_name in self.NETWORK_OPERATIONS:
                self.function_categories[func_name] = BehaviorType.NETWORK_OPERATION
            elif func_name in self.CRYPTO_OPERATIONS:
                self.function_categories[func_name] = BehaviorType.CRYPTO_OPERATION
            else:
                self.function_categories[func_name] = BehaviorType.FUNCTION_CALL

    async def setup_tracing(
        self, function_patterns: List[str] = None, trace_syscalls: bool = True
    ) -> bool:
        """
        设置函数和系统调用跟踪

        Args:
            function_patterns: 要跟踪的函数名模式列表
            trace_syscalls: 是否跟踪系统调用

        Returns:
            设置是否成功
        """
        if not self.initialized:
            logger.error("Behavior analyzer not initialized")
            return False

        try:
            # 设置函数断点
            await self._setup_function_breakpoints(function_patterns)

            # 设置系统调用跟踪
            if trace_syscalls:
                await self._setup_syscall_tracing()

            logger.info(
                f"Tracing setup complete: {len(self.function_breakpoints)} functions, "
                f"{len(self.syscall_breakpoints)} syscalls"
            )
            return True

        except Exception as e:
            logger.error(f"Error setting up tracing: {e!s}")
            return False

    async def _setup_function_breakpoints(self, function_patterns: List[str] = None) -> None:
        """设置函数断点"""
        # 默认模式 - 包括安全敏感函数和I/O操作
        if not function_patterns:
            function_patterns = [
                # 危险函数
                "^system$",
                "^exec",
                "^popen$",
                # 内存函数
                "^str(cpy|cat|ncat)$",
                "^mem(cpy|move|set)$",
                # I/O函数
                "^f(open|read|write|close)$",
                "^(open|read|write|close)$",
                # 网络函数
                "^socket$",
                "^connect$",
                "^bind$",
                "^accept$",
                "^send",
                "^recv",
            ]

        # 设置匹配函数的断点
        for name, address in self.function_to_address.items():
            for pattern in function_patterns:
                if re.search(pattern, name):
                    # 添加到跟踪函数集合
                    self.traced_functions.add(name)
                    # 设置断点
                    bp_result = await self.gdb.execute_command(f"break *0x{address:x}")
                    if "Breakpoint" in bp_result:
                        self.function_breakpoints.add(address)
                    break

        logger.debug(f"Set up breakpoints for {len(self.function_breakpoints)} functions")

    async def _setup_syscall_tracing(self) -> None:
        """设置系统调用跟踪"""
        # 系统调用跟踪的具体实现取决于目标平台
        # 在x86/x64 Linux上，可以通过int 0x80/syscall指令断点
        # 在ARM上可能需要其他方法

        try:
            # 示例: 在x86_64系统上跟踪syscall指令
            # 在实际实现中，需要找到所有syscall指令的位置

            # 查找syscall指令位置 - 这只是一个示例
            # 实际实现可能需要汇编级别的搜索
            syscall_result = await self.gdb.execute_command("disassemble /r")

            # 解析结果找到syscall指令
            pattern = r"(0x[0-9a-f]+):\s+syscall"
            for match in re.finditer(pattern, syscall_result):
                address = int(match.group(1), 16)
                # 设置断点
                bp_result = await self.gdb.execute_command(f"break *{match.group(1)}")
                if "Breakpoint" in bp_result:
                    self.syscall_breakpoints.add(address)

            logger.debug(
                f"Set up breakpoints for {len(self.syscall_breakpoints)} syscall locations"
            )
        except Exception as e:
            logger.error(f"Error setting up syscall tracing: {e!s}")

    async def run_analysis(self, arguments: List[str] = None, timeout: int = 60) -> Dict[str, Any]:
        """
        运行行为分析

        执行程序并收集行为数据。

        Args:
            arguments: 程序命令行参数
            timeout: 执行超时时间(秒)

        Returns:
            行为分析结果
        """
        if not self.initialized:
            logger.error("Behavior analyzer not initialized")
            return {"error": "Not initialized"}

        try:
            # 清理之前的事件
            self.events = []
            self.event_counter = 0

            # 设置程序参数
            if arguments:
                args_str = " ".join(arguments)
                await self.gdb.execute_command(f"set args {args_str}")

            # 设置超时处理
            timeout_task = None
            if timeout > 0:
                loop = asyncio.get_running_loop()
                timeout_task = loop.create_task(self._handle_timeout(timeout))

            # 开始执行
            await self.gdb.execute_command("run")

            # 循环处理断点事件
            try:
                while True:
                    # 检查是否已经到达程序结束
                    status = await self.gdb.execute_command("info program")
                    if "not being run" in status or "exited" in status:
                        break

                    # 继续执行到下一个断点
                    continue_result = await self.gdb.execute_command("continue")

                    # 断点处理
                    if "Breakpoint" in continue_result:
                        await self._handle_breakpoint()

                    # 防止无限循环，检查事件数量
                    if len(self.events) > 10000:  # 设置合理的上限
                        logger.warning("Reached maximum event count, stopping analysis")
                        break
            except asyncio.CancelledError:
                logger.warning("Analysis timed out")

            # 取消超时任务
            if timeout_task and not timeout_task.done():
                timeout_task.cancel()

            # 记录结束时间
            self.end_time = time.time()

            # 生成分析结果
            return await self._generate_analysis_result()

        except Exception as e:
            logger.error(f"Error running behavior analysis: {e!s}")
            return {"error": str(e)}

    async def _handle_timeout(self, timeout: int) -> None:
        """处理执行超时"""
        await asyncio.sleep(timeout)
        # 发送中断信号
        await self.gdb.execute_command("interrupt")
        # 抛出取消异常
        raise asyncio.CancelledError("Execution timed out")

    async def _handle_breakpoint(self) -> None:
        """处理断点事件"""
        try:
            # 获取当前位置
            frame_info = await self.gdb.execute_command("info frame")
            addr_match = re.search(r"pc\s+=\s+(0x[0-9a-f]+)", frame_info)

            if not addr_match:
                logger.warning("Failed to get current PC address")
                return

            current_address = int(addr_match.group(1), 16)

            # 检查是否是系统调用
            if current_address in self.syscall_breakpoints:
                await self._handle_syscall(current_address)
            # 检查是否是已知函数
            elif current_address in self.function_breakpoints:
                await self._handle_function_call(current_address)
            else:
                logger.debug(f"Unknown breakpoint at {hex(current_address)}")
        except Exception as e:
            logger.error(f"Error handling breakpoint: {e!s}")

    async def _handle_syscall(self, address: int) -> None:
        """处理系统调用事件"""
        try:
            # 获取系统调用号 - 实现取决于目标平台
            # 在x86_64 Linux上，系统调用号在RAX寄存器中
            syscall_num = await self._get_syscall_number()

            if syscall_num is None:
                logger.warning("Failed to get syscall number")
                return

            # 获取系统调用名称
            syscall_name = self.syscall_mappings.get(syscall_num, f"syscall_{syscall_num}")

            # 获取系统调用参数 - 实现取决于目标平台
            args = await self._get_syscall_args(syscall_num)

            # 获取调用栈
            call_stack = await self._get_call_stack()

            # 创建事件
            event = BehaviorEvent(
                timestamp=time.time(),
                address=address,
                type=BehaviorType.SYSTEM_CALL,
                name=syscall_name,
                arguments=args,
                call_stack=call_stack,
                event_id=self.event_counter,
            )

            # 分类系统调用
            self._classify_syscall_event(event)

            # 添加到事件列表
            self.events.append(event)
            self.event_counter += 1

            logger.debug(f"Recorded syscall event: {syscall_name}")

        except Exception as e:
            logger.error(f"Error handling syscall event: {e!s}")

    async def _handle_function_call(self, address: int) -> None:
        """处理函数调用事件"""
        try:
            # 获取函数名
            func_name = self.address_to_function.get(address, f"func_{hex(address)}")

            # 获取函数参数 - 此实现可能不够通用
            args = await self._get_function_args(func_name)

            # 获取调用栈
            call_stack = await self._get_call_stack()

            # 创建事件
            event = BehaviorEvent(
                timestamp=time.time(),
                address=address,
                type=BehaviorType.FUNCTION_CALL,
                name=func_name,
                arguments=args,
                call_stack=call_stack,
                event_id=self.event_counter,
            )

            # 根据函数分类设置事件类型
            if func_name in self.function_categories:
                event.type = self.function_categories[func_name]

            # 为危险函数设置风险级别
            if func_name in self.DANGEROUS_FUNCTIONS:
                event.risk_level = RiskLevel.HIGH
                event.category = BehaviorCategory.SUSPICIOUS

            # 添加到事件列表
            self.events.append(event)
            self.event_counter += 1

            logger.debug(f"Recorded function call event: {func_name}")

        except Exception as e:
            logger.error(f"Error handling function call event: {e!s}")

    async def _get_syscall_number(self) -> Optional[int]:
        """获取系统调用号 - 平台相关实现"""
        try:
            # 在x86_64 Linux上，系统调用号在RAX寄存器中
            rax_info = await self.gdb.execute_command("info registers rax")
            rax_match = re.search(r"rax\s+0x([0-9a-f]+)", rax_info)

            if rax_match:
                return int(rax_match.group(1), 16)

            # 在x86 Linux上，系统调用号在EAX寄存器中
            eax_info = await self.gdb.execute_command("info registers eax")
            eax_match = re.search(r"eax\s+0x([0-9a-f]+)", eax_info)

            if eax_match:
                return int(eax_match.group(1), 16)

            return None
        except Exception as e:
            logger.error(f"Error getting syscall number: {e!s}")
            return None

    async def _get_syscall_args(self, syscall_num: int) -> List[Any]:
        """获取系统调用参数 - 平台相关实现"""
        try:
            args = []
            # 在x86_64 Linux上，系统调用参数在RDI, RSI, RDX, R10, R8, R9寄存器中
            regs = ["rdi", "rsi", "rdx", "r10", "r8", "r9"]

            # 对于常见的系统调用，获取适当数量的参数
            arg_count = min(6, self._get_syscall_arg_count(syscall_num))

            for i in range(arg_count):
                reg_info = await self.gdb.execute_command(f"info registers {regs[i]}")
                reg_match = re.search(f"{regs[i]}\\s+0x([0-9a-f]+)", reg_info)

                if reg_match:
                    args.append(int(reg_match.group(1), 16))
                else:
                    args.append(None)

            return args
        except Exception as e:
            logger.error(f"Error getting syscall args: {e!s}")
            return []

    def _get_syscall_arg_count(self, syscall_num: int) -> int:
        """获取系统调用的参数数量 - 简化版"""
        # 常见系统调用的参数数量
        syscall_arg_counts = {
            0: 3,  # read
            1: 3,  # write
            2: 3,  # open
            3: 1,  # close
            4: 2,  # stat
            5: 2,  # fstat
            6: 2,  # lstat
            9: 6,  # mmap
            10: 3,  # mprotect
            12: 1,  # brk
            21: 2,  # access
            33: 3,  # dup2
            41: 3,  # socket
            42: 3,  # connect
            44: 3,  # sendto
            45: 6,  # recvfrom
            59: 3,  # execve
            60: 1,  # exit
        }

        return syscall_arg_counts.get(syscall_num, 3)  # 默认返回3个参数

    async def _get_function_args(self, func_name: str) -> List[Any]:
        """获取函数参数 - 平台相关实现"""
        try:
            # 简单实现: 尝试获取常见寄存器中的值
            args = []

            # 获取前4个参数 (x86_64 调用约定)
            regs = ["rdi", "rsi", "rdx", "rcx"]
            for reg in regs:
                reg_info = await self.gdb.execute_command(f"info registers {reg}")
                reg_match = re.search(f"{reg}\\s+0x([0-9a-f]+)", reg_info)

                if reg_match:
                    args.append(int(reg_match.group(1), 16))

            # 特殊情况: 如果是字符串相关函数，尝试获取字符串内容
            if any(s in func_name for s in ["str", "printf", "scanf", "gets", "puts"]):
                try:
                    # 尝试将第一个参数解释为字符串
                    if args:
                        str_result = await self.gdb.execute_command(f"x/s {args[0]}")
                        str_match = re.search(r'0x[0-9a-f]+:\s+"([^"]*)"', str_result)
                        if str_match:
                            args[0] = str_match.group(1)
                except Exception:
                    pass

            return args
        except Exception as e:
            logger.error(f"Error getting function args: {e!s}")
            return []

    async def _get_call_stack(self) -> List[Dict[str, Any]]:
        """获取调用栈"""
        try:
            # 获取调用栈信息
            bt_result = await self.gdb.execute_command("backtrace")

            # 解析调用栈信息
            stack = []
            pattern = r"#(\d+)\s+0x[0-9a-f]+\s+in\s+(\S+)\s+\(([^)]*)\)"

            for match in re.finditer(pattern, bt_result):
                frame_num = int(match.group(1))
                func_name = match.group(2)
                args_str = match.group(3)

                # 添加到调用栈
                stack.append({"frame": frame_num, "function": func_name, "args": args_str})

            return stack
        except Exception as e:
            logger.error(f"Error getting call stack: {e!s}")
            return []

    def _classify_syscall_event(self, event: BehaviorEvent) -> None:
        """根据系统调用类型分类事件"""
        # 文件操作相关系统调用
        file_syscalls = [
            "open",
            "read",
            "write",
            "close",
            "stat",
            "fstat",
            "lstat",
            "mkdir",
            "rmdir",
            "link",
            "unlink",
            "rename",
        ]

        # 网络相关系统调用
        network_syscalls = [
            "socket",
            "connect",
            "bind",
            "listen",
            "accept",
            "send",
            "recv",
            "sendto",
            "recvfrom",
            "setsockopt",
            "getpeername",
        ]

        # 进程相关系统调用
        process_syscalls = ["fork", "vfork", "clone", "execve", "exit", "kill", "wait"]

        # 内存相关系统调用
        memory_syscalls = ["mmap", "munmap", "mprotect", "brk", "shmget", "shmat"]

        # 分类系统调用
        if event.name in file_syscalls:
            event.type = BehaviorType.FILE_OPERATION
        elif event.name in network_syscalls:
            event.type = BehaviorType.NETWORK_OPERATION
        elif event.name in process_syscalls:
            event.type = BehaviorType.PROCESS_OPERATION
        elif event.name in memory_syscalls:
            event.type = BehaviorType.MEMORY_OPERATION

        # 安全敏感系统调用
        if event.name in ["execve", "ptrace"]:
            event.category = BehaviorCategory.SUSPICIOUS
            event.risk_level = RiskLevel.MEDIUM

    async def _generate_analysis_result(self) -> Dict[str, Any]:
        """生成分析结果"""
        # 匹配行为模式
        matched_patterns = self._match_behavior_patterns()

        # 统计事件类型
        event_type_counts = self._count_event_types()

        # 提取高风险事件
        high_risk_events = [
            e.to_dict() for e in self.events if e.risk_level in [RiskLevel.HIGH, RiskLevel.CRITICAL]
        ]

        # 生成时间线数据
        timeline_data = self._generate_timeline_data()

        # 生成行为摘要
        behavior_summary = self._generate_behavior_summary()

        # 生成可视化数据
        visualization_data = await self._generate_visualization_data()

        # 构建完整的分析结果
        result = {
            "timestamp": time.time(),
            "session_id": self.session_id,
            "binary_name": self.binary_name,
            "binary_path": self.binary_path,
            "analysis_duration": self.end_time - self.start_time if self.end_time else 0,
            "analysis_type": "behavior",
            "analyzer": "BehaviorAnalyzer",
            # 事件统计
            "total_events": len(self.events),
            "event_type_counts": event_type_counts,
            # 风险评估
            "high_risk_events_count": len(high_risk_events),
            "matched_patterns_count": len(matched_patterns),
            # 行为摘要
            "behavior_summary": behavior_summary,
            # 风险评级 (基于高风险事件和匹配模式)
            "risk_rating": self._calculate_risk_rating(high_risk_events, matched_patterns),
            # 详细数据
            "matched_patterns": matched_patterns,
            "high_risk_events": high_risk_events,
            "timeline_data": timeline_data,
            # 可视化数据
            "visualization": visualization_data,
        }

        return result

    def _match_behavior_patterns(self) -> List[Dict[str, Any]]:
        """匹配行为模式"""
        matched_patterns = []

        for pattern in self.behavior_patterns:
            matches = []

            # 根据类型过滤事件
            filtered_events = [e for e in self.events if e.type in pattern.types]

            # 应用正则表达式
            for event in filtered_events:
                event_str = f"{event.name} {' '.join(str(arg) for arg in event.arguments)}"
                if re.search(pattern.pattern, event_str, re.IGNORECASE):
                    matches.append(event)

            # 检查是否满足阈值
            if len(matches) >= pattern.threshold:
                # 检查上下文条件
                context_match = True
                if pattern.context_check:
                    context_match = pattern.context_check(matches)

                if context_match:
                    matched_patterns.append(
                        {
                            "pattern_name": pattern.name,
                            "description": pattern.description,
                            "category": pattern.category.value,
                            "risk_level": pattern.risk_level.value,
                            "matched_events_count": len(matches),
                            "matched_event_ids": [e.event_id for e in matches],
                        }
                    )

        return matched_patterns

    def _count_event_types(self) -> Dict[str, int]:
        """统计事件类型数量"""
        result = {}

        for event in self.events:
            type_name = event.type.value
            result[type_name] = result.get(type_name, 0) + 1

        return result

    def _generate_timeline_data(self) -> List[Dict[str, Any]]:
        """生成时间线数据"""
        # 按时间顺序排列事件
        return [
            {
                "event_id": event.event_id,
                "timestamp": event.timestamp,
                "type": event.type.value,
                "name": event.name,
                "category": event.category.value,
                "risk_level": event.risk_level.value,
                "args_summary": str(event.arguments)[:100] if event.arguments else "",
            }
            for event in sorted(self.events, key=lambda e: e.timestamp)
        ]

    def _generate_behavior_summary(self) -> Dict[str, Any]:
        """生成行为摘要"""
        # 文件操作摘要
        file_ops = [e for e in self.events if e.type == BehaviorType.FILE_OPERATION]
        file_paths = set()
        for event in file_ops:
            # 尝试从参数中提取文件路径 - 实际实现可能更复杂
            for arg in event.arguments:
                if isinstance(arg, str) and ("/" in arg or "\\" in arg):
                    file_paths.add(arg)

        # 网络操作摘要
        network_ops = [e for e in self.events if e.type == BehaviorType.NETWORK_OPERATION]
        network_targets = set()
        for event in network_ops:
            if event.name in ["connect", "sendto"] and len(event.arguments) >= 2:
                # 尝试提取IP或主机名 - 实际实现可能更复杂
                target = str(event.arguments[1])
                if target:
                    network_targets.add(target)

        # 危险操作摘要
        dangerous_ops = [
            e for e in self.events if e.risk_level in [RiskLevel.HIGH, RiskLevel.CRITICAL]
        ]

        # 最频繁调用的函数
        function_calls = {}
        for event in self.events:
            if event.type == BehaviorType.FUNCTION_CALL:
                function_calls[event.name] = function_calls.get(event.name, 0) + 1

        top_functions = sorted(
            [(name, count) for name, count in function_calls.items()],
            key=lambda x: x[1],
            reverse=True,
        )[:10]

        return {
            "accessed_files_count": len(file_paths),
            "accessed_files": list(file_paths)[:10],  # 只返回前10个
            "network_operations_count": len(network_ops),
            "network_targets": list(network_targets),
            "dangerous_operations_count": len(dangerous_ops),
            "top_called_functions": [
                {"name": name, "count": count} for name, count in top_functions
            ],
        }

    def _calculate_risk_rating(
        self, high_risk_events: Any, matched_patterns: Any
    ) -> Dict[str, Any]:
        """计算风险评级"""
        # 根据高风险事件和匹配模式计算风险评分
        base_score = 0

        # 高风险事件评分
        if high_risk_events:
            base_score += min(50, len(high_risk_events) * 5)  # 每个高风险事件5分，最多50分

        # 匹配模式评分
        for pattern in matched_patterns:
            if pattern["risk_level"] == RiskLevel.CRITICAL.value:
                base_score += 20
            elif pattern["risk_level"] == RiskLevel.HIGH.value:
                base_score += 10
            elif pattern["risk_level"] == RiskLevel.MEDIUM.value:
                base_score += 5

        # 限制最高分为100
        final_score = min(100, base_score)

        # 确定评级
        if final_score >= 80:
            rating = "critical"
            description = "极高风险 - 存在多个严重安全问题"
        elif final_score >= 60:
            rating = "high"
            description = "高风险 - 存在明显安全问题"
        elif final_score >= 40:
            rating = "medium"
            description = "中等风险 - 存在潜在安全问题"
        elif final_score >= 20:
            rating = "low"
            description = "低风险 - 存在少量可疑行为"
        else:
            rating = "safe"
            description = "安全 - 未发现明显风险"

        return {"score": final_score, "rating": rating, "description": description}

    async def _generate_visualization_data(self) -> Dict[str, Any]:
        """生成可视化数据"""
        visualization = {}

        # 1. 事件类型饼图
        event_type_counts = self._count_event_types()
        visualization["event_type_chart"] = {
            "type": "pie",
            "labels": list(event_type_counts.keys()),
            "values": list(event_type_counts.values()),
            "colors": self._get_event_type_colors(),
        }

        # 2. 风险评级雷达图
        risk_categories = self._calculate_risk_categories()
        visualization["risk_radar_chart"] = {
            "type": "radar",
            "labels": list(risk_categories.keys()),
            "values": list(risk_categories.values()),
            "max_value": 100,
        }

        # 3. 时间线图表
        timeline_data = self._prepare_timeline_visualization()
        visualization["behavior_timeline"] = timeline_data

        # 4. 调用关系图
        call_graph = await self._generate_call_graph()
        visualization["call_graph"] = call_graph

        return visualization

    def _get_event_type_colors(self) -> Dict[str, str]:
        """获取事件类型的颜色映射"""
        return {
            BehaviorType.FUNCTION_CALL.value: "#4285F4",  # 蓝色
            BehaviorType.SYSTEM_CALL.value: "#EA4335",  # 红色
            BehaviorType.FILE_OPERATION.value: "#FBBC05",  # 黄色
            BehaviorType.NETWORK_OPERATION.value: "#34A853",  # 绿色
            BehaviorType.MEMORY_OPERATION.value: "#AA46BC",  # 紫色
            BehaviorType.PROCESS_OPERATION.value: "#F06292",  # 粉色
            BehaviorType.LIBRARY_LOAD.value: "#FF9800",  # 橙色
            BehaviorType.SECURITY_RELATED.value: "#F44336",  # 亮红色
            BehaviorType.CRYPTO_OPERATION.value: "#009688",  # 青绿色
            BehaviorType.MISC.value: "#9E9E9E",  # 灰色
        }

    def _calculate_risk_categories(self) -> Dict[str, float]:
        """计算不同风险类别的评分"""
        categories = {"文件安全": 0, "网络安全": 0, "进程安全": 0, "内存安全": 0, "加密安全": 0}

        # 文件安全评分
        file_ops = [e for e in self.events if e.type == BehaviorType.FILE_OPERATION]
        dangerous_file_ops = [
            e for e in file_ops if e.risk_level in [RiskLevel.HIGH, RiskLevel.CRITICAL]
        ]
        if file_ops:
            categories["文件安全"] = min(100, (len(dangerous_file_ops) / len(file_ops)) * 100)

        # 网络安全评分
        network_ops = [e for e in self.events if e.type == BehaviorType.NETWORK_OPERATION]
        dangerous_network_ops = [
            e for e in network_ops if e.risk_level in [RiskLevel.HIGH, RiskLevel.CRITICAL]
        ]
        if network_ops:
            categories["网络安全"] = min(100, (len(dangerous_network_ops) / len(network_ops)) * 100)

        # 进程安全评分
        process_ops = [e for e in self.events if e.type == BehaviorType.PROCESS_OPERATION]
        dangerous_process_ops = [
            e for e in process_ops if e.risk_level in [RiskLevel.HIGH, RiskLevel.CRITICAL]
        ]
        if process_ops:
            categories["进程安全"] = min(100, (len(dangerous_process_ops) / len(process_ops)) * 100)

        # 内存安全评分
        memory_ops = [e for e in self.events if e.type == BehaviorType.MEMORY_OPERATION]
        dangerous_memory_ops = [
            e for e in memory_ops if e.risk_level in [RiskLevel.HIGH, RiskLevel.CRITICAL]
        ]
        if memory_ops:
            categories["内存安全"] = min(100, (len(dangerous_memory_ops) / len(memory_ops)) * 100)

        # 加密安全评分
        crypto_ops = [e for e in self.events if e.type == BehaviorType.CRYPTO_OPERATION]
        dangerous_crypto_ops = [
            e for e in crypto_ops if e.risk_level in [RiskLevel.HIGH, RiskLevel.CRITICAL]
        ]
        if crypto_ops:
            categories["加密安全"] = min(100, (len(dangerous_crypto_ops) / len(crypto_ops)) * 100)

        return categories

    def _prepare_timeline_visualization(self) -> Dict[str, Any]:
        """准备时间线可视化数据"""
        # 只选择重要事件，防止数据过大
        important_events = []

        for event in sorted(self.events, key=lambda e: e.timestamp):
            # 筛选出高风险事件和关键行为
            if event.risk_level in [
                RiskLevel.MEDIUM,
                RiskLevel.HIGH,
                RiskLevel.CRITICAL,
            ] or event.type in [
                BehaviorType.NETWORK_OPERATION,
                BehaviorType.FILE_OPERATION,
                BehaviorType.PROCESS_OPERATION,
            ]:
                important_events.append(
                    {
                        "time": event.timestamp,
                        "type": event.type.value,
                        "name": event.name,
                        "risk": event.risk_level.value,
                        "description": self._get_event_description(event),
                    }
                )

        # 如果事件太少，添加一些普通事件
        if len(important_events) < 10 and len(self.events) > 10:
            regular_events = [
                {
                    "time": event.timestamp,
                    "type": event.type.value,
                    "name": event.name,
                    "risk": event.risk_level.value,
                    "description": self._get_event_description(event),
                }
                for event in sorted(self.events, key=lambda e: e.timestamp)[:20]
                if event.event_id not in [e["event_id"] for e in important_events]
            ]

            important_events.extend(regular_events[: 10 - len(important_events)])

        return {"type": "timeline", "events": sorted(important_events, key=lambda e: e["time"])}

    def _get_event_description(self, event: BehaviorEvent) -> str:
        """获取事件描述"""
        if event.type == BehaviorType.FILE_OPERATION:
            # 尝试提取文件路径
            file_path = None
            for arg in event.arguments:
                if isinstance(arg, str) and ("/" in arg or "\\" in arg):
                    file_path = arg
                    break

            if file_path:
                return f"{event.name} {file_path}"

        elif event.type == BehaviorType.NETWORK_OPERATION:
            # 尝试提取网络目标
            target = None
            if len(event.arguments) >= 2:
                target = str(event.arguments[1])

            if target:
                return f"{event.name} to {target}"

        # 默认描述
        args_str = ", ".join(str(arg) for arg in event.arguments[:2])
        return f"{event.name}({args_str})"

    async def _generate_call_graph(self) -> Dict[str, Any]:
        """生成调用关系图"""
        # 提取调用关系
        edges = []
        nodes = set()

        for event in self.events:
            if event.type == BehaviorType.FUNCTION_CALL and event.call_stack:
                # 添加当前函数节点
                nodes.add(event.name)

                # 添加调用栈中的函数
                for i in range(len(event.call_stack) - 1):
                    caller = event.call_stack[i]["function"]
                    callee = event.call_stack[i + 1]["function"]

                    nodes.add(caller)
                    nodes.add(callee)
                    edges.append({"source": caller, "target": callee})

        # 构建节点列表
        node_list = []
        for node_name in nodes:
            # 确定节点颜色 - 高风险函数使用红色
            color = "#F44336" if node_name in self.DANGEROUS_FUNCTIONS else "#4285F4"

            node_list.append({"id": node_name, "label": node_name, "color": color})

        return {"type": "graph", "nodes": node_list, "edges": edges}

    def get_event_by_id(self, event_id: int) -> Optional[BehaviorEvent]:
        """通过ID获取事件"""
        for event in self.events:
            if event.event_id == event_id:
                return event
        return None

    def get_events_by_type(self, type: BehaviorType) -> List[BehaviorEvent]:
        """获取指定类型的事件"""
        return [event for event in self.events if event.type == type]

    def get_events_by_risk(self, risk_level: RiskLevel) -> List[BehaviorEvent]:
        """获取指定风险级别的事件"""
        return [event for event in self.events if event.risk_level == risk_level]
