#!/usr/bin/env python3

"""
Unicorn引擎动态分析器

此模块使用Unicorn CPU模拟器实现动态分析功能，支持多种架构的指令级模拟执行。
Unicorn是一个轻量级的多架构CPU模拟器框架，基于QEMU。

作者: Claude
日期: 2025-04-06
"""

import logging
import os
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any, Dict, List, Optional, Set, Tuple, Union


try:
    import unicorn
    import unicorn.arm64_const as arm64_const
    import unicorn.arm_const as arm_const
    import unicorn.x86_const as x86_const

    UNICORN_AVAILABLE = True
except ImportError:
    UNICORN_AVAILABLE = False

try:
    import capstone

    CAPSTONE_AVAILABLE = True
except ImportError:
    CAPSTONE_AVAILABLE = False

from ..core.binary_format_analyzer import (
    BinaryAnalysisResult,
    BinaryArch,
    BinaryInfo,
    BinaryType,
    binary_analyzer_factory,
)
from .dynamic_analyzer_base import (
    ApiCall,
    ControlFlow,
    DynamicAnalysisContext,
    DynamicAnalysisResult,
    DynamicAnalyzer,
    ExecutionMode,
    ExecutionState,
    ExecutionTrace,
    Instruction,
    MemoryAccess,
    RegisterAccess,
)


logger = logging.getLogger("binary_analysis.dynamic.unicorn")


class UnicornContext(DynamicAnalysisContext):
    """Unicorn模拟执行上下文"""

    def __init__(self, binary_path: str, binary_info: BinaryInfo, **kwargs: Any) -> None:
        """初始化Unicorn上下文

        Args:
            binary_path: 二进制文件路径
            binary_info: 二进制信息
            **kwargs: 其他参数传递给父类
        """
        super().__init__(binary_path, binary_info, **kwargs)

        # Unicorn实例
        self.uc = None
        self.cs = None  # Capstone实例

        # 内存映射
        self.memory_maps: List[Tuple[int, int, int]] = []  # [(地址, 大小, 权限)]

        # 钩子
        self.hooks: Dict[int, List[Callable]] = {}

        # 虚拟地址到文件偏移的映射
        self.addr_to_offset: Dict[int, int] = {}

        # 页面大小
        self.page_size = 0x1000  # 4KB

        # 初始化
        self._init_unicorn()

    def _init_unicorn(self) -> None:
        """初始化Unicorn引擎"""
        if not UNICORN_AVAILABLE:
            logger.error("Unicorn引擎不可用，请安装unicorn库")
            return

        if not CAPSTONE_AVAILABLE:
            logger.warning("Capstone库不可用，将无法进行指令反汇编")

        arch = self.binary_info.arch
        mode = 0

        # 根据架构设置Unicorn模式
        if arch == BinaryArch.X86:
            uc_arch = unicorn.UC_ARCH_X86
            uc_mode = unicorn.UC_MODE_32
            if CAPSTONE_AVAILABLE:
                cs_arch = capstone.CS_ARCH_X86
                cs_mode = capstone.CS_MODE_32
        elif arch == BinaryArch.X86_64:
            uc_arch = unicorn.UC_ARCH_X86
            uc_mode = unicorn.UC_MODE_64
            if CAPSTONE_AVAILABLE:
                cs_arch = capstone.CS_ARCH_X86
                cs_mode = capstone.CS_MODE_64
        elif arch == BinaryArch.ARM:
            uc_arch = unicorn.UC_ARCH_ARM
            uc_mode = unicorn.UC_MODE_ARM
            if CAPSTONE_AVAILABLE:
                cs_arch = capstone.CS_ARCH_ARM
                cs_mode = capstone.CS_MODE_ARM
        elif arch == BinaryArch.ARM64:
            uc_arch = unicorn.UC_ARCH_ARM64
            uc_mode = unicorn.UC_MODE_ARM
            if CAPSTONE_AVAILABLE:
                cs_arch = capstone.CS_ARCH_ARM64
                cs_mode = capstone.CS_MODE_ARM
        else:
            logger.error(f"不支持的架构: {arch}")
            return

        # 创建Unicorn实例
        try:
            self.uc = unicorn.Uc(uc_arch, uc_mode)

            # 设置钩子
            self.uc.hook_add(unicorn.UC_HOOK_CODE, self._code_hook)
            self.uc.hook_add(unicorn.UC_HOOK_MEM_READ, self._mem_read_hook)
            self.uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, self._mem_write_hook)

            # 设置内存映射失败处理
            self.uc.hook_add(unicorn.UC_HOOK_MEM_UNMAPPED, self._mem_unmapped_hook)

            logger.info(f"Unicorn引擎初始化成功，架构: {arch.name}")

            # 创建Capstone实例(如果可用)
            if CAPSTONE_AVAILABLE:
                self.cs = capstone.Cs(cs_arch, cs_mode)
                self.cs.detail = True
                logger.info("Capstone反汇编引擎初始化成功")

        except unicorn.UcError as e:
            logger.error(f"Unicorn引擎初始化失败: {e}")

    def _code_hook(self, uc: Any, address: Any, size: Any, user_data: Any) -> None:
        """指令执行钩子

        Args:
            uc: Unicorn实例
            address: 指令地址
            size: 指令大小
            user_data: 用户数据
        """
        if not self.current_trace or self.current_trace.state != ExecutionState.RUNNING:
            return

        try:
            # 读取指令字节
            code = uc.mem_read(address, size)

            # 反汇编指令
            if self.cs:
                for insn in self.cs.disasm(code, address, 1):
                    mnemonic = insn.mnemonic
                    op_str = insn.op_str

                    # 创建指令记录
                    instruction = Instruction(
                        address=address, mnemonic=mnemonic, operands=op_str, bytes_data=bytes(code)
                    )

                    # 添加到轨迹
                    self.current_trace.add_instruction(instruction)

                    # 检查是否是控制流指令
                    self._check_control_flow(insn, address)

                    # 调用用户钩子
                    if address in self.hooks:
                        for hook in self.hooks[address]:
                            try:
                                hook(self, address, instruction)
                            except Exception as e:
                                logger.error(f"执行钩子时出错: {e}")

                    return

            # 如果没有Capstone或反汇编失败，创建基本指令记录
            instruction = Instruction(
                address=address, mnemonic="unknown", operands="", bytes_data=bytes(code)
            )
            self.current_trace.add_instruction(instruction)

        except Exception as e:
            logger.error(f"执行指令钩子时出错: {e}")

    def _mem_read_hook(
        self, uc: Any, access: Any, address: Any, size: Any, value: Any, user_data: Any
    ) -> None:
        """内存读取钩子

        Args:
            uc: Unicorn实例
            access: 访问类型
            address: 内存地址
            size: 访问大小
            value: 值(读取钩子为0)
            user_data: 用户数据
        """
        if not self.current_trace or self.current_trace.state != ExecutionState.RUNNING:
            return

        try:
            # 读取内存值
            data = uc.mem_read(address, size)

            # 创建内存访问记录
            access = MemoryAccess(
                address=address,
                size=size,
                value=bytes(data),
                is_read=True,
                instruction_addr=uc.reg_read(self._get_pc_register()),
            )

            # 添加到轨迹
            self.current_trace.add_memory_access(access)

        except Exception as e:
            logger.error(f"执行内存读取钩子时出错: {e}")

    def _mem_write_hook(
        self, uc: Any, access: Any, address: Any, size: Any, value: Any, user_data: Any
    ) -> None:
        """内存写入钩子

        Args:
            uc: Unicorn实例
            access: 访问类型
            address: 内存地址
            size: 访问大小
            value: 写入的值
            user_data: 用户数据
        """
        if not self.current_trace or self.current_trace.state != ExecutionState.RUNNING:
            return

        try:
            # 创建内存访问记录
            access = MemoryAccess(
                address=address,
                size=size,
                value=value.to_bytes(size, byteorder="little"),
                is_read=False,
                instruction_addr=uc.reg_read(self._get_pc_register()),
            )

            # 添加到轨迹
            self.current_trace.add_memory_access(access)

        except Exception as e:
            logger.error(f"执行内存写入钩子时出错: {e}")

    def _mem_unmapped_hook(
        self, uc: Any, access: Any, address: Any, size: Any, value: Any, user_data: Any
    ) -> bool:
        """内存未映射钩子(用于处理缺页)

        Args:
            uc: Unicorn实例
            access: 访问类型
            address: 内存地址
            size: 访问大小
            value: 值
            user_data: 用户数据

        Returns:
            True表示已处理，False表示未处理
        """
        # 尝试映射缺页
        try:
            # 计算页地址
            page_addr = address & ~(self.page_size - 1)

            logger.info(f"检测到未映射内存访问: 0x{address:x}，自动映射页 0x{page_addr:x}")

            # 映射内存并初始化为0
            uc.mem_map(page_addr, self.page_size, unicorn.UC_PROT_ALL)
            uc.mem_write(page_addr, b"\x00" * self.page_size)

            # 添加到映射列表
            self.memory_maps.append((page_addr, self.page_size, unicorn.UC_PROT_ALL))

            return True

        except unicorn.UcError as e:
            logger.error(f"处理未映射内存时出错: {e}")
            return False

    def _check_control_flow(self, insn: Any, address: Any) -> None:
        """检查是否是控制流指令

        Args:
            insn: Capstone指令对象
            address: 指令地址
        """
        if not self.cs:
            return

        arch = self.binary_info.arch

        # 跳转指令检测
        is_branch = False
        branch_target = None
        branch_type = None
        condition = None

        # X86/X86_64
        if arch == BinaryArch.X86 or arch == BinaryArch.X86_64:
            # 跳转指令
            if insn.mnemonic.startswith("j"):
                is_branch = True
                branch_type = "jump"

                # 条件跳转
                if insn.mnemonic != "jmp":
                    condition = insn.mnemonic[1:]  # 提取条件码

                # 尝试提取目标地址
                if len(insn.operands) > 0:
                    op = insn.operands[0]
                    if op.type == capstone.x86.X86_OP_IMM:
                        branch_target = op.imm

            # 调用指令
            elif insn.mnemonic == "call":
                is_branch = True
                branch_type = "call"

                # 尝试提取目标地址
                if len(insn.operands) > 0:
                    op = insn.operands[0]
                    if op.type == capstone.x86.X86_OP_IMM:
                        branch_target = op.imm

            # 返回指令
            elif insn.mnemonic == "ret":
                is_branch = True
                branch_type = "ret"

        # ARM/ARM64
        elif arch == BinaryArch.ARM or arch == BinaryArch.ARM64:
            # 分支指令
            if insn.mnemonic.startswith("b"):
                # 排除非分支指令(如bit, byte等)
                if insn.mnemonic in ["b", "bl", "blx", "bx"] or (
                    len(insn.mnemonic) > 1 and insn.mnemonic[1] in "lxneqltlegtge"
                ):
                    is_branch = True

                    # 区分跳转和调用
                    if insn.mnemonic in ["bl", "blx"]:
                        branch_type = "call"
                    else:
                        branch_type = "jump"

                    # 提取条件码
                    if len(insn.mnemonic) > 1 and insn.mnemonic not in ["bl", "blx", "bx"]:
                        condition = insn.mnemonic[1:]

                    # 尝试提取目标地址
                    if len(insn.operands) > 0:
                        op = insn.operands[0]
                        if hasattr(op, "imm"):
                            branch_target = op.imm

        # 如果是控制流指令且能获取目标地址
        if is_branch and branch_type:
            # 获取下一条指令地址作为源地址
            next_addr = address + insn.size

            # 如果是返回指令，目标地址未知
            to_addr = branch_target if branch_target is not None else 0

            # 创建控制流记录
            flow = ControlFlow(
                from_addr=next_addr,  # 跳转指令的下一条指令地址
                to_addr=to_addr,
                flow_type=branch_type,
                condition=condition,
            )

            # 添加到轨迹
            self.current_trace.add_control_flow(flow)

    def _get_pc_register(self) -> None:
        """获取当前架构的程序计数器寄存器

        Returns:
            程序计数器寄存器常量
        """
        arch = self.binary_info.arch

        if arch == BinaryArch.X86:
            return x86_const.UC_X86_REG_EIP
        if arch == BinaryArch.X86_64:
            return x86_const.UC_X86_REG_RIP
        if arch == BinaryArch.ARM:
            return arm_const.UC_ARM_REG_PC
        if arch == BinaryArch.ARM64:
            return arm64_const.UC_ARM64_REG_PC
        logger.error(f"不支持的架构: {arch}")
        return None

    def map_binary(self) -> bool:
        """将二进制文件映射到内存

        Returns:
            成功返回True，失败返回False
        """
        if not self.uc:
            logger.error("Unicorn引擎未初始化")
            return False

        try:
            # 读取文件
            with open(self.binary_path, "rb") as f:
                binary_data = f.read()

            # 对于不同的二进制格式，进行不同的映射
            binary_type = self.binary_info.binary_type

            if binary_type == BinaryType.ELF:
                return self._map_elf(binary_data)
            if binary_type == BinaryType.PE:
                return self._map_pe(binary_data)
            if binary_type == BinaryType.MACHO:
                return self._map_macho(binary_data)
            logger.error(f"不支持的二进制格式: {binary_type}")
            return False

        except Exception as e:
            logger.error(f"映射二进制文件时出错: {e}")
            return False

    def _map_elf(self, binary_data: bytes) -> bool:
        """映射ELF文件

        Args:
            binary_data: 二进制数据

        Returns:
            成功返回True，失败返回False
        """
        # 简单的ELF加载实现
        # 实际应用中应该使用pyelftools等库进行更详细的解析

        # 如果有静态分析结果，使用它提供的段信息
        if self.static_result and hasattr(self.static_result, "sections"):
            for section in self.static_result.sections:
                # 只映射有内容的段
                if section.size > 0:
                    # 对齐地址
                    addr = section.address
                    aligned_addr = addr & ~(self.page_size - 1)
                    offset = addr - aligned_addr

                    # 计算所需页数
                    pages_needed = ((offset + section.size) + self.page_size - 1) // self.page_size
                    map_size = pages_needed * self.page_size

                    # 设置权限
                    prot = 0
                    if "r" in section.permissions:
                        prot |= unicorn.UC_PROT_READ
                    if "w" in section.permissions:
                        prot |= unicorn.UC_PROT_WRITE
                    if "x" in section.permissions:
                        prot |= unicorn.UC_PROT_EXEC

                    # 如果权限为0，设置为可读
                    if prot == 0:
                        prot = unicorn.UC_PROT_READ

                    try:
                        # 映射内存
                        logger.debug(
                            f"映射段 {section.name}: 0x{aligned_addr:x} - 0x{aligned_addr + map_size:x}, 权限: {section.permissions}"
                        )
                        self.uc.mem_map(aligned_addr, map_size, prot)

                        # 写入段数据
                        section_data = binary_data[section.offset : section.offset + section.size]
                        self.uc.mem_write(addr, section_data)

                        # 添加到映射列表
                        self.memory_maps.append((aligned_addr, map_size, prot))

                        # 记录地址到偏移的映射
                        self.addr_to_offset[addr] = section.offset

                    except unicorn.UcError as e:
                        # 如果已经映射，跳过
                        if "map overlap" in str(e):
                            logger.warning(f"段 {section.name} 已映射，跳过")
                        else:
                            logger.error(f"映射段 {section.name} 时出错: {e}")

            return True
        # 如果没有静态分析结果，进行简单映射
        # 这是一个非常简化的实现，实际上应该解析ELF头和程序头表

        # 简单映射整个文件到一个固定地址
        base_addr = 0x400000
        size = len(binary_data)
        aligned_size = ((size + self.page_size - 1) // self.page_size) * self.page_size

        try:
            self.uc.mem_map(base_addr, aligned_size, unicorn.UC_PROT_ALL)
            self.uc.mem_write(base_addr, binary_data)

            # 添加到映射列表
            self.memory_maps.append((base_addr, aligned_size, unicorn.UC_PROT_ALL))

            # 记录地址到偏移的映射
            self.addr_to_offset[base_addr] = 0

            return True

        except unicorn.UcError as e:
            logger.error(f"映射ELF文件时出错: {e}")
            return False

    def _map_pe(self, binary_data: bytes) -> bool:
        """映射PE文件

        Args:
            binary_data: 二进制数据

        Returns:
            成功返回True，失败返回False
        """
        # 与ELF类似，使用段信息进行映射
        if self.static_result and hasattr(self.static_result, "sections"):
            for section in self.static_result.sections:
                # 只映射有内容的段
                if section.size > 0:
                    # 对齐地址
                    addr = section.address
                    aligned_addr = addr & ~(self.page_size - 1)
                    offset = addr - aligned_addr

                    # 计算所需页数
                    pages_needed = ((offset + section.size) + self.page_size - 1) // self.page_size
                    map_size = pages_needed * self.page_size

                    # 设置权限
                    prot = 0
                    if "r" in section.permissions:
                        prot |= unicorn.UC_PROT_READ
                    if "w" in section.permissions:
                        prot |= unicorn.UC_PROT_WRITE
                    if "x" in section.permissions:
                        prot |= unicorn.UC_PROT_EXEC

                    # 如果权限为0，设置为可读
                    if prot == 0:
                        prot = unicorn.UC_PROT_READ

                    try:
                        # 映射内存
                        logger.debug(
                            f"映射段 {section.name}: 0x{aligned_addr:x} - 0x{aligned_addr + map_size:x}, 权限: {section.permissions}"
                        )
                        self.uc.mem_map(aligned_addr, map_size, prot)

                        # 写入段数据
                        section_data = binary_data[section.offset : section.offset + section.size]
                        self.uc.mem_write(addr, section_data)

                        # 添加到映射列表
                        self.memory_maps.append((aligned_addr, map_size, prot))

                        # 记录地址到偏移的映射
                        self.addr_to_offset[addr] = section.offset

                    except unicorn.UcError as e:
                        # 如果已经映射，跳过
                        if "map overlap" in str(e):
                            logger.warning(f"段 {section.name} 已映射，跳过")
                        else:
                            logger.error(f"映射段 {section.name} 时出错: {e}")

            return True
        # 如果没有静态分析结果，进行简单映射
        # 这是一个非常简化的实现，实际上应该解析PE头和区段表

        # 简单映射整个文件到一个固定地址
        base_addr = 0x400000
        size = len(binary_data)
        aligned_size = ((size + self.page_size - 1) // self.page_size) * self.page_size

        try:
            self.uc.mem_map(base_addr, aligned_size, unicorn.UC_PROT_ALL)
            self.uc.mem_write(base_addr, binary_data)

            # 添加到映射列表
            self.memory_maps.append((base_addr, aligned_size, unicorn.UC_PROT_ALL))

            # 记录地址到偏移的映射
            self.addr_to_offset[base_addr] = 0

            return True

        except unicorn.UcError as e:
            logger.error(f"映射PE文件时出错: {e}")
            return False

    def _map_macho(self, binary_data: bytes) -> bool:
        """映射Mach-O文件

        Args:
            binary_data: 二进制数据

        Returns:
            成功返回True，失败返回False
        """
        # 与ELF和PE类似
        return self._map_elf(binary_data)  # 使用相同的逻辑

    def setup_stack(self, size: int = 0x100000) -> int:
        """设置栈内存

        Args:
            size: 栈大小

        Returns:
            栈顶地址，失败返回0
        """
        if not self.uc:
            logger.error("Unicorn引擎未初始化")
            return 0

        try:
            # 栈地址通常是高地址
            stack_addr = 0x7FFF0000

            # 映射栈内存
            self.uc.mem_map(stack_addr, size, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)

            # 添加到映射列表
            self.memory_maps.append(
                (stack_addr, size, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
            )

            # 设置栈指针
            arch = self.binary_info.arch
            if arch == BinaryArch.X86:
                self.uc.reg_write(x86_const.UC_X86_REG_ESP, stack_addr + size - 0x10)
                self.uc.reg_write(x86_const.UC_X86_REG_EBP, stack_addr + size - 0x10)
            elif arch == BinaryArch.X86_64:
                self.uc.reg_write(x86_const.UC_X86_REG_RSP, stack_addr + size - 0x10)
                self.uc.reg_write(x86_const.UC_X86_REG_RBP, stack_addr + size - 0x10)
            elif arch == BinaryArch.ARM:
                self.uc.reg_write(arm_const.UC_ARM_REG_SP, stack_addr + size - 0x10)
                # ARM没有专门的帧指针寄存器
            elif arch == BinaryArch.ARM64:
                self.uc.reg_write(arm64_const.UC_ARM64_REG_SP, stack_addr + size - 0x10)
                # ARM64没有专门的帧指针寄存器

            return stack_addr + size
        except unicorn.UcError as e:
            logger.error(f"设置栈内存时出错: {e}")
            return 0

    def add_hook(self, address: int, hook: Callable) -> None:
        """添加地址钩子

        Args:
            address: 指令地址
            hook: 钩子函数
        """
        if address not in self.hooks:
            self.hooks[address] = []
        self.hooks[address].append(hook)

    def get_mem_regions(self) -> List[Tuple[int, int, int]]:
        """获取内存映射区域

        Returns:
            地址、大小和权限的元组列表
        """
        return self.memory_maps.copy()


class UnicornAnalyzer(DynamicAnalyzer):
    """基于Unicorn的动态分析器"""

    def __init__(self) -> None:
        """初始化分析器"""
        super().__init__("unicorn")

    def can_analyze(self, binary_path: str) -> bool:
        """检查是否可以分析给定的二进制文件

        Args:
            binary_path: 二进制文件路径

        Returns:
            如果可以分析则返回True，否则返回False
        """
        if not UNICORN_AVAILABLE:
            return False

        # 获取静态分析结果
        try:
            result = binary_analyzer_factory.analyze(binary_path, include_common_analysis=False)
            if not result:
                return False

            # 检查架构是否支持
            arch = result.binary_info.arch
            return arch in [BinaryArch.X86, BinaryArch.X86_64, BinaryArch.ARM, BinaryArch.ARM64]

        except Exception as e:
            self.logger.error(f"检查文件时出错: {e}")
            return False

    def create_context(
        self,
        binary_path: str,
        static_result: Optional[BinaryAnalysisResult] = None,
        mode: ExecutionMode = ExecutionMode.CONCRETE,
        timeout: Optional[float] = None,
    ) -> UnicornContext:
        """创建分析上下文

        Args:
            binary_path: 二进制文件路径
            static_result: 静态分析结果
            mode: 执行模式
            timeout: 超时时间(秒)

        Returns:
            Unicorn分析上下文
        """
        # 获取静态分析结果(如果未提供)
        if not static_result:
            try:
                static_result = binary_analyzer_factory.analyze(
                    binary_path, include_common_analysis=False
                )
            except Exception as e:
                self.logger.error(f"获取静态分析结果时出错: {e}")

        # 创建上下文
        context = UnicornContext(
            binary_path=binary_path,
            binary_info=static_result.binary_info if static_result else None,
            static_result=static_result,
            mode=mode,
            timeout=timeout,
        )

        return context

    def execute(
        self,
        context: UnicornContext,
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
        if not isinstance(context, UnicornContext):
            self.logger.error("无效的上下文类型")
            return ExecutionState.ERROR

        if not context.uc:
            self.logger.error("Unicorn引擎未初始化")
            return ExecutionState.ERROR

        # 映射二进制文件
        if not context.map_binary():
            self.logger.error("映射二进制文件失败")
            return ExecutionState.ERROR

        # 设置栈
        if context.setup_stack() == 0:
            self.logger.error("设置栈内存失败")
            return ExecutionState.ERROR

        # 获取入口点(如果未提供)
        if entry_point is None:
            if context.binary_info:
                entry_point = context.binary_info.entry_point
            else:
                self.logger.error("未指定入口点，且无法从二进制信息中获取")
                return ExecutionState.ERROR

        self.logger.info(f"使用入口点: 0x{entry_point:x}")

        # 开始新的轨迹
        trace = context.start_new_trace()
        trace.state = ExecutionState.RUNNING

        # 触发事件
        context.trigger_event("execution_start", {"entry_point": entry_point})

        # 执行线程函数
        def execution_thread() -> None:
            try:
                # 设置超时
                timeout = context.timeout * 1000 if context.timeout else 0  # 转换为毫秒

                # 开始执行
                context.uc.emu_start(entry_point, 0, timeout=timeout, count=0)

                # 如果执行正常结束
                trace.complete(ExecutionState.STOPPED)
                context.state = ExecutionState.STOPPED
                context.trigger_event("execution_stop", {"state": "stopped"})

            except unicorn.UcError as e:
                error_msg = str(e)

                if "timeout" in error_msg:
                    trace.complete(ExecutionState.TIMEOUT)
                    context.state = ExecutionState.TIMEOUT
                    context.trigger_event(
                        "execution_stop", {"state": "timeout", "error": error_msg}
                    )
                else:
                    trace.complete(ExecutionState.ERROR)
                    context.state = ExecutionState.ERROR
                    context.trigger_event("execution_stop", {"state": "error", "error": error_msg})

                self.logger.error(f"执行出错: {error_msg}")

            except Exception as e:
                trace.complete(ExecutionState.ERROR)
                context.state = ExecutionState.ERROR
                context.trigger_event("execution_stop", {"state": "error", "error": str(e)})

                self.logger.error(f"执行过程中发生异常: {e}")

        # 创建并启动执行线程
        context.execution_thread = threading.Thread(target=execution_thread)
        context.execution_thread.daemon = True
        context.execution_thread.start()

        # 如果不需要等待，直接返回
        if context.timeout is None:
            return ExecutionState.RUNNING

        # 等待执行完成或超时
        context.execution_thread.join(context.timeout)

        # 检查是否超时
        if context.execution_thread.is_alive():
            self.stop(context)
            return ExecutionState.TIMEOUT

        return context.state

    def stop(self, context: UnicornContext) -> None:
        """停止执行

        Args:
            context: 分析上下文
        """
        if not isinstance(context, UnicornContext) or not context.uc:
            return

        try:
            # 停止模拟
            context.uc.emu_stop()

            # 等待线程退出
            if context.execution_thread and context.execution_thread.is_alive():
                context.execution_thread.join(1.0)  # 最多等待1秒

            # 更新状态
            if context.current_trace and context.current_trace.state == ExecutionState.RUNNING:
                context.current_trace.complete(ExecutionState.STOPPED)

            context.state = ExecutionState.STOPPED
            context.trigger_event("execution_force_stop", {})

        except Exception as e:
            self.logger.error(f"停止执行时出错: {e}")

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
        # 获取静态分析结果(如果未提供)
        if not static_result:
            try:
                static_result = binary_analyzer_factory.analyze(
                    binary_path, include_common_analysis=False
                )
            except Exception as e:
                self.logger.error(f"获取静态分析结果时出错: {e}")

        # 创建分析结果
        result = DynamicAnalysisResult(binary_path, static_result)

        # 创建上下文
        context = self.create_context(
            binary_path=binary_path, static_result=static_result, mode=mode, timeout=timeout
        )

        try:
            # 执行分析
            exec_state = self.execute(context, args=args, env=env)

            # 获取轨迹
            for trace in context.get_all_traces():
                result.add_trace(trace)

            # 计算覆盖率
            result.calculate_coverage()

            # 分析行为
            result.analyze_behaviors()

            return result

        finally:
            # 清理资源
            context.cleanup()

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
        # 获取静态分析结果(如果未提供)
        if not static_result:
            try:
                static_result = binary_analyzer_factory.analyze(
                    binary_path, include_common_analysis=False
                )
            except Exception as e:
                self.logger.error(f"获取静态分析结果时出错: {e}")

        # 创建分析结果
        result = DynamicAnalysisResult(binary_path, static_result)

        # 创建上下文
        context = self.create_context(
            binary_path=binary_path, static_result=static_result, mode=mode, timeout=timeout
        )

        try:
            # 添加钩子
            for address, hook in hooks.items():
                context.add_hook(address, hook)

            # 执行分析
            exec_state = self.execute(context)

            # 获取轨迹
            for trace in context.get_all_traces():
                result.add_trace(trace)

            # 计算覆盖率
            result.calculate_coverage()

            # 分析行为
            result.analyze_behaviors()

            return result

        finally:
            # 清理资源
            context.cleanup()


# 注册分析器
if UNICORN_AVAILABLE:
    from .dynamic_analyzer_base import dynamic_analyzer_registry

    dynamic_analyzer_registry.register(UnicornAnalyzer())
