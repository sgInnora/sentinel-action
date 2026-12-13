#!/usr/bin/env python3

"""
原生反汇编引擎
=============

提供多架构的反汇编功能，支持线性扫描和递归下降算法。
"""

import logging
import struct
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..revealer_models import EnhancedAddress, EnhancedInstruction
from .architecture import Architecture, ArchitectureSpec, get_architecture_spec


logger = logging.getLogger(__name__)


# 尝试导入Capstone
try:
    import capstone

    CAPSTONE_AVAILABLE = True
except ImportError:
    logger.warning("Capstone未安装，将使用基础反汇编器")
    CAPSTONE_AVAILABLE = False


@dataclass
class DisassemblyOptions:
    """反汇编选项"""

    syntax: str = "intel"  # intel or att
    show_bytes: bool = True
    show_addresses: bool = True
    resolve_symbols: bool = True
    follow_jumps: bool = True
    max_instructions: int = 1000000
    skip_nops: bool = False
    detect_functions: bool = True


@dataclass
class DisassemblyContext:
    """反汇编上下文"""

    binary_data: bytes
    base_address: int
    architecture: Architecture
    arch_spec: ArchitectureSpec
    options: DisassemblyOptions

    # 符号信息
    symbols: Dict[int, str] = field(default_factory=dict)
    imports: Dict[int, str] = field(default_factory=dict)
    exports: Dict[int, str] = field(default_factory=dict)

    # 分析结果
    instructions: Dict[int, EnhancedInstruction] = field(default_factory=dict)
    functions: Dict[int, Set[int]] = field(default_factory=dict)  # 函数地址 -> 指令地址集合
    cross_references: Dict[int, Set[int]] = field(default_factory=dict)  # 目标地址 -> 引用地址集合

    def get_symbol(self, address: int) -> Optional[str]:
        """获取地址对应的符号"""
        if address in self.symbols:
            return self.symbols[address]
        if address in self.imports:
            return self.imports[address]
        if address in self.exports:
            return self.exports[address]
        return None


class NativeDisassembler:
    """原生反汇编器"""

    def __init__(self, architecture: Architecture, options: DisassemblyOptions = None) -> None:
        """初始化反汇编器

        Args:
            architecture: 目标架构
            options: 反汇编选项
        """
        self.architecture = architecture
        self.arch_spec = get_architecture_spec(architecture)
        self.options = options or DisassemblyOptions()

        # 初始化Capstone（如果可用）
        self.cs_engine = None
        if CAPSTONE_AVAILABLE:
            self._init_capstone()

    def _init_capstone(self) -> None:
        """初始化Capstone引擎"""
        try:
            # 架构映射 - 使用实际的Capstone常量值
            arch_map = {
                Architecture.X86: (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
                Architecture.X86_64: (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
                Architecture.ARM: (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM),
                Architecture.ARM64: (
                    (
                        capstone.CS_ARCH_ARM64
                        if hasattr(capstone, "CS_ARCH_ARM64")
                        else capstone.CS_ARCH_AARCH64
                    ),
                    (
                        capstone.CS_MODE_LITTLE_ENDIAN
                        if hasattr(capstone, "CS_MODE_LITTLE_ENDIAN")
                        else 0
                    ),
                ),
                Architecture.MIPS: (capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS32),
                Architecture.MIPS64: (capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS64),
                Architecture.PPC: (
                    capstone.CS_ARCH_PPC,
                    (
                        capstone.CS_MODE_32
                        if hasattr(capstone, "CS_MODE_32")
                        else capstone.CS_MODE_BIG_ENDIAN
                    ),
                ),
                Architecture.PPC64: (
                    capstone.CS_ARCH_PPC,
                    (
                        capstone.CS_MODE_64
                        if hasattr(capstone, "CS_MODE_64")
                        else capstone.CS_MODE_BIG_ENDIAN
                    ),
                ),
                Architecture.SPARC: (capstone.CS_ARCH_SPARC, capstone.CS_MODE_BIG_ENDIAN),
            }

            if self.architecture in arch_map:
                arch, mode = arch_map[self.architecture]
                self.cs_engine = capstone.Cs(arch, mode)

                # 设置语法
                if self.options.syntax == "att":
                    self.cs_engine.syntax = capstone.CS_OPT_SYNTAX_ATT
                else:
                    self.cs_engine.syntax = capstone.CS_OPT_SYNTAX_INTEL

                # 启用详细模式
                self.cs_engine.detail = True

                logger.info(f"Capstone引擎初始化成功: {self.architecture.value}")
            else:
                logger.warning(f"Capstone不支持架构: {self.architecture.value}")

        except Exception as e:
            logger.error(f"初始化Capstone失败: {e}")
            self.cs_engine = None

    def disassemble_linear(
        self, data: bytes, base_address: int = 0, offset: int = 0, size: Optional[int] = None
    ) -> List[EnhancedInstruction]:
        """线性反汇编

        Args:
            data: 二进制数据
            base_address: 基地址
            offset: 数据偏移
            size: 反汇编大小

        Returns:
            指令列表
        """
        instructions = []

        if size is None:
            size = len(data) - offset

        if self.cs_engine:
            # 使用Capstone反汇编
            try:
                for insn in self.cs_engine.disasm(
                    data[offset : offset + size], base_address + offset
                ):
                    inst = self._capstone_to_enhanced(insn)
                    instructions.append(inst)

                    if len(instructions) >= self.options.max_instructions:
                        break

            except Exception as e:
                logger.error(f"Capstone反汇编失败: {e}")
                # 回退到基础反汇编器
                instructions = self._basic_disassemble(data, base_address, offset, size)
        else:
            # 使用基础反汇编器
            instructions = self._basic_disassemble(data, base_address, offset, size)

        return instructions

    def disassemble_recursive(
        self, context: DisassemblyContext, entry_points: List[int]
    ) -> DisassemblyContext:
        """递归下降反汇编

        Args:
            context: 反汇编上下文
            entry_points: 入口点列表

        Returns:
            更新后的上下文
        """
        # 待处理队列
        queue = deque(entry_points)
        visited = set()

        while queue and len(context.instructions) < self.options.max_instructions:
            address = queue.popleft()

            if address in visited:
                continue

            visited.add(address)

            # 计算文件偏移
            offset = address - context.base_address
            if offset < 0 or offset >= len(context.binary_data):
                continue

            # 反汇编当前地址
            instructions = self._disassemble_at(context, address)

            for inst in instructions:
                addr = inst.address.value

                # 保存指令
                context.instructions[addr] = inst

                # 分析控制流
                if inst.is_call:
                    # 调用指令
                    target = self._extract_target(inst)
                    if target:
                        # 记录交叉引用
                        if target not in context.cross_references:
                            context.cross_references[target] = set()
                        context.cross_references[target].add(addr)

                        # 如果是内部调用，添加到队列
                        if self._is_internal_address(target, context):
                            queue.append(target)

                            # 检测函数
                            if context.options.detect_functions:
                                if target not in context.functions:
                                    context.functions[target] = set()

                elif inst.is_jump:
                    # 跳转指令
                    target = self._extract_target(inst)
                    if target and self._is_internal_address(target, context):
                        queue.append(target)

                        # 记录交叉引用
                        if target not in context.cross_references:
                            context.cross_references[target] = set()
                        context.cross_references[target].add(addr)

                elif inst.is_ret:
                    # 返回指令，当前路径结束
                    break
                else:
                    # 普通指令，继续下一条
                    next_addr = addr + inst.size
                    if next_addr not in visited:
                        queue.append(next_addr)

        return context

    def _capstone_to_enhanced(self, insn: Any) -> EnhancedInstruction:
        """将Capstone指令转换为增强指令

        Args:
            insn: Capstone指令对象

        Returns:
            增强指令对象
        """
        # 提取指令组
        groups = []
        if insn.groups:
            for g in insn.groups:
                if g == capstone.CS_GRP_CALL:
                    groups.append("call")
                elif g == capstone.CS_GRP_JUMP:
                    groups.append("jump")
                elif g == capstone.CS_GRP_RET:
                    groups.append("ret")
                elif g == capstone.CS_GRP_BRANCH_RELATIVE:
                    groups.append("branch")

        # 提取寄存器信息
        regs_read = []
        regs_written = []

        if insn.regs_read:
            for r in insn.regs_read:
                reg_name = insn.reg_name(r)
                if reg_name:
                    regs_read.append(reg_name)

        if insn.regs_write:
            for r in insn.regs_write:
                reg_name = insn.reg_name(r)
                if reg_name:
                    regs_written.append(reg_name)

        return EnhancedInstruction(
            address=EnhancedAddress(value=insn.address),
            bytes=bytes(insn.bytes),
            mnemonic=insn.mnemonic,
            operands=insn.op_str,
            size=insn.size,
            groups=groups,
            implicit_regs_read=regs_read,
            implicit_regs_written=regs_written,
        )

    def _basic_disassemble(
        self, data: bytes, base_address: int, offset: int, size: int
    ) -> List[EnhancedInstruction]:
        """基础反汇编实现（当Capstone不可用时）

        这是一个简化的实现，仅支持部分x86/x86_64指令
        """
        instructions = []
        current_offset = offset

        while current_offset < offset + size and len(instructions) < self.options.max_instructions:
            if current_offset >= len(data):
                break

            # 读取操作码
            opcode = data[current_offset]
            inst_size = 1
            mnemonic = "db"
            operands = f"0x{opcode:02x}"
            groups = []

            # 简单的x86指令识别
            if self.architecture in [Architecture.X86, Architecture.X86_64]:
                if opcode == 0x90:  # NOP
                    mnemonic = "nop"
                    operands = ""
                elif opcode == 0xC3:  # RET
                    mnemonic = "ret"
                    operands = ""
                    groups = ["ret"]
                elif opcode == 0xE8:  # CALL rel32
                    if current_offset + 5 <= len(data):
                        rel = struct.unpack("<i", data[current_offset + 1 : current_offset + 5])[0]
                        target = base_address + current_offset + 5 + rel
                        mnemonic = "call"
                        operands = f"0x{target:x}"
                        groups = ["call"]
                        inst_size = 5
                elif opcode == 0xE9:  # JMP rel32
                    if current_offset + 5 <= len(data):
                        rel = struct.unpack("<i", data[current_offset + 1 : current_offset + 5])[0]
                        target = base_address + current_offset + 5 + rel
                        mnemonic = "jmp"
                        operands = f"0x{target:x}"
                        groups = ["jump"]
                        inst_size = 5
                elif opcode in [0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57]:  # PUSH r
                    reg_names = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]
                    if self.architecture == Architecture.X86:
                        reg_names = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
                    mnemonic = "push"
                    operands = reg_names[opcode - 0x50]
                elif opcode in [0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F]:  # POP r
                    reg_names = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]
                    if self.architecture == Architecture.X86:
                        reg_names = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
                    mnemonic = "pop"
                    operands = reg_names[opcode - 0x58]

            # 创建指令
            inst = EnhancedInstruction(
                address=EnhancedAddress(value=base_address + current_offset),
                bytes=data[current_offset : current_offset + inst_size],
                mnemonic=mnemonic,
                operands=operands,
                size=inst_size,
                groups=groups,
            )

            instructions.append(inst)
            current_offset += inst_size

        return instructions

    def _disassemble_at(
        self, context: DisassemblyContext, address: int
    ) -> List[EnhancedInstruction]:
        """在指定地址反汇编一条或多条指令"""
        offset = address - context.base_address

        # 反汇编一小块区域
        chunk_size = 256  # 一次反汇编256字节
        if offset + chunk_size > len(context.binary_data):
            chunk_size = len(context.binary_data) - offset

        instructions = self.disassemble_linear(
            context.binary_data, context.base_address, offset, chunk_size
        )

        # 只返回第一条指令（用于递归下降）
        return instructions[:1] if instructions else []

    def _extract_target(self, inst: EnhancedInstruction) -> Optional[int]:
        """从指令中提取跳转/调用目标地址"""
        # 简单的目标提取（假设操作数是十六进制地址）
        if inst.operands.startswith("0x"):
            try:
                return int(inst.operands.split()[0], 16)
            except ValueError:
                pass

        return None

    def _is_internal_address(self, address: int, context: DisassemblyContext) -> bool:
        """检查地址是否在二进制内部"""
        offset = address - context.base_address
        return 0 <= offset < len(context.binary_data)

    def analyze_function(
        self, context: DisassemblyContext, function_address: int
    ) -> Dict[str, Any]:
        """分析单个函数

        Args:
            context: 反汇编上下文
            function_address: 函数地址

        Returns:
            函数分析结果
        """
        # 收集函数中的所有指令
        function_instructions = []
        basic_blocks = []

        # 使用递归下降分析函数
        func_context = DisassemblyContext(
            binary_data=context.binary_data,
            base_address=context.base_address,
            architecture=context.architecture,
            arch_spec=context.arch_spec,
            options=context.options,
            symbols=context.symbols,
            imports=context.imports,
            exports=context.exports,
        )

        self.disassemble_recursive(func_context, [function_address])

        # 构建基本块
        # （这里简化处理，实际应该根据控制流划分基本块）

        return {
            "address": function_address,
            "name": context.get_symbol(function_address) or f"sub_{function_address:x}",
            "instructions": list(func_context.instructions.values()),
            "size": len(func_context.instructions) * 4,  # 简化计算
            "calls": [
                addr for addr, refs in context.cross_references.items() if function_address in refs
            ],
            "is_leaf": not any(inst.is_call for inst in func_context.instructions.values()),
        }
