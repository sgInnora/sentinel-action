#!/usr/bin/env python3

"""
原生静态分析架构定义
===================

定义支持的处理器架构和指令集。
"""

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional


class Architecture(Enum):
    """支持的处理器架构"""

    X86 = "x86"
    X86_64 = "x86_64"
    ARM = "arm"
    ARM64 = "arm64"
    MIPS = "mips"
    MIPS64 = "mips64"
    PPC = "ppc"
    PPC64 = "ppc64"
    SPARC = "sparc"
    RISCV = "riscv"

    @property
    def bits(self) -> int:
        """获取架构位数"""
        if self.value.endswith("64"):
            return 64
        return 32

    @property
    def endianness(self) -> str:
        """获取默认字节序"""
        if self in [Architecture.PPC, Architecture.PPC64, Architecture.SPARC]:
            return "big"
        return "little"


class InstructionSet(Enum):
    """指令集类型"""

    X86_LEGACY = "x86_legacy"
    X86_SSE = "x86_sse"
    X86_AVX = "x86_avx"
    X86_AVX512 = "x86_avx512"
    ARM_A32 = "arm_a32"
    ARM_T32 = "arm_t32"  # Thumb
    ARM_A64 = "arm_a64"
    MIPS_I = "mips_i"
    MIPS_II = "mips_ii"
    MIPS_III = "mips_iii"
    MIPS_IV = "mips_iv"
    MIPS_V = "mips_v"
    RISCV_RV32I = "rv32i"
    RISCV_RV64I = "rv64i"


@dataclass
class RegisterInfo:
    """寄存器信息"""

    name: str
    size: int  # 位数
    type: str  # general, floating, vector, special
    aliases: List[str] = None

    def __post_init__(self) -> None:
        if self.aliases is None:
            self.aliases = []


@dataclass
class ArchitectureSpec:
    """架构规范"""

    arch: Architecture
    instruction_sets: List[InstructionSet]
    registers: Dict[str, RegisterInfo]
    word_size: int  # 字长（字节）
    address_size: int  # 地址大小（位）
    stack_grows_down: bool = True
    pc_register: str = "pc"  # 程序计数器寄存器名
    sp_register: str = "sp"  # 栈指针寄存器名

    def get_register(self, name: str) -> Optional[RegisterInfo]:
        """获取寄存器信息"""
        # 直接查找
        if name in self.registers:
            return self.registers[name]

        # 查找别名
        for reg_name, reg_info in self.registers.items():
            if name in reg_info.aliases:
                return reg_info

        return None

    def is_callee_saved(self, register: str) -> bool:
        """判断寄存器是否为被调用者保存"""
        # 这里使用简化的规则，实际应该根据ABI定义
        callee_saved = {
            Architecture.X86_64: ["rbx", "rbp", "r12", "r13", "r14", "r15"],
            Architecture.ARM64: [
                "x19",
                "x20",
                "x21",
                "x22",
                "x23",
                "x24",
                "x25",
                "x26",
                "x27",
                "x28",
                "x29",
            ],
            Architecture.X86: ["ebx", "esi", "edi", "ebp"],
            Architecture.ARM: ["r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11"],
        }

        return register in callee_saved.get(self.arch, [])


# 预定义的架构规范
ARCH_SPECS = {
    Architecture.X86_64: ArchitectureSpec(
        arch=Architecture.X86_64,
        instruction_sets=[
            InstructionSet.X86_LEGACY,
            InstructionSet.X86_SSE,
            InstructionSet.X86_AVX,
        ],
        registers={
            # 通用寄存器
            "rax": RegisterInfo("rax", 64, "general", ["eax", "ax", "al", "ah"]),
            "rbx": RegisterInfo("rbx", 64, "general", ["ebx", "bx", "bl", "bh"]),
            "rcx": RegisterInfo("rcx", 64, "general", ["ecx", "cx", "cl", "ch"]),
            "rdx": RegisterInfo("rdx", 64, "general", ["edx", "dx", "dl", "dh"]),
            "rsi": RegisterInfo("rsi", 64, "general", ["esi", "si", "sil"]),
            "rdi": RegisterInfo("rdi", 64, "general", ["edi", "di", "dil"]),
            "rbp": RegisterInfo("rbp", 64, "general", ["ebp", "bp", "bpl"]),
            "rsp": RegisterInfo("rsp", 64, "general", ["esp", "sp", "spl"]),
            "r8": RegisterInfo("r8", 64, "general", ["r8d", "r8w", "r8b"]),
            "r9": RegisterInfo("r9", 64, "general", ["r9d", "r9w", "r9b"]),
            "r10": RegisterInfo("r10", 64, "general", ["r10d", "r10w", "r10b"]),
            "r11": RegisterInfo("r11", 64, "general", ["r11d", "r11w", "r11b"]),
            "r12": RegisterInfo("r12", 64, "general", ["r12d", "r12w", "r12b"]),
            "r13": RegisterInfo("r13", 64, "general", ["r13d", "r13w", "r13b"]),
            "r14": RegisterInfo("r14", 64, "general", ["r14d", "r14w", "r14b"]),
            "r15": RegisterInfo("r15", 64, "general", ["r15d", "r15w", "r15b"]),
            # 特殊寄存器
            "rip": RegisterInfo("rip", 64, "special", ["eip", "ip"]),
            "rflags": RegisterInfo("rflags", 64, "special", ["eflags", "flags"]),
            # 段寄存器
            "cs": RegisterInfo("cs", 16, "special"),
            "ds": RegisterInfo("ds", 16, "special"),
            "es": RegisterInfo("es", 16, "special"),
            "fs": RegisterInfo("fs", 16, "special"),
            "gs": RegisterInfo("gs", 16, "special"),
            "ss": RegisterInfo("ss", 16, "special"),
        },
        word_size=8,
        address_size=64,
        stack_grows_down=True,
        pc_register="rip",
        sp_register="rsp",
    ),
    Architecture.ARM64: ArchitectureSpec(
        arch=Architecture.ARM64,
        instruction_sets=[InstructionSet.ARM_A64],
        registers={
            # 通用寄存器
            **{f"x{i}": RegisterInfo(f"x{i}", 64, "general", [f"w{i}"]) for i in range(31)},
            # 特殊寄存器
            "sp": RegisterInfo("sp", 64, "special", ["wsp"]),
            "pc": RegisterInfo("pc", 64, "special"),
            "xzr": RegisterInfo("xzr", 64, "special", ["wzr"]),
            # 浮点/向量寄存器
            **{
                f"v{i}": RegisterInfo(
                    f"v{i}", 128, "vector", [f"q{i}", f"d{i}", f"s{i}", f"h{i}", f"b{i}"]
                )
                for i in range(32)
            },
            # 状态寄存器
            "nzcv": RegisterInfo("nzcv", 32, "special"),
            "fpsr": RegisterInfo("fpsr", 32, "special"),
            "fpcr": RegisterInfo("fpcr", 32, "special"),
        },
        word_size=8,
        address_size=64,
        stack_grows_down=True,
        pc_register="pc",
        sp_register="sp",
    ),
    Architecture.X86: ArchitectureSpec(
        arch=Architecture.X86,
        instruction_sets=[InstructionSet.X86_LEGACY, InstructionSet.X86_SSE],
        registers={
            # 通用寄存器
            "eax": RegisterInfo("eax", 32, "general", ["ax", "al", "ah"]),
            "ebx": RegisterInfo("ebx", 32, "general", ["bx", "bl", "bh"]),
            "ecx": RegisterInfo("ecx", 32, "general", ["cx", "cl", "ch"]),
            "edx": RegisterInfo("edx", 32, "general", ["dx", "dl", "dh"]),
            "esi": RegisterInfo("esi", 32, "general", ["si"]),
            "edi": RegisterInfo("edi", 32, "general", ["di"]),
            "ebp": RegisterInfo("ebp", 32, "general", ["bp"]),
            "esp": RegisterInfo("esp", 32, "general", ["sp"]),
            # 特殊寄存器
            "eip": RegisterInfo("eip", 32, "special", ["ip"]),
            "eflags": RegisterInfo("eflags", 32, "special", ["flags"]),
        },
        word_size=4,
        address_size=32,
        stack_grows_down=True,
        pc_register="eip",
        sp_register="esp",
    ),
}


def get_architecture_spec(arch: Architecture) -> ArchitectureSpec:
    """获取架构规范

    Args:
        arch: 架构类型

    Returns:
        架构规范对象
    """
    if arch not in ARCH_SPECS:
        raise ValueError(f"不支持的架构: {arch}")

    return ARCH_SPECS[arch]


def detect_architecture(binary_data: bytes, hints: Dict[str, Any] = None) -> Architecture:
    """检测二进制文件的架构

    Args:
        binary_data: 二进制文件数据（至少前1KB）
        hints: 提示信息（如文件类型、头部信息等）

    Returns:
        检测到的架构
    """
    if hints:
        # 使用提示信息
        if "arch" in hints:
            arch_str = hints["arch"].lower()
            if "x86_64" in arch_str or "amd64" in arch_str:
                return Architecture.X86_64
            if "x86" in arch_str or "i386" in arch_str:
                return Architecture.X86
            if "aarch64" in arch_str or "arm64" in arch_str:
                return Architecture.ARM64
            if "arm" in arch_str:
                return Architecture.ARM
            if "mips64" in arch_str:
                return Architecture.MIPS64
            if "mips" in arch_str:
                return Architecture.MIPS

    # 简单的魔数检测
    if len(binary_data) >= 4:
        magic = binary_data[:4]

        # ELF文件
        if magic == b"\x7fELF":
            if len(binary_data) >= 20:
                e_machine = int.from_bytes(binary_data[18:20], "little")
                if e_machine == 0x3E:  # EM_X86_64
                    return Architecture.X86_64
                if e_machine == 0x03:  # EM_386
                    return Architecture.X86
                if e_machine == 0xB7:  # EM_AARCH64
                    return Architecture.ARM64
                if e_machine == 0x28:  # EM_ARM
                    return Architecture.ARM

        # PE文件
        elif magic[:2] == b"MZ":
            # 需要进一步解析PE头
            if len(binary_data) >= 0x40:
                pe_offset = int.from_bytes(binary_data[0x3C:0x40], "little")
                if len(binary_data) >= pe_offset + 6:
                    machine = int.from_bytes(binary_data[pe_offset + 4 : pe_offset + 6], "little")
                    if machine == 0x8664:  # IMAGE_FILE_MACHINE_AMD64
                        return Architecture.X86_64
                    if machine == 0x14C:  # IMAGE_FILE_MACHINE_I386
                        return Architecture.X86
                    if machine == 0xAA64:  # IMAGE_FILE_MACHINE_ARM64
                        return Architecture.ARM64

    # 默认返回x86_64
    return Architecture.X86_64
