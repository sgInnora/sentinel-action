"""
Capstone反汇编引擎集成
======================

提供指令级反汇编分析，支持:
- ARM64/x86_64架构
- 反调试检测
- 恶意模式识别
- Xref驱动扫描(仅扫描可疑区域)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, List, Optional, Set, Tuple


# Capstone可选导入
try:
    from capstone import CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_64, CS_MODE_ARM, Cs
    from capstone.arm64_const import ARM64_INS_BLR, ARM64_INS_RET, ARM64_INS_SVC
    from capstone.x86_const import X86_INS_INT, X86_INS_SYSCALL

    CAPSTONE_AVAILABLE = True
except ImportError:
    Cs = None
    CAPSTONE_AVAILABLE = False


@dataclass
class InstructionInfo:
    """指令信息"""

    address: int
    mnemonic: str
    op_str: str
    bytes: bytes


@dataclass
class DisasmResult:
    """反汇编结果"""

    instructions: List[InstructionInfo] = field(default_factory=list)
    suspicious_count: int = 0
    syscalls: List[str] = field(default_factory=list)
    jumps: List[int] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


# 可疑模式定义
SUSPICIOUS_PATTERNS = {
    "arm64": {
        # 反调试/系统调用
        "svc": [0x80],  # svc #0x80
        "syscall": [],  # ARM64没有syscall指令
        # 间接跳转(JOP/COP)
        "indirect_jump": ["blr", "br", "ret"],
        # 内存操作
        "mem_ops": ["ldrb", "ldrh", "ldr", "strb", "strh", "str"],
    },
    "x86_64": {
        # 系统调用
        "syscall": ["syscall"],
        "int": ["int"],
        # 跳转
        "jmp": ["jmp", "je", "jne", "jz", "jnz"],
        # 内存操作
        "mem_ops": ["mov", "movq", "push", "pop"],
    },
}


class CapstoneEngine:
    """Capstone反汇编引擎

    安全特性:
    - 仅在指定区域扫描，避免全文件反汇编
    - 支持多种架构
    - 可疑模式自动标记
    """

    def __init__(self, architecture: str = "arm64") -> None:
        self.architecture = architecture
        self._cs: Optional[Cs] = None
        self._init_engine()

    def _init_engine(self) -> None:
        """初始化Capstone引擎"""
        if not CAPSTONE_AVAILABLE:
            return

        try:
            if self.architecture == "arm64":
                self._cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
            elif self.architecture == "x86_64":
                self._cs = Cs(CS_ARCH_X86, CS_MODE_64)
            else:
                self._cs = None

            if self._cs:
                # 开启详细模式
                self._cs.detail = True
        except Exception:
            self._cs = None

    @property
    def is_available(self) -> bool:
        """检查引擎是否可用"""
        return CAPSTONE_AVAILABLE and self._cs is not None

    def disassemble(
        self, code: bytes, base_address: int = 0, max_instructions: int = 10000
    ) -> DisasmResult:
        """反汇编代码

        Args:
            code: 机器码
            base_address: 基础地址
            max_instructions: 最大指令数限制

        Returns:
            DisasmResult: 反汇编结果
        """
        result = DisasmResult()

        if not self.is_available:
            result.warnings.append("Capstone not available")
            return result

        try:
            count = 0
            for insn in self._cs.disasm(code, base_address):
                if count >= max_instructions:
                    result.warnings.append(f"Instruction limit reached: {max_instructions}")
                    break

                # 提取指令信息
                insn_info = InstructionInfo(
                    address=insn.address,
                    mnemonic=insn.mnemonic,
                    op_str=insn.op_str,
                    bytes=insn.bytes,
                )
                result.instructions.append(insn_info)

                # 检测可疑模式
                self._analyze_instruction(insn, result)

                count += 1

        except Exception as e:
            result.warnings.append(f"Disassembly error: {e!s}")

        return result

    def _analyze_instruction(self, insn: Any, result: DisasmResult) -> None:
        """分析单条指令，检测可疑模式"""
        arch = self.architecture

        # 系统调用检测
        if arch == "arm64" and insn.id == ARM64_INS_SVC:
            result.syscalls.append(f"svc #{insn.op_str}")
            result.suspicious_count += 1

        if arch == "x86_64" and insn.id in (X86_INS_SYSCALL, X86_INS_INT):
            result.syscalls.append(f"{insn.mnemonic} {insn.op_str}")
            result.suspicious_count += 1

        # 间接跳转检测
        if arch == "arm64" and insn.mnemonic in ("blr", "br", "ret"):
            result.jumps.append(insn.address)
            if insn.mnemonic == "ret":
                # ret指令可疑(可能在构建ROP链)
                result.suspicious_count += 0.5

        # 反调试特征
        if arch == "arm64" and insn.mnemonic == "svc":
            # SVC调用可能是反调试
            result.suspicious_count += 1

    def scan_for_pattern(self, code: bytes, base_address: int, pattern: str) -> List[int]:
        """扫描特定模式

        Args:
            code: 机器码
            base_address: 基础地址
            pattern: 模式名(svc/syscall/jump等)

        Returns:
            匹配地址列表
        """
        if not self.is_available:
            return []

        patterns = SUSPICIOUS_PATTERNS.get(self.architecture, {})
        target_mnemonics = patterns.get(pattern, [])

        if not target_mnemonics:
            return []

        matches = []
        try:
            for insn in self._cs.disasm(code, base_address):
                if insn.mnemonic in target_mnemonics:
                    matches.append(insn.address)
        except Exception:
            pass

        return matches

    def find_function_prologue(self, code: bytes, base_address: int) -> Optional[int]:
        """查找函数序言(prologue)

        典型ARM64函数开头:
        - stp x29, x30, [sp, #-xxx]!
        - stp x20, x21, [sp, #-xxx]!

        Returns:
            函数起始地址或None
        """
        if not self.is_available or not code:
            return None

        try:
            for insn in self._cs.disasm(code, base_address):
                mnem = insn.mnemonic
                op = insn.op_str.lower()

                # stp ... [sp, #-xxx]! 是典型的函数开头
                if mnem == "stp" and "sp" in op and "#-" in op:
                    return insn.address

                # 遇到其他有效指令可能已经错过函数开头
                if mnem not in ("", "nop"):
                    break

        except Exception:
            pass

        return None


class XrefDrivenScanner:
    """Xref驱动扫描器

    仅在可疑区域进行指令级分析，避免全文件扫描
    """

    def __init__(self) -> None:
        self.arm64_engine = CapstoneEngine("arm64")
        self.x86_engine = CapstoneEngine("x86_64")

    def get_engine(self, arch: str) -> Optional[CapstoneEngine]:
        """获取对应架构的引擎"""
        if arch in ("arm64", "aarch64"):
            return self.arm64_engine
        if arch in ("x86_64", "amd64"):
            return self.x86_engine
        return None

    def scan_rwx_segments(self, segments: List[dict], code_data: bytes) -> DisasmResult:
        """扫描RWX权限的段

        Args:
            segments: 段信息列表
            code_data: 原始代码数据

        Returns:
            扫描结果
        """
        result = DisasmResult()

        for seg in segments:
            if seg.get("permissions", 0) == 7:  # RWX
                offset = seg.get("file_offset", 0)
                size = seg.get("file_size", 0)

                if offset + size <= len(code_data):
                    code = code_data[offset : offset + size]
                    base = seg.get("virtual_address", 0)

                    engine = self.get_engine(seg.get("arch", "arm64"))
                    if engine and engine.is_available:
                        seg_result = engine.disassemble(code, base)
                        result.instructions.extend(seg_result.instructions)
                        result.suspicious_count += seg_result.suspicious_count
                        result.syscalls.extend(seg_result.syscalls)

        return result
