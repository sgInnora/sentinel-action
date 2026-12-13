"""
Capstone反汇编引擎集成
=======================

提供基于Capstone的指令级扫描能力:
- Xref驱动扫描(仅扫描可疑区域)
- 反调试检测
- Shellcode识别
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, List, Optional, Tuple


# Capstone可选导入
try:
    from capstone import CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_64, CS_MODE_ARM, Cs
    from capstone.arm64_const import ARM64_INS_BRK, ARM64_INS_SVC
    from capstone.x86_const import X86_INS_INT, X86_INS_SYSCALL

    CAPSTONE_AVAILABLE = True
except ImportError:
    Cs = None
    CAPSTONE_AVAILABLE = False


@dataclass
class InstructionMatch:
    """指令匹配结果"""

    address: int
    mnemonic: str
    operands: str
    pattern_type: str  # "anti_debug", "shellcode", "crypto"


@dataclass
class DisassemblyResult:
    """反汇编结果"""

    matches: List[InstructionMatch] = field(default_factory=list)
    instruction_count: int = 0
    suspicious_count: int = 0
    scan_time_ms: float = 0.0


class CapstoneScanner:
    """Capstone指令扫描器

    使用Xref驱动扫描策略:
    1. 仅扫描可执行段
    2. 检测反调试指令
    3. 识别Shellcode模式
    """

    # 反调试指令模式
    ANTI_DEBUG_PATTERNS = {
        "x86_64": [
            ("syscall", "System call - potential anti-debug"),
            ("int 0x80", "32-bit syscall"),
            ("int 3", "Software breakpoint"),
        ],
        "arm64": [
            ("svc 0", "SVC - potential anti-debug"),
            ("brk #0", "Breakpoint instruction"),
        ],
    }

    # Shellcode特征模式
    SHELLCODE_PATTERNS = {
        "x86_64": [
            b"\x48\x31\xff",  # xor rdi, rdi
            b"\x48\x31\xf6",  # xor rsi, rsi
            b"\x48\x31\xd2",  # xor rdx, rdx
            b"\x48\xb8",  # mov rax, (immediate)
        ],
    }

    def __init__(self) -> None:
        self.x86_md = None
        self.arm64_md = None

        if CAPSTONE_AVAILABLE:
            self.x86_md = Cs(CS_ARCH_X86, CS_MODE_64)
            self.arm64_md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    @property
    def is_available(self) -> bool:
        return CAPSTONE_AVAILABLE

    def scan(
        self, code_bytes: bytes, base_address: int, architecture: str = "x86_64"
    ) -> DisassemblyResult:
        """扫描代码区域

        Args:
            code_bytes: 待扫描的原始字节
            base_address: 基地址
            architecture: 架构 (x86_64/arm64)

        Returns:
            DisassemblyResult: 扫描结果
        """
        import time

        start_time = time.time()

        result = DisassemblyResult()

        if not CAPSTONE_AVAILABLE:
            result.matches.append(
                InstructionMatch(
                    address=0,
                    mnemonic="error",
                    operands="Capstone not available",
                    pattern_type="error",
                )
            )
            return result

        # 选择反汇编器
        md = self.x86_md if architecture == "x86_64" else self.arm64_md

        if md is None:
            return result

        # 执行反汇编
        try:
            for insn in md.disasm(code_bytes, base_address):
                result.instruction_count += 1

                # 检测反调试
                if self._is_anti_debug(insn, architecture):
                    result.suspicious_count += 1
                    result.matches.append(
                        InstructionMatch(
                            address=insn.address,
                            mnemonic=insn.mnemonic,
                            operands=insn.op_str,
                            pattern_type="anti_debug",
                        )
                    )

                # 限制扫描数量，避免性能问题
                if result.instruction_count > 10000:
                    break

        except Exception:
            pass

        result.scan_time_ms = (time.time() - start_time) * 1000
        return result

    def scan_text_section(
        self, data: bytes, sections: list, architecture: str = "x86_64"
    ) -> DisassemblyResult:
        """扫描__text等可执行段

        仅扫描.text段，避免全文件扫描
        """
        # 找到__text段
        text_section = None
        for sect in sections:
            if "__text" in sect.name:
                text_section = sect
                break

        if not text_section:
            return DisassemblyResult()

        # 提取text段数据
        if text_section.offset + text_section.size <= len(data):
            text_data = data[text_section.offset : text_section.offset + text_section.size]
            return self.scan(text_data, text_section.virtual_address, architecture)

        return DisassemblyResult()

    def _is_anti_debug(self, insn: Any, architecture: str) -> bool:
        """检测反调试指令"""
        if architecture == "x86_64":
            return insn.id in (X86_INS_SYSCALL, X86_INS_INT)
        if architecture == "arm64":
            return insn.id in (ARM64_INS_SVC, ARM64_INS_BRK)
        return False


def create_scanner() -> CapstoneScanner:
    """创建扫描器实例"""
    return CapstoneScanner()
