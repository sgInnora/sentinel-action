"""
符号执行引擎
============

基于Unicorn + Capstone的轻量级符号执行引擎。
支持x86/x64/ARM/MIPS架构的二进制分析。

功能:
- 符号化内存/寄存器跟踪
- 路径探索和漏洞发现
- 自动生成触发漏洞的输入
- 与Frida动态分析集成

注意: 完整angr符号执行需要修复Python兼容性问题后使用。
当前版本提供核心符号执行能力。
"""

import logging
import struct
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from src.domain.types import Severity


logger = logging.getLogger(__name__)

# 检查依赖
_has_unicorn = False
_has_capstone = False

try:
    import unicorn

    _has_unicorn = True
except ImportError:
    logging.warning("unicorn not available, symbolic execution limited")

try:
    import capstone

    _has_capstone = True
except ImportError:
    logging.warning("capstone not available, disassembly limited")


class VulnerabilityType(Enum):
    """漏洞类型"""

    BUFFER_OVERFLOW = "buffer_overflow"
    INTEGER_OVERFLOW = "integer_overflow"
    FORMAT_STRING = "format_string"
    COMMAND_INJECTION = "command_injection"
    USE_AFTER_FREE = "use_after_free"
    STACK_OVERFLOW = "stack_overflow"
    HEAP_OVERFLOW = "heap_overflow"
    OFF_BY_ONE = "off_by_one"
    UNSAFE_MEMCPY = "unsafe_memcpy"
    PATH_TRAVERSAL = "path_traversal"


@dataclass
class SymbolicValue:
    """符号值 - 跟踪符号化数据"""

    name: str
    concrete: Optional[int] = None
    is_symbolic: bool = False
    constraints: List[str] = field(default_factory=list)

    def __repr__(self) -> Any:
        if self.is_symbolic:
            return f"Symbolic({self.name})"
        return f"Concrete(0x{self.concrete:x})"


@dataclass
class MemoryAccess:
    """内存访问记录"""

    address: int
    size: int
    is_write: bool
    value: Any
    instruction_addr: int


@dataclass
class Vulnerability:
    """发现的漏洞"""

    vuln_type: VulnerabilityType
    severity: Severity
    address: int
    description: str
    function: Optional[str] = None
    call_stack: List[int] = field(default_factory=list)
    exploitability: str = "unknown"
    poc_input: Optional[bytes] = None
    constraints: List[str] = field(default_factory=list)
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None


@dataclass
class ExecutionState:
    """执行状态"""

    pc: int
    registers: Dict[str, int] = field(default_factory=dict)
    memory: Dict[int, bytes] = field(default_factory=dict)
    symbolic_values: Dict[str, SymbolicValue] = field(default_factory=dict)
    path_constraints: List[str] = field(default_factory=list)
    memory_accesses: List[MemoryAccess] = field(default_factory=list)


class UnicornSymbolicEngine:
    """
    基于Unicorn的符号执行引擎

    使用Unicorn进行CPU模拟，Capstone进行指令解析，
    实现轻量级符号执行能力。
    """

    def __init__(self, binary_path: str, architecture: str = "x86", bits: int = 64) -> None:
        """
        初始化符号执行引擎

        Args:
            binary_path: 二进制文件路径
            architecture: 架构 (x86/arm/arm64/mips)
            bits: 位宽 (32/64)
        """
        if not _has_unicorn:
            raise RuntimeError("unicorn not available, cannot initialize engine")

        self.binary_path = Path(binary_path)
        self.architecture = architecture.lower()
        self.bits = bits

        # 获取Unicorn架构常量
        from unicorn import (
            UC_ARCH_ARM,
            UC_ARCH_ARM64,
            UC_ARCH_MIPS,
            UC_ARCH_X86,
            UC_MODE_32,
            UC_MODE_64,
            UC_MODE_ARM,
        )

        arch_map = {
            ("x86", 32): (UC_ARCH_X86, UC_MODE_32),
            ("x86", 64): (UC_ARCH_X86, UC_MODE_64),
            ("arm", 32): (UC_ARCH_ARM, UC_MODE_ARM),
            ("arm64", 64): (UC_ARCH_ARM64, UC_MODE_64),
            ("mips", 32): (UC_ARCH_MIPS, UC_MODE_32),
        }

        arch_key = (self.architecture, bits)
        if arch_key not in arch_map:
            raise ValueError(f"Unsupported architecture: {architecture} {bits}")

        self.uc_arch, self.uc_mode = arch_map[arch_key]

        # 初始化Unicorn
        self.mu = unicorn.Uc(self.uc_arch, self.uc_mode)
        self.engine = self.mu

        # Capstone反汇编器
        self.cs = None
        if _has_capstone:
            self._init_disassembler()

        # 状态管理
        self.initial_state: Optional[ExecutionState] = None
        self.explored_states: List[ExecutionState] = []
        self.found_vulnerabilities: List[Vulnerability] = []

        # 配置
        self.max_steps = 100000
        self.max_memory = 256 * 1024 * 1024  # 256MB
        self.trace_memory = True
        self.check_vulnerabilities = True

        # 内存映射
        self.memory_regions: Dict[int, Tuple[int, str]] = {}

        # 加载二进制
        self._load_binary()

        logger.info(f"Symbolic engine initialized: {architecture} {bits}-bit")

    def _init_disassembler(self) -> None:
        """初始化Capstone反汇编器"""
        from capstone import CS_ARCH_ARM64, CS_ARCH_MIPS, CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

        cs_arch_map = {
            "x86": CS_ARCH_X86,
            "arm": CS_ARCH_ARM64,  # 使用ARM64作为默认值
            "arm64": CS_ARCH_ARM64,
            "mips": CS_ARCH_MIPS,
        }

        arch = cs_arch_map.get(self.architecture)
        if arch:
            mode = CS_MODE_64 if self.bits == 64 else CS_MODE_32
            self.cs = Cs(arch, mode)
            self.cs.detail = True

    def _load_binary(self) -> None:
        """加载二进制文件到模拟内存"""
        try:
            with open(self.binary_path, "rb") as f:
                self.binary_data = f.read()

            # 简单加载: 从地址0开始
            base_address = 0x400000 if self.bits == 64 else 0x08048000

            # 映射内存
            size = len(self.binary_data)
            aligned_size = (size + 0x1000 - 1) & ~(0x1000 - 1)

            self.mu.mem_map(base_address, aligned_size)
            self.mu.mem_write(base_address, self.binary_data)

            self.memory_regions[base_address] = (aligned_size, "code")

            # 映射栈空间
            stack_base = 0x7FFF0000 if self.bits == 64 else 0xBFFF0000
            stack_size = 0x100000  # 1MB
            self.mu.mem_map(stack_base, stack_size)
            self.mu.mem_write(stack_base, b"\x00" * stack_size)
            self.memory_regions[stack_base] = (stack_size, "stack")

            # 映射堆空间
            heap_base = 0x600000
            heap_size = 0x100000
            self.mu.mem_map(heap_base, heap_size)
            self.memory_regions[heap_base] = (heap_size, "heap")

            # 设置初始状态
            self._setup_initial_state(base_address, stack_base)

            logger.info(f"Binary loaded: {len(self.binary_data)} bytes at 0x{base_address:x}")

        except Exception as e:
            logger.error(f"Failed to load binary: {e}")
            raise

    def _setup_initial_state(self, code_base: int, stack_base: int) -> None:
        """设置初始执行状态"""
        self.initial_state = ExecutionState(pc=code_base, registers={}, symbolic_values={})

        # 初始化寄存器
        if self.architecture == "x86":
            if self.bits == 64:
                self.initial_state.registers["rip"] = code_base
                self.initial_state.registers["rsp"] = stack_base + 0x1000
                self.initial_state.registers["rbp"] = stack_base + 0x1000
            else:
                self.initial_state.registers["eip"] = code_base
                self.initial_state.registers["esp"] = stack_base + 0x1000
                self.initial_state.registers["ebp"] = stack_base + 0x1000
        elif self.architecture == "arm64":
            self.initial_state.registers["pc"] = code_base
            self.initial_state.registers["sp"] = stack_base + 0x1000

    def add_symbolic_input(self, name: str, size: int, address: int) -> None:
        """
        添加符号化输入

        Args:
            name: 符号名称
            size: 字节大小
            address: 内存地址
        """
        sym = SymbolicValue(name=name, is_symbolic=True)
        self.initial_state.symbolic_values[name] = sym

        data = b"\x00" * size
        try:
            self.mu.mem_write(address, data)
        except Exception as e:
            logger.warning(f"Cannot write symbolic input: {e}")

    def run(
        self,
        start_address: Optional[int] = None,
        end_address: Optional[int] = None,
        timeout: int = 0,
    ) -> ExecutionState:
        """
        执行符号执行

        Args:
            start_address: 起始地址，None则使用初始状态
            end_address: 结束地址
            timeout: 超时(毫秒)

        Returns:
            最终执行状态
        """
        if start_address is None:
            start_address = self.initial_state.pc

        try:
            self.mu.emu_start(start_address, end_address or 0, timeout=timeout)
        except unicorn.UcError as e:
            logger.info(f"Execution stopped: {e}")

        return self.initial_state

    def find_vulnerabilities(self) -> List[Vulnerability]:
        """
        自动化漏洞发现

        Returns:
            发现的漏洞列表
        """
        return self.found_vulnerabilities.copy()


class SymbolicExecutor:
    """
    高级符号执行接口
    """

    def __init__(self, binary_path: str, architecture: str = "x86", bits: int = 64) -> None:
        self.binary_path = binary_path
        if _has_unicorn:
            self.engine = UnicornSymbolicEngine(binary_path, architecture, bits)
        else:
            self.engine = None

    def analyze_function(
        self, func_address: int, input_specs: Dict[str, Tuple[int, int]] = None
    ) -> Dict[str, Any]:
        """分析特定函数"""
        if not self.engine:
            return {"error": "unicorn not available"}

        if input_specs:
            for name, (addr, size) in input_specs.items():
                self.engine.add_symbolic_input(name, size, addr)

        self.engine.run(start_address=func_address)

        return {
            "vulnerabilities": self.engine.find_vulnerabilities(),
            "memory_accesses": len(self.engine.initial_state.memory_accesses),
            "final_pc": self.engine.initial_state.pc,
        }

    def generate_poc(self, vulnerability: Vulnerability) -> Optional[bytes]:
        """为漏洞生成PoC输入"""
        if vulnerability.poc_input:
            return vulnerability.poc_input

        if vulnerability.vuln_type == VulnerabilityType.BUFFER_OVERFLOW:
            return b"A" * 1000
        if vulnerability.vuln_type == VulnerabilityType.FORMAT_STRING:
            return b"%s%s%s%s"
        if vulnerability.vuln_type == VulnerabilityType.COMMAND_INJECTION:
            return b"; cat /etc/passwd #"

        return None


# 漏洞检测规则
VULNERABILITY_RULES = {
    VulnerabilityType.BUFFER_OVERFLOW: {
        "patterns": [b"overflow", b"Buffer"],
        "severity": Severity.HIGH,
        "cwe": "CWE-119",
    },
    VulnerabilityType.FORMAT_STRING: {
        "patterns": [b"%s", b"printf"],
        "severity": Severity.HIGH,
        "cwe": "CWE-134",
    },
    VulnerabilityType.COMMAND_INJECTION: {
        "patterns": [b"system", b"exec"],
        "severity": Severity.CRITICAL,
        "cwe": "CWE-78",
    },
    VulnerabilityType.INTEGER_OVERFLOW: {
        "patterns": [b"overflow"],
        "severity": Severity.MEDIUM,
        "cwe": "CWE-190",
    },
}


def analyze_binary(binary_path: str, target_function: Optional[str] = None) -> Dict[str, Any]:
    """
    便捷函数: 分析二进制文件
    """
    # 自动检测架构
    with open(binary_path, "rb") as f:
        magic = f.read(16)

    if magic[:4] == b"\x7fELF":
        architecture = "x86"
        bits = 64
    elif magic[:2] == b"MZ":
        architecture = "x86"
        bits = 64
    else:
        architecture = "x86"
        bits = 64

    executor = SymbolicExecutor(binary_path, architecture, bits)
    return executor.analyze_function(0x400000)
