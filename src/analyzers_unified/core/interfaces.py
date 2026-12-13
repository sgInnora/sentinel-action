"""
Core interfaces for the unified reverse engineering platform.

This module defines abstract interfaces that all tool adapters must implement
to ensure consistent interaction across different tools.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple, Union


class BinaryType(Enum):
    """Enumeration of binary file types."""

    UNKNOWN = auto()
    ELF = auto()
    PE = auto()
    MACHO = auto()
    DEX = auto()
    APK = auto()
    JAR = auto()
    CLASS = auto()
    WASM = auto()
    BINARY = auto()
    # Added new types
    DLL = auto()
    SO = auto()
    IPA = auto()
    IPB = auto()


class AnalysisType(Enum):
    """Enumeration of analysis types."""

    STATIC = auto()
    DYNAMIC = auto()
    SYMBOLIC = auto()
    FUZZING = auto()


@dataclass(frozen=True)
class Address:
    """Represents a memory address.

    This class is frozen (immutable) to allow use as dict keys.
    """

    value: int
    is_virtual: bool = True
    is_relative: bool = False
    base: Optional[int] = None

    def __str__(self) -> str:
        return f"0x{self.value:x}"

    def __hash__(self) -> int:
        return hash((self.value, self.is_virtual, self.is_relative, self.base))


@dataclass
class Instruction:
    """Represents a disassembled instruction."""

    address: Optional[Address] = None
    bytes: bytes = b""
    mnemonic: str = ""
    operands: str = ""
    size: int = 0
    groups: List[str] | None = None
    implicit_regs_read: List[str] | None = None
    implicit_regs_written: List[str] | None = None
    comment: Optional[str] = None

    def __post_init__(self) -> None:
        if self.size == 0 and self.bytes:
            self.size = len(self.bytes)
        if self.groups is None:
            self.groups = []
        if self.implicit_regs_read is None:
            self.implicit_regs_read = []
        if self.implicit_regs_written is None:
            self.implicit_regs_written = []

    @property
    def text(self) -> str:
        text = f"{self.mnemonic} {self.operands}"
        if self.comment:
            text += f" ; {self.comment}"
        return text

    @property
    def is_call(self) -> bool:
        return "call" in (self.groups or []) or self.mnemonic.startswith("call")

    @property
    def is_jump(self) -> bool:
        return "jump" in (self.groups or []) or self.mnemonic.startswith("j")

    @property
    def is_ret(self) -> bool:
        return self.mnemonic in ("ret", "retn", "retf")

    @property
    def is_branch(self) -> bool:
        return self.is_call or self.is_jump

    @property
    def is_conditional(self) -> bool:
        return self.mnemonic not in ("jmp", "call") and (self.is_jump or self.is_call)

    def __str__(self) -> str:
        addr_str = str(self.address) if self.address else "0x0"
        return f"{addr_str}: {self.text}"


@dataclass
class BasicBlock:
    """Represents a basic block of instructions."""

    address: Optional[Address] = None
    instructions: List[Instruction] = field(default_factory=list)
    start: Optional[Address] = None
    end: Optional[Address] = None
    successors: Optional[List[Any]] = None
    predecessors: Optional[List[Any]] = None
    address_map: Optional[Dict[Address, Any]] = None
    comment: Optional[str] = None
    type: str = "normal"
    loop_depth: int = 0
    dominators: Optional[Set[int]] = None

    def __post_init__(self) -> None:
        if self.successors is None:
            self.successors = []
        if self.predecessors is None:
            self.predecessors = []
        if self.dominators is None:
            self.dominators = set()
        if self.start is None:
            self.start = self.address

    @property
    def size(self) -> int:
        return sum(inst.size for inst in self.instructions)

    @property
    def end_address(self) -> Optional[Address]:
        if not self.address:
            return None
        total_size = self.size
        return Address(
            value=self.address.value + total_size,
            is_virtual=self.address.is_virtual,
            is_relative=self.address.is_relative,
            base=self.address.base,
        )

    @property
    def terminator(self) -> Optional[Instruction]:
        return self.instructions[-1] if self.instructions else None

    @property
    def is_entry(self) -> bool:
        return len(self.predecessors) == 0

    @property
    def is_exit(self) -> bool:
        return len(self.successors) == 0

    def contains_address(self, addr: Address) -> bool:
        if not self.address:
            return False
        if addr.is_virtual != self.address.is_virtual:
            return False
        start_val = self.address.value
        end_val = start_val + self.size
        return start_val <= addr.value < end_val

    def get_instruction_at(self, addr: Address) -> Optional[Instruction]:
        for inst in self.instructions:
            if inst.address and inst.address.value == addr.value:
                return inst
        return None


@dataclass
class Function:
    """Represents a function in a binary."""

    name: str = ""
    address: Optional[Address] = None
    size: int = 0
    instructions: List[Instruction] = field(default_factory=list)
    entry_point: bool = False
    signature: Optional[str] = None
    calling_convention: Optional[str] = None
    return_type: Optional[str] = None
    parameters: List[Dict[str, Any]] = field(default_factory=list)
    variables: Dict[str, Any] = field(default_factory=dict)
    basic_blocks: List[BasicBlock] = field(default_factory=list)
    xrefs: List[Dict[str, Any]] = field(default_factory=list)
    calls: List[Dict[str, Any]] = field(default_factory=list)
    control_flow: Optional[Dict[str, Any]] = None
    algorithms: List[Dict[str, Any]] = field(default_factory=list)
    vulnerabilities: List[Dict[str, Any]] = field(default_factory=list)
    comments: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    is_imported: bool = False
    is_exported: bool = False
    local_variables: List[Dict[str, Any]] = field(default_factory=list)
    stack_frame_size: int = 0
    is_variadic: bool = False
    is_recursive: bool = False

    def get_all_instructions(self) -> List[Instruction]:
        all_insts = list(self.instructions)
        for bb in self.basic_blocks:
            all_insts.extend(bb.instructions)
        return all_insts

    def get_block_containing(self, addr: Address) -> Optional[BasicBlock]:
        for bb in self.basic_blocks:
            if bb.contains_address(addr):
                return bb
        return None

    def get_call_sites(self) -> List[Instruction]:
        return [inst for inst in self.get_all_instructions() if inst.is_call]

    def get_callees(self) -> List[Dict[str, Any]]:
        return self.calls


@dataclass
class Binary:
    """Represents a binary file for analysis."""

    path: str = ""
    name: str = ""
    binary_type: BinaryType = BinaryType.UNKNOWN
    architecture: str = ""
    arch: str = ""
    bits: int = 0
    entry_point: Optional[Address] = None
    base_address: Optional[Address] = None
    functions: List[Function] = field(default_factory=list)
    sections: List[Dict[str, Any]] = field(default_factory=list)
    imports: List[Dict[str, Any]] = field(default_factory=list)
    exports: List[Dict[str, Any]] = field(default_factory=list)
    strings: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.name and self.path:
            import os

            self.name = os.path.basename(self.path)
        if self.arch and not self.architecture:
            self.architecture = self.arch
        elif self.architecture and not self.arch:
            self.arch = self.architecture


class BinaryAdapter(ABC):
    """Abstract interface for all binary analysis tool adapters."""

    @abstractmethod
    def load_binary(self, path: str) -> "Binary":
        """Load a binary file and return a Binary model."""
        pass

    @abstractmethod
    def analyze(self) -> Dict[str, Any]:
        """Perform analysis on the loaded binary."""
        pass

    @abstractmethod
    def get_functions(self) -> Optional[List[Function]]:
        """Get a list of all functions found in the binary."""
        pass

    @abstractmethod
    def disassemble(self, address: Address, lines: int = 20) -> Optional[List[Instruction]]:
        """Disassemble code starting from the given address."""
        pass

    @abstractmethod
    def decompile(self, address: Address, output_format: str = "c") -> Optional[str]:
        """Decompile code starting from the given address."""
        pass

    @abstractmethod
    def get_instructions(self, address: Address) -> Optional[List[Instruction]]:
        """Get low-level instructions for a function starting from the given address."""
        pass

    @abstractmethod
    def get_basic_blocks(self) -> Optional[List[BasicBlock]]:
        """Get basic blocks for the binary."""
        pass

    @abstractmethod
    def get_strings(self, min_length: int = 0) -> Optional[List[str]]:
        """Get all strings from the binary with minimum length."""
        pass

    @abstractmethod
    def get_symbols(
        self,
    ) -> Optional[Dict[Address, Function]]:
        """Get all symbols (function names, variable names, etc.) from the binary."""
        pass

    @abstractmethod
    def get_metadata(self) -> Dict[str, Any]:
        """Get metadata about the binary file."""
        pass

    @abstractmethod
    def close(self) -> None:
        """Close the adapter and release any resources."""
        pass


class StaticAnalysisAdapter(BinaryAdapter):
    """Abstract interface for static analysis tool adapters (e.g., Ghidra, Radare2, Angr)."""

    @abstractmethod
    def get_control_flow_graph(self) -> Optional[List[BasicBlock]]:
        """Get control flow graph for the binary."""
        pass

    @abstractmethod
    def get_call_graph(self) -> Optional[Dict[int, List[int]]]:
        """Get call graph showing which functions call which."""
        pass


class DynamicAnalysisAdapter(BinaryAdapter):
    """Abstract interface for dynamic analysis tool adapters (e.g., GDB, Qiling)."""

    @abstractmethod
    def attach_to_process(self, pid: int) -> bool:
        """Attach to a running process for dynamic analysis."""
        pass

    @abstractmethod
    def get_registers(self, thread_id: Optional[int] = None) -> Optional[Dict[str, int]]:
        """Get current register values."""
        pass

    @abstractmethod
    def read_memory(self, address: Address, size: int) -> Optional[bytes]:
        """Read memory from the target process."""
        pass

    @abstractmethod
    def write_memory(self, address: Address, data: bytes) -> bool:
        """Write data to the target process memory."""
        pass

    @abstractmethod
    def set_breakpoint(self, address: Address) -> bool:
        """Set a breakpoint at the given address."""
        pass

    @abstractmethod
    def continue_execution(self) -> bool:
        """Continue execution of the target process."""
        pass

    @abstractmethod
    def step_into(self) -> bool:
        """Step into function at the current instruction."""
        pass

    @abstractmethod
    def step_over(self) -> bool:
        """Step over the current instruction."""
        pass

    @abstractmethod
    def step_instruction(self) -> bool:
        """Execute a single instruction."""
        pass


class SymbolicExecutionAdapter(BinaryAdapter):
    """Abstract interface for symbolic execution tool adapters (e.g., Angr)."""

    @abstractmethod
    def explore_path(
        self, start: Address, end: Address, constraints: Optional[Dict[str, Any]] = None
    ) -> Optional[Dict[str, Any]]:
        """Explore all possible execution paths from start to end."""
        pass

    @abstractmethod
    def get_constraints(self, address: Address) -> Optional[Dict[str, Any]]:
        """Get symbolic constraints at the given address."""
        pass

    @abstractmethod
    def solve_path(self, start: Address, end: Address) -> Optional[Dict[str, Any]]:
        """Find a solution path from start to end satisfying given constraints."""
        pass


class FuzzingAdapter(BinaryAdapter):
    """Abstract interface for fuzzing tool adapters (e.g., AFL++)."""

    @abstractmethod
    def load_test_case(self, path: str) -> bool:
        """Load a test case for fuzzing."""
        pass

    @abstractmethod
    def start_fuzzing(self, config: Dict[str, Any]) -> bool:
        """Start fuzzing with the given configuration."""
        pass

    @abstractmethod
    def get_crashes(self) -> Optional[List[Dict[str, Any]]]:
        """Get list of crashes found during fuzzing."""
        pass

    @abstractmethod
    def get_coverage(self) -> Optional[Dict[str, Any]]:
        """Get code coverage statistics from fuzzing."""
        pass

    @abstractmethod
    def minimize_crash(self, crash_id: str) -> Optional[Dict[str, Any]]:
        """Minimize a crash to create a simpler reproducer."""
        pass


# Type alias for backward compatibility
ToolAdapter = BinaryAdapter
StaticAnalyzer = StaticAnalysisAdapter
DynamicAnalyzer = DynamicAnalysisAdapter
SymbolicExecutor = SymbolicExecutionAdapter
Fuzzer = FuzzingAdapter
