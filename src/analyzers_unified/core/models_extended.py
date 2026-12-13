"""
Core data models for the unified reverse engineering platform.

This module extends the interfaces with concrete model implementations,
providing additional functionality and utility methods.
"""

import hashlib
import json
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, ClassVar, Dict, List, Optional, Set, Tuple, Union

from .interfaces import Address, BasicBlock, Binary, BinaryType, Function, Instruction


@dataclass
class Section:
    """Represents a section in a binary file."""

    name: str
    address: Address
    size: int
    permissions: str  # "r", "w", "x" combinations
    data: Optional[bytes] = None

    @property
    def is_executable(self) -> bool:
        """Check if the section is executable."""
        return "x" in self.permissions

    @property
    def is_writable(self) -> bool:
        """Check if the section is writable."""
        return "w" in self.permissions

    @property
    def is_readable(self) -> bool:
        """Check if the section is readable."""
        return "r" in self.permissions

    @property
    def end_address(self) -> Address:
        """Get the end address of the section."""
        return Address(
            value=self.address.value + self.size,
            is_virtual=self.address.is_virtual,
            is_relative=self.address.is_relative,
            base=self.address.base,
        )

    def contains_address(self, address: Address) -> bool:
        """Check if the section contains the given address."""
        if address.is_virtual != self.address.is_virtual:
            return False

        if (
            address.base != self.address.base
            and address.base is not None
            and self.address.base is not None
        ):
            return False

        return self.address.value <= address.value < self.address.value + self.size


@dataclass
class Symbol:
    """Represents a symbol in a binary."""

    name: str
    address: Address
    type: str  # "function", "object", "section", etc.
    size: Optional[int] = None
    binding: Optional[str] = None  # "local", "global", "weak", etc.

    @property
    def is_function(self) -> bool:
        """Check if the symbol is a function."""
        return self.type == "function"

    @property
    def is_object(self) -> bool:
        """Check if the symbol is an object."""
        return self.type == "object"


@dataclass
class Reference:
    """Represents a reference from one address to another."""

    from_address: Address
    to_address: Address
    type: str  # "call", "jump", "data", etc.
    instruction: Optional[Instruction] = None


@dataclass
class ExtendedBinary(Binary):
    """Extended binary model with additional functionality."""

    sections: Dict[str, Section] = field(default_factory=dict)
    symbols: Dict[str, Symbol] = field(default_factory=dict)
    references: List[Reference] = field(default_factory=list)
    strings: Dict[Address, str] = field(default_factory=dict)
    imports: Dict[str, Address] = field(default_factory=dict)
    exports: Dict[str, Address] = field(default_factory=dict)

    def get_section_by_address(self, address: Address) -> Optional[Section]:
        """Get the section containing the given address."""
        for section in self.sections.values():
            if section.contains_address(address):
                return section
        return None

    def get_function_by_name(self, name: str) -> Optional[Function]:
        """Get a function by name."""
        for func in self.functions:  # func is Function object, assuming list
            if func.name == name:
                return func
        return None

    def get_references_to(self, address: Address) -> List[Reference]:
        """Get all references to the given address."""
        return [ref for ref in self.references if ref.to_address.value == address.value]

    def get_references_from(self, address: Address) -> List[Reference]:
        """Get all references from the given address."""
        return [ref for ref in self.references if ref.from_address.value == address.value]

    def get_function_by_address(self, address: Address) -> Optional[Function]:
        """Get a function containing the given address."""
        # Note: functions is a List in Binary interface, but Dict in original local models.
        # Interface defines functions: List[Function]

        # First, try exact match (function start)
        for func in self.functions:
            if func.address and func.address.value == address.value:
                return func

        # Then, check if address is within any function
        for func in self.functions:
            # Check if address is within any basic block of the function
            for bb in func.basic_blocks:
                if bb.contains_address(address):
                    return func

        return None

    def serialize(self) -> Dict[str, Any]:
        """Serialize the binary to a dictionary."""
        result = asdict(self)
        # Handle special types that need custom serialization
        return result

    @classmethod
    def deserialize(cls, data: Dict[str, Any]) -> "ExtendedBinary":
        """Deserialize a binary from a dictionary."""
        binary_type = (
            BinaryType[data.pop("binary_type")]
            if isinstance(data.get("binary_type"), str)
            else data.get("binary_type", BinaryType.UNKNOWN)
        )

        # Reconstruct address objects
        entry_point_data = data.pop("entry_point")
        entry_point = Address(**entry_point_data) if entry_point_data else None

        # Create the basic binary
        binary = cls(
            path=data.pop("path", ""),
            binary_type=binary_type,
            arch=data.pop("arch", ""),
            bits=data.pop("bits", 64),
            entry_point=entry_point,
        )

        return binary


@dataclass
class CallGraph:
    """Represents a call graph of functions."""

    binary: Binary
    edges: List[Tuple[Address, Address]] = field(default_factory=list)
    _graph: Dict[Address, List[Address]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Initialize the graph from edges."""
        for src, dst in self.edges:
            if src not in self._graph:
                self._graph[src] = []
            self._graph[src].append(dst)

    def add_edge(self, caller: Address, callee: Address) -> None:
        """Add a call edge to the graph."""
        if caller not in self._graph:
            self._graph[caller] = []

        if callee not in self._graph[caller]:
            self._graph[caller].append(callee)
            self.edges.append((caller, callee))

    def get_callers(self, function_address: Address) -> List[Address]:
        """Get all callers of a function."""
        return [src for src, dst in self.edges if dst.value == function_address.value]

    def get_callees(self, function_address: Address) -> List[Address]:
        """Get all functions called by a function."""
        return self._graph.get(function_address, [])

    def get_function_name(self, address: Address) -> str:
        """Get the name of a function by address."""
        # functions is a List[Function]
        for func in self.binary.functions:
            if func.address and func.address.value == address.value:
                return func.name
        return f"func_{address.value:x}"

    def to_dot(self) -> str:
        """Convert the call graph to DOT format for visualization."""
        dot = ["digraph CallGraph {"]

        # Add nodes
        for addr in self._graph:
            name = self.get_function_name(addr)
            dot.append(f'  "{addr.value:x}" [label="{name}"];')

        # Add edges
        for src, dsts in self._graph.items():
            for dst in dsts:
                dot.append(f'  "{src.value:x}" -> "{dst.value:x}";')

        dot.append("}")
        return "\n".join(dot)


@dataclass
class ControlFlowGraph:
    """Represents a control flow graph of a function."""

    function: Function

    def get_entry_block(self) -> Optional[BasicBlock]:
        """Get the entry basic block of the function."""
        if not self.function.basic_blocks:
            return None

        # The entry block is typically the one at the function's address
        for bb in self.function.basic_blocks:
            if (
                bb.address
                and self.function.address
                and bb.address.value == self.function.address.value
            ):
                return bb

        # If we didn't find an exact match, return the first block
        return self.function.basic_blocks[0]

    def get_exit_blocks(self) -> List[BasicBlock]:
        """Get all exit basic blocks of the function."""
        return [bb for bb in self.function.basic_blocks if not bb.successors]

    def get_predecessors(self, block: BasicBlock) -> List[BasicBlock]:
        """Get all predecessors of a basic block."""
        return block.predecessors if block.predecessors else []

    def get_successors(self, block: BasicBlock) -> List[BasicBlock]:
        """Get all successors of a basic block."""
        return block.successors if block.successors else []

    def to_dot(self) -> str:
        """Convert the CFG to DOT format for visualization."""
        dot = [f'digraph "{self.function.name}" {{']

        # Add nodes
        for bb in self.function.basic_blocks:
            if not bb.address:
                continue
            # Prepare label with the address and first/last instruction
            first_inst = bb.instructions[0] if bb.instructions else None
            last_inst = bb.instructions[-1] if bb.instructions else None

            label = f"{bb.address}"
            if first_inst and last_inst and first_inst != last_inst:
                label += f"\n{first_inst.text}\n...\n{last_inst.text}"
            elif first_inst:
                label += f"\n{first_inst.text}"

            dot.append(f'  "bb_{bb.address.value:x}" [label="{label}"];')

        # Add edges
        for bb in self.function.basic_blocks:
            if not bb.address:
                continue
            if bb.successors:
                for succ in bb.successors:
                    if hasattr(succ, "address") and succ.address:
                        dot.append(f'  "bb_{bb.address.value:x}" -> "bb_{succ.address.value:x}";')

        dot.append("}")
        return "\n".join(dot)

    def get_all_paths(
        self, start: Optional[BasicBlock] = None, end: Optional[BasicBlock] = None
    ) -> List[List[BasicBlock]]:
        """Get all paths from start to end in the CFG.

        Args:
            start: Starting basic block (defaults to entry block if None)
            end: Ending basic block (defaults to any exit block if None)

        Returns:
            List of paths, where each path is a list of basic blocks
        """
        if start is None:
            start = self.get_entry_block()
            if start is None:
                return []

        all_paths = []

        def dfs(current: BasicBlock, path: List[BasicBlock], visited: Set[int]) -> None:
            # Add current block to path
            path.append(current)
            if not current.address:
                return

            # If we reached the end block, add the path to results
            if end is not None and end.address and current.address.value == end.address.value:
                all_paths.append(path.copy())
            # If end is None and we reached an exit block, add the path
            elif end is None and (not current.successors):
                all_paths.append(path.copy())
            else:
                # Continue DFS to successors
                if current.successors:
                    for succ in current.successors:
                        if not hasattr(succ, "address") or not succ.address:
                            continue
                        # Avoid cycles
                        if succ.address.value not in visited:
                            visited.add(succ.address.value)
                            dfs(succ, path, visited)
                            visited.remove(succ.address.value)

            # Backtrack
            path.pop()

        if start.address:
            dfs(start, [], {start.address.value})
        return all_paths


@dataclass
class AnalysisResult:
    """Represents the result of an analysis."""

    binary: Binary
    analysis_type: str
    timestamp: float
    results: Dict[str, Any]

    def serialize(self) -> Dict[str, Any]:
        """Serialize the analysis result to a dictionary."""
        return {
            "binary_path": self.binary.path,
            "analysis_type": self.analysis_type,
            "timestamp": self.timestamp,
            "results": self.results,
        }

    @classmethod
    def deserialize(cls, data: Dict[str, Any], binary: Binary) -> "AnalysisResult":
        """Deserialize an analysis result from a dictionary."""
        return cls(
            binary=binary,
            analysis_type=data["analysis_type"],
            timestamp=data["timestamp"],
            results=data["results"],
        )


@dataclass
class Project:
    """Represents a reverse engineering project."""

    name: str
    binaries: List[Binary] = field(default_factory=list)
    analyses: List[AnalysisResult] = field(default_factory=list)
    notes: Dict[str, str] = field(default_factory=dict)

    def add_binary(self, binary: Binary) -> None:
        """Add a binary to the project."""
        self.binaries.append(binary)

    def get_binary_by_path(self, path: str) -> Optional[Binary]:
        """Get a binary by its path."""
        for binary in self.binaries:
            if binary.path == path:
                return binary
        return None

    def add_analysis(self, analysis: AnalysisResult) -> None:
        """Add an analysis result to the project."""
        self.analyses.append(analysis)

    def get_analyses_for_binary(self, binary: Binary) -> List[AnalysisResult]:
        """Get all analyses for a binary."""
        return [a for a in self.analyses if a.binary.path == binary.path]

    def add_note(self, key: str, content: str) -> None:
        """Add a note to the project."""
        self.notes[key] = content

    def serialize(self) -> Dict[str, Any]:
        """Serialize the project to a dictionary."""
        return {
            "name": self.name,
            "binaries": [
                binary.serialize() for binary in self.binaries if hasattr(binary, "serialize")
            ],
            "analyses": [analysis.serialize() for analysis in self.analyses],
            "notes": self.notes,
        }

    @classmethod
    def deserialize(cls, data: Dict[str, Any]) -> "Project":
        """Deserialize a project from a dictionary."""
        project = cls(name=data["name"])

        project.notes = data.get("notes", {})
        return project


# Utility functions for working with the core models


def calculate_function_hash(function: Function) -> str:
    """Calculate a hash for a function based on its instructions."""
    hasher = hashlib.sha256()

    # Add mnemonics to the hash
    if function.basic_blocks:
        for bb in function.basic_blocks:
            for inst in bb.instructions:
                hasher.update(inst.mnemonic.encode("utf-8"))
    else:
        # Fallback if no basic blocks (flat instruction list)
        for inst in function.instructions:
            hasher.update(inst.mnemonic.encode("utf-8"))

    return hasher.hexdigest()


def find_sequence(haystack: List[Instruction], needle: List[str]) -> List[int]:
    """Find a sequence of instruction mnemonics in a list of instructions."""
    if not needle or len(needle) > len(haystack):
        return []

    matches = []
    for i in range(len(haystack) - len(needle) + 1):
        if all(haystack[i + j].mnemonic == needle[j] for j in range(len(needle))):
            matches.append(i)

    return matches


def get_function_complexity(function: Function) -> Dict[str, Any]:
    """Calculate complexity metrics for a function."""
    # Count basic blocks and instructions
    num_blocks = len(function.basic_blocks)
    num_instructions = sum(len(bb.instructions) for bb in function.basic_blocks)

    # Count edges in the CFG
    num_edges = 0
    for bb in function.basic_blocks:
        if bb.successors:
            num_edges += len(bb.successors)

    # Calculate cyclomatic complexity: E - N + 2P
    # where E is edges, N is nodes, P is connected components (always 1 for a function)
    cyclomatic_complexity = num_edges - num_blocks + 2

    return {
        "num_blocks": num_blocks,
        "num_instructions": num_instructions,
        "num_edges": num_edges,
        "cyclomatic_complexity": cyclomatic_complexity,
    }
