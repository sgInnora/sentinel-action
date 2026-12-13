"""
Unified Intermediate Representation (UIR)
=========================================

The central data structure that allows Ghidra, Angr, GDB, and AFL++
to exchange data without direct coupling.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Set

# Import base types from our unified core
from src.analyzers_unified.core.interfaces import Address, Function
from src.analyzers_unified.core.models_extended import AnalysisResult, CallGraph, ExtendedBinary


@dataclass
class CrashInput:
    """Represents a crash found by fuzzing (AFL++) or DAST."""

    input_data: bytes
    timestamp: datetime
    tool_origin: str
    crash_type: str  # e.g., "SIGSEGV", "Buffer Overflow"
    stack_trace: Optional[str] = None
    reproducible: bool = False


@dataclass
class SymbolicConstraint:
    """Represents a path constraint found by Angr."""

    address: Address
    condition: str  # String representation of the constraint
    variables: List[str]
    is_satisfiable: bool = True


@dataclass
class VulnerabilityCandidate:
    """Represents a potential vulnerability to be verified."""

    id: str
    type: str  # e.g., "CWE-121"
    address: Address
    function_name: str
    confidence: float  # 0.0 - 1.0
    evidence: str
    status: str = "open"  # open, verified, false_positive


@dataclass
class UIR:
    """
    The Unified Intermediate Representation.
    Acts as the 'Blackboard' for all analysis tools.
    """

    # --- 1. Static Context (Ghidra/Radare2) ---
    binary: ExtendedBinary
    call_graph: Optional[CallGraph] = None
    functions_map: Dict[int, Function] = field(default_factory=dict)

    # --- 2. Dynamic Context (AFL++/GDB) ---
    crashes: List[CrashInput] = field(default_factory=list)
    execution_traces: List[Dict[str, Any]] = field(default_factory=list)
    covered_blocks: Set[int] = field(default_factory=set)

    # --- 3. Symbolic Context (Angr) ---
    constraints: List[SymbolicConstraint] = field(default_factory=list)
    generated_payloads: List[bytes] = field(default_factory=list)

    # --- 4. Knowledge / Intelligence ---
    vulnerabilities: List[VulnerabilityCandidate] = field(default_factory=list)
    analysis_history: List[AnalysisResult] = field(default_factory=list)

    def update_from_static(self, result: AnalysisResult) -> None:
        """Update UIR with static analysis results."""
        self.analysis_history.append(result)
        # Logic to merge functions, strings, etc. from result
        pass

    def add_crash(self, crash: CrashInput) -> None:
        """Register a new crash."""
        self.crashes.append(crash)

    def add_vulnerability(self, vuln: VulnerabilityCandidate) -> None:
        """Register a new potential vulnerability."""
        self.vulnerabilities.append(vuln)

    def get_function_at(self, address: int) -> Optional[Function]:
        """Helper to find function by address integer."""
        return self.functions_map.get(address)
