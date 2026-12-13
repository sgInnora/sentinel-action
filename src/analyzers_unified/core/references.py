"""
Reference types and manager for the unified reverse engineering platform.

This module provides:
- Reference type enumerations
- Specific reference subclasses (CallReference, JumpReference, etc.)
- ReferenceManager for managing binary references
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from .interfaces import Address
from .models_extended import Reference as BasicReference


class ReferenceType(Enum):
    """Types of references between addresses in a binary."""

    CALL = "call"  # Function call reference
    JUMP = "jump"  # Unconditional jump reference
    COND_JUMP = "cond_jump"  # Conditional jump reference
    DATA = "data"  # Data reference
    STRING = "string"  # String reference
    IMPORT = "import"  # Import table reference
    EXPORT = "export"  # Export table reference
    MEMORY = "memory"  # Memory access reference
    BRANCH = "branch"  # Branch reference


@dataclass
class CallReference(BasicReference):
    """Represents a function call reference."""

    target_function: Optional[str] = None
    is_direct: bool = True
    stack_adjust: int = 0


@dataclass
class JumpReference(BasicReference):
    """Represents a jump reference."""

    is_conditional: bool = False
    target_label: Optional[str] = None


@dataclass
class DataReference(BasicReference):
    """Represents a data reference."""

    access_type: str = "read"  # read, write, read_write
    value_size: int = 4
    is_constant: bool = False


@dataclass
class StringReference(BasicReference):
    """Represents a string reference."""

    string_value: str = ""
    encoding: str = "utf-8"
    length: int = 0


@dataclass
class ImportReference(BasicReference):
    """Represents an import table reference."""

    library_name: str = ""
    function_name: str = ""
    ordinal: Optional[int] = None


@dataclass
class ExportReference(BasicReference):
    """Represents an export table reference."""

    function_name: str = ""
    ordinal: int = 0


# Export BasicReference as Reference for backward compatibility
Reference = BasicReference


@dataclass
class ReferenceManager:
    """Manager for binary references with various query capabilities."""

    references: List[BasicReference] = field(default_factory=list)
    _index: Dict[str, List[BasicReference]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Build the index for quick lookups."""
        self._build_index()

    def _build_index(self) -> None:
        """Build index for quick reference lookups."""
        self._index = {
            "call": [],
            "jump": [],
            "data": [],
            "string": [],
            "import": [],
            "export": [],
        }
        for ref in self.references:
            ref_type = ref.type
            if ref_type in self._index:
                self._index[ref_type].append(ref)

    def add_reference(self, reference: BasicReference) -> None:
        """Add a reference to the manager."""
        self.references.append(reference)
        ref_type = reference.type
        if ref_type in self._index:
            self._index[ref_type].append(reference)

    def get_by_type(self, ref_type: str) -> List[BasicReference]:
        """Get references by type."""
        return self._index.get(ref_type, [])

    def get_by_from_address(self, address: Address) -> List[BasicReference]:
        """Get references starting from a specific address."""
        return [ref for ref in self.references if ref.from_address.value == address.value]

    def get_by_to_address(self, address: Address) -> List[BasicReference]:
        """Get references pointing to a specific address."""
        return [ref for ref in self.references if ref.to_address.value == address.value]

    def get_calls(self) -> List[CallReference]:
        """Get all call references."""
        return [r for r in self.references if r.type == ReferenceType.CALL.value]

    def get_jumps(self) -> List[JumpReference]:
        """Get all jump references."""
        return [r for r in self.references if r.type == ReferenceType.JUMP.value]

    def get_data_refs(self) -> List[DataReference]:
        """Get all data references."""
        return [r for r in self.references if r.type == ReferenceType.DATA.value]

    def get_strings(self) -> List[StringReference]:
        """Get all string references."""
        return [r for r in self.references if r.type == ReferenceType.STRING.value]

    def get_imports(self) -> List[ImportReference]:
        """Get all import references."""
        return [r for r in self.references if r.type == ReferenceType.IMPORT.value]

    def get_exports(self) -> List[ExportReference]:
        """Get all export references."""
        return [r for r in self.references if r.type == ReferenceType.EXPORT.value]

    def remove_reference(self, reference: BasicReference) -> None:
        """Remove a reference from the manager."""
        if reference in self.references:
            self.references.remove(reference)
            self._build_index()

    def clear(self) -> None:
        """Clear all references."""
        self.references.clear()
        self._index.clear()

    def size(self) -> int:
        """Get the total number of references."""
        return len(self.references)

    def to_dict(self) -> Dict[str, Any]:
        """Convert references to dictionary format."""
        return {
            "total": len(self.references),
            "by_type": {k: len(v) for k, v in self._index.items()},
            "references": [
                {
                    "from": ref.from_address.value,
                    "to": ref.to_address.value,
                    "type": ref.type,
                }
                for ref in self.references
            ],
        }
