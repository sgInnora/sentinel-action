"""
Data Converters for UIR
=======================

Bridges that translate tool-specific output formats into the Unified Intermediate Representation.
"""

from abc import ABC, abstractmethod
from typing import Any, Dict

from src.analyzers_unified.core.interfaces import Binary
from src.analyzers_unified.core.models_extended import AnalysisResult, ExtendedBinary
from src.analyzers_unified.workflow.uir import UIR


class DataConverter(ABC):
    """Abstract base class for all data converters."""

    @abstractmethod
    def to_uir(self, raw_data: Any, current_uir: UIR) -> UIR:
        """Convert tool output to UIR updates."""
        pass


class GhidraConverter(DataConverter):
    """Converts Ghidra analysis results to UIR."""

    def to_uir(self, raw_data: Dict[str, Any], current_uir: UIR) -> UIR:
        """
        Expects raw_data to be the dictionary returned by GhidraAdapter.analyze().
        """
        # Example logic: Merge Ghidra functions into UIR
        if "functions" in raw_data:
            # Assuming raw_data["functions"] is a list of Function objects or dicts
            # In a real impl, we would parse and validate deeply.
            pass

        # Update metadata
        if "metadata" in raw_data:
            current_uir.binary.metadata.update(raw_data["metadata"])

        return current_uir


class AngrConverter(DataConverter):
    """Converts Angr analysis results to UIR."""

    def to_uir(self, raw_data: Any, current_uir: UIR) -> UIR:
        # Placeholder for Angr conversion logic
        return current_uir


class AFLConverter(DataConverter):
    """Converts AFL++ crash data to UIR."""

    def to_uir(self, raw_data: Any, current_uir: UIR) -> UIR:
        # Placeholder for AFL conversion logic
        return current_uir
