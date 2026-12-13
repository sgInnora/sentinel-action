"""Workflow stages for Radare2 adapter."""

import logging
import time
from typing import Any, Dict, List, Optional, Set, Type

from ...adapters import AdapterRegistry
from ...analysis.workflow import WorkflowResult, WorkflowStage, WorkflowStageStatus
from ...core.interfaces import Address, AnalysisType, Binary
from .adapter import Radare2Adapter


logger = logging.getLogger(__name__)


class Radare2ReferencesStage(WorkflowStage):
    """Stage for analyzing references using Radare2."""

    def __init__(
        self,
        name: str = "radare2_references",
        description: str = "Analyze references using Radare2",
    ):
        """Initialize the stage.

        Args:
            name: Name of the stage
            description: Description of the stage
        """
        super().__init__(name, description)

    def execute(self, binary: Binary, context: Dict[str, Any]) -> WorkflowResult:
        """Execute the stage.

        Args:
            binary: Binary to analyze
            context: Workflow context

        Returns:
            Result of the stage
        """
        self.status = WorkflowStageStatus.RUNNING
        start_time = time.time()

        try:
            # Create Radare2 adapter
            adapter = AdapterRegistry.create("radare2", debug=context.get("debug", False))
            if not adapter:
                self.status = WorkflowStageStatus.FAILED
                return WorkflowResult(
                    success=False,
                    error="Failed to create Radare2 adapter",
                    elapsed_time=time.time() - start_time,
                )

            # Get functions if not already loaded
            if not binary.functions:
                binary.functions = adapter.get_functions(binary)

            # Collect cross-references
            xrefs = {}
            total_xrefs = 0

            # Select a subset of functions to analyze (limit to 20 to avoid performance issues)
            target_functions = []
            for addr, func in binary.functions.items():
                if func.is_imported:
                    continue

                target_functions.append(func)
                if len(target_functions) >= 20:
                    break

            # Analyze cross-references for the selected functions
            for func in target_functions:
                func_xrefs = {}

                # Get basic blocks if not already loaded
                if not func.basic_blocks:
                    try:
                        func.basic_blocks = adapter.get_basic_blocks(func)
                    except Exception as e:
                        logger.warning(f"Failed to get basic blocks for function {func.name}: {e}")
                        continue

                # Look for interesting references in instructions
                for bb in func.basic_blocks:
                    for instr in bb.instructions:
                        if instr.is_call:
                            # Add call reference
                            target = (
                                f"0x{int(instr.operands.split()[0], 16):x}"
                                if instr.operands.startswith("0x")
                                else instr.operands
                            )
                            func_xrefs.setdefault("calls", []).append(
                                {"source": f"0x{instr.address.value:x}", "target": target}
                            )
                        elif instr.is_jump and "0x" in instr.operands:
                            # Add jump reference
                            target = (
                                f"0x{int(instr.operands.split()[0], 16):x}"
                                if instr.operands.startswith("0x")
                                else instr.operands
                            )
                            func_xrefs.setdefault("jumps", []).append(
                                {
                                    "source": f"0x{instr.address.value:x}",
                                    "target": target,
                                    "conditional": instr.is_conditional,
                                }
                            )

                if func_xrefs:
                    xrefs[func.name] = func_xrefs
                    total_xrefs += sum(len(refs) for refs in func_xrefs.values())

            # Create result
            result = WorkflowResult(
                success=True,
                data={
                    "function_count": len(target_functions),
                    "total_xrefs": total_xrefs,
                    "xrefs": xrefs,
                },
                elapsed_time=time.time() - start_time,
            )

            self.result = result
            self.status = WorkflowStageStatus.COMPLETED
            return result

        except Exception as e:
            self.status = WorkflowStageStatus.FAILED
            result = WorkflowResult(
                success=False, error=str(e), elapsed_time=time.time() - start_time
            )
            self.result = result
            return result


class Radare2BinaryAnalysisStage(WorkflowStage):
    """Stage for analyzing binary-specific features using Radare2."""

    def __init__(
        self,
        name: str = "radare2_binary_analysis",
        description: str = "Analyze binary-specific features using Radare2",
    ):
        """Initialize the stage.

        Args:
            name: Name of the stage
            description: Description of the stage
        """
        super().__init__(name, description)

    def execute(self, binary: Binary, context: Dict[str, Any]) -> WorkflowResult:
        """Execute the stage.

        Args:
            binary: Binary to analyze
            context: Workflow context

        Returns:
            Result of the stage
        """
        self.status = WorkflowStageStatus.RUNNING
        start_time = time.time()

        try:
            # Create Radare2 adapter
            adapter = AdapterRegistry.create("radare2", debug=context.get("debug", False))
            if not adapter:
                self.status = WorkflowStageStatus.FAILED
                return WorkflowResult(
                    success=False,
                    error="Failed to create Radare2 adapter",
                    elapsed_time=time.time() - start_time,
                )

            # Run static analysis
            analysis_result = adapter.analyze(binary, AnalysisType.STATIC)

            # Extract key information
            result_data = {
                "analysis_type": "STATIC",
                "function_count": len(binary.functions) if binary.functions else 0,
                "section_count": len(binary.sections) if hasattr(binary, "sections") else 0,
                "string_count": len(binary.strings) if hasattr(binary, "strings") else 0,
                "import_count": len(binary.imports) if hasattr(binary, "imports") else 0,
                "export_count": len(binary.exports) if hasattr(binary, "exports") else 0,
            }

            # Create result
            result = WorkflowResult(
                success=True, data=result_data, elapsed_time=time.time() - start_time
            )

            self.result = result
            self.status = WorkflowStageStatus.COMPLETED
            return result

        except Exception as e:
            self.status = WorkflowStageStatus.FAILED
            result = WorkflowResult(
                success=False, error=str(e), elapsed_time=time.time() - start_time
            )
            self.result = result
            return result
