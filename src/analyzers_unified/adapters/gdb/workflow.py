"""Workflow stages for GDB adapter."""

import logging
import os
import tempfile
import time
from typing import Any, Dict, List, Optional, Set, Type

from ...adapters import AdapterRegistry
from ...analysis.workflow import WorkflowResult, WorkflowStage, WorkflowStageStatus
from ...core.interfaces import Address, AnalysisType, Binary
from .adapter import GdbAdapter


logger = logging.getLogger(__name__)


class GdbAttachProcessStage(WorkflowStage):
    """Stage for attaching to a running process using GDB."""

    def __init__(
        self,
        name: str = "gdb_attach_process",
        description: str = "Attach to a running process using GDB",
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
            context: Workflow context with 'pid' key containing the process ID

        Returns:
            Result of the stage
        """
        self.status = WorkflowStageStatus.RUNNING
        start_time = time.time()

        try:
            # Get process ID from context
            pid = context.get("pid")
            if not pid:
                self.status = WorkflowStageStatus.FAILED
                return WorkflowResult(
                    success=False,
                    error="No process ID provided in context. Use context['pid'] = <process_id>",
                    elapsed_time=time.time() - start_time,
                )

            # Create GDB adapter
            adapter = AdapterRegistry.create("gdb", debug=context.get("debug", False))
            if not adapter:
                self.status = WorkflowStageStatus.FAILED
                return WorkflowResult(
                    success=False,
                    error="Failed to create GDB adapter",
                    elapsed_time=time.time() - start_time,
                )

            # Attach to process
            success = adapter.attach(pid)
            if not success:
                self.status = WorkflowStageStatus.FAILED
                return WorkflowResult(
                    success=False,
                    error=f"Failed to attach to process {pid}",
                    elapsed_time=time.time() - start_time,
                )

            # Get register values and other process information
            registers = adapter.get_registers()

            # Store adapter in context for other stages
            context["gdb_adapter"] = adapter

            # Create result
            result = WorkflowResult(
                success=True,
                data={"pid": pid, "registers": registers, "status": "attached"},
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


class GdbStartBinaryStage(WorkflowStage):
    """Stage for starting a binary under GDB."""

    def __init__(
        self, name: str = "gdb_start_binary", description: str = "Start a binary under GDB debugger"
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
            context: Workflow context with optional 'args' key containing command line arguments

        Returns:
            Result of the stage
        """
        self.status = WorkflowStageStatus.RUNNING
        start_time = time.time()

        try:
            # Get command line arguments from context
            args = context.get("args", [])

            # Create GDB adapter
            adapter = AdapterRegistry.create("gdb", debug=context.get("debug", False))
            if not adapter:
                self.status = WorkflowStageStatus.FAILED
                return WorkflowResult(
                    success=False,
                    error="Failed to create GDB adapter",
                    elapsed_time=time.time() - start_time,
                )

            # Start binary
            pid = adapter.start(binary.path, args)
            if not pid:
                self.status = WorkflowStageStatus.FAILED
                return WorkflowResult(
                    success=False,
                    error=f"Failed to start binary {binary.path}",
                    elapsed_time=time.time() - start_time,
                )

            # Get register values
            registers = adapter.get_registers()

            # Set breakpoint at main (if available)
            main_bp_id = None
            try:
                output = adapter.run_command("info address main")
                if "at address" in output:
                    main_addr = int(re.search(r"0x[0-9a-fA-F]+", output).group(0), 16)
                    main_bp_id = adapter.wrapper.set_breakpoint(main_addr)
            except Exception as e:
                logger.warning(f"Failed to set breakpoint at main: {e}")

            # Store adapter in context for other stages
            context["gdb_adapter"] = adapter
            context["pid"] = pid

            # Create result
            result = WorkflowResult(
                success=True,
                data={
                    "pid": pid,
                    "registers": registers,
                    "main_breakpoint_id": main_bp_id,
                    "status": "stopped_at_entry",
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


class GdbDynamicAnalysisStage(WorkflowStage):
    """Stage for performing dynamic analysis with GDB."""

    def __init__(
        self,
        name: str = "gdb_dynamic_analysis",
        description: str = "Perform dynamic analysis using GDB",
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
            context: Workflow context with existing 'gdb_adapter' key

        Returns:
            Result of the stage
        """
        self.status = WorkflowStageStatus.RUNNING
        start_time = time.time()

        try:
            # Get GDB adapter from context
            adapter = context.get("gdb_adapter")
            if not adapter:
                # Create a new one if not available
                adapter = AdapterRegistry.create("gdb", debug=context.get("debug", False))
                if not adapter:
                    self.status = WorkflowStageStatus.FAILED
                    return WorkflowResult(
                        success=False,
                        error="Failed to create GDB adapter",
                        elapsed_time=time.time() - start_time,
                    )

                # Load binary if not already loaded
                adapter.open_binary(binary.path)

            # Run analysis
            analysis_result = adapter.analyze(binary, AnalysisType.DYNAMIC)

            # Get memory map and additional information
            try:
                memory_map = adapter.wrapper.get_memory_regions()
            except Exception as e:
                logger.warning(f"Failed to get memory map: {e}")
                memory_map = []

            # Get disassembly around entry point
            try:
                entry_disasm = adapter.get_disassembly(binary.entry_point, 15)
                entry_instructions = [
                    {
                        "address": f"0x{instr.address.value:x}",
                        "mnemonic": instr.mnemonic,
                        "operands": instr.operands,
                    }
                    for instr in entry_disasm
                ]
            except Exception as e:
                logger.warning(f"Failed to get entry point disassembly: {e}")
                entry_instructions = []

            # Get backtrace (if running)
            try:
                if adapter.running:
                    backtrace = adapter.get_backtrace()
                else:
                    backtrace = []
            except Exception as e:
                logger.warning(f"Failed to get backtrace: {e}")
                backtrace = []

            # Store results in the context
            context["memory_map"] = memory_map
            context["entry_instructions"] = entry_instructions
            context["backtrace"] = backtrace

            # Create result
            result_data = {
                "binary_path": binary.path,
                "arch": binary.arch,
                "bits": binary.bits,
                "memory_regions": memory_map,
                "entry_instructions": entry_instructions,
                "registers": adapter.get_registers(),
                "backtrace": backtrace,
                "status": "success",
            }

            # Add memory mapping info
            if "memory_regions" in analysis_result:
                result_data["memory_regions"] = analysis_result["memory_regions"]

            # Add symbols if available
            if "symbols" in analysis_result:
                # Limit to top 50 symbols to avoid excessive data
                symbols = dict(list(analysis_result["symbols"].items())[:50])
                result_data["symbols"] = symbols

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
