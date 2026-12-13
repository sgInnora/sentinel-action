"""GDB adapter implementation for the unified reverse engineering platform.

This module implements the DynamicAnalyzer interface using GDB as the backend,
providing dynamic analysis capabilities for the platform.
"""

import logging
import os
import re
import subprocess
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

from src.analyzers_unified.core.interfaces import (
    Address,
    AnalysisType,
    Binary,
    BinaryType,
    DynamicAnalyzer,
    Instruction,
)
from src.analyzers_unified.core.models import Reference

from .utils import check_gdb_installed, normalize_breakpoint_spec
from .wrapper import GdbCommandError, GdbWrapper, GdbWrapperError


logger = logging.getLogger(__name__)


class GdbError(Exception):
    """Exception raised for errors in the GDB adapter."""

    pass


class GdbAdapter(DynamicAnalyzer):
    """GDB-based implementation of the DynamicAnalyzer interface."""

    @staticmethod
    def is_available() -> bool:
        """Check if GDB is available.

        Returns:
            True if GDB is available, False otherwise
        """
        return check_gdb_installed()

    def __init__(
        self,
        gdb_path: Optional[str] = None,
        with_cache: bool = True,
        cache_size: int = 128,
        debug: bool = False,
    ) -> None:
        """Initialize the GDB adapter.

        Args:
            gdb_path: Path to GDB executable (if None, search in PATH)
            with_cache: Whether to enable command caching
            cache_size: Size of the command cache
            debug: Whether to enable debug logging

        Raises:
            GdbError: If GDB dependencies are not met
        """
        if not check_gdb_installed():
            raise GdbError("GDB not found. Please install GDB first.")

        # Initialize wrapper
        self.wrapper = GdbWrapper(
            gdb_path=gdb_path, with_cache=with_cache, cache_size=cache_size, debug=debug
        )

        # Initialize state
        self.binary = None
        self.arch = None
        self.bits = None
        self.entry_point = None
        self.pid = None
        self.running = False
        self.breakpoints = {}  # Map breakpoint IDs to Address objects

        logger.info(f"GdbAdapter initialized with GDB version: {self.wrapper.version}")

    def __del__(self) -> None:
        """Cleanup resources on destruction."""
        if hasattr(self, "wrapper"):
            self.wrapper.close()

    def _address_to_gdb(self, address: Address) -> str:
        """Convert an Address object to GDB address format.

        Args:
            address: Address object

        Returns:
            GDB address format (e.g., *0x1234)
        """
        return f"*0x{address.value:x}"

    def _parse_instruction(self, insn_info: Dict[str, Any]) -> Instruction:
        """Convert GDB disassembly info to Instruction object.

        Args:
            insn_info: Instruction info from GDB disassembler

        Returns:
            Instruction object
        """
        address = Address(value=insn_info["address"])
        mnemonic = insn_info["mnemonic"]
        operands = insn_info["operands"]

        # Try to determine instruction bytes by reading memory
        try:
            # Estimate instruction size (architecture dependent)
            # For x86, most instructions are 1-15 bytes
            estimated_size = 8  # Conservative estimate
            raw_bytes = self.wrapper.get_memory(address.value, estimated_size)
        except Exception:
            raw_bytes = b""

        # Determine instruction groups
        groups = []
        if mnemonic.startswith("call"):
            groups.append("call")
        elif mnemonic.startswith("j") and not mnemonic == "jmp":
            groups.append("jump")
            groups.append("conditional")
        elif mnemonic == "jmp":
            groups.append("jump")
        elif mnemonic.startswith("ret"):
            groups.append("ret")

        return Instruction(
            address=address,
            bytes=raw_bytes,
            mnemonic=mnemonic,
            operands=operands,
            groups=groups,
        )

    def open_binary(self, path: str) -> Binary:
        """Open a binary file for analysis.

        Args:
            path: Path to the binary file

        Returns:
            Binary object

        Raises:
            GdbError: If opening the binary fails
        """
        if not os.path.exists(path):
            raise GdbError(f"Binary file not found: {path}")

        try:
            # Load binary in GDB
            self.wrapper.load_binary(path)

            # Get binary info
            file_info = self.wrapper.run_cmd("info file")

            # Extract architecture
            arch_match = re.search(r"file type ([^-]+)-([^-]+)", file_info)
            if arch_match:
                arch = arch_match.group(1)
                target = arch_match.group(2)
            else:
                # Fallback
                arch = "unknown"
                target = "unknown"

            # Initialize bits with a default value
            bits = 64

            # Map architecture to consistent values
            if arch in ("elf", "elf64", "pei-i386"):
                # Extract architecture from additional info
                if "x86-64" in file_info:
                    arch = "x86_64"
                    bits = 64
                elif "80386" in file_info:
                    arch = "x86"
                    bits = 32
                elif "ARM" in file_info:
                    arch = "arm"
                    bits = 32
                elif "AArch64" in file_info:
                    arch = "aarch64"
                    bits = 64
                else:
                    # Default
                    arch = "unknown"
                    bits = 64

            # Get entry point
            entry_match = re.search(r"Entry point: (0x[0-9a-fA-F]+)", file_info)
            if entry_match:
                entry_point = Address(value=int(entry_match.group(1), 16))
            else:
                # Fallback - try to find _start
                try:
                    start_info = self.wrapper.run_cmd("info address _start")
                    start_match = re.search(r"(0x[0-9a-fA-F]+)", start_info)
                    if start_match:
                        entry_point = Address(value=int(start_match.group(1), 16))
                    else:
                        entry_point = Address(value=0)
                except Exception:
                    entry_point = Address(value=0)

            # Determine binary type
            if "ELF" in file_info:
                binary_type = BinaryType.ELF
            elif "PE" in file_info or "pei-i386" in file_info:
                binary_type = BinaryType.PE
            elif "Mach-O" in file_info:
                binary_type = BinaryType.MACHO
            else:
                binary_type = BinaryType.UNKNOWN

            # Create Binary object
            binary = Binary(
                path=path,
                binary_type=binary_type,
                arch=arch,
                bits=bits,
                entry_point=entry_point,
            )

            # Store binary info
            self.binary = binary
            self.arch = arch
            self.bits = bits
            self.entry_point = entry_point

            return binary

        except (GdbWrapperError, GdbCommandError) as e:
            raise GdbError(f"Failed to open binary: {e}")

    def get_functions(self, binary: Binary) -> Dict[Address, Any]:
        """Get all functions in the binary.

        Note: This is a partial implementation for the DynamicAnalyzer interface.
        Dynamic analysis tools typically don't provide complete function info.

        Args:
            binary: Binary object

        Returns:
            Dictionary mapping addresses to function objects

        Raises:
            GdbError: If getting functions fails
        """
        if not self.wrapper.is_running():
            raise GdbError("GDB not running")

        try:
            # Get symbols
            function_symbols = self.wrapper.get_file_symbols()

            functions = {}
            for name, addr in function_symbols.items():
                # Create minimal function objects with just name and address
                addr_obj = Address(value=addr)
                functions[addr_obj] = {"name": name, "address": addr_obj}

            return functions

        except (GdbWrapperError, GdbCommandError) as e:
            raise GdbError(f"Failed to get functions: {e}")

    def get_basic_blocks(self, function: Any) -> List[Any]:
        """Get all basic blocks in a function.

        Note: This is a placeholder implementation for the interface.
        GDB doesn't provide direct basic block analysis.

        Args:
            function: Function object

        Returns:
            List of basic blocks (empty list for GDB)

        Raises:
            GdbError: If getting basic blocks fails
        """
        # GDB doesn't provide basic block info directly
        # For a dynamic analyzer, we'd typically return an empty list
        return []

    def get_instructions(self, basic_block: Any) -> List[Instruction]:
        """Get all instructions in a basic block.

        Note: This is a placeholder implementation for the interface.
        GDB doesn't work with basic blocks directly.

        Args:
            basic_block: Basic block object

        Returns:
            List of instructions (empty for GDB)

        Raises:
            GdbError: If getting instructions fails
        """
        # GDB doesn't work with basic blocks directly
        return []

    def get_decompiled_function(self, function: Any) -> str:
        """Get decompiled code for a function.

        Note: GDB doesn't provide decompilation.

        Args:
            function: Function object

        Returns:
            Empty string (GDB doesn't decompile)

        Raises:
            GdbError: If decompiling fails
        """
        # GDB doesn't provide decompilation
        return ""

    def analyze(self, binary: Binary, analysis_type: AnalysisType) -> Any:
        """Perform analysis on the binary.

        For GDB, this sets up the debugging environment.

        Args:
            binary: Binary object
            analysis_type: Type of analysis

        Returns:
            Analysis results

        Raises:
            GdbError: If analysis fails
        """
        if analysis_type != AnalysisType.DYNAMIC:
            raise GdbError(f"GDB adapter only supports dynamic analysis, not {analysis_type}")

        try:
            # Ensure binary is loaded
            if not self.wrapper.is_running():
                self.wrapper.load_binary(binary.path)

            # Collect basic information
            result = {
                "binary_path": binary.path,
                "arch": binary.arch,
                "bits": binary.bits,
                "entry_point": binary.entry_point.value,
            }

            # Get memory mappings
            try:
                memory_regions = self.wrapper.get_memory_regions()
                result["memory_regions"] = memory_regions
            except Exception as e:
                logger.warning(f"Failed to get memory regions: {e}")

            # Get file symbols
            try:
                symbols = self.wrapper.get_file_symbols()
                result["symbols"] = symbols
            except Exception as e:
                logger.warning(f"Failed to get symbols: {e}")

            return result

        except (GdbWrapperError, GdbCommandError) as e:
            raise GdbError(f"Analysis failed: {e}")

    def attach(self, pid: int) -> bool:
        """Attach to a running process.

        Args:
            pid: Process ID

        Returns:
            True if attached successfully, False otherwise

        Raises:
            GdbError: If attaching fails
        """
        try:
            # Try to attach to process
            success = self.wrapper.attach_process(pid)

            if success:
                self.pid = pid
                self.running = True

            return success

        except (GdbWrapperError, GdbCommandError) as e:
            raise GdbError(f"Failed to attach to process {pid}: {e}")

    def start(self, binary_path: str, args: List[str] = None) -> int:
        """Start a binary with arguments.

        Args:
            binary_path: Path to binary
            args: Command line arguments

        Returns:
            PID of the started process

        Raises:
            GdbError: If starting the binary fails
        """
        try:
            # Load binary
            self.wrapper.load_binary(binary_path, args)

            # Run the binary
            result = self.wrapper.run_target(stop_at_entry=True)

            # Get process ID
            self.pid = self.wrapper.get_pid()

            if result.get("status") == "stopped":
                self.running = True

            return self.pid or 0

        except (GdbWrapperError, GdbCommandError) as e:
            raise GdbError(f"Failed to start binary {binary_path}: {e}")

    def set_breakpoint(self, address: Address) -> bool:
        """Set a breakpoint at an address.

        Args:
            address: Address to set breakpoint at

        Returns:
            True if breakpoint was set successfully, False otherwise

        Raises:
            GdbError: If setting breakpoint fails
        """
        try:
            # Set breakpoint
            bp_id = self.wrapper.set_breakpoint(address.value)

            # Store in local mapping
            self.breakpoints[bp_id] = address

            return True

        except (GdbWrapperError, GdbCommandError) as e:
            logger.warning(f"Failed to set breakpoint at {address}: {e}")
            return False

    def continue_execution(self) -> bool:
        """Continue execution after stopping.

        Returns:
            True if continued successfully, False otherwise

        Raises:
            GdbError: If continuing fails
        """
        try:
            result = self.wrapper.continue_execution()

            # Check if process exited
            if result.get("status") == "exited":
                self.running = False
                return False

            return True

        except (GdbWrapperError, GdbCommandError) as e:
            raise GdbError(f"Failed to continue execution: {e}")

    def step(self) -> Instruction:
        """Step one instruction.

        Returns:
            Current instruction after stepping

        Raises:
            GdbError: If stepping fails
        """
        try:
            # Step instruction
            result = self.wrapper.step_instruction()

            # Check if process exited
            if result.get("status") == "exited":
                self.running = False
                raise GdbError("Process exited during step")

            # Get current instruction
            disasm = self.wrapper.get_disassembly("$pc", 1)
            if disasm:
                return self._parse_instruction(disasm[0])
            raise GdbError("Failed to get current instruction after step")

        except (GdbWrapperError, GdbCommandError) as e:
            raise GdbError(f"Failed to step: {e}")

    def get_registers(self) -> Dict[str, int]:
        """Get current register values.

        Returns:
            Dictionary mapping register names to values

        Raises:
            GdbError: If getting registers fails
        """
        try:
            reg_values = self.wrapper.get_register_values()

            # Convert string values to integers
            result = {}
            for reg, value in reg_values.items():
                try:
                    # Handle hex values
                    if value.startswith("0x"):
                        result[reg] = int(value, 16)
                    else:
                        result[reg] = int(value)
                except ValueError:
                    # If conversion fails, store original string
                    result[reg] = value

            return result

        except (GdbWrapperError, GdbCommandError) as e:
            raise GdbError(f"Failed to get registers: {e}")

    def read_memory(self, address: Address, size: int) -> bytes:
        """Read memory at address.

        Args:
            address: Memory address
            size: Number of bytes to read

        Returns:
            Memory contents as bytes

        Raises:
            GdbError: If reading memory fails
        """
        try:
            return self.wrapper.get_memory(address.value, size)
        except (GdbWrapperError, GdbCommandError) as e:
            raise GdbError(f"Failed to read memory at {address}: {e}")

    # Extended functionality beyond the interface

    def write_memory(self, address: Address, data: bytes) -> bool:
        """Write memory at address.

        Args:
            address: Memory address
            data: Bytes to write

        Returns:
            True if successful, False otherwise

        Raises:
            GdbError: If writing memory fails
        """
        try:
            return self.wrapper.write_memory(address.value, data)
        except (GdbWrapperError, GdbCommandError) as e:
            raise GdbError(f"Failed to write memory at {address}: {e}")

    def get_backtrace(self, full: bool = False) -> List[Dict[str, Any]]:
        """Get current execution backtrace.

        Args:
            full: Whether to include local variables

        Returns:
            List of frames in the backtrace

        Raises:
            GdbError: If getting backtrace fails
        """
        try:
            return self.wrapper.get_backtrace(full)
        except (GdbWrapperError, GdbCommandError) as e:
            raise GdbError(f"Failed to get backtrace: {e}")

    def evaluate_expression(self, expression: str) -> Any:
        """Evaluate an expression in the debugged program.

        Args:
            expression: Expression to evaluate

        Returns:
            Expression result

        Raises:
            GdbError: If evaluating expression fails
        """
        try:
            return self.wrapper.evaluate_expression(expression)
        except (GdbWrapperError, GdbCommandError) as e:
            raise GdbError(f"Failed to evaluate expression '{expression}': {e}")

    def get_disassembly(
        self, location: Union[str, int, Address], count: int = 10
    ) -> List[Instruction]:
        """Get disassembly at specified location.

        Args:
            location: Location to disassemble (function name, address, etc.)
            count: Number of instructions to disassemble

        Returns:
            List of disassembled instructions

        Raises:
            GdbError: If disassembling fails
        """
        try:
            # Convert Address to int if needed
            if isinstance(location, Address):
                location = location.value

            # Get disassembly from wrapper
            raw_insns = self.wrapper.get_disassembly(location, count)

            # Convert to Instruction objects
            return [self._parse_instruction(insn) for insn in raw_insns]

        except (GdbWrapperError, GdbCommandError) as e:
            raise GdbError(f"Failed to disassemble at {location}: {e}")

    def get_source_line(self, file: str, line: int) -> str:
        """Get source code at specified location.

        Args:
            file: Source file
            line: Line number

        Returns:
            Source line

        Raises:
            GdbError: If getting source fails
        """
        try:
            return self.wrapper.get_source_line(file, line)
        except (GdbWrapperError, GdbCommandError) as e:
            raise GdbError(f"Failed to get source {file}:{line}: {e}")

    def run_command(self, command: str) -> str:
        """Run a raw GDB command.

        Args:
            command: GDB command

        Returns:
            Command output

        Raises:
            GdbError: If running command fails
        """
        try:
            return self.wrapper.run_cmd(command)
        except (GdbWrapperError, GdbCommandError) as e:
            raise GdbError(f"Command '{command}' failed: {e}")

    def kill_process(self) -> bool:
        """Kill the debugged process.

        Returns:
            True if successful, False otherwise

        Raises:
            GdbError: If killing process fails
        """
        try:
            result = self.wrapper.kill_target()
            if result:
                self.running = False
            return result
        except (GdbWrapperError, GdbCommandError) as e:
            raise GdbError(f"Failed to kill process: {e}")

    def detach(self) -> bool:
        """Detach from the debugged process.

        Returns:
            True if successful, False otherwise

        Raises:
            GdbError: If detaching fails
        """
        try:
            result = self.wrapper.detach_process()
            if result:
                self.running = False
                self.pid = None
            return result
        except (GdbWrapperError, GdbCommandError) as e:
            raise GdbError(f"Failed to detach: {e}")

    def close(self) -> None:
        """Close the debugger and release resources.

        Raises:
            GdbError: If closing fails
        """
        try:
            self.wrapper.close()
            self.running = False
            self.pid = None
        except Exception as e:
            raise GdbError(f"Failed to close debugger: {e}")

    # =========================================================================
    # Abstract method implementations required by DynamicAnalysisAdapter
    # =========================================================================

    def load_binary(self, path: str) -> Binary:
        """Load a binary file. Delegates to open_binary."""
        return self.open_binary(path)

    def attach_to_process(self, pid: int) -> bool:
        """Attach to a running process for dynamic analysis."""
        try:
            self.wrapper.attach_process(pid)
            self.pid = pid
            self.running = True
            return True
        except (GdbWrapperError, GdbCommandError) as e:
            logger.warning(f"Failed to attach to process {pid}: {e}")
            return False

    def disassemble(self, address: Address, lines: int = 20) -> Optional[List[Instruction]]:
        """Disassemble code starting from the given address."""
        try:
            return self.get_disassembly(address, lines)
        except GdbError:
            return None

    def decompile(self, address: Address, output_format: str = "c") -> Optional[str]:
        """GDB doesn't provide decompilation. Returns None."""
        return None

    def get_strings(self, min_length: int = 0) -> Optional[List[str]]:
        """GDB doesn't provide string extraction. Returns None."""
        return None

    def get_symbols(self) -> Optional[Dict[Address, Any]]:
        """Get symbols from the binary."""
        if not self.wrapper.is_running():
            return None

        try:
            symbols = self.wrapper.get_file_symbols()
            result = {}
            for name, addr in symbols.items():
                result[Address(value=addr)] = {"name": name, "type": "function"}
            return result
        except Exception:
            return None

    def get_metadata(self) -> Dict[str, Any]:
        """Get metadata about the debugger state."""
        return {
            "adapter": "gdb",
            "version": self.wrapper.version if hasattr(self.wrapper, "version") else "unknown",
            "running": self.running,
            "pid": self.pid,
            "arch": self.arch,
            "bits": self.bits,
        }

    def step_into(self) -> bool:
        """Step into the next instruction (entering function calls)."""
        try:
            self.wrapper.run_cmd("stepi")
            return True
        except (GdbWrapperError, GdbCommandError):
            return False

    def step_over(self) -> bool:
        """Step over the next instruction (not entering function calls)."""
        try:
            self.wrapper.run_cmd("nexti")
            return True
        except (GdbWrapperError, GdbCommandError):
            return False

    def step_instruction(self) -> bool:
        """Execute a single machine instruction."""
        try:
            self.wrapper.run_cmd("stepi")
            return True
        except (GdbWrapperError, GdbCommandError):
            return False
