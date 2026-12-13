"""
Enhanced GDB wrapper with improved error handling and process management.

This module provides an enhanced wrapper around GDB with better error handling,
command execution, and process management for interacting with GDB programmatically.
"""

import logging
import os
import queue
import re
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from functools import lru_cache
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .utils import (
    check_gdb_installed,
    gdb_value_to_python,
    get_gdb_version,
    get_memory_region_info,
    get_register_values,
    normalize_breakpoint_spec,
    parse_gdb_output,
    python_value_to_gdb_expr,
)


logger = logging.getLogger(__name__)


class GdbWrapperError(Exception):
    """Exception raised for errors in the GdbWrapper."""

    pass


class GdbCommandError(Exception):
    """Exception raised when a GDB command fails."""

    pass


class GdbWrapper:
    """Enhanced wrapper around GDB with improved error handling and process management."""

    def __init__(
        self,
        binary_path: Optional[str] = None,
        args: Optional[List[str]] = None,
        gdb_path: Optional[str] = None,
        gdb_args: Optional[List[str]] = None,
        with_cache: bool = True,
        cache_size: int = 128,
        debug: bool = False,
    ) -> None:
        """Initialize the GdbWrapper.

        Args:
            binary_path: Path to the target binary file (can be None to initialize empty)
            args: Arguments to pass to the target binary
            gdb_path: Path to GDB executable (if None, search in PATH)
            gdb_args: Additional arguments to pass to GDB
            with_cache: Whether to enable command caching
            cache_size: Size of the command cache
            debug: Whether to enable debug logging

        Raises:
            ImportError: If GDB dependencies are not met
            RuntimeError: If GDB is not found
        """
        if not check_gdb_installed():
            raise RuntimeError("GDB not found. Please install GDB first.")

        # Initialize attributes
        self.binary_path = binary_path
        self.args = args or []
        self.gdb_path = gdb_path or "gdb"
        self.gdb_args = gdb_args or []
        self.with_cache = with_cache
        self.cache_size = cache_size
        self.debug = debug
        self.version = get_gdb_version()

        # Process management
        self.process = None
        self.stdin = None
        self.stdout = None
        self.stderr = None
        self.running = False
        self.output_queue = queue.Queue()
        self.output_thread = None
        self.prompt_pattern = re.compile(r"\(gdb\)\s*$")

        # Breakpoint tracking
        self.breakpoints = {}  # Map of breakpoint id to location

        # Initialize GDB if binary path is provided
        if binary_path:
            self.start_gdb()

        # Set up a method to reset the cache
        if self.with_cache:
            try:
                self.reset_cache = self._get_cmd_cached.__wrapped__.cache_clear  # type: ignore
            except (AttributeError, TypeError):
                # Fallback if __wrapped__ or cache_clear is not available
                # This can happen with different Python versions
                self.reset_cache = lambda: None
                logger.warning("Cache clearing not available for this Python version")
        else:
            self.reset_cache = lambda: None

        logger.info(f"GdbWrapper initialized with GDB version: {self.version}")

    def __del__(self) -> None:
        """Clean up resources."""
        self.close()

    def close(self) -> None:
        """Close the GDB process."""
        if self.process and self.process.poll() is None:
            try:
                # Try to exit GDB cleanly
                self._write_cmd("quit")
                time.sleep(0.1)  # Give GDB a moment to quit

                # If still running, terminate
                if self.process.poll() is None:
                    self.process.terminate()
                    time.sleep(0.1)

                    # If still running after terminate, kill
                    if self.process.poll() is None:
                        self.process.kill()
            except Exception as e:
                if self.debug:
                    logger.debug(f"Error closing GDB process: {e}")

        # Clean up resources
        self.process = None
        self.stdin = None
        self.stdout = None
        self.stderr = None
        self.running = False

        # Stop output thread if running
        if self.output_thread and self.output_thread.is_alive():
            self.output_thread = None

    def start_gdb(self) -> None:
        """Start the GDB process.

        Raises:
            GdbWrapperError: If starting GDB fails
        """
        # Close existing GDB process
        self.close()

        try:
            # Base GDB command and arguments
            gdb_cmd = [self.gdb_path, "-q", "--nx"]  # quiet, no init file
            gdb_cmd.extend(self.gdb_args)

            # Add target binary if provided
            if self.binary_path:
                gdb_cmd.append(self.binary_path)

            if self.debug:
                logger.debug(f"Starting GDB: {' '.join(gdb_cmd)}")

            # Start GDB process
            self.process = subprocess.Popen(
                gdb_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,  # Line buffered
            )

            self.stdin = self.process.stdin
            self.stdout = self.process.stdout
            self.stderr = self.process.stderr
            self.running = True

            # Configure GDB
            self._configure_gdb()

            # Start output monitoring thread
            self._start_output_thread()

            # Wait for initial prompt
            self._wait_for_prompt(timeout=5.0)

            if self.debug:
                logger.debug("GDB process started successfully")

        except Exception as e:
            error_msg = f"Failed to start GDB: {e}"
            logger.error(error_msg)
            self.close()
            raise GdbWrapperError(error_msg)

    def _configure_gdb(self) -> None:
        """Configure GDB with initial settings."""
        if not self.process or not self.running:
            return

        # Setup commands to configure GDB
        config_commands = [
            "set confirm off",  # Don't ask for confirmation
            "set pagination off",  # Don't pause output
            "set print pretty on",  # Pretty-print structures
            "set print array on",  # Better array printing
            "set print array-indexes on",  # Show array indexes
            "set print elements 0",  # Don't limit string length
            "set print frame-arguments all",  # Show all frame args
            "set python print-stack full",  # Full Python error stack traces
        ]

        for cmd in config_commands:
            self._write_cmd(cmd)

    def _start_output_thread(self) -> None:
        """Start the thread that monitors GDB output."""
        if not self.process or not self.running:
            return

        def read_output() -> None:
            buffer = ""
            while self.running and self.process and self.process.poll() is None:
                try:
                    # Read a single character
                    char = self.stdout.read(1)
                    if not char:  # EOF
                        break

                    buffer += char

                    # Check if we have a complete response (ends with GDB prompt)
                    if self.prompt_pattern.search(buffer):
                        self.output_queue.put(buffer)
                        buffer = ""
                except Exception as e:
                    if self.debug:
                        logger.debug(f"Error reading GDB output: {e}")
                    break

            self.running = False

        self.output_thread = threading.Thread(target=read_output)
        self.output_thread.daemon = True
        self.output_thread.start()

    def _write_cmd(self, command: str) -> None:
        """Write a command to GDB stdin.

        Args:
            command: The command to send

        Raises:
            GdbWrapperError: If writing to GDB fails
        """
        if not self.process or not self.stdin or not self.running:
            raise GdbWrapperError("GDB not running")

        try:
            self.stdin.write(command + "\n")
            self.stdin.flush()
        except Exception as e:
            error_msg = f"Failed to write command to GDB: {e}"
            logger.error(error_msg)
            self.running = False
            raise GdbWrapperError(error_msg)

    def _wait_for_prompt(self, timeout: float = 10.0) -> Optional[str]:
        """Wait for the GDB prompt, indicating command completion.

        Args:
            timeout: Timeout in seconds

        Returns:
            Output received before the prompt, or None if timed out

        Raises:
            GdbWrapperError: If waiting for prompt fails (e.g., timeout)
        """
        try:
            output = self.output_queue.get(timeout=timeout)

            # Remove the prompt from output
            output = self.prompt_pattern.sub("", output).strip()
            return output
        except queue.Empty:
            error_msg = f"Timed out waiting for GDB prompt (timeout={timeout}s)"
            logger.error(error_msg)
            raise GdbWrapperError(error_msg)

    def run_cmd(
        self, command: str, timeout: float = 10.0, parse: bool = False
    ) -> Union[str, Dict[str, Any]]:
        """Run a GDB command.

        Args:
            command: The command to run
            timeout: Command timeout in seconds
            parse: Whether to parse the output

        Returns:
            Command output as string or parsed dict

        Raises:
            GdbWrapperError: If GDB is not running
            GdbCommandError: If the command fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        try:
            if self.with_cache and not command.startswith(("set", "run", "cont", "step", "next")):
                # Use cached version for read-only commands
                result = self._get_cmd_cached(command, timeout)
            else:
                # Execute directly for write commands or if caching is disabled
                self._write_cmd(command)
                result = self._wait_for_prompt(timeout)

            # Check for error in output
            if result and "Error in " in result:
                raise GdbCommandError(f"Command failed: {result}")

            if parse and result:
                return parse_gdb_output(result)
            return result or ""
        except Exception as e:
            if isinstance(e, GdbWrapperError) or isinstance(e, GdbCommandError):
                raise e
            else:
                error_msg = f"Command '{command}' failed: {e}"
                if self.debug:
                    logger.debug(error_msg)
                raise GdbCommandError(error_msg)

    @lru_cache(maxsize=128)
    def _get_cmd_cached(self, command: str, timeout: float) -> str:
        """Cached version of run_cmd for read-only commands.

        Args:
            command: The command to run
            timeout: Command timeout in seconds

        Returns:
            Command output
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        self._write_cmd(command)
        return self._wait_for_prompt(timeout) or ""

    def run_cmd_parsed(self, command: str, timeout: float = 10.0) -> Dict[str, Any]:
        """Run a GDB command and parse the output.

        Args:
            command: The command to run
            timeout: Command timeout in seconds

        Returns:
            Parsed command output
        """
        return self.run_cmd(command, timeout, parse=True)

    def load_binary(self, binary_path: str, args: Optional[List[str]] = None) -> None:
        """Load a binary file in GDB.

        Args:
            binary_path: Path to binary file
            args: Arguments for the binary

        Raises:
            GdbWrapperError: If loading the binary fails
        """
        if not os.path.exists(binary_path):
            raise GdbWrapperError(f"Binary file not found: {binary_path}")

        self.binary_path = binary_path
        self.args = args or []

        # Restart GDB with the new binary
        self.start_gdb()

        # Set arguments if provided
        if self.args:
            args_str = " ".join(f'"{arg}"' if " " in arg else arg for arg in self.args)
            self.run_cmd(f"set args {args_str}")

    def run_target(self, stop_at_entry: bool = True) -> Dict[str, Any]:
        """Run the target program.

        Args:
            stop_at_entry: Whether to stop at program entry point

        Returns:
            Dictionary with run status and information

        Raises:
            GdbWrapperError: If running the target fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        # Set breakpoint at entry point if requested
        entry_bp_id = None
        if stop_at_entry:
            # Set temporary breakpoint at main (or entry if main not found)
            try:
                result = self.run_cmd("tbreak main")
                match = re.search(r"Breakpoint (\d+)", result)
                if match:
                    entry_bp_id = int(match.group(1))
            except GdbCommandError:
                # If main not found, try entry point
                result = self.run_cmd("tbreak _start")
                match = re.search(r"Breakpoint (\d+)", result)
                if match:
                    entry_bp_id = int(match.group(1))

        # Run the program
        result = self.run_cmd("run", timeout=30.0)

        # Parse stop reason
        if "exited" in result.lower():
            status = "exited"
            match = re.search(r"exited with code (\d+)", result.lower())
            exit_code = int(match.group(1)) if match else 0
            return {"status": status, "exit_code": exit_code}
        if "stopped" in result.lower() or "breakpoint" in result.lower():
            status = "stopped"

            # Get stop location
            location = ""
            func = ""
            frame_match = re.search(r"in ([^\s]+) at ([^\s]+):(\d+)", result)
            if frame_match:
                func = frame_match.group(1)
                file = frame_match.group(2)
                line = int(frame_match.group(3))
                location = f"{file}:{line}"
            else:
                # Try alternate format
                alt_match = re.search(r"at ([^:]+):(\d+)", result)
                if alt_match:
                    file = alt_match.group(1)
                    line = int(alt_match.group(2))
                    location = f"{file}:{line}"

            return {
                "status": status,
                "function": func,
                "location": location,
                "entry_bp_id": entry_bp_id,
            }
        return {"status": "unknown", "raw": result}

    def set_breakpoint(self, location: Union[str, int]) -> int:
        """Set a breakpoint.

        Args:
            location: Breakpoint location (function name, file:line, or address)

        Returns:
            Breakpoint ID

        Raises:
            GdbCommandError: If setting the breakpoint fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        # Normalize location format
        bp_spec = normalize_breakpoint_spec(location)

        # Set breakpoint
        result = self.run_cmd(f"break {bp_spec}")

        # Extract breakpoint ID
        match = re.search(r"Breakpoint (\d+)", result)
        if not match:
            raise GdbCommandError(f"Failed to set breakpoint at {bp_spec}: {result}")

        bp_id = int(match.group(1))

        # Store breakpoint
        self.breakpoints[bp_id] = str(location)

        return bp_id

    def delete_breakpoint(self, bp_id: int) -> bool:
        """Delete a breakpoint.

        Args:
            bp_id: Breakpoint ID

        Returns:
            True if breakpoint was deleted, False otherwise

        Raises:
            GdbCommandError: If deleting the breakpoint fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        if bp_id not in self.breakpoints:
            return False

        # Delete breakpoint
        result = self.run_cmd(f"delete {bp_id}")

        # Check if deletion was successful
        if "No breakpoint number" in result:
            return False

        # Remove from tracking
        del self.breakpoints[bp_id]

        return True

    def list_breakpoints(self) -> Dict[int, Dict[str, Any]]:
        """List all breakpoints.

        Returns:
            Dictionary mapping breakpoint IDs to info

        Raises:
            GdbCommandError: If listing breakpoints fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        # Get breakpoint info
        result = self.run_cmd("info breakpoints")

        breakpoints = {}

        # Parse breakpoint info
        for line in result.splitlines():
            # Skip header and empty lines
            if not line.strip() or "Num" in line and "Type" in line:
                continue

            # Extract breakpoint info
            match = re.match(r"(\d+)\s+([a-z]+)\s+([^\s]+)\s+(?:in\s+)?(.+)", line)
            if match:
                bp_id = int(match.group(1))
                bp_type = match.group(2)
                bp_disp = match.group(3)
                bp_loc = match.group(4).strip()

                breakpoints[bp_id] = {
                    "type": bp_type,
                    "disposition": bp_disp,
                    "location": bp_loc,
                    "enabled": True,  # Assume enabled by default
                }

                # Check if breakpoint is enabled/disabled
                if "disable" in line.lower():
                    breakpoints[bp_id]["enabled"] = False

        return breakpoints

    def continue_execution(self, timeout: float = 10.0) -> Dict[str, Any]:
        """Continue execution until the next breakpoint or program exit.

        Args:
            timeout: Command timeout in seconds

        Returns:
            Dictionary with execution status and information

        Raises:
            GdbCommandError: If continuing execution fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        # Continue execution
        result = self.run_cmd("continue", timeout=timeout)

        # Parse stop reason
        if "exited" in result.lower():
            status = "exited"
            match = re.search(r"exited with code (\d+)", result.lower())
            exit_code = int(match.group(1)) if match else 0
            return {"status": status, "exit_code": exit_code}
        if "stopped" in result.lower() or "breakpoint" in result.lower():
            status = "stopped"

            # Get stop location
            location = ""
            func = ""
            frame_match = re.search(r"in ([^\s]+) at ([^\s]+):(\d+)", result)
            if frame_match:
                func = frame_match.group(1)
                file = frame_match.group(2)
                line = int(frame_match.group(3))
                location = f"{file}:{line}"
            else:
                # Try alternate format
                alt_match = re.search(r"at ([^:]+):(\d+)", result)
                if alt_match:
                    file = alt_match.group(1)
                    line = int(alt_match.group(2))
                    location = f"{file}:{line}"

            return {"status": status, "function": func, "location": location}
        return {"status": "unknown", "raw": result}

    def step_instruction(self) -> Dict[str, Any]:
        """Step a single machine instruction.

        Returns:
            Dictionary with step status and information

        Raises:
            GdbCommandError: If stepping fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        # Step instruction
        result = self.run_cmd("stepi")

        # Parse step result
        return self._parse_step_result(result)

    def step_source_line(self) -> Dict[str, Any]:
        """Step a single source line.

        Returns:
            Dictionary with step status and information

        Raises:
            GdbCommandError: If stepping fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        # Step source line
        result = self.run_cmd("step")

        # Parse step result
        return self._parse_step_result(result)

    def next_source_line(self) -> Dict[str, Any]:
        """Execute next source line (step over function calls).

        Returns:
            Dictionary with step status and information

        Raises:
            GdbCommandError: If stepping fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        # Next source line
        result = self.run_cmd("next")

        # Parse step result
        return self._parse_step_result(result)

    def _parse_step_result(self, result: str) -> Dict[str, Any]:
        """Parse the result of a step/next command.

        Args:
            result: Command output

        Returns:
            Dictionary with step status and information
        """
        if "exited" in result.lower():
            status = "exited"
            match = re.search(r"exited with code (\d+)", result.lower())
            exit_code = int(match.group(1)) if match else 0
            return {"status": status, "exit_code": exit_code}
        status = "stepped"

        # Get current location
        location = ""
        func = ""
        frame_match = re.search(r"in ([^\s]+) at ([^\s]+):(\d+)", result)
        if frame_match:
            func = frame_match.group(1)
            file = frame_match.group(2)
            line = int(frame_match.group(3))
            location = f"{file}:{line}"
        else:
            # Try alternate format
            alt_match = re.search(r"at ([^:]+):(\d+)", result)
            if alt_match:
                file = alt_match.group(1)
                line = int(alt_match.group(2))
                location = f"{file}:{line}"

        return {"status": status, "function": func, "location": location}

    def get_backtrace(self, full: bool = False) -> List[Dict[str, Any]]:
        """Get current execution backtrace.

        Args:
            full: Whether to include local variables

        Returns:
            List of frames in the backtrace

        Raises:
            GdbCommandError: If getting backtrace fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        # Get backtrace
        cmd = "backtrace full" if full else "backtrace"
        result = self.run_cmd_parsed(cmd)

        # Extract backtrace frames
        if "backtrace" in result:
            return result["backtrace"]
        return []

    def get_register_values(self) -> Dict[str, str]:
        """Get current register values.

        Returns:
            Dictionary mapping register names to values

        Raises:
            GdbCommandError: If getting registers fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        # Get registers
        result = self.run_cmd("info registers")

        # Parse register values
        return get_register_values(result)

    def get_memory(self, address: int, size: int) -> bytes:
        """Read memory at specified address.

        Args:
            address: Memory address
            size: Number of bytes to read

        Returns:
            Memory contents as bytes

        Raises:
            GdbCommandError: If reading memory fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        # Read memory
        result = self.run_cmd(f"x/{size}xb {address}")

        # Extract memory bytes
        bytes_data = []
        for line in result.splitlines():
            # Skip address part
            parts = line.split(":")
            if len(parts) < 2:
                continue

            # Extract hex bytes
            hex_bytes = re.findall(r"0x([0-9a-fA-F]{2})", parts[1])
            bytes_data.extend(int(hb, 16) for hb in hex_bytes)

        return bytes(bytes_data[:size])  # Limit to requested size

    def write_memory(self, address: int, data: bytes) -> bool:
        """Write memory at specified address.

        Args:
            address: Memory address
            data: Bytes to write

        Returns:
            True if successful, False otherwise

        Raises:
            GdbCommandError: If writing memory fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        # Format data for writing
        hex_values = [f"0x{b:02x}" for b in data]
        comma_list = ", ".join(hex_values)

        # Create command to write memory
        try:
            # Use GDB's set command to write memory
            self.run_cmd(f"set {{char[{len(data)}]}} {address} = {{{comma_list}}}")

            # Verify by reading back
            read_back = self.get_memory(address, len(data))
            return read_back == data
        except GdbCommandError:
            return False

    def evaluate_expression(self, expression: str) -> Any:
        """Evaluate an expression in GDB.

        Args:
            expression: Expression to evaluate

        Returns:
            Evaluated value

        Raises:
            GdbCommandError: If evaluating the expression fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        # Evaluate expression
        result = self.run_cmd(f"print {expression}")

        # Extract value
        match = re.search(r"^\$\d+\s*=\s*(.*?)$", result, re.MULTILINE)
        if not match:
            raise GdbCommandError(f"Failed to evaluate expression: {expression}")

        value_str = match.group(1).strip()

        # Convert to Python value
        return gdb_value_to_python(value_str)

    def call_function(self, function: str, args: List[Any] = None) -> Any:
        """Call a function in the debugged program.

        Args:
            function: Function name
            args: Function arguments

        Returns:
            Function return value

        Raises:
            GdbCommandError: If calling the function fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        # Format arguments
        args_str = ""
        if args:
            args_str = ", ".join(python_value_to_gdb_expr(arg) for arg in args)

        # Call function
        result = self.run_cmd(f"print {function}({args_str})")

        # Extract return value
        match = re.search(r"^\$\d+\s*=\s*(.*?)$", result, re.MULTILINE)
        if not match:
            raise GdbCommandError(f"Failed to call function: {function}")

        value_str = match.group(1).strip()

        # Convert to Python value
        return gdb_value_to_python(value_str)

    def get_source_line(self, file: str, line: int) -> str:
        """Get source code at specified location.

        Args:
            file: Source file
            line: Line number

        Returns:
            Source line

        Raises:
            GdbCommandError: If getting source fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        try:
            # List source line
            result = self.run_cmd(f"list {file}:{line},{line}")

            # Extract source line
            lines = result.splitlines()
            for l in lines:
                if l.strip().startswith(str(line)):
                    # Found line number, extract source
                    return l.split(None, 1)[1] if len(l.split(None, 1)) > 1 else ""

            return ""
        except GdbCommandError:
            return ""

    def get_disassembly(self, location: Union[str, int], count: int = 10) -> List[Dict[str, Any]]:
        """Get disassembly at specified location.

        Args:
            location: Location to disassemble (function name, file:line, or address)
            count: Number of instructions to disassemble

        Returns:
            List of disassembled instructions

        Raises:
            GdbCommandError: If disassembling fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        # Normalize location format
        loc_spec = normalize_breakpoint_spec(location)

        # Disassemble
        result = self.run_cmd(f"disassemble {loc_spec}")

        # Parse disassembly
        instructions = []

        for line in result.splitlines():
            # Skip header and empty lines
            if (
                "Dump of assembler code" in line
                or "End of assembler dump" in line
                or not line.strip()
            ):
                continue

            # Extract instruction
            match = re.match(r"^\s*(?:=>)?\s*0x([0-9a-fA-F]+)(?:\s+<[^>]+>)?:\s*(.*?)$", line)
            if match:
                addr = int(match.group(1), 16)
                instr = match.group(2).strip()

                # Split into mnemonic and operands
                parts = instr.split(None, 1)
                mnemonic = parts[0]
                operands = parts[1] if len(parts) > 1 else ""

                instructions.append(
                    {
                        "address": addr,
                        "mnemonic": mnemonic,
                        "operands": operands,
                        "instruction": instr,
                    }
                )

            # Limit to requested count
            if len(instructions) >= count:
                break

        return instructions

    def get_memory_regions(self) -> List[Dict[str, Any]]:
        """Get memory mapping information.

        Returns:
            List of memory regions

        Raises:
            GdbCommandError: If getting memory info fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        try:
            # Get memory mappings
            result = self.run_cmd("info proc mappings")

            # Parse memory regions
            return get_memory_region_info(result)
        except GdbCommandError:
            # info proc mappings might not be available on all platforms
            # Try to use vmmap as an alternative on some platforms
            try:
                result = self.run_cmd("vmmap")
                return get_memory_region_info(result)
            except GdbCommandError:
                return []

    def execute_python(self, python_code: str) -> Any:
        """Execute Python code in GDB's Python interpreter.

        Args:
            python_code: Python code to execute

        Returns:
            Command output

        Raises:
            GdbCommandError: If executing Python code fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        # Escape quotes in Python code
        escaped_code = python_code.replace('"', '\\"')

        # Execute Python code
        result = self.run_cmd(f"python-interactive {escaped_code}")

        return result

    def is_running(self) -> bool:
        """Check if GDB is running.

        Returns:
            True if GDB is running, False otherwise
        """
        return self.running and self.process is not None and self.process.poll() is None

    def get_pid(self) -> Optional[int]:
        """Get the PID of the debugged process.

        Returns:
            PID of the debugged process or None if not running
        """
        if not self.process or not self.running:
            return None

        try:
            # Get inferior info
            result = self.run_cmd("info inferiors")

            # Extract PID
            match = re.search(r"process (\d+)", result)
            if match:
                return int(match.group(1))

            return None
        except GdbCommandError:
            return None

    def attach_process(self, pid: int) -> bool:
        """Attach to a running process.

        Args:
            pid: Process ID to attach to

        Returns:
            True if successful, False otherwise

        Raises:
            GdbCommandError: If attaching fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        try:
            # Attach to process
            result = self.run_cmd(f"attach {pid}")

            # Check if attach was successful
            return "Attaching to process" in result
        except GdbCommandError:
            return False

    def detach_process(self) -> bool:
        """Detach from the currently debugged process.

        Returns:
            True if successful, False otherwise

        Raises:
            GdbCommandError: If detaching fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        try:
            # Detach from process
            result = self.run_cmd("detach")

            # Check if detach was successful
            return "Detaching from program" in result
        except GdbCommandError:
            return False

    def kill_target(self) -> bool:
        """Kill the currently debugged process.

        Returns:
            True if successful, False otherwise

        Raises:
            GdbCommandError: If killing the process fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        try:
            # Kill the process
            result = self.run_cmd("kill")

            # Check if kill was successful
            return "Kill the program being debugged" in result or "killed" in result.lower()
        except GdbCommandError:
            return False

    def batch_execute(self, commands: List[str]) -> List[Union[str, Dict[str, Any]]]:
        """Execute multiple GDB commands in batch.

        Args:
            commands: List of commands to execute

        Returns:
            List of command outputs

        Raises:
            GdbWrapperError: If GDB is not running
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        results = []
        for cmd in commands:
            try:
                result = self.run_cmd(cmd)
                results.append(result)
            except GdbCommandError as e:
                logger.warning(f"Command '{cmd}' failed: {e}")
                results.append(str(e))

        return results

    def get_file_symbols(self) -> Dict[str, int]:
        """Get symbols defined in the binary.

        Returns:
            Dictionary mapping symbol names to addresses

        Raises:
            GdbCommandError: If getting symbols fails
        """
        if not self.process or not self.running:
            raise GdbWrapperError("GDB not running")

        try:
            # Get symbols
            result = self.run_cmd("info functions")

            # Parse symbols
            symbols = {}

            # Extract function symbols
            for line in result.splitlines():
                addr_match = re.search(r"0x([0-9a-fA-F]+)\s+([^ ]+)", line)
                if addr_match:
                    addr = int(addr_match.group(1), 16)
                    name = addr_match.group(2).strip()
                    symbols[name] = addr

            return symbols
        except GdbCommandError:
            return {}
