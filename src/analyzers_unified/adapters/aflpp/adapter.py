"""AFL++ adapter for the unified reverse engineering platform."""

import datetime
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from enum import Enum, auto
from pathlib import Path
from shutil import copy, rmtree
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

from ...core.interfaces import Address, AnalysisType, Binary, FuzzingTool, ToolAdapter


@dataclass
class FuzzingCrash:
    """Represents a crash discovered during fuzzing."""

    id: str
    file_path: str
    crash_type: str
    crash_address: Optional[int] = None
    crash_signal: Optional[int] = None
    exploitable: Optional[bool] = None
    description: Optional[str] = None
    crashed_function: Optional[str] = None
    timestamp: datetime.datetime = field(default_factory=datetime.datetime.now)


@dataclass
class FuzzingSession:
    """Represents a fuzzing session."""

    binary_path: str
    output_dir: str
    start_time: datetime.datetime = field(default_factory=datetime.datetime.now)
    end_time: Optional[datetime.datetime] = None
    is_running: bool = False
    total_execs: int = 0
    execs_per_sec: float = 0.0
    unique_crashes: int = 0
    unique_hangs: int = 0
    coverage_blocks: int = 0
    coverage_edges: int = 0
    crashes: List[FuzzingCrash] = field(default_factory=list)
    fuzzer_pid: Optional[int] = None
    elapsed_time: Optional[int] = None
    timeout: Optional[int] = None
    cores: int = 1
    afl_args: Dict[str, Any] = field(default_factory=dict)


class AFLPlusPlusAdapter(ToolAdapter, FuzzingTool):
    """AFL++ adapter for fuzzing binaries."""

    def __init__(self, afl_path: Optional[str] = None) -> None:
        """Initialize the AFL++ adapter.

        Args:
            afl_path: Path to AFL++ binaries. If None, assumes they are in PATH.
        """
        self.afl_path = afl_path
        self.session: Optional[FuzzingSession] = None
        self.processes: List[subprocess.Popen] = []

        # Find AFL++ binaries
        self._find_afl_binaries()

    def _find_afl_binaries(self) -> None:
        """Find AFL++ binaries and set their paths."""
        if self.afl_path:
            self.afl_fuzz = os.path.join(self.afl_path, "afl-fuzz")
            self.afl_showmap = os.path.join(self.afl_path, "afl-showmap")
            self.afl_cmin = os.path.join(self.afl_path, "afl-cmin")
            self.afl_tmin = os.path.join(self.afl_path, "afl-tmin")
        else:
            # Try to find in PATH
            self.afl_fuzz = self._find_executable("afl-fuzz")
            self.afl_showmap = self._find_executable("afl-showmap")
            self.afl_cmin = self._find_executable("afl-cmin")
            self.afl_tmin = self._find_executable("afl-tmin")

    def _find_executable(self, name: str) -> str:
        """Find an executable in PATH.

        Args:
            name: Name of the executable

        Returns:
            Full path to the executable
        """
        from shutil import which

        path = which(name)
        if path is None:
            return name  # Just return the name, we'll check is_available later
        return path

    def open_binary(self, path: str) -> Binary:
        """Open a binary file for analysis.

        Args:
            path: Path to the binary file

        Returns:
            Binary object representing the file
        """
        # This is a minimal implementation as FuzzingTool primarily
        # works with binary paths rather than Binary objects
        from ...core.interfaces import BinaryType

        # Determine binary type based on file extension/magic
        binary_type = BinaryType.UNKNOWN
        arch = "unknown"
        bits = 0
        entry_point = Address(0)

        # Try to use file magic to determine binary type
        try:
            import magic

            file_type = magic.from_file(path)

            if "ELF" in file_type:
                binary_type = BinaryType.ELF
                if "32-bit" in file_type:
                    bits = 32
                else:
                    bits = 64

                if "x86-64" in file_type:
                    arch = "x86_64"
                elif "Intel 80386" in file_type:
                    arch = "x86"
                elif "ARM" in file_type:
                    arch = "arm"

            elif "PE32" in file_type:
                binary_type = BinaryType.PE
                if "PE32+" in file_type:
                    bits = 64
                else:
                    bits = 32

                if "x86-64" in file_type:
                    arch = "x86_64"
                else:
                    arch = "x86"

            elif "Mach-O" in file_type:
                binary_type = BinaryType.MACHO
                if "64-bit" in file_type:
                    bits = 64
                else:
                    bits = 32

                if "x86_64" in file_type:
                    arch = "x86_64"
                elif "i386" in file_type:
                    arch = "x86"
                elif "arm64" in file_type:
                    arch = "arm64"

        except ImportError:
            # Fallback to simple extension check
            _, ext = os.path.splitext(path)
            if ext == ".exe" or ext == ".dll":
                binary_type = BinaryType.PE
                arch = "x86"
                bits = 32

        return Binary(
            path=path, binary_type=binary_type, arch=arch, bits=bits, entry_point=entry_point
        )

    def get_functions(self, binary: Binary) -> Dict[Address, Any]:
        """Get all functions in the binary.

        Args:
            binary: Binary object

        Returns:
            Dictionary of functions
        """
        # Not needed for fuzzing operations
        return {}

    def get_basic_blocks(self, function: Any) -> List[Any]:
        """Get all basic blocks in a function.

        Args:
            function: Function object

        Returns:
            List of basic blocks
        """
        # Not needed for fuzzing operations
        return []

    def get_instructions(self, basic_block: Any) -> List[Any]:
        """Get all instructions in a basic block.

        Args:
            basic_block: Basic block object

        Returns:
            List of instructions
        """
        # Not needed for fuzzing operations
        return []

    def get_decompiled_function(self, function: Any) -> str:
        """Get decompiled code for a function.

        Args:
            function: Function object

        Returns:
            Decompiled code
        """
        # Not implemented for fuzzing
        return ""

    def analyze(self, binary: Binary, analysis_type: AnalysisType) -> Any:
        """Perform analysis on the binary.

        Args:
            binary: Binary object
            analysis_type: Type of analysis to perform

        Returns:
            Analysis results
        """
        if analysis_type != AnalysisType.FUZZING:
            raise ValueError(f"AFL++ adapter only supports fuzzing analysis, not {analysis_type}")

        # This would typically be a wrapper around setup_fuzzing and start_fuzzing
        return None

    def is_available(self) -> bool:
        """Check if AFL++ is available.

        Returns:
            True if AFL++ is available, False otherwise
        """
        # Check if afl-fuzz is executable
        return os.access(self.afl_fuzz, os.X_OK) if os.path.exists(self.afl_fuzz) else False

    def setup_fuzzing(self, binary: Binary, input_dir: str, output_dir: str) -> bool:
        """Set up a fuzzing campaign.

        Args:
            binary: Binary object
            input_dir: Directory containing input seeds
            output_dir: Directory to store fuzzing results

        Returns:
            True if setup was successful, False otherwise
        """
        # Create session
        self.session = FuzzingSession(binary_path=binary.path, output_dir=output_dir)

        # Create output directory if it doesn't exist
        os.makedirs(output_dir, exist_ok=True)

        # Check if input directory exists and has files
        if not os.path.isdir(input_dir):
            return False

        # Check if there are any input files
        input_files = [
            f for f in os.listdir(input_dir) if os.path.isfile(os.path.join(input_dir, f))
        ]
        if not input_files:
            return False

        return True

    def start_fuzzing(self, timeout: int = 0) -> bool:
        """Start the fuzzing process.

        Args:
            timeout: Timeout in seconds (0 for no timeout)

        Returns:
            True if fuzzing started successfully, False otherwise
        """
        if not self.session:
            raise ValueError("Fuzzing session not set up. Call setup_fuzzing first.")

        # Set timeout in session
        self.session.timeout = timeout

        # Prepare command
        cmd = [
            self.afl_fuzz,
            "-i",
            "input",
            "-o",
            self.session.output_dir,
            "--",
            self.session.binary_path,
            "@@",
        ]

        # Start process
        try:
            process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.processes.append(process)
            self.session.fuzzer_pid = process.pid
            self.session.is_running = True

            # If timeout is set, start a timer to stop fuzzing
            if timeout > 0:

                def kill_fuzzer() -> None:
                    self.stop_fuzzing()

                import threading

                timer = threading.Timer(timeout, kill_fuzzer)
                timer.start()

            return True

        except Exception as e:
            print(f"Error starting fuzzing: {e}")
            return False

    def stop_fuzzing(self) -> bool:
        """Stop the fuzzing process.

        Returns:
            True if stopping was successful, False otherwise
        """
        if not self.session or not self.session.is_running:
            return False

        # Stop all processes
        for process in self.processes:
            try:
                process.terminate()
                process.wait(timeout=5)
            except Exception:
                # If termination fails, kill the process
                try:
                    process.kill()
                except Exception:
                    pass

        self.processes = []

        # Update session state
        self.session.is_running = False
        self.session.end_time = datetime.datetime.now()
        self.session.elapsed_time = int(
            (self.session.end_time - self.session.start_time).total_seconds()
        )

        return True

    def get_crashes(self) -> List[str]:
        """Get paths to crash inputs.

        Returns:
            List of paths to crash inputs
        """
        if not self.session:
            return []

        crashes_dir = os.path.join(self.session.output_dir, "crashes")
        if not os.path.isdir(crashes_dir):
            return []

        # Get all files in crashes directory that aren't README.txt
        crashes = [
            os.path.join(crashes_dir, f)
            for f in os.listdir(crashes_dir)
            if os.path.isfile(os.path.join(crashes_dir, f)) and f != "README.txt"
        ]

        return crashes

    def get_coverage(self) -> float:
        """Get current coverage percentage.

        Returns:
            Coverage percentage (0.0 to 1.0)
        """
        if not self.session:
            return 0.0

        # Try to parse AFL++ plot_data file to get coverage info
        plot_data_path = os.path.join(self.session.output_dir, "plot_data")
        if not os.path.isfile(plot_data_path):
            return 0.0

        try:
            with open(plot_data_path, encoding="utf-8") as f:
                lines = f.readlines()

            # Get the last line with valid data
            data_line = None
            for line in reversed(lines):
                if not line.startswith("#"):
                    data_line = line.strip()
                    break

            if data_line:
                fields = data_line.split(",")
                if len(fields) >= 9:
                    # Coverage is in field 9 (0-indexed)
                    coverage_blocks = int(fields[8])

                    # We don't know the total number of blocks, so we can't calculate percentage
                    # Instead, return a normalized value based on total blocks visited
                    # (this is a simplification and not accurate)
                    return min(
                        coverage_blocks / 10000, 1.0
                    )  # Assuming 10000 is "complete" coverage

        except Exception as e:
            print(f"Error parsing coverage data: {e}")

        return 0.0

    def parse_crashes(self) -> List[FuzzingCrash]:
        """Parse crash information from AFL++ output.

        Returns:
            List of FuzzingCrash objects
        """
        crashes = []

        for crash_path in self.get_crashes():
            # Extract crash ID from path
            crash_id = os.path.basename(crash_path)

            # Create basic crash object
            crash = FuzzingCrash(id=crash_id, file_path=crash_path, crash_type="unknown")

            # Try to extract crash type and address from filename
            # Format is usually: id:NNNNNN,sig:XX,src:NNNNNN,time:NNNNNN,execs:NNNNNN,op:XXXX
            match = re.search(r"sig:(\d+)", crash_id)
            if match:
                signal_num = int(match.group(1))
                crash.crash_signal = signal_num

                # Map signal to crash type
                if signal_num == 11:  # SIGSEGV
                    crash.crash_type = "SIGSEGV (segmentation fault)"
                elif signal_num == 6:  # SIGABRT
                    crash.crash_type = "SIGABRT (abort)"
                elif signal_num == 8:  # SIGFPE
                    crash.crash_type = "SIGFPE (floating point exception)"
                elif signal_num == 4:  # SIGILL
                    crash.crash_type = "SIGILL (illegal instruction)"
                else:
                    crash.crash_type = f"Signal {signal_num}"

            crashes.append(crash)

        return crashes

    def get_status(self) -> Dict[str, Any]:
        """Get current status of the fuzzing session.

        Returns:
            Dictionary with status information
        """
        if not self.session:
            return {"error": "No fuzzing session active"}

        # Try to parse AFL++ fuzzer_stats file
        stats_path = os.path.join(self.session.output_dir, "fuzzer_stats")
        if os.path.isfile(stats_path):
            try:
                stats = {}
                with open(stats_path, encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if ":" in line:
                            key, value = line.split(":", 1)
                            stats[key.strip()] = value.strip()

                # Extract relevant information
                if "execs_done" in stats:
                    self.session.total_execs = int(stats["execs_done"])
                if "execs_per_sec" in stats:
                    self.session.execs_per_sec = float(stats["execs_per_sec"])
                if "unique_crashes" in stats:
                    self.session.unique_crashes = int(stats["unique_crashes"])
                if "unique_hangs" in stats:
                    self.session.unique_hangs = int(stats["unique_hangs"])
                if "bitmap_cvg" in stats:
                    # Extract percentage from string like "12.34%"
                    coverage_str = stats["bitmap_cvg"].rstrip("%")
                    try:
                        self.session.coverage_edges = float(coverage_str)
                    except Exception:
                        pass

            except Exception as e:
                print(f"Error parsing fuzzer stats: {e}")

        # Check if fuzzing is still running
        if self.session.is_running:
            for process in self.processes:
                if process.poll() is not None:  # Process has terminated
                    self.processes.remove(process)

            if not self.processes:  # All processes have terminated
                self.session.is_running = False
                self.session.end_time = datetime.datetime.now()
                self.session.elapsed_time = int(
                    (self.session.end_time - self.session.start_time).total_seconds()
                )

        # Parse crashes
        self.session.crashes = self.parse_crashes()

        # Create status dictionary
        status = {
            "is_running": self.session.is_running,
            "runtime": int((datetime.datetime.now() - self.session.start_time).total_seconds()),
            "execs_total": self.session.total_execs,
            "execs_per_sec": self.session.execs_per_sec,
            "unique_crashes": self.session.unique_crashes,
            "unique_hangs": self.session.unique_hangs,
            "coverage": self.session.coverage_edges / 100.0 if self.session.coverage_edges else 0.0,
            "crashes": [c.id for c in self.session.crashes],
        }

        return status

    def minimize_corpus(self) -> bool:
        """Minimize the fuzzing corpus using afl-cmin.

        Returns:
            True if minimization was successful, False otherwise
        """
        if not self.session:
            return False

        # Check if input directory exists (typically, sync/...)
        queue_dir = os.path.join(self.session.output_dir, "queue")
        if not os.path.isdir(queue_dir):
            return False

        # Create a temporary directory for minimized corpus
        min_dir = os.path.join(self.session.output_dir, "minimized")
        os.makedirs(min_dir, exist_ok=True)

        # Run afl-cmin
        try:
            cmd = [
                self.afl_cmin,
                "-i",
                queue_dir,
                "-o",
                min_dir,
                "--",
                self.session.binary_path,
                "@@",
            ]

            result = subprocess.run(cmd, capture_output=True, text=True)

            if result.returncode != 0:
                print(f"Error minimizing corpus: {result.stderr}")
                return False

            # Replace queue with minimized corpus
            backup_dir = os.path.join(self.session.output_dir, "queue.bak")
            os.rename(queue_dir, backup_dir)
            os.rename(min_dir, queue_dir)

            return True

        except Exception as e:
            print(f"Error minimizing corpus: {e}")
            return False

    def replay_testcase(self, testcase_path: str) -> Dict[str, Any]:
        """Replay a specific testcase.

        Args:
            testcase_path: Path to the testcase file

        Returns:
            Dictionary with replay results
        """
        if not self.session:
            return {"error": "No fuzzing session active"}

        if not os.path.isfile(testcase_path):
            return {"error": f"Testcase file not found: {testcase_path}"}

        # Run the target binary with the testcase
        try:
            cmd = [self.session.binary_path, testcase_path]

            process = subprocess.run(
                cmd,
                capture_output=True,
                timeout=5,  # Add a timeout to prevent hanging
            )

            result = {
                "returncode": process.returncode,
                "stdout": process.stdout.decode("utf-8", errors="replace"),
                "stderr": process.stderr.decode("utf-8", errors="replace"),
                "crashed": process.returncode < 0 or process.returncode > 128,
            }

            # If process crashed with a signal, add signal information
            if process.returncode < 0:
                signal_num = -process.returncode
                result["signal"] = signal_num
                result["signal_name"] = self._get_signal_name(signal_num)

            return result

        except subprocess.TimeoutExpired:
            return {"returncode": -1, "stdout": "", "stderr": "", "crashed": True, "timeout": True}
        except Exception as e:
            return {"error": str(e)}

    def _get_signal_name(self, signal_num: int) -> str:
        """Get the name of a signal.

        Args:
            signal_num: Signal number

        Returns:
            Signal name
        """
        signal_names = {
            signal.SIGABRT: "SIGABRT",
            signal.SIGALRM: "SIGALRM",
            signal.SIGBUS: "SIGBUS",
            signal.SIGCHLD: "SIGCHLD",
            signal.SIGCONT: "SIGCONT",
            signal.SIGFPE: "SIGFPE",
            signal.SIGHUP: "SIGHUP",
            signal.SIGILL: "SIGILL",
            signal.SIGINT: "SIGINT",
            signal.SIGIO: "SIGIO",
            signal.SIGKILL: "SIGKILL",
            signal.SIGPIPE: "SIGPIPE",
            signal.SIGPROF: "SIGPROF",
            signal.SIGQUIT: "SIGQUIT",
            signal.SIGSEGV: "SIGSEGV",
            signal.SIGSTOP: "SIGSTOP",
            signal.SIGSYS: "SIGSYS",
            signal.SIGTERM: "SIGTERM",
            signal.SIGTRAP: "SIGTRAP",
            signal.SIGTSTP: "SIGTSTP",
            signal.SIGTTIN: "SIGTTIN",
            signal.SIGTTOU: "SIGTTOU",
            signal.SIGURG: "SIGURG",
            signal.SIGUSR1: "SIGUSR1",
            signal.SIGUSR2: "SIGUSR2",
            signal.SIGVTALRM: "SIGVTALRM",
            signal.SIGWINCH: "SIGWINCH",
            signal.SIGXCPU: "SIGXCPU",
            signal.SIGXFSZ: "SIGXFSZ",
        }

        return signal_names.get(signal_num, f"UNKNOWN({signal_num})")
