"""
Binary Analysis Package (Compatibility Layer)

This package provides compatibility definitions for the refactored
binary analysis architecture. The original core module has been
migrated to the ports/ directory following Hexagonal Architecture.

This file defines the core ProcessManager and related classes that
are expected by the autogdb_adapter and other legacy components.
"""

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class ProcessType(Enum):
    """Process type enumeration"""

    ANALYSIS = "analysis"
    SERVER = "server"
    CLIENT = "client"
    UTILITY = "utility"
    DEBUGGER = "debugger"


class ProcessPriority(Enum):
    """Process priority enumeration"""

    LOW = "low"
    NORMAL = "normal"
    HIGH = "high"
    CRITICAL = "critical"


class ProcessState(Enum):
    """Process state enumeration"""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TERMINATED = "terminated"
    TIMEOUT = "timeout"


@dataclass
class ProcessInfo:
    """Process information"""

    process_id: str
    command: List[str]
    state: ProcessState = ProcessState.PENDING
    pid: Optional[int] = None
    exit_code: Optional[int] = None
    start_time: Optional[float] = None
    end_time: Optional[float] = None
    stdout: List[str] = field(default_factory=list)
    stderr: List[str] = field(default_factory=list)
    owner: str = "unknown"
    options: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ProcessOptions:
    """Process options"""

    process_type: ProcessType = ProcessType.ANALYSIS
    priority: Optional[ProcessPriority] = None
    env: Dict[str, str] = field(default_factory=dict)
    auto_restart: bool = False
    timeout: Optional[float] = None
    cwd: Optional[str] = None
    output_callback: Optional[Callable] = None


# ============================================================================
# Compatibility ProcessManager
# This is a simplified implementation that provides the interface expected
# by autogdb_adapter. The actual implementation has moved to the ports system.
# ============================================================================


class ProcessManager:
    """
    Process Manager - Compatibility Layer

    This class provides a simplified process management interface
    for legacy components that depend on the old binary_analysis module.
    """

    def __init__(
        self,
        max_processes: int = 10,
        monitor_interval: float = 2.0,
        stats_interval: float = 10.0,
    ):
        """
        Initialize Process Manager

        Args:
            max_processes: Maximum number of concurrent processes
            monitor_interval: Interval for process monitoring (seconds)
            stats_interval: Interval for stats collection (seconds)
        """
        self.max_processes = max_processes
        self.monitor_interval = monitor_interval
        self.stats_interval = stats_interval

        self._processes: Dict[str, ProcessInfo] = {}
        self._lock = None  # Simplified - would use threading.RLock in production

        logger.info(f"Compatibility ProcessManager initialized (max={max_processes})")

    def create_process(
        self, command: List[str], options: ProcessOptions, owner: str = "unknown"
    ) -> str:
        """
        Create a new process

        Args:
            command: Command to execute
            options: Process options
            owner: Owner identifier

        Returns:
            Process ID
        """
        process_id = f"proc_{len(self._processes)}_{int(time.time())}"

        process_info = ProcessInfo(
            process_id=process_id,
            command=command,
            state=ProcessState.PENDING,
            owner=owner,
            options={
                "process_type": options.process_type.value if options.process_type else "analysis",
                "priority": options.priority.value if options.priority else "normal",
                "env": options.env,
                "auto_restart": options.auto_restart,
                "timeout": options.timeout,
                "cwd": options.cwd,
            },
        )

        self._processes[process_id] = process_info
        logger.info(f"Created process {process_id} for owner {owner}")

        return process_id

    def get_process(self, process_id: str) -> Optional[ProcessInfo]:
        """
        Get process information

        Args:
            process_id: Process ID

        Returns:
            ProcessInfo or None if not found
        """
        return self._processes.get(process_id)

    def terminate_process(
        self, process_id: str, force: bool = False, timeout: float = 10.0
    ) -> bool:
        """
        Terminate a process

        Args:
            process_id: Process ID
            force: Force termination
            timeout: Timeout for graceful termination

        Returns:
            True if terminated successfully
        """
        process_info = self._processes.get(process_id)
        if not process_info:
            logger.warning(f"Process {process_id} not found")
            return False

        process_info.state = ProcessState.TERMINATED
        process_info.end_time = time.time()

        logger.info(f"Terminated process {process_id}")
        return True

    def get_process_output(self, process_id: str, max_lines: int = 1000) -> tuple:
        """
        Get process output

        Args:
            process_id: Process ID
            max_lines: Maximum lines to return

        Returns:
            (stdout_lines, stderr_lines)
        """
        process_info = self._processes.get(process_id)
        if not process_info:
            return [], []

        return process_info.stdout[-max_lines:], process_info.stderr[-max_lines:]

    def send_input(self, process_id: str, input_data: str) -> bool:
        """
        Send input to process

        Args:
            process_id: Process ID
            input_data: Input data to send

        Returns:
            True if successful
        """
        process_info = self._processes.get(process_id)
        if not process_info:
            return False

        # In a real implementation, this would send to the process stdin
        logger.debug(f"Sent input to process {process_id}")
        return True

    def cleanup_all(self) -> None:
        """Cleanup all processes"""
        for process_id, process_info in list(self._processes.items()):
            if process_info.state == ProcessState.RUNNING:
                process_info.state = ProcessState.TERMINATED
                process_info.end_time = time.time()

        self._processes.clear()
        logger.info("Cleaned up all processes")

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get process statistics

        Returns:
            Statistics dictionary
        """
        stats = {
            "total_processes": len(self._processes),
            "running_count": 0,
            "completed_count": 0,
            "failed_count": 0,
        }

        for process_info in self._processes.values():
            if process_info.state == ProcessState.RUNNING:
                stats["running_count"] += 1
            elif process_info.state == ProcessState.COMPLETED:
                stats["completed_count"] += 1
            elif process_info.state in (
                ProcessState.FAILED,
                ProcessState.TERMINATED,
                ProcessState.TIMEOUT,
            ):
                stats["failed_count"] += 1

        return stats


# Create global instance
process_manager = ProcessManager()

# Export all symbols
__all__ = [
    "ProcessManager",
    "ProcessType",
    "ProcessPriority",
    "ProcessState",
    "ProcessInfo",
    "ProcessOptions",
    "process_manager",
]
