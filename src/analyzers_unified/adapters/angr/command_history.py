"""
Command history tracker for angr operations.

This module maintains a history of executed operations, their outputs,
execution times, and status for debugging and performance analysis.
"""

import threading
import time
from collections import deque
from typing import Any, Dict, List, Optional, Type


class CommandHistory:
    """Command history tracker for angr operations.

    This class maintains a history of executed operations, their outputs,
    execution times, and status for debugging and performance analysis.
    """

    def __init__(self, max_size: int = 100) -> None:
        """Initialize command history.

        Args:
            max_size: Maximum number of operations to keep in history
        """
        self.history = deque(maxlen=max_size)
        self.lock = threading.Lock()

    def add(
        self,
        command: str,
        output: str,
        success: bool,
        execution_time: float,
        result_type: str = "raw",
    ) -> None:
        """Add an operation to the history.

        Args:
            command: Executed operation name
            output: Operation output
            success: Whether the operation succeeded
            execution_time: Operation execution time in seconds
            result_type: Type of result (raw, json, symbolic, etc.)
        """
        with self.lock:
            entry = {
                "command": command,
                "output_preview": (
                    str(output)[:200] + "..." if len(str(output)) > 200 else str(output)
                ),
                "success": success,
                "execution_time": execution_time,
                "timestamp": time.time(),
                "result_type": result_type,
            }
            self.history.append(entry)

    def get_history(self) -> List[Dict[str, Any]]:
        """Get the command history.

        Returns:
            List of command history entries
        """
        with self.lock:
            return list(self.history)

    def get_last_entry(self) -> Optional[Dict[str, Any]]:
        """Get the last command entry.

        Returns:
            Last command entry or None if history is empty
        """
        with self.lock:
            return self.history[-1] if self.history else None

    def clear(self) -> None:
        """Clear the command history."""
        with self.lock:
            self.history.clear()

    def filter_by_command(self, pattern: str) -> List[Dict[str, Any]]:
        """Filter history by command pattern.

        Args:
            pattern: String pattern to match against commands

        Returns:
            Filtered command history
        """
        with self.lock:
            return [entry for entry in self.history if pattern in entry["command"]]

    def get_performance_stats(self) -> Dict[str, Any]:
        """Get performance statistics for operations.

        Returns:
            Dictionary with performance statistics
        """
        with self.lock:
            if not self.history:
                return {
                    "total_commands": 0,
                    "success_rate": 0,
                    "avg_execution_time": 0,
                    "max_execution_time": 0,
                    "min_execution_time": 0,
                    "commands_by_type": {},
                }

            # Calculate statistics
            total = len(self.history)
            success_count = sum(1 for entry in self.history if entry["success"])
            execution_times = [entry["execution_time"] for entry in self.history]

            # Group operations by type
            commands_by_type = {}
            for entry in self.history:
                cmd_parts = entry["command"].split("(")[0].strip()
                if cmd_parts not in commands_by_type:
                    commands_by_type[cmd_parts] = {"count": 0, "total_time": 0, "success_count": 0}
                commands_by_type[cmd_parts]["count"] += 1
                commands_by_type[cmd_parts]["total_time"] += entry["execution_time"]
                if entry["success"]:
                    commands_by_type[cmd_parts]["success_count"] += 1

            # Add average time for each type
            for cmd_type, stats in commands_by_type.items():
                stats["avg_time"] = stats["total_time"] / stats["count"]
                stats["success_rate"] = stats["success_count"] / stats["count"]

            return {
                "total_commands": total,
                "success_rate": success_count / total if total > 0 else 0,
                "avg_execution_time": sum(execution_times) / total if total > 0 else 0,
                "max_execution_time": max(execution_times) if execution_times else 0,
                "min_execution_time": min(execution_times) if execution_times else 0,
                "commands_by_type": commands_by_type,
            }
