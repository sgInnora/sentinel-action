"""
Enhanced r2pipe wrapper with improved error handling and caching.

This module provides an enhanced wrapper around r2pipe with better error handling,
command caching, comprehensive command history, and additional utility methods for
common operations. It also includes performance optimizations and detailed debugging
capabilities for advanced analysis tasks.
"""

import hashlib
import json
import logging
import os
import re
import subprocess
import tempfile
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Iterator
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


try:
    import r2pipe

    HAS_R2PIPE = True
except ImportError:
    HAS_R2PIPE = False

from .utils import check_radare2_installed, get_radare2_version, parse_r2_json


# Configure module logger
logger = logging.getLogger(__name__)


class R2WrapperError(Exception):
    """Exception raised for errors in the R2Wrapper."""

    def __init__(self, message: str, cause: Optional[Exception] = None) -> None:
        """Initialize with message and optional cause.

        Args:
            message: Error message
            cause: Original exception that caused this error
        """
        super().__init__(message)
        self.cause = cause


class R2CommandError(Exception):
    """Exception raised when an r2 command fails."""

    def __init__(
        self,
        command: str,
        message: str,
        output: Optional[str] = None,
        exit_code: Optional[int] = None,
    ):
        """Initialize with command, message, and optional details.

        Args:
            command: The command that failed
            message: Error message
            output: Command output if available
            exit_code: Command exit code if available
        """
        super().__init__(f"Command '{command}' failed: {message}")
        self.command = command
        self.message = message
        self.output = output
        self.exit_code = exit_code


class CommandHistory:
    """Command history tracker for r2 commands.

    This class maintains a history of executed commands, their outputs,
    execution times, and status for debugging and performance analysis.
    """

    def __init__(self, max_size: int = 100) -> None:
        """Initialize command history.

        Args:
            max_size: Maximum number of commands to keep in history
        """
        self.history = deque(maxlen=max_size)
        self.lock = threading.Lock()

    def add(
        self,
        command: str,
        output: str,
        success: bool,
        execution_time: float,
        json_result: bool = False,
    ) -> None:
        """Add a command to the history.

        Args:
            command: Executed command
            output: Command output
            success: Whether the command succeeded
            execution_time: Command execution time in seconds
            json_result: Whether the output was parsed as JSON
        """
        with self.lock:
            entry = {
                "command": command,
                "output_preview": output[:200] + "..." if len(output) > 200 else output,
                "success": success,
                "execution_time": execution_time,
                "timestamp": time.time(),
                "json_result": json_result,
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
            pattern: Regex pattern to match against commands

        Returns:
            Filtered command history
        """
        regexp = re.compile(pattern)
        with self.lock:
            return [entry for entry in self.history if regexp.search(entry["command"])]

    def get_performance_stats(self) -> Dict[str, Any]:
        """Get performance statistics for commands.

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
                    "commands_by_prefix": {},
                }

            # Calculate statistics
            total = len(self.history)
            success_count = sum(1 for entry in self.history if entry["success"])
            execution_times = [entry["execution_time"] for entry in self.history]

            # Group commands by first letter/prefix
            commands_by_prefix = {}
            for entry in self.history:
                cmd = entry["command"].strip()
                prefix = cmd[0] if cmd else "?"
                if prefix not in commands_by_prefix:
                    commands_by_prefix[prefix] = {"count": 0, "total_time": 0, "success_count": 0}
                commands_by_prefix[prefix]["count"] += 1
                commands_by_prefix[prefix]["total_time"] += entry["execution_time"]
                if entry["success"]:
                    commands_by_prefix[prefix]["success_count"] += 1

            # Add average time for each prefix
            for prefix, stats in commands_by_prefix.items():
                stats["avg_time"] = stats["total_time"] / stats["count"]
                stats["success_rate"] = stats["success_count"] / stats["count"]

            return {
                "total_commands": total,
                "success_rate": success_count / total if total > 0 else 0,
                "avg_execution_time": sum(execution_times) / total if total > 0 else 0,
                "max_execution_time": max(execution_times) if execution_times else 0,
                "min_execution_time": min(execution_times) if execution_times else 0,
                "commands_by_prefix": commands_by_prefix,
            }


class AdvancedCache:
    """Advanced caching system for r2 commands.

    Provides more control over caching behavior than a simple LRU cache,
    including time-based expiration, selective caching based on command prefixes,
    and cache persistence to disk for reuse between sessions.
    """

    def __init__(
        self,
        max_size: int = 1000,
        ttl: Optional[int] = 3600,
        persistent: bool = False,
        cache_dir: Optional[str] = None,
        excluded_prefixes: Optional[Set[str]] = None,
    ):
        """Initialize the advanced cache.

        Args:
            max_size: Maximum number of entries in the cache
            ttl: Time-to-live in seconds (None for no expiration)
            persistent: Whether to persist cache to disk
            cache_dir: Directory for persistent cache
            excluded_prefixes: Command prefixes to exclude from caching
        """
        self.cache = OrderedDict()
        self.max_size = max_size
        self.ttl = ttl
        self.persistent = persistent
        self.cache_dir = cache_dir
        self.excluded_prefixes = excluded_prefixes or {"w", "e", "/", "o", "P"}
        self.lock = threading.Lock()

        # Create cache directory if needed
        if self.persistent and not self.cache_dir:
            self.cache_dir = os.path.join(tempfile.gettempdir(), "r2wrapper_cache")
            os.makedirs(self.cache_dir, exist_ok=True)

        # Load persistent cache if available
        if self.persistent and self.cache_dir:
            self._load_persistent_cache()

    def get(self, key: str) -> Optional[Tuple[Any, float]]:
        """Get a value from the cache if it exists and is not expired.

        Args:
            key: Cache key

        Returns:
            Tuple of (value, timestamp) or None if not found or expired
        """
        with self.lock:
            # Check if key is in cache
            if key not in self.cache:
                return None

            value, timestamp = self.cache[key]

            # Check expiration
            if self.ttl is not None and time.time() - timestamp > self.ttl:
                # Expired, remove from cache
                del self.cache[key]
                return None

            # Move to end to maintain LRU order
            self.cache.move_to_end(key)

            return (value, timestamp)

    def put(self, key: str, value: Any) -> None:
        """Add a value to the cache.

        Args:
            key: Cache key
            value: Value to cache
        """
        with self.lock:
            # Check if key should be excluded from caching
            if self._should_exclude(key):
                return

            # Add/update the cache
            timestamp = time.time()
            self.cache[key] = (value, timestamp)

            # Move to end to maintain LRU order
            self.cache.move_to_end(key)

            # Evict oldest entries if cache is too large
            while len(self.cache) > self.max_size:
                self.cache.popitem(last=False)

            # Update persistent cache if enabled
            if self.persistent and self.cache_dir:
                self._update_persistent_cache(key, value, timestamp)

    def clear(self) -> None:
        """Clear the cache."""
        with self.lock:
            self.cache.clear()

            # Clear persistent cache if enabled
            if self.persistent and self.cache_dir:
                self._clear_persistent_cache()

    def _should_exclude(self, key: str) -> bool:
        """Check if a key should be excluded from caching.

        Args:
            key: Cache key

        Returns:
            True if key should be excluded, False otherwise
        """
        # Check if key starts with any excluded prefix
        return any(key.startswith(prefix) for prefix in self.excluded_prefixes)

    def _load_persistent_cache(self) -> None:
        """Load persistent cache from disk."""
        if not self.cache_dir:
            return

        index_file = os.path.join(self.cache_dir, "cache_index.json")
        if not os.path.exists(index_file):
            return

        try:
            with open(index_file, encoding="utf-8") as f:
                index = json.load(f)

            for key, entry in index.items():
                cache_file = os.path.join(self.cache_dir, entry["file"])
                timestamp = entry["timestamp"]

                # Skip expired entries
                if self.ttl is not None and time.time() - timestamp > self.ttl:
                    continue

                # Skip if the cache file doesn't exist
                if not os.path.exists(cache_file):
                    continue

                # Load the value from the cache file
                try:
                    with open(cache_file, encoding="utf-8") as f:
                        value = f.read()

                    # Add to in-memory cache
                    self.cache[key] = (value, timestamp)
                except Exception as e:
                    logger.warning(f"Failed to load cache entry {key}: {e}")

        except Exception as e:
            logger.warning(f"Failed to load persistent cache: {e}")

    def _update_persistent_cache(self, key: str, value: Any, timestamp: float) -> None:
        """Update persistent cache for a key.

        Args:
            key: Cache key
            value: Value to cache
            timestamp: Timestamp of the cache entry
        """
        if not self.cache_dir:
            return

        # Generate a file name based on the key
        file_name = f"cache_{hashlib.md5(key.encode()).hexdigest()}.txt"  # nosec B324
        cache_file = os.path.join(self.cache_dir, file_name)

        try:
            # Write the value to the cache file
            with open(cache_file, "w", encoding="utf-8") as f:
                f.write(str(value))

            # Update the index
            index_file = os.path.join(self.cache_dir, "cache_index.json")

            # Load existing index or create a new one
            if os.path.exists(index_file):
                with open(index_file, encoding="utf-8") as f:
                    index = json.load(f)
            else:
                index = {}

            # Update the index
            index[key] = {"file": file_name, "timestamp": timestamp}

            # Write the updated index
            with open(index_file, "w", encoding="utf-8") as f:
                json.dump(index, f)

        except Exception as e:
            logger.warning(f"Failed to update persistent cache for {key}: {e}")

    def _clear_persistent_cache(self) -> None:
        """Clear persistent cache."""
        if not self.cache_dir:
            return

        index_file = os.path.join(self.cache_dir, "cache_index.json")
        if os.path.exists(index_file):
            try:
                # Load the index
                with open(index_file, encoding="utf-8") as f:
                    index = json.load(f)

                # Delete cache files
                for key, entry in index.items():
                    cache_file = os.path.join(self.cache_dir, entry["file"])
                    if os.path.exists(cache_file):
                        os.remove(cache_file)

                # Delete the index
                os.remove(index_file)

            except Exception as e:
                logger.warning(f"Failed to clear persistent cache: {e}")


class R2Wrapper:
    """Enhanced wrapper around r2pipe with improved error handling and caching.

    This class provides a robust wrapper around r2pipe with advanced features:
    - Comprehensive command caching with ttl and persistence
    - Detailed error handling and reporting
    - Command history tracking for debugging and performance analysis
    - Automatic recovery from common errors
    - Background command execution for long-running tasks
    - Batch command execution for efficiency
    """

    # Default timeout for commands (seconds)
    DEFAULT_TIMEOUT = 30

    # Commands that are safe to retry
    RETRYABLE_COMMANDS = {"a", "aa", "aaa", "aaaa", "af", "afl", "s", "i", "pd", "pdf"}

    # Commands that produce JSON output
    JSON_COMMANDS = {"aflj", "agj", "ij", "isj", "izj", "pdfj", "iEj", "iij", "iSj"}

    def __init__(
        self,
        path: Optional[str] = None,
        flags: Optional[List[str]] = None,
        with_cache: bool = True,
        cache_size: int = 1000,
        cache_ttl: Optional[int] = 3600,
        persistent_cache: bool = False,
        debug: bool = False,
        max_retries: int = 3,
        timeout: int = DEFAULT_TIMEOUT,
        history_size: int = 100,
    ) -> None:
        """Initialize the R2Wrapper.

        Args:
            path: Path to the binary file (can be None to initialize empty)
            flags: Additional flags to pass to radare2
            with_cache: Whether to enable command caching
            cache_size: Size of the command cache
            cache_ttl: Time-to-live for cache entries in seconds
            persistent_cache: Whether to persist cache to disk
            debug: Whether to enable debug logging
            max_retries: Maximum number of retries for failed commands
            timeout: Default timeout for commands in seconds
            history_size: Maximum number of commands to keep in history

        Raises:
            ImportError: If r2pipe is not installed
            RuntimeError: If radare2 is not found
        """
        if not HAS_R2PIPE:
            raise ImportError("r2pipe not installed. Install with: pip install r2pipe")

        if not check_radare2_installed():
            raise RuntimeError("Radare2 not found. Please install Radare2 first.")

        # Initialize attributes
        self.path = path
        self.flags = flags or []
        self.r2 = None
        self.with_cache = with_cache
        self.cache_size = cache_size
        self.cache_ttl = cache_ttl
        self.persistent_cache = persistent_cache
        self.debug = debug
        self.max_retries = max_retries
        self.timeout = timeout
        self.version = get_radare2_version()

        # Create command history tracker
        self.history = CommandHistory(max_size=history_size)

        # Create advanced cache if enabled
        if self.with_cache:
            self.cache = AdvancedCache(
                max_size=self.cache_size, ttl=self.cache_ttl, persistent=self.persistent_cache
            )
        else:
            self.cache = None

        # Create lock for thread safety
        self.lock = threading.Lock()

        # Track background tasks
        self.background_tasks = {}

        # Initialize r2pipe if path is provided
        if path:
            self._init_r2()

    def __del__(self) -> None:
        """Clean up resources."""
        self.close()

    def close(self) -> None:
        """Close the r2pipe connection and clean up resources."""
        with self.lock:
            if self.r2:
                try:
                    self.r2.quit()
                except Exception as e:
                    if self.debug:
                        logger.debug(f"Error closing r2pipe: {e}")
                self.r2 = None

            # Clear cache if enabled
            if self.cache:
                self.cache.clear()

            # Clear command history
            self.history.clear()

    def _init_r2(self) -> None:
        """Initialize r2pipe with the current settings."""
        # Close any existing r2pipe
        self.close()

        try:
            # Prepare flags for r2pipe
            r2_flags = self.flags.copy()

            # Open r2pipe
            if self.debug:
                logger.debug(f"Opening r2pipe for: {self.path}")

            self.r2 = r2pipe.open(self.path, flags=r2_flags)

            # Initialize with common settings
            self._initialize_settings()

            if self.debug:
                logger.debug("r2pipe initialized successfully")
        except Exception as e:
            error_msg = f"Failed to initialize r2pipe: {e}"
            logger.error(error_msg)
            raise R2WrapperError(error_msg)

    def _initialize_settings(self) -> None:
        """Initialize common radare2 settings."""
        if not self.r2:
            return

        try:
            # Analysis settings
            self.r2.cmd("e anal.autoname=true")  # Automatically name functions based on imports
            self.r2.cmd("e anal.hasnext=true")  # Continue analysis after each function
            self.r2.cmd("e anal.jmp.ref=true")  # Create references for unconditional jumps

            # String settings
            self.r2.cmd("e bin.strings=true")  # Load strings
            self.r2.cmd("e string.type=C")  # C-style strings

            # UI settings for better output
            self.r2.cmd("e scr.color=false")  # Disable colors in output
            self.r2.cmd("e scr.interactive=false")  # Non-interactive mode
        except Exception as e:
            logger.warning(f"Failed to initialize r2 settings: {e}")

    def open(self, path: str, flags: Optional[List[str]] = None) -> None:
        """Open a binary file.

        Args:
            path: Path to the binary file
            flags: Additional flags to pass to radare2

        Raises:
            R2WrapperError: If opening the file fails
        """
        self.path = path
        if flags:
            self.flags = flags

        # Initialize r2pipe
        self._init_r2()

        # Reset command cache
        self.reset_cache()

    def cmd(
        self,
        command: str,
        json_output: bool = False,
        timeout: Optional[int] = None,
        retry: bool = True,
    ) -> Union[str, Dict, List, None]:
        """Execute a command in radare2 with timeout and retry support.

        Args:
            command: The command to execute
            json_output: Whether to parse the output as JSON
            timeout: Command timeout in seconds (None to use default)
            retry: Whether to retry failed commands

        Returns:
            Command output (parsed as JSON if json_output is True)

        Raises:
            R2CommandError: If the command fails after retries
            R2WrapperError: If r2pipe is not initialized
        """
        if not self.r2:
            raise R2WrapperError("r2pipe not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # Determine if the command can be retried
        command_prefix = command.split()[0] if command else ""
        can_retry = command_prefix in self.RETRYABLE_COMMANDS if retry else False

        # Track start time for performance metrics
        start_time = time.time()
        result = None
        success = False
        last_error = None

        # Determine if the command produces JSON output
        is_json_cmd = any(command.startswith(prefix) for prefix in self.JSON_COMMANDS)
        should_parse_json = json_output or is_json_cmd

        # Check cache for read-only commands
        if self.with_cache and self.cache:
            if not command.startswith(("w", "e", "/", "o", "P")):
                # Check if command is in cache
                cached = self.cache.get(command)
                if cached:
                    value, _ = cached
                    if self.debug:
                        logger.debug(f"Cache hit for command: {command}")

                    # Record in history
                    execution_time = time.time() - start_time
                    self.history.add(
                        command,
                        value[:100] + "..." if len(value) > 100 else value,
                        True,
                        execution_time,
                        is_json_cmd,
                    )

                    # Return cached result
                    if should_parse_json:
                        return parse_r2_json(value)
                    return value

        # Execute command with retries
        retries = self.max_retries if can_retry else 1
        for attempt in range(retries):
            try:
                # Execute command with timeout
                result = self._execute_with_timeout(command, timeout)
                success = True
                break
            except Exception as e:
                last_error = e
                if self.debug:
                    logger.debug(
                        f"Command '{command}' failed (attempt {attempt + 1}/{retries}): {e}"
                    )

                # Don't retry if this is the last attempt
                if attempt + 1 >= retries:
                    break

                # Sleep before retry (with exponential backoff)
                time.sleep(0.5 * (2**attempt))

        # Calculate execution time
        execution_time = time.time() - start_time

        # Record in history
        if result is not None:
            output_preview = result[:100] + "..." if len(result) > 100 else result
            self.history.add(command, output_preview, success, execution_time, should_parse_json)

            # Add to cache if successful and caching is enabled
            if success and self.with_cache and self.cache:
                if not command.startswith(("w", "e", "/", "o", "P")):
                    self.cache.put(command, result)

            # Parse JSON if requested
            if should_parse_json:
                return parse_r2_json(result)

            return result

        # If we get here, all attempts failed
        error_msg = f"Command '{command}' failed after {retries} attempts"
        if last_error:
            error_msg += f": {last_error}"

        # Add failed command to history
        self.history.add(command, error_msg, False, execution_time, False)

        # Raise error
        raise R2CommandError(command, error_msg)

    def _execute_with_timeout(self, command: str, timeout: int) -> str:
        """Execute a command with timeout.

        Args:
            command: Command to execute
            timeout: Timeout in seconds

        Returns:
            Command output

        Raises:
            R2CommandError: If command execution fails or times out
        """
        if not self.r2:
            raise R2WrapperError("r2pipe not initialized")

        if timeout <= 0:
            # Execute without timeout
            return self.r2.cmd(command)

        # Use threading to implement timeout
        result = {"output": None, "error": None}

        def target() -> None:
            try:
                result["output"] = self.r2.cmd(command)
            except Exception as e:
                result["error"] = e

        # Create and start thread
        thread = threading.Thread(target=target)
        thread.daemon = True
        thread.start()

        # Wait for thread to complete with timeout
        thread.join(timeout)

        # Check if thread is still alive (timed out)
        if thread.is_alive():
            error_msg = f"Command '{command}' timed out after {timeout} seconds"
            raise R2CommandError(command, error_msg, exit_code=-1)

        # Check for errors
        if result["error"]:
            error_msg = f"Command execution failed: {result['error']}"
            raise R2CommandError(command, error_msg, output=str(result["error"]))

        # Return the result
        return result["output"] or ""

    def cmdj(
        self, command: str, timeout: Optional[int] = None, retry: bool = True
    ) -> Union[Dict, List, None]:
        """Execute a command and parse the output as JSON.

        Args:
            command: The command to execute (should be a JSON-producing command)
            timeout: Command timeout in seconds (None to use default)
            retry: Whether to retry failed commands

        Returns:
            Parsed JSON output

        Raises:
            R2CommandError: If the command fails or produces invalid JSON
        """
        # Ensure the command ends with 'j' to produce JSON output
        if not command.endswith("j") and not command.endswith("j "):
            command = command + "j"

        # Execute with JSON parsing
        result = self.cmd(command, json_output=True, timeout=timeout, retry=retry)

        # Return parsed result
        return result

    def reset_cache(self) -> None:
        """Reset the command cache."""
        if self.with_cache and self.cache:
            self.cache.clear()
            if self.debug:
                logger.debug("Command cache cleared")

    def run_background_command(
        self, command: str, callback: Optional[Callable[[str, bool], None]] = None
    ) -> str:
        """Run a command in the background.

        Args:
            command: Command to execute
            callback: Optional callback function to call when command completes.
                     The callback receives the output and a success flag.

        Returns:
            Task ID that can be used to check status

        This is useful for long-running commands like analysis that don't need
        to block the main thread.
        """
        task_id = hashlib.md5(f"{command}:{time.time()}".encode()).hexdigest()  # nosec B324

        def task_runner() -> None:
            success = False
            output = ""
            start_time = time.time()

            try:
                # Run the command with default timeout and retry settings
                output = self.cmd(command)
                success = True
            except Exception as e:
                output = f"Error: {e}"
                if self.debug:
                    logger.debug(f"Background command '{command}' failed: {e}")
            finally:
                # Record execution time
                execution_time = time.time() - start_time

                # Update background tasks status
                with self.lock:
                    self.background_tasks[task_id] = {
                        "command": command,
                        "status": "completed" if success else "failed",
                        "output": output,
                        "execution_time": execution_time,
                        "completed_at": time.time(),
                    }

                # Call callback if provided
                if callback:
                    try:
                        callback(output, success)
                    except Exception as e:
                        if self.debug:
                            logger.debug(f"Background command callback failed: {e}")

        # Create initial task entry
        with self.lock:
            self.background_tasks[task_id] = {
                "command": command,
                "status": "running",
                "started_at": time.time(),
            }

        # Start background thread
        thread = threading.Thread(target=task_runner)
        thread.daemon = True
        thread.start()

        return task_id

    def get_background_task_status(self, task_id: str) -> Optional[Dict[str, Any]]:
        """Get the status of a background task.

        Args:
            task_id: Task ID returned by run_background_command

        Returns:
            Task status information or None if task not found
        """
        with self.lock:
            return self.background_tasks.get(task_id)

    def analyze(
        self,
        level: str = "aaa",
        background: bool = False,
        callback: Optional[Callable[[str, bool], None]] = None,
    ) -> Optional[str]:
        """Run analysis at the specified level.

        Args:
            level: Analysis level (e.g., 'a', 'aa', 'aaa', 'aaaa')
            background: Whether to run analysis in the background
            callback: Optional callback function to call when analysis completes
                      (only used if background=True)

        Returns:
            Task ID if running in background, None otherwise
        """
        valid_levels = {"a", "aa", "aaa", "aaaa"}
        if level not in valid_levels:
            logger.warning(f"Invalid analysis level: {level}, using 'aaa' instead")
            level = "aaa"

        if background:
            # Run analysis in the background
            return self.run_background_command(level, callback)
        # Run analysis synchronously
        self.cmd(level, timeout=600)  # Use higher timeout for analysis
        return None

    def batch_execute_json(self, commands: List[str]) -> List[Union[Dict, List, None]]:
        """Execute multiple JSON-producing commands in batch.

        Args:
            commands: List of commands to execute

        Returns:
            List of parsed JSON outputs
        """
        results = []
        for cmd in commands:
            try:
                # Make sure command produces JSON output
                if not cmd.endswith("j"):
                    cmd = cmd + "j"

                # Execute command
                result = self.cmdj(cmd)
                results.append(result)
            except R2CommandError as e:
                logger.warning(f"Command '{cmd}' failed: {e}")
                results.append(None)

        return results

    def get_info(self) -> Dict:
        """Get information about the binary.

        Returns:
            Information about the binary
        """
        # Get basic info
        info = self.cmdj("i")
        bin_info = self.cmdj("ib")

        # Combine and return
        if isinstance(info, dict) and isinstance(bin_info, dict):
            return {**info, "bin": bin_info}
        return {} if not isinstance(info, dict) else info

    def get_functions(self) -> List[Dict]:
        """Get all functions in the binary.

        Returns:
            List of functions with their information
        """
        functions = self.cmdj("afl")

        if not isinstance(functions, list):
            logger.warning("Failed to get functions, unexpected format")
            return []

        return functions

    def get_function_by_name(self, name: str) -> Optional[Dict]:
        """Get a function by name.

        Args:
            name: Function name

        Returns:
            Function information or None if not found
        """
        functions = self.get_functions()

        for function in functions:
            if isinstance(function, dict) and function.get("name") == name:
                return function

        return None

    def get_function_by_address(self, address: int) -> Optional[Dict]:
        """Get a function by address.

        Args:
            address: Function address

        Returns:
            Function information or None if not found
        """
        # Seek to the address and check if it's a function
        self.cmd(f"s {address}")
        function_info = self.cmdj("afij")

        if isinstance(function_info, list) and function_info:
            return function_info[0]

        return None

    def get_disassembly(
        self, address: int, count: int = 10, with_analyze: bool = False
    ) -> List[Dict]:
        """Get disassembly at a specific address.

        Args:
            address: Address to disassemble from
            count: Number of instructions to disassemble
            with_analyze: Whether to analyze function before disassembling

        Returns:
            List of disassembled instructions
        """
        try:
            # Seek to address
            self.cmd(f"s {address}")

            # Analyze function if requested
            if with_analyze:
                self.cmd(f"af @ {address}")

            # Get disassembly
            disasm = self.cmdj(f"pdj {count}")

            if not isinstance(disasm, list):
                logger.warning(f"Failed to disassemble at 0x{address:x}")
                return []

            return disasm
        except R2CommandError as e:
            logger.warning(f"Failed to disassemble at 0x{address:x}: {e}")
            return []

    def get_references_to(self, address: int) -> List[Dict]:
        """Get all references to an address.

        Args:
            address: Address to find references to

        Returns:
            List of references
        """
        self.cmd(f"s {address}")
        refs = self.cmdj("axt")

        if not isinstance(refs, list):
            logger.warning(f"Failed to get references to 0x{address:x}")
            return []

        return refs

    def get_references_from(self, address: int) -> List[Dict]:
        """Get all references from an address.

        Args:
            address: Address to find references from

        Returns:
            List of references
        """
        self.cmd(f"s {address}")
        refs = self.cmdj("axf")

        if not isinstance(refs, list):
            logger.warning(f"Failed to get references from 0x{address:x}")
            return []

        return refs

    def get_strings(self, min_length: int = 4) -> List[Dict]:
        """Get all strings in the binary.

        Args:
            min_length: Minimum string length

        Returns:
            List of strings with their information
        """
        self.cmd(f"e string.min={min_length}")
        strings = self.cmdj("iz")

        if not isinstance(strings, list):
            logger.warning("Failed to get strings")
            return []

        return strings

    def get_imports(self) -> List[Dict]:
        """Get all imports in the binary.

        Returns:
            List of imports
        """
        imports = self.cmdj("ii")

        if not isinstance(imports, list):
            logger.warning("Failed to get imports")
            return []

        return imports

    def get_exports(self) -> List[Dict]:
        """Get all exports in the binary.

        Returns:
            List of exports
        """
        exports = self.cmdj("iE")

        if not isinstance(exports, list):
            logger.warning("Failed to get exports")
            return []

        return exports

    def get_sections(self) -> List[Dict]:
        """Get all sections in the binary.

        Returns:
            List of sections
        """
        sections = self.cmdj("iS")

        if not isinstance(sections, list):
            logger.warning("Failed to get sections")
            return []

        return sections

    def get_entrypoints(self) -> List[Dict]:
        """Get all entrypoints in the binary.

        Returns:
            List of entrypoints
        """
        entrypoints = self.cmdj("ie")

        if not isinstance(entrypoints, list):
            logger.warning("Failed to get entrypoints")
            return []

        return entrypoints

    def search_bytes(self, pattern: str, timeout: Optional[int] = None) -> List[Dict]:
        """Search for a byte pattern in the binary with improved error handling.

        Args:
            pattern: Byte pattern to search for (e.g., "90 90 90 90")
            timeout: Command timeout in seconds (None for default)

        Returns:
            List of matches
        """
        try:
            # Execute search command with timeout
            results = self.cmdj(f"/xj {pattern}", timeout=timeout)

            if not isinstance(results, list):
                logger.warning(
                    f"Failed to search for byte pattern: {pattern}, unexpected result type"
                )
                return []

            return results
        except R2CommandError as e:
            logger.warning(f"Failed to search for byte pattern: {pattern}: {e}")
            return []

    def search_string(self, pattern: str, timeout: Optional[int] = None) -> List[Dict]:
        """Search for a string pattern in the binary with improved error handling.

        Args:
            pattern: String pattern to search for
            timeout: Command timeout in seconds (None for default)

        Returns:
            List of matches
        """
        try:
            # Make sure pattern is properly quoted
            if " " in pattern and not (pattern.startswith('"') and pattern.endswith('"')):
                pattern = f'"{pattern}"'

            # Execute search command with timeout
            results = self.cmdj(f"/j {pattern}", timeout=timeout)

            if not isinstance(results, list):
                logger.warning(
                    f"Failed to search for string pattern: {pattern}, unexpected result type"
                )
                return []

            return results
        except R2CommandError as e:
            logger.warning(f"Failed to search for string pattern: {pattern}: {e}")
            return []

    def decompile_function(self, address: int) -> str:
        """Decompile a function.

        Args:
            address: Function address

        Returns:
            Decompiled code or empty string if decompilation fails
        """
        # Check if r2dec is available
        plugins = self.cmd("Lc")
        if not plugins or "r2dec" not in plugins:
            logger.warning("r2dec plugin not available, decompilation not possible")
            return ""

        # Seek to function and decompile
        self.cmd(f"s {address}")
        decompiled = self.cmd("pdd")

        if not decompiled or decompiled.startswith("Error"):
            logger.warning(f"Decompilation failed for function at 0x{address:x}")
            return ""

        return decompiled

    def get_function_graph(self, address: int) -> Dict:
        """Get the control flow graph of a function.

        Args:
            address: Function address

        Returns:
            Control flow graph data
        """
        self.cmd(f"s {address}")
        graph = self.cmdj("agj")

        if not isinstance(graph, list) or not graph:
            logger.warning(f"Failed to get graph for function at 0x{address:x}")
            return {}

        return graph[0]

    def get_basic_blocks(self, address: int) -> List[Dict]:
        """Get basic blocks for a function.

        Args:
            address: Function address

        Returns:
            List of basic blocks
        """
        self.cmd(f"s {address}")
        blocks = self.cmdj("abj")

        if not isinstance(blocks, list):
            logger.warning(f"Failed to get basic blocks for function at 0x{address:x}")
            return []

        return blocks

    def read_memory(self, address: int, size: int, timeout: Optional[int] = None) -> bytes:
        """Read memory at a specific address with improved error handling.

        Args:
            address: Memory address
            size: Number of bytes to read
            timeout: Command timeout in seconds (None for default)

        Returns:
            Memory contents
        """
        try:
            # Seek to address
            self.cmd(f"s {address}", timeout=timeout)

            # Read memory
            hex_data = self.cmd(f"p8 {size}", timeout=timeout)

            # Convert to bytes
            return bytes.fromhex(hex_data.strip())
        except (ValueError, R2CommandError) as e:
            logger.warning(f"Failed to read memory at 0x{address:x}: {e}")
            return b""

    def write_memory(self, address: int, data: bytes) -> bool:
        """Write memory at a specific address.

        Args:
            address: Memory address
            data: Data to write

        Returns:
            True if successful, False otherwise
        """
        hex_data = data.hex()
        self.cmd(f"s {address}")
        result = self.cmd(f"wx {hex_data}")

        # Check if write was successful
        written = self.read_memory(address, len(data))
        return written == data

    def write_string(self, address: int, string: str) -> bool:
        """Write a string at a specific address.

        Args:
            address: Memory address
            string: String to write

        Returns:
            True if successful, False otherwise
        """
        self.cmd(f"s {address}")
        result = self.cmd(f"w {string}")

        # Verify by reading back
        read_back = self.cmd(f"ps {len(string)}")
        return read_back == string

    def get_register_profile(self) -> Dict:
        """Get the register profile.

        Returns:
            Register profile information
        """
        profile = self.cmdj("arpj")

        if not isinstance(profile, dict):
            logger.warning("Failed to get register profile")
            return {}

        return profile

    def batch_execute(
        self, commands: List[str], timeout: Optional[int] = None, retry: bool = True
    ) -> List[str]:
        """Execute multiple commands in batch with improved error handling.

        Args:
            commands: List of commands to execute
            timeout: Timeout for each command in seconds (None for default)
            retry: Whether to retry failed commands

        Returns:
            List of command outputs (empty string for failed commands)
        """
        results = []
        for cmd in commands:
            try:
                result = self.cmd(cmd, timeout=timeout, retry=retry)
                results.append(result)
            except R2CommandError as e:
                logger.warning(f"Command '{cmd}' failed: {e}")
                results.append("")

        return results

    def execute_script(self, script_content: str) -> List[str]:
        """Execute a radare2 script.

        Args:
            script_content: Content of the script (one command per line)

        Returns:
            List of outputs from each command
        """
        # Split script into lines and filter out comments and empty lines
        commands = []
        for line in script_content.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                commands.append(line)

        # Execute commands in batch
        return self.batch_execute(commands)

    def get_function_signature(self, address: int) -> Optional[Dict]:
        """Get the signature of a function.

        Args:
            address: Function address

        Returns:
            Function signature information or None if not available
        """
        self.cmd(f"s {address}")
        signature = self.cmdj("afij")

        if isinstance(signature, list) and signature:
            function = signature[0]

            # Extract signature information
            signature_info = {
                "name": function.get("name", ""),
                "signature": function.get("signature", ""),
                "args": function.get("args", []),
                "vars": function.get("vars", []),
                "ret_type": function.get("ret_type", "void"),
                "cc": function.get("cc", "cdecl"),  # Calling convention
                "stack_frame": function.get("stackframe", 0),
            }

            return signature_info

        return None

    def save_project(self, project_file: Optional[str] = None) -> str:
        """Save the current session as a radare2 project.

        Args:
            project_file: Project file path (if None, a temporary file is used)

        Returns:
            Path to the saved project file
        """
        if not project_file:
            # Create a temporary file
            fd, project_file = tempfile.mkstemp(suffix=".r2p")
            os.close(fd)

        # Save project
        self.cmd(f"Ps {project_file}")

        return project_file

    def load_project(self, project_file: str) -> bool:
        """Load a radare2 project.

        Args:
            project_file: Project file path

        Returns:
            True if successful, False otherwise
        """
        if not os.path.exists(project_file):
            logger.warning(f"Project file not found: {project_file}")
            return False

        # Load project
        result = self.cmd(f"Po {project_file}")

        # Check if load was successful
        return "Cannot open project info" not in result
