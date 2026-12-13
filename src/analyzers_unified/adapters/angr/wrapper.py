"""
Enhanced Angr wrapper with improved error handling, caching, and performance optimizations.

This module provides an enhanced wrapper around angr with better error handling,
advanced caching mechanisms, execution timeout control, and additional utility methods
for common operations. It includes performance optimizations for large binaries and
enhanced thread safety for concurrent operations.
"""

import importlib.util
import logging
import os
import threading
import time
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple, Union


try:
    import angr
    import claripy

    HAS_ANGR = True
except ImportError:
    HAS_ANGR = False

from .cache import AdvancedCache
from .command_history import CommandHistory
from .exceptions import AngrCommandError, AngrWrapperError
from .utils import (
    check_angr_installed,
    create_call_graph,
    create_symbolic_state,
    determine_binary_type,
    extract_binary_info,
    get_angr_version,
    get_basic_block_info,
    get_cfg_edges,
    get_function_addresses,
    get_function_info,
    get_function_predecessors,
    get_function_successors,
    get_imports_exports,
    get_strings,
    symbolically_execute_function,
)


logger = logging.getLogger(__name__)


class AngrWrapper:
    """Enhanced wrapper around angr with improved error handling, caching, and performance optimizations."""

    # Default timeout for operations (seconds)
    DEFAULT_TIMEOUT = 60

    # Operations that are safe to retry
    RETRYABLE_OPERATIONS = {
        "get_function_addresses",
        "get_basic_blocks",
        "get_sections",
        "get_imports",
        "get_exports",
        "get_function_info",
    }

    def __init__(
        self,
        path: Optional[str] = None,
        auto_load_libs: bool = False,
        with_cache: bool = True,
        cache_size: int = 500,
        cache_ttl: Optional[int] = 3600,
        persistent_cache: bool = False,
        cache_dir: Optional[str] = None,
        debug: bool = False,
        max_retries: int = 3,
        timeout: int = DEFAULT_TIMEOUT,
        history_size: int = 100,
    ) -> None:
        """Initialize the AngrWrapper.

        Args:
            path: Path to the binary file (can be None to initialize empty)
            auto_load_libs: Whether to automatically load libraries
            with_cache: Whether to enable command caching
            cache_size: Size of the command cache
            cache_ttl: Time-to-live for cache entries in seconds
            persistent_cache: Whether to persist cache to disk
            cache_dir: Directory for persistent cache
            debug: Whether to enable debug logging
            max_retries: Maximum number of retries for failed operations
            timeout: Default timeout for operations in seconds
            history_size: Maximum number of operations to keep in history

        Raises:
            ImportError: If angr is not installed
            RuntimeError: If angr dependencies are not met
        """
        if not HAS_ANGR:
            raise ImportError("angr not installed. Install with: pip install angr")

        if not check_angr_installed():
            raise RuntimeError("angr not found or dependencies not met.")

        # Initialize attributes
        self.path = path
        self.auto_load_libs = auto_load_libs
        self.project = None
        self.with_cache = with_cache
        self.cache_size = cache_size
        self.cache_ttl = cache_ttl
        self.persistent_cache = persistent_cache
        self.cache_dir = cache_dir
        self.debug = debug
        self.max_retries = max_retries
        self.timeout = timeout
        self.version = get_angr_version()

        # Create command history tracker
        self.history = CommandHistory(max_size=history_size)

        # Create advanced cache if enabled
        if self.with_cache:
            self.cache = AdvancedCache(
                max_size=self.cache_size,
                ttl=self.cache_ttl,
                persistent=self.persistent_cache,
                cache_dir=self.cache_dir,
            )
        else:
            self.cache = None

        # Create lock for thread safety
        self.lock = threading.Lock()

        # Track background tasks
        self.background_tasks = {}

        # Initialize angr project if path is provided
        if path:
            self._init_project()

    def __del__(self) -> None:
        """Clean up resources."""
        self.close()

    def close(self) -> None:
        """Close the angr project and clean up resources."""
        with self.lock:
            if self.project:
                # There's no explicit close method for angr projects
                # Just set it to None to allow garbage collection
                self.project = None

            # Clear cache if enabled
            if self.cache:
                self.cache.clear()

            # Clear command history
            self.history.clear()

    def _init_project(self) -> None:
        """Initialize angr project with the current settings."""
        # Close any existing project
        self.close()

        try:
            # Detect file size to determine if we need to adjust settings for large binaries
            file_size = os.path.getsize(self.path) if self.path else 0
            is_large_binary = file_size > 10 * 1024 * 1024  # 10MB threshold

            # Prepare angr options for efficient loading
            options = {}

            # For large binaries, adjust analysis settings
            if is_large_binary:
                if self.debug:
                    logger.debug(
                        f"Loading large binary ({file_size / 1024 / 1024:.2f}MB), adjusting settings"
                    )
                # Add optimizations for large binaries
                options = {
                    "auto_load_libs": False,  # Force disable even if auto_load_libs is True
                    "use_system_libs": False,
                    "load_options": {
                        "except_missing_libs": True,  # Don't error on missing dependencies
                        "load_debug_info": False,  # Skip debug info to save memory
                    },
                }
            else:
                # Regular loading options
                options = {"auto_load_libs": self.auto_load_libs, "use_system_libs": False}

            # Create new project
            if self.debug:
                logger.debug(f"Opening angr project for: {self.path}")

            start_time = time.time()
            self.project = angr.Project(self.path, **options)
            load_time = time.time() - start_time

            # Record in history
            self.history.add(
                command="init_project",
                output=f"Loaded binary: {self.path}",
                success=True,
                execution_time=load_time,
            )

            if self.debug:
                logger.debug(f"angr project initialized successfully in {load_time:.2f}s")
        except Exception as e:
            error_msg = f"Failed to initialize angr project: {e}"
            logger.error(error_msg)

            # Record failure in history
            self.history.add(
                command="init_project",
                output=f"Error: {error_msg}",
                success=False,
                execution_time=time.time() - start_time if "start_time" in locals() else 0,
            )

            raise AngrWrapperError(error_msg, cause=e)

    def open(self, path: str, auto_load_libs: Optional[bool] = None) -> None:
        """Open a binary file.

        Args:
            path: Path to the binary file
            auto_load_libs: Whether to automatically load libraries (if None, use the current setting)

        Raises:
            AngrWrapperError: If opening the file fails
        """
        if not os.path.exists(path):
            raise AngrWrapperError(f"File not found: {path}")

        self.path = path
        if auto_load_libs is not None:
            self.auto_load_libs = auto_load_libs

        # Initialize angr project
        self._init_project()

        # Clear cache
        if self.cache:
            self.cache.clear()

    def run_analysis(
        self,
        analysis_name: str,
        *args: Any,
        timeout: Optional[int] = None,
        background: bool = False,
        callback: Optional[Callable[[Any, bool], None]] = None,
        **kwargs: Any,
    ) -> Any:
        """Run an angr analysis with timeout and background support.

        Args:
            analysis_name: Name of the analysis to run
            *args: Positional arguments for the analysis
            timeout: Timeout for the analysis in seconds (None to use default)
            background: Whether to run the analysis in the background
            callback: Callback function to call when the analysis completes
                     (only used if background=True)
            **kwargs: Keyword arguments for the analysis

        Returns:
            Analysis result, or task_id if running in background

        Raises:
            AngrCommandError: If the analysis fails
            AngrWrapperError: If the project is not initialized
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # Check if the analysis exists
        if not hasattr(self.project.analyses, analysis_name):
            raise AngrCommandError(analysis_name, f"Analysis '{analysis_name}' not found")

        # Get the analysis class
        analysis = getattr(self.project.analyses, analysis_name)

        # Run in background if requested
        if background:
            return self._run_background_analysis(analysis_name, analysis, args, kwargs, callback)

        # Run synchronously with timeout
        return self._execute_with_timeout(
            operation=analysis_name, func=lambda: analysis(*args, **kwargs), timeout=timeout
        )

    def _execute_with_timeout(self, operation: str, func: Callable[[], Any], timeout: int) -> Any:
        """Execute a function with timeout.

        Args:
            operation: Name of the operation for logging/reporting
            func: Function to execute
            timeout: Timeout in seconds

        Returns:
            Function result

        Raises:
            AngrCommandError: If the function execution fails or times out
        """
        if timeout <= 0:
            # Execute without timeout
            start_time = time.time()
            try:
                result = func()
                execution_time = time.time() - start_time

                # Record successful operation
                self.history.add(
                    command=operation,
                    output=str(result)[:200] if result is not None else "None",
                    success=True,
                    execution_time=execution_time,
                )

                return result
            except Exception as e:
                execution_time = time.time() - start_time

                # Record failed operation
                self.history.add(
                    command=operation,
                    output=f"Error: {e}",
                    success=False,
                    execution_time=execution_time,
                )

                raise AngrCommandError(operation, f"Operation failed: {e}")

        # Use threading to implement timeout
        result = {"output": None, "error": None}

        def target() -> None:
            try:
                result["output"] = func()
            except Exception as e:
                result["error"] = e

        # Create and start thread
        thread = threading.Thread(target=target)
        thread.daemon = True
        start_time = time.time()
        thread.start()

        # Wait for thread to complete with timeout
        thread.join(timeout)
        execution_time = time.time() - start_time

        # Check if thread is still alive (timed out)
        if thread.is_alive():
            # Record timeout
            self.history.add(
                command=operation,
                output=f"Operation timed out after {timeout} seconds",
                success=False,
                execution_time=timeout,
            )

            raise AngrCommandError(
                operation, f"Operation timed out after {timeout} seconds", exit_code=-1
            )

        # Check for errors
        if result["error"]:
            # Record error
            self.history.add(
                command=operation,
                output=f"Error: {result['error']}",
                success=False,
                execution_time=execution_time,
            )

            raise AngrCommandError(
                operation, f"Operation failed: {result['error']}", output=str(result["error"])
            )

        # Record success
        self.history.add(
            command=operation,
            output=str(result["output"])[:200] if result["output"] is not None else "None",
            success=True,
            execution_time=execution_time,
        )

        # Return the result
        return result["output"]

    def _run_background_analysis(
        self,
        analysis_name: str,
        analysis_class: Any,
        args: tuple,
        kwargs: dict,
        callback: Optional[Callable[[Any, bool], None]] = None,
    ) -> str:
        """Run an analysis in the background.

        Args:
            analysis_name: Name of the analysis
            analysis_class: Analysis class to instantiate
            args: Positional arguments for the analysis
            kwargs: Keyword arguments for the analysis
            callback: Callback function to call when the analysis completes

        Returns:
            Task ID that can be used to check status
        """
        task_id = hashlib.md5(f"{analysis_name}:{time.time()}".encode()).hexdigest()  # nosec B324

        def task_runner() -> None:
            success = False
            result = None
            start_time = time.time()

            try:
                # Run the analysis
                result = analysis_class(*args, **kwargs)
                success = True
            except Exception as e:
                result = f"Error: {e}"
                if self.debug:
                    logger.debug(f"Background analysis '{analysis_name}' failed: {e}")
            finally:
                # Record execution time
                execution_time = time.time() - start_time

                # Update background tasks status
                with self.lock:
                    self.background_tasks[task_id] = {
                        "analysis": analysis_name,
                        "status": "completed" if success else "failed",
                        "result": result,
                        "execution_time": execution_time,
                        "completed_at": time.time(),
                    }

                # Record in history
                self.history.add(
                    command=f"{analysis_name} (background)",
                    output=str(result)[:200] if result is not None else "None",
                    success=success,
                    execution_time=execution_time,
                )

                # Call callback if provided
                if callback:
                    try:
                        callback(result, success)
                    except Exception as e:
                        if self.debug:
                            logger.debug(f"Background analysis callback failed: {e}")

        # Create initial task entry
        with self.lock:
            self.background_tasks[task_id] = {
                "analysis": analysis_name,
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
            task_id: Task ID returned by run_background_analysis

        Returns:
            Task status information or None if task not found
        """
        with self.lock:
            return self.background_tasks.get(task_id)

    @lru_cache(maxsize=128)
    def _get_info_cached(self) -> Dict[str, Any]:
        """Cached version of extract_binary_info.

        Returns:
            Binary information
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        return extract_binary_info(self.project)

    def get_info(self) -> Dict[str, Any]:
        """Get information about the binary.

        Returns:
            Information about the binary
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        if self.with_cache:
            return self._get_info_cached()
        return extract_binary_info(self.project)

    @lru_cache(maxsize=128)
    def _get_function_addresses_cached(self) -> Set[int]:
        """Cached version of get_function_addresses.

        Returns:
            Set of function addresses
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        return get_function_addresses(self.project)

    def get_function_addresses(self) -> Set[int]:
        """Get all function addresses in the binary.

        Returns:
            Set of function addresses
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Check if CFG is available, if not create one
        if not hasattr(self.project.kb, "functions") or not self.project.kb.functions:
            try:
                cfg = self.project.analyses.CFGFast()
            except Exception as e:
                logger.warning(f"Failed to generate CFG: {e}")
                return set()

        if self.with_cache:
            return self._get_function_addresses_cached()
        return get_function_addresses(self.project)

    @lru_cache(maxsize=128)
    def _get_function_info_cached(self, address: int) -> Dict[str, Any]:
        """Cached version of get_function_info.

        Args:
            address: Function address

        Returns:
            Function information
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        return get_function_info(self.project, address)

    def get_function_info(self, address: int) -> Dict[str, Any]:
        """Get information about a function.

        Args:
            address: Function address

        Returns:
            Function information
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        if self.with_cache:
            return self._get_function_info_cached(address)
        return get_function_info(self.project, address)

    @lru_cache(maxsize=128)
    def _get_basic_block_info_cached(self, address: int) -> Dict[str, Any]:
        """Cached version of get_basic_block_info.

        Args:
            address: Basic block address

        Returns:
            Basic block information
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        return get_basic_block_info(self.project, address)

    def get_basic_block_info(self, address: int) -> Dict[str, Any]:
        """Get information about a basic block.

        Args:
            address: Basic block address

        Returns:
            Basic block information
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        if self.with_cache:
            return self._get_basic_block_info_cached(address)
        return get_basic_block_info(self.project, address)

    @lru_cache(maxsize=128)
    def _get_function_successors_cached(self, address: int) -> Dict[int, List[int]]:
        """Cached version of get_function_successors.

        Args:
            address: Function address

        Returns:
            Mapping of basic block addresses to successor addresses
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        return get_function_successors(self.project, address)

    def get_function_successors(self, address: int) -> Dict[int, List[int]]:
        """Get successors for basic blocks in a function.

        Args:
            address: Function address

        Returns:
            Mapping of basic block addresses to successor addresses
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        if self.with_cache:
            return self._get_function_successors_cached(address)
        return get_function_successors(self.project, address)

    @lru_cache(maxsize=128)
    def _get_function_predecessors_cached(self, address: int) -> Dict[int, List[int]]:
        """Cached version of get_function_predecessors.

        Args:
            address: Function address

        Returns:
            Mapping of basic block addresses to predecessor addresses
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        return get_function_predecessors(self.project, address)

    def get_function_predecessors(self, address: int) -> Dict[int, List[int]]:
        """Get predecessors for basic blocks in a function.

        Args:
            address: Function address

        Returns:
            Mapping of basic block addresses to predecessor addresses
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        if self.with_cache:
            return self._get_function_predecessors_cached(address)
        return get_function_predecessors(self.project, address)

    @lru_cache(maxsize=128)
    def _get_imports_exports_cached(self) -> Dict[str, Dict[str, int]]:
        """Cached version of get_imports_exports.

        Returns:
            Dictionary with imports and exports
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        return get_imports_exports(self.project)

    def get_imports_exports(self) -> Dict[str, Dict[str, int]]:
        """Get imports and exports from the binary.

        Returns:
            Dictionary with imports and exports
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        if self.with_cache:
            return self._get_imports_exports_cached()
        return get_imports_exports(self.project)

    @lru_cache(maxsize=128)
    def _get_strings_cached(self, min_length: int = 4) -> Dict[int, str]:
        """Cached version of get_strings.

        Args:
            min_length: Minimum string length

        Returns:
            Dictionary mapping addresses to strings
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        return get_strings(self.project, min_length)

    def get_strings(self, min_length: int = 4) -> Dict[int, str]:
        """Get all strings in the binary.

        Args:
            min_length: Minimum string length

        Returns:
            Dictionary mapping addresses to strings
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        if self.with_cache:
            return self._get_strings_cached(min_length)
        return get_strings(self.project, min_length)

    def create_symbolic_state(self, address: int) -> "angr.SimState":
        """Create a symbolic state at the given address.

        Args:
            address: Address to create state at

        Returns:
            Symbolic state

        Raises:
            AngrCommandError: If creating the state fails
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        try:
            state = create_symbolic_state(self.project, address)
            if not state:
                raise AngrCommandError(f"Failed to create symbolic state at 0x{address:x}")

            return state
        except Exception as e:
            error_msg = f"Failed to create symbolic state at 0x{address:x}: {e}"
            if self.debug:
                logger.debug(error_msg)
            raise AngrCommandError(error_msg)

    def symbolically_execute_function(
        self,
        address: int,
        max_steps: int = 1000,
        timeout: Optional[int] = None,
        background: bool = False,
        callback: Optional[Callable[[Dict[str, Any], bool], None]] = None,
    ) -> Union[Dict[str, Any], str]:
        """Symbolically execute a function with timeout and background support.

        Args:
            address: Function address
            max_steps: Maximum number of steps to execute
            timeout: Timeout for execution in seconds (None to use default)
            background: Whether to run in the background
            callback: Callback function to call when execution completes
                     (only used if background=True)

        Returns:
            Dictionary with symbolic execution results, or task_id if running in background

        Raises:
            AngrCommandError: If symbolic execution fails
            AngrWrapperError: If the project is not initialized
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # Function to execute
        def execute_func() -> Any:
            result = symbolically_execute_function(self.project, address, max_steps)

            if "error" in result:
                raise AngrCommandError(
                    command=f"symbolically_execute_function(0x{address:x})", message=result["error"]
                )

            return result

        # Run in background if requested
        if background:
            operation_name = f"symbolically_execute_function(0x{address:x})"
            return self._run_background_analysis(
                analysis_name=operation_name,
                analysis_class=execute_func,
                args=(),
                kwargs={},
                callback=callback,
            )

        # Run synchronously with timeout
        return self._execute_with_timeout(
            operation=f"symbolically_execute_function(0x{address:x})",
            func=execute_func,
            timeout=timeout,
        )

    @lru_cache(maxsize=128)
    def _get_call_graph_cached(self) -> Dict[int, List[int]]:
        """Cached version of create_call_graph.

        Returns:
            Call graph as a dictionary mapping caller addresses to callee addresses
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        return create_call_graph(self.project)

    def get_call_graph(self) -> Dict[int, List[int]]:
        """Get call graph for the binary.

        Returns:
            Call graph as a dictionary mapping caller addresses to callee addresses
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Check if CFG is available, if not create one
        if not hasattr(self.project.kb, "functions") or not self.project.kb.functions:
            try:
                cfg = self.project.analyses.CFGFast()
            except Exception as e:
                logger.warning(f"Failed to generate CFG: {e}")
                return {}

        if self.with_cache:
            return self._get_call_graph_cached()
        return create_call_graph(self.project)

    @lru_cache(maxsize=128)
    def _get_references_to_cached(self, address: int) -> List[Dict[str, Any]]:
        """Cached version of get_references_to.

        Args:
            address: Address to find references to

        Returns:
            List of references to the address
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Check if CFG is available, if not create one
        if not hasattr(self.project.kb, "functions") or not self.project.kb.functions:
            try:
                cfg = self.project.analyses.CFGFast()
            except Exception as e:
                logger.warning(f"Failed to generate CFG: {e}")
                return []

        refs = []

        # Check if this is a function
        if address in self.project.kb.functions:
            # Find callers (function calls)
            for caller_addr in self.project.kb.functions.callgraph.predecessors(address):
                if caller_addr is not None:
                    # Try to get the caller function
                    caller_func = self.project.kb.functions.get(caller_addr)
                    if caller_func:
                        # Find the actual call sites
                        for call_site in caller_func.get_call_sites():
                            # Get the target of the call
                            target = caller_func.get_call_target(call_site)
                            if target == address:
                                refs.append(
                                    {"from": call_site, "type": "call", "function": caller_addr}
                                )

        # If this is a data address, find data references
        # This is an approximation, as angr doesn't provide direct data reference tracking
        for func_addr, func in self.project.kb.functions.items():
            # Check if function has blocks
            if hasattr(func, "blocks"):
                for block in func.blocks:
                    # Check each instruction in the block
                    try:
                        for instr in block.capstone.insns:
                            # Check operands for constants that match our address
                            if hasattr(instr, "operands"):
                                for op in instr.operands:
                                    if hasattr(op, "value") and hasattr(op.value, "imm"):
                                        if op.value.imm == address:
                                            refs.append(
                                                {
                                                    "from": instr.address,
                                                    "type": "data",
                                                    "function": func_addr,
                                                }
                                            )
                    except Exception:
                        # Skip any instruction decoding errors
                        pass

        return refs

    def get_references_to(
        self,
        address: int,
        timeout: Optional[int] = None,
        background: bool = False,
        callback: Optional[Callable[[List[Dict[str, Any]], bool], None]] = None,
    ) -> Union[List[Dict[str, Any]], str]:
        """Get all references to an address with timeout and background support.

        Args:
            address: Address to find references to
            timeout: Timeout for operation in seconds (None to use default)
            background: Whether to run in the background
            callback: Callback function to call when operation completes
                     (only used if background=True)

        Returns:
            List of references to the address, or task_id if running in background

        Raises:
            AngrCommandError: If the operation fails
            AngrWrapperError: If the project is not initialized
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # Function to execute
        def execute_func() -> Any:
            if self.with_cache:
                return self._get_references_to_cached(address)
            # Check if CFG is available, if not create one
            if not hasattr(self.project.kb, "functions") or not self.project.kb.functions:
                try:
                    cfg = self.project.analyses.CFGFast()
                except Exception as e:
                    logger.warning(f"Failed to generate CFG: {e}")
                    return []

            refs = []

            # Check if this is a function
            if address in self.project.kb.functions:
                # Find callers (function calls)
                for caller_addr in self.project.kb.functions.callgraph.predecessors(address):
                    if caller_addr is not None:
                        # Try to get the caller function
                        caller_func = self.project.kb.functions.get(caller_addr)
                        if caller_func:
                            # Find the actual call sites
                            for call_site in caller_func.get_call_sites():
                                # Get the target of the call
                                target = caller_func.get_call_target(call_site)
                                if target == address:
                                    refs.append(
                                        {"from": call_site, "type": "call", "function": caller_addr}
                                    )

            # If this is a data address, find data references
            # This is an approximation, as angr doesn't provide direct data reference tracking
            for func_addr, func in self.project.kb.functions.items():
                # Check if function has blocks
                if hasattr(func, "blocks"):
                    for block in func.blocks:
                        # Check each instruction in the block
                        try:
                            for instr in block.capstone.insns:
                                # Check operands for constants that match our address
                                if hasattr(instr, "operands"):
                                    for op in instr.operands:
                                        if hasattr(op, "value") and hasattr(op.value, "imm"):
                                            if op.value.imm == address:
                                                refs.append(
                                                    {
                                                        "from": instr.address,
                                                        "type": "data",
                                                        "function": func_addr,
                                                    }
                                                )
                        except Exception:
                            # Skip any instruction decoding errors
                            pass

            return refs

        # Run in background if requested
        if background:
            operation_name = f"get_references_to(0x{address:x})"
            return self._run_background_analysis(
                analysis_name=operation_name,
                analysis_class=execute_func,
                args=(),
                kwargs={},
                callback=callback,
            )

        # Run synchronously with timeout
        return self._execute_with_timeout(
            operation=f"get_references_to(0x{address:x})", func=execute_func, timeout=timeout
        )

    @lru_cache(maxsize=128)
    def _get_sections_cached(self) -> List[Dict[str, Any]]:
        """Cached version of get_sections.

        Returns:
            List of sections
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        sections = []

        # Add sections from the main object
        for section in self.project.loader.main_object.sections:
            # Skip sections with no data
            if not section.is_readable and not section.is_writable and not section.is_executable:
                continue

            # Create permissions string (rwx)
            permissions = ""
            if section.is_readable:
                permissions += "r"
            if section.is_writable:
                permissions += "w"
            if section.is_executable:
                permissions += "x"

            sections.append(
                {
                    "name": section.name,
                    "vaddr": section.vaddr,
                    "size": section.memsize,
                    "flags": permissions,
                }
            )

        return sections

    def get_sections(
        self,
        timeout: Optional[int] = None,
        background: bool = False,
        callback: Optional[Callable[[List[Dict[str, Any]], bool], None]] = None,
    ) -> Union[List[Dict[str, Any]], str]:
        """Get all sections in the binary with timeout and background support.

        Args:
            timeout: Timeout for operation in seconds (None to use default)
            background: Whether to run in the background
            callback: Callback function to call when operation completes
                     (only used if background=True)

        Returns:
            List of sections, or task_id if running in background

        Raises:
            AngrCommandError: If the operation fails
            AngrWrapperError: If the project is not initialized
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # Function to execute
        def execute_func() -> Any:
            if self.with_cache:
                return self._get_sections_cached()
            sections = []

            # Add sections from the main object
            for section in self.project.loader.main_object.sections:
                # Skip sections with no data
                if (
                    not section.is_readable
                    and not section.is_writable
                    and not section.is_executable
                ):
                    continue

                # Create permissions string (rwx)
                permissions = ""
                if section.is_readable:
                    permissions += "r"
                if section.is_writable:
                    permissions += "w"
                if section.is_executable:
                    permissions += "x"

                sections.append(
                    {
                        "name": section.name,
                        "vaddr": section.vaddr,
                        "size": section.memsize,
                        "flags": permissions,
                    }
                )

            return sections

        # Run in background if requested
        if background:
            operation_name = "get_sections"
            return self._run_background_analysis(
                analysis_name=operation_name,
                analysis_class=execute_func,
                args=(),
                kwargs={},
                callback=callback,
            )

        # Run synchronously with timeout
        return self._execute_with_timeout(
            operation="get_sections", func=execute_func, timeout=timeout
        )

    @lru_cache(maxsize=128)
    def _get_entrypoints_cached(self) -> List[Dict[str, Any]]:
        """Cached version of get_entrypoints.

        Returns:
            List of entrypoints
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        entrypoints = []

        # Add main entry point
        entrypoints.append({"vaddr": self.project.entry, "name": "entry0"})

        return entrypoints

    def get_entrypoints(
        self,
        timeout: Optional[int] = None,
        background: bool = False,
        callback: Optional[Callable[[List[Dict[str, Any]], bool], None]] = None,
    ) -> Union[List[Dict[str, Any]], str]:
        """Get all entrypoints in the binary with timeout and background support.

        Args:
            timeout: Timeout for operation in seconds (None to use default)
            background: Whether to run in the background
            callback: Callback function to call when operation completes
                     (only used if background=True)

        Returns:
            List of entrypoints, or task_id if running in background

        Raises:
            AngrCommandError: If the operation fails
            AngrWrapperError: If the project is not initialized
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # Function to execute
        def execute_func() -> Any:
            if self.with_cache:
                return self._get_entrypoints_cached()
            entrypoints = []

            # Add main entry point
            entrypoints.append({"vaddr": self.project.entry, "name": "entry0"})

            return entrypoints

        # Run in background if requested
        if background:
            operation_name = "get_entrypoints"
            return self._run_background_analysis(
                analysis_name=operation_name,
                analysis_class=execute_func,
                args=(),
                kwargs={},
                callback=callback,
            )

        # Run synchronously with timeout
        return self._execute_with_timeout(
            operation="get_entrypoints", func=execute_func, timeout=timeout
        )

    def read_memory(self, address: int, size: int, timeout: Optional[int] = None) -> bytes:
        """Read memory at a specific address with timeout support.

        Args:
            address: Memory address
            size: Number of bytes to read
            timeout: Timeout for operation in seconds (None to use default)

        Returns:
            Memory contents

        Raises:
            AngrCommandError: If reading memory fails
            AngrWrapperError: If the project is not initialized
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # Function to execute
        def execute_func() -> Any:
            # Create a blank state
            state = self.project.factory.blank_state()

            # Read memory
            mem = state.memory.load(address, size)

            # Convert to concrete value if symbolic
            if state.solver.symbolic(mem):
                # Try to get a concrete solution
                concrete = state.solver.eval(mem, cast_to=bytes)
                return concrete
            # Already concrete
            return state.solver.eval(mem, cast_to=bytes)

        # Run synchronously with timeout
        return self._execute_with_timeout(
            operation=f"read_memory(0x{address:x}, {size})", func=execute_func, timeout=timeout
        )

    def write_memory(self, address: int, data: bytes, timeout: Optional[int] = None) -> bool:
        """Write memory at a specific address with timeout support.

        Args:
            address: Memory address
            data: Data to write
            timeout: Timeout for operation in seconds (None to use default)

        Returns:
            True if successful, False otherwise

        Raises:
            AngrCommandError: If writing memory fails
            AngrWrapperError: If the project is not initialized
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # Function to execute
        def execute_func() -> Any:
            # Create a blank state
            state = self.project.factory.blank_state()

            # Write memory
            state.memory.store(address, data)

            # Verify by reading back
            read_back = state.memory.load(address, len(data))
            concrete = state.solver.eval(read_back, cast_to=bytes)

            return concrete == data

        # Run synchronously with timeout
        return self._execute_with_timeout(
            operation=f"write_memory(0x{address:x}, {len(data)} bytes)",
            func=execute_func,
            timeout=timeout,
        )

    def get_imports(
        self,
        timeout: Optional[int] = None,
        background: bool = False,
        callback: Optional[Callable[[List[Dict[str, Any]], bool], None]] = None,
    ) -> Union[List[Dict[str, Any]], str]:
        """Get all imports in the binary with timeout and background support.

        Args:
            timeout: Timeout for operation in seconds (None to use default)
            background: Whether to run in the background
            callback: Callback function to call when operation completes
                     (only used if background=True)

        Returns:
            List of imports, or task_id if running in background

        Raises:
            AngrCommandError: If the operation fails
            AngrWrapperError: If the project is not initialized
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # Function to execute
        def execute_func() -> Any:
            imp_exp = self.get_imports_exports()
            imports = []

            for name, addr in imp_exp["imports"].items():
                imports.append({"name": name, "plt": addr})

            return imports

        # Run in background if requested
        if background:
            operation_name = "get_imports"
            return self._run_background_analysis(
                analysis_name=operation_name,
                analysis_class=execute_func,
                args=(),
                kwargs={},
                callback=callback,
            )

        # Run synchronously with timeout
        return self._execute_with_timeout(
            operation="get_imports", func=execute_func, timeout=timeout
        )

    def get_exports(
        self,
        timeout: Optional[int] = None,
        background: bool = False,
        callback: Optional[Callable[[List[Dict[str, Any]], bool], None]] = None,
    ) -> Union[List[Dict[str, Any]], str]:
        """Get all exports in the binary with timeout and background support.

        Args:
            timeout: Timeout for operation in seconds (None to use default)
            background: Whether to run in the background
            callback: Callback function to call when operation completes
                     (only used if background=True)

        Returns:
            List of exports, or task_id if running in background

        Raises:
            AngrCommandError: If the operation fails
            AngrWrapperError: If the project is not initialized
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # Function to execute
        def execute_func() -> Any:
            imp_exp = self.get_imports_exports()
            exports = []

            for name, addr in imp_exp["exports"].items():
                exports.append({"name": name, "vaddr": addr})

            return exports

        # Run in background if requested
        if background:
            operation_name = "get_exports"
            return self._run_background_analysis(
                analysis_name=operation_name,
                analysis_class=execute_func,
                args=(),
                kwargs={},
                callback=callback,
            )

        # Run synchronously with timeout
        return self._execute_with_timeout(
            operation="get_exports", func=execute_func, timeout=timeout
        )

    @lru_cache(maxsize=128)
    def _get_functions_cached(self) -> List[Dict[str, Any]]:
        """Cached version of get_functions.

        Returns:
            List of functions
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        function_addrs = self.get_function_addresses()
        functions = []

        for addr in function_addrs:
            func_info = self.get_function_info(addr)
            if func_info:
                functions.append(
                    {
                        "offset": addr,
                        "name": func_info["name"],
                        "is-import": func_info["is_import"],
                        "signature": func_info["signature"],
                        "size": func_info["size"],
                    }
                )

        return functions

    def get_functions(
        self,
        timeout: Optional[int] = None,
        background: bool = False,
        callback: Optional[Callable[[List[Dict[str, Any]], bool], None]] = None,
    ) -> Union[List[Dict[str, Any]], str]:
        """Get all functions in the binary with timeout and background support.

        Args:
            timeout: Timeout for operation in seconds (None to use default)
            background: Whether to run in the background
            callback: Callback function to call when operation completes
                     (only used if background=True)

        Returns:
            List of functions, or task_id if running in background

        Raises:
            AngrCommandError: If the operation fails
            AngrWrapperError: If the project is not initialized
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # Function to execute
        def execute_func() -> Any:
            if self.with_cache:
                return self._get_functions_cached()
            function_addrs = self.get_function_addresses()
            functions = []

            for addr in function_addrs:
                func_info = self.get_function_info(addr)
                if func_info:
                    functions.append(
                        {
                            "offset": addr,
                            "name": func_info["name"],
                            "is-import": func_info["is_import"],
                            "signature": func_info["signature"],
                            "size": func_info["size"],
                        }
                    )

            return functions

        # Run in background if requested
        if background:
            operation_name = "get_functions"
            return self._run_background_analysis(
                analysis_name=operation_name,
                analysis_class=execute_func,
                args=(),
                kwargs={},
                callback=callback,
            )

        # Run synchronously with timeout
        return self._execute_with_timeout(
            operation="get_functions", func=execute_func, timeout=timeout
        )

    @lru_cache(maxsize=128)
    def _get_basic_blocks_cached(self, function_addr: int) -> List[Dict[str, Any]]:
        """Cached version of get_basic_blocks.

        Args:
            function_addr: Function address

        Returns:
            List of basic blocks
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Get function info
        func_info = self.get_function_info(function_addr)
        if not func_info or not func_info.get("basic_blocks"):
            return []

        # Get successor and predecessor mappings
        successors = self.get_function_successors(function_addr)

        blocks = []
        for block_addr in func_info["basic_blocks"]:
            block_info = self.get_basic_block_info(block_addr)
            if not block_info:
                continue

            # Format the block to match the expected structure
            block = {
                "addr": block_addr,
                "size": block_info["size"],
                "ninstr": len(block_info["instructions"]),
                "jump": None,
                "fail": None,
            }

            # Get successors
            if block_addr in successors and successors[block_addr]:
                if len(successors[block_addr]) == 1:
                    # Single successor - unconditional jump
                    block["jump"] = successors[block_addr][0]
                elif len(successors[block_addr]) == 2:
                    # Two successors - conditional jump
                    block["jump"] = successors[block_addr][0]
                    block["fail"] = successors[block_addr][1]

            blocks.append(block)

        return blocks

    def get_basic_blocks(
        self,
        function_addr: int,
        timeout: Optional[int] = None,
        background: bool = False,
        callback: Optional[Callable[[List[Dict[str, Any]], bool], None]] = None,
    ) -> Union[List[Dict[str, Any]], str]:
        """Get all basic blocks in a function with timeout and background support.

        Args:
            function_addr: Function address
            timeout: Timeout for operation in seconds (None to use default)
            background: Whether to run in the background
            callback: Callback function to call when operation completes
                     (only used if background=True)

        Returns:
            List of basic blocks, or task_id if running in background

        Raises:
            AngrCommandError: If the operation fails
            AngrWrapperError: If the project is not initialized
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # Function to execute
        def execute_func() -> Any:
            if self.with_cache:
                return self._get_basic_blocks_cached(function_addr)
            # Get function info
            func_info = self.get_function_info(function_addr)
            if not func_info or not func_info.get("basic_blocks"):
                return []

            # Get successor and predecessor mappings
            successors = self.get_function_successors(function_addr)

            blocks = []
            for block_addr in func_info["basic_blocks"]:
                block_info = self.get_basic_block_info(block_addr)
                if not block_info:
                    continue

                # Format the block to match the expected structure
                block = {
                    "addr": block_addr,
                    "size": block_info["size"],
                    "ninstr": len(block_info["instructions"]),
                    "jump": None,
                    "fail": None,
                }

                # Get successors
                if block_addr in successors and successors[block_addr]:
                    if len(successors[block_addr]) == 1:
                        # Single successor - unconditional jump
                        block["jump"] = successors[block_addr][0]
                    elif len(successors[block_addr]) == 2:
                        # Two successors - conditional jump
                        block["jump"] = successors[block_addr][0]
                        block["fail"] = successors[block_addr][1]

                blocks.append(block)

            return blocks

        # Run in background if requested
        if background:
            operation_name = f"get_basic_blocks(0x{function_addr:x})"
            return self._run_background_analysis(
                analysis_name=operation_name,
                analysis_class=execute_func,
                args=(),
                kwargs={},
                callback=callback,
            )

        # Run synchronously with timeout
        return self._execute_with_timeout(
            operation=f"get_basic_blocks(0x{function_addr:x})", func=execute_func, timeout=timeout
        )

    @lru_cache(maxsize=128)
    def _get_disassembly_cached(self, block_addr: int, count: int = 10) -> List[Dict[str, Any]]:
        """Cached version of get_disassembly.

        Args:
            block_addr: Basic block address
            count: Number of instructions to disassemble

        Returns:
            List of disassembled instructions
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Get basic block info
        block_info = self.get_basic_block_info(block_addr)
        if not block_info:
            return []

        # Format instructions
        instructions = []
        for i, instr in enumerate(block_info["instructions"]):
            if i >= count:
                break

            instructions.append(
                {
                    "offset": instr["address"],
                    "disasm": f"{instr['mnemonic']} {instr['operands']}",
                    "size": len(instr["bytes"]),
                    "bytes": instr["bytes"].hex(),
                }
            )

        return instructions

    def get_disassembly(
        self,
        block_addr: int,
        count: int = 10,
        timeout: Optional[int] = None,
        background: bool = False,
        callback: Optional[Callable[[List[Dict[str, Any]], bool], None]] = None,
    ) -> Union[List[Dict[str, Any]], str]:
        """Get disassembly for a basic block with timeout and background support.

        Args:
            block_addr: Basic block address
            count: Number of instructions to disassemble
            timeout: Timeout for operation in seconds (None to use default)
            background: Whether to run in the background
            callback: Callback function to call when operation completes
                     (only used if background=True)

        Returns:
            List of disassembled instructions, or task_id if running in background

        Raises:
            AngrCommandError: If the operation fails
            AngrWrapperError: If the project is not initialized
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # Function to execute
        def execute_func() -> Any:
            if self.with_cache:
                return self._get_disassembly_cached(block_addr, count)
            # Get basic block info
            block_info = self.get_basic_block_info(block_addr)
            if not block_info:
                return []

            # Format instructions
            instructions = []
            for i, instr in enumerate(block_info["instructions"]):
                if i >= count:
                    break

                instructions.append(
                    {
                        "offset": instr["address"],
                        "disasm": f"{instr['mnemonic']} {instr['operands']}",
                        "size": len(instr["bytes"]),
                        "bytes": instr["bytes"].hex(),
                    }
                )

            return instructions

        # Run in background if requested
        if background:
            operation_name = f"get_disassembly(0x{block_addr:x})"
            return self._run_background_analysis(
                analysis_name=operation_name,
                analysis_class=execute_func,
                args=(),
                kwargs={},
                callback=callback,
            )

        # Run synchronously with timeout
        return self._execute_with_timeout(
            operation=f"get_disassembly(0x{block_addr:x})", func=execute_func, timeout=timeout
        )

    def create_symbolic_variable(self, name: str, size: int, timeout: Optional[int] = None) -> Any:
        """Create a symbolic variable with timeout support.

        Args:
            name: Name of the variable
            size: Size of the variable in bits
            timeout: Timeout for operation in seconds (None to use default)

        Returns:
            Symbolic variable

        Raises:
            AngrCommandError: If creating the variable fails
            AngrWrapperError: If the project is not initialized
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # Function to execute
        def execute_func() -> Any:
            # Create a symbolic variable (BVS)
            return claripy.BVS(name, size)

        # Run synchronously with timeout
        return self._execute_with_timeout(
            operation=f"create_symbolic_variable({name}, {size})",
            func=execute_func,
            timeout=timeout,
        )

    def batch_execute(
        self, commands: List[Dict[str, Any]], timeout: Optional[int] = None
    ) -> List[Any]:
        """Execute multiple commands in batch with timeout support.

        Args:
            commands: List of command dictionaries, each with 'function' and 'args' keys
            timeout: Overall timeout for all commands in seconds (None to use default)

        Returns:
            List of command results

        Raises:
            AngrWrapperError: If the project is not initialized
        """
        if not self.project:
            raise AngrWrapperError("angr project not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # Function to execute
        def execute_func() -> Any:
            results = []
            for cmd in commands:
                try:
                    if "function" not in cmd:
                        raise ValueError("Command must specify a function")

                    func_name = cmd["function"]
                    args = cmd.get("args", [])
                    kwargs = cmd.get("kwargs", {})

                    if not hasattr(self, func_name):
                        raise ValueError(f"Function '{func_name}' not found")

                    func = getattr(self, func_name)
                    result = func(*args, **kwargs)
                    results.append(result)
                except Exception as e:
                    if self.debug:
                        logger.debug(f"Command execution failed: {e}")
                    results.append({"error": str(e)})

            return results

        # Run synchronously with timeout
        return self._execute_with_timeout(
            operation=f"batch_execute({len(commands)} commands)", func=execute_func, timeout=timeout
        )
