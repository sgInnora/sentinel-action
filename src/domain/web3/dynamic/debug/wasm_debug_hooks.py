"""
WASM Debug Hooks Module

This module provides debugging hooks for WebAssembly execution,
allowing for tracing, inspection, and analysis of WASM smart contracts.
It supports both standalone WASM runtimes and blockchain-specific WASM
environments like NEAR, Polkadot, and others.
"""

import asyncio
import functools
import json
import logging
import time
from collections.abc import Callable
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Type


class WASMEvent(Enum):
    """Types of WASM trace events"""

    FUNCTION_CALL = "function_call"  # Function call
    FUNCTION_RETURN = "function_return"  # Function return
    MEMORY_READ = "memory_read"  # Memory read
    MEMORY_WRITE = "memory_write"  # Memory write
    GLOBAL_GET = "global_get"  # Global variable read
    GLOBAL_SET = "global_set"  # Global variable write
    TABLE_GET = "table_get"  # Table read
    TABLE_SET = "table_set"  # Table write
    EXPORT_CALL = "export_call"  # Export function call
    IMPORT_CALL = "import_call"  # Import function call
    CONTRACT_CALL = "contract_call"  # Inter-contract call
    ERROR = "error"  # Execution error
    WARNING = "warning"  # Warning
    LOG = "log"  # Log message


class TraceLevel(Enum):
    """Trace detail level options"""

    MINIMAL = 0  # Only track function calls and returns
    STANDARD = 1  # Track memory, globals, and contract calls (default)
    DETAILED = 2  # Track everything and detailed state
    DEBUG = 3  # Full debug information with state snapshots


class WASMDebugHooks:
    """
    WebAssembly Debug Hooks

    Provides debugging hooks and tracing capabilities for WebAssembly execution.
    These hooks can be attached to a WASM runtime to collect execution information.

    Features:
    - Function call/return tracing
    - Memory access tracking
    - Global variable access monitoring
    - Import/export function wrapping
    - Contract call interception
    - Support for blockchain-specific environments
    """

    def __init__(self, trace_level: TraceLevel = TraceLevel.STANDARD) -> None:
        """
        Initialize the WASM Debug Hooks

        Args:
            trace_level: The level of trace detail to collect
        """
        self.logger = logging.getLogger("WASMDebugHooks")
        self.trace_level = trace_level
        self.reset()

        # Configuration options based on trace level
        self.trace_options = {
            "track_memory": trace_level.value >= TraceLevel.STANDARD.value,
            "track_globals": trace_level.value >= TraceLevel.STANDARD.value,
            "track_tables": trace_level.value >= TraceLevel.STANDARD.value,
            "track_imports": trace_level.value >= TraceLevel.STANDARD.value,
            "track_exports": trace_level.value >= TraceLevel.STANDARD.value,
            "track_contract_calls": trace_level.value >= TraceLevel.STANDARD.value,
            "collect_state_snapshots": trace_level.value >= TraceLevel.DEBUG.value,
        }

        # Wrapped imports/exports
        self.wrapped_imports = {}
        self.wrapped_exports = {}

        # Blockchain environment-specific hooks
        self.blockchain_hooks = None

    def reset(self) -> None:
        """Reset debugger state"""
        # Trace data
        self.trace = []
        self.call_stack = []
        self.current_function = None
        self.current_depth = 0

        # Specialized indexes for quick lookups
        self.memory_operations = []
        self.global_operations = []
        self.function_calls = []
        self.contract_calls = []
        self.errors = []
        self.logs = []

        # Runtime information
        self.memory_size = 0
        self.globals = {}
        self.tables = {}
        self.exports = set()
        self.imports = set()

        # Performance tracking
        self.start_time = 0
        self.end_time = 0
        self.total_events = 0

        # Execution state tracking
        self.tracing_active = False
        self.target_functions = set()  # If empty, trace all functions

    def configure(self, options: Dict[str, Any]) -> None:
        """
        Configure debug hooks options

        Args:
            options: Dictionary of configuration options
        """
        # Update trace level if specified
        if "trace_level" in options:
            level_value = options["trace_level"]
            if isinstance(level_value, TraceLevel):
                self.trace_level = level_value
            elif isinstance(level_value, int) and 0 <= level_value <= 3:
                self.trace_level = TraceLevel(level_value)
            else:
                self.logger.warning(f"Invalid trace level: {level_value}, using STANDARD")
                self.trace_level = TraceLevel.STANDARD

            # Update dependent options based on trace level
            self.trace_options["track_memory"] = self.trace_level.value >= TraceLevel.STANDARD.value
            self.trace_options["track_globals"] = (
                self.trace_level.value >= TraceLevel.STANDARD.value
            )
            self.trace_options["track_tables"] = self.trace_level.value >= TraceLevel.STANDARD.value
            self.trace_options["track_imports"] = (
                self.trace_level.value >= TraceLevel.STANDARD.value
            )
            self.trace_options["track_exports"] = (
                self.trace_level.value >= TraceLevel.STANDARD.value
            )
            self.trace_options["track_contract_calls"] = (
                self.trace_level.value >= TraceLevel.STANDARD.value
            )
            self.trace_options["collect_state_snapshots"] = (
                self.trace_level.value >= TraceLevel.DEBUG.value
            )

        # Update individual options if specified
        for key in self.trace_options:
            if key in options:
                self.trace_options[key] = bool(options[key])

        # Set target functions to trace if specified
        if "target_functions" in options:
            self.target_functions = set(options["target_functions"])

    def should_trace_function(self, function_name: str) -> bool:
        """
        Check if a function should be traced

        Args:
            function_name: Name of the function

        Returns:
            True if the function should be traced, False otherwise
        """
        # If no target functions are specified, trace all functions
        if not self.target_functions:
            return True

        # Otherwise, check if the function is in the target set
        return function_name in self.target_functions

    def add_event(self, event_type: WASMEvent, data: Dict[str, Any]) -> int:
        """
        Add a trace event

        Args:
            event_type: Type of event
            data: Event data

        Returns:
            Index of the event in the trace
        """
        if not self.tracing_active:
            return -1

        event = {
            "type": event_type.value,
            "timestamp": time.time(),
            "depth": self.current_depth,
            "function": self.current_function,
            "data": data,
        }

        # Add to main trace
        event_index = len(self.trace)
        self.trace.append(event)
        self.total_events += 1

        # Add to specialized indexes
        if event_type in (WASMEvent.MEMORY_READ, WASMEvent.MEMORY_WRITE):
            self.memory_operations.append(event)
        elif event_type in (WASMEvent.GLOBAL_GET, WASMEvent.GLOBAL_SET):
            self.global_operations.append(event)
        elif event_type in (WASMEvent.FUNCTION_CALL, WASMEvent.FUNCTION_RETURN):
            self.function_calls.append(event)
        elif event_type == WASMEvent.CONTRACT_CALL:
            self.contract_calls.append(event)
        elif event_type == WASMEvent.ERROR:
            self.errors.append(event)
        elif event_type == WASMEvent.LOG:
            self.logs.append(event)

        return event_index

    def hook_function_call(self, function_name: str, params: List[Any] = None) -> int:
        """
        Hook a function call

        Args:
            function_name: Name of the called function
            params: Function parameters (optional)

        Returns:
            Index of the event in the trace
        """
        if not self.should_trace_function(function_name):
            return -1

        # Update call stack
        self.call_stack.append(self.current_function)
        self.current_function = function_name
        self.current_depth += 1

        data = {"function": function_name, "params": params}

        return self.add_event(WASMEvent.FUNCTION_CALL, data)

    def hook_function_return(self, function_name: str, return_value: Any = None) -> int:
        """
        Hook a function return

        Args:
            function_name: Name of the returning function
            return_value: Return value (optional)

        Returns:
            Index of the event in the trace
        """
        if not self.should_trace_function(function_name):
            return -1

        data = {"function": function_name, "return_value": return_value}

        # Update call stack
        if self.call_stack:
            self.current_function = self.call_stack.pop()
        else:
            self.current_function = None

        self.current_depth = max(0, self.current_depth - 1)

        return self.add_event(WASMEvent.FUNCTION_RETURN, data)

    def hook_memory_read(self, offset: int, size: int, value: Any = None) -> int:
        """
        Hook a memory read operation

        Args:
            offset: Memory offset
            size: Size of the read
            value: Value read (optional)

        Returns:
            Index of the event in the trace
        """
        if not self.trace_options["track_memory"]:
            return -1

        data = {"offset": offset, "size": size}

        if value is not None:
            if isinstance(value, bytes):
                data["value"] = value.hex()
            else:
                data["value"] = value

        return self.add_event(WASMEvent.MEMORY_READ, data)

    def hook_memory_write(self, offset: int, size: int, value: Any) -> int:
        """
        Hook a memory write operation

        Args:
            offset: Memory offset
            size: Size of the write
            value: Value written

        Returns:
            Index of the event in the trace
        """
        if not self.trace_options["track_memory"]:
            return -1

        data = {"offset": offset, "size": size}

        if isinstance(value, bytes):
            data["value"] = value.hex()
        else:
            data["value"] = value

        # Update memory size tracking
        if offset + size > self.memory_size:
            self.memory_size = offset + size

        return self.add_event(WASMEvent.MEMORY_WRITE, data)

    def hook_global_get(self, index: int, value: Any = None) -> int:
        """
        Hook a global variable read

        Args:
            index: Global variable index
            value: Value read (optional)

        Returns:
            Index of the event in the trace
        """
        if not self.trace_options["track_globals"]:
            return -1

        data = {"index": index}

        if value is not None:
            data["value"] = value

        # Track global value
        if value is not None:
            self.globals[index] = value

        return self.add_event(WASMEvent.GLOBAL_GET, data)

    def hook_global_set(self, index: int, value: Any) -> int:
        """
        Hook a global variable write

        Args:
            index: Global variable index
            value: Value written

        Returns:
            Index of the event in the trace
        """
        if not self.trace_options["track_globals"]:
            return -1

        data = {"index": index, "value": value, "old_value": self.globals.get(index)}

        # Track global value
        self.globals[index] = value

        return self.add_event(WASMEvent.GLOBAL_SET, data)

    def hook_table_get(self, table_index: int, elem_index: int, value: Any = None) -> int:
        """
        Hook a table read

        Args:
            table_index: Table index
            elem_index: Element index
            value: Value read (optional)

        Returns:
            Index of the event in the trace
        """
        if not self.trace_options["track_tables"]:
            return -1

        data = {"table_index": table_index, "elem_index": elem_index}

        if value is not None:
            data["value"] = value

        return self.add_event(WASMEvent.TABLE_GET, data)

    def hook_table_set(self, table_index: int, elem_index: int, value: Any) -> int:
        """
        Hook a table write

        Args:
            table_index: Table index
            elem_index: Element index
            value: Value written

        Returns:
            Index of the event in the trace
        """
        if not self.trace_options["track_tables"]:
            return -1

        data = {"table_index": table_index, "elem_index": elem_index, "value": value}

        # Track table value
        if table_index not in self.tables:
            self.tables[table_index] = {}

        self.tables[table_index][elem_index] = value

        return self.add_event(WASMEvent.TABLE_SET, data)

    def hook_export_call(self, export_name: str, params: List[Any] = None) -> int:
        """
        Hook an export function call

        Args:
            export_name: Name of the export function
            params: Function parameters (optional)

        Returns:
            Index of the event in the trace
        """
        if not self.trace_options["track_exports"]:
            return -1

        data = {"export_name": export_name, "params": params}

        # Track export
        self.exports.add(export_name)

        # Also log as a function call
        self.hook_function_call(export_name, params)

        return self.add_event(WASMEvent.EXPORT_CALL, data)

    def hook_export_return(self, export_name: str, return_value: Any = None) -> int:
        """
        Hook an export function return

        Args:
            export_name: Name of the export function
            return_value: Return value (optional)

        Returns:
            Index of the event in the trace
        """
        if not self.trace_options["track_exports"]:
            return -1

        # Log as a function return
        return self.hook_function_return(export_name, return_value)

    def hook_import_call(
        self, import_module: str, import_name: str, params: List[Any] = None
    ) -> int:
        """
        Hook an import function call

        Args:
            import_module: Import module name
            import_name: Import function name
            params: Function parameters (optional)

        Returns:
            Index of the event in the trace
        """
        if not self.trace_options["track_imports"]:
            return -1

        data = {"import_module": import_module, "import_name": import_name, "params": params}

        # Track import
        import_key = f"{import_module}.{import_name}"
        self.imports.add(import_key)

        # Also log as a function call
        self.hook_function_call(import_key, params)

        return self.add_event(WASMEvent.IMPORT_CALL, data)

    def hook_import_return(
        self, import_module: str, import_name: str, return_value: Any = None
    ) -> int:
        """
        Hook an import function return

        Args:
            import_module: Import module name
            import_name: Import function name
            return_value: Return value (optional)

        Returns:
            Index of the event in the trace
        """
        if not self.trace_options["track_imports"]:
            return -1

        # Log as a function return
        import_key = f"{import_module}.{import_name}"
        return self.hook_function_return(import_key, return_value)

    def hook_contract_call(
        self, contract_address: str, function_name: str, params: Any = None
    ) -> int:
        """
        Hook a contract-to-contract call

        Args:
            contract_address: Address of the target contract
            function_name: Function being called
            params: Function parameters (optional)

        Returns:
            Index of the event in the trace
        """
        if not self.trace_options["track_contract_calls"]:
            return -1

        data = {
            "contract_address": contract_address,
            "function_name": function_name,
            "params": params,
        }

        return self.add_event(WASMEvent.CONTRACT_CALL, data)

    def hook_contract_return(
        self,
        contract_address: str,
        function_name: str,
        return_value: Any = None,
        success: bool = True,
    ) -> int:
        """
        Hook a contract-to-contract call return

        Args:
            contract_address: Address of the target contract
            function_name: Function that was called
            return_value: Return value (optional)
            success: Whether the call was successful

        Returns:
            Index of the event in the trace
        """
        if not self.trace_options["track_contract_calls"]:
            return -1

        data = {
            "contract_address": contract_address,
            "function_name": function_name,
            "return_value": return_value,
            "success": success,
        }

        # Add as a function return event with special type
        return_event = self.add_event(WASMEvent.FUNCTION_RETURN, data)

        # Also log any errors
        if not success:
            error_data = {
                "message": f"Contract call to {contract_address}.{function_name} failed",
                "contract_address": contract_address,
                "function_name": function_name,
            }
            self.add_event(WASMEvent.ERROR, error_data)

        return return_event

    def hook_error(self, message: str, function: str = None, details: Any = None) -> int:
        """
        Hook an error

        Args:
            message: Error message
            function: Function where the error occurred (optional)
            details: Error details (optional)

        Returns:
            Index of the event in the trace
        """
        data = {"message": message, "function": function or self.current_function}

        if details is not None:
            data["details"] = details

        return self.add_event(WASMEvent.ERROR, data)

    def hook_warning(self, message: str, function: str = None, details: Any = None) -> int:
        """
        Hook a warning

        Args:
            message: Warning message
            function: Function where the warning occurred (optional)
            details: Warning details (optional)

        Returns:
            Index of the event in the trace
        """
        data = {"message": message, "function": function or self.current_function}

        if details is not None:
            data["details"] = details

        return self.add_event(WASMEvent.WARNING, data)

    def hook_log(self, message: str, data: Any = None) -> int:
        """
        Hook a log message

        Args:
            message: Log message
            data: Log data (optional)

        Returns:
            Index of the event in the trace
        """
        log_data = {"message": message}

        if data is not None:
            log_data["data"] = data

        return self.add_event(WASMEvent.LOG, log_data)

    def get_state_snapshot(self) -> Dict[str, Any]:
        """
        Get a snapshot of the current execution state

        Returns:
            Dictionary with current state information
        """
        # Only collect if enabled
        if not self.trace_options["collect_state_snapshots"]:
            return {"enabled": False}

        return {
            "enabled": True,
            "current_function": self.current_function,
            "call_stack": self.call_stack.copy(),
            "memory_size": self.memory_size,
            "globals": self.globals.copy(),
            "tables": {k: v.copy() for k, v in self.tables.items()},
            "time": time.time(),
        }

    async def wrap_import(
        self, import_module: str, import_name: str, import_func: Callable
    ) -> Callable:
        """
        Wrap an import function to trace calls

        Args:
            import_module: Import module name
            import_name: Import function name
            import_func: Original import function

        Returns:
            Wrapped function
        """

        @functools.wraps(import_func)
        async def wrapped_import_func(*args: Any, **kwargs: Any) -> Any:
            # Hook the call
            self.hook_import_call(import_module, import_name, args)

            try:
                # Call the original function
                if asyncio.iscoroutinefunction(import_func):
                    result = await import_func(*args, **kwargs)
                else:
                    result = import_func(*args, **kwargs)

                # Hook the return
                self.hook_import_return(import_module, import_name, result)

                return result
            except Exception as e:
                # Hook any errors
                self.hook_error(str(e), f"{import_module}.{import_name}", {"exception": str(e)})
                raise

        # Save the wrapped function for later use
        import_key = f"{import_module}.{import_name}"
        self.wrapped_imports[import_key] = wrapped_import_func

        return wrapped_import_func

    async def wrap_export(self, export_name: str, export_func: Callable) -> Callable:
        """
        Wrap an export function to trace calls

        Args:
            export_name: Export function name
            export_func: Original export function

        Returns:
            Wrapped function
        """

        @functools.wraps(export_func)
        async def wrapped_export_func(*args: Any, **kwargs: Any) -> Any:
            # Hook the call
            self.hook_export_call(export_name, args)

            try:
                # Call the original function
                if asyncio.iscoroutinefunction(export_func):
                    result = await export_func(*args, **kwargs)
                else:
                    result = export_func(*args, **kwargs)

                # Hook the return
                self.hook_export_return(export_name, result)

                return result
            except Exception as e:
                # Hook any errors
                self.hook_error(str(e), export_name, {"exception": str(e)})
                raise

        # Save the wrapped function for later use
        self.wrapped_exports[export_name] = wrapped_export_func

        return wrapped_export_func

    def start_tracing(self, function_name: str = None) -> None:
        """
        Start tracing execution

        Args:
            function_name: Optional function to start tracing from
        """
        self.reset()
        self.tracing_active = True
        self.start_time = time.time()

        # If a function is specified, set it as the current function
        if function_name:
            self.current_function = function_name

        self.logger.debug("WASM tracing started")

    def stop_tracing(self) -> None:
        """Stop tracing execution"""
        self.tracing_active = False
        self.end_time = time.time()

        self.logger.debug(
            f"WASM tracing stopped. Collected {len(self.trace)} events in {self.end_time - self.start_time:.4f} seconds"
        )

    def clear(self) -> None:
        """Clear trace data"""
        self.reset()

    def get_trace(self) -> List[Dict[str, Any]]:
        """
        Get the complete execution trace

        Returns:
            List of all trace events
        """
        return self.trace

    def get_function_calls(self) -> List[Dict[str, Any]]:
        """
        Get function call events

        Returns:
            List of function call events
        """
        return self.function_calls

    def get_memory_operations(self) -> List[Dict[str, Any]]:
        """
        Get memory operation events

        Returns:
            List of memory operation events
        """
        return self.memory_operations

    def get_global_operations(self) -> List[Dict[str, Any]]:
        """
        Get global variable operation events

        Returns:
            List of global variable operation events
        """
        return self.global_operations

    def get_contract_calls(self) -> List[Dict[str, Any]]:
        """
        Get contract call events

        Returns:
            List of contract call events
        """
        return self.contract_calls

    def get_errors(self) -> List[Dict[str, Any]]:
        """
        Get error events

        Returns:
            List of error events
        """
        return self.errors

    def get_logs(self) -> List[Dict[str, Any]]:
        """
        Get log events

        Returns:
            List of log events
        """
        return self.logs

    def get_call_hierarchy(self) -> Dict[str, Any]:
        """
        Get function call hierarchy

        Returns:
            Dictionary with call hierarchy information
        """
        # Reconstruct call hierarchy from function call/return events
        call_stack = []
        call_tree = {}
        current_path = []

        # Traverse function calls to build tree
        for event in self.function_calls:
            if event["type"] == WASMEvent.FUNCTION_CALL.value:
                function_name = event["data"]["function"]

                # Add node to current path
                if not current_path:
                    # Root call
                    if function_name not in call_tree:
                        call_tree[function_name] = {"calls": {}, "count": 0}
                    call_tree[function_name]["count"] += 1
                    current_path.append(function_name)
                    call_stack.append(function_name)
                else:
                    # Nested call
                    parent = current_path[-1]
                    node = call_tree

                    # Navigate to current position in tree
                    for p in current_path:
                        node = node[p]["calls"]

                    # Add function to tree
                    if function_name not in node:
                        node[function_name] = {"calls": {}, "count": 0}
                    node[function_name]["count"] += 1

                    current_path.append(function_name)
                    call_stack.append(function_name)

            elif event["type"] == WASMEvent.FUNCTION_RETURN.value:
                # Return from function
                if call_stack:
                    call_stack.pop()
                    if current_path:
                        current_path.pop()

        return call_tree

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get tracing statistics

        Returns:
            Dictionary of statistics
        """
        return {
            "total_events": self.total_events,
            "function_calls": len(
                [e for e in self.function_calls if e["type"] == WASMEvent.FUNCTION_CALL.value]
            ),
            "function_returns": len(
                [e for e in self.function_calls if e["type"] == WASMEvent.FUNCTION_RETURN.value]
            ),
            "memory_reads": len(
                [e for e in self.memory_operations if e["type"] == WASMEvent.MEMORY_READ.value]
            ),
            "memory_writes": len(
                [e for e in self.memory_operations if e["type"] == WASMEvent.MEMORY_WRITE.value]
            ),
            "global_reads": len(
                [e for e in self.global_operations if e["type"] == WASMEvent.GLOBAL_GET.value]
            ),
            "global_writes": len(
                [e for e in self.global_operations if e["type"] == WASMEvent.GLOBAL_SET.value]
            ),
            "contract_calls": len(self.contract_calls),
            "errors": len(self.errors),
            "logs": len(self.logs),
            "trace_duration": self.end_time - self.start_time if self.end_time > 0 else 0,
            "unique_functions": len(
                set(
                    e["data"]["function"]
                    for e in self.function_calls
                    if e["type"] == WASMEvent.FUNCTION_CALL.value and "function" in e["data"]
                )
            ),
            "unique_imports": len(self.imports),
            "unique_exports": len(self.exports),
            "memory_size": self.memory_size,
            "global_count": len(self.globals),
        }

    def analyze_memory_access_patterns(self) -> Dict[str, Any]:
        """
        Analyze memory access patterns

        Returns:
            Analysis of memory access patterns
        """
        if not self.memory_operations:
            return {"message": "No memory operations recorded"}

        # Collect memory reads and writes
        reads = [e for e in self.memory_operations if e["type"] == WASMEvent.MEMORY_READ.value]
        writes = [e for e in self.memory_operations if e["type"] == WASMEvent.MEMORY_WRITE.value]

        # Find hot memory regions
        read_regions = {}
        write_regions = {}

        # Group by 64-byte regions
        region_size = 64

        for read in reads:
            offset = read["data"].get("offset", 0)
            size = read["data"].get("size", 0)

            # Calculate affected regions
            start_region = offset // region_size
            end_region = (offset + size - 1) // region_size if size > 0 else start_region

            for region in range(start_region, end_region + 1):
                if region not in read_regions:
                    read_regions[region] = {"count": 0, "bytes": 0, "addresses": set()}
                read_regions[region]["count"] += 1
                read_regions[region]["bytes"] += min(
                    region_size, offset + size - region * region_size
                )
                read_regions[region]["addresses"].add(offset)

        for write in writes:
            offset = write["data"].get("offset", 0)
            size = write["data"].get("size", 0)

            # Calculate affected regions
            start_region = offset // region_size
            end_region = (offset + size - 1) // region_size if size > 0 else start_region

            for region in range(start_region, end_region + 1):
                if region not in write_regions:
                    write_regions[region] = {"count": 0, "bytes": 0, "addresses": set()}
                write_regions[region]["count"] += 1
                write_regions[region]["bytes"] += min(
                    region_size, offset + size - region * region_size
                )
                write_regions[region]["addresses"].add(offset)

        # Convert sets to lists for JSON serialization
        for region_data in read_regions.values():
            region_data["addresses"] = list(region_data["addresses"])

        for region_data in write_regions.values():
            region_data["addresses"] = list(region_data["addresses"])

        # Find top regions
        top_read_regions = sorted(
            [(region, data["count"]) for region, data in read_regions.items()],
            key=lambda x: x[1],
            reverse=True,
        )[:5]

        top_write_regions = sorted(
            [(region, data["count"]) for region, data in write_regions.items()],
            key=lambda x: x[1],
            reverse=True,
        )[:5]

        # Find read-after-write patterns
        raw_patterns = []

        # Create a map of writes by address
        writes_by_address = {}
        for i, write in enumerate(writes):
            offset = write["data"].get("offset", 0)
            if offset not in writes_by_address:
                writes_by_address[offset] = []
            writes_by_address[offset].append((i, write))

        # Look for reads that follow writes to the same address
        for i, read in enumerate(reads):
            offset = read["data"].get("offset", 0)

            if offset in writes_by_address:
                # Find writes that happened before this read
                prior_writes = [
                    (i_w, w)
                    for i_w, w in writes_by_address[offset]
                    if self.trace.index(w) < self.trace.index(read)
                ]

                if prior_writes:
                    # Get the most recent write
                    prior_write_idx, prior_write = max(
                        prior_writes, key=lambda x: self.trace.index(x[1])
                    )

                    # Add to patterns
                    raw_patterns.append(
                        {
                            "read_index": i,
                            "write_index": prior_write_idx,
                            "offset": offset,
                            "read_trace_index": self.trace.index(read),
                            "write_trace_index": self.trace.index(prior_write),
                            "time_between": (
                                read["timestamp"] - prior_write["timestamp"]
                                if "timestamp" in read and "timestamp" in prior_write
                                else None
                            ),
                        }
                    )

        return {
            "total_reads": len(reads),
            "total_writes": len(writes),
            "memory_size": self.memory_size,
            "top_read_regions": [
                {
                    "region": region,
                    "start_address": region * region_size,
                    "end_address": (region + 1) * region_size - 1,
                    "access_count": count,
                    "details": read_regions[region],
                }
                for region, count in top_read_regions
            ],
            "top_write_regions": [
                {
                    "region": region,
                    "start_address": region * region_size,
                    "end_address": (region + 1) * region_size - 1,
                    "access_count": count,
                    "details": write_regions[region],
                }
                for region, count in top_write_regions
            ],
            "read_after_write_patterns": raw_patterns[:10],  # Limit to 10 patterns
            "region_size": region_size,
        }

    def analyze_call_patterns(self) -> Dict[str, Any]:
        """
        Analyze function call patterns

        Returns:
            Analysis of function call patterns
        """
        if not self.function_calls:
            return {"message": "No function calls recorded"}

        # Count calls by function
        call_counts = {}
        for event in self.function_calls:
            if event["type"] == WASMEvent.FUNCTION_CALL.value:
                function_name = event["data"].get("function", "unknown")
                if function_name not in call_counts:
                    call_counts[function_name] = 0
                call_counts[function_name] += 1

        # Find top called functions
        top_functions = sorted(
            [(func, count) for func, count in call_counts.items()], key=lambda x: x[1], reverse=True
        )[:10]

        # Reconstruct call chains
        call_chains = []
        current_chain = []

        for event in self.function_calls:
            if event["type"] == WASMEvent.FUNCTION_CALL.value:
                function_name = event["data"].get("function", "unknown")
                current_chain.append(function_name)
            elif event["type"] == WASMEvent.FUNCTION_RETURN.value:
                if current_chain:
                    current_chain.pop()

                # If the chain is empty, we've completed a top-level call
                if not current_chain:
                    call_chains.append(current_chain.copy())

        # Find common chains
        chain_counts = {}
        for chain in call_chains:
            chain_key = "->".join(chain)
            if chain_key not in chain_counts:
                chain_counts[chain_key] = 0
            chain_counts[chain_key] += 1

        top_chains = sorted(
            [(chain, count) for chain, count in chain_counts.items()],
            key=lambda x: x[1],
            reverse=True,
        )[:5]

        return {
            "total_calls": len(
                [e for e in self.function_calls if e["type"] == WASMEvent.FUNCTION_CALL.value]
            ),
            "unique_functions": len(call_counts),
            "top_functions": [
                {"function": func, "call_count": count} for func, count in top_functions
            ],
            "top_chains": [{"chain": chain, "count": count} for chain, count in top_chains],
            "call_hierarchy": self.get_call_hierarchy(),
        }

    def analyze_contract_interactions(self) -> Dict[str, Any]:
        """
        Analyze contract-to-contract interactions

        Returns:
            Analysis of contract interactions
        """
        if not self.contract_calls:
            return {"message": "No contract interactions recorded"}

        # Group by target contract
        contracts = {}
        for event in self.contract_calls:
            contract_address = event["data"].get("contract_address", "unknown")
            if contract_address not in contracts:
                contracts[contract_address] = {"calls": [], "functions": set()}

            function_name = event["data"].get("function_name", "unknown")
            contracts[contract_address]["calls"].append(
                {
                    "function": function_name,
                    "timestamp": event.get("timestamp"),
                    "caller": event.get("function"),
                    "params": event["data"].get("params"),
                }
            )
            contracts[contract_address]["functions"].add(function_name)

        # Convert to serializable format
        contract_summary = []
        for contract, data in contracts.items():
            contract_summary.append(
                {
                    "contract_address": contract,
                    "call_count": len(data["calls"]),
                    "unique_functions": len(data["functions"]),
                    "functions": list(data["functions"]),
                    "first_call": data["calls"][0] if data["calls"] else None,
                    "last_call": data["calls"][-1] if data["calls"] else None,
                }
            )

        # Sort by call count
        contract_summary.sort(key=lambda x: x["call_count"], reverse=True)

        return {
            "total_contract_calls": len(self.contract_calls),
            "unique_contracts": len(contracts),
            "contract_summary": contract_summary,
        }

    def analyze_errors(self) -> Dict[str, Any]:
        """
        Analyze errors

        Returns:
            Analysis of errors
        """
        if not self.errors:
            return {"message": "No errors recorded"}

        # Group errors by function
        error_by_function = {}
        for event in self.errors:
            function_name = event["function"] or "unknown"
            if function_name not in error_by_function:
                error_by_function[function_name] = []

            error_by_function[function_name].append(
                {
                    "message": event["data"].get("message", "Unknown error"),
                    "timestamp": event.get("timestamp"),
                    "details": event["data"].get("details"),
                }
            )

        # Count error types
        error_types = {}
        for event in self.errors:
            message = event["data"].get("message", "Unknown error")
            # Use the first few words as the error type
            error_type = " ".join(message.split()[:3])

            if error_type not in error_types:
                error_types[error_type] = 0
            error_types[error_type] += 1

        # Find most common errors
        top_error_types = sorted(
            [(error_type, count) for error_type, count in error_types.items()],
            key=lambda x: x[1],
            reverse=True,
        )[:5]

        return {
            "total_errors": len(self.errors),
            "unique_error_types": len(error_types),
            "errors_by_function": error_by_function,
            "top_error_types": [
                {"type": error_type, "count": count} for error_type, count in top_error_types
            ],
            "first_error": self.errors[0]["data"] if self.errors else None,
            "last_error": self.errors[-1]["data"] if self.errors else None,
        }

    def generate_summary(self) -> Dict[str, Any]:
        """
        Generate a comprehensive analysis summary

        Returns:
            Dictionary with analysis results
        """
        return {
            "statistics": self.get_statistics(),
            "memory_analysis": self.analyze_memory_access_patterns(),
            "call_analysis": self.analyze_call_patterns(),
            "contract_analysis": self.analyze_contract_interactions(),
            "error_analysis": self.analyze_errors(),
            "globals": {"count": len(self.globals), "values": self.globals},
            "imports": list(self.imports),
            "exports": list(self.exports),
        }

    # Blockchain-specific hooks

    def setup_near_hooks(self) -> None:
        """Setup hooks for NEAR blockchain environment"""
        # This would implement specific hooks for NEAR SDK functions
        self.blockchain_hooks = "near"

    def setup_polkadot_hooks(self) -> None:
        """Setup hooks for Polkadot/Substrate environment"""
        # This would implement specific hooks for Substrate/ink! functions
        self.blockchain_hooks = "polkadot"

    def setup_eos_hooks(self) -> None:
        """Setup hooks for EOS blockchain environment"""
        # This would implement specific hooks for EOS/EOSIO functions
        self.blockchain_hooks = "eos"
