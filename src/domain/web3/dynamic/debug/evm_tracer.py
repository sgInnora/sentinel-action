"""
EVM Tracer Module

This module implements a comprehensive EVM execution tracer that collects
detailed information about EVM execution including opcodes, stack changes,
memory operations, storage access, and gas usage.
"""

import logging
import time
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Type


class TraceLevel(Enum):
    """Trace detail level options"""

    MINIMAL = 0  # Only collect basic execution flow
    STANDARD = 1  # Collect stack, memory, storage (default)
    DETAILED = 2  # Collect everything including gas estimations
    FULL = 3  # Collect everything plus internal state snapshots


class TraceEvent(Enum):
    """Types of trace events"""

    OPCODE = "opcode"  # Opcode execution
    CALL = "call"  # Contract call
    RETURN = "return"  # Return from call
    STORAGE_READ = "sread"  # Storage read
    STORAGE_WRITE = "swrite"  # Storage write
    MEMORY_READ = "mread"  # Memory read
    MEMORY_WRITE = "mwrite"  # Memory write
    LOG = "log"  # Log event
    ERROR = "error"  # Execution error
    GAS = "gas"  # Gas consumption


class EVMTracer:
    """
    EVM Execution Tracer

    Collects detailed trace information during EVM execution including:
    - Opcode execution
    - Stack operations
    - Memory operations
    - Storage access
    - Contract calls
    - Gas usage

    The tracer can be configured to collect different levels of detail
    and can filter events based on address, opcode, or custom criteria.
    """

    def __init__(self, trace_level: TraceLevel = TraceLevel.STANDARD) -> None:
        """
        Initialize the EVM tracer

        Args:
            trace_level: The level of trace detail to collect
        """
        self.logger = logging.getLogger("EVMTracer")
        self.trace_level = trace_level
        self.reset()

        # Configuration options
        self.trace_options = {
            "collect_stack": trace_level.value >= TraceLevel.STANDARD.value,
            "collect_memory": trace_level.value >= TraceLevel.STANDARD.value,
            "collect_storage": trace_level.value >= TraceLevel.STANDARD.value,
            "collect_return_data": trace_level.value >= TraceLevel.STANDARD.value,
            "collect_gas": trace_level.value >= TraceLevel.DETAILED.value,
            "collect_state_snapshots": trace_level.value >= TraceLevel.FULL.value,
        }

        # Filters
        self.address_filter: Set[str] = set()  # If empty, trace all addresses
        self.opcode_filter: Set[str] = set()  # If empty, trace all opcodes

        # Performance tracking
        self.start_time = 0
        self.end_time = 0
        self.total_events = 0

    def reset(self) -> None:
        """Reset the tracer state"""
        # Main trace storage
        self.execution_trace: List[Dict[str, Any]] = []

        # Specialized indexes for quick lookups
        self.storage_access: List[Dict[str, Any]] = []
        self.memory_operations: List[Dict[str, Any]] = []
        self.call_hierarchy: List[Dict[str, Any]] = []
        self.errors: List[Dict[str, Any]] = []

        # Current execution context
        self.current_depth = 0
        self.current_address = ""
        self.current_context = {}

        # Performance metrics
        self.total_events = 0
        self.start_time = 0
        self.end_time = 0

    def configure(self, options: Dict[str, Any]) -> None:
        """
        Configure tracer options

        Args:
            options: Dictionary of configuration options
        """
        # Update trace options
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
            self.trace_options["collect_stack"] = (
                self.trace_level.value >= TraceLevel.STANDARD.value
            )
            self.trace_options["collect_memory"] = (
                self.trace_level.value >= TraceLevel.STANDARD.value
            )
            self.trace_options["collect_storage"] = (
                self.trace_level.value >= TraceLevel.STANDARD.value
            )
            self.trace_options["collect_return_data"] = (
                self.trace_level.value >= TraceLevel.STANDARD.value
            )
            self.trace_options["collect_gas"] = self.trace_level.value >= TraceLevel.DETAILED.value
            self.trace_options["collect_state_snapshots"] = (
                self.trace_level.value >= TraceLevel.FULL.value
            )

        # Update individual trace options if specified
        for key in self.trace_options:
            if key in options:
                self.trace_options[key] = bool(options[key])

        # Configure filters
        if "address_filter" in options:
            self.address_filter = set(options["address_filter"])

        if "opcode_filter" in options:
            self.opcode_filter = set(options["opcode_filter"])

    def start_tracing(self) -> None:
        """Start the tracing session"""
        self.reset()
        self.start_time = time.time()
        self.logger.debug("EVM tracing started")

    def stop_tracing(self) -> None:
        """Stop the tracing session"""
        self.end_time = time.time()
        self.logger.debug(
            f"EVM tracing stopped. Collected {self.total_events} events in {self.end_time - self.start_time:.4f} seconds"
        )

    def should_trace_address(self, address: str) -> bool:
        """
        Check if an address should be traced

        Args:
            address: Contract address

        Returns:
            True if the address should be traced, False otherwise
        """
        # If no address filter is set, trace all addresses
        if not self.address_filter:
            return True

        # Otherwise, check if the address is in the filter
        return address.lower() in self.address_filter

    def should_trace_opcode(self, opcode: str) -> bool:
        """
        Check if an opcode should be traced

        Args:
            opcode: EVM opcode

        Returns:
            True if the opcode should be traced, False otherwise
        """
        # If no opcode filter is set, trace all opcodes
        if not self.opcode_filter:
            return True

        # Otherwise, check if the opcode is in the filter
        return opcode.upper() in self.opcode_filter

    def add_event(self, event_type: TraceEvent, data: Dict[str, Any]) -> int:
        """
        Add a trace event

        Args:
            event_type: Type of event
            data: Event data

        Returns:
            Index of the event in the trace
        """
        event = {
            "type": event_type.value,
            "timestamp": time.time(),
            "depth": self.current_depth,
            "address": self.current_address,
            "data": data,
        }

        # Add to main trace
        event_index = len(self.execution_trace)
        self.execution_trace.append(event)
        self.total_events += 1

        # Add to specialized indexes
        if event_type in (TraceEvent.STORAGE_READ, TraceEvent.STORAGE_WRITE):
            self.storage_access.append(event)
        elif event_type in (TraceEvent.MEMORY_READ, TraceEvent.MEMORY_WRITE):
            self.memory_operations.append(event)
        elif event_type == TraceEvent.CALL:
            self.call_hierarchy.append(event)
            self.current_depth += 1
        elif event_type == TraceEvent.RETURN:
            self.call_hierarchy.append(event)
            self.current_depth -= 1
        elif event_type == TraceEvent.ERROR:
            self.errors.append(event)

        return event_index

    def trace_opcode(
        self, pc: int, opcode: str, gas: int, stack: List[str] = None, memory: List[str] = None
    ) -> int:
        """
        Trace an opcode execution

        Args:
            pc: Program counter
            opcode: Executed opcode
            gas: Gas used
            stack: Current stack state (optional)
            memory: Current memory state (optional)

        Returns:
            Index of the event in the trace
        """
        if not self.should_trace_opcode(opcode):
            return -1

        data = {"pc": pc, "opcode": opcode, "gas": gas}

        # Add stack if requested and available
        if self.trace_options["collect_stack"] and stack is not None:
            data["stack"] = stack

        # Add memory if requested and available
        if self.trace_options["collect_memory"] and memory is not None:
            data["memory"] = memory

        return self.add_event(TraceEvent.OPCODE, data)

    def trace_storage_read(self, address: str, slot: str, value: str) -> int:
        """
        Trace a storage read operation

        Args:
            address: Contract address
            slot: Storage slot
            value: Value read

        Returns:
            Index of the event in the trace
        """
        if not self.should_trace_address(address):
            return -1

        if not self.trace_options["collect_storage"]:
            return -1

        data = {"address": address, "slot": slot, "value": value}

        return self.add_event(TraceEvent.STORAGE_READ, data)

    def trace_storage_write(self, address: str, slot: str, old_value: str, new_value: str) -> int:
        """
        Trace a storage write operation

        Args:
            address: Contract address
            slot: Storage slot
            old_value: Previous value
            new_value: New value

        Returns:
            Index of the event in the trace
        """
        if not self.should_trace_address(address):
            return -1

        if not self.trace_options["collect_storage"]:
            return -1

        data = {"address": address, "slot": slot, "old_value": old_value, "new_value": new_value}

        return self.add_event(TraceEvent.STORAGE_WRITE, data)

    def trace_call(
        self, from_address: str, to_address: str, value: int, gas: int, data: str
    ) -> int:
        """
        Trace a contract call

        Args:
            from_address: Caller address
            to_address: Target address
            value: ETH value sent
            gas: Gas allocated
            data: Call data

        Returns:
            Index of the event in the trace
        """
        if not self.should_trace_address(from_address) and not self.should_trace_address(
            to_address
        ):
            return -1

        call_data = {
            "from": from_address,
            "to": to_address,
            "value": value,
            "gas": gas,
            "data": data,
        }

        # Update current context
        self.current_address = to_address

        return self.add_event(TraceEvent.CALL, call_data)

    def trace_return(self, address: str, gas_used: int, return_data: str) -> int:
        """
        Trace a return from a call

        Args:
            address: Contract address
            gas_used: Gas used
            return_data: Return data

        Returns:
            Index of the event in the trace
        """
        if not self.should_trace_address(address):
            return -1

        return_info = {"address": address, "gas_used": gas_used}

        if self.trace_options["collect_return_data"]:
            return_info["return_data"] = return_data

        # Update current context (return to caller)
        if self.current_depth > 0:
            # This logic is simplified - in a real implementation,
            # we would maintain a call stack to return to the correct address
            self.current_address = (
                self.call_hierarchy[-2]["data"]["from"] if len(self.call_hierarchy) >= 2 else ""
            )

        return self.add_event(TraceEvent.RETURN, return_info)

    def trace_error(
        self, address: str, opcode: str, message: str, pc: int = None, gas_used: int = None
    ) -> int:
        """
        Trace an execution error

        Args:
            address: Contract address
            opcode: Opcode that caused the error
            message: Error message
            pc: Program counter (optional)
            gas_used: Gas used (optional)

        Returns:
            Index of the event in the trace
        """
        if not self.should_trace_address(address):
            return -1

        error_data = {"address": address, "opcode": opcode, "message": message}

        if pc is not None:
            error_data["pc"] = pc

        if gas_used is not None:
            error_data["gas_used"] = gas_used

        return self.add_event(TraceEvent.ERROR, error_data)

    def trace_log(self, address: str, topics: List[str], data: str) -> int:
        """
        Trace a log event (EVM LOG0-LOG4)

        Args:
            address: Contract address
            topics: Log topics
            data: Log data

        Returns:
            Index of the event in the trace
        """
        if not self.should_trace_address(address):
            return -1

        log_data = {"address": address, "topics": topics, "data": data}

        return self.add_event(TraceEvent.LOG, log_data)

    def get_execution_trace(self) -> List[Dict[str, Any]]:
        """
        Get the complete execution trace

        Returns:
            List of all trace events
        """
        return self.execution_trace

    def get_storage_access(self) -> List[Dict[str, Any]]:
        """
        Get storage access records

        Returns:
            List of storage access events
        """
        return self.storage_access

    def get_memory_operations(self) -> List[Dict[str, Any]]:
        """
        Get memory operation records

        Returns:
            List of memory operation events
        """
        return self.memory_operations

    def get_call_hierarchy(self) -> List[Dict[str, Any]]:
        """
        Get call hierarchy

        Returns:
            List of call and return events in sequence
        """
        return self.call_hierarchy

    def get_errors(self) -> List[Dict[str, Any]]:
        """
        Get execution errors

        Returns:
            List of error events
        """
        return self.errors

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get tracing statistics

        Returns:
            Dictionary of statistics
        """
        return {
            "total_events": self.total_events,
            "storage_events": len(self.storage_access),
            "memory_events": len(self.memory_operations),
            "call_events": sum(
                1 for event in self.call_hierarchy if event["type"] == TraceEvent.CALL.value
            ),
            "return_events": sum(
                1 for event in self.call_hierarchy if event["type"] == TraceEvent.RETURN.value
            ),
            "error_events": len(self.errors),
            "trace_duration": self.end_time - self.start_time if self.end_time > 0 else 0,
        }

    def get_trace_summary(self) -> Dict[str, Any]:
        """
        Get a summary of the trace

        Returns:
            Dictionary with trace summary information
        """
        # Get unique addresses
        addresses = set()
        for event in self.execution_trace:
            if "address" in event and event["address"]:
                addresses.add(event["address"])

        # Get opcode frequency
        opcode_frequency = {}
        for event in self.execution_trace:
            if event["type"] == TraceEvent.OPCODE.value:
                opcode = event["data"]["opcode"]
                opcode_frequency[opcode] = opcode_frequency.get(opcode, 0) + 1

        # Get most accessed storage slots
        slot_access = {}
        for event in self.storage_access:
            slot = event["data"]["slot"]
            address = event["data"]["address"]
            key = f"{address}:{slot}"
            slot_access[key] = slot_access.get(key, 0) + 1

        # Sort and get top slots
        top_slots = sorted(
            [(k, v) for k, v in slot_access.items()], key=lambda x: x[1], reverse=True
        )[:10]

        return {
            "addresses": list(addresses),
            "opcode_frequency": opcode_frequency,
            "top_storage_slots": top_slots,
            "max_depth": (
                max([event["depth"] for event in self.execution_trace])
                if self.execution_trace
                else 0
            ),
            "has_errors": len(self.errors) > 0,
            "statistics": self.get_statistics(),
        }
