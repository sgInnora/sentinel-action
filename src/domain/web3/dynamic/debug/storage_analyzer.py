"""
Storage Analyzer Module

This module analyzes smart contract storage access patterns and changes
during execution. It identifies important storage slots, detects mapping
access patterns, and looks for security-sensitive storage operations.
"""

import json
import logging
import re
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple


class StorageAccessPattern:
    """Represents a detected pattern of storage access"""

    MAPPING = "mapping"
    ARRAY = "array"
    SINGLE_VAR = "single_variable"
    PACKED_VAR = "packed_variables"
    UNKNOWN = "unknown"

    def __init__(
        self,
        pattern_type: Any,
        slot_base: Optional[Any] = None,
        slot_keys: Optional[Any] = None,
        access_count: int = 0,
        write_count: int = 0,
    ) -> None:
        self.pattern_type = pattern_type  # Type of pattern
        self.slot_base = slot_base  # Base slot (for mappings/arrays)
        self.slot_keys = slot_keys or []  # Keys used to access (for mappings)
        self.access_count = access_count  # Number of times accessed
        self.write_count = write_count  # Number of writes
        self.values = []  # Values stored

    def to_dict(self) -> Any:
        """Convert to dictionary for JSON serialization"""
        return {
            "pattern_type": self.pattern_type,
            "slot_base": self.slot_base,
            "slot_keys": self.slot_keys,
            "access_count": self.access_count,
            "write_count": self.write_count,
            "values": [v.hex() if isinstance(v, bytes) else v for v in self.values],
        }


class SecurityPattern:
    """Security-related storage patterns to detect"""

    # Common slot numbers for sensitive variables
    OWNER_SLOTS = [0, 1, 2]  # Common slots for owner/admin variables
    ACCESS_CONTROL_SLOTS = list(range(5))  # Slots often used for access control

    # Patterns in slot values that might indicate sensitive data
    PATTERNS = {
        "address": r"^0x[0]{24}[a-fA-F0-9]{40}$",  # Typical Ethereum address pattern
        "boolean": r"^0x[0]{62}[01]$",  # Boolean values (0 or 1)
        "small_number": r"^0x[0]{60}[a-fA-F0-9]{1,4}$",  # Small numbers like status codes
        "timestamp": r"^0x[0]{56}[a-fA-F0-9]{8}$",  # Typical timestamp range
    }


class StorageAnalyzer:
    """
    Smart Contract Storage Analyzer

    Analyzes storage access patterns during contract execution to identify:
    - Data structures (mappings, arrays, single variables)
    - Critical state changes
    - Potential security issues related to storage
    - Access control patterns

    This analyzer works with traces produced by the EVMTracer to perform its analysis.
    """

    def __init__(self) -> None:
        """Initialize the storage analyzer"""
        self.logger = logging.getLogger("StorageAnalyzer")
        self.reset()

    def reset(self) -> None:
        """Reset analyzer state"""
        # Storage events from trace
        self.storage_events = []

        # Tracking structures
        self.accessed_slots = set()  # All slots accessed
        self.written_slots = set()  # Slots that were written to
        self.slot_values = {}  # Final values for each slot
        self.slot_access_count = Counter()  # How many times each slot was accessed
        self.slot_write_count = Counter()  # How many times each slot was written
        self.access_sequence = []  # Sequence of storage operations

        # Pattern detection
        self.detected_patterns = {}  # Detected storage patterns
        self.security_findings = []  # Security-related findings

    async def load_trace_events(self, storage_events: List[Dict[str, Any]]) -> None:
        """
        Load storage events from a trace

        Args:
            storage_events: List of storage events from the trace
        """
        self.reset()
        self.storage_events = storage_events

        # Process events
        for event in storage_events:
            event_type = event.get("type", "")
            event_data = event.get("data", {})
            address = event.get("address", "")

            # Extract slot and values
            slot = event_data.get("slot", "")

            if event_type == "sread":
                # Storage read event
                value = event_data.get("value", "")
                self.accessed_slots.add(slot)
                self.slot_access_count[slot] += 1
                self.access_sequence.append(
                    {"type": "read", "address": address, "slot": slot, "value": value}
                )
                # Track latest value seen
                self.slot_values[slot] = value

            elif event_type == "swrite":
                # Storage write event
                old_value = event_data.get("old_value", "")
                new_value = event_data.get("new_value", "")
                self.accessed_slots.add(slot)
                self.written_slots.add(slot)
                self.slot_access_count[slot] += 1
                self.slot_write_count[slot] += 1
                self.access_sequence.append(
                    {
                        "type": "write",
                        "address": address,
                        "slot": slot,
                        "old_value": old_value,
                        "new_value": new_value,
                    }
                )
                # Update latest value
                self.slot_values[slot] = new_value

    def _detect_slot_type(self, slot: str, accesses: List[Dict]) -> str:
        """
        Detect the type of a storage slot based on access patterns

        Args:
            slot: Storage slot
            accesses: List of access events for this slot

        Returns:
            The detected type (mapping, array, single, packed, unknown)
        """
        # Check if slot looks like a hash (indicating mapping)
        if re.match(r"^0x[a-fA-F0-9]{64}$", slot) and len(slot) == 66:
            # Likely a mapping or nested mapping
            return StorageAccessPattern.MAPPING

        # Check if slot seems to be an array
        if re.match(r"^0x[0]{60}[1-9a-fA-F][0-9a-fA-F]*$", slot):
            # Likely an array (base slot + index)
            return StorageAccessPattern.ARRAY

        # Check for low-numbered slots (likely simple storage variables)
        if re.match(r"^0x[0]{63}[0-9a-fA-F]$", slot):
            # Look at the values to see if they seem packed
            values = [access.get("value", access.get("new_value", "0x0")) for access in accesses]

            # Check if values vary in specific byte ranges (indicating packed values)
            byte_changes = defaultdict(set)
            for value in values:
                if isinstance(value, str) and value.startswith("0x"):
                    for i in range(1, len(value) // 2):
                        byte_pos = i * 2
                        if byte_pos < len(value):
                            byte_val = value[byte_pos : byte_pos + 2]
                            byte_changes[i].add(byte_val)

            # If different bytes are changing independently, likely packed
            varying_ranges = [pos for pos, vals in byte_changes.items() if len(vals) > 1]
            if len(varying_ranges) > 1:
                return StorageAccessPattern.PACKED_VAR

            return StorageAccessPattern.SINGLE_VAR

        # Default case
        return StorageAccessPattern.UNKNOWN

    def _analyze_mapping_pattern(self, slot_accesses: Any) -> Dict[str, Any]:
        """
        Analyze mapping access patterns

        Args:
            slot_accesses: Dictionary of all accesses by slot

        Returns:
            Dictionary of detected mapping patterns
        """
        mapping_patterns = {}

        # Group slots that might be related (have similar hashes)
        # This is a simplified approach - real detection would use sophisticated algorithms
        slot_groups = defaultdict(list)

        for slot in slot_accesses.keys():
            # Skip obviously non-mapping slots
            if not re.match(r"^0x[a-fA-F0-9]{64}$", slot) or len(slot) != 66:
                continue

            # For simplicity, we'll group by first 8 bytes which might
            # indicate the mapping's position in storage
            slot_prefix = slot[:10]  # 0x + 8 bytes
            slot_groups[slot_prefix].append(slot)

        # Analyze each potential mapping group
        for prefix, slots in slot_groups.items():
            if len(slots) <= 1:
                continue  # Not enough data to identify a mapping pattern

            # Extract access patterns
            pattern = StorageAccessPattern(
                pattern_type=StorageAccessPattern.MAPPING,
                slot_base=prefix,
                slot_keys=slots,
                access_count=sum(self.slot_access_count[s] for s in slots),
                write_count=sum(self.slot_write_count[s] for s in slots),
            )

            # Add values
            for slot in slots:
                if slot in self.slot_values:
                    pattern.values.append(self.slot_values[slot])

            mapping_patterns[prefix] = pattern

        return mapping_patterns

    def _analyze_array_pattern(self, slot_accesses: Any) -> Dict[str, Any]:
        """
        Analyze array access patterns

        Args:
            slot_accesses: Dictionary of all accesses by slot

        Returns:
            Dictionary of detected array patterns
        """
        array_patterns = {}

        # Group slots by numeric patterns
        array_groups = defaultdict(list)

        for slot in slot_accesses.keys():
            # Look for slots that might be array indexes
            match = re.match(r"^0x[0]{58}([0-9a-fA-F]{6})$", slot)
            if match:
                base = int(match.group(1), 16) >> 8  # Get potential array base
                array_groups[base].append(slot)

        # Analyze each potential array group
        for base, slots in array_groups.items():
            if len(slots) <= 1:
                continue  # Not enough elements to confirm an array

            # Sort slots by numeric order
            slots.sort(key=lambda x: int(x, 16))

            # Check if slots form a sequence
            is_sequence = True
            for i in range(1, len(slots)):
                if int(slots[i], 16) - int(slots[i - 1], 16) != 1:
                    is_sequence = False
                    break

            if not is_sequence:
                continue  # Not a continuous array

            # Create array pattern
            pattern = StorageAccessPattern(
                pattern_type=StorageAccessPattern.ARRAY,
                slot_base=f"0x{base:06x}",
                slot_keys=slots,
                access_count=sum(self.slot_access_count[s] for s in slots),
                write_count=sum(self.slot_write_count[s] for s in slots),
            )

            # Add values
            for slot in slots:
                if slot in self.slot_values:
                    pattern.values.append(self.slot_values[slot])

            array_patterns[f"array_{base}"] = pattern

        return array_patterns

    def _detect_security_patterns(self) -> List[Dict[str, Any]]:
        """
        Detect security-relevant patterns in storage access

        Returns:
            List of security findings
        """
        findings = []

        # Check for access control changes
        for slot in self.written_slots:
            # Convert slot to int where possible for easier comparison
            try:
                slot_num = int(slot, 16)
                slot_num_in_range = slot_num < 10  # First few slots often have important state
            except ValueError:
                slot_num_in_range = False

            # If this is a low-numbered slot and it was written to
            if slot_num_in_range or slot in SecurityPattern.OWNER_SLOTS:
                old_vals = []
                new_vals = []

                # Collect all writes to this slot
                for access in self.access_sequence:
                    if access["type"] == "write" and access["slot"] == slot:
                        old_vals.append(access.get("old_value", "0x0"))
                        new_vals.append(access.get("new_value", "0x0"))

                if old_vals and new_vals:
                    findings.append(
                        {
                            "type": "access_control_change",
                            "slot": slot,
                            "old_values": old_vals,
                            "new_values": new_vals,
                            "description": "Potential ownership or access control change detected",
                        }
                    )

        # Check for sensitive data patterns
        for slot, value in self.slot_values.items():
            if not isinstance(value, str):
                continue

            # Check if the value matches any security pattern
            for pattern_name, regex in SecurityPattern.PATTERNS.items():
                if re.match(regex, value):
                    findings.append(
                        {
                            "type": "sensitive_data",
                            "slot": slot,
                            "value": value,
                            "pattern": pattern_name,
                            "description": f"Storage value matches pattern for {pattern_name}",
                        }
                    )

        # Check for unusual write patterns
        hot_slots = [
            slot for slot, count in self.slot_write_count.most_common(5) if count > 3
        ]  # Slots written to frequently

        if hot_slots:
            findings.append(
                {
                    "type": "high_write_frequency",
                    "slots": hot_slots,
                    "write_counts": {slot: self.slot_write_count[slot] for slot in hot_slots},
                    "description": "These slots are written to with unusual frequency",
                }
            )

        return findings

    async def analyze_changes(
        self, storage_events: Optional[List[Dict[str, Any]]] = None
    ) -> Dict[str, Any]:
        """
        Analyze storage changes and access patterns

        Args:
            storage_events: List of storage events from the trace (optional if already loaded)

        Returns:
            Analysis results
        """
        if storage_events:
            await self.load_trace_events(storage_events)

        if not self.storage_events:
            self.logger.warning("No storage events to analyze")
            return {"changes": [], "accessed_slots": [], "patterns": {}}

        # Group accesses by slot
        slot_accesses = defaultdict(list)
        for access in self.access_sequence:
            slot = access["slot"]
            slot_accesses[slot].append(access)

        # Classify each slot
        slot_types = {}
        for slot, accesses in slot_accesses.items():
            slot_type = self._detect_slot_type(slot, accesses)
            slot_types[slot] = slot_type

        # Detect patterns
        pattern_results = {}

        # Detect mapping patterns
        mapping_patterns = self._analyze_mapping_pattern(slot_accesses)
        if mapping_patterns:
            pattern_results["mappings"] = {k: v.to_dict() for k, v in mapping_patterns.items()}

        # Detect array patterns
        array_patterns = self._analyze_array_pattern(slot_accesses)
        if array_patterns:
            pattern_results["arrays"] = {k: v.to_dict() for k, v in array_patterns.items()}

        # Add simple variables
        simple_vars = {}
        for slot, slot_type in slot_types.items():
            if slot_type in [StorageAccessPattern.SINGLE_VAR, StorageAccessPattern.PACKED_VAR]:
                pattern = StorageAccessPattern(
                    pattern_type=slot_type,
                    slot_base=slot,
                    access_count=self.slot_access_count[slot],
                    write_count=self.slot_write_count[slot],
                )

                if slot in self.slot_values:
                    pattern.values = [self.slot_values[slot]]

                simple_vars[slot] = pattern.to_dict()

        if simple_vars:
            pattern_results["variables"] = simple_vars

        # Detect security patterns
        security_findings = self._detect_security_patterns()

        # Prepare change summary
        changes = []
        for slot in self.written_slots:
            write_events = [
                e for e in self.access_sequence if e["type"] == "write" and e["slot"] == slot
            ]

            # Only include if we have before/after values
            if write_events:
                changes.append(
                    {
                        "slot": slot,
                        "initial_value": write_events[0].get("old_value", "0x0"),
                        "final_value": write_events[-1].get("new_value", "0x0"),
                        "write_count": len(write_events),
                        "type": slot_types.get(slot, "unknown"),
                    }
                )

        # Generate full result
        result = {
            "changes": changes,
            "accessed_slots": list(self.accessed_slots),
            "written_slots": list(self.written_slots),
            "slot_types": slot_types,
            "patterns": pattern_results,
            "security_findings": security_findings,
            "statistics": {
                "total_reads": len([e for e in self.access_sequence if e["type"] == "read"]),
                "total_writes": len([e for e in self.access_sequence if e["type"] == "write"]),
                "unique_slots_read": len(self.accessed_slots),
                "unique_slots_written": len(self.written_slots),
            },
        }

        return result

    async def analyze_slot(
        self, slot: str, storage_events: Optional[List[Dict[str, Any]]] = None
    ) -> Dict[str, Any]:
        """
        Analyze a specific storage slot

        Args:
            slot: The storage slot to analyze
            storage_events: List of storage events from the trace (optional if already loaded)

        Returns:
            Analysis results for the specific slot
        """
        if storage_events:
            await self.load_trace_events(storage_events)

        # Filter access events for this slot
        slot_events = [e for e in self.access_sequence if e["slot"] == slot]

        if not slot_events:
            return {"slot": slot, "found": False, "message": "No access events found for this slot"}

        # Collect all values seen for this slot
        read_values = []
        write_values = []

        for event in slot_events:
            if event["type"] == "read":
                read_values.append(event["value"])
            elif event["type"] == "write":
                write_values.append({"old": event["old_value"], "new": event["new_value"]})

        # Detect slot type
        slot_type = self._detect_slot_type(slot, slot_events)

        # Generate the result
        result = {
            "slot": slot,
            "found": True,
            "type": slot_type,
            "access_count": len(slot_events),
            "read_count": len([e for e in slot_events if e["type"] == "read"]),
            "write_count": len([e for e in slot_events if e["type"] == "write"]),
            "read_values": read_values,
            "write_values": write_values,
            "access_sequence": slot_events,
        }

        # Check if this slot is part of a pattern
        all_results = await self.analyze_changes()

        # Look for this slot in detected patterns
        patterns = []

        for pattern_type, patterns_dict in all_results.get("patterns", {}).items():
            for pattern_id, pattern in patterns_dict.items():
                if slot in pattern.get("slot_keys", []) or slot == pattern.get("slot_base"):
                    patterns.append(
                        {"pattern_type": pattern_type, "pattern_id": pattern_id, "details": pattern}
                    )

        if patterns:
            result["patterns"] = patterns

        # Check for security findings
        security_findings = [
            f
            for f in all_results.get("security_findings", [])
            if "slots" in f and slot in f["slots"] or "slot" in f and f["slot"] == slot
        ]

        if security_findings:
            result["security_findings"] = security_findings

        return result

    async def analyze_value_flow(
        self, target_value: str, storage_events: Optional[List[Dict[str, Any]]] = None
    ) -> Dict[str, Any]:
        """
        Trace the flow of a specific value through storage

        Args:
            target_value: The value to trace
            storage_events: List of storage events from the trace (optional if already loaded)

        Returns:
            Analysis of how the value moved through storage
        """
        if storage_events:
            await self.load_trace_events(storage_events)

        # Find all occurrences of this value in storage operations
        value_events = []

        for i, event in enumerate(self.access_sequence):
            # Check reads
            if event["type"] == "read" and event.get("value") == target_value:
                value_events.append(
                    {
                        "sequence": i,
                        "type": "read",
                        "slot": event["slot"],
                        "operation": "read_value",
                    }
                )

            # Check writes
            if event["type"] == "write":
                if event.get("new_value") == target_value:
                    value_events.append(
                        {
                            "sequence": i,
                            "type": "write",
                            "slot": event["slot"],
                            "operation": "write_value",
                            "previous_value": event.get("old_value"),
                        }
                    )

                if event.get("old_value") == target_value:
                    value_events.append(
                        {
                            "sequence": i,
                            "type": "write",
                            "slot": event["slot"],
                            "operation": "overwrite_value",
                            "new_value": event.get("new_value"),
                        }
                    )

        if not value_events:
            return {
                "value": target_value,
                "found": False,
                "message": "Value not found in any storage operation",
            }

        # Analyze the flow
        flow_summary = {
            "value": target_value,
            "found": True,
            "occurrences": len(value_events),
            "flow": value_events,
            "slots_containing_value": list(set(e["slot"] for e in value_events)),
        }

        # Detect patterns in the value flow
        if len(value_events) > 1:
            # Check if the value was copied between slots
            slot_sequence = [e["slot"] for e in value_events]
            value_flow = []

            for i in range(1, len(value_events)):
                prev = value_events[i - 1]
                curr = value_events[i]

                if (
                    prev["type"] == "read"
                    and curr["type"] == "write"
                    and curr["operation"] == "write_value"
                ):
                    value_flow.append(
                        {
                            "type": "copy",
                            "from_slot": prev["slot"],
                            "to_slot": curr["slot"],
                            "sequence": [prev["sequence"], curr["sequence"]],
                        }
                    )

                elif (
                    prev["type"] == "write"
                    and curr["type"] == "read"
                    and prev["slot"] == curr["slot"]
                ):
                    value_flow.append(
                        {
                            "type": "store_and_retrieve",
                            "slot": prev["slot"],
                            "sequence": [prev["sequence"], curr["sequence"]],
                        }
                    )

            if value_flow:
                flow_summary["value_flow_patterns"] = value_flow

        return flow_summary

    async def generate_report(
        self, storage_events: Optional[List[Dict[str, Any]]] = None
    ) -> Dict[str, Any]:
        """
        Generate a comprehensive storage analysis report

        Args:
            storage_events: List of storage events from the trace (optional if already loaded)

        Returns:
            Comprehensive analysis report
        """
        # Run main analysis
        analysis = await self.analyze_changes(storage_events)

        # Add recommendations based on findings
        recommendations = []

        # Check for security findings
        if analysis.get("security_findings"):
            for finding in analysis["security_findings"]:
                if finding["type"] == "access_control_change":
                    recommendations.append(
                        {
                            "severity": "high",
                            "finding": "Access control change detected",
                            "recommendation": "Verify that the ownership/access control change is legitimate and authorized",
                        }
                    )

                elif finding["type"] == "high_write_frequency":
                    recommendations.append(
                        {
                            "severity": "medium",
                            "finding": "Unusually high write frequency to storage slots",
                            "recommendation": "Check if this indicates inefficient storage usage or potential DoS vulnerability",
                        }
                    )

        # Look for classic vulnerabilities
        # 1. Check for uninitialized slots but still read
        read_without_write = set(self.accessed_slots) - set(self.written_slots)
        if read_without_write:
            # Filter to just low-numbered slots which are more likely to be contract variables
            # rather than mappings which often read empty slots
            low_numbered_uninitialized = [
                slot
                for slot in read_without_write
                if re.match(r"^0x[0]{60,63}[0-9a-fA-F]{1,4}$", slot)
            ]

            if low_numbered_uninitialized:
                recommendations.append(
                    {
                        "severity": "medium",
                        "finding": "Reading from potentially uninitialized storage slots",
                        "slots": low_numbered_uninitialized,
                        "recommendation": "Ensure all storage variables are properly initialized in the constructor",
                    }
                )

        # 2. Check for single writes that affect multiple slots (potential overflow)
        # This would require time sequence analysis across related slots

        # Add overall summary and assessment
        overall_assessment = "Normal"  # Default

        # Update based on findings
        if analysis.get("security_findings"):
            if any(f["type"] == "access_control_change" for f in analysis["security_findings"]):
                overall_assessment = "Suspicious - Access Control Changes"
            else:
                overall_assessment = "Potentially Suspicious"

        # Generate the report
        report = {
            "analysis": analysis,
            "recommendations": recommendations,
            "overall_assessment": overall_assessment,
            "summary": {
                "total_slots_accessed": len(analysis["accessed_slots"]),
                "total_slots_modified": len(analysis["written_slots"]),
                "security_findings_count": len(analysis.get("security_findings", [])),
                "recommendation_count": len(recommendations),
            },
        }

        return report
