"""Utility functions for the GDB adapter.

This module provides utility functions for the GDB adapter, including
GDB installation check, parsing helpers, and data conversion functions.
"""

import logging
import os
import re
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Tuple, Union


logger = logging.getLogger(__name__)


def check_gdb_installed() -> bool:
    """Check if GDB is installed and available in PATH.

    Returns:
        True if GDB is installed, False otherwise
    """
    try:
        # Look for GDB executable
        gdb_path = shutil.which("gdb")
        if not gdb_path:
            return False

        # Run simple GDB command to verify it works
        result = subprocess.run(
            ["gdb", "--version"], capture_output=True, check=True, encoding="utf-8"
        )

        return "GNU gdb" in result.stdout
    except (subprocess.SubprocessError, FileNotFoundError):
        return False


def get_gdb_version() -> Optional[str]:
    """Get the version of GDB.

    Returns:
        Version string if GDB is installed, None otherwise
    """
    try:
        result = subprocess.run(
            ["gdb", "--version"], capture_output=True, check=True, encoding="utf-8"
        )

        # Extract version from output (GNU gdb (GDB) X.Y.Z)
        match = re.search(r"GNU gdb[^0-9]*([0-9]+\.[0-9]+(?:\.[0-9]+)?)", result.stdout)
        if match:
            return match.group(1)
        return None
    except (subprocess.SubprocessError, FileNotFoundError):
        return None


def parse_gdb_output(output: str) -> Dict[str, Any]:
    """Parse GDB command output to structured data.

    Args:
        output: GDB command output

    Returns:
        Parsed data as dictionary
    """
    # If looks like JSON, parse it as JSON
    if output.strip().startswith("{") or output.strip().startswith("["):
        try:
            import json

            return json.loads(output)
        except json.JSONDecodeError:
            pass

    result = {}

    # Handle address => name mapping format
    if "0x" in output:
        # Check for address pattern and extract mappings
        addr_matches = re.findall(r"(0x[0-9a-fA-F]+)\s+(?:<([^>]+)>)?", output)
        if addr_matches:
            addrs = {}
            for addr, name in addr_matches:
                addr_val = int(addr, 16)
                addrs[addr_val] = name if name else addr

            if addrs:
                result["addresses"] = addrs

    # Extract register values
    if "=" in output:
        reg_matches = re.findall(r"([a-zA-Z0-9\-\_]+)\s*=\s*([^\n]+)", output)
        if reg_matches:
            registers = {}
            for reg, value in reg_matches:
                registers[reg.strip()] = value.strip()

            if registers:
                result["registers"] = registers

    # Handle backtrace output
    if "#" in output and "in " in output:
        bt_matches = re.findall(
            r"#(\d+)\s+(?:0x[a-fA-F0-9]+\s+)?(?:in )?(.*?)(?:\s+\(.*?\))?(?:\s+at\s+(.*?))?(?:\r?\n|$)",
            output,
        )
        if bt_matches:
            frames = []
            for index, func, location in bt_matches:
                frame = {"index": int(index), "function": func.strip()}
                if location:
                    frame["location"] = location.strip()
                frames.append(frame)

            if frames:
                result["backtrace"] = frames

    # If nothing was extracted, store raw output
    if not result:
        result["raw"] = output.strip()

    return result


def normalize_breakpoint_spec(location: Union[str, int]) -> str:
    """Normalize a breakpoint specification to GDB format.

    Args:
        location: Breakpoint location, either an address (int) or function/file:line (str)

    Returns:
        Normalized breakpoint specification string
    """
    if isinstance(location, int):
        return f"*0x{location:x}"
    # Already a string, return as is but ensure it's properly quoted
    # if it contains spaces and isn't already quoted
    if " " in location and not (location.startswith('"') and location.endswith('"')):
        return f'"{location}"'
    return location


def get_register_values(registers_output: str) -> Dict[str, str]:
    """Extract register values from GDB info registers output.

    Args:
        registers_output: GDB 'info registers' command output

    Returns:
        Dictionary mapping register names to their values
    """
    registers = {}

    for line in registers_output.splitlines():
        match = re.match(r"(\w+)\s+([^\s]+)", line)
        if match:
            reg_name, reg_value = match.groups()
            registers[reg_name] = reg_value

    return registers


def get_memory_region_info(memory_output: str) -> List[Dict[str, Any]]:
    """Extract memory region information from GDB 'info proc mappings' output.

    Args:
        memory_output: GDB 'info proc mappings' command output

    Returns:
        List of dictionaries with memory region information
    """
    regions = []

    for line in memory_output.splitlines():
        # Skip header lines
        if not line.strip() or "Start Addr" in line:
            continue

        parts = line.split()
        if len(parts) >= 5:  # Minimum: start, end, size, offset, permissions
            try:
                region = {
                    "start": int(parts[0], 16),
                    "end": int(parts[1], 16),
                    "size": int(parts[2], 16),
                    "offset": int(parts[3], 16),
                    "permissions": parts[4],
                }

                # Add name if available
                if len(parts) > 5:
                    region["name"] = " ".join(parts[5:])

                regions.append(region)
            except (ValueError, IndexError):
                pass

    return regions


def python_value_to_gdb_expr(value: Any) -> str:
    """Convert a Python value to a GDB expression string.

    Args:
        value: Python value to convert (int, float, str, bytes, etc.)

    Returns:
        GDB expression string
    """
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return str(value)
    if isinstance(value, str):
        return f'"{value}"'
    if isinstance(value, bytes):
        return f'"{value.hex()}"'
    if isinstance(value, bool):
        return "1" if value else "0"
    if value is None:
        return "0"
    if isinstance(value, list) or isinstance(value, tuple):
        # For arrays, return string of comma separated values
        return "{" + ", ".join(python_value_to_gdb_expr(v) for v in value) + "}"
    if isinstance(value, dict):
        # For structs or complex objects, this is a simplification
        parts = []
        for k, v in value.items():
            parts.append(f".{k} = {python_value_to_gdb_expr(v)}")
        return "{" + ", ".join(parts) + "}"
    # For other types, convert to string and quote
    return f'"{value!s}"'


def gdb_value_to_python(gdb_value: str) -> Any:
    """Convert a GDB value string to a Python value.

    Args:
        gdb_value: GDB value string

    Returns:
        Python value (int, float, str, etc.)
    """
    gdb_value = gdb_value.strip()

    # Try to parse as integer (decimal, hex, octal)
    if re.match(r"^[0-9]+$", gdb_value):
        return int(gdb_value)
    if re.match(r"^0x[0-9a-fA-F]+$", gdb_value):
        return int(gdb_value, 16)
    if re.match(r"^0[0-7]+$", gdb_value):
        return int(gdb_value, 8)

    # Try to parse as float
    try:
        return float(gdb_value)
    except ValueError:
        pass

    # Handle strings (remove quotes)
    if gdb_value.startswith('"') and gdb_value.endswith('"'):
        return gdb_value[1:-1]

    # Handle arrays
    if gdb_value.startswith("{") and gdb_value.endswith("}"):
        array_content = gdb_value[1:-1].strip()
        if not array_content:
            return []

        # Split by comma, but handle nested structures
        parts = []
        current = ""
        depth = 0

        for char in array_content:
            if char == "," and depth == 0:
                parts.append(current.strip())
                current = ""
            else:
                current += char
                if char == "{":
                    depth += 1
                elif char == "}":
                    depth -= 1

        if current:
            parts.append(current.strip())

        return [gdb_value_to_python(part) for part in parts]

    # Return as is for other types
    return gdb_value
