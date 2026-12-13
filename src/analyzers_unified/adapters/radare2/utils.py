"""Utility functions for the Radare2 adapter."""

import logging
import os
import subprocess
from typing import Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


def check_radare2_installed() -> bool:
    """Check if Radare2 is installed and available in the PATH.

    Returns:
        True if Radare2 is installed, False otherwise
    """
    try:
        # Try to run 'r2 -v' to check if Radare2 is installed
        subprocess.run(["r2", "-v"], capture_output=True, check=True)
        return True
    except (subprocess.SubprocessError, FileNotFoundError):
        return False


def get_radare2_version() -> Optional[str]:
    """Get the version of Radare2.

    Returns:
        Version string if Radare2 is installed, None otherwise
    """
    try:
        # Run 'r2 -v' to get version
        result = subprocess.run(["r2", "-v"], capture_output=True, check=True, encoding="utf-8")

        # Extract version from the first line
        first_line = result.stdout.strip().split("\n")[0]
        if "radare2" in first_line.lower():
            # Extract version number
            version_parts = first_line.split()
            for part in version_parts:
                if part[0].isdigit():
                    return part

        return None
    except (subprocess.SubprocessError, FileNotFoundError, IndexError):
        return None


def parse_r2_json(data: str) -> Dict:
    """Parse JSON data from r2pipe.

    Args:
        data: JSON string from r2pipe

    Returns:
        Parsed JSON data as a Python dictionary
    """
    import json

    try:
        if not data:
            return {}

        # Handle potential issues in the JSON data
        data = data.strip()

        # Some r2 commands can return non-JSON output, try to detect and handle
        if data.startswith("{") or data.startswith("["):
            return json.loads(data)
        # If it's not JSON, return a simple dictionary
        return {"raw": data}
    except json.JSONDecodeError as e:
        logger.warning(f"Failed to parse r2pipe JSON data: {e}")
        logger.debug(f"Problematic data: {data[:100]}...")
        return {"error": "Failed to parse JSON", "raw": data}


def extract_binary_info(r2: "r2pipe.open_sync.open") -> Dict:
    """Extract basic information about a binary.

    Args:
        r2: r2pipe instance

    Returns:
        Dictionary with binary information
    """
    # Get binary information
    info = parse_r2_json(r2.cmd("ij"))
    bin_info = parse_r2_json(r2.cmd("ibj"))

    # Extract and normalize architecture
    arch = info.get("core", {}).get("arch", "unknown")
    bits = info.get("core", {}).get("bits", 0)

    # Extract binary type
    file_type = info.get("core", {}).get("file_type", "")
    bin_type = bin_info.get("bintype", "")

    # Determine normalized binary type
    binary_type = "UNKNOWN"
    if "elf" in file_type.lower() or "elf" in bin_type.lower():
        binary_type = "ELF"
    elif "pe" in file_type.lower() or "pe" in bin_type.lower():
        binary_type = "PE"
    elif "mach" in file_type.lower() or "mach" in bin_type.lower():
        binary_type = "MACHO"
    elif "dex" in file_type.lower():
        binary_type = "DEX"

    # Get entry point
    entry_point = info.get("core", {}).get("offset", 0)
    if not entry_point and "entry0" in bin_info:
        entry_point = bin_info.get("entry0", 0)

    return {
        "arch": arch,
        "bits": bits,
        "binary_type": binary_type,
        "entry_point": entry_point,
        "os": info.get("core", {}).get("os", "unknown"),
        "machine": bin_info.get("machine", "unknown"),
        "endian": info.get("core", {}).get("endian", False),
    }


def get_function_address_name_map(r2: "r2pipe.open_sync.open") -> Dict[int, str]:
    """Get a mapping of function addresses to names.

    Args:
        r2: r2pipe instance

    Returns:
        Dictionary mapping function addresses to names
    """
    functions = parse_r2_json(r2.cmd("aflj"))

    # Handle the case where functions is not an array
    if not isinstance(functions, list):
        logger.warning("Failed to get functions, unexpected format")
        return {}

    address_to_name = {}
    for func in functions:
        if "offset" in func and "name" in func:
            address_to_name[func["offset"]] = func["name"]

    return address_to_name


def get_instruction_bytes(r2: "r2pipe.open_sync.open", address: int) -> bytes:
    """Get the bytes of an instruction at a specific address.

    Args:
        r2: r2pipe instance
        address: Instruction address

    Returns:
        Bytes of the instruction
    """
    # Seek to the address
    r2.cmd(f"s {address}")

    # Get the instruction bytes
    instr_info = parse_r2_json(r2.cmd("aoj 1"))

    if isinstance(instr_info, list) and instr_info:
        # Extract bytes from the opcode field if available
        if "bytes" in instr_info[0]:
            hex_bytes = instr_info[0]["bytes"]
            # Convert hex string to bytes
            try:
                return bytes.fromhex(hex_bytes)
            except ValueError:
                pass

    # Fallback: read memory directly
    size = 16  # Read a reasonable maximum size
    try:
        r2.cmd(f"s {address}")
        hex_data = r2.cmd(f"p8 {size}").strip()
        return bytes.fromhex(hex_data)
    except ValueError:
        # If all else fails, return empty bytes
        return b""


def get_function_blocks(r2: "r2pipe.open_sync.open", function_address: int) -> List[Dict]:
    """Get basic blocks for a function.

    Args:
        r2: r2pipe instance
        function_address: Function address

    Returns:
        List of basic blocks with their information
    """
    # Seek to function
    r2.cmd(f"s {function_address}")

    # Get basic blocks
    blocks_data = parse_r2_json(r2.cmd("abj"))

    # Handle the case where blocks_data is not properly formatted
    if not isinstance(blocks_data, list):
        logger.warning(f"Failed to get basic blocks for function at 0x{function_address:x}")
        return []

    return blocks_data


def get_block_instructions(
    r2: "r2pipe.open_sync.open", block_address: int, ninstr: int
) -> List[Dict]:
    """Get instructions for a basic block.

    Args:
        r2: r2pipe instance
        block_address: Basic block address
        ninstr: Estimated number of instructions

    Returns:
        List of instructions
    """
    # Seek to block
    r2.cmd(f"s {block_address}")

    # Get instructions
    instructions_data = parse_r2_json(r2.cmd(f"aoj {ninstr}"))

    # Handle the case where instructions_data is not properly formatted
    if not isinstance(instructions_data, list):
        logger.warning(f"Failed to get instructions for block at 0x{block_address:x}")
        return []

    return instructions_data


def get_all_sections(r2: "r2pipe.open_sync.open") -> List[Dict]:
    """Get all sections in the binary.

    Args:
        r2: r2pipe instance

    Returns:
        List of sections
    """
    # Get sections
    sections_data = parse_r2_json(r2.cmd("iSj"))

    # Handle the case where sections_data is not properly formatted
    if not isinstance(sections_data, list):
        logger.warning("Failed to get sections")
        return []

    return sections_data


def get_strings(r2: "r2pipe.open_sync.open", min_length: int = 4) -> List[Dict]:
    """Get all strings in the binary.

    Args:
        r2: r2pipe instance
        min_length: Minimum string length

    Returns:
        List of strings with their information
    """
    # Run string analysis if needed
    r2.cmd("aas")

    # Get strings
    r2.cmd(f"e string.min={min_length}")
    strings_data = parse_r2_json(r2.cmd("izj"))

    # Handle the case where strings_data is not properly formatted
    if not isinstance(strings_data, list):
        logger.warning("Failed to get strings")
        return []

    return strings_data


def get_references(r2: "r2pipe.open_sync.open", address: int) -> List[Dict]:
    """Get all references to an address.

    Args:
        r2: r2pipe instance
        address: Address to find references to

    Returns:
        List of references
    """
    # Seek to address
    r2.cmd(f"s {address}")

    # Get references (xrefs)
    refs_data = parse_r2_json(r2.cmd("axtj"))

    # Handle the case where refs_data is not properly formatted
    if not isinstance(refs_data, list):
        logger.warning(f"Failed to get references to 0x{address:x}")
        return []

    return refs_data


def get_imports(r2: "r2pipe.open_sync.open") -> List[Dict]:
    """Get all imports in the binary.

    Args:
        r2: r2pipe instance

    Returns:
        List of imports
    """
    # Get imports
    imports_data = parse_r2_json(r2.cmd("iij"))

    # Handle the case where imports_data is not properly formatted
    if not isinstance(imports_data, list):
        logger.warning("Failed to get imports")
        return []

    return imports_data


def get_exports(r2: "r2pipe.open_sync.open") -> List[Dict]:
    """Get all exports in the binary.

    Args:
        r2: r2pipe instance

    Returns:
        List of exports
    """
    # Get exports
    exports_data = parse_r2_json(r2.cmd("iEj"))

    # Handle the case where exports_data is not properly formatted
    if not isinstance(exports_data, list):
        logger.warning("Failed to get exports")
        return []

    return exports_data


def decompile_function(r2: "r2pipe.open_sync.open", address: int) -> str:
    """Decompile a function using r2dec.

    Args:
        r2: r2pipe instance
        address: Function address

    Returns:
        Decompiled code or empty string if decompilation fails
    """
    # Check if r2dec is available
    plugins = r2.cmd("Lc")
    if "r2dec" not in plugins:
        logger.warning("r2dec plugin not available, decompilation not possible")
        return ""

    # Seek to function
    r2.cmd(f"s {address}")

    # Try to decompile
    try:
        decompiled = r2.cmd("pdd")
        if decompiled and not decompiled.startswith("Error"):
            return decompiled
    except Exception as e:
        logger.warning(f"Decompilation failed: {e}")

    return ""
