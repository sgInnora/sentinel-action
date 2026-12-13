"""Utility functions for the Angr adapter."""

import importlib.util
import logging
import os
import time
from typing import Any, Dict, List, Optional, Set, Tuple, Union


logger = logging.getLogger(__name__)


def check_angr_installed() -> bool:
    """Check if Angr is installed and available.

    Returns:
        True if Angr is installed, False otherwise
    """
    try:
        spec = importlib.util.find_spec("angr")
        return spec is not None
    except ImportError:
        return False


def get_angr_version() -> Optional[str]:
    """Get the version of Angr.

    Returns:
        Version string if Angr is installed, None otherwise
    """
    try:
        import angr

        return angr.__version__
    except (ImportError, AttributeError):
        return None


def determine_binary_type(project: "angr.Project") -> str:
    """Determine the binary type from an Angr project.

    Args:
        project: Angr project

    Returns:
        Binary type string
    """
    loader = project.loader

    # Check the main object format
    if loader.main_object.binary.startswith(b"\x7fELF"):
        return "ELF"
    if loader.main_object.binary.startswith(b"MZ"):
        return "PE"
    if loader.main_object.binary[0:4] in (
        b"\xca\xfe\xba\xbe",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
    ):
        return "MACHO"
    if loader.main_object.binary.startswith(b"dex\n"):
        return "DEX"
    return "UNKNOWN"


def extract_binary_info(project: "angr.Project") -> Dict[str, Any]:
    """Extract basic information about a binary from an Angr project.

    Args:
        project: Angr project

    Returns:
        Dictionary with binary information
    """
    # Get architecture information
    arch_name = project.arch.name
    arch_bits = project.arch.bits

    # Determine binary type
    binary_type = determine_binary_type(project)

    # Get entry point
    entry_point = project.entry

    # Extract OS information if available
    os_name = "unknown"
    if hasattr(project.loader.main_object, "os") and project.loader.main_object.os:
        os_name = project.loader.main_object.os

    return {
        "arch": arch_name,
        "bits": arch_bits,
        "binary_type": binary_type,
        "entry_point": entry_point,
        "os": os_name,
        "endian": project.arch.memory_endness == "Iend_BE",
    }


def get_function_addresses(project: "angr.Project") -> Set[int]:
    """Get addresses of all functions in the binary.

    Args:
        project: Angr project

    Returns:
        Set of function addresses
    """
    # Check if CFG is available, if not create one
    if not hasattr(project.kb, "functions") or not project.kb.functions:
        try:
            cfg = project.analyses.CFGFast()
        except Exception as e:
            logger.warning(f"Failed to generate CFG: {e}")
            return set()

    # Get function addresses
    return set(project.kb.functions.keys())


def get_function_info(project: "angr.Project", func_addr: int) -> Dict[str, Any]:
    """Get information about a function.

    Args:
        project: Angr project
        func_addr: Function address

    Returns:
        Dictionary with function information
    """
    # Get function from knowledge base
    func = project.kb.functions.get(func_addr)
    if not func:
        return {}

    # Extract function name
    name = func.name

    # Check if the function is an external import
    is_import = func.is_plt or func.is_simprocedure

    # Get size estimate
    size = 0

    # Try to get size from basic blocks
    if hasattr(func, "blocks"):
        for block in func.blocks:
            size += block.size

    # Get function signature if available
    signature = None
    if hasattr(func, "prototype") and func.prototype:
        signature = str(func.prototype)

    return {
        "name": name,
        "address": func_addr,
        "size": size,
        "is_import": is_import,
        "signature": signature,
        "basic_blocks": (
            list(block.addr for block in func.blocks) if hasattr(func, "blocks") else []
        ),
    }


def get_basic_block_info(project: "angr.Project", block_addr: int) -> Dict[str, Any]:
    """Get information about a basic block.

    Args:
        project: Angr project
        block_addr: Basic block address

    Returns:
        Dictionary with basic block information
    """
    # Get basic block from project
    try:
        block = project.factory.block(block_addr)
    except Exception as e:
        logger.warning(f"Failed to get basic block at 0x{block_addr:x}: {e}")
        return {}

    # Get block size
    size = block.size

    # Get instructions
    instructions = []
    for i, instr in enumerate(block.capstone.insns):
        instructions.append(
            {
                "address": instr.address,
                "bytes": bytes(
                    block.bytes[
                        instr.address - block_addr : instr.address - block_addr + instr.size
                    ]
                ),
                "mnemonic": instr.mnemonic,
                "operands": instr.op_str,
            }
        )

    return {"address": block_addr, "size": size, "instructions": instructions}


def get_cfg_edges(project: "angr.Project", function_addr: int) -> List[Tuple[int, int]]:
    """Get CFG edges for a function.

    Args:
        project: Angr project
        function_addr: Function address

    Returns:
        List of (from_addr, to_addr) tuples representing CFG edges
    """
    # Check if function exists
    func = project.kb.functions.get(function_addr)
    if not func:
        return []

    # Get CFG transitions
    edges = []
    for src, dst in func.transition_graph.edges():
        if src.addr and dst.addr:
            edges.append((src.addr, dst.addr))

    return edges


def get_function_successors(project: "angr.Project", func_addr: int) -> Dict[int, List[int]]:
    """Get successor basic blocks for each basic block in a function.

    Args:
        project: Angr project
        func_addr: Function address

    Returns:
        Dictionary mapping basic block addresses to lists of successor addresses
    """
    # Get CFG edges
    edges = get_cfg_edges(project, func_addr)

    # Build successor mapping
    successors = {}
    for src, dst in edges:
        if src not in successors:
            successors[src] = []
        successors[src].append(dst)

    return successors


def get_function_predecessors(project: "angr.Project", func_addr: int) -> Dict[int, List[int]]:
    """Get predecessor basic blocks for each basic block in a function.

    Args:
        project: Angr project
        func_addr: Function address

    Returns:
        Dictionary mapping basic block addresses to lists of predecessor addresses
    """
    # Get CFG edges
    edges = get_cfg_edges(project, func_addr)

    # Build predecessor mapping
    predecessors = {}
    for src, dst in edges:
        if dst not in predecessors:
            predecessors[dst] = []
        predecessors[dst].append(src)

    return predecessors


def get_imports_exports(project: "angr.Project") -> Dict[str, Any]:
    """Get imports and exports from the binary.

    Args:
        project: Angr project

    Returns:
        Dictionary with imports and exports
    """
    imports = {}
    exports = {}

    # Extract imports
    for obj in project.loader.all_objects:
        if hasattr(obj, "imports") and obj.imports:
            for name, addr in obj.imports.items():
                if addr is not None:
                    imports[name] = int(addr)

    # Extract exports
    for obj in project.loader.all_objects:
        if hasattr(obj, "exports") and obj.exports:
            for name, addr in obj.exports.items():
                if addr is not None:
                    exports[name] = int(addr)

    return {"imports": imports, "exports": exports}


def get_strings(project: "angr.Project", min_length: int = 4) -> Dict[int, str]:
    """Get all strings in the binary.

    Args:
        project: Angr project
        min_length: Minimum string length

    Returns:
        Dictionary mapping addresses to strings
    """
    result = {}

    # Use angr's built-in string finder
    try:
        if hasattr(project.analyses, "Strings"):
            string_analyzer = project.analyses.Strings(min_length=min_length)

            for s in getattr(string_analyzer, "strings", []):
                # Get address and string content
                addr = s.addr
                content = s.content

                if isinstance(content, bytes):
                    try:
                        # Try to decode as UTF-8
                        content = content.decode("utf-8", errors="replace")
                    except UnicodeDecodeError:
                        # If decoding fails, use hex representation
                        content = content.hex()

                result[int(addr)] = content
    except Exception as e:
        logger.warning(f"Failed to extract strings: {e}")

    return result


def create_symbolic_state(project: "angr.Project", function_addr: int) -> Optional["angr.SimState"]:
    """Create a symbolic state for a function.

    Args:
        project: Angr project
        function_addr: Function address

    Returns:
        Symbolic state or None if creation fails
    """
    try:
        # Create a blank state at the function address
        state = project.factory.blank_state(addr=function_addr)

        # Initialize the stack with symbolic values
        state.regs.sp = state.regs.sp - 0x100

        # Set up function arguments as symbolic values
        state.regs.rdi = state.solver.BVS("arg1", 64)
        state.regs.rsi = state.solver.BVS("arg2", 64)
        state.regs.rdx = state.solver.BVS("arg3", 64)
        state.regs.rcx = state.solver.BVS("arg4", 64)

        return state
    except Exception as e:
        logger.warning(f"Failed to create symbolic state for function at 0x{function_addr:x}: {e}")
        return None


def symbolically_execute_function(
    project: "angr.Project", function_addr: int, max_steps: int = 1000
) -> Dict[str, Any]:
    """Symbolically execute a function.

    Args:
        project: Angr project
        function_addr: Function address
        max_steps: Maximum number of steps to execute

    Returns:
        Dictionary with symbolic execution results
    """
    try:
        # Create symbolic state
        state = create_symbolic_state(project, function_addr)
        if not state:
            return {"error": "Failed to create symbolic state"}

        # Create simulation manager
        simgr = project.factory.simulation_manager(state)

        # Execute until max steps is reached
        steps = 0
        while simgr.active and steps < max_steps:
            simgr.step()
            steps += 1

        # Collect results
        result = {
            "steps": steps,
            "active_states": len(simgr.active),
            "deadended_states": len(simgr.deadended),
            "errored_states": len(simgr.errored),
        }

        # Add paths
        paths = {}
        for i, state in enumerate(simgr.deadended):
            path = []
            for addr in state.history.bbl_addrs:
                path.append(addr)
            paths[f"path_{i}"] = path

        result["paths"] = paths

        return result
    except Exception as e:
        logger.warning(f"Failed to symbolically execute function at 0x{function_addr:x}: {e}")
        return {"error": str(e)}


def create_call_graph(project: "angr.Project") -> Dict[int, List[int]]:
    """Create a call graph for the binary.

    Args:
        project: Angr project

    Returns:
        Dictionary mapping caller addresses to lists of callee addresses
    """
    # Check if CFG is available, if not create one
    if not hasattr(project.kb, "functions") or not project.kb.functions:
        try:
            cfg = project.analyses.CFGFast()
        except Exception as e:
            logger.warning(f"Failed to generate CFG: {e}")
            return {}

    # Build call graph
    call_graph = {}
    for func_addr, func in project.kb.functions.items():
        call_graph[func_addr] = []

        # Get callees
        for callee_addr in func.get_call_sites():
            if callee_addr in project.kb.functions:
                call_graph[func_addr].append(callee_addr)

    return call_graph
