"""Ghidra adapter for the unified reverse engineering platform."""

import json
import logging
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from src.analyzers_unified.core.interfaces import (
    Address,
    AnalysisType,
    BasicBlock,
    Binary,
    BinaryType,
    Function,
    Instruction,
    StaticAnalyzer,
    ToolAdapter,
)
from src.analyzers_unified.core.models import ExtendedBinary, Reference, Section, Symbol

from .utils import find_ghidra_install
from .wrapper import GhidraWrapper


logger = logging.getLogger(__name__)


class GhidraAdapter(StaticAnalyzer):
    """Adapter for Ghidra."""

    def __init__(self, ghidra_path: Optional[str] = None) -> None:
        """Initialize Ghidra adapter.

        Args:
            ghidra_path: Path to Ghidra installation (optional)
        """
        self.wrapper = GhidraWrapper(ghidra_path)
        self.current_binary: Optional[Binary] = None

    def load_binary(self, path: str) -> Binary:
        """Load a binary file.

        Alias for open_binary to satisfy interface.
        """
        return self.open_binary(path)

    def close(self) -> None:
        """Close the adapter and release resources."""
        self.cleanup()

    def get_metadata(self) -> Dict[str, Any]:
        """Get metadata about the binary file."""
        if not self.current_binary:
            return {}
        # In a real implementation, we might fetch more from Ghidra
        return {
            "path": self.current_binary.path,
            "arch": self.current_binary.arch,
            "bits": self.current_binary.bits,
            "format": str(self.current_binary.binary_type),
        }

    def get_symbols(self) -> Optional[Dict[Address, Function]]:
        """Get all symbols from the binary."""
        # For now, just return functions as symbols
        # Real impl would fetch labels too
        if not self.current_binary:
            return None
        return self.get_functions(self.current_binary)

    def get_call_graph(self) -> Optional[Dict[int, List[int]]]:
        """Get call graph."""
        return {}

    def get_control_flow_graph(self) -> Optional[List[BasicBlock]]:
        """Get control flow graph."""
        # This is usually per-function. Interface might need adjustment or
        # this returns a list of ALL basic blocks in the binary?
        # For now, return None or empty list
        return []

    # ... existing methods ...

    def compare_binaries(self, source_binary_path: str, target_binary_path: str) -> Dict[str, Any]:
        """Compare two binaries to find differences.

        Args:
            source_binary_path: Path to first binary
            target_binary_path: Path to second binary

        Returns:
            Comparison results
        """
        return self.wrapper.compare_binaries(source_binary_path, target_binary_path)

    def generate_patches(
        self, source_binary_path: str, target_binary_path: str, output_dir: str
    ) -> Dict[str, Any]:
        """Generate patches between two versions of a binary.

        Args:
            source_binary_path: Path to original binary
            target_binary_path: Path to new binary
            output_dir: Directory to save patches

        Returns:
            Summary of generated patches
        """
        return self.wrapper.generate_patches(source_binary_path, target_binary_path, output_dir)

    def run_script(
        self,
        script_code: str,
        script_title: str = "Custom Ghidra Script",
        imports: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Run a custom Ghidra script on the currently loaded binary.

        Args:
            script_code: Python code of the script to run
            script_title: Title of the script
            imports: List of import statements to include

        Returns:
            Script execution results
        """
        return self.wrapper.run_script(script_code, script_title, imports)

    def get_script_template(self, template_name: str, **kwargs: Any) -> str:
        """Get a predefined script template.

        Args:
            template_name: Name of the template to get
            **kwargs: Template parameters

        Returns:
            Script code for the template
        """
        return self.wrapper.get_script_template(template_name, **kwargs)

    def get_available_templates(self) -> List[str]:
        """Get a list of available script templates.

        Returns:
            List of template names
        """
        return self.wrapper.get_available_templates()

    def open_binary(self, path: str) -> Binary:
        """Open a binary file for analysis.

        Args:
            path: Path to binary file

        Returns:
            Binary object representing the file
        """
        # Use wrapper to load binary and get info
        binary_info = self.wrapper.load_binary(path)

        # Extract program info
        program_info = binary_info.get("program_info", {})

        # Determine binary type
        binary_type = BinaryType.UNKNOWN
        executable_format = program_info.get("executable_format", "").lower()
        if "elf" in executable_format:
            binary_type = BinaryType.ELF
        elif "pe" in executable_format:
            binary_type = BinaryType.PE
        elif "macho" in executable_format:
            binary_type = BinaryType.MACHO

        # Get architecture from language ID
        language_id = program_info.get("language_id", "")
        arch = "unknown"
        bits = 32

        if "x86:LE:64" in language_id:
            arch = "x86_64"
            bits = 64
        elif "x86:LE:32" in language_id:
            arch = "x86"
            bits = 32
        elif "AARCH64" in language_id:
            arch = "aarch64"
            bits = 64
        elif "ARM" in language_id:
            arch = "arm"
            bits = 32
        elif "PowerPC" in language_id:
            arch = "ppc"
            bits = 64 if ":64:" in language_id else 32
        elif "MIPS" in language_id:
            arch = "mips"
            bits = 64 if ":64:" in language_id else 32

        # Create Binary object
        binary = ExtendedBinary(
            path=path,
            binary_type=binary_type,
            arch=arch,
            bits=bits,
            entry_point=Address(value=0x0),  # Will be updated with real entry point
            functions=[],  # Init as list to match interface
        )

        # Store for later use
        self.current_binary = binary

        return binary

    def get_functions(self, binary: Binary) -> List[Function]:  # Changed return type hint
        """Get all functions in the binary.

        Args:
            binary: Binary to analyze

        Returns:
            List of Function objects
        """
        # Check if we have the right binary loaded
        if self.current_binary is None or self.current_binary.path != binary.path:
            self.open_binary(binary.path)

        # Get functions from Ghidra
        ghidra_functions = self.wrapper.get_functions()

        # Convert to our model
        functions_list = []
        # functions_map = {} # Keep map if needed internally

        for func_info in ghidra_functions:
            # Parse address
            address = Address(
                value=int(func_info["address"].replace("0x", ""), 16), is_virtual=True
            )

            # Create Function object
            function = Function(
                name=func_info["name"],
                address=address,
                basic_blocks=[],  # Will be populated by get_basic_blocks
                is_imported=func_info.get("is_library", False),
                signature=func_info.get("signature", None),
                calling_convention=func_info.get("calling_convention", None),
                parameters=[],
                local_variables=[],
            )

            # Extract parameters
            for param in func_info.get("parameters", []):
                parameter_info = {
                    "name": param.get("name", ""),
                    "type": param.get("datatype", "unknown"),
                    "location": param.get("storage", "unknown"),
                }
                function.parameters.append(parameter_info)

            # Add to list
            functions_list.append(function)
            # functions_map[address] = function

        # Update binary with functions
        binary.functions = functions_list

        return functions_list

    def get_basic_blocks(
        self, function: Function
    ) -> List[BasicBlock]:  # Kept as is, but might be called less
        """Get all basic blocks in a function.

        Args:
            function: Function to analyze

        Returns:
            List of BasicBlock objects
        """
        if not function.address:
            return []

        # Convert function address to string for Ghidra
        func_addr = f"0x{function.address.value:x}"

        # Get basic blocks from Ghidra
        blocks_info = self.wrapper.get_basic_blocks(func_addr)

        # Map to keep track of blocks by address
        blocks_by_addr = {}

        # First pass: create basic blocks
        for block_info in blocks_info:
            # Parse addresses
            start_addr = Address(
                value=int(block_info["start_address"].replace("0x", ""), 16),
                is_virtual=True,
            )
            # end_addr = Address(...)

            # Create instructions
            instructions = []
            for instr_info in block_info.get("instructions", []):
                instr_addr = Address(
                    value=int(instr_info["address"].replace("0x", ""), 16),
                    is_virtual=True,
                )

                # Parse instruction text to get operands
                instr_text = instr_info.get("instruction", "")
                parts = instr_text.split(" ", 1)
                operands = parts[1] if len(parts) > 1 else ""

                instruction = Instruction(
                    address=instr_addr,
                    bytes=b"",  # Bytes not provided by Ghidra script
                    mnemonic=instr_info.get("mnemonic", ""),
                    operands=operands,
                    size=0,  # Will be calculated from end-start for the whole block
                    groups=[],
                )

                instructions.append(instruction)

            # Create basic block
            block = BasicBlock(address=start_addr, instructions=instructions, type="normal")

            # Store by address
            blocks_by_addr[start_addr.value] = block

        # Second pass: set up successors and predecessors
        for block_info in blocks_info:
            start_addr_int = int(block_info["start_address"].replace("0x", ""), 16)
            block = blocks_by_addr.get(start_addr_int)
            if not block:
                continue

            for succ_addr_str in block_info.get("successors", []):
                succ_addr = int(succ_addr_str.replace("0x", ""), 16)
                if succ_addr in blocks_by_addr:
                    succ_block = blocks_by_addr[succ_addr]
                    block.successors.append(succ_block)
                    succ_block.predecessors.append(block)

        # Update function with basic blocks
        basic_blocks = list(blocks_by_addr.values())
        function.basic_blocks = basic_blocks

        return basic_blocks

    def disassemble(self, address: Address, lines: int = 20) -> Optional[List[Instruction]]:
        """Disassemble code starting from the given address."""
        # Wrapper doesn't have a direct 'disassemble' method for arbitrary address
        # We can implement it via 'get_basic_blocks' logic or similar if needed.
        # For now, return empty or None
        return None

    def decompile(self, address: Address, output_format: str = "c") -> Optional[str]:
        """Decompile code starting from the given address."""
        # We assume address points to start of function for now
        # Create a dummy function object with address
        func = Function(address=address)
        return self.get_decompiled_function(func)

    def get_instructions(self, address: Address) -> Optional[List[Instruction]]:
        """Get low-level instructions for a function starting from the given address."""
        # Similar to disassemble, can reuse existing logic if we map address to function
        return None

    def get_strings(self, min_length: int = 0) -> Optional[List[str]]:
        """Get all strings from the binary with minimum length."""
        if not self.current_binary:
            return None
        # Wrapper returns list of dicts, interface expects list of strings?
        # Interface in `core/interfaces.py`: `get_strings(self, min_length: int = 0) -> Optional[List[str]]`
        raw_strings = self.find_strings(self.current_binary)
        # find_strings returns Dict[Address, str]
        return list(raw_strings.values())

    # ... existing methods ...

    def analyze(
        self, binary: Binary, analysis_type: AnalysisType = AnalysisType.STATIC
    ) -> Dict[str, Any]:
        """Perform analysis on the binary."""
        # Check if we have the right binary loaded
        if self.current_binary is None or self.current_binary.path != binary.path:
            self.open_binary(binary.path)

        if analysis_type == AnalysisType.STATIC:
            # Perform static analysis by combining multiple Ghidra analyses

            # Get basic information
            functions = self.get_functions(binary)

            # Get strings, imports, exports
            strings = self.find_strings(binary)
            imports = self.get_imports(binary)
            exports = self.get_exports(binary)

            # Return combined results
            return {
                "functions_count": len(functions),
                "strings_count": len(strings),
                "imports_count": len(imports),
                "exports_count": len(exports),
            }

        return {"error": f"Analysis type {analysis_type} not supported"}

    def find_strings(self, binary: Binary) -> Dict[Address, str]:
        """Find all strings in the binary.

        Args:
            binary: Binary to analyze

        Returns:
            Dictionary mapping addresses to strings
        """
        # Check if we have the right binary loaded
        if self.current_binary is None or self.current_binary.path != binary.path:
            self.open_binary(binary.path)

        # Get strings from Ghidra
        strings_info = self.wrapper.get_strings()

        # Convert to dictionary
        strings = {}
        for string_info in strings_info:
            addr = Address(value=int(string_info["address"].replace("0x", ""), 16), is_virtual=True)
            strings[addr] = string_info["value"]

        # Update binary if it's an ExtendedBinary
        if isinstance(binary, ExtendedBinary):
            binary.strings = strings

        return strings

    def find_references(self, address: Address) -> List[Address]:
        """Find all references to an address.

        Args:
            address: Address to find references to

        Returns:
            List of addresses that reference the given address
        """
        if self.current_binary is None:
            return []

        # Convert address to string for Ghidra
        addr_str = f"0x{address.value:x}"

        # Get cross-references from Ghidra
        xrefs = self.wrapper.analyze_cross_references(addr_str)

        # Extract reference addresses
        references = []
        for ref_info in xrefs.get("references", []):
            from_addr = Address(
                value=int(ref_info["from_address"].replace("0x", ""), 16),
                is_virtual=True,
            )
            references.append(from_addr)

        return references

    def get_imports(self, binary: Binary) -> Dict[str, Address]:
        """Get all imported functions.

        Args:
            binary: Binary to analyze

        Returns:
            Dictionary mapping import names to addresses
        """
        # Check if we have the right binary loaded
        if self.current_binary is None or self.current_binary.path != binary.path:
            self.open_binary(binary.path)

        # Get imports from Ghidra
        imports_info = self.wrapper.get_imports()

        # Convert to dictionary
        imports = {}
        for import_info in imports_info:
            # Skip entries with address 0x0
            if import_info["address"] == "0x0":
                continue

            addr = Address(value=int(import_info["address"].replace("0x", ""), 16), is_virtual=True)
            name = f"{import_info['library']}:{import_info['name']}"
            imports[name] = addr

        # Update binary if it's an ExtendedBinary
        if isinstance(binary, ExtendedBinary):
            binary.imports = imports

        return imports

    def get_exports(self, binary: Binary) -> Dict[str, Address]:
        """Get all exported functions.

        Args:
            binary: Binary to analyze

        Returns:
            Dictionary mapping export names to addresses
        """
        # Check if we have the right binary loaded
        if self.current_binary is None or self.current_binary.path != binary.path:
            self.open_binary(binary.path)

        # Get exports from Ghidra
        exports_info = self.wrapper.get_exports()

        # Convert to dictionary
        exports = {}
        for export_info in exports_info:
            addr = Address(value=int(export_info["address"].replace("0x", ""), 16), is_virtual=True)
            exports[export_info["name"]] = addr

        # Update binary if it's an ExtendedBinary
        if isinstance(binary, ExtendedBinary):
            binary.exports = exports

        return exports

    def cleanup(self) -> None:
        """Clean up temporary files and resources."""
        if hasattr(self, "wrapper"):
            self.wrapper.cleanup()
