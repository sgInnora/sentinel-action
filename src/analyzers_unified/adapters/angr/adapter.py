"""Angr adapter implementation.

This module implements the Angr adapter for the unified reverse engineering platform,
using the enhanced AngrWrapper to interact with Angr.
"""

import logging
import os
import time
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union


try:
    import angr
    import claripy

    HAS_ANGR = True
except ImportError:
    HAS_ANGR = False

from ...core.interfaces import (
    Address,
    AnalysisType,
    BasicBlock,
    Binary,
    BinaryType,
    Function,
    Instruction,
    SymbolicExecutor,
)
from ...core.models import CallGraph, ControlFlowGraph, ExtendedBinary, Section, Symbol
from ...core.references import (
    CallReference,
    DataReference,
    ExportReference,
    ImportReference,
    JumpReference,
    Reference,
    ReferenceManager,
    ReferenceType,
    StringReference,
)
from .utils import check_angr_installed, get_angr_version
from .wrapper import AngrCommandError, AngrWrapper, AngrWrapperError


logger = logging.getLogger(__name__)


class AngrError(Exception):
    """Exception raised for Angr errors."""

    pass


class AngrAdapter(SymbolicExecutor):
    """Angr adapter for symbolic execution using the enhanced AngrWrapper."""

    # Default timeout for operations (in seconds)
    DEFAULT_TIMEOUT = 60

    def __init__(
        self,
        auto_load_libs: bool = False,
        with_cache: bool = True,
        debug: bool = False,
        timeout: int = DEFAULT_TIMEOUT,
        persistent_cache: bool = False,
        cache_dir: Optional[str] = None,
        max_retries: int = 3,
    ):
        """Initialize the Angr adapter.

        Args:
            auto_load_libs: Whether to automatically load libraries
            with_cache: Whether to enable command caching
            debug: Whether to enable debug logging
            timeout: Default timeout for operations in seconds
            persistent_cache: Whether to persist cache to disk
            cache_dir: Directory for persistent cache
            max_retries: Maximum number of retries for failed operations

        Raises:
            ImportError: If angr is not installed
            RuntimeError: If angr is not found
        """
        if not HAS_ANGR:
            raise ImportError("angr not installed. Install with: pip install angr")

        if not check_angr_installed():
            raise RuntimeError("angr not found. Please install angr first.")

        self.auto_load_libs = auto_load_libs
        self.with_cache = with_cache
        self.debug = debug
        self.timeout = timeout
        self.persistent_cache = persistent_cache
        self.cache_dir = cache_dir
        self.max_retries = max_retries
        self.version = get_angr_version()
        self.wrapper = None
        self.references = ReferenceManager()

        logger.info(f"Angr adapter initialized with version: {self.version}")

    def __del__(self) -> None:
        """Clean up resources."""
        self.close()

    def close(self) -> None:
        """Close the AngrWrapper."""
        if self.wrapper:
            self.wrapper.close()
            self.wrapper = None

        # Clear references
        self.references.clear()

    @staticmethod
    def is_available() -> bool:
        """Check if Angr is available.

        Returns:
            True if Angr is available, False otherwise
        """
        return check_angr_installed()

    def _init_wrapper(self, path: str) -> None:
        """Initialize the AngrWrapper with the given binary path.

        Args:
            path: Path to the binary file

        Raises:
            AngrWrapperError: If initialization fails
        """
        # Close existing wrapper
        self.close()

        try:
            # Create new wrapper with enhanced features
            self.wrapper = AngrWrapper(
                path=path,
                auto_load_libs=self.auto_load_libs,
                with_cache=self.with_cache,
                cache_size=500,
                cache_ttl=3600,  # 1 hour cache TTL
                persistent_cache=self.persistent_cache,
                cache_dir=self.cache_dir,
                debug=self.debug,
                max_retries=self.max_retries,
                timeout=self.timeout,
                history_size=100,
            )

            # Clear and rebuild references
            self.references.clear()

            if self.debug:
                logger.debug(f"Enhanced AngrWrapper initialized for: {path}")

        except Exception as e:
            error_msg = f"Failed to initialize AngrWrapper: {e}"
            logger.error(error_msg)
            raise AngrWrapperError(error_msg)

    def open_binary(self, path: str) -> Binary:
        """Open a binary file for analysis.

        Args:
            path: Path to the binary file

        Returns:
            Binary object with basic information

        Raises:
            AngrError: If opening the binary fails
        """
        try:
            # Initialize AngrWrapper
            self._init_wrapper(path)

            if not self.wrapper:
                raise AngrError("AngrWrapper not initialized")

            # Get binary information
            info = self.wrapper.get_info()

            # Create binary type enum
            try:
                binary_type = BinaryType[info["binary_type"]]
            except KeyError:
                binary_type = BinaryType.UNKNOWN

            # Create entry point address
            entry_point_addr = Address(value=info["entry_point"], is_virtual=True)

            # Create the binary object
            binary = ExtendedBinary(
                path=path,
                binary_type=binary_type,
                arch=info["arch"],
                bits=info["bits"],
                entry_point=entry_point_addr,
            )

            # Load sections
            self._load_sections(binary)

            # Load imports and exports
            self._load_imports_exports(binary)

            # Build initial references
            self._build_references(binary)

            return binary
        except Exception as e:
            raise AngrError(f"Failed to open binary with Angr: {e}")

    def _load_sections(self, binary: ExtendedBinary) -> None:
        """Load sections from the binary.

        Args:
            binary: Binary to load sections into

        Raises:
            AngrError: If the wrapper is not initialized
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        # Get sections
        sections_data = self.wrapper.get_sections()

        for section_info in sections_data:
            name = section_info.get("name", "")
            vaddr = section_info.get("vaddr", 0)
            size = section_info.get("size", 0)
            flags = section_info.get("flags", "")

            # Skip sections with no name or invalid address
            if not name or vaddr == 0:
                continue

            # Create section address
            section_addr = Address(value=vaddr, is_virtual=True)

            # Create and add section
            section = Section(name=name, address=section_addr, size=size, permissions=flags)

            binary.sections[name] = section

            if self.debug:
                logger.debug(f"Loaded section: {name} at {section_addr} with size {size}")

        logger.info(f"Loaded {len(binary.sections)} sections")

    def _load_imports_exports(self, binary: ExtendedBinary) -> None:
        """Load imports and exports from the binary.

        Args:
            binary: Binary to load imports/exports into

        Raises:
            AngrError: If the wrapper is not initialized
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        # Load imports
        imports_data = self.wrapper.get_imports()
        for import_info in imports_data:
            name = import_info.get("name", "")
            vaddr = import_info.get("plt", 0)  # Use PLT address

            if name and vaddr:
                import_addr = Address(value=vaddr, is_virtual=True)
                binary.imports[name] = import_addr

                # Create import reference
                self._add_import_reference(name, import_addr)

                if self.debug:
                    logger.debug(f"Loaded import: {name} at {import_addr}")

        # Load exports
        exports_data = self.wrapper.get_exports()
        for export_info in exports_data:
            name = export_info.get("name", "")
            vaddr = export_info.get("vaddr", 0)

            if name and vaddr:
                export_addr = Address(value=vaddr, is_virtual=True)
                binary.exports[name] = export_addr

                # Create export reference
                self._add_export_reference(name, export_addr)

                if self.debug:
                    logger.debug(f"Loaded export: {name} at {export_addr}")

        logger.info(f"Loaded {len(binary.imports)} imports and {len(binary.exports)} exports")

    def _add_import_reference(self, name: str, address: Address) -> None:
        """Add an import reference.

        Args:
            name: Import name
            address: Import address
        """
        ref = ImportReference(
            source_address=address,  # Source is the import address itself
            target_address=address,
            type=ReferenceType.IMPORT,
            library_name=name.split(".")[0] if "." in name else None,
            symbol_name=name,
        )
        self.references.add_reference(ref)

    def _add_export_reference(self, name: str, address: Address) -> None:
        """Add an export reference.

        Args:
            name: Export name
            address: Export address
        """
        ref = ExportReference(
            source_address=address,  # Source is the export address itself
            target_address=address,
            type=ReferenceType.EXPORT,
            symbol_name=name,
        )
        self.references.add_reference(ref)

    def _build_references(self, binary: ExtendedBinary) -> None:
        """Build references for the binary.

        Args:
            binary: Binary to build references for

        Raises:
            AngrError: If the wrapper is not initialized
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        # First load functions
        functions = self.get_functions(binary)

        # Build call references
        for func_addr, function in functions.items():
            # Skip imported functions
            if function.is_imported:
                continue

            # Load basic blocks for the function
            if not function.basic_blocks:
                function.basic_blocks = self.get_basic_blocks(function)

            # Process all blocks to find call and jump references
            for block in function.basic_blocks:
                for instr in block.instructions:
                    # Process call instructions
                    if hasattr(instr, "is_call") and instr.is_call:
                        self._process_call_instruction(instr, function)

                    # Process jump instructions
                    elif hasattr(instr, "is_jump") and instr.is_jump:
                        self._process_jump_instruction(instr, block)

        # Build string references
        self._build_string_references(binary)

        logger.info(f"Built {len(self.references.get_all_references())} references")

    def _process_call_instruction(self, instr: Instruction, function: Function) -> None:
        """Process a call instruction to build references.

        Args:
            instr: Call instruction
            function: Function containing the instruction
        """
        if not self.wrapper:
            return

        # Try to get the target address from operands
        target_addr = self._extract_target_from_operands(instr.operands)
        if not target_addr:
            return

        # Create call reference
        source_addr = instr.address
        ref = CallReference(
            source_address=source_addr,
            target_address=target_addr,
            type=ReferenceType.CALL,
            source_instruction=instr,
            call_site_offset=source_addr.value - function.address.value,
            is_indirect=not instr.operands.startswith("0x"),
        )
        self.references.add_reference(ref)

    def _process_jump_instruction(self, instr: Instruction, block: BasicBlock) -> None:
        """Process a jump instruction to build references.

        Args:
            instr: Jump instruction
            block: Basic block containing the instruction
        """
        if not self.wrapper:
            return

        # Try to get the target address from operands
        target_addr = self._extract_target_from_operands(instr.operands)
        if not target_addr:
            return

        # Create jump reference
        source_addr = instr.address
        ref = JumpReference(
            source_address=source_addr,
            target_address=target_addr,
            type=(
                ReferenceType.JUMP
                if not hasattr(instr, "is_conditional") or not instr.is_conditional
                else ReferenceType.COND_JUMP
            ),
            source_instruction=instr,
            is_conditional=hasattr(instr, "is_conditional") and instr.is_conditional,
            condition=(
                instr.mnemonic
                if hasattr(instr, "is_conditional") and instr.is_conditional
                else None
            ),
        )
        self.references.add_reference(ref)

    def _extract_target_from_operands(self, operands: str) -> Optional[Address]:
        """Extract target address from instruction operands.

        Args:
            operands: Instruction operands string

        Returns:
            Target address or None if extraction fails
        """
        # Simple case: direct address (0x...)
        if operands.startswith("0x"):
            try:
                addr_value = int(operands.split()[0], 16)
                return Address(value=addr_value, is_virtual=True)
            except (ValueError, IndexError):
                pass

        # More complex cases would require more parsing logic
        return None

    def _build_string_references(self, binary: ExtendedBinary) -> None:
        """Build string references for the binary.

        Args:
            binary: Binary to build string references for
        """
        if not self.wrapper:
            return

        # Get strings
        strings_dict = self.wrapper.get_strings()

        for addr, string_value in strings_dict.items():
            # Create string address
            string_addr = Address(value=addr, is_virtual=True)

            # Store string in binary
            binary.strings[string_addr] = string_value

            # Create string reference
            ref = StringReference(
                source_address=string_addr,  # Source is the string address itself
                target_address=string_addr,
                type=ReferenceType.STRING,
                string_value=string_value,
                string_length=len(string_value),
            )
            self.references.add_reference(ref)

            # Find references to this string
            refs_data = self.wrapper.get_references_to(addr)

            for ref_info in refs_data:
                from_addr = ref_info.get("from", 0)

                if not from_addr:
                    continue

                # Create reference
                source_addr = Address(value=from_addr, is_virtual=True)
                str_ref = StringReference(
                    source_address=source_addr,
                    target_address=string_addr,
                    type=ReferenceType.STRING,
                    string_value=string_value,
                    string_length=len(string_value),
                )
                self.references.add_reference(str_ref)

    def get_functions(self, binary: Binary) -> Dict[Address, Function]:
        """Get all functions in the binary.

        Args:
            binary: Binary to get functions from

        Returns:
            Dictionary mapping addresses to functions
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        # Get functions
        functions_data = self.wrapper.get_functions()

        # Process functions
        functions = {}
        for func_info in functions_data:
            addr = func_info.get("offset", 0)
            name = func_info.get("name", f"func_{addr:x}")
            is_import = func_info.get("is-import", False)
            signature = func_info.get("signature", None)

            # Create function address
            func_addr = Address(value=addr, is_virtual=True)

            # Create function (basic blocks will be loaded later)
            function = Function(
                name=name,
                address=func_addr,
                basic_blocks=[],
                is_imported=is_import,
                signature=signature,
            )

            # Add to dictionary
            functions[func_addr] = function

            if self.debug:
                logger.debug(f"Loaded function: {name} at {func_addr}")

        logger.info(f"Loaded {len(functions)} functions")
        return functions

    def get_basic_blocks(self, function: Function) -> List[BasicBlock]:
        """Get all basic blocks in a function.

        Args:
            function: Function to get basic blocks from

        Returns:
            List of basic blocks
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        # Get blocks for the function
        blocks_data = self.wrapper.get_basic_blocks(function.address.value)

        # Process blocks
        basic_blocks = []
        addr_to_block = {}

        # First pass: create blocks
        for block_info in blocks_data:
            addr = block_info.get("addr", 0)
            size = block_info.get("size", 0)
            ninstr = block_info.get("ninstr", 0)

            # Create block address
            block_addr = Address(value=addr, is_virtual=True)

            # Create basic block (instructions will be loaded later)
            basic_block = BasicBlock(address=block_addr, instructions=[])

            # Set additional properties if supported by the BasicBlock class
            if hasattr(basic_block, "size"):
                basic_block.size = size

            # Determine block type if possible
            if hasattr(basic_block, "type"):
                # Analyze block to determine its type
                if block_info.get("jump") is None and block_info.get("fail") is None:
                    basic_block.type = "RETURN"  # Likely a return block
                elif block_info.get("fail") is not None:
                    basic_block.type = "CONDITIONAL_JUMP"
                else:
                    basic_block.type = "NORMAL"

            # Load instructions for the block
            instructions = self._load_block_instructions(block_addr, ninstr)
            basic_block.instructions = instructions

            # Add to list and mapping
            basic_blocks.append(basic_block)
            addr_to_block[addr] = basic_block

            if self.debug:
                logger.debug(
                    f"Created basic block at {block_addr} with {len(instructions)} instructions"
                )

        # Second pass: link blocks (successors/predecessors)
        for block_info in blocks_data:
            addr = block_info.get("addr", 0)
            jump = block_info.get("jump", None)
            fail = block_info.get("fail", None)

            # Get the current block
            block = addr_to_block.get(addr)
            if not block:
                continue

            # Initialize empty lists if they don't exist
            if not hasattr(block, "successors") or block.successors is None:
                block.successors = []
            if not hasattr(block, "predecessors") or block.predecessors is None:
                block.predecessors = []

            # Add jump target as successor
            if jump is not None and jump in addr_to_block:
                jump_block = addr_to_block[jump]

                # Initialize lists for jump block if needed
                if not hasattr(jump_block, "predecessors") or jump_block.predecessors is None:
                    jump_block.predecessors = []

                block.successors.append(jump_block)
                jump_block.predecessors.append(block)

            # Add fail target as successor
            if fail is not None and fail in addr_to_block:
                fail_block = addr_to_block[fail]

                # Initialize lists for fail block if needed
                if not hasattr(fail_block, "predecessors") or fail_block.predecessors is None:
                    fail_block.predecessors = []

                block.successors.append(fail_block)
                fail_block.predecessors.append(block)

        logger.info(f"Loaded {len(basic_blocks)} basic blocks for function {function.name}")
        return basic_blocks

    def _load_block_instructions(self, block_addr: Address, ninstr: int) -> List[Instruction]:
        """Load instructions for a basic block.

        Args:
            block_addr: Basic block address
            ninstr: Estimated number of instructions

        Returns:
            List of loaded instructions
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        # Get instructions for the block
        disasm = self.wrapper.get_disassembly(block_addr.value, ninstr)

        # Process instructions
        instructions = []
        for instr_info in disasm:
            addr = instr_info.get("offset", 0)

            # Extract mnemonic and operands from disasm string
            disasm_str = instr_info.get("disasm", "")
            parts = disasm_str.split(" ", 1)
            mnemonic = parts[0] if parts else ""
            operands = parts[1] if len(parts) > 1 else ""

            # Create instruction address
            instr_addr = Address(value=addr, is_virtual=True)

            # Get instruction bytes from hex string
            instr_bytes = b""
            if "bytes" in instr_info:
                try:
                    instr_bytes = bytes.fromhex(instr_info["bytes"])
                except ValueError:
                    # If conversion fails, try reading directly
                    instr_bytes = self.wrapper.read_memory(addr, 16)  # Read a reasonable size

            # Create instruction
            instruction = Instruction(
                address=instr_addr,
                bytes=instr_bytes,
                mnemonic=mnemonic,
                operands=operands,
            )

            # Add enhanced attributes if supported
            if hasattr(instruction, "size") and "size" in instr_info:
                instruction.size = instr_info["size"]

            # Detect instruction type
            if hasattr(instruction, "is_call"):
                instruction.is_call = "call" in mnemonic.lower()

            if hasattr(instruction, "is_jump"):
                jump_mnemonics = [
                    "jmp",
                    "je",
                    "jne",
                    "jz",
                    "jnz",
                    "ja",
                    "jb",
                    "jg",
                    "jl",
                ]
                instruction.is_jump = any(j in mnemonic.lower() for j in jump_mnemonics)

            if hasattr(instruction, "is_conditional") and instruction.is_jump:
                # Unconditional jumps are just "jmp"
                instruction.is_conditional = mnemonic.lower() != "jmp"

            if hasattr(instruction, "groups"):
                # Categorize instruction
                groups = []
                if "call" in mnemonic.lower():
                    groups.append("call")
                if any(j in mnemonic.lower() for j in jump_mnemonics):
                    groups.append("jump")
                if "ret" in mnemonic.lower():
                    groups.append("ret")
                instruction.groups = groups

            # Add to list
            instructions.append(instruction)

        return instructions

    def get_instructions(self, basic_block: BasicBlock) -> List[Instruction]:
        """Get all instructions in a basic block.

        Note: This implementation just returns the instructions already loaded
        in the basic block, rather than fetching them again.

        Args:
            basic_block: Basic block to get instructions from

        Returns:
            List of instructions
        """
        return basic_block.instructions

    def get_decompiled_function(self, function: Function) -> str:
        """Get decompiled code for a function.

        Note: Angr's decompilation capabilities are experimental, so this might not
        produce good results. Consider using a dedicated decompiler like Ghidra instead.

        Args:
            function: Function to decompile

        Returns:
            Decompiled code as string
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        try:
            # Analyze with Clinic if available
            result = self.wrapper.run_analysis("Clinic", function.address.value)

            if result and hasattr(result, "codegen"):
                return str(result.codegen)
            return "Decompilation failed (no result)"
        except AngrCommandError as e:
            logger.warning(f"Decompilation failed for function {function.name}: {e}")

            # Try fallback - see if Decompiler is available instead of Clinic
            try:
                result = self.wrapper.run_analysis("Decompiler", function.address.value)
                if result and hasattr(result, "codegen"):
                    return str(result.codegen)
            except Exception:
                pass

            return f"Decompilation failed: {e}"

    def analyze(
        self,
        binary: Binary,
        analysis_type: AnalysisType,
        timeout: Optional[int] = None,
        background: bool = False,
    ) -> Any:
        """Perform analysis on the binary with enhanced timeout and background support.

        Args:
            binary: Binary to analyze
            analysis_type: Type of analysis to perform
            timeout: Timeout for analysis in seconds (None to use default)
            background: Whether to run analysis in the background

        Returns:
            Analysis results (depends on analysis type)
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        analysis_result = {"status": "success", "analysis_type": str(analysis_type)}

        if analysis_type == AnalysisType.STATIC:
            # Run CFG analysis
            try:
                # Run CFG analysis with timeout
                cfg = self.wrapper.run_analysis("CFGFast", timeout=timeout)

                # Get functions if not already loaded
                if not hasattr(binary, "functions") or not binary.functions:
                    binary.functions = self.get_functions(binary)
                    analysis_result["function_count"] = len(binary.functions)

                # If running in background mode, return early with status
                if background:
                    task_id = self._run_static_analysis_background(binary, timeout)
                    return {
                        "status": "running",
                        "task_id": task_id,
                        "analysis_type": str(analysis_type),
                        "function_count": analysis_result.get("function_count", 0),
                    }

                # Load basic blocks for each function
                block_count = 0
                for func_addr, function in binary.functions.items():
                    if not function.basic_blocks:
                        function.basic_blocks = self.get_basic_blocks(function)
                        block_count += len(function.basic_blocks)

                analysis_result["block_count"] = block_count

                # Build cross-references and data references
                self._build_references(binary)

                # Get string references
                strings = binary.strings if hasattr(binary, "strings") and binary.strings else {}
                if not strings:
                    binary.strings = {}
                    strings_dict = self.wrapper.get_strings(timeout=timeout)
                    for addr, string_value in strings_dict.items():
                        string_addr = Address(value=addr, is_virtual=True)
                        binary.strings[string_addr] = string_value

                analysis_result["string_count"] = (
                    len(binary.strings) if hasattr(binary, "strings") else 0
                )
                analysis_result["xref_count"] = len(self.references.get_all_references())

                logger.info(
                    f"Static analysis completed with {analysis_result['function_count']} functions, "
                    f"{analysis_result['block_count']} blocks, and {analysis_result['xref_count']} references"
                )

                return analysis_result
            except Exception as e:
                logger.warning(f"Static analysis failed: {e}")
                return {"status": "error", "message": f"Static analysis failed: {e}"}

        elif analysis_type == AnalysisType.SYMBOLIC:
            # Run symbolic execution on all functions
            try:
                # Get functions if not already loaded
                if not hasattr(binary, "functions") or not binary.functions:
                    binary.functions = self.get_functions(binary)

                # If running in background mode, return early with status
                if background:
                    task_id = self._run_symbolic_analysis_background(binary, timeout)
                    return {
                        "status": "running",
                        "task_id": task_id,
                        "analysis_type": str(analysis_type),
                    }

                # Run symbolic execution on a subset of functions (first 5)
                results = {}
                for i, (func_addr, function) in enumerate(binary.functions.items()):
                    if i >= 5:  # Limit to 5 functions to avoid long execution
                        break

                    if function.is_imported:
                        continue

                    # Use timeout per function for better control
                    func_timeout = timeout // 5 if timeout else None  # Split timeout
                    try:
                        results[function.name] = self.execute_symbolically(
                            function, timeout=func_timeout
                        )
                    except AngrError as e:
                        results[function.name] = {"error": str(e)}

                analysis_result["results"] = results
                logger.info(f"Symbolic analysis completed for {len(results)} functions")

                return analysis_result
            except Exception as e:
                logger.warning(f"Symbolic analysis failed: {e}")
                return {"status": "error", "message": f"Symbolic analysis failed: {e}"}

        else:
            # Other analysis types not supported
            logger.warning(f"Analysis type {analysis_type} not supported by AngrAdapter")
            return {
                "status": "error",
                "message": f"Analysis type {analysis_type} not supported",
            }

    def _run_static_analysis_background(self, binary: Binary, timeout: Optional[int] = None) -> str:
        """Run static analysis in the background.

        Args:
            binary: Binary to analyze
            timeout: Timeout for analysis

        Returns:
            Background task ID
        """
        # Create a unique task ID
        import hashlib
        import time

        task_id = hashlib.md5(  # nosec B324
            f"static_analysis:{binary.path}:{time.time()}".encode()
        ).hexdigest()

        # Define the background task function
        def background_task() -> Any:
            try:
                block_count = 0
                for func_addr, function in binary.functions.items():
                    if not function.basic_blocks:
                        function.basic_blocks = self.get_basic_blocks(function)
                        block_count += len(function.basic_blocks)

                # Build cross-references and data references
                self._build_references(binary)

                # Get string references
                if not hasattr(binary, "strings") or not binary.strings:
                    binary.strings = {}
                    strings_dict = self.wrapper.get_strings(timeout=timeout)
                    for addr, string_value in strings_dict.items():
                        string_addr = Address(value=addr, is_virtual=True)
                        binary.strings[string_addr] = string_value

                result = {
                    "status": "completed",
                    "function_count": len(binary.functions) if hasattr(binary, "functions") else 0,
                    "block_count": block_count,
                    "string_count": len(binary.strings) if hasattr(binary, "strings") else 0,
                    "xref_count": len(self.references.get_all_references()),
                }

                return result
            except Exception as e:
                logger.error(f"Background static analysis failed: {e}")
                return {"status": "error", "message": str(e)}

        # Run the analysis in the background through the wrapper
        if self.wrapper:
            return self.wrapper._run_background_analysis(
                analysis_name="static_analysis",
                analysis_class=background_task,
                args=(),
                kwargs={},
            )
        raise AngrError("AngrWrapper not initialized")

    def _run_symbolic_analysis_background(
        self, binary: Binary, timeout: Optional[int] = None
    ) -> str:
        """Run symbolic analysis in the background.

        Args:
            binary: Binary to analyze
            timeout: Timeout for analysis

        Returns:
            Background task ID
        """
        # Create a unique task ID
        import hashlib
        import time

        task_id = hashlib.md5(  # nosec B324
            f"symbolic_analysis:{binary.path}:{time.time()}".encode()
        ).hexdigest()

        # Define the background task function
        def background_task() -> Any:
            try:
                results = {}
                functions_to_analyze = []

                # Collect the first 5 non-imported functions
                count = 0
                for func_addr, function in binary.functions.items():
                    if function.is_imported:
                        continue

                    functions_to_analyze.append(function)
                    count += 1

                    if count >= 5:
                        break

                # Process each function
                for function in functions_to_analyze:
                    # Use timeout per function for better control
                    func_timeout = timeout // len(functions_to_analyze) if timeout else None
                    try:
                        results[function.name] = self.execute_symbolically(
                            function, timeout=func_timeout
                        )
                    except AngrError as e:
                        results[function.name] = {"error": str(e)}

                return {
                    "status": "completed",
                    "results": results,
                    "analyzed_count": len(results),
                }
            except Exception as e:
                logger.error(f"Background symbolic analysis failed: {e}")
                return {"status": "error", "message": str(e)}

        # Run the analysis in the background through the wrapper
        if self.wrapper:
            return self.wrapper._run_background_analysis(
                analysis_name="symbolic_analysis",
                analysis_class=background_task,
                args=(),
                kwargs={},
            )
        raise AngrError("AngrWrapper not initialized")

    def find_strings(
        self, binary: Binary, timeout: Optional[int] = None, background: bool = False
    ) -> Union[Dict[Address, str], Dict[str, Any]]:
        """Find all strings in the binary with timeout and background support.

        Args:
            binary: Binary to find strings in
            timeout: Timeout for operation in seconds (None to use default)
            background: Whether to run in the background

        Returns:
            Dictionary mapping addresses to strings, or task status if running in background

        Raises:
            AngrError: If the wrapper is not initialized
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # If strings are already loaded in the binary, return them
        if hasattr(binary, "strings") and binary.strings:
            return binary.strings

        # If running in background mode
        if background:
            return self._run_find_strings_background(binary, timeout)

        # Otherwise, load strings with timeout
        try:
            strings_dict = self.wrapper.get_strings(timeout=timeout)

            # Process strings
            result = {}
            for addr, string_value in strings_dict.items():
                string_addr = Address(value=addr, is_virtual=True)
                result[string_addr] = string_value

                # Create string reference in our reference manager
                ref = StringReference(
                    source_address=string_addr,  # Source is the string address itself
                    target_address=string_addr,
                    type=ReferenceType.STRING,
                    string_value=string_value,
                    string_length=len(string_value),
                )
                self.references.add_reference(ref)

            # Store strings in binary for future use
            if not hasattr(binary, "strings"):
                binary.strings = {}
            binary.strings.update(result)

            logger.info(f"Found {len(result)} strings")
            return result
        except Exception as e:
            logger.warning(f"Failed to find strings: {e}")
            return {"status": "error", "message": f"Failed to find strings: {e}"}

    def _run_find_strings_background(
        self, binary: Binary, timeout: Optional[int] = None
    ) -> Dict[str, Any]:
        """Run string finding in the background.

        Args:
            binary: Binary to find strings in
            timeout: Timeout for operation

        Returns:
            Task status information
        """

        # Define the background task function
        def background_task() -> Any:
            try:
                # Load strings
                strings_dict = self.wrapper.get_strings(timeout=timeout)

                # Process strings
                result = {}
                references_count = 0

                for addr, string_value in strings_dict.items():
                    string_addr = Address(value=addr, is_virtual=True)
                    result[addr] = string_value  # Using integer keys for JSON serialization

                    # Create string reference in our reference manager
                    ref = StringReference(
                        source_address=string_addr,
                        target_address=string_addr,
                        type=ReferenceType.STRING,
                        string_value=string_value,
                        string_length=len(string_value),
                    )
                    self.references.add_reference(ref)
                    references_count += 1

                # Store strings in binary for future use
                if not hasattr(binary, "strings"):
                    binary.strings = {}

                # Convert integer keys back to Address objects
                for addr, string_value in result.items():
                    binary.strings[Address(value=addr, is_virtual=True)] = string_value

                return {
                    "status": "completed",
                    "string_count": len(result),
                    "references_added": references_count,
                }
            except Exception as e:
                logger.error(f"Background string finding failed: {e}")
                return {"status": "error", "message": str(e)}

        # Run the task in the background
        if self.wrapper:
            task_id = self.wrapper._run_background_analysis(
                analysis_name="find_strings",
                analysis_class=background_task,
                args=(),
                kwargs={},
            )

            return {
                "status": "running",
                "task_id": task_id,
                "operation": "find_strings",
            }
        raise AngrError("AngrWrapper not initialized")

    def find_references(
        self, address: Address, timeout: Optional[int] = None, background: bool = False
    ) -> Union[List[Address], Dict[str, Any]]:
        """Find all references to an address with timeout and background support.

        Args:
            address: Address to find references to
            timeout: Timeout for operation in seconds (None to use default)
            background: Whether to run in the background

        Returns:
            List of referring addresses, or task status if running in background

        Raises:
            AngrError: If the wrapper is not initialized
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # Check if we already have references for this address in our cache
        existing_refs = self.references.get_references_to(address)
        if existing_refs and not background:
            return [ref.source_address for ref in existing_refs]

        # If running in background mode
        if background:
            return self._run_find_references_background(address, timeout)

        # Otherwise, get references from angr with timeout
        try:
            refs_data = self.wrapper.get_references_to(
                address=address.value, timeout=timeout, background=False
            )

            # Process references
            result = []
            for ref_info in refs_data:
                from_addr = ref_info.get("from", 0)

                if from_addr:
                    ref_addr = Address(value=from_addr, is_virtual=True)
                    result.append(ref_addr)

                    # Determine reference type
                    ref_type = ReferenceType.DATA
                    ref_type_str = ref_info.get("type", "").lower()

                    if "call" in ref_type_str:
                        ref_type = ReferenceType.CALL
                    elif "jmp" in ref_type_str:
                        ref_type = ReferenceType.JUMP

                    # Create appropriate reference object
                    if ref_type == ReferenceType.CALL:
                        ref = CallReference(
                            source_address=ref_addr,
                            target_address=address,
                            type=ref_type,
                            call_site_offset=0,  # We don't have this information from this API
                            is_indirect=False,  # We don't have this information from this API
                        )
                    elif ref_type == ReferenceType.JUMP:
                        ref = JumpReference(
                            source_address=ref_addr,
                            target_address=address,
                            type=ref_type,
                            is_conditional=False,  # We don't have this information from this API
                        )
                    else:
                        ref = DataReference(
                            source_address=ref_addr,
                            target_address=address,
                            type=ref_type,
                        )

                    # Add to reference manager
                    self.references.add_reference(ref)

            logger.info(f"Found {len(result)} references to address {address}")
            return result
        except Exception as e:
            logger.warning(f"Failed to find references to address {address}: {e}")
            return {"status": "error", "message": f"Failed to find references: {e}"}

    def _run_find_references_background(
        self, address: Address, timeout: Optional[int] = None
    ) -> Dict[str, Any]:
        """Run reference finding in the background.

        Args:
            address: Address to find references to
            timeout: Timeout for operation

        Returns:
            Task status information
        """

        # Define the background task function
        def background_task() -> Any:
            try:
                # Get references from angr with timeout
                refs_data = self.wrapper.get_references_to(
                    address=address.value,
                    timeout=timeout,
                    background=False,  # We're already in a background task
                )

                # Process references
                result = []
                references_added = 0

                for ref_info in refs_data:
                    from_addr = ref_info.get("from", 0)

                    if from_addr:
                        ref_addr = Address(value=from_addr, is_virtual=True)
                        result.append(from_addr)  # Store integer for JSON serialization

                        # Determine reference type
                        ref_type = ReferenceType.DATA
                        ref_type_str = ref_info.get("type", "").lower()

                        if "call" in ref_type_str:
                            ref_type = ReferenceType.CALL
                        elif "jmp" in ref_type_str:
                            ref_type = ReferenceType.JUMP

                        # Create appropriate reference object
                        if ref_type == ReferenceType.CALL:
                            ref = CallReference(
                                source_address=ref_addr,
                                target_address=address,
                                type=ref_type,
                                call_site_offset=0,
                                is_indirect=False,
                            )
                        elif ref_type == ReferenceType.JUMP:
                            ref = JumpReference(
                                source_address=ref_addr,
                                target_address=address,
                                type=ref_type,
                                is_conditional=False,
                            )
                        else:
                            ref = DataReference(
                                source_address=ref_addr,
                                target_address=address,
                                type=ref_type,
                            )

                        # Add to reference manager
                        self.references.add_reference(ref)
                        references_added += 1

                return {
                    "status": "completed",
                    "address": f"0x{address.value:x}",
                    "reference_count": len(result),
                    "references_added": references_added,
                    "reference_addresses": result,  # List of integer addresses
                }
            except Exception as e:
                logger.error(f"Background reference finding failed: {e}")
                return {"status": "error", "message": str(e)}

        # Run the task in the background
        if self.wrapper:
            task_id = self.wrapper._run_background_analysis(
                analysis_name=f"find_references_to_0x{address.value:x}",
                analysis_class=background_task,
                args=(),
                kwargs={},
            )

            return {
                "status": "running",
                "task_id": task_id,
                "operation": "find_references",
                "address": f"0x{address.value:x}",
            }
        raise AngrError("AngrWrapper not initialized")

    def get_imports(
        self, binary: Binary, timeout: Optional[int] = None, background: bool = False
    ) -> Union[Dict[str, Address], Dict[str, Any]]:
        """Get all imported functions with timeout and background support.

        Args:
            binary: Binary to get imports from
            timeout: Timeout for operation in seconds (None to use default)
            background: Whether to run in the background

        Returns:
            Dictionary mapping import names to addresses, or task status if running in background

        Raises:
            AngrError: If the wrapper is not initialized
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # If imports are already loaded in the binary, return them
        if hasattr(binary, "imports") and binary.imports:
            return binary.imports

        # If running in background mode
        if background:
            return self._run_get_imports_background(binary, timeout)

        # Otherwise, load imports with timeout
        try:
            imports_data = self.wrapper.get_imports(timeout=timeout)

            # Process imports
            result = {}
            for import_info in imports_data:
                name = import_info.get("name", "")
                vaddr = import_info.get("plt", 0)  # Use PLT address

                if name and vaddr:
                    import_addr = Address(value=vaddr, is_virtual=True)
                    result[name] = import_addr

                    # Add import reference to our reference manager
                    self._add_import_reference(name, import_addr)

                    if self.debug:
                        logger.debug(f"Loaded import: {name} at {import_addr}")

            # Store imports in binary for future use
            if not hasattr(binary, "imports"):
                binary.imports = {}
            binary.imports.update(result)

            logger.info(f"Loaded {len(result)} imports")
            return result
        except Exception as e:
            logger.warning(f"Failed to get imports: {e}")
            return {"status": "error", "message": f"Failed to get imports: {e}"}

    def _run_get_imports_background(
        self, binary: Binary, timeout: Optional[int] = None
    ) -> Dict[str, Any]:
        """Run import retrieval in the background.

        Args:
            binary: Binary to get imports from
            timeout: Timeout for operation

        Returns:
            Task status information
        """

        # Define the background task function
        def background_task() -> Any:
            try:
                # Load imports with timeout
                imports_data = self.wrapper.get_imports(timeout=timeout)

                # Process imports
                result = {}
                references_added = 0

                for import_info in imports_data:
                    name = import_info.get("name", "")
                    vaddr = import_info.get("plt", 0)  # Use PLT address

                    if name and vaddr:
                        import_addr = Address(value=vaddr, is_virtual=True)
                        result[name] = vaddr  # Store address as integer for serialization

                        # Add import reference to our reference manager
                        self._add_import_reference(name, import_addr)
                        references_added += 1

                # Store imports in binary for future use
                if not hasattr(binary, "imports"):
                    binary.imports = {}

                # Convert integer addresses back to Address objects
                for name, vaddr in result.items():
                    binary.imports[name] = Address(value=vaddr, is_virtual=True)

                return {
                    "status": "completed",
                    "import_count": len(result),
                    "references_added": references_added,
                }
            except Exception as e:
                logger.error(f"Background import retrieval failed: {e}")
                return {"status": "error", "message": str(e)}

        # Run the task in the background
        if self.wrapper:
            task_id = self.wrapper._run_background_analysis(
                analysis_name="get_imports",
                analysis_class=background_task,
                args=(),
                kwargs={},
            )

            return {"status": "running", "task_id": task_id, "operation": "get_imports"}
        raise AngrError("AngrWrapper not initialized")

    def get_exports(
        self, binary: Binary, timeout: Optional[int] = None, background: bool = False
    ) -> Union[Dict[str, Address], Dict[str, Any]]:
        """Get all exported functions with timeout and background support.

        Args:
            binary: Binary to get exports from
            timeout: Timeout for operation in seconds (None to use default)
            background: Whether to run in the background

        Returns:
            Dictionary mapping export names to addresses, or task status if running in background

        Raises:
            AngrError: If the wrapper is not initialized
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # If exports are already loaded in the binary, return them
        if hasattr(binary, "exports") and binary.exports:
            return binary.exports

        # If running in background mode
        if background:
            return self._run_get_exports_background(binary, timeout)

        # Otherwise, load exports with timeout
        try:
            exports_data = self.wrapper.get_exports(timeout=timeout)

            # Process exports
            result = {}
            for export_info in exports_data:
                name = export_info.get("name", "")
                vaddr = export_info.get("vaddr", 0)

                if name and vaddr:
                    export_addr = Address(value=vaddr, is_virtual=True)
                    result[name] = export_addr

                    # Add export reference to our reference manager
                    self._add_export_reference(name, export_addr)

                    if self.debug:
                        logger.debug(f"Loaded export: {name} at {export_addr}")

            # Store exports in binary for future use
            if not hasattr(binary, "exports"):
                binary.exports = {}
            binary.exports.update(result)

            logger.info(f"Loaded {len(result)} exports")
            return result
        except Exception as e:
            logger.warning(f"Failed to get exports: {e}")
            return {"status": "error", "message": f"Failed to get exports: {e}"}

    def _run_get_exports_background(
        self, binary: Binary, timeout: Optional[int] = None
    ) -> Dict[str, Any]:
        """Run export retrieval in the background.

        Args:
            binary: Binary to get exports from
            timeout: Timeout for operation

        Returns:
            Task status information
        """

        # Define the background task function
        def background_task() -> Any:
            try:
                # Load exports with timeout
                exports_data = self.wrapper.get_exports(timeout=timeout)

                # Process exports
                result = {}
                references_added = 0

                for export_info in exports_data:
                    name = export_info.get("name", "")
                    vaddr = export_info.get("vaddr", 0)

                    if name and vaddr:
                        export_addr = Address(value=vaddr, is_virtual=True)
                        result[name] = vaddr  # Store address as integer for serialization

                        # Add export reference to our reference manager
                        self._add_export_reference(name, export_addr)
                        references_added += 1

                # Store exports in binary for future use
                if not hasattr(binary, "exports"):
                    binary.exports = {}

                # Convert integer addresses back to Address objects
                for name, vaddr in result.items():
                    binary.exports[name] = Address(value=vaddr, is_virtual=True)

                return {
                    "status": "completed",
                    "export_count": len(result),
                    "references_added": references_added,
                }
            except Exception as e:
                logger.error(f"Background export retrieval failed: {e}")
                return {"status": "error", "message": str(e)}

        # Run the task in the background
        if self.wrapper:
            task_id = self.wrapper._run_background_analysis(
                analysis_name="get_exports",
                analysis_class=background_task,
                args=(),
                kwargs={},
            )

            return {"status": "running", "task_id": task_id, "operation": "get_exports"}
        raise AngrError("AngrWrapper not initialized")

    def create_symbolic_variable(self, name: str, size: int, timeout: Optional[int] = None) -> Any:
        """Create a symbolic variable with timeout support.

        Args:
            name: Name of the variable
            size: Size of the variable in bits
            timeout: Timeout for operation in seconds (None to use default)

        Returns:
            Symbolic variable object

        Raises:
            AngrError: If the wrapper is not initialized or creation fails
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        try:
            return self.wrapper.create_symbolic_variable(name, size, timeout=timeout)
        except AngrCommandError as e:
            logger.warning(f"Failed to create symbolic variable: {e}")
            raise AngrError(f"Failed to create symbolic variable: {e}")
        except Exception as e:
            logger.error(f"Unexpected error creating symbolic variable: {e}")
            raise AngrError(f"Unexpected error: {e}")

    def execute_symbolically(
        self,
        function: Function,
        max_steps: int = 1000,
        timeout: Optional[int] = None,
        background: bool = False,
    ) -> Union[Dict[str, Any], str]:
        """Execute a function symbolically with enhanced features.

        Args:
            function: Function to execute symbolically
            max_steps: Maximum number of steps to execute
            timeout: Timeout for execution in seconds (None to use default)
            background: Whether to run in the background

        Returns:
            Symbolic execution results, or task_id if running in background

        Raises:
            AngrError: If the wrapper is not initialized or execution fails
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        try:
            # Set up a callback if running in background
            callback = None
            if background:

                def completion_callback(result: Any, success: Any) -> None:
                    if self.debug:
                        if success:
                            logger.debug(
                                f"Background symbolic execution completed for function {function.name}"
                            )
                        else:
                            logger.debug(
                                f"Background symbolic execution failed for function {function.name}: {result}"
                            )

                callback = completion_callback

            # Run symbolic execution with enhanced features
            result = self.wrapper.symbolically_execute_function(
                address=function.address.value,
                max_steps=max_steps,
                timeout=timeout,
                background=background,
                callback=callback,
            )

            # If background execution, just return the task ID
            if background:
                return {
                    "task_id": result,
                    "status": "running",
                    "function": function.name,
                }

            return result
        except AngrCommandError as e:
            logger.warning(f"Symbolic execution failed for function {function.name}: {e}")
            raise AngrError(f"Symbolic execution failed: {e}")
        except Exception as e:
            logger.error(f"Unexpected error during symbolic execution: {e}")
            raise AngrError(f"Unexpected error: {e}")

    def add_constraint(self, constraint: Any) -> bool:
        """Add a constraint to the symbolic execution.

        Args:
            constraint: Constraint to add

        Returns:
            True if the constraint was added successfully, False otherwise
        """
        # This method is more context-dependent and would typically be called
        # on a specific state during symbolic execution, not on the adapter itself.
        # For simplicity, we'll just log a warning and return False.
        logger.warning("Adding constraints directly via the adapter is not supported")
        return False

    def get_solutions(self) -> List[Dict[str, Any]]:
        """Get solutions from the current state.

        Returns:
            List of solutions
        """
        # Similar to add_constraint, this method is context-dependent.
        # It would typically be called on a specific state during symbolic execution.
        logger.warning("Getting solutions directly via the adapter is not supported")
        return []

    def get_background_task_status(self, task_id: str) -> Dict[str, Any]:
        """Get the status of a background task.

        Args:
            task_id: Task ID returned from a background operation

        Returns:
            Task status information

        Raises:
            AngrError: If the wrapper is not initialized
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        try:
            task_status = self.wrapper.get_background_task_status(task_id)

            if not task_status:
                return {"status": "not_found", "task_id": task_id}

            return task_status
        except Exception as e:
            logger.error(f"Failed to get background task status: {e}")
            return {"status": "error", "message": str(e), "task_id": task_id}

    def create_call_graph(self, binary: Binary) -> CallGraph:
        """Create a call graph for the binary.

        Args:
            binary: Binary to create call graph for

        Returns:
            Call graph object
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        # Get call graph
        call_graph_dict = self.wrapper.get_call_graph()

        # Convert to edges
        edges = []
        for caller, callees in call_graph_dict.items():
            caller_addr = Address(value=caller, is_virtual=True)

            for callee in callees:
                callee_addr = Address(value=callee, is_virtual=True)
                edges.append((caller_addr, callee_addr))

        # Create call graph
        call_graph = CallGraph(binary=binary, edges=edges)

        return call_graph

    def create_control_flow_graph(self, function: Function) -> ControlFlowGraph:
        """Create a control flow graph for a function.

        Args:
            function: Function to create CFG for

        Returns:
            Control flow graph object
        """
        # Load basic blocks if not already loaded
        if not function.basic_blocks:
            function.basic_blocks = self.get_basic_blocks(function)

        # Create CFG
        cfg = ControlFlowGraph(function=function)

        return cfg

    def get_performance_stats(self) -> Dict[str, Any]:
        """Get performance statistics for the wrapper.

        Returns:
            Dictionary with performance statistics

        Raises:
            AngrError: If the wrapper is not initialized
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        # Get stats from the wrapper's history
        try:
            # Check if wrapper has history (older versions might not)
            if hasattr(self.wrapper, "history"):
                stats = self.wrapper.history.get_performance_stats()

                # Add additional information
                stats["cache_enabled"] = self.with_cache

                # Add cache stats if available
                if hasattr(self.wrapper, "cache") and self.wrapper.cache:
                    cache_size = (
                        len(self.wrapper.cache.cache) if hasattr(self.wrapper.cache, "cache") else 0
                    )
                    stats["cache_size"] = cache_size
                    stats["cache_max_size"] = (
                        self.wrapper.cache.max_size
                        if hasattr(self.wrapper.cache, "max_size")
                        else 0
                    )
                    stats["cache_persistent"] = (
                        self.wrapper.cache.persistent
                        if hasattr(self.wrapper.cache, "persistent")
                        else False
                    )

                # Add background tasks info if available
                if hasattr(self.wrapper, "background_tasks"):
                    bg_tasks = self.wrapper.background_tasks
                    running_tasks = sum(
                        1 for t in bg_tasks.values() if t.get("status") == "running"
                    )
                    completed_tasks = sum(
                        1 for t in bg_tasks.values() if t.get("status") == "completed"
                    )
                    failed_tasks = sum(1 for t in bg_tasks.values() if t.get("status") == "failed")

                    stats["background_tasks"] = {
                        "total": len(bg_tasks),
                        "running": running_tasks,
                        "completed": completed_tasks,
                        "failed": failed_tasks,
                    }

                return stats
            # Basic stats for older wrapper versions
            return {
                "message": "Performance statistics not available (legacy wrapper)",
                "cache_enabled": self.with_cache,
            }
        except Exception as e:
            logger.warning(f"Failed to get performance statistics: {e}")
            return {"error": str(e)}

    def get_command_history(self) -> List[Dict[str, Any]]:
        """Get the command execution history.

        Returns:
            List of command history entries

        Raises:
            AngrError: If the wrapper is not initialized
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        try:
            # Check if wrapper has history
            if hasattr(self.wrapper, "history"):
                return self.wrapper.history.get_history()
            return []
        except Exception as e:
            logger.warning(f"Failed to get command history: {e}")
            return []

    def cancel_background_task(self, task_id: str) -> Dict[str, Any]:
        """Attempt to cancel a background task.

        Args:
            task_id: ID of the background task to cancel

        Returns:
            Status information about the cancellation attempt

        Raises:
            AngrError: If the wrapper is not initialized
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        try:
            # Check if task exists
            status = self.get_background_task_status(task_id)

            if status.get("status") == "not_found":
                return {
                    "status": "error",
                    "message": f"Task {task_id} not found",
                    "task_id": task_id,
                }

            # If task is already completed or failed, we can't cancel it
            if status.get("status") in ["completed", "failed"]:
                return {
                    "status": "error",
                    "message": f"Task {task_id} already {status.get('status')}, cannot cancel",
                    "task_id": task_id,
                    "task_status": status.get("status"),
                }

            # For running tasks, we can try to cancel by removing from the background tasks
            # Note: This approach doesn't actually terminate the thread, but it prevents
            # the results from being stored and makes the task appear as "canceled"
            with self.wrapper.lock:
                if task_id in self.wrapper.background_tasks:
                    # Update status to canceled
                    self.wrapper.background_tasks[task_id]["status"] = "canceled"
                    self.wrapper.background_tasks[task_id]["canceled_at"] = time.time()

                    return {
                        "status": "success",
                        "message": f"Task {task_id} marked as canceled",
                        "task_id": task_id,
                    }

            return {
                "status": "error",
                "message": f"Failed to cancel task {task_id}",
                "task_id": task_id,
            }
        except Exception as e:
            logger.warning(f"Failed to cancel background task: {e}")
            return {"status": "error", "message": str(e), "task_id": task_id}

    def get_all_background_tasks(self) -> Dict[str, Dict[str, Any]]:
        """Get information about all background tasks.

        Returns:
            Dictionary mapping task IDs to task status information

        Raises:
            AngrError: If the wrapper is not initialized
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        try:
            # Check if wrapper has background tasks
            if hasattr(self.wrapper, "background_tasks"):
                with self.wrapper.lock:
                    return dict(self.wrapper.background_tasks)
            else:
                return {}
        except Exception as e:
            logger.warning(f"Failed to get background tasks: {e}")
            return {}

    def clear_cache(self) -> bool:
        """Clear all cached data.

        Returns:
            True if successful, False otherwise

        Raises:
            AngrError: If the wrapper is not initialized
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        try:
            # Clear cache if available
            if hasattr(self.wrapper, "cache") and self.wrapper.cache:
                self.wrapper.cache.clear()
                return True
            return False
        except Exception as e:
            logger.warning(f"Failed to clear cache: {e}")
            return False

    def optimize_for_large_binary(
        self, binary: Binary, large_threshold_mb: int = 10
    ) -> Dict[str, Any]:
        """Apply optimizations for large binaries.

        Args:
            binary: Binary to optimize for
            large_threshold_mb: Size threshold in MB to consider a binary large

        Returns:
            Status information about optimizations applied

        Raises:
            AngrError: If the binary is not valid
        """
        if not binary or not hasattr(binary, "path") or not binary.path:
            raise AngrError("Invalid binary")

        try:
            # Check file size
            path = binary.path
            size_bytes = os.path.getsize(path)
            size_mb = size_bytes / (1024 * 1024)

            # Determine if large binary
            is_large = size_mb >= large_threshold_mb

            optimizations = {
                "binary_path": path,
                "binary_size_mb": round(size_mb, 2),
                "is_large_binary": is_large,
                "optimizations_applied": [],
            }

            if is_large:
                # If the wrapper is initialized, restart it with optimized settings
                if self.wrapper:
                    # Remember old settings
                    old_path = self.wrapper.path

                    # Close old wrapper
                    self.close()

                    # Set optimized settings
                    self.auto_load_libs = False  # Disable library loading to save memory

                    # Create new wrapper with optimized settings
                    self.wrapper = AngrWrapper(
                        path=old_path,
                        auto_load_libs=False,
                        with_cache=True,  # Enable cache for large binaries
                        cache_size=500,
                        cache_ttl=3600,  # 1 hour cache TTL
                        persistent_cache=self.persistent_cache,
                        cache_dir=self.cache_dir,
                        debug=self.debug,
                        max_retries=1,  # Reduce retries for large binaries
                        timeout=self.timeout * 2,  # Double timeout for large binaries
                        history_size=100,
                    )

                    # Apply specific optimizations
                    optimizations["optimizations_applied"] = [
                        "Disabled auto_load_libs",
                        "Enabled caching",
                        "Doubled operation timeout",
                        "Reduced retry count",
                    ]
                else:
                    # Just set optimized settings for future initialization
                    self.auto_load_libs = False
                    optimizations["optimizations_applied"] = [
                        "Set auto_load_libs=False for future initialization"
                    ]

            return optimizations
        except Exception as e:
            logger.warning(f"Failed to optimize for large binary: {e}")
            return {"status": "error", "message": str(e)}

    def batch_execute(
        self, commands: List[Dict[str, Any]], timeout: Optional[int] = None
    ) -> Dict[str, Any]:
        """Execute multiple commands in batch with timeout support.

        Args:
            commands: List of command dictionaries, each with 'function' and 'args'/'kwargs' keys
            timeout: Timeout for the entire batch operation (None to use default)

        Returns:
            Dictionary with results for each command

        Raises:
            AngrError: If the wrapper is not initialized
        """
        if not self.wrapper:
            raise AngrError("AngrWrapper not initialized")

        # Use default timeout if not specified
        if timeout is None:
            timeout = self.timeout

        # Function to create a proper command list for wrapper.batch_execute
        def format_commands() -> List[Dict[str, Any]]:
            result = []
            for i, cmd in enumerate(commands):
                if not isinstance(cmd, dict) or "function" not in cmd:
                    result.append(
                        {
                            "error": f"Invalid command format at index {i}: must be a dictionary with 'function' key"
                        }
                    )
                    continue

                # Get function name
                func_name = cmd.get("function")

                # Convert adapter method name to wrapper method name if needed
                if func_name.startswith("get_") and not hasattr(self.wrapper, func_name):
                    # Try to find a corresponding wrapper method
                    wrapper_func = None
                    for attr in dir(self.wrapper):
                        if attr.lower() == func_name.lower():
                            wrapper_func = attr
                            break

                    if wrapper_func:
                        func_name = wrapper_func

                # Check if the wrapper has this method
                if not hasattr(self.wrapper, func_name):
                    result.append({"error": f"Function '{func_name}' not found in wrapper"})
                    continue

                # Get args and kwargs
                args = cmd.get("args", [])
                kwargs = cmd.get("kwargs", {})

                # Add timeout to kwargs if not already specified
                if "timeout" not in kwargs:
                    kwargs["timeout"] = timeout // len(commands)  # Split timeout equally

                # Create command dict
                result.append({"function": func_name, "args": args, "kwargs": kwargs})

            return result

        try:
            # Format commands for the wrapper
            formatted_commands = format_commands()

            # Execute commands with timeout
            batch_results = self.wrapper.batch_execute(formatted_commands, timeout=timeout)

            # Process results
            results = {}
            for i, (cmd, result) in enumerate(zip(commands, batch_results)):
                if isinstance(cmd, dict) and "function" in cmd:
                    func_name = cmd.get("function")
                    results[func_name] = result
                else:
                    results[f"command_{i}"] = result

            return {
                "status": "success",
                "command_count": len(commands),
                "results": results,
            }
        except Exception as e:
            logger.warning(f"Batch execution failed: {e}")
            return {"status": "error", "message": str(e)}
