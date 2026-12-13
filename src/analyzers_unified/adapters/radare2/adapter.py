"""Radare2 adapter implementation.

This module implements the Radare2 adapter for the unified reverse engineering platform,
using the enhanced R2Wrapper to interact with Radare2.
"""

import logging
import os
import subprocess
import tempfile
from typing import Any, ClassVar, Dict, List, Optional, Set, Tuple, Type, Union


try:
    import r2pipe

    HAS_R2PIPE = True
except ImportError:
    HAS_R2PIPE = False

from ...core.interfaces import (
    Address,
    AnalysisType,
    BasicBlock,
    Binary,
    BinaryType,
    Function,
    Instruction,
    StaticAnalyzer,
)
from ...core.models import ExtendedBinary, Section, Symbol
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
from .utils import check_radare2_installed, get_radare2_version
from .wrapper import R2CommandError, R2Wrapper, R2WrapperError


logger = logging.getLogger(__name__)


class Radare2Adapter(StaticAnalyzer):
    """Radare2 adapter for static analysis using the enhanced R2Wrapper."""

    @classmethod
    def is_available(cls) -> bool:
        """Check if Radare2 is available.

        Returns:
            True if Radare2 is available, False otherwise
        """
        try:
            # Check if r2pipe is installed
            if not HAS_R2PIPE:
                return False

            # Check if Radare2 is installed
            return check_radare2_installed()
        except Exception:
            return False

    def __init__(
        self,
        with_cache: bool = True,
        debug: bool = False,
        cache_size: int = 1000,
        cache_ttl: int = 3600,
        persistent_cache: bool = True,
        max_retries: int = 3,
        timeout: int = 30,
    ):
        """Initialize the Radare2 adapter with enhanced configuration options.

        Args:
            with_cache: Whether to enable command caching
            debug: Whether to enable debug logging
            cache_size: Maximum size of the command cache
            cache_ttl: Time-to-live for cache entries in seconds
            persistent_cache: Whether to persist cache to disk
            max_retries: Maximum number of retries for failed commands
            timeout: Default timeout for commands in seconds

        Raises:
            ImportError: If r2pipe is not installed
            RuntimeError: If radare2 is not found
        """
        if not HAS_R2PIPE:
            raise ImportError("r2pipe not installed. Install with: pip install r2pipe")

        if not check_radare2_installed():
            raise RuntimeError("Radare2 not found. Please install Radare2 first.")

        self.r2 = None
        self.wrapper = None
        self.version = get_radare2_version()
        self.with_cache = with_cache
        self.debug = debug
        self.cache_size = cache_size
        self.cache_ttl = cache_ttl
        self.persistent_cache = persistent_cache
        self.max_retries = max_retries
        self.timeout = timeout
        self.references = ReferenceManager()

        logger.info(f"Radare2 adapter initialized with version: {self.version}")

    def __del__(self) -> None:
        """Clean up resources."""
        if hasattr(self, "close"):
            self.close()

    def close(self) -> None:
        """Close the R2Wrapper."""
        if hasattr(self, "wrapper") and self.wrapper:
            self.wrapper.close()
            self.wrapper = None

        if hasattr(self, "references"):
            self.references.clear()

    def _init_wrapper(self, path: str) -> None:
        """Initialize the R2Wrapper with the given binary path.

        Args:
            path: Path to the binary file

        Raises:
            R2WrapperError: If initialization fails
        """
        # Close existing wrapper
        self.close()

        try:
            # Create new wrapper with all our enhanced configuration options
            self.wrapper = R2Wrapper(
                path=path,
                with_cache=self.with_cache,
                debug=self.debug,
                cache_size=self.cache_size,
                cache_ttl=self.cache_ttl,
                persistent_cache=self.persistent_cache,
                max_retries=self.max_retries,
                timeout=self.timeout,
            )

            # Run initial analysis with a higher timeout and in the background
            # if the file is large
            try:
                # Get file size to determine if we should use background analysis
                file_size = os.path.getsize(path)
                if file_size > 10 * 1024 * 1024:  # 10MB
                    # For large files, run in background with a callback
                    logger.info(
                        f"Large file detected ({file_size / 1024 / 1024:.2f}MB), running analysis in background"
                    )

                    def analysis_complete(output: Any, success: Any) -> None:
                        if success:
                            logger.info("Background analysis completed successfully")
                        else:
                            logger.warning(f"Background analysis failed: {output}")

                    # Start background analysis
                    task_id = self.wrapper.analyze(
                        "aaa", background=True, callback=analysis_complete
                    )
                    logger.info(f"Background analysis started with task ID: {task_id}")
                else:
                    # For smaller files, run synchronously
                    self.wrapper.analyze("aaa", timeout=240)  # Use a 4-minute timeout for analysis
            except Exception as e:
                logger.warning(f"Initial analysis failed: {e}")

            # Clear and rebuild references
            self.references.clear()

            if self.debug:
                logger.debug(f"R2Wrapper initialized for: {path}")

        except Exception as e:
            error_msg = f"Failed to initialize R2Wrapper: {e}"
            logger.error(error_msg)
            raise R2WrapperError(error_msg)

    def open_binary(self, path: str) -> Binary:
        """Open a binary file for analysis.

        Args:
            path: Path to the binary file

        Returns:
            Binary object with basic information

        Raises:
            R2WrapperError: If opening the binary fails
        """
        # Initialize R2Wrapper
        self._init_wrapper(path)

        if not self.wrapper:
            raise R2WrapperError("R2Wrapper not initialized")

        # Get binary information
        info = self.wrapper.get_info()

        # Extract core information
        core_info = info.get("core", {})
        bin_info = info.get("bin", {})

        # Determine architecture and bits
        arch = core_info.get("arch", "unknown")
        bits = core_info.get("bits", 0)

        # Determine binary type
        file_type = core_info.get("file_type", "")
        bin_type = bin_info.get("bintype", "")

        # Map to BinaryType enum
        binary_type = BinaryType.UNKNOWN
        if "elf" in file_type.lower() or "elf" in bin_type.lower():
            binary_type = BinaryType.ELF
        elif "pe" in file_type.lower() or "pe" in bin_type.lower():
            binary_type = BinaryType.PE
        elif "mach" in file_type.lower() or "mach" in bin_type.lower():
            binary_type = BinaryType.MACHO
        elif "dex" in file_type.lower():
            binary_type = BinaryType.DEX

        # Get entry point
        entry_point = core_info.get("offset", 0)
        if not entry_point:
            # Try to get from entrypoints
            entrypoints = self.wrapper.get_entrypoints()
            if entrypoints:
                entry_point = entrypoints[0].get("vaddr", 0)

        # Create entry point address
        entry_point_addr = Address(value=entry_point, is_virtual=True)

        # Create the binary object
        binary = ExtendedBinary(
            path=path,
            binary_type=binary_type,
            arch=arch,
            bits=bits,
            entry_point=entry_point_addr,
        )

        # Load sections
        self._load_sections(binary)

        # Load imports and exports
        self._load_imports_exports(binary)

        # Build initial references
        self._build_references(binary)

        return binary

    def _load_sections(self, binary: ExtendedBinary) -> None:
        """Load sections from the binary.

        Args:
            binary: Binary to load sections into

        Raises:
            R2WrapperError: If the wrapper is not initialized
        """
        if not self.wrapper:
            raise R2WrapperError("R2Wrapper not initialized")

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

            # Create permissions string (rwx)
            permissions = ""
            if "r" in flags:
                permissions += "r"
            if "w" in flags:
                permissions += "w"
            if "x" in flags:
                permissions += "x"

            # Create section address
            section_addr = Address(value=vaddr, is_virtual=True)

            # Create and add section
            section = Section(name=name, address=section_addr, size=size, permissions=permissions)

            binary.sections[name] = section

            if self.debug:
                logger.debug(f"Loaded section: {name} at {section_addr} with size {size}")

        logger.info(f"Loaded {len(binary.sections)} sections")

    def _load_imports_exports(self, binary: ExtendedBinary) -> None:
        """Load imports and exports from the binary.

        Args:
            binary: Binary to load imports/exports into

        Raises:
            R2WrapperError: If the wrapper is not initialized
        """
        if not self.wrapper:
            raise R2WrapperError("R2Wrapper not initialized")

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
            R2WrapperError: If the wrapper is not initialized
        """
        if not self.wrapper:
            raise R2WrapperError("R2Wrapper not initialized")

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
        strings_data = self.wrapper.get_strings()

        for string_info in strings_data:
            vaddr = string_info.get("vaddr", 0)
            string = string_info.get("string", "")

            if not vaddr or not string:
                continue

            # Create string address
            string_addr = Address(value=vaddr, is_virtual=True)

            # Store string in binary
            binary.strings[string_addr] = string

            # Get references to this string
            refs_data = self.wrapper.get_references_to(vaddr)

            for ref_info in refs_data:
                from_addr = ref_info.get("from", 0)

                if not from_addr:
                    continue

                # Create reference
                source_addr = Address(value=from_addr, is_virtual=True)
                ref = StringReference(
                    source_address=source_addr,
                    target_address=string_addr,
                    type=ReferenceType.STRING,
                    string_value=string,
                    string_length=len(string),
                )
                self.references.add_reference(ref)

    def get_functions(self, binary: Binary) -> Dict[Address, Function]:
        """Get all functions in the binary.

        Args:
            binary: Binary to get functions from

        Returns:
            Dictionary mapping addresses to functions
        """
        if not self.wrapper:
            raise R2WrapperError("R2Wrapper not initialized")

        # Get functions
        functions_data = self.wrapper.get_functions()

        # Process functions
        functions = {}
        for func_info in functions_data:
            addr = func_info.get("offset", 0)
            name = func_info.get("name", f"func_{addr:x}")
            is_import = func_info.get("is-import", False)

            # Create function address
            func_addr = Address(value=addr, is_virtual=True)

            # Get more detailed function information
            func_details = None
            try:
                func_details = self.wrapper.get_function_signature(addr)
            except Exception as e:
                if self.debug:
                    logger.debug(f"Failed to get function signature for {name}: {e}")

            # Create function (basic blocks will be loaded later)
            function = Function(
                name=name, address=func_addr, basic_blocks=[], is_imported=is_import
            )

            # Add additional information if available
            if func_details:
                if hasattr(function, "signature"):
                    function.signature = func_details.get("signature", "")
                if hasattr(function, "args"):
                    function.args = func_details.get("args", [])
                if hasattr(function, "stack_frame_size"):
                    function.stack_frame_size = func_details.get("stack_frame", 0)
                if hasattr(function, "calling_convention"):
                    function.calling_convention = func_details.get("cc", "")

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
            raise R2WrapperError("R2Wrapper not initialized")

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
            instructions = self._load_block_instructions(basic_block, ninstr)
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

    def _load_block_instructions(self, block: BasicBlock, ninstr: int) -> List[Instruction]:
        """Load instructions for a basic block with improved error handling and performance.

        Args:
            block: Basic block to load instructions into
            ninstr: Estimated number of instructions

        Returns:
            List of loaded instructions
        """
        if not self.wrapper:
            raise R2WrapperError("R2Wrapper not initialized")

        try:
            # Get instructions for the block - note the enhanced version with with_analyze=True
            disasm = self.wrapper.get_disassembly(block.address.value, ninstr, with_analyze=True)

            # Process instructions
            instructions = []
            for instr_info in disasm:
                addr = instr_info.get("offset", 0)
                mnemonic = (
                    instr_info.get("disasm", "").split()[0]
                    if "disasm" in instr_info
                    else instr_info.get("mnemonic", "")
                )

                # Get operands - remove mnemonic from the full disasm
                full_disasm = instr_info.get("disasm", "")
                operands = ""
                if full_disasm and mnemonic:
                    operands = full_disasm[len(mnemonic) :].strip()

                # Check if address is within the block
                # If not, we've reached the end of the block
                if instructions and not self._is_address_in_block(addr, block):
                    break

                # Create instruction address
                instr_addr = Address(value=addr, is_virtual=True)

                # Get instruction bytes from hex or bytes field
                instr_bytes = b""
                if "bytes" in instr_info:
                    try:
                        instr_bytes = bytes.fromhex(instr_info["bytes"])
                    except ValueError:
                        # If conversion fails, try reading directly
                        try:
                            instr_bytes = self.wrapper.read_memory(
                                addr, 16
                            )  # Read a reasonable size
                        except Exception as e:
                            if self.debug:
                                logger.debug(f"Failed to read memory at {addr:#x}: {e}")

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
        except Exception as e:
            logger.warning(
                f"Failed to load instructions for block at {block.address.value:#x}: {e}"
            )
            return []

    def _is_address_in_block(self, addr: int, block: BasicBlock) -> bool:
        """Check if an address is within a basic block.

        Args:
            addr: Address to check
            block: Basic block to check

        Returns:
            True if the address is within the block, False otherwise
        """
        if not block.instructions:
            return addr == block.address.value

        # Check if address is between the first and last instruction
        first_addr = block.address.value

        # Calculate approximate last address based on instructions
        last_instr = block.instructions[-1]
        last_addr = last_instr.address.value

        if len(last_instr.bytes) > 0:
            last_addr += len(last_instr.bytes)
        else:
            # If we don't know the size, use a reasonable estimate
            last_addr += 15

        return first_addr <= addr < last_addr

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

        Args:
            function: Function to decompile

        Returns:
            Decompiled code as string
        """
        if not self.wrapper:
            raise R2WrapperError("R2Wrapper not initialized")

        try:
            # Try to decompile with r2dec using our enhanced wrapper
            decompiled = self.wrapper.decompile_function(function.address.value)

            if not decompiled:
                logger.warning(f"Decompilation failed for function {function.name}")

            return decompiled
        except Exception as e:
            logger.warning(f"Decompilation failed for function {function.name}: {e}")
            return f"// Decompilation failed: {e}"

    def analyze(self, binary: Binary, analysis_type: AnalysisType) -> Any:
        """Perform analysis on the binary.

        Args:
            binary: Binary to analyze
            analysis_type: Type of analysis to perform

        Returns:
            Analysis results (depends on analysis type)
        """
        if not self.wrapper:
            raise R2WrapperError("R2Wrapper not initialized")

        analysis_result = {"status": "success", "analysis_type": str(analysis_type)}

        if analysis_type == AnalysisType.STATIC:
            # Determine if we should use background analysis based on binary size
            # Get the binary file size
            file_size = 0
            try:
                file_size = os.path.getsize(binary.path)
            except (OSError, TypeError):
                pass

            is_large_binary = file_size > 20 * 1024 * 1024  # 20MB

            if is_large_binary:
                # For very large binaries, run thorough analysis in the background
                logger.info(
                    f"Large binary detected ({file_size / 1024 / 1024:.2f}MB), running analysis in background"
                )

                def analysis_complete(output: Any, success: Any) -> None:
                    if success:
                        logger.info("Deeper static analysis completed successfully")
                    else:
                        logger.warning(f"Deeper static analysis failed: {output}")

                # Start background analysis
                task_id = self.wrapper.analyze("aaaa", background=True, callback=analysis_complete)
                analysis_result["background_analysis_task"] = task_id
                logger.info(f"Background analysis started with task ID: {task_id}")
            else:
                # For smaller binaries, run synchronously with increased timeout
                logger.info("Running thorough static analysis...")
                self.wrapper.analyze("aaaa", timeout=600)  # 10-minute timeout for thorough analysis

            # Get functions if not already loaded, using batch operations for better performance
            if not hasattr(binary, "functions") or not binary.functions:
                binary.functions = self.get_functions(binary)
                analysis_result["function_count"] = len(binary.functions)

            # Load basic blocks for each function with optimized execution
            # Process functions in smaller batches to avoid memory issues
            block_count = 0
            batch_size = 50  # Process 50 functions at a time

            function_items = list(binary.functions.items())
            total_functions = len(function_items)

            for i in range(0, total_functions, batch_size):
                batch_functions = function_items[i : min(i + batch_size, total_functions)]
                logger.info(
                    f"Processing batch of {len(batch_functions)} functions ({i + 1}-{min(i + batch_size, total_functions)} of {total_functions})"
                )

                for func_addr, function in batch_functions:
                    if not function.basic_blocks:
                        try:
                            function.basic_blocks = self.get_basic_blocks(function)
                            block_count += len(function.basic_blocks)
                        except Exception as e:
                            logger.warning(
                                f"Failed to get basic blocks for function at {function.address.value:#x}: {e}"
                            )

            analysis_result["block_count"] = block_count

            # Build cross-references and data references
            self._build_references(binary)

            # Get string references
            strings = binary.strings if hasattr(binary, "strings") and binary.strings else {}
            if not strings:
                binary.strings = {}
                strings_data = self.wrapper.get_strings()
                for string_info in strings_data:
                    vaddr = string_info.get("vaddr", 0)
                    string_value = string_info.get("string", "")
                    if vaddr and string_value:
                        string_addr = Address(value=vaddr, is_virtual=True)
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

        if analysis_type == AnalysisType.DYNAMIC:
            # Not implemented yet, but we can return a message
            logger.warning("Dynamic analysis not currently supported by Radare2Adapter")
            return {"status": "error", "message": "Dynamic analysis not supported"}

        # Other analysis types not supported
        logger.warning(f"Analysis type {analysis_type} not supported by Radare2Adapter")
        return {
            "status": "error",
            "message": f"Analysis type {analysis_type} not supported",
        }

    def find_strings(self, binary: Binary) -> Dict[Address, str]:
        """Find all strings in the binary.

        Args:
            binary: Binary to find strings in

        Returns:
            Dictionary mapping addresses to strings
        """
        if not self.wrapper:
            raise R2WrapperError("R2Wrapper not initialized")

        # If strings are already loaded in the binary, return them
        if hasattr(binary, "strings") and binary.strings:
            return binary.strings

        # Otherwise, load strings
        strings_data = self.wrapper.get_strings()

        # Process strings
        result = {}
        for string_info in strings_data:
            vaddr = string_info.get("vaddr", 0)
            string_value = string_info.get("string", "")

            if vaddr and string_value:
                string_addr = Address(value=vaddr, is_virtual=True)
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

        logger.info(f"Found {len(result)} strings")
        return result

    def find_references(self, address: Address) -> List[Address]:
        """Find all references to an address.

        Args:
            address: Address to find references to

        Returns:
            List of referring addresses
        """
        if not self.wrapper:
            raise R2WrapperError("R2Wrapper not initialized")

        # Check if we already have references for this address in our cache
        existing_refs = self.references.get_references_to(address)
        if existing_refs:
            return [ref.source_address for ref in existing_refs]

        # Otherwise, get references from radare2
        refs_data = self.wrapper.get_references_to(address.value)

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
                        source_address=ref_addr, target_address=address, type=ref_type
                    )

                # Add to reference manager
                self.references.add_reference(ref)

        logger.info(f"Found {len(result)} references to address {address}")
        return result

    def get_imports(self, binary: Binary) -> Dict[str, Address]:
        """Get all imported functions.

        Args:
            binary: Binary to get imports from

        Returns:
            Dictionary mapping import names to addresses
        """
        if not self.wrapper:
            raise R2WrapperError("R2Wrapper not initialized")

        # If imports are already loaded in the binary, return them
        if hasattr(binary, "imports") and binary.imports:
            return binary.imports

        # Otherwise, load imports
        imports_data = self.wrapper.get_imports()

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

        logger.info(f"Loaded {len(result)} imports")
        return result

    def get_exports(self, binary: Binary) -> Dict[str, Address]:
        """Get all exported functions.

        Args:
            binary: Binary to get exports from

        Returns:
            Dictionary mapping export names to addresses
        """
        if not self.wrapper:
            raise R2WrapperError("R2Wrapper not initialized")

        # If exports are already loaded in the binary, return them
        if hasattr(binary, "exports") and binary.exports:
            return binary.exports

        # Otherwise, load exports
        exports_data = self.wrapper.get_exports()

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

        logger.info(f"Loaded {len(result)} exports")
        return result

    # =========================================================================
    # Abstract method implementations required by StaticAnalysisAdapter
    # =========================================================================

    def load_binary(self, path: str) -> Binary:
        """Load a binary file and return a Binary model.

        Delegates to open_binary for backward compatibility.

        Args:
            path: Path to the binary file to load

        Returns:
            Binary: Loaded binary model with metadata
        """
        return self.open_binary(path)

    def disassemble(self, address: Address, lines: int = 20) -> Optional[List[Instruction]]:
        """Disassemble code starting from the given address.

        Args:
            address: Memory address to start disassembly from
            lines: Number of instruction lines to retrieve (default 20)

        Returns:
            List of Instruction objects, or None if not available
        """
        if not self.wrapper:
            return None

        try:
            # Use r2 disassembly command
            result = self.wrapper.run_cmd(f"pd {lines} @ {address.value}")
            if not result:
                return None

            instructions = []
            for line in result.strip().split("\n"):
                # Parse disassembly line: addr bytes mnemonic operands
                parts = line.strip().split()
                if len(parts) >= 2:
                    try:
                        addr_str = parts[0].replace("0x", "")
                        addr_val = int(addr_str, 16)
                        mnemonic = parts[1] if len(parts) > 1 else ""
                        operands = " ".join(parts[2:]) if len(parts) > 2 else ""

                        instructions.append(
                            Instruction(
                                address=Address(value=addr_val),
                                mnemonic=mnemonic,
                                operands=operands,
                                bytes=b"",
                            )
                        )
                    except (ValueError, IndexError):
                        continue

            return instructions if instructions else None
        except Exception as e:
            logger.warning(f"Disassemble failed: {e}")
            return None

    def decompile(self, address: Address, output_format: str = "c") -> Optional[str]:
        """Decompile code starting from the given address.

        Args:
            address: Memory address to start decompilation from
            output_format: Format for decompiled code

        Returns:
            Decompiled code as a string, or None if not available
        """
        if not self.wrapper:
            return None

        try:
            # Use r2 decompilation (requires r2ghidra or r2dec plugin)
            result = self.wrapper.run_cmd(f"pdd @ {address.value}")
            return result if result else None
        except Exception as e:
            logger.warning(f"Decompile failed: {e}")
            return None

    def get_strings(self, min_length: int = 0) -> Optional[List[str]]:
        """Get all strings from the binary with minimum length.

        Args:
            min_length: Minimum length threshold for strings

        Returns:
            List of string objects, or None if not available
        """
        if not self.wrapper:
            return None

        try:
            # Use existing find_strings method
            strings_dict = self.find_strings(Binary(path=""))
            strings_list = list(strings_dict.values())

            if min_length > 0:
                strings_list = [s for s in strings_list if len(s) >= min_length]

            return strings_list
        except Exception as e:
            logger.warning(f"Get strings failed: {e}")
            return None

    def get_symbols(self) -> Optional[Dict[Address, Any]]:
        """Get all symbols from the binary.

        Returns:
            Dictionary mapping addresses to symbol info, or None if not available
        """
        if not self.wrapper:
            return None

        try:
            symbols = {}

            # Get imports and exports
            imports_data = self.wrapper.get_imports()
            exports_data = self.wrapper.get_exports()

            for imp in imports_data:
                name = imp.get("name", "")
                vaddr = imp.get("plt", imp.get("vaddr", 0))
                if name and vaddr:
                    symbols[Address(value=vaddr)] = {"name": name, "type": "import"}

            for exp in exports_data:
                name = exp.get("name", "")
                vaddr = exp.get("vaddr", 0)
                if name and vaddr:
                    symbols[Address(value=vaddr)] = {"name": name, "type": "export"}

            return symbols
        except Exception as e:
            logger.warning(f"Get symbols failed: {e}")
            return None

    def get_metadata(self) -> Dict[str, Any]:
        """Get metadata about the binary file.

        Returns:
            Dictionary containing metadata
        """
        metadata = {
            "adapter": "radare2",
            "version": self.version if hasattr(self, "version") else "unknown",
            "available": self.wrapper is not None,
        }

        if self.wrapper:
            try:
                info = self.wrapper.run_cmd("iI")
                if info:
                    metadata["raw_info"] = info
            except Exception:
                pass

        return metadata

    def get_control_flow_graph(self) -> Optional[List[BasicBlock]]:
        """Get control flow graph for the binary.

        Returns:
            List of BasicBlock objects representing CFG, or None if not available
        """
        # CFG analysis is complex; delegate to get_basic_blocks for current function
        if not self.wrapper:
            return None

        try:
            # This would require analyzing a specific function
            # Return None for now - use get_basic_blocks with a function instead
            return None
        except Exception as e:
            logger.warning(f"Get CFG failed: {e}")
            return None

    def get_call_graph(self) -> Optional[Dict[int, List[int]]]:
        """Get call graph showing which functions call which.

        Returns:
            Dictionary mapping function addresses to lists of called functions
        """
        if not self.wrapper:
            return None

        try:
            # Use r2 agCj command for call graph JSON
            result = self.wrapper.run_cmd("agCj")
            if not result:
                return None

            import json

            try:
                graph_data = json.loads(result)
                call_graph = {}

                for node in graph_data:
                    addr = node.get("addr", 0)
                    calls = node.get("calls", [])
                    if addr:
                        call_graph[addr] = [c.get("addr", 0) for c in calls if c.get("addr")]

                return call_graph
            except json.JSONDecodeError:
                return None
        except Exception as e:
            logger.warning(f"Get call graph failed: {e}")
            return None
