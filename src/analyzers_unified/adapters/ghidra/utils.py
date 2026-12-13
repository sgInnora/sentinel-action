"""Utility functions for the Ghidra adapter."""

import json
import logging
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union


logger = logging.getLogger(__name__)


def find_ghidra_install() -> Optional[str]:
    """Find Ghidra installation directory.

    Returns:
        Path to Ghidra installation directory, or None if not found
    """
    # Check GHIDRA_INSTALL environment variable first
    if "GHIDRA_INSTALL" in os.environ:
        path = os.environ["GHIDRA_INSTALL"]
        if os.path.isdir(path) and os.path.isfile(os.path.join(path, "ghidraRun")):
            return path

    # Common installation directories to check
    paths = []

    if platform.system() == "Windows":
        program_files = os.environ.get("ProgramFiles", "C:\\Program Files")
        program_files_x86 = os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)")

        paths.extend(
            [
                os.path.join(program_files, "Ghidra"),
                os.path.join(program_files_x86, "Ghidra"),
                "C:\\Ghidra",
                os.path.join(os.path.expanduser("~"), "Ghidra"),
            ]
        )

        # Also check for ghidra_*_PUBLIC directories
        for root in [program_files, program_files_x86, "C:\\", os.path.expanduser("~")]:
            if os.path.isdir(root):
                for dir_name in os.listdir(root):
                    if dir_name.startswith("ghidra_") and dir_name.endswith("_PUBLIC"):
                        paths.append(os.path.join(root, dir_name))
    else:
        # Linux/macOS paths
        paths.extend(
            [
                "/opt/ghidra",
                "/usr/local/ghidra",
                "/usr/share/ghidra",
                os.path.join(os.path.expanduser("~"), "ghidra"),
                os.path.join(os.path.expanduser("~"), "opt", "ghidra"),
            ]
        )

        # Also check for ghidra_*_PUBLIC directories
        for root in [
            "/opt",
            "/usr/local",
            "/usr/share",
            os.path.expanduser("~"),
            os.path.join(os.path.expanduser("~"), "opt"),
        ]:
            if os.path.isdir(root):
                for dir_name in os.listdir(root):
                    if dir_name.startswith("ghidra_") and dir_name.endswith("_PUBLIC"):
                        paths.append(os.path.join(root, dir_name))

    # Check each path
    for path in paths:
        if os.path.isdir(path):
            # Check for ghidraRun or ghidraRun.bat
            if platform.system() == "Windows":
                if os.path.isfile(os.path.join(path, "ghidraRun.bat")):
                    return path
            else:
                if os.path.isfile(os.path.join(path, "ghidraRun")):
                    return path

    # If we get here, we didn't find Ghidra
    return None


def create_ghidra_headless_script(
    script_content: str, script_name: Optional[str] = None
) -> Tuple[str, str]:
    """Create a temporary Ghidra headless script.

    Args:
        script_content: Content of the script to create
        script_name: Name of the script (default: generated temporary name)

    Returns:
        Tuple of (script_path, script_directory)
    """
    # Create temporary directory for scripts
    script_dir = tempfile.mkdtemp(prefix="ghidra_scripts_")

    # Generate script name if not provided
    if script_name is None:
        script_name = f"temp_script_{os.getpid()}_{hash(script_content) & 0xFFFFFFFF}.py"

    # Make sure script has .py extension
    if not script_name.endswith(".py"):
        script_name += ".py"

    # Write script to file
    script_path = os.path.join(script_dir, script_name)
    with open(script_path, "w", encoding="utf-8") as f:
        f.write(script_content)

    return script_path, script_dir


def run_ghidra_headless(
    ghidra_path: str,
    project_dir: str,
    project_name: str,
    input_file: Optional[str] = None,
    script_path: Optional[str] = None,
    script_args: Optional[List[str]] = None,
    analyze: bool = True,
    import_file: bool = False,
    processor: Optional[str] = None,
    cspec: Optional[str] = None,
    log_file: Optional[str] = None,
    timeout: Optional[int] = None,
) -> Tuple[int, str, str]:
    """Run Ghidra in headless mode.

    Args:
        ghidra_path: Path to Ghidra installation
        project_dir: Directory where project is/will be located
        project_name: Name of the project
        input_file: Input file to analyze (if None, project must already exist)
        script_path: Path to script to run (if None, no script is run)
        script_args: Arguments to pass to script
        analyze: Whether to analyze the input file
        import_file: Whether to import the input file
        processor: Language ID for input file (if None, autodetect)
        cspec: Compiler spec ID for input file (if None, default for language)
        log_file: Path to log file (if None, no logging)
        timeout: Timeout in seconds (if None, no timeout)

    Returns:
        Tuple of (return_code, stdout, stderr)
    """
    # Build command
    if platform.system() == "Windows":
        headless_path = os.path.join(ghidra_path, "support", "analyzeHeadless.bat")
    else:
        headless_path = os.path.join(ghidra_path, "support", "analyzeHeadless")

    cmd = [headless_path, project_dir, project_name]

    # Add import or process mode
    if import_file and input_file:
        cmd.extend(["-import", input_file])
    elif input_file:
        cmd.extend(["-process", input_file])
    else:
        cmd.append("-process")

    # Add processor and compiler spec if provided
    if processor:
        cmd.extend(["-processor", processor])

    if cspec:
        cmd.extend(["-cspec", cspec])

    # Add script if provided
    if script_path:
        cmd.extend(["-postscript", script_path])

        # Add script args if provided
        if script_args:
            cmd.extend(script_args)

    # Add analysis option
    if not analyze:
        cmd.append("-noanalysis")

    # Add logging if specified
    if log_file:
        cmd.extend(["-log", log_file])

    # Run command
    cmd_str = " ".join(cmd)
    logger.debug(f"Running Ghidra headless: {cmd_str}")
    print(f"DEBUG: Executing Ghidra command: {cmd_str}")

    try:
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=(os.name == "posix"),
        )

        # Wait for process to complete with optional timeout
        stdout, stderr = process.communicate(timeout=timeout)
        return_code = process.returncode

        print(f"DEBUG: Ghidra stdout: {stdout}")
        print(f"DEBUG: Ghidra stderr: {stderr}")

        return return_code, stdout, stderr

    except subprocess.TimeoutExpired:
        import signal

        logger.error(f"Ghidra headless timed out after {timeout} seconds")
        if os.name == "posix" and process.pid > 1 and process.pid != os.getpgrp():
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        try:
            process.kill()
        except (ProcessLookupError, PermissionError):
            pass
        try:
            stdout, stderr = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            if process.stdout:
                process.stdout.close()
            if process.stderr:
                process.stderr.close()
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
            stdout, stderr = "", ""
        return 1, stdout or "", stderr or ""

    except Exception as e:
        logger.error(f"Error running Ghidra headless: {e}")
        return 1, "", str(e)


def create_extractor_script(output_file: str) -> str:
    """Create a script to extract information from a binary.

    Args:
        output_file: Path to output JSON file

    Returns:
        Script content
    """
    script = f"""# Extract binary information
# @category: UniRE

import json
import os
import traceback
from ghidra.program.model.listing import Function
from ghidra.program.model.listing import FunctionManager
from ghidra.program.model.listing import CodeUnit
from ghidra.program.model.listing import Instruction
from ghidra.program.model.symbol import SourceType
from ghidra.program.model.address import AddressSet
from ghidra.app.util.headless import HeadlessScript

class ExtractorScript(HeadlessScript):
    def run(self):
        try:
            output_file = "{output_file}"
            result = {{"functions": [], "strings": [], "imports": [], "exports": []}}

            # Extract functions
            monitor.setMessage("Extracting functions...")
            monitor.initialize(currentProgram.getFunctionManager().getFunctionCount())
            for function in currentProgram.getFunctionManager().getFunctions(True):
                monitor.incrementProgress(1)

                # Skip external functions
                if function.isExternal():
                    continue

                function_info = {{
                    "name": function.getName(),
                    "address": "0x%x" % function.getEntryPoint().getOffset(),
                    "signature": function.getSignature().toString(),
                    "is_library": function.isLibrary(),
                    "calling_convention": str(function.getCallingConvention()),
                    "parameters": [],
                    "size": function.getBody().getNumAddresses()
                }}

                # Extract parameters
                for param in function.getParameters():
                    function_info["parameters"].append({{
                        "name": param.getName(),
                        "datatype": str(param.getDataType()),
                        "storage": str(param.getRegister()) if param.getRegister() else "stack"
                    }})

                result["functions"].append(function_info)

            # Extract strings
            monitor.setMessage("Extracting strings...")
            string_table = currentProgram.getDataTypeManager().getDataType("/BuiltInTypes/TerminatedStringDataType")
            if string_table:
                defined_strings = currentProgram.getListing().getDefinedData(True)
                monitor.initialize(defined_strings.getNumAddresses())
                for data_unit in defined_strings:
                    monitor.incrementProgress(1)
                    if data_unit.getDataType().getName() == "string" or data_unit.getDataType().getName() == "TerminatedCString":
                        try:
                            string_value = data_unit.getValue()
                            if string_value and len(str(string_value)) > 1:  # Skip empty strings
                                result["strings"].append({{
                                    "address": "0x%x" % data_unit.getAddress().getOffset(),
                                    "value": str(string_value),
                                    "length": len(str(string_value))
                                }})
                        except Exception:
                            # Skip strings that can't be converted
                            pass

            # Extract imports
            monitor.setMessage("Extracting imports...")
            ext_manager = currentProgram.getExternalManager()
            monitor.initialize(len(ext_manager.getExternalLibraryNames()))
            for lib_name in ext_manager.getExternalLibraryNames():
                monitor.incrementProgress(1)
                for loc in ext_manager.getExternalLocations(lib_name):
                    result["imports"].append({{
                        "name": loc.getLabel(),
                        "library": lib_name,
                        "address": "0x%x" % loc.getAddress().getOffset() if loc.getAddress() else "0x0"
                    }})

            # Extract exports
            monitor.setMessage("Extracting exports...")
            symbol_table = currentProgram.getSymbolTable()
            # Note: getExternalEntryPointIterator returns an AddressIterator, not symbols
            entry_points = symbol_table.getExternalEntryPointIterator()
            # We can't easily get size of iterator without iterating, so skip initialize with count

            for addr in entry_points:
                monitor.incrementProgress(1)
                symbol = symbol_table.getPrimarySymbol(addr)
                if not symbol:
                    continue

                if symbol.isExternal():
                    continue  # Skip imports

                result["exports"].append({{
                    "name": symbol.getName(),
                    "address": "0x%x" % addr.getOffset(),
                    "namespace": str(symbol.getParentNamespace())
                }})

            # Program info
            result["program_info"] = {{
                "name": currentProgram.getName(),
                "language_id": str(currentProgram.getLanguageID()),
                "compiler": currentProgram.getCompiler(),
                "creation_date": str(currentProgram.getCreationDate()),
                "executable_format": currentProgram.getExecutableFormat(),
                "executable_path": currentProgram.getExecutablePath()
            }}

            # Save result
            with open(output_file, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)

            print("Data extracted to {{}}".format(output_file))

        except Exception as e:
            print("Error in ExtractorScript: {{}}".format(e))
            traceback.print_exc()

# Run the script
if __name__ == '__main__':
    ExtractorScript().run()
"""
    return script


def create_analysis_script(
    analysis_type: str, output_file: str, target: Optional[str] = None
) -> str:
    """Create a script to perform analysis on a binary.

    Args:
        analysis_type: Type of analysis to perform
        output_file: Path to output JSON file
        target: Optional target (function name or address)

    Returns:
        Script content
    """
    if analysis_type == "control_flow":
        return _create_control_flow_script(output_file, target)
    if analysis_type == "data_flow":
        return _create_data_flow_script(output_file, target)
    if analysis_type == "cross_references":
        return _create_xrefs_script(output_file, target)
    if analysis_type == "decompile":
        return _create_decompile_script(output_file, target)
    raise ValueError(f"Unsupported analysis type: {analysis_type}")


def _create_control_flow_script(output_file: str, target: Optional[str] = None) -> str:
    """Create a script to analyze control flow.

    Args:
        output_file: Path to output JSON file
        target: Optional target function (name or address)

    Returns:
        Script content
    """
    script = f"""# Control Flow Analysis
# @category: UniRE

import json
import os
from ghidra.program.model.listing import Function
from ghidra.program.model.listing import FunctionManager
from ghidra.program.model.symbol import SourceType
from ghidra.program.model.address import Address
from ghidra.app.util.headless import HeadlessScript
from ghidra.program.model.block import BasicBlockModel
from ghidra.util.task import TaskMonitor

class ControlFlowAnalysisScript(HeadlessScript):
    def run(self):
        output_file = "{output_file}"
        target = "{target}" if "{target}" else None
        result = {{"functions": [], "program_info": {{}}, "analysis_type": "control_flow"}}

        # Program info
        result["program_info"] = {{
            "name": currentProgram.getName(),
            "language_id": str(currentProgram.getLanguageID()),
            "compiler": currentProgram.getCompiler(),
            "creation_date": str(currentProgram.getCreationDate()),
            "executable_format": currentProgram.getExecutableFormat()
        }}

        # Create basic block model
        bbModel = BasicBlockModel(currentProgram)

        # Find target function if specified
        functions_to_analyze = []
        if target:
            # Check if it's an address
            if target.startswith("0x"):
                addr = currentProgram.getAddressFactory().getAddress(target)
                func = currentProgram.getFunctionManager().getFunctionAt(addr)
                if func:
                    functions_to_analyze.append(func)
            else:
                # Assume it's a function name
                for func in currentProgram.getFunctionManager().getFunctions(True):
                    if func.getName() == target:
                        functions_to_analyze.append(func)
        else:
            # Analyze all non-external functions
            for func in currentProgram.getFunctionManager().getFunctions(True):
                if not func.isExternal():
                    functions_to_analyze.append(func)

        # Analyze each function
        monitor.setMessage("Analyzing control flow...")
        monitor.initialize(len(functions_to_analyze))

        for function in functions_to_analyze:
            monitor.incrementProgress(1)
            function_info = {{
                "name": function.getName(),
                "address": "0x%x" % function.getEntryPoint().getOffset(),
                "basic_blocks": []
            }}

            # Get basic blocks for function
            blocks = bbModel.getCodeBlocksContaining(function.getBody(), monitor)

            # Process each basic block
            for block in blocks:
                if monitor.isCancelled():
                    break

                block_info = {{
                    "start_address": "0x%x" % block.getMinAddress().getOffset(),
                    "end_address": "0x%x" % block.getMaxAddress().getOffset(),
                    "successors": [],
                    "instructions": []
                }}

                # Get successors
                successorIter = block.getDestinations(monitor)
                while successorIter.hasNext():
                    ref = successorIter.next()
                    dest = ref.getDestinationAddress()
                    block_info["successors"].append("0x%x" % dest.getOffset())

                # Get instructions
                instructions = currentProgram.getListing().getInstructions(block, True)
                for instr in instructions:
                    block_info["instructions"].append({{
                        "address": "0x%x" % instr.getAddress().getOffset(),
                        "mnemonic": instr.getMnemonicString(),
                        "instruction": instr.toString()
                    }})

                function_info["basic_blocks"].append(block_info)

            result["functions"].append(function_info)

        # Save result
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

        print(f"Control flow analysis completed and saved to {{output_file}}")

# Run the script
if __name__ == '__main__':
    ControlFlowAnalysisScript().run()
"""
    return script


def _create_data_flow_script(output_file: str, target: Optional[str] = None) -> str:
    """Create a script to analyze data flow.

    Args:
        output_file: Path to output JSON file
        target: Optional target function (name or address)

    Returns:
        Script content
    """
    script = f"""# Data Flow Analysis
# @category: UniRE

import json
import os
from ghidra.program.model.listing import Function
from ghidra.program.model.listing import FunctionManager
from ghidra.program.model.symbol import SourceType
from ghidra.program.model.address import Address
from ghidra.app.util.headless import HeadlessScript
from ghidra.program.model.block import BasicBlockModel
from ghidra.util.task import TaskMonitor
from ghidra.app.decompiler import DecompInterface

class DataFlowAnalysisScript(HeadlessScript):
    def run(self):
        output_file = "{output_file}"
        target = "{target}" if "{target}" else None
        result = {{"functions": [], "program_info": {{}}, "analysis_type": "data_flow"}}

        # Program info
        result["program_info"] = {{
            "name": currentProgram.getName(),
            "language_id": str(currentProgram.getLanguageID()),
            "compiler": currentProgram.getCompiler(),
            "creation_date": str(currentProgram.getCreationDate()),
            "executable_format": currentProgram.getExecutableFormat()
        }}

        # Initialize decompiler
        decompiler = DecompInterface()
        decompiler.openProgram(currentProgram)

        # Find target function if specified
        functions_to_analyze = []
        if target:
            # Check if it's an address
            if target.startswith("0x"):
                addr = currentProgram.getAddressFactory().getAddress(target)
                func = currentProgram.getFunctionManager().getFunctionAt(addr)
                if func:
                    functions_to_analyze.append(func)
            else:
                # Assume it's a function name
                for func in currentProgram.getFunctionManager().getFunctions(True):
                    if func.getName() == target:
                        functions_to_analyze.append(func)
        else:
            # Analyze all non-external functions
            for func in currentProgram.getFunctionManager().getFunctions(True):
                if not func.isExternal():
                    functions_to_analyze.append(func)

        # Analyze each function
        monitor.setMessage("Analyzing data flow...")
        monitor.initialize(len(functions_to_analyze))

        for function in functions_to_analyze:
            monitor.incrementProgress(1)

            function_info = {{
                "name": function.getName(),
                "address": "0x%x" % function.getEntryPoint().getOffset(),
                "variables": [],
                "parameters": [],
                "calls": []
            }}

            # Get function parameters
            for param in function.getParameters():
                function_info["parameters"].append({{
                    "name": param.getName(),
                    "datatype": str(param.getDataType()),
                    "storage": str(param.getRegister()) if param.getRegister() else "stack"
                }})

            # Decompile function
            result_func = decompiler.decompileFunction(function, 60, monitor)
            if result_func.decompileCompleted():
                high_func = result_func.getHighFunction()

                # Get local variables
                if high_func:
                    lsm = high_func.getLocalSymbolMap()
                    if lsm:
                        symbols = lsm.getSymbols()
                        for symbol in symbols:
                            var_info = {{
                                "name": symbol.getName(),
                                "datatype": str(symbol.getDataType()),
                                "storage": "unknown"
                            }}

                            # Try to determine storage
                            try:
                                high_var = symbol.getHighVariable()
                                if high_var:
                                    varnodes = high_var.getInstances()
                                    if varnodes and len(varnodes) > 0:
                                        if varnodes[0].isRegister():
                                            var_info["storage"] = "register:" + varnodes[0].getAddress().toString()
                                        elif varnodes[0].isUnique():
                                            var_info["storage"] = "temp"
                                        elif varnodes[0].isStack():
                                            var_info["storage"] = "stack:" + str(varnodes[0].getOffset())
                                        else:
                                            var_info["storage"] = "memory:" + varnodes[0].getAddress().toString()
                            except Exception:
                                pass

                            function_info["variables"].append(var_info)

                # Get function calls
                func_body = function.getBody()
                instruction_iter = currentProgram.getListing().getInstructions(func_body, True)
                for instr in instruction_iter:
                    refs = instr.getReferencesFrom()
                    for ref in refs:
                        if ref.getReferenceType().isCall():
                            target_addr = ref.getToAddress()
                            target_func = currentProgram.getFunctionManager().getFunctionAt(target_addr)
                            if target_func:
                                call_info = {{
                                    "from_address": "0x%x" % instr.getAddress().getOffset(),
                                    "to_address": "0x%x" % target_addr.getOffset(),
                                    "target_name": target_func.getName(),
                                    "is_external": target_func.isExternal()
                                }}
                                function_info["calls"].append(call_info)

            result["functions"].append(function_info)

        # Save result
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

        print(f"Data flow analysis completed and saved to {{output_file}}")

# Run the script
if __name__ == '__main__':
    DataFlowAnalysisScript().run()
"""
    return script


def _create_xrefs_script(output_file: str, target: Optional[str] = None) -> str:
    """Create a script to analyze cross-references.

    Args:
        output_file: Path to output JSON file
        target: Optional target (function name, address, or string)

    Returns:
        Script content
    """
    script = f"""# Cross-References Analysis
# @category: UniRE

import json
import os
from ghidra.program.model.listing import Function
from ghidra.program.model.listing import FunctionManager
from ghidra.program.model.symbol import SourceType
from ghidra.program.model.address import Address
from ghidra.app.util.headless import HeadlessScript
from ghidra.util.task import TaskMonitor

class XrefsAnalysisScript(HeadlessScript):
    def run(self):
        output_file = "{output_file}"
        target = "{target}" if "{target}" else None
        result = {{"references": [], "program_info": {{}}, "analysis_type": "cross_references"}}

        # Program info
        result["program_info"] = {{
            "name": currentProgram.getName(),
            "language_id": str(currentProgram.getLanguageID()),
            "compiler": currentProgram.getCompiler(),
            "creation_date": str(currentProgram.getCreationDate()),
            "executable_format": currentProgram.getExecutableFormat()
        }}

        # Find target address if specified
        target_addr = None
        target_type = None

        if target:
            # Check if it's an address
            if target.startswith("0x"):
                target_addr = currentProgram.getAddressFactory().getAddress(target)
                target_type = "address"
            else:
                # Check if it's a function name
                for func in currentProgram.getFunctionManager().getFunctions(True):
                    if func.getName() == target:
                        target_addr = func.getEntryPoint()
                        target_type = "function"
                        break

                # If not a function, check if it's a string
                if not target_addr:
                    # Look for string in memory
                    defined_strings = currentProgram.getListing().getDefinedData(True)
                    for data_unit in defined_strings:
                        if data_unit.getDataType().getName() == "string" or data_unit.getDataType().getName() == "TerminatedCString":
                            try:
                                string_value = str(data_unit.getValue())
                                if target in string_value:
                                    target_addr = data_unit.getAddress()
                                    target_type = "string"
                                    break
                            except Exception:
                                pass

        if target and not target_addr:
            print(f"Target '{{target}}' not found")
            return

        monitor.setMessage("Analyzing cross-references...")

        # Collect references
        if target_addr:
            # Get references to target
            refs_to = currentProgram.getReferenceManager().getReferencesTo(target_addr)
            for ref in refs_to:
                ref_info = {{
                    "from_address": "0x%x" % ref.getFromAddress().getOffset(),
                    "to_address": "0x%x" % ref.getToAddress().getOffset(),
                    "reference_type": str(ref.getReferenceType()),
                    "from_function": "",
                    "to_function": ""
                }}

                # Get function information
                from_func = currentProgram.getFunctionManager().getFunctionContaining(ref.getFromAddress())
                if from_func:
                    ref_info["from_function"] = from_func.getName()

                to_func = currentProgram.getFunctionManager().getFunctionContaining(ref.getToAddress())
                if to_func:
                    ref_info["to_function"] = to_func.getName()

                result["references"].append(ref_info)

            # If target is a function, also get references from target
            if target_type == "function":
                func = currentProgram.getFunctionManager().getFunctionAt(target_addr)
                if func:
                    # Get function body
                    body = func.getBody()

                    # Iterate through instructions and find references
                    instructions = currentProgram.getListing().getInstructions(body, True)
                    for instr in instructions:
                        refs = instr.getReferencesFrom()
                        for ref in refs:
                            ref_info = {{
                                "from_address": "0x%x" % ref.getFromAddress().getOffset(),
                                "to_address": "0x%x" % ref.getToAddress().getOffset(),
                                "reference_type": str(ref.getReferenceType()),
                                "from_function": func.getName(),
                                "to_function": ""
                            }}

                            # Get destination function information
                            to_func = currentProgram.getFunctionManager().getFunctionContaining(ref.getToAddress())
                            if to_func:
                                ref_info["to_function"] = to_func.getName()

                            result["references"].append(ref_info)
        else:
            # Get all functions
            functions = list(currentProgram.getFunctionManager().getFunctions(True))
            monitor.initialize(len(functions))

            # For each function, find all references from function
            for func in functions:
                monitor.incrementProgress(1)

                # Skip external functions
                if func.isExternal():
                    continue

                # Get function body
                body = func.getBody()

                # Iterate through instructions and find references
                instructions = currentProgram.getListing().getInstructions(body, True)
                for instr in instructions:
                    refs = instr.getReferencesFrom()
                    for ref in refs:
                        ref_info = {{
                            "from_address": "0x%x" % ref.getFromAddress().getOffset(),
                            "to_address": "0x%x" % ref.getToAddress().getOffset(),
                            "reference_type": str(ref.getReferenceType()),
                            "from_function": func.getName(),
                            "to_function": ""
                        }}

                        # Get destination function information
                        to_func = currentProgram.getFunctionManager().getFunctionContaining(ref.getToAddress())
                        if to_func:
                            ref_info["to_function"] = to_func.getName()

                        result["references"].append(ref_info)

        # Save result
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

        print(f"Cross-references analysis completed and saved to {{output_file}}")

# Run the script
if __name__ == '__main__':
    XrefsAnalysisScript().run()
"""
    return script


def _create_decompile_script(output_file: str, target: Optional[str] = None) -> str:
    """Create a script to decompile functions.

    Args:
        output_file: Path to output JSON file
        target: Optional target function (name or address)

    Returns:
        Script content
    """
    script = f"""# Decompile Functions
# @category: UniRE

import json
import os
from ghidra.program.model.listing import Function
from ghidra.program.model.listing import FunctionManager
from ghidra.program.model.symbol import SourceType
from ghidra.program.model.address import Address
from ghidra.app.util.headless import HeadlessScript
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import TaskMonitor

class DecompileScript(HeadlessScript):
    def run(self):
        output_file = "{output_file}"
        target = "{target}" if "{target}" else None
        result = {{"functions": [], "program_info": {{}}, "analysis_type": "decompile"}}

        # Program info
        result["program_info"] = {{
            "name": currentProgram.getName(),
            "language_id": str(currentProgram.getLanguageID()),
            "compiler": currentProgram.getCompiler(),
            "creation_date": str(currentProgram.getCreationDate()),
            "executable_format": currentProgram.getExecutableFormat()
        }}

        # Initialize decompiler
        decompiler = DecompInterface()
        decompiler.openProgram(currentProgram)

        # Find target function if specified
        functions_to_analyze = []
        if target:
            # Check if it's an address
            if target.startswith("0x"):
                addr = currentProgram.getAddressFactory().getAddress(target)
                func = currentProgram.getFunctionManager().getFunctionAt(addr)
                if func:
                    functions_to_analyze.append(func)
            else:
                # Assume it's a function name
                for func in currentProgram.getFunctionManager().getFunctions(True):
                    if func.getName() == target:
                        functions_to_analyze.append(func)
        else:
            # Decompile all non-external functions
            for func in currentProgram.getFunctionManager().getFunctions(True):
                if not func.isExternal():
                    functions_to_analyze.append(func)

        # Decompile each function
        monitor.setMessage("Decompiling functions...")
        monitor.initialize(len(functions_to_analyze))

        for function in functions_to_analyze:
            monitor.incrementProgress(1)

            function_info = {{
                "name": function.getName(),
                "address": "0x%x" % function.getEntryPoint().getOffset(),
                "signature": function.getSignature().toString(),
                "decompiled_c": ""
            }}

            # Decompile function
            result_func = decompiler.decompileFunction(function, 60, monitor)
            if result_func.decompileCompleted():
                function_info["decompiled_c"] = result_func.getDecompiledFunction().getC()
            else:
                function_info["decompiled_c"] = "// Decompilation failed"
                function_info["error"] = result_func.getErrorMessage()

            result["functions"].append(function_info)

        # Save result
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

        print(f"Decompilation completed and saved to {{output_file}}")

# Run the script
if __name__ == '__main__':
    DecompileScript().run()
"""
    return script
