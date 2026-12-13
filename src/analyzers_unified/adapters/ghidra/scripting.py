"""Ghidra scripting functionality for the Unified Reverse Engineering Platform."""

import json
import logging
import os
import tempfile
from typing import Any, Dict, List, Optional, Tuple, Union

from .utils import create_ghidra_headless_script, find_ghidra_install, run_ghidra_headless


logger = logging.getLogger(__name__)


# Template for script container
SCRIPT_TEMPLATE = """# {title}
# @category: UniRE
# @toolbar: false

{imports}

from ghidra.app.util.headless import HeadlessScript
from ghidra.util.task import TaskMonitor

class CustomScript(HeadlessScript):
    def run(self):
        output_file = "{output_file}"
        monitor.setMessage("Running custom script...")
        result = {{"output": [], "error": None}}

        try:
            # Get current program
            if currentProgram is None:
                raise Exception("No program loaded")

            # Define helper functions for the script
            def print_to_output(msg):
                result["output"].append(str(msg))
                print(msg)

            def get_function_by_name(name):
                for func in currentProgram.getFunctionManager().getFunctions(True):
                    if func.getName() == name:
                        return func
                return None

            def get_function_by_address(addr_str):
                try:
                    if addr_str.startswith("0x"):
                        addr = currentProgram.getAddressFactory().getAddress(addr_str)
                    else:
                        addr = currentProgram.getAddressFactory().getAddress("0x" + addr_str)
                    return currentProgram.getFunctionManager().getFunctionAt(addr)
                except Exception as e:
                    print_to_output(f"Error getting function at address {{addr_str}}: {{e}}")
                    return None

            # Execute the script
            {script_code}

        except Exception as e:
            import traceback
            error_message = str(e)
            stack_trace = traceback.format_exc()
            result["error"] = error_message + "\\n" + stack_trace
            print(f"Error executing script: {{error_message}}")
            print(stack_trace)

        # Save result
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)
"""


def run_ghidra_script(
    ghidra_path: str,
    binary_path: str,
    script_code: str,
    script_title: str = "Custom Ghidra Script",
    imports: Optional[List[str]] = None,
    project_dir: Optional[str] = None,
    project_name: str = "script_project",
) -> Dict[str, Any]:
    """Run a custom Ghidra script on a binary.

    Args:
        ghidra_path: Path to Ghidra installation
        binary_path: Path to the binary to analyze
        script_code: Python code of the script to run
        script_title: Title of the script
        imports: List of import statements to include
        project_dir: Directory for Ghidra project (optional)
        project_name: Name of Ghidra project

    Returns:
        Script execution results
    """
    # Create temporary directory for project if not provided
    if project_dir is None:
        project_dir = tempfile.mkdtemp(prefix="ghidra_script_")

    # Create temporary directory for output
    output_dir = tempfile.mkdtemp(prefix="ghidra_script_output_")
    output_file = os.path.join(output_dir, "script_result.json")

    # Format imports
    if imports is None:
        imports = [
            "import json",
            "import os",
            "from ghidra.program.model.listing import Function",
            "from ghidra.program.model.listing import CodeUnit",
            "from ghidra.program.model.listing import Instruction",
            "from ghidra.program.model.symbol import SourceType",
            "from ghidra.program.model.address import AddressSet",
            "from ghidra.app.decompiler import DecompInterface",
        ]

    imports_str = "\n".join(imports)

    # Create script from template
    script_content = SCRIPT_TEMPLATE.format(
        title=script_title, imports=imports_str, output_file=output_file, script_code=script_code
    )

    # Create temporary script file
    script_path, script_dir = create_ghidra_headless_script(script_content)

    try:
        # Import binary if needed
        if not os.path.exists(os.path.join(project_dir, project_name)):
            # Project doesn't exist yet, need to import
            import_result = run_ghidra_headless(
                ghidra_path=ghidra_path,
                project_dir=project_dir,
                project_name=project_name,
                input_file=binary_path,
                script_path=None,
                analyze=True,
                import_file=True,
                timeout=600,  # 10 minutes timeout
            )

            if import_result[0] != 0:
                logger.error(f"Failed to import binary: {import_result[2]}")
                raise RuntimeError(f"Failed to import binary: {import_result[2]}")

        # Run the script
        script_result = run_ghidra_headless(
            ghidra_path=ghidra_path,
            project_dir=project_dir,
            project_name=project_name,
            input_file=binary_path,
            script_path=script_path,
            analyze=False,
            import_file=False,
            timeout=600,  # 10 minutes timeout
        )

        if script_result[0] != 0:
            logger.error(f"Script execution failed: {script_result[2]}")
            return {
                "success": False,
                "error": f"Script execution failed: {script_result[2]}",
                "stdout": script_result[1],
                "stderr": script_result[2],
            }

        # Check if output file exists
        if not os.path.isfile(output_file):
            logger.error(f"Output file not found: {output_file}")
            return {
                "success": False,
                "error": "Script execution failed: no output file",
                "stdout": script_result[1],
                "stderr": script_result[2],
            }

        # Load script results
        try:
            with open(output_file, encoding="utf-8") as f:
                result = json.load(f)

            # Add execution success
            result["success"] = result.get("error") is None

            # Add stdout and stderr
            result["stdout"] = script_result[1]
            result["stderr"] = script_result[2]

            return result
        except Exception as e:
            logger.error(f"Failed to load script results: {e}")
            return {
                "success": False,
                "error": f"Failed to load script results: {e}",
                "stdout": script_result[1],
                "stderr": script_result[2],
            }

    finally:
        # Clean up temporary files
        try:
            if os.path.exists(script_path):
                os.unlink(script_path)
            if os.path.exists(script_dir):
                os.rmdir(script_dir)
            if os.path.exists(output_file):
                os.unlink(output_file)
            if os.path.exists(output_dir):
                os.rmdir(output_dir)
        except Exception as e:
            logger.warning(f"Error cleaning up temporary files: {e}")


# Predefined script templates for common tasks
class ScriptTemplates:
    """Collection of predefined script templates."""

    @staticmethod
    def string_references(min_length: int = 4) -> str:
        """Create a script to find string references.

        Args:
            min_length: Minimum string length

        Returns:
            Script code
        """
        return f"""
# Find strings and their references in the binary
min_length = {min_length}  # Minimum string length

# Get string data types
string_type = currentProgram.getDataTypeManager().getDataType("/BuiltInTypes/TerminatedStringDataType")
unicode_type = currentProgram.getDataTypeManager().getDataType("/BuiltInTypes/TerminatedUnicodeDataType")

# Find strings
strings_found = []
listing = currentProgram.getListing()
defined_data = listing.getDefinedData(True)
monitor.initialize(defined_data.getNumAddresses())

for data_unit in defined_data:
    monitor.incrementProgress(1)

    if monitor.isCancelled():
        break

    data_type = data_unit.getDataType()
    if (data_type == string_type or
        data_type == unicode_type or
        "string" in data_type.getName().lower() or
        "unicode" in data_type.getName().lower()):

        try:
            string_value = str(data_unit.getValue())
            addr = data_unit.getAddress()

            if len(string_value) >= min_length:
                # Find references to this string
                refs = currentProgram.getReferenceManager().getReferencesTo(addr)
                references = []

                for ref in refs:
                    from_addr = ref.getFromAddress()

                    # Try to get function containing the reference
                    func = currentProgram.getFunctionManager().getFunctionContaining(from_addr)
                    func_name = func.getName() if func else "Unknown"

                    references.append({
            "address": "0x%x" % from_addr.getOffset(),
                        "function": func_name
                    })

                strings_found.append({
            "address": "0x%x" % addr.getOffset(),
                    "value": string_value,
                    "length": len(string_value),
                    "references": references
                })
        except Exception:
            # Skip on error
            pass

# Sort strings by number of references (most referenced first)
strings_found.sort(key=lambda s: len(s["references"]), reverse=True)

# Print results
print_to_output(f"Found {len(strings_found)} strings with at least {min_length} characters")
print_to_output("")

for i, s in enumerate(strings_found[:50]):  # Show top 50
    ref_count = len(s["references"])
    print_to_output(f"String #{i + 1} at {s["address"]} ({ref_count} references):")
    print_to_output(f"  \"{s["value"]}\"")

    # Show first 5 references
    for ref in s["references"][:5]:
        print_to_output(f"    Referenced from {ref["address"]} in function {ref["function"]}")

    if ref_count > 5:
        print_to_output(f"    ... and {ref_count - 5} more references")

    print_to_output("")

# Add output to result
result["strings"] = strings_found
"""

    @staticmethod
    def function_statistics() -> str:
        """Create a script to compute function statistics.

        Returns:
            Script code
        """
        return """
# Analyze functions and compute statistics

# Initialize statistics
function_manager = currentProgram.getFunctionManager()
all_functions = list(function_manager.getFunctions(True))
stats = {
    "total_functions": len(all_functions),
    "imported_functions": 0,
    "thunk_functions": 0,
    "small_functions": 0,  # < 10 instructions
    "medium_functions": 0,  # 10-50 instructions
    "large_functions": 0,   # > 50 instructions
    "empty_functions": 0,   # 0 instructions
    "largest_function": {
        "name": "",
        "address": "",
        "size": 0,
        "instructions": 0
    },
    "most_complex_function": {
        "name": "",
        "address": "",
        "complexity": 0,
        "instructions": 0
    },
    "calling_conventions": {},
    "common_prefixes": {}
}

# Extract common prefixes for function naming patterns
prefix_counter = {}
max_prefix_len = 3  # Maximum number of prefix parts to consider

# Process functions
monitor.initialize(len(all_functions))
listing = currentProgram.getListing()

for func in all_functions:
    monitor.incrementProgress(1)

    if monitor.isCancelled():
        break

    # Count function types
    if func.isExternal():
        stats["imported_functions"] += 1
        continue

    if func.isThunk():
        stats["thunk_functions"] += 1

    # Count by calling convention
    conv = func.getCallingConventionName() or "unknown"
    if conv in stats["calling_conventions"]:
        stats["calling_conventions"][conv] += 1
    else:
        stats["calling_conventions"][conv] = 1

    # Get function body and count instructions
    body = func.getBody()
    if not body:
        stats["empty_functions"] += 1
        continue

    instr_count = 0
    instr_iter = listing.getInstructions(body, True)
    for instr in instr_iter:
        instr_count += 1

    # Classify by size
    if instr_count == 0:
        stats["empty_functions"] += 1
    elif instr_count < 10:
        stats["small_functions"] += 1
    elif instr_count <= 50:
        stats["medium_functions"] += 1
    else:
        stats["large_functions"] += 1

    # Check if largest function
    if instr_count > stats["largest_function"]["instructions"]:
        stats["largest_function"]["name"] = func.getName()
        stats["largest_function"]["address"] = "0x%x" % func.getEntryPoint().getOffset()
        stats["largest_function"]["size"] = body.getNumAddresses()
        stats["largest_function"]["instructions"] = instr_count

    # Calculate complexity (based on edges in control flow)
    complexity = 0
    try:
        # Compute cyclomatic complexity (roughly: edges - nodes + 2)
        basic_blocks = {}
        edge_count = 0

        # Build basic blocks and count edges
        for addr in body.getAddresses(True):
            basicBlock = listing.getCodeUnitContaining(addr)
            if basicBlock and basicBlock.getMinAddress() not in basic_blocks:
                basic_blocks[basicBlock.getMinAddress()] = True

                # Count flow references from this block
                for ref in currentProgram.getReferenceManager().getReferencesFrom(basicBlock.getMaxAddress()):
                    if ref.getReferenceType().isFlow() and body.contains(ref.getToAddress()):
                        edge_count += 1

        if len(basic_blocks) > 0:
            # Cyclomatic complexity formula
            complexity = edge_count - len(basic_blocks) + 2

            if complexity > stats["most_complex_function"]["complexity"]:
                stats["most_complex_function"]["name"] = func.getName()
                stats["most_complex_function"]["address"] = "0x%x" % func.getEntryPoint().getOffset()
                stats["most_complex_function"]["complexity"] = complexity
                stats["most_complex_function"]["instructions"] = instr_count
    except Exception:
        # Skip on error
        pass

    # Extract prefix from function name
    name = func.getName()
    parts = name.split('_')

    # Process prefixes of different lengths
    for i in range(1, min(max_prefix_len + 1, len(parts))):
        prefix = '_'.join(parts[:i])
        if prefix in prefix_counter:
            prefix_counter[prefix] += 1
        else:
            prefix_counter[prefix] = 1

# Find top prefixes
top_prefixes = sorted(prefix_counter.items(), key=lambda x: x[1], reverse=True)[:10]
for prefix, count in top_prefixes:
    stats["common_prefixes"][prefix] = count

# Print statistics
print_to_output("Function Statistics:")
print_to_output(f"Total functions: {stats['total_functions']}")
print_to_output(f"Imported functions: {stats['imported_functions']}")
print_to_output(f"Thunk functions: {stats['thunk_functions']}")
print_to_output("")

print_to_output("Function Size Distribution:")
print_to_output(f"Empty functions (0 instructions): {stats['empty_functions']}")
print_to_output(f"Small functions (<10 instructions): {stats['small_functions']}")
print_to_output(f"Medium functions (10-50 instructions): {stats['medium_functions']}")
print_to_output(f"Large functions (>50 instructions): {stats['large_functions']}")
print_to_output("")

print_to_output("Largest Function:")
print_to_output(f"Name: {stats['largest_function']['name']}")
print_to_output(f"Address: {stats['largest_function']['address']}")
print_to_output(f"Size: {stats['largest_function']['size']} bytes")
print_to_output(f"Instructions: {stats['largest_function']['instructions']}")
print_to_output("")

print_to_output("Most Complex Function:")
print_to_output(f"Name: {stats['most_complex_function']['name']}")
print_to_output(f"Address: {stats['most_complex_function']['address']}")
print_to_output(f"Cyclomatic Complexity: {stats['most_complex_function']['complexity']}")
print_to_output(f"Instructions: {stats['most_complex_function']['instructions']}")
print_to_output("")

print_to_output("Calling Conventions:")
for conv, count in sorted(stats["calling_conventions"].items(), key=lambda x: x[1], reverse=True):
    print_to_output(f"  {conv}: {count}")
print_to_output("")

print_to_output("Common Function Naming Patterns:")
for prefix, count in sorted(stats["common_prefixes"].items(), key=lambda x: x[1], reverse=True)[:10]:
    print_to_output(f"  {prefix}_*: {count} functions")

# Add stats to result
result["stats"] = stats
"""

    @staticmethod
    def find_crypto_constants() -> str:
        """Create a script to identify potential cryptographic constants.

        Returns:
            Script code
        """
        return """
# Find potential cryptographic constants in the binary

# Known cryptographic constants to search for
CRYPTO_CONSTANTS = {
    "AES S-box head": bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"),
    "AES Inverse S-box head": bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb"),
    "AES Round Constants": bytes.fromhex("01020408102040801b36"),
    "DES S-box 1 head": bytes.fromhex("38272c0e40283818"),
    "SHA-1 Constants head": bytes.fromhex("5a8279995a827999"),
    "SHA-256 K Constants head": bytes.fromhex("428a2f9871374491"),
    "SHA-512 K Constants head": bytes.fromhex("428a2f98d728ae22"),
    "MD5 Constants head": bytes.fromhex("d76aa478e8c7b756"),
    "RC4 State head": bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
    "RSA-1024 Modulus (common)": bytes.fromhex("e35d35f5"),
    "Blowfish P-Array head": bytes.fromhex("243f6a8885a308d3"),
    "TEA Delta": bytes.fromhex("9e3779b9"),
    "CRC-32 Table head": bytes.fromhex("00000000770c10e1")
}

# Track findings
findings = []

# Memory search
memory = currentProgram.getMemory()
monitor.initialize(memory.getNumAddressRanges())

# Check each memory block
for block in memory.getBlocks():
    monitor.incrementProgress(1)

    if monitor.isCancelled():
        break

    if not block.isInitialized():
        continue

    # Get memory contents as bytes
    start_addr = block.getStart()
    end_addr = block.getEnd()
    block_size = end_addr.subtract(start_addr) + 1

    # Process in chunks to avoid memory issues
    chunk_size = 1024 * 1024  # 1MB chunks

    for offset in range(0, block_size, chunk_size):
        current_start = start_addr.add(offset)
        current_size = min(chunk_size, block_size - offset)

        if current_size <= 0:
            continue

        try:
            # Read bytes from memory
            data = bytearray(current_size)
            memory.getBytes(current_start, data)

            # Convert to bytes for searching
            byte_data = bytes(data)

            # Search for each constant
            for const_name, const_bytes in CRYPTO_CONSTANTS.items():
                const_len = len(const_bytes)
                pos = 0

                while True:
                    pos = byte_data.find(const_bytes, pos)
                    if pos == -1:
                        break

                    # Found a match
                    match_addr = current_start.add(pos)

                    # Get references to this address
                    refs = currentProgram.getReferenceManager().getReferencesTo(match_addr)
                    ref_list = []

                    for ref in refs:
                        from_addr = ref.getFromAddress()

                        # Try to get function containing the reference
                        func = currentProgram.getFunctionManager().getFunctionContaining(from_addr)
                        func_name = func.getName() if func else "Unknown"

                        ref_list.append({
                            "address": "0x%x" % from_addr.getOffset(),
                            "function": func_name
                        })

                    # Add to findings
                    findings.append({
                        "constant": const_name,
                        "address": "0x%x" % match_addr.getOffset(),
                        "references": ref_list,
                        "size": const_len
                    })

                    # Move past this match
                    pos += const_len
        except Exception:
            # Skip on error
            continue

# Sort findings by number of references
findings.sort(key=lambda f: len(f["references"]), reverse=True)

# Print results
print_to_output(f"Found {len(findings)} potential cryptographic constants")
print_to_output("")

for i, f in enumerate(findings):
    ref_count = len(f["references"])
    print_to_output(f"Constant #{i+1}: {f['constant']}")
    print_to_output(f"  Address: {f['address']}")
    print_to_output(f"  Size: {f['size']} bytes")
    print_to_output(f"  References: {ref_count}")

    # Show first 5 references
    for ref in f["references"][:5]:
        print_to_output(f"    Referenced from {ref['address']} in function {ref['function']}")

    if ref_count > 5:
        print_to_output(f"    ... and {ref_count - 5} more references")

    print_to_output("")

# Add findings to result
result["findings"] = findings
"""

    @staticmethod
    def find_vulnerabilities() -> str:
        """Create a script to search for potential vulnerabilities.

        Returns:
            Script code
        """
        return """
# Search for potential vulnerabilities in the binary

# Define vulnerability patterns
PATTERNS = {
    "strcpy": {
        "functions": ["strcpy", "_strcpy", "strcpy_s"],
        "description": "Unbounded string copy function"
    },
    "strcat": {
        "functions": ["strcat", "_strcat", "strcat_s"],
        "description": "Unbounded string concatenation function"
    },
    "sprintf": {
        "functions": ["sprintf", "_sprintf", "sprintf_s"],
        "description": "Format string function potentially vulnerable to format string attacks"
    },
    "gets": {
        "functions": ["gets", "_gets", "gets_s"],
        "description": "Unbounded input function"
    },
    "system": {
        "functions": ["system", "_system", "WinExec", "ShellExecute", "ShellExecuteA", "ShellExecuteW"],
        "description": "Command execution function potentially vulnerable to command injection"
    },
    "printf": {
        "functions": ["printf", "_printf", "fprintf", "vprintf", "vfprintf"],
        "description": "Format string function potentially vulnerable to format string attacks"
    },
    "memcpy": {
        "functions": ["memcpy", "_memcpy", "CopyMemory", "RtlCopyMemory"],
        "description": "Memory copy function potentially vulnerable to buffer overflow"
    }
}

# Track findings
findings = []

# Find external functions
symbol_table = currentProgram.getSymbolTable()
ext_manager = currentProgram.getExternalManager()

# Build lookup for dangerous functions
dangerous_functions = {}
for category, info in PATTERNS.items():
    for func_name in info["functions"]:
        dangerous_functions[func_name] = category

# Match by imports/external symbols
for lib_name in ext_manager.getExternalLibraryNames():
    for symbol in ext_manager.getExternalSymbols(lib_name):
        name = symbol.getName()
        if name in dangerous_functions:
            # This is a potentially dangerous function
            category = dangerous_functions[name]

            # Find references to this function
            refs = currentProgram.getReferenceManager().getReferencesTo(symbol.getAddress())

            for ref in refs:
                from_addr = ref.getFromAddress()

                # Get function containing the reference
                function = currentProgram.getFunctionManager().getFunctionContaining(from_addr)
                if not function:
                    continue

                # Add finding
                findings.append({
                    "type": category,
                    "function_name": name,
                    "calling_function": function.getName(),
                    "call_address": "0x%x" % from_addr.getOffset(),
                    "description": PATTERNS[category]["description"]
                })

# Also look for internal function names that match
func_manager = currentProgram.getFunctionManager()
for func in func_manager.getFunctions(True):
    name = func.getName()

    if name in dangerous_functions:
        category = dangerous_functions[name]

        # Find references to this function
        refs = currentProgram.getReferenceManager().getReferencesTo(func.getEntryPoint())

        for ref in refs:
            if not ref.getReferenceType().isCall():
                continue

            from_addr = ref.getFromAddress()

            # Get function containing the reference
            caller = func_manager.getFunctionContaining(from_addr)
            if not caller:
                continue

            # Add finding
            findings.append({
                "type": category,
                "function_name": name,
                "calling_function": caller.getName(),
                "call_address": "0x%x" % from_addr.getOffset(),
                "description": PATTERNS[category]["description"]
            })

# Search for hardcoded credentials
# Look for strings like "password", "username", "api_key", etc.
credential_strings = [
    "password", "passwd", "pwd", "pass",
    "username", "user", "login", "account",
    "apikey", "api_key", "secret", "credential",
    "token", "auth", "key", "encrypt"
]

# Get string data types
string_type = currentProgram.getDataTypeManager().getDataType("/BuiltInTypes/TerminatedStringDataType")
unicode_type = currentProgram.getDataTypeManager().getDataType("/BuiltInTypes/TerminatedUnicodeDataType")

# Find strings
listing = currentProgram.getListing()
defined_data = listing.getDefinedData(True)

for data_unit in defined_data:
    data_type = data_unit.getDataType()
    if (data_type == string_type or
        data_type == unicode_type or
        "string" in data_type.getName().lower() or
        "unicode" in data_type.getName().lower()):

        try:
            string_value = str(data_unit.getValue()).lower()

            # Check if this might be a credential
            for cred_str in credential_strings:
                if cred_str in string_value:
                    # Get references to this string
                    refs = currentProgram.getReferenceManager().getReferencesTo(data_unit.getAddress())

                    for ref in refs:
                        from_addr = ref.getFromAddress()

                        # Get function containing the reference
                        function = currentProgram.getFunctionManager().getFunctionContaining(from_addr)
                        if not function:
                            continue

                        # Add finding
                        findings.append({
                            "type": "hardcoded_credential",
                            "string": str(data_unit.getValue()),
                            "credential_type": cred_str,
                            "function_name": function.getName(),
                            "reference_address": "0x%x" % from_addr.getOffset(),
                            "string_address": "0x%x" % data_unit.getAddress().getOffset(),
                            "description": "Potential hardcoded credential"
                        })

                    # Only match once per string
                    break
        except Exception:
            # Skip on error
            pass

# Print findings
print_to_output(f"Found {len(findings)} potential vulnerabilities")
print_to_output("")

# Group by vulnerability type
findings_by_type = {}
for finding in findings:
    finding_type = finding["type"]
    if finding_type in findings_by_type:
        findings_by_type[finding_type].append(finding)
    else:
        findings_by_type[finding_type] = [finding]

# Print summary by type
for vuln_type, vuln_findings in findings_by_type.items():
    pattern = PATTERNS.get(vuln_type, {"description": "Potential security issue"})
    print_to_output(f"{vuln_type}: {len(vuln_findings)} findings - {pattern.get('description', '')}")

print_to_output("")

# Print detailed findings
for vuln_type, vuln_findings in findings_by_type.items():
    print_to_output(f"{vuln_type} findings:")

    for i, finding in enumerate(vuln_findings[:10]):  # Show first 10 of each type
        if "function_name" in finding:
            print_to_output(f"  {i+1}. {finding['function_name']} called from {finding['calling_function']} at {finding['call_address']}")
        elif "string" in finding:
            print_to_output(f"  {i+1}. String \"{finding['string']}\" (possible {finding['credential_type']}) at {finding['string_address']}")

    if len(vuln_findings) > 10:
        print_to_output(f"  ... and {len(vuln_findings) - 10} more {vuln_type} findings")

    print_to_output("")

# Add findings to result
result["findings"] = findings
"""

    @staticmethod
    def analyze_function(function_name: str) -> str:
        """Create a script to analyze a specific function.

        Args:
            function_name: Name of the function to analyze

        Returns:
            Script code
        """
        return f"""
# Analyze function: {function_name}

# Find the function
function = get_function_by_name("{function_name}")
if not function:
    print_to_output(f"Function '{function_name}' not found")
    result["error"] = f"Function '{function_name}' not found"
    # Exit script
    raise Exception(f"Function '{function_name}' not found")

# Extract function details
func_info = {{
    "name": function.getName(),
    "address": "0x%x" % function.getEntryPoint().getOffset(),
    "signature": str(function.getSignature()),
    "return_type": str(function.getReturnType()),
    "parameters": [],
    "calling_convention": function.getCallingConventionName() or "unknown",
    "is_external": function.isExternal(),
    "is_thunk": function.isThunk()
}}

# Get parameters
for param in function.getParameters():
    func_info["parameters"].append({{
        "name": param.getName(),
        "type": str(param.getDataType()),
        "position": param.getOrdinal()
    }})

# Get local variables
local_vars = []
try:
    high_func = None
    decompiler = None

    # Try to get decompiled function
    decompiler = DecompInterface()
    decompiler.openProgram(currentProgram)
    decomp_result = decompiler.decompileFunction(function, 60, monitor)

    if decomp_result.decompileCompleted():
        high_func = decomp_result.getHighFunction()

        if high_func:
            local_sym_map = high_func.getLocalSymbolMap()

            for symbol in local_sym_map.getSymbols():
                var_info = {{
                    "name": symbol.getName(),
                    "type": str(symbol.getDataType()),
                    "storage": "stack"  # Assumption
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

                local_vars.append(var_info)

    # Get decompiled code
    if decomp_result.decompileCompleted():
        func_info["decompiled_code"] = decomp_result.getDecompiledFunction().getC()
    else:
        func_info["decompiled_code"] = "// Decompilation failed: " + decomp_result.getErrorMessage()
except Exception as e:
    print_to_output(f"Error during decompilation: {e}")
    func_info["decompiled_code"] = "// Decompilation error: " + str(e)

func_info["local_variables"] = local_vars

# Get function body and instructions
body = function.getBody()
instructions = []
listing = currentProgram.getListing()
instr_iter = listing.getInstructions(body, True)

for instr in instr_iter:
    instr_info = {{
        "address": "0x%x" % instr.getAddress().getOffset(),
        "mnemonic": instr.getMnemonicString(),
        "instruction": instr.toString()
    }}

    # Get references from this instruction
    refs = []
    for ref in instr.getReferencesFrom():
        if not ref.getReferenceType().isData() and not ref.getReferenceType().isFlow():
            continue

        ref_info = {{
            "address": "0x%x" % ref.getToAddress().getOffset(),
            "type": str(ref.getReferenceType()),
            "is_data": ref.getReferenceType().isData(),
            "is_flow": ref.getReferenceType().isFlow()
        }}

        # Try to get symbol at target
        symbol = currentProgram.getSymbolTable().getPrimarySymbol(ref.getToAddress())
        if symbol:
            ref_info["symbol"] = symbol.getName()

        refs.append(ref_info)

    instr_info["references"] = refs
    instructions.append(instr_info)

func_info["instructions"] = instructions

# Find callers (functions that call this function)
callers = []
refs = currentProgram.getReferenceManager().getReferencesTo(function.getEntryPoint())

for ref in refs:
    if not ref.getReferenceType().isCall():
        continue

    from_addr = ref.getFromAddress()
    caller = currentProgram.getFunctionManager().getFunctionContaining(from_addr)

    if caller:
        callers.append({{
            "name": caller.getName(),
            "address": "0x%x" % caller.getEntryPoint().getOffset(),
            "call_site": "0x%x" % from_addr.getOffset()
        }})

func_info["callers"] = callers

# Find callees (functions called by this function)
callees = []
instr_iter = listing.getInstructions(body, True)

for instr in instr_iter:
    for ref in instr.getReferencesFrom():
        if not ref.getReferenceType().isCall():
            continue

        to_addr = ref.getToAddress()
        callee = currentProgram.getFunctionManager().getFunctionAt(to_addr)

        if callee:
            callees.append({{
                "name": callee.getName(),
                "address": "0x%x" % callee.getEntryPoint().getOffset(),
                "call_site": "0x%x" % instr.getAddress().getOffset()
            }})

func_info["callees"] = callees

# Calculate cyclomatic complexity
try:
    # Compute cyclomatic complexity (roughly: edges - nodes + 2)
    basic_blocks = {{}}
    edge_count = 0

    # Build basic blocks and count edges
    for addr in body.getAddresses(True):
        basicBlock = listing.getCodeUnitContaining(addr)
        if basicBlock and basicBlock.getMinAddress() not in basic_blocks:
            basic_blocks[basicBlock.getMinAddress()] = True

            # Count flow references from this block
            for ref in currentProgram.getReferenceManager().getReferencesFrom(basicBlock.getMaxAddress()):
                if ref.getReferenceType().isFlow() and body.contains(ref.getToAddress()):
                    edge_count += 1

    if len(basic_blocks) > 0:
        # Cyclomatic complexity formula
        complexity = edge_count - len(basic_blocks) + 2
        func_info["cyclomatic_complexity"] = complexity
        func_info["basic_blocks_count"] = len(basic_blocks)
    else:
        func_info["cyclomatic_complexity"] = 1
        func_info["basic_blocks_count"] = 1
except Exception:
    func_info["cyclomatic_complexity"] = "unknown"
    func_info["basic_blocks_count"] = "unknown"

# Print function information
print_to_output(f"Function: {func_info["name"]} at {func_info["address"]}")
print_to_output(f"Signature: {func_info["signature"]}")
print_to_output(f"Return Type: {func_info["return_type"]}")
print_to_output(f"Calling Convention: {func_info["calling_convention"]}")
print_to_output(f"External: {func_info["is_external"]}")
print_to_output(f"Thunk: {func_info["is_thunk"]}")
print_to_output("")

print_to_output("Parameters:")
for param in func_info["parameters"]:
    print_to_output(f"  {param["name"]} ({param["type"]})")
print_to_output("")

print_to_output(f"Local Variables: {len(func_info["local_variables"])}")
for var in func_info["local_variables"]:
    print_to_output(f"  {var["name"]} ({var["type"]}) - {var["storage"]}")
print_to_output("")

print_to_output(f"Cyclomatic Complexity: {func_info["cyclomatic_complexity"]}")
print_to_output(f"Basic Blocks: {func_info["basic_blocks_count"]}")
print_to_output(f"Instructions: {len(func_info["instructions"])}")
print_to_output("")

print_to_output(f"Callers: {len(func_info["callers"])}")
for caller in func_info["callers"]:
    print_to_output(f"  {caller["name"]} at {caller["call_site"]}")
print_to_output("")

print_to_output(f"Callees: {len(func_info["callees"])}")
for callee in func_info["callees"]:
    print_to_output(f"  {callee["name"]} at {callee["call_site"]}")
print_to_output("")

print_to_output("Decompiled Code:")
print_to_output(func_info["decompiled_code"])

# Add function info to result
result["function"] = func_info
"""


def get_template_names() -> List[str]:
    """Get names of all available script templates.

    Returns:
        List of template names
    """
    templates = []
    for name in dir(ScriptTemplates):
        if not name.startswith("_") and callable(getattr(ScriptTemplates, name)):
            templates.append(name)
    return templates
