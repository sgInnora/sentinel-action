# Ghidra Adapter for Unified Reverse Engineering Platform

This adapter integrates Ghidra, a powerful software reverse engineering framework developed by the NSA, into the Unified Reverse Engineering Platform. The adapter provides access to Ghidra's advanced analysis capabilities through a consistent interface that aligns with the platform's design.

## Features

The Ghidra adapter provides the following key capabilities:

### Basic Binary Analysis
- Loading and parsing binaries
- Extracting functions, basic blocks, and instructions
- Finding strings, imports, and exports
- Performing static analysis of binaries

### Advanced Binary Analysis
- Decompiling functions to C code
- Analyzing control flow
- Analyzing data flow
- Finding cross-references

### Binary Comparison
- Comparing two versions of a binary
- Identifying added, removed, and modified functions
- Measuring function similarity
- Generating patches between binary versions

### Scripting Support
- Running custom Ghidra scripts
- Predefined script templates for common tasks
- Vulnerability scanning
- Cryptographic constant detection
- Function statistics analysis

## Requirements

- Ghidra 10.0 or later installed on the system
- Python 3.8 or later
- The `GHIDRA_INSTALL` environment variable pointing to the Ghidra installation directory (optional, will auto-detect otherwise)

## CLI Commands

The adapter provides the following CLI commands:

- `ghidra-info`: Show information about the Ghidra installation
- `ghidra-data-flow`: Analyze data flow for a function
- `ghidra-control-flow`: Analyze control flow for a function
- `ghidra-xrefs`: Find cross-references to/from a target
- `ghidra-export-c`: Export decompiled C code for all functions
- `ghidra-compare`: Compare two binaries to identify differences
- `ghidra-patch`: Generate patches between two versions of a binary
- `ghidra-script`: Run a custom Ghidra script or predefined template
- `ghidra-templates`: List available predefined script templates

## Architecture

The adapter is implemented as follows:

- `adapter.py`: Main adapter class implementing the platform interfaces
- `wrapper.py`: High-level wrapper for Ghidra functionality
- `utils.py`: Utility functions for working with Ghidra
- `compare.py`: Binary comparison functionality
- `scripting.py`: Script execution and predefined templates

The adapter uses Ghidra's headless analyzer to perform analysis without requiring the GUI. It generates temporary Python scripts that Ghidra executes to extract information and perform analysis.

## Examples

### Loading and Analyzing a Binary

```python
from unireplatform.adapters import AdapterRegistry

# Create Ghidra adapter
adapter = AdapterRegistry.create("ghidra")

# Load a binary
binary = adapter.open_binary("/path/to/binary")

# Get functions
functions = adapter.get_functions(binary)

# Decompile a function
function = next(iter(functions.values()))
decompiled = adapter.get_decompiled_function(function)
print(decompiled)
```

### Comparing Two Binaries

```python
from unireplatform.adapters import AdapterRegistry

# Create Ghidra adapter
adapter = AdapterRegistry.create("ghidra")

# Compare binaries
results = adapter.compare_binaries(
    "/path/to/original.exe",
    "/path/to/patched.exe"
)

# Print comparison summary
summary = results["summary"]
print(f"Original functions: {summary['source_functions_count']}")
print(f"Patched functions: {summary['target_functions_count']}")
print(f"Matched functions: {summary['matched_functions_count']}")
print(f"Match percentage: {summary['match_percentage']}%")

# Print changed functions
for match in results["matches"]:
    if match["similarity"] < 0.95:  # Functions with changes
        print(f"Changed function: {match['source_name']} -> {match['target_name']}")
        print(f"  Similarity: {match['similarity']}")
        print(f"  Changes: {match['changes']}")
```

### Generating Patches

```python
from unireplatform.adapters import AdapterRegistry

# Create Ghidra adapter
adapter = AdapterRegistry.create("ghidra")

# Generate patches
summary = adapter.generate_patches(
    "/path/to/original.exe",
    "/path/to/patched.exe",
    "/path/to/output/dir"
)

# Print patch summary
print(f"Generated {len(summary['patches'])} patches")
for patch in summary["patches"]:
    print(f"Patch for {patch['function_name']}")
    print(f"  Source: {patch['source_file']}")
    print(f"  Target: {patch['target_file']}")
```

### Running Scripts

```python
from unireplatform.adapters import AdapterRegistry

# Create Ghidra adapter
adapter = AdapterRegistry.create("ghidra")

# Load a binary
binary = adapter.open_binary("/path/to/binary")

# Get available script templates
templates = adapter.get_available_templates()
print(f"Available templates: {templates}")

# Use a predefined template to find cryptographic constants
script = adapter.get_script_template("find_crypto_constants")
results = adapter.run_script(script)

# Print findings
if results.get("success", False):
    for finding in results.get("findings", []):
        print(f"Found {finding['constant']} at {finding['address']}")

# Run a custom script to analyze a specific function
script = adapter.get_script_template("analyze_function", function_name="main")
results = adapter.run_script(script)

# Access function information
if results.get("success", False):
    function_info = results.get("function", {})
    print(f"Function: {function_info.get('name')}")
    print(f"Complexity: {function_info.get('cyclomatic_complexity')}")
    print(f"Calls: {len(function_info.get('callees', []))}")
```

## Limitations

- The adapter requires Ghidra to be installed on the system
- Analysis may be slower than native Ghidra since it uses the headless analyzer
- Some advanced Ghidra features that require user interaction are not available
- Scripts executed by Ghidra run in Jython, which only supports Python 2.7 syntax
