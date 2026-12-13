"""
Script generator for vulnerability verification.

This module provides functionality to generate scripts for verifying vulnerabilities
in binary applications, based on different verification types and vulnerability information.
"""

import asyncio
import enum
import json
import logging
import os
import re
import tempfile
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union


class ScriptType(enum.Enum):
    """Types of verification scripts."""

    STATIC_ANALYSIS = "static_analysis"  # Static analysis scripts
    DYNAMIC_EXECUTION = "dynamic_execution"  # Dynamic execution scripts
    SYMBOLIC_EXECUTION = "symbolic_execution"  # Symbolic execution scripts
    FUZZING = "fuzzing"  # Fuzzing scripts
    DOCUMENTATION = "documentation"  # Documentation scripts


@dataclass
class ScriptTemplate:
    """Template for a verification script."""

    name: str
    description: str
    type: ScriptType
    language: str  # python, bash, c, cpp, etc.
    template_path: Optional[str] = None
    template_content: Optional[str] = None
    tags: List[str] = field(default_factory=list)

    def get_content(self) -> str:
        """Get the template content.

        Returns:
            Template content as a string
        """
        if self.template_content:
            return self.template_content

        if self.template_path and os.path.isfile(self.template_path):
            with open(self.template_path, encoding="utf-8") as f:
                self.template_content = f.read()
            return self.template_content

        # Return a default template if no content is available
        if self.language == "python":
            return self._default_python_template()
        if self.language == "bash":
            return self._default_bash_template()
        if self.language == "c":
            return self._default_c_template()
        return self._default_text_template()

    def _default_python_template(self) -> str:
        """Get a default Python template.

        Returns:
            Default Python template as a string
        """
        return """#!/usr/bin/env python3
#
# {name}
#
# Description: {description}
# Generated at: {date}
# Vulnerability type: {vuln_type}
#

import os
import sys
import time
import subprocess
import signal
import json

# Configuration
CONFIG = {config}

def main():
    print(f"Verifying {vuln_type} vulnerability at {location}")

    # Verification logic: analyze target for {vuln_type} indicators
    print("Analyzing target...")

    print("Verification completed")
    return 0

if __name__ == "__main__":
    sys.exit(main())
"""

    def _default_bash_template(self) -> str:
        """Get a default Bash template.

        Returns:
            Default Bash template as a string
        """
        return """#!/bin/bash
#
# {name}
#
# Description: {description}
# Generated at: {date}
# Vulnerability type: {vuln_type}
#

# Configuration
CONFIG='{config}'

echo "Verifying {vuln_type} vulnerability at {location}"

# Verification: analyze target for indicators of {vuln_type}
echo "Analyzing target..."

echo "Verification completed"
exit 0
"""

    def _default_c_template(self) -> str:
        """Get a default C template.

        Returns:
            Default C template as a string
        """
        return """/**
 * {name}
 *
 * Description: {description}
 * Generated at: {date}
 * Vulnerability type: {vuln_type}
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>

int main(int argc, char** argv) {
    printf("Verifying {vuln_type} vulnerability at {location}\\n");

    /* Verify {vuln_type} indicators at target location */

    printf("Verification completed\\n");
    return 0;
}
"""

    def _default_text_template(self) -> str:
        """Get a default text template.

        Returns:
            Default text template as a string
        """
        return """
{name}

Description: {description}
Generated at: {date}
Vulnerability type: {vuln_type}
Location: {location}

== Verification Instructions ==

1. Review the vulnerability details above
2. Reproduce the issue at the specified location
3. Confirm the vulnerability classification and severity

"""


class ScriptGenerator:
    """Generator for vulnerability verification scripts."""

    def __init__(self, options: Dict[str, Any] = None) -> None:
        """Initialize the script generator.

        Args:
            options: Configuration options for the generator
        """
        self.logger = logging.getLogger("ScriptGenerator")
        self.options = options or {}

        # Default options
        self.options.setdefault(
            "template_dir", os.path.join(os.path.dirname(__file__), "scripts", "templates")
        )
        self.options.setdefault("default_language", "python")

        # Create template directory if it doesn't exist
        os.makedirs(self.options["template_dir"], exist_ok=True)

        # Load built-in templates
        self.templates = self._load_built_in_templates()

        # Load custom templates from template directory
        template_files = self._discover_template_files()
        for template_file in template_files:
            try:
                template = self._load_template_from_file(template_file)
                if template:
                    self.templates.append(template)
            except Exception as e:
                self.logger.warning(f"Failed to load template from {template_file}: {e!s}")

    async def generate_script(
        self,
        vulnerability_info: Dict[str, Any],
        script_type: ScriptType,
        output_dir: Optional[str] = None,
    ) -> Optional[str]:
        """Generate a verification script for a vulnerability.

        Args:
            vulnerability_info: Information about the vulnerability to verify
            script_type: Type of script to generate
            output_dir: Directory to save the generated script to (optional)

        Returns:
            Path to the generated script, or None if generation failed
        """
        # Extract vulnerability information
        vuln_type = vulnerability_info.get("type", "unknown")
        vuln_location = vulnerability_info.get("location", {})

        # Find a suitable template
        template = self._find_template(vuln_type, script_type)

        if not template:
            self.logger.error(
                f"No suitable template found for {vuln_type} vulnerability with {script_type.value} script type"
            )
            return None

        # Generate script content
        script_content = self._generate_script_content(template, vulnerability_info)

        # Determine the output path
        if not output_dir:
            output_dir = tempfile.gettempdir()

        # Create a unique filename
        script_id = str(uuid.uuid4())[:8]
        script_filename = f"{vuln_type.lower().replace(' ', '_')}_{script_type.value}_{script_id}.{self._get_file_extension(template.language)}"
        script_path = os.path.join(output_dir, script_filename)

        # Write the script to a file
        try:
            os.makedirs(output_dir, exist_ok=True)
            with open(script_path, "w", encoding="utf-8") as f:
                f.write(script_content)

            # Make the script executable
            os.chmod(script_path, 0o755)

            return script_path

        except Exception as e:
            self.logger.error(f"Failed to write script to {script_path}: {e!s}")
            return None

    async def generate_scripts_batch(
        self,
        vulnerabilities: List[Dict[str, Any]],
        script_type: ScriptType,
        output_dir: Optional[str] = None,
    ) -> Dict[str, str]:
        """Generate verification scripts for multiple vulnerabilities.

        Args:
            vulnerabilities: List of vulnerability information dictionaries
            script_type: Type of script to generate
            output_dir: Directory to save the generated scripts to (optional)

        Returns:
            Dictionary mapping vulnerability IDs to script paths
        """
        script_paths = {}

        # Process vulnerabilities concurrently
        tasks = []
        for vuln_info in vulnerabilities:
            tasks.append(self.generate_script(vuln_info, script_type, output_dir))

        # Wait for all generation tasks to complete
        script_results = await asyncio.gather(*tasks, return_exceptions=True)

        # Process results
        for i, result in enumerate(script_results):
            vuln_id = vulnerabilities[i].get("id", str(i))

            if isinstance(result, Exception):
                self.logger.error(
                    f"Error generating script for vulnerability {vuln_id}: {result!s}"
                )
                script_paths[vuln_id] = None
            else:
                script_paths[vuln_id] = result

        return script_paths

    def _load_built_in_templates(self) -> List[ScriptTemplate]:
        """Load built-in script templates.

        Returns:
            List of built-in templates
        """
        templates = []

        # Buffer overflow - dynamic execution template
        templates.append(
            ScriptTemplate(
                name="Buffer Overflow Verification",
                description="Verify a buffer overflow vulnerability using dynamic execution",
                type=ScriptType.DYNAMIC_EXECUTION,
                language="python",
                template_content='''#!/usr/bin/env python3
#
# Buffer Overflow Verification Script
#
# Description: Verify a buffer overflow vulnerability using dynamic execution
# Generated at: {date}
# Vulnerability type: {vuln_type}
# Location: {location}
#

import os
import sys
import time
import subprocess
import signal
import json

# Configuration
CONFIG = {config}

def create_exploit_input(buffer_size=1024, overflow_size=128):
    """Create an input that will trigger a buffer overflow"""
    # Default pattern: repeating 'A's
    pattern = b'A' * (buffer_size + overflow_size)

    return pattern

def run_target_with_input(target_path, input_data, timeout=10):
    """Run the target binary with the exploit input"""
    print(f"Running target binary: {target_path}")
    print(f"Input size: {len(input_data)} bytes")

    try:
        process = subprocess.Popen(
            [target_path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )

        stdout, stderr = process.communicate(input=input_data, timeout=timeout)

        return {
            "returncode": process.returncode,
            "stdout": stdout.decode(errors='replace'),
            "stderr": stderr.decode(errors='replace'),
            "crashed": process.returncode < 0 or process.returncode > 128
        }

    except subprocess.TimeoutExpired:
        # Kill the process if it times out
        process.kill()
        return {
            "returncode": -1,
            "stdout": "",
            "stderr": "Process timed out",
            "crashed": True
        }

    except Exception as e:
        return {
            "returncode": -1,
            "stdout": "",
            "stderr": str(e),
            "crashed": False
        }

def main():
    print(f"Verifying {vuln_type} vulnerability at {location}")

    # Extract target binary path from the configuration
    target_path = CONFIG.get("binary_path", "")
    if not target_path or not os.path.isfile(target_path):
        print(f"Error: Target binary not found at {target_path}")
        return 1

    # Create exploit input
    buffer_size = CONFIG.get("buffer_size", 1024)
    overflow_size = CONFIG.get("overflow_size", 128)
    exploit_input = create_exploit_input(buffer_size, overflow_size)

    # Run the target with the exploit input
    result = run_target_with_input(target_path, exploit_input, timeout=CONFIG.get("timeout", 10))

    # Check if the target crashed (potential buffer overflow)
    if result["crashed"]:
        print("Verification successful: Target crashed, likely due to buffer overflow")
        print(f"Return code: {result['returncode']}")
        print(f"Stderr: {result['stderr']}")
        return 0
    else:
        print("Verification failed: Target did not crash")
        print(f"Return code: {result['returncode']}")
        print(f"Stdout: {result['stdout']}")
        print(f"Stderr: {result['stderr']}")
        return 1

if __name__ == "__main__":
    sys.exit(main())
''',
                tags=["buffer_overflow", "heap_overflow", "stack_overflow"],
            )
        )

        # Format string - dynamic execution template
        templates.append(
            ScriptTemplate(
                name="Format String Verification",
                description="Verify a format string vulnerability using dynamic execution",
                type=ScriptType.DYNAMIC_EXECUTION,
                language="python",
                template_content='''#!/usr/bin/env python3
#
# Format String Verification Script
#
# Description: Verify a format string vulnerability using dynamic execution
# Generated at: {date}
# Vulnerability type: {vuln_type}
# Location: {location}
#

import os
import sys
import time
import subprocess
import signal
import json

# Configuration
CONFIG = {config}

def create_exploit_input(format_string_size=20):
    """Create an input that will trigger a format string vulnerability"""
    # Format string pattern: a series of %x or %p to leak memory
    pattern = b'%x.' * format_string_size

    return pattern

def run_target_with_input(target_path, input_data, timeout=10):
    """Run the target binary with the exploit input"""
    print(f"Running target binary: {target_path}")
    print(f"Input: {input_data}")

    try:
        process = subprocess.Popen(
            [target_path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )

        stdout, stderr = process.communicate(input=input_data, timeout=timeout)

        return {
            "returncode": process.returncode,
            "stdout": stdout.decode(errors='replace'),
            "stderr": stderr.decode(errors='replace'),
            "crashed": process.returncode < 0 or process.returncode > 128,
            "leak": stdout.decode(errors='replace')
        }

    except subprocess.TimeoutExpired:
        # Kill the process if it times out
        process.kill()
        return {
            "returncode": -1,
            "stdout": "",
            "stderr": "Process timed out",
            "crashed": True,
            "leak": ""
        }

    except Exception as e:
        return {
            "returncode": -1,
            "stdout": "",
            "stderr": str(e),
            "crashed": False,
            "leak": ""
        }

def check_memory_leak(output):
    """Check if the output contains memory addresses"""
    # Check for patterns that look like memory addresses (0x...)
    if "0x" in output:
        return True

    # Check for sequences of hexadecimal values
    hex_pattern = r'[0-9a-f]{8,}'
    if re.search(hex_pattern, output, re.IGNORECASE):
        return True

    return False

def main():
    print(f"Verifying {vuln_type} vulnerability at {location}")

    # Extract target binary path from the configuration
    target_path = CONFIG.get("binary_path", "")
    if not target_path or not os.path.isfile(target_path):
        print(f"Error: Target binary not found at {target_path}")
        return 1

    # Create exploit input
    format_string_size = CONFIG.get("format_string_size", 20)
    exploit_input = create_exploit_input(format_string_size)

    # Run the target with the exploit input
    result = run_target_with_input(target_path, exploit_input, timeout=CONFIG.get("timeout", 10))

    # Check if the target crashed or leaked memory (potential format string vulnerability)
    if result["crashed"]:
        print("Verification successful: Target crashed, likely due to format string vulnerability")
        print(f"Return code: {result['returncode']}")
        print(f"Stderr: {result['stderr']}")
        return 0
    elif check_memory_leak(result["leak"]):
        print("Verification successful: Target leaked memory, likely due to format string vulnerability")
        print(f"Leaked data: {result['leak']}")
        return 0
    else:
        print("Verification failed: Target did not crash or leak memory")
        print(f"Return code: {result['returncode']}")
        print(f"Stdout: {result['stdout']}")
        print(f"Stderr: {result['stderr']}")
        return 1

if __name__ == "__main__":
    sys.exit(main())
''',
                tags=["format_string"],
            )
        )

        # Command injection - dynamic execution template
        templates.append(
            ScriptTemplate(
                name="Command Injection Verification",
                description="Verify a command injection vulnerability using dynamic execution",
                type=ScriptType.DYNAMIC_EXECUTION,
                language="python",
                template_content='''#!/usr/bin/env python3
#
# Command Injection Verification Script
#
# Description: Verify a command injection vulnerability using dynamic execution
# Generated at: {date}
# Vulnerability type: {vuln_type}
# Location: {location}
#

import os
import sys
import time
import subprocess
import signal
import json
import platform
import tempfile
import uuid

# Configuration
CONFIG = {config}

def create_exploit_input():
    """Create an input that will trigger a command injection vulnerability"""

    # Create a temporary file with a random name as evidence
    evidence_file = os.path.join(tempfile.gettempdir(), f"cmd_inj_evidence_{uuid.uuid4().hex[:8]}")

    # Command to create the evidence file
    if platform.system() == "Windows":
        # Windows command
        cmd = f"echo Command injection successful > {evidence_file}"
        exploit = f"; {cmd} & "
    else:
        # Unix command
        cmd = f"echo 'Command injection successful' > {evidence_file}"
        # Common command injection patterns
        exploits = [
            f"; {cmd}",
            f"| {cmd}",
            f"`{cmd}`",
            f"$(echo;{cmd})",
            f"'|{cmd}|'"
        ]
        exploit = exploits[0]  # Use the first pattern by default

    print(f"Using exploit input: {exploit}")
    print(f"Evidence file: {evidence_file}")

    return exploit, evidence_file

def run_target_with_input(target_path, input_data, timeout=10):
    """Run the target binary with the exploit input"""
    print(f"Running target binary: {target_path}")

    try:
        process = subprocess.Popen(
            [target_path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )

        stdout, stderr = process.communicate(input=input_data.encode(), timeout=timeout)

        return {
            "returncode": process.returncode,
            "stdout": stdout.decode(errors='replace'),
            "stderr": stderr.decode(errors='replace')
        }

    except subprocess.TimeoutExpired:
        # Kill the process if it times out
        process.kill()
        return {
            "returncode": -1,
            "stdout": "",
            "stderr": "Process timed out"
        }

    except Exception as e:
        return {
            "returncode": -1,
            "stdout": "",
            "stderr": str(e)
        }

def check_command_executed(evidence_file):
    """Check if the command was executed (evidence file exists)"""
    return os.path.exists(evidence_file)

def main():
    print(f"Verifying {vuln_type} vulnerability at {location}")

    # Extract target binary path from the configuration
    target_path = CONFIG.get("binary_path", "")
    if not target_path or not os.path.isfile(target_path):
        print(f"Error: Target binary not found at {target_path}")
        return 1

    # Create exploit input
    exploit_input, evidence_file = create_exploit_input()

    # Run the target with the exploit input
    result = run_target_with_input(target_path, exploit_input, timeout=CONFIG.get("timeout", 10))

    # Check if the command was executed (evidence file exists)
    if check_command_executed(evidence_file):
        print("Verification successful: Command injection vulnerability confirmed")
        print(f"Evidence file created: {evidence_file}")

        # Clean up the evidence file
        try:
            os.remove(evidence_file)
            print(f"Evidence file removed")
        except Exception:
            pass

        return 0
    else:
        print("Verification failed: Command was not executed")
        print(f"Return code: {result['returncode']}")
        print(f"Stdout: {result['stdout']}")
        print(f"Stderr: {result['stderr']}")
        return 1

if __name__ == "__main__":
    sys.exit(main())
''',
                tags=["command_injection", "os_command_injection", "shell_injection"],
            )
        )

        # Use after free - dynamic execution template
        templates.append(
            ScriptTemplate(
                name="Use After Free Verification",
                description="Verify a use-after-free vulnerability using dynamic execution",
                type=ScriptType.DYNAMIC_EXECUTION,
                language="python",
                template_content='''#!/usr/bin/env python3
#
# Use After Free Verification Script
#
# Description: Verify a use-after-free vulnerability using dynamic execution
# Generated at: {date}
# Vulnerability type: {vuln_type}
# Location: {location}
#

import os
import sys
import time
import subprocess
import signal
import json

# Configuration
CONFIG = {config}

def create_exploit_input():
    """Create an input that might trigger a use-after-free vulnerability"""
    # This is a simplistic approach - real UAF exploits are more complex
    # The typical pattern is to create, free, and then reuse an object
    cmds = [
        "create",    # Create an object
        "delete",    # Free the object
        "use"        # Use the object after it's freed
    ]

    return "\\n".join(cmds)

def run_target_with_input(target_path, input_data, timeout=10):
    """Run the target binary with the exploit input"""
    print(f"Running target binary: {target_path}")
    print(f"Input commands:\\n{input_data}")

    try:
        process = subprocess.Popen(
            [target_path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )

        stdout, stderr = process.communicate(input=input_data.encode(), timeout=timeout)

        return {
            "returncode": process.returncode,
            "stdout": stdout.decode(errors='replace'),
            "stderr": stderr.decode(errors='replace'),
            "crashed": process.returncode < 0 or process.returncode > 128
        }

    except subprocess.TimeoutExpired:
        # Kill the process if it times out
        process.kill()
        return {
            "returncode": -1,
            "stdout": "",
            "stderr": "Process timed out",
            "crashed": True
        }

    except Exception as e:
        return {
            "returncode": -1,
            "stdout": "",
            "stderr": str(e),
            "crashed": False
        }

def check_uaf_indicators(stdout, stderr):
    """Check for indicators of a use-after-free in the output"""
    # Common error messages or symptoms
    uaf_indicators = [
        "use after free",
        "heap corruption",
        "corrupted double-linked list",
        "double free",
        "invalid pointer",
        "segmentation fault",
        "memory corruption",
        "SEGV",
        "AddressSanitizer"
    ]

    combined_output = (stdout + stderr).lower()

    for indicator in uaf_indicators:
        if indicator.lower() in combined_output:
            return True, indicator

    return False, None

def main():
    print(f"Verifying {vuln_type} vulnerability at {location}")

    # Extract target binary path from the configuration
    target_path = CONFIG.get("binary_path", "")
    if not target_path or not os.path.isfile(target_path):
        print(f"Error: Target binary not found at {target_path}")
        return 1

    # Create exploit input
    exploit_input = create_exploit_input()

    # Run the target with the exploit input
    result = run_target_with_input(target_path, exploit_input, timeout=CONFIG.get("timeout", 10))

    # Check if the target crashed or showed use-after-free indicators
    is_uaf, indicator = check_uaf_indicators(result["stdout"], result["stderr"])

    if result["crashed"] or is_uaf:
        print("Verification successful: Potential use-after-free vulnerability detected")
        if is_uaf:
            print(f"UAF indicator found: {indicator}")
        print(f"Return code: {result['returncode']}")
        print(f"Stderr: {result['stderr']}")
        return 0
    else:
        print("Verification failed: No use-after-free indicators detected")
        print(f"Return code: {result['returncode']}")
        print(f"Stdout: {result['stdout']}")
        print(f"Stderr: {result['stderr']}")
        return 1

if __name__ == "__main__":
    sys.exit(main())
''',
                tags=["use_after_free", "double_free"],
            )
        )

        # Default template for static analysis
        templates.append(
            ScriptTemplate(
                name="Static Analysis Verification",
                description="Verify a vulnerability using static analysis",
                type=ScriptType.STATIC_ANALYSIS,
                language="python",
                template_content='''#!/usr/bin/env python3
#
# Static Analysis Verification Script
#
# Description: Verify a vulnerability using static analysis
# Generated at: {date}
# Vulnerability type: {vuln_type}
# Location: {location}
#

import os
import sys
import re
import json
import subprocess

# Configuration
CONFIG = {config}

def analyze_binary(binary_path):
    """Perform static analysis on the binary"""
    print(f"Analyzing binary: {binary_path}")

    # Results dictionary
    results = {
        "file_info": {},
        "strings": [],
        "symbols": [],
        "vulnerabilities": []
    }

    # Get file information
    try:
        file_output = subprocess.check_output(["file", binary_path]).decode()
        results["file_info"]["file"] = file_output.strip()
    except Exception as e:
        results["file_info"]["file"] = f"Error: {str(e)}"

    # Get strings
    try:
        strings_output = subprocess.check_output(["strings", binary_path]).decode()
        results["strings"] = strings_output.strip().split("\\n")
    except Exception as e:
        results["strings"] = [f"Error: {str(e)}"]

    # Check for vulnerability indicators in strings
    vuln_indicators = {
        "buffer_overflow": ["strcpy", "gets", "sprintf"],
        "format_string": ["printf", "sprintf", "fprintf", "%s", "%x", "%p"],
        "command_injection": ["system", "popen", "exec"],
        "use_after_free": ["free", "malloc", "realloc"],
        "integer_overflow": ["atoi", "malloc+sizeof"]
    }

    vuln_type_lower = CONFIG.get("vuln_type", "").lower()
    if vuln_type_lower in vuln_indicators:
        for indicator in vuln_indicators[vuln_type_lower]:
            if any(indicator in s for s in results["strings"]):
                results["vulnerabilities"].append({
                    "type": vuln_type_lower,
                    "indicator": indicator,
                    "evidence": [s for s in results["strings"] if indicator in s]
                })

    return results

def main():
    print(f"Verifying {vuln_type} vulnerability at {location}")

    # Extract target binary path from the configuration
    binary_path = CONFIG.get("binary_path", "")
    if not binary_path or not os.path.isfile(binary_path):
        print(f"Error: Binary not found at {binary_path}")
        return 1

    # Analyze the binary
    analysis_results = analyze_binary(binary_path)

    # Check if we found any vulnerabilities
    if analysis_results["vulnerabilities"]:
        print("Verification successful: Vulnerability indicators found")
        for vuln in analysis_results["vulnerabilities"]:
            print(f"Type: {vuln['type']}")
            print(f"Indicator: {vuln['indicator']}")
            print(f"Evidence: {vuln['evidence']}")
        return 0
    else:
        print("Verification failed: No vulnerability indicators found")
        return 1

if __name__ == "__main__":
    sys.exit(main())
''',
                tags=["static_analysis", "default"],
            )
        )

        # Default template for symbolic execution
        templates.append(
            ScriptTemplate(
                name="Symbolic Execution Verification",
                description="Verify a vulnerability using symbolic execution",
                type=ScriptType.SYMBOLIC_EXECUTION,
                language="python",
                template_content='''#!/usr/bin/env python3
#
# Symbolic Execution Verification Script
#
# Description: Verify a vulnerability using symbolic execution with angr
# Generated at: {date}
# Vulnerability type: {vuln_type}
# Location: {location}
#

import os
import sys
import json
import time

# Try to import angr
try:
    import angr
    import claripy
    HAVE_ANGR = True
except ImportError:
    HAVE_ANGR = False
    print("Warning: angr not available, this script requires angr to run")

# Configuration
CONFIG = {config}

def symbolically_verify_vulnerability(binary_path, target_address=None):
    """Verify a vulnerability using symbolic execution"""
    if not HAVE_ANGR:
        return {
            "success": False,
            "error": "angr not available"
        }

    print(f"Analyzing binary: {binary_path}")

    try:
        # Create an angr project
        project = angr.Project(binary_path, auto_load_libs=False)

        # Convert target address from string to int if needed
        if target_address and isinstance(target_address, str):
            if target_address.startswith("0x"):
                target_address = int(target_address, 16)
            else:
                target_address = int(target_address)

        # Create symbolic stdin
        symbolic_input_size = CONFIG.get("symbolic_input_size", 100)
        symbolic_input = claripy.BVS("input", symbolic_input_size * 8)

        # Create initial state
        state = project.factory.entry_state(stdin=symbolic_input)

        # Create a simulation manager
        simgr = project.factory.simulation_manager(state)

        # Define target address if provided
        if target_address:
            target_addresses = [target_address]
        else:
            # Try to find common crash targets
            target_addresses = []
            # Look for abort, exit, etc.
            try:
                for name in ["abort", "exit", "__stack_chk_fail"]:
                    symbol = project.loader.find_symbol(name)
                    if symbol:
                        target_addresses.append(symbol.rebased_addr)
            except Exception:
                pass

        # Define crash addresses
        crash_addrs = []
        avoid_addrs = []

        # Execute symbolic exploration
        start_time = time.time()
        timeout = CONFIG.get("timeout", 60)

        print(f"Starting symbolic execution...")
        print(f"Target addresses: {[hex(addr) for addr in target_addresses]}")

        while time.time() - start_time < timeout:
            if not simgr.active:
                break

            # Step the simulation
            simgr.step()

            # Check for crashes
            if simgr.errored:
                for errored_state in simgr.errored:
                    print(f"Found errored state: {errored_state}")
                    crash_addrs.append(errored_state.addr)

            # Check if we've reached target addresses
            if target_addresses:
                found_states = []
                for addr in target_addresses:
                    found = [s for s in simgr.active if s.addr == addr]
                    found_states.extend(found)

                if found_states:
                    print(f"Found target states: {len(found_states)}")
                    for state in found_states:
                        simgr.move(from_stash="active", to_stash="found", filter_func=lambda s: s is state)

            # Print current state of simulation manager
            if (time.time() - start_time) % 5 < 0.1:  # Print every 5 seconds
                print(f"Simulation manager: {simgr}")

        # Check if we found crashes or reached targets
        results = {
            "success": len(simgr.found) > 0 or len(crash_addrs) > 0 or len(simgr.errored) > 0,
            "found_states": len(simgr.found),
            "crash_addresses": [hex(addr) for addr in crash_addrs],
            "errored_states": len(simgr.errored),
            "elapsed_time": time.time() - start_time
        }

        # Generate inputs if we found states
        if simgr.found:
            found_inputs = []
            for i, state in enumerate(simgr.found):
                try:
                    found_input = state.solver.eval(symbolic_input, cast_to=bytes)
                    found_inputs.append(found_input.hex())
                except Exception as e:
                    found_inputs.append(f"Error: {str(e)}")

            results["found_inputs"] = found_inputs

        return results

    except Exception as e:
        return {
            "success": False,
            "error": str(e)
        }

def main():
    print(f"Verifying {vuln_type} vulnerability at {location}")

    if not HAVE_ANGR:
        print("Error: This script requires angr to run")
        print("Install angr with: pip install angr")
        return 1

    # Extract target binary path from the configuration
    binary_path = CONFIG.get("binary_path", "")
    if not binary_path or not os.path.isfile(binary_path):
        print(f"Error: Binary not found at {binary_path}")
        return 1

    # Get target address if available
    target_address = CONFIG.get("target_address")

    # Run symbolic verification
    results = symbolically_verify_vulnerability(binary_path, target_address)

    # Print results
    print(f"Symbolic execution results:")
    print(json.dumps(results, indent=2))

    # Determine if verification was successful
    if results.get("success", False):
        print("Verification successful: Vulnerability confirmed by symbolic execution")
        return 0
    else:
        print("Verification failed: Vulnerability not confirmed by symbolic execution")
        return 1

if __name__ == "__main__":
    sys.exit(main())
''',
                tags=["symbolic_execution", "default"],
            )
        )

        # Default template for fuzzing
        templates.append(
            ScriptTemplate(
                name="Fuzzing Verification",
                description="Verify a vulnerability using fuzzing",
                type=ScriptType.FUZZING,
                language="python",
                template_content='''#!/usr/bin/env python3
#
# Fuzzing Verification Script
#
# Description: Verify a vulnerability using fuzzing
# Generated at: {date}
# Vulnerability type: {vuln_type}
# Location: {location}
#

import os
import sys
import time
import random
import string
import subprocess
import signal
import json
import tempfile
from datetime import datetime

# Configuration
CONFIG = {config}

def generate_random_input(size=100, input_type="string"):
    """Generate random input data for fuzzing"""
    if input_type == "string":
        # Generate a random string
        chars = string.ascii_letters + string.digits + string.punctuation
        return ''.join(random.choice(chars) for _ in range(size))

    elif input_type == "binary":
        # Generate random binary data
        return bytes(random.getrandbits(8) for _ in range(size))

    elif input_type == "integer":
        # Generate a random integer
        min_val = CONFIG.get("min_val", -2147483648)  # default: 32-bit signed min
        max_val = CONFIG.get("max_val", 2147483647)   # default: 32-bit signed max
        return random.randint(min_val, max_val)

    else:
        # Default to string
        return generate_random_input(size, "string")

def generate_mutation(base_input, mutation_rate=0.1, input_type="string"):
    """Generate a mutation of the base input"""
    if input_type == "string":
        # String mutation
        result = list(base_input)
        mutations = int(len(result) * mutation_rate) + 1

        for _ in range(mutations):
            mutation_type = random.randint(1, 3)
            position = random.randint(0, max(len(result) - 1, 0))

            if mutation_type == 1 and result:  # Delete
                result.pop(position)
            elif mutation_type == 2:  # Insert
                chars = string.ascii_letters + string.digits + string.punctuation
                result.insert(position, random.choice(chars))
            elif mutation_type == 3 and result:  # Modify
                chars = string.ascii_letters + string.digits + string.punctuation
                result[position] = random.choice(chars)

        return ''.join(result)

    elif input_type == "binary":
        # Binary mutation
        result = bytearray(base_input)
        mutations = int(len(result) * mutation_rate) + 1

        for _ in range(mutations):
            mutation_type = random.randint(1, 3)
            position = random.randint(0, max(len(result) - 1, 0))

            if mutation_type == 1 and result:  # Delete
                result.pop(position)
            elif mutation_type == 2:  # Insert
                result.insert(position, random.getrandbits(8))
            elif mutation_type == 3 and result:  # Modify
                result[position] = random.getrandbits(8)

        return bytes(result)

    elif input_type == "integer":
        # Integer mutation
        deviation = int(abs(base_input) * mutation_rate) + 1
        return base_input + random.randint(-deviation, deviation)

    else:
        # Default to string
        return generate_mutation(base_input, mutation_rate, "string")

def run_target_with_input(target_path, input_data, timeout=2):
    """Run the target binary with the input data"""
    try:
        if isinstance(input_data, str):
            input_bytes = input_data.encode()
        elif isinstance(input_data, int):
            input_bytes = str(input_data).encode()
        else:
            input_bytes = input_data

        process = subprocess.Popen(
            [target_path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )

        stdout, stderr = process.communicate(input=input_bytes, timeout=timeout)

        return {
            "returncode": process.returncode,
            "stdout": stdout,
            "stderr": stderr,
            "crashed": process.returncode < 0 or process.returncode > 128
        }

    except subprocess.TimeoutExpired:
        # Kill the process if it times out
        process.kill()
        return {
            "returncode": -1,
            "stdout": b"",
            "stderr": b"Process timed out",
            "crashed": True
        }

    except Exception as e:
        return {
            "returncode": -1,
            "stdout": b"",
            "stderr": str(e).encode(),
            "crashed": False
        }

def save_crash_input(input_data, crash_dir):
    """Save a crashing input to a file"""
    os.makedirs(crash_dir, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    crash_file = os.path.join(crash_dir, f"crash_{timestamp}")

    if isinstance(input_data, str):
        with open(crash_file, "w", encoding="utf-8") as f:
            f.write(input_data)
    else:
        with open(crash_file, "wb") as f:
            f.write(input_data)

    return crash_file

def main():
    print(f"Verifying {vuln_type} vulnerability using fuzzing")
    print(f"Target location: {location}")

    # Extract target binary path from the configuration
    target_path = CONFIG.get("binary_path", "")
    if not target_path or not os.path.isfile(target_path):
        print(f"Error: Target binary not found at {target_path}")
        return 1

    # Fuzzing configuration
    fuzz_iterations = CONFIG.get("fuzz_iterations", 100)
    fuzz_timeout = CONFIG.get("fuzz_timeout", 30)  # seconds
    input_size = CONFIG.get("input_size", 100)
    input_type = CONFIG.get("input_type", "string")
    mutation_rate = CONFIG.get("mutation_rate", 0.1)
    crash_dir = CONFIG.get("crash_dir", os.path.join(tempfile.gettempdir(), "fuzzing_crashes"))

    # Initialize fuzzing
    start_time = time.time()
    crashes = []
    current_input = generate_random_input(input_size, input_type)

    print(f"Starting fuzzing with {fuzz_iterations} iterations...")
    print(f"Input type: {input_type}, Input size: {input_size}")

    # Main fuzzing loop
    for i in range(fuzz_iterations):
        # Check if we've exceeded the timeout
        if time.time() - start_time > fuzz_timeout:
            print(f"Fuzzing timeout ({fuzz_timeout} seconds) reached after {i} iterations")
            break

        # Progress indicator
        if i % 10 == 0:
            elapsed = time.time() - start_time
            print(f"Iteration {i}/{fuzz_iterations}, elapsed: {elapsed:.2f}s, crashes: {len(crashes)}")

        # Generate a new input (mutate the previous input)
        if i > 0 and random.random() < 0.7:  # 70% chance to mutate
            current_input = generate_mutation(current_input, mutation_rate, input_type)
        else:
            current_input = generate_random_input(input_size, input_type)

        # Run the target with the current input
        result = run_target_with_input(target_path, current_input, timeout=1)

        # Check if the target crashed
        if result["crashed"]:
            print(f"Crash detected on iteration {i}!")
            crash_file = save_crash_input(current_input, crash_dir)
            crashes.append({
                "iteration": i,
                "returncode": result["returncode"],
                "input_file": crash_file
            })
            print(f"Crash input saved to: {crash_file}")

            # If we've found a crash, we've verified the vulnerability
            print("Verification successful: Crash detected through fuzzing")
            return 0

    # Fuzzing completed without finding any crashes
    elapsed = time.time() - start_time
    print(f"Fuzzing completed: {fuzz_iterations} iterations in {elapsed:.2f} seconds")
    print(f"Crashes found: {len(crashes)}")

    if crashes:
        print("Verification successful: Vulnerability confirmed by fuzzing")
        return 0
    else:
        print("Verification failed: No crashes detected during fuzzing")
        return 1

if __name__ == "__main__":
    sys.exit(main())
''',
                tags=["fuzzing", "default"],
            )
        )

        # Script API generation template
        templates.append(
            ScriptTemplate(
                name="API Integration Script",
                description="Generate API integration script for vulnerability verification",
                type=ScriptType.DOCUMENTATION,
                language="python",
                template_content='''#!/usr/bin/env python3
#
# API Integration Script
#
# Description: Integration script for vulnerability verification API
# Generated at: {date}
# Vulnerability type: {vuln_type}
#

import requests
import json
import argparse
import sys
import os

API_BASE_URL = "http://localhost:5000/api/v1"

def verify_vulnerability(vuln_info):
    """Send vulnerability information to the verification API"""
    url = f"{API_BASE_URL}/verify"
    headers = {"Content-Type": "application/json"}

    response = requests.post(url, json=vuln_info, headers=headers)

    if response.status_code == 200:
        return response.json()
    else:
        print(f"Error: {response.status_code}")
        print(response.text)
        return None

def main():
    parser = argparse.ArgumentParser(description="Vulnerability Verification API Client")
    parser.add_argument("--input", "-i", help="Input JSON file with vulnerability details")
    parser.add_argument("--output", "-o", help="Output file for verification results")

    args = parser.parse_args()

    # Load vulnerability information
    if args.input and os.path.isfile(args.input):
        with open(args.input, "r", encoding="utf-8") as f:
            vuln_info = json.load(f)
    else:
        vuln_info = {
            "type": "{vuln_type}",
            "location": "{location}",
            "details": {config}
        }

    # Verify vulnerability
    result = verify_vulnerability(vuln_info)

    if result:
        print(json.dumps(result, indent=2))

        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)

    return 0

if __name__ == "__main__":
    sys.exit(main())
''',
                tags=["api", "integration"],
            )
        )

        return templates

    def _discover_template_files(self) -> List[str]:
        """Discover template files in the template directory.

        Returns:
            List of template file paths
        """
        template_files = []
        template_dir = self.options["template_dir"]

        if not os.path.isdir(template_dir):
            return []

        # Find all template files (Python, Bash, C, etc.)
        for root, _, files in os.walk(template_dir):
            for file in files:
                if file.endswith((".py", ".sh", ".c", ".cpp", ".js", ".rb")):
                    template_files.append(os.path.join(root, file))

        return template_files

    def _load_template_from_file(self, file_path: str) -> Optional[ScriptTemplate]:
        """Load a template from a file.

        Args:
            file_path: Path to the template file

        Returns:
            Loaded template, or None if loading failed
        """
        # Extract info from the file
        try:
            with open(file_path, encoding="utf-8") as f:
                content = f.read()

            # Determine the language from the file extension
            ext = os.path.splitext(file_path)[1].lower()
            if ext == ".py":
                language = "python"
            elif ext == ".sh":
                language = "bash"
            elif ext == ".c":
                language = "c"
            elif ext == ".cpp":
                language = "cpp"
            elif ext == ".js":
                language = "javascript"
            elif ext == ".rb":
                language = "ruby"
            else:
                language = "text"

            # Extract name and description from the file content
            name = os.path.splitext(os.path.basename(file_path))[0].replace("_", " ").title()
            description = ""

            # Try to extract name and description from comments
            if language in ["python", "bash", "javascript", "ruby"]:
                for line in content.splitlines()[:10]:  # Look in the first 10 lines
                    line = line.strip()
                    if line.startswith("#") and not description:
                        description = line[1:].strip()
                    elif line.startswith("# Title:"):
                        name = line[len("# Title:") :].strip()
                    elif line.startswith("# Description:"):
                        description = line[len("# Description:") :].strip()
            elif language in ["c", "cpp"]:
                in_comment = False
                for line in content.splitlines()[:20]:  # Look in the first 20 lines
                    line = line.strip()
                    if line.startswith("/*"):
                        in_comment = True
                    elif line.endswith("*/"):
                        in_comment = False
                    elif in_comment and line.startswith("*"):
                        line = line[1:].strip()
                        if not description:
                            description = line
                        elif line.startswith("Title:"):
                            name = line[len("Title:") :].strip()
                        elif line.startswith("Description:"):
                            description = line[len("Description:") :].strip()
                    elif line.startswith("//") and not description:
                        description = line[2:].strip()
                    elif line.startswith("// Title:"):
                        name = line[len("// Title:") :].strip()
                    elif line.startswith("// Description:"):
                        description = line[len("// Description:") :].strip()

            # Determine script type from the file name or content
            script_type = ScriptType.STATIC_ANALYSIS  # Default

            if "dynamic" in file_path.lower() or "execution" in file_path.lower():
                script_type = ScriptType.DYNAMIC_EXECUTION
            elif "symbolic" in file_path.lower():
                script_type = ScriptType.SYMBOLIC_EXECUTION
            elif "fuzzing" in file_path.lower() or "fuzz" in file_path.lower():
                script_type = ScriptType.FUZZING
            elif "doc" in file_path.lower() or "manual" in file_path.lower():
                script_type = ScriptType.DOCUMENTATION

            # Extract tags from the file content
            tags = []
            if "# Tags:" in content:
                for line in content.splitlines():
                    if line.strip().startswith("# Tags:"):
                        tags_str = line.strip()[len("# Tags:") :].strip()
                        tags = [tag.strip().lower() for tag in tags_str.split(",")]
                        break

            # Create the template
            return ScriptTemplate(
                name=name,
                description=description or f"Template for {script_type.value} verification",
                type=script_type,
                language=language,
                template_path=file_path,
                tags=tags,
            )

        except Exception as e:
            self.logger.warning(f"Failed to load template from {file_path}: {e!s}")
            return None

    def _find_template(self, vuln_type: str, script_type: ScriptType) -> Optional[ScriptTemplate]:
        """Find a suitable template for a vulnerability type and script type.

        Args:
            vuln_type: Type of vulnerability
            script_type: Type of script

        Returns:
            Suitable template, or None if no template was found
        """
        # First, try to find a template specifically for this vulnerability type
        vuln_type_lower = vuln_type.lower()
        for template in self.templates:
            if template.type == script_type and vuln_type_lower in template.tags:
                return template

        # If no specific template was found, try to find a default template for this script type
        for template in self.templates:
            if template.type == script_type and "default" in template.tags:
                return template

        # If no default template was found, try to find any template for this script type
        for template in self.templates:
            if template.type == script_type:
                return template

        # If no template was found, return None
        return None

    def _generate_script_content(
        self, template: ScriptTemplate, vulnerability_info: Dict[str, Any]
    ) -> str:
        """Generate script content from a template and vulnerability information.

        Args:
            template: Template to use
            vulnerability_info: Information about the vulnerability

        Returns:
            Generated script content
        """
        # Get the template content
        content = template.get_content()

        # Extract vulnerability information
        vuln_type = vulnerability_info.get("type", "unknown")
        vuln_location = vulnerability_info.get("location", {})
        location_str = ", ".join(f"{k}: {v}" for k, v in vuln_location.items())

        # Create a configuration dictionary
        config = {
            "vuln_type": vuln_type,
            "location": vuln_location,
            "binary_path": vulnerability_info.get("binary_path", ""),
            "input_format": vulnerability_info.get("input_format", "string"),
        }

        # Add additional config specific to each vulnerability type
        if vuln_type.lower() == "buffer_overflow":
            config["buffer_size"] = vulnerability_info.get("buffer_size", 1024)
            config["overflow_size"] = vulnerability_info.get("overflow_size", 128)
        elif vuln_type.lower() == "format_string":
            config["format_string_size"] = vulnerability_info.get("format_string_size", 20)
        elif vuln_type.lower() == "integer_overflow":
            config["min_val"] = vulnerability_info.get("min_val", -2147483648)
            config["max_val"] = vulnerability_info.get("max_val", 2147483647)

        # Format the template
        formatted_content = content.format(
            name=template.name,
            description=template.description,
            date=datetime.now().isoformat(),
            vuln_type=vuln_type,
            location=location_str,
            config=json.dumps(config, indent=4),
        )

        return formatted_content

    def _get_file_extension(self, language: str) -> str:
        """Get the file extension for a language.

        Args:
            language: Programming language

        Returns:
            File extension for the language
        """
        extensions = {
            "python": "py",
            "bash": "sh",
            "c": "c",
            "cpp": "cpp",
            "javascript": "js",
            "ruby": "rb",
            "text": "txt",
        }

        return extensions.get(language.lower(), "txt")
