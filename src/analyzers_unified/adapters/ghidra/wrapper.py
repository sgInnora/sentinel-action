"""Wrapper for Ghidra functionality."""

import json
import logging
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .compare import compare_binaries, generate_patches
from .scripting import ScriptTemplates, get_template_names, run_ghidra_script
from .utils import (
    create_analysis_script,
    create_extractor_script,
    create_ghidra_headless_script,
    find_ghidra_install,
    run_ghidra_headless,
)


logger = logging.getLogger(__name__)


class GhidraWrapper:
    """Wrapper for Ghidra functionality."""

    def __init__(self, ghidra_path: Optional[str] = None) -> None:
        """Initialize Ghidra wrapper.

        Args:
            ghidra_path: Path to Ghidra installation directory (optional)
        """
        # Find Ghidra installation if not provided
        if ghidra_path is None:
            ghidra_path = find_ghidra_install()
            if ghidra_path is None:
                raise ValueError(
                    "Ghidra installation not found. Please provide path to Ghidra installation."
                )

        self.ghidra_path = ghidra_path
        self.project_dir = tempfile.mkdtemp(prefix="ghidra_projects_")
        self.project_name = "unire_project"
        self.loaded_binary = None

        # Ensure Ghidra is installed
        self._validate_ghidra_install()

    def _validate_ghidra_install(self) -> None:
        """Validate Ghidra installation."""
        # Check if headless analyzer exists
        if os.name == "nt":
            headless_analyzer = os.path.join(self.ghidra_path, "support", "analyzeHeadless.bat")
        else:
            headless_analyzer = os.path.join(self.ghidra_path, "support", "analyzeHeadless")

        if not os.path.isfile(headless_analyzer):
            raise ValueError(f"Ghidra headless analyzer not found at {headless_analyzer}")

    def load_binary(self, binary_path: str, analyze: bool = True) -> Dict[str, Any]:
        """Load a binary file.

        Args:
            binary_path: Path to binary file
            analyze: Whether to analyze the binary

        Returns:
            Binary information
        """
        # Validate binary path
        if not os.path.isfile(binary_path):
            raise ValueError(f"Binary file not found: {binary_path}")

        # DEBUG: Use fixed output directory
        output_dir = os.path.expanduser("~/ghidra_debug_output")
        os.makedirs(output_dir, exist_ok=True)
        logger.info(f"Using fixed output directory: {output_dir}")

        # Create temporary script to extract binary info
        output_file = os.path.join(output_dir, "binary_info.json")
        script_content = create_extractor_script(output_file)
        script_path, script_dir = create_ghidra_headless_script(script_content)

        # Run Ghidra headless to load and analyze binary
        ret_code, stdout, stderr = run_ghidra_headless(
            ghidra_path=self.ghidra_path,
            project_dir=self.project_dir,
            project_name=self.project_name,
            input_file=binary_path,
            script_path=script_path,
            analyze=analyze,
            import_file=True,
            timeout=300,  # 5 minutes timeout
        )

        # Check if Ghidra headless ran successfully
        if ret_code != 0:
            logger.error(f"Ghidra headless failed with return code {ret_code}")
            logger.error(f"Stdout: {stdout}")
            logger.error(f"Stderr: {stderr}")
            raise RuntimeError(f"Ghidra headless failed: {stderr}")

        # Check if output file exists
        if not os.path.isfile(output_file):
            logger.error(f"Output file not found: {output_file}")
            # DEBUG: List dir
            if os.path.exists(output_dir):
                logger.error(f"Contents of {output_dir}: {os.listdir(output_dir)}")
            else:
                logger.error(f"Output directory does not exist: {output_dir}")
            raise RuntimeError("Ghidra analysis failed: no output file")

        # Load binary info from output file
        try:
            with open(output_file, encoding="utf-8") as f:
                binary_info = json.load(f)
        except Exception as e:
            logger.error(f"Failed to load binary info: {e}")
            raise RuntimeError(f"Failed to load binary info: {e}")

        # DEBUG: Skip cleanup for now
        # try:
        #     os.unlink(script_path)
        #     os.rmdir(script_dir)
        #     # os.unlink(output_file)
        #     # os.rmdir(output_dir)
        # except:
        #     pass

        # Store binary path
        self.loaded_binary = binary_path

        # Return binary info
        return binary_info

    def get_functions(self, binary_path: Optional[str] = None) -> List[Dict[str, Any]]:
        """Get functions from binary.

        Args:
            binary_path: Path to binary file (optional, use loaded binary if not provided)

        Returns:
            List of functions
        """
        # Use loaded binary if binary_path is not provided
        if binary_path is None:
            if self.loaded_binary is None:
                raise ValueError("No binary loaded")
            binary_path = self.loaded_binary

        # Load binary if not already loaded
        if binary_path != self.loaded_binary:
            binary_info = self.load_binary(binary_path)
            return binary_info["functions"]

        # Create temporary directory for output
        output_dir = tempfile.mkdtemp(prefix="ghidra_output_")

        # Create temporary script to extract binary info
        output_file = os.path.join(output_dir, "functions.json")
        script_content = create_extractor_script(output_file)
        script_path, script_dir = create_ghidra_headless_script(script_content)

        # Run Ghidra headless to extract functions
        ret_code, stdout, stderr = run_ghidra_headless(
            ghidra_path=self.ghidra_path,
            project_dir=self.project_dir,
            project_name=self.project_name,
            input_file=os.path.basename(binary_path),
            script_path=script_path,
            analyze=False,  # No need to analyze again
            import_file=False,  # Binary already imported
            timeout=300,  # 5 minutes timeout
        )

        # Check if Ghidra headless ran successfully
        if ret_code != 0:
            logger.error(f"Ghidra headless failed with return code {ret_code}")
            logger.error(f"Stdout: {stdout}")
            logger.error(f"Stderr: {stderr}")
            raise RuntimeError(f"Ghidra headless failed: {stderr}")

        # Check if output file exists
        if not os.path.isfile(output_file):
            logger.error(f"Output file not found: {output_file}")
            raise RuntimeError("Ghidra analysis failed: no output file")

        # Load functions from output file
        try:
            with open(output_file, encoding="utf-8") as f:
                result = json.load(f)
                functions = result.get("functions", [])
        except Exception as e:
            logger.error(f"Failed to load functions: {e}")
            raise RuntimeError(f"Failed to load functions: {e}")

        # Clean up temporary files
        try:
            os.unlink(script_path)
            os.rmdir(script_dir)
            os.unlink(output_file)
            os.rmdir(output_dir)
        except Exception as _e:
            logger.debug("Non-critical: %s", _e)

        return functions

    def get_basic_blocks(self, function_addr: str) -> List[Dict[str, Any]]:
        """Get basic blocks for a function.

        Args:
            function_addr: Function address

        Returns:
            List of basic blocks
        """
        if self.loaded_binary is None:
            raise ValueError("No binary loaded")

        # Create temporary directory for output
        output_dir = tempfile.mkdtemp(prefix="ghidra_output_")

        # Create temporary script to analyze control flow
        output_file = os.path.join(output_dir, "control_flow.json")
        script_content = create_analysis_script("control_flow", output_file, function_addr)
        script_path, script_dir = create_ghidra_headless_script(script_content)

        # Run Ghidra headless to analyze control flow
        ret_code, stdout, stderr = run_ghidra_headless(
            ghidra_path=self.ghidra_path,
            project_dir=self.project_dir,
            project_name=self.project_name,
            input_file=os.path.basename(self.loaded_binary),
            script_path=script_path,
            analyze=False,  # No need to analyze again
            import_file=False,  # Binary already imported
            timeout=300,  # 5 minutes timeout
        )

        # Check if Ghidra headless ran successfully
        if ret_code != 0:
            logger.error(f"Ghidra headless failed with return code {ret_code}")
            logger.error(f"Stdout: {stdout}")
            logger.error(f"Stderr: {stderr}")
            raise RuntimeError(f"Ghidra headless failed: {stderr}")

        # Check if output file exists
        if not os.path.isfile(output_file):
            logger.error(f"Output file not found: {output_file}")
            raise RuntimeError("Ghidra analysis failed: no output file")

        # Load results from output file
        try:
            with open(output_file, encoding="utf-8") as f:
                result = json.load(f)
                if len(result["functions"]) > 0:
                    basic_blocks = result["functions"][0]["basic_blocks"]
                else:
                    basic_blocks = []
        except Exception as e:
            logger.error(f"Failed to load basic blocks: {e}")
            raise RuntimeError(f"Failed to load basic blocks: {e}")

        # Clean up temporary files
        try:
            os.unlink(script_path)
            os.rmdir(script_dir)
            os.unlink(output_file)
            os.rmdir(output_dir)
        except Exception as _e:
            logger.debug("Non-critical: %s", _e)

        return basic_blocks

    def get_strings(self, binary_path: Optional[str] = None) -> List[Dict[str, Any]]:
        """Get strings from binary.

        Args:
            binary_path: Path to binary file (optional, use loaded binary if not provided)

        Returns:
            List of strings
        """
        # Use loaded binary if binary_path is not provided
        if binary_path is None:
            if self.loaded_binary is None:
                raise ValueError("No binary loaded")
            binary_path = self.loaded_binary

        # Load binary if not already loaded
        if binary_path != self.loaded_binary:
            binary_info = self.load_binary(binary_path)
            return binary_info["strings"]

        # Create temporary directory for output
        output_dir = tempfile.mkdtemp(prefix="ghidra_output_")

        # Create temporary script to extract binary info
        output_file = os.path.join(output_dir, "strings.json")
        script_content = create_extractor_script(output_file)
        script_path, script_dir = create_ghidra_headless_script(script_content)

        # Run Ghidra headless to extract strings
        ret_code, stdout, stderr = run_ghidra_headless(
            ghidra_path=self.ghidra_path,
            project_dir=self.project_dir,
            project_name=self.project_name,
            input_file=os.path.basename(binary_path),
            script_path=script_path,
            analyze=False,  # No need to analyze again
            import_file=False,  # Binary already imported
            timeout=300,  # 5 minutes timeout
        )

        # Check if Ghidra headless ran successfully
        if ret_code != 0:
            logger.error(f"Ghidra headless failed with return code {ret_code}")
            logger.error(f"Stdout: {stdout}")
            logger.error(f"Stderr: {stderr}")
            raise RuntimeError(f"Ghidra headless failed: {stderr}")

        # Check if output file exists
        if not os.path.isfile(output_file):
            logger.error(f"Output file not found: {output_file}")
            raise RuntimeError("Ghidra analysis failed: no output file")

        # Load strings from output file
        try:
            with open(output_file, encoding="utf-8") as f:
                result = json.load(f)
                strings = result.get("strings", [])
        except Exception as e:
            logger.error(f"Failed to load strings: {e}")
            raise RuntimeError(f"Failed to load strings: {e}")

        # Clean up temporary files
        try:
            os.unlink(script_path)
            os.rmdir(script_dir)
            os.unlink(output_file)
            os.rmdir(output_dir)
        except Exception as _e:
            logger.debug("Non-critical: %s", _e)

        return strings

    def get_imports(self, binary_path: Optional[str] = None) -> List[Dict[str, Any]]:
        """Get imports from binary.

        Args:
            binary_path: Path to binary file (optional, use loaded binary if not provided)

        Returns:
            List of imports
        """
        # Use loaded binary if binary_path is not provided
        if binary_path is None:
            if self.loaded_binary is None:
                raise ValueError("No binary loaded")
            binary_path = self.loaded_binary

        # Load binary if not already loaded
        if binary_path != self.loaded_binary:
            binary_info = self.load_binary(binary_path)
            return binary_info["imports"]

        # Create temporary directory for output
        output_dir = tempfile.mkdtemp(prefix="ghidra_output_")

        # Create temporary script to extract binary info
        output_file = os.path.join(output_dir, "imports.json")
        script_content = create_extractor_script(output_file)
        script_path, script_dir = create_ghidra_headless_script(script_content)

        # Run Ghidra headless to extract imports
        ret_code, stdout, stderr = run_ghidra_headless(
            ghidra_path=self.ghidra_path,
            project_dir=self.project_dir,
            project_name=self.project_name,
            input_file=os.path.basename(binary_path),
            script_path=script_path,
            analyze=False,  # No need to analyze again
            import_file=False,  # Binary already imported
            timeout=300,  # 5 minutes timeout
        )

        # Check if Ghidra headless ran successfully
        if ret_code != 0:
            logger.error(f"Ghidra headless failed with return code {ret_code}")
            logger.error(f"Stdout: {stdout}")
            logger.error(f"Stderr: {stderr}")
            raise RuntimeError(f"Ghidra headless failed: {stderr}")

        # Check if output file exists
        if not os.path.isfile(output_file):
            logger.error(f"Output file not found: {output_file}")
            raise RuntimeError("Ghidra analysis failed: no output file")

        # Load imports from output file
        try:
            with open(output_file, encoding="utf-8") as f:
                result = json.load(f)
                imports = result.get("imports", [])
        except Exception as e:
            logger.error(f"Failed to load imports: {e}")
            raise RuntimeError(f"Failed to load imports: {e}")

        # Clean up temporary files
        try:
            os.unlink(script_path)
            os.rmdir(script_dir)
            os.unlink(output_file)
            os.rmdir(output_dir)
        except Exception as _e:
            logger.debug("Non-critical: %s", _e)

        return imports

    def get_exports(self, binary_path: Optional[str] = None) -> List[Dict[str, Any]]:
        """Get exports from binary.

        Args:
            binary_path: Path to binary file (optional, use loaded binary if not provided)

        Returns:
            List of exports
        """
        # Use loaded binary if binary_path is not provided
        if binary_path is None:
            if self.loaded_binary is None:
                raise ValueError("No binary loaded")
            binary_path = self.loaded_binary

        # Load binary if not already loaded
        if binary_path != self.loaded_binary:
            binary_info = self.load_binary(binary_path)
            return binary_info["exports"]

        # Create temporary directory for output
        output_dir = tempfile.mkdtemp(prefix="ghidra_output_")

        # Create temporary script to extract binary info
        output_file = os.path.join(output_dir, "exports.json")
        script_content = create_extractor_script(output_file)
        script_path, script_dir = create_ghidra_headless_script(script_content)

        # Run Ghidra headless to extract exports
        ret_code, stdout, stderr = run_ghidra_headless(
            ghidra_path=self.ghidra_path,
            project_dir=self.project_dir,
            project_name=self.project_name,
            input_file=os.path.basename(binary_path),
            script_path=script_path,
            analyze=False,  # No need to analyze again
            import_file=False,  # Binary already imported
            timeout=300,  # 5 minutes timeout
        )

        # Check if Ghidra headless ran successfully
        if ret_code != 0:
            logger.error(f"Ghidra headless failed with return code {ret_code}")
            logger.error(f"Stdout: {stdout}")
            logger.error(f"Stderr: {stderr}")
            raise RuntimeError(f"Ghidra headless failed: {stderr}")

        # Check if output file exists
        if not os.path.isfile(output_file):
            logger.error(f"Output file not found: {output_file}")
            raise RuntimeError("Ghidra analysis failed: no output file")

        # Load exports from output file
        try:
            with open(output_file, encoding="utf-8") as f:
                result = json.load(f)
                exports = result.get("exports", [])
        except Exception as e:
            logger.error(f"Failed to load exports: {e}")
            raise RuntimeError(f"Failed to load exports: {e}")

        # Clean up temporary files
        try:
            os.unlink(script_path)
            os.rmdir(script_dir)
            os.unlink(output_file)
            os.rmdir(output_dir)
        except Exception as _e:
            logger.debug("Non-critical: %s", _e)

        return exports

    def analyze_control_flow(self, function_addr: Optional[str] = None) -> Dict[str, Any]:
        """Analyze control flow of a function or all functions.

        Args:
            function_addr: Function address or name (optional, all functions if not provided)

        Returns:
            Control flow analysis results
        """
        if self.loaded_binary is None:
            raise ValueError("No binary loaded")

        # Create temporary directory for output
        output_dir = tempfile.mkdtemp(prefix="ghidra_output_")

        # Create temporary script to analyze control flow
        output_file = os.path.join(output_dir, "control_flow.json")
        script_content = create_analysis_script("control_flow", output_file, function_addr)
        script_path, script_dir = create_ghidra_headless_script(script_content)

        # Run Ghidra headless to analyze control flow
        ret_code, stdout, stderr = run_ghidra_headless(
            ghidra_path=self.ghidra_path,
            project_dir=self.project_dir,
            project_name=self.project_name,
            input_file=os.path.basename(self.loaded_binary),
            script_path=script_path,
            analyze=False,  # No need to analyze again
            import_file=False,  # Binary already imported
            timeout=300,  # 5 minutes timeout
        )

        # Check if Ghidra headless ran successfully
        if ret_code != 0:
            logger.error(f"Ghidra headless failed with return code {ret_code}")
            logger.error(f"Stdout: {stdout}")
            logger.error(f"Stderr: {stderr}")
            raise RuntimeError(f"Ghidra headless failed: {stderr}")

        # Check if output file exists
        if not os.path.isfile(output_file):
            logger.error(f"Output file not found: {output_file}")
            raise RuntimeError("Ghidra analysis failed: no output file")

        # Load results from output file
        try:
            with open(output_file, encoding="utf-8") as f:
                result = json.load(f)
        except Exception as e:
            logger.error(f"Failed to load control flow analysis results: {e}")
            raise RuntimeError(f"Failed to load control flow analysis results: {e}")

        # Clean up temporary files
        try:
            os.unlink(script_path)
            os.rmdir(script_dir)
            os.unlink(output_file)
            os.rmdir(output_dir)
        except Exception as _e:
            logger.debug("Non-critical: %s", _e)

        return result

    def analyze_data_flow(self, function_addr: Optional[str] = None) -> Dict[str, Any]:
        """Analyze data flow of a function or all functions.

        Args:
            function_addr: Function address or name (optional, all functions if not provided)

        Returns:
            Data flow analysis results
        """
        if self.loaded_binary is None:
            raise ValueError("No binary loaded")

        # Create temporary directory for output
        output_dir = tempfile.mkdtemp(prefix="ghidra_output_")

        # Create temporary script to analyze data flow
        output_file = os.path.join(output_dir, "data_flow.json")
        script_content = create_analysis_script("data_flow", output_file, function_addr)
        script_path, script_dir = create_ghidra_headless_script(script_content)

        # Run Ghidra headless to analyze data flow
        ret_code, stdout, stderr = run_ghidra_headless(
            ghidra_path=self.ghidra_path,
            project_dir=self.project_dir,
            project_name=self.project_name,
            input_file=os.path.basename(self.loaded_binary),
            script_path=script_path,
            analyze=False,  # No need to analyze again
            import_file=False,  # Binary already imported
            timeout=300,  # 5 minutes timeout
        )

        # Check if Ghidra headless ran successfully
        if ret_code != 0:
            logger.error(f"Ghidra headless failed with return code {ret_code}")
            logger.error(f"Stdout: {stdout}")
            logger.error(f"Stderr: {stderr}")
            raise RuntimeError(f"Ghidra headless failed: {stderr}")

        # Check if output file exists
        if not os.path.isfile(output_file):
            logger.error(f"Output file not found: {output_file}")
            raise RuntimeError("Ghidra analysis failed: no output file")

        # Load results from output file
        try:
            with open(output_file, encoding="utf-8") as f:
                result = json.load(f)
        except Exception as e:
            logger.error(f"Failed to load data flow analysis results: {e}")
            raise RuntimeError(f"Failed to load data flow analysis results: {e}")

        # Clean up temporary files
        try:
            os.unlink(script_path)
            os.rmdir(script_dir)
            os.unlink(output_file)
            os.rmdir(output_dir)
        except Exception as _e:
            logger.debug("Non-critical: %s", _e)

        return result

    def analyze_cross_references(self, target: Optional[str] = None) -> Dict[str, Any]:
        """Analyze cross-references to/from a target.

        Args:
            target: Target address, function name, or string (optional, all references if not provided)

        Returns:
            Cross-reference analysis results
        """
        if self.loaded_binary is None:
            raise ValueError("No binary loaded")

        # Create temporary directory for output
        output_dir = tempfile.mkdtemp(prefix="ghidra_output_")

        # Create temporary script to analyze cross-references
        output_file = os.path.join(output_dir, "xrefs.json")
        script_content = create_analysis_script("cross_references", output_file, target)
        script_path, script_dir = create_ghidra_headless_script(script_content)

        # Run Ghidra headless to analyze cross-references
        ret_code, stdout, stderr = run_ghidra_headless(
            ghidra_path=self.ghidra_path,
            project_dir=self.project_dir,
            project_name=self.project_name,
            input_file=os.path.basename(self.loaded_binary),
            script_path=script_path,
            analyze=False,  # No need to analyze again
            import_file=False,  # Binary already imported
            timeout=300,  # 5 minutes timeout
        )

        # Check if Ghidra headless ran successfully
        if ret_code != 0:
            logger.error(f"Ghidra headless failed with return code {ret_code}")
            logger.error(f"Stdout: {stdout}")
            logger.error(f"Stderr: {stderr}")
            raise RuntimeError(f"Ghidra headless failed: {stderr}")

        # Check if output file exists
        if not os.path.isfile(output_file):
            logger.error(f"Output file not found: {output_file}")
            raise RuntimeError("Ghidra analysis failed: no output file")

        # Load results from output file
        try:
            with open(output_file, encoding="utf-8") as f:
                result = json.load(f)
        except Exception as e:
            logger.error(f"Failed to load cross-reference analysis results: {e}")
            raise RuntimeError(f"Failed to load cross-reference analysis results: {e}")

        # Clean up temporary files
        try:
            os.unlink(script_path)
            os.rmdir(script_dir)
            os.unlink(output_file)
            os.rmdir(output_dir)
        except Exception as _e:
            logger.debug("Non-critical: %s", _e)

        return result

    def decompile(self, function_addr: Optional[str] = None) -> Dict[str, Any]:
        """Decompile a function or all functions.

        Args:
            function_addr: Function address or name (optional, all functions if not provided)

        Returns:
            Decompilation results
        """
        if self.loaded_binary is None:
            raise ValueError("No binary loaded")

        # Create temporary directory for output
        output_dir = tempfile.mkdtemp(prefix="ghidra_output_")

        # Create temporary script to decompile
        output_file = os.path.join(output_dir, "decompile.json")
        script_content = create_analysis_script("decompile", output_file, function_addr)
        script_path, script_dir = create_ghidra_headless_script(script_content)

        # Run Ghidra headless to decompile
        ret_code, stdout, stderr = run_ghidra_headless(
            ghidra_path=self.ghidra_path,
            project_dir=self.project_dir,
            project_name=self.project_name,
            input_file=os.path.basename(self.loaded_binary),
            script_path=script_path,
            analyze=False,  # No need to analyze again
            import_file=False,  # Binary already imported
            timeout=600,  # 10 minutes timeout for decompilation
        )

        # Check if Ghidra headless ran successfully
        if ret_code != 0:
            logger.error(f"Ghidra headless failed with return code {ret_code}")
            logger.error(f"Stdout: {stdout}")
            logger.error(f"Stderr: {stderr}")
            raise RuntimeError(f"Ghidra headless failed: {stderr}")

        # Check if output file exists
        if not os.path.isfile(output_file):
            logger.error(f"Output file not found: {output_file}")
            raise RuntimeError("Ghidra analysis failed: no output file")

        # Load results from output file
        try:
            with open(output_file, encoding="utf-8") as f:
                result = json.load(f)
        except Exception as e:
            logger.error(f"Failed to load decompilation results: {e}")
            raise RuntimeError(f"Failed to load decompilation results: {e}")

        # Clean up temporary files
        try:
            os.unlink(script_path)
            os.rmdir(script_dir)
            os.unlink(output_file)
            os.rmdir(output_dir)
        except Exception as _e:
            logger.debug("Non-critical: %s", _e)

        return result

    def cleanup(self) -> None:
        """Clean up temporary files."""
        if hasattr(self, "project_dir") and os.path.isdir(self.project_dir):
            try:
                # Don't delete the entire directory as it might contain valuable data
                # Just log that it's being left behind
                logger.info(f"Leaving Ghidra project directory at {self.project_dir}")
            except Exception as _e:
                logger.debug("Non-critical: %s", _e)

    def compare_binaries(self, source_binary: str, target_binary: str) -> Dict[str, Any]:
        """Compare two binaries to find differences.

        Args:
            source_binary: Path to first binary
            target_binary: Path to second binary

        Returns:
            Comparison results
        """
        # Validate binary paths
        if not os.path.isfile(source_binary):
            raise ValueError(f"Source binary not found: {source_binary}")

        if not os.path.isfile(target_binary):
            raise ValueError(f"Target binary not found: {target_binary}")

        # Create a dedicated project directory for comparison
        compare_project_dir = tempfile.mkdtemp(prefix="ghidra_compare_")

        try:
            # Run comparison
            results = compare_binaries(
                ghidra_path=self.ghidra_path,
                source_binary=source_binary,
                target_binary=target_binary,
                project_dir=compare_project_dir,
                project_name="compare_project",
            )

            return results
        except Exception as e:
            logger.error(f"Binary comparison failed: {e}")
            raise RuntimeError(f"Binary comparison failed: {e}")

    def generate_patches(
        self, source_binary: str, target_binary: str, output_dir: str
    ) -> Dict[str, Any]:
        """Generate patches between two versions of a binary.

        Args:
            source_binary: Path to original binary
            target_binary: Path to new binary
            output_dir: Directory to save patches

        Returns:
            Summary of generated patches
        """
        # Validate binary paths
        if not os.path.isfile(source_binary):
            raise ValueError(f"Source binary not found: {source_binary}")

        if not os.path.isfile(target_binary):
            raise ValueError(f"Target binary not found: {target_binary}")

        # Make sure output directory exists
        os.makedirs(output_dir, exist_ok=True)

        # Create a dedicated project directory for patch generation
        patch_project_dir = tempfile.mkdtemp(prefix="ghidra_patch_")

        try:
            # Generate patches
            summary = generate_patches(
                ghidra_path=self.ghidra_path,
                source_binary=source_binary,
                target_binary=target_binary,
                output_dir=output_dir,
                project_dir=patch_project_dir,
                project_name="patch_project",
            )

            return summary
        except Exception as e:
            logger.error(f"Patch generation failed: {e}")
            raise RuntimeError(f"Patch generation failed: {e}")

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
        if self.loaded_binary is None:
            raise ValueError("No binary loaded. Load a binary first.")

        return run_ghidra_script(
            ghidra_path=self.ghidra_path,
            binary_path=self.loaded_binary,
            script_code=script_code,
            script_title=script_title,
            imports=imports,
            project_dir=self.project_dir,
            project_name=self.project_name,
        )

    def get_script_template(self, template_name: str, **kwargs: Any) -> str:
        """Get a predefined script template.

        Args:
            template_name: Name of the template to get
            **kwargs: Template parameters

        Returns:
            Script code for the template
        """
        # Check if template exists
        if not hasattr(ScriptTemplates, template_name):
            available_templates = get_template_names()
            raise ValueError(
                f"Template '{template_name}' not found. Available templates: {', '.join(available_templates)}"
            )

        # Get template function
        template_func = getattr(ScriptTemplates, template_name)

        # Call template function with parameters
        return template_func(**kwargs)

    def get_available_templates(self) -> List[str]:
        """Get a list of available script templates.

        Returns:
            List of template names
        """
        return get_template_names()
