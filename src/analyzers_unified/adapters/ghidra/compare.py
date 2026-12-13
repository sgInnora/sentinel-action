"""Binary comparison utilities for Ghidra adapter."""

import json
import logging
import os
import tempfile
from typing import Any, Dict, List, Optional, Tuple

from .utils import create_ghidra_headless_script, find_ghidra_install, run_ghidra_headless


logger = logging.getLogger(__name__)


def create_compare_script(source_binary: str, target_binary: str, output_file: str) -> str:
    """Create a script to compare two binaries.

    Args:
        source_binary: Path to first binary
        target_binary: Path to second binary
        output_file: Path to output JSON file

    Returns:
        Script content
    """
    script = f"""# Compare two binaries
# @category: UniRE

import json
import os
from ghidra.app.plugin.core.analysis import FunctionComparisonAnalyzer
from ghidra.program.model.listing import Function
from ghidra.program.util import VersionTrackingFunctionMapper
from ghidra.program.util import FunctionComparator
from ghidra.app.util.headless import HeadlessScript
from ghidra.util.task import TaskMonitor

class BinaryCompareScript(HeadlessScript):
    def run(self):
        output_file = "{output_file}"
        result = {{"matches": [], "source_only": [], "target_only": [], "summary": {{}}}}

        # First check if we have two programs open
        if len(currentProgram.getDomainFile().getParent().getFiles()) < 2:
            print("Error: Need both source and target programs loaded")
            return

        # Find source and target programs
        source_program = None
        target_program = None
        parent_folder = currentProgram.getDomainFile().getParent()

        for program_file in parent_folder.getFiles():
            if program_file.getName() == os.path.basename("{source_binary}"):
                source_program = currentProgram.getProjectData().getProgram(program_file.getPathname())
            elif program_file.getName() == os.path.basename("{target_binary}"):
                target_program = currentProgram.getProjectData().getProgram(program_file.getPathname())

        if not source_program or not target_program:
            print("Error: Could not find source and target programs")
            return

        monitor.setMessage("Starting binary comparison...")

        try:
            # Create the function mapper
            mapper = VersionTrackingFunctionMapper(source_program, target_program)

            # Basic matching setup
            mapper.setThreshold(0.6)  # Match threshold (0.0 - 1.0)
            mapper.setProgressMonitor(monitor)
            mapper.mapFunctions()

            # Get mapping results
            match_set = mapper.getMatchSet()
            source_functions = set(source_program.getFunctionManager().getFunctions(True))
            target_functions = set(target_program.getFunctionManager().getFunctions(True))

            # Get mapped functions
            mapped_source = set()
            mapped_target = set()

            # Process matches
            for match in match_set:
                source_func = match.getSourceFunction()
                target_func = match.getTargetFunction()
                confidence = match.getSimilarityScore()

                mapped_source.add(source_func)
                mapped_target.add(target_func)

                # Get function info
                match_info = {{
                    "source_address": "0x%x" % source_func.getEntryPoint().getOffset(),
                    "source_name": source_func.getName(),
                    "target_address": "0x%x" % target_func.getEntryPoint().getOffset(),
                    "target_name": target_func.getName(),
                    "confidence": confidence,
                    "size_diff": target_func.getBody().getNumAddresses() - source_func.getBody().getNumAddresses()
                }}

                # Compare in more detail
                try:
                    comparator = FunctionComparator(source_func, target_func)
                    comparator.compare()

                    # Get detailed comparison results
                    match_info["similarity"] = comparator.getSimilarity()
                    match_info["identical"] = comparator.isIdentical()
                    match_info["changes"] = comparator.getNumChanges()
                except Exception as e:
                    print(f"Error comparing {{source_func.getName()}}: {{e}}")

                result["matches"].append(match_info)

            # Get functions only in source
            for func in source_functions:
                if func not in mapped_source:
                    result["source_only"].append({{
                        "address": "0x%x" % func.getEntryPoint().getOffset(),
                        "name": func.getName(),
                        "size": func.getBody().getNumAddresses()
                    }})

            # Get functions only in target
            for func in target_functions:
                if func not in mapped_target:
                    result["target_only"].append({{
                        "address": "0x%x" % func.getEntryPoint().getOffset(),
                        "name": func.getName(),
                        "size": func.getBody().getNumAddresses()
                    }})

            # Generate summary
            result["summary"] = {{
                "source_functions_count": len(source_functions),
                "target_functions_count": len(target_functions),
                "matched_functions_count": len(result["matches"]),
                "source_only_count": len(result["source_only"]),
                "target_only_count": len(result["target_only"]),
                "match_percentage": (len(result["matches"]) / len(source_functions)) * 100 if source_functions else 0
            }}

            # Save result
            with open(output_file, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)

            print(f"Comparison completed and saved to {{output_file}}")

        except Exception as e:
            print(f"Error during comparison: {{e}}")
"""
    return script


def compare_binaries(
    ghidra_path: str,
    source_binary: str,
    target_binary: str,
    project_dir: Optional[str] = None,
    project_name: str = "compare_project",
) -> Dict[str, Any]:
    """Compare two binaries using Ghidra.

    Args:
        ghidra_path: Path to Ghidra installation
        source_binary: Path to first binary
        target_binary: Path to second binary
        project_dir: Directory for Ghidra project (optional)
        project_name: Name of Ghidra project

    Returns:
        Comparison results
    """
    # Create temporary directory for project if not provided
    if project_dir is None:
        project_dir = tempfile.mkdtemp(prefix="ghidra_compare_")

    # Create temporary directory for output
    output_dir = tempfile.mkdtemp(prefix="ghidra_compare_output_")
    output_file = os.path.join(output_dir, "compare_results.json")

    # Create script for comparison
    script_content = create_compare_script(source_binary, target_binary, output_file)
    script_path, script_dir = create_ghidra_headless_script(script_content)

    try:
        # First, import source binary
        source_import_result = run_ghidra_headless(
            ghidra_path=ghidra_path,
            project_dir=project_dir,
            project_name=project_name,
            input_file=source_binary,
            script_path=None,
            analyze=True,
            import_file=True,
            timeout=600,  # 10 minutes timeout
        )

        if source_import_result[0] != 0:
            logger.error(f"Failed to import source binary: {source_import_result[2]}")
            raise RuntimeError(f"Failed to import source binary: {source_import_result[2]}")

        # Then, import target binary
        target_import_result = run_ghidra_headless(
            ghidra_path=ghidra_path,
            project_dir=project_dir,
            project_name=project_name,
            input_file=target_binary,
            script_path=None,
            analyze=True,
            import_file=True,
            timeout=600,  # 10 minutes timeout
        )

        if target_import_result[0] != 0:
            logger.error(f"Failed to import target binary: {target_import_result[2]}")
            raise RuntimeError(f"Failed to import target binary: {target_import_result[2]}")

        # Run comparison script
        compare_result = run_ghidra_headless(
            ghidra_path=ghidra_path,
            project_dir=project_dir,
            project_name=project_name,
            input_file=source_binary,  # Use source as reference
            script_path=script_path,
            analyze=False,
            import_file=False,
            timeout=1200,  # 20 minutes timeout for comparison
        )

        if compare_result[0] != 0:
            logger.error(f"Failed to run comparison: {compare_result[2]}")
            raise RuntimeError(f"Failed to run comparison: {compare_result[2]}")

        # Check if output file exists
        if not os.path.isfile(output_file):
            logger.error(f"Output file not found: {output_file}")
            raise RuntimeError("Comparison failed: no output file")

        # Load comparison results
        with open(output_file, encoding="utf-8") as f:
            comparison_results = json.load(f)

        return comparison_results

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


def create_patch_generation_script(source_binary: str, target_binary: str, output_dir: str) -> str:
    """Create a script to generate patches between two versions of a binary.

    Args:
        source_binary: Path to original binary
        target_binary: Path to new binary
        output_dir: Directory to save patches

    Returns:
        Script content
    """
    script = f"""# Generate patches between binary versions
# @category: UniRE

import json
import os
from ghidra.program.model.listing import Function
from ghidra.program.util import VersionTrackingFunctionMapper
from ghidra.program.util import FunctionComparator
from ghidra.app.decompiler import DecompInterface
from ghidra.app.util.headless import HeadlessScript
from ghidra.util.task import TaskMonitor

class PatchGenerationScript(HeadlessScript):
    def run(self):
        output_dir = "{output_dir}"
        summary_file = os.path.join(output_dir, "patch_summary.json")

        # Make sure output directory exists
        os.makedirs(output_dir, exist_ok=True)

        # First check if we have two programs open
        if len(currentProgram.getDomainFile().getParent().getFiles()) < 2:
            print("Error: Need both source and target programs loaded")
            return

        # Find source and target programs
        source_program = None
        target_program = None
        parent_folder = currentProgram.getDomainFile().getParent()

        for program_file in parent_folder.getFiles():
            if program_file.getName() == os.path.basename("{source_binary}"):
                source_program = currentProgram.getProjectData().getProgram(program_file.getPathname())
            elif program_file.getName() == os.path.basename("{target_binary}"):
                target_program = currentProgram.getProjectData().getProgram(program_file.getPathname())

        if not source_program or not target_program:
            print("Error: Could not find source and target programs")
            return

        # Initialize decompilers
        source_decompiler = DecompInterface()
        source_decompiler.openProgram(source_program)
        target_decompiler = DecompInterface()
        target_decompiler.openProgram(target_program)

        monitor.setMessage("Starting patch generation...")

        try:
            # Create the function mapper
            mapper = VersionTrackingFunctionMapper(source_program, target_program)

            # Basic matching setup
            mapper.setThreshold(0.4)  # Lower threshold to catch more potential patches
            mapper.setProgressMonitor(monitor)
            mapper.mapFunctions()

            # Get mapping results
            match_set = mapper.getMatchSet()

            # Process matches to find patched functions
            patches = []
            patch_count = 0

            for match in match_set:
                source_func = match.getSourceFunction()
                target_func = match.getTargetFunction()

                # Skip identical or very similar functions
                comparator = FunctionComparator(source_func, target_func)
                comparator.compare()

                # Only consider functions that have changes but are still related
                if comparator.isIdentical() or comparator.getSimilarity() < 0.4:
                    continue

                # Generate patches for functions with modifications
                if 0.4 <= comparator.getSimilarity() < 0.95 and comparator.getNumChanges() > 0:
                    patch_count += 1

                    # Get decompiled code for both versions
                    source_result = source_decompiler.decompileFunction(source_func, 60, monitor)
                    target_result = target_decompiler.decompileFunction(target_func, 60, monitor)

                    source_c = source_result.getDecompiledFunction().getC() if source_result.decompileCompleted() else "// Decompilation failed"
                    target_c = target_result.getDecompiledFunction().getC() if target_result.decompileCompleted() else "// Decompilation failed"

                    # Create patch file
                    patch_name = f"patch_{source_func.getName()}_{patch_count:03d}"
                    patch_info = {{
                        "function_name": source_func.getName(),
                        "source_address": "0x%x" % source_func.getEntryPoint().getOffset(),
                        "target_address": "0x%x" % target_func.getEntryPoint().getOffset(),
                        "similarity": comparator.getSimilarity(),
                        "changes": comparator.getNumChanges(),
                        "source_file": f"{{patch_name}}_source.c",
                        "target_file": f"{{patch_name}}_target.c"
                    }}

                    # Write source and target C code
                    with open(os.path.join(output_dir, patch_info["source_file"]), "w") as f:
                        f.write(f"// Source function: {{source_func.getName()}}\\n")
                        f.write(f"// Address: 0x{{source_func.getEntryPoint().getOffset():x}}\\n\\n")
                        f.write(source_c)

                    with open(os.path.join(output_dir, patch_info["target_file"]), "w") as f:
                        f.write(f"// Target function: {{target_func.getName()}}\\n")
                        f.write(f"// Address: 0x{{target_func.getEntryPoint().getOffset():x}}\\n\\n")
                        f.write(target_c)

                    patches.append(patch_info)

            # Write summary
            summary = {{
                "source_binary": "{source_binary}",
                "target_binary": "{target_binary}",
                "total_matches": len(match_set),
                "patch_count": len(patches),
                "patches": patches
            }}

            with open(summary_file, "w", encoding="utf-8") as f:
                json.dump(summary, f, indent=2)

            print(f"Generated {{len(patches)}} patches in {{output_dir}}")

        except Exception as e:
            print(f"Error during patch generation: {{e}}")
"""
    return script


def generate_patches(
    ghidra_path: str,
    source_binary: str,
    target_binary: str,
    output_dir: str,
    project_dir: Optional[str] = None,
    project_name: str = "patch_project",
) -> Dict[str, Any]:
    """Generate patches between two versions of a binary.

    Args:
        ghidra_path: Path to Ghidra installation
        source_binary: Path to original binary
        target_binary: Path to new binary
        output_dir: Directory to save patches
        project_dir: Directory for Ghidra project (optional)
        project_name: Name of Ghidra project

    Returns:
        Summary of generated patches
    """
    # Create temporary directory for project if not provided
    if project_dir is None:
        project_dir = tempfile.mkdtemp(prefix="ghidra_patch_")

    # Make sure output directory exists
    os.makedirs(output_dir, exist_ok=True)

    # Create script for patch generation
    script_content = create_patch_generation_script(source_binary, target_binary, output_dir)
    script_path, script_dir = create_ghidra_headless_script(script_content)

    try:
        # First, import source binary
        source_import_result = run_ghidra_headless(
            ghidra_path=ghidra_path,
            project_dir=project_dir,
            project_name=project_name,
            input_file=source_binary,
            script_path=None,
            analyze=True,
            import_file=True,
            timeout=600,  # 10 minutes timeout
        )

        if source_import_result[0] != 0:
            logger.error(f"Failed to import source binary: {source_import_result[2]}")
            raise RuntimeError(f"Failed to import source binary: {source_import_result[2]}")

        # Then, import target binary
        target_import_result = run_ghidra_headless(
            ghidra_path=ghidra_path,
            project_dir=project_dir,
            project_name=project_name,
            input_file=target_binary,
            script_path=None,
            analyze=True,
            import_file=True,
            timeout=600,  # 10 minutes timeout
        )

        if target_import_result[0] != 0:
            logger.error(f"Failed to import target binary: {target_import_result[2]}")
            raise RuntimeError(f"Failed to import target binary: {target_import_result[2]}")

        # Run patch generation script
        patch_result = run_ghidra_headless(
            ghidra_path=ghidra_path,
            project_dir=project_dir,
            project_name=project_name,
            input_file=source_binary,  # Use source as reference
            script_path=script_path,
            analyze=False,
            import_file=False,
            timeout=1200,  # 20 minutes timeout for patch generation
        )

        if patch_result[0] != 0:
            logger.error(f"Failed to generate patches: {patch_result[2]}")
            raise RuntimeError(f"Failed to generate patches: {patch_result[2]}")

        # Check if summary file exists
        summary_file = os.path.join(output_dir, "patch_summary.json")
        if not os.path.isfile(summary_file):
            logger.error(f"Summary file not found: {summary_file}")
            raise RuntimeError("Patch generation failed: no summary file")

        # Load patch summary
        with open(summary_file, encoding="utf-8") as f:
            patch_summary = json.load(f)

        return patch_summary

    finally:
        # Clean up temporary files
        try:
            if os.path.exists(script_path):
                os.unlink(script_path)
            if os.path.exists(script_dir):
                os.rmdir(script_dir)
        except Exception as e:
            logger.warning(f"Error cleaning up temporary files: {e}")
