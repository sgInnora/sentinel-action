import asyncio
import logging
import os
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from src.utils.resource_manager import ResourceManager


logger = logging.getLogger(__name__)


@dataclass
class GhidraAnalysisOptions:
    """Options for Ghidra analysis."""

    analyze_all: bool = True
    create_function_graph: bool = True
    extract_strings: bool = True
    decompile_functions: bool = True
    analyze_data_types: bool = True
    identify_functions: bool = True


class GhidraAdapter:
    """
    Adapter for Ghidra decompiler and analysis engine.
    Provides APIs for static analysis and decompilation using Ghidra's headless analyzer.
    """

    def __init__(
        self,
        ghidra_path: str = None,
        project_location: str = None,
        resource_manager: ResourceManager = None,
        headless_script_path: str = None,
    ):
        """
        Initialize the Ghidra adapter.

        Args:
            ghidra_path: Path to Ghidra installation directory
            project_location: Path to store Ghidra projects
            resource_manager: Resource manager for handling resources
            headless_script_path: Path to Ghidra headless analysis script
        """
        self.ghidra_path = ghidra_path or os.environ.get("GHIDRA_PATH")
        if not self.ghidra_path:
            raise ValueError(
                "Ghidra path not provided and GHIDRA_PATH environment variable not set"
            )

        self.headless_path = os.path.join(self.ghidra_path, "support", "analyzeHeadless")
        if not os.path.exists(self.headless_path):
            raise ValueError(f"Ghidra headless analyzer not found at {self.headless_path}")

        self.project_location = project_location or os.path.join(
            tempfile.gettempdir(), "ghidra_projects"
        )
        os.makedirs(self.project_location, exist_ok=True)

        self.resource_manager = resource_manager
        self.headless_script_path = headless_script_path

        logger.info(f"Initialized Ghidra adapter with Ghidra at {self.ghidra_path}")

    async def create_project(self, project_name: str) -> str:
        """
        Create a new Ghidra project.

        Args:
            project_name: Name of the project to create

        Returns:
            Path to the created project
        """
        project_path = os.path.join(self.project_location, project_name)
        os.makedirs(project_path, exist_ok=True)

        logger.info(f"Created Ghidra project at {project_path}")
        return project_path

    async def analyze_binary(
        self,
        binary_path: str,
        project_name: Optional[str] = None,
        options: Optional[GhidraAnalysisOptions] = None,
    ) -> Dict[str, Any]:
        """
        Analyze a binary file using Ghidra headless analyzer.

        Args:
            binary_path: Path to the binary file to analyze
            project_name: Name of the project (defaults to binary filename)
            options: Analysis options

        Returns:
            Dictionary containing analysis results
        """
        if not os.path.exists(binary_path):
            raise FileNotFoundError(f"Binary file not found: {binary_path}")

        if not project_name:
            project_name = os.path.basename(binary_path).split(".")[0]

        options = options or GhidraAnalysisOptions()

        # Acquire resource lock if resource manager is available
        if self.resource_manager:
            resource_id = f"ghidra_analysis:{binary_path}"
            await self.resource_manager.acquire_resource(resource_id)

        try:
            project_path = await self.create_project(project_name)

            # Prepare Ghidra headless analyzer command
            cmd = [
                self.headless_path,
                project_path,
                project_name,
                "-import",
                binary_path,
                "-analysisTimeoutPerFile",
                "3600",  # 1 hour timeout
                "-processor",
                "x86",  # Default processor, will be autodetected
                "-noanalysis",  # We'll run analysis after import
            ]

            if options.analyze_all:
                cmd.append("-analyze")

            if self.headless_script_path:
                cmd.extend(["-postScript", self.headless_script_path])

            # Execute Ghidra headless analyzer
            logger.info(f"Running Ghidra headless analyzer: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()
            stdout_str = stdout.decode()
            stderr_str = stderr.decode()

            if process.returncode != 0:
                logger.error(f"Ghidra analysis failed: {stderr_str}")
                raise RuntimeError(
                    f"Ghidra analysis failed with code {process.returncode}: {stderr_str}"
                )

            logger.info(f"Ghidra analysis completed successfully for {binary_path}")

            # Process and return analysis results
            results = await self._process_analysis_results(
                project_path, project_name, binary_path, options
            )
            return results

        finally:
            # Release resource lock
            if self.resource_manager:
                resource_id = f"ghidra_analysis:{binary_path}"
                await self.resource_manager.release_resource(resource_id)

    async def _process_analysis_results(
        self, project_path: str, project_name: str, binary_path: str, options: GhidraAnalysisOptions
    ) -> Dict[str, Any]:
        """
        Process Ghidra analysis results.

        Args:
            project_path: Path to the Ghidra project
            project_name: Name of the Ghidra project
            binary_path: Path to the analyzed binary
            options: Analysis options

        Returns:
            Dictionary containing processed analysis results
        """
        # This would typically invoke additional Ghidra scripts to extract information
        # For now, we'll return a placeholder with basic information

        results = {
            "binary": binary_path,
            "project": project_path,
            "timestamp": os.path.getmtime(binary_path),
            "analysis": {
                "functions": await self._extract_functions(project_path, project_name),
                "strings": (
                    await self._extract_strings(project_path, project_name)
                    if options.extract_strings
                    else []
                ),
                "data_types": (
                    await self._extract_data_types(project_path, project_name)
                    if options.analyze_data_types
                    else []
                ),
                "call_graph": (
                    await self._extract_call_graph(project_path, project_name)
                    if options.create_function_graph
                    else {}
                ),
            },
        }

        return results

    async def _extract_functions(
        self, project_path: str, project_name: str
    ) -> List[Dict[str, Any]]:
        """Extract function information from Ghidra project."""
        # This would invoke a Ghidra script to extract function information
        # For now, return a placeholder
        return []

    async def _extract_strings(self, project_path: str, project_name: str) -> List[str]:
        """Extract strings from Ghidra project."""
        # This would invoke a Ghidra script to extract strings
        # For now, return a placeholder
        return []

    async def _extract_data_types(
        self, project_path: str, project_name: str
    ) -> List[Dict[str, Any]]:
        """Extract data type information from Ghidra project."""
        # This would invoke a Ghidra script to extract data type information
        # For now, return a placeholder
        return []

    async def _extract_call_graph(
        self, project_path: str, project_name: str
    ) -> Dict[str, List[str]]:
        """Extract function call graph from Ghidra project."""
        # This would invoke a Ghidra script to extract call graph
        # For now, return a placeholder
        return {}

    async def decompile_function(self, project_name: str, function_name: str) -> str:
        """
        Decompile a specific function in the binary.

        Args:
            project_name: Name of the Ghidra project
            function_name: Name of the function to decompile

        Returns:
            Decompiled C code for the function
        """
        # This would invoke a Ghidra script to decompile a function
        # For now, return a placeholder
        return f"// Decompiled code for function {function_name}\n"

    async def get_function_signature(self, project_name: str, function_name: str) -> Dict[str, Any]:
        """
        Get signature information for a function.

        Args:
            project_name: Name of the Ghidra project
            function_name: Name of the function

        Returns:
            Dictionary containing function signature information
        """
        # This would invoke a Ghidra script to extract function signature
        # For now, return a placeholder
        return {
            "name": function_name,
            "return_type": "int",
            "parameters": [],
            "calling_convention": "cdecl",
        }

    async def search_references(self, project_name: str, search_term: str) -> List[Dict[str, Any]]:
        """
        Search for references to a term in the binary.

        Args:
            project_name: Name of the Ghidra project
            search_term: Term to search for

        Returns:
            List of reference information
        """
        # This would invoke a Ghidra script to search for references
        # For now, return a placeholder
        return []

    async def export_analysis(
        self, project_name: str, output_format: str = "json", output_path: Optional[str] = None
    ) -> str:
        """
        Export analysis results to a file.

        Args:
            project_name: Name of the Ghidra project
            output_format: Format for export (json, xml, html)
            output_path: Path to save the exported file

        Returns:
            Path to the exported file
        """
        if output_path is None:
            output_path = os.path.join(
                self.project_location, f"{project_name}_analysis.{output_format}"
            )

        # This would invoke a Ghidra script to export analysis results
        # For now, just create a placeholder file
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(f'{{"project": "{project_name}", "format": "{output_format}"}}')

        return output_path

    async def close_project(self, project_name: str) -> bool:
        """
        Close a Ghidra project.

        Args:
            project_name: Name of the project to close

        Returns:
            True if successful, False otherwise
        """
        # Placeholder for project closing logic
        logger.info(f"Closed Ghidra project {project_name}")
        return True
