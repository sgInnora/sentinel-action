"""
Ghidra Bridge for Innora-Sentinel

Provides integration with Ghidra for:
- Headless analysis
- Function extraction
- Decompilation
- String analysis
"""

import json
import logging
import os
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


@dataclass
class GhidraFunction:
    """Extracted function information"""

    name: str
    address: str
    signature: str
    complexity: int
    call_count: int


@dataclass
class GhidraResult:
    """Ghidra analysis result"""

    functions: List[GhidraFunction]
    strings: List[Dict]
    imports: List[str]
    exports: List[str]
    binary_info: Dict


class GhidraBridge:
    """
    Ghidra Bridge Connector

    Provides integration with Ghidra headless analyzer
    for deep binary analysis.
    """

    def __init__(
        self,
        ghidra_install_path: str = "/Applications/ghidra_10.4_PUBLIC",
        project_dir: str = "/tmp/sentinel_ghidra",
    ):
        self.ghidra_install_path = ghidra_install_path
        self.project_dir = project_dir
        self.support_dir = os.path.join(ghidra_install_path, "support")

        # Ensure project dir exists
        os.makedirs(project_dir, exist_ok=True)

    def _get_headless_path(self) -> str:
        """Get path to analyzeHeadless"""
        return os.path.join(self.support_dir, "analyzeHeadless")

    def analyze_binary(
        self, binary_path: str, analysis_options: Optional[Dict] = None
    ) -> Optional[GhidraResult]:
        """
        Analyze a binary with Ghidra

        Args:
            binary_path: Path to binary file
            analysis_options: Optional analysis configuration

        Returns:
            GhidraResult if successful
        """
        analysis_options = analysis_options or {}

        # Create temporary output directory
        with tempfile.TemporaryDirectory() as output_dir:
            project_name = "SentinelAnalysis"

            # Build analyzeHeadless command
            cmd = [
                self._get_headless_path(),
                self.project_dir,
                project_name,
                "-import",
                binary_path,
                "-scriptPath",
                "./ghidra_scripts",
                "-postScript",
                "SentinelExport.py",
                output_dir,
                "-deleteProject",
            ]

            # Add analysis options
            if analysis_options.get("analyze_functions", True):
                cmd.append("-analysistiming")

            try:
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=analysis_options.get("timeout", 600),
                )

                if result.returncode != 0:
                    logger.error(f"Ghidra analysis failed: {result.stderr}")
                    return None

                # Parse output
                return self._parse_output(output_dir, binary_path)

            except subprocess.TimeoutExpired:
                logger.error("Ghidra analysis timeout")
                return None
            except Exception as e:
                logger.error(f"Ghidra error: {e}")
                return None

    def _parse_output(self, output_dir: str, binary_path: str) -> GhidraResult:
        """Parse Ghidra output files"""
        # Look for JSON output
        json_file = os.path.join(output_dir, "analysis.json")

        if os.path.exists(json_file):
            with open(json_file, encoding="utf-8") as f:
                data = json.load(f)
                return self._convert_result(data)

        # Return empty result if no output
        return GhidraResult(
            functions=[], strings=[], imports=[], exports=[], binary_info={"path": binary_path}
        )

    def _convert_result(self, data: Dict) -> GhidraResult:
        """Convert JSON data to GhidraResult"""
        functions = [
            GhidraFunction(
                name=f.get("name", "unknown"),
                address=f.get("address", "0x0"),
                signature=f.get("signature", ""),
                complexity=f.get("complexity", 0),
                call_count=f.get("callCount", 0),
            )
            for f in data.get("functions", [])
        ]

        strings = data.get("strings", [])
        imports = data.get("imports", [])
        exports = data.get("exports", [])
        binary_info = data.get("binaryInfo", {})

        return GhidraResult(
            functions=functions,
            strings=strings,
            imports=imports,
            exports=exports,
            binary_info=binary_info,
        )

    def get_function_flowgraph(self, binary_path: str, function_address: str) -> Optional[Dict]:
        """
        Get function control flow graph

        Args:
            binary_path: Binary file path
            function_address: Function address

        Returns:
            Flowgraph data
        """
        # This would require a custom Ghidra script
        # Placeholder implementation
        return {"address": function_address, "nodes": [], "edges": []}

    def find_crypto_constants(self, binary_path: str) -> List[Dict]:
        """
        Find cryptographic constants in binary

        Args:
            binary_path: Binary file path

        Returns:
            List of found constants
        """
        # Common crypto constants
        crypto_constants = {
            "AES": [
                "0x63",
                "0x7c",
                "0x77",
                "0x7b",  # S-Box
                "0x09",
                "0x83",  # More S-Box
            ],
            "MD5": [
                "0xd76aa478",
                "0xe8c7b756",  # Initial values
            ],
            "SHA256": [
                "0x6a09e667",
                "0xbb67ae85",  # Initial hash values
            ],
        }

        # This is a simplified version
        # Real implementation would analyze binary
        return []


# Example Ghidra export script (for reference)
GHIDRA_EXPORT_SCRIPT = """
import json
from ghidra.program.model.listing import Function
from ghidra.app.script import GhidraScript

class SentinelExportScript(GhidraScript):
    def run(self):
        output = {
            "functions": [],
            "strings": [],
            "imports": [],
            "exports": [],
            "binaryInfo": {}
        }

        # Extract functions
        listing = currentProgram.getListing()
        func = listing.getFirstFunction()
        while func:
            output["functions"].append({
                "name": func.getName(),
                "address": str(func.getEntryPoint()),
                "signature": func.getSignature().getC(),
                "complexity": func.getComplexity(),
                "callCount": func.getCallCount()
            })
            func = listing.getFunctionAfter(func.getEntryPoint())

        # Save to file
        with open("analysis.json", "w", encoding="utf-8") as f:
            json.dump(output, f)
"""


# Convenience function
def quick_analyze(binary_path: str) -> Optional[GhidraResult]:
    """Quick binary analysis with Ghidra"""
    bridge = GhidraBridge()
    return bridge.analyze_binary(binary_path)
