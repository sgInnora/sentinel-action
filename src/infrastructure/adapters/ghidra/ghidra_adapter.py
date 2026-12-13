#!/usr/bin/env python3
"""
Ghidra Adapter Module
-------------------

This module provides a unified adapter for Ghidra static analysis capabilities.
It implements the BaseAdapter interface to integrate Ghidra with the Innora-Sentinel
analysis pipeline, providing binary analysis, decompilation, and static analysis
features.
"""

import asyncio
import json
import logging
import os
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from src.core.adapters.base_adapter import (
    AdapterCapability,
    AdapterConfig,
    AnalysisError,
    BaseAdapter,
    BaseAnalysisResult,
    InitializationError,
    TimeoutError,
)


try:
    from src.core.binary_analysis.async_resource_manager import (
        AsyncResourceManager,
        LockMode,
        ResourceType,
    )
except ImportError:
    pass  # src.core.binary_analysis removed — silent fallback
    AsyncResourceManager = None
    LockMode = None
    ResourceType = None

import builtins

from src.core.adapters.ghidra_config_path import DEFAULT_GHIDRA_CONFIG


# Configure logging
logger = logging.getLogger(__name__)


@dataclass
class GhidraAdapterConfig(AdapterConfig):
    """Configuration for Ghidra adapter"""

    ghidra_path: Optional[str] = None
    headless_path: Optional[str] = None
    script_dir: Optional[str] = None
    default_script_template: Optional[str] = None
    max_analysis_time: int = 3600  # Default 1 hour
    cleanup_projects: bool = True
    use_decompiler: bool = True


class GhidraAdapter(BaseAdapter):
    """
    Adapter for Ghidra static analysis capabilities.

    Provides integration with Ghidra for binary analysis, decompilation,
    and static analysis features.
    """

    def __init__(self, config: Optional[Union[Dict[str, Any], GhidraAdapterConfig]] = None) -> None:
        """
        Initialize Ghidra adapter

        Args:
            config: Adapter configuration
        """
        # Convert dictionary config to GhidraAdapterConfig
        if isinstance(config, dict):
            config = GhidraAdapterConfig.from_dict(config)
        elif config is None:
            config = GhidraAdapterConfig(
                name="ghidra", description="Ghidra Static Analysis Adapter"
            )

        # Initialize base adapter
        super().__init__(config)

        # Initialize AsyncResourceManager
        self.resource_manager = AsyncResourceManager()

        # Set default Ghidra paths
        self._ghidra_path = None
        self._headless_path = None
        self._script_dir = None

        # Tracked resources
        self._projects = {}
        self._temp_files = []

        logger.info(f"Initialized Ghidra adapter {self.id}")

    def get_capabilities(self) -> Set[AdapterCapability]:
        """
        Get capabilities of this adapter

        Returns:
            Set of capabilities
        """
        return {
            AdapterCapability.STATIC_ANALYSIS,
            AdapterCapability.DECOMPILATION,
            AdapterCapability.DISASSEMBLY,
            AdapterCapability.CODE_ANALYSIS,
            AdapterCapability.BINARY_ANALYSIS,
            AdapterCapability.FUNCTION_ANALYSIS,
            AdapterCapability.SYMBOL_RESOLUTION,
        }

    def _prepare(self) -> None:
        """
        Prepare adapter for use

        Raises:
            InitializationError: If preparation fails
        """
        # Find Ghidra installation
        self._find_ghidra()

        # Setup script directory
        self._setup_script_dir()

    def _find_ghidra(self) -> None:

        # 尝试使用DEFAULT_GHIDRA_CONFIG中的配置
        try:
            if DEFAULT_GHIDRA_CONFIG and "ghidra_path" in DEFAULT_GHIDRA_CONFIG:
                ghidra_path = DEFAULT_GHIDRA_CONFIG.get("ghidra_path")
                if os.path.exists(ghidra_path):
                    self._ghidra_path = ghidra_path
                    if "headless_path" in DEFAULT_GHIDRA_CONFIG:
                        self._headless_path = DEFAULT_GHIDRA_CONFIG.get("headless_path")
                    if "script_dir" in DEFAULT_GHIDRA_CONFIG:
                        self._script_dir = DEFAULT_GHIDRA_CONFIG.get("script_dir")
                    logger.info(f"使用配置文件中的Ghidra路径: {self._ghidra_path}")
                    return
        except Exception as e:
            logger.warning(f"加载DEFAULT_GHIDRA_CONFIG时出错: {e}")

        # 尝试使用DEFAULT_GHIDRA_CONFIG中的配置
        try:
            if DEFAULT_GHIDRA_CONFIG and "ghidra_path" in DEFAULT_GHIDRA_CONFIG:
                ghidra_path = (
                    "/Users/anwu/Documents/code/Innora-Sentinel/ghidra_release/ghidra_11.0.1_PUBLIC"
                )
                if os.path.exists(ghidra_path):
                    self._ghidra_path = ghidra_path
                    if "headless_path" in DEFAULT_GHIDRA_CONFIG:
                        self._headless_path = "/Users/anwu/Documents/code/Innora-Sentinel/ghidra_release/ghidra_11.0.1_PUBLIC/support/analyzeHeadless"
                    if "script_dir" in DEFAULT_GHIDRA_CONFIG:
                        self._script_dir = (
                            "/Users/anwu/Documents/code/Innora-Sentinel/temp/ghidra_scripts"
                        )
                    logger.info(f"使用配置文件中的Ghidra路径: {self._ghidra_path}")
                    return
        except Exception as e:
            logger.warning(f"加载DEFAULT_GHIDRA_CONFIG时出错: {e}")

        """
        Find Ghidra installation

        Raises:
            InitializationError: If Ghidra installation not found
        """
        # Get Ghidra path from config or environment
        config = self.config
        if isinstance(config, GhidraAdapterConfig):
            ghidra_path = config.ghidra_path
        else:
            ghidra_path = (
                "/Users/anwu/Documents/code/Innora-Sentinel/ghidra_release/ghidra_11.0.1_PUBLIC"
            )

        # Try environment variable if not in config
        if not ghidra_path:
            ghidra_path = (
                "/Users/anwu/Documents/code/Innora-Sentinel/ghidra_release/ghidra_11.0.1_PUBLIC"
                or os.environ.get("GHIDRA_PATH")
            )

        # Check if path exists
        if ghidra_path and os.path.exists(ghidra_path):
            self._ghidra_path = ghidra_path
        else:
            # Try common installation locations
            common_paths = [
                "/opt/ghidra",
                "/usr/local/ghidra",
                "/usr/share/ghidra",
                "/Applications/ghidra",
                os.path.expanduser("~/ghidra"),
                os.path.expanduser("~/tools/ghidra"),
                "C:\\Program Files\\ghidra",
                "C:\\ghidra",
            ]

            for path in common_paths:
                if os.path.exists(path) and os.path.isdir(path):
                    # Check for analyzeHeadless
                    headless_path = "/Users/anwu/Documents/code/Innora-Sentinel/ghidra_release/ghidra_11.0.1_PUBLIC/support/analyzeHeadless"
                    if os.path.exists(headless_path):
                        self._ghidra_path = path
                        self._headless_path = headless_path
                        break

        # If not found, try which command
        if not self._ghidra_path:
            try:
                result = subprocess.run(
                    ["which", "analyzeHeadless"], capture_output=True, text=True, check=False
                )

                if result.returncode == 0 and result.stdout.strip():
                    script_path = result.stdout.strip()
                    self._ghidra_path = "/Users/anwu/Documents/code/Innora-Sentinel/ghidra_release/ghidra_11.0.1_PUBLIC"
                    self._headless_path = script_path
            except Exception:
                pass

        # Check if we found Ghidra
        if not self._ghidra_path:
            raise InitializationError(
                "Ghidra installation not found. Please provide path in config or set GHIDRA_INSTALL_DIR environment variable.",
                self.name,
            )

        # Set headless path if not already set
        if not self._headless_path:
            self._headless_path = "/Users/anwu/Documents/code/Innora-Sentinel/ghidra_release/ghidra_11.0.1_PUBLIC/support/analyzeHeadless"
            if not os.path.exists(self._headless_path):
                self._headless_path += ".bat"  # Try Windows extension

                if not os.path.exists(self._headless_path):
                    raise InitializationError(
                        f"Ghidra headless analyzer not found at {self._headless_path}", self.name
                    )

        logger.info(f"Found Ghidra installation at {self._ghidra_path}")
        logger.info(f"Using headless analyzer at {self._headless_path}")

    def _setup_script_dir(self) -> None:
        """
        Setup script directory for Ghidra scripts

        Raises:
            InitializationError: If script directory setup fails
        """
        # Get script directory from config or create temp directory
        config = self.config
        if isinstance(config, GhidraAdapterConfig):
            script_dir = config.script_dir
        else:
            script_dir = "/Users/anwu/Documents/code/Innora-Sentinel/temp/ghidra_scripts"

        if not script_dir:
            script_dir = "/Users/anwu/Documents/code/Innora-Sentinel/temp/ghidra_scripts"

        # Create directory if it doesn't exist
        try:
            os.makedirs(script_dir, exist_ok=True)
            self._script_dir = script_dir
            logger.info(f"Using script directory at {self._script_dir}")
        except Exception as e:
            raise InitializationError(f"Failed to create script directory: {e}", self.name, e)

    async def _create_analysis_script(self, options: Dict[str, Any]) -> Tuple[str, str]:
        """
        Create a Ghidra analysis script

        Args:
            options: Analysis options

        Returns:
            Tuple of (script_id, script_path)

        Raises:
            AnalysisError: If script creation fails
        """
        # Get script template from config or use default
        config = self.config
        if isinstance(config, GhidraAdapterConfig):
            template = config.default_script_template
        else:
            template = config.settings.get("default_script_template")

        # Use custom script if provided in options
        if options.get("custom_script"):
            template = options["custom_script"]

        # If no template provided, use default
        if not template:
            template = self._get_default_script_template(options)

        # Create temporary script file
        script_name = f"analysis_script_{uuid.uuid4().hex[:8]}.java"
        script_path = os.path.join(self._script_dir, script_name)

        try:
            with open(script_path, "w", encoding="utf-8") as f:
                f.write(template)

            self._temp_files.append(script_path)
            return script_name, script_path
        except Exception as e:
            raise AnalysisError(f"Failed to create analysis script: {e}", self.name, e)

    def _get_default_script_template(self, options: Dict[str, Any]) -> str:
        """
        Get default Ghidra analysis script template

        Args:
            options: Analysis options

        Returns:
            Default script template
        """
        # Define output path for analysis results
        output_path = options.get(
            "output_path",
            os.path.join(self.config.temp_dir, f"ghidra_analysis_{uuid.uuid4().hex[:8]}.json"),
        )

        # Default script template
        return f"""
//Ghidra analysis script (auto-generated)
//@category Analysis

import java.util.*;
import java.io.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.util.*;
import ghidra.program.model.reloc.*;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import org.json.JSONObject;
import org.json.JSONArray;

public class AnalysisScript extends GhidraScript {{

    @Override
    public void run() throws Exception {{
        println("Starting Ghidra analysis...");

        JSONObject results = new JSONObject();

        // Program information
        JSONObject programInfo = new JSONObject();
        programInfo.put("name", currentProgram.getName());
        programInfo.put("md5", currentProgram.getExecutableMD5());
        programInfo.put("sha256", currentProgram.getExecutableSHA256());
        programInfo.put("creation_date", currentProgram.getCreationDate().toString());
        programInfo.put("language_id", currentProgram.getLanguageID().toString());
        programInfo.put("compiler", currentProgram.getCompiler());
        results.put("program_info", programInfo);

        // Analyze functions
        analyzeAndCollectFunctions(results);

        // Analyze strings
        analyzeAndCollectStrings(results);

        // Analyze imports and exports
        analyzeAndCollectImportsExports(results);

        // Save results to file
        saveResults(results, "{output_path}");

        println("Analysis completed. Results saved to: {output_path}");
    }}

    private void analyzeAndCollectFunctions(JSONObject results) throws Exception {{
        println("Analyzing functions...");

        FunctionManager functionManager = currentProgram.getFunctionManager();
        FunctionIterator functions = functionManager.getFunctions(true);

        JSONArray functionsArray = new JSONArray();
        int count = 0;

        while (functions.hasNext() && !monitor.isCancelled()) {{
            Function function = functions.next();

            JSONObject functionObj = new JSONObject();
            functionObj.put("name", function.getName());
            functionObj.put("entry_point", function.getEntryPoint().toString());
            functionObj.put("size", function.getBody().getNumAddresses());
            functionObj.put("is_library", function.isLibrary());
            functionObj.put("is_thunk", function.isThunk());

            // Add parameters
            JSONArray paramsArray = new JSONArray();
            for (Parameter param : function.getParameters()) {{
                JSONObject paramObj = new JSONObject();
                paramObj.put("name", param.getName());
                paramObj.put("type", param.getDataType().toString());
                paramsArray.put(paramObj);
            }}
            functionObj.put("parameters", paramsArray);

            // Add callers and callees
            JSONArray callersArray = new JSONArray();
            for (Function caller : function.getCallingFunctions(monitor)) {{
                callersArray.put(caller.getName());
            }}
            functionObj.put("callers", callersArray);

            JSONArray calleesArray = new JSONArray();
            for (Function callee : function.getCalledFunctions(monitor)) {{
                calleesArray.put(callee.getName());
            }}
            functionObj.put("callees", calleesArray);

            functionsArray.put(functionObj);
            count++;

            if (count % 100 == 0) {{
                println("Processed " + count + " functions...");
            }}
        }}

        results.put("functions", functionsArray);
        results.put("function_count", count);
        println("Analyzed " + count + " functions");
    }}

    private void analyzeAndCollectStrings(JSONObject results) throws Exception {{
        println("Analyzing strings...");

        JSONArray stringsArray = new JSONArray();
        int count = 0;

        DataTypeManager dataTypeManager = currentProgram.getDataTypeManager();
        MemoryManager memoryManager = currentProgram.getMemoryManager();

        for (Memory memory : memoryManager.getMemories()) {{
            if (!memory.isInitialized()) continue;

            Address start = memory.getMinAddress();
            Address end = memory.getMaxAddress();

            AddressSet addrSet = new AddressSet(start, end);
            DefinedDataIterator dataIterator =
                DefinedDataIterator.definedStrings(currentProgram, addrSet, true);

            while (dataIterator.hasNext() && !monitor.isCancelled()) {{
                Data data = dataIterator.next();
                String value = data.getValue().toString();

                // Filter short strings
                if (value.length() < 4) continue;

                JSONObject stringObj = new JSONObject();
                stringObj.put("address", data.getAddress().toString());
                stringObj.put("value", value);
                stringObj.put("length", value.length());
                stringObj.put("type", data.getDataType().toString());

                stringsArray.put(stringObj);
                count++;

                if (count % 1000 == 0) {{
                    println("Processed " + count + " strings...");
                }}
            }}
        }}

        results.put("strings", stringsArray);
        results.put("string_count", count);
        println("Analyzed " + count + " strings");
    }}

    private void analyzeAndCollectImportsExports(JSONObject results) throws Exception {{
        println("Analyzing imports and exports...");

        SymbolTable symbolTable = currentProgram.getSymbolTable();

        // Process exports
        JSONArray exportsArray = new JSONArray();
        int exportCount = 0;

        SymbolIterator exports = symbolTable.getExternalSymbols();
        while (exports.hasNext() && !monitor.isCancelled()) {{
            Symbol symbol = exports.next();

            JSONObject exportObj = new JSONObject();
            exportObj.put("name", symbol.getName());
            exportObj.put("address", symbol.getAddress().toString());
            exportObj.put("namespace", symbol.getParentNamespace().toString());

            exportsArray.put(exportObj);
            exportCount++;
        }}

        results.put("exports", exportsArray);
        results.put("export_count", exportCount);

        // Process imports
        JSONArray importsArray = new JSONArray();
        int importCount = 0;

        SymbolIterator imports = symbolTable.getExternalSymbols();
        while (imports.hasNext() && !monitor.isCancelled()) {{
            Symbol symbol = imports.next();

            if (symbol.getSource() != SourceType.IMPORTED) continue;

            JSONObject importObj = new JSONObject();
            importObj.put("name", symbol.getName());
            importObj.put("address", symbol.getAddress().toString());
            importObj.put("namespace", symbol.getParentNamespace().toString());

            importsArray.put(importObj);
            importCount++;
        }}

        results.put("imports", importsArray);
        results.put("import_count", importCount);

        println("Analyzed " + exportCount + " exports and " + importCount + " imports");
    }}

    private void saveResults(JSONObject results, String outputPath) throws Exception {{
        File outputFile = new File(outputPath);

        File parentDir = outputFile.getParentFile();
        if (parentDir != null && !parentDir.exists()) {{
            parentDir.mkdirs();
        }}

        try (FileWriter writer = new FileWriter(outputFile)) {{
            writer.write(results.toString(2));
        }}
    }}
}}
"""

    async def _analyze(self, *args: Any, **kwargs: Any) -> BaseAnalysisResult:
        """
        Perform analysis using Ghidra

        Args:
            file_path: Path to file to analyze (required)
            analysis_id: Unique analysis ID
            options: Analysis options

        Returns:
            Analysis result

        Raises:
            AnalysisError: If analysis fails
        """
        # Start timing
        start_time = time.time()

        # Get arguments
        if not args:
            raise AnalysisError("No file path provided for analysis", self.name)

        file_path = args[0]
        analysis_id = kwargs.get("analysis_id", str(uuid.uuid4()))
        options = kwargs.get("options", {})

        # Validate file
        if not os.path.exists(file_path):
            raise AnalysisError(f"File not found: {file_path}", self.name)

        # Acquire resource lock
        file_resource_id = f"file:{os.path.abspath(file_path)}"
        lock_id = await self.resource_manager.acquire_lock(
            resource_id=file_resource_id,
            resource_type=ResourceType.FILE,
            mode=LockMode.SHARED,
            owner=self.name,
            operation=f"ghidra_analysis_{analysis_id}",
            timeout=30.0,
        )

        if not lock_id:
            raise AnalysisError(f"Failed to acquire lock for file: {file_path}", self.name)

        try:
            # Generate unique project name
            project_name = options.get(
                "project_name", f"project_{os.path.basename(file_path)}_{int(time.time())}"
            )

            # Create project directory
            project_dir = os.path.join(self.config.temp_dir, project_name)
            os.makedirs(project_dir, exist_ok=True)

            # Create analysis script
            script_name, script_path = await self._create_analysis_script(options)

            # Prepare output path
            output_path = options.get(
                "output_path",
                os.path.join(self.config.temp_dir, f"ghidra_analysis_{analysis_id}.json"),
            )

            # Add to options for script template
            options["output_path"] = output_path

            # Build Ghidra command
            cmd = [
                self._headless_path,
                project_dir,
                project_name,
                "-import",
                file_path,
                "-scriptPath",
                self._script_dir,
                "-postScript",
                script_name,
            ]

            # Add analysis options
            if options.get("analyze", True):
                cmd.append("-analyze")

            if options.get("processor"):
                cmd.extend(["-processor", options["processor"]])

            if options.get("deleteProject", True):
                cmd.append("-deleteProject")

            # Execute Ghidra headless analyzer
            logger.info(f"Running Ghidra headless analyzer: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            # Get timeout from options or config
            timeout = options.get("timeout")
            if timeout is None:
                config = self.config
                if isinstance(config, GhidraAdapterConfig):
                    timeout = config.max_analysis_time
                else:
                    timeout = config.timeout

            try:
                stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)

                stdout_str = stdout.decode()
                stderr_str = stderr.decode()

                # Check for errors
                if process.returncode != 0:
                    logger.error(f"Ghidra analysis failed: {stderr_str}")
                    raise AnalysisError(
                        f"Ghidra analysis failed with code {process.returncode}: {stderr_str}",
                        self.name,
                    )

                # Process results
                analysis_result = await self._process_analysis_results(
                    file_path=file_path,
                    project_dir=project_dir,
                    project_name=project_name,
                    output_path=output_path,
                    analysis_id=analysis_id,
                    options=options,
                    stdout=stdout_str,
                    stderr=stderr_str,
                )

                # Calculate duration
                end_time = time.time()
                duration = end_time - start_time

                # Create result object
                return BaseAnalysisResult(
                    adapter_id=self.id,
                    analysis_id=analysis_id,
                    status="success",
                    data=analysis_result,
                    start_time=start_time,
                    end_time=end_time,
                    file_path=file_path,
                    duration=duration,
                )

            except builtins.TimeoutError:
                logger.error(f"Ghidra analysis timed out after {timeout} seconds")
                # Try to terminate process
                process.terminate()

                raise TimeoutError(f"Analysis timed out after {timeout} seconds", self.name)

        except (AnalysisError, TimeoutError) as e:
            # Re-throw adapter exceptions
            raise
        except Exception as e:
            # Wrap other exceptions
            logger.error(f"Ghidra analysis failed: {e!s}")
            raise AnalysisError(f"Ghidra analysis failed: {e!s}", self.name, e)
        finally:
            # Release file lock
            await self.resource_manager.release_lock(lock_id)

    async def _process_analysis_results(
        self,
        file_path: str,
        project_dir: str,
        project_name: str,
        output_path: str,
        analysis_id: str,
        options: Dict[str, Any],
        stdout: str,
        stderr: str,
    ) -> Dict[str, Any]:
        """
        Process Ghidra analysis results

        Args:
            file_path: Path to analyzed file
            project_dir: Ghidra project directory
            project_name: Ghidra project name
            output_path: Path to output file
            analysis_id: Analysis ID
            options: Analysis options
            stdout: Command stdout
            stderr: Command stderr

        Returns:
            Analysis results as dictionary

        Raises:
            AnalysisError: If processing fails
        """
        # Check if output file exists
        if not os.path.exists(output_path):
            logger.warning(f"Output file not found: {output_path}")
            # Return basic result if output file not found
            return {
                "file_path": file_path,
                "project_dir": project_dir,
                "project_name": project_name,
                "analysis_id": analysis_id,
                "stdout": stdout,
                "stderr": stderr,
                "warning": "No output file generated by Ghidra script",
            }

        try:
            # Read output file
            with open(output_path, encoding="utf-8") as f:
                results = json.load(f)

            # Add metadata
            results["file_path"] = file_path
            results["project_dir"] = project_dir
            results["project_name"] = project_name
            results["analysis_id"] = analysis_id
            results["stdout"] = stdout
            results["stderr"] = stderr

            return results
        except Exception as e:
            raise AnalysisError(f"Failed to process analysis results: {e!s}", self.name, e)

    def cleanup(self) -> None:
        """Clean up resources"""
        # Clean up temp files
        for file_path in self._temp_files:
            try:
                if os.path.exists(file_path):
                    os.remove(file_path)
            except Exception as e:
                logger.warning(f"Failed to remove temp file {file_path}: {e}")

        # Clean up projects
        config = self.config
        cleanup_projects = True
        if isinstance(config, GhidraAdapterConfig):
            cleanup_projects = config.cleanup_projects

        if cleanup_projects:
            for project_name, project_dir in self._projects.items():
                try:
                    import shutil

                    if os.path.exists(project_dir):
                        shutil.rmtree(project_dir)
                except Exception as e:
                    logger.warning(f"Failed to remove project directory {project_dir}: {e}")

        # Call base cleanup
        super().cleanup()
