"""Workflow stages for Angr adapter."""

import logging
import time
from typing import Any, Dict, List, Optional, Set, Type

from ...adapters import AdapterRegistry
from ...analysis.workflow import WorkflowResult, WorkflowStage, WorkflowStageStatus
from ...core.interfaces import Address, AnalysisType, Binary
from .adapter import AngrAdapter


logger = logging.getLogger(__name__)


class AngrSymbolicExecutionStage(WorkflowStage):
    """Stage for performing symbolic execution using Angr."""

    def __init__(
        self,
        name: str = "angr_symbolic_execution",
        description: str = "Symbolic execution using Angr",
        function_limit: int = 5,
    ):
        """Initialize the stage.

        Args:
            name: Name of the stage
            description: Description of the stage
            function_limit: Maximum number of functions to analyze
        """
        super().__init__(name, description)
        self.function_limit = function_limit

    def execute(self, binary: Binary, context: Dict[str, Any]) -> WorkflowResult:
        """Execute the stage.

        Args:
            binary: Binary to analyze
            context: Workflow context

        Returns:
            Result of the stage
        """
        self.status = WorkflowStageStatus.RUNNING
        start_time = time.time()

        try:
            # Create Angr adapter
            adapter = AdapterRegistry.create(
                "angr", auto_load_libs=False, debug=context.get("debug", False)
            )
            if not adapter:
                self.status = WorkflowStageStatus.FAILED
                return WorkflowResult(
                    success=False,
                    error="Failed to create Angr adapter",
                    elapsed_time=time.time() - start_time,
                )

            # Get functions if not already loaded
            if not binary.functions:
                binary.functions = adapter.get_functions(binary)

            # Select functions to analyze (skip imports, limit to function_limit)
            functions_to_analyze = []
            for addr, func in binary.functions.items():
                if func.is_imported:
                    continue

                functions_to_analyze.append(func)
                if len(functions_to_analyze) >= self.function_limit:
                    break

            # Perform symbolic execution
            symbolic_results = {}
            for func in functions_to_analyze:
                try:
                    result = adapter.execute_symbolically(func)
                    symbolic_results[func.name] = self._process_symbolic_result(result)
                except Exception as e:
                    logger.warning(f"Failed to symbolically execute function {func.name}: {e}")
                    symbolic_results[func.name] = {"error": str(e)}

            # Create result
            result = WorkflowResult(
                success=True,
                data={"analyzed_functions": len(symbolic_results), "results": symbolic_results},
                elapsed_time=time.time() - start_time,
            )

            self.result = result
            self.status = WorkflowStageStatus.COMPLETED
            return result

        except Exception as e:
            self.status = WorkflowStageStatus.FAILED
            result = WorkflowResult(
                success=False, error=str(e), elapsed_time=time.time() - start_time
            )
            self.result = result
            return result

    def _process_symbolic_result(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """Process symbolic execution result into a more readable format.

        Args:
            result: Raw symbolic execution result

        Returns:
            Processed result
        """
        processed = {
            "success": result.get("success", False),
            "execution_time": result.get("execution_time", 0),
            "paths_explored": len(result.get("paths", [])),
            "possible_return_values": [],
        }

        # Extract solutions
        if "solutions" in result:
            solutions = result["solutions"]
            if isinstance(solutions, list):
                processed["solution_count"] = len(solutions)

                # Extract return values
                return_values = []
                for solution in solutions[:10]:  # Limit to first 10 solutions
                    if "return_value" in solution:
                        ret_val = solution["return_value"]
                        if isinstance(ret_val, int):
                            return_values.append(f"0x{ret_val:x}")
                        else:
                            return_values.append(str(ret_val))

                processed["possible_return_values"] = return_values

        # Extract potential bugs
        if "potential_bugs" in result:
            processed["potential_bugs"] = result["potential_bugs"]

        return processed


class AngrCallGraphAnalysisStage(WorkflowStage):
    """Stage for analyzing call graph using Angr."""

    def __init__(
        self, name: str = "angr_call_graph", description: str = "Call graph analysis using Angr"
    ):
        """Initialize the stage.

        Args:
            name: Name of the stage
            description: Description of the stage
        """
        super().__init__(name, description)

    def execute(self, binary: Binary, context: Dict[str, Any]) -> WorkflowResult:
        """Execute the stage.

        Args:
            binary: Binary to analyze
            context: Workflow context

        Returns:
            Result of the stage
        """
        self.status = WorkflowStageStatus.RUNNING
        start_time = time.time()

        try:
            # Create Angr adapter
            adapter = AdapterRegistry.create(
                "angr", auto_load_libs=False, debug=context.get("debug", False)
            )
            if not adapter:
                self.status = WorkflowStageStatus.FAILED
                return WorkflowResult(
                    success=False,
                    error="Failed to create Angr adapter",
                    elapsed_time=time.time() - start_time,
                )

            # Create call graph
            call_graph = adapter.create_call_graph(binary)

            # Process call graph
            call_count = len(call_graph.edges) if hasattr(call_graph, "edges") else 0

            # Calculate statistics
            in_degree = {}  # Functions called by most other functions
            out_degree = {}  # Functions that call most other functions

            for src, dst in call_graph.edges:
                # Count out-degree (called functions)
                if src not in out_degree:
                    out_degree[src] = 0
                out_degree[src] += 1

                # Count in-degree (calling functions)
                if dst not in in_degree:
                    in_degree[dst] = 0
                in_degree[dst] += 1

            # Find top functions by in-degree (most called functions)
            top_called = []
            for addr, count in sorted(in_degree.items(), key=lambda x: x[1], reverse=True)[:10]:
                function_name = "unknown"
                if addr.value in binary.functions:
                    function_name = binary.functions[addr].name

                top_called.append(
                    {"address": f"0x{addr.value:x}", "name": function_name, "called_count": count}
                )

            # Find top functions by out-degree (functions that call the most others)
            top_callers = []
            for addr, count in sorted(out_degree.items(), key=lambda x: x[1], reverse=True)[:10]:
                function_name = "unknown"
                if addr.value in binary.functions:
                    function_name = binary.functions[addr].name

                top_callers.append(
                    {"address": f"0x{addr.value:x}", "name": function_name, "calls_count": count}
                )

            # Create result
            result = WorkflowResult(
                success=True,
                data={
                    "call_count": call_count,
                    "function_count": len(binary.functions),
                    "top_called_functions": top_called,
                    "top_calling_functions": top_callers,
                },
                elapsed_time=time.time() - start_time,
            )

            self.result = result
            self.status = WorkflowStageStatus.COMPLETED
            return result

        except Exception as e:
            self.status = WorkflowStageStatus.FAILED
            result = WorkflowResult(
                success=False, error=str(e), elapsed_time=time.time() - start_time
            )
            self.result = result
            return result
