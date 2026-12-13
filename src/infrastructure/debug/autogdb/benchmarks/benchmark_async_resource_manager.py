"""
Benchmark for AsyncResourceManager Integration

This script benchmarks the performance of the AutoGDBEngine with and without
the AsyncResourceManager integration, focusing on concurrent analysis scenarios.

Usage:
    python benchmark_async_resource_manager.py [--runs N] [--concurrent N] [--timeout N]

Options:
    --runs N       Number of benchmark runs (default: 3)
    --concurrent N Number of concurrent analyses to run (default: 5)
    --timeout N    Timeout in seconds for each analysis (default: 300)
"""

import argparse
import asyncio
import json
import os
import shutil
import statistics
import sys
import tempfile
import time
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple


# Add project root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../../")))

try:
    # Import AutoGDBEngine with AsyncResourceManager integration
    from src.infrastructure.debug.autogdb.autogdb_engine import AutoGDBEngine, ResourceManager

    # Check if AsyncResourceManager is available
    try:
        from src.core.binary_analysis.async_resource_manager import (
            AcquisitionPriority,
            AsyncResourceManager,
            LockMode,
            ResourceType,
            async_resource_manager,
        )

        HAS_ASYNC_RESOURCE_MANAGER = True
    except ImportError:
        HAS_ASYNC_RESOURCE_MANAGER = False

    # Import mock module for testing without actual analysis
    from unittest import mock
except ImportError as e:
    print(f"Error importing required modules: {e}")
    sys.exit(1)


class Benchmark:
    """Benchmark runner for AsyncResourceManager integration"""

    def __init__(
        self, runs: int = 3, concurrent: int = 5, timeout: int = 300, use_mocks: bool = True
    ):
        """
        Initialize benchmark parameters

        Args:
            runs: Number of benchmark runs
            concurrent: Number of concurrent analyses per run
            timeout: Timeout in seconds for each analysis
            use_mocks: Whether to use mocks instead of real analysis
        """
        self.runs = runs
        self.concurrent = concurrent
        self.timeout = timeout
        self.use_mocks = use_mocks
        self.temp_dir = tempfile.mkdtemp(prefix="autogdb_benchmark_")
        self.test_files = []

        # Results storage
        self.results = {"with_async_rm": [], "without_async_rm": [], "summary": {}}

    async def setup(self) -> None:
        """Set up benchmark environment"""
        print("Setting up benchmark environment...")

        # Create test binary files
        for i in range(max(10, self.concurrent)):
            file_path = os.path.join(self.temp_dir, f"test_binary_{i}.elf")
            with open(file_path, "wb") as f:
                # Write simple ELF header magic bytes
                f.write(b"\x7fELF\x02\x01\x01\x00")
                # Add some random content
                f.write(os.urandom(1024))

            # Make file executable
            os.chmod(file_path, 0o755)
            self.test_files.append(file_path)

        print(f"Created {len(self.test_files)} test files in {self.temp_dir}")

    async def cleanup(self) -> None:
        """Clean up benchmark environment"""
        print("Cleaning up benchmark environment...")
        try:
            shutil.rmtree(self.temp_dir)
            print(f"Removed temporary directory: {self.temp_dir}")
        except Exception as e:
            print(f"Error cleaning up: {e}")

    async def run_benchmarks(self) -> None:
        """Run all benchmark scenarios"""
        await self.setup()

        try:
            # Run benchmarks with AsyncResourceManager if available
            if HAS_ASYNC_RESOURCE_MANAGER:
                print("\n=== Running benchmarks WITH AsyncResourceManager ===")
                await self.benchmark_with_async_rm()
            else:
                print("\nAsyncResourceManager is not available, skipping related benchmarks")

            # Run benchmarks without AsyncResourceManager
            print("\n=== Running benchmarks WITHOUT AsyncResourceManager ===")
            await self.benchmark_without_async_rm()

            # Calculate and display summary
            await self.calculate_summary()

        finally:
            await self.cleanup()

    async def benchmark_with_async_rm(self) -> None:
        """Benchmark with AsyncResourceManager enabled"""
        for run in range(self.runs):
            print(f"\nRun {run + 1}/{self.runs} with AsyncResourceManager")

            # Record results for this run
            run_results = []

            # Create AutoGDBEngine instances for this run
            engines = [self._create_engine_with_async_rm() for _ in range(self.concurrent)]

            # Start time measurement
            start_time = time.time()

            # Run concurrent analyses
            tasks = []
            for i, engine in enumerate(engines):
                # Use a subset of test files to avoid file conflicts
                file_index = i % len(self.test_files)
                tasks.append(self._run_analysis(engine, self.test_files[file_index], f"engine_{i}"))

            # Wait for all analyses to complete
            results = await asyncio.gather(*tasks)

            # End time measurement
            end_time = time.time()
            total_time = end_time - start_time

            # Process results
            for engine_id, analysis_time, result in results:
                run_results.append(
                    {
                        "engine_id": engine_id,
                        "analysis_time": analysis_time,
                        "successful": "error" not in result,
                    }
                )

                # Extract performance metrics if available
                if "metadata" in result and "performance" in result["metadata"]:
                    run_results[-1]["performance"] = result["metadata"]["performance"]

            # Add overall metrics
            self.results["with_async_rm"].append(
                {
                    "run": run + 1,
                    "total_time": total_time,
                    "analyses": run_results,
                    "concurrent": self.concurrent,
                    "avg_analysis_time": statistics.mean([r["analysis_time"] for r in run_results]),
                    "success_rate": sum(1 for r in run_results if r["successful"])
                    / len(run_results),
                }
            )

            print(f"  Completed in {total_time:.2f} seconds")
            print(
                f"  Average analysis time: {self.results['with_async_rm'][-1]['avg_analysis_time']:.2f} seconds"
            )
            print(f"  Success rate: {self.results['with_async_rm'][-1]['success_rate'] * 100:.1f}%")

    async def benchmark_without_async_rm(self) -> None:
        """Benchmark without AsyncResourceManager"""
        for run in range(self.runs):
            print(f"\nRun {run + 1}/{self.runs} without AsyncResourceManager")

            # Record results for this run
            run_results = []

            # Create AutoGDBEngine instances with AsyncResourceManager patched out
            engines = [self._create_engine_without_async_rm() for _ in range(self.concurrent)]

            # Start time measurement
            start_time = time.time()

            # Run concurrent analyses
            tasks = []
            for i, engine in enumerate(engines):
                # Use a subset of test files to avoid file conflicts
                file_index = i % len(self.test_files)
                tasks.append(self._run_analysis(engine, self.test_files[file_index], f"engine_{i}"))

            # Wait for all analyses to complete
            results = await asyncio.gather(*tasks)

            # End time measurement
            end_time = time.time()
            total_time = end_time - start_time

            # Process results
            for engine_id, analysis_time, result in results:
                run_results.append(
                    {
                        "engine_id": engine_id,
                        "analysis_time": analysis_time,
                        "successful": "error" not in result,
                    }
                )

                # Extract performance metrics if available
                if "metadata" in result and "performance" in result["metadata"]:
                    run_results[-1]["performance"] = result["metadata"]["performance"]

            # Add overall metrics
            self.results["without_async_rm"].append(
                {
                    "run": run + 1,
                    "total_time": total_time,
                    "analyses": run_results,
                    "concurrent": self.concurrent,
                    "avg_analysis_time": statistics.mean([r["analysis_time"] for r in run_results]),
                    "success_rate": sum(1 for r in run_results if r["successful"])
                    / len(run_results),
                }
            )

            print(f"  Completed in {total_time:.2f} seconds")
            print(
                f"  Average analysis time: {self.results['without_async_rm'][-1]['avg_analysis_time']:.2f} seconds"
            )
            print(
                f"  Success rate: {self.results['without_async_rm'][-1]['success_rate'] * 100:.1f}%"
            )

    async def calculate_summary(self) -> None:
        """Calculate and display performance summary"""
        print("\n=== Performance Summary ===")

        summary = {}

        # Skip if any benchmark was not run
        if not self.results["with_async_rm"] or not self.results["without_async_rm"]:
            print("Incomplete benchmark data, cannot generate summary")
            return

        # Calculate average metrics
        with_async_rm_avg_total = statistics.mean(
            [r["total_time"] for r in self.results["with_async_rm"]]
        )
        without_async_rm_avg_total = statistics.mean(
            [r["total_time"] for r in self.results["without_async_rm"]]
        )

        with_async_rm_avg_analysis = statistics.mean(
            [r["avg_analysis_time"] for r in self.results["with_async_rm"]]
        )
        without_async_rm_avg_analysis = statistics.mean(
            [r["avg_analysis_time"] for r in self.results["without_async_rm"]]
        )

        with_async_rm_success = statistics.mean(
            [r["success_rate"] for r in self.results["with_async_rm"]]
        )
        without_async_rm_success = statistics.mean(
            [r["success_rate"] for r in self.results["without_async_rm"]]
        )

        # Calculate improvement percentages
        if without_async_rm_avg_total > 0:
            total_time_improvement = (
                (without_async_rm_avg_total - with_async_rm_avg_total)
                / without_async_rm_avg_total
                * 100
            )
        else:
            total_time_improvement = 0

        if without_async_rm_avg_analysis > 0:
            analysis_time_improvement = (
                (without_async_rm_avg_analysis - with_async_rm_avg_analysis)
                / without_async_rm_avg_analysis
                * 100
            )
        else:
            analysis_time_improvement = 0

        if without_async_rm_success > 0:
            success_rate_improvement = (
                (with_async_rm_success - without_async_rm_success) / without_async_rm_success * 100
            )
        else:
            success_rate_improvement = 0

        # Store summary
        summary = {
            "benchmark_date": datetime.now().isoformat(),
            "runs": self.runs,
            "concurrent": self.concurrent,
            "with_async_rm": {
                "avg_total_time": with_async_rm_avg_total,
                "avg_analysis_time": with_async_rm_avg_analysis,
                "success_rate": with_async_rm_success,
            },
            "without_async_rm": {
                "avg_total_time": without_async_rm_avg_total,
                "avg_analysis_time": without_async_rm_avg_analysis,
                "success_rate": without_async_rm_success,
            },
            "improvements": {
                "total_time": total_time_improvement,
                "analysis_time": analysis_time_improvement,
                "success_rate": success_rate_improvement,
            },
        }

        self.results["summary"] = summary

        # Display summary
        print(f"Concurrent analyses: {self.concurrent}")
        print(f"Number of runs: {self.runs}")
        print("\nAverage total time:")
        print(f"  With AsyncRM:    {with_async_rm_avg_total:.2f} seconds")
        print(f"  Without AsyncRM: {without_async_rm_avg_total:.2f} seconds")
        print(f"  Improvement:     {total_time_improvement:.1f}%")

        print("\nAverage analysis time:")
        print(f"  With AsyncRM:    {with_async_rm_avg_analysis:.2f} seconds")
        print(f"  Without AsyncRM: {without_async_rm_avg_analysis:.2f} seconds")
        print(f"  Improvement:     {analysis_time_improvement:.1f}%")

        print("\nSuccess rate:")
        print(f"  With AsyncRM:    {with_async_rm_success * 100:.1f}%")
        print(f"  Without AsyncRM: {without_async_rm_success * 100:.1f}%")
        print(f"  Improvement:     {success_rate_improvement:.1f}%")

        # Save results to file
        results_file = os.path.join(os.path.dirname(__file__), "benchmark_results.json")
        with open(results_file, "w", encoding="utf-8") as f:
            json.dump(self.results, f, indent=2)

        print(f"\nDetailed results saved to: {results_file}")

    def _create_engine_with_async_rm(self) -> AutoGDBEngine:
        """Create AutoGDBEngine with AsyncResourceManager enabled"""
        engine = AutoGDBEngine(config={"server_port": self._get_random_port()})

        if self.use_mocks:
            # Mock key methods to avoid actual analysis
            self._mock_engine_methods(engine)

        return engine

    def _create_engine_without_async_rm(self) -> AutoGDBEngine:
        """Create AutoGDBEngine with AsyncResourceManager disabled"""
        # Create engine instance
        engine = AutoGDBEngine(config={"server_port": self._get_random_port()})

        # Patch the resource manager to disable AsyncResourceManager
        engine.resource_manager.has_async_manager = False
        engine.resource_manager.async_lock = None

        if self.use_mocks:
            # Mock key methods to avoid actual analysis
            self._mock_engine_methods(engine)

        return engine

    def _mock_engine_methods(self, engine: AutoGDBEngine) -> Any:
        """Mock key methods of AutoGDBEngine to simulate analysis without actually running it"""

        # Mock _prepare_environment
        async def mock_prepare_environment(file_path: Any, file_type: Any, options: Any) -> Any:
            # Sleep to simulate work
            await asyncio.sleep(0.2)
            return {"temp_dir": self.temp_dir, "prepared_file": file_path, "file_type": file_type}

        engine._prepare_environment = mock_prepare_environment

        # Mock _start_autogdb_server
        async def mock_start_server(env_info: Any) -> None:
            # Sleep to simulate work
            await asyncio.sleep(0.3)
            engine.server_process = mock.MagicMock()
            engine.server_process.pid = self._get_random_pid()

        engine._start_autogdb_server = mock_start_server

        # Mock _connect
        async def mock_connect(env_info: Any) -> None:
            # Sleep to simulate work
            await asyncio.sleep(0.1)
            engine.is_connected = True

        engine._connect = mock_connect

        # Mock _collect_data
        async def mock_collect_data(options: Any) -> Any:
            # Sleep to simulate work
            await asyncio.sleep(0.4)
            return {
                "memory_map": [{"address": 0x1000, "size": 0x1000, "permissions": "r-x"}],
                "execution_trace": [{"address": 0x1000, "instruction": "push rbp"}],
                "file_type": options.get("file_type", "elf"),
            }

        engine._collect_data = mock_collect_data

        # Mock _analyze_data
        async def mock_analyze_data(data: Any) -> Any:
            # Sleep to simulate work
            await asyncio.sleep(0.3)
            return {
                "basic_info": {
                    "architecture": "x86_64",
                    "file_type": data.get("file_type", "unknown"),
                },
                "memory_map": {"regions": len(data.get("memory_map", []))},
                "call_graph": {"nodes": 10, "edges": 15},
            }

        engine._analyze_data = mock_analyze_data

        # Mock _disconnect
        async def mock_disconnect() -> None:
            # Sleep to simulate work
            await asyncio.sleep(0.1)
            engine.is_connected = False

        engine._disconnect = mock_disconnect

    async def _run_analysis(
        self, engine: AutoGDBEngine, file_path: str, engine_id: str
    ) -> Tuple[str, float, Dict[str, Any]]:
        """
        Run analysis with the given engine

        Args:
            engine: AutoGDBEngine instance
            file_path: Path to file to analyze
            engine_id: Identifier for this engine

        Returns:
            Tuple of (engine_id, analysis_time, result)
        """
        try:
            # Start time measurement
            start_time = time.time()

            # Run analysis
            result = await engine.analyze(
                file_path=file_path,
                file_type="elf",
                options={"enable_tracing": False, "timeout": self.timeout},
            )

            # End time measurement
            end_time = time.time()
            analysis_time = end_time - start_time

            return engine_id, analysis_time, result

        except Exception as e:
            # Handle errors
            error_result = {"error": str(e), "traceback": traceback.format_exc()}

            # End time measurement even for failures
            end_time = time.time()
            analysis_time = end_time - start_time

            return engine_id, analysis_time, error_result

    def _get_random_port(self) -> int:
        """Get a random port number"""
        return 8000 + uuid.uuid4().int % 1000

    def _get_random_pid(self) -> int:
        """Get a random process ID"""
        return 1000 + uuid.uuid4().int % 9000


async def main() -> None:
    """Main function"""
    parser = argparse.ArgumentParser(description="Benchmark AsyncResourceManager integration")
    parser.add_argument("--runs", type=int, default=3, help="Number of benchmark runs")
    parser.add_argument("--concurrent", type=int, default=5, help="Number of concurrent analyses")
    parser.add_argument(
        "--timeout", type=int, default=300, help="Timeout in seconds for each analysis"
    )
    parser.add_argument("--real", action="store_true", help="Run real analysis instead of mocks")

    args = parser.parse_args()

    print("Starting AsyncResourceManager benchmark with:")
    print(f"  Runs: {args.runs}")
    print(f"  Concurrent analyses: {args.concurrent}")
    print(f"  Timeout: {args.timeout} seconds")
    print(f"  Using {'real analysis' if args.real else 'mocked analysis'}")
    print(f"  AsyncResourceManager available: {HAS_ASYNC_RESOURCE_MANAGER}")

    benchmark = Benchmark(
        runs=args.runs, concurrent=args.concurrent, timeout=args.timeout, use_mocks=not args.real
    )

    await benchmark.run_benchmarks()


if __name__ == "__main__":
    asyncio.run(main())
