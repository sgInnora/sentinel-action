#!/usr/bin/env python
"""
Standalone test runner for AutoGDB tests, designed to improve test coverage.
This script runs specific tests that don't require external dependencies.
"""

import importlib.util
import os
import sys
import unittest
from pathlib import Path
from typing import Any


# Determine the project root
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../../"))
src_dir = os.path.join(project_root, "src")

# Ensure the project root is in the path
sys.path.insert(0, project_root)

# Path to new tests directory
new_tests_dir = os.path.join(src_dir, "modules/autogdb/tests/new_tests")


def load_test_cases() -> Any:
    """Load all test modules from the new_tests directory"""
    test_suite = unittest.TestSuite()
    test_loader = unittest.TestLoader()

    # Collect test modules
    for file in os.listdir(new_tests_dir):
        if file.startswith("test_") and file.endswith(".py"):
            module_path = os.path.join(new_tests_dir, file)
            module_name = f"test_{file[5:-3]}"  # Convert test_xyz.py to test_xyz

            spec = importlib.util.spec_from_file_location(module_name, module_path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)

            # Add tests from this module
            tests = test_loader.loadTestsFromModule(module)
            test_suite.addTest(tests)

    return test_suite


if __name__ == "__main__":
    # Create output directory for results
    output_dir = os.path.join(project_root, "test_results/autogdb")
    os.makedirs(output_dir, exist_ok=True)

    # Run tests
    print("\n========== Running AutoGDB New Tests ==========\n")
    test_suite = load_test_cases()
    test_runner = unittest.TextTestRunner(verbosity=2)
    result = test_runner.run(test_suite)

    # Write results summary
    with open(os.path.join(output_dir, "test_results.txt"), "w") as f:
        f.write(f"Tests run: {result.testsRun}\n")
        f.write(f"Errors: {len(result.errors)}\n")
        f.write(f"Failures: {len(result.failures)}\n")
        f.write(f"Skipped: {len(result.skipped)}\n")
        f.write(f"Success: {result.wasSuccessful()}\n\n")

        if result.errors:
            f.write("Errors:\n")
            for test, error in result.errors:
                f.write(f"{test}: {error}\n\n")

        if result.failures:
            f.write("Failures:\n")
            for test, failure in result.failures:
                f.write(f"{test}: {failure}\n\n")

    # Display the results location
    print(f"\nTest results written to: {os.path.join(output_dir, 'test_results.txt')}")

    # Exit with appropriate status code
    sys.exit(0 if result.wasSuccessful() else 1)
