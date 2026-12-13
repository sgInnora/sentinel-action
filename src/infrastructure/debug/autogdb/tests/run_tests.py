#!/usr/bin/env python
"""
Test runner for AutoGDB tests, designed to improve test coverage.
This script runs all tests and generates a coverage report.
"""

import json
import os
import sys
from pathlib import Path
from typing import Any

import coverage
import pytest


# Determine the project root
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../../"))
src_dir = os.path.join(project_root, "src")

# Ensure the project root is in the path
sys.path.insert(0, project_root)


def run_tests_with_coverage() -> Any:
    """Run tests with coverage measurement"""
    # Initialize coverage.py
    cov = coverage.Coverage(
        source=["src.modules.autogdb"],
        omit=["*/__pycache__/*", "*/tests/*", "*/.eggs/*", "*/site-packages/*"],
    )

    # Start measuring coverage
    cov.start()

    # Run tests
    print("\n========== Running AutoGDB Tests ==========\n")
    result = pytest.main(
        [
            "-xvs",
            os.path.join(src_dir, "modules/autogdb/tests/test_autogdb.py"),
            os.path.join(src_dir, "modules/autogdb/tests/test_async_resource_manager.py"),
            os.path.join(src_dir, "modules/autogdb/tests/test_process_manager.py"),
            # New tests to improve coverage
            os.path.join(src_dir, "modules/autogdb/tests/new_tests"),
        ]
    )

    # Stop coverage measurement
    cov.stop()

    # Generate reports
    print("\n========== Generating Coverage Report ==========\n")

    # Save coverage data
    cov.save()

    # Generate HTML report
    coverage_dir = os.path.join(project_root, "coverage_autogdb")
    os.makedirs(coverage_dir, exist_ok=True)

    # Generate HTML report
    cov.html_report(directory=coverage_dir)

    # Generate console report
    total = cov.report()

    # Generate JSON report for analysis
    cov.json_report(outfile=os.path.join(coverage_dir, "coverage.json"))

    # Generate summary file
    with open(os.path.join(coverage_dir, "summary.txt"), "w") as f:
        f.write(f"Total coverage: {total:.2f}%\n")

        # Extract coverage for autogdb_engine.py
        data = json.loads(Path(os.path.join(coverage_dir, "coverage.json")).read_text())
        for file_path, file_data in data["files"].items():
            if file_path.endswith("autogdb_engine.py"):
                covered_lines = len(file_data["executed_lines"])
                total_lines = len(file_data["executed_lines"]) + len(file_data["missing_lines"])
                coverage_percent = (covered_lines / total_lines) * 100 if total_lines > 0 else 0
                f.write(f"autogdb_engine.py coverage: {coverage_percent:.2f}%\n")
                f.write(f"  - Total lines: {total_lines}\n")
                f.write(f"  - Covered lines: {covered_lines}\n")
                f.write(f"  - Missing lines: {len(file_data['missing_lines'])}\n")

                # Write missing line ranges for easy identification
                missing_lines = file_data["missing_lines"]
                if missing_lines:
                    f.write("\nMissing line ranges:\n")
                    ranges = []
                    start = missing_lines[0]
                    end = start

                    for i in range(1, len(missing_lines)):
                        if missing_lines[i] == end + 1:
                            end = missing_lines[i]
                        else:
                            ranges.append((start, end))
                            start = missing_lines[i]
                            end = start

                    ranges.append((start, end))

                    for start, end in ranges:
                        if start == end:
                            f.write(f"  - Line {start}\n")
                        else:
                            f.write(f"  - Lines {start}-{end}\n")

    # Display the coverage report location
    print(f"\nCoverage report generated at: {coverage_dir}")
    print(f"Coverage summary: {os.path.join(coverage_dir, 'summary.txt')}")
    print(f"HTML report: {os.path.join(coverage_dir, 'index.html')}")

    return result


if __name__ == "__main__":
    # Run the tests with coverage
    status = run_tests_with_coverage()
    sys.exit(status)
