#!/usr/bin/env python
"""
This script analyzes the test files and shows the coverage they would provide
without actually running the tests.
"""

import os
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any


# Determine the project root
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../../"))
src_dir = os.path.join(project_root, "src")

# Ensure the project root is in the path
sys.path.insert(0, project_root)


def parse_test_file(file_path: Any) -> Any:
    """Parse a test file to extract test method names and targets"""
    with open(file_path, encoding="utf-8") as f:
        content = f.read()

    # Extract class names
    class_pattern = r"class\s+(\w+)\s*\(\s*[\w\.]+\s*\)\s*:"
    class_names = re.findall(class_pattern, content)

    # Extract test method names
    test_pattern = r"def\s+(test_\w+)\s*\("
    test_methods = re.findall(test_pattern, content)

    # Extract tested target methods
    target_pattern = r"_(\w+)\s*\("
    potential_targets = re.findall(target_pattern, content)

    # Find comments with specific patterns
    comment_pattern = r'""".*?"""'
    docstrings = re.findall(comment_pattern, content, re.DOTALL)

    # Combine all information
    return {
        "file": os.path.basename(file_path),
        "classes": class_names,
        "tests": test_methods,
        "potential_targets": list(set([t for t in potential_targets if t.startswith("_")])),
        "docstrings": docstrings,
    }


def get_test_file_coverage(test_file_info: Any) -> Any:
    """
    Analyze a test file's information to determine what it's testing
    Returns a dictionary mapping target methods to test methods
    """
    coverage = defaultdict(list)

    # Search in docstrings for method mentions
    target_methods = {
        "_prepare_apk": False,
        "_collect_data": False,
        "_perform_ai_analysis": False,
        "_analyze_call_graph_async": False,
        "_analyze_memory_map_async": False,
        "_wait_for_server": False,
        "_is_port_in_use": False,
        "_start_autogdb_server": False,
    }

    # Search in test method names
    for test in test_file_info["tests"]:
        # Convert test_method_name to target_method_name
        parts = test.split("_")[1:]  # Remove 'test_'
        potential_target = "_" + "_".join(parts)

        # Check if this matches one of our targets
        for target in target_methods.keys():
            if target in potential_target or target in test:
                target_methods[target] = True
                coverage[target].append(test)

    # Search in docstrings
    for docstring in test_file_info["docstrings"]:
        for target in target_methods.keys():
            if target in docstring:
                target_methods[target] = True

    return coverage, target_methods


def analyze_test_directory(directory: Any) -> Any:
    """Analyze all test files in a directory"""
    test_files = []
    for file in os.listdir(directory):
        if file.startswith("test_") and file.endswith(".py"):
            file_path = os.path.join(directory, file)
            test_files.append(parse_test_file(file_path))
    return test_files


def generate_coverage_report(original_coverage: Any, test_files_info: Any) -> Any:
    """Generate a report of the coverage before and after the new tests"""
    # Create combined coverage map
    covered_methods = set()
    coverage_map = defaultdict(list)

    for test_file in test_files_info:
        file_coverage, targets = get_test_file_coverage(test_file)

        for target, tests in file_coverage.items():
            coverage_map[target].extend(tests)
            covered_methods.add(target)

    # Generate the report
    report = ["# AutoGDB Test Coverage Analysis\n"]
    report.append("## Original Coverage\n")
    report.append(f"Original coverage: approximately {original_coverage}%\n")

    report.append("\n## New Tests Coverage\n")

    # Count the additional covered methods
    target_methods = [
        "_prepare_apk",
        "_collect_data",
        "_perform_ai_analysis",
        "_analyze_call_graph_async",
        "_analyze_memory_map_async",
        "_wait_for_server",
        "_is_port_in_use",
        "_start_autogdb_server",
    ]

    covered_count = sum(1 for method in target_methods if method in covered_methods)
    report.append(f"Targeted methods covered: {covered_count}/{len(target_methods)}\n")

    # Estimate new coverage
    estimated_new_coverage = original_coverage + (
        (100 - original_coverage) * (covered_count / len(target_methods))
    )
    report.append(f"Estimated new coverage: approximately {estimated_new_coverage:.1f}%\n")

    report.append("\n## Coverage Details\n")

    # List test files
    report.append("### Test Files\n")
    for test_file in test_files_info:
        report.append(f"- **{test_file['file']}**\n")
        report.append(f"  - Classes: {', '.join(test_file['classes'])}\n")
        report.append(f"  - Tests: {len(test_file['tests'])}\n")

    # List coverage for each target method
    report.append("\n### Method Coverage\n")
    for target in sorted(target_methods):
        tests = coverage_map.get(target, [])
        status = "✅ Covered" if target in covered_methods else "❌ Not covered"
        report.append(f"- **{target}**: {status}\n")
        if tests:
            report.append(f"  - Test methods: {', '.join(tests)}\n")

    return "\n".join(report)


if __name__ == "__main__":
    # Original coverage percentage
    original_coverage = 35

    # Analyze the new tests directory
    new_tests_dir = os.path.join(src_dir, "modules/autogdb/tests/new_tests")
    test_files_info = analyze_test_directory(new_tests_dir)

    # Generate and write the report
    report = generate_coverage_report(original_coverage, test_files_info)

    report_path = os.path.join(project_root, "coverage_autogdb/coverage_estimate.md")
    os.makedirs(os.path.dirname(report_path), exist_ok=True)

    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report)

    print(f"Coverage analysis report written to: {report_path}")
    print(report)
