"""
JNI analyzer for Android applications.

This module provides comprehensive analysis capabilities for Java Native Interface (JNI)
implementations in Android applications, including function mapping, security analysis,
and vulnerability detection.
"""

import asyncio
import enum
import hashlib
import json
import logging
import os
import re
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

# Import SO library analyzer for native code analysis
from ..so_analysis.so_library_analyzer import SOLibraryAnalysisResult, SOLibraryAnalyzer


# Optional imports with fallback mechanisms
try:
    import androguard
    from androguard.core.analysis import analysis
    from androguard.core.bytecodes import apk, dvm

    HAVE_ANDROGUARD = True
except ImportError:
    HAVE_ANDROGUARD = False


@dataclass
class JNIFunctionMapping:
    """Represents a mapping between Java method and native function."""

    java_class: str
    java_method: str
    java_signature: str
    native_function: str
    native_library: str
    native_address: Optional[int] = None
    is_synchronized: bool = False
    is_static: bool = False
    access_flags: List[str] = field(default_factory=list)
    source_file: Optional[str] = None
    source_line: Optional[int] = None
    references: List[str] = field(default_factory=list)


@dataclass
class JNIIssue:
    """Represents a potential issue in JNI implementation."""

    type: str
    severity: str  # critical, high, medium, low, info
    description: str
    function_mapping: Optional[JNIFunctionMapping] = None
    related_code: Optional[str] = None
    confidence: float = 0.5  # 0.0 to 1.0
    remediation: Optional[str] = None
    cwe_id: Optional[str] = None
    references: List[str] = field(default_factory=list)


@dataclass
class JNIAnalysisResult:
    """Results of JNI analysis."""

    apk_path: str
    package_name: str
    version_name: str
    version_code: int
    min_sdk: int
    target_sdk: int
    jni_libraries: List[str] = field(default_factory=list)
    function_mappings: List[JNIFunctionMapping] = field(default_factory=list)
    java_classes_with_natives: List[str] = field(default_factory=list)
    so_analysis_results: Dict[str, SOLibraryAnalysisResult] = field(default_factory=dict)
    issues: List[JNIIssue] = field(default_factory=list)

    # Data about System.loadLibrary calls
    load_library_calls: List[Dict[str, Any]] = field(default_factory=list)

    # Analysis metadata
    analysis_time: float = 0.0
    analysis_date: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> Dict[str, Any]:
        """Convert the analysis result to a dictionary."""
        return {
            "apk_info": {
                "apk_path": self.apk_path,
                "package_name": self.package_name,
                "version_name": self.version_name,
                "version_code": self.version_code,
                "min_sdk": self.min_sdk,
                "target_sdk": self.target_sdk,
            },
            "jni_overview": {
                "jni_libraries": self.jni_libraries,
                "java_classes_with_natives": self.java_classes_with_natives,
                "function_mapping_count": len(self.function_mappings),
            },
            "function_mappings": [self._mapping_to_dict(m) for m in self.function_mappings],
            "load_library_calls": self.load_library_calls,
            "issues": [self._issue_to_dict(i) for i in self.issues],
            "analysis_metadata": {
                "analysis_time": self.analysis_time,
                "analysis_date": self.analysis_date,
            },
        }

    def _mapping_to_dict(self, mapping: JNIFunctionMapping) -> Dict[str, Any]:
        """Convert a JNIFunctionMapping to a dictionary."""
        return {
            "java_class": mapping.java_class,
            "java_method": mapping.java_method,
            "java_signature": mapping.java_signature,
            "native_function": mapping.native_function,
            "native_library": mapping.native_library,
            "native_address": mapping.native_address,
            "is_synchronized": mapping.is_synchronized,
            "is_static": mapping.is_static,
            "access_flags": mapping.access_flags,
            "source_file": mapping.source_file,
            "source_line": mapping.source_line,
            "references": mapping.references,
        }

    def _issue_to_dict(self, issue: JNIIssue) -> Dict[str, Any]:
        """Convert a JNIIssue to a dictionary."""
        result = {
            "type": issue.type,
            "severity": issue.severity,
            "description": issue.description,
            "confidence": issue.confidence,
            "remediation": issue.remediation,
            "cwe_id": issue.cwe_id,
            "references": issue.references,
        }

        if issue.function_mapping:
            result["function_mapping"] = self._mapping_to_dict(issue.function_mapping)

        if issue.related_code:
            result["related_code"] = issue.related_code

        return result

    def to_json(self, indent: int = 4) -> str:
        """Convert the analysis result to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

    def generate_report(self, format_type: str = "text") -> str:
        """Generate a formatted report of the analysis results.

        Args:
            format_type: The report format ("text", "html", or "markdown")

        Returns:
            A formatted report as a string
        """
        if format_type == "html":
            return self._generate_html_report()
        if format_type == "markdown":
            return self._generate_markdown_report()
        # Default to text
        return self._generate_text_report()

    def _generate_text_report(self) -> str:
        """Generate a text report of the analysis results."""
        report = []
        report.append("=" * 80)
        report.append(f"JNI ANALYSIS REPORT: {os.path.basename(self.apk_path)}")
        report.append("=" * 80)
        report.append("")

        # APK information
        report.append("APK INFORMATION")
        report.append("-" * 50)
        report.append(f"Package: {self.package_name}")
        report.append(f"Version: {self.version_name} (code: {self.version_code})")
        report.append(f"SDK: {self.min_sdk} - {self.target_sdk}")
        report.append("")

        # JNI Overview
        report.append("JNI OVERVIEW")
        report.append("-" * 50)
        report.append(f"Native Libraries: {len(self.jni_libraries)}")
        for lib in self.jni_libraries:
            report.append(f"- {lib}")
        report.append("")

        report.append(f"Java Classes with Native Methods: {len(self.java_classes_with_natives)}")
        for java_class in self.java_classes_with_natives:
            report.append(f"- {java_class}")
        report.append("")

        report.append(f"JNI Function Mappings: {len(self.function_mappings)}")
        report.append("")

        # Function Mappings
        if self.function_mappings:
            report.append("JNI FUNCTION MAPPINGS")
            report.append("-" * 50)
            for mapping in self.function_mappings:
                report.append(
                    f"Java: {mapping.java_class}.{mapping.java_method}{mapping.java_signature}"
                )
                report.append(f"Native: {mapping.native_function} in {mapping.native_library}")
                if mapping.native_address:
                    report.append(f"Address: 0x{mapping.native_address:x}")
                report.append("")

        # Issues
        if self.issues:
            report.append("ISSUES")
            report.append("-" * 50)

            # Group issues by severity
            severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            sorted_issues = sorted(
                self.issues, key=lambda i: severity_order.get(i.severity.lower(), 999)
            )

            for issue in sorted_issues:
                report.append(f"[{issue.severity.upper()}] {issue.type}")
                report.append(f"Description: {issue.description}")
                if issue.confidence:
                    report.append(f"Confidence: {issue.confidence:.2f}")
                if issue.remediation:
                    report.append(f"Remediation: {issue.remediation}")
                if issue.cwe_id:
                    report.append(f"CWE: {issue.cwe_id}")
                if issue.function_mapping:
                    report.append(
                        f"Related function: {issue.function_mapping.java_class}.{issue.function_mapping.java_method}"
                    )
                report.append("")

        # Analysis metadata
        report.append("ANALYSIS METADATA")
        report.append("-" * 50)
        report.append(f"Analysis Date: {self.analysis_date}")
        report.append(f"Analysis Time: {self.analysis_time:.2f} seconds")
        report.append("")

        return "\n".join(report)

    def _generate_markdown_report(self) -> str:
        """Generate a markdown report of the analysis results."""
        report = []
        report.append(f"# JNI Analysis Report: {os.path.basename(self.apk_path)}")
        report.append("")

        # APK information
        report.append("## APK Information")
        report.append("")
        report.append(f"- **Package**: {self.package_name}")
        report.append(f"- **Version**: {self.version_name} (code: {self.version_code})")
        report.append(f"- **SDK**: {self.min_sdk} - {self.target_sdk}")
        report.append("")

        # JNI Overview
        report.append("## JNI Overview")
        report.append("")
        report.append(f"- **Native Libraries**: {len(self.jni_libraries)}")
        if self.jni_libraries:
            report.append("")
            for lib in self.jni_libraries:
                report.append(f"  - `{lib}`")
            report.append("")

        report.append(
            f"- **Java Classes with Native Methods**: {len(self.java_classes_with_natives)}"
        )
        if self.java_classes_with_natives:
            report.append("")
            for java_class in self.java_classes_with_natives:
                report.append(f"  - `{java_class}`")
            report.append("")

        report.append(f"- **JNI Function Mappings**: {len(self.function_mappings)}")
        report.append("")

        # Function Mappings
        if self.function_mappings:
            report.append("## JNI Function Mappings")
            report.append("")

            report.append("| Java Method | Native Function | Library |")
            report.append("| ----------- | --------------- | ------- |")

            for mapping in self.function_mappings:
                java_method = f"{mapping.java_class}.{mapping.java_method}"
                native_func = mapping.native_function
                library = mapping.native_library

                report.append(f"| `{java_method}` | `{native_func}` | `{library}` |")

            report.append("")

        # Issues
        if self.issues:
            report.append("## Issues")
            report.append("")

            # Group issues by severity
            severities = {"critical": [], "high": [], "medium": [], "low": [], "info": []}
            for issue in self.issues:
                severity = issue.severity.lower()
                if severity in severities:
                    severities[severity].append(issue)

            # Create issue sections by severity
            for severity, issues in severities.items():
                if not issues:
                    continue

                report.append(f"### {severity.capitalize()} Severity Issues")
                report.append("")

                for i, issue in enumerate(issues):
                    report.append(f"#### {i + 1}. {issue.type}")
                    report.append("")
                    report.append(f"**Description**: {issue.description}")
                    report.append("")

                    if issue.confidence:
                        report.append(f"**Confidence**: {issue.confidence:.2f}")

                    if issue.remediation:
                        report.append(f"**Remediation**: {issue.remediation}")

                    if issue.cwe_id:
                        report.append(
                            f"**CWE**: [{issue.cwe_id}](https://cwe.mitre.org/data/definitions/{issue.cwe_id.replace('CWE-', '')}.html)"
                        )

                    if issue.function_mapping:
                        report.append(
                            f"**Related Function**: `{issue.function_mapping.java_class}.{issue.function_mapping.java_method}`"
                        )

                    if issue.related_code:
                        report.append("")
                        report.append("**Related Code**:")
                        report.append("```java")
                        report.append(issue.related_code)
                        report.append("```")

                    report.append("")

        # Analysis metadata
        report.append("## Analysis Metadata")
        report.append("")
        report.append(f"- **Analysis Date**: {self.analysis_date}")
        report.append(f"- **Analysis Time**: {self.analysis_time:.2f} seconds")
        report.append("")

        return "\n".join(report)

    def _generate_html_report(self) -> str:
        """Generate an HTML report of the analysis results."""
        # Simple HTML template
        html = []
        html.append("<!DOCTYPE html>")
        html.append("<html lang='en'>")
        html.append("<head>")
        html.append("    <meta charset='UTF-8'>")
        html.append("    <meta name='viewport' content='width=device-width, initial-scale=1.0'>")
        html.append(f"    <title>JNI Analysis: {os.path.basename(self.apk_path)}</title>")
        html.append("    <style>")
        html.append(
            "        body { font-family: Arial, sans-serif; margin: 20px; line-height: 1.6; }"
        )
        html.append("        h1, h2, h3, h4 { color: #333; }")
        html.append("        .container { max-width: 1200px; margin: 0 auto; }")
        html.append("        .section { margin-bottom: 30px; }")
        html.append(
            "        table { border-collapse: collapse; width: 100%; margin-bottom: 20px; }"
        )
        html.append("        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }")
        html.append("        th { background-color: #f2f2f2; }")
        html.append("        tr:nth-child(even) { background-color: #f9f9f9; }")
        html.append(
            "        .code { font-family: monospace; background-color: #f5f5f5; padding: 10px; border-radius: 5px; overflow-x: auto; }"
        )
        html.append("        .issue-critical { background-color: #ffdddd; }")
        html.append("        .issue-high { background-color: #ffe0cc; }")
        html.append("        .issue-medium { background-color: #ffffcc; }")
        html.append("        .issue-low { background-color: #e6ffe6; }")
        html.append("        .issue-info { background-color: #e6f2ff; }")
        html.append("    </style>")
        html.append("</head>")
        html.append("<body>")
        html.append("<div class='container'>")

        # Header
        html.append(f"<h1>JNI Analysis Report: {os.path.basename(self.apk_path)}</h1>")

        # APK information
        html.append("<div class='section'>")
        html.append("<h2>APK Information</h2>")
        html.append("<table>")
        html.append("<tr><th>Attribute</th><th>Value</th></tr>")
        html.append(f"<tr><td>Package</td><td>{self.package_name}</td></tr>")
        html.append(
            f"<tr><td>Version</td><td>{self.version_name} (code: {self.version_code})</td></tr>"
        )
        html.append(f"<tr><td>SDK</td><td>{self.min_sdk} - {self.target_sdk}</td></tr>")
        html.append("</table>")
        html.append("</div>")

        # JNI Overview
        html.append("<div class='section'>")
        html.append("<h2>JNI Overview</h2>")

        # Native Libraries
        html.append(f"<h3>Native Libraries ({len(self.jni_libraries)})</h3>")
        if self.jni_libraries:
            html.append("<ul>")
            for lib in self.jni_libraries:
                html.append(f"<li><code>{lib}</code></li>")
            html.append("</ul>")
        else:
            html.append("<p>No native libraries found.</p>")

        # Java Classes with Native Methods
        html.append(
            f"<h3>Java Classes with Native Methods ({len(self.java_classes_with_natives)})</h3>"
        )
        if self.java_classes_with_natives:
            html.append("<ul>")
            for java_class in self.java_classes_with_natives:
                html.append(f"<li><code>{java_class}</code></li>")
            html.append("</ul>")
        else:
            html.append("<p>No Java classes with native methods found.</p>")

        html.append("</div>")

        # Function Mappings
        if self.function_mappings:
            html.append("<div class='section'>")
            html.append(f"<h2>JNI Function Mappings ({len(self.function_mappings)})</h2>")

            html.append("<table>")
            html.append(
                "<tr><th>Java Method</th><th>Native Function</th><th>Library</th><th>Details</th></tr>"
            )

            for mapping in self.function_mappings:
                html.append("<tr>")
                html.append(f"<td><code>{mapping.java_class}.{mapping.java_method}</code></td>")
                html.append(f"<td><code>{mapping.native_function}</code></td>")
                html.append(f"<td><code>{mapping.native_library}</code></td>")

                details = []
                if mapping.is_synchronized:
                    details.append("Synchronized")
                if mapping.is_static:
                    details.append("Static")
                if mapping.access_flags:
                    details.append(", ".join(mapping.access_flags))

                html.append(f"<td>{', '.join(details) if details else '-'}</td>")

                html.append("</tr>")

            html.append("</table>")
            html.append("</div>")

        # System.loadLibrary calls
        if self.load_library_calls:
            html.append("<div class='section'>")
            html.append(f"<h2>System.loadLibrary Calls ({len(self.load_library_calls)})</h2>")

            html.append("<table>")
            html.append(
                "<tr><th>Library Name</th><th>Class</th><th>Method</th><th>Location</th></tr>"
            )

            for call in self.load_library_calls:
                html.append("<tr>")
                html.append(f"<td><code>{call.get('library_name', '')}</code></td>")
                html.append(f"<td><code>{call.get('class_name', '')}</code></td>")
                html.append(f"<td><code>{call.get('method_name', '')}</code></td>")

                location = ""
                if call.get("source_file"):
                    location = f"{call.get('source_file')}"
                    if call.get("line_number"):
                        location += f":{call.get('line_number')}"

                html.append(f"<td>{location if location else '-'}</td>")

                html.append("</tr>")

            html.append("</table>")
            html.append("</div>")

        # Issues
        if self.issues:
            html.append("<div class='section'>")
            html.append("<h2>Issues</h2>")

            # Group issues by severity
            severities = {"critical": [], "high": [], "medium": [], "low": [], "info": []}
            for issue in self.issues:
                severity = issue.severity.lower()
                if severity in severities:
                    severities[severity].append(issue)

            # Create issues table
            html.append("<table>")
            html.append(
                "<tr><th>Severity</th><th>Type</th><th>Description</th><th>Confidence</th></tr>"
            )

            # Process issues by severity
            for severity, issues in severities.items():
                for issue in issues:
                    html.append(f"<tr class='issue-{severity}'>")
                    html.append(f"<td>{severity.upper()}</td>")
                    html.append(f"<td>{issue.type}</td>")
                    html.append(f"<td>{issue.description}</td>")
                    html.append(f"<td>{issue.confidence:.2f}</td>")
                    html.append("</tr>")

            html.append("</table>")

            # Detailed issue descriptions
            for severity, issues in severities.items():
                if not issues:
                    continue

                html.append(f"<h3>{severity.capitalize()} Severity Issues</h3>")

                for i, issue in enumerate(issues):
                    html.append(f"<h4>{i + 1}. {issue.type}</h4>")

                    html.append("<table>")
                    html.append("<tr><th>Attribute</th><th>Value</th></tr>")
                    html.append(f"<tr><td>Description</td><td>{issue.description}</td></tr>")
                    html.append(f"<tr><td>Confidence</td><td>{issue.confidence:.2f}</td></tr>")

                    if issue.remediation:
                        html.append(f"<tr><td>Remediation</td><td>{issue.remediation}</td></tr>")

                    if issue.cwe_id:
                        html.append(
                            f"<tr><td>CWE</td><td><a href='https://cwe.mitre.org/data/definitions/{issue.cwe_id.replace('CWE-', '')}.html' target='_blank'>{issue.cwe_id}</a></td></tr>"
                        )

                    if issue.function_mapping:
                        html.append(
                            f"<tr><td>Related Function</td><td><code>{issue.function_mapping.java_class}.{issue.function_mapping.java_method}</code></td></tr>"
                        )

                    html.append("</table>")

                    if issue.related_code:
                        html.append("<h5>Related Code</h5>")
                        html.append("<div class='code'>")
                        html.append(f"<pre>{issue.related_code}</pre>")
                        html.append("</div>")

            html.append("</div>")

        # Analysis metadata
        html.append("<div class='section'>")
        html.append("<h2>Analysis Metadata</h2>")
        html.append("<table>")
        html.append("<tr><th>Attribute</th><th>Value</th></tr>")
        html.append(f"<tr><td>Analysis Date</td><td>{self.analysis_date}</td></tr>")
        html.append(f"<tr><td>Analysis Time</td><td>{self.analysis_time:.2f} seconds</td></tr>")
        html.append("</table>")
        html.append("</div>")

        # Footer
        html.append("</div>")  # container
        html.append("</body>")
        html.append("</html>")

        return "\n".join(html)


class JNIAnalyzer:
    """Analyzer for JNI implementations in Android applications."""

    def __init__(self, options: Dict[str, Any] = None) -> None:
        """Initialize the JNI analyzer.

        Args:
            options: Configuration options for the analyzer
        """
        self.logger = logging.getLogger("JNIAnalyzer")
        self.options = options or {}

        # Default options
        self.options.setdefault("extract_dir", None)  # If None, a temp dir will be created
        self.options.setdefault("analyze_native_code", True)
        self.options.setdefault("detect_issues", True)
        self.options.setdefault("include_code_snippets", False)
        self.options.setdefault("keep_extracted_files", False)
        self.options.setdefault("timeout", 300)  # 5 minutes

        # Check for Androguard
        if not HAVE_ANDROGUARD:
            self.logger.warning(
                "Androguard is not available. Some analysis capabilities will be limited."
            )

    async def analyze_apk(self, apk_path: str) -> JNIAnalysisResult:
        """Analyze JNI implementations in an APK file.

        Args:
            apk_path: Path to the APK file

        Returns:
            Analysis results
        """
        start_time = datetime.now()

        # Ensure the APK exists
        if not os.path.isfile(apk_path):
            raise FileNotFoundError(f"APK file not found: {apk_path}")

        # Create temp dir if needed
        cleanup_extract_dir = False
        if not self.options.get("extract_dir"):
            extract_dir = tempfile.mkdtemp(prefix="jni_analysis_")
            self.options["extract_dir"] = extract_dir
            cleanup_extract_dir = True
        else:
            extract_dir = self.options["extract_dir"]
            os.makedirs(extract_dir, exist_ok=True)

        try:
            # Extract basic APK info
            (
                package_name,
                version_name,
                version_code,
                min_sdk,
                target_sdk,
            ) = await self._extract_apk_info(apk_path)

            # Initialize result object
            result = JNIAnalysisResult(
                apk_path=apk_path,
                package_name=package_name,
                version_name=version_name,
                version_code=version_code,
                min_sdk=min_sdk,
                target_sdk=target_sdk,
            )

            # Extract native libraries
            so_files = await self._extract_native_libraries(apk_path, extract_dir)
            result.jni_libraries = [os.path.basename(so_file) for so_file in so_files]

            # Analyze the APK for JNI mappings
            if HAVE_ANDROGUARD:
                await self._analyze_with_androguard(apk_path, result)
            else:
                await self._analyze_with_subprocess(apk_path, extract_dir, result)

            # Analyze native libraries if requested
            if self.options.get("analyze_native_code") and so_files:
                await self._analyze_native_libraries(so_files, result)

            # Detect JNI-related issues if requested
            if self.options.get("detect_issues"):
                await self._detect_issues(result)

            # Calculate analysis time
            end_time = datetime.now()
            result.analysis_time = (end_time - start_time).total_seconds()

            return result

        finally:
            # Clean up temp directory if created
            if cleanup_extract_dir and not self.options.get("keep_extracted_files"):
                try:
                    import shutil

                    shutil.rmtree(extract_dir, ignore_errors=True)
                except Exception as e:
                    self.logger.warning(
                        f"Failed to clean up temporary directory {extract_dir}: {e!s}"
                    )

    async def _extract_apk_info(self, apk_path: str) -> Tuple[str, str, int, int, int]:
        """Extract basic information from an APK file.

        Args:
            apk_path: Path to the APK file

        Returns:
            Tuple of (package_name, version_name, version_code, min_sdk, target_sdk)
        """
        # Default values
        package_name = "unknown"
        version_name = "unknown"
        version_code = 0
        min_sdk = 0
        target_sdk = 0

        try:
            # Use Androguard if available
            if HAVE_ANDROGUARD:
                apk_obj = apk.APK(apk_path)
                package_name = apk_obj.get_package()
                version_name = apk_obj.get_androidversion_name()
                version_code = int(apk_obj.get_androidversion_code() or 0)

                manifest = apk_obj.get_android_manifest_axml()
                min_sdk = int(apk_obj.get_min_sdk_version() or 0)
                target_sdk = int(apk_obj.get_target_sdk_version() or 0)

            # Fall back to aapt
            else:
                # Use aapt to extract information
                try:
                    process = await asyncio.create_subprocess_exec(
                        "aapt",
                        "dump",
                        "badging",
                        apk_path,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    stdout, stderr = await process.communicate()
                    output = stdout.decode()

                    # Extract package name and version
                    package_match = re.search(
                        r"package: name='([^']+)' versionCode='([^']+)' versionName='([^']+)'",
                        output,
                    )
                    if package_match:
                        package_name = package_match.group(1)
                        version_code = int(package_match.group(2))
                        version_name = package_match.group(3)

                    # Extract SDK versions
                    sdk_match = re.search(r"sdkVersion:'(\d+)'", output)
                    if sdk_match:
                        min_sdk = int(sdk_match.group(1))

                    target_sdk_match = re.search(r"targetSdkVersion:'(\d+)'", output)
                    if target_sdk_match:
                        target_sdk = int(target_sdk_match.group(1))

                except Exception as e:
                    self.logger.warning(f"Failed to extract APK info with aapt: {e!s}")

        except Exception as e:
            self.logger.error(f"Error extracting APK info: {e!s}")

        return (package_name, version_name, version_code, min_sdk, target_sdk)

    async def _extract_native_libraries(self, apk_path: str, extract_dir: str) -> List[str]:
        """Extract native libraries (.so files) from an APK.

        Args:
            apk_path: Path to the APK file
            extract_dir: Directory to extract libraries to

        Returns:
            List of paths to extracted .so files
        """
        so_files = []

        try:
            # Create libs directory
            libs_dir = os.path.join(extract_dir, "libs")
            os.makedirs(libs_dir, exist_ok=True)

            # Extract .so files from APK
            with zipfile.ZipFile(apk_path, "r") as apk_zip:
                # Find all .so files
                so_entries = [entry for entry in apk_zip.namelist() if entry.endswith(".so")]

                # Extract each library
                for entry in so_entries:
                    # Get base filename
                    filename = os.path.basename(entry)

                    # Get architecture from path (lib/armeabi-v7a/libfoo.so -> armeabi-v7a)
                    parts = entry.split("/")
                    if len(parts) >= 3 and parts[0] == "lib":
                        arch = parts[1]

                        # Create architecture directory
                        arch_dir = os.path.join(libs_dir, arch)
                        os.makedirs(arch_dir, exist_ok=True)

                        # Extract the library
                        out_path = os.path.join(arch_dir, filename)
                        with apk_zip.open(entry) as src, open(out_path, "wb") as dst:
                            dst.write(src.read())

                        so_files.append(out_path)

        except Exception as e:
            self.logger.error(f"Error extracting native libraries: {e!s}")

        return so_files

    async def _analyze_with_androguard(self, apk_path: str, result: JNIAnalysisResult) -> None:
        """Analyze an APK for JNI mappings using Androguard.

        Args:
            apk_path: Path to the APK file
            result: Analysis result object to populate
        """
        try:
            # Load the APK
            apk_obj = apk.APK(apk_path)
            dex_objs = dvm.DalvikVMFormat(apk_obj.get_dex())
            analysis_obj = analysis.Analysis(dex_objs)

            # Find Java classes with native methods
            native_methods = []
            java_classes_with_natives = set()

            # Iterate through all classes
            for java_class in dex_objs.get_classes():
                class_name = java_class.get_name()

                # Check each method in the class
                for method in java_class.get_methods():
                    # Check if method is native
                    if method.get_access_flags() & 0x0100:  # 0x0100 is ACC_NATIVE
                        java_classes_with_natives.add(class_name)

                        # Get method details
                        method_name = method.get_name()
                        method_signature = method.get_descriptor()

                        # Check if method is synchronized
                        is_synchronized = bool(
                            method.get_access_flags() & 0x0020
                        )  # 0x0020 is ACC_SYNCHRONIZED

                        # Check if method is static
                        is_static = bool(method.get_access_flags() & 0x0008)  # 0x0008 is ACC_STATIC

                        # Get access flags
                        access_flags = []
                        if method.get_access_flags() & 0x0001:  # ACC_PUBLIC
                            access_flags.append("public")
                        if method.get_access_flags() & 0x0002:  # ACC_PRIVATE
                            access_flags.append("private")
                        if method.get_access_flags() & 0x0004:  # ACC_PROTECTED
                            access_flags.append("protected")
                        if is_static:
                            access_flags.append("static")
                        if is_synchronized:
                            access_flags.append("synchronized")

                        # Determine native function name
                        native_function = f"Java_{class_name.replace('/', '_').replace(';', '').replace('$', '_00024')}_{method_name}"

                        # Add the native method to the list
                        native_methods.append(
                            {
                                "class_name": class_name,
                                "method_name": method_name,
                                "method_signature": method_signature,
                                "is_synchronized": is_synchronized,
                                "is_static": is_static,
                                "access_flags": access_flags,
                                "native_function": native_function,
                            }
                        )

            # Find System.loadLibrary calls
            load_library_calls = []

            # Get external classes from analysis object
            external_classes = analysis_obj.get_external_classes()

            # Find System class
            system_class = None
            for ext_class in external_classes:
                if ext_class.name == "Ljava/lang/System;":
                    system_class = ext_class
                    break

            if system_class:
                # Find loadLibrary method
                load_library_method = None
                for method in system_class.get_methods():
                    if method.name == "loadLibrary":
                        load_library_method = method
                        break

                if load_library_method:
                    # Find cross-references to loadLibrary
                    xrefs = analysis_obj.xref_from(load_library_method)

                    for xref_class, xref_method, offset in xrefs:
                        # Try to get the library name from the method call
                        try:
                            instructions = xref_method.get_instructions()
                            for i, instruction in enumerate(instructions):
                                if instruction.get_op_value() == 0x71:  # invoke-static
                                    if i > 0:
                                        prev_instruction = instructions[i - 1]
                                        if prev_instruction.get_op_value() in (
                                            0x1A,
                                            0x1B,
                                        ):  # const-string or const-string/jumbo
                                            library_name = prev_instruction.get_string()

                                            # Add to load library calls
                                            load_library_calls.append(
                                                {
                                                    "library_name": library_name,
                                                    "class_name": xref_class.name,
                                                    "method_name": xref_method.name,
                                                    "source_file": (
                                                        xref_class.source_file
                                                        if hasattr(xref_class, "source_file")
                                                        else None
                                                    ),
                                                }
                                            )
                        except Exception as e:
                            self.logger.debug(
                                f"Failed to extract library name from method call: {e!s}"
                            )

            # Create JNI function mappings
            function_mappings = []
            for method in native_methods:
                # Determine the most likely library
                native_library = "unknown.so"

                # Normalized class name
                normalized_class = method["class_name"].replace("/", ".").replace(";", "")

                # Try to find the appropriate library
                for call in load_library_calls:
                    # If library is loaded in the same class, it's likely to be the one
                    if (
                        call["class_name"]
                        .replace("/", ".")
                        .replace(";", "")
                        .startswith(normalized_class)
                    ):
                        native_library = f"lib{call['library_name']}.so"
                        break

                # Create mapping
                mapping = JNIFunctionMapping(
                    java_class=normalized_class,
                    java_method=method["method_name"],
                    java_signature=method["method_signature"],
                    native_function=method["native_function"],
                    native_library=native_library,
                    is_synchronized=method["is_synchronized"],
                    is_static=method["is_static"],
                    access_flags=method["access_flags"],
                )

                function_mappings.append(mapping)

            # Update result
            result.java_classes_with_natives = list(java_classes_with_natives)
            result.function_mappings = function_mappings
            result.load_library_calls = load_library_calls

        except Exception as e:
            self.logger.error(f"Error analyzing APK with Androguard: {e!s}")

    async def _analyze_with_subprocess(
        self, apk_path: str, extract_dir: str, result: JNIAnalysisResult
    ) -> None:
        """Analyze an APK for JNI mappings using subprocess commands.

        Args:
            apk_path: Path to the APK file
            extract_dir: Directory to extract files to
            result: Analysis result object to populate
        """
        try:
            # Extract APK contents
            classes_dex_path = os.path.join(extract_dir, "classes.dex")

            # Extract classes.dex
            with zipfile.ZipFile(apk_path, "r") as apk_zip:
                try:
                    with apk_zip.open("classes.dex") as src, open(classes_dex_path, "wb") as dst:
                        dst.write(src.read())
                except Exception as e:
                    self.logger.warning(f"Failed to extract classes.dex: {e!s}")
                    return

            # Use dexdump to extract method information
            try:
                process = await asyncio.create_subprocess_exec(
                    "dexdump",
                    classes_dex_path,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await process.communicate()
                dexdump_output = stdout.decode()

                # Parse dexdump output to find native methods
                java_classes_with_natives = set()
                current_class = None
                native_methods = []

                for line in dexdump_output.splitlines():
                    # Track current class
                    class_match = re.search(r"Class descriptor\s+: '(.*)'", line)
                    if class_match:
                        current_class = class_match.group(1)
                        continue

                    # Check for native methods
                    if current_class and "flags: ACCESS_NATIVE" in line:
                        # Add to classes with natives
                        java_classes_with_natives.add(current_class)

                        # Try to extract method name and signature
                        method_name = None
                        method_sig = None

                        # Look for method name
                        name_match = re.search(r"name\s+: '(.*)'", line)
                        if name_match:
                            method_name = name_match.group(1)

                        # Look for method signature
                        sig_match = re.search(r"descriptor: '(.*)'", line)
                        if sig_match:
                            method_sig = sig_match.group(1)

                        # If we have name and signature
                        if method_name and method_sig:
                            # Determine access flags
                            is_static = "ACCESS_STATIC" in line
                            is_synchronized = "ACCESS_SYNCHRONIZED" in line

                            access_flags = []
                            if "ACCESS_PUBLIC" in line:
                                access_flags.append("public")
                            if "ACCESS_PRIVATE" in line:
                                access_flags.append("private")
                            if "ACCESS_PROTECTED" in line:
                                access_flags.append("protected")
                            if is_static:
                                access_flags.append("static")
                            if is_synchronized:
                                access_flags.append("synchronized")

                            # Generate native function name
                            native_function = f"Java_{current_class.replace('/', '_').replace(';', '').replace('$', '_00024')}_{method_name}"

                            # Add to native methods
                            native_methods.append(
                                {
                                    "class_name": current_class,
                                    "method_name": method_name,
                                    "method_signature": method_sig,
                                    "is_synchronized": is_synchronized,
                                    "is_static": is_static,
                                    "access_flags": access_flags,
                                    "native_function": native_function,
                                }
                            )

                # Create JNI function mappings
                function_mappings = []
                for method in native_methods:
                    # Since we don't have a reliable way to determine the library,
                    # we'll guess based on the native libraries present
                    native_library = "unknown.so"

                    # If only one library is present, it's likely to be the one
                    if len(result.jni_libraries) == 1:
                        native_library = result.jni_libraries[0]

                    # Create mapping
                    mapping = JNIFunctionMapping(
                        java_class=method["class_name"].replace("/", ".").replace(";", ""),
                        java_method=method["method_name"],
                        java_signature=method["method_signature"],
                        native_function=method["native_function"],
                        native_library=native_library,
                        is_synchronized=method["is_synchronized"],
                        is_static=method["is_static"],
                        access_flags=method["access_flags"],
                    )

                    function_mappings.append(mapping)

                # Update result
                result.java_classes_with_natives = list(java_classes_with_natives)
                result.function_mappings = function_mappings

            except Exception as e:
                self.logger.warning(f"Failed to analyze DEX with dexdump: {e!s}")
                return

            # Try to find System.loadLibrary calls
            try:
                # Decompile the APK (if jadx is available)
                jadx_output_dir = os.path.join(extract_dir, "jadx_output")
                os.makedirs(jadx_output_dir, exist_ok=True)

                # Check if jadx is available
                try:
                    process = await asyncio.create_subprocess_exec(
                        "jadx",
                        "--version",
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    await process.communicate()

                    # Run jadx
                    process = await asyncio.create_subprocess_exec(
                        "jadx",
                        "-d",
                        jadx_output_dir,
                        apk_path,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    await process.communicate()

                    # Find Java files
                    java_files = []
                    for root, dirs, files in os.walk(jadx_output_dir):
                        for file in files:
                            if file.endswith(".java"):
                                java_files.append(os.path.join(root, file))

                    # Search for System.loadLibrary calls
                    load_library_calls = []
                    for java_file in java_files:
                        with open(java_file, errors="ignore", encoding="utf-8") as f:
                            try:
                                content = f.read()

                                # Look for System.loadLibrary calls
                                matches = re.finditer(
                                    r'System\.loadLibrary\(\s*"([^"]+)"\s*\)', content
                                )

                                for match in matches:
                                    library_name = match.group(1)

                                    # Get class name from file path
                                    rel_path = os.path.relpath(java_file, jadx_output_dir)
                                    class_name = os.path.splitext(rel_path)[0].replace(os.sep, ".")

                                    # Add to load library calls
                                    load_library_calls.append(
                                        {
                                            "library_name": library_name,
                                            "class_name": class_name,
                                            "method_name": "unknown",  # Cannot easily determine the method
                                            "source_file": rel_path,
                                        }
                                    )
                            except Exception as e:
                                self.logger.debug(f"Error reading Java file {java_file}: {e!s}")

                    # Update result
                    result.load_library_calls = load_library_calls

                    # Update mappings with library info
                    for mapping in result.function_mappings:
                        # Try to find the appropriate library
                        for call in load_library_calls:
                            # If library is loaded in the same class, it's likely to be the one
                            if mapping.java_class.startswith(call["class_name"]):
                                mapping.native_library = f"lib{call['library_name']}.so"
                                break

                except Exception as e:
                    self.logger.debug(f"jadx is not available or failed: {e!s}")

            except Exception as e:
                self.logger.debug(f"Failed to find System.loadLibrary calls: {e!s}")

        except Exception as e:
            self.logger.error(f"Error analyzing APK with subprocess: {e!s}")

    async def _analyze_native_libraries(
        self, so_files: List[str], result: JNIAnalysisResult
    ) -> None:
        """Analyze native libraries for JNI-related information.

        Args:
            so_files: List of paths to .so files
            result: Analysis result object to populate
        """
        try:
            # Initialize SO library analyzer
            analyzer_options = {
                "deep_analysis": self.options.get("deep_analysis", False),
                "include_disassembly": self.options.get("include_code_snippets", False),
                "detect_vulnerabilities": True,
            }
            so_analyzer = SOLibraryAnalyzer(analyzer_options)

            # Analyze each SO file
            for so_file in so_files:
                self.logger.info(f"Analyzing native library: {so_file}")
                so_result = await so_analyzer.analyze_file(so_file)

                # Store the analysis result
                library_name = os.path.basename(so_file)
                result.so_analysis_results[library_name] = so_result

                # Update JNI function mappings with native addresses
                for func in so_result.jni_functions:
                    for mapping in result.function_mappings:
                        if mapping.native_function == func.name:
                            mapping.native_address = func.address
                            mapping.native_library = library_name

        except Exception as e:
            self.logger.error(f"Error analyzing native libraries: {e!s}")

    async def _detect_issues(self, result: JNIAnalysisResult) -> None:
        """Detect potential issues in JNI implementation.

        Args:
            result: Analysis result object to populate
        """
        try:
            issues = []

            # Check for JNI issues

            # 1. Missing error checking in JNI functions
            missing_error_checks = []
            for lib_name, so_result in result.so_analysis_results.items():
                for func in so_result.jni_functions:
                    # Check for common JNI error checking patterns in disassembly
                    has_error_check = False

                    # Check if we have code snippets to analyze
                    if func.code_snippets and "disassembly" in func.code_snippets:
                        disasm = func.code_snippets["disassembly"]

                        # Look for error checking patterns
                        if re.search(
                            r"(CheckJNIEnv|ExceptionCheck|ExceptionOccurred|ThrowNew)", disasm
                        ):
                            has_error_check = True

                    if not has_error_check:
                        # Find corresponding mapping
                        for mapping in result.function_mappings:
                            if mapping.native_function == func.name:
                                missing_error_checks.append(mapping)
                                break

            # Add issues for missing error checks
            for mapping in missing_error_checks:
                issue = JNIIssue(
                    type="Missing JNI Error Checking",
                    severity="medium",
                    description="The JNI function does not appear to check for Java exceptions or errors, which could lead to crashes or unexpected behavior.",
                    function_mapping=mapping,
                    confidence=0.7,
                    remediation="Add appropriate error checking using env->ExceptionCheck() or env->ExceptionOccurred() after JNI calls that might throw exceptions.",
                    cwe_id="CWE-754",  # Improper Check for Exceptional Condition
                )
                issues.append(issue)

            # 2. Thread safety issues in JNI
            for mapping in result.function_mappings:
                if not mapping.is_synchronized and not mapping.is_static:
                    # Non-synchronized, non-static native methods might have thread safety issues
                    issue = JNIIssue(
                        type="Potential Thread Safety Issue",
                        severity="low",
                        description="Non-synchronized, non-static native method might be called from multiple threads, causing potential thread safety issues.",
                        function_mapping=mapping,
                        confidence=0.5,
                        remediation="Consider adding 'synchronized' keyword to the native method declaration, or implement thread safety mechanisms in the native code.",
                        cwe_id="CWE-662",  # Improper Synchronization
                    )
                    issues.append(issue)

            # 3. Potentially dangerous JNI functions
            dangerous_functions = {
                "GetStringUTFChars": "Function doesn't check for NULL and doesn't automatically release memory.",
                "GetStringChars": "Function doesn't check for NULL and doesn't automatically release memory.",
                "GetByteArrayElements": "Function doesn't check for NULL and doesn't automatically release memory.",
                "GetIntArrayElements": "Function doesn't check for NULL and doesn't automatically release memory.",
                "GetLongArrayElements": "Function doesn't check for NULL and doesn't automatically release memory.",
                "GetObjectArrayElement": "Function might return NULL if array element is null.",
                "NewStringUTF": "Function might return NULL if memory allocation fails.",
                "NewByteArray": "Function might return NULL if memory allocation fails.",
                "FindClass": "Function might return NULL and throw NoClassDefFoundError.",
                "GetMethodID": "Function might return NULL and throw NoSuchMethodError.",
                "GetFieldID": "Function might return NULL and throw NoSuchFieldError.",
            }

            for lib_name, so_result in result.so_analysis_results.items():
                for func in so_result.jni_functions:
                    # Check if we have code snippets to analyze
                    if func.code_snippets and "disassembly" in func.code_snippets:
                        disasm = func.code_snippets["disassembly"]

                        # Look for dangerous JNI functions
                        for dangerous_func, description in dangerous_functions.items():
                            if re.search(r"\b" + re.escape(dangerous_func) + r"\b", disasm):
                                # Find corresponding mapping
                                for mapping in result.function_mappings:
                                    if mapping.native_function == func.name:
                                        issue = JNIIssue(
                                            type=f"Use of Potentially Dangerous JNI Function: {dangerous_func}",
                                            severity="medium",
                                            description=f"The JNI function uses {dangerous_func}, which {description}",
                                            function_mapping=mapping,
                                            confidence=0.6,
                                            remediation=f"Ensure proper error checking and resource management when using {dangerous_func}.",
                                            cwe_id="CWE-404",  # Improper Resource Shutdown or Release
                                        )
                                        issues.append(issue)
                                        break

            # 4. Vulnerabilities in native code
            for lib_name, so_result in result.so_analysis_results.items():
                for vuln in so_result.vulnerabilities:
                    # Check if the vulnerability is in a JNI function
                    affected_mapping = None
                    if vuln.function_name:
                        for mapping in result.function_mappings:
                            if (
                                mapping.native_function == vuln.function_name
                                and mapping.native_library == lib_name
                            ):
                                affected_mapping = mapping
                                break

                    issue = JNIIssue(
                        type=f"Native Code Vulnerability: {vuln.type}",
                        severity=vuln.severity,
                        description=vuln.description,
                        function_mapping=affected_mapping,
                        confidence=vuln.confidence,
                        remediation=vuln.remediation,
                    )
                    issues.append(issue)

            # 5. Improper library loading
            static_block_found = False
            for call in result.load_library_calls:
                # Check if any System.loadLibrary call is made in a static initializer block
                if call.get("method_name", "") == "<clinit>":
                    static_block_found = True
                    break

            if not static_block_found and result.load_library_calls:
                issue = JNIIssue(
                    type="Improper Library Loading",
                    severity="low",
                    description="Native libraries are not loaded in a static initializer block, which might cause issues with certain class loaders or in multithreaded environments.",
                    confidence=0.5,
                    remediation="Load native libraries in a static initializer block to ensure they are loaded exactly once when the class is loaded.",
                    cwe_id="CWE-1059",  # Insufficient Technical Documentation
                )
                issues.append(issue)

            # Add detected issues to result
            result.issues.extend(issues)

        except Exception as e:
            self.logger.error(f"Error detecting JNI issues: {e!s}")

    async def batch_analyze(self, apk_paths: List[str]) -> Dict[str, JNIAnalysisResult]:
        """Analyze multiple APK files in batch.

        Args:
            apk_paths: List of paths to APK files

        Returns:
            Dictionary mapping APK paths to analysis results
        """
        results = {}

        # Create tasks for each APK
        tasks = []
        for apk_path in apk_paths:
            tasks.append(self.analyze_apk(apk_path))

        # Run tasks concurrently
        completed_results = await asyncio.gather(*tasks, return_exceptions=True)

        # Process results
        for i, apk_path in enumerate(apk_paths):
            result = completed_results[i]
            if isinstance(result, Exception):
                self.logger.error(f"Failed to analyze {apk_path}: {result!s}")
                continue

            results[apk_path] = result

        return results
