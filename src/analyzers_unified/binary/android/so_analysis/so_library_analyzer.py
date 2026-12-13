"""
SO library analyzer for Android native libraries.

This module provides comprehensive analysis capabilities for Android SO libraries,
including symbol resolution, vulnerability detection, and security assessment.
"""

import asyncio
import enum
import hashlib
import json
import logging
import math
import os
import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# Optional imports with fallback mechanisms
try:
    import lief

    HAVE_LIEF = True
except ImportError:
    HAVE_LIEF = False

try:
    from src.analyzers_unified.adapters.radare2.pool import R2Pool

    HAVE_R2 = True
except ImportError:
    R2Pool = None
    HAVE_R2 = False

try:
    from capstone import (
        CS_ARCH_ARM,
        CS_ARCH_ARM64,
        CS_ARCH_X86,
        CS_MODE_32,
        CS_MODE_64,
        CS_MODE_ARM,
        CS_MODE_THUMB,
        Cs,
    )

    HAVE_CAPSTONE = True
except ImportError:
    HAVE_CAPSTONE = False


class SOLibraryType(enum.Enum):
    """Enumeration of SO library types based on functionality."""

    CRYPTO = "crypto"
    MEDIA = "media"
    NETWORK = "network"
    UI = "ui"
    DATABASE = "database"
    UTILITY = "utility"
    SECURITY = "security"
    UNKNOWN = "unknown"


@dataclass
class SOFunction:
    """Represents a function in an SO library."""

    name: str
    address: int
    size: Optional[int] = None
    is_exported: bool = False
    is_imported: bool = False
    has_jni_signature: bool = False
    attributes: Dict[str, Any] = field(default_factory=dict)
    cross_references: List[int] = field(default_factory=list)
    basic_blocks: List[Dict[str, Any]] = field(default_factory=list)
    security_flags: List[str] = field(default_factory=list)
    code_snippets: Dict[str, str] = field(default_factory=dict)


@dataclass
class SOVulnerability:
    """Represents a potential vulnerability in an SO library."""

    type: str
    function_name: Optional[str] = None
    address: Optional[int] = None
    description: str = ""
    severity: str = "medium"  # low, medium, high, critical
    confidence: float = 0.5  # 0.0 to 1.0
    evidence: Dict[str, Any] = field(default_factory=dict)
    remediation: str = ""
    cvss_score: Optional[float] = None


@dataclass
class SOLibraryAnalysisResult:
    """Results of SO library analysis."""

    file_path: str
    file_name: str
    file_size: int
    md5: str
    sha1: str
    sha256: str
    architecture: str
    library_type: SOLibraryType = SOLibraryType.UNKNOWN
    exported_functions: List[SOFunction] = field(default_factory=list)
    imported_functions: List[SOFunction] = field(default_factory=list)
    jni_functions: List[SOFunction] = field(default_factory=list)
    dynamic_symbols: List[Dict[str, Any]] = field(default_factory=list)
    static_symbols: List[Dict[str, Any]] = field(default_factory=list)
    sections: List[Dict[str, Any]] = field(default_factory=list)
    strings: List[Dict[str, Any]] = field(default_factory=list)
    vulnerabilities: List[SOVulnerability] = field(default_factory=list)
    dependencies: List[str] = field(default_factory=list)
    security_features: Dict[str, bool] = field(default_factory=dict)
    analysis_time: float = 0.0
    analysis_date: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> Dict[str, Any]:
        """Convert the analysis result to a dictionary."""
        result = {
            "file_info": {
                "file_path": self.file_path,
                "file_name": self.file_name,
                "file_size": self.file_size,
                "md5": self.md5,
                "sha1": self.sha1,
                "sha256": self.sha256,
                "architecture": self.architecture,
                "library_type": self.library_type.value,
            },
            "functions": {
                "exported": [self._function_to_dict(f) for f in self.exported_functions],
                "imported": [self._function_to_dict(f) for f in self.imported_functions],
                "jni": [self._function_to_dict(f) for f in self.jni_functions],
            },
            "symbols": {"dynamic": self.dynamic_symbols, "static": self.static_symbols},
            "vulnerabilities": [self._vuln_to_dict(v) for v in self.vulnerabilities],
            "sections": self.sections,
            "strings": self.strings,
            "dependencies": self.dependencies,
            "security_features": self.security_features,
            "analysis_metadata": {
                "analysis_time": self.analysis_time,
                "analysis_date": self.analysis_date,
            },
        }
        return result

    def _function_to_dict(self, func: SOFunction) -> Dict[str, Any]:
        """Convert an SOFunction to a dictionary."""
        return {
            "name": func.name,
            "address": func.address,
            "size": func.size,
            "is_exported": func.is_exported,
            "is_imported": func.is_imported,
            "has_jni_signature": func.has_jni_signature,
            "attributes": func.attributes,
            "cross_references": func.cross_references,
            "basic_blocks": func.basic_blocks,
            "security_flags": func.security_flags,
            "code_snippets": func.code_snippets,
        }

    def _vuln_to_dict(self, vuln: SOVulnerability) -> Dict[str, Any]:
        """Convert an SOVulnerability to a dictionary."""
        return {
            "type": vuln.type,
            "function_name": vuln.function_name,
            "address": vuln.address,
            "description": vuln.description,
            "severity": vuln.severity,
            "confidence": vuln.confidence,
            "evidence": vuln.evidence,
            "remediation": vuln.remediation,
            "cvss_score": vuln.cvss_score,
        }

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
        report.append(f"SO LIBRARY ANALYSIS REPORT: {self.file_name}")
        report.append("=" * 80)
        report.append("")

        # File information
        report.append("FILE INFORMATION")
        report.append("-" * 50)
        report.append(f"Path: {self.file_path}")
        report.append(f"Size: {self.file_size} bytes")
        report.append(f"MD5: {self.md5}")
        report.append(f"SHA-1: {self.sha1}")
        report.append(f"SHA-256: {self.sha256}")
        report.append(f"Architecture: {self.architecture}")
        report.append(f"Library Type: {self.library_type.value}")
        report.append("")

        # Security features
        report.append("SECURITY FEATURES")
        report.append("-" * 50)
        for feature, enabled in self.security_features.items():
            report.append(f"{feature}: {'Yes' if enabled else 'No'}")
        report.append("")

        # Functions
        report.append("FUNCTIONS")
        report.append("-" * 50)
        report.append(f"Exported Functions: {len(self.exported_functions)}")
        report.append(f"Imported Functions: {len(self.imported_functions)}")
        report.append(f"JNI Functions: {len(self.jni_functions)}")
        report.append("")

        # JNI Functions Detail
        if self.jni_functions:
            report.append("JNI FUNCTIONS")
            report.append("-" * 50)
            for func in self.jni_functions:
                report.append(f"- {func.name} (0x{func.address:x})")
                if func.security_flags:
                    report.append(f"  Security Flags: {', '.join(func.security_flags)}")
            report.append("")

        # Vulnerabilities
        if self.vulnerabilities:
            report.append("VULNERABILITIES")
            report.append("-" * 50)
            for vuln in self.vulnerabilities:
                report.append(
                    f"- {vuln.type} ({vuln.severity.upper()}, confidence: {vuln.confidence:.2f})"
                )
                if vuln.function_name:
                    report.append(f"  Function: {vuln.function_name}")
                report.append(f"  Description: {vuln.description}")
                report.append(f"  Remediation: {vuln.remediation}")
                if vuln.cvss_score:
                    report.append(f"  CVSS Score: {vuln.cvss_score}")
                report.append("")

        # Dependencies
        if self.dependencies:
            report.append("DEPENDENCIES")
            report.append("-" * 50)
            for dep in self.dependencies:
                report.append(f"- {dep}")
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
        report.append(f"# SO Library Analysis Report: {self.file_name}")
        report.append("")

        # File information
        report.append("## File Information")
        report.append("")
        report.append(f"- **Path**: {self.file_path}")
        report.append(f"- **Size**: {self.file_size} bytes")
        report.append(f"- **MD5**: {self.md5}")
        report.append(f"- **SHA-1**: {self.sha1}")
        report.append(f"- **SHA-256**: {self.sha256}")
        report.append(f"- **Architecture**: {self.architecture}")
        report.append(f"- **Library Type**: {self.library_type.value}")
        report.append("")

        # Security features
        report.append("## Security Features")
        report.append("")
        report.append("| Feature | Status |")
        report.append("| ------- | ------ |")
        for feature, enabled in self.security_features.items():
            report.append(f"| {feature} | {'✅' if enabled else '❌'} |")
        report.append("")

        # Functions
        report.append("## Functions Summary")
        report.append("")
        report.append(f"- **Exported Functions**: {len(self.exported_functions)}")
        report.append(f"- **Imported Functions**: {len(self.imported_functions)}")
        report.append(f"- **JNI Functions**: {len(self.jni_functions)}")
        report.append("")

        # JNI Functions Detail
        if self.jni_functions:
            report.append("## JNI Functions")
            report.append("")
            for func in self.jni_functions:
                report.append(f"### {func.name}")
                report.append(f"- **Address**: 0x{func.address:x}")
                if func.security_flags:
                    report.append(f"- **Security Flags**: {', '.join(func.security_flags)}")
                if func.code_snippets:
                    report.append("")
                    report.append("```c")
                    for snippet in func.code_snippets.values():
                        report.append(snippet)
                    report.append("```")
                report.append("")

        # Vulnerabilities
        if self.vulnerabilities:
            report.append("## Vulnerabilities")
            report.append("")
            for vuln in self.vulnerabilities:
                report.append(f"### {vuln.type} ({vuln.severity.upper()})")
                report.append("")
                if vuln.function_name:
                    report.append(f"- **Function**: {vuln.function_name}")
                report.append(f"- **Confidence**: {vuln.confidence:.2f}")
                report.append(f"- **Description**: {vuln.description}")
                report.append(f"- **Remediation**: {vuln.remediation}")
                if vuln.cvss_score:
                    report.append(f"- **CVSS Score**: {vuln.cvss_score}")
                report.append("")

        # Dependencies
        if self.dependencies:
            report.append("## Dependencies")
            report.append("")
            for dep in self.dependencies:
                report.append(f"- {dep}")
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
        # Using a simple HTML template with some basic styling
        html = []
        html.append("<!DOCTYPE html>")
        html.append("<html lang='en'>")
        html.append("<head>")
        html.append("    <meta charset='UTF-8'>")
        html.append("    <meta name='viewport' content='width=device-width, initial-scale=1.0'>")
        html.append(f"    <title>SO Library Analysis: {self.file_name}</title>")
        html.append("    <style>")
        html.append(
            "        body { font-family: Arial, sans-serif; margin: 20px; line-height: 1.6; }"
        )
        html.append("        h1, h2, h3 { color: #333; }")
        html.append("        .container { max-width: 1200px; margin: 0 auto; }")
        html.append("        .section { margin-bottom: 30px; }")
        html.append("        table { border-collapse: collapse; width: 100%; }")
        html.append("        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }")
        html.append("        th { background-color: #f2f2f2; }")
        html.append("        tr:nth-child(even) { background-color: #f9f9f9; }")
        html.append("        .vuln-critical { background-color: #ffdddd; }")
        html.append("        .vuln-high { background-color: #ffe0cc; }")
        html.append("        .vuln-medium { background-color: #ffffcc; }")
        html.append("        .vuln-low { background-color: #e6ffe6; }")
        html.append(
            "        .code { font-family: monospace; background-color: #f5f5f5; padding: 10px; border-radius: 5px; overflow-x: auto; }"
        )
        html.append("        .feature-enabled { color: green; font-weight: bold; }")
        html.append("        .feature-disabled { color: red; }")
        html.append("    </style>")
        html.append("</head>")
        html.append("<body>")
        html.append("<div class='container'>")

        # Header
        html.append(f"<h1>SO Library Analysis Report: {self.file_name}</h1>")

        # File information
        html.append("<div class='section'>")
        html.append("<h2>File Information</h2>")
        html.append("<table>")
        html.append("<tr><th>Attribute</th><th>Value</th></tr>")
        html.append(f"<tr><td>Path</td><td>{self.file_path}</td></tr>")
        html.append(f"<tr><td>Size</td><td>{self.file_size} bytes</td></tr>")
        html.append(f"<tr><td>MD5</td><td>{self.md5}</td></tr>")
        html.append(f"<tr><td>SHA-1</td><td>{self.sha1}</td></tr>")
        html.append(f"<tr><td>SHA-256</td><td>{self.sha256}</td></tr>")
        html.append(f"<tr><td>Architecture</td><td>{self.architecture}</td></tr>")
        html.append(f"<tr><td>Library Type</td><td>{self.library_type.value}</td></tr>")
        html.append("</table>")
        html.append("</div>")

        # Security features
        html.append("<div class='section'>")
        html.append("<h2>Security Features</h2>")
        html.append("<table>")
        html.append("<tr><th>Feature</th><th>Status</th></tr>")
        for feature, enabled in self.security_features.items():
            html.append("<tr>")
            html.append(f"<td>{feature}</td>")
            if enabled:
                html.append("<td class='feature-enabled'>Enabled</td>")
            else:
                html.append("<td class='feature-disabled'>Disabled</td>")
            html.append("</tr>")
        html.append("</table>")
        html.append("</div>")

        # Functions summary
        html.append("<div class='section'>")
        html.append("<h2>Functions Summary</h2>")
        html.append("<table>")
        html.append("<tr><th>Type</th><th>Count</th></tr>")
        html.append(f"<tr><td>Exported Functions</td><td>{len(self.exported_functions)}</td></tr>")
        html.append(f"<tr><td>Imported Functions</td><td>{len(self.imported_functions)}</td></tr>")
        html.append(f"<tr><td>JNI Functions</td><td>{len(self.jni_functions)}</td></tr>")
        html.append("</table>")
        html.append("</div>")

        # JNI Functions Detail
        if self.jni_functions:
            html.append("<div class='section'>")
            html.append("<h2>JNI Functions</h2>")
            html.append("<table>")
            html.append("<tr><th>Name</th><th>Address</th><th>Security Flags</th></tr>")
            for func in self.jni_functions:
                html.append("<tr>")
                html.append(f"<td>{func.name}</td>")
                html.append(f"<td>0x{func.address:x}</td>")
                html.append(
                    f"<td>{', '.join(func.security_flags) if func.security_flags else '-'}</td>"
                )
                html.append("</tr>")
            html.append("</table>")

            # Code snippets
            for func in self.jni_functions:
                if func.code_snippets:
                    html.append(f"<h3>Code Snippet: {func.name}</h3>")
                    html.append("<div class='code'>")
                    for snippet_name, snippet in func.code_snippets.items():
                        html.append(f"<pre>{snippet}</pre>")
                    html.append("</div>")

            html.append("</div>")

        # Vulnerabilities
        if self.vulnerabilities:
            html.append("<div class='section'>")
            html.append("<h2>Vulnerabilities</h2>")
            html.append("<table>")
            html.append(
                "<tr><th>Type</th><th>Severity</th><th>Function</th><th>Confidence</th><th>CVSS</th></tr>"
            )

            for vuln in self.vulnerabilities:
                severity_class = f"vuln-{vuln.severity.lower()}"
                html.append(f"<tr class='{severity_class}'>")
                html.append(f"<td>{vuln.type}</td>")
                html.append(f"<td>{vuln.severity.upper()}</td>")
                html.append(f"<td>{vuln.function_name or '-'}</td>")
                html.append(f"<td>{vuln.confidence:.2f}</td>")
                html.append(f"<td>{vuln.cvss_score or '-'}</td>")
                html.append("</tr>")

            html.append("</table>")

            # Detailed vulnerability descriptions
            for i, vuln in enumerate(self.vulnerabilities):
                html.append(f"<h3>Vulnerability {i + 1}: {vuln.type}</h3>")
                html.append("<table>")
                html.append("<tr><th>Attribute</th><th>Value</th></tr>")
                html.append(f"<tr><td>Description</td><td>{vuln.description}</td></tr>")
                html.append(f"<tr><td>Remediation</td><td>{vuln.remediation}</td></tr>")
                html.append("</table>")

            html.append("</div>")

        # Dependencies
        if self.dependencies:
            html.append("<div class='section'>")
            html.append("<h2>Dependencies</h2>")
            html.append("<ul>")
            for dep in self.dependencies:
                html.append(f"<li>{dep}</li>")
            html.append("</ul>")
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


class SOLibraryAnalyzer:
    """Analyzer for Android SO libraries."""

    def __init__(self, options: Dict[str, Any] = None) -> None:
        """Initialize the SO library analyzer.

        Args:
            options: Configuration options for the analyzer
        """
        self.logger = logging.getLogger("SOLibraryAnalyzer")
        self.options = options or {}

        # Default options
        self.options.setdefault("deep_analysis", False)
        self.options.setdefault("include_disassembly", False)
        self.options.setdefault("detect_vulnerabilities", True)
        self.options.setdefault("temp_dir", None)
        self.options.setdefault("max_string_length", 1000)
        self.options.setdefault("timeout", 300)  # 5 minutes

        # Vulnerability patterns - These are simplified examples
        self.vulnerability_patterns = {
            "format_string": {
                "functions": ["printf", "sprintf", "fprintf", "snprintf"],
                "patterns": [r"%s.*%s", r"%[0-9]*s"],
                "severity": "high",
                "description": "Format string vulnerability that could lead to arbitrary memory reads or writes",
                "remediation": "Use controlled format strings without user input",
            },
            "buffer_overflow": {
                "functions": ["strcpy", "strcat", "gets", "sprintf"],
                "severity": "high",
                "description": "Buffer overflow vulnerability that could lead to memory corruption",
                "remediation": "Use safe alternatives like strncpy, strncat, fgets, snprintf with proper bounds checking",
            },
            "command_injection": {
                "functions": [
                    "system",
                    "popen",
                    "exec",
                    "execl",
                    "execlp",
                    "execle",
                    "execv",
                    "execvp",
                    "execvpe",
                ],
                "severity": "critical",
                "description": "Command injection vulnerability that could allow arbitrary command execution",
                "remediation": "Avoid using command execution functions with user input",
            },
            "memory_leak": {
                "functions": ["malloc", "calloc", "realloc"],
                "patterns": [r"malloc\s*\([^;]*\)[^;]*[^=][^f][^r][^e][^e][;]"],
                "severity": "medium",
                "description": "Potential memory leak where allocated memory is not freed",
                "remediation": "Ensure all allocated memory is properly freed",
            },
            "use_after_free": {
                "functions": ["free"],
                "patterns": [r"free\s*\([^;]*\)[^;]*[^=][^N][^U][^L][^L][;]"],
                "severity": "high",
                "description": "Use after free vulnerability that could lead to memory corruption",
                "remediation": "Set pointers to NULL after freeing them",
            },
            "integer_overflow": {
                "functions": ["malloc", "memcpy", "memset", "memmove"],
                "patterns": [r"[^n]malloc\s*\([^\)]+\*[^\)]+\)"],
                "severity": "medium",
                "description": "Integer overflow in allocation size calculation",
                "remediation": "Use safe arithmetic operations and size validation",
            },
            "hardcoded_credentials": {
                "patterns": [
                    r"password\s*=\s*[\"\'][^\"\'\n]{4,}[\"\']",
                    r"api\_key\s*=\s*[\"\'][^\"\'\n]{4,}[\"\']",
                    r"secret\s*=\s*[\"\'][^\"\'\n]{4,}[\"\']",
                ],
                "severity": "high",
                "description": "Hardcoded credentials found in the binary",
                "remediation": "Store sensitive credentials securely, not in source code",
            },
            "insecure_crypto": {
                "functions": ["DES_set_key", "RC4", "MD5", "SHA1"],
                "severity": "medium",
                "description": "Use of weak or outdated cryptographic algorithm",
                "remediation": "Use strong, modern cryptographic algorithms",
            },
        }

        # Library type detection patterns
        self.library_type_patterns = {
            SOLibraryType.CRYPTO: [
                r"crypt",
                r"aes",
                r"rsa",
                r"sha",
                r"md5",
                r"des",
                r"cipher",
                r"ssl",
                r"tls",
            ],
            SOLibraryType.MEDIA: [
                r"media",
                r"audio",
                r"video",
                r"codec",
                r"player",
                r"render",
                r"image",
                r"camera",
            ],
            SOLibraryType.NETWORK: [
                r"net",
                r"socket",
                r"http",
                r"connect",
                r"download",
                r"url",
                r"web",
                r"curl",
            ],
            SOLibraryType.UI: [
                r"ui",
                r"view",
                r"layout",
                r"render",
                r"draw",
                r"canvas",
                r"bitmap",
                r"graphics",
            ],
            SOLibraryType.DATABASE: [
                r"db",
                r"sql",
                r"sqlite",
                r"database",
                r"query",
                r"cursor",
                r"orm",
            ],
            SOLibraryType.UTILITY: [
                r"util",
                r"common",
                r"helper",
                r"utils",
                r"string",
                r"math",
                r"time",
                r"date",
            ],
            SOLibraryType.SECURITY: [
                r"secur",
                r"auth",
                r"encrypt",
                r"decrypt",
                r"sign",
                r"verify",
                r"obfuscate",
            ],
        }

        # Check for required tools
        if not HAVE_LIEF and not HAVE_R2:
            self.logger.warning(
                "Neither LIEF nor r2pipe is available. Analysis capabilities will be limited."
            )

    async def analyze_file(self, file_path: str) -> SOLibraryAnalysisResult:
        """Analyze an SO library file.

        Args:
            file_path: Path to the SO library file

        Returns:
            Analysis results
        """
        start_time = datetime.now()

        # Basic file info
        file_path = os.path.abspath(file_path)
        file_name = os.path.basename(file_path)
        file_size = os.path.getsize(file_path)

        # Calculate hashes
        md5, sha1, sha256 = await self._calculate_file_hashes(file_path)

        # Determine architecture
        architecture = await self._determine_architecture(file_path)

        # Initialize result object
        result = SOLibraryAnalysisResult(
            file_path=file_path,
            file_name=file_name,
            file_size=file_size,
            md5=md5,
            sha1=sha1,
            sha256=sha256,
            architecture=architecture,
        )

        # Perform basic analysis
        try:
            # Use LIEF if available
            if HAVE_LIEF:
                await self._analyze_with_lief(file_path, result)
            # Fall back to radare2 if available
            elif HAVE_R2:
                await self._analyze_with_radare2(file_path, result)
            # Use basic analysis with subprocess if neither is available
            else:
                await self._analyze_with_subprocess(file_path, result)

            # Analyze strings
            await self._analyze_strings(file_path, result)

            # Perform deeper analysis if requested
            if self.options.get("deep_analysis"):
                if HAVE_R2:
                    await self._deep_analyze_with_radare2(file_path, result)

                # Detect vulnerabilities if requested
                if self.options.get("detect_vulnerabilities"):
                    await self._detect_vulnerabilities(file_path, result)

            # Determine library type
            await self._determine_library_type(result)

            # Calculate analysis time
            end_time = datetime.now()
            result.analysis_time = (end_time - start_time).total_seconds()

            return result

        except Exception as e:
            self.logger.error(f"Error analyzing SO library {file_path}: {e!s}")
            # Complete partial results
            end_time = datetime.now()
            result.analysis_time = (end_time - start_time).total_seconds()
            return result

    async def _calculate_file_hashes(self, file_path: str) -> Tuple[str, str, str]:
        """Calculate MD5, SHA-1, and SHA-256 hashes of a file.

        Args:
            file_path: Path to the file

        Returns:
            Tuple of (md5, sha1, sha256) hash strings
        """
        md5_hash = hashlib.md5(usedforsecurity=False)
        sha1_hash = hashlib.sha1(usedforsecurity=False)
        sha256_hash = hashlib.sha256()

        with open(file_path, "rb") as f:
            # Read the file in chunks to handle large files
            for chunk in iter(lambda: f.read(4096), b""):
                md5_hash.update(chunk)
                sha1_hash.update(chunk)
                sha256_hash.update(chunk)

        return (md5_hash.hexdigest(), sha1_hash.hexdigest(), sha256_hash.hexdigest())

    async def _determine_architecture(self, file_path: str) -> str:
        """Determine the architecture of an SO library.

        Args:
            file_path: Path to the SO library

        Returns:
            Architecture string (e.g., "ARM", "ARM64", "x86", "x86_64")
        """
        if HAVE_LIEF:
            try:
                binary = lief.parse(file_path)
                if binary is None:
                    return "Unknown"

                arch = binary.header.machine_type
                if arch == lief.ELF.ARCH.ARM:
                    return "ARM"
                if arch == lief.ELF.ARCH.AARCH64:
                    return "ARM64"
                if arch == lief.ELF.ARCH.I386:
                    return "x86"
                if arch == lief.ELF.ARCH.X86_64:
                    return "x86_64"
                return str(arch)
            except Exception as e:
                self.logger.warning(f"Failed to determine architecture using LIEF: {e!s}")

        # Fall back to file command
        try:
            process = await asyncio.create_subprocess_exec(
                "file", file_path, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await process.communicate()
            output = stdout.decode()

            if "ARM" in output:
                if "64-bit" in output:
                    return "ARM64"
                return "ARM"
            if "Intel 80386" in output or "x86" in output and "64-bit" not in output:
                return "x86"
            if "x86-64" in output or "x86_64" in output:
                return "x86_64"
            if "MIPS" in output:
                return "MIPS"
            return "Unknown"
        except Exception as e:
            self.logger.warning(f"Failed to determine architecture using file command: {e!s}")
            return "Unknown"

    async def _analyze_with_lief(self, file_path: str, result: SOLibraryAnalysisResult) -> None:
        """Analyze an SO library using LIEF.

        Args:
            file_path: Path to the SO library
            result: Analysis result object to populate
        """
        try:
            binary = lief.parse(file_path)
            if binary is None:
                self.logger.warning(f"LIEF failed to parse {file_path}")
                return

            # Security features
            security_features = {}

            try:
                security_features["nx"] = (
                    binary.has(lief.ELF.SEGMENT_TYPES.GNU_STACK)
                    and not binary.get(lief.ELF.SEGMENT_TYPES.GNU_STACK).flags.x
                )
            except Exception:
                security_features["nx"] = False

            try:
                security_features["canary"] = any(
                    sym.name.startswith("__stack_chk_fail") for sym in binary.imported_symbols
                )
            except Exception:
                security_features["canary"] = False

            try:
                security_features["pie"] = binary.is_pie
            except Exception:
                security_features["pie"] = False

            try:
                security_features["relro"] = binary.has(lief.ELF.DYNAMIC_TAGS.BIND_NOW)
                security_features["full_relro"] = security_features["relro"] and "DT_BIND_NOW" in [
                    str(x.tag) for x in binary.dynamic_entries
                ]
            except Exception:
                security_features["relro"] = False
                security_features["full_relro"] = False

            result.security_features = security_features

            # Symbols
            for symbol in binary.symbols:
                sym_info = {
                    "name": symbol.name,
                    "address": symbol.value,
                    "size": symbol.size,
                    "type": str(symbol.type),
                    "visibility": str(symbol.visibility),
                    "binding": str(symbol.binding),
                }

                if symbol.type == lief.ELF.SYMBOL_TYPES.FUNC:
                    if symbol.binding == lief.ELF.SYMBOL_BINDINGS.GLOBAL and symbol.exported:
                        func = SOFunction(
                            name=symbol.name,
                            address=symbol.value,
                            size=symbol.size,
                            is_exported=True,
                        )

                        # Check if it's a JNI function
                        if symbol.name.startswith("Java_"):
                            func.has_jni_signature = True
                            result.jni_functions.append(func)
                        else:
                            result.exported_functions.append(func)

                    elif symbol.imported:
                        func = SOFunction(
                            name=symbol.name,
                            address=symbol.value,
                            size=symbol.size,
                            is_imported=True,
                        )
                        result.imported_functions.append(func)

                # Add to appropriate symbol list
                if symbol.imported:
                    result.dynamic_symbols.append(sym_info)
                else:
                    result.static_symbols.append(sym_info)

            # Sections
            for section in binary.sections:
                result.sections.append(
                    {
                        "name": section.name,
                        "size": section.size,
                        "virtual_address": section.virtual_address,
                        "flags": str(section.flags),
                        "entropy": section.entropy,
                    }
                )

            # Dependencies
            result.dependencies = [lib for lib in binary.libraries]

        except Exception as e:
            self.logger.error(f"Error in LIEF analysis of {file_path}: {e!s}")

    async def _analyze_with_radare2(self, file_path: str, result: SOLibraryAnalysisResult) -> None:
        """Analyze an SO library using radare2.

        Args:
            file_path: Path to the SO library
            result: Analysis result object to populate
        """
        try:
            _pool = R2Pool.get_instance()
            r2 = _pool.acquire(file_path)

            # Get sections
            sections = r2.cmdj("iSj")
            for section in sections:
                result.sections.append(
                    {
                        "name": section.get("name", ""),
                        "size": section.get("size", 0),
                        "virtual_address": section.get("vaddr", 0),
                        "flags": section.get("flags", ""),
                        "entropy": section.get("entropy", 0),
                    }
                )

            # Get imports
            imports = r2.cmdj("iij")
            for imp in imports:
                func = SOFunction(
                    name=imp.get("name", ""), address=imp.get("plt", 0), is_imported=True
                )
                result.imported_functions.append(func)

                # Add to dynamic symbols
                result.dynamic_symbols.append(
                    {
                        "name": imp.get("name", ""),
                        "address": imp.get("plt", 0),
                        "type": "FUNC" if imp.get("type", "") == "FUNC" else imp.get("type", ""),
                        "visibility": "DEFAULT",
                        "binding": "GLOBAL",
                    }
                )

            # Get exports
            exports = r2.cmdj("iEj")
            for exp in exports:
                func = SOFunction(
                    name=exp.get("name", ""),
                    address=exp.get("vaddr", 0),
                    size=exp.get("size", 0),
                    is_exported=True,
                )

                # Check if it's a JNI function
                if func.name.startswith("Java_"):
                    func.has_jni_signature = True
                    result.jni_functions.append(func)
                else:
                    result.exported_functions.append(func)

                # Add to static symbols
                result.static_symbols.append(
                    {
                        "name": exp.get("name", ""),
                        "address": exp.get("vaddr", 0),
                        "size": exp.get("size", 0),
                        "type": "FUNC",
                        "visibility": "DEFAULT",
                        "binding": "GLOBAL",
                    }
                )

            # Get libraries (dependencies)
            libs = r2.cmdj("ilj")
            for lib in libs:
                if "name" in lib:
                    result.dependencies.append(lib["name"])

            # Check security features
            security_features = {}

            # NX
            try:
                nx_info = r2.cmd("i~nx")
                security_features["nx"] = "true" in nx_info.lower()
            except Exception:
                security_features["nx"] = False

            # Canary
            try:
                canary_info = r2.cmd("i~canary")
                security_features["canary"] = "true" in canary_info.lower()
            except Exception:
                security_features["canary"] = False

            # PIE
            try:
                pie_info = r2.cmd("i~pic")
                security_features["pie"] = "true" in pie_info.lower()
            except Exception:
                security_features["pie"] = False

            # RELRO
            try:
                relro_info = r2.cmd("i~relro")
                security_features["relro"] = (
                    "partial" in relro_info.lower() or "full" in relro_info.lower()
                )
                security_features["full_relro"] = "full" in relro_info.lower()
            except Exception:
                security_features["relro"] = False
                security_features["full_relro"] = False

            result.security_features = security_features

            # Release connection back to pool
            _pool.release(r2)

        except Exception as e:
            self.logger.error(f"Error in radare2 analysis of {file_path}: {e!s}")

    async def _analyze_with_subprocess(
        self, file_path: str, result: SOLibraryAnalysisResult
    ) -> None:
        """Analyze an SO library using subprocess commands.

        Args:
            file_path: Path to the SO library
            result: Analysis result object to populate
        """
        try:
            # Get symbols using readelf
            try:
                process = await asyncio.create_subprocess_exec(
                    "readelf",
                    "-s",
                    file_path,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await process.communicate()
                symbols_output = stdout.decode()

                # Parse symbols
                for line in symbols_output.splitlines():
                    if ": " not in line or line.startswith("Symbol table"):
                        continue

                    parts = re.split(r"\s+", line.strip())
                    if len(parts) < 8:
                        continue

                    try:
                        # Extract fields from readelf output
                        name_idx = 7
                        name = parts[name_idx]
                        addr = int(parts[1], 16) if parts[1] != "" else 0
                        size = int(parts[2]) if parts[2] != "" else 0
                        binding = parts[4]
                        type_ = parts[3]

                        # Create symbol info
                        sym_info = {
                            "name": name,
                            "address": addr,
                            "size": size,
                            "type": type_,
                            "binding": binding,
                            "visibility": "DEFAULT",
                        }

                        # Classify function symbols
                        if type_ == "FUNC":
                            # Create function object
                            func = SOFunction(name=name, address=addr, size=size)

                            # Check if it's a JNI function
                            if name.startswith("Java_"):
                                func.has_jni_signature = True
                                func.is_exported = True
                                result.jni_functions.append(func)
                            elif binding == "GLOBAL":
                                func.is_exported = True
                                result.exported_functions.append(func)
                            else:
                                # Add to appropriate list
                                if "UND" in line:
                                    func.is_imported = True
                                    result.imported_functions.append(func)

                        # Add to symbol lists
                        if "UND" in line:
                            result.dynamic_symbols.append(sym_info)
                        else:
                            result.static_symbols.append(sym_info)

                    except Exception as e:
                        self.logger.debug(f"Error parsing symbol line '{line}': {e!s}")

            except Exception as e:
                self.logger.warning(f"Failed to analyze symbols with readelf: {e!s}")

            # Get sections using readelf
            try:
                process = await asyncio.create_subprocess_exec(
                    "readelf",
                    "-S",
                    file_path,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await process.communicate()
                sections_output = stdout.decode()

                # Parse sections
                for line in sections_output.splitlines():
                    if "[" not in line or "]" not in line:
                        continue

                    match = re.search(r"\[\s*(\d+)\]\s+(\S+)", line)
                    if not match:
                        continue

                    name = match.group(2)

                    # Extract additional info
                    addr_match = re.search(r"\s+([0-9a-f]+)\s+([0-9a-f]+)", line)
                    if addr_match:
                        addr = int(addr_match.group(1), 16)
                        size = int(addr_match.group(2), 16)
                    else:
                        addr = 0
                        size = 0

                    # Add section info
                    result.sections.append(
                        {
                            "name": name,
                            "size": size,
                            "virtual_address": addr,
                            "flags": "" if "ALLOC" not in line else "ALLOC",
                            "entropy": 0.0,  # Can't calculate entropy easily with subprocess
                        }
                    )

            except Exception as e:
                self.logger.warning(f"Failed to analyze sections with readelf: {e!s}")

            # Get dependencies using readelf
            try:
                process = await asyncio.create_subprocess_exec(
                    "readelf",
                    "-d",
                    file_path,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await process.communicate()
                deps_output = stdout.decode()

                # Parse dependencies
                for line in deps_output.splitlines():
                    if "NEEDED" not in line:
                        continue

                    match = re.search(r"Shared library: \[([^\]]+)\]", line)
                    if match:
                        result.dependencies.append(match.group(1))

            except Exception as e:
                self.logger.warning(f"Failed to analyze dependencies with readelf: {e!s}")

            # Check security features
            security_features = {}

            # Check NX
            try:
                process = await asyncio.create_subprocess_exec(
                    "readelf",
                    "-l",
                    file_path,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await process.communicate()
                nx_output = stdout.decode()

                security_features["nx"] = "GNU_STACK" in nx_output and "RWE" not in nx_output
            except Exception:
                security_features["nx"] = False

            # Check canary
            try:
                process = await asyncio.create_subprocess_exec(
                    "readelf",
                    "-s",
                    file_path,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await process.communicate()
                canary_output = stdout.decode()

                security_features["canary"] = "__stack_chk_fail" in canary_output
            except Exception:
                security_features["canary"] = False

            # Check PIE
            try:
                process = await asyncio.create_subprocess_exec(
                    "readelf",
                    "-h",
                    file_path,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await process.communicate()
                pie_output = stdout.decode()

                security_features["pie"] = "DYN" in pie_output and "EXEC" not in pie_output
            except Exception:
                security_features["pie"] = False

            # Check RELRO
            try:
                process = await asyncio.create_subprocess_exec(
                    "readelf",
                    "-d",
                    file_path,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await process.communicate()
                relro_output = stdout.decode()

                security_features["relro"] = (
                    "BIND_NOW" in relro_output or "GNU_RELRO" in relro_output
                )
                security_features["full_relro"] = (
                    "BIND_NOW" in relro_output and "GNU_RELRO" in relro_output
                )
            except Exception:
                security_features["relro"] = False
                security_features["full_relro"] = False

            result.security_features = security_features

        except Exception as e:
            self.logger.error(f"Error in subprocess analysis of {file_path}: {e!s}")

    async def _analyze_strings(self, file_path: str, result: SOLibraryAnalysisResult) -> None:
        """Extract and analyze strings from an SO library.

        Args:
            file_path: Path to the SO library
            result: Analysis result object to populate
        """
        try:
            # Use strings command
            process = await asyncio.create_subprocess_exec(
                "strings",
                "-a",
                "-tx",
                file_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()
            strings_output = stdout.decode()

            # Process strings
            string_list = []
            for line in strings_output.splitlines():
                if not line.strip():
                    continue

                # Parse strings output format: "offset string"
                parts = line.split(" ", 1)
                if len(parts) != 2:
                    continue

                try:
                    offset = int(parts[0], 16)
                    string_val = parts[1].strip()

                    # Skip very short strings
                    if len(string_val) <= 3:
                        continue

                    # Truncate very long strings
                    if len(string_val) > self.options.get("max_string_length", 1000):
                        string_val = (
                            string_val[: self.options.get("max_string_length", 1000)] + "..."
                        )

                    string_info = {
                        "value": string_val,
                        "offset": offset,
                        "is_url": bool(re.match(r"^https?://", string_val)),
                        "is_file_path": "/" in string_val and "." in string_val,
                    }

                    # Classify some common string types
                    if re.search(r"[A-Za-z0-9+/]{20,}={0,2}", string_val):
                        string_info["possible_encoding"] = "base64"
                    elif re.match(r"^[0-9a-fA-F]{40}$", string_val):
                        string_info["possible_encoding"] = "sha1"
                    elif re.match(r"^[0-9a-fA-F]{64}$", string_val):
                        string_info["possible_encoding"] = "sha256"
                    elif re.match(r"^[0-9a-fA-F]{32}$", string_val):
                        string_info["possible_encoding"] = "md5"

                    # Check for interesting strings
                    interesting = False

                    # URLs
                    if string_info.get("is_url"):
                        interesting = True
                        string_info["category"] = "url"

                    # File paths
                    elif string_info.get("is_file_path"):
                        interesting = True
                        string_info["category"] = "file_path"

                    # API keys and tokens
                    elif re.search(
                        r"api_?key|token|secret|password|auth", string_val, re.IGNORECASE
                    ):
                        interesting = True
                        string_info["category"] = "credential"

                    # IP addresses
                    elif re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", string_val):
                        interesting = True
                        string_info["category"] = "ip_address"

                    # Add interesting flag
                    string_info["interesting"] = interesting

                    string_list.append(string_info)

                except Exception as e:
                    self.logger.debug(f"Error parsing string line '{line}': {e!s}")

            # Sort strings by offset
            string_list.sort(key=lambda x: x["offset"])

            # Update result
            result.strings = string_list

        except Exception as e:
            self.logger.error(f"Error extracting strings from {file_path}: {e!s}")

    async def _deep_analyze_with_radare2(
        self, file_path: str, result: SOLibraryAnalysisResult
    ) -> None:
        """Perform deep analysis of an SO library using radare2.

        Args:
            file_path: Path to the SO library
            result: Analysis result object to populate
        """
        try:
            _pool = R2Pool.get_instance()
            r2 = _pool.acquire(file_path)

            # Analyze JNI functions in more detail
            for func in result.jni_functions:
                try:
                    # Seek to function address
                    r2.cmd(f"s {func.address}")

                    # Disassemble the function to get basic blocks
                    blocks = r2.cmdj("afbj")
                    func.basic_blocks = blocks if blocks else []

                    # Get cross-references
                    xrefs = r2.cmdj("axtj")
                    if xrefs:
                        func.cross_references = [xref.get("from", 0) for xref in xrefs]

                    # Check for security-relevant functions called by this function
                    calls = r2.cmdj("axfj")
                    if calls:
                        called_funcs = []
                        security_concerns = []

                        for call in calls:
                            if "name" in call:
                                called_name = call.get("name", "")
                                called_funcs.append(called_name)

                                # Check for security-related functions
                                if any(
                                    risk in called_name
                                    for risk in [
                                        "strcpy",
                                        "strcat",
                                        "gets",
                                        "system",
                                        "popen",
                                        "exec",
                                        "memcpy",
                                        "malloc",
                                        "free",
                                        "printf",
                                        "sprintf",
                                    ]
                                ):
                                    security_concerns.append(called_name)

                        if security_concerns:
                            func.security_flags.append("calls_risky_functions")
                            func.attributes["risky_calls"] = security_concerns

                    # Get disassembly for the function
                    if self.options.get("include_disassembly"):
                        disasm = r2.cmd(f"pdf @ {func.address}")
                        func.code_snippets["disassembly"] = disasm

                except Exception as e:
                    self.logger.warning(f"Error analyzing JNI function {func.name}: {e!s}")

            # Release connection back to pool
            _pool.release(r2)

        except Exception as e:
            self.logger.error(f"Error in deep radare2 analysis of {file_path}: {e!s}")

    async def _detect_vulnerabilities(
        self, file_path: str, result: SOLibraryAnalysisResult
    ) -> None:
        """Detect potential vulnerabilities in an SO library.

        Args:
            file_path: Path to the SO library
            result: Analysis result object to populate
        """
        try:
            # Vulnerability detection logic
            vulnerabilities = []

            # Check for vulnerabilities based on imported functions
            risky_imports = {}
            for func in result.imported_functions:
                for vuln_type, vuln_info in self.vulnerability_patterns.items():
                    if func.name in vuln_info.get("functions", []):
                        if vuln_type not in risky_imports:
                            risky_imports[vuln_type] = []
                        risky_imports[vuln_type].append(func.name)

            # Convert risky imports to vulnerabilities
            for vuln_type, risky_funcs in risky_imports.items():
                vuln_info = self.vulnerability_patterns[vuln_type]

                confidence = 0.5  # Default confidence
                if len(risky_funcs) > 2:
                    confidence = 0.7  # Higher confidence with more matches

                vulnerability = SOVulnerability(
                    type=vuln_type,
                    description=vuln_info.get("description", ""),
                    severity=vuln_info.get("severity", "medium"),
                    confidence=confidence,
                    remediation=vuln_info.get("remediation", ""),
                    evidence={"imported_functions": risky_funcs},
                )

                vulnerabilities.append(vulnerability)

            # Check for vulnerabilities in strings
            for vuln_type, vuln_info in self.vulnerability_patterns.items():
                if "patterns" not in vuln_info:
                    continue

                matched_strings = []
                for pattern in vuln_info["patterns"]:
                    for string_info in result.strings:
                        if re.search(pattern, string_info["value"], re.IGNORECASE):
                            matched_strings.append(
                                {"value": string_info["value"], "offset": string_info["offset"]}
                            )

                if matched_strings:
                    vulnerability = SOVulnerability(
                        type=vuln_type,
                        description=vuln_info.get("description", ""),
                        severity=vuln_info.get("severity", "medium"),
                        confidence=min(
                            0.5 + (len(matched_strings) * 0.1), 0.9
                        ),  # Increasing confidence with more matches
                        remediation=vuln_info.get("remediation", ""),
                        evidence={"matched_strings": matched_strings},
                    )

                    vulnerabilities.append(vulnerability)

            # Add detected vulnerabilities to result
            result.vulnerabilities.extend(vulnerabilities)

        except Exception as e:
            self.logger.error(f"Error detecting vulnerabilities in {file_path}: {e!s}")

    async def _determine_library_type(self, result: SOLibraryAnalysisResult) -> None:
        """Determine the type of SO library based on its name and contents.

        Args:
            result: Analysis result object to populate
        """
        try:
            # Initialize scores for each library type
            type_scores = {library_type: 0 for library_type in SOLibraryType}

            # Check filename
            filename = result.file_name.lower()
            for lib_type, patterns in self.library_type_patterns.items():
                for pattern in patterns:
                    if re.search(pattern, filename, re.IGNORECASE):
                        type_scores[lib_type] += 10  # High weight for filename match

            # Check function names
            all_functions = (
                result.exported_functions + result.imported_functions + result.jni_functions
            )
            for func in all_functions:
                for lib_type, patterns in self.library_type_patterns.items():
                    for pattern in patterns:
                        if re.search(pattern, func.name, re.IGNORECASE):
                            type_scores[lib_type] += 1

            # Check strings
            for string_info in result.strings:
                string_val = string_info["value"].lower()
                for lib_type, patterns in self.library_type_patterns.items():
                    for pattern in patterns:
                        if re.search(pattern, string_val, re.IGNORECASE):
                            type_scores[lib_type] += 0.5

            # Find the type with the highest score
            max_score = 0
            best_type = SOLibraryType.UNKNOWN

            for lib_type, score in type_scores.items():
                if score > max_score:
                    max_score = score
                    best_type = lib_type

            # Set the library type
            result.library_type = best_type

        except Exception as e:
            self.logger.error(f"Error determining library type: {e!s}")
            result.library_type = SOLibraryType.UNKNOWN

    async def batch_analyze(self, file_paths: List[str]) -> Dict[str, SOLibraryAnalysisResult]:
        """Analyze multiple SO library files in batch.

        Args:
            file_paths: List of paths to SO library files

        Returns:
            Dictionary mapping file paths to analysis results
        """
        results = {}

        # Create tasks for each file
        tasks = []
        for file_path in file_paths:
            tasks.append(self.analyze_file(file_path))

        # Run tasks concurrently
        completed_results = await asyncio.gather(*tasks, return_exceptions=True)

        # Process results
        for i, file_path in enumerate(file_paths):
            result = completed_results[i]
            if isinstance(result, Exception):
                self.logger.error(f"Failed to analyze {file_path}: {result!s}")
                continue

            results[file_path] = result

        return results
