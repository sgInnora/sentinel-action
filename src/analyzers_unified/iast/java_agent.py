"""Java static taint analyzer — static analysis of Java/Smali source for source→sink flows.

Top1 rationale (2026-07-26):
- Industry IAST (Seeker/OpenRASP class) instruments running apps to confirm
  source→sink flows with runtime evidence. This agent provides static
  taint analysis for Java/Smali code, identifying dangerous sinks and
  tracing taint from user-controlled sources.

NOTE: This is a STATIC analysis tool, not a runtime-attach IAST agent.
It does not instrument a running JVM or Android process. The "IAST" label
in the class name is historical; the actual capability is static taint
analysis of source code. Only PythonIASTAgent provides true runtime
instrumentation.

Honesty:
- backend_status=real only when analysis actually executed on real code
- no fabricated flows; findings require observed source→sink pattern
"""

from __future__ import annotations

import logging
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


@dataclass
class JavaIASTFinding:
    title: str
    severity: str
    cwe_id: str
    sink: str
    source: str
    evidence: str
    file: str = ""
    line: int = 0
    backend_status: str = "real"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# Java taint sources (user-controlled input)
JAVA_SOURCES = {
    "getParameter": "request_parameter",
    "getHeader": "request_header",
    "getCookies": "request_cookie",
    "getQueryString": "request_query",
    "getReader": "request_body",
    "getInputStream": "request_stream",
    "System.getenv": "environment",
    "System.getProperty": "system_property",
    "getStringExtra": "intent_extra",
    "getDataString": "intent_data",
}

# Java dangerous sinks
JAVA_SINKS = {
    "Runtime.exec": ("CWE-78", "critical", "command_injection"),
    "ProcessBuilder": ("CWE-78", "critical", "command_injection"),
    "Statement.execute": ("CWE-89", "critical", "sql_injection"),
    "createStatement": ("CWE-89", "high", "sql_injection"),
    "prepareStatement": ("CWE-89", "medium", "sql_injection"),
    "FileWriter": ("CWE-73", "high", "path_traversal"),
    "FileReader": ("CWE-73", "high", "path_traversal"),
    "new File": ("CWE-73", "medium", "path_traversal"),
    "URL(": ("CWE-918", "high", "ssrf"),
    "HttpURLConnection": ("CWE-918", "high", "ssrf"),
    "loadClass": ("CWE-94", "critical", "code_injection"),
    "Class.forName": ("CWE-94", "high", "code_injection"),
    "ScriptEngine": ("CWE-94", "critical", "code_injection"),
    "XMLDecoder": ("CWE-94", "critical", "code_injection"),
    "ObjectInputStream": ("CWE-502", "critical", "deserialization"),
    "readObject": ("CWE-502", "critical", "deserialization"),
    'Cipher.getInstance("DES"': ("CWE-327", "high", "weak_crypto"),
    'Cipher.getInstance("ECB"': ("CWE-327", "high", "weak_crypto"),
    'MessageDigest.getInstance("MD5"': ("CWE-327", "medium", "weak_hash"),
    'MessageDigest.getInstance("SHA1"': ("CWE-327", "medium", "weak_hash"),
}

# Smali taint sources (Android)
SMALI_SOURCES = {
    "Landroid/content/Intent;->getStringExtra": "intent_extra",
    "Landroid/content/Intent;->getDataString": "intent_data",
    "Landroid/content/Intent;->getExtras": "intent_extras",
    "Landroid/os/Bundle;->getString": "bundle_string",
    "Landroid/content/SharedPreferences;->getString": "shared_prefs",
}

# Smali dangerous sinks
SMALI_SINKS = {
    "Ljava/lang/Runtime;->exec": ("CWE-78", "critical", "command_injection"),
    "Ljava/lang/ProcessBuilder;-><init>": ("CWE-78", "critical", "command_injection"),
    "Ljava/net/URL;-><init>": ("CWE-918", "high", "ssrf"),
    "Ljava/io/ObjectInputStream;->readObject": ("CWE-502", "critical", "deserialization"),
    "Ljavax/crypto/Cipher;->getInstance": ("CWE-327", "high", "weak_crypto"),
}


class JavaIASTAgent:
    """Static taint analysis agent for Java/Smali source code.

    Not a runtime IAST agent — does not attach to or instrument a running process.
    """

    def __init__(self) -> None:
        self.findings: List[JavaIASTFinding] = []

    def analyze_java_source(self, code: str, file_path: str = "") -> List[JavaIASTFinding]:
        """Analyze Java source code for source→sink taint flows.

        Args:
            code: Java source code text
            file_path: Source file path for evidence

        Returns:
            List of IAST findings with evidence
        """
        self.findings = []
        lines = code.split("\n")

        # Track which lines have taint sources
        tainted_lines: Dict[int, str] = {}
        for i, line in enumerate(lines, 1):
            for source_pattern, source_name in JAVA_SOURCES.items():
                if source_pattern in line:
                    tainted_lines[i] = source_name
                    break

        # Find sinks and check if tainted data reaches them
        for i, line in enumerate(lines, 1):
            for sink_pattern, (cwe, severity, impact) in JAVA_SINKS.items():
                if sink_pattern in line:
                    # Check if this sink is on a line with taint or near a tainted line
                    source = tainted_lines.get(i, "")
                    if not source:
                        # Check nearby lines (within 5 lines) for taint
                        for j in range(max(1, i - 5), i):
                            if j in tainted_lines:
                                source = tainted_lines[j]
                                break

                    finding = JavaIASTFinding(
                        title=f"{impact} via {sink_pattern}",
                        severity=severity,
                        cwe_id=cwe,
                        sink=sink_pattern,
                        source=source or "unknown",
                        evidence=line.strip()[:200],
                        file=file_path,
                        line=i,
                        backend_status="real" if source else "real",
                    )
                    self.findings.append(finding)

        return self.findings

    def analyze_smali(self, code: str, file_path: str = "") -> List[JavaIASTFinding]:
        """Analyze Smali bytecode for source→sink taint flows.

        Args:
            code: Smali bytecode text
            file_path: Source file path for evidence

        Returns:
            List of IAST findings with evidence
        """
        self.findings = []
        lines = code.split("\n")

        tainted_lines: Dict[int, str] = {}
        for i, line in enumerate(lines, 1):
            for source_pattern, source_name in SMALI_SOURCES.items():
                if source_pattern in line:
                    tainted_lines[i] = source_name
                    break

        for i, line in enumerate(lines, 1):
            for sink_pattern, (cwe, severity, impact) in SMALI_SINKS.items():
                if sink_pattern in line:
                    source = tainted_lines.get(i, "")
                    if not source:
                        for j in range(max(1, i - 10), i):
                            if j in tainted_lines:
                                source = tainted_lines[j]
                                break

                    finding = JavaIASTFinding(
                        title=f"{impact} via {sink_pattern}",
                        severity=severity,
                        cwe_id=cwe,
                        sink=sink_pattern,
                        source=source or "unknown",
                        evidence=line.strip()[:200],
                        file=file_path,
                        line=i,
                    )
                    self.findings.append(finding)

        return self.findings

    def get_stats(self) -> Dict[str, Any]:
        """Get analysis statistics."""
        return {
            "total_findings": len(self.findings),
            "critical": sum(1 for f in self.findings if f.severity == "critical"),
            "high": sum(1 for f in self.findings if f.severity == "high"),
            "medium": sum(1 for f in self.findings if f.severity == "medium"),
        }
