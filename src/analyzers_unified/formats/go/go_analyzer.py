"""
Go Language Analyzer — Go语言安全分析
================================================

对标: Semgrep Go, CodeQL Go
目标: Go语言安全分析
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from enum import StrEnum


logger = logging.getLogger(__name__)


class GoVulnType(StrEnum):
    COMMAND_INJECTION = "command_injection"
    SQL_INJECTION = "sql_injection"
    PATH_TRAVERSAL = "path_traversal"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    UNSAFE_PACKAGE = "unsafe_package"
    ERROR_LEAK = "error_leak"
    RACE_CONDITION = "race_condition"


@dataclass
class GoFinding:
    vuln_type: GoVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class GoAnalyzer:
    """Go语言安全分析器"""

    PATTERNS = [
        (
            r"exec\.Command\s*\(\s*.*fmt\.Sprintf",
            GoVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: exec.Command with format string",
            "Pass arguments as separate array elements",
        ),
        (
            r"exec\.Command\s*\(\s*.*\+",
            GoVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: exec.Command with string concatenation",
            "Use exec.Command with separate args",
        ),
        (
            r"db\.Query\s*\(\s*fmt\.Sprintf",
            GoVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: db.Query with format string",
            "Use parameterized queries with args",
        ),
        (
            r"db\.Exec\s*\(\s*fmt\.Sprintf",
            GoVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: db.Exec with format string",
            "Use parameterized queries",
        ),
        (
            r"os\.Open\s*\(\s*.*r\.URL",
            GoVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: os.Open with user input",
            "Validate and canonicalize paths",
        ),
        (
            r"os\.ReadFile\s*\(\s*.*r\.URL",
            GoVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: os.ReadFile with user input",
            "Validate and canonicalize paths",
        ),
        (
            r'(?:password|secret|token|apikey)\s*=\s*["\'][^"\']{4,}["\']',
            GoVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use environment variables or secrets management",
        ),
        (
            r"md5\.New\s*\(\s*\)",
            GoVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: MD5 usage",
            "Use SHA-256 or stronger",
        ),
        (
            r"sha1\.New\s*\(\s*\)",
            GoVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: SHA1 usage",
            "Use SHA-256 or stronger",
        ),
        (r"crypto/des", GoVulnType.WEAK_CRYPTO, "CWE-327", "Weak crypto: DES usage", "Use AES"),
        (
            r'"unsafe"',
            GoVulnType.UNSAFE_PACKAGE,
            "CWE-758",
            "Unsafe package usage — bypasses Go safety guarantees",
            "Avoid unsafe package in production code",
        ),
        (
            r"log\.Print.*err",
            GoVulnType.ERROR_LEAK,
            "CWE-209",
            "Error information leak in logs",
            "Log generic error messages to users",
        ),
        (
            r"go\s+func\s*\(\s*\)\s*\{.*(?:balance|count|state)",
            GoVulnType.RACE_CONDITION,
            "CWE-362",
            "Race condition: goroutine accessing shared state without sync",
            "Use sync.Mutex or channels",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[GoFinding] = []

    def analyze(self, file_path: str, content: str) -> list[GoFinding]:
        """分析Go代码"""
        self.findings = []
        lines = content.splitlines()

        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    GoFinding(
                        vuln_type=vuln_type,
                        cwe_id=cwe,
                        severity=self._severity_for(cwe),
                        file_path=file_path,
                        line_number=line_num,
                        description=desc,
                        evidence=line_content[:200],
                        remediation=remediation,
                    )
                )

        return self.findings

    def _severity_for(self, cwe: str) -> str:
        critical_cwes = {"CWE-78", "CWE-89"}
        high_cwes = {"CWE-798", "CWE-22", "CWE-758"}
        medium_cwes = {"CWE-327", "CWE-362", "CWE-209"}
        if cwe in critical_cwes:
            return "CRITICAL"
        if cwe in high_cwes:
            return "HIGH"
        if cwe in medium_cwes:
            return "MEDIUM"
        return "LOW"

    def to_dict_list(self) -> list[dict]:
        return [
            {
                "vuln_type": f.vuln_type.value,
                "cwe_id": f.cwe_id,
                "severity": f.severity,
                "file_path": f.file_path,
                "line_number": f.line_number,
                "description": f.description,
                "remediation": f.remediation,
            }
            for f in self.findings
        ]

    def count_unsafe_usage(self, content: str) -> int:
        return len(re.findall(r'"unsafe"', content))

    def count_goroutines(self, content: str) -> int:
        return len(re.findall(r"\bgo\s+func\s*\(", content))
