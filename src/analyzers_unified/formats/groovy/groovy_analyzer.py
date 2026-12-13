"""
Groovy Language Analyzer — Groovy语言安全分析
================================================

对标: Semgrep Groovy, CodeNarc
目标: Groovy/Grails语言安全分析
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum


logger = logging.getLogger(__name__)


class GroovyVulnType(StrEnum):
    COMMAND_INJECTION = "command_injection"
    SQL_INJECTION = "sql_injection"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    PATH_TRAVERSAL = "path_traversal"
    XSS = "xss"


@dataclass
class GroovyFinding:
    vuln_type: GroovyVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class GroovyAnalyzer:
    """Groovy语言安全分析器"""

    PATTERNS = [
        (
            r"\.execute\s*\(\s*\)",
            GroovyVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: execute with interpolation",
            "Use ProcessBuilder with argument array",
        ),
        (
            r'\b"sh"\s*\.execute',
            GroovyVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: sh.execute",
            "Use ProcessBuilder",
        ),
        (
            r'\bexecuteQuery\s*\(\s*["\'].*\$\{',
            GroovyVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: executeQuery with interpolation",
            "Use parameterized queries with GString",
        ),
        (
            r'\bexecuteUpdate\s*\(\s*["\'].*\$\{',
            GroovyVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: executeUpdate with interpolation",
            "Use parameterized queries",
        ),
        (
            r'(?:password|secret|token|apikey)\s*=\s*["\'][^"\']{4,}["\']',
            GroovyVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use environment variables",
        ),
        (
            r'\bMessageDigest\.getInstance\s*\(\s*["\']MD5["\']',
            GroovyVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: MD5 usage",
            "Use SHA-256",
        ),
        (
            r'\bMessageDigest\.getInstance\s*\(\s*["\']SHA-?1["\']',
            GroovyVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: SHA1 usage",
            "Use SHA-256",
        ),
        (
            r"\bObjectInputStream",
            GroovyVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Insecure deserialization: ObjectInputStream",
            "Use JSON serialization",
        ),
        (
            r"\bnew File\s*\(\s*.*params",
            GroovyVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: File with params",
            "Validate paths",
        ),
        (
            r"\brender\s*\(\s*.*params.*raw",
            GroovyVulnType.XSS,
            "CWE-79",
            "XSS: render with raw params",
            "Use encodeAsHTML",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[GroovyFinding] = []

    def analyze(self, file_path: str, content: str) -> list[GroovyFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    GroovyFinding(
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
        if cwe in {"CWE-78", "CWE-89", "CWE-502"}:
            return "CRITICAL"
        if cwe in {"CWE-79", "CWE-22", "CWE-798"}:
            return "HIGH"
        if cwe in {"CWE-327"}:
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

    def count_dangerous_functions(self, content: str) -> int:
        dangerous = ["execute", "ObjectInputStream", "MessageDigest.getInstance"]
        count = 0
        for func in dangerous:
            count += len(re.findall(re.escape(func), content))
        return count
