"""
Haskell Language Analyzer — Haskell语言安全分析
================================================

对标: Semgrep Haskell, hlint
目标: Haskell语言安全分析
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum


logger = logging.getLogger(__name__)


class HaskellVulnType(StrEnum):
    COMMAND_INJECTION = "command_injection"
    SQL_INJECTION = "sql_injection"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    UNSAFE_PERFORM_IO = "unsafe_perform_io"
    PATH_TRAVERSAL = "path_traversal"


@dataclass
class HaskellFinding:
    vuln_type: HaskellVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class HaskellAnalyzer:
    """Haskell语言安全分析器"""

    PATTERNS = [
        (
            r"\bcallCommand\s*\(",
            HaskellVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: callCommand",
            "Use typed process execution",
        ),
        (
            r"\breadCreateProcess\s*\(",
            HaskellVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: readCreateProcess",
            "Validate input before execution",
        ),
        (
            r"\bexecute\s*\(\s*.*\+\+",
            HaskellVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: execute with concatenation",
            "Use parameterized queries",
        ),
        (
            r"\bquery\s*\(\s*.*\+\+",
            HaskellVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: query with concatenation",
            "Use parameterized queries",
        ),
        (
            r'(?:password|secret|token|apikey)\s*=\s*["\'][^"\']{4,}["\']',
            HaskellVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use environment variables",
        ),
        (
            r"\bData\.Digest\.MD5",
            HaskellVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: MD5 usage",
            "Use SHA-256",
        ),
        (
            r"\bData\.Digest\.SHA1",
            HaskellVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: SHA1 usage",
            "Use SHA-256",
        ),
        (
            r"\bdecode\s*::\s*.*Binary",
            HaskellVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Insecure deserialization: Binary decode",
            "Use JSON or safe serialization",
        ),
        (
            r"\bunsafePerformIO\b",
            HaskellVulnType.UNSAFE_PERFORM_IO,
            "CWE-758",
            "Unsafe: unsafePerformIO bypasses purity",
            "Avoid unsafePerformIO in production",
        ),
        (
            r"\breadFile\s*\(\s*.*getLine",
            HaskellVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: readFile with user input",
            "Validate paths",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[HaskellFinding] = []

    def analyze(self, file_path: str, content: str) -> list[HaskellFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    HaskellFinding(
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
        if cwe in {"CWE-22", "CWE-798"}:
            return "HIGH"
        if cwe in {"CWE-327", "CWE-758"}:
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
        return len(re.findall(r"\bunsafePerformIO\b", content))
