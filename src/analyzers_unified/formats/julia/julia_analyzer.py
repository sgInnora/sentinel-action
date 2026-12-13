"""
Julia Language Analyzer — Julia语言安全分析
================================================

对标: Semgrep Julia
目标: Julia语言安全分析 (科学计算/数据科学)
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum


logger = logging.getLogger(__name__)


class JuliaVulnType(StrEnum):
    COMMAND_INJECTION = "command_injection"
    SQL_INJECTION = "sql_injection"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    PATH_TRAVERSAL = "path_traversal"
    CODE_INJECTION = "code_injection"
    INSECURE_DESERIALIZATION = "insecure_deserialization"


@dataclass
class JuliaFinding:
    vuln_type: JuliaVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class JuliaAnalyzer:
    """Julia语言安全分析器"""

    PATTERNS = [
        (
            r"\brun\s*\(\s*.*\$",
            JuliaVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: run with interpolation",
            "Use Cmd with argument array",
        ),
        (
            r"\b`.*\$",
            JuliaVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: backtick with interpolation",
            "Use Cmd with argument array",
        ),
        (
            r"\bquery\s*\(\s*.*string",
            JuliaVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: query with string",
            "Use parameterized queries",
        ),
        (
            r'(?:password|secret|token|apikey)\s*=\s*["\'][^"\']{4,}["\']',
            JuliaVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use environment variables",
        ),
        (
            r"\bSHA\.sha1\s*\(",
            JuliaVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: SHA1 usage",
            "Use SHA.sha256",
        ),
        (
            r"\bread\s*\(\s*.*input",
            JuliaVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: read with input",
            "Validate paths",
        ),
        (
            r"\beval\s*\(\s*.*Meta\.parse",
            JuliaVulnType.CODE_INJECTION,
            "CWE-94",
            "Code injection: eval with Meta.parse",
            "Avoid eval with user input",
        ),
        (
            r"\bdeserialize\s*\(",
            JuliaVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Insecure deserialization: deserialize",
            "Validate input before deserialization",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[JuliaFinding] = []

    def analyze(self, file_path: str, content: str) -> list[JuliaFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    JuliaFinding(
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
        if cwe in {"CWE-78", "CWE-89", "CWE-94", "CWE-502"}:
            return "CRITICAL"
        if cwe in {"CWE-22", "CWE-798"}:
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
        dangerous = ["run", "eval", "deserialize"]
        count = 0
        for func in dangerous:
            count += len(re.findall(rf"\b{func}\s*\(", content))
        return count
