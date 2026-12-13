"""
R Language Analyzer — R语言安全分析
================================================

对标: Semgrep R, lintr
目标: R语言安全分析 (数据分析/统计)
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum


logger = logging.getLogger(__name__)


class RVulnType(StrEnum):
    COMMAND_INJECTION = "command_injection"
    SQL_INJECTION = "sql_injection"
    HARDCODED_SECRET = "hardcoded_secret"
    PATH_TRAVERSAL = "path_traversal"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    SSRF = "ssrf"
    CODE_INJECTION = "code_injection"


@dataclass
class RFinding:
    vuln_type: RVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class RAnalyzer:
    """R语言安全分析器"""

    PATTERNS = [
        (
            r"\bsystem\s*\(",
            RVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: system() call",
            "Use system2 with argument vector",
        ),
        (
            r"\bsystem2\s*\(\s*.*paste",
            RVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: system2 with paste",
            "Use system2 with argument vector",
        ),
        (
            r"\bshell\s*\(",
            RVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: shell() call",
            "Use system2",
        ),
        (
            r"\bdbGetQuery\s*\(\s*.*paste",
            RVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: dbGetQuery with paste",
            "Use parameterized queries",
        ),
        (
            r"\bdbExecute\s*\(\s*.*paste",
            RVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: dbExecute with paste",
            "Use parameterized queries",
        ),
        (
            r'(?:password|secret|token|apikey)\s*=\s*["\'][^"\']{4,}["\']',
            RVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use environment variables",
        ),
        (
            r"\breadLines\s*\(\s*.*input",
            RVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: readLines with input",
            "Validate paths",
        ),
        (
            r"\bload\s*\(\s*.*input",
            RVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Insecure deserialization: load with input",
            "Validate RData files",
        ),
        (
            r"\burl\s*\(\s*.*input",
            RVulnType.SSRF,
            "CWE-918",
            "SSRF: url with input",
            "Validate URLs",
        ),
        (
            r"\beval\s*\(\s*.*parse",
            RVulnType.CODE_INJECTION,
            "CWE-94",
            "Code injection: eval with parse",
            "Avoid eval with user input",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[RFinding] = []

    def analyze(self, file_path: str, content: str) -> list[RFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    RFinding(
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
        if cwe in {"CWE-22", "CWE-918", "CWE-798"}:
            return "HIGH"
        return "MEDIUM"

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
        dangerous = ["system", "shell", "eval", "load"]
        count = 0
        for func in dangerous:
            count += len(re.findall(rf"\b{func}\s*\(", content))
        return count
