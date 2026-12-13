"""
Clojure Language Analyzer — Clojure语言安全分析
================================================

对标: Semgrep Clojure, clj-kondo
目标: Clojure语言安全分析
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum


logger = logging.getLogger(__name__)


class ClojureVulnType(StrEnum):
    COMMAND_INJECTION = "command_injection"
    SQL_INJECTION = "sql_injection"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    PATH_TRAVERSAL = "path_traversal"
    CODE_INJECTION = "code_injection"


@dataclass
class ClojureFinding:
    vuln_type: ClojureVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class ClojureAnalyzer:
    """Clojure语言安全分析器"""

    PATTERNS = [
        (
            r"\bsh\s*\(\s*.*str",
            ClojureVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: sh with str",
            "Use sh with argument vector",
        ),
        (
            r"\bexec\s*\(\s*.*str",
            ClojureVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: exec with str",
            "Use argument vector",
        ),
        (
            r"\bquery\s*\(\s*.*str",
            ClojureVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: query with str",
            "Use parameterized queries",
        ),
        (
            r'(?:password|secret|token|apikey)\s*["\'][^"\']{4,}["\']',
            ClojureVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use environment variables",
        ),
        (
            r"\bmd5\s*\(",
            ClojureVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: MD5 usage",
            "Use sha256",
        ),
        (
            r"\bsha1\s*\(",
            ClojureVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: SHA1 usage",
            "Use sha256",
        ),
        (
            r"read-string",
            ClojureVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Insecure deserialization: read-string",
            "Use JSON parsing",
        ),
        (
            r"\bfile\s*\(\s*.*input",
            ClojureVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: file with input",
            "Validate paths",
        ),
        (
            r"\beval\s*\(",
            ClojureVulnType.CODE_INJECTION,
            "CWE-94",
            "Code injection: eval",
            "Avoid eval with user input",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[ClojureFinding] = []

    def analyze(self, file_path: str, content: str) -> list[ClojureFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    ClojureFinding(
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
        dangerous = ["sh", "exec", "eval", "read-string"]
        count = 0
        for func in dangerous:
            count += len(re.findall(rf"\b{func}\s*\(", content))
        return count
