"""
Scala Language Analyzer — Scala语言安全分析
================================================

对标: Semgrep Scala, CodeQL Scala
目标: Scala/Play Framework语言安全分析
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum


logger = logging.getLogger(__name__)


class ScalaVulnType(StrEnum):
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    COMMAND_INJECTION = "command_injection"
    PATH_TRAVERSAL = "path_traversal"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    SSRF = "ssrf"
    XXE = "xxe"


@dataclass
class ScalaFinding:
    vuln_type: ScalaVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class ScalaAnalyzer:
    """Scala语言安全分析器"""

    PATTERNS = [
        (
            r'\bsql\s*\(\s*s["\'].*\$\{',
            ScalaVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: sql with interpolation",
            "Use parameterized queries",
        ),
        (
            r'\bexecute\s*\(\s*["\'].*\$\{',
            ScalaVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: execute with interpolation",
            "Use parameterized queries",
        ),
        (
            r"\bHtml\s*\(\s*.*request",
            ScalaVulnType.XSS,
            "CWE-79",
            "XSS: Html with request data",
            "Use Html.escape or @Html",
        ),
        (
            r"\bProcess\s*\(\s*.*request",
            ScalaVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: Process with request",
            "Use Process with Seq of arguments",
        ),
        (
            r"\bSource\.fromFile\s*\(\s*.*request",
            ScalaVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: Source.fromFile with request",
            "Validate and canonicalize paths",
        ),
        (
            r'(?:password|secret|token|apikey)\s*=\s*["\'][^"\']{4,}["\']',
            ScalaVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use environment variables or config",
        ),
        (
            r'\bMessageDigest\.getInstance\s*\(\s*["\']MD5["\']',
            ScalaVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: MD5 usage",
            "Use SHA-256",
        ),
        (
            r'\bMessageDigest\.getInstance\s*\(\s*["\']SHA-?1["\']',
            ScalaVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: SHA1 usage",
            "Use SHA-256",
        ),
        (
            r"\bObjectInputStream",
            ScalaVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Insecure deserialization: ObjectInputStream",
            "Use JSON serialization",
        ),
        (
            r"\bURL\s*\(\s*.*request",
            ScalaVulnType.SSRF,
            "CWE-918",
            "SSRF: URL with request input",
            "Validate and restrict URLs",
        ),
        (
            r"\bXML\.loadString\s*\(\s*.*request",
            ScalaVulnType.XXE,
            "CWE-611",
            "XXE: XML.loadString with request",
            "Use secure XML parsing with DTD disabled",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[ScalaFinding] = []

    def analyze(self, file_path: str, content: str) -> list[ScalaFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    ScalaFinding(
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
        if cwe in {"CWE-78", "CWE-89", "CWE-502", "CWE-611"}:
            return "CRITICAL"
        if cwe in {"CWE-79", "CWE-22", "CWE-918", "CWE-798"}:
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

    def count_dangerous_methods(self, content: str) -> int:
        dangerous = ["Process", "ObjectInputStream", "XML.loadString"]
        count = 0
        for method in dangerous:
            count += len(re.findall(re.escape(method), content))
        return count
