"""
C# Language Analyzer — C#语言安全分析
================================================

对标: Semgrep C#, CodeQL C#, Puma Scan
目标: C#/.NET语言安全分析
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum


logger = logging.getLogger(__name__)


class CSharpVulnType(StrEnum):
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    COMMAND_INJECTION = "command_injection"
    PATH_TRAVERSAL = "path_traversal"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    XXE = "xxe"
    OPEN_REDIRECT = "open_redirect"


@dataclass
class CSharpFinding:
    vuln_type: CSharpVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class CSharpAnalyzer:
    """C#语言安全分析器"""

    PATTERNS = [
        (
            r"\bExecuteScalar\s*\(\s*.*\+",
            CSharpVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: ExecuteScalar with concatenation",
            "Use parameterized queries",
        ),
        (
            r"\bExecuteReader\s*\(\s*.*\+",
            CSharpVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: ExecuteReader with concatenation",
            "Use parameterized queries",
        ),
        (
            r"\bExecuteNonQuery\s*\(\s*.*\+",
            CSharpVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: ExecuteNonQuery with concatenation",
            "Use parameterized queries",
        ),
        (
            r"\bCommandText\s*=\s*.*\+",
            CSharpVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: CommandText with concatenation",
            "Use SqlParameter",
        ),
        (
            r"\bHtmlRaw\s*\(",
            CSharpVulnType.XSS,
            "CWE-79",
            "XSS: HtmlRaw without encoding",
            "Use Html.Encode or @Html.DisplayFor",
        ),
        (
            r"\bProcess\.Start\s*\(",
            CSharpVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: Process.Start",
            "Use ProcessStartInfo with argument list",
        ),
        (
            r"\bFile\.ReadAllText\s*\(\s*.*Request",
            CSharpVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: File.ReadAllText with request",
            "Validate and canonicalize paths",
        ),
        (
            r"\bFile\.Open\s*\(\s*.*Request",
            CSharpVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: File.Open with request",
            "Validate paths",
        ),
        (
            r'(?:password|secret|token|apikey)\s*=\s*["\'][^"\']{4,}["\']',
            CSharpVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use Azure Key Vault or environment variables",
        ),
        (
            r"\bMD5\.Create\s*\(",
            CSharpVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: MD5 usage",
            "Use SHA256.Create()",
        ),
        (
            r"\bSHA1\.Create\s*\(",
            CSharpVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: SHA1 usage",
            "Use SHA256.Create()",
        ),
        (
            r"\bBinaryFormatter\.Deserialize\s*\(",
            CSharpVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Insecure deserialization: BinaryFormatter",
            "Use JsonSerializer instead",
        ),
        (
            r"\bXmlDocument\.Load\s*\(\s*.*Request",
            CSharpVulnType.XXE,
            "CWE-611",
            "XXE: XmlDocument.Load with user input",
            "Use XmlReader with DtdProcessing.Prohibit",
        ),
        (
            r"Response\.Redirect\s*\(\s*.*Request",
            CSharpVulnType.OPEN_REDIRECT,
            "CWE-601",
            "Open redirect: Response.Redirect with request",
            "Validate redirect URLs against allowlist",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[CSharpFinding] = []

    def analyze(self, file_path: str, content: str) -> list[CSharpFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    CSharpFinding(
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
        if cwe in {"CWE-79", "CWE-22", "CWE-601", "CWE-798"}:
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
        dangerous = ["Process.Start", "BinaryFormatter.Deserialize", "MD5.Create", "SHA1.Create"]
        count = 0
        for method in dangerous:
            count += len(re.findall(re.escape(method), content))
        return count
