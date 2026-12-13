"""
Ruby Language Analyzer — Ruby语言安全分析
================================================

对标: Semgrep Ruby, Brakeman
目标: Ruby/Rails语言安全分析
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum


logger = logging.getLogger(__name__)


class RubyVulnType(StrEnum):
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    COMMAND_INJECTION = "command_injection"
    PATH_TRAVERSAL = "path_traversal"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    SSRF = "ssrf"
    MASS_ASSIGNMENT = "mass_assignment"


@dataclass
class RubyFinding:
    vuln_type: RubyVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class RubyAnalyzer:
    """Ruby语言安全分析器"""

    PATTERNS = [
        (
            r'\bwhere\s*\(\s*["\'].*#\{',
            RubyVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: where with string interpolation",
            "Use parameterized queries",
        ),
        (
            r'\bfind_by_sql\s*\(\s*["\'].*#\{',
            RubyVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: find_by_sql with interpolation",
            "Use parameterized queries",
        ),
        (
            r"\braw\s+.*params",
            RubyVulnType.XSS,
            "CWE-79",
            "XSS: raw with user input",
            "Use html_escape or h()",
        ),
        (
            r"\bhtml_safe\s+.*params",
            RubyVulnType.XSS,
            "CWE-79",
            "XSS: html_safe with user input",
            "Sanitize before html_safe",
        ),
        (
            r"\bsystem\s*\(",
            RubyVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: system() call",
            "Use Open3 with argument array",
        ),
        (
            r"\bexec\s*\(",
            RubyVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: exec() call",
            "Use Open3 with argument array",
        ),
        (
            r"\b`.*#\{",
            RubyVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: backtick with interpolation",
            "Use Open3.capture3",
        ),
        (
            r"\bFile\.read\s*\(\s*.*params",
            RubyVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: File.read with params",
            "Validate and canonicalize paths",
        ),
        (
            r"\bFile\.join\s*\(\s*.*params",
            RubyVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: File.join with params",
            "Validate paths",
        ),
        (
            r'(?:password|secret|token|api_key)\s*=\s*["\'][^"\']{4,}["\']',
            RubyVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use environment variables or Rails credentials",
        ),
        (
            r"\bMD5\s*\(",
            RubyVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: MD5 usage",
            "Use OpenSSL::Digest::SHA256",
        ),
        (
            r"\bSHA1\s*\(",
            RubyVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: SHA1 usage",
            "Use OpenSSL::Digest::SHA256",
        ),
        (
            r"\bMarshal\.load\s*\(",
            RubyVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Insecure deserialization: Marshal.load",
            "Use JSON.parse instead",
        ),
        (
            r"\bMarshal\.restore\s*\(",
            RubyVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Insecure deserialization: Marshal.restore",
            "Use JSON.parse instead",
        ),
        (
            r"\bNet::HTTP\.get\s*\(\s*.*params",
            RubyVulnType.SSRF,
            "CWE-918",
            "SSRF: Net::HTTP with user input",
            "Validate and restrict URLs",
        ),
        (
            r"\bopen\s*\(\s*.*params\[",
            RubyVulnType.SSRF,
            "CWE-918",
            "SSRF: open with user input",
            "Validate URLs before opening",
        ),
        (
            r"\bupdate_attributes\s*\(\s*params",
            RubyVulnType.MASS_ASSIGNMENT,
            "CWE-915",
            "Mass assignment: update_attributes with params",
            "Use strong parameters",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[RubyFinding] = []

    def analyze(self, file_path: str, content: str) -> list[RubyFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    RubyFinding(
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
        if cwe in {"CWE-79", "CWE-22", "CWE-918", "CWE-798", "CWE-915"}:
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
        dangerous = ["system", "exec", "eval", "Marshal.load", "Marshal.restore"]
        count = 0
        for method in dangerous:
            count += len(re.findall(rf"\b{re.escape(method)}\s*[\(\(]", content))
        return count
