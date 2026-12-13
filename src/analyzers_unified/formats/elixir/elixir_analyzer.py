"""
Elixir Language Analyzer — Elixir语言安全分析
================================================

对标: Semgrep Elixir, sobelow
目标: Elixir/Phoenix语言安全分析
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum


logger = logging.getLogger(__name__)


class ElixirVulnType(StrEnum):
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    COMMAND_INJECTION = "command_injection"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    SSRF = "ssrf"
    PATH_TRAVERSAL = "path_traversal"


@dataclass
class ElixirFinding:
    vuln_type: ElixirVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class ElixirAnalyzer:
    """Elixir语言安全分析器"""

    PATTERNS = [
        (
            r'\bquery\s*\(\s*["\'].*#\{',
            ElixirVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: query with interpolation",
            "Use parameterized queries with Ecto",
        ),
        (
            r"\braw\s*\(",
            ElixirVulnType.XSS,
            "CWE-79",
            "XSS: raw without encoding",
            "Use Phoenix.HTML.html_escape",
        ),
        (
            r"\bSystem\.cmd\s*\(",
            ElixirVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: System.cmd",
            "Validate input before System.cmd",
        ),
        (
            r'(?:password|secret|token|api_key)\s*:\s*["\'][^"\']{4,}["\']',
            ElixirVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use environment variables or config",
        ),
        (
            r":crypto\.hash\s*\(\s*:md5",
            ElixirVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: MD5 usage",
            "Use :crypto.hash(:sha256)",
        ),
        (
            r"\b:erlang\.binary_to_term\s*\(",
            ElixirVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Insecure deserialization: binary_to_term",
            "Validate input before deserialization",
        ),
        (
            r"\bHTTPoison\.get\s*\(\s*.*params",
            ElixirVulnType.SSRF,
            "CWE-918",
            "SSRF: HTTPoison with params",
            "Validate and restrict URLs",
        ),
        (
            r"\bFile\.read\s*\(\s*.*params",
            ElixirVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: File.read with params",
            "Validate paths",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[ElixirFinding] = []

    def analyze(self, file_path: str, content: str) -> list[ElixirFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    ElixirFinding(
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

    def count_dangerous_functions(self, content: str) -> int:
        dangerous = ["System.cmd", "binary_to_term", "raw"]
        count = 0
        for func in dangerous:
            count += len(re.findall(re.escape(func), content))
        return count
