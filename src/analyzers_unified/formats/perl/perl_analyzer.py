"""
Perl Language Analyzer — Perl语言安全分析
================================================

对标: Semgrep Perl, Perl::Critic
目标: Perl/CGI语言安全分析
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum


logger = logging.getLogger(__name__)


class PerlVulnType(StrEnum):
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    COMMAND_INJECTION = "command_injection"
    PATH_TRAVERSAL = "path_traversal"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    SSRF = "ssrf"
    FORMAT_STRING = "format_string"


@dataclass
class PerlFinding:
    vuln_type: PerlVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class PerlAnalyzer:
    """Perl语言安全分析器"""

    PATTERNS = [
        (
            r'\bdo\s*\(\s*["\'].*\$\w',
            PerlVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: do with interpolation",
            "Use placeholders with DBI",
        ),
        (
            r'\bprepare\s*\(\s*["\'].*\$\w',
            PerlVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: prepare with interpolation",
            "Use placeholders with ?",
        ),
        (
            r'\bexecute\s*\(\s*["\'].*\$\w',
            PerlVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: execute with interpolation",
            "Use parameterized queries",
        ),
        (
            r"\bprint\s+.*\bparam\b",
            PerlVulnType.XSS,
            "CWE-79",
            "XSS: print with param",
            "Use CGI::escapeHTML",
        ),
        (
            r"\bsystem\s*\(",
            PerlVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: system() call",
            "Use list form of system()",
        ),
        (
            r"\bexec\s*\(",
            PerlVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: exec() call",
            "Use list form of exec()",
        ),
        (
            r"\b`.*\$",
            PerlVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: backtick with variable",
            "Use system with list form",
        ),
        (
            r"\bopen\s*\(\s*.*\$ARGV",
            PerlVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: open with ARGV",
            "Validate and canonicalize paths",
        ),
        (
            r'(?:password|secret|token|apikey)\s*=\s*["\'][^"\']{4,}["\']',
            PerlVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use environment variables",
        ),
        (
            r"\bDigest::MD5",
            PerlVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: MD5 usage",
            "Use Digest::SHA",
        ),
        (
            r"\bDigest::SHA1",
            PerlVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: SHA1 usage",
            "Use Digest::SHA qw(sha256)",
        ),
        (
            r"\bStorable::thaw\s*\(",
            PerlVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Insecure deserialization: Storable::thaw",
            "Use JSON or Sereal",
        ),
        (
            r"\bLWP::Simple::get\s*\(\s*.*param",
            PerlVulnType.SSRF,
            "CWE-918",
            "SSRF: LWP with user input",
            "Validate and restrict URLs",
        ),
        (
            r"\bprintf\s*\(\s*[^,)]*\bparam\b",
            PerlVulnType.FORMAT_STRING,
            "CWE-134",
            "Format string: printf with param",
            "Use printf with format string",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[PerlFinding] = []

    def analyze(self, file_path: str, content: str) -> list[PerlFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    PerlFinding(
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
        if cwe in {"CWE-327", "CWE-134"}:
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
        dangerous = ["system", "exec", "Storable::thaw", "eval"]
        count = 0
        for func in dangerous:
            count += len(re.findall(rf"\b{re.escape(func)}\s*[\(\(]", content))
        return count
