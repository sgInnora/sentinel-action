"""
PHP Language Analyzer — PHP语言安全分析
================================================

对标: Semgrep PHP, CodeQL PHP
目标: PHP语言安全分析 (Web后端)
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum


logger = logging.getLogger(__name__)


class PHPVulnType(StrEnum):
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    COMMAND_INJECTION = "command_injection"
    PATH_TRAVERSAL = "path_traversal"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    FILE_INCLUSION = "file_inclusion"
    SSRF = "ssrf"


@dataclass
class PHPFinding:
    vuln_type: PHPVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class PHPAnalyzer:
    """PHP语言安全分析器"""

    PATTERNS = [
        (
            r"\bmysql_query\s*\(\s*.*\.",
            PHPVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: mysql_query with concatenation",
            "Use PDO with prepared statements",
        ),
        (
            r"\bmysqli_query\s*\(\s*[^,]+,\s*.*\.",
            PHPVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: mysqli_query with concatenation",
            "Use prepared statements",
        ),
        (
            r"\becho\s+.*\$_(?:GET|POST|REQUEST)",
            PHPVulnType.XSS,
            "CWE-79",
            "XSS: echo with user input",
            "Use htmlspecialchars()",
        ),
        (
            r"\bprint\s+.*\$_(?:GET|POST|REQUEST)",
            PHPVulnType.XSS,
            "CWE-79",
            "XSS: print with user input",
            "Use htmlspecialchars()",
        ),
        (
            r"\bsystem\s*\(",
            PHPVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: system() call",
            "Use escapeshellarg() and escapeshellcmd()",
        ),
        (
            r"\bexec\s*\(",
            PHPVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: exec() call",
            "Use escapeshellarg()",
        ),
        (
            r"\bshell_exec\s*\(",
            PHPVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: shell_exec() call",
            "Use escapeshellarg()",
        ),
        (
            r"\bpassthru\s*\(",
            PHPVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: passthru() call",
            "Use escapeshellarg()",
        ),
        (
            r"\binclude\s*\(\s*\$_(?:GET|POST|REQUEST)",
            PHPVulnType.FILE_INCLUSION,
            "CWE-98",
            "File inclusion: include with user input",
            "Use allowlist of files",
        ),
        (
            r"\brequire\s*\(\s*\$_(?:GET|POST|REQUEST)",
            PHPVulnType.FILE_INCLUSION,
            "CWE-98",
            "File inclusion: require with user input",
            "Use allowlist of files",
        ),
        (
            r"\bfile_get_contents\s*\(\s*\$_(?:GET|POST|REQUEST)",
            PHPVulnType.SSRF,
            "CWE-918",
            "SSRF: file_get_contents with user input",
            "Validate and restrict URLs",
        ),
        (
            r"\bcurl_exec\s*\(\s*.*\$_(?:GET|POST|REQUEST)",
            PHPVulnType.SSRF,
            "CWE-918",
            "SSRF: curl with user input",
            "Validate and restrict URLs",
        ),
        (
            r'(?:password|secret|token|apikey)\s*=\s*["\'][^"\']{4,}["\']',
            PHPVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use environment variables",
        ),
        (
            r"\bmd5\s*\(",
            PHPVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: MD5 usage",
            "Use password_hash() or hash('sha256')",
        ),
        (
            r"\bsha1\s*\(",
            PHPVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: SHA1 usage",
            "Use hash('sha256')",
        ),
        (
            r"\bunserialize\s*\(",
            PHPVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Insecure deserialization: unserialize()",
            "Use json_decode() instead",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[PHPFinding] = []

    def analyze(self, file_path: str, content: str) -> list[PHPFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    PHPFinding(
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
        if cwe in {"CWE-78", "CWE-89", "CWE-98", "CWE-502"}:
            return "CRITICAL"
        if cwe in {"CWE-79", "CWE-918", "CWE-798"}:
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
        dangerous = ["system", "exec", "shell_exec", "passthru", "eval", "unserialize"]
        count = 0
        for func in dangerous:
            count += len(re.findall(rf"\b{func}\s*\(", content))
        return count
