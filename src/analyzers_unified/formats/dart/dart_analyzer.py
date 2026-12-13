"""
Dart Language Analyzer — Dart语言安全分析
================================================

对标: Semgrep Dart
目标: Dart/Flutter语言安全分析
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum


logger = logging.getLogger(__name__)


class DartVulnType(StrEnum):
    COMMAND_INJECTION = "command_injection"
    SQL_INJECTION = "sql_injection"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    INSECURE_STORAGE = "insecure_storage"
    PATH_TRAVERSAL = "path_traversal"
    INSECURE_DESERIALIZATION = "insecure_deserialization"


@dataclass
class DartFinding:
    vuln_type: DartVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class DartAnalyzer:
    """Dart语言安全分析器"""

    PATTERNS = [
        (
            r"\bProcess\.run\s*\(",
            DartVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: Process.run",
            "Use Process.run with argument list",
        ),
        (
            r"\bProcess\.runSync\s*\(",
            DartVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: Process.runSync",
            "Validate input before execution",
        ),
        (
            r"\brawQuery\s*\(\s*.*\$",
            DartVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: rawQuery with interpolation",
            "Use parameterized queries",
        ),
        (
            r'(?:password|secret|token|apiKey)\s*=\s*["\'][^"\']{4,}["\']',
            DartVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use environment variables or flutter_secure_storage",
        ),
        (
            r"\bmd5\.convert\s*\(",
            DartVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: MD5 usage",
            "Use sha256",
        ),
        (
            r"\bsha1\.convert\s*\(",
            DartVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: SHA1 usage",
            "Use sha256",
        ),
        (
            r"setString\s*\(\s*.*password|setString\s*\(\s*.*secret",
            DartVulnType.INSECURE_STORAGE,
            "CWE-312",
            "Insecure storage: password in SharedPreferences",
            "Use flutter_secure_storage",
        ),
        (
            r"\bFile\s*\(\s*.*request",
            DartVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: File with request",
            "Validate paths",
        ),
        (
            r"\bjsonDecode\s*\(\s*.*request",
            DartVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Insecure deserialization: jsonDecode with request",
            "Validate input schema",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[DartFinding] = []

    def analyze(self, file_path: str, content: str) -> list[DartFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    DartFinding(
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
        if cwe in {"CWE-22", "CWE-798", "CWE-312"}:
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
        dangerous = ["Process.run", "Process.runSync", "md5.convert", "sha1.convert"]
        count = 0
        for func in dangerous:
            count += len(re.findall(re.escape(func), content))
        return count
