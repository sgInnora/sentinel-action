"""
Kotlin Language Analyzer — Kotlin语言安全分析
================================================

对标: Semgrep Kotlin, CodeQL Kotlin
目标: Kotlin语言安全分析 (Android/后端)
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from enum import StrEnum


logger = logging.getLogger(__name__)


class KotlinVulnType(StrEnum):
    COMMAND_INJECTION = "command_injection"
    SQL_INJECTION = "sql_injection"
    PATH_TRAVERSAL = "path_traversal"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    INTENT_HIJACKING = "intent_hijacking"
    NULL_SAFETY_RISK = "null_safety_risk"
    COROUTINE_RISK = "coroutine_risk"


@dataclass
class KotlinFinding:
    vuln_type: KotlinVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class KotlinAnalyzer:
    """Kotlin语言安全分析器"""

    PATTERNS = [
        (
            r"Runtime\.getRuntime\(\)\.exec\s*\(",
            KotlinVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: Runtime.exec usage",
            "Use ProcessBuilder with argument array",
        ),
        (
            r"ProcessBuilder\s*\(\s*.*\+",
            KotlinVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: ProcessBuilder with concatenation",
            "Pass arguments separately",
        ),
        (
            r"(?:rawQuery|execSQL)\s*\(\s*.*\+",
            KotlinVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: raw query with concatenation",
            "Use parameterized queries with selectionArgs",
        ),
        (
            r"(?:rawQuery|execSQL)\s*\(\s*.*\$",
            KotlinVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: raw query with string template",
            "Use parameterized queries",
        ),
        (
            r"File\s*\(\s*.*request|File\s*\(\s*.*input",
            KotlinVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: File with user input",
            "Validate and canonicalize paths",
        ),
        (
            r'(?:password|secret|token|apikey)\s*=\s*["\'][^"\']{4,}["\']',
            KotlinVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use environment variables or secrets management",
        ),
        (
            r'MessageDigest\.getInstance\s*\(\s*["\']MD5["\']',
            KotlinVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: MD5 usage",
            "Use SHA-256 or stronger",
        ),
        (
            r'MessageDigest\.getInstance\s*\(\s*["\']SHA-?1["\']',
            KotlinVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: SHA1 usage",
            "Use SHA-256 or stronger",
        ),
        (
            r'Cipher\.getInstance\s*\(\s*["\']DES["\']',
            KotlinVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak crypto: DES usage",
            "Use AES",
        ),
        (
            r"ObjectInputStream",
            KotlinVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Insecure deserialization: ObjectInputStream",
            "Validate input before deserialization",
        ),
        (
            r"sendBroadcast\s*\(\s*.*Intent",
            KotlinVulnType.INTENT_HIJACKING,
            "CWE-927",
            "Intent hijacking: sendBroadcast with implicit intent",
            "Use explicit intents or LocalBroadcastManager",
        ),
        (
            r"!!(?=\s|$|\.|,|\)|;)",
            KotlinVulnType.NULL_SAFETY_RISK,
            "CWE-755",
            "Null safety risk: !! operator can cause NullPointerException",
            "Use safe call ?. or null checks",
        ),
        (
            r"GlobalScope\.launch",
            KotlinVulnType.COROUTINE_RISK,
            "CWE-755",
            "Coroutine risk: GlobalScope.launch can leak",
            "Use viewModelScope or lifecycleScope",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[KotlinFinding] = []

    def analyze(self, file_path: str, content: str) -> list[KotlinFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    KotlinFinding(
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
        if cwe in {"CWE-798", "CWE-22", "CWE-927"}:
            return "HIGH"
        if cwe in {"CWE-327", "CWE-755"}:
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

    def count_bang_bang(self, content: str) -> int:
        return len(re.findall(r"!!\s", content))

    def count_global_scope(self, content: str) -> int:
        return len(re.findall(r"GlobalScope\.launch", content))
