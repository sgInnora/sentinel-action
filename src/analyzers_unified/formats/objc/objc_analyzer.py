"""
Objective-C Language Analyzer — Objective-C语言安全分析
================================================

对标: Semgrep Objective-C
目标: Objective-C/iOS语言安全分析
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum


logger = logging.getLogger(__name__)


class ObjCVulnType(StrEnum):
    COMMAND_INJECTION = "command_injection"
    SQL_INJECTION = "sql_injection"
    PATH_TRAVERSAL = "path_traversal"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    INSECURE_STORAGE = "insecure_storage"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    KEYCHAIN_MISUSE = "keychain_misuse"


@dataclass
class ObjCFinding:
    vuln_type: ObjCVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class ObjCAnalyzer:
    """Objective-C语言安全分析器"""

    PATTERNS = [
        (
            r"\bsystem\s*\(",
            ObjCVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: system() call",
            "Use NSTask with argument array",
        ),
        (
            r"\bpopen\s*\(",
            ObjCVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: popen() call",
            "Use NSTask",
        ),
        (
            r'\bexecuteUpdate\s*:\s*@"[^"]*"\s*.*stringWithFormat',
            ObjCVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: executeUpdate with format",
            "Use parameterized queries",
        ),
        (
            r"\bNSFileManager.*contentsAtPath:.*request",
            ObjCVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: NSFileManager with request",
            "Validate paths",
        ),
        (
            r'(?:password|secret|token|apikey)\s*=\s*@"[^"]{4,}"',
            ObjCVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use Keychain",
        ),
        (
            r"\bCC_MD5\s*\(",
            ObjCVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: CC_MD5",
            "Use CC_SHA256",
        ),
        (
            r"\bCC_SHA1\s*\(",
            ObjCVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: CC_SHA1",
            "Use CC_SHA256",
        ),
        (
            r"setObject:.*password|setObject:.*secret",
            ObjCVulnType.INSECURE_STORAGE,
            "CWE-312",
            "Insecure storage: password in NSUserDefaults",
            "Use Keychain",
        ),
        (
            r"NSKeyedUnarchiver",
            ObjCVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Insecure deserialization: NSKeyedUnarchiver",
            "Validate input before deserialization",
        ),
        (
            r"kSecAttrAccessible.*Always",
            ObjCVulnType.KEYCHAIN_MISUSE,
            "CWE-312",
            "Keychain misuse: accessible always",
            "Use WhenUnlockedThisDeviceOnly",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[ObjCFinding] = []

    def analyze(self, file_path: str, content: str) -> list[ObjCFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    ObjCFinding(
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
        dangerous = ["system", "popen", "CC_MD5", "CC_SHA1", "NSKeyedUnarchiver"]
        count = 0
        for func in dangerous:
            count += len(re.findall(re.escape(func), content))
        return count
