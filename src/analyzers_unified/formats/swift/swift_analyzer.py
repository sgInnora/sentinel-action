"""
Swift Language Analyzer — Swift语言安全分析
================================================

对标: Semgrep Swift, CodeQL Swift
目标: Swift语言安全分析 (iOS/macOS)
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from enum import StrEnum


logger = logging.getLogger(__name__)


class SwiftVulnType(StrEnum):
    COMMAND_INJECTION = "command_injection"
    SQL_INJECTION = "sql_injection"
    PATH_TRAVERSAL = "path_traversal"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    FORCE_UNWRAP_RISK = "force_unwrap_risk"
    INSECURE_STORAGE = "insecure_storage"
    KEYCHAIN_MISUSE = "keychain_misuse"
    URL_SCHEME_RISK = "url_scheme_risk"


@dataclass
class SwiftFinding:
    vuln_type: SwiftVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class SwiftAnalyzer:
    """Swift语言安全分析器"""

    PATTERNS = [
        (
            r"Process\s*\(\s*.*launch\s*\(\s*\)",
            SwiftVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: Process launch",
            "Validate input before Process execution",
        ),
        (
            r"shell\s*\(\s*.*\+",
            SwiftVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: shell with concatenation",
            "Use Process with argument array",
        ),
        (
            r"(?:execute|query)\s*\(\s*.*\\\(.*\+",
            SwiftVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: query with interpolation",
            "Use parameterized queries",
        ),
        (
            r"FileManager.*contentsAtPath\s*\(\s*.*request",
            SwiftVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: FileManager with user input",
            "Validate and canonicalize paths",
        ),
        (
            r'(?:password|secret|token|apikey)\s*=\s*["\'][^"\']{4,}["\']',
            SwiftVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use Keychain or environment variables",
        ),
        (
            r"CommonCrypto.*MD5|CC_MD5",
            SwiftVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: MD5 usage",
            "Use CryptoKit SHA256",
        ),
        (
            r"CommonCrypto.*SHA1|CC_SHA1",
            SwiftVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: SHA1 usage",
            "Use CryptoKit SHA256",
        ),
        (
            r"UserDefaults.*set\s*\(\s*.*password",
            SwiftVulnType.INSECURE_STORAGE,
            "CWE-312",
            "Insecure storage: password in UserDefaults",
            "Use Keychain for sensitive data",
        ),
        (
            r"UserDefaults.*set\s*\(\s*.*secret",
            SwiftVulnType.INSECURE_STORAGE,
            "CWE-312",
            "Insecure storage: secret in UserDefaults",
            "Use Keychain for sensitive data",
        ),
        (
            r"kSecClassGenericPassword.*kSecAttrAccessible.*Always",
            SwiftVulnType.KEYCHAIN_MISUSE,
            "CWE-312",
            "Keychain misuse: accessible when unlocked always",
            "Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly",
        ),
        (
            r"openURL\s*\(\s*URL\s*\(\s*string:.*request",
            SwiftVulnType.URL_SCHEME_RISK,
            "CWE-939",
            "URL scheme risk: openURL with user input",
            "Validate URL schemes before opening",
        ),
    ]

    # Force unwrap pattern (!) is tricky - match ! after identifier
    FORCE_UNWRAP_PATTERN = (
        r"\b\w+!",
        SwiftVulnType.FORCE_UNWRAP_RISK,
        "CWE-755",
        "Force unwrap risk: ! operator can cause crash",
        "Use optional binding or nil coalescing",
    )

    def __init__(self) -> None:
        self.findings: list[SwiftFinding] = []

    def analyze(self, file_path: str, content: str) -> list[SwiftFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    SwiftFinding(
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
        if cwe in {"CWE-78", "CWE-89"}:
            return "CRITICAL"
        if cwe in {"CWE-798", "CWE-22", "CWE-312", "CWE-939"}:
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

    def count_force_unwraps(self, content: str) -> int:
        return len(re.findall(r"\b\w+!", content))
