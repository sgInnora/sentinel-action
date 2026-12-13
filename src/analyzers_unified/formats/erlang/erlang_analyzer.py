"""
Erlang Language Analyzer — Erlang语言安全分析
================================================

对标: Semgrep Erlang, elvis
目标: Erlang/OTP语言安全分析
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum


logger = logging.getLogger(__name__)


class ErlangVulnType(StrEnum):
    COMMAND_INJECTION = "command_injection"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    UNSAFE_RPC = "unsafe_rpc"
    NODE_COOKIE_RISK = "node_cookie_risk"


@dataclass
class ErlangFinding:
    vuln_type: ErlangVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class ErlangAnalyzer:
    """Erlang语言安全分析器"""

    PATTERNS = [
        (
            r"\bos:cmd\s*\(",
            ErlangVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: os:cmd",
            "Use open_port with validated input",
        ),
        (
            r'(?:[Pp]assword|[Ss]ecret|[Tt]oken|[Aa]pikey)\s*=\s*["\'][^"\']{4,}["\']',
            ErlangVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use environment variables",
        ),
        (
            r"\bcrypto:hash\s*\(\s*md5",
            ErlangVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: MD5 usage",
            "Use crypto:hash(sha256)",
        ),
        (
            r"\bcrypto:hash\s*\(\s*sha",
            ErlangVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: SHA1 usage",
            "Use crypto:hash(sha256)",
        ),
        (
            r"\bbinary_to_term\s*\(",
            ErlangVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Insecure deserialization: binary_to_term",
            "Validate input before deserialization",
        ),
        (
            r"\brpc:call\s*\(\s*node",
            ErlangVulnType.UNSAFE_RPC,
            "CWE-918",
            "Unsafe RPC: rpc:call with node",
            "Validate RPC targets",
        ),
        (
            r'\bset_cookie\s*\(\s*["\']',
            ErlangVulnType.NODE_COOKIE_RISK,
            "CWE-798",
            "Node cookie risk: hardcoded cookie",
            "Use environment variable for cookie",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[ErlangFinding] = []

    def analyze(self, file_path: str, content: str) -> list[ErlangFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    ErlangFinding(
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
        if cwe in {"CWE-78", "CWE-502"}:
            return "CRITICAL"
        if cwe in {"CWE-798", "CWE-918"}:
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
        dangerous = ["os:cmd", "binary_to_term", "rpc:call"]
        count = 0
        for func in dangerous:
            count += len(re.findall(re.escape(func), content))
        return count
