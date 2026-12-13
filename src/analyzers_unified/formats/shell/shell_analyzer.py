"""
Shell/Bash Language Analyzer — Shell语言安全分析
================================================

对标: ShellCheck, Semgrep Shell
目标: Shell/Bash脚本安全分析
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum


logger = logging.getLogger(__name__)


class ShellVulnType(StrEnum):
    COMMAND_INJECTION = "command_injection"
    HARDCODED_SECRET = "hardcoded_secret"
    PATH_TRAVERSAL = "path_traversal"
    INSECURE_TEMP_FILE = "insecure_temp_file"
    UNSAFE_EVAL = "unsafe_eval"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    WEAK_PERMISSIONS = "weak_permissions"


@dataclass
class ShellFinding:
    vuln_type: ShellVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class ShellAnalyzer:
    """Shell/Bash语言安全分析器"""

    PATTERNS = [
        (
            r"\beval\s+.*\$",
            ShellVulnType.UNSAFE_EVAL,
            "CWE-94",
            "Unsafe eval: eval with variable",
            "Avoid eval with variables",
        ),
        (
            r"\beval\s+.*`",
            ShellVulnType.UNSAFE_EVAL,
            "CWE-94",
            "Unsafe eval: eval with backtick",
            "Avoid eval with command substitution",
        ),
        (
            r'(?:password|secret|token|apikey)\s*=\s*["\'][^"\']{4,}["\']',
            ShellVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in script",
            "Use environment variables or secret management",
        ),
        (
            r"\bcat\s+.*\$1|\bcat\s+.*\$ARGV",
            ShellVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: cat with argument",
            "Validate file paths",
        ),
        (
            r"\brm\s+-rf\s+.*\$",
            ShellVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Dangerous rm: rm -rf with variable",
            "Validate paths before rm -rf",
        ),
        (
            r"\bmktemp\s+(?!-d)",
            ShellVulnType.INSECURE_TEMP_FILE,
            "CWE-377",
            "Insecure temp file: mktemp without -d",
            "Use mktemp -d or mktemp -p",
        ),
        (
            r"\bchmod\s+777\b",
            ShellVulnType.WEAK_PERMISSIONS,
            "CWE-732",
            "Weak permissions: chmod 777",
            "Use least privilege permissions",
        ),
        (
            r"\bsudo\s+.*\$",
            ShellVulnType.PRIVILEGE_ESCALATION,
            "CWE-250",
            "Privilege escalation: sudo with variable",
            "Validate commands before sudo",
        ),
        (
            r"\bcurl\s+.*\|\s*sh|\bwget\s+.*\|\s*sh",
            ShellVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: pipe to shell",
            "Download, verify, then execute",
        ),
        (
            r"\bsource\s+.*\$",
            ShellVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: source with variable",
            "Validate file paths before sourcing",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[ShellFinding] = []

    def analyze(self, file_path: str, content: str) -> list[ShellFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    ShellFinding(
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
        if cwe in {"CWE-78", "CWE-94"}:
            return "CRITICAL"
        if cwe in {"CWE-22", "CWE-798", "CWE-250"}:
            return "HIGH"
        if cwe in {"CWE-377", "CWE-732"}:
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

    def count_dangerous_patterns(self, content: str) -> int:
        dangerous = [r"\beval\b", r"\bsudo\b", r"chmod\s+777", r"rm\s+-rf"]
        count = 0
        for pattern in dangerous:
            count += len(re.findall(pattern, content))
        return count
