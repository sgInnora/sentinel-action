"""
C/C++ Language Analyzer — C/C++语言安全分析
================================================

对标: Semgrep C/C++, CodeQL C/C++
目标: C/C++语言安全分析
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum


logger = logging.getLogger(__name__)


class CPPVulnType(StrEnum):
    BUFFER_OVERFLOW = "buffer_overflow"
    FORMAT_STRING = "format_string"
    USE_AFTER_FREE = "use_after_free"
    NULL_DEREF = "null_deref"
    INTEGER_OVERFLOW = "integer_overflow"
    COMMAND_INJECTION = "command_injection"
    HARDCODED_SECRET = "hardcoded_secret"
    RACE_CONDITION = "race_condition"


@dataclass
class CPPFinding:
    vuln_type: CPPVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class CPPAnalyzer:
    """C/C++语言安全分析器"""

    PATTERNS = [
        (
            r"\bstrcpy\s*\(",
            CPPVulnType.BUFFER_OVERFLOW,
            "CWE-120",
            "Buffer overflow: strcpy without bounds check",
            "Use strncpy or strlcpy with size limit",
        ),
        (
            r"\bstrcat\s*\(",
            CPPVulnType.BUFFER_OVERFLOW,
            "CWE-120",
            "Buffer overflow: strcat without bounds check",
            "Use strncat with size limit",
        ),
        (
            r"\bgets\s*\(",
            CPPVulnType.BUFFER_OVERFLOW,
            "CWE-242",
            "Buffer overflow: gets is inherently unsafe",
            "Use fgets with buffer size",
        ),
        (
            r"\bsprintf\s*\(",
            CPPVulnType.BUFFER_OVERFLOW,
            "CWE-120",
            "Buffer overflow: sprintf without bounds check",
            "Use snprintf with size limit",
        ),
        (
            r'\bscanf\s*\(\s*["\']%s',
            CPPVulnType.BUFFER_OVERFLOW,
            "CWE-120",
            "Buffer overflow: scanf with %s without width limit",
            "Use scanf with width specifier",
        ),
        (
            r"\bprintf\s*\(\s*[^,)]*\b[a-z_]\w*\s*\)",
            CPPVulnType.FORMAT_STRING,
            "CWE-134",
            "Format string: printf with variable format",
            'Use printf("%s", var) not printf(var)',
        ),
        (
            r"\bfprintf\s*\(\s*[^,]*,\s*[^,)]*\b[a-z_]\w*\s*\)",
            CPPVulnType.FORMAT_STRING,
            "CWE-134",
            "Format string: fprintf with variable format",
            "Use fixed format string",
        ),
        (
            r"\bsystem\s*\(",
            CPPVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: system() call",
            "Use execve with argument array",
        ),
        (
            r"\bpopen\s*\(",
            CPPVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: popen() call",
            "Use fork+exec with argument array",
        ),
        (
            r'(?:password|secret|token|apikey)\s*=\s*["\'][^"\']{4,}["\']',
            CPPVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use environment variables or config files",
        ),
        (
            r"\bfree\s*\(\s*(\w+)\s*\)[^;]*;\s*[^;]*\b\1\b",
            CPPVulnType.USE_AFTER_FREE,
            "CWE-416",
            "Use after free: pointer used after free()",
            "Set pointer to NULL after free",
        ),
        (
            r"\bmemcpy\s*\(\s*[^,]+,\s*[^,]+,\s*\w+\s*\)",
            CPPVulnType.BUFFER_OVERFLOW,
            "CWE-120",
            "Buffer overflow: memcpy with unchecked size",
            "Validate size before memcpy",
        ),
        (
            r"\batoi\s*\(",
            CPPVulnType.INTEGER_OVERFLOW,
            "CWE-190",
            "Integer overflow: atoi without bounds check",
            "Use strtol with error checking",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[CPPFinding] = []

    def analyze(self, file_path: str, content: str) -> list[CPPFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    CPPFinding(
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
        if cwe in {"CWE-78", "CWE-242"}:
            return "CRITICAL"
        if cwe in {"CWE-120", "CWE-416", "CWE-798"}:
            return "HIGH"
        if cwe in {"CWE-134", "CWE-190"}:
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

    def count_unsafe_functions(self, content: str) -> int:
        unsafe = ["strcpy", "strcat", "gets", "sprintf", "scanf"]
        count = 0
        for func in unsafe:
            count += len(re.findall(rf"\b{func}\s*\(", content))
        return count
