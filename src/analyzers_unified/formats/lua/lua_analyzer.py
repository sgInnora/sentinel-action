"""
Lua Language Analyzer — Lua语言安全分析
================================================

对标: Semgrep Lua, luacheck
目标: Lua语言安全分析 (游戏/嵌入式/Redis脚本)
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum


logger = logging.getLogger(__name__)


class LuaVulnType(StrEnum):
    COMMAND_INJECTION = "command_injection"
    SQL_INJECTION = "sql_injection"
    PATH_TRAVERSAL = "path_traversal"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    GLOBAL_VARIABLE_RISK = "global_variable_risk"
    DANGEROUS_FUNCTION = "dangerous_function"


@dataclass
class LuaFinding:
    vuln_type: LuaVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class LuaAnalyzer:
    """Lua语言安全分析器"""

    PATTERNS = [
        (
            r"\bos\.execute\s*\(",
            LuaVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: os.execute",
            "Use io.popen with validated input",
        ),
        (
            r"\bio\.popen\s*\(",
            LuaVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: io.popen",
            "Validate input before execution",
        ),
        (
            r"\bloadstring\s*\(",
            LuaVulnType.DANGEROUS_FUNCTION,
            "CWE-94",
            "Code injection: loadstring",
            "Use load() with validated input",
        ),
        (
            r'\bload\s*\(\s*["\']',
            LuaVulnType.DANGEROUS_FUNCTION,
            "CWE-94",
            "Code injection: load with string",
            "Avoid dynamic code loading",
        ),
        (
            r"\bdofile\s*\(",
            LuaVulnType.DANGEROUS_FUNCTION,
            "CWE-94",
            "Code injection: dofile",
            "Use require() with validated modules",
        ),
        (
            r"\brequire\s*\(\s*.*\.\.",
            LuaVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: require with concatenation",
            "Use fixed module names",
        ),
        (
            r'(?:password|secret|token|apikey)\s*=\s*["\'][^"\']{4,}["\']',
            LuaVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use environment variables",
        ),
        (r"\bmd5\s*\(", LuaVulnType.WEAK_CRYPTO, "CWE-327", "Weak hash: MD5 usage", "Use SHA-256"),
        (
            r"\bloadstring\s*\(\s*.*string\.dump",
            LuaVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Insecure deserialization: loadstring with dump",
            "Use JSON or safe serialization",
        ),
        (
            r"\b_G\s*\[",
            LuaVulnType.GLOBAL_VARIABLE_RISK,
            "CWE-755",
            "Global variable access: _G indexing",
            "Use local variables",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[LuaFinding] = []

    def analyze(self, file_path: str, content: str) -> list[LuaFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    LuaFinding(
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
        if cwe in {"CWE-78", "CWE-94", "CWE-502"}:
            return "CRITICAL"
        if cwe in {"CWE-22", "CWE-798"}:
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

    def count_dangerous_functions(self, content: str) -> int:
        dangerous = [
            r"\bos\.execute\b",
            r"\bio\.popen\b",
            r"\bloadstring\b",
            r"\bdofile\b",
            r"\bload\s*\(",
        ]
        count = 0
        for pattern in dangerous:
            count += len(re.findall(pattern, content))
        return count
