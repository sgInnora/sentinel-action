"""
TypeScript Language Analyzer — TypeScript语言安全分析
================================================

对标: Semgrep TypeScript, CodeQL TypeScript
目标: TypeScript/Node.js语言安全分析
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum


logger = logging.getLogger(__name__)


class TSVulnType(StrEnum):
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    COMMAND_INJECTION = "command_injection"
    PATH_TRAVERSAL = "path_traversal"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    SSRF = "ssrf"
    PROTOTYPE_POLLUTION = "prototype_pollution"
    REGEX_DOS = "regex_dos"


@dataclass
class TSFinding:
    vuln_type: TSVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.75


class TypeScriptAnalyzer:
    """TypeScript语言安全分析器"""

    PATTERNS = [
        (
            r"\bquery\s*\(\s*`.*\$\{",
            TSVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: query with template literal",
            "Use parameterized queries",
        ),
        (
            r"\bexecute\s*\(\s*`.*\$\{",
            TSVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL injection: execute with template literal",
            "Use parameterized queries",
        ),
        (
            r"\binnerHTML\s*=\s*.*req\.",
            TSVulnType.XSS,
            "CWE-79",
            "XSS: innerHTML with request data",
            "Use textContent or DOMPurify",
        ),
        (
            r"\bdocument\.write\s*\(",
            TSVulnType.XSS,
            "CWE-79",
            "XSS: document.write",
            "Use textContent or innerHTML with sanitization",
        ),
        (
            r"\bexec\s*\(\s*.*req\.",
            TSVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: exec with request",
            "Use execFile with argument array",
        ),
        (
            r"\bspawn\s*\(\s*.*req\.",
            TSVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command injection: spawn with request",
            "Use execFile with argument array",
        ),
        (
            r"\breadFile\s*\(\s*.*req\.",
            TSVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: readFile with request",
            "Validate and canonicalize paths",
        ),
        (
            r"\bcreateReadStream\s*\(\s*.*req\.",
            TSVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "Path traversal: createReadStream with request",
            "Validate paths",
        ),
        (
            r'(?:password|secret|token|apikey)\s*[:=]\s*["\'][^"\']{4,}["\']',
            TSVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use environment variables",
        ),
        (
            r'\bcreateHash\s*\(\s*["\']md5["\']',
            TSVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: MD5 usage",
            "Use sha256",
        ),
        (
            r'\bcreateHash\s*\(\s*["\']sha1["\']',
            TSVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash: SHA1 usage",
            "Use sha256",
        ),
        (
            r"\bJSON\.parse\s*\(\s*.*req\.",
            TSVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Insecure deserialization: JSON.parse with request",
            "Validate input schema",
        ),
        (
            r"\bfetch\s*\(\s*.*req\.",
            TSVulnType.SSRF,
            "CWE-918",
            "SSRF: fetch with request URL",
            "Validate and restrict URLs",
        ),
        (
            r"\baxios\s*\(\s*.*req\.",
            TSVulnType.SSRF,
            "CWE-918",
            "SSRF: axios with request URL",
            "Validate URLs",
        ),
        (
            r"\bObject\.assign\s*\(\s*.*req\.",
            TSVulnType.PROTOTYPE_POLLUTION,
            "CWE-1321",
            "Prototype pollution: Object.assign with request",
            "Use safe merge utilities",
        ),
        (
            r"\bnew RegExp\s*\(\s*.*req\.",
            TSVulnType.REGEX_DOS,
            "CWE-1333",
            "ReDoS: RegExp with user input",
            "Use safe regex patterns or RE2",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[TSFinding] = []

    def analyze(self, file_path: str, content: str) -> list[TSFinding]:
        self.findings = []
        lines = content.splitlines()
        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    TSFinding(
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
        if cwe in {"CWE-78", "CWE-89", "CWE-502", "CWE-1321"}:
            return "CRITICAL"
        if cwe in {"CWE-79", "CWE-22", "CWE-918", "CWE-798"}:
            return "HIGH"
        if cwe in {"CWE-327", "CWE-1333"}:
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

    def count_eval_usage(self, content: str) -> int:
        return len(re.findall(r"\beval\s*\(", content))
