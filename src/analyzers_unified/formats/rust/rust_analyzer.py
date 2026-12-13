"""
Rust Language Analyzer — Rust语言安全分析
============================================

对标: CodeQL Rust支持 (2025-07), Semgrep Rust
目标: Rust语言安全分析
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


logger = logging.getLogger(__name__)


class RustVulnType(StrEnum):
    UNSAFE_BLOCK = "unsafe_block"
    MEMORY_SAFETY = "memory_safety"
    INTEGER_OVERFLOW = "integer_overflow"
    PANIC_RISK = "panic_risk"
    UNWRAP_RISK = "unwrap_risk"
    EXPECT_RISK = "expect_risk"
    COMMAND_INJECTION = "command_injection"
    SQL_INJECTION = "sql_injection"
    PATH_TRAVERSAL = "path_traversal"
    HARDCODED_SECRET = "hardcoded_secret"
    WEAK_CRYPTO = "weak_crypto"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    RACE_CONDITION = "race_condition"


@dataclass
class RustFinding:
    vuln_type: RustVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.0


class RustAnalyzer:
    """Rust语言安全分析器"""

    PATTERNS = [
        (
            r"\bunsafe\s*\{",
            RustVulnType.UNSAFE_BLOCK,
            "CWE-798",
            "Unsafe block usage — bypasses Rust safety guarantees",
            "Minimize unsafe blocks; document safety invariants",
        ),
        (
            r"\.unwrap\s*\(\s*\)",
            RustVulnType.UNWRAP_RISK,
            "CWE-755",
            "unwrap() can panic on None/Err — potential denial of service",
            "Use match, if let, or ? operator instead of unwrap()",
        ),
        (
            r"\.expect\s*\(",
            RustVulnType.EXPECT_RISK,
            "CWE-755",
            "expect() can panic — potential denial of service",
            "Use match or ? operator for error handling",
        ),
        (
            r"as\s+(?:i8|u8|i16|u16|i32|u32|i64|u64)\b",
            RustVulnType.INTEGER_OVERFLOW,
            "CWE-190",
            "Type cast may cause integer overflow/truncation",
            "Use try_from/try_into or checked arithmetic",
        ),
        (
            r"\bwrapping_(?:add|sub|mul|shl|shr)\s*\(",
            RustVulnType.INTEGER_OVERFLOW,
            "CWE-190",
            "Wrapping arithmetic silently overflows",
            "Use checked_* or saturating_* for safety-critical code",
        ),
        (
            r"Command::new\s*\([^)]*format!",
            RustVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command::new with format! — potential command injection",
            "Pass arguments as separate array elements, not formatted string",
        ),
        (
            r"std::process::Command.*\.arg\s*\(\s*.*\+",
            RustVulnType.COMMAND_INJECTION,
            "CWE-78",
            "Command arg with string concatenation — potential injection",
            "Use separate .arg() calls for each argument",
        ),
        (
            r"query\s*\(\s*format!",
            RustVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL query with format! — potential SQL injection",
            "Use parameterized queries with bound parameters",
        ),
        (
            r"execute\s*\(\s*format!",
            RustVulnType.SQL_INJECTION,
            "CWE-89",
            "SQL execute with format! — potential SQL injection",
            "Use prepared statements with parameters",
        ),
        (
            r"fs::read\s*\(\s*.*request|fs::read_to_string\s*\(\s*.*request",
            RustVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "File read with user input — potential path traversal",
            "Validate and canonicalize paths; restrict to allowed directories",
        ),
        (
            r"fs::write\s*\(\s*.*request",
            RustVulnType.PATH_TRAVERSAL,
            "CWE-22",
            "File write with user input — potential path traversal",
            "Validate and canonicalize paths",
        ),
        (
            r'(?:password|passwd|secret|token|api_key|apikey)\s*=\s*["\'][^"\']{4,}["\']',
            RustVulnType.HARDCODED_SECRET,
            "CWE-798",
            "Hardcoded secret in source code",
            "Use environment variables or secrets management",
        ),
        (
            r"md5\s*::|sha1\s*::",
            RustVulnType.WEAK_CRYPTO,
            "CWE-327",
            "Weak hash algorithm (MD5/SHA1)",
            "Use SHA-256 or stronger",
        ),
        (
            r"rand::thread_rng\(\)\.gen",
            RustVulnType.WEAK_CRYPTO,
            "CWE-330",
            "Non-cryptographic random for security purposes",
            "Use rand::rngs::OsRng for cryptographic randomness",
        ),
        (
            r"serde_json::from_str\s*\(.*request|serde_json::from_slice\s*\(.*request",
            RustVulnType.INSECURE_DESERIALIZATION,
            "CWE-502",
            "Deserialization of user input — potential code execution",
            "Validate input before deserialization; use strict schemas",
        ),
        (
            r"Arc::new\s*\(.*Mutex|RwLock.*\bunwrap\b",
            RustVulnType.RACE_CONDITION,
            "CWE-362",
            "Mutex/RwLock with unwrap — potential panic under contention",
            "Handle lock poisoning properly",
        ),
        (
            r"panic!\s*\(",
            RustVulnType.PANIC_RISK,
            "CWE-755",
            "Explicit panic! — potential denial of service",
            "Use Result/Option for error handling instead of panic",
        ),
        (
            r"todo!\s*\(|unimplemented!\s*\(",
            RustVulnType.PANIC_RISK,
            "CWE-755",
            "todo!/unimplemented! macro — will panic at runtime",
            "Implement the function or return an error",
        ),
        (
            r"\bunwrap_or_default\s*\(\s*\)",
            RustVulnType.UNWRAP_RISK,
            "CWE-755",
            "unwrap_or_default — may hide errors silently",
            "Handle errors explicitly",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[RustFinding] = []

    def analyze(self, file_path: str, content: str) -> list[RustFinding]:
        """分析Rust代码"""
        self.findings = []
        lines = content.splitlines()

        for pattern, vuln_type, cwe, desc, remediation in self.PATTERNS:
            for match in re.finditer(pattern, content, re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                self.findings.append(
                    RustFinding(
                        vuln_type=vuln_type,
                        cwe_id=cwe,
                        severity=self._severity_for(cwe),
                        file_path=file_path,
                        line_number=line_num,
                        description=desc,
                        evidence=line_content[:200],
                        remediation=remediation,
                        confidence=0.75,
                    )
                )

        return self.findings

    def _severity_for(self, cwe: str) -> str:
        critical_cwes = {"CWE-78", "CWE-89", "CWE-502"}
        high_cwes = {"CWE-798", "CWE-22", "CWE-190"}
        medium_cwes = {"CWE-327", "CWE-330", "CWE-362", "CWE-755"}
        if cwe in critical_cwes:
            return "CRITICAL"
        if cwe in high_cwes:
            return "HIGH"
        if cwe in medium_cwes:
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
                "evidence": f.evidence,
                "remediation": f.remediation,
                "confidence": f.confidence,
            }
            for f in self.findings
        ]

    def count_unsafe_blocks(self, content: str) -> int:
        """统计unsafe块数量"""
        return len(re.findall(r"\bunsafe\s*\{", content))

    def count_unwraps(self, content: str) -> int:
        """统计unwrap调用数量"""
        return len(re.findall(r"\.unwrap\s*\(\s*\)", content))

    def has_clippy_safety_issues(self, content: str) -> bool:
        """检查是否有clippy安全问题"""
        clippy_patterns = [
            r"#\[allow\(clippy::.*\)\]",
            r"#\[allow\(dead_code\)\]",
        ]
        return any(re.search(p, content) for p in clippy_patterns)
