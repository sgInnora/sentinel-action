"""
AI-Generated Code Security Checker — AI生成代码安全检查
=========================================================

对标: Replit+Semgrep集成 (2025), GitHub Copilot Autofix
目标: 检查AI生成代码的安全问题

功能:
1. AI代码模式检测 — 识别AI生成代码特征
2. AI特定漏洞检测 — 提示注入/过度代理/数据泄露
3. AI代码质量评估 — 幻觉API/不安全模式
4. AI代码修复建议 — 安全替代方案
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


logger = logging.getLogger(__name__)


class AICodeIssueType(StrEnum):
    PROMPT_INJECTION = "prompt_injection"
    EXCESSIVE_AGENCY = "excessive_agency"
    DATA_EXFILTRATION = "data_exfiltration"
    HALLUCINATED_API = "hallucinated_api"
    UNSAFE_PATTERN = "unsafe_pattern"
    HARDCODED_SECRET = "hardcoded_secret"
    MISSING_VALIDATION = "missing_validation"
    INSECURE_DEFAULT = "insecure_default"


@dataclass
class AICodeFinding:
    issue_type: AICodeIssueType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.0


class AIGenCodeSecurityChecker:
    """AI生成代码安全检查器"""

    # 提示注入模式
    PROMPT_INJECTION_PATTERNS = [
        (
            r'(?:system|user|assistant)\s*(?:prompt|message|input)\s*(?:\+|=)\s*["\'].*(?:ignore|disregard|forget|override|new instructions)',
            "CWE-1037",
            "Prompt injection: user input concatenated to system prompt",
        ),
        (
            r"eval\s*\(\s*(?:request|user_input|input|prompt)",
            "CWE-94",
            "Code injection via eval of user input",
        ),
        (
            r"(?:prompt|message)\s*(?:\+|=)\s*.*(?:request|user_input|user_msg|input)",
            "CWE-1037",
            "Prompt injection: user input appended to prompt",
        ),
    ]

    # 过度代理模式
    EXCESSIVE_AGENCY_PATTERNS = [
        (
            r"(?:tool|function|api|subprocess)\s*\.\s*(?:execute|run|call|invoke|Popen)\s*\(\s*(?:request|user_input|input|request\.\w+)",
            "CWE-913",
            "Excessive agency: user input directly controls tool execution",
        ),
        (
            r"subprocess\.(?:run|call|Popen)\s*\(\s*(?:request|user_input|input)",
            "CWE-78",
            "Command injection: user input to subprocess",
        ),
        (
            r"os\.system\s*\(\s*(?:request|user_input|input)",
            "CWE-78",
            "Command injection: user input to os.system",
        ),
        (
            r"(?:shell=True|shell=1)",
            "CWE-78",
            "Shell injection risk: shell=True with potentially user-controlled input",
        ),
    ]

    # 数据泄露模式
    DATA_EXFIL_PATTERNS = [
        (
            r'(?:requests|urllib|httpx|aiohttp)\.(?:get|post|put)\s*\(\s*["\']https?://(?!localhost|127\.0\.0\.1)',
            "CWE-200",
            "Data exfiltration risk: external HTTP request with potentially sensitive data",
        ),
        (
            r'(?:open|write|dump)\s*\(\s*["\'](?:/tmp|/var|/etc|C:\\\\)',
            "CWE-732",
            "Insecure file write to system directory",
        ),
        (
            r"(?:send|transmit|upload)\s*\(\s*(?:request|user_input|input|data|token|key|secret)",
            "CWE-200",
            "Potential data exfiltration of sensitive data",
        ),
    ]

    # 幻觉API模式 (AI常见幻觉)
    HALLUCINATED_API_PATTERNS = [
        (
            r"\.get_or_create_default\s*\(",
            "CWE-1188",
            "Hallucinated API: get_or_create_default does not exist in standard libraries",
        ),
        (
            r"\.safe_execute\s*\(",
            "CWE-1188",
            "Hallucinated API: safe_execute is not a standard function",
        ),
        (r"\.auto_fix\s*\(", "CWE-1188", "Hallucinated API: auto_fix is not a standard function"),
        (
            r"import\s+(?:magic_utils|auto_helper|smart_lib)\b",
            "CWE-1188",
            "Hallucinated import: module does not exist",
        ),
    ]

    # 不安全模式
    UNSAFE_PATTERNS = [
        (
            r"pickle\.loads?\s*\(",
            "CWE-502",
            "Unsafe deserialization: pickle.loads can execute arbitrary code",
        ),
        (r"yaml\.load\s*\(\s*[^)]*\)\s*(?!.*Loader)", "CWE-502", "Unsafe YAML load without Loader"),
        (r"md5\s*\(", "CWE-327", "Weak hash: MD5 is cryptographically broken"),
        (r"sha1\s*\(", "CWE-327", "Weak hash: SHA1 is cryptographically broken"),
        (r"random\.random\s*\(\s*\)", "CWE-330", "Weak random: use secrets module for security"),
        (
            r'(?:password|passwd|secret|token|api_key|apikey)\s*=\s*["\'][^"\']{4,}["\']',
            "CWE-798",
            "Hardcoded secret in source code",
        ),
    ]

    # 缺失验证模式
    MISSING_VALIDATION_PATTERNS = [
        (
            r"(?:int|float|str)\s*\(\s*(?:request|input|user_input)",
            "CWE-20",
            "Missing input validation: direct type conversion of user input",
        ),
        (
            r"\.format\s*\(\s*(?:request|input|user_input)",
            "CWE-134",
            "Format string: user input in format string",
        ),
        (
            r'f["\'].*\{(?:request|input|user_input)',
            "CWE-134",
            "Format string: user input in f-string",
        ),
    ]

    # 不安全默认模式
    INSECURE_DEFAULT_PATTERNS = [
        (r"verify\s*=\s*False", "CWE-295", "Insecure default: SSL verification disabled"),
        (r"ssl\._create_unverified_context", "CWE-295", "Insecure default: unverified SSL context"),
        (r"check_hostname\s*=\s*False", "CWE-295", "Insecure default: hostname check disabled"),
        (
            r"allow_redirects\s*=\s*True",
            "CWE-601",
            "Insecure default: redirects allowed (SSRF risk)",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[AICodeFinding] = []

    def detect(self, file_path: str, content: str, language: str = "") -> list[AICodeFinding]:
        """检测AI生成代码安全问题"""
        self.findings = []
        lines = content.splitlines()

        patterns_map = [
            (self.PROMPT_INJECTION_PATTERNS, AICodeIssueType.PROMPT_INJECTION),
            (self.EXCESSIVE_AGENCY_PATTERNS, AICodeIssueType.EXCESSIVE_AGENCY),
            (self.DATA_EXFIL_PATTERNS, AICodeIssueType.DATA_EXFILTRATION),
            (self.HALLUCINATED_API_PATTERNS, AICodeIssueType.HALLUCINATED_API),
            (self.UNSAFE_PATTERNS, AICodeIssueType.UNSAFE_PATTERN),
            (self.MISSING_VALIDATION_PATTERNS, AICodeIssueType.MISSING_VALIDATION),
            (self.INSECURE_DEFAULT_PATTERNS, AICodeIssueType.INSECURE_DEFAULT),
        ]

        for patterns, issue_type in patterns_map:
            for pattern, cwe, desc in patterns:
                for match in re.finditer(pattern, content, re.MULTILINE):
                    line_num = content[: match.start()].count("\n") + 1
                    line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                    self.findings.append(
                        AICodeFinding(
                            issue_type=issue_type,
                            cwe_id=cwe,
                            severity=self._severity_for(cwe),
                            file_path=file_path,
                            line_number=line_num,
                            description=desc,
                            evidence=line_content[:200],
                            remediation=self._remediation_for(issue_type),
                            confidence=0.80,
                        )
                    )

        return self.findings

    def _severity_for(self, cwe: str) -> str:
        critical_cwes = {"CWE-94", "CWE-78", "CWE-502"}
        high_cwes = {"CWE-1037", "CWE-913", "CWE-798", "CWE-295"}
        medium_cwes = {"CWE-327", "CWE-200", "CWE-20", "CWE-134", "CWE-601", "CWE-732"}
        low_cwes = {"CWE-330", "CWE-1188"}
        if cwe in critical_cwes:
            return "CRITICAL"
        if cwe in high_cwes:
            return "HIGH"
        if cwe in medium_cwes:
            return "MEDIUM"
        return "LOW"

    def _remediation_for(self, issue_type: AICodeIssueType) -> str:
        remediations = {
            AICodeIssueType.PROMPT_INJECTION: "Sanitize and validate all user input before incorporating into prompts; use structured prompt templates",
            AICodeIssueType.EXCESSIVE_AGENCY: "Implement allowlists for tool execution; require explicit user confirmation for sensitive operations",
            AICodeIssueType.DATA_EXFILTRATION: "Validate and restrict outbound data; use allowlists for external endpoints; encrypt sensitive data",
            AICodeIssueType.HALLUCINATED_API: "Verify all API calls against official documentation; use type checkers to catch non-existent methods",
            AICodeIssueType.UNSAFE_PATTERN: "Replace unsafe patterns with secure alternatives (e.g., hmac instead of md5, json instead of pickle)",
            AICodeIssueType.HARDCODED_SECRET: "Move secrets to environment variables or secret management (e.g., Vault, AWS Secrets Manager)",
            AICodeIssueType.MISSING_VALIDATION: "Add input validation: type checking, range checking, and sanitization before processing",
            AICodeIssueType.INSECURE_DEFAULT: "Use secure defaults: verify=True for SSL, restrict redirects, validate hostnames",
        }
        return remediations.get(issue_type, "Review and apply appropriate security controls")

    def to_dict_list(self) -> list[dict]:
        return [
            {
                "issue_type": f.issue_type.value,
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

    def is_likely_ai_generated(self, content: str) -> bool:
        """启发式检测代码是否可能由AI生成"""
        ai_indicators = [
            r"# (?:AI|GPT|Copilot|generated|auto-generated)",
            r"// (?:AI|GPT|Copilot|generated|auto-generated)",
            r'"""(?:AI|GPT|Copilot|generated)',
            r"(?:TODO|FIXME|HACK|NOTE).*(?:AI|GPT|Copilot|generated)",
            r'def\s+\w+\s*\([^)]*\)\s*:\s*"""[^\n]*generated',
        ]
        for pattern in ai_indicators:
            if re.search(pattern, content, re.IGNORECASE):
                return True
        return False
