"""
AI Logic Vulnerability Detector — 逻辑漏洞AI检测
====================================================

对标: Semgrep AI-powered detection beta (2025)
目标: 检测IDOR/授权缺陷/业务逻辑漏洞

功能:
1. IDOR检测 — 不安全直接对象引用
2. 授权缺陷检测 — 缺失/不当授权检查
3. 业务逻辑漏洞 — 状态机/竞态/工作流绕过
4. API参数篡改 — 批量赋值/过度暴露
5. 速率限制缺失 — API滥用风险
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


logger = logging.getLogger(__name__)


class LogicVulnType(StrEnum):
    IDOR = "idor"
    AUTH_BYPASS = "auth_bypass"
    BUSINESS_LOGIC = "business_logic"
    MASS_ASSIGNMENT = "mass_assignment"
    RATE_LIMIT_MISSING = "rate_limit_missing"
    STATE_MANIPULATION = "state_manipulation"
    RACE_CONDITION = "race_condition"
    WORKFLOW_BYPASS = "workflow_bypass"


@dataclass
class LogicVulnFinding:
    """逻辑漏洞发现"""

    vuln_type: LogicVulnType
    cwe_id: str
    severity: str
    file_path: str
    line_number: int
    description: str
    evidence: str
    remediation: str
    confidence: float = 0.0


class LogicVulnDetector:
    """逻辑漏洞检测器"""

    # IDOR模式: 直接对象引用无授权检查
    IDOR_PATTERNS = [
        (
            r"(?:get|find|load|fetch|delete|update|edit|view)(?:ById|by_id|_by_id)\s*\(",
            "CWE-639",
            "IDOR: direct object reference without authorization check",
        ),
        (
            r"\.findById\((?:request|req)\.",
            "CWE-639",
            "IDOR: findById with user input without auth",
        ),
    ]

    # 授权缺失模式
    AUTH_BYPASS_PATTERNS = [
        (
            r"@(?:GetMapping|PostMapping|PutMapping|DeleteMapping|RequestMapping)\s*\([^)]*\)\s*\n\s*(?:public|async)\s+(?!.*(?:@PreAuthorize|@RequiresPermissions|@Secured|@Authorize|check_permission|require_auth|@authenticated))",
            "CWE-862",
            "Missing authorization on endpoint",
        ),
        (
            r"def\s+(?:get|post|put|delete|patch)_\w+\s*\([^)]*\)\s*:\s*(?!.*(?:require_auth|check_permission|@login_required|@authorized))",
            "CWE-862",
            "Missing auth decorator on route handler",
        ),
        (
            r"app\.(?:get|post|put|delete)\s*\([^,]+,\s*(?!.*(?:auth|verify|check))",
            "CWE-862",
            "Express route without auth middleware",
        ),
    ]

    # 批量赋值模式
    MASS_ASSIGNMENT_PATTERNS = [
        (
            r"\.update\s*\(\s*(?:request|req)\.(?:body|json|all)\s*\)",
            "CWE-915",
            "Mass assignment: direct request body to update",
        ),
        (
            r"\.assign\s*\(\s*(?:request|req)\.(?:body|json|all)\s*\)",
            "CWE-915",
            "Mass assignment: direct request body to assign",
        ),
        (
            r"\*\*\s*(?:request|req)\.(?:body|json)\s*[,)]",
            "CWE-915",
            "Mass assignment: spread of request body",
        ),
        (
            r"User\.new\s*\(\s*(?:request|req)\.(?:body|params)\s*\)",
            "CWE-915",
            "Mass assignment: direct request to model constructor",
        ),
    ]

    # 速率限制缺失模式
    RATE_LIMIT_PATTERNS = [
        (
            r"@(?:PostMapping|RequestMapping)\s*\([^)]*(?:login|signin|register|signup|password|reset)[^)]*\)\s*\n\s*(?:public|async)\s+(?!.*(?:@RateLimit|@Throttle|rate_limit|limiter))",
            "CWE-770",
            "Missing rate limit on sensitive endpoint",
        ),
        (
            r'app\.(?:post|get)\s*\([\'"](?:/login|/signin|/register|/signup|/password|/reset)[\'"]\s*,\s*(?!.*(?:rateLimit|limiter|throttle))',
            "CWE-770",
            "Express sensitive route without rate limit",
        ),
    ]

    # 竞态条件模式
    RACE_CONDITION_PATTERNS = [
        (
            r"(?:balance|count|stock|inventory|credits)\s*(?:[-+]=?|=\s*\w+\s*[-+])",
            "CWE-362",
            "Race condition: read-modify-write on shared state without lock",
        ),
        (
            r"CHECK\s*\([^)]*(?:balance|stock|count)[^)]*\)\s*;\s*UPDATE",
            "CWE-362",
            "TOCTOU: check-then-update without transaction",
        ),
    ]

    def __init__(self) -> None:
        self.findings: list[LogicVulnFinding] = []

    def detect(self, file_path: str, content: str, language: str = "") -> list[LogicVulnFinding]:
        """检测逻辑漏洞"""
        self.findings = []
        lines = content.splitlines()

        patterns_map = [
            (self.IDOR_PATTERNS, LogicVulnType.IDOR),
            (self.AUTH_BYPASS_PATTERNS, LogicVulnType.AUTH_BYPASS),
            (self.MASS_ASSIGNMENT_PATTERNS, LogicVulnType.MASS_ASSIGNMENT),
            (self.RATE_LIMIT_PATTERNS, LogicVulnType.RATE_LIMIT_MISSING),
            (self.RACE_CONDITION_PATTERNS, LogicVulnType.RACE_CONDITION),
        ]

        for patterns, vuln_type in patterns_map:
            for pattern, cwe, desc in patterns:
                for match in re.finditer(pattern, content, re.MULTILINE):
                    line_num = content[: match.start()].count("\n") + 1
                    line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                    self.findings.append(
                        LogicVulnFinding(
                            vuln_type=vuln_type,
                            cwe_id=cwe,
                            severity=self._severity_for(cwe),
                            file_path=file_path,
                            line_number=line_num,
                            description=desc,
                            evidence=line_content[:200],
                            remediation=self._remediation_for(vuln_type),
                            confidence=0.75,
                        )
                    )

        return self.findings

    def _severity_for(self, cwe: str) -> str:
        high_cwes = {"CWE-639", "CWE-862", "CWE-362"}
        medium_cwes = {"CWE-915", "CWE-770"}
        if cwe in high_cwes:
            return "HIGH"
        if cwe in medium_cwes:
            return "MEDIUM"
        return "LOW"

    def _remediation_for(self, vuln_type: LogicVulnType) -> str:
        remediations = {
            LogicVulnType.IDOR: "Add authorization check: verify current user owns or has access to the requested resource",
            LogicVulnType.AUTH_BYPASS: "Add authorization decorator/middleware to all sensitive endpoints",
            LogicVulnType.MASS_ASSIGNMENT: "Use allowlist of properties or DTO instead of binding raw request body",
            LogicVulnType.RATE_LIMIT_MISSING: "Add rate limiting (e.g., @RateLimit, express-rate-limit) to sensitive endpoints",
            LogicVulnType.RACE_CONDITION: "Use database transactions, optimistic locking, or atomic operations",
        }
        return remediations.get(vuln_type, "Review and add appropriate security controls")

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
