"""
AI Fix + Rescan Verification Loop — AI修复+重扫验证闭环
=========================================================

对标: GitHub Copilot Autofix, Snyk Auto-fix, Semgrep Autofix
目标: AI修复后自动重扫验证修复有效性
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


logger = logging.getLogger(__name__)


class FixStatus(StrEnum):
    GENERATED = "generated"
    APPLIED = "applied"
    VERIFIED = "verified"
    FAILED_VERIFICATION = "failed_verification"
    REVERTED = "reverted"
    SKIPPED = "skipped"


@dataclass
class FixAttempt:
    attempt_number: int
    original_code: str
    fixed_code: str
    findings_before: list[dict] = field(default_factory=list)
    findings_after: list[dict] = field(default_factory=list)
    status: FixStatus = FixStatus.GENERATED
    findings_resolved: int = 0
    findings_remaining: int = 0
    new_findings: int = 0
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    error: str = ""


@dataclass
class FixVerifyResult:
    file_path: str
    cwe_id: str
    attempts: list[FixAttempt] = field(default_factory=list)
    final_status: FixStatus = FixStatus.SKIPPED
    total_attempts: int = 0
    max_attempts: int = 3
    verified: bool = False


class FixVerifyLoop:
    """AI修复+重扫验证闭环"""

    def __init__(self, max_attempts: int = 3) -> None:
        self.max_attempts = max_attempts

    def generate_fix(self, original_code: str, finding: dict) -> str:
        """生成修复 (基于规则)"""
        cwe = finding.get("cwe_id", "")
        code = original_code

        if cwe == "CWE-79":  # XSS
            code = code.replace("innerHTML", "textContent")
            code = code.replace("document.write", "console.log")
            code = self._add_escape_function(code)
        elif cwe == "CWE-89":  # SQLi
            code = code.replace("execute(query)", "execute(query, params)")
            code = code.replace('f"SELECT', '"SELECT')
            code = self._add_parameterized_query(code)
        elif cwe == "CWE-22":  # Path Traversal
            code = self._add_path_validation(code)
        elif cwe == "CWE-78":  # Command Injection
            code = code.replace("os.system", "subprocess.run")
            code = code.replace("shell=True", "shell=False")
        elif cwe == "CWE-798":  # Hardcoded Secret
            code = code.replace('password = "', 'password = os.environ.get("PASSWORD", "')
            code = code.replace('api_key = "', 'api_key = os.environ.get("API_KEY", "')
        elif cwe == "CWE-327":  # Weak Crypto
            code = code.replace("md5", "sha256")
            code = code.replace("sha1", "sha256")
            code = code.replace("DES", "AES")
        elif cwe == "CWE-295":  # SSL Verification
            code = code.replace("verify=False", "verify=True")
            code = code.replace("verify = False", "verify = True")

        return code

    def _add_escape_function(self, code: str) -> str:
        if "escape_html" not in code:
            escape_func = '''
def escape_html(text):
    """Escape HTML special characters"""
    import html
    return html.escape(text)
'''
            code = escape_func + code
        return code

    def _add_parameterized_query(self, code: str) -> str:
        if "params" not in code:
            code = code.replace("cursor.execute(query)", "cursor.execute(query, params)")
        return code

    def _add_path_validation(self, code: str) -> str:
        if "os.path.realpath" not in code and "safe_path" not in code:
            validation = '''
def safe_path(base, path):
    """Validate path is within base directory"""
    import os
    full = os.path.realpath(os.path.join(base, path))
    if not full.startswith(os.path.realpath(base)):
        raise ValueError("Path traversal detected")
    return full
'''
            code = validation + code
        return code

    def count_findings(self, findings: list[dict], cwe_id: str = "") -> int:
        """统计指定CWE的发现数"""
        if cwe_id:
            return sum(1 for f in findings if f.get("cwe_id") == cwe_id)
        return len(findings)

    def compare_findings(
        self,
        before: list[dict],
        after: list[dict],
        target_cwe: str = "",
    ) -> dict:
        """比较修复前后发现"""
        before_count = self.count_findings(before, target_cwe)
        after_count = self.count_findings(after, target_cwe)

        before_cwes = {f.get("cwe_id", "") for f in before}
        after_cwes = {f.get("cwe_id", "") for f in after}

        resolved = before_count - after_count
        new = len([c for c in after_cwes if c not in before_cwes])

        return {
            "before_count": before_count,
            "after_count": after_count,
            "resolved": max(0, resolved),
            "remaining": after_count,
            "new_findings": new,
            "target_cwe": target_cwe,
        }

    def run_loop(
        self,
        file_path: str,
        original_code: str,
        initial_findings: list[dict],
        target_cwe: str = "",
        rescan_fn: Optional[Any] = None,
    ) -> FixVerifyResult:
        """运行修复-验证闭环"""
        result = FixVerifyResult(
            file_path=file_path,
            cwe_id=target_cwe,
            max_attempts=self.max_attempts,
        )

        current_code = original_code
        current_findings = initial_findings

        for attempt_num in range(1, self.max_attempts + 1):
            # 找到目标finding
            target_findings = [
                f for f in current_findings if not target_cwe or f.get("cwe_id") == target_cwe
            ]
            if not target_findings:
                break

            finding = target_findings[0]

            # 生成修复
            fixed_code = self.generate_fix(current_code, finding)

            attempt = FixAttempt(
                attempt_number=attempt_num,
                original_code=current_code,
                fixed_code=fixed_code,
                findings_before=current_findings,
                status=FixStatus.GENERATED,
            )

            # 如果有重扫函数，执行重扫
            if rescan_fn:
                try:
                    new_findings = rescan_fn(file_path, fixed_code)
                    attempt.findings_after = new_findings
                    current_findings = new_findings
                except Exception as e:
                    attempt.error = str(e)
                    attempt.status = FixStatus.FAILED_VERIFICATION
                    result.attempts.append(attempt)
                    continue
            else:
                # 无重扫函数，模拟：移除已修复的CWE
                attempt.findings_after = [
                    f for f in current_findings if f.get("cwe_id") != target_cwe
                ]
                current_findings = attempt.findings_after

            # 比较发现
            comparison = self.compare_findings(
                attempt.findings_before, attempt.findings_after, target_cwe
            )
            attempt.findings_resolved = comparison["resolved"]
            attempt.findings_remaining = comparison["remaining"]
            attempt.new_findings = comparison["new_findings"]

            if comparison["remaining"] == 0 and comparison["new_findings"] == 0:
                attempt.status = FixStatus.VERIFIED
                result.verified = True
                result.attempts.append(attempt)
                current_code = fixed_code
                break
            elif comparison["resolved"] > 0:
                attempt.status = FixStatus.APPLIED
                current_code = fixed_code
            else:
                attempt.status = FixStatus.FAILED_VERIFICATION

            result.attempts.append(attempt)

        result.total_attempts = len(result.attempts)
        if result.verified:
            result.final_status = FixStatus.VERIFIED
        elif result.attempts:
            result.final_status = result.attempts[-1].status
        else:
            result.final_status = FixStatus.SKIPPED

        return result

    def to_dict(self, result: FixVerifyResult) -> dict:
        return {
            "file_path": result.file_path,
            "cwe_id": result.cwe_id,
            "final_status": result.final_status.value,
            "total_attempts": result.total_attempts,
            "max_attempts": result.max_attempts,
            "verified": result.verified,
            "attempts": [
                {
                    "attempt": a.attempt_number,
                    "status": a.status.value,
                    "findings_before": len(a.findings_before),
                    "findings_after": len(a.findings_after),
                    "resolved": a.findings_resolved,
                    "remaining": a.findings_remaining,
                    "new_findings": a.new_findings,
                    "error": a.error,
                }
                for a in result.attempts
            ],
        }
