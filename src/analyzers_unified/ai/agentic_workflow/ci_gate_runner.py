"""
CIGateRunner — Phase 31.1
CI/CD门控运行器: PR安全检查 + 质量门控 + 自动化报告

集成点:
- ToolQualityGate (Phase 28) → 工具质量验证
- AccuracyBenchmark (Phase 28) → 准确度阈值
- DeterministicValidator (Phase 28) → Finding验证
- FP SuppressionEngine (Phase 29) → FP过滤
- AnalyticsDashboard (Phase 30) → 指标追踪
- AlertingEngine (Phase 30) → 告警触发
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, StrEnum
from pathlib import Path
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


# ============================================================
# 枚举
# ============================================================


class GateVerdict(StrEnum):
    """门控裁定"""

    PASS = "pass"
    FAIL = "fail"
    WARN = "warn"
    SKIP = "skip"


class GateType(StrEnum):
    """门控类型"""

    SECURITY = "security"
    QUALITY = "quality"
    PERFORMANCE = "performance"
    COMPLIANCE = "compliance"
    CUSTOM = "custom"


class CISeverity(StrEnum):
    """CI门控严重性"""

    BLOCKING = "blocking"
    NON_BLOCKING = "non_blocking"
    INFO_ONLY = "info_only"


# ============================================================
# 数据模型
# ============================================================


@dataclass
class GateCheck:
    """单个门控检查"""

    check_id: str
    name: str
    gate_type: GateType = GateType.SECURITY
    ci_severity: CISeverity = CISeverity.BLOCKING
    description: str = ""
    condition: str = ""
    threshold: float = 0.0
    actual_value: float = 0.0
    verdict: GateVerdict = GateVerdict.SKIP
    message: str = ""
    execution_time_ms: float = 0.0

    @property
    def is_pass(self) -> bool:
        return self.verdict == GateVerdict.PASS

    @property
    def is_blocking_fail(self) -> bool:
        return self.verdict == GateVerdict.FAIL and self.ci_severity == CISeverity.BLOCKING

    def to_dict(self) -> Dict[str, Any]:
        return {
            "check_id": self.check_id,
            "name": self.name,
            "gate_type": self.gate_type.value,
            "ci_severity": self.ci_severity.value,
            "verdict": self.verdict.value,
            "threshold": self.threshold,
            "actual_value": round(self.actual_value, 3),
            "message": self.message,
            "execution_time_ms": round(self.execution_time_ms, 2),
            "is_blocking_fail": self.is_blocking_fail,
        }


@dataclass
class GatePolicy:
    """门控策略"""

    policy_id: str
    name: str
    description: str = ""
    checks: List[GateCheck] = field(default_factory=list)
    fail_fast: bool = True
    max_critical_findings: int = 0
    max_high_findings: int = 5
    min_tool_success_rate: float = 0.7
    max_fp_rate: float = 0.5
    min_coverage_score: float = 0.5
    require_sarif: bool = True
    enabled: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "name": self.name,
            "max_critical_findings": self.max_critical_findings,
            "max_high_findings": self.max_high_findings,
            "min_tool_success_rate": self.min_tool_success_rate,
            "max_fp_rate": self.max_fp_rate,
            "min_coverage_score": self.min_coverage_score,
            "fail_fast": self.fail_fast,
            "enabled": self.enabled,
        }


@dataclass
class GateRunResult:
    """门控运行结果"""

    run_id: str = ""
    policy_id: str = ""
    overall_verdict: GateVerdict = GateVerdict.SKIP
    checks: List[GateCheck] = field(default_factory=list)
    total_checks: int = 0
    passed_checks: int = 0
    failed_checks: int = 0
    warned_checks: int = 0
    skipped_checks: int = 0
    blocking_failures: int = 0
    total_time_ms: float = 0.0
    generated_at: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.run_id:
            self.run_id = f"GR-{uuid.uuid4().hex[:8]}"
        if not self.generated_at:
            self.generated_at = datetime.now(UTC).isoformat(timespec="seconds")

    @property
    def pass_rate(self) -> float:
        if self.total_checks == 0:
            return 0.0
        return self.passed_checks / self.total_checks

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "policy_id": self.policy_id,
            "overall_verdict": self.overall_verdict.value,
            "total_checks": self.total_checks,
            "passed_checks": self.passed_checks,
            "failed_checks": self.failed_checks,
            "warned_checks": self.warned_checks,
            "skipped_checks": self.skipped_checks,
            "blocking_failures": self.blocking_failures,
            "pass_rate": round(self.pass_rate, 3),
            "total_time_ms": round(self.total_time_ms, 2),
            "checks": [c.to_dict() for c in self.checks],
        }

    def to_markdown(self) -> str:
        """生成Markdown格式报告(适合PR comment)"""
        icon = {
            GateVerdict.PASS: "✅",
            GateVerdict.FAIL: "❌",
            GateVerdict.WARN: "⚠️",
            GateVerdict.SKIP: "⏭️",
        }
        lines = [
            f"## {icon.get(self.overall_verdict, '❓')} Security Gate: "
            f"{self.overall_verdict.value.upper()}",
            "",
            "| Check | Verdict | Value | Threshold |",
            "|-------|---------|-------|-----------|",
        ]
        for check in self.checks:
            v = icon.get(check.verdict, "❓")
            lines.append(
                f"| {check.name} | {v} {check.verdict.value} "
                f"| {check.actual_value:.3f} | {check.threshold:.3f} |"
            )
        lines.extend(
            [
                "",
                f"**Passed**: {self.passed_checks}/{self.total_checks} "
                f"| **Blocking Failures**: {self.blocking_failures}",
            ]
        )
        return "\n".join(lines)


# ============================================================
# 默认策略
# ============================================================

DEFAULT_POLICIES: Dict[str, GatePolicy] = {
    "strict": GatePolicy(
        policy_id="strict",
        name="Strict Security Gate",
        description="No critical/high findings, high quality requirements",
        max_critical_findings=0,
        max_high_findings=0,
        min_tool_success_rate=0.8,
        max_fp_rate=0.3,
        min_coverage_score=0.7,
        fail_fast=True,
    ),
    "standard": GatePolicy(
        policy_id="standard",
        name="Standard Security Gate",
        description="Limited critical findings, moderate quality",
        max_critical_findings=0,
        max_high_findings=5,
        min_tool_success_rate=0.7,
        max_fp_rate=0.5,
        min_coverage_score=0.5,
    ),
    "lenient": GatePolicy(
        policy_id="lenient",
        name="Lenient Security Gate",
        description="Allows some findings, minimal quality requirements",
        max_critical_findings=3,
        max_high_findings=20,
        min_tool_success_rate=0.5,
        max_fp_rate=0.7,
        min_coverage_score=0.3,
        fail_fast=False,
    ),
}


# ============================================================
# 核心: CIGateRunner
# ============================================================


class CIGateRunner:
    """
    CI/CD门控运行器

    评估分析结果是否满足质量门控策略,
    生成pass/fail裁定和PR comment报告。
    """

    def __init__(
        self,
        policy: Optional[GatePolicy] = None,
        policy_name: str = "standard",
    ):
        if policy:
            self._policy = policy
        else:
            self._policy = DEFAULT_POLICIES.get(
                policy_name,
                DEFAULT_POLICIES["standard"],
            )

    @property
    def policy(self) -> GatePolicy:
        return self._policy

    def run_gate(
        self,
        findings_by_severity: Optional[Dict[str, int]] = None,
        tool_success_rate: float = 1.0,
        fp_rate: float = 0.0,
        coverage_score: float = 1.0,
        custom_checks: Optional[List[GateCheck]] = None,
    ) -> GateRunResult:
        """
        执行门控检查

        Args:
            findings_by_severity: {CRITICAL: N, HIGH: M, ...}
            tool_success_rate: 工具成功率 (0-1)
            fp_rate: 误报率 (0-1)
            coverage_score: 覆盖度分数 (0-1)
            custom_checks: 自定义检查项

        Returns:
            GateRunResult
        """
        start = time.monotonic()
        findings = findings_by_severity or {}
        checks: List[GateCheck] = []

        # Check 1: Critical findings
        critical_count = findings.get("CRITICAL", 0)
        checks.append(
            self._check_threshold(
                "CK-CRIT",
                "Critical Findings",
                GateType.SECURITY,
                CISeverity.BLOCKING,
                float(critical_count),
                float(self._policy.max_critical_findings),
                "le",
            )
        )

        # Check 2: High findings
        high_count = findings.get("HIGH", 0)
        checks.append(
            self._check_threshold(
                "CK-HIGH",
                "High Findings",
                GateType.SECURITY,
                (
                    CISeverity.BLOCKING
                    if self._policy.max_high_findings == 0
                    else CISeverity.NON_BLOCKING
                ),
                float(high_count),
                float(self._policy.max_high_findings),
                "le",
            )
        )

        # Check 3: Tool success rate
        checks.append(
            self._check_threshold(
                "CK-TOOL",
                "Tool Success Rate",
                GateType.QUALITY,
                CISeverity.BLOCKING,
                tool_success_rate,
                self._policy.min_tool_success_rate,
                "ge",
            )
        )

        # Check 4: FP rate
        checks.append(
            self._check_threshold(
                "CK-FPR",
                "False Positive Rate",
                GateType.QUALITY,
                CISeverity.NON_BLOCKING,
                fp_rate,
                self._policy.max_fp_rate,
                "le",
            )
        )

        # Check 5: Coverage
        checks.append(
            self._check_threshold(
                "CK-COV",
                "Coverage Score",
                GateType.QUALITY,
                CISeverity.NON_BLOCKING,
                coverage_score,
                self._policy.min_coverage_score,
                "ge",
            )
        )

        # Custom checks
        if custom_checks:
            checks.extend(custom_checks)

        # Compute overall verdict
        passed = sum(1 for c in checks if c.verdict == GateVerdict.PASS)
        failed = sum(1 for c in checks if c.verdict == GateVerdict.FAIL)
        warned = sum(1 for c in checks if c.verdict == GateVerdict.WARN)
        skipped = sum(1 for c in checks if c.verdict == GateVerdict.SKIP)
        blocking = sum(1 for c in checks if c.is_blocking_fail)

        if blocking > 0:
            overall = GateVerdict.FAIL
        elif failed > 0:
            overall = GateVerdict.WARN
        else:
            overall = GateVerdict.PASS

        elapsed = (time.monotonic() - start) * 1000
        return GateRunResult(
            policy_id=self._policy.policy_id,
            overall_verdict=overall,
            checks=checks,
            total_checks=len(checks),
            passed_checks=passed,
            failed_checks=failed,
            warned_checks=warned,
            skipped_checks=skipped,
            blocking_failures=blocking,
            total_time_ms=elapsed,
        )

    def export_result(
        self,
        result: GateRunResult,
        output_path: str,
    ) -> str:
        """导出结果到JSON文件"""
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            json.dump(result.to_dict(), f, indent=2, ensure_ascii=False)
        return str(out)

    def get_available_policies(self) -> Dict[str, Dict[str, Any]]:
        """获取所有可用策略"""
        return {k: v.to_dict() for k, v in DEFAULT_POLICIES.items()}

    # ============================================================
    # 内部方法
    # ============================================================

    def _check_threshold(
        self,
        check_id: str,
        name: str,
        gate_type: GateType,
        ci_severity: CISeverity,
        actual: float,
        threshold: float,
        op: str,
    ) -> GateCheck:
        """执行阈值检查"""
        start = time.monotonic()
        if op == "le":
            passed = actual <= threshold
            condition = f"{actual:.3f} <= {threshold:.3f}"
        elif op == "ge":
            passed = actual >= threshold
            condition = f"{actual:.3f} >= {threshold:.3f}"
        elif op == "lt":
            passed = actual < threshold
            condition = f"{actual:.3f} < {threshold:.3f}"
        elif op == "gt":
            passed = actual > threshold
            condition = f"{actual:.3f} > {threshold:.3f}"
        else:
            passed = actual == threshold
            condition = f"{actual:.3f} == {threshold:.3f}"

        verdict = GateVerdict.PASS if passed else GateVerdict.FAIL
        message = f"{name}: {condition} → {'PASS' if passed else 'FAIL'}"

        elapsed = (time.monotonic() - start) * 1000
        return GateCheck(
            check_id=check_id,
            name=name,
            gate_type=gate_type,
            ci_severity=ci_severity,
            condition=condition,
            threshold=threshold,
            actual_value=actual,
            verdict=verdict,
            message=message,
            execution_time_ms=elapsed,
        )
