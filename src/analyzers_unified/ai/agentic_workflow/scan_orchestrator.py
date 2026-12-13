"""
ScanOrchestrator — Phase 33.1
扫描编排器: 统一入口 + 配置驱动 + 多格式输出

集成点:
- CIGateRunner (Phase 31) → 门控评估
- GitHubActionsRunner (Phase 32) → CI输出
- SARIFFindingBridge (Phase 29) → SARIF映射
- FPSuppressionEngine (Phase 29) → FP过滤
- AnalyticsDashboard (Phase 30) → 指标追踪
- AlertingEngine (Phase 30) → 告警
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


class ScanMode(StrEnum):
    """扫描模式"""

    QUICK = "quick"
    STANDARD = "standard"
    DEEP = "deep"
    FULL_PENTEST = "full_pentest"


class OutputFormat(StrEnum):
    """输出格式"""

    JSON = "json"
    SARIF = "sarif"
    MARKDOWN = "markdown"
    HTML = "html"
    TEXT = "text"


class ScanStatus(StrEnum):
    """扫描状态"""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


# ============================================================
# 数据模型
# ============================================================


@dataclass
class ScanConfig:
    """扫描配置"""

    mode: ScanMode = ScanMode.STANDARD
    output_formats: List[OutputFormat] = field(
        default_factory=lambda: [OutputFormat.JSON],
    )
    output_dir: str = "sentinel-results"
    gate_policy: str = "standard"
    enable_fp_filter: bool = True
    enable_gate: bool = True
    enable_alerts: bool = False
    max_findings: int = 1000
    timeout_seconds: float = 3600.0
    parallel_tools: int = 5
    tool_timeout: float = 180.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mode": self.mode.value,
            "output_formats": [f.value for f in self.output_formats],
            "output_dir": self.output_dir,
            "gate_policy": self.gate_policy,
            "enable_fp_filter": self.enable_fp_filter,
            "enable_gate": self.enable_gate,
            "max_findings": self.max_findings,
            "timeout_seconds": self.timeout_seconds,
            "parallel_tools": self.parallel_tools,
        }


@dataclass
class ScanTarget:
    """扫描目标"""

    path: str
    target_type: str = "auto"  # auto, apk, elf, pe, macho, source
    name: str = ""

    def __post_init__(self) -> None:
        if not self.name:
            self.name = Path(self.path).name

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "target_type": self.target_type,
            "name": self.name,
        }


@dataclass
class ScanResult:
    """扫描结果"""

    scan_id: str = ""
    target: Optional[ScanTarget] = None
    config: Optional[ScanConfig] = None
    status: ScanStatus = ScanStatus.PENDING
    findings: List[Dict[str, Any]] = field(default_factory=list)
    findings_by_severity: Dict[str, int] = field(default_factory=dict)
    total_findings: int = 0
    suppressed_findings: int = 0
    tools_used: int = 0
    tools_succeeded: int = 0
    tools_failed: int = 0
    gate_verdict: str = ""
    gate_pass_rate: float = 0.0
    execution_time_s: float = 0.0
    started_at: str = ""
    completed_at: str = ""
    errors: List[str] = field(default_factory=list)
    outputs: Dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.scan_id:
            self.scan_id = f"SCAN-{uuid.uuid4().hex[:8]}"
        if not self.started_at:
            self.started_at = datetime.now(UTC).isoformat(timespec="seconds")

    @property
    def success(self) -> bool:
        return self.status == ScanStatus.COMPLETED

    @property
    def tool_success_rate(self) -> float:
        total = self.tools_succeeded + self.tools_failed
        if total == 0:
            return 0.0
        return self.tools_succeeded / total

    @property
    def fp_rate(self) -> float:
        if self.total_findings == 0:
            return 0.0
        return self.suppressed_findings / self.total_findings

    def to_dict(self) -> Dict[str, Any]:
        result = {
            "scan_id": self.scan_id,
            "status": self.status.value,
            "total_findings": self.total_findings,
            "suppressed_findings": self.suppressed_findings,
            "findings_by_severity": self.findings_by_severity,
            "tools_used": self.tools_used,
            "tools_succeeded": self.tools_succeeded,
            "tools_failed": self.tools_failed,
            "tool_success_rate": round(self.tool_success_rate, 3),
            "fp_rate": round(self.fp_rate, 3),
            "gate_verdict": self.gate_verdict,
            "gate_pass_rate": round(self.gate_pass_rate, 3),
            "execution_time_s": round(self.execution_time_s, 2),
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "outputs": self.outputs,
            "errors": self.errors,
        }
        if self.target:
            result["target"] = self.target.to_dict()
        if self.config:
            result["config"] = self.config.to_dict()
        return result

    def to_summary(self) -> str:
        """生成文本摘要"""
        icon = {
            "pass": "PASS",
            "fail": "FAIL",
            "warn": "WARN",
        }
        verdict = icon.get(self.gate_verdict, self.gate_verdict.upper())

        lines = [
            f"Scan {self.scan_id}: {verdict}",
            f"  Target: {self.target.name if self.target else 'N/A'}",
            f"  Findings: {self.total_findings} (suppressed: {self.suppressed_findings})",
            "  Severity: "
            + ", ".join(f"{k}={v}" for k, v in sorted(self.findings_by_severity.items())),
            f"  Tools: {self.tools_succeeded}/{self.tools_used} succeeded "
            f"({self.tool_success_rate:.0%})",
            f"  Time: {self.execution_time_s:.1f}s",
        ]
        if self.errors:
            lines.append(f"  Errors: {len(self.errors)}")
        return "\n".join(lines)


# ============================================================
# 核心: ScanOrchestrator
# ============================================================


class ScanOrchestrator:
    """
    扫描编排器

    提供统一的扫描入口:
    1. 接受目标和配置
    2. 执行分析 (模拟/集成真实工具)
    3. FP过滤
    4. 门控评估
    5. 多格式输出

    注: 实际工具调用由LangGraph Agent处理,
    此模块负责编排流程和输出管理。
    """

    def __init__(
        self,
        config: Optional[ScanConfig] = None,
    ):
        self._config = config or ScanConfig()
        self._scan_history: List[ScanResult] = []
        self._max_history = 100

    @property
    def config(self) -> ScanConfig:
        return self._config

    def scan(
        self,
        target: ScanTarget,
        findings: Optional[List[Dict[str, Any]]] = None,
        tools_used: int = 0,
        tools_succeeded: int = 0,
        tools_failed: int = 0,
    ) -> ScanResult:
        """
        执行扫描编排

        Args:
            target: 扫描目标
            findings: 预收集的发现 (从LangGraph Agent)
            tools_used: 使用工具数
            tools_succeeded: 成功工具数
            tools_failed: 失败工具数

        Returns:
            ScanResult
        """
        start = time.monotonic()
        findings = findings or []

        result = ScanResult(
            target=target,
            config=self._config,
            status=ScanStatus.RUNNING,
            tools_used=tools_used,
            tools_succeeded=tools_succeeded,
            tools_failed=tools_failed,
        )

        try:
            # Step 1: FP过滤
            if self._config.enable_fp_filter:
                findings, suppressed = self._apply_fp_filter(findings)
                result.suppressed_findings = suppressed

            # Step 2: 统计
            result.findings = findings[: self._config.max_findings]
            result.total_findings = len(result.findings)
            result.findings_by_severity = self._count_severity(result.findings)

            # Step 3: 门控评估
            if self._config.enable_gate:
                gate_result = self._evaluate_gate(result)
                result.gate_verdict = gate_result.get("verdict", "pass")
                result.gate_pass_rate = gate_result.get("pass_rate", 1.0)
            else:
                result.gate_verdict = "skip"

            # Step 4: 输出生成
            result.outputs = self._generate_outputs(result)

            result.status = ScanStatus.COMPLETED

        except Exception as e:
            result.status = ScanStatus.FAILED
            result.errors.append(str(e))
            logger.error("Scan failed: %s", e)

        result.execution_time_s = time.monotonic() - start
        result.completed_at = datetime.now(UTC).isoformat(timespec="seconds")

        # 记录历史
        self._scan_history.append(result)
        if len(self._scan_history) > self._max_history:
            self._scan_history = self._scan_history[-self._max_history :]

        return result

    def get_history(self) -> List[ScanResult]:
        """获取扫描历史"""
        return list(self._scan_history)

    def get_stats(self) -> Dict[str, Any]:
        """获取编排器统计"""
        completed = [s for s in self._scan_history if s.status == ScanStatus.COMPLETED]
        failed = [s for s in self._scan_history if s.status == ScanStatus.FAILED]
        return {
            "total_scans": len(self._scan_history),
            "completed_scans": len(completed),
            "failed_scans": len(failed),
            "total_findings": sum(s.total_findings for s in completed),
            "avg_execution_time_s": (
                sum(s.execution_time_s for s in completed) / len(completed) if completed else 0.0
            ),
            "config": self._config.to_dict(),
        }

    def export_result(
        self,
        result: ScanResult,
        output_path: str,
    ) -> str:
        """导出扫描结果"""
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            json.dump(result.to_dict(), f, indent=2, ensure_ascii=False)
        return str(out)

    # ============================================================
    # 内部方法
    # ============================================================

    def _apply_fp_filter(
        self,
        findings: List[Dict[str, Any]],
    ) -> tuple:
        """应用FP过滤"""
        try:
            from .fp_suppression_engine import FalsePositiveSuppressionEngine

            engine = FalsePositiveSuppressionEngine()
            report = engine.evaluate_batch(findings)
            filtered = []
            suppressed_count = 0
            for i, finding in enumerate(findings):
                if i < len(report.results) and report.results[i].suppressed:
                    suppressed_count += 1
                else:
                    filtered.append(finding)
            return filtered, suppressed_count
        except Exception as e:
            logger.warning("FP filter failed, using raw findings: %s", e)
            return findings, 0

    def _count_severity(
        self,
        findings: List[Dict[str, Any]],
    ) -> Dict[str, int]:
        """统计severity分布"""
        counts: Dict[str, int] = {}
        for f in findings:
            sev = f.get("severity", "MEDIUM")
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    def _evaluate_gate(
        self,
        result: ScanResult,
    ) -> Dict[str, Any]:
        """评估门控"""
        try:
            from .ci_gate_runner import CIGateRunner

            runner = CIGateRunner(policy_name=self._config.gate_policy)
            gate_result = runner.run_gate(
                findings_by_severity=result.findings_by_severity,
                tool_success_rate=result.tool_success_rate,
                fp_rate=result.fp_rate,
                coverage_score=min(
                    result.tool_success_rate,
                    1.0,
                ),
            )
            return {
                "verdict": gate_result.overall_verdict.value,
                "pass_rate": gate_result.pass_rate,
            }
        except Exception as e:
            logger.warning("Gate evaluation failed: %s", e)
            return {"verdict": "skip", "pass_rate": 0.0}

    def _generate_outputs(
        self,
        result: ScanResult,
    ) -> Dict[str, str]:
        """生成输出文件"""
        outputs: Dict[str, str] = {}
        output_dir = Path(self._config.output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        for fmt in self._config.output_formats:
            try:
                if fmt == OutputFormat.JSON:
                    path = str(output_dir / "results.json")
                    with open(path, "w", encoding="utf-8") as f:
                        json.dump(result.to_dict(), f, indent=2, ensure_ascii=False)
                    outputs["json"] = path

                elif fmt == OutputFormat.SARIF:
                    from .github_actions_runner import SarifGenerator

                    gen = SarifGenerator()
                    path = str(output_dir / "results.sarif")
                    gen.generate(result.findings, output_path=path)
                    outputs["sarif"] = path

                elif fmt == OutputFormat.MARKDOWN:
                    path = str(output_dir / "report.md")
                    with open(path, "w", encoding="utf-8") as f:
                        f.write(self._render_markdown(result))
                    outputs["markdown"] = path

                elif fmt == OutputFormat.TEXT:
                    path = str(output_dir / "summary.txt")
                    with open(path, "w", encoding="utf-8") as f:
                        f.write(result.to_summary())
                    outputs["text"] = path

            except Exception as e:
                logger.warning("Output generation failed for %s: %s", fmt, e)
                result.errors.append(f"Output {fmt.value}: {e}")

        return outputs

    def _render_markdown(self, result: ScanResult) -> str:
        """渲染Markdown报告"""
        icon = {"pass": "✅", "fail": "❌", "warn": "⚠️", "skip": "⏭️"}
        v = icon.get(result.gate_verdict, "❓")

        lines = [
            f"# {v} Innora Sentinel Scan Report",
            "",
            f"**Scan ID**: {result.scan_id}",
            f"**Target**: {result.target.name if result.target else 'N/A'}",
            f"**Mode**: {result.config.mode.value if result.config else 'N/A'}",
            f"**Verdict**: {result.gate_verdict.upper()}",
            "",
            "## Findings Summary",
            "",
            "| Severity | Count |",
            "|----------|-------|",
        ]

        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            count = result.findings_by_severity.get(sev, 0)
            if count > 0:
                lines.append(f"| {sev} | {count} |")

        lines.extend(
            [
                "",
                f"**Total**: {result.total_findings} findings "
                f"({result.suppressed_findings} suppressed)",
                f"**Tools**: {result.tools_succeeded}/{result.tools_used} "
                f"succeeded ({result.tool_success_rate:.0%})",
                f"**Time**: {result.execution_time_s:.1f}s",
                "",
                "---",
                "*Generated by Innora Sentinel*",
            ]
        )

        return "\n".join(lines)
