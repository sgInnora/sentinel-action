"""
GitHubActionsRunner — Phase 32.1
GitHub Actions CI/CD集成: SARIF上传 + PR Comment + Status Check

集成点:
- CIGateRunner (Phase 31) → 门控策略评估
- SARIFFindingBridge (Phase 29) → SARIF 2.1.0输出
- AlertingEngine (Phase 30) → 告警联动
"""

from __future__ import annotations

import json
import logging
import os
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


class CIProvider(StrEnum):
    """CI/CD提供商"""

    GITHUB_ACTIONS = "github_actions"
    GITLAB_CI = "gitlab_ci"
    WOODPECKER = "woodpecker"
    GENERIC = "generic"


class CheckStatus(StrEnum):
    """GitHub Check状态"""

    QUEUED = "queued"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"


class CheckConclusion(StrEnum):
    """GitHub Check结论"""

    SUCCESS = "success"
    FAILURE = "failure"
    NEUTRAL = "neutral"
    CANCELLED = "cancelled"
    SKIPPED = "skipped"
    ACTION_REQUIRED = "action_required"


# ============================================================
# 数据模型
# ============================================================


@dataclass
class SarifUploadResult:
    """SARIF上传结果"""

    sarif_path: str = ""
    file_size_bytes: int = 0
    findings_count: int = 0
    rules_count: int = 0
    success: bool = False
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sarif_path": self.sarif_path,
            "file_size_bytes": self.file_size_bytes,
            "findings_count": self.findings_count,
            "rules_count": self.rules_count,
            "success": self.success,
            "error": self.error,
        }


@dataclass
class PRCommentPayload:
    """PR评论载荷"""

    body: str = ""
    verdict: str = ""
    findings_summary: Dict[str, int] = field(default_factory=dict)
    gate_pass_rate: float = 0.0
    blocking_failures: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "body": self.body,
            "verdict": self.verdict,
            "findings_summary": self.findings_summary,
            "gate_pass_rate": self.gate_pass_rate,
            "blocking_failures": self.blocking_failures,
        }


@dataclass
class CIRunReport:
    """CI运行报告"""

    run_id: str = ""
    provider: CIProvider = CIProvider.GENERIC
    status: CheckStatus = CheckStatus.QUEUED
    conclusion: Optional[CheckConclusion] = None
    sarif_result: Optional[SarifUploadResult] = None
    pr_comment: Optional[PRCommentPayload] = None
    gate_verdict: str = ""
    total_findings: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    execution_time_ms: float = 0.0
    started_at: str = ""
    completed_at: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.run_id:
            self.run_id = f"CI-{uuid.uuid4().hex[:8]}"
        if not self.started_at:
            self.started_at = datetime.now(UTC).isoformat(timespec="seconds")

    def to_dict(self) -> Dict[str, Any]:
        result = {
            "run_id": self.run_id,
            "provider": self.provider.value,
            "status": self.status.value,
            "conclusion": self.conclusion.value if self.conclusion else None,
            "gate_verdict": self.gate_verdict,
            "total_findings": self.total_findings,
            "critical_findings": self.critical_findings,
            "high_findings": self.high_findings,
            "execution_time_ms": round(self.execution_time_ms, 2),
            "started_at": self.started_at,
            "completed_at": self.completed_at,
        }
        if self.sarif_result:
            result["sarif"] = self.sarif_result.to_dict()
        if self.pr_comment:
            result["pr_comment"] = self.pr_comment.to_dict()
        return result


# ============================================================
# SARIF 2.1.0 生成器
# ============================================================

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"


class SarifGenerator:
    """
    SARIF 2.1.0 输出生成器

    将分析发现转换为GitHub Code Scanning兼容的SARIF格式。
    """

    SEVERITY_TO_LEVEL = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "INFO": "note",
    }

    def __init__(
        self,
        tool_name: str = "innora-sentinel",
        tool_version: str = "0.3.8-beta",
    ):
        self._tool_name = tool_name
        self._tool_version = tool_version

    def generate(
        self,
        findings: List[Dict[str, Any]],
        output_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        生成SARIF 2.1.0 JSON

        Args:
            findings: 分析发现列表
            output_path: 输出文件路径 (可选)

        Returns:
            SARIF JSON dict
        """
        rules: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        for finding in findings:
            rule_id = finding.get("cwe_id", "UNKNOWN")
            severity = finding.get("severity", "MEDIUM")

            # 注册规则
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": finding.get("title", rule_id),
                    "shortDescription": {
                        "text": finding.get("title", f"Security finding: {rule_id}"),
                    },
                    "defaultConfiguration": {
                        "level": self.SEVERITY_TO_LEVEL.get(severity, "warning"),
                    },
                    "properties": {
                        "tags": ["security"],
                    },
                }

            # 构建result
            result: Dict[str, Any] = {
                "ruleId": rule_id,
                "level": self.SEVERITY_TO_LEVEL.get(severity, "warning"),
                "message": {
                    "text": finding.get("description", finding.get("title", "")),
                },
            }

            # 位置信息
            file_path = finding.get("file_path", finding.get("target_path", ""))
            if file_path:
                location: Dict[str, Any] = {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": file_path,
                            "uriBaseId": "%SRCROOT%",
                        },
                    },
                }
                line = finding.get("line_number", 1)
                if line:
                    location["physicalLocation"]["region"] = {
                        "startLine": line,
                    }
                result["locations"] = [location]

            # 指纹
            fingerprint = finding.get("fingerprint", "")
            if fingerprint:
                result["fingerprints"] = {
                    "innoraSentinel/v1": fingerprint,
                }

            # 置信度
            confidence = finding.get("confidence", 0.5)
            result["properties"] = {
                "confidence": confidence,
                "severity": severity,
            }

            results.append(result)

        sarif = {
            "$schema": SARIF_SCHEMA,
            "version": SARIF_VERSION,
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": self._tool_name,
                            "version": self._tool_version,
                            "informationUri": "https://github.com/innora-ai/sentinel",
                            "rules": list(rules.values()),
                        },
                    },
                    "results": results,
                },
            ],
        }

        if output_path:
            out = Path(output_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            with open(out, "w", encoding="utf-8") as f:
                json.dump(sarif, f, indent=2, ensure_ascii=False)

        return sarif


# ============================================================
# 核心: GitHubActionsRunner
# ============================================================


class GitHubActionsRunner:
    """
    GitHub Actions CI/CD集成运行器

    将安全分析结果输出为:
    1. SARIF 2.1.0 (GitHub Code Scanning)
    2. PR Comment (Markdown门控报告)
    3. Check Status (pass/fail exit code)
    """

    def __init__(
        self,
        provider: CIProvider = CIProvider.GITHUB_ACTIONS,
        output_dir: str = "sentinel-results",
    ):
        self._provider = provider
        self._output_dir = output_dir
        self._sarif_gen = SarifGenerator()

    @property
    def provider(self) -> CIProvider:
        return self._provider

    def run(
        self,
        findings: Optional[List[Dict[str, Any]]] = None,
        gate_result: Optional[Dict[str, Any]] = None,
        write_sarif: bool = True,
        write_comment: bool = True,
        write_summary: bool = True,
    ) -> CIRunReport:
        """
        执行CI集成运行

        Args:
            findings: 分析发现列表
            gate_result: CIGateRunner结果dict
            write_sarif: 是否生成SARIF文件
            write_comment: 是否生成PR comment
            write_summary: 是否生成摘要

        Returns:
            CIRunReport
        """
        start = time.monotonic()
        findings = findings or []

        report = CIRunReport(
            provider=self._provider,
            status=CheckStatus.IN_PROGRESS,
            total_findings=len(findings),
        )

        # 统计severity
        severity_counts: Dict[str, int] = {}
        for f in findings:
            sev = f.get("severity", "MEDIUM")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        report.critical_findings = severity_counts.get("CRITICAL", 0)
        report.high_findings = severity_counts.get("HIGH", 0)

        # Step 1: SARIF
        if write_sarif:
            report.sarif_result = self._generate_sarif(findings)

        # Step 2: PR Comment
        if write_comment:
            report.pr_comment = self._generate_pr_comment(
                findings,
                severity_counts,
                gate_result,
            )

        # Step 3: 确定结论
        if gate_result:
            verdict = gate_result.get("overall_verdict", "pass")
            report.gate_verdict = verdict
            if verdict == "fail":
                report.conclusion = CheckConclusion.FAILURE
            elif verdict == "warn":
                report.conclusion = CheckConclusion.NEUTRAL
            else:
                report.conclusion = CheckConclusion.SUCCESS
        else:
            report.gate_verdict = "pass" if report.critical_findings == 0 else "fail"
            report.conclusion = (
                CheckConclusion.SUCCESS
                if report.critical_findings == 0
                else CheckConclusion.FAILURE
            )

        # Step 4: 写入摘要
        if write_summary:
            self._write_summary(report, severity_counts)

        report.status = CheckStatus.COMPLETED
        report.completed_at = datetime.now(UTC).isoformat(timespec="seconds")
        report.execution_time_ms = (time.monotonic() - start) * 1000
        return report

    def get_exit_code(self, report: CIRunReport) -> int:
        """根据报告返回退出码 (0=pass, 1=fail)"""
        if report.conclusion == CheckConclusion.FAILURE:
            return 1
        return 0

    def export_report(
        self,
        report: CIRunReport,
        output_path: str,
    ) -> str:
        """导出CI报告到JSON"""
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            json.dump(report.to_dict(), f, indent=2, ensure_ascii=False)
        return str(out)

    # ============================================================
    # 内部方法
    # ============================================================

    def _generate_sarif(
        self,
        findings: List[Dict[str, Any]],
    ) -> SarifUploadResult:
        """生成SARIF文件"""
        sarif_path = os.path.join(self._output_dir, "results.sarif")
        try:
            sarif = self._sarif_gen.generate(findings, sarif_path)
            runs = sarif.get("runs", [{}])
            results_count = len(runs[0].get("results", []))
            rules_count = len(runs[0].get("tool", {}).get("driver", {}).get("rules", []))
            file_size = os.path.getsize(sarif_path) if os.path.exists(sarif_path) else 0
            return SarifUploadResult(
                sarif_path=sarif_path,
                file_size_bytes=file_size,
                findings_count=results_count,
                rules_count=rules_count,
                success=True,
            )
        except Exception as e:
            logger.error("SARIF generation failed: %s", e)
            return SarifUploadResult(
                sarif_path=sarif_path,
                success=False,
                error=str(e),
            )

    def _generate_pr_comment(
        self,
        findings: List[Dict[str, Any]],
        severity_counts: Dict[str, int],
        gate_result: Optional[Dict[str, Any]],
    ) -> PRCommentPayload:
        """生成PR评论Markdown"""
        verdict = "PASS"
        blocking = 0
        pass_rate = 1.0

        if gate_result:
            verdict = gate_result.get("overall_verdict", "pass").upper()
            blocking = gate_result.get("blocking_failures", 0)
            pass_rate = gate_result.get("pass_rate", 1.0)

        icon = {"PASS": "✅", "FAIL": "❌", "WARN": "⚠️"}.get(verdict, "❓")

        lines = [
            f"## {icon} Innora Sentinel Security Gate: {verdict}",
            "",
            f"**Total Findings**: {len(findings)} | "
            f"**Critical**: {severity_counts.get('CRITICAL', 0)} | "
            f"**High**: {severity_counts.get('HIGH', 0)} | "
            f"**Medium**: {severity_counts.get('MEDIUM', 0)} | "
            f"**Low**: {severity_counts.get('LOW', 0)}",
            "",
        ]

        # 门控检查
        if gate_result and "checks" in gate_result:
            check_icon = {
                "pass": "✅",
                "fail": "❌",
                "warn": "⚠️",
                "skip": "⏭️",
            }
            lines.extend(
                [
                    "### Gate Checks",
                    "",
                    "| Check | Verdict | Value | Threshold |",
                    "|-------|---------|-------|-----------|",
                ]
            )
            for check in gate_result["checks"]:
                v = check_icon.get(check.get("verdict", ""), "❓")
                lines.append(
                    f"| {check.get('name', '')} "
                    f"| {v} {check.get('verdict', '')} "
                    f"| {check.get('actual_value', 0):.3f} "
                    f"| {check.get('threshold', 0):.3f} |"
                )
            lines.append("")

        # Top findings
        if findings:
            critical = [f for f in findings if f.get("severity") == "CRITICAL"]
            if critical:
                lines.extend(
                    [
                        "### Critical Findings",
                        "",
                    ]
                )
                for f in critical[:5]:
                    cwe = f.get("cwe_id", "N/A")
                    title = f.get("title", f.get("description", ""))[:80]
                    fp = f.get("file_path", "")
                    lines.append(f"- **{cwe}**: {title} (`{fp}`)")
                lines.append("")

        lines.extend(
            [
                "---",
                f"*Pass Rate: {pass_rate:.1%} | Blocking Failures: {blocking}*",
                "",
                "*Generated by [Innora Sentinel](https://github.com/innora-ai/sentinel)*",
            ]
        )

        body = "\n".join(lines)

        return PRCommentPayload(
            body=body,
            verdict=verdict,
            findings_summary=severity_counts,
            gate_pass_rate=pass_rate,
            blocking_failures=blocking,
        )

    def _write_summary(
        self,
        report: CIRunReport,
        severity_counts: Dict[str, int],
    ) -> None:
        """写入GitHub Actions Job Summary"""
        summary_path = os.path.join(self._output_dir, "summary.md")
        Path(self._output_dir).mkdir(parents=True, exist_ok=True)

        icon = {"success": "✅", "failure": "❌", "neutral": "⚠️"}
        conclusion_str = report.conclusion.value if report.conclusion else "unknown"
        c_icon = icon.get(conclusion_str, "❓")

        lines = [
            f"# {c_icon} Innora Sentinel Analysis",
            "",
            f"**Verdict**: {report.gate_verdict.upper()}",
            f"**Total Findings**: {report.total_findings}",
            "",
            "| Severity | Count |",
            "|----------|-------|",
        ]
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            count = severity_counts.get(sev, 0)
            if count > 0:
                lines.append(f"| {sev} | {count} |")
        lines.append("")

        with open(summary_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

    def generate_workflow_yaml(self) -> str:
        """生成GitHub Actions workflow YAML模板"""
        return """name: Innora Sentinel Security Scan

on:
  pull_request:
    branches: [main, develop]
  push:
    branches: [main]

permissions:
  security-events: write
  pull-requests: write
  contents: read

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.13'

      - name: Install Innora Sentinel
        run: pip install innora-sentinel

      - name: Run Security Scan
        run: sentinel-scan --output sarif --gate standard

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: sentinel-results/results.sarif

      - name: Comment PR
        if: github.event_name == 'pull_request'
        uses: actions/github-script@v7
        with:
          script: |
            const fs = require('fs');
            const comment = fs.readFileSync('sentinel-results/pr-comment.md', 'utf8');
            github.rest.issues.createComment({
              owner: context.repo.owner,
              repo: context.repo.repo,
              issue_number: context.issue.number,
              body: comment
            });
"""
