"""
ReportStage - 分析报告生成
============================

Stage 7: 汇总所有阶段结果，生成最终分析报告。
"""

from __future__ import annotations

import json
import os
import time
from datetime import datetime
from typing import Any, Dict, List

from ..context import PipelineContext, normalize_backend_status
from .base import BasePipelineStage


class ReportStage(BasePipelineStage):
    name = "report"
    description = "Generate analysis report"
    required = True

    async def execute(self, context: PipelineContext) -> PipelineContext:
        output_dir = context.config.output_dir
        if not output_dir:
            output_dir = os.path.dirname(context.target_path)
        os.makedirs(output_dir, exist_ok=True)

        # 生成 JSON 报告
        json_path = os.path.join(output_dir, "analysis_report.json")
        report_data = self._build_report(context)
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2, ensure_ascii=False)

        # 生成 Markdown 报告
        md_path = os.path.join(output_dir, "analysis_report.md")
        md_content = self._build_markdown_report(context, report_data)
        with open(md_path, "w", encoding="utf-8") as f:
            f.write(md_content)

        # P4-3: audit trail — one JSON line per finding across all columns (one-per-run,
        # overwritten), so the triage decision (and WHY each finding landed where) is
        # independently auditable for this run.
        audit_path = os.path.join(output_dir, "audit_trail.jsonl")
        with open(audit_path, "w", encoding="utf-8") as f:
            for row in _build_audit_trail(context):
                f.write(json.dumps(row, ensure_ascii=False) + "\n")

        self.logger.info(f"Reports saved to: {output_dir}")
        return context

    def _build_report(self, context: PipelineContext) -> Dict[str, Any]:
        """构建 JSON 报告数据。"""
        # P2-3 (G3 anti-deception): only backend_status="real" findings are counted.
        # "simulated" findings are REJECTED — surfaced in an audit block, never silently
        # counted; "skipped" are non-results (checks that could not run).
        buckets = context.partition_findings()
        accepted = buckets["real"]
        rejected_simulated = buckets["simulated"]
        skipped = buckets["skipped"]
        if rejected_simulated:
            self.logger.warning(
                "Report: rejected %d simulated finding(s) (anti-deception G3): %s",
                len(rejected_simulated),
                [v.vuln_id for v in rejected_simulated],
            )

        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for vuln in accepted:
            severity_counts[vuln.severity] = severity_counts.get(vuln.severity, 0) + 1

        # P4-3: three-column triage (confirmed / requires_verification / suppressed).
        tri = context.triage()
        triage = {
            "counts": {
                "confirmed": len(tri["confirmed"]),
                "requires_verification": len(tri["requires_verification"]),
                "suppressed": len(tri["suppressed"]),
            },
            "confirmed": [v.to_dict() for v in tri["confirmed"]],
            "requires_verification": [v.to_dict() for v in tri["requires_verification"]],
            "suppressed": [v.to_dict() for v in tri["suppressed"]],
        }

        return {
            "report_version": "1.0",
            "generated_at": datetime.now().isoformat(),
            "tool": "Innora-Sentinel",
            "tool_version": "0.3.7-beta",
            "target": {
                "path": context.target_path,
                "type": context.target_type.value,
                "package_name": context.package_name,
            },
            "configuration": context.config.to_dict(),
            "summary": {
                "total_vulnerabilities": len(accepted),
                "severity_distribution": severity_counts,
                "verified_count": sum(1 for v in accepted if v.verified),
                "rejected_simulated_count": len(rejected_simulated),
                "skipped_count": len(skipped),
                "binary_files_analyzed": len(context.binary_files),
                "functions_identified": len(context.functions),
                "high_value_targets": len(context.get_high_value_targets()),
                "jni_methods": len(context.jni_methods),
                "native_libraries": len(context.native_libraries),
                "protocols_detected": len(context.protocols),
                "analysis_duration_seconds": round(context.duration_seconds, 2),
            },
            "vulnerabilities": [v.to_dict() for v in accepted],
            "triage": triage,
            "anti_deception": {
                "policy": "G3: backend_status=simulated findings rejected from counts",
                "rejected_simulated": [v.to_dict() for v in rejected_simulated],
                "skipped": [v.to_dict() for v in skipped],
            },
            "security_features": context.security_features,
            "protocols": [p.to_dict() for p in context.protocols],
            "crypto_findings": context.crypto_findings,
            "validation": context.validation_results,
            "stages": [r.to_dict() for r in context.stage_records],
        }

    def _build_markdown_report(self, context: PipelineContext, data: Dict[str, Any]) -> str:
        """生成 Markdown 格式报告。"""
        summary = data["summary"]
        lines = [
            "# Innora-Sentinel Analysis Report",
            "",
            f"**Target**: `{context.target_path}`",
            f"**Type**: {context.target_type.value}",
            f"**Mode**: {context.config.mode.value}",
            f"**Date**: {data['generated_at']}",
            f"**Duration**: {summary['analysis_duration_seconds']}s",
            "",
            "---",
            "",
            "## Executive Summary",
            "",
            "| Metric | Value |",
            "|--------|-------|",
            f"| Total Vulnerabilities | {summary['total_vulnerabilities']} |",
            f"| Verified | {summary['verified_count']} |",
            f"| Binary Files | {summary['binary_files_analyzed']} |",
            f"| Functions | {summary['functions_identified']} |",
            f"| High-Value Targets | {summary['high_value_targets']} |",
            f"| JNI Methods | {summary['jni_methods']} |",
            f"| Protocols | {summary['protocols_detected']} |",
            "",
        ]

        # 漏洞严重度分布
        dist = summary["severity_distribution"]
        lines.extend(
            [
                "### Severity Distribution",
                "",
                "| Severity | Count |",
                "|----------|-------|",
            ]
        )
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            count = dist.get(sev, 0)
            if count > 0:
                lines.append(f"| {sev} | {count} |")
        lines.append("")

        # 漏洞详情 (P2-3: 仅 backend_status=real 计入)
        buckets = context.partition_findings()
        accepted = buckets["real"]
        rejected_simulated = buckets["simulated"]
        if accepted:
            lines.extend(
                [
                    "## Vulnerabilities",
                    "",
                ]
            )
            for i, vuln in enumerate(accepted, 1):
                verified_mark = " [VERIFIED]" if vuln.verified else ""
                lines.extend(
                    [
                        f"### {i}. [{vuln.severity}] {vuln.title}{verified_mark}",
                        "",
                        f"- **ID**: {vuln.vuln_id}",
                        f"- **CWE**: {vuln.cwe_id or 'N/A'}",
                        f"- **Confidence**: {vuln.confidence:.0%}",
                        f"- **Source**: {vuln.stage_source}",
                        f"- **Location**: `{vuln.location}`",
                        "",
                    ]
                )
                if vuln.description:
                    lines.append(f"{vuln.description}")
                    lines.append("")

        # 反欺骗审计: 被拒绝的 simulated findings (透明披露, 不静默丢弃)
        if rejected_simulated:
            lines.extend(
                [
                    "## Rejected (Simulated — Anti-Deception G3)",
                    "",
                    "_These findings declared a simulated/mock backend and are EXCLUDED from "
                    "the counts above (a simulated backend must not masquerade as a real finding)._",
                    "",
                ]
            )
            for vuln in rejected_simulated:
                lines.append(
                    f"- [{vuln.severity}] {vuln.title} (`{vuln.vuln_id}`, source={vuln.stage_source})"
                )
            lines.append("")

        # 协议信息
        if context.protocols:
            lines.extend(
                [
                    "## Detected Protocols",
                    "",
                    "| Protocol | Format | Encryption |",
                    "|----------|--------|------------|",
                ]
            )
            for proto in context.protocols:
                lines.append(
                    f"| {proto.protocol_name} | {proto.message_format or 'N/A'} "
                    f"| {proto.encryption or 'N/A'} |"
                )
            lines.append("")

        # 安全特性
        if context.security_features:
            lines.extend(
                [
                    "## Security Features",
                    "",
                    "| Feature | Status |",
                    "|---------|--------|",
                ]
            )
            for feature, enabled in context.security_features.items():
                status = "Enabled" if enabled else "**DISABLED**"
                lines.append(f"| {feature} | {status} |")
            lines.append("")

        # Pipeline 执行摘要
        lines.extend(
            [
                "## Pipeline Execution",
                "",
                "| Stage | Status | Duration |",
                "|-------|--------|----------|",
            ]
        )
        for record in context.stage_records:
            rd = record.to_dict()
            lines.append(f"| {rd['name']} | {rd['status']} | {rd['duration_seconds']}s |")
        lines.append("")

        lines.extend(
            [
                "---",
                "*Generated by Innora-Sentinel v0.3.7-beta*",
            ]
        )

        return "\n".join(lines)

    def _get_result_summary(self, context: PipelineContext) -> str:
        return f"Report generated with {len(context.vulnerabilities)} vulnerabilities"


# ── P4-3: audit trail + bilingual triage report ──────────────────────────────

# triage column → audit reason for the two non-suppressed columns; suppressed rows
# carry a per-finding reason (FP rule / G3 quarantine / skipped) on the vuln object.
_COLUMN_REASON = {
    "confirmed": "dynamic proof present (verified=True)",
    "requires_verification": "real finding, runtime proof pending (verified=False)",
}


def _reason_from(suppression_reason: str, backend_status: str) -> str:
    """Honest reason a finding is in the 'suppressed' column (never fabricated). The raw
    backend_status (e.g. "unavailable") is normalized to the canonical tri-state first."""
    if suppression_reason:
        return suppression_reason
    status = normalize_backend_status(backend_status or "real")
    if status == "simulated":
        return "G3 anti-deception: simulated/mock backend rejected"
    if status == "skipped":
        return "check could not run (skipped)"
    return "false-positive suppressed"


def _suppressed_reason(vuln: Any) -> str:
    """Object-based reason lookup (audit trail). See ``_reason_from``."""
    return _reason_from(
        getattr(vuln, "suppression_reason", ""), getattr(vuln, "backend_status", "real")
    )


def _build_audit_trail(context: PipelineContext) -> List[Dict[str, Any]]:
    """One audit row per finding across all three triage columns. The trail is the
    independently-verifiable record of the triage decision (P4-3)."""
    tri = context.triage()
    rows: List[Dict[str, Any]] = []
    for column in ("confirmed", "requires_verification", "suppressed"):
        for vuln in tri[column]:
            rows.append(
                {
                    "vuln_id": vuln.vuln_id,
                    "column": column,
                    "severity": vuln.severity,
                    "backend_status": vuln.backend_status,
                    "verified": vuln.verified,
                    "stage_source": vuln.stage_source,
                    "cwe_id": vuln.cwe_id,
                    "reason": (
                        _suppressed_reason(vuln)
                        if column == "suppressed"
                        else _COLUMN_REASON[column]
                    ),
                }
            )
    return rows


# Bilingual section labels — reuses the Jupiter report's triage-first layout.
_REPORT_LABELS = {
    "zh": {
        "title": "Innora-Sentinel 分析报告",
        "target": "目标",
        "date": "日期",
        "triage": "漏洞分诊 (三栏)",
        "column": "分栏",
        "count": "数量",
        "confirmed": "已确认 (有动态证据)",
        "requires_verification": "待验证 (静态发现, 需运行时确认)",
        "suppressed": "已抑制 (误报 / 模拟拒绝 / 未运行)",
        "role_note": "> 触发角色分级: 每条确认漏洞须标注最低触发角色 (L0 无需信任 → L5 基础设施)。",
        "no_findings": "_无_",
        "source": "来源",
        "location": "位置",
        "reason": "原因",
    },
    "en": {
        "title": "Innora-Sentinel Analysis Report",
        "target": "Target",
        "date": "Date",
        "triage": "Vulnerability Triage (3 columns)",
        "column": "Column",
        "count": "Count",
        "confirmed": "Confirmed (dynamic proof)",
        "requires_verification": "Requires verification (static, runtime pending)",
        "suppressed": "Suppressed (FP / simulated-rejected / skipped)",
        "role_note": "> Trigger-role tiers: each confirmed finding must state the lowest "
        "trigger role (L0 trustless → L5 infrastructure).",
        "no_findings": "_none_",
        "source": "Source",
        "location": "Location",
        "reason": "Reason",
    },
}


def translate_report(report_data: Dict[str, Any], lang: str = "zh") -> str:
    """Render the triage report as bilingual-selectable Markdown (zh|en), reusing the
    Jupiter report layout (triage table first, then per-column findings) (P4-3).

    ``report_data`` is the dict from ``ReportStage._build_report`` (must carry "triage")."""
    lang = lang if lang in _REPORT_LABELS else "zh"
    L = _REPORT_LABELS[lang]
    triage = report_data.get("triage", {})
    counts = triage.get("counts", {})
    target = report_data.get("target", {})

    out: List[str] = [
        f"# {L['title']}",
        "",
        f"**{L['target']}**: `{target.get('path', '')}`  ({target.get('package_name', '')})",
        f"**{L['date']}**: {report_data.get('generated_at', '')}",
        "",
        f"## {L['triage']}",
        "",
        f"| {L['column']} | {L['count']} |",
        "|---|---|",
        f"| {L['confirmed']} | {counts.get('confirmed', 0)} |",
        f"| {L['requires_verification']} | {counts.get('requires_verification', 0)} |",
        f"| {L['suppressed']} | {counts.get('suppressed', 0)} |",
        "",
        L["role_note"],
        "",
    ]

    for column in ("confirmed", "requires_verification", "suppressed"):
        out.extend([f"### {L[column]}", ""])
        rows = triage.get(column, [])
        if not rows:
            out.extend([L["no_findings"], ""])
            continue
        for v in rows:
            line = (
                f"- **[{v.get('severity', '')}]** {v.get('title', '')} "
                f"(`{v.get('vuln_id', '')}`, {L['source']}={v.get('stage_source', '')})"
            )
            out.append(line)
            if column == "suppressed":
                reason = _reason_from(
                    v.get("suppression_reason", ""), v.get("backend_status", "real")
                )
                out.append(f"  - {L['reason']}: {reason}")
            elif v.get("location"):
                out.append(f"  - {L['location']}: `{v.get('location')}`")
        out.append("")

    return "\n".join(out)
