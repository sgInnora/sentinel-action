#!/usr/bin/env python3
"""
H1 Report Renderer — Generates HackerOne-formatted vulnerability reports.

Renders finding data into H1-compatible Markdown using Jinja2 templates.
Core fields (summary, steps, impact) MUST be human-written — this tool
only handles formatting, not content generation.

Based on H1 CIC 30-round consensus + H1 API v4 field requirements.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml


logger = logging.getLogger(__name__)

_MODULE_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _MODULE_DIR.parents[3]
_DEFAULT_TEMPLATE = _PROJECT_ROOT / "templates" / "h1_report.jinja2"

# H1 required fields (must be present and non-empty)
_REQUIRED_FIELDS = {
    "title",
    "summary",
    "severity",
    "cvss_vector",
    "steps_to_reproduce",
    "impact",
    "weakness_id",
}

# Fields that must be human-written (not auto-generated)
_HUMAN_REQUIRED_FIELDS = {
    "summary",
    "steps_to_reproduce",
    "impact",
}

# rank-20: 自动起草时, 人工必填的叙述字段用**显式 placeholder** 占位 (绝不 LLM/静态臆造内容
# — 违反 anti-deception rule #9 + 本模块契约 "content MUST be human-written")。placeholder
# 在渲染 draft 中清晰可见 → 提交前人工必须替换。key = 字段, value = 人工需写什么的英文指引。
_DRAFT_PLACEHOLDER_PREFIX = "⚠️ [DRAFT — human must write] "
_DRAFT_NARRATIVE_GUIDANCE = {
    "summary": "one-paragraph plain-language summary of the vulnerability",
    "steps_to_reproduce": "numbered, reproducible steps with exact commands / PoC",
    "impact": "concrete security impact + which assets/data are at risk",
}


@dataclass
class ReportAttachment:
    """A file attachment for the H1 report."""

    file_path: str
    description: str


@dataclass
class H1ReportData:
    """Structured data for an H1 vulnerability report."""

    title: str = ""
    summary: str = ""
    severity: str = ""  # critical, high, medium, low
    cvss_vector: str = ""
    cvss_score: float = 0.0
    cvss_justification: str = ""
    steps_to_reproduce: str = ""
    impact: str = ""
    weakness_id: str = ""  # e.g., "CWE-79"
    weakness_name: str = ""
    asset_identifier: str = ""
    scope: str = "global"
    remediation: str = ""
    # rank-20: H1 pipeline 质量门信号 (FQS 确定性评分 + 3-LLM CrossValidator), 供 render_draft
    # surface 到 markdown → 提交决策可见。None/"" = 未评分 (finding 未过 H1 pipeline)。
    quality_score: Optional[int] = None
    submit_decision: str = ""
    cross_validation_verdict: str = ""
    # True = 叙述字段 (summary/steps/impact) 为自动填充的 placeholder, 非 submission-ready。
    is_draft: bool = False
    attachments: List[ReportAttachment] = field(default_factory=list)

    def validate(self) -> List[str]:
        """Validate that all required fields are present."""
        errors = []
        for f in _REQUIRED_FIELDS:
            val = getattr(self, f, "")
            if not val or (isinstance(val, str) and not val.strip()):
                errors.append(f"Missing required field: {f}")
        if self.weakness_id and not self.weakness_id.startswith("CWE-"):
            errors.append(f"weakness_id must start with 'CWE-', got: {self.weakness_id}")
        if self.severity and self.severity.lower() not in ("critical", "high", "medium", "low"):
            errors.append(f"severity must be critical/high/medium/low, got: {self.severity}")
        return errors

    @classmethod
    def from_unified_finding(cls, finding: Any) -> H1ReportData:
        """从 full_scan 的 UnifiedFinding (对象或 dict) 构建一份 H1 **草稿** 数据。

        rank-20: 仅映射**机器可 derive 的字段** (title/severity/cvss/CWE/remediation) + H1
        pipeline 质量分 (quality_score/submit_decision/cross_validation_verdict)。人工必填的
        叙述字段 (summary/steps_to_reproduce/impact) 填**显式 placeholder** — **绝不臆造内容**
        (anti-deception rule #9 + 本模块契约)。返回的 data.is_draft=True。

        接受对象 (getattr) 或 dict (.get); severity 枚举取 .value; info→low (H1 无 info 级);
        cwe_id 规整为 CWE-N。
        """

        def _g(attr: str, default: Any = "") -> Any:
            if isinstance(finding, dict):
                v = finding.get(attr)
            else:
                v = getattr(finding, attr, None)
            return v if v is not None else default

        # severity: 枚举 → .value; 归一化 lower; info/informational → low (H1 无 info)
        sev = _g("severity")
        sev = getattr(sev, "value", sev)
        sev = str(sev or "").lower()
        if sev in ("info", "informational", "none", ""):
            sev = "low"

        # cwe_id: "CWE-89" / "89" / 89 → "CWE-89"; 空 → ""
        cwe_raw = _g("cwe_id") or _g("cwe")
        cwe_str = str(cwe_raw).strip() if cwe_raw not in (None, "") else ""
        if cwe_str and not cwe_str.upper().startswith("CWE-"):
            cwe_str = f"CWE-{cwe_str}"
        weakness_id = cwe_str.upper() if cwe_str else ""

        try:
            cvss = float(_g("cvss_score", 0.0) or 0.0)
        except (TypeError, ValueError):
            cvss = 0.0

        qs_raw = _g("quality_score", None)
        try:
            quality_score = int(qs_raw) if qs_raw not in (None, "") else None
        except (TypeError, ValueError):
            quality_score = None

        return cls(
            title=str(_g("title") or "Untitled finding"),
            summary=_DRAFT_PLACEHOLDER_PREFIX + _DRAFT_NARRATIVE_GUIDANCE["summary"],
            severity=sev,
            cvss_vector=str(_g("cvss_vector")),
            cvss_score=cvss,
            steps_to_reproduce=_DRAFT_PLACEHOLDER_PREFIX
            + _DRAFT_NARRATIVE_GUIDANCE["steps_to_reproduce"],
            impact=_DRAFT_PLACEHOLDER_PREFIX + _DRAFT_NARRATIVE_GUIDANCE["impact"],
            weakness_id=weakness_id,
            remediation=str(_g("remediation")),
            quality_score=quality_score,
            submit_decision=str(_g("submit_decision")),
            cross_validation_verdict=str(_g("cross_validation_verdict")),
            is_draft=True,
        )


class H1ReportRenderer:
    """Renders H1 vulnerability reports from structured data."""

    def __init__(self, template_path: Optional[Path] = None) -> None:
        self._template_path = template_path or _DEFAULT_TEMPLATE

    def render(self, data: H1ReportData) -> str:
        """Render report data to Markdown string.

        Args:
            data: H1ReportData with all required fields filled.

        Returns:
            Formatted Markdown report string.

        Raises:
            ValueError: If required fields are missing.
        """
        errors = data.validate()
        if errors:
            raise ValueError(f"Report validation failed: {'; '.join(errors)}")

        try:
            from jinja2 import Environment, FileSystemLoader
        except ImportError:
            # Fallback: simple string formatting without Jinja2
            return self._render_simple(data)

        from jinja2 import select_autoescape

        env = Environment(
            loader=FileSystemLoader(str(self._template_path.parent)),
            autoescape=select_autoescape(default=True, default_for_string=True),
        )
        template = env.get_template(self._template_path.name)
        return template.render(
            title=data.title,
            summary=data.summary,
            severity=data.severity,
            cvss_vector=data.cvss_vector,
            cvss_score=data.cvss_score,
            cvss_justification=data.cvss_justification,
            steps_to_reproduce=data.steps_to_reproduce,
            impact=data.impact,
            weakness_id=data.weakness_id,
            weakness_name=data.weakness_name,
            asset_identifier=data.asset_identifier,
            scope=data.scope,
            remediation=data.remediation,
            attachments=[
                {"file_path": a.file_path, "description": a.description} for a in data.attachments
            ],
        )

    @staticmethod
    def _render_simple(data: H1ReportData) -> str:
        """Fallback renderer without Jinja2."""
        lines = [
            f"# {data.title}",
            "",
            "## Summary",
            "",
            data.summary,
            "",
            "## Severity",
            "",
            f"**{data.severity.upper()}** (CVSS {data.cvss_score})",
            f"**Vector**: `{data.cvss_vector}`",
            "",
            "## Weakness",
            "",
            f"{data.weakness_id}" + (f" — {data.weakness_name}" if data.weakness_name else ""),
            "",
            "## Steps to Reproduce",
            "",
            data.steps_to_reproduce,
            "",
            "## Impact",
            "",
            data.impact,
            "",
        ]
        if data.remediation:
            lines.extend(["## Suggested Remediation", "", data.remediation, ""])
        if data.attachments:
            lines.extend(["## Attachments", ""])
            for a in data.attachments:
                lines.append(f"- {a.description} (`{a.file_path}`)")
        lines.extend(
            [
                "",
                "---",
                f"*Asset*: {data.asset_identifier}",
                f"*Scope*: {data.scope}",
            ]
        )
        return "\n".join(lines)

    def render_draft(self, data: H1ReportData) -> str:
        """渲染 H1 **草稿** markdown — 明确标注 NOT submission-ready。

        rank-20: 与 render() 不同, **不调 validate()** (草稿允许 placeholder 叙述字段)。顶部
        DRAFT 横幅 + surface H1 pipeline 质量门 (quality_score/submit_decision/
        cross_validation_verdict), 便于人工据质量门决定是否投入补全叙述字段。**绝不声称
        submission-ready**; 叙述字段为显式 placeholder (from_unified_finding 填充)。
        """
        banner = [
            "> ⚠️ **DRAFT — NOT submission-ready.**",
            "> Auto-drafted from a scan finding. Machine-derivable fields (severity / CVSS /",
            "> CWE / remediation) are populated; the narrative sections below (Summary /",
            "> Steps to Reproduce / Impact) are **placeholders a human MUST rewrite** before",
            "> submitting to HackerOne. This tool never fabricates narrative content.",
            "",
            "## H1 Quality Gate",
            "",
            f"- **Quality score**: {data.quality_score if data.quality_score is not None else 'N/A'}/100",
            f"- **Submit decision**: {data.submit_decision or 'N/A'}",
            f"- **Cross-validation verdict**: {data.cross_validation_verdict or 'N/A'}",
            "",
            "---",
            "",
        ]
        return "\n".join(banner) + self._render_simple(data)

    @classmethod
    def from_yaml(cls, yaml_path: str) -> H1ReportData:
        """Load report data from a YAML file.

        Args:
            yaml_path: Path to YAML file with report fields.

        Returns:
            H1ReportData populated from the YAML.
        """
        with open(yaml_path) as f:
            raw = yaml.safe_load(f)

        attachments = []
        for a in raw.get("attachments", []):
            attachments.append(
                ReportAttachment(
                    file_path=a.get("file_path", ""),
                    description=a.get("description", ""),
                )
            )

        return H1ReportData(
            title=raw.get("title", ""),
            summary=raw.get("summary", ""),
            severity=raw.get("severity", ""),
            cvss_vector=raw.get("cvss_vector", ""),
            cvss_score=float(raw.get("cvss_score", 0.0)),
            cvss_justification=raw.get("cvss_justification", ""),
            steps_to_reproduce=raw.get("steps_to_reproduce", ""),
            impact=raw.get("impact", ""),
            weakness_id=raw.get("weakness_id", ""),
            weakness_name=raw.get("weakness_name", ""),
            asset_identifier=raw.get("asset_identifier", ""),
            scope=raw.get("scope", "global"),
            remediation=raw.get("remediation", ""),
            attachments=attachments,
        )
