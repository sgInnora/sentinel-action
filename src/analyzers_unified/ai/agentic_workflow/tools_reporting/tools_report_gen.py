"""报告生成器 facade — 4783 行拆分为 9 个 ≤1500 行子模块（T1，Cycle 1）。

本文件保留为向后兼容的 re-export 入口 + _render_13ch_report 编排器。
实际实现分布在:
  - report_input_schemas.py    — 输入 schema
  - report_render_ch1_5.py    — Ch 1-5 渲染器
  - report_render_ch6_10.py   — Ch 6-10 渲染器
  - report_render_ch11_15.py  — Ch 11-15 渲染器
  - report_render_ch16_20.py  — Ch 16-20 渲染器
  - report_deep_analysis.py   — 深度分析章节渲染器
  - report_main.py            — generate_report 主入口
  - report_templated.py       — generate_templated_report

行为等价: 拆分只做代码移动 + 纯派生值重算，不改任何逻辑。
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from src.analyzers_unified.ai.agentic_workflow.tool_output import (  # noqa: F401
    ArtifactRegistry,
    standardize_tool_output,
)

from .report_constants import COMPLIANCE_MAPPING, SEVERITY_ORDER  # noqa: F401
from .report_deep_analysis import _render_deep_analysis_sections  # noqa: F401

# ---- re-export（向后兼容） ----
from .report_input_schemas import ReportGenerateInput, ReportTemplateInput  # noqa: F401
from .report_main import generate_report  # noqa: F401
from .report_render_ch1_5 import _render_ch1_5  # noqa: F401
from .report_render_ch6_10 import _render_ch6_10  # noqa: F401
from .report_render_ch11_15 import _render_ch11_15  # noqa: F401
from .report_render_ch16_20 import _render_ch16_20  # noqa: F401
from .report_templated import generate_templated_report  # noqa: F401
from .tools_report_helpers import (  # noqa: F401
    _CH13_NUMS,
    _CN_SECTION_NUMS,
    _GLOSSARY_TERMS,
    MASVS_CATEGORIES,
    _calculate_risk_score,
    _classify_masvs,
    _cvss_for_finding,
    _extract_apk_timeline,
    _fmt_items,
    _generate_remediation,
    _mermaid_attack_surface_mindmap,
    _mermaid_kill_chain_flowchart,
    _mermaid_masvs_xychart,
    _mermaid_remediation_gantt,
    _mermaid_severity_pie,
    _mermaid_stride_flowchart,
    _safe_registry_get,
    _sanitize_mermaid,
    _sort_findings_deterministic,
)


__all__ = [
    "ReportGenerateInput",
    "ReportTemplateInput",
    "_render_13ch_report",
    "_render_deep_analysis_sections",
    "generate_report",
    "generate_templated_report",
    "_CH13_NUMS",
    "_CN_SECTION_NUMS",
    "_GLOSSARY_TERMS",
    "MASVS_CATEGORIES",
    "COMPLIANCE_MAPPING",
    "SEVERITY_ORDER",
    "_calculate_risk_score",
    "_classify_masvs",
    "_cvss_for_finding",
    "_extract_apk_timeline",
    "_fmt_items",
    "_generate_remediation",
    "_mermaid_attack_surface_mindmap",
    "_mermaid_kill_chain_flowchart",
    "_mermaid_masvs_xychart",
    "_mermaid_remediation_gantt",
    "_mermaid_severity_pie",
    "_mermaid_stride_flowchart",
    "_safe_registry_get",
    "_sanitize_mermaid",
    "_sort_findings_deterministic",
    "ArtifactRegistry",
    "standardize_tool_output",
]


def _render_13ch_report(  # noqa: C901
    *,
    findings: list,
    tool_groups: dict,
    cat_groups: dict,
    severity_counts: dict,
    masvs_counts: dict,
    risk: dict,
    risk_narrative: str,
    is_malware_report: bool,
    malware_payload_data: Optional[dict],
    malware_decompile_data: Optional[dict],
    malware_packer_data: Optional[dict],
    malware_behavior_data: Optional[dict],
    attack_paths_data: Optional[dict],
    poc_results: list,
    server_analysis_data: Optional[dict],
    credential_results_data: Optional[dict],
    report_meta: dict,
    target_name: str,
    analysis_type: str,
    workspace_id: str,
    _fused_data: Optional[dict],
    MASVS_CATEGORIES: dict,
    COMPLIANCE_MAPPING: dict,
    SEVERITY_ORDER: dict,
) -> List[str]:
    """CIC R4 Oracle: 生成13章结构的Markdown报告, 返回md_lines列表。

    编排器: header 段本地渲染 + 4 个章节组子函数调用。
    """
    import re as _re_mod

    _tlp = "AMBER" if is_malware_report else "GREEN"
    _report_uuid = report_meta.get("report_uuid", "N/A")
    _report_title = (
        f"# {'恶意软件分析报告' if is_malware_report else '安全分析报告'}: {target_name}"
    )
    _report_type_label = f"{'恶意软件深度分析' if is_malware_report else analysis_type}"

    crit = severity_counts.get("critical", 0)
    high = severity_counts.get("high", 0)
    med = severity_counts.get("medium", 0)
    low = severity_counts.get("low", 0) + severity_counts.get("info", 0)

    # ── Header ──────────────────────────────────────────────
    md = [
        f"> **TLP:{_tlp}** | PAP:{_tlp} | Report-ID: `{_report_uuid}`",
        "",
        _report_title,
        "",
        f"> **生成时间**: {report_meta.get('generated_at', 'N/A')}  ",
        f"> **分析类型**: {_report_type_label}  ",
        "> **报告版本**: 5.0 (20-Chapter) | **分析平台**: Innora-Sentinel  ",
        f"> **风险评级**: **{risk['rating']}** (得分: {risk['score']}/100)  ",
    ]
    if is_malware_report and malware_payload_data:
        pinfo = malware_payload_data.get("packer_info", {})
        md.append(f"> **加壳类型**: {pinfo.get('name', 'unknown')} | **脱壳**: 成功  ")
    md.extend(["", "---", ""])

    # ════════════════════════════════════════════════════════
    # Chapter 1: 执行摘要 (Executive Summary)
    # ---- 章节组渲染（4 个子函数，原地扩展 md） ----
    _ctx = dict(
        findings=findings,
        tool_groups=tool_groups,
        cat_groups=cat_groups,
        severity_counts=severity_counts,
        masvs_counts=masvs_counts,
        risk=risk,
        risk_narrative=risk_narrative,
        is_malware_report=is_malware_report,
        malware_payload_data=malware_payload_data,
        malware_decompile_data=malware_decompile_data,
        malware_packer_data=malware_packer_data,
        malware_behavior_data=malware_behavior_data,
        attack_paths_data=attack_paths_data,
        poc_results=poc_results,
        server_analysis_data=server_analysis_data,
        credential_results_data=credential_results_data,
        report_meta=report_meta,
        target_name=target_name,
        analysis_type=analysis_type,
        workspace_id=workspace_id,
        _fused_data=_fused_data,
        MASVS_CATEGORIES=MASVS_CATEGORIES,
        COMPLIANCE_MAPPING=COMPLIANCE_MAPPING,
        SEVERITY_ORDER=SEVERITY_ORDER,
    )
    _render_ch1_5(**_ctx, md=md)
    _render_ch6_10(**_ctx, md=md)
    _render_ch11_15(**_ctx, md=md)
    _render_ch16_20(**_ctx, md=md)
    return md
