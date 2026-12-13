"""章节组渲染器 Ch11-15 — 从 tools_report_gen.py 拆分（T1，Cycle 1）。"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple


#!/usr/bin/env python3
"""Auto-split from tools_reporting_patch.py — Report Generation & Rendering (2 tools)"""

import hashlib
import json
import logging
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)
from src.domain.types.finding_adapter import FindingAdapter


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


from ..tools_shared import SharedWorkspace
from .tools_report_helpers import (
    _CH13_NUMS,
    _CN_SECTION_NUMS,
    _GLOSSARY_TERMS,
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


try:
    from src.analyzers_unified.pentest.report_generator import ReportGenerator

    _HAS_REPORT_GENERATOR = True
except ImportError:
    _HAS_REPORT_GENERATOR = False

try:
    from src.analyzers_unified.patching.patch_generator import PatchGenerator

    _HAS_PATCH_GENERATOR = True
except ImportError:
    _HAS_PATCH_GENERATOR = False


def _render_ch11_15(
    # noqa: C901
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
    md: List[str],
) -> None:
    """渲染 Ch11-15（原地扩展 md 列表）。"""
    # 纯派生值重算（行为等价——与原函数 header 段相同逻辑）
    crit = severity_counts.get("critical", 0)
    high = severity_counts.get("high", 0)
    med = severity_counts.get("medium", 0)
    low = severity_counts.get("low", 0) + severity_counts.get("info", 0)
    failed_cats = [c for c in MASVS_CATEGORIES if masvs_counts.get(c, 0) > 0]
    # Chapter 11: 修复方案与战略路线图
    # ════════════════════════════════════════════════════════
    md.extend(
        [
            "---",
            "",
            f"## {_CH13_NUMS[11]}、修复方案与战略路线图 (Remediation & Strategic Roadmap)",
            "",
        ]
    )

    _gantt = _mermaid_remediation_gantt(severity_counts)
    if _gantt:
        md.append(_gantt)
        md.append("")

    md.append("### 修复优先级建议")
    md.append("")
    md.append("| 阶段 | 时限 | 目标 | 涉及类别 |")
    md.append("|------|------|------|---------|")
    if crit > 0:
        md.append(
            f"| 紧急响应 | 0-7天 | 修复 {crit} 个CRITICAL漏洞 | {', '.join(c for c in failed_cats[:3])} |"
        )
    if high > 0:
        md.append(
            f"| 短期加固 | 7-30天 | 修复 {high} 个HIGH漏洞 | {', '.join(c for c in failed_cats[:5])} |"
        )
    if med + low > 0:
        md.append(f"| 中长期治理 | 30-90天 | 修复 {med} 个MEDIUM + 架构优化 | 全类别 |")
    md.append("")

    if is_malware_report:
        md.extend(
            [
                "### 恶意软件应急响应建议",
                "",
                "1. **立即隔离** — 所有安装该APK的设备断网隔离",
                "2. **凭证轮换** — 假设所有设备凭证已泄露,全量轮换",
                "3. **取证保全** — 对受影响设备进行完整磁盘镜像",
                "4. **IOC监控** — 将本报告IOC导入SIEM/EDR持续监控",
                "5. **溯源分析** — 追踪APK分发渠道和安装来源",
                "",
            ]
        )

    # ════════════════════════════════════════════════════════
    # Chapter 12: 术语表与引用
    # ════════════════════════════════════════════════════════
    md.extend(["---", "", f"## {_CH13_NUMS[12]}、术语表与引用 (Glossary & References)", ""])

    # 动态过滤: 只展示报告中实际出现的术语
    _report_text = " ".join(md)
    _used_terms = {
        term: defn
        for term, defn in _GLOSSARY_TERMS.items()
        if term.lower() in _report_text.lower() or term in _report_text
    }
    if _used_terms:
        md.append("| 术语 | 定义 |")
        md.append("|------|------|")
        for term, defn in sorted(_used_terms.items()):
            md.append(f"| **{term}** | {defn} |")
        md.append("")

    md.extend(
        [
            "### 参考规范",
            "",
            "- [OWASP MASVS 2.1](https://mas.owasp.org/MASVS/)",
            "- [OWASP MASTG](https://mas.owasp.org/MASTG/)",
            "- [FIRST CVSS v3.1](https://www.first.org/cvss/v3.1/specification-document)",
            "- [MITRE ATT&CK for Mobile](https://attack.mitre.org/matrices/mobile/)",
            "- [NIST CSF 2.0](https://www.nist.gov/cyberframework)",
            "- [PTES Technical Guidelines](http://www.pentest-standard.org/)",
            "",
        ]
    )

    # ════════════════════════════════════════════════════════
    # Chapter 13: 附录 (Appendices)
    # ════════════════════════════════════════════════════════
    # ════════════════════════════════════════════════════════
    # Chapter 14: 动态分析详情 (Dynamic Analysis Details) — G4 CIC共识新增
    # ════════════════════════════════════════════════════════
    _dynamic_frida = ArtifactRegistry.find("execute_frida_dynamic")
    _dynamic_full = ArtifactRegistry.find("run_full_dynamic_analysis")
    _hook_crypto = ArtifactRegistry.find("hook_crypto_runtime")
    if any([_dynamic_frida, _dynamic_full, _hook_crypto]):
        md.extend(["---", "", f"## {_CH13_NUMS[14]}、动态分析详情 (Dynamic Analysis Details)", ""])

        # 14.1 Frida Hook结果
        if isinstance(_dynamic_frida, dict):
            _hooks = _dynamic_frida.get("hook_results", _dynamic_frida.get("findings", []))
            if _hooks:
                md.extend(["### 14.1 Frida Hook 结果", ""])
                md.extend(
                    ["| Function | Result | Timestamp |", "|----------|--------|-----------|"]
                )
                for h in (_hooks if isinstance(_hooks, list) else [])[:20]:
                    if isinstance(h, dict):
                        md.append(
                            f"| `{h.get('function', h.get('title', 'N/A'))}` "
                            f"| {str(h.get('retval', h.get('description', '')))[:60]} "
                            f"| {h.get('timestamp', '')} |"
                        )
                md.append("")

        # 14.2 运行时行为
        if isinstance(_dynamic_full, dict):
            md.extend(["### 14.2 运行时行为", ""])
            _runtime = _dynamic_full.get("runtime_behavior", {})
            if isinstance(_runtime, dict):
                for _rk, _rv in _runtime.items():
                    if isinstance(_rv, list) and _rv:
                        md.append(f"- **{_rk}**: {', '.join(str(v)[:50] for v in _rv[:5])}")
                    elif _rv:
                        md.append(f"- **{_rk}**: {str(_rv)[:100]}")
            md.append("")

        # 14.3 密钥/敏感字符串
        if isinstance(_hook_crypto, dict):
            md.extend(["### 14.3 密钥与加密函数", ""])
            _crypto_funcs = _hook_crypto.get("crypto_functions", _hook_crypto.get("findings", []))
            if isinstance(_crypto_funcs, list):
                for cf in _crypto_funcs[:10]:
                    if isinstance(cf, dict):
                        md.append(
                            f"- **{cf.get('algorithm', cf.get('title', 'N/A'))}**: "
                            f"key=`{str(cf.get('key', cf.get('value', '')))[:40]}` "
                            f"| {cf.get('context', cf.get('description', ''))[:80]}"
                        )
            md.append("")

        # 14.4 脱壳过程详情 (FP-002 stnel spawn结果) — FP-010增强
        _stnel_result = ArtifactRegistry.find("stnel_spawn_result")
        if isinstance(_stnel_result, dict):
            md.extend(["### 14.4 脱壳过程详情 (stnel spawn)", ""])
            md.append(f"- **方法**: {_stnel_result.get('method', 'N/A')}")
            md.append(f"- **壳类型**: {_stnel_result.get('packer_type', 'unknown')}")
            md.append(f"- **ClassLoader数**: {_stnel_result.get('classloader_count', 0)}")
            _dumped = _stnel_result.get("dumped_dex_files", [])
            md.append(f"- **Dump DEX数**: {len(_dumped)}")
            if _dumped:
                md.extend(["", "| # | 文件 | 大小 | 来源 |", "|---|------|------|------|"])
                for i, dex in enumerate(_dumped[:10]):
                    md.append(
                        f"| {i + 1} | `{dex.get('file', 'N/A')}` "
                        f"| {dex.get('size_bytes', 0):,}B "
                        f"| {dex.get('source', 'N/A')} |"
                    )
            _scoring = _stnel_result.get("dex_scoring", _stnel_result.get("primary_dex", {}))
            if _scoring:
                md.append("")
                if isinstance(_scoring, list) and _scoring:
                    _primary = _scoring[0]
                    md.append(
                        f"- **主DEX**: `{_primary.get('file', 'N/A')}` "
                        f"(评分: {_primary.get('total_score', 0):.3f})"
                    )
                elif isinstance(_scoring, dict):
                    md.append(
                        f"- **主DEX**: `{_scoring.get('file', 'N/A')}` "
                        f"(评分: {_scoring.get('total_score', 0):.3f})"
                    )
            md.append("")

        # 14.5 Frida Hook脚本详情 (FP-008增强)
        _hooks_data = ArtifactRegistry.find("enhanced_frida_hooks")
        if isinstance(_hooks_data, dict) and _hooks_data.get("success"):
            md.extend(["### 14.5 Frida Hook覆盖 (FP-008)", ""])
            md.append(
                f"- **Hook类别数**: {_hooks_data.get('category_count', 0)}/{_hooks_data.get('total_templates', 11)}"
            )
            md.append(f"- **启用类别**: {', '.join(_hooks_data.get('categories', []))}")
            md.append(f"- **脚本长度**: {_hooks_data.get('script_length', 0):,} 字符")
            md.append("")

    # ════════════════════════════════════════════════════════
    # Chapter 15: 反分析对抗 (Anti-Analysis Countermeasures)
    # ════════════════════════════════════════════════════════
    _anti_analysis = ArtifactRegistry.find("fingerprint_anti_analysis")
    _bypass_data = ArtifactRegistry.find("generate_anti_detection_bypass")
    if any([_anti_analysis, _bypass_data]):
        md.extend(
            ["---", "", f"## {_CH13_NUMS[15]}、反分析对抗 (Anti-Analysis Countermeasures)", ""]
        )

        # 15.1 检测到的保护层
        if isinstance(_anti_analysis, dict):
            _techs = _anti_analysis.get("techniques", _anti_analysis.get("findings", []))
            if isinstance(_techs, list) and _techs:
                md.extend(["### 15.1 检测到的保护层", ""])
                md.extend(["| 技术 | 绕过方法 | 结果 |", "|------|---------|------|"])
                for t in _techs[:15]:
                    if isinstance(t, dict):
                        md.append(
                            f"| {t.get('technique', t.get('title', 'N/A'))} "
                            f"| {t.get('bypass', t.get('bypass_method', 'N/A'))[:50]} "
                            f"| {t.get('result', t.get('status', 'N/A'))} |"
                        )
                md.append("")

        # 15.2 生成的Bypass脚本
        if isinstance(_bypass_data, dict):
            _scripts = _bypass_data.get("scripts", _bypass_data.get("bypass_scripts", []))
            if isinstance(_scripts, list) and _scripts:
                md.extend(["### 15.2 生成的Bypass脚本", ""])
                for s in _scripts[:5]:
                    if isinstance(s, dict):
                        md.append(
                            f"- **{s.get('name', 'unnamed')}** ({s.get('target', 'generic')})"
                        )
                md.append("")

    # ════════════════════════════════════════════════════════
