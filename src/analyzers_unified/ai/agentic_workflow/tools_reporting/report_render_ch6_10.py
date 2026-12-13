"""章节组渲染器 Ch6-10 — 从 tools_report_gen.py 拆分（T1，Cycle 1）。"""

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


def _render_ch6_10(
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
    """渲染 Ch6-10（原地扩展 md 列表）。"""
    # 纯派生值重算（行为等价——与原函数 header 段相同逻辑）
    crit = severity_counts.get("critical", 0)
    high = severity_counts.get("high", 0)
    med = severity_counts.get("medium", 0)
    low = severity_counts.get("low", 0) + severity_counts.get("info", 0)
    # Chapter 6: 攻击链分析 (Attack Kill Chain)
    # ════════════════════════════════════════════════════════
    md.extend(["---", "", f"## {_CH13_NUMS[6]}、攻击链分析 (Attack Kill Chain Analysis)", ""])

    _KILL_CHAIN_MAP = {
        "Reconnaissance": ["app_discovery", "device_info_theft", "signature_verification"],
        "Weaponization": [
            "payload_decryption",
            "encryption_usage",
            "aes_encryption",
            "anti_debug",
            "anti_emulator",
            "root_detection",
            "hardcoded_secrets",
        ],
        "Delivery": ["dynamic_code_loading", "zip_traversal"],
        "Exploitation": [
            "accessibility_abuse",
            "command_execution",
            "runtime_exec",
            "reflection_api",
            "dangerous_api",
        ],
        "Installation": [
            "persistence",
            "lifecycle_monitoring",
            "icon_hiding",
            "device_admin",
            "implicit_backup_enabled",
        ],
        "Command & Control": ["c2_communication", "network_communication", "cleartext_comm"],
        "Actions on Objectives": [
            "data_exfiltration",
            "audio_capture",
            "screen_capture",
            "keylogging",
            "sms_interception",
            "contact_theft",
            "location_tracking",
            "camera_access",
            "file_theft",
            "sms_control",
            "content_access",
        ],
    }
    if is_malware_report and detected_caps:
        _detected_cap_names = {c[0] for c in detected_caps}
        _kc_hits = {}
        for phase, cap_names in _KILL_CHAIN_MAP.items():
            hits = [c for c in cap_names if c in _detected_cap_names]
            if hits:
                _kc_hits[phase] = hits

        # Mermaid Kill Chain
        md.append(_mermaid_kill_chain_flowchart(_kc_hits))
        md.append("")
        for phase in _KILL_CHAIN_MAP:
            hits = _kc_hits.get(phase, [])
            if hits:
                md.append(f"- **{phase}**: {', '.join(hits)} ({len(hits)} 项检出)")
            else:
                md.append(f"- **{phase}**: _未检出_ (检测空窗)")
        _coverage = len(_kc_hits) / len(_KILL_CHAIN_MAP) * 100
        md.append("")
        md.append(
            f"**Kill Chain覆盖率**: {_coverage:.0f}% ({len(_kc_hits)}/{len(_KILL_CHAIN_MAP)} 阶段)"
        )
        _gaps = [p for p in _KILL_CHAIN_MAP if p not in _kc_hits]
        if _gaps:
            md.append(f"**检测空窗**: {', '.join(_gaps)}")
        md.append("")
    elif attack_paths_data:
        paths = attack_paths_data.get("attack_paths", [])
        nodes_count = attack_paths_data.get("available_nodes_count", 0)
        md.append(f"**可用攻击节点**: {nodes_count}")
        md.append(f"**攻击路径数**: {len(paths)}")
        md.append("")
        if paths:
            md.append("| # | 路径 | 阶段 | 风险 |")
            md.append("|---|------|------|------|")
            for idx, path in enumerate(paths[:10], 1):
                p_name = path.get("name", path.get("id", f"Path-{idx}"))
                p_phase = path.get("phase", "unknown")
                p_risk = path.get("risk", path.get("severity", "medium"))
                md.append(f"| {idx} | {p_name} | {p_phase} | {p_risk} |")
            md.append("")
        recs = attack_paths_data.get("recommendations", [])
        if recs:
            md.append("**攻击路径修复建议**:")
            for rec in recs[:5]:
                md.append(f"- {rec}")
            md.append("")
    else:
        md.append("> 本次评估未生成完整攻击链分析。建议增加动态分析覆盖。")
        md.append("")

    # ════════════════════════════════════════════════════════
    # Chapter 7: 漏洞发现详述 (Findings Details)
    # ════════════════════════════════════════════════════════
    md.extend(["---", "", f"## {_CH13_NUMS[7]}、漏洞发现详述 (Findings Details)", ""])

    _seen_remediations = {}
    for sev_label, sev_key in [
        ("7.1 CRITICAL", "critical"),
        ("7.2 HIGH", "high"),
        ("7.3 MEDIUM", "medium"),
        ("7.4 LOW/INFO", None),
    ]:
        if sev_key:
            sev_findings = [f for f in findings if (f.get("severity") or "info").lower() == sev_key]
        else:
            sev_findings = [
                f for f in findings if (f.get("severity") or "info").lower() in ("low", "info")
            ]
        if not sev_findings:
            continue
        md.append(f"### {sev_label} ({len(sev_findings)} 个)")
        md.append("")
        for i, f in enumerate(sev_findings, 1):
            sev = (f.get("severity") or "info").upper()
            title = (
                (f.get("title") or "").strip()
                or (f.get("vulnerability_type") or "").strip()
                or (f.get("name") or "").strip()
                or (f.get("cwe_id") or "").strip()
                or "未命名"
            )
            _raw_desc = f.get("description", "无描述")
            if isinstance(_raw_desc, dict):
                desc = (
                    _raw_desc.get("detail")
                    or _raw_desc.get("message")
                    or _raw_desc.get("finding")
                    or json.dumps(_raw_desc, ensure_ascii=False, default=str)[:300]
                )
            elif isinstance(_raw_desc, (list, tuple)):
                desc = "; ".join(str(x)[:100] for x in _raw_desc[:5])
            elif isinstance(_raw_desc, str) and _raw_desc.strip().startswith("{"):
                try:
                    _parsed = json.loads(_raw_desc.replace("'", '"'))
                    desc = _parsed.get("finding") or _parsed.get("detail") or str(_raw_desc)[:300]
                except (json.JSONDecodeError, ValueError):
                    desc = str(_raw_desc)[:300]
            else:
                desc = str(_raw_desc).strip() if _raw_desc else "无描述"
            tool = f.get("tool") or f.get("source_tool") or f.get("source") or "unknown"
            _conf_label = f.get("confidence_label", "")
            _conf_tag = f" | 置信度: {_conf_label}" if _conf_label else ""
            _cwe = f.get("cwe_id", f.get("cwe", ""))
            _cwe_tag = f" | {_cwe}" if _cwe else ""
            _cvss = f.get("cvss_score", f.get("cvss_auto_score"))
            _cvss_tag = f" | CVSS: {_cvss}" if _cvss else ""
            md.append(f"**{i}. [{sev}] {title}**{_cwe_tag}{_cvss_tag}{_conf_tag}")
            md.append(f"- 发现来源: `{tool}`")
            md.append(f"- 描述: {desc}")
            if f.get("recommendation"):
                md.append(f"- 建议: {f['recommendation']}")
            if f.get("evidence"):
                ev = str(f["evidence"])[:300]
                md.append(f"- 证据: `{ev}`")
            remediation = f.get("remediation") or _generate_remediation(f)
            if remediation:
                _rem_norm = "\n".join(
                    l.strip() for l in remediation.strip().splitlines() if l.strip()
                )
                _rem_key = hash(_rem_norm)
                if _rem_key not in _seen_remediations:
                    _seen_remediations[_rem_key] = True
                    md.append("- 修复方案:")
                    md.append("```java")
                    md.append(remediation)
                    md.append("```")
                else:
                    md.append("- 修复方案: *(同上述相关发现的修复方案)*")
            md.append("")

    # ════════════════════════════════════════════════════════
    # Chapter 8: 运行时与Native层安全评估
    # ════════════════════════════════════════════════════════
    md.extend(
        ["---", "", f"## {_CH13_NUMS[8]}、运行时与Native层安全评估 (Runtime & Native Security)", ""]
    )

    # 委托给已有的 _render_deep_analysis_sections, 然后降级##→###
    global _DEEP_ANALYSIS_WORKSPACE
    _DEEP_ANALYSIS_WORKSPACE = workspace_id
    _deep_lines: List[str] = []
    try:
        _render_deep_analysis_sections(_deep_lines, 0)
        # 降级: ## → ### 和 ### → #### (避免与13章顶级标题冲突)
        for _dl in _deep_lines:
            if _dl.startswith("## "):
                md.append("### " + _dl[3:])
            elif _dl.startswith("### "):
                md.append("#### " + _dl[4:])
            else:
                md.append(_dl)
    except Exception as e:
        logger.warning("深度分析章节渲染失败: %s", e)
        md.append(f"\n> **注意**: 深度分析章节渲染时发生错误: {str(e)[:100]}\n")
    finally:
        _DEEP_ANALYSIS_WORKSPACE = None

    # PoC验证
    if poc_results:
        md.extend(["### PoC 验证结果", ""])
        md.append("| # | 漏洞 | 类型 | 验证状态 |")
        md.append("|---|------|------|----------|")
        for idx, poc in enumerate(poc_results[:15], 1):
            poc_title = poc.get("title", poc.get("vulnerability", f"PoC-{idx}"))
            poc_type = poc.get("poc_type", "unknown")
            poc_status = poc.get("verification_status", poc.get("status", "generated"))
            md.append(f"| {idx} | {poc_title} | {poc_type} | {poc_status} |")
        md.append("")

    # 服务端风险
    if server_analysis_data:
        md.extend(["### 服务端风险评估", ""])
        probe = server_analysis_data.get("probe", {})
        audit = server_analysis_data.get("audit", {})
        if probe:
            endpoints = probe.get("endpoints", [])
            tech = probe.get("tech_stack", {})
            md.append(f"**探测端点数**: {len(endpoints)}")
            if tech:
                md.append(f"**技术栈**: {', '.join(f'{k}={v}' for k, v in tech.items() if v)}")
            waf = probe.get("waf_detected")
            if waf:
                md.append(f"**WAF/CDN**: {waf}")
            md.append("")
        if audit:
            total_issues = audit.get("total_issues", 0)
            files_scanned = audit.get("files_scanned", 0)
            md.append(f"**审计文件数**: {files_scanned}")
            md.append(f"**发现问题数**: {total_issues}")
            issues = audit.get("issues", [])
            if issues:
                md.append("")
                md.append("| # | 严重度 | 问题 | CWE | 文件 |")
                md.append("|---|--------|------|-----|------|")
                for idx, iss in enumerate(issues[:10], 1):
                    i_sev = iss.get("severity", "MEDIUM")
                    i_title = iss.get("title", "未命名")
                    i_cwe = iss.get("cwe", "N/A")
                    i_file = os.path.basename(iss.get("file", ""))
                    md.append(f"| {idx} | {i_sev} | {i_title} | {i_cwe} | {i_file} |")
            md.append("")

    # 凭证测试
    if credential_results_data:
        md.extend(["### 凭证测试结果", ""])
        cred_count = credential_results_data.get("credential_count", 0)
        svc_type = credential_results_data.get("service_type", "generic")
        offline = credential_results_data.get("offline_mode", True)
        md.append(f"**服务类型**: {svc_type}")
        md.append(f"**测试凭证数**: {cred_count}")
        md.append(f"**模式**: {'离线(命令生成)' if offline else '在线(实际测试)'}")
        if not offline:
            vuln = credential_results_data.get("vulnerable_credentials", [])
            if vuln:
                md.append(f"**发现弱口令**: {len(vuln)} 个")
                md.append("")
                md.append("| # | 用户名 | 状态 |")
                md.append("|---|--------|------|")
                for idx, v in enumerate(vuln[:10], 1):
                    md.append(f"| {idx} | {v.get('username', '?')} | 登录成功 |")
        md.append("")

    # ════════════════════════════════════════════════════════
    # Chapter 9: 隐私影响评估 (Privacy Impact Assessment)
    # ════════════════════════════════════════════════════════
    md.extend(["---", "", f"## {_CH13_NUMS[9]}、隐私影响评估 (Privacy Impact Assessment)", ""])

    _privacy_findings = [
        f
        for f in findings
        if any(
            kw
            in (
                (f.get("title") or "")
                + str(f.get("description") or "")
                + (f.get("masvs_category") or "")
            ).lower()
            for kw in (
                "privacy",
                "pii",
                "gdpr",
                "pipl",
                "personal",
                "fingerprint",
                "tracking",
                "data_leakage",
                "masvs-privacy",
                "sensitive data",
            )
        )
    ]
    _leak_data = ArtifactRegistry.find("detect_data_leakage")
    _priv_data = ArtifactRegistry.find("detect_privacy_violations")

    if _privacy_findings or isinstance(_leak_data, dict) or isinstance(_priv_data, dict):
        md.append("### 9.1 隐私数据分类与采集")
        md.append("")
        if isinstance(_priv_data, dict):
            _violations = _priv_data.get("violations", _priv_data.get("findings", []))
            if isinstance(_violations, list) and _violations:
                md.append("| 数据类型 | 采集点 | 风险等级 |")
                md.append("|---------|--------|---------|")
                for v in _violations[:15]:
                    if isinstance(v, dict):
                        md.append(
                            f"| {v.get('data_type', 'N/A')} | {v.get('collection_point', v.get('source', 'N/A'))} | {v.get('risk', 'Medium')} |"
                        )
                md.append("")

        md.append("### 9.2 合规性分析")
        md.append("")
        md.append("| 法规 | 适用条款 | 合规状态 |")
        md.append("|------|---------|---------|")
        _has_priv_issues = len(_privacy_findings) > 0
        md.append(
            f"| GDPR | Art.5 数据最小化 / Art.6 处理合法性 | {'FAIL' if _has_priv_issues else 'PASS'} |"
        )
        md.append(
            f"| PIPL《个保法》 | 第6条 知情同意 / 第13条 处理规则 | {'FAIL' if _has_priv_issues else 'PASS'} |"
        )
        md.append(f"| CCPA | Sec.1798.100 消费者权利 | {'FAIL' if _has_priv_issues else 'PASS'} |")
        md.append("")

        if _privacy_findings:
            md.append("### 9.3 隐私相关发现")
            md.append("")
            for pf in _privacy_findings[:10]:
                _sev = (pf.get("severity") or "info").upper()
                _title = pf.get("title") or pf.get("vulnerability_type") or "隐私问题"
                md.append(f"- **[{_sev}]** {_title}")
            md.append("")
    else:
        md.append("> 未检测到显著隐私合规问题。建议结合实际数据采集行为人工核验。")
        md.append("")

    # ════════════════════════════════════════════════════════
    # Chapter 10: OWASP MASTG v2 覆盖矩阵
    # ════════════════════════════════════════════════════════
    md.extend(
        ["---", "", f"## {_CH13_NUMS[10]}、OWASP MASTG v2 覆盖矩阵 (Security Framework Matrix)", ""]
    )

    md.append("| 类别 | 名称 | 发现数 | 状态 |")
    md.append("|------|------|--------|------|")
    for cat_id, cat_info in MASVS_CATEGORIES.items():
        cnt = masvs_counts.get(cat_id, 0)
        status = "FAIL" if cnt > 0 else "PASS"
        md.append(f"| {cat_id} | {cat_info['name']} | {cnt} | {status} |")
    md.append("")

    # 合规影响映射
    failed_cats = [c for c in MASVS_CATEGORIES if masvs_counts.get(c, 0) > 0]
    if failed_cats:
        md.extend(["### 合规影响映射", ""])
        md.append("| MASVS | MASTG | GDPR | CCPA | 等保2.0 |")
        md.append("|-------|-------|------|------|---------|")
        for cat_id in failed_cats:
            mapping = COMPLIANCE_MAPPING.get(cat_id, {})
            mastg = ", ".join(mapping.get("MASTG", [])[:2]) or "-"
            gdpr = ", ".join(mapping.get("GDPR", [])[:1]) or "-"
            ccpa = ", ".join(mapping.get("CCPA", [])[:1]) or "-"
            dengbao = ", ".join(mapping.get("等保2.0", [])[:1]) or "-"
            md.append(f"| {cat_id} | {mastg} | {gdpr} | {ccpa} | {dengbao} |")
        md.append("")

    # 按MASVS类别展示详细checklist
    if failed_cats:
        md.extend(["### MASVS 类别详细检查", ""])
        for cat_id in failed_cats:
            cat_name = MASVS_CATEGORIES[cat_id]["name"]
            cat_findings = cat_groups.get(cat_id, [])
            if not cat_findings:
                continue
            crit_c = sum(1 for f in cat_findings if (f.get("severity") or "").lower() == "critical")
            high_c = sum(1 for f in cat_findings if (f.get("severity") or "").lower() == "high")
            md.append(f"#### {cat_id}: {cat_name}")
            md.append("")
            if crit_c:
                md.append(f"> **{crit_c}** 个严重 + **{high_c}** 个高危问题")
            elif high_c:
                md.append(f"> **{high_c}** 个高危问题")
            else:
                md.append(f"> {len(cat_findings)} 个问题")
            md.append("")
            for f in sorted(
                cat_findings,
                key=lambda x: SEVERITY_ORDER.get((x.get("severity") or "info").lower(), 4),
            )[:8]:
                _sev = (f.get("severity") or "info").upper()
                _title = f.get("title") or f.get("vulnerability_type") or "未命名"
                md.append(f"- `[{_sev}]` {_title}")
            md.append("")

    # ════════════════════════════════════════════════════════
