"""章节组渲染器 Ch1-5 — 从 tools_report_gen.py 拆分（T1，Cycle 1）。"""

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


def _render_ch1_5(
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
    """渲染 Ch1-5（原地扩展 md 列表）。"""
    # 纯派生值重算（行为等价——与原函数 header 段相同逻辑）
    crit = severity_counts.get("critical", 0)
    high = severity_counts.get("high", 0)
    med = severity_counts.get("medium", 0)
    low = severity_counts.get("low", 0) + severity_counts.get("info", 0)
    # Chapter 1: 执行摘要 (Executive Summary)
    # ════════════════════════════════════════════════════════
    md.extend([f"## {_CH13_NUMS[1]}、执行摘要 (Executive Summary)", ""])

    # 1.1 恶意软件/通用 风险叙述
    if is_malware_report:
        _packer_name = "unknown"
        if malware_payload_data:
            _packer_name = malware_payload_data.get("packer_info", {}).get("name", "unknown")
        elif malware_packer_data:
            _packer_name = malware_packer_data.get("packer_name", "unknown")
        _unpack_success = malware_payload_data and malware_payload_data.get("success")
        _dex_count = (
            len(malware_payload_data.get("decrypted_dex_paths", [])) if malware_payload_data else 0
        )
        _caps_preview = 0
        if malware_behavior_data:
            _beh_dict = malware_behavior_data.get("behaviors_detected", {})
            if isinstance(_beh_dict, dict):
                _caps_preview = sum(
                    1 for v in _beh_dict.values() if isinstance(v, dict) and v.get("detected")
                )
        _has_dynamic = bool(
            ArtifactRegistry.find("run_full_dynamic_analysis")
            or ArtifactRegistry.find("execute_frida_dynamic")
        )
        _analysis_methods = "静态分析" if not _has_dynamic else "静态与动态双重分析"
        # M4 Fix: 证据链分类 — RAT需要Kill Chain/C2/Exfil证据,不得默认
        _malware_type = "恶意二进制"
        if malware_behavior_data:
            _fam = malware_behavior_data.get("threat_family", {})
            if isinstance(_fam, dict) and _fam.get("family"):
                _malware_type = f"具备{_fam['family']}功能的恶意二进制"
            else:
                # 证据链检查: RAT需≥2项证据
                _rat_evidence = 0
                _beh = malware_behavior_data.get("behaviors_detected", {})
                if isinstance(_beh, dict):
                    if any(isinstance(v, dict) and v.get("detected") for v in _beh.values()):
                        _rat_evidence += 1
                if malware_behavior_data.get("c2_endpoints"):
                    _rat_evidence += 1
                if malware_behavior_data.get("has_exfiltration"):
                    _rat_evidence += 1
                # Kill Chain覆盖
                _kc_data = ArtifactRegistry.find("analyze_kill_chain")
                if isinstance(_kc_data, dict) and _kc_data.get("coverage", 0) > 0.2:
                    _rat_evidence += 1
                if _rat_evidence >= 2:
                    _malware_type = "具备Remote Access Trojan (RAT)功能的恶意二进制"
                elif _rat_evidence == 1:
                    _malware_type = "具备可疑远控特征的恶意二进制 (证据链不完整)"
                else:
                    _malware_type = "可疑恶意二进制 (类型待定)"
        malware_narrative = f"本样本经{_analysis_methods}确认为{_malware_type}。"
        if _packer_name and _packer_name != "unknown":
            malware_narrative += f"样本采用 `{_packer_name}` 加壳混淆保护核心payload，"
        else:
            malware_narrative += "样本未检测到已知加壳保护，"
        if _unpack_success:
            malware_narrative += (
                f"经智能静态脱壳成功提取 {_dex_count} 个核心载荷DEX，"
                f"脱壳后payload经源码级深度分析确认含 {_caps_preview} 项恶意能力模块。"
            )
        else:
            malware_narrative += "静态脱壳未完全成功，部分行为分析结果可能不完整。"
        md.append(malware_narrative)
        md.append("")
        # M4 Fix (续): 威胁叙述也应基于证据,不硬编码RAT
        _threat_narrative = (
            f"该样本的综合威胁等级评定为 **{risk['rating']}** (评分: {risk['score']}/100)。"
        )
        if "RAT" in _malware_type:
            _threat_narrative += (
                "对受感染设备而言，攻击者通过RAT植入获得的远程控制权限"
                "使受害者面临凭证泄露、敏感数据持续外泄及设备行为监控三重核心威胁。"
            )
        else:
            _threat_narrative += (
                "该样本的恶意类型尚未明确定性(缺乏C2/Kill Chain/数据外发等关键证据链)。"
                "在完成深度逆向分析之前，受影响端点应视为可能沦陷处理。"
            )
        if _caps_preview >= 5:
            _threat_narrative += (
                f"该样本已激活 {_caps_preview} 项攻击能力模块，攻击能力密度表明"
                f"这并非机会性攻击工具而是具备明确意图的定向入侵载荷。"
            )
        _threat_narrative += (
            " 在受控环境完成全量取证与IOC提取之前，"
            "任何受影响端点均应视为完全沦陷(Full Compromise)处理。"
        )
        md.append(_threat_narrative)
    else:
        md.append(risk_narrative)
    md.append("")

    # 1.2 核心数据概览
    md.append(
        f"共发现 **{len(findings)}** 个安全问题，"
        f"涉及 **{len(tool_groups)}** 个分析维度、"
        f"**{len([c for c in MASVS_CATEGORIES if masvs_counts.get(c, 0) > 0])}/{len(MASVS_CATEGORIES)}** 个MASVS类别。"
    )

    # 1.3 Mermaid: 严重度分布饼图
    if severity_counts:
        md.extend(["", _mermaid_severity_pie(severity_counts), ""])
        md.append("| 严重度 | 数量 | 占比 |")
        md.append("|--------|------|------|")
        total = len(findings) or 1
        for sev in ["critical", "high", "medium", "low", "info"]:
            if sev in severity_counts:
                pct = severity_counts[sev] / total * 100
                md.append(f"| {sev.upper()} | {severity_counts[sev]} | {pct:.0f}% |")

    # 1.4 Mermaid: MASVS覆盖分布
    _xychart = _mermaid_masvs_xychart(masvs_counts, MASVS_CATEGORIES)
    if _xychart:
        md.extend(["", _xychart])

    # 1.5 置信度分布
    _conf_dist = {}
    for f in findings:
        cl = f.get("confidence_label", "Unknown")
        _conf_dist[cl] = _conf_dist.get(cl, 0) + 1
    if _conf_dist:
        md.extend(["", "### 发现置信度分布", ""])
        md.append("| 置信度 | 数量 | 占比 |")
        md.append("|--------|------|------|")
        _total_f = len(findings) or 1
        for _cl in ["Verified", "High", "Medium", "Low", "Unverified"]:
            if _cl in _conf_dist:
                _cpct = _conf_dist[_cl] / _total_f * 100
                md.append(f"| {_cl} | {_conf_dist[_cl]} | {_cpct:.0f}% |")

    # 1.6 分析质量指标
    if _fused_data and isinstance(_fused_data, dict):
        _avg_bayes = _fused_data.get("avg_bayesian_confidence", 0)
        _masvs_score = _fused_data.get("masvs_compliance_score", 0)
        _masvs_status = _fused_data.get("masvs_compliance_status", "N/A")
        _ev_dist = _fused_data.get("evidence_distribution", {})
        _filtered_fp = _fused_data.get("filtered_fp", 0)
        _filtered_low = _fused_data.get("filtered_low_conf", 0)
        _total_input = _fused_data.get("total_input", 0)
        _fn_gaps = _fused_data.get("fn_remediation_needed", 0)
        md.extend(["", "### 分析质量指标", ""])
        md.append("| 指标 | 值 | 说明 |")
        md.append("|------|-----|------|")
        md.append(f"| 贝叶斯平均置信度 | {_avg_bayes:.3f} | 越高表示检测结果越可靠 |")
        md.append(
            f"| MASVS合规评分 | {_masvs_score:.0%} ({_masvs_status}) | {_fused_data.get('masvs_categories_passed', 0)}/{_fused_data.get('masvs_categories_total', 8)}类别通过 |"
        )
        if _ev_dist:
            md.append(
                f"| 证据级别分布 | Confirmed:{_ev_dist.get('confirmed', 0)} / Evidence:{_ev_dist.get('evidence', 0)} / Suspicion:{_ev_dist.get('suspicion', 0)} | 已验证/有证据/仅怀疑 |"
            )
        if _total_input > 0:
            md.append(
                f"| 误报过滤 | {_filtered_fp}条 (FP阈值) + {_filtered_low}条 (低置信度) | 原始{_total_input}条 → 有效{len(findings)}条 |"
            )
        if _fn_gaps > 0:
            md.append(f"| MASVS覆盖缺口 | {_fn_gaps}个类别 | 建议补充分析覆盖 |")

    # ════════════════════════════════════════════════════════
    # Chapter 2: 评估范围、方法与局限性
    # ════════════════════════════════════════════════════════
    md.extend(
        [
            "",
            "---",
            "",
            f"## {_CH13_NUMS[2]}、评估范围、方法与局限性 (Assessment Scope & Methodology)",
            "",
        ]
    )

    md.append("### 2.1 测试目标")
    md.append("")
    md.append(f"- **目标文件**: `{target_name}`")
    md.append(f"- **分析类型**: {analysis_type}")
    md.append(f"- **分析维度**: {len(tool_groups)} 个工具覆盖")
    md.append("")

    md.append("### 2.2 使用工具与方法论")
    md.append("")
    md.append("| 工具/引擎 | 发现数 | 覆盖范围 |")
    md.append("|-----------|--------|----------|")
    for t_name, t_findings in sorted(tool_groups.items(), key=lambda x: -len(x[1])):
        _cats = {(f.get("masvs_category") or "") for f in t_findings[:5]} - {""}
        md.append(f"| `{t_name}` | {len(t_findings)} | {', '.join(sorted(_cats)) or 'General'} |")
    md.append("")
    md.append("**方法论参考**: OWASP MASVS 2.1 / MASTG v2 / PTES / MITRE ATT&CK for Mobile")
    md.append("")

    md.append("### 2.3 局限性声明 (Limitations & Caveats)")
    md.append("")
    md.append("> 以下局限性可能影响本报告的完整性,读者应在评估结论时予以考量。")
    md.append("")
    _has_dynamic = bool(
        ArtifactRegistry.find("run_full_dynamic_analysis")
        or ArtifactRegistry.find("execute_frida_dynamic")
    )
    _has_server = server_analysis_data is not None
    _limitations = []
    if not _has_dynamic:
        _limitations.append(
            "动态分析未完整执行 — 运行时行为(如延迟触发payload、C2通信)可能未被捕获"
        )
    if not _has_server:
        _limitations.append("服务端API安全评估未在测试范围内 — 仅覆盖客户端安全")
    _limitations.append("时间约束 — 分析深度受限于单次自动化扫描周期")
    _limitations.append("样本环境 — 测试在模拟器/受控设备上执行,可能与真实设备行为存在差异")
    if is_malware_report:
        _limitations.append("C2 Stage-3 payload — 远程下发的后续载荷在分析时间窗口内未成功获取")
    for lim in _limitations:
        md.append(f"- {lim}")
    md.append("")

    # ════════════════════════════════════════════════════════
    # Chapter 3: 攻击面分析 (Attack Surface Analysis)
    # ════════════════════════════════════════════════════════
    md.extend(["---", "", f"## {_CH13_NUMS[3]}、攻击面分析 (Attack Surface Analysis)", ""])

    _manifest_data = ArtifactRegistry.find("analyze_manifest") or {}
    _ipc_data = ArtifactRegistry.find("analyze_ipc_attack_surface") or {}
    _profile_data = ArtifactRegistry.find("generate_apk_profile") or {}

    if isinstance(_manifest_data, dict) or isinstance(_profile_data, dict):
        md.append("### 3.1 应用基本信息")
        md.append("")
        _pkg = (
            _manifest_data.get("package_name", _profile_data.get("package_name", "N/A"))
            if isinstance(_manifest_data, dict)
            else "N/A"
        )
        _min_sdk = (
            _manifest_data.get("min_sdk", _profile_data.get("min_sdk", "N/A"))
            if isinstance(_manifest_data, dict)
            else "N/A"
        )
        _target_sdk = (
            _manifest_data.get("target_sdk", _profile_data.get("target_sdk", "N/A"))
            if isinstance(_manifest_data, dict)
            else "N/A"
        )
        md.append(f"- **包名**: `{_pkg}`")
        md.append(f"- **最低SDK**: {_min_sdk} | **目标SDK**: {_target_sdk}")
        _activities = (
            _manifest_data.get("activities_count", _manifest_data.get("total_activities", "N/A"))
            if isinstance(_manifest_data, dict)
            else "N/A"
        )
        _services = (
            _manifest_data.get("services_count", "N/A")
            if isinstance(_manifest_data, dict)
            else "N/A"
        )
        _receivers = (
            _manifest_data.get("receivers_count", "N/A")
            if isinstance(_manifest_data, dict)
            else "N/A"
        )
        _providers = (
            _manifest_data.get("providers_count", "N/A")
            if isinstance(_manifest_data, dict)
            else "N/A"
        )
        md.append(
            f"- **组件**: Activities={_activities}, Services={_services}, Receivers={_receivers}, Providers={_providers}"
        )
        md.append("")

    # 3.2 Mermaid: 攻击面Mindmap
    _mindmap = _mermaid_attack_surface_mindmap(
        _manifest_data if isinstance(_manifest_data, dict) else {},
        _ipc_data if isinstance(_ipc_data, dict) else {},
    )
    if _mindmap:
        md.extend(["### 3.2 攻击面入口点", "", _mindmap, ""])

    md.append("### 3.3 暴露组件分析")
    md.append("")
    # 从findings提取exported component相关发现
    _exported_findings = [
        f
        for f in findings
        if any(
            kw in ((f.get("title") or "") + (f.get("vulnerability_type") or "")).lower()
            for kw in ("exported", "intent", "deep link", "uri scheme", "ipc")
        )
    ]
    if _exported_findings:
        md.append(f"检测到 **{len(_exported_findings)}** 个暴露组件/IPC相关安全问题:")
        md.append("")
        for ef in _exported_findings[:10]:
            _sev = (ef.get("severity") or "info").upper()
            _title = ef.get("title") or ef.get("vulnerability_type") or "未命名"
            md.append(f"- **[{_sev}]** {_title}")
        md.append("")
    else:
        md.append("未检测到显著的暴露组件安全问题。")
        md.append("")

    # ════════════════════════════════════════════════════════
    # Chapter 4: 威胁画像与建模 (Threat Profiling)
    # ════════════════════════════════════════════════════════
    md.extend(["---", "", f"## {_CH13_NUMS[4]}、威胁画像与建模 (Threat Profiling & Modeling)", ""])

    md.append("### 4.1 STRIDE 威胁建模")
    md.append("")
    _stride = _mermaid_stride_flowchart(findings)
    if _stride:
        md.append(_stride)
        md.append("")
    else:
        md.append("> STRIDE分类未能从当前发现中自动推导，建议人工审查。")
        md.append("")

    md.append("### 4.2 潜在攻击者画像")
    md.append("")
    if is_malware_report:
        # M2 Fix: 攻击者画像数据驱动 — 关联列基于实际检测数据
        _packer_d = malware_packer_data or {}
        _is_packed = _packer_d.get("is_packed", False) if isinstance(_packer_d, dict) else False
        _packer_name = (
            _packer_d.get("packer_name", _packer_d.get("packer_type", ""))
            if isinstance(_packer_d, dict)
            else ""
        )
        _has_c2 = bool(
            malware_behavior_data
            and isinstance(malware_behavior_data, dict)
            and malware_behavior_data.get("c2_endpoints")
        )
        _ttp_parts = []
        if _is_packed:
            _ttp_parts.append(f"加壳保护({_packer_name or '未识别'})")
        if malware_payload_data:
            _ttp_parts.append("多阶段payload")
        if not _ttp_parts:
            _ttp_parts.append("混淆/反分析")
        _ttp_crime = " + ".join(_ttp_parts)
        md.extend(
            [
                "| 攻击者类型 | 动机 | 能力等级 | 与本样本的关联 |",
                "|-----------|------|---------|---------------|",
                f"| 有组织犯罪集团 | 经济利益(凭证窃取/勒索) | 高 | {_ttp_crime} |",
            ]
        )
        if _has_c2:
            md.append("| 国家级APT | 情报收集/监控 | 极高 | C2通信+隐蔽通道 |")
        md.append("| 本地恶意应用 | 权限滥用 | 中 | 暴露组件可被利用 |")
    else:
        md.extend(
            [
                "| 攻击者类型 | 动机 | 能力等级 |",
                "|-----------|------|---------|",
                "| 中间人攻击者 | 数据窃取 | 中 |",
                "| 逆向工程师 | 知识产权窃取 | 中 |",
                "| 自动化扫描器 | 机会性攻击 | 低 |",
            ]
        )
    md.append("")

    # ════════════════════════════════════════════════════════
    # Chapter 5: 恶意行为深度剖析 (Malware Behavior Deep-Dive)
    # ════════════════════════════════════════════════════════
    md.extend(["---", "", f"## {_CH13_NUMS[5]}、恶意行为深度剖析 (Malware Behavior Deep-Dive)", ""])

    if not is_malware_report:
        md.append(
            "> **评估说明**: 目标在标准应用安全测试下未检测到明确恶意行为模式。本章按PTES要求保留空章节声明。"
        )
        md.append("")
    else:
        # 5.1 加壳与脱壳分析
        md.append("### 5.1 加壳检测与脱壳 (Packing/Unpacking)")
        md.append("")
        if malware_payload_data:
            pinfo = malware_payload_data.get("packer_info", {})
            md.append(f"**加壳类型**: {pinfo.get('name', pinfo.get('id', 'unknown'))}")
            md.append(f"**置信度**: {pinfo.get('confidence', 'N/A')}")
            md.append(f"**脱壳方式**: {malware_payload_data.get('method', 'D_intelligent_static')}")
            md.append("")
            dex_paths = malware_payload_data.get("decrypted_dex_paths", [])
            if dex_paths:
                md.append(f"**解密DEX数量**: {len(dex_paths)}")
                md.append("")
                md.append("| # | DEX文件 | 大小 |")
                md.append("|---|---------|------|")
                for idx, dp in enumerate(dex_paths[:10], 1):
                    dname = os.path.basename(dp) if isinstance(dp, str) else str(dp)
                    try:
                        dsize = (
                            os.path.getsize(dp) if isinstance(dp, str) and os.path.exists(dp) else 0
                        )
                        md.append(f"| {idx} | `{dname}` | {dsize:,} bytes |")
                    except Exception:
                        md.append(f"| {idx} | `{dname}` | N/A |")
                md.append("")
            alg = pinfo.get("id", "")
            if alg == "BYTE_ROTATE_5":
                md.append("**解密算法**: 字节位旋转 `(byte)((read << 5) | (read >> 3))`")
                md.append("  - 逆向: `(byte)((b >> 5) | (b << 3)) & 0xFF`")
            elif "XOR" in alg:
                md.append(f"**解密算法**: {alg}")
            md.append("")

            # Multi-Stage Payload Architecture
            _native_data = ArtifactRegistry.find("analyze_native_libs")
            _native_libs_info = []
            if isinstance(_native_data, dict):
                for nlib in _native_data.get("libraries", _native_data.get("native_libs", [])):
                    if isinstance(nlib, dict):
                        _native_libs_info.append(
                            {
                                "name": nlib.get("name", nlib.get("library", "")),
                                "jni_count": nlib.get("jni_count", nlib.get("jni_functions", 0)),
                            }
                        )
            if _native_libs_info or dex_paths:
                md.append("### Multi-Stage Payload Architecture")
                md.append("")
                md.append(
                    "> **分析完整性声明**: DEX层静态分析仅覆盖Stage-2 Loader。"
                    " 完整RAT能力评估取决于Native层逆向及C2 Stage-3 payload捕获。"
                )
                md.append("")
                md.append("| Stage | 组件 | 分析状态 |")
                md.append("|-------|------|----------|")
                md.append(f"| Stage-1 | APK壳层(`{_packer_name}`) | 已脱壳 |")
                md.append(f"| Stage-2 | DEX Loader ({len(dex_paths)} DEX) | 静态分析完成 |")
                for _nlib in _native_libs_info[:5]:
                    md.append(
                        f"| Stage-3 | `{_nlib['name']}` ({_nlib['jni_count']} JNI) | JNI入口已识别 |"
                    )
                md.append("| Stage-3B | C2远程Payload | 未获取(需沙箱) |")
                md.append("")
        elif malware_packer_data:
            _is_packed = malware_packer_data.get("is_packed", False)
            _pk_name = malware_packer_data.get(
                "packer_name", malware_packer_data.get("packer_type", "unknown")
            )
            if _is_packed:
                md.append(f"**加壳状态**: 已加壳 ({_pk_name})")
                md.append("**自动脱壳**: 失败/未执行")
            else:
                md.append("**加壳状态**: 未检测到加壳")
            md.append("")

        # 5.2 逃避技术 (Evasion Techniques)
        md.append("### 5.2 逃避与反分析技术 (Evasion Techniques)")
        md.append("")
        _anti_data = ArtifactRegistry.find("fingerprint_anti_analysis")
        _evasion_data = ArtifactRegistry.find("detect_evasion_techniques")
        if isinstance(_anti_data, dict):
            _techs = _anti_data.get("techniques", _anti_data.get("detections", []))
            if isinstance(_techs, list) and _techs:
                md.append("| 反分析技术 | 类别 | 绕过状态 |")
                md.append("|-----------|------|---------|")
                for _t in _techs[:15]:
                    if isinstance(_t, dict):
                        md.append(
                            f"| {_t.get('name', 'N/A')} | {_t.get('category', 'N/A')} | {_t.get('bypass_status', '待验证')} |"
                        )
                md.append("")
        if isinstance(_evasion_data, dict):
            _total_ev = _evasion_data.get("total_techniques", 0)
            if _total_ev > 0:
                md.append(f"**检测到 {_total_ev} 项逃避技术**")
                md.append("")
        # M5 Fix: Frida绕过声明 — 区分"注入成功"与"获取数据"
        _frida_crypto = ArtifactRegistry.find("hook_crypto_runtime")
        _frida_dynamic = ArtifactRegistry.find("execute_frida_dynamic")
        _frida_injected = bool(_frida_crypto or _frida_dynamic)
        _frida_has_data = False
        if isinstance(_frida_crypto, dict):
            _frida_has_data = bool(
                _frida_crypto.get("captured_bytes", 0) > 0
                or _frida_crypto.get("output_size", 0) > 0
                or _frida_crypto.get("hooks_triggered", 0) > 0
                or _frida_crypto.get("results")
            )
        if not _frida_has_data and isinstance(_frida_dynamic, dict):
            _frida_has_data = bool(
                _frida_dynamic.get("captured_bytes", 0) > 0
                or _frida_dynamic.get("events_captured", 0) > 0
                or _frida_dynamic.get("results")
            )
        if _frida_injected and _frida_has_data:
            md.append(
                "> **关键发现**: Frida成功注入并获取了运行时数据 — 反调试/反Hook机制已被绕过。"
            )
        elif _frida_injected:
            md.append(
                "> **分析状态**: Frida注入操作已执行，但未截获有效运行时数据(产出: 0 bytes)。反调试机制可能仍在生效，或目标代码路径未被触发。"
            )
        md.append("")

        # 5.3 执行与载荷 (Execution & Payload)
        if malware_decompile_data:
            md.append("### 5.3 执行与载荷投递 (Execution & Payload)")
            md.append("")
            java_dirs = malware_decompile_data.get("java_dirs", [])
            total_files = malware_decompile_data.get("total_java_files", 0)
            total_chars = malware_decompile_data.get("total_source_chars", 0)
            md.append(f"**Java源码目录**: {len(java_dirs)}")
            md.append(f"**Java文件数**: {total_files}")
            md.append(f"**源码总量**: {total_chars:,} chars")
            md.append("")

        # 5.4 持久化与提权 (Persistence & Privilege Escalation)
        _persist_findings = [
            f
            for f in findings
            if any(
                kw in ((f.get("title") or "") + str(f.get("description") or "")).lower()
                for kw in (
                    "persist",
                    "backup",
                    "boot",
                    "jobscheduler",
                    "accessibility",
                    "device admin",
                    "allowbackup",
                )
            )
        ]
        if _persist_findings:
            md.append("### 5.4 持久化与提权 (Persistence & Privilege Escalation)")
            md.append("")
            for pf in _persist_findings[:10]:
                _sev = (pf.get("severity") or "info").upper()
                _title = pf.get("title") or pf.get("vulnerability_type") or "未命名"
                md.append(f"- **[{_sev}]** {_title}")
            md.append("")

        # 5.5 数据外发与C2 (Exfiltration & C2)
        _crypto_hook = ArtifactRegistry.find("hook_crypto_runtime")
        _c2_data = ArtifactRegistry.find("detect_c2_communication")
        _net_data = ArtifactRegistry.find("intercept_network_traffic")
        if any([_crypto_hook, _c2_data, _net_data]):
            md.append("### 5.5 数据外发与C2通信 (Exfiltration & C2)")
            md.append("")
            if isinstance(_crypto_hook, dict):
                _hook_size = _crypto_hook.get("script_size", _crypto_hook.get("size", 0))
                md.append(f"**Crypto Hook产出**: {_hook_size:,} bytes")
                _algos = _crypto_hook.get("algorithms", _crypto_hook.get("detected_algorithms", []))
                if _algos:
                    md.append(f"**检测到加密算法**: {', '.join(str(a) for a in _algos[:10])}")
            if isinstance(_c2_data, dict):
                _c2_eps = _c2_data.get("c2_indicators", _c2_data.get("endpoints", []))
                if _c2_eps:
                    md.append(f"**C2指标**: {len(_c2_eps)} 个端点")
            md.append("")

        # 5.6 ATT&CK 矩阵映射
        _MALWARE_CAPABILITY_MAP = {
            "c2_communication": ("T1437", "Application Layer Protocol"),
            "data_exfiltration": ("T1639", "Exfiltration Over Alternative Protocol"),
            "audio_recording": ("T1429", "Audio Capture"),
            "screen_capture": ("T1513", "Screen Capture"),
            "keylogging": ("T1417", "Input Capture"),
            "sms_interception": ("T1412", "Capture SMS Messages"),
            "contact_theft": ("T1636.003", "Contact List"),
            "location_tracking": ("T1430", "Location Tracking"),
            "camera_access": ("T1512", "Video Capture"),
            "file_theft": ("T1533", "Data from Local System"),
            "persistence": ("T1398", "Boot or Logon Initialization Scripts"),
            "icon_hiding": ("T1628.001", "Hide Artifacts: Suppress Application Icon"),
            "device_admin": ("T1401", "Device Administrator Permissions"),
            "accessibility_abuse": ("T1453", "Abuse Accessibility Features"),
        }
        detected_caps = []
        if malware_behavior_data:
            behaviors = malware_behavior_data.get("behaviors_detected", {})
            if isinstance(behaviors, dict):
                for beh_name, beh_val in behaviors.items():
                    if isinstance(beh_val, dict) and beh_val.get("detected"):
                        cap = _MALWARE_CAPABILITY_MAP.get(beh_name)
                        if cap:
                            detected_caps.append((beh_name, cap[0], cap[1]))
                        else:
                            detected_caps.append((beh_name, "N/A", beh_name))
        if malware_payload_data:
            detected_caps.insert(
                0, ("payload_decryption", "T1406", "Obfuscated Files or Information")
            )

        # 从多数据源补充ATT&CK (same logic as before, condensed)
        _seen_caps = {c[0] for c in detected_caps}
        _FINDING_ATT_MAP = {
            "no_dex_integrity": ("dex_tampering", "T1406", "Obfuscated Files or Information"),
            "dynamic_code_loading": ("dynamic_loading", "T1407", "Download New Code at Runtime"),
            "HTTP_CLEARTEXT": ("cleartext_comm", "T1437", "Application Layer Protocol"),
            "debugger_detection": ("anti_debug_finding", "T1622", "Debugger Evasion"),
            "implicit_backup": ("implicit_backup_enabled", "T1409", "Stored Application Data"),
            "permission": ("permission_abuse", "T1404", "Exploitation for Privilege Escalation"),
        }
        for ff in findings:
            _ftitle = (ff.get("title") or ff.get("vulnerability_type") or "").lower()
            for _kw, (_cap_name, _att_id, _att_desc) in _FINDING_ATT_MAP.items():
                if _kw.lower() in _ftitle and _cap_name not in _seen_caps:
                    detected_caps.append((_cap_name, _att_id, _att_desc))
                    _seen_caps.add(_cap_name)

        # anti-analysis补充
        if isinstance(_anti_data, dict):
            for _key in ("debugger_detection", "anti_debug", "emulator_detection"):
                if _anti_data.get(_key) and _key not in _seen_caps:
                    _tid = "T1622" if "debug" in _key else "T1628"
                    _tname = "Debugger Evasion" if "debug" in _key else "Hide Artifacts"
                    detected_caps.append((_key, _tid, _tname))
                    _seen_caps.add(_key)

        # DEX deep分析补充
        _dex_deep = ArtifactRegistry.find("analyze_dex_deep")
        if isinstance(_dex_deep, dict):
            _dex_calls = _dex_deep.get("dangerous_calls", _dex_deep.get("suspicious_calls", []))
            if isinstance(_dex_calls, list):
                for _dc in _dex_calls:
                    _dcname = str(_dc.get("method", _dc) if isinstance(_dc, dict) else _dc).lower()
                    if "dexclassloader" in _dcname and "dynamic_code_loading" not in _seen_caps:
                        detected_caps.append(
                            ("dynamic_code_loading", "T1407", "Download New Code at Runtime")
                        )
                        _seen_caps.add("dynamic_code_loading")
                    if "cipher" in _dcname and "encryption_usage" not in _seen_caps:
                        detected_caps.append(("encryption_usage", "T1521", "Encrypted Channel"))
                        _seen_caps.add("encryption_usage")

        # payload源码推断
        _payload_src_text = ""
        if malware_decompile_data:
            for _jdir in malware_decompile_data.get("java_dirs", []):
                if _jdir and os.path.isdir(_jdir):
                    for _root, _, _files in os.walk(_jdir):
                        for _f in _files:
                            if _f.endswith(".java"):
                                try:
                                    with open(os.path.join(_root, _f), errors="ignore") as _fh:
                                        _payload_src_text += _fh.read()
                                except Exception:
                                    pass
        if _payload_src_text:
            _SRC_INDICATORS = [
                ("DexClassLoader", "dynamic_code_loading", "T1407", "Download New Code at Runtime"),
                ("Cipher.getInstance", "encryption_usage", "T1521", "Encrypted Channel"),
                (
                    "getRuntime().exec",
                    "command_execution",
                    "T1623",
                    "Command and Scripting Interpreter",
                ),
                ("TelephonyManager", "device_info_theft", "T1426", "System Information Discovery"),
                ("LocationManager", "location_access", "T1430", "Location Tracking"),
                (
                    "HttpURLConnection",
                    "network_communication",
                    "T1437",
                    "Application Layer Protocol",
                ),
            ]
            for indicator, cap_name, att_id, att_desc in _SRC_INDICATORS:
                if cap_name not in _seen_caps and indicator.lower() in _payload_src_text.lower():
                    detected_caps.append((cap_name, att_id, att_desc))
                    _seen_caps.add(cap_name)

        _TACTIC_MAP = {
            "T1406": "Defense Evasion",
            "T1407": "Defense Evasion",
            "T1521": "Command and Control",
            "T1573": "Command and Control",
            "T1623": "Execution",
            "T1541": "Persistence",
            "T1418": "Discovery",
            "T1426": "Discovery",
            "T1429": "Collection",
            "T1512": "Collection",
            "T1430": "Collection",
            "T1533": "Collection",
            "T1437": "Command and Control",
            "T1639": "Exfiltration",
            "T1513": "Collection",
            "T1417": "Collection",
            "T1412": "Collection",
            "T1636.003": "Collection",
            "T1398": "Persistence",
            "T1628.001": "Defense Evasion",
            "T1401": "Privilege Escalation",
            "T1453": "Credential Access",
            "T1622": "Defense Evasion",
            "T1628": "Defense Evasion",
            "T1409": "Collection",
            "T1404": "Privilege Escalation",
            "T1552": "Credential Access",
        }
        if detected_caps:
            md.append("### 5.6 MITRE ATT&CK for Mobile 能力矩阵")
            md.append("")
            md.append("| 战术 | ATT&CK ID | 技术名称 | 检出能力 |")
            md.append("|------|-----------|----------|----------|")
            for cap_name, att_id, att_name in detected_caps:
                tactic = _TACTIC_MAP.get(att_id, "N/A")
                md.append(f"| {tactic} | {att_id} | {att_name} | {cap_name} |")
            md.append("")
            md.append(
                f"**ATT&CK覆盖**: {len(detected_caps)} 项技术, "
                f"{len(set(_TACTIC_MAP.get(c[1], '') for c in detected_caps) - {''})} 个战术阶段"
            )
            md.append("")

    # ════════════════════════════════════════════════════════
