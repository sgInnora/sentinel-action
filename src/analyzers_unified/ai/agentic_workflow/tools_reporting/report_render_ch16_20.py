"""章节组渲染器 Ch16-20 — 从 tools_report_gen.py 拆分（T1，Cycle 1）。"""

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


def _render_ch16_20(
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
    """渲染 Ch16-20（原地扩展 md 列表）。"""
    # 纯派生值重算（行为等价——与原函数 header 段相同逻辑）
    crit = severity_counts.get("critical", 0)
    high = severity_counts.get("high", 0)
    med = severity_counts.get("medium", 0)
    low = severity_counts.get("low", 0) + severity_counts.get("info", 0)
    # Chapter 16: C2协议分析 (C2 Protocol Analysis)
    # ════════════════════════════════════════════════════════
    _protocol_data = ArtifactRegistry.find("reconstruct_and_correlate")
    _replay_data = ArtifactRegistry.find("replay_c2_protocol")
    _crypto_data = ArtifactRegistry.find("analyze_encryption")
    if any([_protocol_data, _replay_data]) or (is_malware_report and _crypto_data):
        md.extend(["---", "", f"## {_CH13_NUMS[16]}、C2协议分析 (C2 Protocol Analysis)", ""])

        # 16.1 加密分析
        if isinstance(_crypto_data, dict):
            md.extend(["### 16.1 加密分析", ""])
            _algos = _crypto_data.get("encryption_methods", _crypto_data.get("algorithms", []))
            if isinstance(_algos, list):
                for a in _algos[:5]:
                    if isinstance(a, dict):
                        md.append(
                            f"- **{a.get('algorithm', 'N/A')}** (mode={a.get('mode', 'N/A')}, "
                            f"key_size={a.get('key_size', 'N/A')})"
                        )
                    elif isinstance(a, str):
                        md.append(f"- {a}")
            _keys = _crypto_data.get("extracted_keys", _crypto_data.get("hardcoded_keys", []))
            if isinstance(_keys, list) and _keys:
                md.extend(["", "**提取的密钥**:", ""])
                for k in _keys[:5]:
                    if isinstance(k, dict):
                        md.append(
                            f"- `{k.get('type', 'AES')}`: `{str(k.get('key', k.get('value', '')))[:32]}...` "
                            f"(来源: {k.get('source', 'static')})"
                        )
            md.append("")

        # 16.2 端点探测
        if isinstance(_protocol_data, dict):
            md.extend(["### 16.2 协议重建与关联", ""])
            _corr = _protocol_data.get("correlation_matrix", [])
            if isinstance(_corr, list) and _corr:
                md.extend(["| 端点 | 状态 | 加密 | 可达 |", "|------|------|------|------|"])
                for c in _corr[:10]:
                    if isinstance(c, dict):
                        md.append(
                            f"| `{c.get('endpoint', 'N/A')[:40]}` "
                            f"| {c.get('status', 'N/A')} "
                            f"| {c.get('encrypted', 'N/A')} "
                            f"| {c.get('reachable', 'N/A')} |"
                        )
                md.append("")
            _risks = _protocol_data.get("risk_factors", [])
            if isinstance(_risks, list) and _risks:
                md.extend(["**风险因子**:", ""])
                for r in _risks[:5]:
                    md.append(f"- {r}")
                md.append("")

        # 16.3 协议重放结果
        if isinstance(_replay_data, dict):
            md.extend(["### 16.3 协议重放结果", ""])
            _eps = _replay_data.get("endpoints", [])
            if isinstance(_eps, list):
                md.append(f"- 已探测端点: {len(_eps)}")
            _iocs = _replay_data.get("iocs", [])
            if isinstance(_iocs, list):
                md.append(f"- 提取IOC: {len(_iocs)}")
            md.append("")

        # 16.4 C2端点自动发现 (FP-003结果) — FP-010增强
        _c2_discovery = ArtifactRegistry.find("c2_endpoints")
        if isinstance(_c2_discovery, dict) and _c2_discovery.get("success"):
            md.extend(["### 16.4 C2端点自动发现 (FP-003)", ""])
            _raw = _c2_discovery.get("raw_endpoints", {})
            md.append(f"- **URL数**: {_raw.get('url_count', 0)}")
            md.append(f"- **IP数**: {_raw.get('ip_count', 0)}")
            md.append(f"- **WebSocket数**: {_raw.get('websocket_count', 0)}")
            md.append(f"- **API路径数**: {_raw.get('api_path_count', 0)}")
            md.append(f"- **WS命令码**: {_raw.get('ws_command_count', 0)}")

            _classified = _c2_discovery.get("classified", {})
            if _classified:
                md.append("")
                md.append(
                    f"**威胁分类**: C2={len(_classified.get('c2_candidates', []))} | "
                    f"数据外泄={len(_classified.get('data_exfil', []))} | "
                    f"更新通道={len(_classified.get('update_channels', []))} | "
                    f"可疑={len(_classified.get('suspicious', []))}"
                )

            _urls = _c2_discovery.get("all_urls", [])
            if _urls:
                md.extend(["", "**关键C2 URL**:", ""])
                for u in _urls[:10]:
                    md.append(f"- `{u}`")
            _ips = _c2_discovery.get("all_ips", [])
            if _ips:
                md.extend(["", "**C2 IP**:", ""])
                for ip in _ips[:10]:
                    md.append(f"- `{ip}`")
            md.append("")

    # ════════════════════════════════════════════════════════
    # Chapter 17: 开发者归因 (Developer Attribution) — FP-005增强
    # ════════════════════════════════════════════════════════
    _cert_data = ArtifactRegistry.find("verify_apk_signature")
    _osint_data = ArtifactRegistry.find("check_threat_intel")
    _dwarf_data = ArtifactRegistry.find("developer_attribution")
    if is_malware_report and any([_cert_data, _osint_data, _dwarf_data]):
        md.extend(["---", "", f"## {_CH13_NUMS[17]}、开发者归因 (Developer Attribution)", ""])

        # 17.1 DWARF调试信息归因 (FP-005新增)
        if isinstance(_dwarf_data, dict) and _dwarf_data.get("success"):
            md.extend(["### 17.1 DWARF调试信息归因", ""])
            _primary_user = _dwarf_data.get("primary_username")
            _primary_proj = _dwarf_data.get("primary_project")
            if _primary_user:
                md.append(f"- **主开发者**: `{_primary_user}`")
            if _primary_proj:
                md.append(f"- **项目名**: `{_primary_proj}`")
            _all_users = _dwarf_data.get("all_usernames", {})
            if len(_all_users) > 1:
                md.append(
                    f"- **其他用户名**: {', '.join(f'`{u}` ({c}次)' for u, c in sorted(_all_users.items(), key=lambda x: -x[1])[:5])}"
                )
            _paths = _dwarf_data.get("source_paths_sample", [])
            if _paths:
                md.append(f"- **源码路径样本** ({len(_paths)}条):")
                for p in _paths[:5]:
                    md.append(f"  - `{p}`")
            _env = _dwarf_data.get("build_environment", {})
            if _env:
                md.append("- **编译环境**:")
                for ek, ev in _env.items():
                    md.append(
                        f"  - {ek}: {', '.join(str(v) for v in ev) if isinstance(ev, list) else ev}"
                    )
            _traps = _dwarf_data.get("anti_trap_warnings", [])
            if _traps:
                md.append("- **反归因陷阱警告**:")
                for t in _traps:
                    md.append(f"  - ALERT: {t}")
            _conf = _dwarf_data.get("confidence", {})
            if _conf:
                md.append(
                    f"- **DWARF归因置信度**: **{_conf.get('label', 'N/A')}** ({_conf.get('total', 0):.1%})"
                )
            md.append("")

        # 17.2 证书线索
        if isinstance(_cert_data, dict):
            md.extend(["### 17.2 证书线索", ""])
            _signer = _cert_data.get("signer_info", _cert_data.get("certificate", {}))
            if isinstance(_signer, dict):
                md.append(f"- **主题**: {_signer.get('subject', _signer.get('cn', 'N/A'))}")
                md.append(f"- **颁发者**: {_signer.get('issuer', 'N/A')}")
                md.append(
                    f"- **有效期**: {_signer.get('valid_from', 'N/A')} 至 {_signer.get('valid_to', 'N/A')}"
                )
                _sha256 = _signer.get("sha256", _signer.get("fingerprint", ""))
                if _sha256:
                    md.append(f"- **SHA-256指纹**: `{_sha256[:40]}...`")
            md.append("")

        # 17.3 OSINT关联
        if isinstance(_osint_data, dict):
            md.extend(["### 17.3 威胁情报关联", ""])
            _intel = _osint_data.get("intelligence", _osint_data.get("findings", []))
            if isinstance(_intel, list):
                for i in _intel[:5]:
                    if isinstance(i, dict):
                        md.append(
                            f"- **{i.get('source', 'N/A')}**: {i.get('description', i.get('title', ''))[:80]} "
                            f"(置信度: {i.get('confidence', 'N/A')})"
                        )
            elif isinstance(_intel, dict):
                for src, detail in list(_intel.items())[:5]:
                    md.append(f"- **{src}**: {str(detail)[:80]}")
            md.append("")

        # 17.4 归因结论
        _attribution_conf = "低"
        if isinstance(_dwarf_data, dict) and _dwarf_data.get("success"):
            _dwarf_conf = _dwarf_data.get("confidence", {}).get("label", "LOW")
            if _dwarf_conf == "HIGH":
                _attribution_conf = "高"
            elif _dwarf_conf == "MEDIUM":
                _attribution_conf = "中"
            else:
                _attribution_conf = "低-中"
        elif isinstance(_cert_data, dict) and isinstance(_osint_data, dict):
            _attribution_conf = "中" if _osint_data.get("findings") else "低"
        md.extend(["### 17.4 归因结论", ""])
        md.append(f"> **总体归因置信度**: **{_attribution_conf}**")
        _conf_sources = []
        if isinstance(_dwarf_data, dict) and _dwarf_data.get("success"):
            _conf_sources.append("DWARF调试路径")
        if isinstance(_cert_data, dict):
            _conf_sources.append("证书信息")
        if isinstance(_osint_data, dict):
            _conf_sources.append("威胁情报")
        md.append(
            f"> 归因基于: {', '.join(_conf_sources) if _conf_sources else '无可用证据'}。仅基于技术证据，不代表法律结论。"
        )
        md.append("")

    # ════════════════════════════════════════════════════════
    # Chapter 18: 检测规则 (Detection Rules) — FP-010 / FP-006
    # ════════════════════════════════════════════════════════
    _detection_rules = ArtifactRegistry.find("detection_rules")
    if isinstance(_detection_rules, dict) and _detection_rules.get("success"):
        md.extend(["---", "", f"## {_CH13_NUMS.get(18, '十八')}、检测规则 (Detection Rules)", ""])
        md.append("> 以下规则基于分析发现自动生成,可直接部署到安全设备。")
        md.append("")

        # 18.1 YARA规则
        _yara = _detection_rules.get("yara_rules", [])
        if _yara:
            md.extend(["### 18.1 YARA 规则", ""])
            for yr in (_yara if isinstance(_yara, list) else [_yara])[:5]:
                if isinstance(yr, dict):
                    md.append(
                        f"**{yr.get('rule_name', 'rule')}** (来源: {yr.get('source_finding', 'N/A')})"
                    )
                    md.append("```yara")
                    md.append(str(yr.get("rule_content", yr.get("rule", "")))[:500])
                    md.append("```")
                    md.append("")
                elif isinstance(yr, str):
                    md.append("```yara")
                    md.append(yr[:500])
                    md.append("```")
                    md.append("")

        # 18.2 Suricata规则
        _suricata = _detection_rules.get("suricata_rules", [])
        if _suricata:
            md.extend(["### 18.2 Suricata/Snort 规则", ""])
            md.append("```")
            for sr in (_suricata if isinstance(_suricata, list) else [_suricata])[:10]:
                if isinstance(sr, dict):
                    md.append(str(sr.get("rule_content", sr.get("rule", "")))[:200])
                elif isinstance(sr, str):
                    md.append(sr[:200])
            md.append("```")
            md.append("")

        # 18.3 Sigma规则
        _sigma = _detection_rules.get("sigma_rules", [])
        if _sigma:
            md.extend(["### 18.3 Sigma 规则", ""])
            for sg in (_sigma if isinstance(_sigma, list) else [_sigma])[:5]:
                if isinstance(sg, dict):
                    md.append(
                        f"**{sg.get('title', 'Sigma Rule')}** (级别: {sg.get('level', 'medium')})"
                    )
                    md.append("```yaml")
                    md.append(str(sg.get("rule_content", sg.get("rule", "")))[:500])
                    md.append("```")
                    md.append("")
                elif isinstance(sg, str):
                    md.append("```yaml")
                    md.append(sg[:500])
                    md.append("```")
                    md.append("")

        # 18.4 部署建议
        _total_rules = len(_yara) + len(_suricata) + len(_sigma)
        md.extend(["### 18.4 部署建议", ""])
        md.append(
            f"- **总规则数**: {_total_rules} (YARA: {len(_yara)}, Suricata: {len(_suricata)}, Sigma: {len(_sigma)})"
        )
        md.append("- **YARA**: 部署到端点检测(EDR)和文件扫描引擎")
        md.append("- **Suricata**: 部署到网络IDS/IPS(建议inline模式)")
        md.append("- **Sigma**: 转换为SIEM查询(Splunk SPL/Elastic KQL/QRadar AQL)")
        md.append("")

    # ════════════════════════════════════════════════════════
    # Chapter 19: RAT家族对比 (RAT Family Comparison) — FP-009
    # ════════════════════════════════════════════════════════
    _rat_comparison = ArtifactRegistry.find("rat_family_comparison")
    if isinstance(_rat_comparison, dict) and _rat_comparison.get("success"):
        md.extend(
            ["---", "", f"## {_CH13_NUMS.get(19, '十九')}、RAT家族对比 (RAT Family Comparison)", ""]
        )

        _best = _rat_comparison.get("best_match", {})
        if _best:
            md.append(
                f"> **最佳匹配**: **{_best.get('family', 'Unknown')}** "
                f"(相似度: {_best.get('score', 0):.1%}) — {_best.get('description', '')}"
            )
            md.append("")

        _tops = _rat_comparison.get("top_matches", [])
        if _tops:
            md.extend(["### 对比结果", ""])
            md.extend(
                ["| 排名 | 家族 | 相似度 | 匹配维度 |", "|------|------|--------|----------|"]
            )
            for i, t in enumerate(_tops[:5]):
                dims = t.get("dimension_scores", {})
                top_dims = sorted(dims.items(), key=lambda x: -x[1])[:3]
                dim_str = ", ".join(f"{k}={v:.0%}" for k, v in top_dims if v > 0)
                md.append(f"| {i + 1} | **{t['family']}** | {t['total_score']:.1%} | {dim_str} |")
            md.append("")

        _input_summary = _rat_comparison.get("input_summary", {})
        if _input_summary:
            md.append(
                f"- 分析基于: {_input_summary.get('permissions_count', 0)}权限, "
                f"{_input_summary.get('code_features_count', 0)}代码特征, "
                f"{_input_summary.get('c2_endpoints_count', 0)} C2端点"
            )
            md.append("")

    # ════════════════════════════════════════════════════════
    # Chapter 20: 加密体系分析 (Cryptographic Analysis) — FP-004
    # ════════════════════════════════════════════════════════
    _crypto_chain = ArtifactRegistry.find("crypto_key_chain")
    if isinstance(_crypto_chain, dict) and _crypto_chain.get("success"):
        md.extend(
            [
                "---",
                "",
                f"## {_CH13_NUMS.get(20, '二十')}、加密体系分析 (Cryptographic Analysis)",
                "",
            ]
        )

        _key_chain = _crypto_chain.get("key_chain", [])
        if _key_chain:
            md.extend(["### 20.1 密钥派生链", ""])
            md.extend(
                [
                    "| 层级 | 来源 | 密钥(前16字节) | 长度 | 算法 |",
                    "|------|------|----------------|------|------|",
                ]
            )
            for kc in _key_chain[:15]:
                key_preview = kc.get("key_hex", "")[:32] + "..."
                md.append(
                    f"| {kc.get('layer', 'N/A')} | {kc.get('source', 'N/A')} "
                    f"| `{key_preview}` | {kc.get('length', 'N/A')}B "
                    f"| {kc.get('algorithm', 'N/A')} |"
                )
            md.append("")

        _verified = _crypto_chain.get("verified_keys", {})
        if _verified:
            md.extend(["### 20.2 密钥验证结果", ""])
            for k_hex, v_info in list(_verified.items())[:5]:
                md.append(
                    f"- **{v_info.get('algorithm', 'AES')}-{v_info.get('key_length', 256)} "
                    f"({v_info.get('mode', 'ECB')})**: 验证{'通过' if v_info.get('verified') else '失败'}"
                )
                if v_info.get("sample_preview"):
                    md.append(f"  - 解密预览: `{v_info['sample_preview'][:60]}...`")
            md.append("")

        _decrypted = _crypto_chain.get("decrypted_samples", [])
        if _decrypted:
            md.extend(["### 20.3 解密样本", ""])
            for ds in _decrypted[:5]:
                md.append(
                    f"- 模式: {ds.get('mode', 'N/A')} | 长度: {ds.get('plaintext_length', 0)}B"
                )
                md.append(f"  - `{ds.get('plaintext_preview', '')[:80]}...`")
            md.append("")

    # ════════════════════════════════════════════════════════
    # Chapter 13→Appendices: 附录 (重编号为最后一章)
    # ════════════════════════════════════════════════════════
    _appendix_num = 20 + 1  # 附录永远在最后(20章后)
    md.extend(["---", "", "## 附录 (Appendices)", ""])

    # 13.1 IOC汇总
    if is_malware_report:
        all_iocs = {
            "ip": set(),
            "domain": set(),
            "url": set(),
            "file_path": set(),
            "crypto_key": set(),
            "hash": set(),
        }
        # 从malware_behavior收集
        if malware_behavior_data:
            beh_ioc = malware_behavior_data.get("ioc", {})
            if isinstance(beh_ioc, dict):
                for ioc_type, ioc_vals in beh_ioc.items():
                    target_key = ioc_type.lower()
                    if "ip" in target_key:
                        target_key = "ip"
                    elif "domain" in target_key or "host" in target_key:
                        target_key = "domain"
                    elif "url" in target_key:
                        target_key = "url"
                    elif "path" in target_key or "file" in target_key:
                        target_key = "file_path"
                    elif "key" in target_key or "crypto" in target_key:
                        target_key = "crypto_key"
                    elif "hash" in target_key:
                        target_key = "hash"
                    else:
                        target_key = "domain"
                    if isinstance(ioc_vals, list):
                        all_iocs.setdefault(target_key, set()).update(str(v) for v in ioc_vals)
        # 从payload收集
        if malware_payload_data:
            for ioc_item in malware_payload_data.get("iocs", []):
                all_iocs["file_path"].add(str(ioc_item))
        # 从scan_hardcoded_secrets收集
        _secrets = ArtifactRegistry.find("scan_hardcoded_secrets")
        if isinstance(_secrets, dict):
            for s in _secrets.get("leaked_secrets", _secrets.get("secrets", []))[:20]:
                if isinstance(s, dict):
                    sval = s.get("value", s.get("secret", ""))
                    if sval:
                        all_iocs["crypto_key"].add(str(sval)[:80])
        # 从findings提取URLs/IPs
        _IP_PATTERN = _re_mod.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
        _URL_PATTERN = _re_mod.compile(r'https?://[^\s"\'<>]+')
        for ff in findings:
            _combined = str(ff.get("description", "")) + " " + str(ff.get("evidence", ""))
            for _ip in _IP_PATTERN.findall(_combined):
                if not _ip.startswith(("0.", "127.", "255.")):
                    all_iocs["ip"].add(_ip)
            for _url in _URL_PATTERN.findall(_combined):
                if "[REDACTED" not in _url:
                    all_iocs["url"].add(_url[:120])
        # 从dex_deep收集
        if isinstance(_dex_deep, dict):
            for ep in _dex_deep.get("network_endpoints", [])[:20]:
                if isinstance(ep, dict) and ep.get("url"):
                    all_iocs["url"].add(ep["url"][:120])

        has_iocs = any(v for v in all_iocs.values())
        if has_iocs:
            md.append("### 附录A: 失陷指标 (IOCs)")
            md.append("")
            md.append("| 类型 | 值 |")
            md.append("|------|-----|")
            for ioc_type, ioc_vals in all_iocs.items():
                for iv in sorted(ioc_vals)[:15]:
                    md.append(f"| {ioc_type} | `{iv}` |")
            md.append("")

    # 13.2 检测规则 (YARA + Suricata + Sigma) — FP-006 升级
    if is_malware_report:
        try:
            from .tools_findings_narrative import DetectionRuleGenerator

            _rule_gen = DetectionRuleGenerator()
            _c2_data = ArtifactRegistry.find("reconstruct_and_correlate")
            _crypto_ar = ArtifactRegistry.find("analyze_encryption")
            _det_rules = _rule_gen.generate_all(
                findings=findings,
                target_name=target_name,
                iocs=all_iocs if "all_iocs" in dir() else {},
                packer_data=malware_payload_data,
                crypto_data=_crypto_ar,
                c2_data=_c2_data,
            )

            # YARA规则
            if _det_rules.get("yara"):
                md.append("### 附录B: YARA检测规则")
                md.append("")
                for yr in _det_rules["yara"]:
                    md.append(f"**{yr.get('name', 'rule')}** ({yr.get('type', 'generic')})")
                    md.append("")
                    md.append("```yara")
                    md.append(yr.get("rule", ""))
                    md.append("```")
                    md.append("")

            # Suricata规则
            if _det_rules.get("suricata"):
                md.append("### 附录B2: Suricata网络检测规则")
                md.append("")
                md.append("```")
                for sr in _det_rules["suricata"]:
                    md.append(sr.get("rule", ""))
                md.append("```")
                md.append("")

            # Sigma规则
            if _det_rules.get("sigma"):
                md.append("### 附录B3: Sigma日志检测规则")
                md.append("")
                for sg in _det_rules["sigma"]:
                    md.append(f"**{sg.get('name', 'rule')}** ({sg.get('type', 'generic')})")
                    md.append("")
                    md.append("```yaml")
                    md.append(sg.get("rule", ""))
                    md.append("```")
                    md.append("")

            # 检测规则统计注册到ArtifactRegistry
            ArtifactRegistry.register(
                "detection_rules",
                {
                    "yara_count": len(_det_rules.get("yara", [])),
                    "suricata_count": len(_det_rules.get("suricata", [])),
                    "sigma_count": len(_det_rules.get("sigma", [])),
                    "total": _det_rules.get("total_rules", 0),
                },
            )
        except Exception as _rule_err:
            logger.warning("检测规则生成失败: %s", _rule_err)

    # 13.3 APK时间线
    if is_malware_report:
        _apk_path = target_name if target_name and os.path.isfile(target_name) else ""
        if _apk_path and _apk_path.endswith(".apk"):
            try:
                _tl_data = _extract_apk_timeline(_apk_path)
                if _tl_data.get("timestamps") or _tl_data.get("anomalies"):
                    md.append("### 附录C: APK时间线重建")
                    md.append("")
                    _est = _tl_data.get("estimation", {})
                    if _est.get("compile_time"):
                        md.append(f"- **[编译阶段]** 主DEX时间戳: {_est['compile_time']}")
                    if _est.get("sign_time"):
                        md.append(f"- **[签名阶段]** v1签名时间戳: {_est['sign_time']}")
                    _cert = _est.get("cert_validity", {})
                    if _cert.get("not_before"):
                        md.append(
                            f"- **[证书有效期]** {_cert['not_before']} 至 {_cert.get('not_after', 'N/A')}"
                        )
                    md.append("")
                    _anomalies = _tl_data.get("anomalies", [])
                    if _anomalies:
                        md.append("**篡改与异常检测**:")
                        for _anom in set(_anomalies):
                            md.append(f"- CRITICAL: {_anom}")
                    md.append("")
            except Exception as _tl_err:
                logger.debug("Timeline extraction failed: %s", _tl_err)

    # 13.4 跨层依赖诊断
    _CROSS_LAYER_DEPS = {
        "crypto_protocol_hunter": ["analyze_native_libs"],
        "predict_exploitability": ["synthesize_attack_paths", "execute_frida_dynamic"],
        "detect_privacy_violations": ["trace_sensitive_dataflow"],
        "fuse_findings": ["scan_hardcoded_secrets", "detect_data_leakage"],
    }
    try:
        registered_names = set(ArtifactRegistry.find_all().keys())
        degraded_tools = []
        for tool, deps in _CROSS_LAYER_DEPS.items():
            if tool in registered_names:
                missing = [d for d in deps if d not in registered_names]
                if missing:
                    degraded_tools.append((tool, missing))
        if degraded_tools:
            md.extend(["### 附录D: 分析完整性声明", ""])
            md.append("> 以下工具因缺少上游依赖数据,产出可能不完整:")
            for tool, missing in degraded_tools:
                md.append(f"> - `{tool}` 缺少: {', '.join(f'`{m}`' for m in missing)}")
            md.append("")
    except Exception:
        pass

    return md
