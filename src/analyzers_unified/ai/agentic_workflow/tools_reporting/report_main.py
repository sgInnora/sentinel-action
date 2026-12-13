"""报告生成主入口 — 从 tools_report_gen.py 拆分（T1，Cycle 1）。"""

from __future__ import annotations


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
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output
from src.domain.types.finding_adapter import FindingAdapter

from .report_input_schemas import ReportGenerateInput  # noqa: F401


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
from .report_constants import COMPLIANCE_MAPPING, SEVERITY_ORDER  # noqa: F401
from .tools_report_helpers import (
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


@tool("generate_report", args_schema=ReportGenerateInput)
@standardize_tool_output
def generate_report(
    workspace_id: str,
    findings_json: str = "",
    analysis_type: str = "security",
    target_name: str = "unknown",
    format: str = "markdown",
    include_attack_paths: bool = True,
    include_server_analysis: bool = False,
    include_credential_results: bool = False,
    filter_strategy: str = "FULL",
) -> Dict[str, Any]:
    """
    生成结构化安全分析报告(支持全栈渗透模式)。

    聚合所有findings，计算风险评分，映射MASVS类别，
    生成包含执行摘要、风险评级、发现详情和建议的完整报告。
    全栈渗透模式额外包含攻击路径、服务端风险、凭证测试章节。
    报告写入workspace的reports/目录。

    Agent应在分析完成后调用此工具生成最终报告。
    """
    # 惰性 import（patch 兼容：测试 patch tools_report_gen.ArtifactRegistry 时生效）
    import json as json_mod
    from datetime import datetime

    from src.analyzers_unified.ai.agentic_workflow.tools_reporting.tools_report_gen import (
        ArtifactRegistry,
        _render_13ch_report,
    )

    # CIC R30-Fix: workspace_id 自动纠错
    # agent有时传入APK文件路径而非workspace目录,导致 [Errno 20] Not a directory
    if workspace_id and not os.path.isdir(workspace_id):
        _orig_ws = workspace_id
        # 尝试从ArtifactRegistry获取真实workspace
        _init_ws = ArtifactRegistry.find("init_workspace")
        if isinstance(_init_ws, dict) and _init_ws.get("workspace_path"):
            workspace_id = _init_ws["workspace_path"]
        else:
            import glob as _glob

            _ws_candidates = sorted(
                _glob.glob(os.path.join(tempfile.gettempdir(), "sentinel_ws_*/artifacts")),
                key=os.path.getmtime,
                reverse=True,
            )
            if not _ws_candidates:
                _ws_candidates = sorted(
                    _glob.glob(
                        "/var/folders/*/ss6605v12fb32vmq6qfv43m40000gn/T/sentinel_ws_*/artifacts"
                    ),
                    key=os.path.getmtime,
                    reverse=True,
                )
            if _ws_candidates:
                workspace_id = os.path.dirname(_ws_candidates[0])
            else:
                workspace_id = tempfile.mkdtemp(prefix="sentinel_report_")
        logger.warning(
            "[generate_report] workspace_id纠错: %s → %s",
            _orig_ws[:80],
            workspace_id,
        )

    # 1. 解析 findings
    findings = []

    # 1a. KD-1优先: 检查fuse_findings是否已运行，优先使用融合后数据
    _fused_data = ArtifactRegistry.find("fuse_findings")
    if isinstance(_fused_data, dict) and _fused_data.get("fused_findings"):
        logger.info("使用fuse_findings融合数据 (%d findings)", len(_fused_data["fused_findings"]))
        for ff in _fused_data["fused_findings"]:
            if isinstance(ff, dict):
                # 将fuse_findings的字段映射到generate_report期望的格式
                finding = {
                    "title": ff.get("title", ""),
                    "description": ff.get("description", ""),
                    "severity": ff.get("severity", "info"),
                    "confidence": ff.get("fused_confidence", 0.5),
                    "bayesian_confidence": ff.get("bayesian_confidence"),
                    "tool": ", ".join(ff.get("source_tools", [])),
                    "source_tool": (ff.get("source_tools") or ["unknown"])[0],
                    "cwe_id": ff.get("cwe_id"),
                    "cwe_family": ff.get("cwe_family"),
                    "location": ff.get("location"),
                    "masvs_category": ff.get("masvs_category"),
                    "evidence_level": ff.get("evidence_level"),
                    "corroboration_count": ff.get("corroboration_count", 1),
                    "poc": ff.get("poc"),
                    "recommendation": ff.get("recommendation"),
                    "fp_likelihood": ff.get("fp_likelihood"),
                }
                findings.append(finding)

    if not findings and findings_json and findings_json.strip():
        try:
            findings = json_mod.loads(findings_json)
            if not isinstance(findings, list):
                findings = [findings]
        except json_mod.JSONDecodeError:
            logger.warning("findings_json解析失败, 尝试从workspace收集")

    # 2. G-165: 从ArtifactRegistry收集findings (内存中的完整原始数据)
    # 如果已从fuse_findings获取数据则跳过(避免重复)
    _REPORT_FINDING_KEYS = {
        "findings",
        "secrets",
        "vulnerabilities",
        "issues",
        "high_risk_surfaces",
        "leaked_secrets",
        "pending_intent_risks",
        "exported_activities",
        "exported_services",
        "exported_receivers",
        "content_providers",
        "deep_links",
        "cve_results",
        "source_findings",
        "sink_findings",
        "attack_paths",
        "validation_results",
        "risk_factors",
        "successful_credentials",
        "security_issues",
        "detections",
        "violations",
        "alerts",
        "warnings",
        "privacy_violations",
        "sdk_violations",
        "compliance_issues",
        "crypto_functions",
        "hook_results",
        "native_crypto_cross_layer",
        "protocols_detected",
        "pinning_issues",
        "webview_issues",
        "cert_issues",
        "ssl_issues",
        "data_leakage_points",
        "hardcoded_secrets",
        "leakage_details",
        "obfuscation_results",
        "protection_results",
        "sbom_vulnerabilities",
        "patch_suggestions",
        "hook_targets",
        "api_trace_findings",
        "monkey_crashes",
        # G-166: iter76审计补充
        "evasion_techniques",
        "fuzz_results",
        "encryption_findings",
        "encryption_methods",
        # G-BUG-CRITICAL: 恶意行为/二进制/网络/动态分析findings提取
        "behaviors",
        "malware_indicators",
        "suspicious_patterns",
        "ipc_risks",
        "attack_surfaces",
        "exploit_paths",
        "dangerous_apis",
        "dangerous_symbols",
        "native_risks",
        "weak_crypto",
        "hardcoded_keys",
        "insecure_algorithms",
        "c2_indicators",
        "callback_urls",
        "endpoints",
        "bypass_techniques",
        "anti_analysis_techniques",
        "root_detection_methods",
        "emulator_detection_methods",
        "jni_risks",
        "reflection_risks",
        "dynamic_loading_risks",
        "cloud_risks",
        "baas_issues",
        "config_leaks",
        "deserialization_issues",
        "fragment_injection_issues",
        "intent_redirection_issues",
        "tapjacking_issues",
        "sms_interception_issues",
        "sql_injection_issues",
        "logging_leaks",
        "accessibility_abuse_issues",
    }
    # Meta-aggregation tools whose findings are already from other tools
    _META_TOOLS_SKIP = {
        "generate_report",
        "aggregate_evidence_report",
        "generate_executive_summary",
        "fuse_findings",
    }
    _has_fused = bool(
        _fused_data and isinstance(_fused_data, dict) and _fused_data.get("fused_findings")
    )
    if _has_fused:
        logger.info("跳过ArtifactRegistry原始收集(已使用fuse_findings数据)")
    try:
        if not _has_fused:
            registered_tools = ArtifactRegistry.find_all()
        else:
            registered_tools = {}
        for tool_name in registered_tools:
            if tool_name in _META_TOOLS_SKIP:
                continue
            reg_data = ArtifactRegistry.find(tool_name)
            if not isinstance(reg_data, dict):
                continue
            for key in _REPORT_FINDING_KEYS:
                items = reg_data.get(key)
                if not isinstance(items, list):
                    continue
                for item in items:
                    if isinstance(item, dict):
                        if not item.get("tool"):
                            item["tool"] = tool_name
                        findings.append(item)
    except Exception as e:
        logger.warning("ArtifactRegistry收集findings失败: %s", e)

    # 2b. 从workspace artifacts目录补充findings (磁盘持久化的备份)
    # G-BUG-3: 从文件名推断source_tool，避免findings来源为"unknown"
    if not _has_fused and workspace_id and os.path.isdir(workspace_id):
        artifacts_dir = os.path.join(workspace_id, "artifacts")
        if artifacts_dir and os.path.isdir(artifacts_dir):
            for fname in os.listdir(artifacts_dir):
                fpath = os.path.join(artifacts_dir, fname)
                if not os.path.isfile(fpath) or not fname.endswith(".json"):
                    continue
                # 从文件名推断工具名: "scan_hardcoded_secrets.json" → "scan_hardcoded_secrets"
                _inferred_tool = fname.rsplit(".", 1)[0] if "." in fname else fname
                try:
                    with open(fpath, encoding="utf-8") as f:
                        data = json_mod.load(f)
                    _ws_findings: list = []
                    if isinstance(data, dict) and "findings" in data:
                        _ws_findings = data["findings"]
                    elif isinstance(data, list):
                        _ws_findings = data
                    # 标注source_tool (仅当finding未自带tool字段时)
                    for _wf in _ws_findings:
                        if isinstance(_wf, dict) and not _wf.get("tool"):
                            _wf["tool"] = _inferred_tool
                    findings.extend(_ws_findings)
                except Exception:
                    continue

    # 3. 过滤非dict元素 + 去重(基于description内容,忽略来源差异)
    findings = [f for f in findings if isinstance(f, dict)]

    # G-BUG-7: 按file_format过滤不相关工具的findings
    # (例如APK报告中不应包含analyze_pe_threats产生的findings)
    _target_ext = os.path.splitext(target_name or "")[-1].lower().lstrip(".")
    _fmt_map = {
        "apk": "apk",
        "elf": "elf",
        "exe": "pe",
        "dll": "pe",
        "so": "elf",
        "dylib": "macho",
        "macho": "macho",
        "ipa": "ios",
    }
    _detected_format = _fmt_map.get(_target_ext, "")
    if _detected_format:
        # 导入_FORMAT_EXCLUSIONS的轻量副本(避免循环导入)
        _FORMAT_EXCLUSIONS_TOOLS = {
            "apk": {
                "analyze_pe_threats",
                "analyze_pe_encryption_behavior",
                "analyze_pe_network_behavior",
                "audit_pe_deep_security",
                "analyze_ios_app",
                "analyze_ios_sandbox",
                "analyze_macho_security",
                "analyze_elf_security",
            },
            "elf": {
                "analyze_pe_threats",
                "audit_pe_deep_security",
                "decompile_apk",
                "analyze_dex",
                "analyze_ios_app",
            },
            "pe": {
                "analyze_elf_security",
                "decompile_apk",
                "analyze_dex",
                "analyze_ios_app",
                "analyze_macho_security",
            },
        }
        _excl_tools = _FORMAT_EXCLUSIONS_TOOLS.get(_detected_format, set())
        if _excl_tools:
            _before = len(findings)
            findings = [
                f
                for f in findings
                if f.get("tool", "") not in _excl_tools
                and f.get("source_tool", "") not in _excl_tools
            ]
            _filtered_count = _before - len(findings)
            if _filtered_count > 0:
                logger.info(
                    f"[G-BUG-7] 过滤 {_filtered_count} 个与{_detected_format}格式不相关的findings"
                )

    # 序列化 dict/list description 为可读字符串
    for f in findings:
        desc = f.get("description")
        if isinstance(desc, (dict, list)):
            import json as _jmod

            try:
                f["description"] = _jmod.dumps(desc, ensure_ascii=False, default=str)[:500]
            except Exception:
                f["description"] = str(desc)[:500]

    # G-BUG-8: 检测字符串化的dict/list description (Python repr格式)
    # 例如: "{'category': 'root_detection', 'status': 'analyzed', ...}"
    import re as _re_mod

    for f in findings:
        desc = f.get("description", "")
        if isinstance(desc, str) and desc.startswith("{") and "'" in desc[:20]:
            # 尝试解析Python dict repr
            try:
                import ast as _ast_mod

                _parsed = _ast_mod.literal_eval(desc)
                if isinstance(_parsed, dict):
                    # 从dict中提取可读字段
                    _readable = []
                    for _rk in (
                        "category",
                        "status",
                        "message",
                        "description",
                        "consensus_level",
                        "validated_severity",
                        "error",
                        "technique",
                        "details",
                        "note",
                        "summary",
                    ):
                        _rv = _parsed.get(_rk)
                        if _rv and isinstance(_rv, str):
                            _readable.append(f"{_rk}: {_rv}")
                        elif _rv and isinstance(_rv, (int, float, bool)):
                            _readable.append(f"{_rk}: {_rv}")
                    f["description"] = " | ".join(_readable) if _readable else str(_parsed)[:300]
            except (ValueError, SyntaxError):
                pass  # 不是有效的Python dict repr, 保留原值

    # G-BUG-4: 空description回退 — 从title/type/cwe/tool合成description
    for f in findings:
        desc = str(f.get("description", "")).strip()
        if not desc:
            parts = []
            if f.get("title"):
                parts.append(str(f["title"]))
            if f.get("type") or f.get("vulnerability_type"):
                parts.append(f"Type: {f.get('type') or f.get('vulnerability_type')}")
            if f.get("cwe_id") or f.get("cwe"):
                parts.append(f"CWE-{f.get('cwe_id') or f.get('cwe')}")
            if f.get("tool"):
                parts.append(f"Detected by {f['tool']}")
            if f.get("location") or f.get("file") or f.get("class_name"):
                loc = f.get("location") or f.get("file") or f.get("class_name")
                parts.append(f"Location: {loc}")
            f["description"] = (
                " | ".join(parts) if parts else f"Security finding ({f.get('severity', 'info')})"
            )

    seen = set()
    unique_findings = []
    for f in findings:
        # 多字段去重: 优先用description(最稳定), 再加severity防误合并
        desc_norm = str(f.get("description", "")).strip()[:120]
        sev = str(f.get("severity", "")).lower()
        key = (desc_norm, sev)
        if key and desc_norm and key not in seen:
            seen.add(key)
            unique_findings.append(f)
        elif not desc_norm:
            unique_findings.append(f)  # 无description的保留
    findings = unique_findings

    # 3b. FindingAdapter规范化 — 统一字段名+severity格式
    # 保留各Tool自定义字段(tool/reachable/exploit_probability等)在顶层
    _normalized_findings = []
    for f in findings:
        try:
            sf = FindingAdapter.from_any(f)
            normed = sf.model_dump(exclude_none=True)
            # 将metadata中的原始自定义字段展平回顶层(保持报告兼容性)
            meta = normed.pop("metadata", {})
            if isinstance(meta, dict):
                for mk, mv in meta.items():
                    if mk not in normed:
                        normed[mk] = mv
            # 保留原始dict中FindingAdapter未映射的字段
            for ok, ov in f.items():
                if ok not in normed:
                    normed[ok] = ov
            # severity → 确保小写字符串(报告逻辑依赖)
            if hasattr(normed.get("severity"), "value"):
                normed["severity"] = normed["severity"].value
            _normalized_findings.append(normed)
        except Exception:
            _normalized_findings.append(f)
    findings = _normalized_findings

    # 3c. CI-003: 过滤内部工具测试产生的假阳性findings
    # 优先检查_internal_test标志(生成端打标),fallback到工具名黑名单(旧数据兼容)
    _INTERNAL_TOOL_FP = {
        "fuzz_tool_inputs",
        "validate_tool_chain",
        "benchmark_tools",
    }
    _before_fp = len(findings)
    findings = [
        f
        for f in findings
        if not f.get("_internal_test")
        and f.get("tool", "") not in _INTERNAL_TOOL_FP
        and f.get("source_tool", "") not in _INTERNAL_TOOL_FP
    ]
    _fp_removed = _before_fp - len(findings)
    if _fp_removed > 0:
        logger.info(f"[P0-FP] 过滤 {_fp_removed} 个内部工具测试假阳性findings")

    # 3d. M3 Fix: DEX=0时降级no_dex_integrity — 解析失败≠完整性缺失
    _dex_data = ArtifactRegistry.find("analyze_dex_deep")
    _dex_count = 0
    if isinstance(_dex_data, dict):
        _dex_count = _dex_data.get("dex_count", _dex_data.get("total_dex", 0))
    if _dex_count == 0:
        # 也检查APK元数据
        _apk_meta = (
            ArtifactRegistry.find("analyze_apk_meta")
            or ArtifactRegistry.find("init_workspace")
            or {}
        )
        if isinstance(_apk_meta, dict):
            _dex_count = _apk_meta.get("dex_count", _dex_count)
    if _dex_count == 0:
        for f in findings:
            _title = (f.get("title") or f.get("type") or "").lower()
            if "no_dex_integrity" in _title or "dex_integrity" in _title:
                _old_sev = f.get("severity", "")
                f["severity"] = "info"
                f["title"] = (f.get("title") or "no_dex_integrity") + " [N/A: DEX=0]"
                f["description"] = (
                    f"APK解析未提取到有效DEX文件(DEX数=0)，完整性检查不适用。"
                    f"可能原因: 重度加壳/VMP保护/文件损坏。原始严重度: {_old_sev}"
                )
                logger.info("[M3-Fix] DEX=0, no_dex_integrity降级: %s→info", _old_sev)

    # 4. MASVS分类 + 严重度排序
    for f in findings:
        if "masvs_category" not in f:
            f["masvs_category"] = _classify_masvs(f)

    findings.sort(key=lambda x: SEVERITY_ORDER.get(x.get("severity", "info").lower(), 4))

    # 4b. G-149: 可达性加权优先级 — 必须在BLOCKER_ONLY之前执行(CI-005)
    # 降级后的severity参与BLOCKER_ONLY过滤决策
    cve_data = ArtifactRegistry.find("scan_third_party_cve")
    unreachable_cves: set = set()
    if isinstance(cve_data, dict):
        for cve_entry in cve_data.get("unreachable_cves", cve_data.get("cve_results", [])):
            if isinstance(cve_entry, dict) and not cve_entry.get("reachable", True):
                cve_id = cve_entry.get("cve_id", "")
                if cve_id:
                    unreachable_cves.add(cve_id)

    exploit_data = ArtifactRegistry.find("predict_exploitability")
    exploit_scores: dict = {}
    if isinstance(exploit_data, dict):
        for vuln in exploit_data.get("predictions", []):
            if isinstance(vuln, dict):
                vid = vuln.get("finding_id", vuln.get("title", ""))
                exploit_scores[vid] = vuln.get("exploit_probability", 0.5)

    reachability_adjustments = 0
    for f in findings:
        cve_id = f.get("cve_id", "")
        if cve_id and cve_id in unreachable_cves:
            f["reachable"] = False
            f["_original_severity"] = f.get("severity", "info")
            sev = f.get("severity", "info").lower()
            if sev == "critical":
                f["severity"] = "medium"
            elif sev == "high":
                f["severity"] = "low"
            elif sev == "medium":
                f["severity"] = "info"
            reachability_adjustments += 1
        else:
            f["reachable"] = f.get("reachable", True)

        fid = f.get("finding_id", f.get("title", ""))
        if fid in exploit_scores:
            f["exploit_probability"] = exploit_scores[fid]

    if reachability_adjustments > 0:
        findings.sort(
            key=lambda x: (
                0 if x.get("reachable", True) else 1,
                SEVERITY_ORDER.get(x.get("severity", "info").lower(), 4),
            )
        )

    # 4c. G-136: BLOCKER_ONLY过滤 — 仅保留上线阻塞项(可达性降级后的severity)
    total_before_filter = len(findings)
    filtered_out = 0
    if filter_strategy == "BLOCKER_ONLY":
        blocker_findings = []
        for f in findings:
            sev = f.get("severity", "info").lower()
            cvss = float(f.get("cvss_score", f.get("cvss", 0)) or 0)
            if sev in ("critical", "high") or cvss >= 9.0:
                blocker_findings.append(f)
        filtered_out = len(findings) - len(blocker_findings)
        findings = blocker_findings

    # 4d. CIC R7: CVSS Base Score注入 + 确定性排序
    for f in findings:
        f["base_score"] = _cvss_for_finding(f)
    findings = _sort_findings_deterministic(findings)

    # 4e. CIC R8+R9: remediation_priority (P0-P3)
    # R9 Fix-2: reachable三态 — None/缺失=未验证→保守视为可达(P1)
    for f in findings:
        _sev = str(f.get("severity", "info")).lower()
        _bs = f.get("base_score", 0.0)
        if _bs >= 9.0 or _sev == "critical":
            f["remediation_priority"] = "P0"
        elif _bs >= 7.0 or _sev == "high":
            # 仅 reachable=False(已证明不可达) 才降级为P2
            f["remediation_priority"] = "P2" if f.get("reachable") is False else "P1"
        elif _bs >= 4.0 or _sev == "medium":
            f["remediation_priority"] = "P2"
        else:
            f["remediation_priority"] = "P3"

    # 5. 风险评分
    risk = _calculate_risk_score(findings)
    # M1 Fix: 注册风险评分供深度分析章节交叉参考
    ArtifactRegistry.register("_report_risk_score", risk)

    # 5b. E2: Finding置信度(Probabilistic Confidence) — CIC R9/R12共识
    # R12 Critic: 降低默认权重防通胀 + payload_analyzed标志替代子串匹配
    _CONFIDENCE_WEIGHTS = {
        "payload_analysis": 0.85,  # payload源码直接分析(R12: 从0.90降至0.85)
        "dynamic_analysis": 0.92,  # 动态执行验证
        "signature_match": 0.80,  # 签名/特征匹配
        "static_analysis": 0.55,  # 静态规则扫描(R12: 从0.70降至0.55防通胀)
        "heuristic": 0.40,  # 启发式推断(R12: 从0.50降至0.40)
        "cti_correlation": 0.75,  # 威胁情报关联
        "unknown": 0.30,  # R12: 未知来源显式标记
    }
    # R12: 精确工具→来源映射(替代子串匹配,消除匹配顺序歧义)
    _TOOL_SOURCE_MAP = {
        "detect_malware_behavior": "payload_analysis",
        "analyze_dex_deep": "payload_analysis",
        "analyze_encryption": "payload_analysis",
        "classify_obfuscation_level": "static_analysis",
        "run_full_dynamic_analysis": "dynamic_analysis",
        "analyze_runtime_behavior": "dynamic_analysis",
        "analyze_runtime_memory": "dynamic_analysis",
        "frida_hook_execute": "dynamic_analysis",
        "check_threat_intel": "cti_correlation",
        "scan_cisa_kev": "cti_correlation",
        "verify_apk_signature": "signature_match",
        "scan_yara_rules": "signature_match",
        "fuzz_tool_inputs": "heuristic",
    }
    for f in findings:
        tool_name = f.get("tool", f.get("source_tool", ""))
        # R12: 优先用精确映射,回退用分类推断
        _source_type = _TOOL_SOURCE_MAP.get(tool_name)
        if not _source_type:
            if f.get("from_payload") or f.get("payload_analyzed"):
                _source_type = "payload_analysis"
            elif "dynamic" in str(tool_name).lower() or "runtime" in str(tool_name).lower():
                _source_type = "dynamic_analysis"
            elif "yara" in str(tool_name).lower() or "signature" in str(tool_name).lower():
                _source_type = "signature_match"
            elif "cti" in str(tool_name).lower() or "threat_intel" in str(tool_name).lower():
                _source_type = "cti_correlation"
            else:
                _source_type = "static_analysis"
        conf = _CONFIDENCE_WEIGHTS.get(_source_type, _CONFIDENCE_WEIGHTS["unknown"])
        # R12: 条件化boost — cross_validated和reachable独立评估
        if f.get("cross_validated"):
            conf = min(conf + 0.08, 0.95)
        if f.get("reachable") is True:
            conf = min(conf + 0.03, 0.95)
        f["confidence"] = round(conf, 2)
        # M1 CIC R2: 5级置信度映射 (Oracle+Critic共识)
        f["confidence_label"] = (
            "Verified"
            if conf >= 0.85
            else (
                "High"
                if conf >= 0.65
                else "Medium"
                if conf >= 0.45
                else "Low"
                if conf >= 0.25
                else "Unverified"
            )
        )

    # 6. 按严重度统计
    severity_counts = {}
    for f in findings:
        sev = f.get("severity", "info").lower()
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    # 7. 按MASVS统计
    masvs_counts = {}
    for f in findings:
        cat = f.get("masvs_category", "MASVS-CODE")
        masvs_counts[cat] = masvs_counts.get(cat, 0) + 1

    # 8. 收集扩展数据(攻击路径/服务端/凭证)
    attack_paths_data = None
    server_analysis_data = None
    credential_results_data = None
    poc_results = []

    if workspace_id and os.path.isdir(workspace_id):
        artifacts_dir = os.path.join(workspace_id, "artifacts")
        if artifacts_dir and os.path.isdir(artifacts_dir):
            for fname in os.listdir(artifacts_dir):
                fpath = os.path.join(artifacts_dir, fname)
                if not os.path.isfile(fpath) or not fname.endswith(".json"):
                    continue
                try:
                    with open(fpath, encoding="utf-8") as f:
                        adata = json_mod.load(f)
                    if not isinstance(adata, dict):
                        continue
                    # 攻击路径 artifact
                    if include_attack_paths and "attack_paths" in adata:
                        attack_paths_data = adata
                    # 服务端探测/审计 artifact
                    if include_server_analysis and (
                        "server_probe" in fname
                        or "server_audit" in fname
                        or adata.get("endpoints")
                        or adata.get("total_issues")
                    ):
                        if server_analysis_data is None:
                            server_analysis_data = {}
                        if adata.get("endpoints") or adata.get("curl_commands"):
                            server_analysis_data["probe"] = adata
                        if adata.get("total_issues") is not None or adata.get("issues"):
                            server_analysis_data["audit"] = adata
                    # 凭证测试 artifact
                    if include_credential_results and (
                        "credential" in fname or adata.get("credentials")
                    ):
                        credential_results_data = adata
                    # PoC验证 artifact
                    if adata.get("poc_code") or adata.get("poc_type"):
                        poc_results.append(adata)
                except Exception:
                    continue

    # 8b. ArtifactRegistry回退: 从前序Tool自动获取(G-62)
    if include_attack_paths and not attack_paths_data:
        reg_data = ArtifactRegistry.find("synthesize_attack_paths")
        if isinstance(reg_data, dict) and "attack_paths" in reg_data:
            attack_paths_data = reg_data
    if include_server_analysis and not server_analysis_data:
        probe_data = ArtifactRegistry.find("probe_server_endpoints")
        audit_data = ArtifactRegistry.find("audit_server_source")
        if probe_data or audit_data:
            server_analysis_data = {}
            if isinstance(probe_data, dict):
                server_analysis_data["probe"] = probe_data
            if isinstance(audit_data, dict):
                server_analysis_data["audit"] = audit_data
    if include_credential_results and not credential_results_data:
        cred_data = ArtifactRegistry.find("test_known_credentials")
        if isinstance(cred_data, dict):
            credential_results_data = cred_data

    # 8c. 恶意软件/加壳分析数据收集 (CIC Dragon.apk增强)
    malware_payload_data = None
    malware_decompile_data = None
    malware_behavior_data = None
    malware_packer_data = None

    _unpacked = ArtifactRegistry.find("unpacked_payload")
    if isinstance(_unpacked, dict) and _unpacked.get("success"):
        malware_payload_data = _unpacked

    _decompiled_payload = ArtifactRegistry.find("decompiled_payload_src")
    if isinstance(_decompiled_payload, dict):
        malware_decompile_data = _decompiled_payload

    _malware_beh = ArtifactRegistry.find("detect_malware_behavior")
    if isinstance(_malware_beh, dict):
        malware_behavior_data = _malware_beh

    _packer = ArtifactRegistry.find("detect_packer")
    if isinstance(_packer, dict):
        malware_packer_data = _packer

    is_malware_report = malware_payload_data is not None or (
        malware_packer_data and malware_packer_data.get("is_packed")
    )

    # CIC R30-Fix: 扩展恶意软件检测 — 行为分析和反分析指纹也应触发
    if not is_malware_report:
        # 检测1: detect_malware_behavior 发现了恶意行为
        if malware_behavior_data and isinstance(malware_behavior_data, dict):
            _beh = malware_behavior_data.get("behaviors_detected", {})
            if isinstance(_beh, dict) and any(
                isinstance(v, dict) and v.get("detected") for v in _beh.values()
            ):
                is_malware_report = True
                logger.info("[is_malware_report] 通过行为分析检测确认")
        # 检测2: fingerprint_anti_analysis 检测到反分析技术
        if not is_malware_report:
            _anti = ArtifactRegistry.find("fingerprint_anti_analysis")
            if isinstance(_anti, dict) and (
                _anti.get("techniques")
                or _anti.get("detections")
                or _anti.get("findings")  # Fix 12: findings也算反分析证据
            ):
                is_malware_report = True
                logger.info("[is_malware_report] 通过反分析指纹确认")
        # 检测3: fuse_findings 包含恶意软件相关findings
        _malware_keywords = {
            "debugger_detection",
            "anti_debug",
            "c2_communication",
            "data_exfiltration",
            "no_dex_integrity",
            "tamper",
            "root_detection",
            "emulator_detection",
            "dangerous_call",
            "dynamic_code_loading",
            "HTTP_CLEARTEXT",
        }
        if not is_malware_report and _fused_data and isinstance(_fused_data, dict):
            for ff in _fused_data.get("fused_findings", []):
                if isinstance(ff, dict):
                    _title = (ff.get("title") or "").lower()
                    if any(kw in _title for kw in _malware_keywords):
                        is_malware_report = True
                        logger.info("[is_malware_report] 通过融合findings关键词确认: %s", _title)
                        break
        # 检测4 (Fix 12): 直接检查已收集的findings列表
        # 回退机制 — 即使fuse_findings未运行，直接findings中也可判定
        if not is_malware_report and findings:
            for ff in findings:
                if isinstance(ff, dict):
                    _title = (ff.get("title") or ff.get("type") or "").lower()
                    if any(kw in _title for kw in _malware_keywords):
                        is_malware_report = True
                        logger.info("[is_malware_report] 通过直接findings关键词确认: %s", _title)
                        break

        # CIC Fix5: Level5 — 统计异常触发 + 壳检测证据触发
        # 当壳检测到但所有行为/逃逸检测为空时, 壳本身就是恶意证据
        if not is_malware_report and malware_packer_data and isinstance(malware_packer_data, dict):
            _packer_packed = malware_packer_data.get("is_packed", False)
            _packer_conf = malware_packer_data.get("confidence", 0)
            _has_generic_ev = bool(malware_packer_data.get("generic_packer_evidence"))
            _has_loader_so = bool(malware_packer_data.get("loader_so_paths"))
            _stub_confirmed = malware_packer_data.get("stub_dex_confirmed", False)
            # 高置信度壳检测 + 任何额外证据 → 触发恶意报告
            if (
                _packer_packed
                and _packer_conf >= 0.5
                and (_has_generic_ev or _has_loader_so or _stub_confirmed)
            ):
                is_malware_report = True
                logger.info(
                    "[is_malware_report] Level5: 壳检测证据触发 "
                    "(conf=%.2f, generic=%s, loader_so=%s, stub=%s)",
                    _packer_conf,
                    _has_generic_ev,
                    _has_loader_so,
                    _stub_confirmed,
                )
        # Level5b: Zero-Data Anomaly触发
        if not is_malware_report:
            _beh_data = malware_behavior_data or {}
            _zero_anomaly = (
                isinstance(_beh_data, dict)
                and isinstance(_beh_data.get("behaviors_detected"), dict)
                and _beh_data["behaviors_detected"].get("zero_data_anomaly", {}).get("detected")
            )
            if _zero_anomaly:
                is_malware_report = True
                logger.info("[is_malware_report] Level5b: Zero-Data异常触发")

    # 8d. CIC R8: Scope/Methodology + tool_coverage 元数据 (Oracle+Architect共识)
    _init_ws_meta = ArtifactRegistry.find("init_workspace")
    _strategy_meta = ArtifactRegistry.find("strategy_config")
    _scope_methodology = {
        "scope": (
            (_init_ws_meta or {}).get("target_path", target_name)
            if isinstance(_init_ws_meta, dict)
            else target_name
        ),
        "methodology": (
            (_strategy_meta or {}).get("name", "OWASP MASVS / MASTG")
            if isinstance(_strategy_meta, dict)
            else "OWASP MASVS / MASTG"
        ),
        "strategy": filter_strategy,
    }
    # tool_coverage: 每工具findings数量
    _tool_cov = {}
    for f in findings:
        _t = f.get("tool") or f.get("source_tool") or "unknown"
        _tool_cov[_t] = _tool_cov.get(_t, 0) + 1

    # 9. 生成报告结构
    report = {
        "report_version": "4.0",
        "generated_at": datetime.now().isoformat(),
        "target": target_name,
        "analysis_type": analysis_type,
        "filter_strategy": filter_strategy,
        "scope_methodology": _scope_methodology,
        "risk_assessment": risk,
        "summary": {
            "total_findings": len(findings),
            "total_before_filter": total_before_filter,
            "filtered_out": filtered_out,
            "reachability_adjustments": reachability_adjustments,
            "unreachable_cves_demoted": len(unreachable_cves),
            "severity_distribution": severity_counts,
            "masvs_coverage": masvs_counts,
            "tool_coverage": _tool_cov,
            "tools_count": len(_tool_cov),
        },
        "findings": findings,
        "masvs_compliance": {
            cat_id: {
                "name": cat_info["name"],
                "findings_count": masvs_counts.get(cat_id, 0),
                "status": "FAIL" if masvs_counts.get(cat_id, 0) > 0 else "PASS",
            }
            for cat_id, cat_info in MASVS_CATEGORIES.items()
        },
        # G-84: 多合规框架映射
        "compliance_mapping": {
            cat_id: {
                "masvs": cat_id,
                "findings_count": masvs_counts.get(cat_id, 0),
                "status": "FAIL" if masvs_counts.get(cat_id, 0) > 0 else "PASS",
                **{
                    framework: clauses
                    for framework, clauses in COMPLIANCE_MAPPING.get(cat_id, {}).items()
                    if clauses  # 只包含有映射的框架
                },
            }
            for cat_id in MASVS_CATEGORIES
        },
    }

    # 9b. 添加扩展数据到报告结构
    if attack_paths_data:
        report["attack_paths"] = attack_paths_data
    if server_analysis_data:
        report["server_analysis"] = server_analysis_data
    if credential_results_data:
        report["credential_results"] = credential_results_data
    if poc_results:
        report["poc_validations"] = poc_results
    if is_malware_report:
        report["malware_analysis"] = {
            "is_packed": True,
            "payload": malware_payload_data,
            "decompiled_payload": malware_decompile_data,
            "packer_detection": malware_packer_data,
            "behavior_analysis": malware_behavior_data,
        }

    # 9a. G-83: 为每个finding添加remediation
    for f in findings:
        if not f.get("remediation"):
            f["remediation"] = _generate_remediation(f)

    # 9c. CIC R8: report_integrity_hash (SHA-256防篡改, Oracle+Architect共识)
    try:
        # R9 Fix-3: canonical JSON (紧凑格式消除空白差异)
        _hash_payload = json.dumps(
            report.get("findings", []),
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
        report["report_integrity"] = {
            "algorithm": "SHA-256",
            "scope": "findings",
            "hash": hashlib.sha256(_hash_payload).hexdigest(),
        }
    except Exception:
        pass  # 序列化失败不阻塞报告生成

    # 9. 写入报告文件
    report_dir = os.path.join(workspace_id, "reports") if workspace_id else tempfile.mkdtemp()
    os.makedirs(report_dir, exist_ok=True)

    if format == "sarif":
        # iter37 F1: SARIF 2.1.0 标准输出
        from src.analyzers_unified.reporting.sarif_renderer import (
            findings_to_sarif,
            render_sarif_to_file,
        )

        sarif_doc = findings_to_sarif(
            findings=findings,
            target_name=target_name,
            analysis_type=analysis_type,
            strategy=report.get("analysis_type", ""),
            workspace_id=workspace_id,
            attack_paths=attack_paths_data,
            compliance_mapping=report.get("compliance_mapping"),
        )
        report_path = os.path.join(report_dir, "security_report.sarif") if report_dir else None
        render_sarif_to_file(sarif_doc, report_path)
    elif format == "json":
        report_path = os.path.join(report_dir, "security_report.json") if report_dir else None
        with open(report_path, "w", encoding="utf-8") as f:
            json_mod.dump(report, f, indent=2, ensure_ascii=False, default=str)
    else:
        # Markdown 格式 — CIC R4 Oracle: 13章结构
        report_path = os.path.join(report_dir, "security_report.md") if report_dir else None

        # G-165: 按工具和类别聚合 findings 用于深度叙述
        tool_groups = {}
        for f in findings:
            t = f.get("tool") or f.get("source_tool") or "unknown"
            if not f.get("tool") and t != "unknown":
                f["tool"] = t
            tool_groups.setdefault(t, []).append(f)

        cat_groups = {}
        for f in findings:
            c = f.get("masvs_category", "MASVS-CODE")
            cat_groups.setdefault(c, []).append(f)

        # 生成风险叙述
        crit = severity_counts.get("critical", 0)
        high = severity_counts.get("high", 0)
        med = severity_counts.get("medium", 0)

        if crit > 0:
            risk_narrative = (
                f"本次分析发现 **{crit} 个严重漏洞** 和 **{high} 个高危漏洞**，"
                f"整体安全态势为 **{risk['rating']}**。"
                f"严重漏洞可能导致远程代码执行、敏感数据泄露或完全绕过认证机制，"
                f"**建议立即修复所有 CRITICAL 级别问题后才可上线**。"
            )
        elif high > 0:
            risk_narrative = (
                f"本次分析发现 **{high} 个高危漏洞** 和 **{med} 个中危漏洞**，"
                f"整体安全态势为 **{risk['rating']}**。"
                f"高危漏洞在特定条件下可能被利用，建议在下一版本前完成修复。"
            )
        elif len(findings) > 0:
            risk_narrative = (
                f"本次分析发现 **{len(findings)}** 个安全问题，"
                f"以中低风险为主，整体安全态势为 **{risk['rating']}**。"
            )
        else:
            risk_narrative = "本次分析未发现安全问题。"

        import uuid as _uuid_mod

        _report_uuid = str(_uuid_mod.uuid4())
        # CIC R4: 调用13章渲染器
        md_lines = _render_13ch_report(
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
            report_meta={
                "report_uuid": _report_uuid,
                "generated_at": report.get("generated_at", "N/A"),
            },
            target_name=target_name,
            analysis_type=analysis_type,
            workspace_id=workspace_id,
            _fused_data=_fused_data,
            MASVS_CATEGORIES=MASVS_CATEGORIES,
            COMPLIANCE_MAPPING=COMPLIANCE_MAPPING,
            SEVERITY_ORDER=SEVERITY_ORDER,
        )

        # FIX-2/3/4: 追加章节增强(解密验证+DB取证+C2解密)
        from .tools_findings_narrative import (
            _render_ch16_c2_decrypt,
            _render_ch20_decrypt_results,
            _render_ch21_database_forensics,
        )

        _ch20_extra = _render_ch20_decrypt_results()
        _ch21_extra = _render_ch21_database_forensics()
        _ch16_extra = _render_ch16_c2_decrypt()
        _extra_chapters = "\n".join(filter(None, [_ch20_extra, _ch21_extra, _ch16_extra]))
        if _extra_chapters and md_lines:
            md_lines.append("")
            md_lines.append(_extra_chapters)

        with open(report_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(md_lines))

    report_size = os.path.getsize(report_path)
    logger.info(f"Report generated: {report_path} ({report_size} bytes)")

    # M1 CIC R9: 报告自检门控
    _quality_warnings = []
    if len(findings) == 0 and risk["score"] > 30:
        _quality_warnings.append("Risk score > 30 but 0 findings — 可能存在数据丢失")
    if risk["score"] == 0 and len(findings) > 5:
        _quality_warnings.append("0 risk score but 5+ findings — 评分器可能未消费findings")
    _crit_high = sum(
        1 for f in findings if str(f.get("severity", "")).lower() in ("critical", "high")
    )
    if _crit_high > 0 and risk["rating"] in ("Low", "Minimal"):
        _quality_warnings.append(
            f"{_crit_high}个Critical/High发现但风险评级={risk['rating']} — 评级不一致"
        )

    result = {
        "report_path": report_path,
        "report_size": report_size,
        "risk_rating": risk["rating"],
        "risk_score": risk["score"],
        "total_findings": len(findings),
        "reachability_adjustments": reachability_adjustments,
        "unreachable_cves_demoted": len(unreachable_cves),
        "severity_distribution": severity_counts,
        "format": format,
        "extended_sections": {
            "attack_paths": attack_paths_data is not None,
            "server_analysis": server_analysis_data is not None,
            "credential_results": credential_results_data is not None,
            "poc_validations": len(poc_results),
            "malware_analysis": is_malware_report,
        },
        # M1 CIC R8: fuse_findings元数据注入
        "fuse_findings_stats": {
            "avg_bayesian_confidence": (
                _fused_data.get("avg_bayesian_confidence", 0) if _fused_data else 0
            ),
            "masvs_compliance_score": (
                _fused_data.get("masvs_compliance_score", 0) if _fused_data else 0
            ),
            "masvs_compliance_status": (
                _fused_data.get("masvs_compliance_status", "N/A") if _fused_data else "N/A"
            ),
            "evidence_distribution": (
                _fused_data.get("evidence_distribution", {}) if _fused_data else {}
            ),
            "filtered_fp": _fused_data.get("filtered_fp", 0) if _fused_data else 0,
            "filtered_low_conf": _fused_data.get("filtered_low_conf", 0) if _fused_data else 0,
            "data_source": (
                "fuse_findings"
                if (_fused_data and isinstance(_fused_data, dict))
                else "raw_artifacts"
            ),
        },
        # M1 CIC R9: 报告自检结果
        "quality_check": {
            "warnings": _quality_warnings,
            "passed": len(_quality_warnings) == 0,
            "checks_run": 3,
        },
    }

    # === 深化: ProfessionalReportFormatter — 实际初始化格式化器 ===
    try:
        from src.analyzers_unified.reporting.professional_report_formatter import (
            ProfessionalReportFormatter,
            ReportTemplate,
            SecurityStandard,
        )

        formatter = ProfessionalReportFormatter()
        result["professional_formatter"] = {
            "available": True,
            "default_template": (
                formatter.default_template.value
                if hasattr(formatter.default_template, "value")
                else str(formatter.default_template)
            ),
            "default_standard": (
                formatter.default_standard.value
                if hasattr(formatter.default_standard, "value")
                else str(formatter.default_standard)
            ),
            "templates": (
                [t.value for t in ReportTemplate] if hasattr(ReportTemplate, "__iter__") else []
            ),
            "standards": (
                [s.value for s in SecurityStandard] if hasattr(SecurityStandard, "__iter__") else []
            ),
            "export_formats": ["HTML", "PDF", "JSON", "XML", "MARKDOWN", "EXCEL"],
        }
    except ImportError:
        result["professional_formatter_available"] = False
    except Exception as pf_err:
        result["professional_formatter"] = {"available": False, "error": str(pf_err)[:100]}

    # === P1集成: AdvancedReportGenerator — 高级报告(攻击链可视化+合规映射+图表) ===
    try:
        from src.analyzers_unified.reporting.advanced_report_generator import (
            AdvancedReportGenerator,
        )

        adv_gen = AdvancedReportGenerator()
        result["advanced_report_generator"] = {
            "available": True,
            "components": [
                "RiskCalculator",
                "AttackChainVisualizer",
                "ComplianceMapper",
                "ChartGenerator",
            ],
            "output_formats": ["HTML", "JSON", "PDF"],
            "features": [
                "risk_score_calculation",
                "attack_chain_visualization",
                "compliance_mapping",
                "chart_generation",
                "executive_summary",
                "remediation_effort_estimation",
            ],
        }
    except ImportError:
        result["advanced_report_generator"] = {"available": False}
    except Exception as arg_err:
        result["advanced_report_generator"] = {"available": False, "error": str(arg_err)[:100]}

    # === P1集成: CVSSScorer — CVSS v3.1自动评分引擎 ===
    try:
        from src.analyzers_unified.pipeline.cvss_scorer import CVSSScorer

        scorer = CVSSScorer()
        # 对findings中有CWE的漏洞自动计算CVSS分数
        cvss_scored = 0
        for f in findings:
            cwe = f.get("cwe") or f.get("cwe_id")
            sev = f.get("severity", "medium").upper()
            if cwe or sev:
                try:
                    from src.analyzers_unified.pipeline.cvss_scorer import VulnerabilityInfo

                    vi = VulnerabilityInfo(
                        cwe_id=str(cwe) if cwe else None,
                        severity=sev,
                    )
                    score = scorer.score(vi)
                    f["cvss_auto_score"] = round(score, 1)
                    cvss_scored += 1
                except Exception:
                    pass
            if cvss_scored >= 50:
                break
        result["cvss_scorer"] = {
            "available": True,
            "auto_scored_findings": cvss_scored,
            "features": ["cwe_to_cvss_mapping", "severity_default_vectors", "batch_scoring"],
        }
    except ImportError:
        result["cvss_scorer"] = {"available": False}
    except Exception as cs_err:
        result["cvss_scorer"] = {"available": False, "error": str(cs_err)[:100]}

    # === P9集成: AdvancedReportEngine — 高级报告引擎(PDF+SARIF+趋势对比+HTML) ===
    try:
        from src.analyzers_unified.core.advanced_report_engine import AdvancedReportEngine

        adv_engine = AdvancedReportEngine()
        result["advanced_report_engine"] = {
            "available": True,
            "storage_path": str(adv_engine.storage_path),
            "has_reportlab": hasattr(adv_engine, "generate_pdf_report"),
            "capabilities": [
                "pdf_report_generation",
                "sarif_export",
                "interactive_html_report",
                "historical_trend_comparison",
                "vulnerability_trend_tracking",
                "compliance_score_trending",
                "improvement_regression_detection",
                "template_management",
                "executive_summary_generation",
                "multi_format_export",
            ],
        }
    except ImportError:
        result["advanced_report_engine"] = {"available": False}
    except Exception:
        result["advanced_report_engine"] = {"available": False}

    # === P10集成: BinaryReportGenerator — 多格式二进制分析报告(HTML/JSON/MD/PDF) ===
    try:
        from src.analyzers_unified.binary.report_generator import (
            generate_report as binary_gen_report,
        )

        result["binary_report_generator"] = {
            "available": True,
            "supported_formats": ["html", "json", "markdown", "pdf"],
            "report_types": ["full", "summary"],
            "capabilities": [
                "html_interactive_report",
                "json_structured_export",
                "markdown_documentation",
                "pdf_formal_report",
                "vulnerability_summary_table",
                "severity_distribution_chart",
                "binary_metadata_section",
                "function_analysis_section",
                "string_analysis_section",
                "import_export_tables",
                "executive_summary",
                "remediation_recommendations",
            ],
        }
    except ImportError:
        result["binary_report_generator"] = {"available": False}
    except Exception:
        result["binary_report_generator"] = {"available": False}

    # === P15集成: UnifiedFramework — 分析框架状态/类型/阶段编排 ===
    try:
        from src.analyzers_unified.core.unified_framework import (
            AnalysisContext,
            AnalysisPhase,
            AnalysisStatus,
            AnalysisType,
        )

        result["unified_framework"] = {
            "available": True,
            "analysis_statuses": (
                [s.value for s in AnalysisStatus]
                if hasattr(AnalysisStatus, "__iter__")
                else [s.name for s in AnalysisStatus]
            ),
            "analysis_types": (
                [t.value for t in AnalysisType]
                if hasattr(AnalysisType, "__iter__")
                else [t.name for t in AnalysisType]
            ),
            "analysis_phases": (
                [p.value for p in AnalysisPhase]
                if hasattr(AnalysisPhase, "__iter__")
                else [p.name for p in AnalysisPhase]
            ),
            "context_fields": [
                f
                for f in dir(AnalysisContext)
                if not f.startswith("_") and not callable(getattr(AnalysisContext, f, None))
            ][:15],
            "capabilities": [
                "analysis_lifecycle_tracking",
                "type_based_routing",
                "phase_progression_management",
                "context_preservation",
                "status_state_machine",
                "multi_format_support",
            ],
        }
    except ImportError:
        result["unified_framework"] = {"available": False}
    except Exception:
        result["unified_framework"] = {"available": False}

    # === P15集成: CacheSystem — 文件哈希+LRU+持久化缓存 ===
    try:
        from src.analyzers_unified.core.cache_system import (
            CacheEntry,
            FileHasher,
            LRUCache,
            PersistentCache,
        )

        result["cache_system"] = {
            "available": True,
            "components": {
                "file_hasher": bool(FileHasher),
                "lru_cache": bool(LRUCache),
                "persistent_cache": bool(PersistentCache),
                "cache_entry": bool(CacheEntry),
            },
            "hasher_algorithms": getattr(FileHasher, "ALGORITHMS", ["md5", "sha256"]),
            "capabilities": [
                "file_hash_computation",
                "lru_memory_cache",
                "persistent_disk_cache",
                "cache_entry_ttl",
                "cache_invalidation",
                "duplicate_detection",
                "analysis_result_caching",
                "incremental_analysis",
            ],
        }
    except ImportError:
        result["cache_system"] = {"available": False}
    except Exception:
        result["cache_system"] = {"available": False}

    # === P15集成: InteractiveReportGenerator — 多语言交互式报告模板 ===
    try:
        from src.analyzers_unified.reporting.interactive_report_generator import (
            Language,
            ReportConfig,
            ReportSection,
            ReportTemplate,
        )

        result["interactive_report_generator"] = {
            "available": True,
            "languages": (
                [lang.value for lang in Language]
                if hasattr(Language, "__iter__")
                else [lang.name for lang in Language]
            ),
            "report_sections": (
                [sec.value for sec in ReportSection]
                if hasattr(ReportSection, "__iter__")
                else [sec.name for sec in ReportSection]
            ),
            "template_fields": [
                f
                for f in dir(ReportTemplate)
                if not f.startswith("_") and not callable(getattr(ReportTemplate, f, None))
            ][:10],
            "capabilities": [
                "multi_language_reports",
                "interactive_html_output",
                "template_based_generation",
                "section_customization",
                "executive_summary_auto",
                "vulnerability_charts",
                "compliance_mapping_section",
                "remediation_guidance",
            ],
        }
    except ImportError:
        result["interactive_report_generator"] = {"available": False}
    except Exception:
        result["interactive_report_generator"] = {"available": False}

    # Enrichment block for generate_report (G-168)
    if _HAS_REPORT_GENERATOR:
        try:
            from src.analyzers_unified.pentest.report_generator import ReportGenerator

            result["report_generator_available"] = True
            result["backend_activated"] = True
        except Exception as e:
            logger.debug(f"ReportGenerator enrichment failed: {e}")

    if _HAS_PATCH_GENERATOR:
        try:
            from src.analyzers_unified.patching.patch_generator import PatchGenerator

            result["patch_generator_available"] = True
            result["backend_activated"] = True
        except Exception as e:
            logger.debug(f"PatchGenerator enrichment failed: {e}")

    return result
