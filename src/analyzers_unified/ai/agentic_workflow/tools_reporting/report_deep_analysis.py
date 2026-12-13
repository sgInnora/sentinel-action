"""深度分析章节渲染器 — 从 tools_report_gen.py 拆分（T1，Cycle 1）。"""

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


def _render_deep_analysis_sections(md_lines: List[str], section_num: int) -> int:
    """渲染深度分析章节, 返回下一个可用的章节编号"""

    # ===== 恶意行为分析 =====
    malware_d = _safe_registry_get("detect_malware_behavior")
    evasion_d = _safe_registry_get("detect_evasion_techniques")
    anti_d = _safe_registry_get("fingerprint_anti_analysis")
    threat_d = _safe_registry_get("check_threat_intel")

    if any([malware_d, evasion_d, anti_d, threat_d]):
        md_lines.extend(
            [
                "---",
                "",
                f"## {_CN_SECTION_NUMS.get(section_num, str(section_num))}、恶意行为分析",
                "",
            ]
        )

        if malware_d:
            risk_score = malware_d.get("malware_risk_score", 0)
            behaviors = malware_d.get("behaviors_detected", {})
            family = malware_d.get("threat_family", {})
            ioc = malware_d.get("ioc", {})
            sig = malware_d.get("signature_detection", {})

            # M1 CIC R2: ATT&CK校准 — 当原始评分=0但有ATT&CK/行为检出时,提升下限
            if risk_score < 10.0:
                _calibration_boost = 0.0
                _cal_reasons = []
                # 行为检出下限
                if isinstance(behaviors, dict):
                    _detected_beh = sum(
                        1 for v in behaviors.values() if isinstance(v, dict) and v.get("detected")
                    )
                    if _detected_beh > 0:
                        _beh_floor = min(_detected_beh * 8.0, 50.0)
                        _calibration_boost = max(_calibration_boost, _beh_floor)
                        _cal_reasons.append(f"{_detected_beh}项行为检出")
                # 逃逸技术下限
                if evasion_d and isinstance(evasion_d, dict):
                    _evasion_count = evasion_d.get("total_techniques", 0)
                    if _evasion_count > 0:
                        _eva_floor = min(_evasion_count * 5.0, 30.0)
                        _calibration_boost = max(_calibration_boost, _eva_floor)
                        _cal_reasons.append(f"{_evasion_count}项逃逸技术")
                # 反分析技术下限
                if anti_d and isinstance(anti_d, dict):
                    _anti_count = len(anti_d.get("techniques", []))
                    if _anti_count > 0:
                        _anti_floor = min(_anti_count * 6.0, 25.0)
                        _calibration_boost = max(_calibration_boost, _anti_floor)
                        _cal_reasons.append(f"{_anti_count}项反分析")
                # CIC Fix6: 壳检测证据也应提升评分基线
                _packer_d = _safe_registry_get("detect_packer")
                if isinstance(_packer_d, dict) and _packer_d.get("is_packed"):
                    _packer_floor = 30.0
                    _packer_conf = _packer_d.get("confidence", 0)
                    if _packer_conf >= 0.7:
                        _packer_floor = 45.0
                    if _packer_d.get("stub_dex_confirmed"):
                        _packer_floor = max(_packer_floor, 50.0)
                    if _packer_d.get("has_encrypted_assets"):
                        _packer_floor = max(_packer_floor, 55.0)
                    _calibration_boost = max(_calibration_boost, _packer_floor)
                    _cal_reasons.append(
                        f"壳检测(type={_packer_d.get('packer_type', '?')}, conf={_packer_conf:.0%})"
                    )
                # Zero-Data anomaly提升
                if isinstance(behaviors, dict):
                    _zda = behaviors.get("zero_data_anomaly", {})
                    if isinstance(_zda, dict) and _zda.get("detected"):
                        _zda_floor = _zda.get("anomaly_score", 50)
                        _calibration_boost = max(_calibration_boost, float(_zda_floor))
                        _cal_reasons.append("Zero-Data异常")

                if _calibration_boost > risk_score:
                    risk_score = _calibration_boost
                    logger.info(
                        "恶意评分ATT&CK校准: 0→%.1f (%s)",
                        risk_score,
                        ", ".join(_cal_reasons),
                    )

            md_lines.append("### 恶意行为检测")
            md_lines.append("")
            md_lines.append(f"**恶意风险评分**: {risk_score:.1f}/100")
            # M1 Fix: 当行为评分与综合评分差距>40分时,添加协调说明
            _overall_risk = ArtifactRegistry.find("_report_risk_score")
            _overall_score = _overall_risk.get("score", 0) if isinstance(_overall_risk, dict) else 0
            if abs(_overall_score - risk_score) > 40:
                md_lines.append(
                    f"> **评分差异说明**: 综合风险评分({_overall_score:.0f})与行为引擎评分({risk_score:.0f})"
                    f"存在显著差异。综合评分基于全部findings的severity加权(含静态分析),"
                    f"行为评分仅反映动态行为检测结果。当动态分析未完全触发恶意行为时,"
                    f"两者会出现偏离。"
                )

            if sig and sig.get("is_malicious"):
                md_lines.append(
                    f"**签名匹配**: 恶意软件家族 `{sig.get('family', 'unknown')}` "
                    f"(类型: {sig.get('malware_type', 'unknown')}, "
                    f"置信度: {sig.get('confidence', 0):.0%})"
                )

            fam_name = ""
            if isinstance(family, dict):
                fam_name = family.get("family", family.get("name", ""))
            if fam_name and fam_name != "unknown":
                md_lines.append(f"**威胁家族**: {fam_name}")

            if isinstance(behaviors, dict) and behaviors:
                md_lines.append("")
                md_lines.append("| 行为类别 | 检测状态 | 详情 |")
                md_lines.append("|----------|----------|------|")
                for beh_name, beh_val in behaviors.items():
                    if isinstance(beh_val, dict):
                        detected = beh_val.get("detected", beh_val.get("found", False))
                        detail = beh_val.get("description", "")
                        if not detail and isinstance(beh_val.get("indicators"), list):
                            detail = ", ".join(str(i) for i in beh_val["indicators"][:3])
                        status = "**检测到**" if detected else "未检测到"
                        md_lines.append(f"| {beh_name} | {status} | {str(detail)[:100]} |")
                md_lines.append("")

            # P0 Fix: Payload深度行为分析详情
            _payload_beh = (
                behaviors.get("payload_analysis") if isinstance(behaviors, dict) else None
            )
            if isinstance(_payload_beh, dict) and _payload_beh.get("detected"):
                md_lines.append("### Payload行为深度分析")
                md_lines.append("")
                _cats = _payload_beh.get("categories", [])
                _chains = _payload_beh.get("behavior_chains", [])
                md_lines.append(f"从脱壳Payload源码中检出 **{len(_cats)}** 类恶意行为模式:")
                md_lines.append("")
                # 分类展示
                _CAT_DISPLAY = {
                    "crypto_usage": "加密API调用",
                    "crypto_key_mgmt": "密钥管理",
                    "aes_encryption": "AES加密",
                    "crypto_iv": "初始化向量",
                    "dynamic_code_loading": "动态代码加载",
                    "dynamic_class_load": "动态类加载",
                    "reflection_api": "反射API",
                    "reflection_invoke": "反射调用",
                    "command_exec": "命令执行",
                    "process_spawn": "进程创建",
                    "device_info_theft": "设备信息窃取",
                    "imei_theft": "IMEI窃取",
                    "imsi_theft": "IMSI窃取",
                    "sms_control": "短信控制",
                    "sms_send": "短信发送",
                    "network_comm": "网络通信",
                    "socket_comm": "Socket通信",
                    "audio_capture": "音频录制",
                    "media_capture": "媒体录制",
                    "location_access": "位置获取",
                    "camera_access": "摄像头",
                    "content_access": "内容访问",
                    "lifecycle_monitor": "生命周期监控",
                    "app_discovery": "应用发现",
                    "signature_check": "签名校验",
                    "data_encoding": "数据编码",
                    "file_write": "文件写入",
                    "file_read": "文件读取",
                    "archive_extract": "压缩包解压",
                    "screen_lock": "锁屏",
                    "wake_lock": "唤醒锁",
                    "persistence": "持久化",
                    "local_storage": "本地存储",
                }
                md_lines.append("| 恶意能力 | 分类 | 风险等级 |")
                md_lines.append("|----------|------|----------|")
                _HIGH_RISK = {
                    "command_exec",
                    "process_spawn",
                    "dynamic_code_loading",
                    "sms_send",
                    "imei_theft",
                    "imsi_theft",
                    "audio_capture",
                    "camera_access",
                    "screen_lock",
                    "aes_encryption",
                }
                _MED_RISK = {
                    "reflection_api",
                    "device_info_theft",
                    "sms_control",
                    "location_access",
                    "content_access",
                    "persistence",
                }
                for cat in sorted(_cats):
                    display = _CAT_DISPLAY.get(cat, cat)
                    risk = "HIGH" if cat in _HIGH_RISK else "MEDIUM" if cat in _MED_RISK else "LOW"
                    md_lines.append(f"| {display} | {cat} | {risk} |")
                md_lines.append("")

                if _chains:
                    md_lines.append("**攻击行为链 (Behavior Chains)**:")
                    md_lines.append("")
                    for chain_desc in _chains:
                        md_lines.append(f"- {chain_desc}")
                    md_lines.append("")

                md_lines.append(
                    f"**Payload行为风险评分**: {_payload_beh.get('risk_contribution', 0)}/95"
                )
                md_lines.append("")

            if isinstance(ioc, dict):
                ioc_items = []
                for ioc_type, ioc_vals in ioc.items():
                    if isinstance(ioc_vals, list):
                        for v in ioc_vals[:5]:
                            ioc_items.append((ioc_type, str(v)[:80]))
                if ioc_items:
                    md_lines.append("**IOC指标 (Indicators of Compromise)**:")
                    md_lines.append("")
                    md_lines.append("| 类型 | 值 |")
                    md_lines.append("|------|-----|")
                    for it, iv in ioc_items[:15]:
                        md_lines.append(f"| {it} | `{iv}` |")
                    md_lines.append("")

        if evasion_d:
            techniques = evasion_d.get(
                "detections", evasion_d.get("evasion_techniques", evasion_d.get("techniques", []))
            )
            md_lines.append("### 逃逸技术检测")
            md_lines.append("")
            if isinstance(techniques, list) and techniques:
                md_lines.append("| 技术 | 类型 | 严重度 | 描述 |")
                md_lines.append("|------|------|--------|------|")
                for t in techniques[:15]:
                    if isinstance(t, dict):
                        name = t.get("technique", t.get("name", "unknown"))
                        typ = t.get("type", t.get("category", "-"))
                        sev = t.get("severity", "medium")
                        desc = str(t.get("description", ""))[:80]
                        md_lines.append(f"| {name} | {typ} | {sev} | {desc} |")
                md_lines.append("")
            else:
                total = evasion_d.get(
                    "total_evasion_techniques",
                    evasion_d.get("total_evasion_count", evasion_d.get("total", 0)),
                )
                # M6 Fix: 交叉参考findings补正逃逸计数
                _evasion_keywords = {
                    "debugger_detection",
                    "anti_debug",
                    "emulator_detection",
                    "root_detection",
                    "anti_hook",
                    "anti_frida",
                    "anti_tampering",
                }
                _findings_evasion_count = 0
                _all_findings = ArtifactRegistry.find("fuse_findings")
                if isinstance(_all_findings, dict):
                    for _ff in _all_findings.get("fused_findings", []):
                        if isinstance(_ff, dict):
                            _ft = (_ff.get("title") or "").lower()
                            if any(kw in _ft for kw in _evasion_keywords):
                                _findings_evasion_count += 1
                if _findings_evasion_count > total:
                    total = _findings_evasion_count
                rating = evasion_d.get("evasion_rating", 0)
                risk = evasion_d.get("risk_level", "unknown")
                if total > 0 and risk == "unknown":
                    risk = "medium"
                risk_desc = evasion_d.get("risk_description", "")
                md_lines.append(
                    f"**逃逸技术数量**: {total} | **评级**: {rating} | **风险**: {risk}"
                )
                if risk_desc:
                    md_lines.append(f"  {risk_desc}")
                md_lines.append("")

        if anti_d:
            md_lines.append("### 反分析指纹")
            md_lines.append("")
            for key in [
                "anti_debug",
                "anti_emulator",
                "anti_root",
                "anti_frida",
                "anti_hook",
                "anti_tampering",
                "anti_vm",
            ]:
                val = anti_d.get(key)
                if isinstance(val, dict) and val.get("detected"):
                    methods = val.get("methods", val.get("techniques", []))
                    m_str = (
                        ", ".join(str(m) for m in methods[:5])
                        if isinstance(methods, list)
                        else str(methods)[:100]
                    )
                    md_lines.append(f"- **{key}**: {m_str}")
                elif isinstance(val, bool) and val:
                    md_lines.append(f"- **{key}**: 检测到")
            md_lines.append("")

        if threat_d:
            md_lines.append("### 威胁情报匹配")
            md_lines.append("")
            # check_threat_intel返回results dict或threat_matches list
            results = threat_d.get("results", {})
            matches = threat_d.get("threat_matches", threat_d.get("matches", []))
            if isinstance(results, dict) and results:
                nvd = results.get("nvd_cves", [])
                sdk_vulns = results.get("sdk_vulnerabilities", [])
                sha = results.get("sha256", "")
                if sha:
                    md_lines.append(f"**样本SHA256**: `{sha[:16]}...`")
                if isinstance(nvd, list) and nvd:
                    md_lines.append(f"**NVD CVE匹配**: {len(nvd)} 条")
                    for cve in nvd[:10]:
                        if isinstance(cve, dict):
                            cve_id = cve.get("cve_id", cve.get("id", ""))
                            desc = cve.get("description", "")[:80]
                            md_lines.append(f"  - `{cve_id}` {desc}")
                        elif isinstance(cve, str):
                            md_lines.append(f"  - `{cve}`")
                if isinstance(sdk_vulns, list) and sdk_vulns:
                    md_lines.append(f"**SDK漏洞**: {len(sdk_vulns)} 条")
                    for sv in sdk_vulns[:10]:
                        md_lines.append(f"  - {str(sv)[:100]}")
                if not nvd and not sdk_vulns:
                    md_lines.append("未匹配到已知NVD/SDK漏洞。")
            elif isinstance(matches, list) and matches:
                for m in matches[:10]:
                    if isinstance(m, dict):
                        src = m.get("source", "unknown")
                        name = m.get("name", m.get("malware_name", ""))
                        conf = m.get("confidence", 0)
                        md_lines.append(f"- [{src}] **{name}** (置信度: {conf})")
            else:
                md_lines.append("未匹配到已知威胁情报库记录。")
            md_lines.append("")

        section_num += 1

    # ===== 二进制与逆向分析 =====
    native_d = _safe_registry_get("analyze_native_libs")
    dex_deep_d = _safe_registry_get("analyze_dex_deep")
    jni_d = _safe_registry_get("analyze_jni_native_bridge") or _safe_registry_get(
        "analyze_jni_bridge_security"
    )
    symbols_d = _safe_registry_get("analyze_native_symbols_deep")
    binary_adv_d = _safe_registry_get("analyze_binary_advanced")
    packer_d = _safe_registry_get("detect_packer")
    unpack_d = _safe_registry_get("execute_auto_unpack")
    dex_d = _safe_registry_get("analyze_dex")

    if any([native_d, dex_deep_d, jni_d, symbols_d, binary_adv_d, packer_d, dex_d]):
        md_lines.extend(
            [
                "---",
                "",
                f"## {_CN_SECTION_NUMS.get(section_num, str(section_num))}、二进制与逆向分析",
                "",
            ]
        )

        if packer_d:
            md_lines.append("### 加壳检测")
            md_lines.append("")
            is_packed = packer_d.get("is_packed", False)
            packer_name = packer_d.get(
                "packer_type", packer_d.get("packer_name", packer_d.get("packer", "未检测到"))
            )
            confidence = packer_d.get("confidence", 0)
            # Method D覆盖: 当detect_packer未检测到但Method D成功脱壳时,使用Method D数据
            _method_d_payload = ArtifactRegistry.find("unpacked_payload")
            if (
                not is_packed
                and isinstance(_method_d_payload, dict)
                and _method_d_payload.get("success")
            ):
                _md_packer = _method_d_payload.get("packer_info", {})
                packer_name = _md_packer.get("name", _md_packer.get("id", packer_name))
                confidence = _method_d_payload.get("confidence", "HIGH")
                is_packed = True
            md_lines.append(
                f"**加壳状态**: {'已加壳 (' + str(packer_name) + ', 置信度: ' + str(confidence) + ')' if is_packed else '未检测到加壳'}"
            )
            indicators = packer_d.get("indicators", [])
            if isinstance(indicators, list) and indicators:
                md_lines.append(f"**检测指标**: {', '.join(str(i) for i in indicators[:5])}")
            if unpack_d:
                unpack_ok = unpack_d.get("success", unpack_d.get("unpack_success", False))
                total_dumped = unpack_d.get("total_dumped", 0)
                md_lines.append(
                    f"**自动脱壳**: {'成功 (' + str(total_dumped) + ' DEX)' if unpack_ok else '失败/未执行'}"
                )
            md_lines.append("")

        if native_d:
            md_lines.append("### Native库分析")
            md_lines.append("")
            libs = native_d.get("libraries", native_d.get("native_libraries", []))
            danger_total = native_d.get("r2_total_dangerous_funcs", 0)
            export_total = native_d.get("r2_total_exports", 0)
            if isinstance(libs, list) and libs:
                md_lines.append(
                    f"**总库数**: {len(libs)} | **危险函数**: {danger_total} | **导出函数**: {export_total}"
                )
                md_lines.append("")
                md_lines.append("| 库名 | 大小 | 架构 | 危险函数数 |")
                md_lines.append("|------|------|------|-----------|")
                for lib in libs[:20]:
                    if isinstance(lib, dict):
                        name = os.path.basename(str(lib.get("name", lib.get("path", "unknown"))))
                        size = lib.get("size", 0)
                        arch = lib.get("arch", lib.get("architecture", "-"))
                        danger = lib.get("dangerous_functions", lib.get("dangerous_count", 0))
                        size_s = (
                            f"{size / 1024:.0f}KB"
                            if isinstance(size, (int, float)) and size > 1024
                            else f"{size}B"
                        )
                        md_lines.append(f"| {name} | {size_s} | {arch} | {danger} |")
                md_lines.append("")

            danger_apis = native_d.get("dangerous_apis", native_d.get("r2_dangerous_details", []))
            if isinstance(danger_apis, list) and danger_apis:
                md_lines.append("**危险Native API调用**:")
                md_lines.append("")
                for api in danger_apis[:15]:
                    if isinstance(api, dict):
                        func = api.get("function", api.get("name", "unknown"))
                        alib = api.get("library", "")
                        md_lines.append(f"- `{func}` ({alib})")
                    elif isinstance(api, str):
                        md_lines.append(f"- `{api}`")
                md_lines.append("")

        if dex_d or dex_deep_d:
            dd = dex_deep_d or dex_d
            md_lines.append("### DEX深度分析")
            md_lines.append("")
            # 解析analyze_dex的analysis_result字段(可能是字符串化的dict)
            _ar = dd.get("analysis_result")
            if isinstance(_ar, str):
                try:
                    import json as _j

                    _ar = _j.loads(_ar)
                except Exception:
                    _ar = None
            if isinstance(_ar, dict):
                cls_cnt = _ar.get("total_classes", _ar.get("class_count", 0))
                mth_cnt = _ar.get("total_methods", _ar.get("method_count", 0))
            else:
                cls_cnt = dd.get("total_classes", dd.get("class_count", 0))
                mth_cnt = dd.get("total_methods", dd.get("method_count", 0))
            dex_cnt = dd.get("total_dex_count", dd.get("dex_count", 0))
            md_lines.append(
                f"**DEX文件数**: {dex_cnt} | **类数**: {cls_cnt} | **方法数**: {mth_cnt}"
            )

            suspicious = dd.get("suspicious_classes", dd.get("suspicious_code", []))
            if isinstance(suspicious, list) and suspicious:
                md_lines.append("  ")
                md_lines.append(f"**可疑类**: {len(suspicious)} 个")
                md_lines.append("")
                for s in suspicious[:10]:
                    if isinstance(s, dict):
                        nm = s.get("class_name", s.get("name", "unknown"))
                        reason = s.get("reason", s.get("description", ""))
                        md_lines.append(f"- `{nm}` — {str(reason)[:100]}")
                    elif isinstance(s, str):
                        md_lines.append(f"- `{s}`")

            reflection = dd.get("reflection_calls", [])
            if isinstance(reflection, list) and reflection:
                md_lines.append("")
                md_lines.append(f"**反射调用**: {len(reflection)} 处")
                for r in reflection[:5]:
                    md_lines.append(f"  - `{str(r)[:100]}`")

            dyn_load = dd.get("dynamic_class_loading", dd.get("dynamic_loading", []))
            if isinstance(dyn_load, list) and dyn_load:
                md_lines.append(f"**动态类加载**: {len(dyn_load)} 处")
                for d in dyn_load[:5]:
                    md_lines.append(f"  - `{str(d)[:100]}`")
            md_lines.append("")

        if jni_d:
            bridges = jni_d.get("jni_bridges", jni_d.get("bridges", []))
            if isinstance(bridges, list) and bridges:
                md_lines.append("### JNI桥接分析")
                md_lines.append("")
                md_lines.append(f"**JNI桥接点**: {len(bridges)} 个")
                md_lines.append("")
                md_lines.append("| Java方法 | Native函数 | 风险 |")
                md_lines.append("|----------|-----------|------|")
                for b in bridges[:15]:
                    if isinstance(b, dict):
                        java = str(b.get("java_method", b.get("java", "unknown")))[:40]
                        native = str(b.get("native_function", b.get("native", "unknown")))[:40]
                        risk = b.get("risk", b.get("severity", "-"))
                        md_lines.append(f"| `{java}` | `{native}` | {risk} |")
                md_lines.append("")

        if symbols_d:
            exports = symbols_d.get("exported_symbols", symbols_d.get("exports", []))
            imports = symbols_d.get("imported_symbols", symbols_d.get("imports", []))
            danger_syms = symbols_d.get("dangerous_symbols", [])
            md_lines.append("### 符号深度分析")
            md_lines.append("")
            md_lines.append(
                f"**导出符号**: {len(exports) if isinstance(exports, list) else 0} | "
                f"**导入符号**: {len(imports) if isinstance(imports, list) else 0}"
            )
            if isinstance(danger_syms, list) and danger_syms:
                md_lines.append(f"**危险符号**: {len(danger_syms)} 个")
                md_lines.append("")
                for s in danger_syms[:10]:
                    if isinstance(s, dict):
                        md_lines.append(f"- `{s.get('name', s.get('symbol', str(s)))[:80]}`")
                    else:
                        md_lines.append(f"- `{str(s)[:80]}`")
            md_lines.append("")

        section_num += 1

    # ===== 加密与混淆分析 =====
    enc_d = _safe_registry_get("analyze_encryption")
    crypto_d = _safe_registry_get("analyze_cryptoscope")
    obf_d = _safe_registry_get("classify_obfuscation_level")
    weak_d = _safe_registry_get("detect_weak_cryptography_usage")
    keygen_d = _safe_registry_get("analyze_keygen_mechanism")

    if any([enc_d, crypto_d, obf_d, weak_d, keygen_d]):
        md_lines.extend(
            [
                "---",
                "",
                f"## {_CN_SECTION_NUMS.get(section_num, str(section_num))}、加密与混淆分析",
                "",
            ]
        )

        crypto_src = enc_d or crypto_d
        if crypto_src:
            md_lines.append("### 加密方法分析")
            md_lines.append("")
            methods = crypto_src.get(
                "crypto_algorithms",
                crypto_src.get("encryption_methods", crypto_src.get("methods", [])),
            )
        else:
            # M1 CIC R3: 空白章节标注
            md_lines.append("### 加密方法分析")
            md_lines.append("")
            md_lines.append(
                "> 加密分析工具未执行或无输出。建议手动执行 `analyze_encryption` 工具补充分析。"
            )
            md_lines.append("")
            methods = []
            if isinstance(methods, list) and methods:
                md_lines.append("| 算法 | 密钥长度 | 模式 | 安全性 |")
                md_lines.append("|------|----------|------|--------|")
                for m in methods[:15]:
                    if isinstance(m, dict):
                        algo = m.get("algorithm", m.get("name", "unknown"))
                        kl = m.get("key_length", m.get("key_size", "-"))
                        mode = m.get("mode", "-")
                        secure = "安全" if m.get("secure", True) else "**不安全**"
                        md_lines.append(f"| {algo} | {kl} | {mode} | {secure} |")
                md_lines.append("")

            # ssl_issues/insecure_practices
            ssl_issues = crypto_src.get("ssl_issues", [])
            insecure = crypto_src.get("insecure_practices", [])
            if isinstance(ssl_issues, list) and ssl_issues:
                md_lines.append(f"**SSL问题**: {len(ssl_issues)} 个")
                for si in ssl_issues[:5]:
                    if isinstance(si, dict):
                        md_lines.append(
                            f"  - {si.get('description', si.get('issue', str(si)))[:100]}"
                        )
                    else:
                        md_lines.append(f"  - {str(si)[:100]}")
                md_lines.append("")
            if isinstance(insecure, list) and insecure:
                md_lines.append(f"**不安全实践**: {len(insecure)} 个")
                for ip in insecure[:5]:
                    if isinstance(ip, dict):
                        md_lines.append(
                            f"  - {ip.get('description', ip.get('issue', str(ip)))[:100]}"
                        )
                    else:
                        md_lines.append(f"  - {str(ip)[:100]}")
                md_lines.append("")

            hk = crypto_src.get("hardcoded_keys", [])
            if isinstance(hk, list) and hk:
                md_lines.append(f"**硬编码密钥**: {len(hk)} 个")
                for k in hk[:5]:
                    loc = k.get("location", k.get("class", "")) if isinstance(k, dict) else str(k)
                    md_lines.append(f"  - 位置: `{str(loc)[:80]}`")
                md_lines.append("")

        if obf_d:
            md_lines.append("### 混淆分析")
            md_lines.append("")
            level = obf_d.get(
                "protection_level", obf_d.get("obfuscation_level", obf_d.get("level", "unknown"))
            )
            score = obf_d.get("protection_score", obf_d.get("obfuscation_score", 0))
            techs = obf_d.get(
                "detected_techniques",
                obf_d.get("techniques", obf_d.get("obfuscation_techniques", [])),
            )
            level_desc = obf_d.get("protection_level_description", "")
            md_lines.append(f"**混淆级别**: {level} (评分: {score})")
            if level_desc:
                md_lines.append(f"  {level_desc}")
            strategy = obf_d.get("recommended_strategy", "")
            if strategy:
                md_lines.append(f"**推荐策略**: {strategy}")
            if isinstance(techs, list) and techs:
                md_lines.append("")
                md_lines.append("| 技术 | 类型 | 置信度 | 描述 |")
                md_lines.append("|------|------|--------|------|")
                for t in techs[:10]:
                    if isinstance(t, dict):
                        nm = t.get("name", t.get("technique", "unknown"))
                        typ = t.get("type", "-")
                        conf = t.get("confidence", 0)
                        desc = str(t.get("description", ""))[:60]
                        md_lines.append(f"| {nm} | {typ} | {conf:.0%} | {desc} |")
                    elif isinstance(t, str):
                        md_lines.append(f"| {t} | - | - | - |")
                md_lines.append("")
            # 反混淆策略建议
            deobf = obf_d.get("deobfuscation_strategies", [])
            if isinstance(deobf, list) and deobf:
                md_lines.append("**脱混淆建议**:")
                for d in deobf[:3]:
                    md_lines.append(f"  - {str(d)[:100]}")
            md_lines.append("")

        if weak_d:
            weak_items = weak_d.get("weak_crypto", weak_d.get("findings", weak_d.get("issues", [])))
            if isinstance(weak_items, list) and weak_items:
                md_lines.append("### 弱加密检测")
                md_lines.append("")
                for w in weak_items[:10]:
                    if isinstance(w, dict):
                        algo = w.get("algorithm", w.get("name", "unknown"))
                        loc = w.get("location", w.get("class", ""))
                        issue = w.get("issue", w.get("description", ""))
                        md_lines.append(f"- **{algo}** at `{str(loc)[:60]}` — {str(issue)[:80]}")
                md_lines.append("")

        section_num += 1

    # ===== 网络与协议分析 =====
    net_d = _safe_registry_get("analyze_network_protocol")
    proto_d = _safe_registry_get("detect_app_protocol")
    pin_d = _safe_registry_get("verify_cert_pinning")
    ct_d = _safe_registry_get("analyze_certificate_transparency")
    tls_d = _safe_registry_get("audit_tls_certificate_security")
    api_ep_d = _safe_registry_get("discover_api_endpoints")
    cloud_d = _safe_registry_get("detect_cloud_baas_security")

    if any([net_d, proto_d, pin_d, ct_d, tls_d, api_ep_d, cloud_d]):
        md_lines.extend(
            [
                "---",
                "",
                f"## {_CN_SECTION_NUMS.get(section_num, str(section_num))}、网络与协议分析",
                "",
            ]
        )

        if net_d:
            md_lines.append("### 网络协议检测")
            md_lines.append("")
            protocols = net_d.get("protocols", net_d.get("detected_protocols", []))
            if isinstance(protocols, list) and protocols:
                md_lines.append("| 协议 | 端口 | 加密 | 风险 |")
                md_lines.append("|------|------|------|------|")
                for p in protocols[:15]:
                    if isinstance(p, dict):
                        nm = p.get("protocol", p.get("name", "unknown"))
                        port = p.get("port", "-")
                        enc = "是" if p.get("encrypted") else "否"
                        risk = p.get("risk", p.get("severity", "-"))
                        md_lines.append(f"| {nm} | {port} | {enc} | {risk} |")
                md_lines.append("")

            c2 = net_d.get("c2_indicators", net_d.get("c2", net_d.get("callback_urls", [])))
            if c2:
                md_lines.append("**C2/回调指标**:")
                md_lines.append("")
                if isinstance(c2, list):
                    for c in c2[:10]:
                        md_lines.append(f"- `{str(c)[:100]}`")
                elif isinstance(c2, dict):
                    for k, v in list(c2.items())[:10]:
                        md_lines.append(f"- {k}: `{str(v)[:80]}`")
                md_lines.append("")

        if api_ep_d:
            # discover_api_endpoints返回嵌套结构: endpoints: {endpoints: [], total_endpoints: N, ...}
            _ep_outer = api_ep_d.get("endpoints", api_ep_d.get("discovered_endpoints", []))
            if isinstance(_ep_outer, dict):
                endpoints = _ep_outer.get("endpoints", [])
                ep_total = _ep_outer.get(
                    "total_endpoints", len(endpoints) if isinstance(endpoints, list) else 0
                )
                unique_hosts = _ep_outer.get("unique_hosts", [])
            else:
                endpoints = _ep_outer if isinstance(_ep_outer, list) else []
                ep_total = len(endpoints)
                unique_hosts = []
            if isinstance(endpoints, list) and endpoints:
                md_lines.append("### API端点发现")
                md_lines.append("")
                md_lines.append(f"**发现端点数**: {len(endpoints)}")
                md_lines.append("")
                md_lines.append("| URL | 方法 | 认证 |")
                md_lines.append("|-----|------|------|")
                for ep in endpoints[:20]:
                    if isinstance(ep, dict):
                        url = str(ep.get("url", ep.get("endpoint", "")))[:60]
                        method = ep.get("method", "GET")
                        auth = "是" if ep.get("auth_required") else "否"
                        md_lines.append(f"| `{url}` | {method} | {auth} |")
                    elif isinstance(ep, str):
                        md_lines.append(f"| `{ep[:60]}` | - | - |")
                md_lines.append("")

        if pin_d:
            md_lines.append("### SSL/TLS Pinning")
            md_lines.append("")
            pinned = pin_d.get(
                "has_ssl_pinning", pin_d.get("pinning_implemented", pin_d.get("has_pinning", False))
            )
            sec_level = pin_d.get("security_level", "")
            has_nsc = pin_d.get("has_network_security_config", False)
            md_lines.append(f"**Pinning状态**: {'已实现' if pinned else '**未实现**'}")
            if sec_level:
                md_lines.append(f"**安全级别**: {sec_level}")
            md_lines.append(f"**NetworkSecurityConfig**: {'有' if has_nsc else '无'}")
            issues = pin_d.get("findings", pin_d.get("pinning_issues", pin_d.get("issues", [])))
            if isinstance(issues, list) and issues:
                for iss in issues[:5]:
                    desc = (
                        iss.get("description", iss.get("issue", str(iss)))
                        if isinstance(iss, dict)
                        else str(iss)
                    )
                    md_lines.append(f"- {str(desc)[:100]}")
            # native_cert_analyzer子数据
            nca = pin_d.get("native_cert_analyzer", {})
            if isinstance(nca, dict):
                sec_issues = nca.get("security_issues", [])
                if isinstance(sec_issues, list) and sec_issues:
                    md_lines.append("")
                    md_lines.append("**证书安全问题**:")
                    for si in sec_issues[:5]:
                        if isinstance(si, dict):
                            sev = si.get("severity", "info")
                            desc = si.get("description", "")
                            md_lines.append(f"- [{sev}] {str(desc)[:100]}")
            md_lines.append("")

        if ct_d:
            ct_issues = ct_d.get("risk_factors", ct_d.get("issues", ct_d.get("findings", [])))
            if isinstance(ct_issues, list) and ct_issues:
                md_lines.append("### 证书透明度")
                md_lines.append("")
                for ci in ct_issues[:5]:
                    if isinstance(ci, dict):
                        md_lines.append(
                            f"- [{ci.get('severity', 'info')}] {ci.get('title', ci.get('description', ''))}"
                        )
                md_lines.append("")

        if cloud_d:
            cloud_providers = cloud_d.get("cloud_providers_detected", [])
            cloud_misconf = cloud_d.get(
                "misconfigurations",
                cloud_d.get("issues", cloud_d.get("findings", cloud_d.get("risks", []))),
            )
            cloud_creds = cloud_d.get("credentials_found", [])
            cloud_eps = cloud_d.get("endpoints_discovered", [])
            cloud_risk = cloud_d.get("risk_level", cloud_d.get("risk", "unknown"))
            cloud_score = cloud_d.get("risk_score", 0)
            if any([cloud_providers, cloud_misconf, cloud_creds, cloud_eps]):
                md_lines.append("### 云/BaaS安全")
                md_lines.append("")
                md_lines.append(f"**风险等级**: {cloud_risk} ({cloud_score}/100)")
                if isinstance(cloud_providers, list) and cloud_providers:
                    md_lines.append(
                        f"**检测到云服务**: {', '.join(str(p) for p in cloud_providers[:10])}"
                    )
                if isinstance(cloud_creds, list) and cloud_creds:
                    md_lines.append(f"**泄露凭证**: {len(cloud_creds)} 个")
                if isinstance(cloud_eps, list) and cloud_eps:
                    md_lines.append(f"**云端点**: {len(cloud_eps)} 个")
                if isinstance(cloud_misconf, list) and cloud_misconf:
                    md_lines.append("")
                    for ci in cloud_misconf[:10]:
                        if isinstance(ci, dict):
                            svc = ci.get("service", ci.get("provider", ""))
                            desc = ci.get("description", ci.get("issue", ""))
                            md_lines.append(f"- **{svc}**: {str(desc)[:100]}")
                md_lines.append("")

        section_num += 1

    # ===== 动态分析与运行时检测 =====
    rasp_d = _safe_registry_get("adaptive_rasp_bypass")
    bypass_d = _safe_registry_get("generate_anti_detection_bypass")
    root_d = _safe_registry_get("detect_root_emulator_detection") or _safe_registry_get(
        "audit_root_emulator_detection"
    )
    ipc_d = _safe_registry_get("analyze_ipc_attack_surface")

    if any([rasp_d, bypass_d, root_d, ipc_d]):
        md_lines.extend(
            [
                "---",
                "",
                f"## {_CN_SECTION_NUMS.get(section_num, str(section_num))}、动态分析与运行时检测",
                "",
            ]
        )

        if rasp_d:
            md_lines.append("### RASP绕过分析")
            md_lines.append("")
            bypass_ok = rasp_d.get("bypass_success", False)
            techs = rasp_d.get("bypass_techniques", rasp_d.get("techniques_used", []))
            md_lines.append(f"**绕过状态**: {'成功' if bypass_ok else '未成功/未执行'}")
            if isinstance(techs, list) and techs:
                for t in techs[:10]:
                    md_lines.append(f"- {str(t)[:100]}")
            md_lines.append("")

        if bypass_d:
            md_lines.append("### 反检测绕过策略")
            md_lines.append("")
            # generate_anti_detection_bypass实际字段: layers_activated, script_content, binary_patch_engine
            layers = bypass_d.get("layers_activated", bypass_d.get("layers_requested", []))
            script_content = bypass_d.get("script_content", "")
            script_size = bypass_d.get("script_size_bytes", 0)
            injection = bypass_d.get("injection_point", "")
            packer_notes = bypass_d.get("packer_notes", "")
            bpe = bypass_d.get("binary_patch_engine", {})
            # 兼容旧格式
            strategies = bypass_d.get("bypass_strategies", bypass_d.get("strategies", []))

            if isinstance(layers, list) and layers:
                md_lines.append(f"**绕过层数**: {len(layers)} | **注入点**: {injection}")
                md_lines.append(f"**激活层**: {', '.join(str(l) for l in layers)}")
                if packer_notes:
                    md_lines.append(f"**壳分析**: {packer_notes}")
            elif isinstance(strategies, list) and strategies:
                for s in strategies[:10]:
                    if isinstance(s, dict):
                        nm = s.get("name", s.get("technique", "unknown"))
                        tgt = s.get("target", "")
                        md_lines.append(f"- **{nm}**: {str(tgt)[:80]}")
                    elif isinstance(s, str):
                        md_lines.append(f"- {s}")

            if isinstance(bpe, dict) and bpe.get("available"):
                total_rules = bpe.get("total_rules", 0)
                replacements = bpe.get("key_replacements", {})
                md_lines.append("")
                md_lines.append(f"**二进制Patch引擎**: {total_rules} 条规则")
                if isinstance(replacements, dict) and replacements:
                    for k, v in list(replacements.items())[:5]:
                        md_lines.append(f"  - `{k}` — {v}")

            if script_content and script_size > 0:
                md_lines.append(f"**Frida脚本**: {script_size} 字节")
            md_lines.append("")

        if root_d:
            md_lines.append("### Root/模拟器检测能力")
            md_lines.append("")
            has_root = root_d.get("root_detection", root_d.get("has_root_detection", False))
            has_emu = root_d.get("emulator_detection", root_d.get("has_emulator_detection", False))
            md_lines.append(f"**Root检测**: {'已实现' if has_root else '未实现'}")
            md_lines.append(f"**模拟器检测**: {'已实现' if has_emu else '未实现'}")
            methods = root_d.get("detection_methods", [])
            if isinstance(methods, list) and methods:
                for m in methods[:10]:
                    md_lines.append(f"  - {str(m)[:80]}")
            md_lines.append("")

        if ipc_d:
            # analyze_ipc_attack_surface实际字段: ipc_findings{exported_activities/services/receivers/...}, stats
            ipc_findings = ipc_d.get("ipc_findings", {})
            ipc_stats = ipc_d.get("stats", {})
            surfaces = ipc_d.get("attack_surfaces", ipc_d.get("ipc_risks", []))

            if isinstance(ipc_findings, dict) and ipc_findings:
                high_risk = ipc_findings.get("high_risk_surfaces", [])
                exp_act = ipc_findings.get("exported_activities", [])
                exp_svc = ipc_findings.get("exported_services", [])
                exp_rcv = ipc_findings.get("exported_receivers", [])
                providers = ipc_findings.get("content_providers", [])
                deeplinks = ipc_findings.get("deep_links", [])

                md_lines.append("### IPC攻击面")
                md_lines.append("")
                if isinstance(ipc_stats, dict):
                    md_lines.append(
                        f"**导出Activity**: {ipc_stats.get('exported_activities', len(exp_act))} | "
                        f"**导出Service**: {ipc_stats.get('exported_services', len(exp_svc))} | "
                        f"**导出Receiver**: {ipc_stats.get('exported_receivers', len(exp_rcv))} | "
                        f"**高风险**: {ipc_stats.get('high_risk_total', len(high_risk))}"
                    )
                md_lines.append("")

                # 显示高风险组件(限制数量)
                _hr_list = high_risk if isinstance(high_risk, list) else []
                if not _hr_list and isinstance(exp_act, list):
                    _hr_list = [
                        a for a in exp_act if isinstance(a, dict) and a.get("risk_level") == "high"
                    ]
                if _hr_list:
                    md_lines.append("| 组件 | 风险 | 原因 | PoC |")
                    md_lines.append("|------|------|------|-----|")
                    for s in _hr_list[:15]:
                        if isinstance(s, dict):
                            comp = (
                                str(s.get("name", "")).split(".")[-1]
                                if s.get("name")
                                else "unknown"
                            )
                            risk = s.get("risk_level", "-")
                            reasons = s.get("risk_reasons", [])
                            reason_str = (
                                reasons[0][:60] if isinstance(reasons, list) and reasons else ""
                            )
                            poc = str(s.get("poc_hint", ""))[:50]
                            md_lines.append(f"| `{comp}` | {risk} | {reason_str} | `{poc}` |")
                    md_lines.append("")
            elif isinstance(surfaces, list) and surfaces:
                md_lines.append("### IPC攻击面")
                md_lines.append("")
                md_lines.append(f"**IPC攻击面数**: {len(surfaces)}")
                md_lines.append("")
                for s in surfaces[:10]:
                    if isinstance(s, dict):
                        comp = s.get("component", s.get("name", "unknown"))
                        risk = s.get("risk", s.get("severity", "-"))
                        desc = s.get("description", "")
                        md_lines.append(f"- `{comp}` [{risk}] {str(desc)[:80]}")
                md_lines.append("")

        section_num += 1

    # ===== 其他安全审计结果汇总 =====
    # 收集所有audit_*工具的结果
    _audit_tools = [
        ("audit_webview_security", "WebView安全"),
        ("audit_deeplink_security", "DeepLink安全"),
        ("audit_backup_security", "备份安全"),
        ("audit_biometric_implementation", "生物识别"),
        ("audit_content_provider_security", "ContentProvider安全"),
        ("audit_permission_over_request", "权限过度请求"),
        ("audit_tls_certificate_security", "TLS证书安全"),
        ("audit_activity_manager_security", "ActivityManager安全"),
        ("audit_vpn_service_security", "VPN服务安全"),
        ("audit_notification_listener_security", "通知监听安全"),
        ("audit_device_admin_mdm_abuse", "设备管理器滥用"),
        ("audit_android_hardening", "Android加固"),
    ]
    audit_results = []
    for tool_name, label in _audit_tools:
        d = _safe_registry_get(tool_name)
        if d:
            risk = d.get("risk_level", d.get("risk", d.get("severity", "info")))
            issues_count = len(d.get("issues", d.get("findings", d.get("vulnerabilities", []))))
            passed = d.get("passed", d.get("compliant", None))
            audit_results.append((label, tool_name, risk, issues_count, passed))

    if audit_results:
        md_lines.extend(
            [
                "---",
                "",
                f"## {_CN_SECTION_NUMS.get(section_num, str(section_num))}、安全审计汇总",
                "",
            ]
        )
        md_lines.append("| 审计项 | 工具 | 风险 | 问题数 | 状态 |")
        md_lines.append("|--------|------|------|--------|------|")
        for label, tname, risk, cnt, passed in audit_results:
            status = (
                "PASS"
                if (passed is True or cnt == 0)
                else "FAIL"
                if (passed is False or cnt > 0)
                else "-"
            )
            md_lines.append(f"| {label} | `{tname}` | {risk} | {cnt} | {status} |")
        md_lines.append("")
        section_num += 1

    return section_num
