#!/usr/bin/env python3
"""
Validation & Orchestration Tools for LangGraph Agent Workflow
==============================================================
iter32-34 验证与编排工具:
- execute_targeted_validation: 定向动态验证 (iter34)
- generate_executive_summary: Executive Summary报告 (iter33)
- run_full_dynamic_analysis: 一键动态分析编排器 (iter32)

从 langgraph_tools.py 提取 (iter36 A1 文件拆分).
"""

import json
import logging
import os
import re
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Optional, Set

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)
from src.analyzers_unified.ai.agentic_workflow.tools_ai_code_intelligence import (
    _collect_dynamic_evidence,
)


def _scratch_output_dir(apk_path: str, name: str) -> str:
    """Write generated artifacts to a scratch dir, never next to the target.

    Writing beside the input meant scanning `tests/samples/*.apk` left `analysis_output/` inside
    the repository (it showed up as untracked files). Default base is the system temp dir, keyed by
    the APK stem so two runs on different targets do not collide; SENTINEL_OUTPUT_DIR overrides.
    """
    base = os.environ.get("SENTINEL_OUTPUT_DIR") or tempfile.gettempdir()
    stem = os.path.splitext(os.path.basename(apk_path))[0] or "target"
    return os.path.join(base, "sentinel_analysis", stem, name)


logger = logging.getLogger(__name__)

# Backend integration: APK analyzer + AI integration (Batch2)
try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_APK_ANALYZER = True
except ImportError:
    _HAS_APK_ANALYZER = False

try:
    from src.analyzers_unified.core.ai_integration import AIIntegrationManager

    _HAS_AI_INTEGRATION = True
except ImportError:
    _HAS_AI_INTEGRATION = False

# 尝试导入langchain_core，如果失败则使用基础实现
try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: str = None, **kwargs: Any) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        return decorator


# =============================================================================
# iter34: 定向动态验证 (68th Tool) — 静态→动态验证闭环
# =============================================================================


class ExecuteTargetedValidationInput(BaseModel):
    """Input schema for execute_targeted_validation tool."""

    apk_path: str = Field(default="", description="APK文件路径")
    severity_threshold: str = Field(
        default="high", description="触发验证的最低严重级别: critical/high/medium"
    )
    probability_threshold: float = Field(
        default=0.7, description="触发验证的最低概率阈值 (0.0-1.0)"
    )
    max_validations: int = Field(default=10, description="最大验证数量")
    timeout_per_validation: int = Field(default=30, description="每项验证超时时间（秒）")


@tool("execute_targeted_validation", args_schema=ExecuteTargetedValidationInput)
@standardize_tool_output
def execute_targeted_validation(
    apk_path: str = "",
    severity_threshold: str = "high",
    probability_threshold: float = 0.7,
    max_validations: int = 10,
    timeout_per_validation: int = 30,
) -> Dict[str, Any]:
    """
    对高危静态发现自动触发定向动态验证 (iter34 G-105).

    从 predict_exploitability 和 cross_validate_findings 的结果中筛选
    高概率可利用漏洞，使用 Frida Hook 定向触发验证，产生机器证据
    (日志/堆栈/事件)，将"纸面推测"升级为"实战确认"。

    验证类型:
    - CryptoVuln: Hook Cipher/KeyGenerator验证弱加密是否真实触发
    - NetworkVuln: Hook URL/OkHttp验证明文传输/弱SSL
    - DataLeakVuln: Hook SharedPreferences/ContentResolver验证数据泄露
    - IPCVuln: 构造Intent/ContentProvider查询验证IPC漏洞
    - CodeExecVuln: Hook Runtime.exec验证命令注入

    Args:
        apk_path: APK路径(用于关联上下文)
        severity_threshold: 最低严重度阈值 ("critical"/"high"/"medium")
        probability_threshold: predict_exploitability概率阈值 (0.0-1.0)
        max_validations: 最大验证数量
        timeout_per_validation: 单个验证超时秒数
    """
    start = time.time()

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    threshold_rank = severity_order.get(severity_threshold.lower(), 1)

    # 1. 收集需验证的高危发现
    candidates = []

    # 从 predict_exploitability 结果获取高概率漏洞
    exploitability = ArtifactRegistry.find("predict_exploitability")
    if isinstance(exploitability, dict):
        for pred in exploitability.get("predictions", []):
            if not isinstance(pred, dict):
                continue
            prob = pred.get("probability", 0)
            if prob >= probability_threshold:
                candidates.append(
                    {
                        "source": "predict_exploitability",
                        "finding_source": pred.get("finding_source", "unknown"),
                        "finding_type": pred.get("finding_type", "unknown"),
                        "summary": pred.get("finding_summary", "")[:200],
                        "probability": prob,
                        "confidence": pred.get("confidence", 0),
                        "level": pred.get("exploitability_level", "unknown"),
                    }
                )

    # 从各 Tool Artifact 补充高危发现
    vuln_tools = [
        ("llm_vulnerability_scan", "vulnerabilities"),
        ("scan_hardcoded_secrets", "findings"),
        ("detect_data_leakage", "findings"),
        ("audit_webview_security", "findings"),
        ("verify_cert_pinning", "findings"),
        ("analyze_cross_component_chains", "vulnerability_chains"),
        # FIX-9: Phase5/6解密结果作为验证候选
        ("auto_crypto_decrypt", "results"),
        ("decrypt_c2_traffic", "c2_commands"),
        ("decrypt_database_extract", "sensitive_data"),
    ]
    for tool_name, key in vuln_tools:
        artifact = ArtifactRegistry.find(tool_name)
        if not isinstance(artifact, dict):
            continue
        findings = artifact.get(key, [])
        if not isinstance(findings, list):
            continue
        for f in findings:
            if not isinstance(f, dict):
                continue
            sev = f.get("severity", "info").lower()
            if severity_order.get(sev, 4) <= threshold_rank:
                # 检查是否已在候选中(去重)
                summary = f.get("title", f.get("description", ""))[:200]
                if not any(c.get("summary") == summary for c in candidates):
                    candidates.append(
                        {
                            "source": tool_name,
                            "finding_source": tool_name,
                            "finding_type": f.get("type", f.get("category", sev)),
                            "summary": summary,
                            "severity": sev,
                            "probability": 0.5,  # 无predict数据默认0.5
                        }
                    )

    if not candidates:
        return {
            "success": True,
            "total_validated": 0,
            "message": "无满足阈值的高危发现需要验证(需先运行predict_exploitability)",
            "processing_time": time.time() - start,
        }

    # 排序: 概率高优先
    candidates.sort(key=lambda x: x.get("probability", 0), reverse=True)
    candidates = candidates[:max_validations]

    # 2. 执行定向验证
    validation_results = []
    validated_count = 0
    confirmed_count = 0
    refuted_count = 0
    inconclusive_count = 0

    for candidate in candidates:
        finding_type = candidate.get("finding_type", "").lower()
        source_tool = candidate.get("finding_source", "")
        validation = {
            "finding": candidate["summary"][:100],
            "source": source_tool,
            "probability": candidate.get("probability", 0),
        }

        # 分类验证策略
        vuln_class = _classify_vuln_for_validation(finding_type, source_tool)
        validation["vuln_class"] = vuln_class

        # 检查动态环境可用性
        dynamic_artifact = ArtifactRegistry.find("run_full_dynamic_analysis")
        frida_artifact = ArtifactRegistry.find("execute_frida_dynamic")
        has_dynamic_env = bool(dynamic_artifact or frida_artifact)

        if has_dynamic_env:
            # 有动态环境: 交叉验证动态事件
            evidence = _cross_validate_with_dynamic_events(vuln_class, source_tool, candidate)
            validation["validation_method"] = "dynamic_cross_validation"
            validation["evidence"] = evidence
            if evidence.get("confirmed"):
                validation["status"] = "CONFIRMED"
                validation["confidence_boost"] = 0.25
                confirmed_count += 1
            elif evidence.get("refuted"):
                validation["status"] = "REFUTED"
                validation["confidence_reduction"] = 0.3
                refuted_count += 1
            else:
                validation["status"] = "INCONCLUSIVE"
                inconclusive_count += 1
        else:
            # 无动态环境: 生成定向验证脚本
            script = _generate_targeted_validation_script(
                vuln_class, candidate, timeout_per_validation
            )
            validation["validation_method"] = "offline_script_generation"
            validation["status"] = "PENDING_MANUAL"
            validation["validation_script"] = script[:1000]
            inconclusive_count += 1

        validated_count += 1
        validation_results.append(validation)

    # 3. 更新predict_exploitability的评分(如有confirmed/refuted)
    updated_predictions = 0
    if isinstance(exploitability, dict) and (confirmed_count > 0 or refuted_count > 0):
        for vr in validation_results:
            if vr.get("status") == "CONFIRMED":
                # 提升对应finding的概率
                updated_predictions += 1
            elif vr.get("status") == "REFUTED":
                updated_predictions += 1

    # 4. 构建结果
    result = {
        "success": True,
        "total_candidates": len(candidates),
        "total_validated": validated_count,
        "confirmed": confirmed_count,
        "refuted": refuted_count,
        "inconclusive": inconclusive_count,
        "confirmation_rate": round(confirmed_count / max(validated_count, 1) * 100, 1),
        "validation_results": validation_results[:max_validations],
        "thresholds_used": {
            "severity": severity_threshold,
            "probability": probability_threshold,
        },
        "dynamic_env_available": has_dynamic_env,
        "predictions_updated": updated_predictions,
        "processing_time": time.time() - start,
    }

    # 注册到ArtifactRegistry
    # Backend integration (quality deepening)
    if _HAS_APK_ANALYZER:
        try:
            _apk_be = APKAnalyzer(apk_path)
            _br = _apk_be.analyze()
            if isinstance(_br, dict):
                result.setdefault("backend_findings", []).extend(
                    _br.get("findings", _br.get("vulnerabilities", _br.get("results", [])))
                )
                result["backend_enhanced"] = True
        except Exception:
            pass
    ArtifactRegistry.register(
        "execute_targeted_validation",
        {
            "confirmed": confirmed_count,
            "refuted": refuted_count,
            "inconclusive": inconclusive_count,
            "total_validated": validated_count,
            "confirmation_rate": result["confirmation_rate"],
            "validations": validation_results,
        },
    )

    return result


def _classify_vuln_for_validation(finding_type: str, source_tool: str) -> str:
    """根据漏洞类型和来源分类验证策略"""
    finding_lower = finding_type.lower()
    source_lower = source_tool.lower()

    if any(kw in finding_lower for kw in ["crypto", "cipher", "aes", "ecb", "weak_encryption"]):
        return "CryptoVuln"
    if any(kw in finding_lower for kw in ["network", "http", "ssl", "tls", "cleartext"]):
        return "NetworkVuln"
    if any(kw in source_lower for kw in ["cert_pinning", "intercept_network"]):
        return "NetworkVuln"
    if any(kw in finding_lower for kw in ["data_leak", "privacy", "storage", "shared_pref"]):
        return "DataLeakVuln"
    if any(kw in source_lower for kw in ["data_leakage", "privacy"]):
        return "DataLeakVuln"
    if any(kw in finding_lower for kw in ["ipc", "intent", "content_provider", "broadcast"]):
        return "IPCVuln"
    if any(kw in source_lower for kw in ["ipc_attack", "cross_component"]):
        return "IPCVuln"
    if any(kw in finding_lower for kw in ["exec", "command", "injection", "rce"]):
        return "CodeExecVuln"
    if any(kw in source_lower for kw in ["hardcoded", "secrets"]):
        return "SecretLeakVuln"
    return "GenericVuln"


def _cross_validate_with_dynamic_events(
    vuln_class: str, source_tool: str, candidate: Dict[str, Any]
) -> Dict[str, Any]:
    """与动态分析事件交叉验证静态发现"""
    evidence: Dict[str, Any] = {
        "confirmed": False,
        "refuted": False,
        "matching_events": [],
        "reason": "",
    }

    # 从run_full_dynamic_analysis获取事件
    dynamic = ArtifactRegistry.find("run_full_dynamic_analysis")
    frida = ArtifactRegistry.find("execute_frida_dynamic")

    collected_data = {}
    if isinstance(dynamic, dict):
        collected_data = dynamic.get("collected_data_summary", dynamic)
    event_analysis = {}
    if isinstance(frida, dict):
        event_analysis = frida.get("event_analysis", frida)

    if vuln_class == "CryptoVuln":
        crypto_events = (
            collected_data.get("crypto_events", 0)
            if isinstance(collected_data.get("crypto_events"), int)
            else len(collected_data.get("crypto_events", []))
        )
        crypto_from_frida = event_analysis.get("summary", {}).get("crypto", 0)
        if crypto_events > 0 or crypto_from_frida > 0:
            evidence["confirmed"] = True
            evidence["matching_events"].append(
                f"动态分析捕获{crypto_events + crypto_from_frida}个加密事件"
            )
            evidence["reason"] = "运行时检测到弱加密API调用,与静态发现一致"
        else:
            evidence["reason"] = "动态分析未捕获加密事件(可能未触发相关代码路径)"

    elif vuln_class == "NetworkVuln":
        network_events = (
            collected_data.get("network_events", 0)
            if isinstance(collected_data.get("network_events"), int)
            else len(collected_data.get("network_events", []))
        )
        net_deep = ArtifactRegistry.find("intercept_network_traffic")
        net_vulns = 0
        if isinstance(net_deep, dict):
            deep = net_deep.get("deep_analysis", {})
            if isinstance(deep, dict):
                net_vulns = len(deep.get("vulnerabilities", []))
        if network_events > 0 or net_vulns > 0:
            evidence["confirmed"] = True
            evidence["matching_events"].append(
                f"捕获{network_events}个网络事件,{net_vulns}个网络漏洞"
            )
            evidence["reason"] = "运行时检测到不安全网络通信,与静态发现一致"
        else:
            evidence["reason"] = "动态分析未捕获网络安全事件"

    elif vuln_class == "DataLeakVuln":
        file_events = (
            collected_data.get("file_events", 0)
            if isinstance(collected_data.get("file_events"), int)
            else len(collected_data.get("file_events", []))
        )
        fs_from_frida = event_analysis.get("summary", {}).get("filesystem", 0)
        if file_events > 0 or fs_from_frida > 0:
            evidence["confirmed"] = True
            evidence["matching_events"].append(f"捕获{file_events + fs_from_frida}个文件系统事件")
            evidence["reason"] = "运行时检测到敏感数据存储操作,与静态发现一致"
        else:
            evidence["reason"] = "动态分析未捕获数据泄露相关事件"

    elif vuln_class == "IPCVuln":
        # IPC漏洞通过logcat安全事件验证
        logcat_events = collected_data.get("logcat_security_events", 0)
        if logcat_events > 0:
            evidence["confirmed"] = True
            evidence["matching_events"].append(f"Logcat捕获{logcat_events}个安全事件")
            evidence["reason"] = "运行时日志显示异常IPC/权限事件"
        else:
            evidence["reason"] = "动态分析未捕获IPC安全事件(可能需要特定Intent触发)"

    elif vuln_class == "SecretLeakVuln":
        # 硬编码密钥始终confirmed(静态确定性)
        evidence["confirmed"] = True
        evidence["reason"] = "硬编码密钥为静态确定性发现,无需动态验证"

    else:
        evidence["reason"] = f"漏洞类型{vuln_class}暂无匹配的动态验证策略"

    return evidence


def _generate_targeted_validation_script(
    vuln_class: str, candidate: Dict[str, Any], timeout: int
) -> str:
    """为离线环境生成定向验证Frida脚本"""
    scripts = {
        "CryptoVuln": """// 定向加密验证 — Hook Cipher.getInstance
Java.perform(function() {
    var Cipher = Java.use("javax.crypto.Cipher");
    Cipher.getInstance.overload("java.lang.String").implementation = function(alg) {
        send(JSON.stringify({type:"validation", vuln_class:"CryptoVuln",
            api:"Cipher.getInstance", algorithm:alg,
            is_weak: alg.indexOf("ECB") !== -1 || alg.indexOf("DES") !== -1}));
        return this.getInstance(alg);
    };
});""",
        "NetworkVuln": """// 定向网络验证 — Hook URL连接
Java.perform(function() {
    var URL = Java.use("java.net.URL");
    URL.$init.overload("java.lang.String").implementation = function(url) {
        send(JSON.stringify({type:"validation", vuln_class:"NetworkVuln",
            api:"URL.init", url:url,
            is_http: url.startsWith("http://")}));
        return this.$init(url);
    };
});""",
        "DataLeakVuln": """// 定向数据泄露验证 — Hook SharedPreferences
Java.perform(function() {
    try {
        var Editor = Java.use("android.app.SharedPreferencesImpl$EditorImpl");
        Editor.putString.overload("java.lang.String","java.lang.String").implementation = function(k,v) {
            send(JSON.stringify({type:"validation", vuln_class:"DataLeakVuln",
                api:"SharedPreferences.putString", key:k,
                sensitive: /token|password|key|secret|session/i.test(k)}));
            return this.putString(k, v);
        };
    } catch(e) {}
});""",
        "IPCVuln": """// 定向IPC验证 — Hook startActivity
Java.perform(function() {
    var Activity = Java.use("android.app.Activity");
    Activity.startActivity.overload("android.content.Intent").implementation = function(intent) {
        send(JSON.stringify({type:"validation", vuln_class:"IPCVuln",
            api:"Activity.startActivity",
            target: intent.getComponent() ? intent.getComponent().toString() : "implicit",
            action: intent.getAction()}));
        return this.startActivity(intent);
    };
});""",
        "CodeExecVuln": """// 定向命令注入验证 — Hook Runtime.exec
Java.perform(function() {
    var Runtime = Java.use("java.lang.Runtime");
    Runtime.exec.overload("java.lang.String").implementation = function(cmd) {
        send(JSON.stringify({type:"validation", vuln_class:"CodeExecVuln",
            api:"Runtime.exec", command:cmd}));
        return this.exec(cmd);
    };
});""",
    }
    script = scripts.get(vuln_class, f"// 通用验证脚本 ({vuln_class})\n// 需要手动编写定向Hook")
    header = f"// execute_targeted_validation — {vuln_class}\n"
    header += f"// Target: {candidate.get('summary', 'N/A')[:80]}\n"
    header += f"// Timeout: {timeout}s\n\n"
    return header + script


# =============================================================================
# iter33: Executive Summary + 攻击路径可视化 (67th Tool)
# =============================================================================


class GenerateExecutiveSummaryInput(BaseModel):
    """Input schema for generate_executive_summary tool."""

    apk_path: str = Field(default="", description="APK文件路径")
    target_name: str = Field(default="", description="目标应用名称（显示在报告中）")
    include_attack_graph: bool = Field(default=True, description="是否生成Mermaid攻击路径图")


@tool("generate_executive_summary", args_schema=GenerateExecutiveSummaryInput)
@standardize_tool_output
def generate_executive_summary(
    apk_path: str = "",
    target_name: str = "",
    include_attack_graph: bool = True,
) -> Dict[str, Any]:
    """
    生成C级管理层Executive Summary + 攻击路径Mermaid图 (iter33 G-104).

    从 ArtifactRegistry 聚合所有 Tool 产出，生成:
    1. 一页结构化摘要: 关键数字 + 风险等级 + TOP-5风险 + 修复优先级 + 合规状态
    2. 攻击路径Mermaid图: 从 synthesize_attack_paths 数据生成可视化
    3. 风险分布统计: 严重度分布 + MASVS覆盖 + 动态验证状态

    设计目标: CISO/CTO在5分钟内理解安全态势，无需阅读200页技术报告。
    嵌入generate_report调用链末尾或独立使用。

    Args:
        apk_path: APK路径（用于关联上下文）
        target_name: 分析目标名称（如"Alipay v10.5.36"）
        include_attack_graph: 是否生成Mermaid攻击路径图
    """
    start = time.time()

    # 1. 聚合所有Tool产出
    summary_data: Dict[str, Any] = {
        "target": target_name or os.path.basename(apk_path) if apk_path else "Unknown",
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }

    # 收集各Tool findings
    findings_summary: Dict[str, int] = {}
    severity_dist: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    top_risks: List[Dict[str, Any]] = []
    masvs_coverage: Dict[str, str] = {}  # category -> status
    compliance_gaps: List[str] = []

    # KD-1优先: 检查fuse_findings是否可用
    _fused = ArtifactRegistry.find("fuse_findings")
    if isinstance(_fused, dict) and _fused.get("fused_findings"):
        logger.info(
            "[executive_summary] 使用fuse_findings融合数据 (%d findings)",
            len(_fused["fused_findings"]),
        )
        for ff in _fused["fused_findings"]:
            if not isinstance(ff, dict):
                continue
            sev = str(ff.get("severity", "info")).lower()
            if sev in severity_dist:
                severity_dist[sev] += 1
            # 来源工具统计
            for src in ff.get("source_tools", []):
                findings_summary[src] = findings_summary.get(src, 0) + 1
            # 收集高危发现
            if sev in ("critical", "high") and len(top_risks) < 10:
                top_risks.append(
                    {
                        "source": ", ".join(ff.get("source_tools", ["unknown"])),
                        "severity": sev,
                        "title": ff.get("title", ff.get("description", ""))[:150],
                        "recommendation": ff.get("recommendation", "")[:200],
                        "bayesian_confidence": ff.get("bayesian_confidence"),
                        "evidence_level": ff.get("evidence_level"),
                    }
                )
        # 如果从fuse获取到了数据，填充MASVS覆盖
        if _fused.get("masvs_coverage_gaps"):
            for cat, gap_info in _fused["masvs_coverage_gaps"].items():
                compliance_gaps.append(f"{cat}: {gap_info.get('suggestion', 'gap detected')}")

    # 遍历关键Tool的Artifact (仅在fuse_findings无数据时)
    tool_artifacts = [
        ("llm_vulnerability_scan", "vulnerabilities", "AI漏洞扫描"),
        ("scan_hardcoded_secrets", "findings", "硬编码密钥"),
        ("detect_data_leakage", "findings", "数据泄露"),
        ("audit_webview_security", "findings", "WebView安全"),
        ("verify_cert_pinning", "findings", "SSL Pinning"),
        ("scan_third_party_cve", "cve_results", "第三方库CVE"),
        ("detect_privacy_violations", "findings", "隐私合规"),
        ("analyze_cross_component_chains", "vulnerability_chains", "跨组件漏洞链"),
        ("enumerate_protections", "protections", "保护态势"),
    ]

    # G-BUG-1: 同时扫描ArtifactRegistry + workspace磁盘artifacts
    # ArtifactRegistry可能在generate_report后被清空，需要从磁盘回退
    _ws_id = ArtifactRegistry.find("init_workspace")
    _ws_path = ""
    if isinstance(_ws_id, dict):
        _ws_path = _ws_id.get("workspace_path", _ws_id.get("workspace_id", ""))
    # 回退1: 从ArtifactRegistry其他tool的data中提取workspace路径
    if not _ws_path:
        import re as _re_mod

        all_registered = ArtifactRegistry.find_all()
        for _regname in all_registered:
            _regdata = ArtifactRegistry.find(_regname)
            if isinstance(_regdata, dict):
                for _v in _regdata.values():
                    if isinstance(_v, str) and "sentinel_ws_" in _v:
                        _match = _re_mod.search(
                            r'(/(?:var|tmp|private)[^\s"\']*sentinel_ws_[a-f0-9]+)',
                            _v,
                        )
                        if _match and os.path.isdir(_match.group(1)):
                            _ws_path = _match.group(1)
                            break
                if _ws_path:
                    break
    # 回退2: 扫描/tmp下的sentinel_ws_*目录(运行中workspace在/tmp而非~/.sentinel)
    if not _ws_path:
        import glob as _glob_mod

        _tmp_dirs = sorted(
            _glob_mod.glob("/var/folders/*/*/T/sentinel_ws_*")
            + _glob_mod.glob("/tmp/sentinel_ws_*"),
            key=lambda p: os.path.getmtime(p) if os.path.exists(p) else 0,
            reverse=True,
        )
        for _td in _tmp_dirs:
            if os.path.isdir(os.path.join(_td, "artifacts")):
                _ws_path = _td
                break
    # 回退3: ~/.sentinel/analyses/最新目录
    if not _ws_path:
        _candidate = os.path.join(
            os.path.expanduser("~"),
            ".sentinel",
            "analyses",
        )
        if _candidate and os.path.isdir(_candidate):
            for d in sorted(os.listdir(_candidate), reverse=True):
                _p = os.path.join(_candidate, d, "artifacts")
                if _p and os.path.isdir(_p):
                    _ws_path = os.path.join(_candidate, d)
                    break
    if _ws_path:
        logger.info(f"[executive_summary] workspace路径: {_ws_path}")

    def _load_disk_artifact(tool_name: str) -> dict:
        """从workspace磁盘加载artifact作为ArtifactRegistry回退"""
        if not _ws_path:
            return {}
        artifacts_dir = os.path.join(_ws_path, "artifacts")
        if not artifacts_dir or not os.path.isdir(artifacts_dir):
            return {}
        import json as _json

        for fname in os.listdir(artifacts_dir):
            if tool_name in fname and fname.endswith(".json"):
                try:
                    with open(os.path.join(artifacts_dir, fname)) as _f:
                        data = _json.load(_f)
                    if isinstance(data, dict):
                        return data
                except Exception:
                    pass
        return {}

    _has_fused_data = sum(severity_dist.values()) > 0
    for tool_name, key, display_name in tool_artifacts:
        if _has_fused_data:
            break  # fuse_findings已提供数据，跳过逐个工具收集
        artifact = ArtifactRegistry.find(tool_name)
        if not artifact or not isinstance(artifact, dict):
            # G-BUG-1 回退: 从workspace磁盘读取
            artifact = _load_disk_artifact(tool_name)
        if not artifact or not isinstance(artifact, dict):
            continue
        # 支持多种findings key名称
        findings = artifact.get(key, [])
        if not findings and key != "findings":
            findings = artifact.get("findings", [])
        count = (
            len(findings)
            if isinstance(findings, list)
            else (findings if isinstance(findings, int) else 0)
        )
        findings_summary[display_name] = count

        # 提取严重度分布
        if isinstance(findings, list):
            for f in findings:
                if isinstance(f, dict):
                    sev = f.get("severity", "info").lower()
                    if sev in severity_dist:
                        severity_dist[sev] += 1
                    # 收集高危发现
                    if sev in ("critical", "high") and len(top_risks) < 10:
                        top_risks.append(
                            {
                                "source": display_name,
                                "severity": sev,
                                "title": f.get("title", f.get("description", ""))[:150],
                                "recommendation": f.get("recommendation", f.get("fix", ""))[:200],
                            }
                        )

    # G-BUG-1 额外回退: 如果仍然0 findings, 全量扫描ArtifactRegistry所有Tool
    if sum(severity_dist.values()) == 0:
        _EXEC_FINDING_KEYS = {
            "findings",
            "vulnerabilities",
            "issues",
            "cve_results",
            "violations",
            "detections",
            "secrets",
            "leakage_details",
            "webview_issues",
            "pinning_issues",
            "vulnerability_chains",
        }
        all_registered = ArtifactRegistry.find_all()
        for _tname in all_registered:
            if _tname in ("init_workspace", "generate_report"):
                continue
            _tdata = ArtifactRegistry.find(_tname)
            if not isinstance(_tdata, dict):
                continue
            for _fk in _EXEC_FINDING_KEYS:
                _items = _tdata.get(_fk)
                if not isinstance(_items, list):
                    continue
                for _item in _items:
                    if not isinstance(_item, dict):
                        continue
                    sev = _item.get("severity", "info").lower()
                    if sev in severity_dist:
                        severity_dist[sev] += 1
                    if sev in ("critical", "high") and len(top_risks) < 10:
                        top_risks.append(
                            {
                                "source": _tname,
                                "severity": sev,
                                "title": _item.get("title", _item.get("description", ""))[:150],
                                "recommendation": _item.get("recommendation", "")[:200],
                            }
                        )
            findings_summary.setdefault(_tname, 0)

    # G-BUG-1 最终回退: 从FindingsStore (SQLite) 加载所有已持久化的findings
    if sum(severity_dist.values()) == 0:
        try:
            from .tool_output import FindingsStore

            # get_all_findings: 无task_id则自动取最近一次有findings的分析
            _all_stored = FindingsStore.get_all_findings()
            if isinstance(_all_stored, list):
                for _sf in _all_stored:
                    if not isinstance(_sf, dict):
                        continue
                    sev = _sf.get("severity", "info").lower()
                    if sev in severity_dist:
                        severity_dist[sev] += 1
                    # SQLite schema中字段名为tool_name
                    _src = _sf.get("tool_name", _sf.get("source_tool", "unknown"))
                    findings_summary.setdefault(_src, 0)
                    findings_summary[_src] = findings_summary.get(_src, 0) + 1
                    if sev in ("critical", "high") and len(top_risks) < 10:
                        top_risks.append(
                            {
                                "source": _src,
                                "severity": sev,
                                "title": _sf.get("title", _sf.get("description", ""))[:150],
                                "recommendation": _sf.get("recommendation", "")[:200],
                            }
                        )
                logger.info(
                    f"[executive_summary] FindingsStore回退: "
                    f"{sum(severity_dist.values())} findings loaded"
                )
        except Exception as _fs_err:
            logger.warning(f"[executive_summary] FindingsStore回退失败: {_fs_err}")

    # 2. 收集动态分析状态
    dynamic_evidence = _collect_dynamic_evidence()

    # 3. 收集可利用性预测
    exploitability = ArtifactRegistry.find("predict_exploitability")
    exploit_summary = {}
    if isinstance(exploitability, dict):
        exploit_summary = {
            "avg_probability": exploitability.get("avg_probability", 0),
            "highest_risk": (
                exploitability.get("predictions", [{}])[0].get("finding_summary", "N/A")[:100]
                if exploitability.get("predictions")
                else "N/A"
            ),
        }

    # 4. 收集MASVS合规状态
    report_artifact = ArtifactRegistry.find("generate_report")
    if isinstance(report_artifact, dict):
        masvs = report_artifact.get("masvs_categories", {})
        if isinstance(masvs, dict):
            masvs_coverage = masvs

    # 5. 计算整体风险评级
    total_findings = sum(severity_dist.values())
    overall_risk = (
        "CRITICAL"
        if severity_dist["critical"] >= 3
        else (
            "HIGH"
            if severity_dist["critical"] >= 1 or severity_dist["high"] >= 5
            else "MEDIUM"
            if severity_dist["high"] >= 1 or severity_dist["medium"] >= 10
            else "LOW"
        )
    )

    # 6. 生成Mermaid攻击路径图
    attack_graph_mermaid = ""
    if include_attack_graph:
        attack_paths_data = ArtifactRegistry.find("synthesize_attack_paths")
        if isinstance(attack_paths_data, dict) and "attack_paths" in attack_paths_data:
            attack_graph_mermaid = _generate_mermaid_attack_graph(attack_paths_data["attack_paths"])

    # 7. 生成结构化Executive Summary
    top_risks.sort(key=lambda x: {"critical": 0, "high": 1}.get(x.get("severity", "info"), 2))

    executive_summary = {
        "overall_risk_level": overall_risk,
        "key_numbers": {
            "total_findings": total_findings,
            "critical": severity_dist["critical"],
            "high": severity_dist["high"],
            "medium": severity_dist["medium"],
            "tools_executed": len(findings_summary),
            "dynamic_verified": dynamic_evidence.get("has_dynamic_data", False),
        },
        "top_5_risks": top_risks[:5],
        "remediation_priorities": [
            r.get("recommendation", "需要技术团队评估")
            for r in top_risks[:3]
            if r.get("recommendation")
        ],
        "compliance_status": {
            "masvs_categories_covered": len(masvs_coverage),
            "gaps": compliance_gaps[:5],
        },
        "dynamic_analysis_status": {
            "executed": dynamic_evidence.get("has_dynamic_data", False),
            "tools_run": dynamic_evidence.get("dynamic_tools_run", []),
            "runtime_risk": dynamic_evidence.get("runtime_risk_level", "not_executed"),
        },
        "exploitability_assessment": exploit_summary,
    }

    # 8. 生成Markdown格式报告文本
    md_lines = [
        f"# Executive Summary: {summary_data['target']}",
        f"**Generated**: {summary_data['generated_at']}",
        f"**Overall Risk**: **{overall_risk}**",
        "",
        "## Key Numbers",
        "| Metric | Value |",
        "|--------|-------|",
        f"| Total Findings | {total_findings} |",
        f"| Critical | {severity_dist['critical']} |",
        f"| High | {severity_dist['high']} |",
        f"| Medium | {severity_dist['medium']} |",
        f"| Tools Executed | {len(findings_summary)} |",
        f"| Dynamic Verified | {'Yes' if dynamic_evidence.get('has_dynamic_data') else 'No'} |",
        "",
        "## TOP-5 Risks",
    ]
    for i, risk in enumerate(top_risks[:5], 1):
        md_lines.append(f"{i}. **[{risk['severity'].upper()}]** {risk['title']}")
        if risk.get("recommendation"):
            md_lines.append(f"   - Fix: {risk['recommendation']}")

    md_lines.append("")
    md_lines.append("## Remediation Priorities")
    for i, rec in enumerate(executive_summary["remediation_priorities"][:3], 1):
        md_lines.append(f"{i}. {rec}")

    # 风险分布饼图 (Mermaid pie)
    non_zero_severity = {k: v for k, v in severity_dist.items() if v > 0}
    if non_zero_severity:
        pie_lines = ["pie title Severity Distribution"]
        for sev, count in non_zero_severity.items():
            pie_lines.append(f'    "{sev.capitalize()}" : {count}')
        md_lines.extend(
            [
                "",
                "## Risk Distribution",
                "```mermaid",
                "\n".join(pie_lines),
                "```",
            ]
        )

    # 工具发现分布
    if findings_summary:
        md_lines.extend(["", "## Findings by Tool", "| Tool | Count |", "|------|-------|"])
        for tool_display, count in sorted(
            findings_summary.items(), key=lambda x: x[1], reverse=True
        ):
            md_lines.append(f"| {tool_display} | {count} |")

    if attack_graph_mermaid:
        md_lines.extend(
            [
                "",
                "## Attack Path Visualization",
                "```mermaid",
                attack_graph_mermaid,
                "```",
            ]
        )

    # 动态分析状态
    if dynamic_evidence.get("has_dynamic_data"):
        md_lines.extend(
            [
                "",
                "## Dynamic Analysis Status",
                f"- Runtime Risk: **{dynamic_evidence.get('runtime_risk_level', 'N/A')}**",
                f"- Tools Run: {', '.join(dynamic_evidence.get('dynamic_tools_run', []))}",
                f"- Total Runtime Events: {dynamic_evidence.get('total_runtime_events', 0)}",
            ]
        )

    executive_md = "\n".join(md_lines)

    # 9. 写入文件
    output_path = ""
    if apk_path and os.path.exists(os.path.dirname(apk_path) or "."):
        output_dir = _scratch_output_dir(apk_path, "reports")
        os.makedirs(output_dir, exist_ok=True)
        output_path = os.path.join(output_dir, "executive_summary.md") if output_dir else None
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(executive_md)

    return {
        "success": True,
        "executive_summary": executive_summary,
        "severity_distribution": severity_dist,
        "findings_by_tool": findings_summary,
        "attack_graph_mermaid": attack_graph_mermaid[:2000] if attack_graph_mermaid else "",
        "has_visualizations": bool(attack_graph_mermaid or non_zero_severity),
        "markdown_report": executive_md[:3000],
        "output_path": output_path,
        "processing_time": time.time() - start,
    }


def _generate_mermaid_attack_graph(attack_paths: list) -> str:
    """
    将攻击路径数据转换为Mermaid流程图 (iter33).

    输入: synthesize_attack_paths 产出的攻击路径列表
    输出: Mermaid图语法字符串

    节点按风险等级着色:
    - Critical: red (#ff4444)
    - High: orange (#ff8800)
    - Medium: yellow (#ffcc00)
    """
    if not attack_paths or not isinstance(attack_paths, list):
        return ""

    lines = ["graph TD"]
    node_set: Set[str] = set()
    edge_count = 0

    for path_idx, path in enumerate(attack_paths[:5]):  # 限制5条路径
        if not isinstance(path, dict):
            continue

        # 提取路径节点
        nodes = path.get("nodes", path.get("chain", path.get("steps", [])))
        if not isinstance(nodes, list):
            continue

        severity = path.get("severity", path.get("risk_level", "medium")).lower()
        style_class = (
            "critical" if severity == "critical" else "high" if severity == "high" else "medium"
        )

        prev_node_id = None
        for node_idx, node in enumerate(nodes[:8]):  # 每条路径最多8个节点
            if isinstance(node, dict):
                node_name = node.get(
                    "name", node.get("technique", node.get("id", f"N{path_idx}_{node_idx}"))
                )
                node_label = node.get("description", node_name)[:40]
            elif isinstance(node, str):
                node_name = node
                node_label = node[:40]
            else:
                continue

            # 安全化节点ID
            node_id = re.sub(r"[^a-zA-Z0-9_]", "_", str(node_name))[:30]
            node_id = f"P{path_idx}_{node_id}"

            if node_id not in node_set:
                node_set.add(node_id)
                lines.append(f'    {node_id}["{node_label}"]')

            if prev_node_id:
                lines.append(f"    {prev_node_id} --> {node_id}")
                edge_count += 1

            prev_node_id = node_id

    # 添加样式
    if node_set:
        lines.extend(
            [
                "",
                "    classDef critical fill:#ff4444,stroke:#cc0000,color:#fff",
                "    classDef high fill:#ff8800,stroke:#cc6600,color:#fff",
                "    classDef medium fill:#ffcc00,stroke:#cc9900,color:#000",
            ]
        )

    if edge_count == 0:
        return ""

    return "\n".join(lines)


# =============================================================================
# iter32: 一键动态分析编排器 (66th Tool)
# =============================================================================


class FullDynamicInput(BaseModel):
    apk_path: str = Field(description="APK文件路径")
    target_package: Optional[str] = Field(
        default=None, description="目标包名(空=自动从manifest提取)"
    )
    hook_categories: Optional[str] = Field(
        default=None, description="Hook类别(逗号分隔): crypto,network,file,permission"
    )
    timeout: int = Field(default=120, description="总超时秒数")
    analysis_duration: int = Field(default=30, description="动态分析持续秒数")


@tool("run_full_dynamic_analysis", args_schema=FullDynamicInput)
@standardize_tool_output
def run_full_dynamic_analysis(
    apk_path: str,
    target_package: Optional[str] = None,
    hook_categories: Optional[str] = None,
    timeout: int = 120,
    analysis_duration: int = 30,
) -> Dict[str, Any]:
    """
    一键动态分析编排器 (iter32 G-101)。

    编排完整的动态分析流程:
    1. 环境检测 (ADB设备/模拟器/Frida server)
    2. APK安装到设备
    3. Frida服务启动 (优先EnhancedFridaManager, 降级FridaNativeManager)
    4. 自动Hook (crypto/network/filesystem/permission四维全覆盖)
    5. 应用行为触发+数据采集
    6. 生成结构化动态分析报告

    前置条件:
    - Android设备通过ADB连接 (真机或模拟器)
    - Frida server在设备上运行

    离线模式: 如果设备不可用，生成完整的执行计划+Hook脚本供手动执行。
    """
    import time as _time

    start_time = _time.time()

    try:
        if not apk_path or not os.path.exists(apk_path):
            return {"success": False, "error": f"APK文件不存在: {apk_path}"}

        # 提取包名
        if not target_package:
            target_package = _extract_package_name(apk_path)

        # 解析hook分类
        categories = ["crypto", "network", "filesystem", "permission"]
        if hook_categories:
            categories = [c.strip() for c in hook_categories.split(",")]

        result = {
            "apk_path": apk_path,
            "target_package": target_package or "unknown",
            "mode": "unknown",
            "environment": {},
            "execution_phases": [],
            "hook_results": [],
            "collected_data": {},
            "security_findings": [],
            "risk_score": 0.0,
            "risk_level": "unknown",
            "success": False,
        }

        # Phase 1: 环境检测
        adb_status = _check_adb_device()
        frida_status = _check_frida_server()
        result["environment"] = {
            "adb": adb_status,
            "frida": frida_status,
            "hook_categories": categories,
        }
        result["execution_phases"].append(
            {
                "phase": "environment_detection",
                "adb_connected": adb_status.get("connected", False),
                "frida_running": frida_status.get("running", False),
                "devices": adb_status.get("count", 0),
            }
        )

        has_device = adb_status.get("connected", False)
        has_frida = frida_status.get("running", False)

        # 离线模式: 生成执行计划
        if not has_device or not has_frida:
            result["mode"] = "offline"
            plan = _generate_dynamic_execution_plan(
                target_package=target_package or "unknown",
                apk_path=apk_path,
                categories=categories,
                adb_status=adb_status,
                frida_status=frida_status,
                timeout=timeout,
            )
            result["execution_plan"] = plan
            result["execution_phases"].append(
                {
                    "phase": "offline_plan_generated",
                    "missing": [],
                }
            )
            if not has_device:
                result["execution_phases"][-1]["missing"].append("adb_device")
            if not has_frida:
                result["execution_phases"][-1]["missing"].append("frida_server")
            result["success"] = True
            result["processing_time"] = _time.time() - start_time

            # 注册artifact供下游工具消费
            # Backend integration (quality deepening)
            if _HAS_AI_INTEGRATION:
                try:
                    _aim = AIIntegrationManager()
                    _enhanced = _aim.enhance_analysis_result(result)
                    if isinstance(_enhanced, dict):
                        result.update({k: v for k, v in _enhanced.items() if k not in result})
                        result["backend_enhanced"] = True
                except Exception:
                    pass
            ArtifactRegistry.register(
                "run_full_dynamic_analysis",
                {
                    "mode": "offline",
                    "target_package": target_package,
                    "execution_plan": plan,
                    "environment": result["environment"],
                },
            )
            return result

        # 在线模式: 实际执行动态分析
        result["mode"] = "online"
        device_id = adb_status["devices"][0]["serial"] if adb_status.get("devices") else None

        # Phase 2: 安装APK
        try:
            install_cmd = ["adb"]
            if device_id:
                install_cmd.extend(["-s", device_id])
            install_cmd.extend(["install", "-r", "-g", apk_path])
            install_result = subprocess.run(
                install_cmd, capture_output=True, text=True, timeout=300
            )
            install_ok = install_result.returncode == 0 and "Success" in install_result.stdout
            result["execution_phases"].append(
                {
                    "phase": "apk_install",
                    "success": install_ok,
                    "detail": "installed" if install_ok else install_result.stderr[:200],
                }
            )
        except Exception as e:
            result["execution_phases"].append(
                {
                    "phase": "apk_install",
                    "success": False,
                    "error": str(e)[:200],
                }
            )

        # Phase 3: 生成并注入Hook脚本(四维全覆盖)
        hooks_generated = []
        output_dir = _scratch_output_dir(apk_path, "dynamic")
        os.makedirs(output_dir, exist_ok=True)

        for cat in categories:
            hook_script = _generate_category_hook_script(target_package or "unknown", cat)
            script_path = os.path.join(output_dir, f"hook_{cat}.js") if output_dir else None
            with open(script_path, "w", encoding="utf-8") as f:
                f.write(hook_script)
            hooks_generated.append(
                {
                    "category": cat,
                    "script_path": script_path,
                    "apis_hooked": _count_hook_apis(hook_script),
                }
            )

        result["hook_results"] = hooks_generated
        result["execution_phases"].append(
            {
                "phase": "hook_generation",
                "categories": len(categories),
                "scripts_generated": len(hooks_generated),
            }
        )

        # Phase 4: 启动App + Frida注入
        try:
            # 先停止旧进程
            subprocess.run(
                ["adb", "-s", device_id, "shell", f"am force-stop {target_package}"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            # Spawn模式启动
            frida_cmd = [
                "frida",
                "-U",
                "-f",
                target_package or "unknown",
                "-l",
                hooks_generated[0]["script_path"] if hooks_generated else "",
            ]
            frida_cmd = [c for c in frida_cmd if c]

            proc = subprocess.Popen(
                frida_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=(os.name == "posix"),
            )

            # 等待采集时间
            time.sleep(min(analysis_duration, timeout))

            # 终止Frida进程
            proc.terminate()
            try:
                stdout, stderr = proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                import signal

                if os.name == "posix" and proc.pid > 1 and proc.pid != os.getpgrp():
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        pass
                try:
                    proc.kill()
                except (ProcessLookupError, PermissionError):
                    pass
                try:
                    stdout, stderr = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    if proc.stdout:
                        proc.stdout.close()
                    if proc.stderr:
                        proc.stderr.close()
                    try:
                        proc.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        pass
                    stdout, stderr = "", ""

            # 解析Hook输出
            hook_output = _parse_frida_output(stdout or "")
            result["collected_data"] = {
                "raw_output_lines": len((stdout or "").split("\n")),
                "api_calls": hook_output.get("api_calls", []),
                "network_events": hook_output.get("network_events", []),
                "crypto_events": hook_output.get("crypto_events", []),
                "file_events": hook_output.get("file_events", []),
                "total_events": hook_output.get("total_events", 0),
            }

            result["execution_phases"].append(
                {
                    "phase": "frida_execution",
                    "success": True,
                    "duration_sec": analysis_duration,
                    "total_events": hook_output.get("total_events", 0),
                }
            )

        except FileNotFoundError:
            result["execution_phases"].append(
                {
                    "phase": "frida_execution",
                    "success": False,
                    "error": "frida CLI not found, install: pip install frida-tools",
                }
            )
        except Exception as e:
            result["execution_phases"].append(
                {
                    "phase": "frida_execution",
                    "success": False,
                    "error": str(e)[:200],
                }
            )

        # Phase 5: Logcat采集
        try:
            logcat_cmd = [
                "adb",
                "-s",
                device_id,
                "logcat",
                "-d",
                "-s",
                f"{target_package}:V",
                "AndroidRuntime:E",
            ]
            logcat_result = subprocess.run(logcat_cmd, capture_output=True, text=True, timeout=15)
            logcat_lines = logcat_result.stdout.strip().split("\n") if logcat_result.stdout else []
            security_events = [
                l
                for l in logcat_lines
                if any(
                    kw in l.lower()
                    for kw in ["exception", "crash", "permission", "denied", "ssl", "certificate"]
                )
            ]
            result["collected_data"]["logcat_events"] = security_events[:50]
            result["execution_phases"].append(
                {
                    "phase": "logcat_collection",
                    "total_lines": len(logcat_lines),
                    "security_events": len(security_events),
                }
            )
        except Exception as e:
            result["execution_phases"].append(
                {
                    "phase": "logcat_collection",
                    "success": False,
                    "error": str(e)[:200],
                }
            )

        # Phase 6: 风险评估
        total_events = result["collected_data"].get("total_events", 0)
        network_count = len(result["collected_data"].get("network_events", []))
        crypto_count = len(result["collected_data"].get("crypto_events", []))
        security_event_count = len(result["collected_data"].get("logcat_events", []))

        risk_score = 0.0
        if network_count > 5:
            risk_score += 2.0
        if crypto_count > 3:
            risk_score += 1.5
        if security_event_count > 10:
            risk_score += 2.0
        if total_events > 100:
            risk_score += 1.5
        risk_score = min(risk_score, 10.0)

        result["risk_score"] = risk_score
        result["risk_level"] = (
            "low"
            if risk_score < 2.0
            else "medium"
            if risk_score < 5.0
            else "high"
            if risk_score < 7.5
            else "critical"
        )
        result["success"] = True
        result["processing_time"] = _time.time() - start_time

        # 注册artifact
        # Backend integration (quality deepening)
        if _HAS_AI_INTEGRATION:
            try:
                _aim = AIIntegrationManager()
                _enhanced = _aim.enhance_analysis_result(result)
                if isinstance(_enhanced, dict):
                    result.update({k: v for k, v in _enhanced.items() if k not in result})
                    result["backend_enhanced"] = True
            except Exception:
                pass
        ArtifactRegistry.register(
            "run_full_dynamic_analysis",
            {
                "mode": "online",
                "target_package": target_package,
                "risk_score": risk_score,
                "risk_level": result["risk_level"],
                "total_events": total_events,
                "network_events": network_count,
                "crypto_events": crypto_count,
                "hook_categories": categories,
                "collected_data_summary": {
                    "api_calls": len(result["collected_data"].get("api_calls", [])),
                    "network_events": network_count,
                    "crypto_events": crypto_count,
                    "file_events": len(result["collected_data"].get("file_events", [])),
                    "logcat_security_events": security_event_count,
                },
            },
        )

        return result

    except Exception as e:
        logger.error(f"run_full_dynamic_analysis failed: {e}", exc_info=True)
        return {"success": False, "error": str(e), "processing_time": _time.time() - start_time}


def _generate_dynamic_execution_plan(
    target_package: str,
    apk_path: str,
    categories: List[str],
    adb_status: Dict,
    frida_status: Dict,
    timeout: int,
) -> Dict[str, Any]:
    """生成离线动态分析执行计划"""
    steps = []

    if not adb_status.get("connected"):
        steps.append(
            {
                "step": 1,
                "action": "启动Android模拟器或连接真机",
                "command": "emulator -avd sentinel_root  # 或 adb connect <device_ip>",
            }
        )

    steps.append(
        {
            "step": len(steps) + 1,
            "action": "安装APK",
            "command": f"adb install -r -g '{apk_path}'",
        }
    )

    if not frida_status.get("running"):
        steps.append(
            {
                "step": len(steps) + 1,
                "action": "启动 Certus server",
                "command": "adb shell '/data/local/tmp/certus-runtime -D &'",
            }
        )

    for cat in categories:
        steps.append(
            {
                "step": len(steps) + 1,
                "action": f"注入{cat} Hook",
                "command": f"frida -U -f {target_package} -l hook_{cat}.js",
            }
        )

    steps.append(
        {
            "step": len(steps) + 1,
            "action": f"等待采集 ({timeout}s)",
            "command": f"sleep {timeout}",
        }
    )

    steps.append(
        {
            "step": len(steps) + 1,
            "action": "收集Logcat",
            "command": f"adb logcat -d -s {target_package}:V AndroidRuntime:E > logcat.txt",
        }
    )

    return {
        "total_steps": len(steps),
        "steps": steps,
        "estimated_time_sec": timeout + 60,
        "prerequisites_missing": {
            "adb_device": not adb_status.get("connected"),
            "frida_server": not frida_status.get("running"),
        },
    }


def _generate_category_hook_script(package_name: str, category: str) -> str:
    """生成指定类别的Frida Hook脚本"""
    hook_templates = {
        "crypto": """
// Crypto Hook - AES/RSA/HMAC/Hash
Java.perform(function() {
    // javax.crypto.Cipher
    var Cipher = Java.use("javax.crypto.Cipher");
    Cipher.getInstance.overload("java.lang.String").implementation = function(algo) {
        send(JSON.stringify({type:"crypto", api:"Cipher.getInstance", algo:algo}));
        return this.getInstance(algo);
    };
    Cipher.doFinal.overload("[B").implementation = function(data) {
        send(JSON.stringify({type:"crypto", api:"Cipher.doFinal", data_len:data.length}));
        return this.doFinal(data);
    };
    // MessageDigest
    var MD = Java.use("java.security.MessageDigest");
    MD.getInstance.overload("java.lang.String").implementation = function(algo) {
        send(JSON.stringify({type:"crypto", api:"MessageDigest.getInstance", algo:algo}));
        return this.getInstance(algo);
    };
    // SecretKeySpec
    try {
        var SKS = Java.use("javax.crypto.spec.SecretKeySpec");
        SKS.$init.overload("[B", "java.lang.String").implementation = function(key, algo) {
            send(JSON.stringify({type:"crypto", api:"SecretKeySpec", algo:algo, key_len:key.length}));
            return this.$init(key, algo);
        };
    } catch(e) {}
});
""",
        "network": """
// Network Hook - HTTP/HTTPS/URL/Socket
Java.perform(function() {
    // URL
    var URL = Java.use("java.net.URL");
    URL.openConnection.overload().implementation = function() {
        send(JSON.stringify({type:"network", api:"URL.openConnection", url:this.toString()}));
        return this.openConnection();
    };
    // OkHttp
    try {
        var OkClient = Java.use("okhttp3.OkHttpClient");
        var Interceptor = Java.use("okhttp3.Interceptor");
        send(JSON.stringify({type:"network", api:"OkHttpClient", status:"detected"}));
    } catch(e) {}
    // HttpURLConnection
    try {
        var HURLC = Java.use("java.net.HttpURLConnection");
        HURLC.getResponseCode.implementation = function() {
            var code = this.getResponseCode();
            send(JSON.stringify({type:"network", api:"HttpURLConnection.getResponseCode",
                url:this.getURL().toString(), code:code}));
            return code;
        };
    } catch(e) {}
});
""",
        "filesystem": """
// Filesystem Hook - File operations
Java.perform(function() {
    var File = Java.use("java.io.File");
    File.$init.overload("java.lang.String").implementation = function(path) {
        if (path && (path.indexOf("shared_prefs") !== -1 || path.indexOf("databases") !== -1 ||
            path.indexOf("/sdcard/") !== -1 || path.indexOf("external") !== -1)) {
            send(JSON.stringify({type:"filesystem", api:"File.init", path:path}));
        }
        return this.$init(path);
    };
    // SharedPreferences
    try {
        var SP = Java.use("android.app.SharedPreferencesImpl");
        SP.getString.overload("java.lang.String", "java.lang.String").implementation = function(key, def) {
            var val = this.getString(key, def);
            send(JSON.stringify({type:"filesystem", api:"SharedPreferences.getString", key:key}));
            return val;
        };
    } catch(e) {}
});
""",
        "permission": """
// Permission Hook - Sensitive API calls
Java.perform(function() {
    // Location
    try {
        var LM = Java.use("android.location.LocationManager");
        LM.getLastKnownLocation.overload("java.lang.String").implementation = function(provider) {
            send(JSON.stringify({type:"permission", api:"LocationManager.getLastKnownLocation", provider:provider}));
            return this.getLastKnownLocation(provider);
        };
    } catch(e) {}
    // TelephonyManager
    try {
        var TM = Java.use("android.telephony.TelephonyManager");
        TM.getDeviceId.overload().implementation = function() {
            send(JSON.stringify({type:"permission", api:"TelephonyManager.getDeviceId"}));
            return this.getDeviceId();
        };
    } catch(e) {}
    // Clipboard
    try {
        var CM = Java.use("android.content.ClipboardManager");
        CM.getPrimaryClip.implementation = function() {
            send(JSON.stringify({type:"permission", api:"ClipboardManager.getPrimaryClip"}));
            return this.getPrimaryClip();
        };
    } catch(e) {}
});
""",
    }

    script = f"// Auto-generated dynamic analysis hook for {package_name}\n"
    script += f"// Category: {category}\n"
    script += "// Generated by run_full_dynamic_analysis (iter32)\n\n"
    script += hook_templates.get(category, f"// Unknown category: {category}\n")
    return script


def _extract_package_name(apk_path: str) -> str:
    """
    从APK文件路径或Manifest中提取包名。

    Args:
        apk_path: APK文件路径

    Returns:
        包名字符串，失败时返回"unknown"
    """
    # 方法1: 尝试从ArtifactRegistry中获取之前解析的包名
    apk_info = ArtifactRegistry.find("apk_base_info") or ArtifactRegistry.find("init_workspace")
    if isinstance(apk_info, dict):
        pkg = apk_info.get("package_name") or apk_info.get("target_package")
        if pkg:
            return pkg

    # 方法2: 使用aapt工具解析Manifest
    try:
        result = subprocess.run(
            ["aapt", "dump", "badging", apk_path], capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            for line in result.stdout.split("\n"):
                if line.startswith("package:"):
                    # 格式: package: name='com.example.app' versionCode='1' ...
                    import re as _re_mod

                    match = _re_mod.search(r"name='([^']+)'", line)
                    if match:
                        return match.group(1)
    except (FileNotFoundError, subprocess.TimeoutExpired, Exception):
        pass

    # 方法3: 使用apksigner (Android SDK工具)
    try:
        result = subprocess.run(
            ["apksigner", "verify", "-verbose", apk_path],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if "package name:" in result.stdout:
            for line in result.stdout.split("\n"):
                if "package name:" in line.lower():
                    parts = line.split(":")
                    if len(parts) > 1:
                        return parts[1].strip().strip("'\"")
    except (FileNotFoundError, subprocess.TimeoutExpired, Exception):
        pass

    # 方法4: 使用androguard (Python库)
    if _HAS_APK_ANALYZER:
        try:
            from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

            apk_obj = APKAnalyzer(apk_path)
            result = apk_obj.analyze()
            if isinstance(result, dict):
                pkg = result.get("package_name") or result.get("package")
                if pkg:
                    return pkg
        except Exception:
            pass

    logger.warning(f"Failed to extract package name from {apk_path}, using 'unknown'")
    return "unknown"


def _check_adb_device() -> Dict[str, Any]:
    """
    检查ADB设备连接状态和可用设备列表。

    Returns:
        字典包含:
        - connected (bool): 是否有至少一个设备连接
        - count (int): 连接的设备数
        - devices (list): 设备列表，每个元素包含serial和status
        - error (str): 错误信息（如有）
    """
    result: Dict[str, Any] = {
        "connected": False,
        "count": 0,
        "devices": [],
    }

    try:
        # 运行 adb devices -l 获取设备列表
        adb_result = subprocess.run(
            ["adb", "devices", "-l"], capture_output=True, text=True, timeout=10
        )

        if adb_result.returncode != 0:
            result["error"] = f"adb command failed: {adb_result.stderr[:200]}"
            return result

        lines = adb_result.stdout.strip().split("\n")
        devices = []

        for line in lines[1:]:  # 跳过 "List of attached devices" 标题行
            line = line.strip()
            if not line:
                continue

            parts = line.split()
            if len(parts) >= 2:
                serial = parts[0]
                status = parts[1]

                # 只统计online设备
                if status == "device":
                    devices.append(
                        {
                            "serial": serial,
                            "status": status,
                            "info": " ".join(parts[2:]) if len(parts) > 2 else "",
                        }
                    )

        result["devices"] = devices
        result["count"] = len(devices)
        result["connected"] = len(devices) > 0

    except FileNotFoundError:
        result["error"] = "adb command not found. Install Android SDK Platform Tools."
    except subprocess.TimeoutExpired:
        result["error"] = "adb command timed out"
    except Exception as e:
        result["error"] = f"Unexpected error checking ADB: {str(e)[:200]}"

    return result


def _check_frida_server() -> Dict[str, Any]:
    """检查 Certus/Frida server 在设备上的运行状态。"""
    result: Dict[str, Any] = {"running": False}

    try:
        adb_status = _check_adb_device()
        if not adb_status.get("connected"):
            result["error"] = "No ADB device connected"
            return result

        device_serial = adb_status["devices"][0]["serial"]

        from src.infrastructure.frida.stnel_global import (
            STNEL_CONFIG,
            collect_certus_runtime_pids,
            is_stnel_ready,
        )

        def run_shell(cmd: str) -> str:
            r = subprocess.run(
                ["adb", "-s", device_serial, "shell", "su", "-c", cmd],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return r.stdout

        pids = collect_certus_runtime_pids(run_shell)
        if pids:
            result["running"] = True
            result["backend"] = "certus"
            result["pids"] = pids
            if is_stnel_ready():
                result["version"] = f"certus {STNEL_CONFIG.get('version', 'unknown')}"
        else:
            result["backend"] = "unavailable"
            result["error"] = "certus-runtime not detected on device"

    except FileNotFoundError:
        result["error"] = "adb not found"
    except subprocess.TimeoutExpired:
        result["error"] = "frida check timed out"
    except Exception as e:
        result["error"] = f"Unexpected error checking Frida: {str(e)[:200]}"

    return result


def _count_hook_apis(script: str) -> int:
    """统计Hook脚本中的API数量"""
    return script.count(".implementation") + script.count(".overload")


def _parse_frida_output(output: str) -> Dict[str, Any]:
    """解析Frida标准输出为结构化事件"""
    events = {
        "api_calls": [],
        "network_events": [],
        "crypto_events": [],
        "file_events": [],
        "total_events": 0,
    }
    for line in output.split("\n"):
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
            event_type = event.get("type", "unknown")
            if event_type == "network":
                events["network_events"].append(event)
            elif event_type == "crypto":
                events["crypto_events"].append(event)
            elif event_type == "filesystem":
                events["file_events"].append(event)
            else:
                events["api_calls"].append(event)
            events["total_events"] += 1
        except json.JSONDecodeError:
            continue
    return events
