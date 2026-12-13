#!/usr/bin/env python3
"""
Advanced Reporting Tools (iter163 Phase 5)
==========================================

4 new tools:
- generate_sarif_report: SARIF 2.1.0 标准化报告输出
- generate_forensic_report: 数字取证报告(证据链+时间线)
- generate_pentest_report: 渗透测试报告(OWASP/NIST映射)
- audit_masvs_full: MASVS 2.1 全量合规报告(8类别评分)

对接模块:
- src/analyzers_unified/reporting/sarif_renderer.py (~362行)
- src/analyzers_unified/reporting/forensic_report.py (~683行)
- src/analyzers_unified/reporting/pentest_report_generator.py (~594行)
- src/analyzers_unified/reporting/masvs_report.py (~400行)
"""

import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


try:
    from langchain_core.tools import tool
except ImportError:

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


logger = logging.getLogger(__name__)

# === Backend Activation Flags (R36 pattern, iter68 Batch 3) ===
try:
    from src.analyzers_unified.reporting.sarif_renderer import findings_to_sarif

    _HAS_SARIF_RENDERER = True
except ImportError:
    _HAS_SARIF_RENDERER = False

try:
    from src.analyzers_unified.reporting.forensic_report import ForensicReportGenerator

    _HAS_FORENSIC_REPORT = True
except ImportError:
    _HAS_FORENSIC_REPORT = False

try:
    from src.analyzers_unified.reporting.pentest_report_generator import ReportBuilder

    _HAS_PENTEST_REPORT = True
except ImportError:
    _HAS_PENTEST_REPORT = False

try:
    from src.analyzers_unified.reporting.masvs_report import MASVSReportGenerator

    _HAS_MASVS_REPORT = True
except ImportError:
    _HAS_MASVS_REPORT = False


def _safe_dict(obj: Any, max_depth: int = 3) -> Any:
    """Safely convert dataclass/object to dict."""
    if max_depth <= 0:
        return str(obj)[:200]
    if isinstance(obj, dict):
        return {k: _safe_dict(v, max_depth - 1) for k, v in list(obj.items())[:50]}
    if isinstance(obj, (list, tuple)):
        return [_safe_dict(v, max_depth - 1) for v in obj[:30]]
    if isinstance(obj, (str, int, float, bool, type(None))):
        return obj
    if hasattr(obj, "to_dict"):
        return _safe_dict(obj.to_dict(), max_depth - 1)
    if hasattr(obj, "__dict__"):
        return {
            k: _safe_dict(v, max_depth - 1)
            for k, v in obj.__dict__.items()
            if not k.startswith("_")
        }
    return str(obj)[:300]


# =============================================================================
# Tool 1: generate_sarif_report (114th)
# =============================================================================


class GenerateSarifReportInput(BaseModel):
    workspace_id: str = Field(description="SharedWorkspace工作区路径")
    target_name: str = Field(default="unknown", description="分析目标名称")
    analysis_type: str = Field(default="security", description="分析类型")
    output_path: Optional[str] = Field(default=None, description="SARIF输出文件路径(可选)")


@tool("generate_sarif_report", args_schema=GenerateSarifReportInput)
@standardize_tool_output
def generate_sarif_report(
    workspace_id: str,
    target_name: str = "unknown",
    analysis_type: str = "security",
    output_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    生成 SARIF 2.1.0 标准化安全报告 (Phase 5)。

    SARIF (Static Analysis Results Interchange Format) 是 OASIS 标准,
    支持 GitHub Code Scanning / Azure DevOps / SonarQube 等 CI/CD 集成。

    功能:
    - 从 ArtifactRegistry 自动收集所有 findings
    - 映射到 SARIF 2.1.0 result/rule 结构
    - 包含 MASVS 规则定义
    - 支持攻击路径 → SARIF graph 转换
    - 输出到文件或返回 JSON

    输入: workspace路径 + 目标名称 + 分析类型
    输出: SARIF JSON文档 + 统计信息
    """
    try:
        from src.analyzers_unified.reporting.sarif_renderer import (
            findings_to_sarif,
            render_sarif_to_file,
        )

        # 从 ArtifactRegistry 收集 findings
        all_findings = []
        registry_data = ArtifactRegistry.find_all()
        for tool_name, data in registry_data.items():
            if isinstance(data, dict):
                findings = data.get("findings", data.get("vulnerabilities", []))
                if isinstance(findings, list):
                    for f in findings:
                        if isinstance(f, dict):
                            f.setdefault("source_tool", tool_name)
                            all_findings.append(f)

        # 也从 workspace artifacts 目录加载
        artifacts_dir = os.path.join(workspace_id, "artifacts") if workspace_id else ""
        if artifacts_dir and os.path.isdir(artifacts_dir):
            for fname in os.listdir(artifacts_dir):
                if not fname.endswith(".json"):
                    continue
                fpath = os.path.join(artifacts_dir, fname)
                try:
                    with open(fpath, encoding="utf-8") as f:
                        adata = json.load(f)
                    if isinstance(adata, dict):
                        findings = adata.get("findings", [])
                        if isinstance(findings, list):
                            source = adata.get("tool_name", fname.replace(".json", ""))
                            for af in findings:
                                if isinstance(af, dict):
                                    af.setdefault("source_tool", source)
                                    all_findings.append(af)
                except (OSError, json.JSONDecodeError):
                    continue

        # 收集攻击路径
        attack_paths = None
        attack_data = ArtifactRegistry.get("synthesize_attack_paths")
        if attack_data and isinstance(attack_data, dict):
            attack_paths = attack_data.get("attack_paths", [])

        # 收集合规映射
        compliance_mapping = None
        compliance_data = ArtifactRegistry.get("audit_masvs_compliance")
        if compliance_data and isinstance(compliance_data, dict):
            compliance_mapping = compliance_data

        # 生成 SARIF
        sarif_doc = findings_to_sarif(
            findings=all_findings,
            target_name=target_name,
            analysis_type=analysis_type,
            version="0.3.8-beta",
            strategy="auto",
            workspace_id=workspace_id,
            attack_paths=attack_paths,
            compliance_mapping=compliance_mapping,
        )

        result = {
            "success": True,
            "findings_count": len(all_findings),
            "sarif_version": sarif_doc.get("version", "2.1.0"),
            "runs": len(sarif_doc.get("runs", [])),
        }

        # 统计 severity
        severity_counts = {}
        for run in sarif_doc.get("runs", []):
            for r in run.get("results", []):
                level = r.get("level", "note")
                severity_counts[level] = severity_counts.get(level, 0) + 1
        result["severity_distribution"] = severity_counts

        # 输出到文件
        if output_path:
            file_path = render_sarif_to_file(sarif_doc, output_path)
            result["output_file"] = file_path
        elif workspace_id:
            sarif_path = os.path.join(workspace_id, "report.sarif.json")
            file_path = render_sarif_to_file(sarif_doc, sarif_path)
            result["output_file"] = file_path

        # 摘要(不放完整SARIF，太大)
        result["sarif_schema"] = sarif_doc.get("$schema", "")
        rules_count = 0
        for run in sarif_doc.get("runs", []):
            driver = run.get("tool", {}).get("driver", {})
            rules_count += len(driver.get("rules", []))
        result["rules_count"] = rules_count

        # Backend enrichment: CWE coverage analysis (module-level _HAS_SARIF_RENDERER)
        if _HAS_SARIF_RENDERER:
            try:
                cwe_ids = set()
                for run in sarif_doc.get("runs", []):
                    for r in run.get("results", []):
                        rule_id = r.get("ruleId", "")
                        if "CWE" in rule_id.upper():
                            cwe_ids.add(rule_id)
                        for prop_bag in [r.get("properties", {})]:
                            cwe_val = prop_bag.get("cwe_id", prop_bag.get("cwe", ""))
                            if cwe_val:
                                cwe_ids.add(str(cwe_val))
                result["cwe_coverage"] = len(cwe_ids)
                result["unique_cwes"] = sorted(cwe_ids)[:20]
                result["backend_activated"] = True
            except Exception as e:
                logger.debug(f"SARIF CWE enrichment failed: {e}")

        return result

    except ImportError as e:
        return {"success": False, "error": f"SARIF renderer不可用: {e}"}
    except Exception as e:
        logger.error(f"SARIF report generation failed: {e}", exc_info=True)
        return {"success": False, "error": f"SARIF报告生成失败: {e!s}"}


# =============================================================================
# Tool 2: generate_forensic_report (115th)
# =============================================================================


class GenerateForensicReportInput(BaseModel):
    case_id: str = Field(description="案件ID")
    case_title: str = Field(description="案件标题")
    analyst_name: str = Field(default="Innora-Sentinel", description="分析师名称")


@tool("generate_forensic_report", args_schema=GenerateForensicReportInput)
@standardize_tool_output
def generate_forensic_report(
    case_id: str,
    case_title: str,
    analyst_name: str = "Innora-Sentinel",
) -> Dict[str, Any]:
    """
    生成数字取证报告 (Phase 5)。

    集成 ForensicReportGenerator:
    - ISO 27037 / NIST SP 800-86 / RFC 3227 合规
    - 证据链管理(SHA-256完整性验证)
    - 时间线事件重建
    - 监管链记录(custody chain)
    - 风险评分 + 修复建议

    自动从 ArtifactRegistry 收集所有分析结果构建取证报告。

    输入: 案件ID + 标题 + 分析师
    输出: 取证报告 (结构化JSON + 证据链 + 时间线)
    """
    try:
        from src.analyzers_unified.reporting.forensic_report import ForensicReportGenerator

        generator = ForensicReportGenerator()

        # 从 ArtifactRegistry 收集分析结果
        analysis_results = {}
        registry_data = ArtifactRegistry.find_all()
        for tool_name, data in registry_data.items():
            if isinstance(data, dict):
                analysis_results[tool_name] = data

        # 构建证据项(从关键工具结果)
        evidence_items = []
        evidence_sources = [
            ("init_workspace", "APK Workspace"),
            ("analyze_manifest", "AndroidManifest.xml Analysis"),
            ("scan_hardcoded_secrets", "Hardcoded Secrets Scan"),
            ("execute_frida_dynamic", "Dynamic Analysis Results"),
            ("intercept_network_traffic", "Network Traffic Capture"),
        ]
        for tool_name, desc in evidence_sources:
            data = ArtifactRegistry.get(tool_name)
            if data and isinstance(data, dict):
                evidence_items.append(
                    {
                        "evidence_id": f"EV-{tool_name}",
                        "evidence_type": "FILE",
                        "description": desc,
                        "hash_sha256": data.get("hash", "N/A"),
                        "collected_time": data.get("timestamp", ""),
                        "metadata": {"source_tool": tool_name},
                    }
                )

        # 案件信息
        case_info = {
            "case_id": case_id,
            "title": case_title,
            "analyst_name": analyst_name,
            "organization": "Innora Security",
        }

        # 生成报告
        report = generator.generate(
            case_id=case_id,
            case_title=case_title,
            analysis_results=analysis_results,
            evidence_items=evidence_items,
            case_info=case_info,
        )

        result = _safe_dict(report)
        if isinstance(result, dict):
            result["success"] = True
            result["evidence_count"] = len(evidence_items)
            result["analysis_tools_used"] = len(analysis_results)
        else:
            result = {
                "success": True,
                "report": result,
                "evidence_count": len(evidence_items),
                "analysis_tools_used": len(analysis_results),
            }

        # Backend enrichment: risk score + risk summary (module-level _HAS_FORENSIC_REPORT)
        if _HAS_FORENSIC_REPORT and isinstance(result, dict):
            try:
                risk_score = generator._calculate_risk_score(analysis_results)
                risk_summary = generator._generate_risk_summary(analysis_results)
                result["risk_score"] = risk_score
                result["risk_summary"] = risk_summary
                result["backend_activated"] = True
            except Exception as e:
                logger.debug(f"Forensic risk enrichment failed: {e}")

        return result

    except ImportError as e:
        return {"success": False, "error": f"ForensicReportGenerator不可用: {e}"}
    except Exception as e:
        logger.error(f"Forensic report generation failed: {e}", exc_info=True)
        return {"success": False, "error": f"取证报告生成失败: {e!s}"}


# =============================================================================
# Tool 3: generate_pentest_report (116th)
# =============================================================================


class GeneratePentestReportInput(BaseModel):
    target: str = Field(description="渗透测试目标名称")
    scope: Optional[List[str]] = Field(default=None, description="测试范围列表")
    output_format: str = Field(default="markdown", description="输出格式: markdown/json/html")


@tool("generate_pentest_report", args_schema=GeneratePentestReportInput)
@standardize_tool_output
def generate_pentest_report(
    target: str,
    scope: Optional[List[str]] = None,
    output_format: str = "markdown",
) -> Dict[str, Any]:
    """
    生成渗透测试报告 (Phase 5)。

    集成 MarkdownReportGenerator + ComplianceMapper:
    - OWASP Top 10 2021 合规映射
    - NIST 分类映射
    - Executive Summary 自动生成
    - 按严重性分级的技术详情
    - PoC 代码嵌入
    - CVSS 评分 + CWE 映射

    自动从 ArtifactRegistry 收集攻击/渗透测试结果。

    输入: 目标名称 + 范围 + 输出格式
    输出: 渗透测试报告 (Markdown/JSON/HTML)
    """
    try:
        from src.analyzers_unified.reporting.pentest_report_generator import (
            Finding,
            MarkdownReportGenerator,
            PentestReport,
            ReportFormat,
            ReportSeverity,
        )

        # 映射格式
        format_map = {
            "markdown": ReportFormat.MARKDOWN,
            "json": ReportFormat.JSON,
            "html": ReportFormat.HTML,
        }
        fmt = format_map.get(output_format, ReportFormat.MARKDOWN)

        # 从 ArtifactRegistry 收集 pentest 相关结果
        findings = []
        pentest_tools = [
            "probe_server_endpoints",
            "synthesize_attack_paths",
            "cross_validate_findings",
            "test_known_credentials",
            "audit_server_source",
            "fuzz_ipc_endpoints",
            "fuzz_intent_extras",
            "assess_and_generate_poc",
            "verify_local_ipc_poc",
            "analyze_ipc_attack_surface",
        ]

        severity_map = {
            "critical": ReportSeverity.CRITICAL,
            "high": ReportSeverity.HIGH,
            "medium": ReportSeverity.MEDIUM,
            "low": ReportSeverity.LOW,
            "info": ReportSeverity.INFO,
        }

        for tool_name in pentest_tools:
            data = ArtifactRegistry.get(tool_name)
            if not data or not isinstance(data, dict):
                continue
            tool_findings = data.get("findings", data.get("vulnerabilities", []))
            if isinstance(tool_findings, list):
                for f in tool_findings[:20]:
                    if isinstance(f, dict):
                        sev_str = f.get("severity", "medium").lower()
                        findings.append(
                            Finding(
                                title=f.get("title", f.get("description", "Unknown")[:80]),
                                severity=severity_map.get(sev_str, ReportSeverity.MEDIUM),
                                description=f.get("description", ""),
                                location=f.get("location", f.get("file", "")),
                                evidence=f.get("evidence", []),
                                impact=f.get("impact", ""),
                                remediation=f.get("remediation", ""),
                                cwe_id=f.get("cwe_id", f.get("cwe", "")),
                                cvss_score=float(f.get("cvss_score", 0.0)),
                                poc_code=f.get("poc_code", f.get("poc", "")),
                            )
                        )

        # 也收集通用 security findings
        for tool_name in [
            "detect_malware_behavior",
            "scan_hardcoded_secrets",
            "audit_webview_security",
            "detect_data_leakage",
        ]:
            data = ArtifactRegistry.get(tool_name)
            if not data or not isinstance(data, dict):
                continue
            tool_findings = data.get("findings", [])
            if isinstance(tool_findings, list):
                for f in tool_findings[:10]:
                    if isinstance(f, dict):
                        sev_str = f.get("severity", "medium").lower()
                        findings.append(
                            Finding(
                                title=f.get("title", f.get("description", "Unknown")[:80]),
                                severity=severity_map.get(sev_str, ReportSeverity.MEDIUM),
                                description=f.get("description", ""),
                                location=f.get("location", ""),
                                remediation=f.get("remediation", ""),
                            )
                        )

        # 构建 PentestReport
        report = PentestReport(
            target=target,
            scope=scope or [target],
            start_date="auto",
            end_date="auto",
            findings=findings,
        )

        # 生成报告
        generator = MarkdownReportGenerator()
        report_content = generator.generate(report, format=fmt)

        result = {
            "success": True,
            "target": target,
            "total_findings": len(findings),
            "format": output_format,
            "report_length": len(report_content) if isinstance(report_content, str) else 0,
        }

        # 按严重性统计
        sev_counts = {}
        for f in findings:
            sev_name = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
            sev_counts[sev_name] = sev_counts.get(sev_name, 0) + 1
        result["severity_distribution"] = sev_counts

        # 报告内容摘要(前2000字符)
        if isinstance(report_content, str):
            result["report_preview"] = report_content[:2000]
        elif isinstance(report_content, dict):
            result["report_data"] = _safe_dict(report_content)

        # Backend enrichment: OWASP/NIST compliance mapping (module-level _HAS_PENTEST_REPORT)
        if _HAS_PENTEST_REPORT and findings:
            try:
                from src.analyzers_unified.reporting.pentest_report_generator import (
                    ComplianceMapper,
                )

                mapper = ComplianceMapper()
                owasp_mapping = mapper.map_to_owasp(findings)
                nist_mapping = mapper.map_to_nist(findings)
                result["owasp_mapping"] = (
                    {k: len(v) for k, v in owasp_mapping.items()}
                    if isinstance(owasp_mapping, dict)
                    else {}
                )
                result["nist_mapping"] = (
                    {k: len(v) for k, v in nist_mapping.items()}
                    if isinstance(nist_mapping, dict)
                    else {}
                )
                result["compliance_enriched"] = True
                result["backend_activated"] = True
            except Exception as e:
                logger.debug(f"Pentest compliance enrichment failed: {e}")

        return result

    except ImportError as e:
        return {"success": False, "error": f"PentestReportGenerator不可用: {e}"}
    except Exception as e:
        logger.error(f"Pentest report generation failed: {e}", exc_info=True)
        return {"success": False, "error": f"渗透测试报告生成失败: {e!s}"}


# =============================================================================
# Tool 4: audit_masvs_full (117th)
# =============================================================================


class AuditMasvsFullInput(BaseModel):
    target_name: str = Field(default="unknown", description="APK目标名称")
    target_version: Optional[str] = Field(default=None, description="APK版本")


@tool("audit_masvs_full", args_schema=AuditMasvsFullInput)
@standardize_tool_output
def audit_masvs_full(
    target_name: str = "unknown",
    target_version: Optional[str] = None,
) -> Dict[str, Any]:
    """
    MASVS 2.1 全量合规报告 (Phase 5)。

    与 audit_masvs_compliance(规则引擎) 互补:
    - 使用 MASVSReportGenerator 生成完整合规报告
    - 8 核心类别评分: STORAGE/CRYPTO/AUTH/NETWORK/PLATFORM/CODE/PRIVACY/RESILIENCE
    - 合规等级: L2(>=85) / L1(>=70) / RESILIENCE(>=60) / FAILED
    - 自动聚合所有 Tool findings 并按 MASVS 类别归类
    - Markdown + JSON 双格式输出

    输入: 目标名称 + 版本
    输出: MASVS合规报告 (评分 + 类别 + findings + 建议)
    """
    try:
        from src.analyzers_unified.reporting.masvs_report import MASVSReportGenerator

        generator = MASVSReportGenerator()

        # MASVS 类别关键词映射
        category_keywords = {
            "STORAGE": [
                "storage",
                "keystore",
                "database",
                "shared_pref",
                "file",
                "backup",
                "clipboard",
                "cache",
                "log",
                "sqlite",
            ],
            "CRYPTO": [
                "crypto",
                "encrypt",
                "decrypt",
                "hash",
                "aes",
                "rsa",
                "key",
                "certificate",
                "tls",
                "ssl",
                "cipher",
            ],
            "AUTH": [
                "auth",
                "login",
                "session",
                "token",
                "biometric",
                "password",
                "credential",
                "oauth",
            ],
            "NETWORK": [
                "network",
                "http",
                "https",
                "api",
                "endpoint",
                "certificate",
                "pinning",
                "proxy",
                "mitm",
            ],
            "PLATFORM": [
                "intent",
                "ipc",
                "provider",
                "broadcast",
                "webview",
                "deeplink",
                "permission",
                "component",
                "export",
            ],
            "CODE": [
                "obfuscat",
                "packer",
                "tamper",
                "debug",
                "root",
                "jailbreak",
                "integrity",
                "native",
                "memory",
            ],
            "PRIVACY": [
                "privacy",
                "pii",
                "gdpr",
                "ccpa",
                "tracking",
                "analytics",
                "consent",
                "data_collection",
            ],
            "RESILIENCE": [
                "rasp",
                "anti_debug",
                "anti_tamper",
                "anti_reverse",
                "emulator",
                "frida",
                "hook",
                "protection",
            ],
        }

        # 从 ArtifactRegistry 收集并分类 findings
        categorized_findings: Dict[str, List[Dict]] = {cat: [] for cat in category_keywords}

        registry_data = ArtifactRegistry.find_all()
        for tool_name, data in registry_data.items():
            if not isinstance(data, dict):
                continue
            findings_list = data.get("findings", data.get("vulnerabilities", []))
            if not isinstance(findings_list, list):
                continue
            for f in findings_list[:50]:
                if not isinstance(f, dict):
                    continue
                # 按关键词分类
                f_text = json.dumps(f, default=str).lower()
                f.setdefault("source_tool", tool_name)
                matched = False
                for cat, keywords in category_keywords.items():
                    for kw in keywords:
                        if kw in f_text:
                            categorized_findings[cat].append(f)
                            matched = True
                            break
                    if matched:
                        break
                if not matched:
                    # 默认放入 CODE
                    categorized_findings["CODE"].append(f)

        # 生成报告
        report = generator.generate(categorized_findings)

        # 设置目标信息
        if hasattr(report, "target_name"):
            report.target_name = target_name
        if hasattr(report, "target_version") and target_version:
            report.target_version = target_version

        result = _safe_dict(report)
        if isinstance(result, dict):
            result["success"] = True
            total = sum(len(v) for v in categorized_findings.values())
            result["total_findings_categorized"] = total
            result["categories_with_findings"] = {
                cat: len(findings) for cat, findings in categorized_findings.items() if findings
            }
        else:
            result = {"success": True, "report": result}

        # 也生成 Markdown 摘要
        try:
            md_content = generator.export_markdown(report)
            if isinstance(md_content, str):
                result["markdown_preview"] = md_content[:3000]
        except Exception:
            pass

        # Backend enrichment: compliance score + category breakdown (module-level _HAS_MASVS_REPORT)
        if _HAS_MASVS_REPORT and isinstance(result, dict):
            try:
                json_export = generator.export_json(report)
                if isinstance(json_export, dict):
                    result["overall_score"] = json_export.get("overall_score", 0)
                    result["compliance_level"] = json_export.get("compliance_level", "unknown")
                    cat_scores = json_export.get("category_scores", {})
                    result["category_score_summary"] = {
                        k: v.get("score", 0) if isinstance(v, dict) else 0
                        for k, v in cat_scores.items()
                    }
                result["backend_activated"] = True
            except Exception as e:
                logger.debug(f"MASVS score enrichment failed: {e}")

        return result

    except ImportError as e:
        return {"success": False, "error": f"MASVSReportGenerator不可用: {e}"}
    except Exception as e:
        logger.error(f"MASVS full audit failed: {e}", exc_info=True)
        return {"success": False, "error": f"MASVS全量审计失败: {e!s}"}
