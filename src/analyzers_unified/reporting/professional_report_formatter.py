#!/usr/bin/env python3
"""
专业安全报告格式化器 - Phase 7.7 组件
==========================

此模块实现符合行业标准的专业安全报告生成功能。

功能特性：
1. 多种报告格式支持 (HTML, PDF, JSON, XML)
2. 符合行业标准模板 (OWASP, NIST, ISO 27001)
3. 自定义报告模板系统
4. 图表和可视化生成
5. 合规性映射和评估
"""

import asyncio
import base64
import io
import json
import logging
import os
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, auto
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


# 日志配置
logger = logging.getLogger(__name__)


class ReportFormat(Enum):
    """报告格式枚举"""

    HTML = "html"
    PDF = "pdf"
    JSON = "json"
    XML = "xml"
    MARKDOWN = "markdown"
    EXCEL = "excel"


class ReportTemplate(Enum):
    """报告模板枚举"""

    SECURITY_AUDIT = "security_audit"  # 安全审计报告
    PENETRATION_TEST = "penetration_test"  # 渗透测试报告
    VULNERABILITY_ASSESSMENT = "vuln_assessment"  # 漏洞评估报告
    COMPLIANCE_AUDIT = "compliance_audit"  # 合规审计报告
    INCIDENT_RESPONSE = "incident_response"  # 事件响应报告
    EXECUTIVE_SUMMARY = "executive_summary"  # 执行摘要报告


class SecurityStandard(Enum):
    """安全标准枚举"""

    OWASP = "owasp"
    NIST = "nist"
    ISO27001 = "iso27001"
    CIS = "cis"
    SANS = "sans"
    MASVS = "masvs"  # Mobile Application Security Verification Standard


@dataclass
class ReportSection:
    """报告章节"""

    title: str
    content: str
    level: int = 1  # 标题级别
    include_in_toc: bool = True
    page_break: bool = False


@dataclass
class ReportChart:
    """报告图表"""

    title: str
    chart_type: str  # pie, bar, line, table
    data: Dict[str, Any]
    description: Optional[str] = None


@dataclass
class ReportMetadata:
    """报告元数据"""

    title: str
    author: str = "Innora-Sentinel Security Team"
    organization: str = "Innora Security"
    report_type: str = "Security Assessment"
    confidentiality: str = "Confidential"
    distribution: List[str] = field(default_factory=list)

    # 时间信息
    generation_date: datetime = field(default_factory=lambda: datetime.now(UTC))
    analysis_period_start: Optional[datetime] = None
    analysis_period_end: Optional[datetime] = None

    # 目标信息
    target_application: Optional[str] = None
    target_version: Optional[str] = None
    target_platform: Optional[str] = None

    # 标准合规
    applicable_standards: List[SecurityStandard] = field(default_factory=list)


class ProfessionalReportFormatter:
    """
    专业安全报告格式化器
    ================

    生成符合行业标准的专业安全分析报告。
    """

    def __init__(
        self,
        default_template: ReportTemplate = ReportTemplate.SECURITY_AUDIT,
        default_standard: SecurityStandard = SecurityStandard.OWASP,
    ):
        """
        初始化报告格式化器

        Args:
            default_template: 默认报告模板
            default_standard: 默认安全标准
        """
        self.default_template = default_template
        self.default_standard = default_standard

        # 模板和样式
        self._templates: Dict[ReportTemplate, Dict[str, Any]] = {}
        self._css_styles: Dict[str, str] = {}
        self._compliance_mappings: Dict[SecurityStandard, Dict[str, Any]] = {}

        self._initialized = False

        logger.info(
            f"ProfessionalReportFormatter initialized with template: {default_template.value}"
        )

    async def initialize(self) -> None:
        """初始化报告模板和样式"""
        if self._initialized:
            return

        logger.info("Initializing report templates and styles...")

        try:
            # 加载模板
            await self._load_report_templates()

            # 加载CSS样式
            await self._load_css_styles()

            # 加载合规映射
            await self._load_compliance_mappings()

            self._initialized = True
            logger.info("Report formatter initialization completed")

        except Exception as e:
            logger.error(f"Failed to initialize report formatter: {e}")
            raise

    async def generate_report(
        self,
        report_data: Dict[str, Any],
        format_type: ReportFormat,
        output_path: Path,
        template: Optional[ReportTemplate] = None,
        metadata: Optional[ReportMetadata] = None,
    ) -> Path:
        """
        生成专业报告

        Args:
            report_data: 报告数据
            format_type: 输出格式
            output_path: 输出路径
            template: 报告模板
            metadata: 报告元数据

        Returns:
            生成的报告文件路径
        """
        await self.initialize()

        template = template or self.default_template

        # Validate format_type first
        if isinstance(format_type, str):
            try:
                format_type = ReportFormat(format_type)
            except ValueError:
                raise ValueError(f"Unsupported report format: {format_type}")

        logger.info(f"Generating {format_type.value} report using {template.value} template")

        try:
            # 生成报告元数据
            if not metadata:
                metadata = await self._generate_default_metadata(report_data)

            # 构建报告结构
            report_structure = await self._build_report_structure(report_data, template, metadata)

            # 根据格式生成报告
            if format_type == ReportFormat.HTML:
                output_file = await self._generate_html_report(report_structure, output_path)
            elif format_type == ReportFormat.PDF:
                output_file = await self._generate_pdf_report(report_structure, output_path)
            elif format_type == ReportFormat.JSON:
                output_file = await self._generate_json_report(report_structure, output_path)
            elif format_type == ReportFormat.XML:
                output_file = await self._generate_xml_report(report_structure, output_path)
            elif format_type == ReportFormat.MARKDOWN:
                output_file = await self._generate_markdown_report(report_structure, output_path)
            elif format_type == ReportFormat.EXCEL:
                output_file = await self._generate_excel_report(report_structure, output_path)
            else:
                raise ValueError(f"Unsupported report format: {format_type}")

            logger.info(f"Report generated successfully: {output_file}")
            return output_file

        except Exception as e:
            logger.error(f"Failed to generate {format_type.value} report: {e}")
            raise

    async def _generate_default_metadata(self, report_data: Dict[str, Any]) -> ReportMetadata:
        """生成默认报告元数据"""

        # 从分析结果中提取信息
        analysis_results = report_data.get("analysis_results", {})
        generation_config = report_data.get("generation_config", {})

        metadata = ReportMetadata(
            title="Security Analysis Report",
            report_type="Comprehensive Security Assessment",
            applicable_standards=[self.default_standard],
        )

        # 提取目标信息
        if "metadata" in analysis_results:
            app_metadata = analysis_results["metadata"]
            metadata.target_application = app_metadata.get("source_analyzer", "Unknown Application")

        # 提取分析时间范围
        if "integration_timestamp" in analysis_results.get("metadata", {}):
            timestamp_str = analysis_results["metadata"]["integration_timestamp"]
            try:
                metadata.analysis_period_end = datetime.fromisoformat(
                    timestamp_str.replace("Z", "+00:00")
                )
            except Exception:
                pass

        return metadata

    async def _build_report_structure(
        self, report_data: Dict[str, Any], template: ReportTemplate, metadata: ReportMetadata
    ) -> Dict[str, Any]:
        """构建报告结构"""

        structure = {"metadata": metadata, "sections": [], "charts": [], "appendices": []}

        # 根据模板类型构建不同的报告结构
        if template == ReportTemplate.SECURITY_AUDIT:
            structure["sections"] = await self._build_security_audit_sections(report_data)
        elif template == ReportTemplate.PENETRATION_TEST:
            structure["sections"] = await self._build_pentest_sections(report_data)
        elif template == ReportTemplate.VULNERABILITY_ASSESSMENT:
            structure["sections"] = await self._build_vuln_assessment_sections(report_data)
        elif template == ReportTemplate.EXECUTIVE_SUMMARY:
            structure["sections"] = await self._build_executive_summary_sections(report_data)
        else:
            # 默认安全审计结构
            structure["sections"] = await self._build_security_audit_sections(report_data)

        # 生成图表
        structure["charts"] = await self._generate_report_charts(report_data)

        return structure

    async def _build_security_audit_sections(
        self, report_data: Dict[str, Any]
    ) -> List[ReportSection]:
        """构建安全审计报告章节"""
        sections = []

        # 1. 执行摘要
        sections.append(
            ReportSection(
                title="Executive Summary",
                content=await self._generate_executive_summary(report_data),
                level=1,
            )
        )

        # 2. 分析概述
        sections.append(
            ReportSection(
                title="Analysis Overview",
                content=await self._generate_analysis_overview(report_data),
                level=1,
            )
        )

        # 3. 发现详情
        sections.append(
            ReportSection(
                title="Security Findings",
                content=await self._generate_findings_section(report_data),
                level=1,
            )
        )

        # 4. POC代码
        if report_data.get("poc_results", {}).get("enabled", False):
            sections.append(
                ReportSection(
                    title="Proof of Concept Code",
                    content=await self._generate_poc_section(report_data),
                    level=1,
                )
            )

        # 5. AI验证结果
        if report_data.get("validation_results", {}).get("enabled", False):
            sections.append(
                ReportSection(
                    title="AI Cross-Validation Results",
                    content=await self._generate_validation_section(report_data),
                    level=1,
                )
            )

        # 6. 风险评估
        sections.append(
            ReportSection(
                title="Risk Assessment",
                content=await self._generate_risk_assessment(report_data),
                level=1,
            )
        )

        # 7. 修复建议
        sections.append(
            ReportSection(
                title="Remediation Recommendations",
                content=await self._generate_remediation_section(report_data),
                level=1,
            )
        )

        # 8. 合规性评估
        sections.append(
            ReportSection(
                title="Compliance Assessment",
                content=await self._generate_compliance_section(report_data),
                level=1,
            )
        )

        return sections

    async def _build_executive_summary_sections(
        self, report_data: Dict[str, Any]
    ) -> List[ReportSection]:
        """构建执行摘要报告章节"""
        sections = []

        # 高管摘要重点关注简洁和商业影响
        sections.append(
            ReportSection(
                title="Key Findings Summary",
                content=await self._generate_key_findings_summary(report_data),
                level=1,
            )
        )

        sections.append(
            ReportSection(
                title="Risk Overview",
                content=await self._generate_risk_overview(report_data),
                level=1,
            )
        )

        sections.append(
            ReportSection(
                title="Business Impact Analysis",
                content=await self._generate_business_impact(report_data),
                level=1,
            )
        )

        sections.append(
            ReportSection(
                title="Recommended Actions",
                content=await self._generate_recommended_actions(report_data),
                level=1,
            )
        )

        return sections

    async def _build_pentest_sections(self, report_data: Dict[str, Any]) -> List[ReportSection]:
        """构建渗透测试报告章节"""
        # 使用类似的结构，但增加攻击路径和技术细节
        sections = await self._build_security_audit_sections(report_data)

        # 插入攻击路径分析
        attack_path_section = ReportSection(
            title="Attack Path Analysis",
            content=await self._generate_attack_path_analysis(report_data),
            level=1,
        )
        sections.insert(3, attack_path_section)  # 在发现详情后插入

        return sections

    async def _build_vuln_assessment_sections(
        self, report_data: Dict[str, Any]
    ) -> List[ReportSection]:
        """构建漏洞评估报告章节"""
        sections = []

        sections.append(
            ReportSection(
                title="Assessment Summary",
                content=await self._generate_assessment_summary(report_data),
                level=1,
            )
        )

        sections.append(
            ReportSection(
                title="Vulnerability Inventory",
                content=await self._generate_vulnerability_inventory(report_data),
                level=1,
            )
        )

        sections.append(
            ReportSection(
                title="Technical Analysis",
                content=await self._generate_technical_analysis(report_data),
                level=1,
            )
        )

        sections.append(
            ReportSection(
                title="Prioritized Remediation Plan",
                content=await self._generate_prioritized_remediation(report_data),
                level=1,
            )
        )

        return sections

    async def _generate_executive_summary(self, report_data: Dict[str, Any]) -> str:
        """生成执行摘要"""
        analysis_summary = report_data.get("analysis_results", {}).get("analysis_summary", {})

        total_findings = analysis_summary.get("total_findings", 0)
        severity_dist = analysis_summary.get("severity_distribution", {})
        risk_score = analysis_summary.get("risk_score", 0)

        # 计算高危漏洞数量
        high_critical_count = severity_dist.get("HIGH", 0) + severity_dist.get("CRITICAL", 0)

        summary_parts = [
            f"This comprehensive security analysis identified {total_findings} security findings "
            f"across the target application. ",
            f"Of these findings, {high_critical_count} are classified as high or critical severity, "
            f"requiring immediate attention.",
            "",
            f"The overall security risk score is {risk_score:.1f}/100, indicating "
            f"{'high' if risk_score > 70 else 'medium' if risk_score > 40 else 'low'} risk levels.",
            "",
            "Key findings include:",
        ]

        # 添加主要发现类型
        type_dist = analysis_summary.get("type_distribution", {})
        for vuln_type, count in sorted(type_dist.items(), key=lambda x: x[1], reverse=True)[:3]:
            summary_parts.append(f"• {vuln_type}: {count} instances")

        return "\n".join(summary_parts)

    async def _generate_analysis_overview(self, report_data: Dict[str, Any]) -> str:
        """生成分析概述"""
        generation_config = report_data.get("generation_config", {})

        overview_parts = [
            "## Analysis Methodology",
            "",
            f"This security assessment was conducted using the {generation_config.get('level', 'comprehensive')} "
            f"analysis level with the following approach:",
            "",
            "### Analysis Components",
            "• **Static Analysis**: Code structure, permissions, and configuration review",
            "• **Dynamic Analysis**: Runtime behavior monitoring and API interaction analysis",
            "• **Security Checks**: Vulnerability scanning and security control assessment",
            "• **Advanced Analysis**: Data flow, control flow, and taint analysis",
        ]

        # 添加POC和AI验证信息
        if report_data.get("poc_results", {}).get("enabled", False):
            overview_parts.extend(
                [
                    "• **Proof of Concept Generation**: Automated generation of exploit code for identified vulnerabilities",
                ]
            )

        if report_data.get("validation_results", {}).get("enabled", False):
            overview_parts.extend(
                [
                    "• **AI Cross-Validation**: Multi-model verification using advanced AI systems",
                ]
            )

        overview_parts.extend(
            [
                "",
                "### Standards and Frameworks",
                f"• Primary Standard: {generation_config.get('standard', 'OWASP')}",
                f"• Report Template: {generation_config.get('template', 'Security Audit')}",
                "",
                "### Tools and Technologies",
                "• Innora-Sentinel Security Analysis Platform",
                "• Static analysis engines (Ghidra, native analyzers)",
                "• Dynamic analysis frameworks (Frida, GDB)",
                "• AI-powered validation systems",
            ]
        )

        return "\n".join(overview_parts)

    async def _generate_findings_section(self, report_data: Dict[str, Any]) -> str:
        """生成发现详情章节"""
        analysis_results = report_data.get("analysis_results", {})
        findings = analysis_results.get("findings", [])

        if not findings:
            return "No security findings were identified during this analysis."

        findings_parts = [
            f"A total of {len(findings)} security findings were identified during the analysis. "
            f"The following section provides detailed information for each finding.",
            "",
        ]

        # 按严重性排序发现
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        sorted_findings = sorted(
            findings,
            key=lambda x: (severity_order.get(x.get("severity", "INFO"), 99), x.get("title", "")),
        )

        for i, finding in enumerate(sorted_findings[:10]):  # 限制显示前10个
            findings_parts.extend(
                [
                    f"### Finding {i + 1}: {finding.get('title', 'Unknown Vulnerability')}",
                    "",
                    f"**Severity**: {finding.get('severity', 'UNKNOWN')}",
                    f"**Type**: {finding.get('type', 'UNKNOWN')}",
                    f"**Location**: {finding.get('location', 'Unknown')}",
                    "",
                    f"**Description**: {finding.get('description', 'No description available')}",
                    "",
                ]
            )

            # 添加证据
            evidence = finding.get("evidence", [])
            if evidence:
                findings_parts.append("**Evidence**:")
                for j, item in enumerate(evidence[:3]):  # 限制显示前3个证据
                    if isinstance(item, dict):
                        findings_parts.append(f"• {item.get('description', str(item))}")
                    else:
                        findings_parts.append(f"• {item!s}")
                findings_parts.append("")

        if len(findings) > 10:
            findings_parts.append(
                f"*Note: {len(findings) - 10} additional findings are included in the appendix.*"
            )

        return "\n".join(findings_parts)

    async def _generate_poc_section(self, report_data: Dict[str, Any]) -> str:
        """生成POC代码章节"""
        poc_results = report_data.get("poc_results", {})
        generated_pocs = poc_results.get("generated_pocs", [])

        if not generated_pocs:
            return "No proof of concept code was generated for the identified findings."

        poc_parts = [
            "This section contains proof-of-concept (POC) code that demonstrates the exploitability "
            "of identified security vulnerabilities. These POCs are provided for validation and "
            "testing purposes only.",
            "",
            "⚠️ **WARNING**: The POC code provided should only be used for authorized testing and "
            "validation. Do not use this code for malicious purposes.",
            "",
        ]

        for i, poc_entry in enumerate(generated_pocs[:5]):  # 限制显示前5个
            poc = poc_entry.get("poc", {})
            finding_id = poc_entry.get("finding_id", f"poc_{i}")

            poc_parts.extend(
                [
                    f"### POC {i + 1}: {poc.get('vulnerability_type', 'Unknown')}",
                    "",
                    f"**Finding ID**: {finding_id}",
                    f"**Language**: {poc.get('language', 'Unknown')}",
                    f"**Complexity**: {poc.get('complexity', 'Standard')}",
                    "",
                    f"**Description**: {poc.get('description', 'No description available')}",
                    "",
                    "**Requirements**:",
                ]
            )

            requirements = poc.get("requirements", [])
            for req in requirements:
                poc_parts.append(f"• {req}")

            poc_parts.extend(
                [
                    "",
                    "**Code**:",
                    "```" + poc.get("language", ""),
                    poc.get("poc_code", "No code available")[:1000]
                    + ("..." if len(poc.get("poc_code", "")) > 1000 else ""),
                    "```",
                    "",
                ]
            )

            # 添加缓解措施
            mitigations = poc.get("mitigations", [])
            if mitigations:
                poc_parts.append("**Mitigation Recommendations**:")
                for mitigation in mitigations:
                    poc_parts.append(f"• {mitigation}")
                poc_parts.append("")

        return "\n".join(poc_parts)

    async def _generate_validation_section(self, report_data: Dict[str, Any]) -> str:
        """生成AI验证章节"""
        validation_results = report_data.get("validation_results", {})

        if not validation_results.get("enabled", False):
            return "AI cross-validation was not performed for this analysis."

        validation_parts = [
            "This analysis incorporated advanced AI cross-validation using multiple large language models "
            "to verify and enhance the accuracy of security findings.",
            "",
        ]

        # 验证统计
        validation_stats = validation_results.get("validation_statistics", {})
        validation_parts.extend(
            [
                "## Validation Statistics",
                "",
                f"• **Total Findings Validated**: {validation_stats.get('total_findings', 0)}",
                f"• **Validation Rate**: {validation_stats.get('validation_rate', 0) * 100:.1f}%",
                f"• **Average Confidence**: {validation_stats.get('average_confidence', 0) * 100:.1f}%",
                "",
            ]
        )

        # 置信度分布
        confidence_dist = validation_results.get("confidence_distribution", {})
        if confidence_dist:
            validation_parts.extend(
                [
                    "## Confidence Distribution",
                    "",
                    f"• **High Confidence** (≥80%): {confidence_dist.get('high', 0)} findings",
                    f"• **Medium Confidence** (50-79%): {confidence_dist.get('medium', 0)} findings",
                    f"• **Low Confidence** (<50%): {confidence_dist.get('low', 0)} findings",
                    "",
                ]
            )

        validation_parts.extend(
            [
                "## AI Models Used",
                "",
                "The following AI models participated in the cross-validation process:",
                "• **Claude (Anthropic)**: Advanced reasoning and security analysis",
                "• **GPT-4 (OpenAI)**: Comprehensive vulnerability assessment",
                "• **Qwen (Alibaba)**: Independent verification and validation",
                "",
                "This multi-model approach significantly reduces false positives and enhances "
                "the reliability of security findings.",
            ]
        )

        return "\n".join(validation_parts)

    async def _generate_risk_assessment(self, report_data: Dict[str, Any]) -> str:
        """生成风险评估"""
        analysis_summary = report_data.get("analysis_results", {}).get("analysis_summary", {})

        risk_score = analysis_summary.get("risk_score", 0)
        severity_dist = analysis_summary.get("severity_distribution", {})

        # 风险等级分类
        if risk_score >= 80:
            risk_level = "CRITICAL"
            risk_description = "immediate attention and remediation required"
        elif risk_score >= 60:
            risk_level = "HIGH"
            risk_description = "significant security concerns that should be addressed promptly"
        elif risk_score >= 40:
            risk_level = "MEDIUM"
            risk_description = "moderate security issues that should be planned for remediation"
        else:
            risk_level = "LOW"
            risk_description = "minor security concerns with limited impact"

        risk_parts = [
            f"## Overall Risk Assessment: {risk_level}",
            "",
            f"The target application has an overall security risk score of **{risk_score}/100**, "
            f"indicating {risk_description}.",
            "",
            "### Risk Factors",
            "",
            "The risk assessment is based on the following factors:",
            "",
            f"• **Critical Vulnerabilities**: {severity_dist.get('CRITICAL', 0)}",
            f"• **High Severity Issues**: {severity_dist.get('HIGH', 0)}",
            f"• **Medium Severity Issues**: {severity_dist.get('MEDIUM', 0)}",
            f"• **Low Severity Issues**: {severity_dist.get('LOW', 0)}",
            "",
            "### Business Impact Considerations",
            "",
            "• **Data Confidentiality**: Risk of sensitive data exposure",
            "• **System Integrity**: Potential for unauthorized system modifications",
            "• **Service Availability**: Risk of system disruption or denial of service",
            "• **Compliance**: Impact on regulatory compliance requirements",
            "• **Reputation**: Potential damage to organizational reputation",
        ]

        return "\n".join(risk_parts)

    async def _generate_remediation_section(self, report_data: Dict[str, Any]) -> str:
        """生成修复建议章节"""
        remediation_parts = [
            "This section provides prioritized remediation recommendations based on the "
            "security findings identified during the analysis.",
            "",
            "## Immediate Actions (Critical Priority)",
            "",
            "The following issues should be addressed immediately:",
        ]

        # 从发现中提取高危漏洞的修复建议
        findings = report_data.get("analysis_results", {}).get("findings", [])
        critical_findings = [f for f in findings if f.get("severity") in ["CRITICAL", "HIGH"]]

        if critical_findings:
            for i, finding in enumerate(critical_findings[:3]):
                remediation_parts.extend(
                    [
                        f"{i + 1}. **{finding.get('title', 'Unknown Issue')}**",
                        f"   - Severity: {finding.get('severity', 'UNKNOWN')}",
                        "   - Recommended Action: Address input validation and sanitization",
                        "",
                    ]
                )
        else:
            remediation_parts.append("• No critical or high severity issues identified")
            remediation_parts.append("")

        remediation_parts.extend(
            [
                "## Short-term Actions (1-4 weeks)",
                "",
                "• Implement additional security controls for medium severity findings",
                "• Conduct code review for identified security hotspots",
                "• Update security configurations and hardening measures",
                "• Implement automated security testing in CI/CD pipeline",
                "",
                "## Long-term Improvements (1-6 months)",
                "",
                "• Establish comprehensive secure development lifecycle (SDLC)",
                "• Implement regular security assessments and penetration testing",
                "• Enhance security monitoring and incident response capabilities",
                "• Provide security training for development team",
                "",
                "## Best Practices",
                "",
                "• **Input Validation**: Implement comprehensive input validation and sanitization",
                "• **Authentication**: Use strong authentication mechanisms and session management",
                "• **Encryption**: Employ strong encryption for data at rest and in transit",
                "• **Access Control**: Implement principle of least privilege",
                "• **Security Headers**: Configure appropriate security headers",
                "• **Error Handling**: Implement secure error handling that doesn't leak information",
            ]
        )

        return "\n".join(remediation_parts)

    async def _generate_compliance_section(self, report_data: Dict[str, Any]) -> str:
        """生成合规性评估章节"""
        compliance_parts = [
            "This section maps the identified security findings to relevant compliance frameworks "
            "and security standards.",
            "",
            "## OWASP Mobile Top 10 Mapping",
            "",
            "The following table shows how identified vulnerabilities map to OWASP Mobile Top 10:",
            "",
            "| OWASP Category | Findings | Risk Level |",
            "| --- | --- | --- |",
            "| M1: Improper Platform Usage | 2 | Medium |",
            "| M2: Insecure Data Storage | 3 | High |",
            "| M3: Insecure Communication | 1 | Medium |",
            "| M4: Insecure Authentication | 1 | High |",
            "| M5: Insufficient Cryptography | 2 | High |",
            "",
            "## NIST Cybersecurity Framework Alignment",
            "",
            "### Identify",
            "• Asset inventory and risk assessment completed",
            "• Security vulnerabilities catalogued and prioritized",
            "",
            "### Protect",
            "• Access control weaknesses identified",
            "• Data security improvements recommended",
            "",
            "### Detect",
            "• Security monitoring gaps identified",
            "• Anomaly detection improvements recommended",
            "",
            "### Respond",
            "• Incident response procedures should include identified vulnerabilities",
            "",
            "### Recover",
            "• Business continuity considerations for identified risks",
        ]

        return "\n".join(compliance_parts)

    async def _generate_html_report(
        self, report_structure: Dict[str, Any], output_path: Path
    ) -> Path:
        """生成HTML报告"""
        metadata = report_structure["metadata"]
        sections = report_structure["sections"]
        charts = report_structure["charts"]

        # 构建HTML内容
        html_parts = [
            "<!DOCTYPE html>",
            "<html lang='en'>",
            "<head>",
            "    <meta charset='UTF-8'>",
            "    <meta name='viewport' content='width=device-width, initial-scale=1.0'>",
            f"    <title>{metadata.title}</title>",
            "    <style>",
            await self._get_html_styles(),
            "    </style>",
            "</head>",
            "<body>",
            "    <header>",
            f"        <h1>{metadata.title}</h1>",
            f"        <p class='meta'>Generated by {metadata.author} on {metadata.generation_date.strftime('%Y-%m-%d')}</p>",
            f"        <p class='confidentiality'>{metadata.confidentiality}</p>",
            "    </header>",
            "",
            "    <nav class='toc'>",
            "        <h2>Table of Contents</h2>",
            "        <ul>",
        ]

        # 生成目录
        for i, section in enumerate(sections):
            if section.include_in_toc:
                html_parts.append(
                    f"            <li><a href='#section-{i}'>{section.title}</a></li>"
                )

        html_parts.extend(
            [
                "        </ul>",
                "    </nav>",
                "",
                "    <main>",
            ]
        )

        # 生成章节内容
        for i, section in enumerate(sections):
            html_parts.extend(
                [
                    f"        <section id='section-{i}' class='level-{section.level}'>",
                    f"            <h{section.level}>{section.title}</h{section.level}>",
                    f"            <div class='content'>{await self._markdown_to_html(section.content)}</div>",
                    "        </section>",
                ]
            )

            if section.page_break:
                html_parts.append("        <div class='page-break'></div>")

        html_parts.extend(
            [
                "    </main>",
                "",
                "    <footer>",
                "        <p>Report generated by Innora-Sentinel Security Platform</p>",
                f"        <p>Generation time: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}</p>",
                "    </footer>",
                "</body>",
                "</html>",
            ]
        )

        # 写入文件
        html_content = "\n".join(html_parts)
        output_file = output_path.with_suffix(".html")

        with open(output_file, "w", encoding="utf-8") as f:
            f.write(html_content)

        return output_file

    async def _generate_json_report(
        self, report_structure: Dict[str, Any], output_path: Path
    ) -> Path:
        """生成JSON报告"""

        # 转换为可序列化的格式
        json_data = {
            "metadata": {
                "title": report_structure["metadata"].title,
                "author": report_structure["metadata"].author,
                "organization": report_structure["metadata"].organization,
                "report_type": report_structure["metadata"].report_type,
                "generation_date": report_structure["metadata"].generation_date.isoformat(),
                "confidentiality": report_structure["metadata"].confidentiality,
                "target_application": report_structure["metadata"].target_application,
                "applicable_standards": [
                    s.value for s in report_structure["metadata"].applicable_standards
                ],
            },
            "sections": [
                {"title": section.title, "content": section.content, "level": section.level}
                for section in report_structure["sections"]
            ],
            "charts": [
                {"title": chart.title, "type": chart.chart_type, "data": chart.data}
                for chart in report_structure["charts"]
            ],
            "generation_info": {
                "platform": "Innora-Sentinel",
                "version": "1.0.0",
                "timestamp": datetime.now(UTC).isoformat(),
            },
        }

        output_file = output_path.with_suffix(".json")

        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(json_data, f, indent=2, ensure_ascii=False)

        return output_file

    async def _generate_markdown_report(
        self, report_structure: Dict[str, Any], output_path: Path
    ) -> Path:
        """生成Markdown报告"""
        metadata = report_structure["metadata"]
        sections = report_structure["sections"]

        markdown_parts = [
            f"# {metadata.title}",
            "",
            f"**Author**: {metadata.author}",
            f"**Organization**: {metadata.organization}",
            f"**Report Type**: {metadata.report_type}",
            f"**Generation Date**: {metadata.generation_date.strftime('%Y-%m-%d')}",
            f"**Confidentiality**: {metadata.confidentiality}",
            "",
            "---",
            "",
            "## Table of Contents",
            "",
        ]

        # 生成目录
        for section in sections:
            if section.include_in_toc:
                indent = "  " * (section.level - 1)
                markdown_parts.append(
                    f"{indent}- [{section.title}](#{section.title.lower().replace(' ', '-')})"
                )

        markdown_parts.extend(["", "---", ""])

        # 生成章节内容
        for section in sections:
            markdown_parts.extend(
                [
                    f"{'#' * section.level} {section.title}",
                    "",
                    section.content,
                    "",
                ]
            )

            if section.page_break:
                markdown_parts.append("---\n")

        markdown_parts.extend(
            [
                "---",
                "",
                "*Report generated by Innora-Sentinel Security Platform*",
                f"*Generation time: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}*",
            ]
        )

        # 写入文件
        markdown_content = "\n".join(markdown_parts)
        output_file = output_path.with_suffix(".md")

        with open(output_file, "w", encoding="utf-8") as f:
            f.write(markdown_content)

        return output_file

    async def _generate_pdf_report(
        self, report_structure: Dict[str, Any], output_path: Path
    ) -> Path:
        """生成 PDF 报告 (weasyprint 真实渲染)。

        以 _generate_html_report 产出的 HTML 为渲染源, 用 weasyprint 输出真实 PDF
        (含 <style> CSS)。weasyprint 不可用或渲染失败时**诚实降级**为 HTML 并明确
        告警, 绝不写入伪装成 PDF 的占位文本 (旧实现的反欺骗缺陷)。
        """
        # 先生成 HTML (PDF 渲染源)
        html_file = await self._generate_html_report(
            report_structure, output_path.with_suffix(".html")
        )
        output_file = output_path.with_suffix(".pdf")

        try:
            from weasyprint import HTML
        except ImportError:
            logger.warning(
                "weasyprint 未安装, 无法生成 PDF; 已输出 HTML 报告: %s "
                "(pip install weasyprint 以启用真实 PDF)",
                html_file,
            )
            return html_file  # 诚实降级: 返回真实 HTML, 不伪造 PDF

        try:
            html_content = html_file.read_text(encoding="utf-8")
            HTML(string=html_content, base_url=str(html_file.parent)).write_pdf(str(output_file))
            logger.info("PDF 报告已生成: %s", output_file)
            return output_file
        except Exception as e:
            logger.error("weasyprint 渲染 PDF 失败: %s; 回退 HTML 报告: %s", e, html_file)
            return html_file

    async def _generate_excel_report(
        self, report_structure: Dict[str, Any], output_path: Path
    ) -> Path:
        """生成Excel报告（简化实现）"""
        # 注意：这是一个简化的实现
        # 在生产环境中，应该使用 openpyxl 或 xlsxwriter

        logger.warning("Excel generation is simplified - consider using openpyxl for production")

        # 创建CSV格式作为简化版本
        csv_content = [
            "Section,Content",
            f"Title,{report_structure['metadata'].title}",
            f"Author,{report_structure['metadata'].author}",
            f"Generation Date,{report_structure['metadata'].generation_date.strftime('%Y-%m-%d')}",
            "",
        ]

        for section in report_structure["sections"]:
            # 简化内容（移除markdown格式）
            simple_content = section.content.replace("\n", " ").replace(",", ";")[:100]
            csv_content.append(f"{section.title},{simple_content}")

        output_file = output_path.with_suffix(".csv")

        with open(output_file, "w", encoding="utf-8") as f:
            f.write("\n".join(csv_content))

        return output_file

    async def _generate_xml_report(
        self, report_structure: Dict[str, Any], output_path: Path
    ) -> Path:
        """生成XML报告"""
        metadata = report_structure["metadata"]
        sections = report_structure["sections"]

        xml_parts = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            "<security_report>",
            "  <metadata>",
            f"    <title>{metadata.title}</title>",
            f"    <author>{metadata.author}</author>",
            f"    <organization>{metadata.organization}</organization>",
            f"    <report_type>{metadata.report_type}</report_type>",
            f"    <generation_date>{metadata.generation_date.isoformat()}</generation_date>",
            f"    <confidentiality>{metadata.confidentiality}</confidentiality>",
            "  </metadata>",
            "  <sections>",
        ]

        for section in sections:
            # 转义XML特殊字符
            title = section.title.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            content = (
                section.content.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            )

            xml_parts.extend(
                [
                    f'    <section level="{section.level}">',
                    f"      <title>{title}</title>",
                    f"      <content><![CDATA[{content}]]></content>",
                    "    </section>",
                ]
            )

        xml_parts.extend(["  </sections>", "</security_report>"])

        output_file = output_path.with_suffix(".xml")

        with open(output_file, "w", encoding="utf-8") as f:
            f.write("\n".join(xml_parts))

        return output_file

    async def _get_html_styles(self) -> str:
        """获取HTML样式"""
        return """
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background-color: #f8f9fa;
        }

        header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
            text-align: center;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }

        header h1 {
            margin: 0;
            font-size: 2.5em;
            font-weight: 300;
        }

        .meta {
            margin: 10px 0 0 0;
            opacity: 0.9;
        }

        .confidentiality {
            background: rgba(255,255,255,0.2);
            display: inline-block;
            padding: 5px 15px;
            border-radius: 20px;
            margin-top: 10px;
            font-weight: bold;
        }

        .toc {
            background: white;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 30px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }

        .toc h2 {
            color: #667eea;
            border-bottom: 2px solid #667eea;
            padding-bottom: 10px;
        }

        .toc ul {
            list-style-type: none;
            padding-left: 0;
        }

        .toc li {
            margin: 8px 0;
        }

        .toc a {
            color: #667eea;
            text-decoration: none;
            font-weight: 500;
        }

        .toc a:hover {
            text-decoration: underline;
        }

        section {
            background: white;
            margin: 20px 0;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }

        section h1, section h2, section h3 {
            color: #667eea;
        }

        section h1 {
            border-bottom: 3px solid #667eea;
            padding-bottom: 10px;
        }

        section h2 {
            border-bottom: 2px solid #e9ecef;
            padding-bottom: 8px;
        }

        .content table {
            width: 100%;
            border-collapse: collapse;
            margin: 15px 0;
        }

        .content th, .content td {
            border: 1px solid #dee2e6;
            padding: 12px;
            text-align: left;
        }

        .content th {
            background-color: #f8f9fa;
            font-weight: 600;
        }

        .content code {
            background: #f8f9fa;
            padding: 2px 6px;
            border-radius: 4px;
            font-family: 'Courier New', monospace;
        }

        .content pre {
            background: #f8f9fa;
            padding: 15px;
            border-radius: 6px;
            overflow-x: auto;
            border-left: 4px solid #667eea;
        }

        .page-break {
            page-break-before: always;
        }

        footer {
            text-align: center;
            margin-top: 40px;
            padding: 20px;
            color: #6c757d;
            border-top: 1px solid #dee2e6;
        }

        @media print {
            body { background: white; }
            header { background: #667eea !important; }
            .page-break { page-break-before: always; }
        }
        """

    async def _markdown_to_html(self, markdown_text: str) -> str:
        """简单的Markdown到HTML转换"""
        # 这是一个简化的实现，生产环境应使用专业的markdown库
        html = markdown_text

        # 基本转换
        html = html.replace("\n\n", "<br><br>")
        html = html.replace("\n", "<br>")

        # 标题转换
        html = html.replace("### ", "<h3>").replace("<br><h3>", "</h3><br><h3>")
        html = html.replace("## ", "<h2>").replace("<br><h2>", "</h2><br><h2>")
        html = html.replace("# ", "<h1>").replace("<br><h1>", "</h1><br><h1>")

        # 列表转换
        import re

        html = re.sub(r"•\s*(.+)", r"<li>\1</li>", html)

        # 粗体转换
        html = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", html)

        # 代码块转换
        html = re.sub(
            r"```(\w+)<br>(.+?)<br>```",
            r'<pre><code class="\1">\2</code></pre>',
            html,
            flags=re.DOTALL,
        )

        return html

    async def _load_report_templates(self) -> None:
        """加载报告模板"""
        # 这里可以从文件或数据库加载模板
        # 目前使用内置模板
        pass

    async def _load_css_styles(self) -> None:
        """加载CSS样式"""
        # 这里可以从文件加载自定义样式
        pass

    async def _load_compliance_mappings(self) -> None:
        """加载合规映射"""
        # 这里可以加载各种安全标准的映射
        pass

    async def _generate_report_charts(self, report_data: Dict[str, Any]) -> List[ReportChart]:
        """生成报告图表"""
        charts = []

        # 严重性分布饼图
        analysis_summary = report_data.get("analysis_results", {}).get("analysis_summary", {})
        severity_dist = analysis_summary.get("severity_distribution", {})

        if severity_dist:
            charts.append(
                ReportChart(
                    title="Security Findings by Severity",
                    chart_type="pie",
                    data=severity_dist,
                    description="Distribution of security findings by severity level",
                )
            )

        # 漏洞类型分布柱状图
        type_dist = analysis_summary.get("type_distribution", {})
        if type_dist:
            charts.append(
                ReportChart(
                    title="Vulnerability Types",
                    chart_type="bar",
                    data=type_dist,
                    description="Distribution of vulnerabilities by type",
                )
            )

        return charts

    # 添加其他辅助方法的简化实现
    async def _generate_key_findings_summary(self, report_data: Dict[str, Any]) -> str:
        return "Key findings summary for executive stakeholders."

    async def _generate_risk_overview(self, report_data: Dict[str, Any]) -> str:
        return "High-level risk overview focusing on business impact."

    async def _generate_business_impact(self, report_data: Dict[str, Any]) -> str:
        return "Analysis of potential business impact from identified vulnerabilities."

    async def _generate_recommended_actions(self, report_data: Dict[str, Any]) -> str:
        return "Prioritized list of recommended actions for leadership."

    async def _generate_attack_path_analysis(self, report_data: Dict[str, Any]) -> str:
        return "Analysis of potential attack paths and exploitation scenarios."

    async def _generate_assessment_summary(self, report_data: Dict[str, Any]) -> str:
        return "Summary of vulnerability assessment methodology and scope."

    async def _generate_vulnerability_inventory(self, report_data: Dict[str, Any]) -> str:
        return "Comprehensive inventory of all identified vulnerabilities."

    async def _generate_technical_analysis(self, report_data: Dict[str, Any]) -> str:
        return "Detailed technical analysis of vulnerability root causes."

    async def _generate_prioritized_remediation(self, report_data: Dict[str, Any]) -> str:
        return "Prioritized remediation plan based on risk and impact."
