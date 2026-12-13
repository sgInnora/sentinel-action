#!/usr/bin/env python3
"""
MASVS 2.1 合规报告生成器
========================

实现OWASP MASVS 2.1的合规性报告生成，包括：
1. 接收10个MASVS分析器的结果
2. 按8个类别组织（STORAGE/CRYPTO/AUTH/NETWORK/PLATFORM/CODE/RESILIENCE/PRIVACY）
3. 生成合规评分和等级
4. 支持JSON/Markdown多种格式
5. 支持报告对比分析

主要组件：
- MASVSComplianceReport: 报告数据模型
- CategoryScore: 类别评分数据
- MASVSReportGenerator: 报告生成器核心
- MASVSFinding: 发现项数据封装

使用示例：
    from masvs_report import MASVSReportGenerator
    generator = MASVSReportGenerator()
    report = generator.generate(analyzer_results)
    generator.export_markdown(report, "output.md")
"""

import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from .base_report_generator import BaseReportGenerator, ReportFormat, ReportType


logger = logging.getLogger(__name__)


class ComplianceLevel(Enum):
    """MASVS合规等级"""

    L2 = "L2"  # 高合规 (>=85分)
    L1 = "L1"  # 基础合规 (>=70分)
    RESILIENCE = "R"  # 抗逆向能力 (特殊等级)
    FAILED = "FAILED"  # 不合规 (<70分)


class MASVSCategory(Enum):
    """MASVS 2.1 8个核心类别"""

    STORAGE = "STORAGE"
    CRYPTO = "CRYPTO"
    AUTH = "AUTH"
    NETWORK = "NETWORK"
    PLATFORM = "PLATFORM"
    CODE = "CODE"
    PRIVACY = "PRIVACY"
    RESILIENCE = "RESILIENCE"


class RiskLevel(Enum):
    """风险等级"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class CategoryScore:
    """MASVS类别评分结果"""

    category: str  # 类别名称
    score: int  # 合规评分 (0-100)
    level: ComplianceLevel  # 合规等级
    findings_count: int = 0  # 发现总数
    critical_count: int = 0  # CRITICAL风险数
    high_count: int = 0  # HIGH风险数
    medium_count: int = 0  # MEDIUM风险数
    low_count: int = 0  # LOW风险数
    info_count: int = 0  # INFO数
    passed_requirements: int = 0  # 通过的要求数
    failed_requirements: int = 0  # 失败的要求数

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "category": self.category,
            "score": self.score,
            "level": self.level.value,
            "findings_count": self.findings_count,
            "risk_distribution": {
                "critical": self.critical_count,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
                "info": self.info_count,
            },
            "requirements": {
                "passed": self.passed_requirements,
                "failed": self.failed_requirements,
                "total": self.passed_requirements + self.failed_requirements,
            },
        }


@dataclass
class MASVSFinding:
    """MASVS发现项"""

    requirement_id: str  # 违反的要求ID (如 STORAGE-1)
    category: str  # 所属类别
    risk_level: str  # 风险等级
    title: str  # 问题标题
    description: str  # 问题描述
    file_path: Optional[str] = None  # 相关文件路径
    line_number: Optional[int] = None  # 代码行号
    evidence: List[str] = field(default_factory=list)  # 证据列表
    recommendations: List[str] = field(default_factory=list)  # 修复建议
    confidence: float = 0.8  # 置信度 (0.0-1.0)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "requirement_id": self.requirement_id,
            "category": self.category,
            "risk_level": self.risk_level,
            "title": self.title,
            "description": self.description,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "evidence": self.evidence,
            "recommendations": self.recommendations,
            "confidence": self.confidence,
        }


@dataclass
class MASVSComplianceReport:
    """MASVS 2.1 合规报告"""

    report_id: str  # 报告ID
    target_name: str  # 目标应用名称
    target_version: Optional[str] = None  # 目标版本
    scan_date: str = field(default_factory=lambda: datetime.now().isoformat())

    # 总体评分
    overall_score: int = 0  # 总体合规分数 (0-100)
    overall_level: ComplianceLevel = ComplianceLevel.FAILED  # 总体合规等级

    # 类别评分
    category_scores: Dict[str, CategoryScore] = field(default_factory=dict)

    # 发现详情
    findings: List[MASVSFinding] = field(default_factory=list)

    # 统计信息
    categories_analyzed: int = 0  # 分析的类别数
    total_findings: int = 0  # 总发现数
    critical_findings: int = 0  # CRITICAL风险数
    high_findings: int = 0  # HIGH风险数

    # 修复建议
    top_recommendations: List[str] = field(default_factory=list)

    # 元数据
    generator_version: str = "1.0.0"

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "report_id": self.report_id,
            "target_name": self.target_name,
            "target_version": self.target_version,
            "scan_date": self.scan_date,
            "summary": {
                "overall_score": self.overall_score,
                "overall_level": self.overall_level.value,
                "categories_analyzed": self.categories_analyzed,
                "total_findings": self.total_findings,
                "critical_findings": self.critical_findings,
                "high_findings": self.high_findings,
            },
            "categories": {
                cat_name: cat_score.to_dict()
                for cat_name, cat_score in self.category_scores.items()
            },
            "findings": [f.to_dict() for f in self.findings],
            "top_recommendations": self.top_recommendations,
            "generator_version": self.generator_version,
        }


class MASVSReportGenerator(BaseReportGenerator):
    """
    MASVS 2.1 合规报告生成器

    接收来自10个MASVS分析器的结果，生成统一的合规报告
    支持JSON和Markdown格式导出

    用法:
        generator = MASVSReportGenerator()
        report = generator.generate({
            'STORAGE': [storage_findings],
            'CRYPTO': [crypto_findings],
            ...
        })
        generator.export_markdown(report, "report.md")
    """

    # 风险评分表
    RISK_SCORE_MAP = {
        RiskLevel.CRITICAL.value: -30,
        RiskLevel.HIGH.value: -15,
        RiskLevel.MEDIUM.value: -5,
        RiskLevel.LOW.value: -2,
        RiskLevel.INFO.value: 0,
    }

    # 合规等级阈值
    COMPLIANCE_THRESHOLDS = {
        ComplianceLevel.L2: 85,
        ComplianceLevel.L1: 70,
        ComplianceLevel.RESILIENCE: 60,
        ComplianceLevel.FAILED: 0,
    }

    # 8个核心类别
    CORE_CATEGORIES = [
        MASVSCategory.STORAGE,
        MASVSCategory.CRYPTO,
        MASVSCategory.AUTH,
        MASVSCategory.NETWORK,
        MASVSCategory.PLATFORM,
        MASVSCategory.CODE,
        MASVSCategory.PRIVACY,
        MASVSCategory.RESILIENCE,
    ]

    def __init__(self, template_path: Optional[str] = None) -> None:
        """初始化MASVS报告生成器"""
        super().__init__(template_path)
        logger.info("初始化MASVS报告生成器")

    def get_supported_formats(self) -> List[ReportFormat]:
        """获取支持的报告格式"""
        return [ReportFormat.JSON, ReportFormat.MARKDOWN]

    def generate_report(self, analysis_result: Dict[str, Any], **kwargs: Any) -> str:
        """
        生成MASVS合规报告

        Args:
            analysis_result: 10个分析器的结果集合
            **kwargs: 其他参数

        Returns:
            str: 生成报告或文件路径
        """
        report = self.generate(analysis_result)

        output_format = kwargs.get("format", ReportFormat.JSON)
        output_path = kwargs.get("output_path", None)

        if output_format == ReportFormat.JSON:
            content = self.export_json(report)
        elif output_format == ReportFormat.MARKDOWN:
            content = self.export_markdown(report)
        else:
            raise ValueError(f"不支持的格式: {output_format}")

        if output_path:
            self.save_report(
                (
                    content
                    if isinstance(content, str)
                    else json.dumps(content, indent=2, ensure_ascii=False)
                ),
                output_path,
            )
            return output_path

        return (
            content
            if isinstance(content, str)
            else json.dumps(content, indent=2, ensure_ascii=False)
        )

    def generate(self, analyzer_results: Dict[str, List[Any]]) -> MASVSComplianceReport:
        """
        生成合规报告

        Args:
            analyzer_results: {
                'STORAGE': [findings],
                'CRYPTO': [findings],
                ...
            }

        Returns:
            MASVSComplianceReport: 生成的报告
        """
        report = MASVSComplianceReport(
            report_id=f"masvs_{int(datetime.now().timestamp())}",
            target_name="Unknown",
            scan_date=datetime.now().isoformat(),
        )

        # 处理每个类别
        all_findings = []
        category_count = 0

        for category_name in [cat.value for cat in self.CORE_CATEGORIES]:
            findings = analyzer_results.get(category_name, [])

            if findings:
                category_count += 1

                # 转换为MASVSFinding对象
                converted_findings = self._convert_findings(category_name, findings)
                all_findings.extend(converted_findings)

                # 计算类别评分
                category_score = self._calculate_category_score(category_name, converted_findings)
                report.category_scores[category_name] = category_score

        report.findings = all_findings
        report.categories_analyzed = category_count
        report.total_findings = len(all_findings)

        # 统计风险数量
        for finding in all_findings:
            if finding.risk_level == RiskLevel.CRITICAL.value:
                report.critical_findings += 1
            elif finding.risk_level == RiskLevel.HIGH.value:
                report.high_findings += 1

        # 计算总体评分
        report.overall_score = self._calculate_overall_score(report.category_scores)
        report.overall_level = self._determine_compliance_level(report.overall_score)

        # 生成修复建议
        report.top_recommendations = self._extract_top_recommendations(all_findings)

        logger.info(
            f"生成MASVS报告: {report.report_id}, 总分: {report.overall_score}, 等级: {report.overall_level.value}"
        )

        return report

    def _convert_findings(self, category: str, findings: List[Any]) -> List[MASVSFinding]:
        """
        将分析器的finding转换为MASVSFinding

        Args:
            category: 类别名称
            findings: 原始findings列表

        Returns:
            List[MASVSFinding]: 转换后的findings
        """
        converted = []

        for finding in findings:
            # 支持多种finding格式
            if isinstance(finding, dict):
                masvs_finding = MASVSFinding(
                    requirement_id=finding.get("requirement_id", f"{category}-0"),
                    category=category,
                    risk_level=finding.get("risk_level", RiskLevel.INFO.value),
                    title=finding.get("title", "Unknown"),
                    description=finding.get("description", ""),
                    file_path=finding.get("file_path"),
                    line_number=finding.get("line_number"),
                    evidence=finding.get("evidence", []),
                    recommendations=finding.get("recommendations", []),
                    confidence=finding.get("confidence", 0.8),
                )
            elif hasattr(finding, "to_dict"):
                # 支持有to_dict方法的对象
                finding_dict = finding.to_dict()
                masvs_finding = MASVSFinding(
                    requirement_id=finding_dict.get("requirement_id", f"{category}-0"),
                    category=category,
                    risk_level=finding_dict.get("risk_level", RiskLevel.INFO.value),
                    title=finding_dict.get("title", "Unknown"),
                    description=finding_dict.get("description", ""),
                    file_path=finding_dict.get("file_path"),
                    line_number=finding_dict.get("line_number"),
                    evidence=finding_dict.get("evidence", []),
                    recommendations=finding_dict.get("recommendations", []),
                    confidence=finding_dict.get("confidence", 0.8),
                )
            else:
                continue

            converted.append(masvs_finding)

        return converted

    def _calculate_category_score(
        self, category: str, findings: List[MASVSFinding]
    ) -> CategoryScore:
        """
        计算单个类别的合规分数

        Args:
            category: 类别名称
            findings: 该类别的findings

        Returns:
            CategoryScore: 类别评分对象
        """
        risk_counts = {
            RiskLevel.CRITICAL.value: 0,
            RiskLevel.HIGH.value: 0,
            RiskLevel.MEDIUM.value: 0,
            RiskLevel.LOW.value: 0,
            RiskLevel.INFO.value: 0,
        }

        total_risk_points = 0

        for finding in findings:
            risk = finding.risk_level
            if risk in risk_counts:
                risk_counts[risk] += 1

            total_risk_points += self.RISK_SCORE_MAP.get(risk, 0)

        # 评分: 100 + 所有风险点数 (风险点为负数)
        score = max(0, min(100, 100 + total_risk_points))

        # 确定该类别的合规等级
        level = self._determine_compliance_level(score)

        return CategoryScore(
            category=category,
            score=score,
            level=level,
            findings_count=len(findings),
            critical_count=risk_counts[RiskLevel.CRITICAL.value],
            high_count=risk_counts[RiskLevel.HIGH.value],
            medium_count=risk_counts[RiskLevel.MEDIUM.value],
            low_count=risk_counts[RiskLevel.LOW.value],
            info_count=risk_counts[RiskLevel.INFO.value],
            failed_requirements=len([f for f in findings if f.risk_level != RiskLevel.INFO.value]),
        )

    def _calculate_overall_score(self, category_scores: Dict[str, CategoryScore]) -> int:
        """
        计算总体合规分数 (取所有类别的平均分)

        Args:
            category_scores: 各类别评分

        Returns:
            int: 总体分数 (0-100)
        """
        if not category_scores:
            # 无任何findings = 满分
            return 100

        total = sum(cs.score for cs in category_scores.values())
        average = total / len(category_scores)

        return int(round(average))

    def _determine_compliance_level(self, score: int) -> ComplianceLevel:
        """
        根据分数确定合规等级

        Args:
            score: 合规分数

        Returns:
            ComplianceLevel: 合规等级
        """
        if score >= self.COMPLIANCE_THRESHOLDS[ComplianceLevel.L2]:
            return ComplianceLevel.L2
        if score >= self.COMPLIANCE_THRESHOLDS[ComplianceLevel.L1]:
            return ComplianceLevel.L1
        if score >= self.COMPLIANCE_THRESHOLDS[ComplianceLevel.RESILIENCE]:
            return ComplianceLevel.RESILIENCE
        return ComplianceLevel.FAILED

    def _extract_top_recommendations(
        self, findings: List[MASVSFinding], top_n: int = 5
    ) -> List[str]:
        """
        提取重要的修复建议

        Args:
            findings: 所有findings
            top_n: 返回的建议数量

        Returns:
            List[str]: 前N个建议
        """
        recommendations = []

        # 按风险级别排序
        risk_order = {
            RiskLevel.CRITICAL.value: 0,
            RiskLevel.HIGH.value: 1,
            RiskLevel.MEDIUM.value: 2,
            RiskLevel.LOW.value: 3,
            RiskLevel.INFO.value: 4,
        }

        sorted_findings = sorted(findings, key=lambda f: risk_order.get(f.risk_level, 5))

        # 收集建议（去重）
        seen = set()
        for finding in sorted_findings:
            for rec in finding.recommendations:
                if rec not in seen and len(recommendations) < top_n:
                    recommendations.append(rec)
                    seen.add(rec)

        return recommendations

    def export_json(self, report: MASVSComplianceReport) -> Dict[str, Any]:
        """
        导出JSON格式报告

        Args:
            report: MASVS报告对象

        Returns:
            Dict: JSON格式的报告数据
        """
        return report.to_dict()

    def export_markdown(self, report: MASVSComplianceReport) -> str:
        """
        导出Markdown格式报告，包含emoji状态标记

        Args:
            report: MASVS报告对象

        Returns:
            str: Markdown格式的报告内容
        """
        md_lines = []

        # 标题
        md_lines.append("# MASVS 2.1 合规报告\n")
        md_lines.append(f"**目标应用:** {report.target_name}")
        if report.target_version:
            md_lines.append(f"  \n**版本:** {report.target_version}")
        md_lines.append(f"  \n**扫描日期:** {report.scan_date}\n")

        # 总体评分
        status_emoji = self._get_level_emoji(report.overall_level)
        md_lines.append("## 总体合规情况\n")
        md_lines.append("| 指标 | 结果 |")
        md_lines.append("|------|------|")
        md_lines.append(f"| 总体分数 | {report.overall_score}/100 {status_emoji} |")
        md_lines.append(f"| 合规等级 | **{report.overall_level.value}** {status_emoji} |")
        md_lines.append(f"| 分析类别数 | {report.categories_analyzed}/8 |")
        md_lines.append(f"| 发现问题数 | {report.total_findings} |")
        md_lines.append(f"| CRITICAL | {report.critical_findings} ❌ |")
        md_lines.append(f"| HIGH | {report.high_findings} ⚠️ |")
        md_lines.append("")

        # 类别评分详情
        md_lines.append("## 类别评分详情\n")
        md_lines.append("| 类别 | 分数 | 等级 | 发现数 | CRITICAL | HIGH | MEDIUM | LOW |")
        md_lines.append("|------|------|------|--------|----------|------|--------|-----|")

        for category, score in sorted(report.category_scores.items()):
            cat_emoji = self._get_level_emoji(score.level)
            md_lines.append(
                f"| {category} | {score.score} | {score.level.value} {cat_emoji} | "
                f"{score.findings_count} | {score.critical_count} | {score.high_count} | "
                f"{score.medium_count} | {score.low_count} |"
            )

        md_lines.append("")

        # 风险分布
        md_lines.append("## 风险分布统计\n")
        risk_data = {
            "🔴 严重 (CRITICAL)": report.critical_findings,
            "🟠 高风险 (HIGH)": report.high_findings,
            "🟡 中等 (MEDIUM)": sum(cs.medium_count for cs in report.category_scores.values()),
            "🟢 低风险 (LOW)": sum(cs.low_count for cs in report.category_scores.values()),
            "ℹ️ 信息 (INFO)": sum(cs.info_count for cs in report.category_scores.values()),
        }

        for risk_name, count in risk_data.items():
            md_lines.append(f"- {risk_name}: **{count}** 项")

        md_lines.append("")

        # 主要发现
        if report.findings:
            md_lines.append(f"## 主要发现 ({len(report.findings)} 项)\n")

            # 按类别分组
            findings_by_category = {}
            for finding in report.findings:
                if finding.category not in findings_by_category:
                    findings_by_category[finding.category] = []
                findings_by_category[finding.category].append(finding)

            for category in sorted(findings_by_category.keys()):
                findings = findings_by_category[category]
                md_lines.append(f"### {category}\n")

                for finding in findings:
                    risk_emoji = self._get_risk_emoji(finding.risk_level)
                    md_lines.append(f"#### {risk_emoji} {finding.title}")
                    md_lines.append(f"**要求ID:** {finding.requirement_id}  ")
                    md_lines.append(f"**风险级别:** {finding.risk_level.upper()}  ")
                    if finding.confidence:
                        md_lines.append(f"**置信度:** {finding.confidence * 100:.0f}%  ")
                    md_lines.append("")
                    md_lines.append(f"**描述:** {finding.description}\n")

                    if finding.evidence:
                        md_lines.append("**证据:**")
                        for evidence in finding.evidence:
                            md_lines.append(f"- {evidence}")
                        md_lines.append("")

                    if finding.recommendations:
                        md_lines.append("**修复建议:**")
                        for rec in finding.recommendations:
                            md_lines.append(f"- {rec}")
                        md_lines.append("")

            md_lines.append("")

        # 顶级建议
        if report.top_recommendations:
            md_lines.append("## 优先修复建议\n")
            for i, rec in enumerate(report.top_recommendations, 1):
                md_lines.append(f"{i}. {rec}")
            md_lines.append("")

        # 合规指南
        md_lines.append("## 合规等级说明\n")
        md_lines.append("- **L2 (✅ >= 85分):** 高级合规，符合MASVS-L2要求")
        md_lines.append("- **L1 (⚠️ >= 70分):** 基础合规，符合MASVS-L1要求")
        md_lines.append("- **R (⚡ >= 60分):** 抗逆向能力等级")
        md_lines.append("- **FAILED (❌ < 70分):** 不符合基础合规要求")
        md_lines.append("")

        # 报告元数据
        md_lines.append("## 报告信息\n")
        md_lines.append(f"- **报告ID:** {report.report_id}")
        md_lines.append(
            f"- **生成工具:** Innora-Sentinel MASVS Report Generator v{report.generator_version}"
        )
        md_lines.append(f"- **生成时间:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

        return "\n".join(md_lines)

    def _get_level_emoji(self, level: ComplianceLevel) -> str:
        """获取合规等级对应的emoji"""
        emoji_map = {
            ComplianceLevel.L2: "✅",
            ComplianceLevel.L1: "⚠️",
            ComplianceLevel.RESILIENCE: "⚡",
            ComplianceLevel.FAILED: "❌",
        }
        return emoji_map.get(level, "❓")

    def _get_risk_emoji(self, risk_level: str) -> str:
        """获取风险级别对应的emoji"""
        emoji_map = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "info": "ℹ️"}
        return emoji_map.get(risk_level.lower(), "❓")

    def generate_executive_summary(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        生成执行摘要，提供安全态势的高级概览。

        Args:
            findings: finding字典列表，每个包含:
                - risk_level: "critical"/"high"/"medium"/"low"/"info"
                - cvss_score: float (0-10), 可选
                - title/description: str

        Returns:
            Dict: {
                total_findings, critical_count, high_count,
                risk_score (0-100), top_3_risks, masvs_compliance_percentage
            }
        """
        total = len(findings)
        critical_count = 0
        high_count = 0
        medium_count = 0
        cvss_scores = []

        for f in findings:
            level = f.get("risk_level", "info").lower()
            if level == "critical":
                critical_count += 1
            elif level == "high":
                high_count += 1
            elif level == "medium":
                medium_count += 1

            cvss = f.get("cvss_score")
            if cvss is not None:
                cvss_scores.append(float(cvss))

        # risk_score: 0-100 based on CVSS. Higher = more risk.
        # If CVSS scores available, use weighted average scaled to 0-100.
        # Otherwise, derive from severity counts.
        if cvss_scores:
            avg_cvss = sum(cvss_scores) / len(cvss_scores)
            risk_score = min(100, int(round(avg_cvss * 10)))
        else:
            # Heuristic: critical=10, high=7, medium=4 per finding, capped at 100
            raw = critical_count * 10 + high_count * 7 + medium_count * 4
            risk_score = min(100, raw)

        # top_3_risks: highest severity findings first
        risk_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_findings = sorted(
            findings,
            key=lambda f: (
                risk_order.get(f.get("risk_level", "info").lower(), 5),
                -(f.get("cvss_score", 0) or 0),
            ),
        )
        top_3_risks = []
        for f in sorted_findings[:3]:
            desc = f.get("title") or f.get("description") or "Unknown finding"
            top_3_risks.append(desc)

        # masvs_compliance_percentage: 100 - risk_score, floored at 0
        masvs_compliance_percentage = max(0, 100 - risk_score)

        return {
            "total_findings": total,
            "critical_count": critical_count,
            "high_count": high_count,
            "risk_score": risk_score,
            "top_3_risks": top_3_risks,
            "masvs_compliance_percentage": masvs_compliance_percentage,
        }

    def compare_reports(
        self, old_report: MASVSComplianceReport, new_report: MASVSComplianceReport
    ) -> Dict[str, Any]:
        """
        比较两个报告，生成差异分析

        Args:
            old_report: 旧报告
            new_report: 新报告

        Returns:
            Dict: 差异分析结果
        """
        comparison = {
            "timestamp": datetime.now().isoformat(),
            "overall_score_change": new_report.overall_score - old_report.overall_score,
            "level_change": f"{old_report.overall_level.value} -> {new_report.overall_level.value}",
            "finding_count_change": new_report.total_findings - old_report.total_findings,
            "critical_change": new_report.critical_findings - old_report.critical_findings,
            "high_change": new_report.high_findings - old_report.high_findings,
            "category_changes": {},
        }

        # 比较各类别
        for category in self.CORE_CATEGORIES:
            cat_name = category.value
            old_score = old_report.category_scores.get(cat_name)
            new_score = new_report.category_scores.get(cat_name)

            if old_score and new_score:
                comparison["category_changes"][cat_name] = {
                    "old_score": old_score.score,
                    "new_score": new_score.score,
                    "change": new_score.score - old_score.score,
                    "level_change": f"{old_score.level.value} -> {new_score.level.value}",
                }

        return comparison


def generate_executive_summary(findings: list[dict]) -> dict:
    """Generate an executive summary from a list of finding dicts.

    Pure function — no class instantiation or external deps required.

    Args:
        findings: List of dicts, each with optional keys:
            - risk_level: "critical"/"high"/"medium"/"low"/"info"
            - cvss_score: float (0-10)
            - title or description: str

    Returns:
        Dict with total_findings, critical_count, high_count,
        risk_score (0-100), top_3_risks, masvs_compliance_percentage.
    """
    total = len(findings)
    critical_count = 0
    high_count = 0
    medium_count = 0
    cvss_scores: list[float] = []

    for f in findings:
        level = f.get("risk_level", "info").lower()
        if level == "critical":
            critical_count += 1
        elif level == "high":
            high_count += 1
        elif level == "medium":
            medium_count += 1

        cvss = f.get("cvss_score")
        if cvss is not None:
            cvss_scores.append(float(cvss))

    if cvss_scores:
        avg_cvss = sum(cvss_scores) / len(cvss_scores)
        risk_score = min(100, int(round(avg_cvss * 10)))
    else:
        raw = critical_count * 10 + high_count * 7 + medium_count * 4
        risk_score = min(100, raw)

    risk_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    sorted_findings = sorted(
        findings,
        key=lambda fi: (
            risk_order.get(fi.get("risk_level", "info").lower(), 5),
            -(fi.get("cvss_score", 0) or 0),
        ),
    )
    top_3_risks = [
        fi.get("title") or fi.get("description") or "Unknown finding" for fi in sorted_findings[:3]
    ]

    masvs_compliance_percentage = max(0, 100 - risk_score)

    return {
        "total_findings": total,
        "critical_count": critical_count,
        "high_count": high_count,
        "risk_score": risk_score,
        "top_3_risks": top_3_risks,
        "masvs_compliance_percentage": masvs_compliance_percentage,
    }
