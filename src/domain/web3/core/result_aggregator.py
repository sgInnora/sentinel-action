#!/usr/bin/env python3
"""
分析结果聚合管理器

聚合和分析来自不同安全分析工具的结果，提供统一的安全分析报告。

作者: Claude
日期: 2025-04-19
"""

import logging
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from ..models import (
    AggregatedResult,
    AnalysisResult,
    ContractModel,
    FindingConfidence,
    FindingSeverity,
    SecurityFinding,
)


logger = logging.getLogger(__name__)


class ResultAggregator:
    """分析结果聚合管理器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化聚合管理器

        Args:
            config: 配置字典
        """
        self.config = config or {}
        self.similarity_threshold = self.config.get("similarity_threshold", 0.7)

        # 严重性分值映射
        self.severity_scores = {
            FindingSeverity.CRITICAL: 10.0,
            FindingSeverity.HIGH: 8.0,
            FindingSeverity.MEDIUM: 5.0,
            FindingSeverity.LOW: 2.0,
            FindingSeverity.INFO: 0.5,
        }

        # 置信度权重映射
        self.confidence_weights = {
            FindingConfidence.HIGH: 1.0,
            FindingConfidence.MEDIUM: 0.8,
            FindingConfidence.LOW: 0.5,
        }

    def aggregate(
        self, results: List[AnalysisResult], contract_model: ContractModel
    ) -> AggregatedResult:
        """
        聚合多个分析结果

        Args:
            results: 分析结果列表
            contract_model: 合约模型

        Returns:
            聚合后的结果
        """
        # 收集所有发现
        all_findings = []
        tools_used = []

        for result in results:
            if result.success:
                all_findings.extend(result.findings)
                tools_used.append(result.tool_name)

        # 去重
        deduplicated_findings = self.deduplicate(all_findings)

        # 按严重性排序
        prioritized_findings = self.prioritize(deduplicated_findings)

        # 添加上下文信息
        contextualized_findings = []
        for finding in prioritized_findings:
            contextualized_finding = self.add_context(finding, contract_model)
            contextualized_findings.append(contextualized_finding)

        # 创建聚合结果
        summary = self._generate_summary(contextualized_findings, tools_used)
        statistics = self._generate_statistics(contextualized_findings, contract_model)

        aggregated_result = AggregatedResult(
            analysis_id=str(uuid.uuid4()),
            contract_id=contract_model.id,
            findings=contextualized_findings,
            tools_used=tools_used,
            summary=summary,
            statistics=statistics,
            created_at=datetime.now().isoformat(),
        )

        return aggregated_result

    def deduplicate(self, findings: List[SecurityFinding]) -> List[SecurityFinding]:
        """
        去除重复发现

        Args:
            findings: 安全发现列表

        Returns:
            去重后的安全发现列表
        """
        if not findings:
            return []

        # 使用集合记录已处理的发现
        processed_ids = set()

        # 结果列表
        deduplicated = []

        # 按严重性级别降序排序
        sorted_findings = sorted(
            findings, key=lambda f: self.severity_scores.get(f.severity, 0.0), reverse=True
        )

        # 处理每个发现
        for finding in sorted_findings:
            if finding.id in processed_ids:
                continue

            # 标记为已处理
            processed_ids.add(finding.id)

            # 相似发现集合
            similar_findings = [finding]

            # 查找相似发现
            for other in sorted_findings:
                if other.id in processed_ids or other.id == finding.id:
                    continue

                if self._are_similar(finding, other):
                    similar_findings.append(other)
                    processed_ids.add(other.id)

            # 如果有多个相似发现，合并它们
            if len(similar_findings) > 1:
                merged_finding = self._merge_findings(similar_findings)
                deduplicated.append(merged_finding)
            else:
                deduplicated.append(finding)

        return deduplicated

    def prioritize(self, findings: List[SecurityFinding]) -> List[SecurityFinding]:
        """
        根据严重性和可信度排序

        Args:
            findings: 安全发现列表

        Returns:
            排序后的安全发现列表
        """
        # 计算每个发现的优先级分数
        findings_with_score = []
        for finding in findings:
            severity_score = self.severity_scores.get(finding.severity, 0.0)
            confidence_weight = self.confidence_weights.get(finding.confidence, 0.5)
            priority_score = severity_score * confidence_weight

            findings_with_score.append((finding, priority_score))

        # 按分数降序排序
        sorted_findings = [
            f[0] for f in sorted(findings_with_score, key=lambda x: x[1], reverse=True)
        ]

        return sorted_findings

    def add_context(
        self, finding: SecurityFinding, contract_model: ContractModel
    ) -> SecurityFinding:
        """
        添加上下文信息到发现

        Args:
            finding: 安全发现
            contract_model: 合约模型

        Returns:
            添加了上下文的安全发现
        """
        # 创建副本，避免修改原始对象
        import copy

        enriched_finding = copy.deepcopy(finding)

        # 添加代码片段
        if finding.location and finding.location.file_path in contract_model.source_code:
            source_code = contract_model.source_code[finding.location.file_path]
            lines = source_code.splitlines()

            # 获取相关行
            start_line = max(finding.location.start_line - 1, 0)  # 转换为0-indexed
            end_line = min(finding.location.end_line, len(lines))

            if start_line < end_line and start_line < len(lines):
                # 提取代码片段
                code_snippet = "\n".join(lines[start_line:end_line])
                enriched_finding.code_snippet = code_snippet

        # 添加合约类型信息
        if not enriched_finding.impact or enriched_finding.impact == "Unknown impact":
            contract_type = contract_model.contract_type or "Unknown"

            # 根据合约类型和发现类别调整影响描述
            if contract_type == "ERC20" and "overflow" in enriched_finding.category.lower():
                enriched_finding.impact = "可能导致代币余额不正确，影响用户资产安全"
            elif contract_type == "ERC721" and "access" in enriched_finding.category.lower():
                enriched_finding.impact = "可能导致未授权用户转移NFT，造成资产损失"
            elif contract_type == "DEX" and "reentrancy" in enriched_finding.category.lower():
                enriched_finding.impact = "可能导致重入攻击，造成交易所资金损失"
            elif enriched_finding.severity in [FindingSeverity.CRITICAL, FindingSeverity.HIGH]:
                enriched_finding.impact = (
                    f"对{contract_type}合约的核心功能造成严重安全威胁，可能导致资金损失"
                )

        return enriched_finding

    def _are_similar(self, finding1: SecurityFinding, finding2: SecurityFinding) -> bool:
        """
        判断两个发现是否相似

        Args:
            finding1: 第一个发现
            finding2: 第二个发现

        Returns:
            是否相似
        """
        # 如果类别不同，不太可能是相同的问题
        if finding1.category != finding2.category:
            return False

        # 如果位置完全相同，很可能是相同的问题
        if (
            finding1.location
            and finding2.location
            and finding1.location.file_path == finding2.location.file_path
            and finding1.location.start_line == finding2.location.start_line
        ):
            return True

        # 标题相似度检查
        title_similarity = self._calculate_text_similarity(finding1.title, finding2.title)
        if title_similarity > 0.9:
            return True

        # 如果标题相似度适中且位置信息接近，也可能是相同的问题
        if (
            title_similarity > 0.7
            and finding1.location
            and finding2.location
            and finding1.location.file_path == finding2.location.file_path
            and abs(finding1.location.start_line - finding2.location.start_line) < 5
        ):
            return True

        # 如果标题和描述都有一定的相似度，可能是相同的问题
        if (
            title_similarity > 0.6
            and self._calculate_text_similarity(finding1.description, finding2.description) > 0.7
        ):
            return True

        return False

    def _calculate_text_similarity(self, text1: str, text2: str) -> float:
        """
        计算两段文本的相似度

        Args:
            text1: 第一段文本
            text2: 第二段文本

        Returns:
            相似度 (0-1)
        """
        # 简单实现：Jaccard相似度
        if not text1 or not text2:
            return 0.0

        # 转换为小写，分词
        words1 = set(text1.lower().split())
        words2 = set(text2.lower().split())

        # 计算交集和并集
        intersection = len(words1.intersection(words2))
        union = len(words1.union(words2))

        if union == 0:
            return 0.0

        return intersection / union

    def _merge_findings(self, findings: List[SecurityFinding]) -> SecurityFinding:
        """
        合并多个相似的发现

        Args:
            findings: 相似发现列表

        Returns:
            合并后的发现
        """
        if not findings:
            return None

        # 使用第一个发现作为基础
        base_finding = findings[0]

        # 如果只有一个发现，直接返回
        if len(findings) == 1:
            return base_finding

        # 收集所有检测器
        detectors = [f.detector for f in findings]
        unique_detectors = list(set(detectors))

        # 选择最高严重性和置信度
        severity = base_finding.severity
        confidence = base_finding.confidence

        for finding in findings[1:]:
            if self.severity_scores.get(finding.severity, 0) > self.severity_scores.get(
                severity, 0
            ):
                severity = finding.severity

            if self.confidence_weights.get(finding.confidence, 0) > self.confidence_weights.get(
                confidence, 0
            ):
                confidence = finding.confidence

        # 创建合并后的发现
        merged_finding = SecurityFinding(
            id=str(uuid.uuid4()),
            title=base_finding.title,
            description=f"多个分析工具发现了类似问题:\n\n{base_finding.description}",
            severity=severity,
            confidence=confidence,
            category=base_finding.category,
            location=base_finding.location,
            detector=", ".join(unique_detectors),
            impact=base_finding.impact,
            likelihood=base_finding.likelihood,
            remediation=base_finding.remediation,
            code_snippet=base_finding.code_snippet,
            references=base_finding.references,
            created_at=datetime.now().isoformat(),
        )

        return merged_finding

    def _generate_summary(
        self, findings: List[SecurityFinding], tools_used: List[str]
    ) -> Dict[str, Any]:
        """
        生成分析摘要

        Args:
            findings: 安全发现列表
            tools_used: 使用的工具列表

        Returns:
            摘要字典
        """
        # 按严重性统计
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

        for finding in findings:
            severity = finding.severity.value
            if severity in severity_counts:
                severity_counts[severity] += 1

        # 计算总体安全分数 (满分100)
        total_issues = sum(severity_counts.values())
        if total_issues == 0:
            security_score = 100
        else:
            # 根据严重性加权计算分数
            weighted_sum = (
                severity_counts["critical"] * 10
                + severity_counts["high"] * 5
                + severity_counts["medium"] * 2
                + severity_counts["low"] * 0.5
            )

            # 基础分数为100，根据问题数量和严重性减分
            security_score = max(0, 100 - weighted_sum)

        # 生成总体评级
        rating = "安全"
        if severity_counts["critical"] > 0:
            rating = "严重风险"
        elif severity_counts["high"] > 0:
            rating = "高风险"
        elif severity_counts["medium"] > 0:
            rating = "中等风险"
        elif severity_counts["low"] > 0:
            rating = "低风险"

        # 创建摘要
        summary = {
            "security_score": round(security_score, 1),
            "rating": rating,
            "total_issues": total_issues,
            "severity_counts": severity_counts,
            "tools_used": tools_used,
            "analysis_date": datetime.now().isoformat(),
        }

        return summary

    def _generate_statistics(
        self, findings: List[SecurityFinding], contract_model: ContractModel
    ) -> Dict[str, Any]:
        """
        生成统计信息

        Args:
            findings: 安全发现列表
            contract_model: 合约模型

        Returns:
            统计信息字典
        """
        # 统计类别分布
        categories = {}
        for finding in findings:
            category = finding.category
            if category not in categories:
                categories[category] = 0
            categories[category] += 1

        # 统计受影响文件
        affected_files = {}
        for finding in findings:
            if finding.location and finding.location.file_path:
                file_path = finding.location.file_path
                if file_path not in affected_files:
                    affected_files[file_path] = 0
                affected_files[file_path] += 1

        # 计算代码量
        lines_of_code = 0
        for content in contract_model.source_code.values():
            lines_of_code += len(content.splitlines())

        # 计算每1000行代码的问题数
        issues_per_kloc = 0
        if lines_of_code > 0:
            issues_per_kloc = (len(findings) * 1000) / lines_of_code

        # 创建统计信息
        statistics = {
            "lines_of_code": lines_of_code,
            "issues_per_kloc": round(issues_per_kloc, 2),
            "category_distribution": categories,
            "affected_files": affected_files,
            "file_count": len(contract_model.source_code),
        }

        return statistics
