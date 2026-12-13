#!/usr/bin/env python3
"""
Qwen-Agent集成接口
----------------

将Qwen多智能体系统集成到现有的Innora-Sentinel分析流程中，提供无缝的AI增强分析能力。

作者: Claude
日期: 2025-05-29
"""

import asyncio
import json
import logging
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Union

from .config import QwenAgentType
from .coordinator import (
    CoordinationResult,
    CoordinationStrategy,
    MultiAgentTask,
    QwenAgentCoordinator,
    TaskPriority,
)


# 配置日志
logger = logging.getLogger(__name__)


class AnalysisIntegrationMode(Enum):
    """分析集成模式"""

    ENHANCEMENT = "enhancement"  # 增强模式：作为现有分析的补充
    REPLACEMENT = "replacement"  # 替换模式：完全替换现有分析
    PARALLEL = "parallel"  # 并行模式：与现有分析并行运行
    VALIDATION = "validation"  # 验证模式：验证现有分析结果


@dataclass
class IntegrationConfig:
    """集成配置"""

    mode: AnalysisIntegrationMode = AnalysisIntegrationMode.ENHANCEMENT
    enable_ai_enhancement: bool = True
    auto_coordination: bool = True
    confidence_threshold: float = 0.8
    quality_threshold: float = 0.7
    timeout: int = 300
    fallback_enabled: bool = True


class QwenAgentIntegration:
    """Qwen-Agent集成器"""

    def __init__(self, config: Optional[IntegrationConfig] = None) -> None:
        """
        初始化集成器

        Args:
            config: 集成配置
        """
        self.config = config or IntegrationConfig()
        self.coordinator = QwenAgentCoordinator()

        # 集成统计
        self.integration_stats = {
            "total_requests": 0,
            "enhanced_analyses": 0,
            "ai_improvements": 0,
            "fallback_uses": 0,
            "average_enhancement_time": 0.0,
        }

        logger.info("Qwen-Agent集成器初始化完成")

    async def enhance_apk_analysis(
        self,
        apk_path: str,
        existing_result: Optional[Dict[str, Any]] = None,
        analysis_level: str = "comprehensive",
    ) -> Dict[str, Any]:
        """
        增强APK分析

        Args:
            apk_path: APK文件路径
            existing_result: 现有分析结果
            analysis_level: 分析级别

        Returns:
            增强后的分析结果
        """
        start_time = time.time()
        self.integration_stats["total_requests"] += 1

        try:
            # 创建多智能体任务
            task = MultiAgentTask(
                task_id=f"apk_enhance_{uuid.uuid4().hex[:8]}",
                task_type="apk_enhancement",
                description=f"APK增强分析: {apk_path}",
                file_path=apk_path,
                analysis_level=analysis_level,
                strategy=CoordinationStrategy.HIERARCHICAL,
                required_agents=[QwenAgentType.APK_ANALYZER, QwenAgentType.BINARY_ANALYZER],
                metadata={"existing_result": existing_result is not None},
            )

            # 执行多智能体分析
            coordination_result = await self.coordinator.execute_task(task)

            # 处理结果
            if coordination_result.success:
                enhanced_result = self._merge_results(existing_result, coordination_result)

                # 更新统计
                self.integration_stats["enhanced_analyses"] += 1
                if self._has_ai_improvements(existing_result, enhanced_result):
                    self.integration_stats["ai_improvements"] += 1

                execution_time = time.time() - start_time
                self._update_avg_enhancement_time(execution_time)

                logger.info(f"APK分析增强成功: {apk_path} (耗时: {execution_time:.2f}s)")
                return enhanced_result
            # 如果多智能体分析失败，返回原结果或执行回退
            if self.config.fallback_enabled and existing_result:
                self.integration_stats["fallback_uses"] += 1
                logger.warning(f"多智能体分析失败，使用回退结果: {coordination_result.error}")
                return existing_result
            raise Exception(f"APK分析增强失败: {coordination_result.error}")

        except Exception as e:
            logger.error(f"APK分析增强失败: {e}")

            # 回退处理
            if self.config.fallback_enabled and existing_result:
                self.integration_stats["fallback_uses"] += 1
                return existing_result
            raise

    async def enhance_binary_analysis(
        self,
        binary_path: str,
        existing_result: Optional[Dict[str, Any]] = None,
        analysis_level: str = "comprehensive",
    ) -> Dict[str, Any]:
        """
        增强二进制分析

        Args:
            binary_path: 二进制文件路径
            existing_result: 现有分析结果
            analysis_level: 分析级别

        Returns:
            增强后的分析结果
        """
        start_time = time.time()
        self.integration_stats["total_requests"] += 1

        try:
            # 创建多智能体任务
            task = MultiAgentTask(
                task_id=f"binary_enhance_{uuid.uuid4().hex[:8]}",
                task_type="binary_enhancement",
                description=f"二进制增强分析: {binary_path}",
                file_path=binary_path,
                analysis_level=analysis_level,
                strategy=CoordinationStrategy.HIERARCHICAL,
                required_agents=[QwenAgentType.BINARY_ANALYZER],
                metadata={"existing_result": existing_result is not None},
            )

            # 执行多智能体分析
            coordination_result = await self.coordinator.execute_task(task)

            # 处理结果
            if coordination_result.success:
                enhanced_result = self._merge_results(existing_result, coordination_result)

                # 更新统计
                self.integration_stats["enhanced_analyses"] += 1
                if self._has_ai_improvements(existing_result, enhanced_result):
                    self.integration_stats["ai_improvements"] += 1

                execution_time = time.time() - start_time
                self._update_avg_enhancement_time(execution_time)

                logger.info(f"二进制分析增强成功: {binary_path} (耗时: {execution_time:.2f}s)")
                return enhanced_result
            # 回退处理
            if self.config.fallback_enabled and existing_result:
                self.integration_stats["fallback_uses"] += 1
                logger.warning(f"多智能体分析失败，使用回退结果: {coordination_result.error}")
                return existing_result
            raise Exception(f"二进制分析增强失败: {coordination_result.error}")

        except Exception as e:
            logger.error(f"二进制分析增强失败: {e}")

            # 回退处理
            if self.config.fallback_enabled and existing_result:
                self.integration_stats["fallback_uses"] += 1
                return existing_result
            raise

    async def batch_enhance_analysis(
        self, file_paths: List[str], analysis_level: str = "comprehensive"
    ) -> List[Dict[str, Any]]:
        """
        批量增强分析

        Args:
            file_paths: 文件路径列表
            analysis_level: 分析级别

        Returns:
            增强分析结果列表
        """
        try:
            # 使用协调器的批量分析功能
            coordination_results = await self.coordinator.batch_analyze(
                file_paths, analysis_level, CoordinationStrategy.PARALLEL
            )

            # 转换为标准格式
            enhanced_results = []
            for coord_result in coordination_results:
                if coord_result.success:
                    enhanced_result = self._extract_enhanced_result(coord_result)
                    enhanced_results.append(enhanced_result)
                    self.integration_stats["enhanced_analyses"] += 1
                else:
                    # 添加错误结果
                    enhanced_results.append(
                        {
                            "success": False,
                            "error": coord_result.error,
                            "file_path": coord_result.metadata.get("file_path", "unknown"),
                        }
                    )

            logger.info(f"批量分析完成: {len(enhanced_results)} 个文件")
            return enhanced_results

        except Exception as e:
            logger.error(f"批量增强分析失败: {e}")
            raise

    def _merge_results(
        self, existing_result: Optional[Dict[str, Any]], coordination_result: CoordinationResult
    ) -> Dict[str, Any]:
        """合并现有结果和多智能体结果"""

        # 从协调结果中提取增强数据
        enhanced_data = self._extract_enhanced_result(coordination_result)

        if not existing_result:
            return enhanced_data

        # 创建合并结果
        merged_result = existing_result.copy()

        # 添加多智能体增强部分
        merged_result.update(
            {
                "qwen_agent_enhancement": {
                    "enabled": True,
                    "coordination_strategy": coordination_result.coordination_strategy.value,
                    "quality_score": coordination_result.quality_score,
                    "confidence": coordination_result.confidence,
                    "execution_time": coordination_result.execution_time,
                    "agents_used": self._extract_agents_used(coordination_result),
                }
            }
        )

        # 合并分析结果
        qwen_analysis = enhanced_data.get("analysis_results", {})
        if qwen_analysis:
            if "analysis_results" not in merged_result:
                merged_result["analysis_results"] = {}

            # 合并各种分析数据
            for key, value in qwen_analysis.items():
                if key in merged_result["analysis_results"]:
                    # 如果已存在，创建比较部分
                    merged_result["analysis_results"][f"{key}_comparison"] = {
                        "original": merged_result["analysis_results"][key],
                        "qwen_enhanced": value,
                        "improvement_detected": self._detect_improvement(
                            merged_result["analysis_results"][key], value
                        ),
                    }
                else:
                    # 直接添加新分析
                    merged_result["analysis_results"][key] = value

        # 合并安全评估
        if "security_assessment" in enhanced_data:
            qwen_assessment = enhanced_data["security_assessment"]
            if "security_assessment" in merged_result:
                # 创建综合评估
                merged_result["comprehensive_security_assessment"] = (
                    self._merge_security_assessments(
                        merged_result["security_assessment"], qwen_assessment
                    )
                )
            else:
                merged_result["security_assessment"] = qwen_assessment

        # 添加AI洞察
        if "ai_insights" in enhanced_data:
            merged_result["ai_insights"] = enhanced_data["ai_insights"]

        return merged_result

    def _extract_enhanced_result(self, coordination_result: CoordinationResult) -> Dict[str, Any]:
        """从协调结果中提取增强分析数据"""
        enhanced_result = {
            "success": coordination_result.success,
            "task_id": coordination_result.task_id,
            "coordination_info": {
                "strategy": coordination_result.coordination_strategy.value,
                "quality_score": coordination_result.quality_score,
                "confidence": coordination_result.confidence,
                "execution_time": coordination_result.execution_time,
            },
            "analysis_results": {},
            "security_assessment": {},
            "ai_insights": {},
        }

        # 处理智能体结果
        for agent_result in coordination_result.agent_results:
            if "error" not in agent_result and "result" in agent_result:
                agent_type = agent_result["agent_type"]
                result_data = agent_result["result"]

                if hasattr(result_data, "results"):
                    # 提取分析结果
                    analysis_data = result_data.results
                    enhanced_result["analysis_results"][f"{agent_type}_analysis"] = analysis_data

                    # 提取安全评估
                    if "security_assessment" in analysis_data:
                        enhanced_result["security_assessment"][agent_type] = analysis_data[
                            "security_assessment"
                        ]

                    # 提取AI洞察
                    if "ai_enhanced_analysis" in analysis_data:
                        enhanced_result["ai_insights"][agent_type] = analysis_data[
                            "ai_enhanced_analysis"
                        ]

        # 添加分析摘要
        if "analysis_summary" in coordination_result.results:
            enhanced_result["analysis_summary"] = coordination_result.results["analysis_summary"]

        # 添加共识分析
        if "consensus_analysis" in coordination_result.results:
            enhanced_result["consensus_analysis"] = coordination_result.results[
                "consensus_analysis"
            ]

        return enhanced_result

    def _extract_agents_used(self, coordination_result: CoordinationResult) -> List[str]:
        """提取使用的智能体列表"""
        agents = []
        for agent_result in coordination_result.agent_results:
            if "error" not in agent_result:
                agents.append(agent_result["agent_type"])
        return agents

    def _detect_improvement(self, original: Any, enhanced: Any) -> bool:
        """检测是否有改进"""
        try:
            # 简单的改进检测逻辑
            if isinstance(original, dict) and isinstance(enhanced, dict):
                # 比较安全评分
                orig_score = original.get("security_assessment", {}).get("risk_score", 0)
                enh_score = enhanced.get("security_assessment", {}).get("risk_score", 0)

                # 如果增强版本发现了更多问题（更高的风险评分），认为是改进
                if enh_score > orig_score:
                    return True

                # 比较发现的问题数量
                orig_issues = len(
                    original.get("security_assessment", {}).get("critical_issues", [])
                )
                enh_issues = len(enhanced.get("security_assessment", {}).get("critical_issues", []))

                if enh_issues > orig_issues:
                    return True

            return False
        except Exception:
            return False

    def _merge_security_assessments(
        self, original: Dict[str, Any], enhanced: Dict[str, Any]
    ) -> Dict[str, Any]:
        """合并安全评估"""
        merged = {
            "original_assessment": original,
            "enhanced_assessment": enhanced,
            "comprehensive_risk_score": 0,
            "comprehensive_risk_level": "低",
            "all_critical_issues": [],
            "consolidated_recommendations": [],
        }

        try:
            # 计算综合风险评分
            orig_score = original.get("risk_score", 0)
            enh_score = enhanced.get("risk_score", 0)
            merged["comprehensive_risk_score"] = max(orig_score, enh_score)

            # 确定综合风险等级
            if merged["comprehensive_risk_score"] >= 70:
                merged["comprehensive_risk_level"] = "高"
            elif merged["comprehensive_risk_score"] >= 40:
                merged["comprehensive_risk_level"] = "中"
            else:
                merged["comprehensive_risk_level"] = "低"

            # 合并关键问题
            orig_issues = original.get("critical_issues", [])
            enh_issues = enhanced.get("critical_issues", [])

            # 去重合并
            all_issues = {}
            for issue in orig_issues + enh_issues:
                issue_key = issue.get("type", "unknown")
                if issue_key not in all_issues:
                    all_issues[issue_key] = issue

            merged["all_critical_issues"] = list(all_issues.values())

            # 合并建议
            orig_recommendations = original.get("recommendations", [])
            enh_recommendations = enhanced.get("recommendations", [])

            all_recommendations = list(set(orig_recommendations + enh_recommendations))
            merged["consolidated_recommendations"] = all_recommendations

        except Exception as e:
            logger.error(f"合并安全评估失败: {e}")
            merged["error"] = str(e)

        return merged

    def _has_ai_improvements(
        self, original: Optional[Dict[str, Any]], enhanced: Dict[str, Any]
    ) -> bool:
        """检查是否有AI改进"""
        if not original:
            return True  # 如果没有原始结果，认为是改进

        # 检查是否有AI洞察
        if "ai_insights" in enhanced and enhanced["ai_insights"]:
            return True

        # 检查是否有更好的安全评估
        if "comprehensive_security_assessment" in enhanced:
            comp_assessment = enhanced["comprehensive_security_assessment"]
            if comp_assessment.get("comprehensive_risk_score", 0) > original.get(
                "security_assessment", {}
            ).get("risk_score", 0):
                return True

        return False

    def _update_avg_enhancement_time(self, execution_time: float) -> None:
        """更新平均增强时间"""
        if self.integration_stats["enhanced_analyses"] == 1:
            self.integration_stats["average_enhancement_time"] = execution_time
        else:
            alpha = 0.1
            self.integration_stats["average_enhancement_time"] = (
                1 - alpha
            ) * self.integration_stats["average_enhancement_time"] + alpha * execution_time

    def get_integration_stats(self) -> Dict[str, Any]:
        """获取集成统计信息"""
        stats = self.integration_stats.copy()

        # 计算改进率
        if stats["enhanced_analyses"] > 0:
            stats["improvement_rate"] = stats["ai_improvements"] / stats["enhanced_analyses"]
        else:
            stats["improvement_rate"] = 0.0

        # 计算回退率
        if stats["total_requests"] > 0:
            stats["fallback_rate"] = stats["fallback_uses"] / stats["total_requests"]
        else:
            stats["fallback_rate"] = 0.0

        # 添加协调器统计
        stats["coordinator_stats"] = self.coordinator.get_stats()

        return stats


# 全局集成器实例
qwen_integration = QwenAgentIntegration()


# 便捷函数
async def enhance_apk_analysis(
    apk_path: str,
    existing_result: Optional[Dict[str, Any]] = None,
    analysis_level: str = "comprehensive",
) -> Dict[str, Any]:
    """
    增强APK分析的便捷函数

    Args:
        apk_path: APK文件路径
        existing_result: 现有分析结果
        analysis_level: 分析级别

    Returns:
        增强后的分析结果
    """
    return await qwen_integration.enhance_apk_analysis(apk_path, existing_result, analysis_level)


async def enhance_binary_analysis(
    binary_path: str,
    existing_result: Optional[Dict[str, Any]] = None,
    analysis_level: str = "comprehensive",
) -> Dict[str, Any]:
    """
    增强二进制分析的便捷函数

    Args:
        binary_path: 二进制文件路径
        existing_result: 现有分析结果
        analysis_level: 分析级别

    Returns:
        增强后的分析结果
    """
    return await qwen_integration.enhance_binary_analysis(
        binary_path, existing_result, analysis_level
    )


async def batch_enhance_analysis(
    file_paths: List[str], analysis_level: str = "comprehensive"
) -> List[Dict[str, Any]]:
    """
    批量增强分析的便捷函数

    Args:
        file_paths: 文件路径列表
        analysis_level: 分析级别

    Returns:
        增强分析结果列表
    """
    return await qwen_integration.batch_enhance_analysis(file_paths, analysis_level)
