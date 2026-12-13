#!/usr/bin/env python3
"""
AI集成模块

为统一分析器提供AI功能集成。
"""

import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Type

from ..models.base_models import AnalysisConfig, AnalysisResult
from .ai_enhanced_analyzer import AIEnhancedAnalyzer
from .base_analyzer import BaseAnalyzer


logger = logging.getLogger(__name__)


class AIIntegrationManager:
    """AI集成管理器"""

    def __init__(self) -> None:
        """初始化AI集成管理器"""
        self._enhanced_analyzers: Dict[str, Type[AIEnhancedAnalyzer]] = {}
        self._ai_configs: Dict[str, Dict[str, Any]] = {}

    def register_enhanced_analyzer(
        self,
        analyzer_type: str,
        enhanced_class: Type[AIEnhancedAnalyzer],
        ai_config: Optional[Dict[str, Any]] = None,
    ):
        """注册AI增强分析器

        Args:
            analyzer_type: 分析器类型
            enhanced_class: AI增强分析器类
            ai_config: AI配置
        """
        self._enhanced_analyzers[analyzer_type] = enhanced_class
        self._ai_configs[analyzer_type] = ai_config or {}

        logger.info(f"注册AI增强分析器: {analyzer_type}")

    def create_enhanced_analyzer(
        self, analyzer_type: str, config: Optional[AnalysisConfig] = None, enable_ai: bool = True
    ) -> Optional[AIEnhancedAnalyzer]:
        """创建AI增强分析器

        Args:
            analyzer_type: 分析器类型
            config: 分析配置
            enable_ai: 是否启用AI

        Returns:
            AIEnhancedAnalyzer: AI增强分析器实例
        """
        if analyzer_type not in self._enhanced_analyzers:
            logger.warning(f"未找到AI增强分析器: {analyzer_type}")
            return None

        try:
            enhanced_class = self._enhanced_analyzers[analyzer_type]
            ai_config = self._ai_configs[analyzer_type]

            # 合并配置
            if config:
                config.custom_options.update(ai_config)
            else:
                config = AnalysisConfig(custom_options=ai_config)

            # 创建实例
            analyzer = enhanced_class(config=config, enable_ai=enable_ai)

            logger.info(f"创建AI增强分析器成功: {analyzer_type}")
            return analyzer

        except Exception as e:
            logger.error(f"创建AI增强分析器失败 {analyzer_type}: {e}")
            return None

    def is_ai_enhanced(self, analyzer_type: str) -> bool:
        """检查分析器是否支持AI增强

        Args:
            analyzer_type: 分析器类型

        Returns:
            bool: 是否支持AI增强
        """
        return analyzer_type in self._enhanced_analyzers

    def get_available_enhanced_analyzers(self) -> List[str]:
        """获取可用的AI增强分析器列表

        Returns:
            List[str]: 分析器类型列表
        """
        return list(self._enhanced_analyzers.keys())

    def enhance_analysis_result(
        self, result: AnalysisResult, ai_options: Optional[Dict[str, Any]] = None
    ) -> AnalysisResult:
        """增强分析结果（后处理AI分析）

        Args:
            result: 基础分析结果
            ai_options: AI选项

        Returns:
            AnalysisResult: 增强后的结果
        """
        try:
            # 这里可以实现后处理AI分析
            # 比如对现有结果进行AI总结、风险评估等

            if ai_options and ai_options.get("enable_summary", False):
                result = self._add_ai_summary(result)

            if ai_options and ai_options.get("enable_risk_assessment", False):
                result = self._add_risk_assessment(result)

        except Exception as e:
            logger.error(f"增强分析结果失败: {e}")

        return result

    def _add_ai_summary(self, result: AnalysisResult) -> AnalysisResult:
        """添加AI总结

        Args:
            result: 分析结果

        Returns:
            AnalysisResult: 添加总结后的结果
        """
        try:
            # 简单的总结逻辑（实际实现会更复杂）
            total_findings = len(result.findings)
            critical_count = len([f for f in result.findings if f.severity.value == "critical"])
            high_count = len([f for f in result.findings if f.severity.value == "high"])

            summary = {
                "total_issues": total_findings,
                "critical_issues": critical_count,
                "high_issues": high_count,
                "risk_level": (
                    "high" if critical_count > 0 else "medium" if high_count > 0 else "low"
                ),
            }

            result.metadata["ai_summary"] = summary

        except Exception as e:
            logger.error(f"生成AI总结失败: {e}")

        return result

    def _add_risk_assessment(self, result: AnalysisResult) -> AnalysisResult:
        """添加风险评估

        Args:
            result: 分析结果

        Returns:
            AnalysisResult: 添加风险评估后的结果
        """
        try:
            # 简单的风险评估逻辑
            severity_weights = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}

            total_risk_score = sum(
                severity_weights.get(finding.severity.value, 0) for finding in result.findings
            )

            risk_assessment = {
                "risk_score": total_risk_score,
                "risk_level": (
                    "critical"
                    if total_risk_score >= 20
                    else (
                        "high"
                        if total_risk_score >= 10
                        else "medium"
                        if total_risk_score >= 5
                        else "low"
                    )
                ),
            }

            result.metadata["risk_assessment"] = risk_assessment

        except Exception as e:
            logger.error(f"生成风险评估失败: {e}")

        return result

    def is_ai_configured(self) -> bool:
        """检查AI是否已配置

        Returns:
            bool: AI是否可用
        """
        try:
            # 检查AI模块是否可用
            from ai.core.ai_engine_integrator import AIEngineIntegrator

            return True
        except ImportError:
            return False

    def get_available_models(self) -> List[str]:
        """获取可用的AI模型列表

        Returns:
            List[str]: 可用模型列表
        """
        try:
            # 返回支持的AI模型列表
            return ["claude", "gpt-4", "qwen"]
        except Exception as e:
            logger.error(f"获取可用模型失败: {e}")
            return []


# 创建全局AI集成管理器实例
ai_integration_manager = AIIntegrationManager()
