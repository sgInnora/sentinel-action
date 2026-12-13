#!/usr/bin/env python3

"""
AI Analysis Orchestrator - AI分析协调器
====================================

基于AI角色路由系统，实现智能分析策略选择和自动执行。

功能:
1. 根据APK特征自动选择分析模块
2. 集成AI路由系统选择最优模型
3. 动态调整分析策略
4. 自动生成分析报告

作者: Planning Engine v4.1
日期: 2026-02-18
版本: 1.0-beta
"""

import json
import logging
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional


sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent.parent))

from src.infrastructure.ai_clients.role_based_router import (
    AnalysisRole,
    RoleBasedRouter,
    get_analysis_prompt,
    get_router,
    route_analysis,
)


logger = logging.getLogger("sentinel.ai_orchestrator")


class AnalysisStrategy(Enum):
    """分析策略"""

    QUICK_SCAN = "quick_scan"  # 快速扫描
    STANDARD = "standard"  # 标准分析
    DEEP_ANALYSIS = "deep_analysis"  # 深度分析
    FULL_ANALYSIS = "full_analysis"  # 完整分析


@dataclass
class APKFeatures:
    """APK特征"""

    # 基础特征
    package_name: str = ""
    version: str = ""
    file_size: int = 0

    # 复杂度特征
    dex_count: int = 0
    so_count: int = 0
    class_count: int = 0

    # 保护特征
    is_packed: bool = False
    packer_type: str = ""
    protection_level: str = "none"

    # 加密特征
    has_encryption: bool = False
    crypto_types: List[str] = field(default_factory=list)

    # 网络特征
    has_network: bool = False
    api_endpoints: int = 0

    # 风控特征
    has_risk_control: bool = False
    risk_control_types: List[str] = field(default_factory=list)


@dataclass
class StrategyDecision:
    """策略决策"""

    strategy: AnalysisStrategy

    # 启用模块
    enable_packer_detection: bool = True
    enable_account_security: bool = True
    enable_decryption_analysis: bool = True
    enable_api_analysis: bool = True
    enable_knowledge_lookup: bool = True
    enable_ai_analysis: bool = True

    # 选择的AI角色
    ai_roles: List[AnalysisRole] = field(default_factory=list)

    # 预估分析时间
    estimated_time_minutes: float = 5.0

    # 置信度
    confidence: float = 0.8


class AIAnalysisOrchestrator:
    """
    AI分析协调器

    基于APK特征智能选择分析策略和AI模型
    """

    def __init__(self) -> None:
        self.router = get_router()
        self.strategy_rules = self._init_strategy_rules()

    def _init_strategy_rules(self) -> Dict[str, Any]:
        """初始化策略规则"""
        return {
            # 文件大小阈值 (MB)
            "size_thresholds": {
                "quick": 10,
                "standard": 50,
                "deep": 200,
            },
            # 复杂度阈值
            "complexity_thresholds": {
                "dex_count": {"low": 5, "medium": 20, "high": 50},
                "so_count": {"low": 3, "medium": 10, "high": 30},
            },
            # 保护级别阈值
            "protection_weights": {
                "none": 1.0,
                "basic": 1.5,
                "medium": 2.0,
                "high": 3.0,
                "extreme": 5.0,
            },
        }

    def analyze_features(
        self,
        file_path: str,
        quick_scan: bool = False,
    ) -> StrategyDecision:
        """
        分析APK特征并做出策略决策

        Args:
            file_path: APK文件路径
            quick_scan: 是否快速扫描

        Returns:
            StrategyDecision
        """
        # 提取APK特征 (简化实现)
        features = self._extract_features(file_path)

        # 基于特征选择策略
        if quick_scan:
            return self._quick_strategy(features)

        # 根据复杂度选择策略
        complexity = self._calculate_complexity(features)

        if complexity < 5:
            return self._quick_strategy(features)
        elif complexity < 15:
            return self._standard_strategy(features)
        elif complexity < 30:
            return self._deep_strategy(features)
        else:
            return self._full_strategy(features)

    def _extract_features(self, file_path: str) -> APKFeatures:
        """提取APK特征 (简化实现)"""
        from pathlib import Path

        features = APKFeatures()
        path = Path(file_path)

        if path.exists():
            features.file_size = path.stat().st_size // (1024 * 1024)  # MB

        # 模拟特征 (实际需要解析APK)
        features.package_name = "com.example.app"
        features.version = "1.0.0"
        features.dex_count = 10
        features.so_count = 5
        features.class_count = 500

        return features

    def _calculate_complexity(self, features: APKFeatures) -> float:
        """计算复杂度分数"""
        complexity = 0.0

        # 基于文件大小
        if features.file_size > 100:
            complexity += 5
        elif features.file_size > 50:
            complexity += 3
        elif features.file_size > 10:
            complexity += 1

        # 基于DEX数量
        complexity += min(features.dex_count / 10, 5)

        # 基于SO数量
        complexity += min(features.so_count / 5, 3)

        # 基于类数量
        complexity += min(features.class_count / 100, 2)

        return complexity

    def _quick_strategy(self, features: APKFeatures) -> StrategyDecision:
        """快速扫描策略"""
        return StrategyDecision(
            strategy=AnalysisStrategy.QUICK_SCAN,
            enable_packer_detection=True,
            enable_account_security=False,
            enable_decryption_analysis=False,
            enable_api_analysis=False,
            enable_knowledge_lookup=True,
            enable_ai_analysis=False,
            ai_roles=[],
            estimated_time_minutes=2.0,
            confidence=0.7,
        )

    def _standard_strategy(self, features: APKFeatures) -> StrategyDecision:
        """标准分析策略"""
        # 选择AI角色
        roles = self._select_ai_roles(features)

        return StrategyDecision(
            strategy=AnalysisStrategy.STANDARD,
            enable_packer_detection=True,
            enable_account_security=True,
            enable_decryption_analysis=True,
            enable_api_analysis=True,
            enable_knowledge_lookup=True,
            enable_ai_analysis=True,
            ai_roles=roles,
            estimated_time_minutes=10.0,
            confidence=0.8,
        )

    def _deep_strategy(self, features: APKFeatures) -> StrategyDecision:
        """深度分析策略"""
        roles = self._select_ai_roles(features)
        roles.extend(
            [
                AnalysisRole.APK_ACCOUNT_SECURITY,
                AnalysisRole.APK_RISK_CONTROL,
            ]
        )

        return StrategyDecision(
            strategy=AnalysisStrategy.DEEP_ANALYSIS,
            enable_packer_detection=True,
            enable_account_security=True,
            enable_decryption_analysis=True,
            enable_api_analysis=True,
            enable_knowledge_lookup=True,
            enable_ai_analysis=True,
            ai_roles=list(set(roles)),
            estimated_time_minutes=25.0,
            confidence=0.85,
        )

    def _full_strategy(self, features: APKFeatures) -> StrategyDecision:
        """完整分析策略"""
        roles = [
            AnalysisRole.APK_PACKER_DETECTOR,
            AnalysisRole.APK_ACCOUNT_SECURITY,
            AnalysisRole.APK_API_ANALYZER,
            AnalysisRole.APK_DECRYPTION_EXPERT,
            AnalysisRole.APK_RISK_CONTROL,
            AnalysisRole.KNOWLEDGE_RECOMMENDER,
        ]

        return StrategyDecision(
            strategy=AnalysisStrategy.FULL_ANALYSIS,
            enable_packer_detection=True,
            enable_account_security=True,
            enable_decryption_analysis=True,
            enable_api_analysis=True,
            enable_knowledge_lookup=True,
            enable_ai_analysis=True,
            ai_roles=roles,
            estimated_time_minutes=45.0,
            confidence=0.9,
        )

    def _select_ai_roles(self, features: APKFeatures) -> List[AnalysisRole]:
        """根据特征选择AI角色"""
        roles = []

        # 基础角色
        roles.append(AnalysisRole.APK_PACKER_DETECTOR)

        # 根据保护级别添加角色
        if features.protection_level in ["high", "extreme"]:
            roles.append(AnalysisRole.APK_DECRYPTION_EXPERT)

        # 根据网络特征添加角色
        if features.api_endpoints > 5:
            roles.append(AnalysisRole.APK_API_ANALYZER)

        # 根据加密特征添加角色
        if features.has_encryption:
            roles.append(AnalysisRole.CRYPTO_ANALYZER)

        # 根据风控特征添加角色
        if features.has_risk_control:
            roles.append(AnalysisRole.APK_RISK_CONTROL)

        return list(set(roles))  # 去重

    def get_ai_prompt(self, role: AnalysisRole, context: Dict[str, Any]) -> str:
        """
        获取AI分析提示词

        Args:
            role: 分析角色
            context: 分析上下文

        Returns:
            填充后的提示词
        """
        template = get_analysis_prompt(role)

        if not template:
            return "请分析以下APK数据"

        # 填充模板
        system_prompt = template.get("system", "")
        user_prompt = template.get("user", "")

        # 添加上下文
        if "context" in user_prompt:
            user_prompt = user_prompt.replace(
                "{context}", json.dumps(context, ensure_ascii=False)[:2000]
            )

        return f"{system_prompt}\n\n{user_prompt}"

    def route_task_to_model(self, task_type: str) -> Dict[str, Any]:
        """
        将任务路由到最优模型

        Args:
            task_type: 任务类型

        Returns:
            路由决策
        """
        return route_analysis(task_type)


class IntelligentAnalysisRunner:
    """
    智能分析运行器

    协调AI路由和分析管道执行
    """

    def __init__(self) -> None:
        self.orchestrator = AIAnalysisOrchestrator()

    def run_intelligent_analysis(
        self,
        file_path: str,
        quick_scan: bool = False,
    ) -> Dict[str, Any]:
        """
        运行智能分析

        Args:
            file_path: APK路径
            quick_scan: 快速扫描

        Returns:
            分析结果
        """
        # 1. 策略决策
        decision = self.orchestrator.analyze_features(file_path, quick_scan)

        logger.info(f"Selected strategy: {decision.strategy.value}")
        logger.info(f"Estimated time: {decision.estimated_time_minutes} min")
        logger.info(f"AI roles: {[r.value for r in decision.ai_roles]}")

        # 2. 准备分析配置
        pipeline_config = self._prepare_pipeline_config(decision)

        # 3. 执行分析管道
        from .analysis_pipeline import APKAnalysisPipeline

        pipeline = APKAnalysisPipeline(pipeline_config)
        result = pipeline.run(file_path)

        # 4. 添加AI分析结果
        if decision.enable_ai_analysis and decision.ai_roles:
            ai_results = self._run_ai_analysis(
                file_path,
                decision.ai_roles,
                result,
            )
            result["ai_analysis"] = ai_results
            result["strategy"] = decision.strategy.value
            result["confidence"] = decision.confidence

        return result

    def _prepare_pipeline_config(
        self,
        decision: StrategyDecision,
    ) -> "PipelineConfig":
        """准备管道配置"""
        from .analysis_pipeline import PipelineConfig

        return PipelineConfig(
            deep_analysis=decision.strategy
            in [
                AnalysisStrategy.DEEP_ANALYSIS,
                AnalysisStrategy.FULL_ANALYSIS,
            ],
            enable_packer_detection=decision.enable_packer_detection,
            enable_account_security=decision.enable_account_security,
            enable_decryption_analysis=decision.enable_decryption_analysis,
            enable_api_analysis=decision.enable_api_analysis,
            enable_knowledge_lookup=decision.enable_knowledge_lookup,
        )

    def _run_ai_analysis(
        self,
        file_path: str,
        roles: List[AnalysisRole],
        pipeline_result: Dict[str, Any],
    ) -> Dict[str, Any]:
        """运行AI分析"""
        ai_results = {
            "roles_used": [r.value for r in roles],
            "model_routing": {},
            "analysis_results": [],
        }

        # 为每个角色路由模型
        for role in roles:
            route = self.orchestrator.route_task_to_model(role.value)
            ai_results["model_routing"][role.value] = route

            # 获取提示词
            prompt = self.orchestrator.get_ai_prompt(role, pipeline_result)
            ai_results["analysis_results"].append(
                {
                    "role": role.value,
                    "prompt": prompt[:500],  # 限制长度
                    "model": route.get("model", "unknown"),
                }
            )

        return ai_results


# ==================== 便捷函数 ====================


def intelligent_analyze(
    file_path: str,
    quick: bool = False,
) -> Dict[str, Any]:
    """
    便捷函数：智能分析APK

    Args:
        file_path: APK路径
        quick: 快速扫描

    Returns:
        分析结果
    """
    runner = IntelligentAnalysisRunner()
    return runner.run_intelligent_analysis(file_path, quick)


def get_recommended_strategy(file_path: str) -> StrategyDecision:
    """
    获取推荐的分析策略

    Args:
        file_path: APK路径

    Returns:
        策略决策
    """
    orchestrator = AIAnalysisOrchestrator()
    return orchestrator.analyze_features(file_path)


if __name__ == "__main__":
    # 示例使用
    import sys

    apk = sys.argv[1] if len(sys.argv) > 1 else "sample.apk"

    print(f"Analyzing: {apk}")

    # 获取推荐策略
    strategy = get_recommended_strategy(apk)
    print(f"\nRecommended Strategy: {strategy.strategy.value}")
    print(f"Estimated Time: {strategy.estimated_time_minutes} min")
    print(f"Confidence: {strategy.confidence}")

    # 运行分析
    print("\nRunning intelligent analysis...")
    result = intelligent_analyze(apk)

    print("\nResult:")
    print(json.dumps(result, indent=2, ensure_ascii=False))
