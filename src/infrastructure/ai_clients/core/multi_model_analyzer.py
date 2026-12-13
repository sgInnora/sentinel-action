#!/usr/bin/env python3

"""
多模型协同分析器
==============

提供多个AI模型的协同分析能力，包括：
- 交叉验证和结果融合
- 模型性能对比
- 智能结果聚合
- 一致性检查
- 置信度评估
"""

import asyncio
import hashlib
import json
import logging
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Union

from src.infrastructure.ai_clients.cache.cache_manager import CacheManager
from src.infrastructure.ai_clients.core.base import AIService, AIServiceError
from src.infrastructure.ai_clients.evaluation.evaluation_framework import (
    EvaluationCriterion,
    EvaluationResult,
)
from src.infrastructure.ai_clients.services.factory import create_ai_service


logger = logging.getLogger(__name__)


class AnalysisStrategy(Enum):
    """分析策略"""

    PARALLEL = "parallel"  # 并行分析
    SEQUENTIAL = "sequential"  # 顺序分析
    CONSENSUS = "consensus"  # 共识分析
    WEIGHTED = "weighted"  # 加权分析
    VALIDATION = "validation"  # 交叉验证


class ConsensusMethod(Enum):
    """共识方法"""

    MAJORITY = "majority"  # 多数投票
    WEIGHTED_AVERAGE = "weighted_average"  # 加权平均
    CONFIDENCE_BASED = "confidence_based"  # 基于置信度
    HYBRID = "hybrid"  # 混合方法


class SecurityConsensusMethod(Enum):
    """安全分析专用共识方法 (P0-T4.1)"""

    SEVERITY_WEIGHTED = "severity_weighted"  # 漏洞严重性加权
    FALSE_POSITIVE_FILTER = "fp_filter"  # 误报过滤
    CROSS_VALIDATION = "cross_validation"  # 交叉验证
    UNANIMOUS_CRITICAL = "unanimous_critical"  # 高危漏洞需全票通过
    CONSERVATIVE = "conservative"  # 保守策略(宁可误报不漏报)


class VulnerabilitySeverity(Enum):
    """漏洞严重性级别"""

    CRITICAL = "critical"  # 权重: 1.0
    HIGH = "high"  # 权重: 0.8
    MEDIUM = "medium"  # 权重: 0.5
    LOW = "low"  # 权重: 0.3
    INFO = "info"  # 权重: 0.1


@dataclass
class SecurityFinding:
    """安全发现结果"""

    vulnerability_type: str
    severity: VulnerabilitySeverity
    confidence: float
    description: str
    location: Optional[str] = None
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = None
    remediation: Optional[str] = None
    false_positive_score: float = 0.0  # 误报可能性评分 (0-1)

    def get_severity_weight(self) -> float:
        """获取严重性权重"""
        weights = {
            VulnerabilitySeverity.CRITICAL: 1.0,
            VulnerabilitySeverity.HIGH: 0.8,
            VulnerabilitySeverity.MEDIUM: 0.5,
            VulnerabilitySeverity.LOW: 0.3,
            VulnerabilitySeverity.INFO: 0.1,
        }
        return weights.get(self.severity, 0.5)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "vulnerability_type": self.vulnerability_type,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "description": self.description,
            "location": self.location,
            "cwe_id": self.cwe_id,
            "cvss_score": self.cvss_score,
            "remediation": self.remediation,
            "false_positive_score": self.false_positive_score,
        }


@dataclass
class ModelAnalysisResult:
    """单个模型分析结果"""

    model_name: str
    provider: str
    result: Dict[str, Any]
    confidence: float
    execution_time: float
    timestamp: datetime = field(default_factory=datetime.now)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "model_name": self.model_name,
            "provider": self.provider,
            "result": self.result,
            "confidence": self.confidence,
            "execution_time": self.execution_time,
            "timestamp": self.timestamp.isoformat(),
            "metadata": self.metadata,
        }


@dataclass
class MultiModelAnalysisResult:
    """多模型分析结果"""

    request_id: str
    strategy: AnalysisStrategy
    consensus_method: Optional[ConsensusMethod]
    individual_results: List[ModelAnalysisResult]
    aggregated_result: Dict[str, Any]
    consensus_score: float
    total_execution_time: float
    timestamp: datetime = field(default_factory=datetime.now)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "request_id": self.request_id,
            "strategy": self.strategy.value,
            "consensus_method": self.consensus_method.value if self.consensus_method else None,
            "individual_results": [r.to_dict() for r in self.individual_results],
            "aggregated_result": self.aggregated_result,
            "consensus_score": self.consensus_score,
            "total_execution_time": self.total_execution_time,
            "timestamp": self.timestamp.isoformat(),
            "metadata": self.metadata,
        }


class MultiModelAnalyzer:
    """多模型协同分析器"""

    # P0-T4.1: 严重性权重常量
    SEVERITY_WEIGHTS = {"critical": 1.0, "high": 0.8, "medium": 0.5, "low": 0.3, "info": 0.1}

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化多模型分析器

        Args:
            config: 配置选项
        """
        self.config = config or {}

        # 模型配置 (v0.2.0: ai-cli 优先，MLX 仅备选)
        self.models = self.config.get("models", self._load_default_models())

        # 分析配置
        self.default_strategy = AnalysisStrategy(self.config.get("default_strategy", "parallel"))
        self.default_consensus_method = ConsensusMethod(
            self.config.get("default_consensus_method", "weighted_average")
        )
        self.timeout = self.config.get("timeout", 120)
        self.max_retries = self.config.get("max_retries", 2)

        # 缓存管理
        self.cache_manager = CacheManager()

        # 性能统计
        self.stats = {
            "total_analyses": 0,
            "successful_analyses": 0,
            "failed_analyses": 0,
            "average_execution_time": 0.0,
            "model_performance": defaultdict(dict),
        }

        # 线程池
        self.executor = ThreadPoolExecutor(max_workers=self.config.get("max_workers", 4))

        logger.info(f"多模型分析器初始化完成，支持模型: {list(self.models.keys())}")

    @staticmethod
    def _load_default_models() -> Dict[str, Any]:
        """从 ai_integration.json 或使用更新的默认配置加载模型"""
        # 尝试从配置文件加载
        try:
            import os

            config_candidates = [
                os.path.join(os.path.dirname(__file__), "../../../../config/ai_integration.json"),
                os.path.join(os.getcwd(), "config/ai_integration.json"),
            ]
            for path in config_candidates:
                expanded = os.path.abspath(path)
                if os.path.isfile(expanded):
                    with open(expanded, encoding="utf-8") as f:
                        config = json.load(f)
                    triplecheck = config.get("triplecheck", {})
                    if triplecheck.get("models"):
                        return triplecheck["models"]
        except Exception:
            pass

        # 默认配置 (v0.2.0 ai-cli 优先)
        return {
            "deepseek": {
                "provider": "ollama-cloud",
                "model": "deepseek-v3.1:671b",
                "weight": 0.35,
                "strengths": ["reasoning", "security_analysis", "vulnerability_detection"],
            },
            "qwen3_coder": {
                "provider": "ollama-cloud",
                "model": "qwen3-coder:480b",
                "weight": 0.3,
                "strengths": ["code_review", "pattern_recognition", "code_understanding"],
            },
            "glm5": {
                "provider": "zai",
                "model": "glm-5",
                "weight": 0.25,
                "strengths": ["multilingual", "security_analysis", "reasoning"],
            },
            "mlx": {
                "provider": "mlx-local",
                "model": "qwen3-32b-abliterated-mlx-4bit",
                "weight": 0.1,
                "strengths": ["fast_inference", "no_content_filter"],
            },
        }

    async def analyze(
        self,
        prompt: str,
        context: Optional[Dict[str, Any]] = None,
        strategy: Optional[AnalysisStrategy] = None,
        consensus_method: Optional[ConsensusMethod] = None,
        selected_models: Optional[List[str]] = None,
        **kwargs: Any,
    ) -> MultiModelAnalysisResult:
        """
        执行多模型协同分析

        Args:
            prompt: 分析提示
            context: 分析上下文
            strategy: 分析策略
            consensus_method: 共识方法
            selected_models: 选定的模型列表
            **kwargs: 额外参数

        Returns:
            多模型分析结果
        """
        start_time = time.time()
        request_id = self._generate_request_id(prompt, context)

        # 使用默认值
        strategy = strategy or self.default_strategy
        consensus_method = consensus_method or self.default_consensus_method
        selected_models = selected_models or list(self.models.keys())

        logger.info(
            f"开始多模型分析: {request_id}, 策略: {strategy.value}, 模型: {selected_models}"
        )

        try:
            # 检查缓存
            cached_result = await self._check_cache(request_id, prompt, context)
            if cached_result:
                logger.info(f"使用缓存结果: {request_id}")
                return cached_result

            # 执行分析
            individual_results = await self._execute_analysis(
                prompt, context, strategy, selected_models, **kwargs
            )

            # 聚合结果
            aggregated_result, consensus_score = await self._aggregate_results(
                individual_results, consensus_method
            )

            # 创建最终结果
            total_time = time.time() - start_time
            result = MultiModelAnalysisResult(
                request_id=request_id,
                strategy=strategy,
                consensus_method=consensus_method,
                individual_results=individual_results,
                aggregated_result=aggregated_result,
                consensus_score=consensus_score,
                total_execution_time=total_time,
                metadata={
                    "prompt_length": len(prompt),
                    "context_size": len(str(context)) if context else 0,
                    "models_used": len(individual_results),
                    "successful_models": len([r for r in individual_results if r.confidence > 0]),
                },
            )

            # 缓存结果
            await self._cache_result(request_id, result)

            # 更新统计
            self._update_stats(result)

            logger.info(
                f"多模型分析完成: {request_id}, 耗时: {total_time:.2f}s, 共识分数: {consensus_score:.2f}"
            )
            return result

        except Exception as e:
            logger.error(f"多模型分析失败: {request_id}, 错误: {e}")
            self.stats["failed_analyses"] += 1
            raise

    async def _execute_analysis(
        self,
        prompt: str,
        context: Optional[Dict[str, Any]],
        strategy: AnalysisStrategy,
        selected_models: List[str],
        **kwargs: Any,
    ) -> List[ModelAnalysisResult]:
        """执行具体的分析策略"""

        if strategy == AnalysisStrategy.PARALLEL:
            return await self._parallel_analysis(prompt, context, selected_models, **kwargs)
        if strategy == AnalysisStrategy.SEQUENTIAL:
            return await self._sequential_analysis(prompt, context, selected_models, **kwargs)
        if strategy == AnalysisStrategy.CONSENSUS:
            return await self._consensus_analysis(prompt, context, selected_models, **kwargs)
        if strategy == AnalysisStrategy.WEIGHTED:
            return await self._weighted_analysis(prompt, context, selected_models, **kwargs)
        if strategy == AnalysisStrategy.VALIDATION:
            return await self._validation_analysis(prompt, context, selected_models, **kwargs)
        raise ValueError(f"不支持的分析策略: {strategy}")

    async def _parallel_analysis(
        self,
        prompt: str,
        context: Optional[Dict[str, Any]],
        selected_models: List[str],
        **kwargs: Any,
    ) -> List[ModelAnalysisResult]:
        """并行分析执行"""
        tasks = []

        for model_name in selected_models:
            if model_name in self.models:
                task = asyncio.create_task(
                    self._analyze_with_model(model_name, prompt, context, **kwargs)
                )
                tasks.append(task)

        # 等待所有任务完成
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # 过滤异常结果
        valid_results = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                logger.error(f"模型 {selected_models[i]} 分析失败: {result}")
            else:
                valid_results.append(result)

        return valid_results

    async def _sequential_analysis(
        self,
        prompt: str,
        context: Optional[Dict[str, Any]],
        selected_models: List[str],
        **kwargs: Any,
    ) -> List[ModelAnalysisResult]:
        """顺序分析执行"""
        results = []

        for model_name in selected_models:
            if model_name in self.models:
                try:
                    result = await self._analyze_with_model(model_name, prompt, context, **kwargs)
                    results.append(result)

                    # 将前一个结果添加到上下文中
                    if context is None:
                        context = {}
                    context[f"previous_analysis_{model_name}"] = result.result

                except Exception as e:
                    logger.error(f"模型 {model_name} 分析失败: {e}")

        return results

    async def _consensus_analysis(
        self,
        prompt: str,
        context: Optional[Dict[str, Any]],
        selected_models: List[str],
        **kwargs: Any,
    ) -> List[ModelAnalysisResult]:
        """共识分析执行"""
        # 先进行并行分析
        initial_results = await self._parallel_analysis(prompt, context, selected_models, **kwargs)

        # 如果结果不一致，进行第二轮分析
        if len(initial_results) > 1:
            consensus_score = self._calculate_consensus_score(initial_results)

            if consensus_score < 0.7:  # 共识度低，需要第二轮
                logger.info("初始结果共识度低，执行第二轮分析")

                # 生成对比分析提示
                comparison_prompt = self._generate_comparison_prompt(prompt, initial_results)

                # 第二轮分析
                second_round_results = await self._parallel_analysis(
                    comparison_prompt, context, selected_models, **kwargs
                )

                # 合并结果
                return initial_results + second_round_results

        return initial_results

    async def _weighted_analysis(
        self,
        prompt: str,
        context: Optional[Dict[str, Any]],
        selected_models: List[str],
        **kwargs: Any,
    ) -> List[ModelAnalysisResult]:
        """加权分析执行"""
        # 根据模型权重和任务类型调整分析顺序
        weighted_models = []

        # 分析任务类型
        task_type = self._detect_task_type(prompt, context)

        for model_name in selected_models:
            if model_name in self.models:
                model_config = self.models[model_name]
                weight = model_config["weight"]

                # 根据任务类型调整权重
                if task_type in model_config.get("strengths", []):
                    weight *= 1.5

                weighted_models.append((model_name, weight))

        # 按权重排序
        weighted_models.sort(key=lambda x: x[1], reverse=True)

        # 执行分析
        results = []
        for model_name, weight in weighted_models:
            try:
                result = await self._analyze_with_model(model_name, prompt, context, **kwargs)
                # 调整置信度基于权重
                result.confidence *= weight
                results.append(result)
            except Exception as e:
                logger.error(f"模型 {model_name} 分析失败: {e}")

        return results

    async def _validation_analysis(
        self,
        prompt: str,
        context: Optional[Dict[str, Any]],
        selected_models: List[str],
        **kwargs: Any,
    ) -> List[ModelAnalysisResult]:
        """交叉验证分析执行"""
        # 选择主要模型和验证模型
        if len(selected_models) < 2:
            return await self._parallel_analysis(prompt, context, selected_models, **kwargs)

        primary_model = selected_models[0]
        validation_models = selected_models[1:]

        # 主要分析
        primary_result = await self._analyze_with_model(primary_model, prompt, context, **kwargs)
        results = [primary_result]

        # 生成验证提示
        validation_prompt = self._generate_validation_prompt(prompt, primary_result.result)

        # 验证分析
        validation_tasks = []
        for model_name in validation_models:
            task = asyncio.create_task(
                self._analyze_with_model(model_name, validation_prompt, context, **kwargs)
            )
            validation_tasks.append(task)

        validation_results = await asyncio.gather(*validation_tasks, return_exceptions=True)

        for result in validation_results:
            if not isinstance(result, Exception):
                results.append(result)

        return results

    async def _analyze_with_model(
        self, model_name: str, prompt: str, context: Optional[Dict[str, Any]], **kwargs: Any
    ) -> ModelAnalysisResult:
        """使用单个模型执行分析"""
        start_time = time.time()
        model_config = self.models[model_name]

        try:
            # 创建AI服务
            ai_service = create_ai_service(
                provider_name=model_config["provider"], model=model_config["model"]
            )

            # 构建完整提示
            full_prompt = self._build_full_prompt(prompt, context, model_name)

            # 执行分析
            response = await ai_service.analyze_async(
                full_prompt,
                max_tokens=kwargs.get("max_tokens", 2048),
                temperature=kwargs.get("temperature", 0.1),
            )

            # 解析结果
            parsed_result = self._parse_response(response, model_name)

            # 计算置信度
            confidence = self._calculate_confidence(parsed_result, model_name)

            execution_time = time.time() - start_time

            return ModelAnalysisResult(
                model_name=model_name,
                provider=model_config["provider"],
                result=parsed_result,
                confidence=confidence,
                execution_time=execution_time,
                metadata={
                    "model_config": model_config,
                    "prompt_length": len(full_prompt),
                    "response_length": len(str(response)),
                },
            )

        except Exception as e:
            logger.error(f"模型 {model_name} 分析失败: {e}")
            execution_time = time.time() - start_time

            return ModelAnalysisResult(
                model_name=model_name,
                provider=model_config["provider"],
                result={"error": str(e)},
                confidence=0.0,
                execution_time=execution_time,
                metadata={"error": True},
            )

    async def _aggregate_results(
        self, individual_results: List[ModelAnalysisResult], consensus_method: ConsensusMethod
    ) -> Tuple[Dict[str, Any], float]:
        """聚合多个模型的结果"""

        if not individual_results:
            return {"error": "没有有效的分析结果"}, 0.0

        # 过滤有效结果
        valid_results = [r for r in individual_results if r.confidence > 0]

        if not valid_results:
            return {"error": "所有模型分析都失败了"}, 0.0

        if consensus_method == ConsensusMethod.MAJORITY:
            return self._majority_aggregation(valid_results)
        if consensus_method == ConsensusMethod.WEIGHTED_AVERAGE:
            return self._weighted_average_aggregation(valid_results)
        if consensus_method == ConsensusMethod.CONFIDENCE_BASED:
            return self._confidence_based_aggregation(valid_results)
        if consensus_method == ConsensusMethod.HYBRID:
            return self._hybrid_aggregation(valid_results)
        raise ValueError(f"不支持的共识方法: {consensus_method}")

    def _majority_aggregation(
        self, results: List[ModelAnalysisResult]
    ) -> Tuple[Dict[str, Any], float]:
        """多数投票聚合"""
        # 简化实现：选择置信度最高的结果作为主要结果
        best_result = max(results, key=lambda x: x.confidence)

        # 计算共识分数
        consensus_score = sum(
            1 for r in results if self._results_similar(best_result.result, r.result)
        ) / len(results)

        aggregated = {
            "primary_result": best_result.result,
            "consensus_details": {
                "agreement_count": int(consensus_score * len(results)),
                "total_models": len(results),
                "method": "majority",
            },
            "all_results": [r.result for r in results],
        }

        return aggregated, consensus_score

    def _weighted_average_aggregation(
        self, results: List[ModelAnalysisResult]
    ) -> Tuple[Dict[str, Any], float]:
        """加权平均聚合"""
        total_weight = 0
        weighted_components = defaultdict(float)

        for result in results:
            model_config = self.models.get(result.model_name, {})
            weight = model_config.get("weight", 1.0) * result.confidence
            total_weight += weight

            # 对数值型结果进行加权平均
            for key, value in result.result.items():
                if isinstance(value, (int, float)):
                    weighted_components[key] += value * weight

        # 计算加权平均
        if total_weight > 0:
            for key in weighted_components:
                weighted_components[key] /= total_weight

        # 选择置信度最高的结果作为基础
        best_result = max(results, key=lambda x: x.confidence)
        aggregated = best_result.result.copy()
        aggregated.update(dict(weighted_components))

        # 计算共识分数
        consensus_score = min(1.0, total_weight / len(results))

        final_result = {
            "primary_result": aggregated,
            "weighted_components": dict(weighted_components),
            "consensus_details": {
                "total_weight": total_weight,
                "average_confidence": sum(r.confidence for r in results) / len(results),
                "method": "weighted_average",
            },
            "all_results": [r.result for r in results],
        }

        return final_result, consensus_score

    def _confidence_based_aggregation(
        self, results: List[ModelAnalysisResult]
    ) -> Tuple[Dict[str, Any], float]:
        """基于置信度的聚合"""
        # 按置信度排序
        sorted_results = sorted(results, key=lambda x: x.confidence, reverse=True)

        # 使用置信度最高的结果作为主要结果
        primary_result = sorted_results[0]

        # 计算置信度分布
        confidence_distribution = [r.confidence for r in sorted_results]
        consensus_score = primary_result.confidence

        aggregated = {
            "primary_result": primary_result.result,
            "confidence_ranking": [
                {
                    "model": r.model_name,
                    "confidence": r.confidence,
                    "result_summary": (
                        str(r.result)[:200] + "..." if len(str(r.result)) > 200 else str(r.result)
                    ),
                }
                for r in sorted_results
            ],
            "consensus_details": {
                "primary_confidence": primary_result.confidence,
                "confidence_distribution": confidence_distribution,
                "method": "confidence_based",
            },
            "all_results": [r.result for r in results],
        }

        return aggregated, consensus_score

    def _hybrid_aggregation(
        self, results: List[ModelAnalysisResult]
    ) -> Tuple[Dict[str, Any], float]:
        """混合聚合方法"""
        # 结合多种方法
        majority_result, majority_score = self._majority_aggregation(results)
        weighted_result, weighted_score = self._weighted_average_aggregation(results)
        confidence_result, confidence_score = self._confidence_based_aggregation(results)

        # 计算最终共识分数
        final_consensus = (majority_score + weighted_score + confidence_score) / 3

        aggregated = {
            "primary_result": confidence_result["primary_result"],  # 使用置信度最高的结果
            "aggregation_methods": {
                "majority": majority_result,
                "weighted_average": weighted_result,
                "confidence_based": confidence_result,
            },
            "consensus_details": {
                "hybrid_score": final_consensus,
                "component_scores": {
                    "majority": majority_score,
                    "weighted": weighted_score,
                    "confidence": confidence_score,
                },
                "method": "hybrid",
            },
            "all_results": [r.result for r in results],
        }

        return aggregated, final_consensus

    def _build_full_prompt(
        self, prompt: str, context: Optional[Dict[str, Any]], model_name: str
    ) -> str:
        """构建完整的分析提示"""
        full_prompt_parts = [prompt]

        if context:
            full_prompt_parts.append(
                f"\n\n--- 分析上下文 ---\n{json.dumps(context, indent=2, ensure_ascii=False)}"
            )

        # 根据模型特点调整提示
        model_config = self.models.get(model_name, {})
        if "reasoning" in model_config.get("strengths", []):
            full_prompt_parts.append("\n\n请提供详细的推理过程和分析依据。")

        if "security_analysis" in model_config.get("strengths", []):
            full_prompt_parts.append("\n\n请重点关注安全相关的问题和风险。")

        full_prompt_parts.append(
            "\n\n请以JSON格式返回分析结果，包含analysis、confidence、reasoning等字段。"
        )

        return "\n".join(full_prompt_parts)

    def _parse_response(self, response: str, model_name: str) -> Dict[str, Any]:
        """解析模型响应"""
        try:
            # 尝试解析JSON响应
            if response.strip().startswith("{") and response.strip().endswith("}"):
                return json.loads(response)

            # 如果不是JSON，包装为结构化结果
            return {"analysis": response, "model": model_name, "format": "text"}

        except json.JSONDecodeError:
            # JSON解析失败，返回文本结果
            return {
                "analysis": response,
                "model": model_name,
                "format": "text",
                "parse_error": True,
            }

    def _calculate_confidence(self, result: Dict[str, Any], model_name: str) -> float:
        """计算结果置信度"""
        # 基础置信度
        base_confidence = 0.7

        # 如果结果包含explicit confidence
        if "confidence" in result:
            try:
                explicit_confidence = float(result["confidence"])
                if 0 <= explicit_confidence <= 1:
                    base_confidence = explicit_confidence
            except (ValueError, TypeError):
                pass

        # 根据结果质量调整
        if "error" in result or result.get("parse_error"):
            base_confidence *= 0.3

        if result.get("format") == "text" and not result.get("parse_error"):
            base_confidence *= 0.8  # 文本格式置信度稍低

        # 根据模型配置调整
        model_config = self.models.get(model_name, {})
        model_weight = model_config.get("weight", 1.0)
        base_confidence *= model_weight

        return min(1.0, max(0.0, base_confidence))

    def _results_similar(self, result1: Dict[str, Any], result2: Dict[str, Any]) -> bool:
        """检查两个结果是否相似"""
        # 简化的相似性检查
        if "analysis" in result1 and "analysis" in result2:
            text1 = str(result1["analysis"]).lower()
            text2 = str(result2["analysis"]).lower()

            # 简单的词汇重叠检查
            words1 = set(text1.split())
            words2 = set(text2.split())

            if len(words1.union(words2)) == 0:
                return False

            overlap = len(words1.intersection(words2)) / len(words1.union(words2))
            return overlap > 0.5

        return False

    def _calculate_consensus_score(self, results: List[ModelAnalysisResult]) -> float:
        """计算结果的共识分数"""
        if len(results) < 2:
            return 1.0

        total_pairs = 0
        similar_pairs = 0

        for i in range(len(results)):
            for j in range(i + 1, len(results)):
                total_pairs += 1
                if self._results_similar(results[i].result, results[j].result):
                    similar_pairs += 1

        return similar_pairs / total_pairs if total_pairs > 0 else 0.0

    def _detect_task_type(self, prompt: str, context: Optional[Dict[str, Any]]) -> str:
        """检测任务类型"""
        prompt_lower = prompt.lower()

        if any(
            keyword in prompt_lower
            for keyword in ["security", "vulnerability", "exploit", "attack"]
        ):
            return "security_analysis"
        if any(keyword in prompt_lower for keyword in ["code", "function", "method", "class"]):
            return "code_review"
        if any(keyword in prompt_lower for keyword in ["reason", "explain", "why", "how"]):
            return "reasoning"
        if any(keyword in prompt_lower for keyword in ["pattern", "detect", "identify", "find"]):
            return "pattern_recognition"
        return "general_analysis"

    def _generate_comparison_prompt(
        self, original_prompt: str, results: List[ModelAnalysisResult]
    ) -> str:
        """生成对比分析提示"""
        prompt_parts = [f"原始分析请求: {original_prompt}", "\n--- 各模型分析结果对比 ---"]

        for i, result in enumerate(results, 1):
            prompt_parts.append(f"\n模型 {result.model_name} 的分析结果:")
            prompt_parts.append(json.dumps(result.result, indent=2, ensure_ascii=False))

        prompt_parts.append(
            "\n请对以上分析结果进行对比，找出一致性和差异性，并给出更准确的综合分析。"
        )

        return "\n".join(prompt_parts)

    def _generate_validation_prompt(
        self, original_prompt: str, primary_result: Dict[str, Any]
    ) -> str:
        """生成验证分析提示"""
        return f"""
原始分析请求: {original_prompt}

主要分析结果:
{json.dumps(primary_result, indent=2, ensure_ascii=False)}

请验证以上分析结果的准确性，指出可能的问题或改进建议，并提供您的独立分析。
"""

    def _generate_request_id(self, prompt: str, context: Optional[Dict[str, Any]]) -> str:
        """生成请求ID"""
        content = prompt + str(context or "")
        return hashlib.md5(content.encode()).hexdigest()[:16]  # nosec B324

    async def _check_cache(
        self, request_id: str, prompt: str, context: Optional[Dict[str, Any]]
    ) -> Optional[MultiModelAnalysisResult]:
        """检查缓存"""
        try:
            cached_data = await self.cache_manager.get(f"multi_model_{request_id}")
            if cached_data:
                return MultiModelAnalysisResult(**cached_data)
        except Exception as e:
            logger.warning(f"缓存检查失败: {e}")
        return None

    async def _cache_result(self, request_id: str, result: MultiModelAnalysisResult) -> None:
        """缓存结果"""
        try:
            await self.cache_manager.set(
                f"multi_model_{request_id}",
                result.to_dict(),
                ttl=3600,  # 1小时
            )
        except Exception as e:
            logger.warning(f"缓存结果失败: {e}")

    def _update_stats(self, result: MultiModelAnalysisResult) -> None:
        """更新性能统计"""
        self.stats["total_analyses"] += 1
        self.stats["successful_analyses"] += 1

        # 更新平均执行时间
        total = self.stats["total_analyses"]
        current_avg = self.stats["average_execution_time"]
        new_avg = (current_avg * (total - 1) + result.total_execution_time) / total
        self.stats["average_execution_time"] = new_avg

        # 更新模型性能统计
        for individual_result in result.individual_results:
            model_name = individual_result.model_name
            if model_name not in self.stats["model_performance"]:
                self.stats["model_performance"][model_name] = {
                    "total_calls": 0,
                    "successful_calls": 0,
                    "average_confidence": 0.0,
                    "average_execution_time": 0.0,
                }

            model_stats = self.stats["model_performance"][model_name]
            model_stats["total_calls"] += 1

            if individual_result.confidence > 0:
                model_stats["successful_calls"] += 1

                # 更新平均置信度
                success_count = model_stats["successful_calls"]
                current_conf = model_stats["average_confidence"]
                new_conf = (
                    current_conf * (success_count - 1) + individual_result.confidence
                ) / success_count
                model_stats["average_confidence"] = new_conf

                # 更新平均执行时间
                current_time = model_stats["average_execution_time"]
                new_time = (
                    current_time * (success_count - 1) + individual_result.execution_time
                ) / success_count
                model_stats["average_execution_time"] = new_time

    def get_stats(self) -> Dict[str, Any]:
        """获取性能统计"""
        return {
            "overview": dict(self.stats),
            "model_performance": dict(self.stats["model_performance"]),
            "success_rate": (
                self.stats["successful_analyses"] / self.stats["total_analyses"]
                if self.stats["total_analyses"] > 0
                else 0
            ),
        }

    async def shutdown(self) -> None:
        """关闭分析器"""
        logger.info("关闭多模型分析器...")
        self.executor.shutdown(wait=True)
        logger.info("多模型分析器已关闭")

    # ===== P0-T4.1: 安全投票增强方法 =====

    async def analyze_security(
        self,
        prompt: str,
        context: Optional[Dict[str, Any]] = None,
        security_method: SecurityConsensusMethod = SecurityConsensusMethod.SEVERITY_WEIGHTED,
        selected_models: Optional[List[str]] = None,
        min_confidence: float = 0.6,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """
        执行安全分析专用的多模型投票

        Args:
            prompt: 安全分析提示
            context: 分析上下文（APK信息、代码片段等）
            security_method: 安全共识方法
            selected_models: 选定的模型列表
            min_confidence: 最小置信度阈值
            **kwargs: 额外参数

        Returns:
            安全分析结果，包含投票后的漏洞列表
        """
        start_time = time.time()
        selected_models = selected_models or list(self.models.keys())

        logger.info(f"开始安全分析投票: 方法={security_method.value}, 模型={selected_models}")

        # 执行并行分析
        individual_results = await self._parallel_analysis(
            prompt, context, selected_models, **kwargs
        )

        # 提取安全发现
        all_findings = self._extract_security_findings(individual_results)

        # 应用安全共识方法
        if security_method == SecurityConsensusMethod.SEVERITY_WEIGHTED:
            final_findings = self._severity_weighted_voting(all_findings, min_confidence)
        elif security_method == SecurityConsensusMethod.FALSE_POSITIVE_FILTER:
            final_findings = self._false_positive_filter_voting(all_findings, min_confidence)
        elif security_method == SecurityConsensusMethod.CROSS_VALIDATION:
            final_findings = self._cross_validation_voting(all_findings, min_confidence)
        elif security_method == SecurityConsensusMethod.UNANIMOUS_CRITICAL:
            final_findings = self._unanimous_critical_voting(all_findings, len(selected_models))
        elif security_method == SecurityConsensusMethod.CONSERVATIVE:
            final_findings = self._conservative_voting(all_findings)
        else:
            final_findings = self._severity_weighted_voting(all_findings, min_confidence)

        execution_time = time.time() - start_time

        return {
            "findings": [f.to_dict() for f in final_findings],
            "total_findings": len(final_findings),
            "critical_count": len(
                [f for f in final_findings if f.severity == VulnerabilitySeverity.CRITICAL]
            ),
            "high_count": len(
                [f for f in final_findings if f.severity == VulnerabilitySeverity.HIGH]
            ),
            "medium_count": len(
                [f for f in final_findings if f.severity == VulnerabilitySeverity.MEDIUM]
            ),
            "low_count": len(
                [f for f in final_findings if f.severity == VulnerabilitySeverity.LOW]
            ),
            "models_used": len(individual_results),
            "consensus_method": security_method.value,
            "execution_time": execution_time,
            "individual_model_findings": {
                r.model_name: len(self._extract_findings_from_result(r.result))
                for r in individual_results
            },
        }

    def _extract_security_findings(
        self, results: List[ModelAnalysisResult]
    ) -> List[Tuple[SecurityFinding, str]]:
        """从多个模型结果中提取安全发现"""
        all_findings = []

        for result in results:
            findings = self._extract_findings_from_result(result.result)
            for finding in findings:
                all_findings.append((finding, result.model_name))

        return all_findings

    def _extract_findings_from_result(self, result: Dict[str, Any]) -> List[SecurityFinding]:
        """从单个结果中提取安全发现"""
        findings = []

        # 尝试从不同格式的结果中提取
        raw_findings = result.get("findings", result.get("vulnerabilities", []))

        if isinstance(raw_findings, list):
            for item in raw_findings:
                if isinstance(item, dict):
                    try:
                        severity_str = item.get("severity", "medium").lower()
                        severity = (
                            VulnerabilitySeverity[severity_str.upper()]
                            if severity_str.upper() in VulnerabilitySeverity.__members__
                            else VulnerabilitySeverity.MEDIUM
                        )

                        finding = SecurityFinding(
                            vulnerability_type=item.get(
                                "type", item.get("vulnerability_type", "unknown")
                            ),
                            severity=severity,
                            confidence=float(item.get("confidence", 0.7)),
                            description=item.get("description", ""),
                            location=item.get("location"),
                            cwe_id=item.get("cwe_id", item.get("cwe")),
                            cvss_score=item.get("cvss_score", item.get("cvss")),
                            remediation=item.get("remediation", item.get("fix")),
                            false_positive_score=float(item.get("false_positive_score", 0.0)),
                        )
                        findings.append(finding)
                    except Exception as e:
                        logger.warning(f"解析安全发现失败: {e}")

        return findings

    def _severity_weighted_voting(
        self, findings: List[Tuple[SecurityFinding, str]], min_confidence: float
    ) -> List[SecurityFinding]:
        """
        严重性加权投票
        高严重性漏洞需要更低的置信度阈值即可通过
        """
        # 按漏洞类型分组
        grouped = defaultdict(list)
        for finding, model in findings:
            key = (finding.vulnerability_type, finding.location or "")
            grouped[key].append((finding, model))

        final_findings = []
        for key, group in grouped.items():
            # 计算加权置信度
            total_weight = 0
            weighted_confidence = 0

            for finding, model in group:
                weight = finding.get_severity_weight()
                model_weight = self.models.get(model, {}).get("weight", 1.0)
                combined_weight = weight * model_weight

                total_weight += combined_weight
                weighted_confidence += finding.confidence * combined_weight

            if total_weight > 0:
                avg_confidence = weighted_confidence / total_weight

                # 高严重性降低阈值
                best_finding = max(group, key=lambda x: x[0].confidence)[0]
                severity_threshold = min_confidence * (1 - best_finding.get_severity_weight() * 0.3)

                if avg_confidence >= severity_threshold:
                    # 合并为最终发现
                    merged_finding = SecurityFinding(
                        vulnerability_type=best_finding.vulnerability_type,
                        severity=best_finding.severity,
                        confidence=avg_confidence,
                        description=best_finding.description,
                        location=best_finding.location,
                        cwe_id=best_finding.cwe_id,
                        cvss_score=best_finding.cvss_score,
                        remediation=best_finding.remediation,
                        false_positive_score=sum(f.false_positive_score for f, _ in group)
                        / len(group),
                    )
                    final_findings.append(merged_finding)

        return sorted(final_findings, key=lambda f: f.get_severity_weight(), reverse=True)

    def _false_positive_filter_voting(
        self, findings: List[Tuple[SecurityFinding, str]], min_confidence: float
    ) -> List[SecurityFinding]:
        """
        误报过滤投票
        如果多个模型报告同一漏洞，降低误报可能性
        """
        # 按漏洞类型分组
        grouped = defaultdict(list)
        for finding, model in findings:
            key = (finding.vulnerability_type, finding.location or "")
            grouped[key].append((finding, model))

        final_findings = []
        for key, group in grouped.items():
            model_count = len(set(model for _, model in group))
            total_models = len(self.models)

            # 模型一致性评分
            consistency_score = model_count / total_models

            # 计算平均置信度
            avg_confidence = sum(f.confidence for f, _ in group) / len(group)

            # 误报过滤：多模型一致 = 低误报可能性
            adjusted_fp_score = (1 - consistency_score) * 0.5

            if avg_confidence >= min_confidence:
                best_finding = max(group, key=lambda x: x[0].confidence)[0]
                filtered_finding = SecurityFinding(
                    vulnerability_type=best_finding.vulnerability_type,
                    severity=best_finding.severity,
                    confidence=avg_confidence * (1 + consistency_score * 0.2),  # 一致性提升置信度
                    description=best_finding.description,
                    location=best_finding.location,
                    cwe_id=best_finding.cwe_id,
                    cvss_score=best_finding.cvss_score,
                    remediation=best_finding.remediation,
                    false_positive_score=adjusted_fp_score,
                )
                final_findings.append(filtered_finding)

        return sorted(final_findings, key=lambda f: f.false_positive_score)

    def _cross_validation_voting(
        self, findings: List[Tuple[SecurityFinding, str]], min_confidence: float
    ) -> List[SecurityFinding]:
        """
        交叉验证投票
        要求至少2个模型确认同一漏洞
        """
        # 按漏洞类型分组
        grouped = defaultdict(list)
        for finding, model in findings:
            key = (finding.vulnerability_type, finding.location or "")
            grouped[key].append((finding, model))

        final_findings = []
        for key, group in grouped.items():
            unique_models = set(model for _, model in group)

            # 要求至少2个不同模型确认
            if len(unique_models) >= 2:
                avg_confidence = sum(f.confidence for f, _ in group) / len(group)

                if avg_confidence >= min_confidence:
                    best_finding = max(group, key=lambda x: x[0].confidence)[0]
                    validated_finding = SecurityFinding(
                        vulnerability_type=best_finding.vulnerability_type,
                        severity=best_finding.severity,
                        confidence=min(1.0, avg_confidence * 1.1),  # 交叉验证提升置信度
                        description=f"[{len(unique_models)}模型验证] {best_finding.description}",
                        location=best_finding.location,
                        cwe_id=best_finding.cwe_id,
                        cvss_score=best_finding.cvss_score,
                        remediation=best_finding.remediation,
                        false_positive_score=max(0, 0.3 - len(unique_models) * 0.1),
                    )
                    final_findings.append(validated_finding)

        return sorted(final_findings, key=lambda f: f.get_severity_weight(), reverse=True)

    def _unanimous_critical_voting(
        self, findings: List[Tuple[SecurityFinding, str]], total_models: int
    ) -> List[SecurityFinding]:
        """
        高危漏洞全票通过投票
        CRITICAL级别需要所有模型一致确认
        """
        # 按漏洞类型分组
        grouped = defaultdict(list)
        for finding, model in findings:
            key = (finding.vulnerability_type, finding.location or "")
            grouped[key].append((finding, model))

        final_findings = []
        for key, group in grouped.items():
            unique_models = set(model for _, model in group)
            best_finding = max(group, key=lambda x: x[0].confidence)[0]

            if best_finding.severity == VulnerabilitySeverity.CRITICAL:
                # CRITICAL需要全票
                if len(unique_models) == total_models:
                    avg_confidence = sum(f.confidence for f, _ in group) / len(group)
                    final_findings.append(
                        SecurityFinding(
                            vulnerability_type=best_finding.vulnerability_type,
                            severity=VulnerabilitySeverity.CRITICAL,
                            confidence=avg_confidence,
                            description=f"[全票确认] {best_finding.description}",
                            location=best_finding.location,
                            cwe_id=best_finding.cwe_id,
                            cvss_score=best_finding.cvss_score,
                            remediation=best_finding.remediation,
                            false_positive_score=0.05,  # 全票确认误报极低
                        )
                    )
            else:
                # 非CRITICAL只需多数
                if len(unique_models) >= total_models / 2:
                    avg_confidence = sum(f.confidence for f, _ in group) / len(group)
                    final_findings.append(
                        SecurityFinding(
                            vulnerability_type=best_finding.vulnerability_type,
                            severity=best_finding.severity,
                            confidence=avg_confidence,
                            description=best_finding.description,
                            location=best_finding.location,
                            cwe_id=best_finding.cwe_id,
                            cvss_score=best_finding.cvss_score,
                            remediation=best_finding.remediation,
                            false_positive_score=0.2,
                        )
                    )

        return sorted(final_findings, key=lambda f: f.get_severity_weight(), reverse=True)

    def _conservative_voting(
        self, findings: List[Tuple[SecurityFinding, str]]
    ) -> List[SecurityFinding]:
        """
        保守投票策略
        宁可误报不漏报，只要有一个模型报告就纳入
        """
        # 按漏洞类型分组（去重）
        grouped = defaultdict(list)
        for finding, model in findings:
            key = (finding.vulnerability_type, finding.location or "")
            grouped[key].append((finding, model))

        final_findings = []
        for key, group in grouped.items():
            best_finding = max(group, key=lambda x: x[0].confidence)[0]
            model_count = len(set(model for _, model in group))

            # 保守策略：有模型报告就纳入，但标记置信度
            conservative_finding = SecurityFinding(
                vulnerability_type=best_finding.vulnerability_type,
                severity=best_finding.severity,
                confidence=best_finding.confidence * (0.7 + model_count * 0.1),  # 多模型提升置信度
                description=f"[{model_count}模型报告] {best_finding.description}",
                location=best_finding.location,
                cwe_id=best_finding.cwe_id,
                cvss_score=best_finding.cvss_score,
                remediation=best_finding.remediation,
                false_positive_score=0.5 if model_count == 1 else 0.3,  # 单模型报告误报可能性较高
            )
            final_findings.append(conservative_finding)

        return sorted(final_findings, key=lambda f: f.get_severity_weight(), reverse=True)
