#!/usr/bin/env python3

"""
模型性能评估引擎 v0.4.0

提供模型性能评估、成本追踪和智能选择功能。

作者: Claude
日期: 2026-02-17
版本: 0.4.0-beta
"""

import logging
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger("model_evaluator")


class ModelCapability(Enum):
    """模型能力"""

    CODE = "code"
    REASONING = "reasoning"
    ANALYSIS = "analysis"
    GENERAL = "general"
    CHINESE = "chinese"
    SAFETY = "safety"


@dataclass
class ModelMetrics:
    """模型指标"""

    model_id: str
    total_requests: int = 0
    successful_requests: int = 0
    failed_requests: int = 0
    total_latency: float = 0.0
    total_tokens: int = 0
    total_cost: float = 0.0

    @property
    def success_rate(self) -> float:
        """成功率"""
        if self.total_requests == 0:
            return 0.0
        return self.successful_requests / self.total_requests

    @property
    def avg_latency(self) -> float:
        """平均延迟"""
        if self.total_requests == 0:
            return 0.0
        return self.total_latency / self.total_requests

    @property
    def avg_cost(self) -> float:
        """平均成本"""
        if self.total_requests == 0:
            return 0.0
        return self.total_cost / self.total_requests


@dataclass
class EvaluationResult:
    """评估结果"""

    model_id: str
    capability_score: float  # 0-100
    latency_score: float  # 0-100
    cost_score: float  # 0-100
    reliability_score: float  # 0-100
    overall_score: float  # 0-100
    recommendation: str


class ModelEvaluator:
    """
    模型性能评估引擎

    功能：
    - 性能指标收集
    - 成本追踪
    - 多维度评分
    - 智能推荐
    """

    def __init__(self, window_size: int = 1000) -> None:
        """
        初始化评估器

        Args:
            window_size: 滑动窗口大小
        """
        self.window_size = window_size
        self._metrics: Dict[str, ModelMetrics] = {}
        self._latency_history: Dict[str, deque] = {}
        self._request_history: Dict[str, deque] = {}

        # 成本配置 (每1K tokens)
        self._cost_config = {
            "mlx-qwen3-32b-abliterated": 0.0,
            "nas-kimi-k2": 0.0,
            "nas-qwen3-coder": 0.0,
            "nas-deepseek-v3": 0.0,
            "nas-glm-5": 0.0,
            "cloud-gpt-4o": 0.01,
            "cloud-claude-sonnet": 0.015,
            "cloud-gemini-pro": 0.01,
        }

        # 能力配置
        self._capability_config = {
            "mlx-qwen3-32b-abliterated": [ModelCapability.CODE, ModelCapability.GENERAL],
            "nas-kimi-k2": [
                ModelCapability.REASONING,
                ModelCapability.ANALYSIS,
                ModelCapability.GENERAL,
            ],
            "nas-qwen3-coder": [ModelCapability.CODE, ModelCapability.ANALYSIS],
            "nas-deepseek-v3": [
                ModelCapability.REASONING,
                ModelCapability.CODE,
                ModelCapability.ANALYSIS,
            ],
            "nas-glm-5": [ModelCapability.REASONING, ModelCapability.CHINESE],
            "cloud-gpt-4o": [
                ModelCapability.GENERAL,
                ModelCapability.REASONING,
                ModelCapability.CODE,
            ],
            "cloud-claude-sonnet": [
                ModelCapability.GENERAL,
                ModelCapability.REASONING,
                ModelCapability.SAFETY,
            ],
        }

    def register_model(self, model_id: str) -> None:
        """注册模型"""
        if model_id not in self._metrics:
            self._metrics[model_id] = ModelMetrics(model_id=model_id)
            self._latency_history[model_id] = deque(maxlen=self.window_size)
            self._request_history[model_id] = deque(maxlen=self.window_size)

    def record_request(self, model_id: str, success: bool, latency: float, tokens: int = 0) -> None:
        """
        记录请求

        Args:
            model_id: 模型ID
            success: 是否成功
            latency: 延迟（秒）
            tokens: token数量
        """
        self.register_model(model_id)

        metrics = self._metrics[model_id]
        metrics.total_requests += 1

        if success:
            metrics.successful_requests += 1
        else:
            metrics.failed_requests += 1

        metrics.total_latency += latency
        metrics.total_tokens += tokens

        # 计算成本
        cost_per_1k = self._cost_config.get(model_id, 0.0)
        metrics.total_cost += (tokens / 1000) * cost_per_1k

        # 记录历史
        self._latency_history[model_id].append(latency)
        self._request_history[model_id].append({"success": success, "timestamp": time.time()})

    def evaluate_model(
        self, model_id: str, required_capability: Optional[ModelCapability] = None
    ) -> EvaluationResult:
        """
        评估模型

        Args:
            model_id: 模型ID
            required_capability: 所需能力

        Returns:
            EvaluationResult
        """
        if model_id not in self._metrics:
            return EvaluationResult(
                model_id=model_id,
                capability_score=50.0,
                latency_score=50.0,
                cost_score=50.0,
                reliability_score=50.0,
                overall_score=50.0,
                recommendation="No data available",
            )

        metrics = self._metrics[model_id]

        # 能力评分
        capability_score = self._calculate_capability_score(model_id, required_capability)

        # 延迟评分 (越低越好)
        latency_score = self._calculate_latency_score(metrics.avg_latency)

        # 成本评分 (越低越好)
        cost_score = self._calculate_cost_score(metrics.avg_cost)

        # 可靠性评分
        reliability_score = metrics.success_rate * 100

        # 综合评分 (权重: 能力30%, 延迟25%, 成本20%, 可靠性25%)
        overall_score = (
            capability_score * 0.30
            + latency_score * 0.25
            + cost_score * 0.20
            + reliability_score * 0.25
        )

        # 推荐
        if overall_score >= 80:
            recommendation = "Highly recommended"
        elif overall_score >= 60:
            recommendation = "Recommended"
        elif overall_score >= 40:
            recommendation = "Use with caution"
        else:
            recommendation = "Not recommended"

        return EvaluationResult(
            model_id=model_id,
            capability_score=capability_score,
            latency_score=latency_score,
            cost_score=cost_score,
            reliability_score=reliability_score,
            overall_score=overall_score,
            recommendation=recommendation,
        )

    def _calculate_capability_score(
        self, model_id: str, required_capability: Optional[ModelCapability]
    ) -> float:
        """计算能力评分"""
        if required_capability is None:
            return 70.0  # 默认中等

        capabilities = self._capability_config.get(model_id, [])
        if required_capability in capabilities:
            return 100.0

        return 30.0

    def _calculate_latency_score(self, avg_latency: float) -> float:
        """计算延迟评分"""
        if avg_latency <= 0:
            return 50.0

        # 延迟评分公式: 100 * (1 - latency/10), 最低0
        score = 100 * (1 - avg_latency / 10)
        return max(0, min(100, score))

    def _calculate_cost_score(self, avg_cost: float) -> float:
        """计算成本评分"""
        if avg_cost <= 0:
            return 100.0  # 免费

        # 成本评分公式: 100 * (1 - cost/0.1), 最低0
        score = 100 * (1 - avg_cost / 0.1)
        return max(0, min(100, score))

    def recommend_best_model(
        self,
        capability: Optional[ModelCapability] = None,
        prefer_low_cost: bool = False,
        prefer_low_latency: bool = False,
    ) -> str:
        """
        推荐最佳模型

        Args:
            capability: 所需能力
            prefer_low_cost: 优先低成本
            prefer_low_latency: 优先低延迟

        Returns:
            最佳模型ID
        """
        candidates = list(self._metrics.keys())

        if not candidates:
            return "mlx-qwen3-32b-abliterated"  # 默认

        # 评估所有模型
        results = [(model_id, self.evaluate_model(model_id, capability)) for model_id in candidates]

        if prefer_low_cost:
            results.sort(key=lambda x: x[1].cost_score, reverse=True)
        elif prefer_low_latency:
            results.sort(key=lambda x: x[1].latency_score, reverse=True)
        else:
            results.sort(key=lambda x: x[1].overall_score, reverse=True)

        return results[0][0]

    def get_all_metrics(self) -> Dict[str, ModelMetrics]:
        """获取所有指标"""
        return self._metrics.copy()

    def get_latency_distribution(self, model_id: str) -> Dict[str, float]:
        """获取延迟分布"""
        if model_id not in self._latency_history:
            return {}

        latencies = list(self._latency_history[model_id])
        if not latencies:
            return {}

        sorted_latencies = sorted(latencies)
        n = len(sorted_latencies)

        return {
            "min": min(latencies),
            "max": max(latencies),
            "avg": sum(latencies) / n,
            "p50": sorted_latencies[n // 2],
            "p90": sorted_latencies[int(n * 0.9)],
            "p95": sorted_latencies[int(n * 0.95)],
            "p99": sorted_latencies[int(n * 0.99)],
        }

    def get_cost_summary(self) -> Dict[str, float]:
        """获取成本汇总"""
        total_cost = sum(m.total_cost for m in self._metrics.values())
        return {
            "total_cost": total_cost,
            "by_model": {k: v.total_cost for k, v in self._metrics.items()},
        }


# 便捷函数
def create_evaluator(window_size: int = 1000) -> ModelEvaluator:
    """创建评估器"""
    return ModelEvaluator(window_size)


# 导出
__all__ = [
    "ModelEvaluator",
    "ModelMetrics",
    "EvaluationResult",
    "ModelCapability",
    "create_evaluator",
]
