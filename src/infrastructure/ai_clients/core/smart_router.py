#!/usr/bin/env python3

"""
智能LLM模型路由器 v0.4.0

提供多模型路由、热备切换和性能优化功能。

作者: Claude + Multi-LLM
日期: 2026-02-17
版本: 0.4.0-beta
"""

import asyncio
import hashlib
import json
import logging
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger("llm_router")


class ModelTier(Enum):
    """模型层级"""

    LOCAL = "local"  # MLX本地
    NAS = "nas"  # NAS Ollama
    CLOUD = "cloud"  # 云端API


@dataclass
class ModelInfo:
    """模型信息"""

    model_id: str
    provider: str
    tier: ModelTier
    capabilities: List[str] = field(default_factory=list)
    max_tokens: int = 4096
    cost_per_1k: float = 0.0
    is_free: bool = False
    priority: int = 5


@dataclass
class RoutingDecision:
    """路由决策"""

    model: ModelInfo
    confidence: float
    reasoning: str
    fallback_models: List[ModelInfo] = field(default_factory=list)


class CircuitState(Enum):
    """熔断器状态"""

    CLOSED = "closed"  # 正常
    OPEN = "open"  # 熔断
    HALF_OPEN = "half_open"  # 半开


@dataclass
class CircuitBreaker:
    """熔断器"""

    model_id: str
    failure_count: int = 0
    success_count: int = 0
    state: CircuitState = CircuitState.CLOSED
    last_failure_time: float = 0
    last_success_time: float = 0

    # 配置
    failure_threshold: int = 3
    success_threshold: int = 2
    timeout: float = 60.0  # 60秒后尝试恢复

    def record_success(self) -> None:
        """记录成功"""
        self.success_count += 1
        self.last_success_time = time.time()
        if self.state == CircuitState.HALF_OPEN:
            if self.success_count >= self.success_threshold:
                self.state = CircuitState.CLOSED
                logger.info(f"Circuit breaker CLOSED for {self.model_id}")

    def record_failure(self) -> None:
        """记录失败"""
        self.failure_count += 1
        self.last_failure_time = time.time()
        if self.state == CircuitState.CLOSED:
            if self.failure_count >= self.failure_threshold:
                self.state = CircuitState.OPEN
                logger.warning(f"Circuit breaker OPEN for {self.model_id}")
        elif self.state == CircuitState.HALF_OPEN:
            self.state = CircuitState.OPEN

    def can_execute(self) -> bool:
        """是否可以执行"""
        if self.state == CircuitState.CLOSED:
            return True
        if self.state == CircuitState.OPEN:
            # 检查是否超时
            if time.time() - self.last_failure_time > self.timeout:
                self.state = CircuitState.HALF_OPEN
                self.success_count = 0
                logger.info(f"Circuit breaker HALF_OPEN for {self.model_id}")
                return True
            return False
        # HALF_OPEN
        return True


class ModelPerformanceTracker:
    """模型性能追踪器"""

    def __init__(self, window_size: int = 100) -> None:
        self.window_size = window_size
        self._metrics: Dict[str, deque] = {}

    def record_request(self, model_id: str, latency: float, success: bool, tokens: int) -> None:
        """记录请求"""
        if model_id not in self._metrics:
            self._metrics[model_id] = deque(maxlen=self.window_size)

        self._metrics[model_id].append(
            {"latency": latency, "success": success, "tokens": tokens, "timestamp": time.time()}
        )

    def get_stats(self, model_id: str) -> Dict[str, Any]:
        """获取统计"""
        if model_id not in self._metrics:
            return {}

        metrics = list(self._metrics[model_id])
        if not metrics:
            return {}

        latencies = [m["latency"] for m in metrics]
        successes = [m["success"] for m in metrics]

        return {
            "request_count": len(metrics),
            "avg_latency": sum(latencies) / len(latencies),
            "min_latency": min(latencies),
            "max_latency": max(latencies),
            "p50_latency": sorted(latencies)[len(latencies) // 2],
            "p95_latency": sorted(latencies)[int(len(latencies) * 0.95)],
            "success_rate": sum(successes) / len(successes),
            "total_tokens": sum(m["tokens"] for m in metrics),
        }

    def get_all_stats(self) -> Dict[str, Dict[str, Any]]:
        """获取所有模型统计"""
        return {model_id: self.get_stats(model_id) for model_id in self._metrics}


class ComplexityAnalyzer:
    """复杂度分析器"""

    def __init__(self) -> None:
        self._simple_keywords = ["list", "get", "fetch", "show", "what"]
        self._complex_keywords = ["analyze", "compare", "design", "implement", "explain"]

    def analyze(self, prompt: str) -> Tuple[str, int]:
        """
        分析复杂度

        Returns:
            (complexity_level, estimated_tokens)
        """
        prompt_lower = prompt.lower()
        word_count = len(prompt.split())

        # 简单估计token数
        estimated_tokens = int(word_count * 1.3)

        # 基于关键词判断
        simple_count = sum(1 for kw in self._simple_keywords if kw in prompt_lower)
        complex_count = sum(1 for kw in self._complex_keywords if kw in prompt_lower)

        # 基于长度判断
        if word_count < 20 or simple_count > complex_count:
            complexity = "simple"
        elif word_count > 200 or complex_count > simple_count:
            complexity = "complex"
        else:
            complexity = "medium"

        return complexity, estimated_tokens


class SmartLLMRouter:
    """
    智能LLM路由器

    核心功能：
    - 复杂度感知路由
    - Circuit Breaker热备
    - 性能追踪
    - 成本优化
    """

    # 默认模型池
    DEFAULT_MODELS = {
        # 本地MLX (最优先 - 免费快)
        "mlx-qwen3-32b-abliterated": ModelInfo(
            model_id="mlx-qwen3-32b-abliterated",
            provider="mlx-local",
            tier=ModelTier.LOCAL,
            capabilities=["code", "analysis", "general"],
            max_tokens=8192,
            cost_per_1k=0.0,
            is_free=True,
            priority=1,
        ),
        # NAS Ollama Cloud (免费/低成本)
        "nas-kimi-k2": ModelInfo(
            model_id="nas-kimi-k2",
            provider="ollama-cloud",
            tier=ModelTier.NAS,
            capabilities=["reasoning", "analysis", "general"],
            max_tokens=32768,
            cost_per_1k=0.0,
            is_free=True,
            priority=2,
        ),
        "nas-qwen3-coder": ModelInfo(
            model_id="nas-qwen3-coder",
            provider="ollama-cloud",
            tier=ModelTier.NAS,
            capabilities=["code", "technical"],
            max_tokens=8192,
            cost_per_1k=0.0,
            is_free=True,
            priority=2,
        ),
        "nas-deepseek-v3": ModelInfo(
            model_id="nas-deepseek-v3",
            provider="ollama-cloud",
            tier=ModelTier.NAS,
            capabilities=["reasoning", "code", "analysis"],
            max_tokens=4096,
            cost_per_1k=0.0,
            is_free=True,
            priority=2,
        ),
        "nas-glm-5": ModelInfo(
            model_id="nas-glm-5",
            provider="zai",
            tier=ModelTier.NAS,
            capabilities=["reasoning", "chinese", "general"],
            max_tokens=4096,
            cost_per_1k=0.0,
            is_free=True,
            priority=3,
        ),
        # 云端 (付费但稳定)
        "cloud-gpt-4o": ModelInfo(
            model_id="cloud-gpt-4o",
            provider="openai",
            tier=ModelTier.CLOUD,
            capabilities=["general", "reasoning", "code"],
            max_tokens=4096,
            cost_per_1k=0.01,  # 约$10/1M tokens
            is_free=False,
            priority=4,
        ),
        "cloud-claude-sonnet": ModelInfo(
            model_id="cloud-claude-sonnet",
            provider="anthropic",
            tier=ModelTier.CLOUD,
            capabilities=["general", "reasoning", "safety"],
            max_tokens=4096,
            cost_per_1k=0.015,
            is_free=False,
            priority=4,
        ),
    }

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化路由器

        Args:
            config: 配置字典
        """
        self.config = config or {}
        self.models = self.DEFAULT_MODELS.copy()

        # 初始化组件
        self.complexity_analyzer = ComplexityAnalyzer()
        self.performance_tracker = ModelPerformanceTracker()
        self.circuit_breakers: Dict[str, CircuitBreaker] = {}

        # 初始化熔断器
        for model_id in self.models:
            self.circuit_breakers[model_id] = CircuitBreaker(model_id)

        # 配置
        self.enable_cost_optimization = self.config.get("enable_cost_optimization", True)
        self.enable_performance_tracking = self.config.get("enable_performance_tracking", True)

        logger.info(f"SmartLLMRouter initialized with {len(self.models)} models")

    def register_model(self, model: ModelInfo) -> None:
        """注册模型"""
        self.models[model.model_id] = model
        if model.model_id not in self.circuit_breakers:
            self.circuit_breakers[model.model_id] = CircuitBreaker(model.model_id)
        logger.info(f"Registered model: {model.model_id}")

    def route(
        self, prompt: str, required_capabilities: Optional[List[str]] = None
    ) -> RoutingDecision:
        """
        路由决策

        Args:
            prompt: 用户提示
            required_capabilities: 所需能力列表

        Returns:
            RoutingDecision
        """
        # 1. 复杂度分析
        complexity, tokens = self.complexity_analyzer.analyze(prompt)

        # 2. 筛选可用模型
        available_models = self._filter_available_models(required_capabilities)

        if not available_models:
            # 降级到云端
            available_models = [v for k, v in self.models.items() if v.tier == ModelTier.CLOUD]

        # 3. 选择最佳模型
        selected = self._select_best_model(available_models, complexity, tokens)

        # 4. 生成fallback列表
        fallbacks = self._generate_fallbacks(selected, available_models)

        return RoutingDecision(
            model=selected,
            confidence=0.85,
            reasoning=f"Complexity: {complexity}, Tokens: {tokens}, Tier: {selected.tier.value}",
            fallback_models=fallbacks,
        )

    def _filter_available_models(self, capabilities: Optional[List[str]]) -> List[ModelInfo]:
        """筛选可用模型"""
        available = []

        for model_id, model in self.models.items():
            breaker = self.circuit_breakers.get(model_id)
            if breaker and not breaker.can_execute():
                continue

            if capabilities:
                if any(cap in model.capabilities for cap in capabilities):
                    available.append(model)
            else:
                available.append(model)

        return available

    def _select_best_model(
        self, models: List[ModelInfo], complexity: str, tokens: int
    ) -> ModelInfo:
        """选择最佳模型"""
        if not models:
            # 降级
            return list(self.models.values())[0]

        # 优先级排序
        # 简单任务 -> 本地MLX
        # 复杂任务 -> 云端
        if complexity == "simple" and self.enable_cost_optimization:
            # 优先免费模型
            free_models = [m for m in models if m.is_free]
            if free_models:
                free_models.sort(key=lambda x: x.priority)
                return free_models[0]

        # 复杂任务优先选择高能力模型
        if complexity == "complex":
            # 优先NAS/Cloud
            priority_models = [m for m in models if m.tier in [ModelTier.NAS, ModelTier.CLOUD]]
            if priority_models:
                priority_models.sort(key=lambda x: x.priority)
                return priority_models[0]

        # 默认按优先级
        sorted_models = sorted(models, key=lambda x: x.priority)
        return sorted_models[0]

    def _generate_fallbacks(
        self, selected: ModelInfo, available: List[ModelInfo]
    ) -> List[ModelInfo]:
        """生成fallback列表"""
        # 移除已选模型
        fallbacks = [m for m in available if m.model_id != selected.model_id]

        # 按优先级排序
        fallbacks.sort(key=lambda x: x.priority)

        # 返回前3个
        return fallbacks[:3]

    async def execute_with_fallback(
        self,
        prompt: str,
        execute_func: Callable[[str, ModelInfo], Any],
        required_capabilities: Optional[List[str]] = None,
    ) -> Tuple[Any, ModelInfo]:
        """
        执行带fallback的请求

        Args:
            prompt: 用户提示
            execute_func: 执行函数，签名为 (prompt, model) -> result
            required_capabilities: 所需能力

        Returns:
            (result, used_model)
        """
        decision = self.route(prompt, required_capabilities)
        model = decision.model
        fallbacks = decision.fallback_models

        # 尝试主模型
        for attempt_model in [model] + fallbacks:
            breaker = self.circuit_breakers.get(attempt_model.model_id)
            if breaker and not breaker.can_execute():
                continue

            try:
                start_time = time.time()
                result = await execute_func(prompt, attempt_model)
                latency = time.time() - start_time

                # 记录性能
                if self.enable_performance_tracking:
                    self.performance_tracker.record_request(
                        attempt_model.model_id,
                        latency,
                        True,
                        0,  # tokens需要从result获取
                    )

                # 记录成功
                if breaker:
                    breaker.record_success()

                return result, attempt_model

            except Exception as e:
                logger.warning(f"Model {attempt_model.model_id} failed: {e}")

                # 记录失败
                if breaker:
                    breaker.record_failure()

                continue

        # 全部失败
        raise RuntimeError("All models failed")

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        return {
            "models": {
                k: {"tier": v.tier.value, "is_free": v.is_free, "capabilities": v.capabilities}
                for k, v in self.models.items()
            },
            "performance": self.performance_tracker.get_all_stats(),
            "circuit_breakers": {
                k: {"state": v.state.value, "failures": v.failure_count}
                for k, v in self.circuit_breakers.items()
            },
        }


# 便捷函数
def create_router(config: Optional[Dict[str, Any]] = None) -> SmartLLMRouter:
    """创建路由器实例"""
    return SmartLLMRouter(config)


# 导出
__all__ = [
    "SmartLLMRouter",
    "ModelInfo",
    "ModelTier",
    "RoutingDecision",
    "CircuitBreaker",
    "CircuitState",
    "ModelPerformanceTracker",
    "ComplexityAnalyzer",
    "create_router",
]
