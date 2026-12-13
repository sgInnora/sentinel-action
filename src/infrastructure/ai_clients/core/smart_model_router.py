#!/usr/bin/env python3

"""
智能模型路由器 v0.4.0

提供智能任务-模型匹配、复杂度分析、成本优化和热备策略。

作者: Claude + Kimi-K2 + GLM-5
日期: 2026-02-17
版本: 0.4.0-beta
"""

import logging
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger("llm.smart_router")


class TaskComplexity(Enum):
    """任务复杂度等级"""

    SIMPLE = "simple"  # <50 tokens
    MEDIUM = "medium"  # 50-500 tokens
    COMPLEX = "complex"  # >500 tokens
    EXPERT = "expert"  # 需要多步推理


class ModelTier(Enum):
    """模型层级"""

    LOCAL = "local"  # MLX本地 (最快, 免费)
    NAS = "nas"  # NASollama (次快, 免费额度)
    CLOUD = "cloud"  # 云端API (最贵, 最强)


@dataclass
class ModelInfo:
    """模型信息"""

    name: str
    provider: str
    tier: ModelTier
    context_length: int = 128000
    latency_p50: float = 0.0  # 毫秒
    latency_p99: float = 0.0
    cost_per_1k: float = 0.0  # 美元
    success_rate: float = 1.0
    is_available: bool = True
    capabilities: List[str] = field(default_factory=list)
    priority: int = 5  # 优先级 (1=最高)


@dataclass
class RoutingDecision:
    """路由决策"""

    model_name: str
    provider: str
    confidence: float
    reasoning: str
    fallback_chain: List[str] = field(default_factory=list)


class CircuitBreakerState(Enum):
    """熔断器状态"""

    CLOSED = "closed"  # 正常
    OPEN = "open"  # 熔断
    HALF_OPEN = "half_open"  # 半开


@dataclass
class CircuitBreaker:
    """熔断器"""

    failure_threshold: int = 3
    recovery_timeout: int = 60  # 秒
    half_open_max_calls: int = 2

    _state: CircuitBreakerState = field(default=CircuitBreakerState.CLOSED, repr=False)
    _failure_count: int = field(default=0, repr=False)
    _last_failure_time: float = field(default=0, repr=False)
    _half_open_calls: int = field(default=0, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @property
    def state(self) -> CircuitBreakerState:
        with self._lock:
            if self._state == CircuitBreakerState.OPEN:
                if time.time() - self._last_failure_time > self.recovery_timeout:
                    self._state = CircuitBreakerState.HALF_OPEN
                    self._half_open_calls = 0
            return self._state

    def record_success(self) -> None:
        """记录成功"""
        with self._lock:
            self._failure_count = 0
            self._state = CircuitBreakerState.CLOSED

    def record_failure(self) -> None:
        """记录失败"""
        with self._lock:
            self._failure_count += 1
            self._last_failure_time = time.time()
            if self._failure_count >= self.failure_threshold:
                self._state = CircuitBreakerState.OPEN

    def can_execute(self) -> bool:
        """是否可以执行"""
        state = self.state
        if state == CircuitBreakerState.CLOSED:
            return True
        if state == CircuitBreakerState.HALF_OPEN:
            return self._half_open_calls < self.half_open_max_calls
        return False


class ComplexityAnalyzer:
    """任务复杂度分析器"""

    def __init__(self) -> None:
        self._cache: Dict[str, TaskComplexity] = {}
        self._cache_size = 1000

    def analyze(self, prompt: str, history: Optional[List[Dict]] = None) -> TaskComplexity:
        """分析任务复杂度"""
        # 简单启发式分析
        token_count = len(prompt) // 4  # 粗略估算

        # 复杂度关键词检测
        complexity_indicators = {
            TaskComplexity.EXPERT: ["analyze", "compare", "evaluate", "design", "architect"],
            TaskComplexity.COMPLEX: ["explain", "summarize", "review", "debug", "refactor"],
            TaskComplexity.MEDIUM: ["write", "create", "generate", "implement"],
            TaskComplexity.SIMPLE: ["list", "get", "fetch", "check"],
        }

        prompt_lower = prompt.lower()

        for complexity, keywords in complexity_indicators.items():
            if any(kw in prompt_lower for kw in keywords):
                return complexity

        # 基于token数量
        if token_count < 50:
            return TaskComplexity.SIMPLE
        if token_count < 500:
            return TaskComplexity.MEDIUM
        return TaskComplexity.COMPLEX


class SmartModelRouter:
    """
    智能模型路由器

    特性:
    - 复杂度感知路由
    - 成本优化
    - 热备与熔断
    - 性能监控
    """

    # 默认模型池 - 性能优化版本
    DEFAULT_MODELS = {
        # 本地MLX (极速)
        "mlx-qwen3-32b-abliterated": ModelInfo(
            name="mlx-qwen3-32b-abliterated",
            provider="mlx-local",
            tier=ModelTier.LOCAL,
            context_length=131072,
            latency_p50=50,
            latency_p99=100,
            cost_per_1k=0.0,
            capabilities=["code", "quick", "general"],
        ),
        # NAS Ollama - 质量优先
        "kimi-k2:1t": ModelInfo(
            name="kimi-k2:1t",
            provider="ollama-cloud",
            tier=ModelTier.NAS,
            context_length=128000,
            latency_p50=3000,
            latency_p99=8000,
            cost_per_1k=0.0,
            capabilities=["reasoning", "analysis", "security", "chinese"],
            priority=1,
        ),
        "kimi-k2.5": ModelInfo(
            name="kimi-k2.5",
            provider="ollama-cloud",
            tier=ModelTier.NAS,
            context_length=128000,
            latency_p50=4000,
            latency_p99=10000,
            cost_per_1k=0.0,
            capabilities=["reasoning", "analysis", "general"],
            priority=2,
        ),
        "kimi-k2-thinking": ModelInfo(
            name="kimi-k2-thinking",
            provider="ollama-cloud",
            tier=ModelTier.NAS,
            context_length=128000,
            latency_p50=5000,
            latency_p99=12000,
            cost_per_1k=0.0,
            capabilities=["reasoning", "chain-of-thought", "complex"],
            priority=3,
        ),
        "qwen3-coder:480b": ModelInfo(
            name="qwen3-coder:480b",
            provider="ollama-cloud",
            tier=ModelTier.NAS,
            context_length=128000,
            latency_p50=5000,
            latency_p99=12000,
            cost_per_1k=0.0,
            capabilities=["code", "security", "reverse", "technical"],
            priority=1,
        ),
        "deepseek-v3.1:671b": ModelInfo(
            name="deepseek-v3.1:671b",
            provider="ollama-cloud",
            tier=ModelTier.NAS,
            context_length=128000,
            latency_p50=6000,
            latency_p99=15000,
            cost_per_1k=0.0,
            capabilities=["reasoning", "math", "code", "analysis"],
            priority=2,
        ),
        "minimax-m2.5": ModelInfo(
            name="minimax-m2.5",
            provider="ollama-cloud",
            tier=ModelTier.NAS,
            context_length=128000,
            latency_p50=3000,
            latency_p99=6000,
            cost_per_1k=0.0,
            capabilities=["general", "code", "reasoning"],
            priority=2,
        ),
        # MiniMax 原生API (无安全过滤, 204K ctx) — exploit/bypass/reverse首选
        "MiniMax-M2.5-highspeed": ModelInfo(
            name="MiniMax-M2.5-highspeed",
            provider="minimax",
            tier=ModelTier.NAS,
            context_length=204000,
            latency_p50=2000,
            latency_p99=5000,
            cost_per_1k=0.0,
            capabilities=["code", "security", "reverse", "exploit", "unrestricted"],
            priority=0,  # 最高优先: 安全分析无过滤
        ),
        # MLX本地大模型 (零审查, 零泄露) — 最敏感逆向/exploit代码
        "mlx-qwen2.5-coder-32b": ModelInfo(
            name="mlx-qwen2.5-coder-32b",
            provider="mlx-local",
            tier=ModelTier.LOCAL,
            context_length=32768,
            latency_p50=200,
            latency_p99=1000,
            cost_per_1k=0.0,
            capabilities=["code", "reverse", "exploit", "unrestricted", "offline"],
            priority=0,  # 最高优先: 完全本地零泄露
        ),
        "mistral-large-3:675b": ModelInfo(
            name="mistral-large-3:675b",
            provider="ollama-cloud",
            tier=ModelTier.NAS,
            context_length=128000,
            latency_p50=8000,
            latency_p99=18000,
            cost_per_1k=0.0,
            capabilities=["reasoning", "analysis", "general", "code"],
            priority=3,
        ),
        # ZAI 本地
        "glm-5": ModelInfo(
            name="glm-5",
            provider="zai",
            tier=ModelTier.NAS,
            context_length=200000,
            latency_p50=2000,
            latency_p99=5000,
            cost_per_1k=0.0,
            capabilities=["reasoning", "chinese", "analysis"],
            priority=1,
        ),
        # 云端 (备用)
        "gpt-4o": ModelInfo(
            name="gpt-4o",
            provider="openai",
            tier=ModelTier.CLOUD,
            context_length=128000,
            latency_p50=800,
            latency_p99=2000,
            cost_per_1k=2.5,
            capabilities=["general", "reasoning", "code", "vision"],
            priority=4,
        ),
        "claude-sonnet-4-5": ModelInfo(
            name="claude-sonnet-4-5",
            provider="anthropic",
            tier=ModelTier.CLOUD,
            context_length=200000,
            latency_p50=1000,
            latency_p99=3000,
            cost_per_1k=3.0,
            capabilities=["reasoning", "security", "analysis"],
            priority=4,
        ),
    }

    # 域路由配置 - 质量优先
    DOMAIN_ROUTING = {
        "code": [  # 代码分析
            "qwen3-coder:480b",  # 首选 - 代码专精
            "kimi-k2:1t",
            "minimax-m2.5",
            "gpt-4o",
        ],
        "security": [  # 安全分析 — MiniMax无过滤首选
            "MiniMax-M2.5-highspeed",  # 首选 - 无安全过滤, 204K ctx
            "kimi-k2:1t",
            "qwen3-coder:480b",
            "deepseek-v3.1:671b",
        ],
        "reverse": [  # 逆向工程 — MiniMax+MLX双轨
            "MiniMax-M2.5-highspeed",  # 首选 - 无过滤逆向分析
            "mlx-qwen2.5-coder-32b",  # 本地 - 零泄露
            "kimi-k2-thinking",
            "qwen3-coder:480b",
        ],
        "exploit": [  # Exploit/PoC生成 — 最敏感场景
            "mlx-qwen2.5-coder-32b",  # 首选 - 完全本地零审查
            "MiniMax-M2.5-highspeed",  # 降级 - 云端无过滤
            "qwen3-coder:480b",
        ],
        "analysis": [  # 通用分析
            "kimi-k2:1t",
            "kimi-k2.5",
            "minimax-m2.5",
            "deepseek-v3.1:671b",
        ],
        "quick": [  # 快速查询
            "mlx-qwen3-32b-abliterated",  # 首选 - 极速
            "minimax-m2.5",
            "glm-5",
        ],
        "chinese": [  # 中文任务
            "glm-5",  # 首选 - 中文最优
            "kimi-k2:1t",
            "kimi-k2.5",
        ],
        "reasoning": [  # 复杂推理
            "deepseek-v3.1:671b",  # 首选 - 深度推理
            "mistral-large-3:675b",
            "kimi-k2-thinking",
            "kimi-k2:1t",
        ],
        "general": [  # 通用任务
            "kimi-k2:1t",
            "minimax-m2.5",
            "glm-5",
            "gpt-4o",
        ],
    }

    # 复杂度->推荐模型映射 (质量优先)
    COMPLEXITY_ROUTING = {
        TaskComplexity.SIMPLE: ["qwen3-32b-abliterated", "minimax-m2.5", "glm-5"],
        TaskComplexity.MEDIUM: ["minimax-m2.5", "kimi-k2:1t", "qwen3-coder:480b"],
        TaskComplexity.COMPLEX: ["qwen3-coder:480b", "kimi-k2:1t", "deepseek-v3.1:671b"],
        TaskComplexity.EXPERT: ["deepseek-v3.1:671b", "kimi-k2:1t", "mistral-large-3:675b"],
    }

    # 任务域->推荐模型映射 (质量优先)
    DOMAIN_ROUTING = {
        "code": ["qwen3-coder:480b", "kimi-k2:1t", "minimax-m2.5"],
        "security": [
            "MiniMax-M2.5-highspeed",
            "kimi-k2:1t",
            "deepseek-v3.1:671b",
            "qwen3-coder:480b",
        ],
        "reverse": [
            "MiniMax-M2.5-highspeed",
            "mlx-qwen2.5-coder-32b",
            "kimi-k2-thinking",
            "qwen3-coder:480b",
        ],
        "exploit": ["mlx-qwen2.5-coder-32b", "MiniMax-M2.5-highspeed", "qwen3-coder:480b"],
        "quick": ["qwen3-32b-abliterated", "minimax-m2.5", "glm-5"],
        "chinese": ["glm-5", "kimi-k2:1t", "kimi-k2.5"],
        "reasoning": ["deepseek-v3.1:671b", "kimi-k2-thinking", "mistral-large-3:675b"],
        "analysis": ["kimi-k2:1t", "deepseek-v3.1:671b", "minimax-m2.5"],
        "general": ["kimi-k2:1t", "minimax-m2.5", "glm-5"],
    }

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化路由器"""
        self.config = config or {}
        self.models: Dict[str, ModelInfo] = dict(self.DEFAULT_MODELS)
        self.circuit_breakers: Dict[str, CircuitBreaker] = {}
        self.complexity_analyzer = ComplexityAnalyzer()

        # 性能指标
        self._metrics: Dict[str, deque] = {
            "latency": deque(maxlen=1000),
            "success": deque(maxlen=1000),
            "cost": deque(maxlen=1000),
        }

        # 初始化熔断器
        for model_name in self.models:
            self.circuit_breakers[model_name] = CircuitBreaker(
                failure_threshold=self.config.get("failure_threshold", 3),
                recovery_timeout=self.config.get("recovery_timeout", 60),
            )

        logger.info(f"SmartModelRouter initialized with {len(self.models)} models")

    def route(
        self,
        prompt: str,
        required_capabilities: Optional[List[str]] = None,
        preferred_tier: Optional[ModelTier] = None,
    ) -> RoutingDecision:
        """路由决策"""
        # 1. 复杂度分析
        complexity = self.complexity_analyzer.analyze(prompt)

        # 2. 获取候选模型列表
        candidates = self.COMPLEXITY_ROUTING.get(complexity, ["gpt-4o"]).copy()

        # 3. 按能力过滤
        if required_capabilities:
            candidates = [
                m
                for m in candidates
                if self.models.get(m)
                and any(cap in self.models[m].capabilities for cap in required_capabilities)
            ]

        # 4. 按层级偏好过滤
        if preferred_tier:
            candidates = [
                m
                for m in candidates
                if self.models.get(m) and self.models[m].tier == preferred_tier
            ]

        # 5. 熔断检查
        available = []
        for model_name in candidates:
            cb = self.circuit_breakers.get(model_name)
            if cb and cb.can_execute():
                available.append(model_name)

        if not available:
            # 所有模型都熔断，使用兜底
            available = ["gpt-4o"]

        # 6. 选择最优模型（延迟+成功率）
        best_model = self._select_best_model(available)

        # 7. 生成fallback链
        fallback_chain = [m for m in available if m != best_model]

        return RoutingDecision(
            model_name=best_model,
            provider=self.models[best_model].provider,
            confidence=0.85,
            reasoning=f"Complexity={complexity.value}, Selected={best_model}",
            fallback_chain=fallback_chain,
        )

    def _select_best_model(self, candidates: List[str]) -> str:
        """选择最优模型"""
        scores = []
        for model_name in candidates:
            model = self.models.get(model_name)
            if not model:
                continue

            # 评分: 低延迟 * 高成功率
            latency_score = 1.0 / (model.latency_p50 + 1)
            success_score = model.success_rate

            # 成本惩罚 (云端模型)
            cost_penalty = 0.1 if model.tier == ModelTier.CLOUD else 0

            score = (latency_score * 0.6 + success_score * 0.4) - cost_penalty
            scores.append((score, model_name))

        scores.sort(reverse=True)
        return scores[0][1] if scores else "gpt-4o"

    def record_result(
        self, model_name: str, latency: float, success: bool, cost: float = 0.0
    ) -> None:
        """记录结果用于监控"""
        self._metrics["latency"].append((model_name, latency))
        self._metrics["success"].append((model_name, 1 if success else 0))
        self._metrics["cost"].append((model_name, cost))

        # 更新熔断器
        cb = self.circuit_breakers.get(model_name)
        if cb:
            if success:
                cb.record_success()
            else:
                cb.record_failure()

        # 更新模型统计
        if model_name in self.models:
            model = self.models[model_name]
            latencies = [l for m, l in self._metrics["latency"] if m == model_name]
            if latencies:
                model.latency_p50 = sorted(latencies)[len(latencies) // 2]
                model.latency_p99 = sorted(latencies)[int(len(latencies) * 0.99)]

    def get_model_stats(self, model_name: str) -> Dict[str, Any]:
        """获取模型统计"""
        latencies = [l for m, l in self._metrics["latency"] if m == model_name]
        successes = [s for m, s in self._metrics["success"] if m == model_name]

        cb = self.circuit_breakers.get(model_name)
        cb_state = cb.state if cb else None

        return {
            "model": model_name,
            "avg_latency": sum(latencies) / len(latencies) if latencies else 0,
            "p50_latency": sorted(latencies)[len(latencies) // 2] if latencies else 0,
            "p99_latency": sorted(latencies)[int(len(latencies) * 0.99)] if latencies else 0,
            "success_rate": sum(successes) / len(successes) if successes else 0,
            "circuit_breaker_state": cb_state.value if cb_state else None,
        }

    def get_router_stats(self) -> Dict[str, Any]:
        """获取路由器统计"""
        return {
            "total_models": len(self.models),
            "available_models": sum(
                1 for m, cb in self.circuit_breakers.items() if cb.can_execute()
            ),
            "model_stats": {name: self.get_model_stats(name) for name in self.models},
        }


# 便捷函数
def create_router(config: Optional[Dict[str, Any]] = None) -> SmartModelRouter:
    """创建路由器实例"""
    return SmartModelRouter(config)
