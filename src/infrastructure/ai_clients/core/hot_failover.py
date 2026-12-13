#!/usr/bin/env python3

"""
多模型热备策略模块 v0.4.0

提供多层级fallback、健康检查和自动切换功能。

作者: Claude
日期: 2026-02-17
版本: 0.4.0-beta
"""

import asyncio
import logging
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger("llm_hotfailover")


class HealthStatus(Enum):
    """健康状态"""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"
    UNKNOWN = "unknown"


@dataclass
class ModelHealth:
    """模型健康状态 (CIC R5: 质量维度扩展)"""

    model_id: str
    status: HealthStatus = HealthStatus.UNKNOWN
    last_check: float = field(default_factory=time.time)
    consecutive_failures: int = 0
    consecutive_successes: int = 0
    avg_latency: float = 0.0
    error_rate: float = 0.0
    # CIC R5: 质量监控字段
    quality_score: float = 1.0  # 0.0-1.0, 综合质量评分
    quality_samples: int = 0  # 质量采样次数
    quality_penalty: float = 0.0  # 质量惩罚系数(0=无惩罚)
    duplicate_output_count: int = 0  # 重复输出计数(模板化检测)


class HealthChecker:
    """健康检查器"""

    def __init__(self, check_interval: float = 30.0) -> None:
        """
        初始化健康检查器

        Args:
            check_interval: 检查间隔（秒）
        """
        self.check_interval = check_interval
        self._health: Dict[str, ModelHealth] = {}
        self._running = False

    def register_model(self, model_id: str) -> None:
        """注册模型"""
        if model_id not in self._health:
            self._health[model_id] = ModelHealth(model_id=model_id)

    def update_health(self, model_id: str, success: bool, latency: float) -> None:
        """更新健康状态"""
        if model_id not in self._health:
            self.register_model(model_id)

        health = self._health[model_id]

        if success:
            health.consecutive_successes += 1
            health.consecutive_failures = 0
            if health.status == HealthStatus.UNHEALTHY:
                if health.consecutive_successes >= 3:
                    health.status = HealthStatus.HEALTHY
        else:
            health.consecutive_failures += 1
            health.consecutive_successes = 0
            if health.consecutive_failures >= 3:
                health.status = HealthStatus.UNHEALTHY

        # 更新平均延迟
        if health.avg_latency == 0:
            health.avg_latency = latency
        else:
            health.avg_latency = (health.avg_latency * 0.9) + (latency * 0.1)

        health.last_check = time.time()

    def update_quality(self, model_id: str, quality_score: float) -> None:
        """更新模型质量评分 (CIC R5: MiniMax质量退化检测)"""
        if model_id not in self._health:
            self.register_model(model_id)
        health = self._health[model_id]
        # EMA平滑: 新样本权重20%
        if health.quality_samples == 0:
            health.quality_score = quality_score
        else:
            health.quality_score = health.quality_score * 0.8 + quality_score * 0.2
        health.quality_samples += 1
        # 质量低于0.5 → DEGRADED, 低于0.3 → UNHEALTHY
        if health.quality_score < 0.3:
            health.status = HealthStatus.UNHEALTHY
            health.quality_penalty = 0.8  # 权重降80%
            logger.warning(f"Model {model_id} quality UNHEALTHY: {health.quality_score:.2f}")
        elif health.quality_score < 0.5:
            health.status = HealthStatus.DEGRADED
            health.quality_penalty = 0.4  # 权重降40%
            logger.warning(f"Model {model_id} quality DEGRADED: {health.quality_score:.2f}")
        else:
            health.quality_penalty = 0.0

    def is_healthy(self, model_id: str) -> bool:
        """检查模型是否健康"""
        if model_id not in self._health:
            return True  # 默认健康
        return self._health[model_id].status in [HealthStatus.HEALTHY, HealthStatus.DEGRADED]

    def get_best_model(self, models: List[str]) -> Optional[str]:
        """获取最佳模型 (CIC R5: 综合延迟+质量评分)"""
        available = [m for m in models if self.is_healthy(m)]
        if not available:
            return None

        # 综合评分: 延迟越低越好, 质量越高越好, 惩罚越低越好
        def _score(m: str) -> float:
            h = self._health.get(m, ModelHealth(m))
            latency_penalty = min(h.avg_latency / 10.0, 1.0)  # 归一化到0-1
            return latency_penalty + h.quality_penalty - h.quality_score

        best = min(available, key=_score)
        return best

    def get_all_health(self) -> Dict[str, ModelHealth]:
        """获取所有模型健康状态"""
        return self._health.copy()


class FallbackChain:
    """Fallback链"""

    def __init__(self, chain_name: str, models: List[str]) -> None:
        """
        初始化Fallback链

        Args:
            chain_name: 链名称
            models: 模型ID列表（按优先级排序）
        """
        self.chain_name = chain_name
        self.models = models
        self.current_index = 0

    def reset(self) -> None:
        """重置到第一个模型"""
        self.current_index = 0

    def get_next(self) -> Optional[str]:
        """获取下一个可用模型"""
        while self.current_index < len(self.models):
            model = self.models[self.current_index]
            self.current_index += 1
            return model
        return None

    def get_all_remaining(self) -> List[str]:
        """获取所有剩余模型"""
        return self.models[self.current_index :]

    def get_full_chain(self) -> List[str]:
        """获取完整链"""
        return self.models.copy()


class HotFailoverManager:
    """
    热备管理器

    管理多层级fallback策略：
    - Primary: MiniMax云端(安全敏感) / NAS Ollama(通用)
    - Secondary: MLX本地(离线备选)
    - Tertiary: 云端API (Claude/GPT)
    """

    # 默认fallback链
    DEFAULT_CHAINS = {
        "security": FallbackChain(
            "security",
            [
                "minimax-m2.5-highspeed",
                "mlx-qwen3-32b-abliterated",
                "nas-deepseek-v3",
                "nas-qwen3-coder",
            ],
        ),
        "code": FallbackChain(
            "code",
            [
                "nas-qwen3-coder",
                "minimax-m2.5-highspeed",
                "nas-kimi-k2",
                "cloud-gpt-4o",
            ],
        ),
        "analysis": FallbackChain(
            "analysis",
            [
                "minimax-m2.5-highspeed",
                "nas-deepseek-v3",
                "nas-kimi-k2",
                "cloud-claude-sonnet",
            ],
        ),
        "reasoning": FallbackChain(
            "reasoning",
            [
                "nas-kimi-k2",
                "nas-glm-5",
                "cloud-gpt-4o",
                "cloud-claude-sonnet",
            ],
        ),
        "general": FallbackChain(
            "general",
            [
                "nas-kimi-k2",
                "minimax-m2.5-highspeed",
                "mlx-qwen3-32b-abliterated",
                "cloud-gpt-4o",
            ],
        ),
        "chinese": FallbackChain(
            "chinese",
            [
                "nas-glm-5",
                "nas-kimi-k2",
                "cloud-gpt-4o",
            ],
        ),
    }

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化热备管理器"""
        self.config = config or {}
        self.health_checker = HealthChecker(
            check_interval=self.config.get("health_check_interval", 30.0)
        )
        self.chains = self.DEFAULT_CHAINS.copy()

        # 注册所有模型
        for chain in self.chains.values():
            for model_id in chain.models:
                self.health_checker.register_model(model_id)

        logger.info(f"HotFailoverManager initialized with {len(self.chains)} chains")

    def register_chain(self, name: str, models: List[str]) -> None:
        """注册新的fallback链"""
        self.chains[name] = FallbackChain(name, models)
        for model_id in models:
            self.health_checker.register_model(model_id)
        logger.info(f"Registered fallback chain: {name}")

    def get_fallback_chain(self, task_type: str) -> FallbackChain:
        """获取fallback链"""
        return self.chains.get(task_type, self.chains["general"])

    async def execute_with_fallback(
        self,
        task_type: str,
        execute_func: Callable[[str, str], Any],
        prompt: str,
        max_retries: int = 3,
    ) -> Tuple[Any, str]:
        """
        执行带热备的请求

        Args:
            task_type: 任务类型 (code/analysis/reasoning/general/chinese)
            execute_func: 执行函数，签名为 (model_id, prompt) -> result
            prompt: 提示
            max_retries: 最大重试次数

        Returns:
            (result, used_model_id)
        """
        chain = self.get_fallback_chain(task_type)
        chain.reset()

        last_error = None

        for attempt in range(max_retries):
            model_id = chain.get_next()

            while model_id:
                # 检查健康状态
                if not self.health_checker.is_healthy(model_id):
                    model_id = chain.get_next()
                    continue

                try:
                    start_time = time.time()
                    result = await execute_func(model_id, prompt)
                    latency = time.time() - start_time

                    # 更新健康状态
                    self.health_checker.update_health(model_id, True, latency)

                    logger.info(f"Model {model_id} succeeded for task {task_type}")
                    return result, model_id

                except Exception as e:
                    latency = time.time() - start_time
                    self.health_checker.update_health(model_id, False, latency)
                    logger.warning(f"Model {model_id} failed: {e}")

                    # 尝试下一个模型
                    model_id = chain.get_next()

            # 本轮重试结束
            if attempt < max_retries - 1:
                wait_time = 2**attempt  # 指数退避
                logger.info(f"Retrying after {wait_time}s...")
                await asyncio.sleep(wait_time)

        raise RuntimeError(f"All fallback models failed for task {task_type}")

    def get_health_status(self) -> Dict[str, Any]:
        """获取健康状态"""
        return {
            "chains": {name: chain.get_full_chain() for name, chain in self.chains.items()},
            "health": {
                model_id: {
                    "status": h.status.value,
                    "latency": h.avg_latency,
                    "failures": h.consecutive_failures,
                }
                for model_id, h in self.health_checker.get_all_health().items()
            },
        }

    async def run_health_check(self, probe_func: Callable[[str], bool]) -> None:
        """
        运行健康检查

        Args:
            probe_func: 探测函数，签名为 (model_id) -> bool
        """
        for model_id in self.health_checker.get_all_health():
            try:
                is_healthy = await probe_func(model_id)
                self.health_checker.update_health(model_id, is_healthy, 0.1)
            except Exception as e:
                logger.warning(f"Health check failed for {model_id}: {e}")
                self.health_checker.update_health(model_id, False, 0.1)


# 便捷函数
def create_hot_failover(config: Optional[Dict[str, Any]] = None) -> HotFailoverManager:
    """创建热备管理器"""
    return HotFailoverManager(config)


# 导出
__all__ = [
    "HotFailoverManager",
    "FallbackChain",
    "HealthChecker",
    "HealthStatus",
    "ModelHealth",
    "create_hot_failover",
]
