#!/usr/bin/env python3

"""
多模型热备策略实现

包含：
- Fallback链管理
- 健康检查
- 自动切换
- 负载均衡

作者: Claude
日期: 2026-02-17
版本: 0.4.0-beta
"""

import asyncio
import logging
import random
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger("llm_hot_backup")


class HealthStatus(Enum):
    """健康状态"""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"
    UNKNOWN = "unknown"


@dataclass
class ModelHealth:
    """模型健康状态"""

    model_id: str
    status: HealthStatus = HealthStatus.UNKNOWN
    latency: float = 0.0
    error_rate: float = 0.0
    last_check: float = field(default_factory=time.time)
    consecutive_failures: int = 0
    consecutive_successes: int = 0


class HealthChecker:
    """
    模型健康检查器

    支持：
    - 主动健康检查
    - 被动失败检测
    - 自动恢复
    """

    def __init__(
        self,
        check_interval: float = 30.0,
        timeout: float = 5.0,
        unhealthy_threshold: float = 0.5,
        healthy_threshold: float = 0.1,
    ):
        """
        初始化健康检查器

        Args:
            check_interval: 检查间隔(秒)
            timeout: 超时时间(秒)
            unhealthy_threshold: 不健康错误率阈值
            healthy_threshold: 健康错误率阈值
        """
        self.check_interval = check_interval
        self.timeout = timeout
        self.unhealthy_threshold = unhealthy_threshold
        self.healthy_threshold = healthy_threshold

        self._health: Dict[str, ModelHealth] = {}
        self._check_func: Optional[Callable] = None
        self._running = False

    def register_check_func(self, func: Callable) -> None:
        """注册检查函数"""
        self._check_func = func

    def update_health(self, model_id: str, success: bool, latency: float = 0.0) -> None:
        """更新健康状态（被动）"""
        if model_id not in self._health:
            self._health[model_id] = ModelHealth(model_id=model_id)

        health = self._health[model_id]
        health.last_check = time.time()
        health.latency = latency

        if success:
            health.consecutive_successes += 1
            health.consecutive_failures = 0
            if health.error_rate > self.healthy_threshold:
                health.status = HealthStatus.DEGRADED
            else:
                health.status = HealthStatus.HEALTHY
        else:
            health.consecutive_failures += 1
            health.consecutive_successes = 0
            health.error_rate = min(1.0, health.error_rate + 0.1)
            if health.consecutive_failures >= 3:
                health.status = HealthStatus.UNHEALTHY

    async def check_health(self, model_id: str) -> HealthStatus:
        """主动检查健康状态"""
        if model_id not in self._health:
            self._health[model_id] = ModelHealth(model_id=model_id)

        if not self._check_func:
            return self._health[model_id].status

        try:
            start = time.time()
            result = await asyncio.wait_for(self._check_func(model_id), timeout=self.timeout)
            latency = time.time() - start

            self.update_health(model_id, True, latency)
            return HealthStatus.HEALTHY

        except TimeoutError:
            self.update_health(model_id, False, self.timeout)
            return HealthStatus.UNHEALTHY
        except Exception as e:
            logger.warning(f"Health check failed for {model_id}: {e}")
            self.update_health(model_id, False)
            return HealthStatus.UNHEALTHY

    def get_health(self, model_id: str) -> Optional[ModelHealth]:
        """获取健康状态"""
        return self._health.get(model_id)

    def get_all_health(self) -> Dict[str, ModelHealth]:
        """获取所有健康状态"""
        return self._health.copy()


class FallbackChain:
    """
    Fallback链管理器

    管理模型的优先级fallback顺序，支持：
    - 优先级队列
    - 权重负载均衡
    - 故障转移
    """

    def __init__(self, name: str = "default") -> None:
        """
        初始化Fallback链

        Args:
            name: 链名称
        """
        self.name = name
        self._models: List[str] = []
        self._weights: Dict[str, float] = {}
        self._current_index: Dict[str, int] = {}  # 每个主模型的fallback索引

    def add_model(self, model_id: str, priority: int = 5, weight: float = 1.0) -> None:
        """
        添加模型到链

        Args:
            model_id: 模型ID
            priority: 优先级(1最高)
            weight: 权重
        """
        if model_id not in self._models:
            self._models.append(model_id)
        self._models.sort(key=lambda x: self._weights.get(x, 1.0), reverse=True)
        self._weights[model_id] = weight

    def remove_model(self, model_id: str) -> None:
        """移除模型"""
        if model_id in self._models:
            self._models.remove(model_id)
        if model_id in self._weights:
            del self._weights[model_id]

    def get_next(self, primary_model: str) -> Optional[str]:
        """
        获取下一个fallback模型

        Args:
            primary_model: 主模型

        Returns:
            下一个fallback模型ID，如果没有则返回None
        """
        if primary_model not in self._current_index:
            self._current_index[primary_model] = 0

        # 跳过主模型
        start_idx = self._models.index(primary_model) + 1 if primary_model in self._models else 0

        if start_idx >= len(self._models):
            return None

        return self._models[start_idx]

    def get_all(self) -> List[str]:
        """获取所有模型"""
        return self._models.copy()

    def reset_index(self, primary_model: str) -> None:
        """重置fallback索引"""
        self._current_index[primary_model] = 0


class LoadBalancer:
    """
    负载均衡器

    支持多种负载均衡策略：
    - Round Robin
    - Least Connections
    - Weighted Random
    - Least Latency
    """

    class Strategy(Enum):
        ROUND_ROBIN = "round_robin"
        LEAST_CONNECTIONS = "least_connections"
        WEIGHTED_RANDOM = "weighted_random"
        LEAST_LATENCY = "least_latency"

    def __init__(self, strategy: Strategy = Strategy.ROUND_ROBIN) -> None:
        """
        初始化负载均衡器

        Args:
            strategy: 负载均衡策略
        """
        self.strategy = strategy
        self._models: List[str] = []
        self._weights: Dict[str, float] = {}
        self._connections: Dict[str, int] = {}
        self._latencies: Dict[str, float] = {}
        self._round_robin_index: int = 0

    def add_model(self, model_id: str, weight: float = 1.0) -> None:
        """添加模型"""
        if model_id not in self._models:
            self._models.append(model_id)
        self._weights[model_id] = weight
        self._connections[model_id] = 0
        self._latencies[model_id] = float("inf")

    def remove_model(self, model_id: str) -> None:
        """移除模型"""
        if model_id in self._models:
            self._models.remove(model_id)
        if model_id in self._weights:
            del self._weights[model_id]

    def select(self) -> Optional[str]:
        """
        选择模型

        Returns:
            选中的模型ID
        """
        if not self._models:
            return None

        if self.strategy == self.Strategy.ROUND_ROBIN:
            model = self._models[self._round_robin_index % len(self._models)]
            self._round_robin_index += 1
            return model

        if self.strategy == self.Strategy.LEAST_CONNECTIONS:
            return min(self._models, key=lambda x: self._connections.get(x, 0))

        if self.strategy == self.Strategy.WEIGHTED_RANDOM:
            total_weight = sum(self._weights.values())
            r = random.uniform(0, total_weight)
            cumsum = 0
            for model in self._models:
                cumsum += self._weights.get(model, 1.0)
                if r <= cumsum:
                    return model
            return self._models[-1]

        if self.strategy == self.Strategy.LEAST_LATENCY:
            available = [
                m
                for m in self._models
                if self._latencies.get(m, float("inf")) < 10.0  # 排除超时模型
            ]
            if not available:
                return self._models[0]
            return min(available, key=lambda x: self._latencies.get(x, float("inf")))

        return self._models[0]

    def record_connection(self, model_id: str) -> None:
        """记录连接"""
        self._connections[model_id] = self._connections.get(model_id, 0) + 1

    def release_connection(self, model_id: str) -> None:
        """释放连接"""
        if model_id in self._connections:
            self._connections[model_id] = max(0, self._connections[model_id] - 1)

    def update_latency(self, model_id: str, latency: float) -> None:
        """更新延迟"""
        self._latencies[model_id] = latency


class HotBackupManager:
    """
    多模型热备管理器

    整合：
    - HealthChecker: 健康检查
    - FallbackChain: Fallback链
    - LoadBalancer: 负载均衡
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化热备管理器

        Args:
            config: 配置字典
        """
        self.config = config or {}

        # 初始化组件
        self.health_checker = HealthChecker(
            check_interval=self.config.get("check_interval", 30.0),
            timeout=self.config.get("timeout", 5.0),
        )
        self.fallback_chains: Dict[str, FallbackChain] = {}
        self.load_balancer = LoadBalancer(
            strategy=LoadBalancer.Strategy(self.config.get("lb_strategy", "round_robin"))
        )

        # 统计
        self._stats = {
            "total_requests": 0,
            "successful_requests": 0,
            "failed_requests": 0,
            "fallback_count": 0,
            "health_check_count": 0,
        }

        logger.info("HotBackupManager initialized")

    def register_fallback_chain(self, chain: FallbackChain) -> None:
        """注册Fallback链"""
        self.fallback_chains[chain.name] = chain
        for model_id in chain.get_all():
            self.load_balancer.add_model(model_id)

    def get_available_model(self, primary_model: str, chain_name: str = "default") -> Optional[str]:
        """
        获取可用的模型

        Args:
            primary_model: 主模型
            chain_name: Fallback链名称

        Returns:
            可用的模型ID
        """
        # 检查主模型健康状态
        health = self.health_checker.get_health(primary_model)
        if health and health.status == HealthStatus.HEALTHY:
            return primary_model

        # 尝试fallback
        chain = self.fallback_chains.get(chain_name)
        if chain:
            fallback = chain.get_next(primary_model)
            if fallback:
                self._stats["fallback_count"] += 1
                return fallback

        # 使用负载均衡
        return self.load_balancer.select()

    async def execute_with_backup(
        self, prompt: str, execute_func: Callable, primary_model: str, chain_name: str = "default"
    ) -> Tuple[Any, str]:
        """
        执行带热备的请求

        Args:
            prompt: 提示词
            execute_func: 执行函数
            primary_model: 主模型
            chain_name: Fallback链名称

        Returns:
            (结果, 使用的模型ID)
        """
        self._stats["total_requests"] += 1

        model_id = self.get_available_model(primary_model, chain_name)
        if not model_id:
            self._stats["failed_requests"] += 1
            raise RuntimeError("No available models")

        self.load_balancer.record_connection(model_id)

        try:
            result = await execute_func(prompt, model_id)
            self.health_checker.update_health(model_id, True)
            self._stats["successful_requests"] += 1
            return result, model_id

        except Exception as e:
            self.health_checker.update_health(model_id, False)
            logger.warning(f"Model {model_id} failed: {e}")

            # 尝试fallback
            fallback_model = self.get_available_model(model_id, chain_name)
            if fallback_model and fallback_model != model_id:
                return await self.execute_with_backup(
                    prompt, execute_func, fallback_model, chain_name
                )

            self._stats["failed_requests"] += 1
            raise

        finally:
            self.load_balancer.release_connection(model_id)

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        return {
            **self._stats,
            "health": {
                k: {"status": v.status.value, "latency": v.latency, "error_rate": v.error_rate}
                for k, v in self.health_checker.get_all_health().items()
            },
        }


# 便捷函数
def create_fallback_chain(name: str, models: List[Tuple[str, int, float]]) -> FallbackChain:
    """
    创建Fallback链

    Args:
        name: 链名称
        models: 模型列表 [(model_id, priority, weight), ...]

    Returns:
        FallbackChain实例
    """
    chain = FallbackChain(name)
    for model_id, priority, weight in models:
        chain.add_model(model_id, priority, weight)
    return chain


def create_hot_backup_manager(config: Optional[Dict[str, Any]] = None) -> HotBackupManager:
    """创建热备管理器"""
    return HotBackupManager(config)


# 导出
__all__ = [
    "HealthChecker",
    "HealthStatus",
    "ModelHealth",
    "FallbackChain",
    "LoadBalancer",
    "HotBackupManager",
    "create_fallback_chain",
    "create_hot_backup_manager",
]
