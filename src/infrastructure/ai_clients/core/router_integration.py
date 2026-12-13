#!/usr/bin/env python3
"""
智能模型路由器集成层

将新的Gateway、Redis VSS缓存、双轨计量与现有的SmartModelRouter集成。

作者: Planning Engine v4.0
日期: 2026-02-18
"""

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..cache.redis_vss import RedisCacheConfig as VSSConfig
from ..cache.redis_vss import SentinelCache as RedisVSSCache
from ..cache.redis_vss import get_redis_vss_cache
from ..metering.dual_metering import DualMeteringSystem, get_metering_system
from .smart_model_router import (
    ModelInfo,
    ModelTier,
    RoutingDecision,
    SmartModelRouter,
    TaskComplexity,
)


logger = logging.getLogger("llm.router_integration")


@dataclass
class RouterIntegrationConfig:
    """路由器集成配置"""

    # 缓存配置
    cache_enabled: bool = True
    cache_ttl: int = 900  # 15分钟
    cache_min_similarity: float = 0.85

    # 计量配置
    metering_enabled: bool = True

    # A/B测试配置
    ab_test_enabled: bool = False
    ab_test_traffic_split: float = 0.1  # 10%流量到实验组

    # 路由配置
    enable_semantic_caching: bool = True
    enable_cost_optimization: bool = True


@dataclass
class IntegratedRoutingResult:
    """集成路由结果"""

    decision: RoutingDecision
    cache_hit: bool = False
    cached_response: Optional[Any] = None
    metering_recorded: bool = False
    ab_test_variant: Optional[str] = None


class SmartModelRouterIntegration:
    """智能模型路由器集成层

    整合:
    1. SmartModelRouter - 原有路由逻辑
    2. RedisVSSCache - 语义缓存
    3. DualMeteringSystem - 双轨计量
    4. A/B Testing - 实验框架
    """

    def __init__(
        self, router: SmartModelRouter, config: Optional[RouterIntegrationConfig] = None
    ) -> None:
        """初始化集成层

        Args:
            router: 现有的SmartModelRouter实例
            config: 集成配置
        """
        self.router = router
        self.config = config or RouterIntegrationConfig()

        # 组件初始化
        self.cache: Optional[RedisVSSCache] = None
        self.metering: Optional[DualMeteringSystem] = None

        # A/B测试状态
        self._ab_variants: Dict[str, str] = {}

        logger.info("SmartModelRouterIntegration initialized")

    def initialize(self) -> None:
        """初始化组件"""
        # 初始化缓存
        if self.config.cache_enabled:
            cache_config = VSSConfig()
            self.cache = get_redis_vss_cache(cache_config)
            logger.info("Cache initialized")

        # 初始化计量
        if self.config.metering_enabled:
            self.metering = get_metering_system()
            logger.info("Metering initialized")

    def route(
        self,
        prompt: str,
        tenant_id: str = "default",
        user_id: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
        force_model: Optional[str] = None,
    ) -> IntegratedRoutingResult:
        """路由请求

        Args:
            prompt: 用户提示
            tenant_id: 租户ID
            user_id: 用户ID
            context: 额外上下文
            force_model: 强制使用指定模型

        Returns:
            集成路由结果
        """
        start_time = time.time()

        # 1. 检查缓存 (如果启用)
        cache_hit = False
        cached_response = None

        if self.config.enable_semantic_caching and self.cache:
            cache_key = self._generate_cache_key(prompt, tenant_id)
            cached_response = self.cache.get(cache_key, tenant_id)

            if cached_response:
                cache_hit = True
                logger.debug(f"Cache hit for tenant {tenant_id}")

                # 记录缓存命中
                if self.metering:
                    self.metering.record_request_end(
                        event_id=f"cache_hit_{tenant_id}",
                        tokens_input=0,
                        tokens_output=0,
                        latency_ms=0,
                    )

                return IntegratedRoutingResult(
                    decision=RoutingDecision(
                        model_name="cache", provider="cache", confidence=1.0, reasoning="Cache hit"
                    ),
                    cache_hit=True,
                    cached_response=cached_response,
                    metering_recorded=True,
                )

        # 2. 确定A/B测试 variant
        ab_variant = None
        if self.config.ab_test_enabled:
            ab_variant = self._get_ab_variant(tenant_id, user_id)

        # 3. 调用原有路由器
        decision = self.router.route(prompt=prompt, context=context, force_model=force_model)

        # 4. 记录计量
        metering_recorded = False
        if self.metering:
            try:
                self.metering.record_request_start(
                    tenant_id=tenant_id,
                    model_name=decision.model_name,
                    provider=decision.provider,
                    request_id=f"req_{int(time.time() * 1000)}",
                )
                metering_recorded = True
            except Exception as e:
                logger.warning(f"Failed to record metering: {e}")

        latency_ms = (time.time() - start_time) * 1000

        return IntegratedRoutingResult(
            decision=decision,
            cache_hit=cache_hit,
            cached_response=cached_response,
            metering_recorded=metering_recorded,
            ab_test_variant=ab_variant,
        )

    def _generate_cache_key(self, prompt: str, tenant_id: str) -> str:
        """生成缓存键"""
        import hashlib

        # 归一化提示
        normalized = prompt.lower().strip()

        # Hash
        content_hash = hashlib.sha256(normalized.encode()).hexdigest()[:16]

        return f"cache:{tenant_id}:{content_hash}"

    def _get_ab_variant(self, tenant_id: str, user_id: Optional[str]) -> Optional[str]:
        """获取A/B测试variant

        Args:
            tenant_id: 租户ID
            user_id: 用户ID

        Returns:
            variant名称 (control/experiment)
        """
        # 使用用户ID或租户ID作为种子
        seed = user_id or tenant_id

        # 简单的哈希分桶
        bucket = hash(seed) % 100

        if bucket < self.config.ab_test_traffic_split * 100:
            return "experiment"
        return "control"

    def cache_response(self, prompt: str, response: Any, tenant_id: str) -> None:
        """缓存响应

        Args:
            prompt: 用户提示
            response: 响应内容
            tenant_id: 租户ID
        """
        if self.config.enable_semantic_caching and self.cache:
            cache_key = self._generate_cache_key(prompt, tenant_id)
            self.cache.set(cache_key, response, tenant=tenant_id, ttl=self.config.cache_ttl)
            logger.debug(f"Cached response for tenant {tenant_id}")

    def record_response(
        self,
        tenant_id: str,
        model_name: str,
        provider: str,
        tokens_input: int,
        tokens_output: int,
        latency_ms: float,
    ):
        """记录响应完成

        Args:
            tenant_id: 租户ID
            model_name: 模型名称
            provider: 提供商
            tokens_input: 输入token数
            tokens_output: 输出token数
            latency_ms: 延迟
        """
        if self.metering:
            event_id = f"req_{tenant_id}_{int(time.time() * 1000)}"
            self.metering.record_request_end(
                event_id=event_id,
                tokens_input=tokens_input,
                tokens_output=tokens_output,
                latency_ms=latency_ms,
            )

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息

        Returns:
            统计字典
        """
        stats = {"router": "smart_model_router", "integration_version": "1.0.0"}

        # 缓存统计
        if self.cache:
            try:
                stats["cache"] = self.cache.get_stats()
            except Exception:
                pass

        # 计量统计
        if self.metering:
            try:
                stats["metering"] = self.metering.get_realtime_stats(tenant_id=None)
            except Exception:
                pass

        # A/B测试统计
        if self.config.ab_test_enabled:
            stats["ab_test"] = {"enabled": True, "traffic_split": self.config.ab_test_traffic_split}

        return stats


# 全局集成实例
_global_integration: Optional[SmartModelRouterIntegration] = None


def get_router_integration(
    config: Optional[RouterIntegrationConfig] = None,
) -> SmartModelRouterIntegration:
    """获取全局路由器集成实例

    Args:
        config: 集成配置

    Returns:
        集成实例
    """
    global _global_integration

    if _global_integration is None:
        # 创建现有路由器实例
        router = SmartModelRouter()
        _global_integration = SmartModelRouterIntegration(router=router, config=config)
        _global_integration.initialize()

    return _global_integration
