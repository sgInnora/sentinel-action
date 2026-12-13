"""
缓存系统工厂
----------

提供创建不同类型缓存的工厂函数，用于简化缓存系统的初始化和配置。
"""

import logging
import os
from typing import Any, Dict, List, Optional, Union

# 导入缓存组件
from src.knowledge.knowledge_graph.query_cache import KnowledgeGraphQueryCache

from ..config import (
    CacheConfig,
    get_memory_cache_config,
    get_redis_cache_config,
    is_redis_cache_enabled,
)
from .redis_cache import JSONRedisSerializer, PickleRedisSerializer, RedisCache, TieredCache


# 配置日志
logger = logging.getLogger(__name__)


def get_memory_cache(config: Optional[CacheConfig] = None) -> KnowledgeGraphQueryCache:
    """
    获取内存缓存实例

    Args:
        config: 缓存配置

    Returns:
        内存缓存实例
    """
    config = config or CacheConfig()

    try:
        # 从现有实现获取内存缓存
        from src.knowledge.knowledge_graph.query_cache import get_query_cache

        memory_cache = get_query_cache()
        logger.info(f"使用现有内存缓存实例，配置最大项数: {memory_cache.max_size}")
        return memory_cache
    except (ImportError, AttributeError) as e:
        # 如果现有实现不可用，创建一个新实例
        logger.warning(f"无法获取现有内存缓存: {e}，创建新实例")
        # 使用兼容格式的配置
        mem_config = get_memory_cache_config()
        return KnowledgeGraphQueryCache(
            max_size=mem_config.get("max_size"),
            default_ttl=mem_config.get("default_ttl"),
            policy_type=mem_config.get("policy_type"),
            persistence_filepath=mem_config.get("persistence_filepath"),
        )


def get_redis_cache(config: Optional[CacheConfig] = None) -> Optional[RedisCache]:
    """
    获取Redis缓存实例

    Args:
        config: 缓存配置

    Returns:
        Redis缓存实例，如果Redis不可用则返回None
    """
    config = config or CacheConfig()

    # 如果Redis缓存被禁用，直接返回None
    if not config.enable_redis:
        logger.info("Redis缓存已禁用")
        return None

    # 获取Redis URL
    redis_url = config.redis_url

    if not redis_url:
        logger.warning("未配置Redis URL，Redis缓存将不可用")
        return None

    # 选择序列化器
    serializer = None
    if config.serializer_type.lower() == "json":
        serializer = JSONRedisSerializer()
    else:
        serializer = PickleRedisSerializer()

    # 创建Redis缓存
    try:
        redis_cache = RedisCache(
            redis_url=redis_url,
            key_prefix=config.key_prefix,
            serializer=serializer,
            default_ttl=config.default_ttl,
            connection_pool_kwargs=config.connection_pool_kwargs,
        )

        # 验证连接
        if redis_cache.is_connected:
            logger.info(f"成功连接到Redis缓存: {redis_url}")
            return redis_cache
        logger.warning(f"Redis连接失败: {redis_url}")
        return None

    except Exception as e:
        logger.error(f"创建Redis缓存失败: {e}")
        return None


def get_tiered_cache(config: Optional[CacheConfig] = None) -> TieredCache:
    """
    获取多级缓存实例

    Args:
        config: 缓存配置

    Returns:
        多级缓存实例
    """
    config = config or CacheConfig()

    # 获取内存缓存
    memory_cache = get_memory_cache(config)

    # 获取Redis缓存
    redis_cache = get_redis_cache(config) if config.enable_redis else None

    # 创建多级缓存
    if redis_cache is not None and redis_cache.is_connected:
        # 使用Redis和内存缓存
        tiered_cache = TieredCache(
            memory_cache=memory_cache,
            redis_cache=redis_cache,
            invalidation_channel=config.invalidation_channel,
            sync_on_start=config.sync_on_start,
        )
        logger.info("创建多级缓存实例成功，Redis二级缓存已启用")
    else:
        # 仅使用内存缓存
        tiered_cache = TieredCache(memory_cache=memory_cache, redis_cache=None)
        logger.info("创建多级缓存实例成功，仅使用内存缓存")

    return tiered_cache


# 保留向后兼容性的函数
def create_memory_cache(config: Optional[Any] = None) -> Any:
    return get_memory_cache(CacheConfig())


def create_redis_cache(config: Optional[Any] = None) -> Any:
    return get_redis_cache(CacheConfig())


def create_tiered_cache(
    memory_config: Optional[Any] = None, redis_config: Optional[Any] = None
) -> Any:
    return get_tiered_cache(CacheConfig())
