"""
缓存系统包
--------

提供多级缓存管理和配置功能
"""

import json
import logging
import os
from typing import Any, Dict

# 导入缓存管理器
from .cache_manager import CacheManager
from .enhanced_cache_manager import EnhancedCacheManager, get_cache_manager
from .semantic_cache import SemanticCache, SimilarityMethod


# 设置日志
logger = logging.getLogger(__name__)

# 缓存管理器单例
_cache_manager = None


def init_cache_system(config_path: str = None) -> None:
    """
    初始化缓存系统

    Args:
        config_path: 配置文件路径，为None则使用默认配置
    """
    global _cache_manager

    # 如果已初始化则跳过
    if _cache_manager is not None:
        logger.info("缓存系统已初始化")
        return

    config = {}

    # 尝试加载配置
    if config_path and os.path.exists(config_path):
        try:
            with open(config_path, encoding="utf-8") as f:
                config = json.load(f).get("cache", {}).get("config", {})
            logger.info(f"已加载缓存配置: {config_path}")
        except Exception as e:
            logger.error(f"加载缓存配置出错: {e}")

    # 使用增强缓存管理器
    try:
        _cache_manager = get_cache_manager(**config)
        logger.info("增强缓存系统初始化完成")
    except Exception as e:
        logger.error(f"初始化增强缓存系统出错: {e}")

        # 回退到基本缓存管理器
        logger.info("回退到基本缓存管理器")
        _cache_manager = CacheManager(
            cache_dir=config.get("cache_dir"),
            enable_semantic_cache=config.get("enable_semantic_cache", True),
            semantic_threshold=config.get("semantic_threshold", 0.85),
        )


def get_cache_system() -> Any:
    """
    获取缓存系统实例

    Returns:
        缓存管理器实例
    """
    global _cache_manager

    # 如果未初始化则使用默认配置初始化
    if _cache_manager is None:
        init_cache_system()

    return _cache_manager


# 导出公共API
__all__ = [
    "CacheManager",
    "EnhancedCacheManager",
    "get_cache_manager",
    "SemanticCache",
    "SimilarityMethod",
    "init_cache_system",
    "get_cache_system",
]
