#!/usr/bin/env python3

"""
缓存装饰器模块
------------

提供方便的装饰器，用于缓存查询函数的结果。
"""

import functools
import inspect
import logging
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Tuple, Union

from .cache_key import CacheKey


logger = logging.getLogger(__name__)


def cached_query(
    cache_instance: Any,
    ttl: Optional[int] = None,
    key_func: Optional[Callable] = None,
    prefix: str = "func",
):
    """
    缓存装饰器，用于缓存函数结果

    Args:
        cache_instance: 缓存实例，必须实现get和put方法
        ttl: 缓存生存时间（秒）
        key_func: 自定义键生成函数
        prefix: 缓存键前缀

    Returns:
        装饰器函数
    """

    def decorator(func: Any) -> Any:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            # 生成缓存键
            if key_func:
                # 使用自定义键生成函数
                cache_key = key_func(*args, **kwargs)
            else:
                # 使用默认键生成方法
                # 获取原始函数名作为前缀
                func_name = func.__name__
                # 生成键
                cache_key = CacheKey.custom(f"{prefix}:{func_name}", *args, **kwargs)

            # 尝试从缓存获取
            cached_result = cache_instance.get(cache_key)
            if cached_result is not None:
                logger.debug(f"缓存命中: {cache_key}")
                return cached_result

            # 缓存未命中，执行函数
            logger.debug(f"缓存未命中: {cache_key}")
            result = func(*args, **kwargs)

            # 缓存结果
            # 创建元数据，包含函数信息和参数摘要
            metadata = {
                "function": func.__name__,
                "module": func.__module__,
                "args_count": len(args),
                "kwargs_count": len(kwargs),
            }

            cache_instance.put(cache_key, result, ttl=ttl, metadata=metadata)

            return result

        return wrapper

    return decorator
