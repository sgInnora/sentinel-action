"""
缓存装饰器模块

提供查询缓存装饰器，帮助简化对函数的缓存应用，
支持不同的缓存层级和缓存键生成策略。
"""

import functools
import inspect
import time
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .query_index_optimizer import CacheKey, QueryIndexOptimizer


def cached_query(
    optimizer: QueryIndexOptimizer,
    prefix: str = "",
    ttl: Optional[int] = None,
    cache_layer: str = "auto",
) -> Callable:
    """
    查询缓存装饰器

    简化对函数的缓存应用，自动生成缓存键并缓存结果。

    Args:
        optimizer: 查询索引优化器实例
        prefix: 缓存键前缀
        ttl: 缓存生存时间（秒）
        cache_layer: 缓存层级(l1, l2, l3, auto)

    Returns:
        装饰器函数
    """

    def decorator(func: Any) -> Any:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            # 获取函数参数和值
            params = inspect.signature(func).parameters

            # 合并位置参数和关键字参数
            if args:
                arg_dict = dict(zip(list(params.keys()), args))
                # 更新关键字参数
                all_kwargs = {**arg_dict, **kwargs}
            else:
                all_kwargs = kwargs

            # 生成缓存键
            func_name = func.__name__
            key_prefix = f"{prefix}:{func_name}" if prefix else func_name
            cache_key = CacheKey.generate(key_prefix, all_kwargs)

            # 使用优化器执行查询
            return optimizer.optimize_query(
                query_function=func,
                cache_key=cache_key,
                query_args=all_kwargs,
                cache_layer=cache_layer,
            )

        return wrapper

    return decorator


def cached_relation_query(
    optimizer: QueryIndexOptimizer, ttl: Optional[int] = None, cache_layer: str = "auto"
) -> Callable:
    """
    关系查询缓存装饰器

    专门为关系查询优化的缓存装饰器。

    Args:
        optimizer: 查询索引优化器实例
        ttl: 缓存生存时间（秒）
        cache_layer: 缓存层级(l1, l2, l3, auto)

    Returns:
        装饰器函数
    """

    def decorator(func: Any) -> Any:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            # 获取函数参数和值
            params = inspect.signature(func).parameters

            # 合并位置参数和关键字参数
            if args:
                arg_dict = dict(zip(list(params.keys()), args))
                # 更新关键字参数
                all_kwargs = {**arg_dict, **kwargs}
            else:
                all_kwargs = kwargs

            # 根据参数生成查询类型
            query_type = _determine_relation_query_type(all_kwargs)

            # 使用关系查询专用的键生成器
            cache_key = CacheKey.for_relation_query(query_type, all_kwargs)

            # 使用优化器执行查询
            return optimizer.optimize_query(
                query_function=func,
                cache_key=cache_key,
                query_args=all_kwargs,
                cache_layer=cache_layer,
            )

        return wrapper

    return decorator


def cached_entity_query(
    optimizer: QueryIndexOptimizer, ttl: Optional[int] = None, cache_layer: str = "auto"
) -> Callable:
    """
    实体查询缓存装饰器

    专门为实体查询优化的缓存装饰器。

    Args:
        optimizer: 查询索引优化器实例
        ttl: 缓存生存时间（秒）
        cache_layer: 缓存层级(l1, l2, l3, auto)

    Returns:
        装饰器函数
    """

    def decorator(func: Any) -> Any:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            # 获取函数参数和值
            params = inspect.signature(func).parameters

            # 合并位置参数和关键字参数
            if args:
                arg_dict = dict(zip(list(params.keys()), args))
                # 更新关键字参数
                all_kwargs = {**arg_dict, **kwargs}
            else:
                all_kwargs = kwargs

            # 根据参数生成查询类型
            query_type = _determine_entity_query_type(all_kwargs)

            # 使用实体查询专用的键生成器
            cache_key = CacheKey.for_entity_query(query_type, all_kwargs)

            # 使用优化器执行查询
            return optimizer.optimize_query(
                query_function=func,
                cache_key=cache_key,
                query_args=all_kwargs,
                cache_layer=cache_layer,
            )

        return wrapper

    return decorator


def cached_path_query(
    optimizer: QueryIndexOptimizer, ttl: Optional[int] = None, cache_layer: str = "auto"
) -> Callable:
    """
    路径查询缓存装饰器

    专门为路径查询优化的缓存装饰器。

    Args:
        optimizer: 查询索引优化器实例
        ttl: 缓存生存时间（秒）
        cache_layer: 缓存层级(l1, l2, l3, auto)

    Returns:
        装饰器函数
    """

    def decorator(func: Any) -> Any:
        @functools.wraps(func)
        def wrapper(
            source_id: Any,
            target_id: Any,
            max_depth: Optional[Any] = None,
            relation_types: Optional[Any] = None,
            **kwargs: Any,
        ) -> Any:
            # 生成缓存键
            cache_key = CacheKey.for_path_query(
                source_id=source_id,
                target_id=target_id,
                max_depth=max_depth or 3,
                relation_types=relation_types,
            )

            # 合并所有参数
            all_kwargs = {
                "source_id": source_id,
                "target_id": target_id,
                "max_depth": max_depth,
                "relation_types": relation_types,
                **kwargs,
            }

            # 使用优化器执行查询
            return optimizer.optimize_query(
                query_function=func,
                cache_key=cache_key,
                query_args=all_kwargs,
                cache_layer=cache_layer,
            )

        return wrapper

    return decorator


def cached_neighborhood_query(
    optimizer: QueryIndexOptimizer, ttl: Optional[int] = None, cache_layer: str = "auto"
) -> Callable:
    """
    邻域查询缓存装饰器

    专门为邻域查询优化的缓存装饰器。

    Args:
        optimizer: 查询索引优化器实例
        ttl: 缓存生存时间（秒）
        cache_layer: 缓存层级(l1, l2, l3, auto)

    Returns:
        装饰器函数
    """

    def decorator(func: Any) -> Any:
        @functools.wraps(func)
        def wrapper(
            entity_id: Any,
            depth: Optional[Any] = None,
            relation_types: Optional[Any] = None,
            **kwargs: Any,
        ) -> Any:
            # 生成缓存键
            cache_key = CacheKey.for_neighborhood_query(
                entity_id=entity_id, depth=depth or 1, relation_types=relation_types
            )

            # 合并所有参数
            all_kwargs = {
                "entity_id": entity_id,
                "depth": depth,
                "relation_types": relation_types,
                **kwargs,
            }

            # 使用优化器执行查询
            return optimizer.optimize_query(
                query_function=func,
                cache_key=cache_key,
                query_args=all_kwargs,
                cache_layer=cache_layer,
            )

        return wrapper

    return decorator


def cached_inference_query(
    optimizer: QueryIndexOptimizer, ttl: Optional[int] = None, cache_layer: str = "auto"
) -> Callable:
    """
    推理查询缓存装饰器

    专门为推理查询优化的缓存装饰器。

    Args:
        optimizer: 查询索引优化器实例
        ttl: 缓存生存时间（秒）
        cache_layer: 缓存层级(l1, l2, l3, auto)

    Returns:
        装饰器函数
    """

    def decorator(func: Any) -> Any:
        @functools.wraps(func)
        def wrapper(
            source_id: Any,
            max_depth: Optional[Any] = None,
            min_confidence: Optional[Any] = None,
            inference_types: Optional[Any] = None,
            **kwargs: Any,
        ) -> Any:
            # 生成缓存键
            cache_key = CacheKey.for_inference_query(
                source_id=source_id,
                max_depth=max_depth or 2,
                min_confidence=min_confidence or 0.6,
                inference_types=inference_types,
            )

            # 合并所有参数
            all_kwargs = {
                "source_id": source_id,
                "max_depth": max_depth,
                "min_confidence": min_confidence,
                "inference_types": inference_types,
                **kwargs,
            }

            # 使用优化器执行查询
            return optimizer.optimize_query(
                query_function=func,
                cache_key=cache_key,
                query_args=all_kwargs,
                cache_layer=cache_layer,
            )

        return wrapper

    return decorator


def _determine_relation_query_type(query_args: Dict[str, Any]) -> str:
    """
    根据查询参数确定关系查询类型

    Args:
        query_args: 查询参数

    Returns:
        查询类型
    """
    # 检查参数组合，确定查询类型
    has_source = "source_id" in query_args
    has_target = "target_id" in query_args
    has_type = "relation_type" in query_args or "relationship_type" in query_args
    has_id = "relation_id" in query_args or "id" in query_args

    if has_id:
        return "id_query"

    if has_source and has_target and has_type:
        return "full_query"

    if has_source and has_target:
        return "source_target_query"

    if has_source and has_type:
        return "source_type_query"

    if has_target and has_type:
        return "target_type_query"

    if has_source:
        return "source_query"

    if has_target:
        return "target_query"

    if has_type:
        return "type_query"

    # 默认查询类型
    return "generic_query"


def _determine_entity_query_type(query_args: Dict[str, Any]) -> str:
    """
    根据查询参数确定实体查询类型

    Args:
        query_args: 查询参数

    Returns:
        查询类型
    """
    # 检查参数组合，确定查询类型
    has_id = "entity_id" in query_args or "id" in query_args
    has_type = "entity_type" in query_args
    has_name = "name" in query_args
    has_properties = "properties" in query_args

    if has_id:
        return "id_query"

    if has_type and has_name:
        return "type_name_query"

    if has_type:
        return "type_query"

    if has_name:
        return "name_query"

    if has_properties:
        return "properties_query"

    # 默认查询类型
    return "generic_query"
