#!/usr/bin/env python3

"""
缓存键生成模块
------------

提供用于生成唯一缓存键的工具类。
"""

import hashlib
import json
from typing import Any, Dict, List, Optional, Tuple, Union


class CacheKey:
    """缓存键生成器，用于从不同类型的查询生成唯一的缓存键"""

    @staticmethod
    def from_query(query_type: str, params: Dict[str, Any]) -> str:
        """
        从查询参数生成缓存键

        Args:
            query_type: 查询类型
            params: 查询参数字典

        Returns:
            缓存键字符串
        """
        # 确保参数字典的键是排序的，以生成一致的哈希
        sorted_params = dict(sorted(params.items()))

        # 转换为JSON字符串并哈希
        params_str = json.dumps(sorted_params, sort_keys=True)
        hash_obj = hashlib.md5(params_str.encode())  # nosec B324

        # 返回格式化的键
        return f"{query_type}:{hash_obj.hexdigest()}"

    @staticmethod
    def from_path(source_id: str, target_id: str, max_depth: int) -> str:
        """
        从路径查询参数生成缓存键

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            max_depth: 最大深度

        Returns:
            缓存键字符串
        """
        # 确保源和目标ID的顺序是一致的
        if source_id > target_id:
            source_id, target_id = target_id, source_id

        # 组合参数并哈希
        params_str = f"{source_id}_{target_id}_{max_depth}"
        hash_obj = hashlib.md5(params_str.encode())  # nosec B324

        # 返回格式化的键
        return f"path:{hash_obj.hexdigest()}"

    @staticmethod
    def from_neighborhood(entity_id: str, depth: int, rel_types: Optional[List[str]] = None) -> str:
        """
        从邻域查询参数生成缓存键

        Args:
            entity_id: 实体ID
            depth: 邻域深度
            rel_types: 关系类型列表

        Returns:
            缓存键字符串
        """
        # 准备参数
        params = {"entity_id": entity_id, "depth": depth}

        if rel_types:
            # 确保关系类型列表是排序的
            params["rel_types"] = sorted(rel_types)

        # 转换为JSON字符串并哈希
        params_str = json.dumps(params, sort_keys=True)
        hash_obj = hashlib.md5(params_str.encode())  # nosec B324

        # 返回格式化的键
        return f"neighborhood:{hash_obj.hexdigest()}"

    @staticmethod
    def from_cypher(query: str, params: Dict[str, Any]) -> str:
        """
        从Cypher查询生成缓存键

        Args:
            query: Cypher查询字符串
            params: 查询参数

        Returns:
            缓存键字符串
        """
        # 规范化查询字符串（删除多余空格）
        normalized_query = " ".join(query.split())

        # 准备参数
        combined_params = {"query": normalized_query, "params": dict(sorted(params.items()))}

        # 转换为JSON字符串并哈希
        params_str = json.dumps(combined_params, sort_keys=True)
        hash_obj = hashlib.md5(params_str.encode())  # nosec B324

        # 返回格式化的键
        return f"cypher:{hash_obj.hexdigest()}"

    @staticmethod
    def custom(prefix: str, *args: Any, **kwargs: Any) -> str:
        """
        从自定义参数生成缓存键

        Args:
            prefix: 键前缀
            *args: 位置参数
            **kwargs: 关键字参数

        Returns:
            缓存键字符串
        """
        # 准备参数
        params = {"args": args, "kwargs": dict(sorted(kwargs.items()))}

        # 转换为JSON字符串并哈希
        try:
            params_str = json.dumps(params, sort_keys=True)
        except TypeError:
            # 如果有不可序列化的对象，使用其字符串表示
            args_str = "_".join(str(arg) for arg in args)
            kwargs_str = "_".join(f"{k}={v}" for k, v in sorted(kwargs.items()))
            params_str = f"{args_str}_{kwargs_str}"

        hash_obj = hashlib.md5(params_str.encode())  # nosec B324

        # 返回格式化的键
        return f"{prefix}:{hash_obj.hexdigest()}"
