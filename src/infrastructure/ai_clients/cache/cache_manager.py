"""
缓存管理器
---------

用于管理和协调不同的缓存系统，提供统一的缓存接口。
"""

import logging
import os
import time
from typing import Any, Dict, List, Optional, Tuple, Union

from .semantic_cache import SemanticCache, SimilarityMethod


# 配置日志
logger = logging.getLogger(__name__)


class CacheManager:
    """
    缓存管理器，提供统一的缓存接口和策略
    """

    def __init__(
        self,
        cache_dir: Optional[str] = None,
        enable_semantic_cache: bool = True,
        semantic_threshold: float = 0.85,
        max_entries: int = 5000,
        ttl: Optional[int] = 86400 * 7,  # 默认缓存一周
        similarity_method: str = "hybrid",
    ):
        """
        初始化缓存管理器

        Args:
            cache_dir: 缓存存储目录
            enable_semantic_cache: 是否启用语义缓存
            semantic_threshold: 语义相似度阈值
            max_entries: 最大缓存条目数
            ttl: 缓存生存时间(秒)，None表示永不过期
            similarity_method: 相似度计算方法 (embedding, lexical, hybrid, context)
        """
        self.cache_dir = cache_dir or os.path.join(os.path.dirname(__file__), "../../../data/cache")
        os.makedirs(self.cache_dir, exist_ok=True)

        self.enable_semantic_cache = enable_semantic_cache

        # 转换相似度方法
        sim_method = SimilarityMethod.HYBRID  # 默认
        if similarity_method == "embedding":
            sim_method = SimilarityMethod.EMBEDDING
        elif similarity_method == "lexical":
            sim_method = SimilarityMethod.LEXICAL
        elif similarity_method == "context":
            sim_method = SimilarityMethod.CONTEXT

        # 初始化语义缓存
        self.semantic_cache = None
        if enable_semantic_cache:
            self.semantic_cache = SemanticCache(
                cache_dir=os.path.join(self.cache_dir, "semantic"),
                similarity_threshold=semantic_threshold,
                max_entries=max_entries,
                similarity_method=sim_method,
                ttl=ttl,
                preload=True,
                auto_save=True,
            )

        # 缓存统计
        self.stats = {
            "requests": 0,
            "hits": 0,
            "misses": 0,
            "save_operations": 0,
            "last_cleanup": time.time(),
        }

        logger.info(
            f"缓存管理器初始化完成，语义缓存: {'启用' if enable_semantic_cache else '禁用'}"
        )

    def get(
        self, key: str, model: Optional[str] = None, context: Optional[Dict[str, Any]] = None
    ) -> Optional[Dict[str, Any]]:
        """
        获取缓存的响应

        Args:
            key: 查询文本或键
            model: 模型名称
            context: 查询上下文

        Returns:
            缓存的响应，如果未命中则返回None
        """
        self.stats["requests"] += 1

        # 使用语义缓存
        if self.enable_semantic_cache and self.semantic_cache:
            entry = self.semantic_cache.get(key, model, context)

            if entry:
                self.stats["hits"] += 1

                # 构建响应
                response = {
                    "content": entry.response,
                    "cached": True,
                    "model": entry.model,
                    "metadata": entry.metadata,
                }

                return response

        # 未命中
        self.stats["misses"] += 1
        return None

    def put(
        self,
        key: str,
        response: str,
        model: Optional[str] = None,
        token_count: int = 0,
        metadata: Optional[Dict[str, Any]] = None,
        context: Optional[Dict[str, Any]] = None,
        tags: Optional[List[str]] = None,
    ) -> bool:
        """
        将响应添加到缓存

        Args:
            key: 查询文本或键
            response: AI响应
            model: 模型名称
            token_count: 响应使用的token数量
            metadata: 额外元数据
            context: 查询上下文
            tags: 标签列表

        Returns:
            是否成功
        """
        success = False

        # 使用语义缓存
        if self.enable_semantic_cache and self.semantic_cache:
            cache_key = self.semantic_cache.put(
                key, response, model, token_count, metadata, context, tags
            )
            success = bool(cache_key)

        if success:
            self.stats["save_operations"] += 1

        return success

    def update(
        self,
        key: str,
        response: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        tags: Optional[List[str]] = None,
    ) -> bool:
        """
        更新缓存条目

        Args:
            key: 缓存键
            response: 新的响应内容
            metadata: 新的元数据
            tags: 新的标签列表

        Returns:
            是否成功
        """
        success = False

        # 使用语义缓存
        if self.enable_semantic_cache and self.semantic_cache:
            success = self.semantic_cache.update(key, response, metadata, tags)

        return success

    def invalidate(self, key: str, context: Optional[Dict[str, Any]] = None) -> bool:
        """
        使特定查询的缓存失效

        Args:
            key: 查询文本或键
            context: 查询上下文

        Returns:
            是否成功
        """
        success = False

        # 使用语义缓存
        if self.enable_semantic_cache and self.semantic_cache:
            success = self.semantic_cache.invalidate(key, context)

        return success

    def invalidate_pattern(self, pattern: str) -> int:
        """
        使匹配模式的所有缓存条目失效

        Args:
            pattern: 模式字符串

        Returns:
            失效的条目数
        """
        count = 0

        # 使用语义缓存
        if self.enable_semantic_cache and self.semantic_cache:
            count = self.semantic_cache.invalidate_by_pattern(pattern)

        return count

    def search(
        self, query: str, model: Optional[str] = None, tags: Optional[List[str]] = None
    ) -> List[Dict[str, Any]]:
        """
        搜索缓存条目

        Args:
            query: 搜索查询
            model: 模型名称过滤
            tags: 标签过滤

        Returns:
            匹配的缓存条目列表
        """
        results = []

        # 使用语义缓存
        if self.enable_semantic_cache and self.semantic_cache:
            if tags:
                # 按标签搜索
                entries = self.semantic_cache.search_by_tags(tags, model)

                # 进一步按查询过滤
                if query:
                    entries = [e for e in entries if query.lower() in e.query.lower()]
            else:
                # 按查询搜索
                entries = self.semantic_cache.search_by_query(query, model)

            # 转换为通用格式
            for entry in entries:
                results.append(
                    {
                        "query": entry.query,
                        "response": entry.response,
                        "model": entry.model,
                        "created_at": entry.created_at,
                        "metadata": entry.metadata,
                        "tags": list(entry.tags),
                    }
                )

        return results

    def clear(self) -> bool:
        """
        清空缓存

        Returns:
            是否成功
        """
        success = False

        # 使用语义缓存
        if self.enable_semantic_cache and self.semantic_cache:
            self.semantic_cache.clear()
            success = True

            # 重置统计
            self.stats = {
                "requests": 0,
                "hits": 0,
                "misses": 0,
                "save_operations": 0,
                "last_cleanup": time.time(),
            }

        return success

    def get_stats(self) -> Dict[str, Any]:
        """
        获取缓存统计信息

        Returns:
            统计信息字典
        """
        stats = self.stats.copy()

        # 计算命中率
        if stats["requests"] > 0:
            stats["hit_rate"] = stats["hits"] / stats["requests"]
        else:
            stats["hit_rate"] = 0.0

        # 添加语义缓存统计
        if self.enable_semantic_cache and self.semantic_cache:
            semantic_stats = self.semantic_cache.get_stats()
            stats["semantic_cache"] = semantic_stats

        return stats

    def optimize(self) -> Dict[str, Any]:
        """
        优化缓存性能

        Returns:
            优化结果
        """
        results = {"optimized": False, "actions": []}

        # 使用语义缓存
        if self.enable_semantic_cache and self.semantic_cache:
            # 任何可能的优化操作都可以在这里添加
            # 例如，重建索引，清理过期条目等

            # 重置统计信息
            self.stats["last_cleanup"] = time.time()

            results["optimized"] = True
            results["actions"].append("刷新缓存统计")

        return results
