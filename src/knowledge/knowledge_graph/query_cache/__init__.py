#!/usr/bin/env python3

"""
知识图谱查询缓存模块
------------------

提供高性能的查询缓存机制，用于优化知识图谱查询性能。
"""

from .cache_entry import CacheEntry
from .cache_key import CacheKey
from .cache_persistence import CachePersistence, PicklePersistence
from .cache_policy import CachePolicy, LFUCachePolicy, LRUCachePolicy, TTLCachePolicy
from .decorator import cached_query
from .query_cache import KnowledgeGraphQueryCache


__all__ = [
    "CacheKey",
    "CacheEntry",
    "CachePolicy",
    "LRUCachePolicy",
    "TTLCachePolicy",
    "LFUCachePolicy",
    "CachePersistence",
    "PicklePersistence",
    "KnowledgeGraphQueryCache",
    "cached_query",
]
