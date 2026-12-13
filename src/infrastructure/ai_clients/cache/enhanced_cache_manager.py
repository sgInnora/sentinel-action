"""
增强缓存管理器
--------------

提供高效的缓存管理功能，支持分层缓存、预取、批量操作和自适应缓存策略
"""

import hashlib
import heapq
import json
import logging
import os
import pickle
import threading
import time
import traceback
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Generic, List, Optional, Set, Tuple, TypeVar, Union

# 导入基本缓存管理器
from .cache_manager import CacheManager
from .semantic_cache import SemanticCache, SimilarityMethod


# 设置日志
logger = logging.getLogger(__name__)

# 类型变量，用于泛型缓存
T = TypeVar("T")
K = TypeVar("K")
V = TypeVar("V")


class CacheLevel(Enum):
    """缓存级别枚举"""

    L1 = 1  # 一级缓存 (内存)
    L2 = 2  # 二级缓存 (磁盘)
    L3 = 3  # 三级缓存 (远程/分布式)


class CacheStrategy(Enum):
    """缓存策略枚举"""

    LRU = "lru"  # 最近最少使用
    LFU = "lfu"  # 最不经常使用
    FIFO = "fifo"  # 先进先出
    ADAPTIVE = "adaptive"  # 自适应策略
    TTL = "ttl"  # 基于生存时间
    WEIGHT = "weight"  # 权重策略


@dataclass
class CacheStats:
    """缓存统计信息"""

    total_requests: int = 0
    hits: int = 0
    misses: int = 0
    hit_ratio: float = 0.0
    mean_access_time: float = 0.0
    size_bytes: int = 0
    entry_count: int = 0
    evictions: int = 0
    last_eviction_time: float = 0.0
    last_cleanup_time: float = 0.0


@dataclass
class CacheEntry[T]:
    """通用缓存条目"""

    key: str
    value: T
    created_at: float = field(default_factory=time.time)
    last_accessed: float = field(default_factory=time.time)
    access_count: int = 0
    size_bytes: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)
    ttl: Optional[float] = None

    def is_expired(self, current_time: Optional[float] = None) -> bool:
        """检查条目是否已过期"""
        if self.ttl is None:
            return False

        now = current_time or time.time()
        return (now - self.created_at) > self.ttl

    def access(self) -> None:
        """记录访问"""
        self.last_accessed = time.time()
        self.access_count += 1


class CacheLayer[K, V]:
    """缓存层基类"""

    def __init__(
        self,
        level: CacheLevel,
        max_size: int,
        ttl: Optional[float] = None,
        strategy: CacheStrategy = CacheStrategy.LRU,
    ):
        """
        初始化缓存层

        Args:
            level: 缓存级别
            max_size: 最大缓存条目数
            ttl: 默认条目生存时间(秒)
            strategy: 缓存淘汰策略
        """
        self.level = level
        self.max_size = max_size
        self.ttl = ttl
        self.strategy = strategy
        self.entries: Dict[K, CacheEntry[V]] = {}
        self.lock = threading.RLock()

        # 统计信息
        self.stats = CacheStats()

        # 对于LRU和LFU策略，维护额外的数据结构
        self._access_order: List[K] = []  # 用于LRU
        self._access_frequency: Counter = Counter()  # 用于LFU

        logger.info(f"初始化 {level.name} 级缓存层，策略: {strategy.name}，最大条目数: {max_size}")

    def get(self, key: K) -> Optional[V]:
        """
        从缓存获取数据

        Args:
            key: 缓存键

        Returns:
            缓存的值，如果不存在则返回None
        """
        start_time = time.time()
        self.stats.total_requests += 1

        with self.lock:
            if key not in self.entries:
                self.stats.misses += 1
                return None

            entry = self.entries[key]

            # 检查是否过期
            if entry.is_expired():
                # 过期，从缓存中删除
                self._remove_entry(key)
                self.stats.misses += 1
                return None

            # 记录访问
            entry.access()

            # 更新访问顺序(LRU)
            if self.strategy == CacheStrategy.LRU and key in self._access_order:
                self._access_order.remove(key)
                self._access_order.append(key)

            # 更新访问频率(LFU)
            if self.strategy == CacheStrategy.LFU:
                self._access_frequency[key] += 1

            # 更新统计信息
            self.stats.hits += 1
            access_time = time.time() - start_time
            self.stats.mean_access_time = (
                self.stats.mean_access_time * (self.stats.hits - 1) + access_time
            ) / self.stats.hits

            # 更新命中率
            self.stats.hit_ratio = self.stats.hits / self.stats.total_requests

            return entry.value

    def put(
        self,
        key: K,
        value: V,
        ttl: Optional[float] = None,
        metadata: Optional[Dict[str, Any]] = None,
        size_bytes: int = 0,
    ) -> bool:
        """
        将数据放入缓存

        Args:
            key: 缓存键
            value: 缓存值
            ttl: 条目生存时间(秒)，覆盖默认值
            metadata: 条目元数据
            size_bytes: 条目大小(字节)

        Returns:
            是否成功
        """
        with self.lock:
            # 如果达到最大条目数且键不存在，需要淘汰
            if len(self.entries) >= self.max_size and key not in self.entries:
                self._evict_entries()

            # 创建或更新条目
            if key in self.entries:
                # 更新现有条目
                entry = self.entries[key]
                old_size = entry.size_bytes
                entry.value = value
                entry.created_at = time.time()  # 重置创建时间
                entry.ttl = ttl if ttl is not None else self.ttl
                if metadata:
                    entry.metadata.update(metadata)
                entry.size_bytes = size_bytes

                # 更新缓存大小统计
                self.stats.size_bytes = self.stats.size_bytes - old_size + size_bytes
            else:
                # 创建新条目
                entry = CacheEntry(
                    key=key,
                    value=value,
                    created_at=time.time(),
                    ttl=ttl if ttl is not None else self.ttl,
                    metadata=metadata or {},
                    size_bytes=size_bytes,
                )
                self.entries[key] = entry

                # 更新访问顺序(LRU)
                if self.strategy == CacheStrategy.LRU:
                    self._access_order.append(key)

                # 更新访问频率(LFU)
                if self.strategy == CacheStrategy.LFU:
                    self._access_frequency[key] = 0

                # 更新统计信息
                self.stats.entry_count = len(self.entries)
                self.stats.size_bytes += size_bytes

            return True

    def delete(self, key: K) -> bool:
        """
        从缓存中删除条目

        Args:
            key: 缓存键

        Returns:
            是否成功
        """
        with self.lock:
            if key not in self.entries:
                return False

            return self._remove_entry(key)

    def clear(self) -> None:
        """清空缓存"""
        with self.lock:
            self.entries.clear()
            self._access_order.clear()
            self._access_frequency.clear()

            # 重置统计信息
            self.stats = CacheStats()

            logger.info(f"已清空 {self.level.name} 级缓存")

    def _remove_entry(self, key: K) -> bool:
        """从缓存中删除条目 (内部方法，调用前必须持有锁)"""
        if key not in self.entries:
            return False

        # 更新统计信息
        entry = self.entries[key]
        self.stats.size_bytes -= entry.size_bytes

        # 删除条目
        del self.entries[key]

        # 更新访问顺序(LRU)
        if self.strategy == CacheStrategy.LRU and key in self._access_order:
            self._access_order.remove(key)

        # 更新访问频率(LFU)
        if self.strategy == CacheStrategy.LFU and key in self._access_frequency:
            del self._access_frequency[key]

        # 更新统计信息
        self.stats.entry_count = len(self.entries)

        return True

    def _evict_entries(self, count: int = 1) -> int:
        """
        淘汰缓存条目 (内部方法，调用前必须持有锁)

        Args:
            count: 要淘汰的条目数

        Returns:
            实际淘汰的条目数
        """
        if not self.entries:
            return 0

        evicted = 0

        # 基于选定的策略淘汰条目
        if self.strategy == CacheStrategy.LRU:
            # LRU: 淘汰最久未使用的条目
            while evicted < count and self._access_order:
                key = self._access_order[0]  # 最前面的是最久未使用的
                if self._remove_entry(key):
                    evicted += 1

        elif self.strategy == CacheStrategy.LFU:
            # LFU: 淘汰使用频率最低的条目
            while evicted < count and self._access_frequency:
                # 找到使用频率最低的条目
                key = self._access_frequency.most_common()[-(evicted + 1)][0]
                if self._remove_entry(key):
                    evicted += 1

        elif self.strategy == CacheStrategy.FIFO:
            # FIFO: 淘汰最早创建的条目
            oldest_keys = sorted(self.entries.keys(), key=lambda k: self.entries[k].created_at)[
                :count
            ]

            for key in oldest_keys:
                if self._remove_entry(key):
                    evicted += 1

        elif self.strategy == CacheStrategy.TTL:
            # TTL: 淘汰最接近过期的条目
            now = time.time()
            keys_by_expiry = [
                (k, e.created_at + (e.ttl or float("inf"))) for k, e in self.entries.items()
            ]
            keys_by_expiry.sort(key=lambda x: x[1])  # 按过期时间排序

            for key, _ in keys_by_expiry[:count]:
                if self._remove_entry(key):
                    evicted += 1

        elif self.strategy == CacheStrategy.WEIGHT:
            # 权重策略: 结合大小、年龄和访问频率
            now = time.time()
            weighted_keys = []

            for key, entry in self.entries.items():
                # 计算权重: 大小越大、越老、访问越少，权重越高(越优先淘汰)
                age_factor = (now - entry.created_at) / (60 * 60)  # 小时
                size_factor = entry.size_bytes / 1024  # KB
                access_factor = 1.0 / (entry.access_count + 1)

                weight = (age_factor * 0.3) + (size_factor * 0.4) + (access_factor * 0.3)
                weighted_keys.append((key, weight))

            # 按权重降序排序
            weighted_keys.sort(key=lambda x: x[1], reverse=True)

            for key, _ in weighted_keys[:count]:
                if self._remove_entry(key):
                    evicted += 1

        elif self.strategy == CacheStrategy.ADAPTIVE:
            # 自适应策略: 根据命中率自动选择LRU或LFU
            if self.stats.hit_ratio > 0.75:
                # 高命中率，使用LFU
                if self._access_frequency:
                    key = self._access_frequency.most_common()[-(evicted + 1)][0]
                    if self._remove_entry(key):
                        evicted += 1
            else:
                # 低命中率，使用LRU
                if self._access_order:
                    key = self._access_order[0]
                    if self._remove_entry(key):
                        evicted += 1

        # 更新统计信息
        if evicted > 0:
            self.stats.evictions += evicted
            self.stats.last_eviction_time = time.time()

        return evicted

    def cleanup(self) -> int:
        """
        清理过期条目

        Returns:
            清理的条目数
        """
        now = time.time()
        cleaned = 0

        with self.lock:
            # 找出所有过期条目的键
            expired_keys = [key for key, entry in self.entries.items() if entry.is_expired(now)]

            # 删除过期条目
            for key in expired_keys:
                if self._remove_entry(key):
                    cleaned += 1

            # 更新统计信息
            if cleaned > 0:
                self.stats.last_cleanup_time = now

        return cleaned

    def get_stats(self) -> CacheStats:
        """获取统计信息"""
        with self.lock:
            return self.stats


class EnhancedCacheManager:
    """
    增强缓存管理器

    提供分层缓存、预取、批量操作和自适应缓存策略
    """

    def __init__(
        self,
        cache_dir: Optional[str] = None,
        enable_semantic_cache: bool = True,
        semantic_threshold: float = 0.85,
        enable_prefetch: bool = True,
        prefetch_threshold: float = 0.7,
        l1_max_entries: int = 1000,  # L1（内存）缓存最大条目数
        l2_max_entries: int = 10000,  # L2（磁盘）缓存最大条目数
        l1_ttl: Optional[float] = 3600,  # L1缓存默认TTL (1小时)
        l2_ttl: Optional[float] = 86400 * 7,  # L2缓存默认TTL (1周)
        l1_strategy: CacheStrategy = CacheStrategy.LRU,
        l2_strategy: CacheStrategy = CacheStrategy.WEIGHT,
        persistence_interval: float = 300,  # 持久化间隔(秒)
        cleanup_interval: float = 1800,  # 清理间隔(秒)
        executor_threads: int = 4,
    ):
        """
        初始化增强缓存管理器

        Args:
            cache_dir: 缓存目录
            enable_semantic_cache: 是否启用语义缓存
            semantic_threshold: 语义相似度阈值
            enable_prefetch: 是否启用预取
            prefetch_threshold: 预取相似度阈值
            l1_max_entries: L1缓存最大条目数
            l2_max_entries: L2缓存最大条目数
            l1_ttl: L1缓存默认TTL (秒)
            l2_ttl: L2缓存默认TTL (秒)
            l1_strategy: L1缓存淘汰策略
            l2_strategy: L2缓存淘汰策略
            persistence_interval: 持久化间隔(秒)
            cleanup_interval: 清理间隔(秒)
            executor_threads: 异步执行线程数
        """
        self.cache_dir = cache_dir or os.path.join(os.path.dirname(__file__), "../../../data/cache")
        os.makedirs(self.cache_dir, exist_ok=True)

        # 缓存目录结构
        self.l1_cache_dir = os.path.join(self.cache_dir, "l1_cache")
        self.l2_cache_dir = os.path.join(self.cache_dir, "l2_cache")
        self.semantic_cache_dir = os.path.join(self.cache_dir, "semantic_cache")
        os.makedirs(self.l1_cache_dir, exist_ok=True)
        os.makedirs(self.l2_cache_dir, exist_ok=True)
        os.makedirs(self.semantic_cache_dir, exist_ok=True)

        # 基本配置
        self.enable_semantic_cache = enable_semantic_cache
        self.semantic_threshold = semantic_threshold
        self.enable_prefetch = enable_prefetch
        self.prefetch_threshold = prefetch_threshold

        # 初始化缓存层
        self.l1_cache = CacheLayer(
            level=CacheLevel.L1, max_size=l1_max_entries, ttl=l1_ttl, strategy=l1_strategy
        )

        self.l2_cache = CacheLayer(
            level=CacheLevel.L2, max_size=l2_max_entries, ttl=l2_ttl, strategy=l2_strategy
        )

        # 线程池，用于异步缓存操作
        self.executor = ThreadPoolExecutor(max_workers=executor_threads)

        # 语义缓存
        self.semantic_cache = None
        if enable_semantic_cache:
            self.semantic_cache = SemanticCache(
                cache_dir=self.semantic_cache_dir,
                similarity_threshold=semantic_threshold,
                max_entries=l2_max_entries // 2,  # 语义缓存条目数限制为L2的一半
                ttl=l2_ttl,
                preload=True,
                auto_save=False,  # 我们会通过持久化线程控制保存
            )

        # 定时任务
        self.persistence_interval = persistence_interval
        self.cleanup_interval = cleanup_interval
        self.lock = threading.RLock()

        # 最近访问的查询
        self.recent_queries = []
        self.max_recent_queries = 100

        # 启动后台任务
        self._start_background_tasks()

        logger.info(
            f"增强缓存管理器初始化完成，语义缓存: {'启用' if enable_semantic_cache else '禁用'}"
        )

    def _start_background_tasks(self) -> None:
        """启动后台任务"""

        # 持久化任务
        def persistence_task() -> None:
            while True:
                try:
                    time.sleep(self.persistence_interval)
                    self._persist_caches()
                except Exception as e:
                    logger.error(f"持久化任务出错: {e}")
                    traceback.print_exc()

        # 清理任务
        def cleanup_task() -> None:
            while True:
                try:
                    time.sleep(self.cleanup_interval)
                    self._cleanup_caches()
                except Exception as e:
                    logger.error(f"清理任务出错: {e}")
                    traceback.print_exc()

        # 启动线程
        threading.Thread(target=persistence_task, daemon=True).start()
        threading.Thread(target=cleanup_task, daemon=True).start()

        logger.info("缓存后台任务已启动")

    def _persist_caches(self) -> None:
        """持久化缓存到磁盘"""
        try:
            logger.debug("开始持久化缓存...")

            # 持久化L1缓存
            l1_cache_file = os.path.join(self.l1_cache_dir, "l1_cache.pkl")
            with open(l1_cache_file, "wb") as f:
                pickle.dump(
                    {
                        "entries": self.l1_cache.entries,
                        "access_order": self.l1_cache._access_order,
                        "access_frequency": self.l1_cache._access_frequency,
                        "stats": self.l1_cache.stats,
                    },
                    f,
                )

            # 持久化L2缓存
            l2_cache_file = os.path.join(self.l2_cache_dir, "l2_cache.pkl")
            with open(l2_cache_file, "wb") as f:
                pickle.dump(
                    {
                        "entries": self.l2_cache.entries,
                        "access_order": self.l2_cache._access_order,
                        "access_frequency": self.l2_cache._access_frequency,
                        "stats": self.l2_cache.stats,
                    },
                    f,
                )

            # 持久化语义缓存
            if self.semantic_cache:
                # 使用语义缓存自己的持久化方法
                self.semantic_cache._save_cache()

            logger.debug("缓存持久化完成")

        except Exception as e:
            logger.error(f"持久化缓存时出错: {e}")
            traceback.print_exc()

    def _cleanup_caches(self) -> None:
        """清理过期缓存条目"""
        try:
            logger.debug("开始清理缓存...")

            # 清理L1缓存
            l1_cleaned = self.l1_cache.cleanup()
            if l1_cleaned > 0:
                logger.info(f"已从L1缓存清理 {l1_cleaned} 条过期条目")

            # 清理L2缓存
            l2_cleaned = self.l2_cache.cleanup()
            if l2_cleaned > 0:
                logger.info(f"已从L2缓存清理 {l2_cleaned} 条过期条目")

            # 清理语义缓存
            if self.semantic_cache:
                semantic_cleaned = self.semantic_cache._cleanup_expired()
                if semantic_cleaned > 0:
                    logger.info(f"已从语义缓存清理 {semantic_cleaned} 条过期条目")

            logger.debug("缓存清理完成")

        except Exception as e:
            logger.error(f"清理缓存时出错: {e}")
            traceback.print_exc()

    def _compute_key(self, key: str, context: Optional[Dict[str, Any]] = None) -> str:
        """
        计算缓存键

        Args:
            key: 原始键
            context: 上下文信息

        Returns:
            缓存键
        """
        # 对于简单字符串键，直接使用
        if context is None:
            return key

        # 包含上下文的键需要计算哈希
        context_str = json.dumps(context, sort_keys=True)
        hash_input = f"{key}:{context_str}"
        return hashlib.md5(hash_input.encode()).hexdigest()  # nosec B324

    def _prefetch_similar(self, query: str, model: Optional[str] = None) -> None:
        """
        预取与查询相似的条目

        Args:
            query: 查询文本
            model: 模型名称
        """
        if not self.enable_prefetch or not self.semantic_cache:
            return

        def _do_prefetch() -> None:
            try:
                # 在语义缓存中查找相似查询
                similar_entries = self.semantic_cache.search_by_query(query, model)

                # 过滤结果，只保留高于阈值的条目
                if not similar_entries:
                    return

                # 计算每个条目的相似度
                similarities = []
                for entry in similar_entries:
                    # 使用查询嵌入计算相似度
                    if entry.embedding:
                        query_embedding = self.semantic_cache._compute_embedding(query)
                        if query_embedding:
                            sim = self.semantic_cache._compute_embedding_similarity(
                                query_embedding, entry.embedding
                            )
                            similarities.append((entry, sim))

                # 按相似度排序
                similarities.sort(key=lambda x: x[1], reverse=True)

                # 预取相似度高于阈值的条目
                prefetched = 0
                for entry, sim in similarities:
                    if sim >= self.prefetch_threshold and sim < self.semantic_threshold:
                        # 添加到L1缓存，但使用较短的TTL
                        key = self._compute_key(entry.query)
                        value = {
                            "content": entry.response,
                            "cached": True,
                            "model": entry.model,
                            "metadata": entry.metadata,
                            "similarity": sim,
                        }

                        # 估算大小
                        size_bytes = (
                            len(entry.query) + len(entry.response) + len(json.dumps(entry.metadata))
                        )

                        # 使用更短的TTL
                        ttl = 600  # 10分钟

                        self.l1_cache.put(
                            key=key,
                            value=value,
                            ttl=ttl,
                            metadata={"prefetched": True, "similarity": sim},
                            size_bytes=size_bytes,
                        )

                        prefetched += 1

                        # 最多预取5个条目
                        if prefetched >= 5:
                            break

                if prefetched > 0:
                    logger.debug(f"已预取 {prefetched} 个相似结果到L1缓存")

            except Exception as e:
                logger.error(f"预取缓存时出错: {e}")

        # 在线程池中异步执行预取
        self.executor.submit(_do_prefetch)

    def get(
        self, key: str, model: Optional[str] = None, context: Optional[Dict[str, Any]] = None
    ) -> Optional[Dict[str, Any]]:
        """
        获取缓存条目

        Args:
            key: 查询文本或键
            model: 模型名称
            context: 查询上下文

        Returns:
            缓存结果，如果未命中则返回None
        """
        # 更新最近查询
        with self.lock:
            if len(self.recent_queries) >= self.max_recent_queries:
                self.recent_queries.pop(0)  # 移除最旧的查询
            self.recent_queries.append((key, model, context))

        # 计算缓存键
        cache_key = self._compute_key(key, context)

        # 尝试从L1缓存获取
        l1_result = self.l1_cache.get(cache_key)
        if l1_result:
            logger.debug(f"L1缓存命中: {key[:30]}...")

            # 触发相似查询预取
            if self.enable_prefetch:
                self._prefetch_similar(key, model)

            return l1_result

        # 尝试从L2缓存获取
        l2_result = self.l2_cache.get(cache_key)
        if l2_result:
            logger.debug(f"L2缓存命中: {key[:30]}...")

            # 将结果提升到L1缓存
            self.l1_cache.put(
                key=cache_key, value=l2_result, metadata={"promoted": True, "from": "l2_cache"}
            )

            # 触发相似查询预取
            if self.enable_prefetch:
                self._prefetch_similar(key, model)

            return l2_result

        # 尝试从语义缓存获取
        if self.enable_semantic_cache and self.semantic_cache:
            semantic_entry = self.semantic_cache.get(key, model, context)

            if semantic_entry:
                logger.debug(f"语义缓存命中: {key[:30]}...")

                # 构建响应
                response = {
                    "content": semantic_entry.response,
                    "cached": True,
                    "model": semantic_entry.model,
                    "metadata": semantic_entry.metadata,
                }

                # 将结果提升到L1和L2缓存
                self.l1_cache.put(
                    key=cache_key,
                    value=response,
                    metadata={"promoted": True, "from": "semantic_cache"},
                )

                self.l2_cache.put(
                    key=cache_key,
                    value=response,
                    metadata={"promoted": True, "from": "semantic_cache"},
                )

                return response

        # 触发相似查询预取
        if self.enable_prefetch:
            self._prefetch_similar(key, model)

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
        添加缓存条目

        Args:
            key: 查询文本或键
            response: 响应内容
            model: 模型名称
            token_count: 响应token数
            metadata: 元数据
            context: 查询上下文
            tags: 标签列表

        Returns:
            是否成功
        """
        # 计算缓存键
        cache_key = self._compute_key(key, context)

        # 构建缓存值
        value = {
            "content": response,
            "cached": True,
            "model": model,
            "token_count": token_count,
            "metadata": metadata or {},
        }

        # 估算大小
        size_bytes = len(key) + len(response) + len(json.dumps(metadata or {}))

        # 添加到L1缓存
        self.l1_cache.put(
            key=cache_key, value=value, metadata={"original": True}, size_bytes=size_bytes
        )

        # 添加到L2缓存
        self.l2_cache.put(
            key=cache_key, value=value, metadata={"original": True}, size_bytes=size_bytes
        )

        # 添加到语义缓存
        if self.enable_semantic_cache and self.semantic_cache:
            self.semantic_cache.put(key, response, model, token_count, metadata, context, tags)

        return True

    def put_many(self, items: List[Dict[str, Any]]) -> int:
        """
        批量添加缓存条目

        Args:
            items: 包含缓存条目信息的字典列表

        Returns:
            成功添加的条目数
        """
        success_count = 0

        for item in items:
            try:
                if self.put(
                    key=item.get("key", ""),
                    response=item.get("response", ""),
                    model=item.get("model"),
                    token_count=item.get("token_count", 0),
                    metadata=item.get("metadata"),
                    context=item.get("context"),
                    tags=item.get("tags"),
                ):
                    success_count += 1
            except Exception as e:
                logger.error(f"批量添加缓存条目时出错: {e}")

        return success_count

    def get_many(
        self,
        keys: List[str],
        model: Optional[str] = None,
        contexts: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Optional[Dict[str, Any]]]:
        """
        批量获取缓存条目

        Args:
            keys: 查询文本或键列表
            model: 模型名称
            contexts: 对应的上下文列表

        Returns:
            键到缓存结果的映射
        """
        results = {}

        # 确保contexts长度与keys相同
        if contexts and len(contexts) != len(keys):
            raise ValueError("contexts列表长度必须与keys相同")

        contexts = contexts or [None] * len(keys)

        for i, key in enumerate(keys):
            context = contexts[i]
            result = self.get(key, model, context)
            results[key] = result

        return results

    def invalidate(self, key: str, context: Optional[Dict[str, Any]] = None) -> bool:
        """
        使缓存条目失效

        Args:
            key: 查询文本或键
            context: 查询上下文

        Returns:
            是否成功
        """
        # 计算缓存键
        cache_key = self._compute_key(key, context)

        # 从各缓存层删除
        l1_success = self.l1_cache.delete(cache_key)
        l2_success = self.l2_cache.delete(cache_key)

        # 从语义缓存删除
        semantic_success = False
        if self.enable_semantic_cache and self.semantic_cache:
            semantic_success = self.semantic_cache.invalidate(key, context)

        return l1_success or l2_success or semantic_success

    def invalidate_pattern(self, pattern: str) -> int:
        """
        使匹配模式的所有缓存条目失效

        Args:
            pattern: 模式字符串

        Returns:
            失效的条目数
        """
        total_invalidated = 0

        try:
            # 使L1缓存条目失效
            l1_invalidated = 0
            for key in list(self.l1_cache.entries.keys()):
                # 尝试匹配原始键或模式
                entry = self.l1_cache.entries[key]
                original_key = entry.metadata.get("original_key", key)

                if pattern in original_key or pattern in key:
                    if self.l1_cache.delete(key):
                        l1_invalidated += 1

            # 使L2缓存条目失效
            l2_invalidated = 0
            for key in list(self.l2_cache.entries.keys()):
                # 尝试匹配原始键或模式
                entry = self.l2_cache.entries[key]
                original_key = entry.metadata.get("original_key", key)

                if pattern in original_key or pattern in key:
                    if self.l2_cache.delete(key):
                        l2_invalidated += 1

            # 使语义缓存条目失效
            semantic_invalidated = 0
            if self.enable_semantic_cache and self.semantic_cache:
                semantic_invalidated = self.semantic_cache.invalidate_by_pattern(pattern)

            total_invalidated = l1_invalidated + l2_invalidated + semantic_invalidated
            logger.info(
                f"已使 {total_invalidated} 条缓存条目失效 (L1: {l1_invalidated}, L2: {l2_invalidated}, 语义: {semantic_invalidated})"
            )

        except Exception as e:
            logger.error(f"使模式失效时出错: {e}")

        return total_invalidated

    def search(
        self,
        query: str,
        model: Optional[str] = None,
        tags: Optional[List[str]] = None,
        max_results: int = 100,
    ) -> List[Dict[str, Any]]:
        """
        搜索缓存条目

        Args:
            query: 搜索查询
            model: 模型名称过滤
            tags: 标签过滤
            max_results: 最大结果数

        Returns:
            匹配的缓存条目列表
        """
        results = []

        # 从语义缓存搜索
        if self.enable_semantic_cache and self.semantic_cache:
            # 按标签搜索
            if tags:
                semantic_results = self.semantic_cache.search_by_tags(tags, model)

                # 进一步按查询过滤
                if query:
                    semantic_results = [
                        e for e in semantic_results if query.lower() in e.query.lower()
                    ]
            else:
                # 按查询搜索
                semantic_results = self.semantic_cache.search_by_query(query, model)

            # 转换为通用格式
            for entry in semantic_results[:max_results]:
                results.append(
                    {
                        "query": entry.query,
                        "response": entry.response,
                        "model": entry.model,
                        "created_at": entry.created_at,
                        "metadata": entry.metadata,
                        "tags": list(entry.tags) if entry.tags else [],
                        "source": "semantic_cache",
                    }
                )

        # 补充搜索L1和L2缓存
        # 这些搜索相对简单，仅基于字符串匹配

        # 从L1缓存搜索
        l1_results = []
        for key, entry in self.l1_cache.entries.items():
            # 只对键进行简单匹配
            if query.lower() in key.lower():
                # 检查模型是否匹配
                value = entry.value
                entry_model = value.get("model") if isinstance(value, dict) else None

                if model and entry_model and model != entry_model:
                    continue

                result = {
                    "query": key,
                    "response": value.get("content") if isinstance(value, dict) else str(value),
                    "model": entry_model,
                    "created_at": entry.created_at,
                    "metadata": entry.metadata,
                    "tags": [],
                    "source": "l1_cache",
                }

                l1_results.append(result)

        # 从L2缓存搜索
        l2_results = []
        for key, entry in self.l2_cache.entries.items():
            # 检查该键是否已在L1结果中
            if any(r["query"] == key for r in l1_results):
                continue

            # 只对键进行简单匹配
            if query.lower() in key.lower():
                # 检查模型是否匹配
                value = entry.value
                entry_model = value.get("model") if isinstance(value, dict) else None

                if model and entry_model and model != entry_model:
                    continue

                result = {
                    "query": key,
                    "response": value.get("content") if isinstance(value, dict) else str(value),
                    "model": entry_model,
                    "created_at": entry.created_at,
                    "metadata": entry.metadata,
                    "tags": [],
                    "source": "l2_cache",
                }

                l2_results.append(result)

        # 合并并限制结果数量
        all_results = results + l1_results + l2_results
        if len(all_results) > max_results:
            all_results = all_results[:max_results]

        return all_results

    def clear(self) -> bool:
        """
        清空所有缓存

        Returns:
            是否成功
        """
        try:
            # 清空L1缓存
            self.l1_cache.clear()

            # 清空L2缓存
            self.l2_cache.clear()

            # 清空语义缓存
            if self.enable_semantic_cache and self.semantic_cache:
                self.semantic_cache.clear()

            # 清空最近查询
            with self.lock:
                self.recent_queries.clear()

            # 持久化空缓存
            self._persist_caches()

            logger.info("所有缓存已清空")
            return True

        except Exception as e:
            logger.error(f"清空缓存时出错: {e}")
            return False

    def get_stats(self) -> Dict[str, Any]:
        """
        获取缓存统计信息

        Returns:
            统计信息字典
        """
        stats = {
            "cache_levels": {
                "l1": self.l1_cache.get_stats().__dict__,
                "l2": self.l2_cache.get_stats().__dict__,
            },
            "total_entries": self.l1_cache.stats.entry_count + self.l2_cache.stats.entry_count,
            "total_size_bytes": self.l1_cache.stats.size_bytes + self.l2_cache.stats.size_bytes,
            "recent_queries_count": len(self.recent_queries),
            "config": {
                "enable_semantic_cache": self.enable_semantic_cache,
                "semantic_threshold": self.semantic_threshold,
                "enable_prefetch": self.enable_prefetch,
                "prefetch_threshold": self.prefetch_threshold,
                "l1_strategy": self.l1_cache.strategy.value,
                "l2_strategy": self.l2_cache.strategy.value,
            },
        }

        # 添加语义缓存统计
        if self.enable_semantic_cache and self.semantic_cache:
            semantic_stats = self.semantic_cache.get_stats()
            stats["semantic_cache"] = semantic_stats

            # 更新总条目数
            if "total_entries" in semantic_stats:
                stats["total_entries"] += semantic_stats.get("total_entries", 0)

        # 计算命中率和效率指标
        total_requests = self.l1_cache.stats.total_requests + self.l2_cache.stats.total_requests

        total_hits = self.l1_cache.stats.hits + self.l2_cache.stats.hits

        if total_requests > 0:
            stats["overall_hit_ratio"] = total_hits / total_requests
        else:
            stats["overall_hit_ratio"] = 0.0

        # 计算L1缓存效率
        l1_efficiency = 0.0
        if self.l1_cache.stats.total_requests > 0:
            l1_efficiency = self.l1_cache.stats.hits / self.l1_cache.stats.total_requests
        stats["l1_efficiency"] = l1_efficiency

        # 计算L2缓存效率
        l2_efficiency = 0.0
        if self.l2_cache.stats.total_requests > 0:
            l2_efficiency = self.l2_cache.stats.hits / self.l2_cache.stats.total_requests
        stats["l2_efficiency"] = l2_efficiency

        return stats

    def optimize(self) -> Dict[str, Any]:
        """
        优化缓存性能

        Returns:
            优化结果信息
        """
        result = {"optimized": True, "actions": []}

        try:
            # 清理过期条目
            l1_cleaned = self.l1_cache.cleanup()
            if l1_cleaned > 0:
                result["actions"].append(f"从L1缓存清理了 {l1_cleaned} 条过期条目")

            l2_cleaned = self.l2_cache.cleanup()
            if l2_cleaned > 0:
                result["actions"].append(f"从L2缓存清理了 {l2_cleaned} 条过期条目")

            if self.enable_semantic_cache and self.semantic_cache:
                semantic_cleaned = self.semantic_cache._cleanup_expired()
                if semantic_cleaned > 0:
                    result["actions"].append(f"从语义缓存清理了 {semantic_cleaned} 条过期条目")

            # 收集低效缓存项
            stats = self.get_stats()
            l1_efficiency = stats.get("l1_efficiency", 0)
            l2_efficiency = stats.get("l2_efficiency", 0)

            # 如果L1缓存效率低，考虑更改策略
            if l1_efficiency < 0.5 and self.l1_cache.strategy != CacheStrategy.ADAPTIVE:
                self.l1_cache.strategy = CacheStrategy.ADAPTIVE
                result["actions"].append("由于L1缓存效率低，将L1缓存策略更改为自适应")

            # 如果L2缓存效率低，考虑更改策略
            if l2_efficiency < 0.3 and self.l2_cache.strategy != CacheStrategy.WEIGHT:
                self.l2_cache.strategy = CacheStrategy.WEIGHT
                result["actions"].append("由于L2缓存效率低，将L2缓存策略更改为权重策略")

            # 持久化当前缓存状态
            self._persist_caches()
            result["actions"].append("持久化了当前缓存状态")

            logger.info("缓存优化完成")

        except Exception as e:
            logger.error(f"优化缓存时出错: {e}")
            result["optimized"] = False
            result["error"] = str(e)

        return result

    def __del__(self) -> None:
        """析构函数，清理资源"""
        try:
            # 持久化缓存
            self._persist_caches()

            # 关闭线程池
            self.executor.shutdown(wait=False)

            logger.info("缓存管理器资源已清理")
        except Exception as e:
            logger.warning(f"缓存管理器清理资源时出错: {e}")


# 创建单例实例
enhanced_cache_manager = None


def get_cache_manager(cache_dir: Optional[str] = None, **kwargs: Any) -> EnhancedCacheManager:
    """
    获取增强缓存管理器单例实例

    Args:
        cache_dir: 缓存目录
        **kwargs: 其他配置参数

    Returns:
        增强缓存管理器实例
    """
    global enhanced_cache_manager

    if enhanced_cache_manager is None:
        enhanced_cache_manager = EnhancedCacheManager(cache_dir=cache_dir, **kwargs)

    return enhanced_cache_manager
