"""
关系推理引擎增强扩展模块

进一步扩展和优化关系推理引擎的功能，实现高级关系推理能力。
该模块实现了：
1. 传递关系推理的高级优化和路径控制
2. 对称关系推理的批量处理和自动类型检测
3. 增强型复合关系推理
4. 动态置信度调整机制
5. 增量推理与缓存管理
6. 基于向量相似度的关系推理
"""

import json
import logging
import math
import os
import threading
import time
import weakref
from collections import Counter, defaultdict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np

from ..graph_query import GraphQuery
from ..relation_manager import RelationManager, RelationQuery
from ..relation_model import Relationship, RelationType
from ..vector_storage import VectorStorageManager
from .relation_inference import RelationInferenceEngine
from .relation_inference_enhancement import EnhancedRelationInferenceEngine


# 配置日志
logger = logging.getLogger(__name__)


# One sweeper for every cache in the process.
#
# Each instance used to start its own background worker, so the worker count grew with the number of
# caches and exhausted `src/core/background.py`'s `MAX_LIVE_WORKERS` — after which the *next* service
# that needed a thread (the neo4j pool health check) was refused and silently never ran. A single
# sweeper over a weak registry keeps the count at one and still stops every sweep at `stop_all()`.
_CACHE_REGISTRY: "weakref.WeakSet[ThreadSafeLRUCache]" = weakref.WeakSet()
_SWEEPER_LOCK = threading.Lock()
_SWEEPER: Any = None
_SWEEP_INTERVAL = 30.0


def _sweep_all_caches(stop: threading.Event) -> None:
    """Sweep every registered cache until `stop` is set (the shared worker body)."""
    while not stop.is_set():
        for cache in list(_CACHE_REGISTRY):
            try:
                cache.sweep_once()
            except Exception:  # ratchet: broad-ok - one broken cache must not stop the others
                cache.cleanup_errors += 1
                logger.exception("lru sweep failed for %r", cache)
        if stop.wait(_SWEEP_INTERVAL):
            return


def _ensure_sweeper() -> None:
    global _SWEEPER
    with _SWEEPER_LOCK:
        if _SWEEPER is not None and getattr(_SWEEPER, "started", False):
            return
        from src.core.background import BackgroundWorker

        _SWEEPER = BackgroundWorker("lru-cleanup", _sweep_all_caches, interval=_SWEEP_INTERVAL)


@dataclass
class CacheEntry:
    """缓存条目"""

    data: Any
    expiration: float  # 过期时间戳
    access_count: int = 0
    last_access: float = field(default_factory=time.time)


class ThreadSafeLRUCache:
    """线程安全的LRU缓存"""

    def __init__(
        self, max_size: int = 1000, ttl: int = 3600, auto_clean_interval: int = 300
    ) -> None:
        """
        初始化线程安全的LRU缓存

        Args:
            max_size: 最大缓存条目数量
            ttl: 默认生存时间（秒）
            auto_clean_interval: 自动清理间隔（秒）
        """
        self.max_size = max_size
        self.default_ttl = ttl
        self.auto_clean_interval = auto_clean_interval
        self.cache = {}
        self.lock = threading.RLock()
        self.last_clean_time = time.time()
        # Counters instead of per-sweep log lines: the cleanup thread runs every
        # `auto_clean_interval` seconds for the life of the process.
        self.cleanup_evictions = 0
        self.cleanup_errors = 0

        # 自动清理交给**进程内共享**的 sweeper：每个实例各起一个线程会把
        # `src/core/background.py` 的 `MAX_LIVE_WORKERS` 吃满，随后别的服务（neo4j 健康检查）
        # 申请线程被拒，静默不跑。共享 sweeper 让线程数是 O(1) 而不是 O(实例)。
        _CACHE_REGISTRY.add(self)
        _ensure_sweeper()

        logger.debug(
            f"初始化LRU缓存，大小={max_size}，TTL={ttl}秒，自动清理间隔={auto_clean_interval}秒"
        )

    def get(self, key: str, default: Any = None) -> Any:
        """
        获取缓存值

        Args:
            key: 缓存键
            default: 默认值

        Returns:
            缓存值或默认值
        """
        with self.lock:
            now = time.time()

            # 检查是否存在且未过期
            if key in self.cache:
                entry = self.cache[key]
                if entry.expiration > now:
                    # 更新访问信息
                    entry.access_count += 1
                    entry.last_access = now
                    return entry.data
                # 已过期，移除
                del self.cache[key]

            return default

    def put(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        """
        设置缓存值

        Args:
            key: 缓存键
            value: 缓存值
            ttl: 生存时间（秒），None使用默认值
        """
        with self.lock:
            # 确定过期时间
            ttl = ttl if ttl is not None else self.default_ttl
            expiration = time.time() + ttl

            # 创建缓存条目
            entry = CacheEntry(data=value, expiration=expiration)

            # 添加到缓存
            self.cache[key] = entry

            # 如果超过最大大小，移除最少访问的条目
            if len(self.cache) > self.max_size:
                self._evict_lru_entries(1)

    def remove(self, key: str) -> bool:
        """
        移除缓存值

        Args:
            key: 缓存键

        Returns:
            是否成功移除
        """
        with self.lock:
            if key in self.cache:
                del self.cache[key]
                return True
            return False

    def clear(self) -> None:
        """清空缓存"""
        with self.lock:
            self.cache.clear()

    def _evict_lru_entries(self, count: int) -> int:
        """
        移除最少使用的缓存条目

        Args:
            count: 要移除的数量

        Returns:
            实际移除的数量
        """
        if not self.cache:
            return 0

        # 按访问次数和最后访问时间排序
        sorted_keys = sorted(
            self.cache.keys(), key=lambda k: (self.cache[k].access_count, self.cache[k].last_access)
        )

        # 移除指定数量的条目
        evict_count = min(count, len(sorted_keys))
        for i in range(evict_count):
            del self.cache[sorted_keys[i]]

        return evict_count

    def sweep_once(self) -> int:
        """Drop expired entries once and return how many were removed."""
        with self.lock:
            now = time.time()
            expired_keys = [k for k, v in self.cache.items() if v.expiration <= now]
            for key in expired_keys:
                del self.cache[key]
            self.cleanup_evictions += len(expired_keys)
        if expired_keys:
            logger.debug(
                "lru cleanup removed %d expired entr(ies); size=%d",
                len(expired_keys),
                len(self.cache),
            )
        return len(expired_keys)

    def _auto_cleanup(self, stop: "threading.Event | None" = None) -> None:
        """自动清理过期缓存（受管后台工作线程体）。

        两个约束都是被全量测试逼出来的，不是风格偏好：

        - **必须等**。原实现 `while not stop.is_set()` 里没有任何等待，一次清理只要几微秒，等于
          一个忙等自旋：每个实例每轮都打两条 debug 日志。8 个 worker 里累积到 6+ 个这样的线程
          时，它们会挤在 `logging` 的模块级锁上，和 pytest 的捕获互锁——实测整块测试停住 10 分钟
          不动，`--faulthandler_timeout` 打出来的栈是 `logging/__init__.py:1497 in debug`。
        - **少打日志**。缓存状态是稳定的，只在真的有条目被清掉或出错时记一行，其余走计数。
        """
        stop = stop or threading.Event()
        interval = max(float(self.auto_clean_interval or 0), 0.5)
        while not stop.is_set():
            try:
                self.sweep_once()
            except Exception as e:
                # Reported, not swallowed: the worker keeps running but the failure is visible.
                self.cleanup_errors += 1
                logger.error(f"自动清理缓存出错: {e}")
            if stop.wait(interval):
                return

    def get_stats(self) -> Dict[str, Any]:
        """
        获取缓存统计信息

        Returns:
            统计信息
        """
        with self.lock:
            now = time.time()
            total_entries = len(self.cache)
            expired_entries = sum(1 for entry in self.cache.values() if entry.expiration <= now)

            # 计算平均访问次数
            avg_access_count = 0
            if total_entries > 0:
                avg_access_count = (
                    sum(entry.access_count for entry in self.cache.values()) / total_entries
                )

            # 计算最早和最晚过期时间
            expiration_times = [entry.expiration for entry in self.cache.values()]
            earliest_expiration = min(expiration_times) if expiration_times else 0
            latest_expiration = max(expiration_times) if expiration_times else 0

            return {
                "total_entries": total_entries,
                "expired_entries": expired_entries,
                "valid_entries": total_entries - expired_entries,
                "avg_access_count": avg_access_count,
                "earliest_expiration": earliest_expiration - now,
                "latest_expiration": latest_expiration - now,
                "max_size": self.max_size,
                "utilization": total_entries / self.max_size if self.max_size > 0 else 0,
            }


class RelationInferenceEnhancer:
    """
    关系推理增强器

    包装并增强现有的关系推理引擎，添加高级功能。
    """

    def __init__(
        self,
        base_engine: RelationInferenceEngine,
        vector_storage: Optional[VectorStorageManager] = None,
        config: Dict[str, Any] = None,
    ):
        """
        初始化关系推理增强器

        Args:
            base_engine: 基础关系推理引擎
            vector_storage: 向量存储管理器
            config: 配置参数
        """
        self.base_engine = base_engine
        self.relation_manager = base_engine.relation_manager
        self.graph_query = base_engine.graph_query
        self.vector_storage = vector_storage
        self.config = config or {}

        # 初始化增强型引擎
        if isinstance(base_engine, EnhancedRelationInferenceEngine):
            # 如果已经是增强型引擎，直接使用
            self.enhanced_engine = base_engine
        else:
            # 否则创建增强型引擎
            self.enhanced_engine = EnhancedRelationInferenceEngine(base_engine)

        # 初始化缓存
        cache_config = self.config.get("cache", {})
        self.inference_cache = ThreadSafeLRUCache(
            max_size=cache_config.get("max_size", 10000),
            ttl=cache_config.get("ttl", 3600),
            auto_clean_interval=cache_config.get("auto_clean_interval", 300),
        )

        # 缓存统计
        self.cache_stats = {"hits": 0, "misses": 0, "stores": 0}

        # 向量相似度阈值
        self.vector_similarity_threshold = self.config.get("vector_similarity_threshold", 0.7)

        # 配置
        self.enable_transitive_optimization = self.config.get(
            "enable_transitive_optimization", True
        )
        self.enable_symmetric_batch_processing = self.config.get(
            "enable_symmetric_batch_processing", True
        )
        self.enable_composite_enhancement = self.config.get("enable_composite_enhancement", True)
        self.enable_dynamic_confidence = self.config.get("enable_dynamic_confidence", True)
        self.enable_incremental_inference = self.config.get("enable_incremental_inference", True)
        self.enable_vector_similarity = self.config.get("enable_vector_similarity", True)

        # 日志
        logger.info("关系推理增强器初始化完成")

    def infer_relations(
        self,
        graph_data: List[Tuple[str, str, str]],
        entity_pairs: Optional[List[Tuple[str, str]]] = None,
    ) -> List[Tuple[str, str, str, float, str]]:
        """
        推断关系

        基于图数据推断新的关系。

        Args:
            graph_data: 图数据，格式为(source, relation, target)三元组列表
            entity_pairs: 可选的实体对列表，用于限定推理范围

        Returns:
            推断结果列表，格式为(source, relation, target, confidence, explanation)
        """
        # 计算缓存键
        cache_key = self._compute_cache_key(graph_data, entity_pairs)

        # 检查缓存
        cached_result = self.inference_cache.get(cache_key)
        if cached_result:
            self.cache_stats["hits"] += 1
            logger.debug(f"缓存命中：{cache_key}")
            return cached_result

        self.cache_stats["misses"] += 1

        # 应用增强推理
        results = []

        # 1. 首先使用基础/增强引擎进行推理
        base_results = self.enhanced_engine.infer_relations(graph_data, entity_pairs)
        results.extend(base_results)

        # 2. 应用额外的增强
        # 传递关系优化
        if self.enable_transitive_optimization:
            transitive_results = self._apply_optimized_transitive_inference(
                graph_data, entity_pairs
            )
            results.extend(transitive_results)

        # 对称关系批量处理
        if self.enable_symmetric_batch_processing:
            symmetric_results = self._apply_batch_symmetric_inference(graph_data, entity_pairs)
            results.extend(symmetric_results)

        # 复合关系增强
        if self.enable_composite_enhancement:
            composite_results = self._apply_enhanced_composite_inference(graph_data, entity_pairs)
            results.extend(composite_results)

        # 基于向量相似度的关系推理
        if self.enable_vector_similarity and self.vector_storage:
            vector_results = self._apply_vector_similarity_inference(graph_data, entity_pairs)
            results.extend(vector_results)

        # 应用动态置信度调整
        if self.enable_dynamic_confidence:
            results = self._adjust_confidence_dynamically(results, graph_data)

        # 去重和合并
        unique_results = self._deduplicate_results(results)

        # 缓存结果
        self.inference_cache.put(cache_key, unique_results)
        self.cache_stats["stores"] += 1

        return unique_results

    def infer_new_relations(
        self,
        source_id: Optional[str] = None,
        max_depth: int = 2,
        min_confidence: float = 0.6,
        use_cache: bool = True,
        max_iterations: int = 3,
        enable_extended_inference: bool = False,
    ) -> List[Any]:
        """
        推理新的关系

        使用增强的推理方法，基于现有知识图谱推断可能存在的新关系。

        Args:
            source_id: 源实体ID，为None时对所有实体进行推理
            max_depth: 最大推理深度
            min_confidence: 最小置信度
            use_cache: 是否使用缓存结果
            max_iterations: 最大迭代次数
            enable_extended_inference: 是否启用扩展推理

        Returns:
            推理结果列表
        """
        # 计算缓存键
        if source_id and use_cache:
            cache_key = (
                f"enhanced_relation_inference_{source_id}_{max_depth}_{min_confidence}"
                f"_{max_iterations}_{enable_extended_inference}"
            )

            # 检查缓存
            cached_result = self.inference_cache.get(cache_key)
            if cached_result:
                self.cache_stats["hits"] += 1
                logger.debug(f"缓存命中：{cache_key}")
                return cached_result

            self.cache_stats["misses"] += 1

        # 基础引擎推理
        base_results = self.base_engine.infer_new_relations(
            source_id=source_id,
            max_depth=max_depth,
            min_confidence=min_confidence,
            use_cache=use_cache,
            max_iterations=max_iterations,
            enable_extended_inference=enable_extended_inference,
        )

        # 增强推理
        if self.enable_incremental_inference and base_results:
            # 增量推理：使用上次推理的结果进行进一步推理
            incremental_results = self._apply_incremental_inference(
                base_results=base_results,
                source_id=source_id,
                max_depth=max_depth,
                min_confidence=min_confidence,
            )

            # 合并结果并去重
            all_results = base_results + incremental_results
            unique_results = self._deduplicate_inference_results(all_results)

            # 动态调整置信度
            if self.enable_dynamic_confidence:
                final_results = self._dynamically_adjust_inference_confidence(unique_results)
            else:
                final_results = unique_results
        else:
            final_results = base_results

        # 缓存结果
        if source_id and use_cache:
            self.inference_cache.put(cache_key, final_results)
            self.cache_stats["stores"] += 1

        return final_results

    def _compute_cache_key(
        self,
        graph_data: List[Tuple[str, str, str]],
        entity_pairs: Optional[List[Tuple[str, str]]] = None,
    ) -> str:
        """
        计算缓存键

        Args:
            graph_data: 图数据
            entity_pairs: 实体对列表

        Returns:
            缓存键
        """
        # 对图数据排序以确保一致性
        sorted_data = sorted(graph_data)

        # 计算图数据的哈希值
        data_hash = hash(str(sorted_data))

        # 计算实体对的哈希值
        pairs_hash = 0
        if entity_pairs:
            sorted_pairs = sorted(entity_pairs)
            pairs_hash = hash(str(sorted_pairs))

        # 组合哈希值
        combined_hash = f"{data_hash}_{pairs_hash}_{len(sorted_data)}"

        return f"inference_cache_{combined_hash}"

    def _apply_optimized_transitive_inference(
        self,
        graph_data: List[Tuple[str, str, str]],
        entity_pairs: Optional[List[Tuple[str, str]]] = None,
    ) -> List[Tuple[str, str, str, float, str]]:
        """
        应用优化的传递推理

        通过路径分析和高效算法推断传递关系。

        Args:
            graph_data: 图数据
            entity_pairs: 实体对列表

        Returns:
            推断结果列表
        """
        logger.debug("应用优化的传递推理")
        results = []

        # 构建关系类型索引，只关注可传递的关系类型
        transitive_types = self.config.get("transitive_relation_types", [])
        if not transitive_types:
            # 如果没有指定，尝试从基础引擎配置获取
            transitive_types = self.base_engine.config.get("transitive_relation_types", [])

        # 按关系类型索引图数据
        relation_type_index = defaultdict(list)
        for s, r, o in graph_data:
            if not transitive_types or r in transitive_types:
                relation_type_index[r].append((s, o))

        # 对每种可传递关系类型，构建有向图并应用优化算法
        for rel_type, rel_pairs in relation_type_index.items():
            # 构建有向图作为邻接表
            graph = defaultdict(list)
            for src, target in rel_pairs:
                graph[src].append(target)

            # 限定实体对
            start_entities = set()
            if entity_pairs:
                for src, tgt in entity_pairs:
                    start_entities.add(src)
            else:
                start_entities = set(graph.keys())

            # 应用深度优先搜索查找所有路径
            for start_entity in start_entities:
                # 应用深度优先搜索，限制深度
                max_path_length = self.config.get("max_transitive_depth", 3)
                paths = self._dfs_find_paths(graph, start_entity, max_path_length)

                # 从路径推断传递关系
                for path in paths:
                    if len(path) < 3:
                        continue  # 至少需要起点、中间点和终点

                    # 提取起点和终点
                    source = path[0]
                    target = path[-1]

                    # 跳过已存在的直接关系
                    if any(s == source and r == rel_type and o == target for s, r, o in graph_data):
                        continue

                    # 计算置信度，基于路径长度衰减
                    path_length = len(path) - 1
                    confidence_decay = self.config.get("transitive_confidence_decay", 0.9)
                    confidence = min(1.0, confidence_decay ** (path_length - 1))

                    # 创建解释
                    path_str = " -> ".join(path)
                    explanation = f"通过传递关系，从路径 {path_str} 推断，置信度因路径长度衰减。"

                    # 添加结果
                    results.append((source, rel_type, target, confidence, explanation))

        return results

    def _dfs_find_paths(
        self, graph: Dict[str, List[str]], start: str, max_depth: int
    ) -> List[List[str]]:
        """
        使用深度优先搜索查找所有路径

        Args:
            graph: 图的邻接表表示
            start: 起始节点
            max_depth: 最大深度

        Returns:
            所有路径的列表
        """
        paths = []
        visited = set()

        def dfs(node: Any, path: Any, depth: Any) -> None:
            """深度优先搜索辅助函数"""
            if depth > max_depth:
                return

            # 添加当前节点
            path.append(node)
            visited.add(node)

            # 添加路径（只有长度大于1的路径才有意义）
            if len(path) > 1:
                paths.append(path.copy())

            # 探索相邻节点
            for neighbor in graph.get(node, []):
                if neighbor not in visited:
                    dfs(neighbor, path, depth + 1)

            # 回溯
            path.pop()
            visited.remove(node)

        # 从起始节点开始DFS
        dfs(start, [], 0)

        return paths

    def _apply_batch_symmetric_inference(
        self,
        graph_data: List[Tuple[str, str, str]],
        entity_pairs: Optional[List[Tuple[str, str]]] = None,
    ) -> List[Tuple[str, str, str, float, str]]:
        """
        应用批量对称关系推理

        通过批处理方式高效推断对称关系。

        Args:
            graph_data: 图数据
            entity_pairs: 实体对列表

        Returns:
            推断结果列表
        """
        logger.debug("应用批量对称关系推理")
        results = []

        # 自动检测可能的对称关系类型
        symmetric_types = self.config.get("symmetric_relation_types", [])
        if not symmetric_types:
            # 如果没有指定，尝试从基础引擎配置获取
            symmetric_types = self.base_engine.config.get("symmetric_relation_types", [])

            # 如果仍未指定，自动检测
            if not symmetric_types:
                symmetric_types = self._detect_symmetric_relation_types(graph_data)

        # 按关系类型索引
        relation_type_index = defaultdict(list)
        for s, r, o in graph_data:
            relation_type_index[r].append((s, o))

        # 已存在的关系对集合
        existing_pairs = {(s, r, o) for s, r, o in graph_data}

        # 对每种对称关系类型，批量推断逆向关系
        for rel_type in symmetric_types:
            if rel_type not in relation_type_index:
                continue

            # 批量处理
            batch_size = self.config.get("symmetric_batch_size", 1000)
            relation_pairs = relation_type_index[rel_type]

            # 使用ThreadPoolExecutor进行并行处理
            with ThreadPoolExecutor(max_workers=self.config.get("max_workers", 4)) as executor:
                # 分批提交任务
                futures = []
                for i in range(0, len(relation_pairs), batch_size):
                    batch = relation_pairs[i : i + batch_size]
                    future = executor.submit(
                        self._process_symmetric_batch, batch, rel_type, existing_pairs
                    )
                    futures.append(future)

                # 收集结果
                for future in as_completed(futures):
                    try:
                        batch_results = future.result()
                        results.extend(batch_results)
                    except Exception as e:
                        logger.error(f"处理对称关系批次时出错: {e}")

        return results

    def _detect_symmetric_relation_types(self, graph_data: List[Tuple[str, str, str]]) -> List[str]:
        """
        自动检测可能的对称关系类型

        基于图数据自动检测可能是对称的关系类型。

        Args:
            graph_data: 图数据

        Returns:
            可能对称的关系类型列表
        """
        # 关系类型计数
        relation_counts = Counter()
        # 对称关系计数
        symmetric_counts = Counter()

        # 按关系类型索引关系对
        relation_pairs = defaultdict(set)
        for s, r, o in graph_data:
            relation_counts[r] += 1
            relation_pairs[r].add((s, o))

        # 检查每种关系类型的对称性
        for rel_type, pairs in relation_pairs.items():
            for s, o in pairs:
                # 检查是否存在反向关系
                if (o, s) in pairs:
                    symmetric_counts[rel_type] += 1

        # 识别对称性比例高的关系类型
        threshold = self.config.get("symmetric_detection_threshold", 0.7)
        symmetric_types = []

        for rel_type, count in relation_counts.items():
            if count > 0:
                # 计算对称比例
                symmetric_ratio = symmetric_counts[rel_type] / count
                if symmetric_ratio >= threshold:
                    symmetric_types.append(rel_type)
                    logger.info(
                        f"自动检测到可能的对称关系类型: {rel_type}, 对称比例: {symmetric_ratio:.2f}"
                    )

        return symmetric_types

    def _process_symmetric_batch(
        self, batch: List[Tuple[str, str]], rel_type: str, existing_pairs: Set[Tuple[str, str, str]]
    ) -> List[Tuple[str, str, str, float, str]]:
        """
        处理对称关系批次

        为一批关系处理对称关系推理。

        Args:
            batch: 关系对批次
            rel_type: 关系类型
            existing_pairs: 已存在的关系集合

        Returns:
            推断结果列表
        """
        results = []
        confidence = self.config.get("symmetric_relation_confidence", 0.95)

        for source, target in batch:
            # 跳过自引用
            if source == target:
                continue

            # 检查反向关系是否已存在
            if (target, rel_type, source) not in existing_pairs:
                explanation = f"通过对称关系推断，如果 {source} 与 {target} 存在'{rel_type}'关系，则 {target} 与 {source} 也存在'{rel_type}'关系。"
                results.append((target, rel_type, source, confidence, explanation))

        return results

    def _apply_enhanced_composite_inference(
        self,
        graph_data: List[Tuple[str, str, str]],
        entity_pairs: Optional[List[Tuple[str, str]]] = None,
    ) -> List[Tuple[str, str, str, float, str]]:
        """
        应用增强的复合关系推理

        通过组合不同类型的关系推断新的关系。

        Args:
            graph_data: 图数据
            entity_pairs: 实体对列表

        Returns:
            推断结果列表
        """
        logger.debug("应用增强的复合关系推理")
        results = []

        # 获取复合关系规则
        relation_compositions = self.config.get("relation_compositions", [])
        if not relation_compositions:
            # 如果没有指定，尝试从基础引擎配置获取
            relation_compositions = self.base_engine.config.get("relation_compositions", [])

        if not relation_compositions:
            return results

        # 按关系类型索引图数据
        relation_type_index = defaultdict(list)
        for s, r, o in graph_data:
            relation_type_index[r].append((s, o))

        # 已存在的关系对集合
        existing_pairs = {(s, r, o) for s, r, o in graph_data}

        # 对每个复合规则，推断复合关系
        for composition in relation_compositions:
            if len(composition) == 3:
                r1_type, r2_type, r3_type = composition

                # 检查关系类型是否存在
                if r1_type not in relation_type_index or r2_type not in relation_type_index:
                    continue

                # 创建索引以提高查找效率
                r1_index = defaultdict(list)
                for s, o in relation_type_index[r1_type]:
                    r1_index[s].append(o)

                r2_index = defaultdict(list)
                for s, o in relation_type_index[r2_type]:
                    r2_index[s].append(o)

                # 配置置信度计算策略
                confidence_strategy = self.config.get("composition_confidence_strategy", "product")
                base_confidence = self.config.get("composition_base_confidence", 0.8)

                # 对每个r1关系的源实体
                for source in r1_index:
                    # 对于源实体的每个r1关系的目标实体
                    for middle in r1_index[source]:
                        # 检查中间实体是否有r2关系
                        if middle in r2_index:
                            # 对于中间实体的每个r2关系的目标实体
                            for target in r2_index[middle]:
                                # 避免自引用
                                if source == target:
                                    continue

                                # 避免已存在的关系
                                if (source, r3_type, target) in existing_pairs:
                                    continue

                                # 计算置信度
                                if confidence_strategy == "product":
                                    confidence = (
                                        base_confidence * 0.9 * 0.9
                                    )  # 假设r1和r2的置信度为0.9
                                elif confidence_strategy == "min":
                                    confidence = min(base_confidence, 0.9, 0.9)
                                elif confidence_strategy == "average":
                                    confidence = (base_confidence + 0.9 + 0.9) / 3
                                else:
                                    confidence = base_confidence

                                # 创建解释
                                explanation = (
                                    f"通过复合关系推断，基于路径 {source} --[{r1_type}]--> {middle} --[{r2_type}]--> {target}，"
                                    f"推断 {source} --[{r3_type}]--> {target}。"
                                )

                                # 添加结果
                                results.append((source, r3_type, target, confidence, explanation))

        return results

    def _apply_vector_similarity_inference(
        self,
        graph_data: List[Tuple[str, str, str]],
        entity_pairs: Optional[List[Tuple[str, str]]] = None,
    ) -> List[Tuple[str, str, str, float, str]]:
        """
        应用基于向量相似度的关系推理

        使用实体向量的相似度推断关系。

        Args:
            graph_data: 图数据
            entity_pairs: 实体对列表

        Returns:
            推断结果列表
        """
        if not self.vector_storage:
            return []

        logger.debug("应用基于向量相似度的关系推理")
        results = []

        # 获取可通过向量相似度推断的关系类型
        vector_similarity_relations = self.config.get("vector_similarity_relations", [])

        # 如果没有指定，使用所有关系类型
        if not vector_similarity_relations:
            vector_similarity_relations = list(set(r for _, r, _ in graph_data))

        # 收集需要获取向量的实体ID
        entity_ids = set()
        for s, _, o in graph_data:
            entity_ids.add(s)
            entity_ids.add(o)

        # 批量获取实体向量，使用缓存避免重复获取
        entity_vectors = {}
        batch_size = 100

        entity_id_list = list(entity_ids)
        for i in range(0, len(entity_id_list), batch_size):
            batch = entity_id_list[i : i + batch_size]

            # 获取向量
            for entity_id in batch:
                # 尝试获取向量
                try:
                    vector = self.vector_storage.get_vector(entity_id)
                    if vector is not None:
                        entity_vectors[entity_id] = vector
                except Exception as e:
                    logger.warning(f"获取实体 {entity_id} 的向量时出错: {e}")

        # 对每种关系类型，基于源和目标实体向量的相似度推断关系
        for rel_type in vector_similarity_relations:
            # 收集已知关系对的相似性模式
            similarity_patterns = []

            # 找出这种关系类型的所有已知关系对
            for s, r, o in graph_data:
                if r == rel_type:
                    # 检查是否有向量
                    if s in entity_vectors and o in entity_vectors:
                        # 计算向量相似度
                        similarity = self._calculate_vector_similarity(
                            entity_vectors[s], entity_vectors[o]
                        )
                        similarity_patterns.append(similarity)

            # 如果没有足够的样本，跳过
            if len(similarity_patterns) < 5:
                continue

            # 计算相似度统计
            avg_similarity = sum(similarity_patterns) / len(similarity_patterns)
            min_similarity = min(similarity_patterns)
            max_similarity = max(similarity_patterns)

            # 根据相似度分布设定阈值
            threshold = max(self.vector_similarity_threshold, avg_similarity - 0.1)

            logger.debug(
                f"关系类型 {rel_type} 的相似度模式: 平均={avg_similarity:.2f}, 最小={min_similarity:.2f}, 最大={max_similarity:.2f}, 阈值={threshold:.2f}"
            )

            # 如果提供了实体对，只检查这些实体对
            if entity_pairs:
                pairs_to_check = entity_pairs
            else:
                # 否则考虑所有可能的实体对（但限制范围）
                entity_list = list(entity_ids)
                if len(entity_list) > 100:  # 限制最大实体数以避免组合爆炸
                    entity_list = entity_list[:100]

                pairs_to_check = []
                for i, s in enumerate(entity_list):
                    for o in entity_list[i + 1 :]:
                        # 跳过已存在关系的实体对
                        if any(
                            (src == s and rel == rel_type and tgt == o)
                            or (src == o and rel == rel_type and tgt == s)
                            for src, rel, tgt in graph_data
                        ):
                            continue

                        pairs_to_check.append((s, o))

            # 对实体对进行相似度计算
            for s, o in pairs_to_check:
                # 检查是否有向量
                if s not in entity_vectors or o not in entity_vectors:
                    continue

                # 计算向量相似度
                similarity = self._calculate_vector_similarity(entity_vectors[s], entity_vectors[o])

                # 如果相似度超过阈值，推断关系
                if similarity >= threshold:
                    # 计算置信度
                    # 基于相似度和统计模式计算置信度
                    confidence_base = (similarity - threshold) / (max_similarity - threshold)
                    confidence = max(0.6, min(0.9, confidence_base))

                    # 创建解释
                    explanation = (
                        f"基于向量相似度推断，实体 {s} 和 {o} 的向量相似度为 {similarity:.2f}，"
                        f"超过阈值 {threshold:.2f}，推断存在 {rel_type} 关系。"
                    )

                    # 添加结果
                    results.append((s, rel_type, o, confidence, explanation))

        return results

    def _calculate_vector_similarity(self, vec1: List[float], vec2: List[float]) -> float:
        """
        计算向量相似度

        使用余弦相似度计算两个向量的相似性。

        Args:
            vec1: 第一个向量
            vec2: 第二个向量

        Returns:
            相似度值 (0-1)
        """
        # 转换为numpy数组
        v1 = np.array(vec1)
        v2 = np.array(vec2)

        # 计算余弦相似度
        dot_product = np.dot(v1, v2)
        norm_v1 = np.linalg.norm(v1)
        norm_v2 = np.linalg.norm(v2)

        # 避免除以零
        if norm_v1 == 0 or norm_v2 == 0:
            return 0.0

        similarity = dot_product / (norm_v1 * norm_v2)

        # 将范围从[-1, 1]转换为[0, 1]
        normalized_similarity = (similarity + 1) / 2

        return normalized_similarity

    def _adjust_confidence_dynamically(
        self,
        results: List[Tuple[str, str, str, float, str]],
        graph_data: List[Tuple[str, str, str]],
    ) -> List[Tuple[str, str, str, float, str]]:
        """
        动态调整置信度

        基于证据质量、关系流行度和新鲜度动态调整置信度。

        Args:
            results: 推理结果
            graph_data: 原始图数据

        Returns:
            调整后的结果
        """
        if not results:
            return results

        logger.debug("动态调整置信度")

        # 计算关系类型流行度
        relation_popularity = Counter(r for _, r, _ in graph_data)
        total_relations = len(graph_data)

        # 收集所有实体
        all_entities = set()
        for s, _, o in graph_data:
            all_entities.add(s)
            all_entities.add(o)

        # 计算实体参与度（与其他实体连接的数量）
        entity_involvement = Counter()
        for s, _, o in graph_data:
            entity_involvement[s] += 1
            entity_involvement[o] += 1

        # 处理调整后的结果
        adjusted_results = []

        for source, relation, target, confidence, explanation in results:
            # 基础置信度
            adjusted_confidence = confidence

            # 调整因子
            adjustment_factors = []
            adjustment_explanations = []

            # 1. 基于关系流行度的调整
            if total_relations > 0:
                popularity = relation_popularity.get(relation, 0) / total_relations
                popularity_factor = 1.0 + 0.2 * popularity  # 流行关系得到小幅提升
                adjustment_factors.append(popularity_factor)
                adjustment_explanations.append(f"关系流行度({popularity:.2f})")

            # 2. 基于实体参与度的调整
            if source in entity_involvement and target in entity_involvement:
                source_involvement = entity_involvement[source] / max(entity_involvement.values())
                target_involvement = entity_involvement[target] / max(entity_involvement.values())

                # 高参与度实体之间的关系更可能可靠
                involvement_factor = 1.0 + 0.1 * (source_involvement + target_involvement) / 2
                adjustment_factors.append(involvement_factor)
                adjustment_explanations.append(
                    f"实体参与度({(source_involvement + target_involvement) / 2:.2f})"
                )

            # 3. 基于证据质量的调整
            # 此处简化处理，假设所有证据质量相同
            evidence_factor = 1.0
            adjustment_factors.append(evidence_factor)
            adjustment_explanations.append("证据质量(1.00)")

            # 应用所有调整因子
            for factor in adjustment_factors:
                adjusted_confidence *= factor

            # 确保置信度在有效范围内
            adjusted_confidence = max(0.0, min(1.0, adjusted_confidence))

            # 如果置信度有显著变化，更新解释
            confidence_change = adjusted_confidence - confidence
            if abs(confidence_change) > 0.05:
                adjustment_desc = ", ".join(adjustment_explanations)
                new_explanation = (
                    f"{explanation} 置信度动态调整：原始={confidence:.2f}, "
                    f"调整后={adjusted_confidence:.2f}, 基于{adjustment_desc}。"
                )
            else:
                new_explanation = explanation

            # 添加调整后的结果
            adjusted_results.append(
                (source, relation, target, adjusted_confidence, new_explanation)
            )

        return adjusted_results

    def _deduplicate_results(
        self, results: List[Tuple[str, str, str, float, str]]
    ) -> List[Tuple[str, str, str, float, str]]:
        """
        去除重复结果

        去除重复的推理结果，保留置信度最高的版本。

        Args:
            results: 推理结果列表

        Returns:
            去重后的结果列表
        """
        if not results:
            return results

        # 使用字典存储唯一结果，键为(source, relation, target)
        unique_results = {}

        for source, relation, target, confidence, explanation in results:
            key = (source, relation, target)

            # 如果是新结果或置信度更高，则更新
            if key not in unique_results or confidence > unique_results[key][3]:
                unique_results[key] = (source, relation, target, confidence, explanation)

        # 转换回列表并按置信度排序
        deduped_results = list(unique_results.values())
        deduped_results.sort(key=lambda x: x[3], reverse=True)

        return deduped_results

    def _apply_incremental_inference(
        self,
        base_results: List[Any],
        source_id: Optional[str] = None,
        max_depth: int = 2,
        min_confidence: float = 0.6,
    ) -> List[Any]:
        """
        应用增量推理

        使用上一轮推理结果作为输入进行增量推理。

        Args:
            base_results: 基础推理结果
            source_id: 源实体ID
            max_depth: 最大推理深度
            min_confidence: 最小置信度

        Returns:
            增量推理结果
        """
        logger.debug("应用增量推理")

        # 如果没有基础结果，无法进行增量推理
        if not base_results:
            return []

        # 将结果转换为关系
        incremental_relations = []
        for result in base_results:
            if hasattr(result, "conclusion") and isinstance(result.conclusion, dict):
                if all(
                    key in result.conclusion
                    for key in ["source_id", "target_id", "relationship_type"]
                ):
                    # 创建新关系
                    incremental_relations.append(
                        (
                            result.conclusion["source_id"],
                            result.conclusion["relationship_type"],
                            result.conclusion["target_id"],
                        )
                    )

        # 如果没有有效关系，返回空列表
        if not incremental_relations:
            return []

        # 缓存键
        cache_key = f"incremental_inference_{hash(str(incremental_relations))}"

        # 检查缓存
        cached_result = self.inference_cache.get(cache_key)
        if cached_result:
            self.cache_stats["hits"] += 1
            logger.debug(f"缓存命中：{cache_key}")
            return cached_result

        self.cache_stats["misses"] += 1

        # 应用不同的增量推理策略
        incremental_results = []

        # 1. 基于组合推理
        # 检查新推断的关系和现有关系的组合可能性
        composite_results = self._apply_enhanced_composite_inference(incremental_relations)
        incremental_results.extend(self._convert_to_inference_results(composite_results))

        # 2. 基于传递推理
        transitive_results = self._apply_optimized_transitive_inference(incremental_relations)
        incremental_results.extend(self._convert_to_inference_results(transitive_results))

        # 3. 基于向量相似度推理（如果可用）
        if self.vector_storage and self.enable_vector_similarity:
            vector_results = self._apply_vector_similarity_inference(incremental_relations)
            incremental_results.extend(self._convert_to_inference_results(vector_results))

        # 去重
        unique_results = self._deduplicate_inference_results(incremental_results)

        # 缓存结果
        self.inference_cache.put(cache_key, unique_results)
        self.cache_stats["stores"] += 1

        return unique_results

    def _convert_to_inference_results(
        self, relation_results: List[Tuple[str, str, str, float, str]]
    ) -> List[Any]:
        """
        将关系结果转换为推理结果对象

        Args:
            relation_results: 关系结果列表

        Returns:
            推理结果对象列表
        """
        from .inference_engine import InferenceResult

        inference_results = []
        for source, relation, target, confidence, explanation in relation_results:
            # 创建推理结果对象
            result = InferenceResult(
                conclusion={
                    "source_id": source,
                    "target_id": target,
                    "relationship_type": relation,
                },
                confidence=confidence,
                evidence=[],  # 简化处理，实际应添加适当的证据
                explanation=explanation,
                inference_type="incremental_relation_inference",
            )
            inference_results.append(result)

        return inference_results

    def _deduplicate_inference_results(self, results: List[Any]) -> List[Any]:
        """
        去除重复的推理结果对象

        Args:
            results: 推理结果对象列表

        Returns:
            去重后的结果列表
        """
        if not results:
            return results

        # 使用字典存储唯一结果
        unique_results = {}

        for result in results:
            if hasattr(result, "conclusion") and isinstance(result.conclusion, dict):
                # 生成唯一键
                if all(
                    key in result.conclusion
                    for key in ["source_id", "target_id", "relationship_type"]
                ):
                    key = (
                        result.conclusion["source_id"],
                        result.conclusion["relationship_type"],
                        result.conclusion["target_id"],
                    )

                    # 如果是新结果或置信度更高，则更新
                    if (
                        key not in unique_results
                        or result.confidence > unique_results[key].confidence
                    ):
                        unique_results[key] = result

        # 转换回列表并按置信度排序
        deduped_results = list(unique_results.values())
        deduped_results.sort(key=lambda x: x.confidence, reverse=True)

        return deduped_results

    def _dynamically_adjust_inference_confidence(self, results: List[Any]) -> List[Any]:
        """
        动态调整推理结果的置信度

        Args:
            results: 推理结果对象列表

        Returns:
            调整后的结果列表
        """
        if not results:
            return results

        # 处理调整后的结果
        adjusted_results = []

        for result in results:
            # 基础置信度
            adjusted_confidence = result.confidence

            # 应用调整因子

            # 1. 基于推理类型的调整
            if hasattr(result, "inference_type"):
                if result.inference_type == "transitive_relation":
                    # 传递推理的置信度有小幅下调
                    adjusted_confidence *= 0.95
                elif result.inference_type == "symmetric_relation":
                    # 对称推理的置信度保持不变
                    pass
                elif result.inference_type == "relation_composition":
                    # 复合推理的置信度有小幅下调
                    adjusted_confidence *= 0.9
                elif result.inference_type == "incremental_relation_inference":
                    # 增量推理的置信度有较大下调
                    adjusted_confidence *= 0.85

            # 2. 基于证据数量的调整
            if hasattr(result, "evidence"):
                evidence_count = len(result.evidence)
                evidence_factor = min(1.1, 0.7 + 0.1 * evidence_count)  # 更多证据提高置信度
                adjusted_confidence *= evidence_factor

            # 确保置信度在有效范围内
            adjusted_confidence = max(0.0, min(1.0, adjusted_confidence))

            # 更新结果
            result.confidence = adjusted_confidence
            adjusted_results.append(result)

        # 排序
        adjusted_results.sort(key=lambda x: x.confidence, reverse=True)

        return adjusted_results

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息
        """
        # 获取基础引擎统计
        if hasattr(self.base_engine, "get_stats"):
            base_stats = self.base_engine.get_stats()
        else:
            base_stats = {}

        # 获取缓存统计
        cache_stats = self.inference_cache.get_stats()

        # 合并统计信息
        stats = {
            "base_engine": base_stats,
            "cache": {**self.cache_stats, **cache_stats},
            "enabled_features": {
                "transitive_optimization": self.enable_transitive_optimization,
                "symmetric_batch_processing": self.enable_symmetric_batch_processing,
                "composite_enhancement": self.enable_composite_enhancement,
                "dynamic_confidence": self.enable_dynamic_confidence,
                "incremental_inference": self.enable_incremental_inference,
                "vector_similarity": self.enable_vector_similarity,
            },
        }

        return stats

    def clear_cache(self) -> None:
        """清除缓存"""
        self.inference_cache.clear()
        self.cache_stats = {"hits": 0, "misses": 0, "stores": 0}
        logger.info("已清除关系推理增强器的缓存")


class AdvancedRelationInferenceEngine:
    """
    高级关系推理引擎

    集成所有增强功能的完整关系推理引擎。
    """

    def __init__(
        self,
        relation_manager: RelationManager,
        graph_query: GraphQuery,
        vector_storage: Optional[VectorStorageManager] = None,
        config: Dict[str, Any] = None,
    ):
        """
        初始化高级关系推理引擎

        Args:
            relation_manager: 关系管理器
            graph_query: 图查询
            vector_storage: 向量存储管理器
            config: 配置参数
        """
        # 初始化配置
        self.config = config or {}

        # 初始化关系管理器和图查询
        self.relation_manager = relation_manager
        self.graph_query = graph_query
        self.vector_storage = vector_storage

        # 创建基础关系推理引擎
        self.base_engine = RelationInferenceEngine(
            relation_manager=relation_manager,
            graph_query=graph_query,
            config=self.config.get("base_engine", {}),
        )

        # 包装为增强型引擎
        self.enhanced_engine = EnhancedRelationInferenceEngine(base_engine=self.base_engine)

        # 最终包装为超级增强引擎
        self.enhancer = RelationInferenceEnhancer(
            base_engine=self.enhanced_engine,
            vector_storage=vector_storage,
            config=self.config.get("enhancer", {}),
        )

        # 结果缓存
        self.result_cache = {}

        # 配置
        self.parallel_processing = self.config.get("parallel_processing", True)
        self.worker_count = self.config.get("worker_count", 4)
        self.batch_size = self.config.get("batch_size", 100)

        logger.info("高级关系推理引擎初始化完成")

    def infer_new_relations(
        self,
        source_id: Optional[str] = None,
        max_depth: int = 2,
        min_confidence: float = 0.6,
        use_cache: bool = True,
        max_iterations: int = 3,
        enable_extended_inference: bool = False,
    ) -> List[Any]:
        """
        推理新的关系

        基于现有知识图谱推断可能存在的新关系。

        Args:
            source_id: 源实体ID，为None时对所有实体进行推理
            max_depth: 最大推理深度
            min_confidence: 最小置信度
            use_cache: 是否使用缓存结果
            max_iterations: 最大迭代次数
            enable_extended_inference: 是否启用扩展推理

        Returns:
            推理结果列表
        """
        # 如果没有指定源实体，对所有实体进行批量推理
        if source_id is None:
            return self._batch_inference(
                max_depth=max_depth,
                min_confidence=min_confidence,
                use_cache=use_cache,
                max_iterations=max_iterations,
                enable_extended_inference=enable_extended_inference,
            )

        # 使用增强器进行推理
        return self.enhancer.infer_new_relations(
            source_id=source_id,
            max_depth=max_depth,
            min_confidence=min_confidence,
            use_cache=use_cache,
            max_iterations=max_iterations,
            enable_extended_inference=enable_extended_inference,
        )

    def _batch_inference(
        self,
        max_depth: int,
        min_confidence: float,
        use_cache: bool,
        max_iterations: int,
        enable_extended_inference: bool,
    ) -> List[Any]:
        """
        批量推理

        对所有实体进行批量推理。

        Args:
            max_depth: 最大推理深度
            min_confidence: 最小置信度
            use_cache: 是否使用缓存结果
            max_iterations: 最大迭代次数
            enable_extended_inference: 是否启用扩展推理

        Returns:
            推理结果列表
        """
        # 获取所有实体ID
        entities = self._get_all_entity_ids()

        # 计算缓存键
        cache_key = (
            f"batch_inference_{max_depth}_{min_confidence}"
            f"_{max_iterations}_{enable_extended_inference}"
        )

        # 检查缓存
        if use_cache and cache_key in self.result_cache:
            logger.info(f"使用缓存的批量推理结果: {cache_key}")
            return self.result_cache[cache_key]

        logger.info(f"开始对 {len(entities)} 个实体进行批量推理")

        # 分批处理
        batches = [
            entities[i : i + self.batch_size] for i in range(0, len(entities), self.batch_size)
        ]
        logger.info(f"将实体分为 {len(batches)} 个批次，每批 {self.batch_size} 个")

        all_results = []

        # 使用并行处理
        if self.parallel_processing and len(batches) > 1:
            with ThreadPoolExecutor(max_workers=self.worker_count) as executor:
                # 提交任务
                future_to_batch = {
                    executor.submit(
                        self._process_entity_batch,
                        batch,
                        max_depth,
                        min_confidence,
                        use_cache,
                        max_iterations,
                        enable_extended_inference,
                    ): i
                    for i, batch in enumerate(batches)
                }

                # 收集结果
                for future in as_completed(future_to_batch):
                    batch_idx = future_to_batch[future]
                    try:
                        batch_results = future.result()
                        all_results.extend(batch_results)
                        logger.info(
                            f"批次 {batch_idx + 1}/{len(batches)} 完成，生成 {len(batch_results)} 个结果"
                        )
                    except Exception as e:
                        logger.error(f"批次 {batch_idx + 1}/{len(batches)} 处理出错: {e}")
        else:
            # 顺序处理
            for i, batch in enumerate(batches):
                batch_results = self._process_entity_batch(
                    batch,
                    max_depth,
                    min_confidence,
                    use_cache,
                    max_iterations,
                    enable_extended_inference,
                )
                all_results.extend(batch_results)
                logger.info(f"批次 {i + 1}/{len(batches)} 完成，生成 {len(batch_results)} 个结果")

        # 去重
        unique_results = {}
        for result in all_results:
            if hasattr(result, "conclusion") and isinstance(result.conclusion, dict):
                if all(
                    key in result.conclusion
                    for key in ["source_id", "target_id", "relationship_type"]
                ):
                    key = (
                        result.conclusion["source_id"],
                        result.conclusion["relationship_type"],
                        result.conclusion["target_id"],
                    )

                    if (
                        key not in unique_results
                        or result.confidence > unique_results[key].confidence
                    ):
                        unique_results[key] = result

        final_results = list(unique_results.values())
        final_results.sort(key=lambda x: x.confidence, reverse=True)

        logger.info(f"批量推理完成，共生成 {len(final_results)} 个唯一结果")

        # 缓存结果
        if use_cache:
            self.result_cache[cache_key] = final_results

        return final_results

    def _process_entity_batch(
        self,
        entity_batch: List[str],
        max_depth: int,
        min_confidence: float,
        use_cache: bool,
        max_iterations: int,
        enable_extended_inference: bool,
    ) -> List[Any]:
        """
        处理实体批次

        处理一批实体的推理。

        Args:
            entity_batch: 实体ID列表
            max_depth: 最大推理深度
            min_confidence: 最小置信度
            use_cache: 是否使用缓存结果
            max_iterations: 最大迭代次数
            enable_extended_inference: 是否启用扩展推理

        Returns:
            推理结果列表
        """
        batch_results = []

        for entity_id in entity_batch:
            try:
                # 对单个实体进行推理
                entity_results = self.enhancer.infer_new_relations(
                    source_id=entity_id,
                    max_depth=max_depth,
                    min_confidence=min_confidence,
                    use_cache=use_cache,
                    max_iterations=max_iterations,
                    enable_extended_inference=enable_extended_inference,
                )

                batch_results.extend(entity_results)

            except Exception as e:
                logger.error(f"处理实体 {entity_id} 时出错: {e}")

        return batch_results

    def _get_all_entity_ids(self) -> List[str]:
        """
        获取所有实体ID

        Returns:
            实体ID列表
        """
        entities = set()

        # 从关系管理器获取所有实体ID
        for source_id in self.relation_manager.source_index:
            entities.add(source_id)

        for target_id in self.relation_manager.target_index:
            entities.add(target_id)

        # 限制最大数量以避免处理过多实体
        max_entities = self.config.get("max_entities", 1000)
        entity_list = list(entities)
        if len(entity_list) > max_entities:
            logger.warning(
                f"实体数量 ({len(entity_list)}) 超过最大限制 ({max_entities})，将随机选择样本"
            )
            import random

            random.shuffle(entity_list)
            entity_list = entity_list[:max_entities]

        return entity_list

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息
        """
        # 获取增强器统计
        enhancer_stats = self.enhancer.get_stats()

        # 添加引擎特定统计
        stats = {
            "enhancer": enhancer_stats,
            "cache_size": len(self.result_cache),
            "parallel_processing": self.parallel_processing,
            "worker_count": self.worker_count,
            "batch_size": self.batch_size,
        }

        return stats

    def clear_cache(self) -> None:
        """清除缓存"""
        self.result_cache.clear()
        self.enhancer.clear_cache()
        logger.info("已清除高级关系推理引擎的缓存")

    def close(self) -> None:
        """关闭引擎"""
        # 清除缓存
        self.clear_cache()

        # 关闭基础引擎
        self.base_engine.close()

        logger.info("高级关系推理引擎已关闭")


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建关系管理器和图查询
    relation_manager = RelationManager()
    graph_query = GraphQuery(relation_manager=relation_manager)

    # 创建向量存储管理器（可选）
    vector_storage = VectorStorageManager()

    # 创建高级关系推理引擎
    engine = AdvancedRelationInferenceEngine(
        relation_manager=relation_manager, graph_query=graph_query, vector_storage=vector_storage
    )

    # 推理新关系
    results = engine.infer_new_relations(
        source_id="entity1", max_depth=2, enable_extended_inference=True
    )

    print(f"推理结果数量: {len(results)}")

    # 查看统计信息
    stats = engine.get_stats()
    print(f"统计信息: {stats}")

    # 关闭引擎
    engine.close()
