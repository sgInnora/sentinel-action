"""
关系查询优化器模块

提供高效的关系查询实现，引入索引、异步预加载、分批处理等优化，
显著提升关系查询性能。
"""

import asyncio
import logging
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .cache_decorators import cached_relation_query
from .query_index_optimizer import QueryIndexOptimizer


# 配置日志
logger = logging.getLogger(__name__)


class RelationQueryOptimizer:
    """
    关系查询优化器

    对关系查询提供优化，包括索引、批处理、异步预加载等。
    """

    def __init__(
        self,
        relation_manager: Any,
        index_optimizer: Optional[QueryIndexOptimizer] = None,
        enable_preloading: bool = True,
        enable_batch_processing: bool = True,
        max_workers: int = 4,
    ):
        """
        初始化关系查询优化器

        Args:
            relation_manager: 关系管理器
            index_optimizer: 索引优化器
            enable_preloading: 是否启用预加载
            enable_batch_processing: 是否启用批处理
            max_workers: 最大线程数
        """
        self.relation_manager = relation_manager

        # 如果未提供索引优化器，创建一个默认实例
        self.index_optimizer = index_optimizer or QueryIndexOptimizer(
            cache_size_mb=256,  # 默认256MB缓存
            enable_hot_cache=True,
            enable_frequency_tracking=True,
        )

        # 配置
        self.enable_preloading = enable_preloading
        self.enable_batch_processing = enable_batch_processing

        # 线程池
        self.executor = ThreadPoolExecutor(max_workers=max_workers)

        # 预加载任务队列
        self.preload_queue = set()
        self.preload_in_progress = set()
        self.preload_lock = threading.RLock()

        # 启动预加载线程
        if enable_preloading:
            self._start_preload_worker()

        # 统计
        self.stats = {
            "query_count": 0,
            "batch_query_count": 0,
            "preload_count": 0,
            "preload_hit_count": 0,
            "total_query_time": 0.0,
            "avg_query_time": 0.0,
        }

        logger.info(
            f"初始化关系查询优化器: 预加载={enable_preloading}, 批处理={enable_batch_processing}"
        )

    @cached_relation_query
    def get_relation(self, relation_id: str) -> Optional[Any]:
        """
        获取关系

        使用缓存和索引优化的关系ID查询。

        Args:
            relation_id: 关系ID

        Returns:
            关系或None
        """
        start_time = time.time()

        # 执行查询
        relation = self.relation_manager.get_relation(relation_id)

        # 更新统计
        with self.preload_lock:
            self.stats["query_count"] += 1
            query_time = time.time() - start_time
            self.stats["total_query_time"] += query_time
            self.stats["avg_query_time"] = (
                self.stats["total_query_time"] / self.stats["query_count"]
            )

        # 触发相关关系预加载
        if relation and self.enable_preloading:
            self._schedule_preload(relation.source_id, relation.target_id)

        return relation

    @cached_relation_query
    def get_relations_by_source(
        self, source_id: str, relation_type: Optional[str] = None
    ) -> List[Any]:
        """
        根据源ID获取关系

        使用缓存和索引优化的源ID关系查询。

        Args:
            source_id: 源实体ID
            relation_type: 关系类型（可选）

        Returns:
            关系列表
        """
        start_time = time.time()

        # 执行查询
        if relation_type:
            relations = self.relation_manager.get_relations_by_source_and_type(
                source_id, relation_type
            )
        else:
            relations = self.relation_manager.get_relations_by_source(source_id)

        # 更新统计
        with self.preload_lock:
            self.stats["query_count"] += 1
            query_time = time.time() - start_time
            self.stats["total_query_time"] += query_time
            self.stats["avg_query_time"] = (
                self.stats["total_query_time"] / self.stats["query_count"]
            )

        # 更新索引（批量）
        for relation in relations:
            self.index_optimizer.update_index(relation)

        # 触发预加载目标实体的关系
        if relations and self.enable_preloading:
            target_ids = set()
            for relation in relations[:10]:  # 限制数量
                target_ids.add(relation.target_id)

            for target_id in target_ids:
                self._schedule_preload(source_id, target_id)

        return relations

    @cached_relation_query
    def get_relations_by_target(
        self, target_id: str, relation_type: Optional[str] = None
    ) -> List[Any]:
        """
        根据目标ID获取关系

        使用缓存和索引优化的目标ID关系查询。

        Args:
            target_id: 目标实体ID
            relation_type: 关系类型（可选）

        Returns:
            关系列表
        """
        start_time = time.time()

        # 执行查询
        if relation_type:
            relations = self.relation_manager.get_relations_by_target_and_type(
                target_id, relation_type
            )
        else:
            relations = self.relation_manager.get_relations_by_target(target_id)

        # 更新统计
        with self.preload_lock:
            self.stats["query_count"] += 1
            query_time = time.time() - start_time
            self.stats["total_query_time"] += query_time
            self.stats["avg_query_time"] = (
                self.stats["total_query_time"] / self.stats["query_count"]
            )

        # 更新索引（批量）
        for relation in relations:
            self.index_optimizer.update_index(relation)

        # 触发预加载源实体的关系
        if relations and self.enable_preloading:
            source_ids = set()
            for relation in relations[:10]:  # 限制数量
                source_ids.add(relation.source_id)

            for source_id in source_ids:
                self._schedule_preload(source_id, target_id)

        return relations

    @cached_relation_query
    def get_relations_by_type(self, relation_type: str) -> List[Any]:
        """
        根据类型获取关系

        使用缓存和索引优化的类型关系查询。

        Args:
            relation_type: 关系类型

        Returns:
            关系列表
        """
        start_time = time.time()

        # 执行查询
        relations = self.relation_manager.get_relations_by_type(relation_type)

        # 更新统计
        with self.preload_lock:
            self.stats["query_count"] += 1
            query_time = time.time() - start_time
            self.stats["total_query_time"] += query_time
            self.stats["avg_query_time"] = (
                self.stats["total_query_time"] / self.stats["query_count"]
            )

        # 更新索引（批量）
        for relation in relations:
            self.index_optimizer.update_index(relation)

        return relations

    def batch_get_relations(self, relation_ids: List[str]) -> Dict[str, Any]:
        """
        批量获取关系

        高效地一次性获取多个关系。

        Args:
            relation_ids: 关系ID列表

        Returns:
            关系ID到关系的映射
        """
        if not relation_ids:
            return {}

        if not self.enable_batch_processing:
            # 如果未启用批处理，使用单个查询
            result = {}
            for relation_id in relation_ids:
                relation = self.get_relation(relation_id)
                if relation:
                    result[relation_id] = relation
            return result

        start_time = time.time()

        # 使用缓存检查已有关系
        result = {}
        missing_ids = []

        for relation_id in relation_ids:
            # 构造缓存键
            cache_key = f"relation:id_query:{relation_id}"
            cached_relation = self.index_optimizer.cache.get(cache_key)

            if cached_relation is not None:
                result[relation_id] = cached_relation
            else:
                missing_ids.append(relation_id)

        # 批量获取缺失的关系
        if missing_ids:
            # 实际查询
            batch_result = self.relation_manager.batch_get_relations(missing_ids)

            # 缓存结果
            for relation_id, relation in batch_result.items():
                if relation:
                    cache_key = f"relation:id_query:{relation_id}"
                    self.index_optimizer.cache.put(cache_key, relation, layer="l2")

                    # 更新索引
                    self.index_optimizer.update_index(relation)

                    result[relation_id] = relation

        # 更新统计
        with self.preload_lock:
            self.stats["batch_query_count"] += 1
            self.stats["query_count"] += 1
            query_time = time.time() - start_time
            self.stats["total_query_time"] += query_time
            self.stats["avg_query_time"] = (
                self.stats["total_query_time"] / self.stats["query_count"]
            )

        return result

    def batch_get_relations_by_source(
        self, source_ids: List[str], relation_type: Optional[str] = None
    ) -> Dict[str, List[Any]]:
        """
        批量获取源关系

        高效地获取多个源实体的关系。

        Args:
            source_ids: 源实体ID列表
            relation_type: 关系类型（可选）

        Returns:
            源ID到关系列表的映射
        """
        if not source_ids:
            return {}

        if not self.enable_batch_processing:
            # 如果未启用批处理，使用单个查询
            result = {}
            for source_id in source_ids:
                relations = self.get_relations_by_source(source_id, relation_type)
                if relations:
                    result[source_id] = relations
            return result

        start_time = time.time()

        # 使用缓存检查已有关系
        result = {}
        missing_ids = []

        for source_id in source_ids:
            # 构造缓存键
            if relation_type:
                cache_key = f"relation:source_type_query:{source_id}_{relation_type}"
            else:
                cache_key = f"relation:source_query:{source_id}"

            cached_relations = self.index_optimizer.cache.get(cache_key)

            if cached_relations is not None:
                result[source_id] = cached_relations
            else:
                missing_ids.append(source_id)

        # 批量获取缺失的关系
        if missing_ids:
            # 实际查询
            if relation_type:
                batch_result = self.relation_manager.batch_get_relations_by_source_and_type(
                    missing_ids, relation_type
                )
            else:
                batch_result = self.relation_manager.batch_get_relations_by_source(missing_ids)

            # 缓存结果
            for source_id, relations in batch_result.items():
                if relations:
                    if relation_type:
                        cache_key = f"relation:source_type_query:{source_id}_{relation_type}"
                    else:
                        cache_key = f"relation:source_query:{source_id}"

                    self.index_optimizer.cache.put(cache_key, relations, layer="l2")

                    # 更新索引
                    for relation in relations:
                        self.index_optimizer.update_index(relation)

                    result[source_id] = relations

        # 更新统计
        with self.preload_lock:
            self.stats["batch_query_count"] += 1
            self.stats["query_count"] += 1
            query_time = time.time() - start_time
            self.stats["total_query_time"] += query_time
            self.stats["avg_query_time"] = (
                self.stats["total_query_time"] / self.stats["query_count"]
            )

        return result

    def _schedule_preload(self, source_id: str, target_id: str) -> None:
        """
        安排预加载任务

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
        """
        preload_key = f"{source_id}:{target_id}"

        with self.preload_lock:
            # 如果已经在队列中或正在处理，跳过
            if preload_key in self.preload_queue or preload_key in self.preload_in_progress:
                return

            # 添加到队列
            self.preload_queue.add(preload_key)

    def _execute_preload(self, source_id: str, target_id: str) -> None:
        """
        执行预加载任务

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
        """
        try:
            # 获取与源相关的关系
            source_cache_key = f"relation:source_query:{source_id}"
            if not self.index_optimizer.cache.get(source_cache_key):
                self.get_relations_by_source(source_id)

            # 获取与目标相关的关系
            target_cache_key = f"relation:target_query:{target_id}"
            if not self.index_optimizer.cache.get(target_cache_key):
                self.get_relations_by_target(target_id)

            # 更新统计
            with self.preload_lock:
                self.stats["preload_count"] += 1
                self.stats["preload_hit_count"] += 1
        except Exception as e:
            logger.warning(f"预加载异常: {e}")

    def _start_preload_worker(self) -> None:
        """启动预加载工作线程"""

        def preload_worker() -> None:
            while True:
                try:
                    # 获取任务
                    preload_task = None

                    with self.preload_lock:
                        if self.preload_queue:
                            preload_task = self.preload_queue.pop()
                            self.preload_in_progress.add(preload_task)

                    # 如果没有任务，等待
                    if not preload_task:
                        time.sleep(0.1)
                        continue

                    # 解析任务
                    try:
                        source_id, target_id = preload_task.split(":")

                        # 执行预加载
                        self._execute_preload(source_id, target_id)
                    except Exception as e:
                        logger.warning(f"预加载任务异常: {e}")
                    finally:
                        # 移除进行中标记
                        with self.preload_lock:
                            self.preload_in_progress.discard(preload_task)
                except Exception as e:
                    logger.error(f"预加载工作线程异常: {e}")
                    time.sleep(1)  # 避免CPU占用过高

        # 启动线程
        threading.Thread(target=preload_worker, daemon=True).start()
        logger.info("已启动关系预加载工作线程")

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息
        """
        with self.preload_lock:
            # 复制当前统计
            stats = self.stats.copy()

            # 计算衍生指标
            if stats["query_count"] > 0:
                stats["avg_query_time_ms"] = stats["avg_query_time"] * 1000

            if stats["preload_count"] > 0:
                stats["preload_hit_ratio"] = stats["preload_hit_count"] / stats["preload_count"]
            else:
                stats["preload_hit_ratio"] = 0

            # 添加预加载队列信息
            stats["preload_queue_size"] = len(self.preload_queue)
            stats["preload_in_progress"] = len(self.preload_in_progress)

            # 添加索引优化器统计
            stats["index_optimizer"] = self.index_optimizer.get_stats()

            return stats

    def reset_stats(self) -> None:
        """重置统计信息"""
        with self.preload_lock:
            self.stats = {
                "query_count": 0,
                "batch_query_count": 0,
                "preload_count": 0,
                "preload_hit_count": 0,
                "total_query_time": 0.0,
                "avg_query_time": 0.0,
            }
