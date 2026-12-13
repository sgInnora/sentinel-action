"""
知识图谱热冷数据管理模块
----------------------

提供知识图谱数据的热冷分层管理、数据生命周期管理和自适应缓存策略。
实现数据自动分级存储、预加载和数据有效性管理。
"""

import datetime
import json
import logging
import os
import pickle
import threading
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import networkx as nx

from .entity_model import Entity, EntityType, Relationship, RelationshipType
from .query_cache import CacheEntry, CacheKey, KnowledgeGraphQueryCache


logger = logging.getLogger(__name__)


class HotNodeTracker:
    """热点节点跟踪器，识别和记录访问频繁的节点"""

    def __init__(
        self, window_size: int = 1000, hot_threshold: int = 10, decay_factor: float = 0.95
    ):
        """
        初始化热点节点跟踪器

        Args:
            window_size: 访问窗口大小
            hot_threshold: 热点阈值
            decay_factor: 衰减因子
        """
        self.access_counter = Counter()  # 节点访问计数
        self.access_history = []  # 访问历史
        self.window_size = window_size
        self.hot_threshold = hot_threshold
        self.decay_factor = decay_factor
        self.lock = threading.RLock()

        # 性能指标
        self.stats = {
            "total_tracked": 0,
            "identified_hot_nodes": 0,
            "decay_operations": 0,
            "last_decay_time": None,
        }

    def record_access(self, node_id: str) -> None:
        """
        记录节点访问

        Args:
            node_id: 节点ID
        """
        with self.lock:
            # 更新访问计数
            self.access_counter[node_id] += 1

            # 更新访问历史
            self.access_history.append(node_id)
            if len(self.access_history) > self.window_size:
                # 移除最老的访问记录，并减少其计数
                oldest = self.access_history.pop(0)
                self.access_counter[oldest] -= 1

                # 如果计数为0，移除
                if self.access_counter[oldest] == 0:
                    del self.access_counter[oldest]

            # 更新统计信息
            self.stats["total_tracked"] += 1

    def get_hot_nodes(self) -> List[Tuple[str, int]]:
        """
        获取热点节点列表

        Returns:
            (节点ID, 访问次数)元组列表
        """
        with self.lock:
            # 获取所有超过阈值的节点
            hot_nodes = [
                (node, count)
                for node, count in self.access_counter.items()
                if count >= self.hot_threshold
            ]

            # 按访问次数降序排序
            hot_nodes.sort(key=lambda x: x[1], reverse=True)

            # 更新统计信息
            self.stats["identified_hot_nodes"] = len(hot_nodes)

            return hot_nodes

    def apply_decay(self) -> None:
        """应用衰减，降低老访问的影响"""
        with self.lock:
            # 对所有计数应用衰减因子
            for node in list(self.access_counter.keys()):
                self.access_counter[node] = int(self.access_counter[node] * self.decay_factor)

                # 如果衰减后计数为0，移除
                if self.access_counter[node] == 0:
                    del self.access_counter[node]

            # 更新统计信息
            self.stats["decay_operations"] += 1
            self.stats["last_decay_time"] = time.time()

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息
        """
        with self.lock:
            stats = self.stats.copy()
            stats["current_tracked_nodes"] = len(self.access_counter)
            stats["access_history_length"] = len(self.access_history)

            # 访问频率分布
            counts = list(self.access_counter.values())
            if counts:
                stats["min_access_count"] = min(counts)
                stats["max_access_count"] = max(counts)
                stats["avg_access_count"] = sum(counts) / len(counts)
            else:
                stats["min_access_count"] = 0
                stats["max_access_count"] = 0
                stats["avg_access_count"] = 0

            return stats


class HotRelationTracker:
    """热点关系跟踪器，识别和记录访问频繁的关系"""

    def __init__(
        self, window_size: int = 500, hot_threshold: int = 5, decay_interval: int = 1000
    ) -> None:
        """
        初始化热点关系跟踪器

        Args:
            window_size: 访问窗口大小
            hot_threshold: 热点阈值
            decay_interval: 衰减间隔
        """
        self.relation_accesses = defaultdict(int)  # 关系类型访问计数
        self.entity_pair_accesses = defaultdict(int)  # 实体对访问计数
        self.access_count = 0  # 总访问次数
        self.window_size = window_size
        self.hot_threshold = hot_threshold
        self.decay_interval = decay_interval
        self.lock = threading.RLock()

        # 用于相关性分析
        self.entity_co_accesses = defaultdict(lambda: defaultdict(int))  # 实体共同访问计数

        # 性能指标
        self.stats = {
            "total_relation_accesses": 0,
            "unique_relations_tracked": 0,
            "unique_entity_pairs_tracked": 0,
            "decay_operations": 0,
        }

    def record_relation_access(self, source_id: str, target_id: str, relation_type: str) -> None:
        """
        记录关系访问

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            relation_type: 关系类型
        """
        with self.lock:
            # 更新关系类型访问计数
            self.relation_accesses[relation_type] += 1

            # 更新实体对访问计数
            entity_pair = (source_id, target_id)
            self.entity_pair_accesses[entity_pair] += 1

            # 更新实体共同访问计数
            self.entity_co_accesses[source_id][target_id] += 1

            # 增加总访问次数
            self.access_count += 1

            # 更新统计信息
            self.stats["total_relation_accesses"] += 1
            self.stats["unique_relations_tracked"] = len(self.relation_accesses)
            self.stats["unique_entity_pairs_tracked"] = len(self.entity_pair_accesses)

            # 定期衰减
            if self.access_count % self.decay_interval == 0:
                self.apply_decay()

    def get_hot_relations(self) -> List[Tuple[str, int]]:
        """
        获取热点关系类型

        Returns:
            (关系类型, 访问次数)元组列表
        """
        with self.lock:
            # 获取所有超过阈值的关系类型
            hot_relations = [
                (rel, count)
                for rel, count in self.relation_accesses.items()
                if count >= self.hot_threshold
            ]

            # 按访问次数降序排序
            hot_relations.sort(key=lambda x: x[1], reverse=True)

            return hot_relations

    def get_hot_entity_pairs(self) -> List[Tuple[Tuple[str, str], int]]:
        """
        获取热点实体对

        Returns:
            ((源ID, 目标ID), 访问次数)元组列表
        """
        with self.lock:
            # 获取所有超过阈值的实体对
            hot_pairs = [
                (pair, count)
                for pair, count in self.entity_pair_accesses.items()
                if count >= self.hot_threshold
            ]

            # 按访问次数降序排序
            hot_pairs.sort(key=lambda x: x[1], reverse=True)

            return hot_pairs

    def get_related_entities(self, entity_id: str, min_score: int = 2) -> List[Tuple[str, int]]:
        """
        获取与指定实体相关的实体

        Args:
            entity_id: 实体ID
            min_score: 最小共现分数

        Returns:
            (实体ID, 共现分数)元组列表
        """
        with self.lock:
            if entity_id not in self.entity_co_accesses:
                return []

            # 获取所有共现分数超过阈值的实体
            related = [
                (other_id, score)
                for other_id, score in self.entity_co_accesses[entity_id].items()
                if score >= min_score
            ]

            # 按共现分数降序排序
            related.sort(key=lambda x: x[1], reverse=True)

            return related

    def apply_decay(self) -> None:
        """应用衰减，降低老访问的影响"""
        with self.lock:
            # 简单衰减策略：只保留窗口大小数量的最热项

            # 关系类型衰减
            rel_items = list(self.relation_accesses.items())
            rel_items.sort(key=lambda x: x[1], reverse=True)

            if len(rel_items) > self.window_size:
                # 保留热点项
                keep_rels = dict(rel_items[: self.window_size])
                self.relation_accesses = defaultdict(int, keep_rels)

            # 实体对衰减
            pair_items = list(self.entity_pair_accesses.items())
            pair_items.sort(key=lambda x: x[1], reverse=True)

            if len(pair_items) > self.window_size:
                # 保留热点项
                keep_pairs = dict(pair_items[: self.window_size])
                self.entity_pair_accesses = defaultdict(int, keep_pairs)

            # 共同访问衰减（更复杂，只对超大的进行衰减）
            for entity_id in list(self.entity_co_accesses.keys()):
                co_items = list(self.entity_co_accesses[entity_id].items())

                if len(co_items) > self.window_size * 2:  # 使用更大的阈值
                    co_items.sort(key=lambda x: x[1], reverse=True)
                    keep_co = dict(co_items[: self.window_size])
                    self.entity_co_accesses[entity_id] = defaultdict(int, keep_co)

            # 更新统计信息
            self.stats["decay_operations"] += 1

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息
        """
        with self.lock:
            stats = self.stats.copy()

            # 计算热点比例
            hot_relations = len(
                [count for count in self.relation_accesses.values() if count >= self.hot_threshold]
            )
            hot_pairs = len(
                [
                    count
                    for count in self.entity_pair_accesses.values()
                    if count >= self.hot_threshold
                ]
            )

            stats["hot_relations_count"] = hot_relations
            stats["hot_relations_ratio"] = (
                hot_relations / len(self.relation_accesses) if self.relation_accesses else 0
            )

            stats["hot_entity_pairs_count"] = hot_pairs
            stats["hot_entity_pairs_ratio"] = (
                hot_pairs / len(self.entity_pair_accesses) if self.entity_pair_accesses else 0
            )

            # 访问分布
            if self.relation_accesses:
                rel_counts = list(self.relation_accesses.values())
                stats["relation_min_access"] = min(rel_counts)
                stats["relation_max_access"] = max(rel_counts)
                stats["relation_avg_access"] = sum(rel_counts) / len(rel_counts)

            # 实体共同访问统计
            total_co_accesses = sum(len(v) for v in self.entity_co_accesses.values())
            stats["entity_co_access_count"] = total_co_accesses
            stats["entity_co_access_avg_per_entity"] = (
                total_co_accesses / len(self.entity_co_accesses) if self.entity_co_accesses else 0
            )

            return stats


class DataTemperatureClassifier:
    """数据温度分类器，将数据标记为热/温/冷"""

    def __init__(
        self,
        hot_node_tracker: HotNodeTracker,
        hot_relation_tracker: HotRelationTracker,
        hot_threshold: int = 10,
        warm_threshold: int = 3,
        recency_window: int = 86400,
    ):  # 默认1天
        """
        初始化数据温度分类器

        Args:
            hot_node_tracker: 热点节点跟踪器
            hot_relation_tracker: 热点关系跟踪器
            hot_threshold: 热数据阈值
            warm_threshold: 温数据阈值
            recency_window: 最近访问窗口（秒）
        """
        self.hot_node_tracker = hot_node_tracker
        self.hot_relation_tracker = hot_relation_tracker
        self.hot_threshold = hot_threshold
        self.warm_threshold = warm_threshold
        self.recency_window = recency_window

        # 数据温度缓存
        self.temperature_cache = {}
        self.last_classification_time = time.time()
        self.lock = threading.RLock()

        # 访问时间跟踪
        self.node_access_time = {}  # 节点ID -> 最后访问时间
        self.relation_access_time = {}  # (源ID, 目标ID, 关系类型) -> 最后访问时间

    def _compute_node_temperature(self, node_id: str) -> str:
        """
        计算节点温度

        Args:
            node_id: 节点ID

        Returns:
            温度分类："hot", "warm", "cold"
        """
        # 检查访问频率
        hot_nodes = dict(self.hot_node_tracker.get_hot_nodes())
        access_count = hot_nodes.get(node_id, 0)

        # 检查最近访问
        last_access = self.node_access_time.get(node_id, 0)
        recency = time.time() - last_access

        # 基于访问频率和最近性分类
        if access_count >= self.hot_threshold or recency < self.recency_window // 4:
            return "hot"
        if access_count >= self.warm_threshold or recency < self.recency_window:
            return "warm"
        return "cold"

    def _compute_relation_temperature(
        self, source_id: str, target_id: str, relation_type: str
    ) -> str:
        """
        计算关系温度

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            relation_type: 关系类型

        Returns:
            温度分类："hot", "warm", "cold"
        """
        # 检查关系类型访问频率
        hot_relations = dict(self.hot_relation_tracker.get_hot_relations())
        rel_access_count = hot_relations.get(relation_type, 0)

        # 检查实体对访问频率
        hot_pairs = dict(self.hot_relation_tracker.get_hot_entity_pairs())
        pair_access_count = hot_pairs.get((source_id, target_id), 0)

        # 检查最近访问
        rel_key = (source_id, target_id, relation_type)
        last_access = self.relation_access_time.get(rel_key, 0)
        recency = time.time() - last_access

        # 基于访问频率和最近性分类
        if (
            rel_access_count >= self.hot_threshold
            or pair_access_count >= self.hot_threshold // 2
            or recency < self.recency_window // 4
        ):
            return "hot"
        if (
            rel_access_count >= self.warm_threshold
            or pair_access_count >= self.warm_threshold // 2
            or recency < self.recency_window
        ):
            return "warm"
        return "cold"

    def classify_node(self, node_id: str) -> str:
        """
        分类节点温度

        Args:
            node_id: 节点ID

        Returns:
            温度分类："hot", "warm", "cold"
        """
        with self.lock:
            # 记录访问时间
            self.node_access_time[node_id] = time.time()

            # 检查缓存
            cache_key = f"node:{node_id}"
            if cache_key in self.temperature_cache:
                return self.temperature_cache[cache_key]

            # 计算温度
            temperature = self._compute_node_temperature(node_id)

            # 更新缓存
            self.temperature_cache[cache_key] = temperature

            return temperature

    def classify_relation(self, source_id: str, target_id: str, relation_type: str) -> str:
        """
        分类关系温度

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            relation_type: 关系类型

        Returns:
            温度分类："hot", "warm", "cold"
        """
        with self.lock:
            # 记录访问时间
            rel_key = (source_id, target_id, relation_type)
            self.relation_access_time[rel_key] = time.time()

            # 检查缓存
            cache_key = f"relation:{source_id}:{target_id}:{relation_type}"
            if cache_key in self.temperature_cache:
                return self.temperature_cache[cache_key]

            # 计算温度
            temperature = self._compute_relation_temperature(source_id, target_id, relation_type)

            # 更新缓存
            self.temperature_cache[cache_key] = temperature

            return temperature

    def clear_cache(self) -> None:
        """清除温度缓存"""
        with self.lock:
            self.temperature_cache = {}
            self.last_classification_time = time.time()

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息
        """
        with self.lock:
            # 统计各温度数据比例
            temperatures = list(self.temperature_cache.values())
            total = len(temperatures)
            hot_count = temperatures.count("hot")
            warm_count = temperatures.count("warm")
            cold_count = temperatures.count("cold")

            return {
                "total_classified": total,
                "hot_count": hot_count,
                "hot_ratio": hot_count / total if total > 0 else 0,
                "warm_count": warm_count,
                "warm_ratio": warm_count / total if total > 0 else 0,
                "cold_count": cold_count,
                "cold_ratio": cold_count / total if total > 0 else 0,
                "node_access_tracked": len(self.node_access_time),
                "relation_access_tracked": len(self.relation_access_time),
                "cache_size": len(self.temperature_cache),
                "last_classification_time": self.last_classification_time,
            }


class StorageStrategy:
    """存储策略接口，定义不同温度数据的存储策略"""

    def store_entity(self, entity: Entity, temperature: str) -> None:
        """
        存储实体

        Args:
            entity: 实体对象
            temperature: 温度分类
        """
        raise NotImplementedError()

    def store_relationship(self, relationship: Relationship, temperature: str) -> None:
        """
        存储关系

        Args:
            relationship: 关系对象
            temperature: 温度分类
        """
        raise NotImplementedError()

    def retrieve_entity(self, entity_id: str, temperature: str) -> Optional[Entity]:
        """
        检索实体

        Args:
            entity_id: 实体ID
            temperature: 温度分类

        Returns:
            实体对象或None
        """
        raise NotImplementedError()

    def retrieve_relationship(
        self, relationship_id: str, temperature: str
    ) -> Optional[Relationship]:
        """
        检索关系

        Args:
            relationship_id: 关系ID
            temperature: 温度分类

        Returns:
            关系对象或None
        """
        raise NotImplementedError()

    def migrate_entity(
        self, entity_id: str, source_temperature: str, target_temperature: str
    ) -> bool:
        """
        迁移实体

        Args:
            entity_id: 实体ID
            source_temperature: 源温度分类
            target_temperature: 目标温度分类

        Returns:
            是否成功迁移
        """
        raise NotImplementedError()

    def migrate_relationship(
        self, relationship_id: str, source_temperature: str, target_temperature: str
    ) -> bool:
        """
        迁移关系

        Args:
            relationship_id: 关系ID
            source_temperature: 源温度分类
            target_temperature: 目标温度分类

        Returns:
            是否成功迁移
        """
        raise NotImplementedError()


class TieredStorageStrategy(StorageStrategy):
    """分层存储策略，管理热/温/冷数据的存储"""

    def __init__(
        self,
        hot_storage_path: str,
        warm_storage_path: str,
        cold_storage_path: str,
        cache_size: int = 1000,
    ):
        """
        初始化分层存储策略

        Args:
            hot_storage_path: 热存储路径
            warm_storage_path: 温存储路径
            cold_storage_path: 冷存储路径
            cache_size: 内存缓存大小
        """
        # 存储路径
        self.storage_paths = {
            "hot": hot_storage_path,
            "warm": warm_storage_path,
            "cold": cold_storage_path,
        }

        # 确保存储目录存在
        for path in self.storage_paths.values():
            os.makedirs(path, exist_ok=True)

        # 内存缓存（仅用于热数据）
        self.entity_cache = {}
        self.relationship_cache = {}
        self.cache_size = cache_size

        # 索引
        self.entity_index = {temp: set() for temp in ["hot", "warm", "cold"]}
        self.relationship_index = {temp: set() for temp in ["hot", "warm", "cold"]}

        # 初始化索引
        self._init_indices()

        self.lock = threading.RLock()

    def _init_indices(self) -> None:
        """初始化索引"""
        # 扫描所有存储目录，构建索引
        for temp, path in self.storage_paths.items():
            # 实体索引
            entity_dir = os.path.join(path, "entities")
            if os.path.exists(entity_dir):
                for filename in os.listdir(entity_dir):
                    if filename.endswith(".pkl"):
                        entity_id = filename.replace(".pkl", "")
                        self.entity_index[temp].add(entity_id)

            # 关系索引
            relationship_dir = os.path.join(path, "relationships")
            if os.path.exists(relationship_dir):
                for filename in os.listdir(relationship_dir):
                    if filename.endswith(".pkl"):
                        relationship_id = filename.replace(".pkl", "")
                        self.relationship_index[temp].add(relationship_id)

    def _get_entity_path(self, entity_id: str, temperature: str) -> str:
        """
        获取实体存储路径

        Args:
            entity_id: 实体ID
            temperature: 温度分类

        Returns:
            存储路径
        """
        storage_dir = os.path.join(self.storage_paths[temperature], "entities")
        os.makedirs(storage_dir, exist_ok=True)
        return os.path.join(storage_dir, f"{entity_id}.pkl")

    def _get_relationship_path(self, relationship_id: str, temperature: str) -> str:
        """
        获取关系存储路径

        Args:
            relationship_id: 关系ID
            temperature: 温度分类

        Returns:
            存储路径
        """
        storage_dir = os.path.join(self.storage_paths[temperature], "relationships")
        os.makedirs(storage_dir, exist_ok=True)
        return os.path.join(storage_dir, f"{relationship_id}.pkl")

    def _enforce_cache_limit(self) -> None:
        """强制执行缓存大小限制"""
        # 如果实体缓存过大，移除最旧的条目
        while len(self.entity_cache) > self.cache_size:
            # 使用FIFO策略
            oldest_key = next(iter(self.entity_cache))
            del self.entity_cache[oldest_key]

        # 如果关系缓存过大，移除最旧的条目
        while len(self.relationship_cache) > self.cache_size:
            # 使用FIFO策略
            oldest_key = next(iter(self.relationship_cache))
            del self.relationship_cache[oldest_key]

    def store_entity(self, entity: Entity, temperature: str) -> None:
        """
        存储实体

        Args:
            entity: 实体对象
            temperature: 温度分类
        """
        with self.lock:
            # 获取存储路径
            entity_path = self._get_entity_path(entity.id, temperature)

            # 使用Pickle保存
            with open(entity_path, "wb") as f:
                pickle.dump(entity, f)

            # 更新索引
            self.entity_index[temperature].add(entity.id)

            # 如果是热数据，也缓存到内存
            if temperature == "hot":
                self.entity_cache[entity.id] = entity
                self._enforce_cache_limit()

    def store_relationship(self, relationship: Relationship, temperature: str) -> None:
        """
        存储关系

        Args:
            relationship: 关系对象
            temperature: 温度分类
        """
        with self.lock:
            # 获取存储路径
            relationship_path = self._get_relationship_path(relationship.id, temperature)

            # 使用Pickle保存
            with open(relationship_path, "wb") as f:
                pickle.dump(relationship, f)

            # 更新索引
            self.relationship_index[temperature].add(relationship.id)

            # 如果是热数据，也缓存到内存
            if temperature == "hot":
                self.relationship_cache[relationship.id] = relationship
                self._enforce_cache_limit()

    def retrieve_entity(self, entity_id: str, temperature: str) -> Optional[Entity]:
        """
        检索实体

        Args:
            entity_id: 实体ID
            temperature: 温度分类

        Returns:
            实体对象或None
        """
        with self.lock:
            # 如果是热数据，先检查内存缓存
            if temperature == "hot" and entity_id in self.entity_cache:
                return self.entity_cache[entity_id]

            # 检查索引
            if entity_id not in self.entity_index[temperature]:
                return None

            # 获取存储路径
            entity_path = self._get_entity_path(entity_id, temperature)

            # 检查文件是否存在
            if not os.path.exists(entity_path):
                # 索引不一致，更新索引
                self.entity_index[temperature].remove(entity_id)
                return None

            # 使用Pickle加载
            try:
                with open(entity_path, "rb") as f:
                    entity = pickle.load(f)

                # 如果是热数据，缓存到内存
                if temperature == "hot":
                    self.entity_cache[entity_id] = entity
                    self._enforce_cache_limit()

                return entity
            except Exception as e:
                logger.error(f"加载实体失败: {entity_path} - {e}")
                return None

    def retrieve_relationship(
        self, relationship_id: str, temperature: str
    ) -> Optional[Relationship]:
        """
        检索关系

        Args:
            relationship_id: 关系ID
            temperature: 温度分类

        Returns:
            关系对象或None
        """
        with self.lock:
            # 如果是热数据，先检查内存缓存
            if temperature == "hot" and relationship_id in self.relationship_cache:
                return self.relationship_cache[relationship_id]

            # 检查索引
            if relationship_id not in self.relationship_index[temperature]:
                return None

            # 获取存储路径
            relationship_path = self._get_relationship_path(relationship_id, temperature)

            # 检查文件是否存在
            if not os.path.exists(relationship_path):
                # 索引不一致，更新索引
                self.relationship_index[temperature].remove(relationship_id)
                return None

            # 使用Pickle加载
            try:
                with open(relationship_path, "rb") as f:
                    relationship = pickle.load(f)

                # 如果是热数据，缓存到内存
                if temperature == "hot":
                    self.relationship_cache[relationship_id] = relationship
                    self._enforce_cache_limit()

                return relationship
            except Exception as e:
                logger.error(f"加载关系失败: {relationship_path} - {e}")
                return None

    def migrate_entity(
        self, entity_id: str, source_temperature: str, target_temperature: str
    ) -> bool:
        """
        迁移实体

        Args:
            entity_id: 实体ID
            source_temperature: 源温度分类
            target_temperature: 目标温度分类

        Returns:
            是否成功迁移
        """
        with self.lock:
            # 检索实体
            entity = self.retrieve_entity(entity_id, source_temperature)
            if not entity:
                return False

            # 存储到目标位置
            self.store_entity(entity, target_temperature)

            # 从源位置删除
            source_path = self._get_entity_path(entity_id, source_temperature)
            if os.path.exists(source_path):
                os.remove(source_path)

            # 更新索引
            self.entity_index[source_temperature].discard(entity_id)

            # 如果是从热数据移出，也从内存缓存中移除
            if source_temperature == "hot":
                self.entity_cache.pop(entity_id, None)

            return True

    def migrate_relationship(
        self, relationship_id: str, source_temperature: str, target_temperature: str
    ) -> bool:
        """
        迁移关系

        Args:
            relationship_id: 关系ID
            source_temperature: 源温度分类
            target_temperature: 目标温度分类

        Returns:
            是否成功迁移
        """
        with self.lock:
            # 检索关系
            relationship = self.retrieve_relationship(relationship_id, source_temperature)
            if not relationship:
                return False

            # 存储到目标位置
            self.store_relationship(relationship, target_temperature)

            # 从源位置删除
            source_path = self._get_relationship_path(relationship_id, source_temperature)
            if os.path.exists(source_path):
                os.remove(source_path)

            # 更新索引
            self.relationship_index[source_temperature].discard(relationship_id)

            # 如果是从热数据移出，也从内存缓存中移除
            if source_temperature == "hot":
                self.relationship_cache.pop(relationship_id, None)

            return True

    def get_stats(self) -> Dict[str, Any]:
        """
        获取存储统计信息

        Returns:
            统计信息
        """
        with self.lock:
            stats = {
                "entity_counts": {
                    temp: len(self.entity_index[temp]) for temp in ["hot", "warm", "cold"]
                },
                "relationship_counts": {
                    temp: len(self.relationship_index[temp]) for temp in ["hot", "warm", "cold"]
                },
                "entity_cache_size": len(self.entity_cache),
                "relationship_cache_size": len(self.relationship_cache),
                "total_entity_count": sum(len(index) for index in self.entity_index.values()),
                "total_relationship_count": sum(
                    len(index) for index in self.relationship_index.values()
                ),
            }

            # 添加存储路径的磁盘使用情况
            for temp in ["hot", "warm", "cold"]:
                path = self.storage_paths[temp]
                # 计算目录大小（简单实现，实际可能需要更高效的方法）
                total_size = 0
                for dirpath, dirnames, filenames in os.walk(path):
                    for filename in filenames:
                        filepath = os.path.join(dirpath, filename)
                        total_size += os.path.getsize(filepath)

                stats[f"{temp}_storage_size_bytes"] = total_size

            return stats


class DataLifecycleManager:
    """数据生命周期管理器，管理数据的创建、访问、迁移和过期"""

    def __init__(
        self,
        classifier: DataTemperatureClassifier,
        storage_strategy: StorageStrategy,
        migration_interval: int = 3600,
        expiration_age: int = 30 * 86400,
    ):  # 默认30天
        """
        初始化数据生命周期管理器

        Args:
            classifier: 数据温度分类器
            storage_strategy: 存储策略
            migration_interval: 迁移间隔（秒）
            expiration_age: 过期年龄（秒）
        """
        self.classifier = classifier
        self.storage_strategy = storage_strategy
        self.migration_interval = migration_interval
        self.expiration_age = expiration_age

        # 数据追踪
        self.entity_timestamps = {}  # 实体ID -> (创建时间, 最后访问时间)
        self.relationship_timestamps = {}  # 关系ID -> (创建时间, 最后访问时间)

        # 温度映射
        self.entity_temperature = {}  # 实体ID -> 温度
        self.relationship_temperature = {}  # 关系ID -> 温度

        # 统计信息
        self.stats = {
            "created_entities": 0,
            "created_relationships": 0,
            "accessed_entities": 0,
            "accessed_relationships": 0,
            "migrated_entities": 0,
            "migrated_relationships": 0,
            "expired_entities": 0,
            "expired_relationships": 0,
            "last_migration_time": None,
            "migration_count": 0,
        }

        self.lock = threading.RLock()

    def record_entity_access(self, entity_id: str) -> None:
        """
        记录实体访问

        Args:
            entity_id: 实体ID
        """
        with self.lock:
            now = time.time()

            # 更新访问时间戳
            if entity_id in self.entity_timestamps:
                created_time, _ = self.entity_timestamps[entity_id]
                self.entity_timestamps[entity_id] = (created_time, now)
            else:
                # 如果没有记录，即视为新创建
                self.entity_timestamps[entity_id] = (now, now)

            # 更新温度分类
            temperature = self.classifier.classify_node(entity_id)
            self.entity_temperature[entity_id] = temperature

            # 更新统计信息
            self.stats["accessed_entities"] += 1

    def record_relationship_access(
        self, relationship_id: str, source_id: str, target_id: str, relation_type: str
    ) -> None:
        """
        记录关系访问

        Args:
            relationship_id: 关系ID
            source_id: 源实体ID
            target_id: 目标实体ID
            relation_type: 关系类型
        """
        with self.lock:
            now = time.time()

            # 更新访问时间戳
            if relationship_id in self.relationship_timestamps:
                created_time, _ = self.relationship_timestamps[relationship_id]
                self.relationship_timestamps[relationship_id] = (created_time, now)
            else:
                # 如果没有记录，即视为新创建
                self.relationship_timestamps[relationship_id] = (now, now)

            # 更新温度分类
            temperature = self.classifier.classify_relation(source_id, target_id, relation_type)
            self.relationship_temperature[relationship_id] = temperature

            # 更新统计信息
            self.stats["accessed_relationships"] += 1

    def create_entity(self, entity: Entity) -> None:
        """
        创建实体

        Args:
            entity: 实体对象
        """
        with self.lock:
            now = time.time()

            # 记录时间戳
            self.entity_timestamps[entity.id] = (now, now)

            # 分类温度（新创建的实体默认为热数据）
            temperature = "hot"
            self.entity_temperature[entity.id] = temperature

            # 存储实体
            self.storage_strategy.store_entity(entity, temperature)

            # 更新统计信息
            self.stats["created_entities"] += 1

    def create_relationship(self, relationship: Relationship) -> None:
        """
        创建关系

        Args:
            relationship: 关系对象
        """
        with self.lock:
            now = time.time()

            # 记录时间戳
            self.relationship_timestamps[relationship.id] = (now, now)

            # 分类温度（新创建的关系默认为热数据）
            temperature = "hot"
            self.relationship_temperature[relationship.id] = temperature

            # 存储关系
            self.storage_strategy.store_relationship(relationship, temperature)

            # 更新统计信息
            self.stats["created_relationships"] += 1

    def get_entity(self, entity_id: str) -> Optional[Entity]:
        """
        获取实体

        Args:
            entity_id: 实体ID

        Returns:
            实体对象或None
        """
        with self.lock:
            # 如果不知道温度，则依次在各温度层查找
            if entity_id not in self.entity_temperature:
                for temp in ["hot", "warm", "cold"]:
                    entity = self.storage_strategy.retrieve_entity(entity_id, temp)
                    if entity:
                        # 记录温度和访问
                        self.entity_temperature[entity_id] = temp
                        self.record_entity_access(entity_id)
                        return entity
                return None

            # 已知温度，直接检索
            temperature = self.entity_temperature[entity_id]
            entity = self.storage_strategy.retrieve_entity(entity_id, temperature)

            if entity:
                # 记录访问
                self.record_entity_access(entity_id)
                return entity

            # 如果未找到，尝试其他温度层
            for temp in ["hot", "warm", "cold"]:
                if temp != temperature:
                    entity = self.storage_strategy.retrieve_entity(entity_id, temp)
                    if entity:
                        # 更新温度并记录访问
                        self.entity_temperature[entity_id] = temp
                        self.record_entity_access(entity_id)
                        return entity

            return None

    def get_relationship(self, relationship_id: str) -> Optional[Relationship]:
        """
        获取关系

        Args:
            relationship_id: 关系ID

        Returns:
            关系对象或None
        """
        with self.lock:
            # 如果不知道温度，则依次在各温度层查找
            if relationship_id not in self.relationship_temperature:
                for temp in ["hot", "warm", "cold"]:
                    relationship = self.storage_strategy.retrieve_relationship(
                        relationship_id, temp
                    )
                    if relationship:
                        # 记录温度和访问
                        self.relationship_temperature[relationship_id] = temp
                        self.record_relationship_access(
                            relationship_id,
                            relationship.source_id,
                            relationship.target_id,
                            relationship.relationship_type,
                        )
                        return relationship
                return None

            # 已知温度，直接检索
            temperature = self.relationship_temperature[relationship_id]
            relationship = self.storage_strategy.retrieve_relationship(relationship_id, temperature)

            if relationship:
                # 记录访问
                self.record_relationship_access(
                    relationship_id,
                    relationship.source_id,
                    relationship.target_id,
                    relationship.relationship_type,
                )
                return relationship

            # 如果未找到，尝试其他温度层
            for temp in ["hot", "warm", "cold"]:
                if temp != temperature:
                    relationship = self.storage_strategy.retrieve_relationship(
                        relationship_id, temp
                    )
                    if relationship:
                        # 更新温度并记录访问
                        self.relationship_temperature[relationship_id] = temp
                        self.record_relationship_access(
                            relationship_id,
                            relationship.source_id,
                            relationship.target_id,
                            relationship.relationship_type,
                        )
                        return relationship

            return None

    def migrate_data(self) -> Dict[str, Any]:
        """
        执行数据迁移，根据温度变化移动数据

        Returns:
            迁移统计信息
        """
        with self.lock:
            now = time.time()

            # 检查是否需要迁移
            last_migration = self.stats.get("last_migration_time") or 0
            if now - last_migration < self.migration_interval:
                return {
                    "status": "skipped",
                    "reason": "migration_interval_not_reached",
                    "next_migration_in": self.migration_interval - (now - last_migration),
                }

            # 更新迁移时间
            self.stats["last_migration_time"] = now
            self.stats["migration_count"] += 1

            # 记录迁移统计
            migration_stats = {
                "status": "success",
                "timestamp": now,
                "entity_migrations": {
                    "hot_to_warm": 0,
                    "warm_to_hot": 0,
                    "warm_to_cold": 0,
                    "cold_to_warm": 0,
                },
                "relationship_migrations": {
                    "hot_to_warm": 0,
                    "warm_to_hot": 0,
                    "warm_to_cold": 0,
                    "cold_to_warm": 0,
                },
                "expired_entities": 0,
                "expired_relationships": 0,
            }

            # 1. 重新计算所有数据的温度
            # 刷新温度分类器缓存，以获取最新温度
            self.classifier.clear_cache()

            # 2. 迁移实体
            for entity_id, current_temp in list(self.entity_temperature.items()):
                # 如果实体已过期，删除
                if entity_id in self.entity_timestamps:
                    created_time, last_access = self.entity_timestamps[entity_id]
                    if now - last_access > self.expiration_age:
                        # 从存储中删除
                        source_path = self.storage_strategy._get_entity_path(
                            entity_id, current_temp
                        )
                        if os.path.exists(source_path):
                            os.remove(source_path)

                        # 清理记录
                        del self.entity_temperature[entity_id]
                        del self.entity_timestamps[entity_id]

                        # 更新统计
                        migration_stats["expired_entities"] += 1
                        self.stats["expired_entities"] += 1
                        continue

                # 重新分类温度
                new_temp = self.classifier.classify_node(entity_id)

                # 如果温度变化了，执行迁移
                if new_temp != current_temp:
                    success = self.storage_strategy.migrate_entity(
                        entity_id, current_temp, new_temp
                    )

                    if success:
                        # 更新温度记录
                        self.entity_temperature[entity_id] = new_temp

                        # 更新统计
                        migration_key = f"{current_temp}_to_{new_temp}"
                        if migration_key in migration_stats["entity_migrations"]:
                            migration_stats["entity_migrations"][migration_key] += 1

                        self.stats["migrated_entities"] += 1

            # 3. 迁移关系
            for relationship_id, current_temp in list(self.relationship_temperature.items()):
                # 如果关系已过期，删除
                if relationship_id in self.relationship_timestamps:
                    created_time, last_access = self.relationship_timestamps[relationship_id]
                    if now - last_access > self.expiration_age:
                        # 从存储中删除
                        source_path = self.storage_strategy._get_relationship_path(
                            relationship_id, current_temp
                        )
                        if os.path.exists(source_path):
                            os.remove(source_path)

                        # 清理记录
                        del self.relationship_temperature[relationship_id]
                        del self.relationship_timestamps[relationship_id]

                        # 更新统计
                        migration_stats["expired_relationships"] += 1
                        self.stats["expired_relationships"] += 1
                        continue

                # 获取关系对象以确定源和目标实体
                relationship = self.storage_strategy.retrieve_relationship(
                    relationship_id, current_temp
                )
                if not relationship:
                    continue

                # 重新分类温度
                new_temp = self.classifier.classify_relation(
                    relationship.source_id, relationship.target_id, relationship.relationship_type
                )

                # 如果温度变化了，执行迁移
                if new_temp != current_temp:
                    success = self.storage_strategy.migrate_relationship(
                        relationship_id, current_temp, new_temp
                    )

                    if success:
                        # 更新温度记录
                        self.relationship_temperature[relationship_id] = new_temp

                        # 更新统计
                        migration_key = f"{current_temp}_to_{new_temp}"
                        if migration_key in migration_stats["relationship_migrations"]:
                            migration_stats["relationship_migrations"][migration_key] += 1

                        self.stats["migrated_relationships"] += 1

            return migration_stats

    def get_stats(self) -> Dict[str, Any]:
        """
        获取生命周期管理统计信息

        Returns:
            统计信息
        """
        with self.lock:
            # 复制基本统计信息
            stats = self.stats.copy()

            # 添加当前数据分布
            stats["current_distribution"] = {
                "entities": {
                    "hot": sum(1 for temp in self.entity_temperature.values() if temp == "hot"),
                    "warm": sum(1 for temp in self.entity_temperature.values() if temp == "warm"),
                    "cold": sum(1 for temp in self.entity_temperature.values() if temp == "cold"),
                    "total": len(self.entity_temperature),
                },
                "relationships": {
                    "hot": sum(
                        1 for temp in self.relationship_temperature.values() if temp == "hot"
                    ),
                    "warm": sum(
                        1 for temp in self.relationship_temperature.values() if temp == "warm"
                    ),
                    "cold": sum(
                        1 for temp in self.relationship_temperature.values() if temp == "cold"
                    ),
                    "total": len(self.relationship_temperature),
                },
            }

            # 添加温度分类器统计
            stats["classifier_stats"] = self.classifier.get_stats()

            # 添加存储策略统计
            stats["storage_stats"] = self.storage_strategy.get_stats()

            return stats


class AdaptiveCachingStrategy:
    """自适应缓存策略，根据数据温度和访问模式优化缓存"""

    def __init__(
        self,
        hot_node_tracker: HotNodeTracker,
        hot_relation_tracker: HotRelationTracker,
        query_cache: KnowledgeGraphQueryCache,
        preload_batch_size: int = 50,
        prediction_threshold: float = 0.7,
    ):
        """
        初始化自适应缓存策略

        Args:
            hot_node_tracker: 热点节点跟踪器
            hot_relation_tracker: 热点关系跟踪器
            query_cache: 查询缓存
            preload_batch_size: 预加载批量大小
            prediction_threshold: 预测阈值
        """
        self.hot_node_tracker = hot_node_tracker
        self.hot_relation_tracker = hot_relation_tracker
        self.query_cache = query_cache
        self.preload_batch_size = preload_batch_size
        self.prediction_threshold = prediction_threshold

        # 访问模式记录
        self.access_patterns = defaultdict(lambda: defaultdict(int))
        self.consecutive_access = []

        # 预测缓存
        self.predicted_accesses = set()

        # 性能指标
        self.stats = {
            "prediction_attempts": 0,
            "successful_predictions": 0,
            "preload_operations": 0,
            "preload_hits": 0,
            "adaptive_ttl_adjustments": 0,
        }

        self.lock = threading.RLock()

    def record_access_pattern(self, node_id: str) -> None:
        """
        记录访问模式

        Args:
            node_id: 节点ID
        """
        with self.lock:
            # 记录热点节点访问
            self.hot_node_tracker.record_access(node_id)

            # 记录连续访问模式
            if self.consecutive_access:
                last_node = self.consecutive_access[-1]
                self.access_patterns[last_node][node_id] += 1

            # 添加到连续访问记录
            self.consecutive_access.append(node_id)

            # 保持记录不过大
            if len(self.consecutive_access) > 100:
                self.consecutive_access = self.consecutive_access[-100:]

            # 检查是否命中预测
            if node_id in self.predicted_accesses:
                self.stats["successful_predictions"] += 1
                self.predicted_accesses.remove(node_id)

    def record_relation_access(self, source_id: str, target_id: str, relation_type: str) -> None:
        """
        记录关系访问

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            relation_type: 关系类型
        """
        with self.lock:
            # 记录热点关系访问
            self.hot_relation_tracker.record_relation_access(source_id, target_id, relation_type)

    def predict_next_accesses(self) -> List[str]:
        """
        预测下一步可能访问的节点

        Returns:
            节点ID列表
        """
        with self.lock:
            # 如果没有连续访问记录，无法预测
            if not self.consecutive_access:
                return []

            self.stats["prediction_attempts"] += 1

            # 获取最近访问的节点
            recent_nodes = self.consecutive_access[-3:]

            # 收集候选节点
            candidates = Counter()

            # 基于访问模式预测
            for node in recent_nodes:
                if node in self.access_patterns:
                    for next_node, count in self.access_patterns[node].items():
                        candidates[next_node] += count

            # 基于热点节点预测
            hot_nodes = dict(self.hot_node_tracker.get_hot_nodes())
            for node, score in hot_nodes.items():
                if node not in recent_nodes:
                    candidates[node] += score // 2  # 削弱热点权重

            # 基于热点关系预测
            for source, target in self.hot_relation_tracker.get_hot_entity_pairs():
                if source in recent_nodes and target not in recent_nodes:
                    candidates[target] += 1
                elif target in recent_nodes and source not in recent_nodes:
                    candidates[source] += 1

            # 移除已访问的节点
            for node in recent_nodes:
                candidates.pop(node, None)

            # 排序候选节点
            sorted_candidates = candidates.most_common(self.preload_batch_size)

            # 过滤低分候选
            predicted = [
                node
                for node, score in sorted_candidates
                if score >= self.prediction_threshold * max(candidates.values(), default=1)
            ]

            # 更新预测缓存
            self.predicted_accesses = set(predicted)

            return predicted

    def preload_data(
        self,
        entity_getter: Callable[[str], Any],
        relationship_getter: Callable[[str, str, str], Any],
    ) -> Dict[str, Any]:
        """
        预加载热点数据

        Args:
            entity_getter: 实体获取函数
            relationship_getter: 关系获取函数

        Returns:
            预加载统计信息
        """
        with self.lock:
            preload_stats = {
                "preloaded_entities": 0,
                "preloaded_relationships": 0,
                "prediction_hit_ratio": 0,
                "timestamp": time.time(),
            }

            # 预测下一步访问
            predicted_nodes = self.predict_next_accesses()

            # 预加载实体
            for node_id in predicted_nodes:
                entity_getter(node_id)
                preload_stats["preloaded_entities"] += 1

            # 预加载热点关系
            hot_pairs = self.hot_relation_tracker.get_hot_entity_pairs()[: self.preload_batch_size]
            for (source_id, target_id), _ in hot_pairs:
                # 尝试获取常见关系类型
                hot_relations = dict(self.hot_relation_tracker.get_hot_relations())
                for rel_type in hot_relations:
                    relationship_getter(source_id, target_id, rel_type)
                    preload_stats["preloaded_relationships"] += 1

            # 更新统计信息
            self.stats["preload_operations"] += 1

            # 计算预测命中率
            if self.stats["prediction_attempts"] > 0:
                preload_stats["prediction_hit_ratio"] = (
                    self.stats["successful_predictions"] / self.stats["prediction_attempts"]
                )

            return preload_stats

    def optimize_cache_ttl(self, node_id: str, default_ttl: int) -> int:
        """
        优化缓存TTL

        Args:
            node_id: 节点ID
            default_ttl: 默认TTL

        Returns:
            优化后的TTL
        """
        with self.lock:
            # 获取热点节点
            hot_nodes = dict(self.hot_node_tracker.get_hot_nodes())

            # 根据访问频率调整TTL
            if node_id in hot_nodes:
                access_count = hot_nodes[node_id]

                # 热点节点延长TTL
                if access_count > 50:
                    ttl = default_ttl * 4
                elif access_count > 20:
                    ttl = default_ttl * 2
                elif access_count > 10:
                    ttl = default_ttl * 1.5
                else:
                    ttl = default_ttl

                self.stats["adaptive_ttl_adjustments"] += 1
                return int(ttl)

            # 非热点节点使用默认TTL
            return default_ttl

    def flush_predicted_cache(self) -> None:
        """清空预测缓存"""
        with self.lock:
            self.predicted_accesses.clear()

    def get_stats(self) -> Dict[str, Any]:
        """
        获取缓存统计信息

        Returns:
            统计信息
        """
        with self.lock:
            stats = self.stats.copy()

            # 添加预测缓存状态
            stats["predicted_cache_size"] = len(self.predicted_accesses)

            # 添加访问模式统计
            pattern_stats = {
                "tracked_patterns": len(self.access_patterns),
                "avg_transitions_per_node": (
                    sum(len(transitions) for transitions in self.access_patterns.values())
                    / len(self.access_patterns)
                    if self.access_patterns
                    else 0
                ),
                "strongest_pattern": None,
                "strongest_pattern_score": 0,
            }

            # 寻找最强的访问模式
            max_count = 0
            max_pattern = None
            for source, targets in self.access_patterns.items():
                for target, count in targets.items():
                    if count > max_count:
                        max_count = count
                        max_pattern = (source, target)

            if max_pattern:
                pattern_stats["strongest_pattern"] = max_pattern
                pattern_stats["strongest_pattern_score"] = max_count

            stats["pattern_stats"] = pattern_stats

            # 添加查询缓存状态
            if self.query_cache:
                stats["query_cache_stats"] = self.query_cache.get_stats()

            return stats


class HotColdDataManager:
    """知识图谱热冷数据管理器，集成所有热冷数据管理功能"""

    def __init__(self, kg_system: Any, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化热冷数据管理器

        Args:
            kg_system: 知识图谱系统
            config: 配置字典
        """
        self.kg_system = kg_system
        self.config = config or {}

        # 创建热点数据跟踪器
        self.hot_node_tracker = HotNodeTracker(
            window_size=self.config.get("hot_node_window_size", 1000),
            hot_threshold=self.config.get("hot_node_threshold", 10),
            decay_factor=self.config.get("hot_node_decay_factor", 0.95),
        )

        self.hot_relation_tracker = HotRelationTracker(
            window_size=self.config.get("hot_relation_window_size", 500),
            hot_threshold=self.config.get("hot_relation_threshold", 5),
            decay_interval=self.config.get("hot_relation_decay_interval", 1000),
        )

        # 创建数据温度分类器
        self.temperature_classifier = DataTemperatureClassifier(
            self.hot_node_tracker,
            self.hot_relation_tracker,
            hot_threshold=self.config.get("temperature_hot_threshold", 10),
            warm_threshold=self.config.get("temperature_warm_threshold", 3),
            recency_window=self.config.get("temperature_recency_window", 86400),
        )

        # 创建存储策略
        storage_base_path = self.config.get("storage_base_path", "knowledge_data")

        self.storage_strategy = TieredStorageStrategy(
            hot_storage_path=os.path.join(storage_base_path, "hot"),
            warm_storage_path=os.path.join(storage_base_path, "warm"),
            cold_storage_path=os.path.join(storage_base_path, "cold"),
            cache_size=self.config.get("hot_cache_size", 1000),
        )

        # 创建数据生命周期管理器
        self.lifecycle_manager = DataLifecycleManager(
            self.temperature_classifier,
            self.storage_strategy,
            migration_interval=self.config.get("migration_interval", 3600),
            expiration_age=self.config.get("expiration_age", 30 * 86400),
        )

        # 创建自适应缓存策略
        self.cache_strategy = AdaptiveCachingStrategy(
            self.hot_node_tracker,
            self.hot_relation_tracker,
            self.kg_system.query_cache,
            preload_batch_size=self.config.get("preload_batch_size", 50),
            prediction_threshold=self.config.get("prediction_threshold", 0.7),
        )

        # 后台任务线程
        self.background_thread = None
        self.should_stop = threading.Event()

        logger.info("初始化知识图谱热冷数据管理器")

        # 后台任务默认不启动（见 _start_background_tasks 的说明）。生产接线由
        # KnowledgeGraphSystem 显式打开；单元测试构建的实例不再各留一个 1 秒轮询线程。
        if self.config.get("enable_background_tasks", False):
            self._start_background_tasks()
        else:
            logger.debug("热冷数据管理后台任务未启用（enable_background_tasks=False）")

    def _start_background_tasks(self) -> None:
        """启动后台任务（幂等）。

        为什么默认关闭：`__init__` 里无条件起一个「每秒醒一次的线程」意味着任何构造实例的
        单元测试都会永久留下一个线程，且不会有人调用 `shutdown()`。全量跑 3.4 万个测试时这些线程
        累到数百个，进程最终被信号杀掉——一次 exit=138 的整块失败。需要后台迁移的知识图谱系统
        用 `enable_background_tasks=True` 显式打开。
        """
        if self.background_thread is not None and self.background_thread.is_alive():
            return

        self.should_stop = threading.Event()
        self.background_thread = threading.Thread(
            target=self._background_worker, name="kg-hot-cold-worker", daemon=True
        )
        self.background_thread.start()

        logger.info("启动知识图谱热冷数据管理后台任务")

    def _background_worker(self) -> None:
        """后台工作线程"""
        next_migration_time = time.time() + self.config.get("initial_migration_delay", 300)
        next_preload_time = time.time() + self.config.get("initial_preload_delay", 60)

        while not self.should_stop.is_set():
            try:
                now = time.time()

                # 执行数据迁移
                if now >= next_migration_time:
                    self.lifecycle_manager.migrate_data()
                    next_migration_time = now + self.config.get("migration_interval", 3600)

                    # 应用衰减
                    self.hot_node_tracker.apply_decay()

                # 执行预加载
                if now >= next_preload_time:
                    self.cache_strategy.preload_data(
                        entity_getter=self.lifecycle_manager.get_entity,
                        relationship_getter=lambda s, t, r: self.lifecycle_manager.get_relationship(
                            f"{s}_{t}_{r}"
                        ),
                    )
                    next_preload_time = now + self.config.get("preload_interval", 60)

                # 用 Event.wait 代替 time.sleep：shutdown() 能立刻唤醒，而不是最多等 1 秒。
                self.should_stop.wait(1.0)

            except Exception as e:
                logger.error(f"后台任务异常: {e}")
                time.sleep(10)

    def handle_entity_access(self, entity_id: str) -> None:
        """
        处理实体访问

        Args:
            entity_id: 实体ID
        """
        # 记录访问模式
        self.cache_strategy.record_access_pattern(entity_id)

        # 记录生命周期访问
        self.lifecycle_manager.record_entity_access(entity_id)

    def handle_relationship_access(
        self, relationship_id: str, source_id: str, target_id: str, relation_type: str
    ) -> None:
        """
        处理关系访问

        Args:
            relationship_id: 关系ID
            source_id: 源实体ID
            target_id: 目标实体ID
            relation_type: 关系类型
        """
        # 记录关系访问
        self.cache_strategy.record_relation_access(source_id, target_id, relation_type)

        # 记录生命周期访问
        self.lifecycle_manager.record_relationship_access(
            relationship_id, source_id, target_id, relation_type
        )

    def add_entity(self, entity: Entity) -> None:
        """
        添加实体

        Args:
            entity: 实体对象
        """
        self.lifecycle_manager.create_entity(entity)

    def add_relationship(self, relationship: Relationship) -> None:
        """
        添加关系

        Args:
            relationship: 关系对象
        """
        self.lifecycle_manager.create_relationship(relationship)

    def get_entity(self, entity_id: str) -> Optional[Entity]:
        """
        获取实体

        Args:
            entity_id: 实体ID

        Returns:
            实体对象或None
        """
        entity = self.lifecycle_manager.get_entity(entity_id)

        if entity:
            # 记录访问
            self.handle_entity_access(entity_id)

        return entity

    def get_relationship(self, relationship_id: str) -> Optional[Relationship]:
        """
        获取关系

        Args:
            relationship_id: 关系ID

        Returns:
            关系对象或None
        """
        relationship = self.lifecycle_manager.get_relationship(relationship_id)

        if relationship:
            # 记录访问
            self.handle_relationship_access(
                relationship_id,
                relationship.source_id,
                relationship.target_id,
                relationship.relationship_type,
            )

        return relationship

    def get_optimized_ttl(self, key: str, default_ttl: int = 3600) -> int:
        """
        获取优化的TTL

        Args:
            key: 缓存键
            default_ttl: 默认TTL

        Returns:
            优化后的TTL
        """
        # 从键中提取实体ID（如果可能）
        entity_id = None

        # 尝试识别不同类型的键
        if key.startswith("neighborhood:"):
            # 邻域键，格式: neighborhood:hash(entity_id:depth:rel_types)
            # 无法直接提取实体ID
            pass
        elif key.startswith("path:"):
            # 路径键，格式: path:hash(source_id:target_id:max_depth)
            # 无法直接提取实体ID
            pass
        elif key.startswith("query:"):
            # 普通查询键
            # 尝试从元数据中提取实体ID
            entry = self.kg_system.query_cache.entries.get(key)
            if entry and entry.metadata and "entity_id" in entry.metadata:
                entity_id = entry.metadata["entity_id"]
        elif key.startswith("visualization:"):
            # 可视化键
            pass

        # 如果能确定实体ID，使用自适应TTL
        if entity_id:
            return self.cache_strategy.optimize_cache_ttl(entity_id, default_ttl)

        # 否则使用默认TTL
        return default_ttl

    def optimize_index_for_hot_data(self) -> Dict[str, Any]:
        """
        为热点数据优化索引

        Returns:
            优化结果
        """
        # 获取热点节点和关系
        hot_nodes = dict(self.hot_node_tracker.get_hot_nodes())
        hot_relations = dict(self.hot_relation_tracker.get_hot_relations())

        # 优化结果
        result = {"indexed_hot_nodes": 0, "indexed_hot_relations": 0, "timestamp": time.time()}

        # 将热点数据列表传递给图谱系统，以便优化索引
        # (实际实现时需要根据具体系统修改)
        if hasattr(self.kg_system, "memory_optimizer") and hasattr(
            self.kg_system.memory_optimizer, "smart_index"
        ):
            # 创建热点节点索引
            if self.kg_system.memory_optimizer.smart_index:
                # 获取图
                graph = self.kg_system.get_graph()

                # 为热点节点创建索引
                if not self.kg_system.memory_optimizer.smart_index.has_index("hot_nodes"):
                    self.kg_system.memory_optimizer.smart_index.create_index(
                        "hot_nodes",
                        graph,
                        lambda data: data.get("id") if data.get("id") in hot_nodes else None,
                    )
                    result["indexed_hot_nodes"] = len(hot_nodes)

                # 为热点关系类型创建索引
                if not self.kg_system.memory_optimizer.smart_index.has_index(
                    "hot_relationship_types"
                ):
                    self.kg_system.memory_optimizer.smart_index.create_index(
                        "hot_relationship_types",
                        graph,
                        lambda data: (
                            data.get("relationship_type")
                            if data.get("relationship_type") in hot_relations
                            else None
                        ),
                    )
                    result["indexed_hot_relations"] = len(hot_relations)

        return result

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息
        """
        stats = {
            "hot_node_stats": self.hot_node_tracker.get_stats(),
            "hot_relation_stats": self.hot_relation_tracker.get_stats(),
            "temperature_classifier_stats": self.temperature_classifier.get_stats(),
            "storage_stats": self.storage_strategy.get_stats(),
            "lifecycle_stats": self.lifecycle_manager.get_stats(),
            "cache_strategy_stats": self.cache_strategy.get_stats(),
            "timestamp": time.time(),
        }

        return stats

    def shutdown(self) -> None:
        """关闭热冷数据管理器（幂等）。"""
        # 停止后台任务
        self.should_stop.set()
        if self.background_thread and self.background_thread.is_alive():
            self.background_thread.join(timeout=5)
        self.background_thread = None

        logger.info("关闭知识图谱热冷数据管理器")
