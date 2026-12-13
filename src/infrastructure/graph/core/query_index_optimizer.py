"""
查询索引优化器模块

提供高效的知识图谱查询索引结构和多层缓存系统，
优化关系查询性能，减少数据库访问，提高查询效率。
"""

import hashlib
import json
import logging
import pickle
import threading
import time
from collections import Counter, OrderedDict, defaultdict
from collections.abc import Callable
from datetime import datetime
from typing import Any, Dict, Generic, List, Optional, Set, Tuple, TypeVar, Union


# 用于类型提示
T = TypeVar("T")
K = TypeVar("K")
V = TypeVar("V")

# 配置日志
logger = logging.getLogger(__name__)


class CacheKey:
    """缓存键生成器，为不同查询类型生成唯一标识符"""

    @staticmethod
    def generate(prefix: str, parts: Any) -> str:
        """
        生成缓存键

        Args:
            prefix: 键前缀
            parts: 用于生成键的部分

        Returns:
            缓存键
        """
        if isinstance(parts, dict):
            # 对字典排序并序列化
            serialized = json.dumps(parts, sort_keys=True)
        elif isinstance(parts, (list, tuple)):
            # 对列表元素序列化
            serialized = json.dumps(parts)
        else:
            # 字符串化其他类型
            serialized = str(parts)

        # 使用MD5生成固定长度的键
        hash_key = hashlib.md5(serialized.encode()).hexdigest()  # nosec B324
        return f"{prefix}:{hash_key}"

    @staticmethod
    def for_relation_query(query_type: str, params: Dict[str, Any]) -> str:
        """
        为关系查询生成缓存键

        Args:
            query_type: 查询类型
            params: 查询参数

        Returns:
            缓存键
        """
        return CacheKey.generate(f"relation:{query_type}", params)

    @staticmethod
    def for_entity_query(query_type: str, params: Dict[str, Any]) -> str:
        """
        为实体查询生成缓存键

        Args:
            query_type: 查询类型
            params: 查询参数

        Returns:
            缓存键
        """
        return CacheKey.generate(f"entity:{query_type}", params)

    @staticmethod
    def for_path_query(
        source_id: str, target_id: str, max_depth: int, relation_types: Optional[List[str]] = None
    ) -> str:
        """
        为路径查询生成缓存键

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            max_depth: 最大深度
            relation_types: 关系类型列表

        Returns:
            缓存键
        """
        relation_types_str = ",".join(sorted(relation_types)) if relation_types else "all"
        parts = {
            "source": source_id,
            "target": target_id,
            "depth": max_depth,
            "relation_types": relation_types_str,
        }
        return CacheKey.generate("path", parts)

    @staticmethod
    def for_neighborhood_query(
        entity_id: str, depth: int, relation_types: Optional[List[str]] = None
    ) -> str:
        """
        为邻域查询生成缓存键

        Args:
            entity_id: 实体ID
            depth: 深度
            relation_types: 关系类型列表

        Returns:
            缓存键
        """
        relation_types_str = ",".join(sorted(relation_types)) if relation_types else "all"
        parts = {"entity": entity_id, "depth": depth, "relation_types": relation_types_str}
        return CacheKey.generate("neighborhood", parts)

    @staticmethod
    def for_inference_query(
        source_id: str,
        max_depth: int,
        min_confidence: float,
        inference_types: Optional[List[str]] = None,
    ) -> str:
        """
        为推理查询生成缓存键

        Args:
            source_id: 源实体ID
            max_depth: 最大深度
            min_confidence: 最小置信度
            inference_types: 推理类型列表

        Returns:
            缓存键
        """
        inference_types_str = ",".join(sorted(inference_types)) if inference_types else "all"
        parts = {
            "source": source_id,
            "depth": max_depth,
            "confidence": min_confidence,
            "inference_types": inference_types_str,
        }
        return CacheKey.generate("inference", parts)


class CacheEntry:
    """缓存条目，存储缓存数据和元数据"""

    def __init__(
        self,
        data: Any,
        expiry: Optional[float] = None,
        size: Optional[int] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化缓存条目

        Args:
            data: 缓存数据
            expiry: 过期时间戳
            size: 数据大小（字节）
            metadata: 元数据
        """
        self.data = data
        self.created_at = time.time()
        self.last_accessed = self.created_at
        self.access_count = 0
        self.expiry = expiry

        # 估算大小（如果未提供）
        if size is None:
            try:
                self.size = len(pickle.dumps(data, protocol=4))
            except Exception:
                # 如果无法序列化，使用保守估计
                self.size = 1024
        else:
            self.size = size

        self.metadata = metadata or {}

    def is_expired(self) -> bool:
        """
        检查是否已过期

        Returns:
            是否已过期
        """
        if self.expiry is None:
            return False
        return time.time() > self.expiry

    def touch(self) -> None:
        """更新访问时间和计数"""
        self.last_accessed = time.time()
        self.access_count += 1

    def get_age(self) -> float:
        """
        获取条目年龄（秒）

        Returns:
            条目年龄
        """
        return time.time() - self.created_at

    def get_idle_time(self) -> float:
        """
        获取闲置时间（秒）

        Returns:
            闲置时间
        """
        return time.time() - self.last_accessed

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            条目字典表示
        """
        return {
            "created_at": datetime.fromtimestamp(self.created_at).isoformat(),
            "last_accessed": datetime.fromtimestamp(self.last_accessed).isoformat(),
            "access_count": self.access_count,
            "expiry": datetime.fromtimestamp(self.expiry).isoformat() if self.expiry else None,
            "size_bytes": self.size,
            "metadata": self.metadata,
        }


class CachePolicy:
    """缓存策略基类"""

    def should_evict(self, entries: Dict[str, CacheEntry], max_size: int) -> List[str]:
        """
        确定应该移除的缓存键

        Args:
            entries: 缓存条目
            max_size: 最大缓存大小

        Returns:
            要移除的键列表
        """
        raise NotImplementedError()

    def on_access(self, key: str, entry: CacheEntry) -> None:
        """
        当访问缓存项时调用

        Args:
            key: 缓存键
            entry: 缓存条目
        """
        pass

    def on_add(self, key: str, entry: CacheEntry) -> None:
        """
        当添加缓存项时调用

        Args:
            key: 缓存键
            entry: 缓存条目
        """
        pass

    def on_remove(self, key: str) -> None:
        """
        当移除缓存项时调用

        Args:
            key: 缓存键
        """
        pass


class LRUCachePolicy(CachePolicy):
    """最近最少使用（LRU）缓存策略"""

    def __init__(self) -> None:
        """初始化LRU策略"""
        self._access_order = OrderedDict()  # 按访问顺序排序的键

    def on_access(self, key: str, entry: CacheEntry) -> None:
        """
        当访问缓存项时调用

        Args:
            key: 缓存键
            entry: 缓存条目
        """
        # 将键移到末尾（最近使用）
        if key in self._access_order:
            self._access_order.move_to_end(key)

    def on_add(self, key: str, entry: CacheEntry) -> None:
        """
        当添加缓存项时调用

        Args:
            key: 缓存键
            entry: 缓存条目
        """
        # 添加到末尾
        self._access_order[key] = None

    def on_remove(self, key: str) -> None:
        """
        当移除缓存项时调用

        Args:
            key: 缓存键
        """
        # 从访问顺序中移除
        self._access_order.pop(key, None)

    def should_evict(self, entries: Dict[str, CacheEntry], max_size: int) -> List[str]:
        """
        根据LRU策略确定应该移除的缓存键

        Args:
            entries: 缓存条目
            max_size: 最大缓存大小

        Returns:
            要移除的键列表
        """
        # 计算当前缓存大小
        current_size = sum(entry.size for entry in entries.values())

        # 如果未超过最大大小，不淘汰
        if current_size <= max_size:
            return []

        # 从最老到最新排序的键
        ordered_keys = list(self._access_order.keys())

        # 计算需要释放的空间
        needed_space = current_size - max_size

        # 淘汰最旧的条目，直到空间足够
        to_evict = []
        freed_space = 0

        for key in ordered_keys:
            if key in entries:  # 确保键在条目中
                to_evict.append(key)
                freed_space += entries[key].size

                if freed_space >= needed_space:
                    break

        return to_evict


class LFUCachePolicy(CachePolicy):
    """最不经常使用（LFU）缓存策略"""

    def __init__(self) -> None:
        """初始化LFU策略"""
        self._access_counts = Counter()  # 键到访问次数的映射
        self._access_times = {}  # 键到最后访问时间的映射

    def on_access(self, key: str, entry: CacheEntry) -> None:
        """
        当访问缓存项时调用

        Args:
            key: 缓存键
            entry: 缓存条目
        """
        # 增加访问次数
        self._access_counts[key] += 1
        # 更新最后访问时间
        self._access_times[key] = time.time()

    def on_add(self, key: str, entry: CacheEntry) -> None:
        """
        当添加缓存项时调用

        Args:
            key: 缓存键
            entry: 缓存条目
        """
        # 初始化访问计数
        self._access_counts[key] = 0
        self._access_times[key] = time.time()

    def on_remove(self, key: str) -> None:
        """
        当移除缓存项时调用

        Args:
            key: 缓存键
        """
        # 移除访问计数
        self._access_counts.pop(key, None)
        self._access_times.pop(key, None)

    def should_evict(self, entries: Dict[str, CacheEntry], max_size: int) -> List[str]:
        """
        根据LFU策略确定应该移除的缓存键

        Args:
            entries: 缓存条目
            max_size: 最大缓存大小

        Returns:
            要移除的键列表
        """
        # 计算当前缓存大小
        current_size = sum(entry.size for entry in entries.values())

        # 如果未超过最大大小，不淘汰
        if current_size <= max_size:
            return []

        # 按访问次数，次数相同则按最后访问时间排序
        def sort_key(key: Any) -> Any:
            return (self._access_counts[key], -self._access_times.get(key, 0))

        # 按访问频率排序（低到高）
        ordered_keys = sorted([k for k in entries.keys() if k in self._access_counts], key=sort_key)

        # 计算需要释放的空间
        needed_space = current_size - max_size

        # 淘汰最不常用的条目，直到空间足够
        to_evict = []
        freed_space = 0

        for key in ordered_keys:
            to_evict.append(key)
            freed_space += entries[key].size

            if freed_space >= needed_space:
                break

        return to_evict


class FrequencyBasedPolicy(CachePolicy):
    """基于频率的混合策略，结合LFU和年龄因素"""

    def __init__(self, age_factor: float = 0.2) -> None:
        """
        初始化频率策略

        Args:
            age_factor: 年龄因子（0-1）
        """
        self._access_counts = Counter()  # 键到访问次数的映射
        self._access_times = {}  # 键到最后访问时间的映射
        self._creation_times = {}  # 键到创建时间的映射
        self.age_factor = age_factor  # 年龄因子

    def on_access(self, key: str, entry: CacheEntry) -> None:
        """
        当访问缓存项时调用

        Args:
            key: 缓存键
            entry: 缓存条目
        """
        # 增加访问次数
        self._access_counts[key] += 1
        # 更新最后访问时间
        self._access_times[key] = time.time()

    def on_add(self, key: str, entry: CacheEntry) -> None:
        """
        当添加缓存项时调用

        Args:
            key: 缓存键
            entry: 缓存条目
        """
        # 初始化访问计数
        self._access_counts[key] = 0
        self._access_times[key] = time.time()
        self._creation_times[key] = time.time()

    def on_remove(self, key: str) -> None:
        """
        当移除缓存项时调用

        Args:
            key: 缓存键
        """
        # 移除访问计数
        self._access_counts.pop(key, None)
        self._access_times.pop(key, None)
        self._creation_times.pop(key, None)

    def should_evict(self, entries: Dict[str, CacheEntry], max_size: int) -> List[str]:
        """
        根据频率策略确定应该移除的缓存键

        Args:
            entries: 缓存条目
            max_size: 最大缓存大小

        Returns:
            要移除的键列表
        """
        # 计算当前缓存大小
        current_size = sum(entry.size for entry in entries.values())

        # 如果未超过最大大小，不淘汰
        if current_size <= max_size:
            return []

        now = time.time()

        # 计算每个键的热度分数
        # 热度 = 访问频率 / (1 + 年龄因子 * 年龄)
        scores = {}
        for key in entries:
            if key in self._access_counts:
                frequency = self._access_counts[key]
                age = now - self._creation_times.get(key, now)
                age_seconds = max(1, age)  # 防止除以零

                # 计算热度分数（越大越热）
                scores[key] = frequency / (1 + self.age_factor * age_seconds / 3600)  # 转换为小时

        # 按热度排序（低到高）
        ordered_keys = sorted(
            [k for k in entries.keys() if k in scores], key=lambda k: scores.get(k, 0)
        )

        # 计算需要释放的空间
        needed_space = current_size - max_size

        # 淘汰热度最低的条目，直到空间足够
        to_evict = []
        freed_space = 0

        for key in ordered_keys:
            to_evict.append(key)
            freed_space += entries[key].size

            if freed_space >= needed_space:
                break

        return to_evict


class MultiLayerCache:
    """
    多层缓存系统

    提供L1/L2/L3三级缓存，优化不同访问模式的查询性能。
    L1: 内存高速缓存，存放最热点数据
    L2: 内存标准缓存，存放常用数据
    L3: 内存扩展缓存，存放大容量数据
    """

    def __init__(
        self,
        l1_size: int = 10 * 1024 * 1024,  # 10MB
        l2_size: int = 100 * 1024 * 1024,  # 100MB
        l3_size: int = 500 * 1024 * 1024,  # 500MB
        l1_ttl: int = 300,  # 5分钟
        l2_ttl: int = 1800,  # 30分钟
        l3_ttl: int = 7200,  # 2小时
        enable_frequency_tracking: bool = True,
    ):
        """
        初始化多层缓存

        Args:
            l1_size: L1缓存大小（字节）
            l2_size: L2缓存大小（字节）
            l3_size: L3缓存大小（字节）
            l1_ttl: L1默认TTL（秒）
            l2_ttl: L2默认TTL（秒）
            l3_ttl: L3默认TTL（秒）
            enable_frequency_tracking: 是否启用频率跟踪
        """
        # 缓存层设置
        self.l1_size = l1_size
        self.l2_size = l2_size
        self.l3_size = l3_size
        self.l1_ttl = l1_ttl
        self.l2_ttl = l2_ttl
        self.l3_ttl = l3_ttl

        # 缓存存储
        self.l1_cache: Dict[str, CacheEntry] = {}
        self.l2_cache: Dict[str, CacheEntry] = {}
        self.l3_cache: Dict[str, CacheEntry] = {}

        # 缓存策略
        self.l1_policy = LRUCachePolicy()
        self.l2_policy = LRUCachePolicy()
        self.l3_policy = FrequencyBasedPolicy()

        # 统计
        self.stats = {
            "l1": {"hits": 0, "misses": 0, "size_bytes": 0},
            "l2": {"hits": 0, "misses": 0, "size_bytes": 0},
            "l3": {"hits": 0, "misses": 0, "size_bytes": 0},
        }

        # 锁
        self.lock = threading.RLock()

        # 启用频率跟踪
        self.enable_frequency_tracking = enable_frequency_tracking
        self.access_frequency = Counter() if enable_frequency_tracking else None
        self.frequency_history = {}  # 键 -> [(时间戳, 频率)]

        # 热点内容管理
        self.hot_keys = set()  # 热点键集合
        self.hot_threshold = 10  # 热点阈值

        logger.info(
            f"初始化多层缓存：L1={l1_size / (1024 * 1024):.1f}MB, L2={l2_size / (1024 * 1024):.1f}MB, L3={l3_size / (1024 * 1024):.1f}MB"
        )

    def get(self, key: str) -> Optional[Any]:
        """
        从缓存获取数据

        使用分层策略从缓存中获取数据，并根据访问特征动态调整缓存位置。

        Args:
            key: 缓存键

        Returns:
            缓存数据或None
        """
        with self.lock:
            # 更新访问频率
            if self.enable_frequency_tracking:
                self.access_frequency[key] += 1

                # 记录访问频率历史（每10次访问）
                if key not in self.frequency_history:
                    self.frequency_history[key] = []

                if self.access_frequency[key] % 10 == 0:
                    self.frequency_history[key].append((time.time(), self.access_frequency[key]))

                    # 限制历史记录大小
                    if len(self.frequency_history[key]) > 10:
                        self.frequency_history[key].pop(0)

                # 更新热点集合
                if self.access_frequency[key] > self.hot_threshold and key not in self.hot_keys:
                    self.hot_keys.add(key)
                    logger.debug(f"键 '{key}' 已成为热点数据")

            # 首先检查L1缓存
            if key in self.l1_cache:
                entry = self.l1_cache[key]

                # 检查是否过期
                if entry.is_expired():
                    self._remove_entry("l1", key)
                    self.stats["l1"]["misses"] += 1
                else:
                    # 更新访问统计
                    entry.touch()
                    self.l1_policy.on_access(key, entry)
                    self.stats["l1"]["hits"] += 1
                    return entry.data
            else:
                self.stats["l1"]["misses"] += 1

            # 其次检查L2缓存
            if key in self.l2_cache:
                entry = self.l2_cache[key]

                # 检查是否过期
                if entry.is_expired():
                    self._remove_entry("l2", key)
                    self.stats["l2"]["misses"] += 1
                else:
                    # 更新访问统计
                    entry.touch()
                    self.l2_policy.on_access(key, entry)
                    self.stats["l2"]["hits"] += 1

                    # 如果是热点数据，考虑提升到L1
                    if self.enable_frequency_tracking and key in self.hot_keys:
                        self._promote_to_l1(key)

                    return entry.data
            else:
                self.stats["l2"]["misses"] += 1

            # 最后检查L3缓存
            if key in self.l3_cache:
                entry = self.l3_cache[key]

                # 检查是否过期
                if entry.is_expired():
                    self._remove_entry("l3", key)
                    self.stats["l3"]["misses"] += 1
                else:
                    # 更新访问统计
                    entry.touch()
                    self.l3_policy.on_access(key, entry)
                    self.stats["l3"]["hits"] += 1

                    # 如果频繁访问，考虑提升到L2
                    if entry.access_count >= 3:
                        self._promote_to_l2(key)

                    return entry.data
            else:
                self.stats["l3"]["misses"] += 1

            # 未找到
            return None

    def put(self, key: str, data: Any, layer: str = "auto", ttl: Optional[int] = None) -> bool:
        """
        添加数据到缓存

        Args:
            key: 缓存键
            data: 缓存数据
            layer: 缓存层级，可选 "l1", "l2", "l3", "auto"
            ttl: 生存时间（秒）

        Returns:
            是否成功添加
        """
        with self.lock:
            # 自动决定缓存层级
            if layer == "auto":
                if self.enable_frequency_tracking and key in self.hot_keys:
                    layer = "l1"
                else:
                    # 估算数据大小
                    try:
                        data_size = len(pickle.dumps(data, protocol=4))

                        # 根据大小决定层级
                        if data_size < 10 * 1024:  # 小于10KB
                            layer = "l1"
                        elif data_size < 100 * 1024:  # 小于100KB
                            layer = "l2"
                        else:
                            layer = "l3"
                    except Exception:
                        # 如果无法序列化，默认使用l2
                        layer = "l2"

            # 根据层级设置TTL
            if ttl is None:
                if layer == "l1":
                    ttl = self.l1_ttl
                elif layer == "l2":
                    ttl = self.l2_ttl
                else:
                    ttl = self.l3_ttl

            # 计算过期时间
            expiry = time.time() + ttl if ttl is not None else None

            # 创建缓存条目
            entry = CacheEntry(data, expiry)

            # 根据层级添加缓存
            if layer == "l1":
                return self._put_l1(key, entry)
            if layer == "l2":
                return self._put_l2(key, entry)
            # l3
            return self._put_l3(key, entry)

    def _put_l1(self, key: str, entry: CacheEntry) -> bool:
        """向L1缓存添加条目"""
        # 移除现有条目（如果存在）
        self._remove_entry_from_all_layers(key)

        # 添加到L1
        self.l1_cache[key] = entry
        self.stats["l1"]["size_bytes"] += entry.size
        self.l1_policy.on_add(key, entry)

        # 强制执行大小限制
        self._enforce_l1_size_limit()

        return True

    def _put_l2(self, key: str, entry: CacheEntry) -> bool:
        """向L2缓存添加条目"""
        # 移除现有条目（如果存在）
        self._remove_entry_from_all_layers(key)

        # 添加到L2
        self.l2_cache[key] = entry
        self.stats["l2"]["size_bytes"] += entry.size
        self.l2_policy.on_add(key, entry)

        # 强制执行大小限制
        self._enforce_l2_size_limit()

        return True

    def _put_l3(self, key: str, entry: CacheEntry) -> bool:
        """向L3缓存添加条目"""
        # 移除现有条目（如果存在）
        self._remove_entry_from_all_layers(key)

        # 添加到L3
        self.l3_cache[key] = entry
        self.stats["l3"]["size_bytes"] += entry.size
        self.l3_policy.on_add(key, entry)

        # 强制执行大小限制
        self._enforce_l3_size_limit()

        return True

    def _remove_entry_from_all_layers(self, key: str) -> None:
        """从所有缓存层移除条目"""
        if key in self.l1_cache:
            self._remove_entry("l1", key)

        if key in self.l2_cache:
            self._remove_entry("l2", key)

        if key in self.l3_cache:
            self._remove_entry("l3", key)

    def _remove_entry(self, layer: str, key: str) -> None:
        """
        从指定缓存层移除条目

        Args:
            layer: 缓存层级
            key: 缓存键
        """
        if layer == "l1":
            if key in self.l1_cache:
                self.stats["l1"]["size_bytes"] -= self.l1_cache[key].size
                self.l1_policy.on_remove(key)
                del self.l1_cache[key]
        elif layer == "l2":
            if key in self.l2_cache:
                self.stats["l2"]["size_bytes"] -= self.l2_cache[key].size
                self.l2_policy.on_remove(key)
                del self.l2_cache[key]
        elif layer == "l3":
            if key in self.l3_cache:
                self.stats["l3"]["size_bytes"] -= self.l3_cache[key].size
                self.l3_policy.on_remove(key)
                del self.l3_cache[key]

    def _promote_to_l1(self, key: str) -> None:
        """将L2中的条目提升到L1"""
        if key in self.l2_cache:
            entry = self.l2_cache[key]

            # 从L2移除
            self._remove_entry("l2", key)

            # 添加到L1
            self.l1_cache[key] = entry
            self.stats["l1"]["size_bytes"] += entry.size
            self.l1_policy.on_add(key, entry)

            # 强制执行大小限制
            self._enforce_l1_size_limit()

            logger.debug(f"将键 '{key}' 从L2提升到L1")

    def _promote_to_l2(self, key: str) -> None:
        """将L3中的条目提升到L2"""
        if key in self.l3_cache:
            entry = self.l3_cache[key]

            # 从L3移除
            self._remove_entry("l3", key)

            # 添加到L2
            self.l2_cache[key] = entry
            self.stats["l2"]["size_bytes"] += entry.size
            self.l2_policy.on_add(key, entry)

            # 强制执行大小限制
            self._enforce_l2_size_limit()

            logger.debug(f"将键 '{key}' 从L3提升到L2")

    def _enforce_l1_size_limit(self) -> None:
        """强制执行L1大小限制"""
        if self.stats["l1"]["size_bytes"] <= self.l1_size:
            return

        # 获取要淘汰的键
        to_evict = self.l1_policy.should_evict(self.l1_cache, self.l1_size)

        # 淘汰键
        for key in to_evict:
            # 将条目降级到L2
            if key in self.l1_cache:
                entry = self.l1_cache[key]

                # 从L1移除
                self._remove_entry("l1", key)

                # 添加到L2
                self.l2_cache[key] = entry
                self.stats["l2"]["size_bytes"] += entry.size
                self.l2_policy.on_add(key, entry)

        # 递归强制执行L2大小限制
        self._enforce_l2_size_limit()

    def _enforce_l2_size_limit(self) -> None:
        """强制执行L2大小限制"""
        if self.stats["l2"]["size_bytes"] <= self.l2_size:
            return

        # 获取要淘汰的键
        to_evict = self.l2_policy.should_evict(self.l2_cache, self.l2_size)

        # 淘汰键
        for key in to_evict:
            # 将条目降级到L3
            if key in self.l2_cache:
                entry = self.l2_cache[key]

                # 从L2移除
                self._remove_entry("l2", key)

                # 添加到L3
                self.l3_cache[key] = entry
                self.stats["l3"]["size_bytes"] += entry.size
                self.l3_policy.on_add(key, entry)

        # 递归强制执行L3大小限制
        self._enforce_l3_size_limit()

    def _enforce_l3_size_limit(self) -> None:
        """强制执行L3大小限制"""
        if self.stats["l3"]["size_bytes"] <= self.l3_size:
            return

        # 获取要淘汰的键
        to_evict = self.l3_policy.should_evict(self.l3_cache, self.l3_size)

        # 淘汰键
        for key in to_evict:
            # 完全移除条目
            self._remove_entry("l3", key)

            # 如果是热点数据，从热点集合中移除
            if self.enable_frequency_tracking and key in self.hot_keys:
                self.hot_keys.remove(key)

    def invalidate(self, key: str) -> bool:
        """
        使缓存键失效

        Args:
            key: 缓存键

        Returns:
            是否成功使其失效
        """
        with self.lock:
            result = False

            # 从所有层移除
            if key in self.l1_cache:
                self._remove_entry("l1", key)
                result = True

            if key in self.l2_cache:
                self._remove_entry("l2", key)
                result = True

            if key in self.l3_cache:
                self._remove_entry("l3", key)
                result = True

            # 清理频率统计
            if self.enable_frequency_tracking:
                self.access_frequency.pop(key, None)
                self.frequency_history.pop(key, None)
                if key in self.hot_keys:
                    self.hot_keys.remove(key)

            return result

    def invalidate_pattern(self, prefix: str) -> int:
        """
        使匹配前缀的缓存键失效

        Args:
            prefix: 键前缀

        Returns:
            失效条目数量
        """
        with self.lock:
            invalid_count = 0

            # 收集所有匹配的键
            l1_keys = [k for k in self.l1_cache.keys() if k.startswith(prefix)]
            l2_keys = [k for k in self.l2_cache.keys() if k.startswith(prefix)]
            l3_keys = [k for k in self.l3_cache.keys() if k.startswith(prefix)]

            # 移除L1条目
            for key in l1_keys:
                self._remove_entry("l1", key)
                invalid_count += 1

            # 移除L2条目
            for key in l2_keys:
                self._remove_entry("l2", key)
                invalid_count += 1

            # 移除L3条目
            for key in l3_keys:
                self._remove_entry("l3", key)
                invalid_count += 1

            # 更新频率统计
            if self.enable_frequency_tracking:
                all_keys = set(l1_keys + l2_keys + l3_keys)
                for key in all_keys:
                    self.access_frequency.pop(key, None)
                    self.frequency_history.pop(key, None)

                    if key in self.hot_keys:
                        self.hot_keys.remove(key)

            return invalid_count

    def clear(self) -> None:
        """清空所有缓存"""
        with self.lock:
            # 清空缓存
            self.l1_cache = {}
            self.l2_cache = {}
            self.l3_cache = {}

            # 重置统计
            self.stats = {
                "l1": {"hits": 0, "misses": 0, "size_bytes": 0},
                "l2": {"hits": 0, "misses": 0, "size_bytes": 0},
                "l3": {"hits": 0, "misses": 0, "size_bytes": 0},
            }

            # 清理频率统计
            if self.enable_frequency_tracking:
                self.access_frequency = Counter()
                self.frequency_history = {}
                self.hot_keys = set()

            # 重置策略
            self.l1_policy = LRUCachePolicy()
            self.l2_policy = LRUCachePolicy()
            self.l3_policy = FrequencyBasedPolicy()

            logger.info("已清空所有缓存")

    def get_stats(self) -> Dict[str, Any]:
        """
        获取缓存统计信息

        Returns:
            统计信息
        """
        with self.lock:
            # 计算命中率
            l1_hit_ratio = self._calculate_hit_ratio(self.stats["l1"])
            l2_hit_ratio = self._calculate_hit_ratio(self.stats["l2"])
            l3_hit_ratio = self._calculate_hit_ratio(self.stats["l3"])

            # 计算总命中率
            total_hits = (
                self.stats["l1"]["hits"] + self.stats["l2"]["hits"] + self.stats["l3"]["hits"]
            )
            total_requests = total_hits + self.stats["l1"]["misses"]  # L1缺失就是总缺失
            total_hit_ratio = total_hits / total_requests if total_requests > 0 else 0

            # 生成统计信息
            stats = {
                "l1": {
                    "items_count": len(self.l1_cache),
                    "size_bytes": self.stats["l1"]["size_bytes"],
                    "max_size_bytes": self.l1_size,
                    "usage_percent": (
                        (self.stats["l1"]["size_bytes"] / self.l1_size * 100)
                        if self.l1_size > 0
                        else 0
                    ),
                    "hits": self.stats["l1"]["hits"],
                    "misses": self.stats["l1"]["misses"],
                    "hit_ratio": l1_hit_ratio,
                },
                "l2": {
                    "items_count": len(self.l2_cache),
                    "size_bytes": self.stats["l2"]["size_bytes"],
                    "max_size_bytes": self.l2_size,
                    "usage_percent": (
                        (self.stats["l2"]["size_bytes"] / self.l2_size * 100)
                        if self.l2_size > 0
                        else 0
                    ),
                    "hits": self.stats["l2"]["hits"],
                    "misses": self.stats["l2"]["misses"],
                    "hit_ratio": l2_hit_ratio,
                },
                "l3": {
                    "items_count": len(self.l3_cache),
                    "size_bytes": self.stats["l3"]["size_bytes"],
                    "max_size_bytes": self.l3_size,
                    "usage_percent": (
                        (self.stats["l3"]["size_bytes"] / self.l3_size * 100)
                        if self.l3_size > 0
                        else 0
                    ),
                    "hits": self.stats["l3"]["hits"],
                    "misses": self.stats["l3"]["misses"],
                    "hit_ratio": l3_hit_ratio,
                },
                "total": {
                    "items_count": len(self.l1_cache) + len(self.l2_cache) + len(self.l3_cache),
                    "size_bytes": (
                        self.stats["l1"]["size_bytes"]
                        + self.stats["l2"]["size_bytes"]
                        + self.stats["l3"]["size_bytes"]
                    ),
                    "hit_ratio": total_hit_ratio,
                    "hot_keys_count": len(self.hot_keys) if self.enable_frequency_tracking else 0,
                },
            }

            # 添加热点数据统计
            if self.enable_frequency_tracking and self.hot_keys:
                # 获取top-10热点键
                top_hot_keys = sorted(
                    self.hot_keys, key=lambda k: self.access_frequency.get(k, 0), reverse=True
                )[:10]

                stats["hot_keys"] = {
                    "count": len(self.hot_keys),
                    "top_10": [
                        {"key": k, "frequency": self.access_frequency.get(k, 0)}
                        for k in top_hot_keys
                    ],
                }

            return stats

    def _calculate_hit_ratio(self, layer_stats: Dict[str, int]) -> float:
        """计算命中率"""
        total = layer_stats["hits"] + layer_stats["misses"]
        return layer_stats["hits"] / total if total > 0 else 0


class RelationIndex:
    """关系索引，提供高效关系查询"""

    def __init__(self) -> None:
        """初始化关系索引"""
        # 基础索引
        self.type_index = defaultdict(list)  # 关系类型 -> 关系列表
        self.source_index = defaultdict(list)  # 源实体ID -> 关系列表
        self.target_index = defaultdict(list)  # 目标实体ID -> 关系列表
        self.id_index = {}  # 关系ID -> 关系

        # 复合索引
        self.source_type_index = defaultdict(list)  # (源ID, 类型) -> 关系列表
        self.target_type_index = defaultdict(list)  # (目标ID, 类型) -> 关系列表
        self.source_target_index = defaultdict(list)  # (源ID, 目标ID) -> 关系列表

        # 完整索引
        self.full_index = {}  # (源ID, 目标ID, 类型) -> 关系

        # 状态
        self.size = 0
        self.update_time = time.time()
        self.lock = threading.RLock()

    def add_relation(self, relation: Any) -> None:
        """
        添加关系到索引

        Args:
            relation: 关系对象
        """
        with self.lock:
            relation_id = relation.id
            source_id = relation.source_id
            target_id = relation.target_id
            relationship_type = relation.relationship_type.value

            # 更新基础索引
            self.type_index[relationship_type].append(relation)
            self.source_index[source_id].append(relation)
            self.target_index[target_id].append(relation)
            self.id_index[relation_id] = relation

            # 更新复合索引
            self.source_type_index[(source_id, relationship_type)].append(relation)
            self.target_type_index[(target_id, relationship_type)].append(relation)
            self.source_target_index[(source_id, target_id)].append(relation)

            # 更新完整索引
            self.full_index[(source_id, target_id, relationship_type)] = relation

            # 更新状态
            self.size += 1
            self.update_time = time.time()

    def remove_relation(self, relation_id: str) -> bool:
        """
        从索引移除关系

        Args:
            relation_id: 关系ID

        Returns:
            是否成功移除
        """
        with self.lock:
            if relation_id not in self.id_index:
                return False

            relation = self.id_index[relation_id]
            source_id = relation.source_id
            target_id = relation.target_id
            relationship_type = relation.relationship_type.value

            # 从基础索引移除
            if relationship_type in self.type_index:
                self.type_index[relationship_type] = [
                    r for r in self.type_index[relationship_type] if r.id != relation_id
                ]

            if source_id in self.source_index:
                self.source_index[source_id] = [
                    r for r in self.source_index[source_id] if r.id != relation_id
                ]

            if target_id in self.target_index:
                self.target_index[target_id] = [
                    r for r in self.target_index[target_id] if r.id != relation_id
                ]

            # 从复合索引移除
            st_key = (source_id, relationship_type)
            if st_key in self.source_type_index:
                self.source_type_index[st_key] = [
                    r for r in self.source_type_index[st_key] if r.id != relation_id
                ]

            tt_key = (target_id, relationship_type)
            if tt_key in self.target_type_index:
                self.target_type_index[tt_key] = [
                    r for r in self.target_type_index[tt_key] if r.id != relation_id
                ]

            st_key = (source_id, target_id)
            if st_key in self.source_target_index:
                self.source_target_index[st_key] = [
                    r for r in self.source_target_index[st_key] if r.id != relation_id
                ]

            # 从完整索引移除
            full_key = (source_id, target_id, relationship_type)
            if full_key in self.full_index:
                del self.full_index[full_key]

            # 从ID索引移除
            del self.id_index[relation_id]

            # 更新状态
            self.size -= 1
            self.update_time = time.time()

            return True

    def get_relations_by_source(self, source_id: str) -> List[Any]:
        """根据源ID获取关系"""
        with self.lock:
            return self.source_index.get(source_id, [])

    def get_relations_by_target(self, target_id: str) -> List[Any]:
        """根据目标ID获取关系"""
        with self.lock:
            return self.target_index.get(target_id, [])

    def get_relations_by_type(self, relation_type: str) -> List[Any]:
        """根据关系类型获取关系"""
        with self.lock:
            return self.type_index.get(relation_type, [])

    def get_relations_by_source_and_type(self, source_id: str, relation_type: str) -> List[Any]:
        """根据源ID和关系类型获取关系"""
        with self.lock:
            return self.source_type_index.get((source_id, relation_type), [])

    def get_relations_by_target_and_type(self, target_id: str, relation_type: str) -> List[Any]:
        """根据目标ID和关系类型获取关系"""
        with self.lock:
            return self.target_type_index.get((target_id, relation_type), [])

    def get_relations_by_source_and_target(self, source_id: str, target_id: str) -> List[Any]:
        """根据源ID和目标ID获取关系"""
        with self.lock:
            return self.source_target_index.get((source_id, target_id), [])

    def get_relation(self, relation_id: str) -> Any:
        """根据关系ID获取关系"""
        with self.lock:
            return self.id_index.get(relation_id)

    def get_relation_by_endpoints_and_type(
        self, source_id: str, target_id: str, relation_type: str
    ) -> Any:
        """根据源ID、目标ID和关系类型获取关系"""
        with self.lock:
            return self.full_index.get((source_id, target_id, relation_type))

    def clear(self) -> None:
        """清空索引"""
        with self.lock:
            self.type_index = defaultdict(list)
            self.source_index = defaultdict(list)
            self.target_index = defaultdict(list)
            self.id_index = {}
            self.source_type_index = defaultdict(list)
            self.target_type_index = defaultdict(list)
            self.source_target_index = defaultdict(list)
            self.full_index = {}
            self.size = 0
            self.update_time = time.time()


class QueryIndexOptimizer:
    """
    查询索引优化器

    提供高效的关系查询索引和多层缓存系统，
    优化图查询性能，减少数据库访问，提高查询效率。
    """

    def __init__(
        self,
        cache_size_mb: int = 1024,  # 1GB
        enable_hot_cache: bool = True,
        enable_frequency_tracking: bool = True,
        enable_persistence: bool = False,
        persistence_path: Optional[str] = None,
    ):
        """
        初始化查询索引优化器

        Args:
            cache_size_mb: 缓存总大小（MB）
            enable_hot_cache: 是否启用热点缓存
            enable_frequency_tracking: 是否启用访问频率跟踪
            enable_persistence: 是否启用持久化
            persistence_path: 持久化路径
        """
        # 配置
        self.enable_hot_cache = enable_hot_cache
        self.enable_frequency_tracking = enable_frequency_tracking
        self.enable_persistence = enable_persistence
        self.persistence_path = persistence_path

        # 分配缓存大小
        total_cache_bytes = cache_size_mb * 1024 * 1024
        l1_size = int(total_cache_bytes * 0.1)  # 10%
        l2_size = int(total_cache_bytes * 0.3)  # 30%
        l3_size = int(total_cache_bytes * 0.6)  # 60%

        # 创建多层缓存
        self.cache = MultiLayerCache(
            l1_size=l1_size,
            l2_size=l2_size,
            l3_size=l3_size,
            l1_ttl=300,  # 5分钟
            l2_ttl=1800,  # 30分钟
            l3_ttl=7200,  # 2小时
            enable_frequency_tracking=enable_frequency_tracking,
        )

        # 创建关系索引
        self.relation_index = RelationIndex()

        # 初始化热点集合
        self.hot_relations = set()

        # 统计与监控
        self.stats = {
            "query_count": 0,
            "cache_hit_count": 0,
            "index_hit_count": 0,
            "db_query_count": 0,
            "avg_query_time": 0.0,
            "total_query_time": 0.0,
            "hot_relations_count": 0,
        }

        # 创建锁
        self.lock = threading.RLock()

        logger.info(f"初始化查询索引优化器：总缓存大小 {cache_size_mb}MB")

    def optimize_query(
        self,
        query_function: Callable,
        cache_key: str,
        query_args: Dict[str, Any],
        cache_layer: str = "auto",
    ) -> Any:
        """
        优化查询执行

        包装查询函数，添加缓存和索引优化，提高查询性能。

        Args:
            query_function: 原始查询函数
            cache_key: 缓存键
            query_args: 查询参数
            cache_layer: 缓存层级

        Returns:
            查询结果
        """
        with self.lock:
            self.stats["query_count"] += 1

        # 记录查询开始时间
        start_time = time.time()

        # 1. 检查缓存
        cached_result = self.cache.get(cache_key)
        if cached_result is not None:
            # 缓存命中
            with self.lock:
                self.stats["cache_hit_count"] += 1

            # 更新统计
            query_time = time.time() - start_time
            self._update_query_time_stats(query_time)

            return cached_result

        # 2. 尝试使用索引（对于支持的查询类型）
        index_result = self._try_index_query(cache_key, query_args)
        if index_result is not None:
            # 索引命中
            with self.lock:
                self.stats["index_hit_count"] += 1

            # 缓存结果
            self.cache.put(cache_key, index_result, layer=cache_layer)

            # 更新统计
            query_time = time.time() - start_time
            self._update_query_time_stats(query_time)

            return index_result

        # 3. 执行原始查询
        with self.lock:
            self.stats["db_query_count"] += 1

        result = query_function(**query_args)

        # 4. 缓存结果
        if result is not None:
            self.cache.put(cache_key, result, layer=cache_layer)

            # 处理热点检测
            if self.enable_hot_cache and cache_key.startswith("relation:"):
                self._update_hot_relations(cache_key, query_args)

        # 更新统计
        query_time = time.time() - start_time
        self._update_query_time_stats(query_time)

        return result

    def _try_index_query(self, cache_key: str, query_args: Dict[str, Any]) -> Any:
        """
        尝试使用索引执行查询

        Args:
            cache_key: 缓存键
            query_args: 查询参数

        Returns:
            查询结果或None
        """
        # 检查是否为关系查询
        if not cache_key.startswith("relation:"):
            return None

        # 解析查询类型
        query_type = cache_key.split(":")[1].split("_")[0]

        # 根据查询类型使用不同索引
        if query_type == "source":
            source_id = query_args.get("source_id")
            if source_id:
                return self.relation_index.get_relations_by_source(source_id)

        elif query_type == "target":
            target_id = query_args.get("target_id")
            if target_id:
                return self.relation_index.get_relations_by_target(target_id)

        elif query_type == "type":
            relation_type = query_args.get("relation_type")
            if relation_type:
                return self.relation_index.get_relations_by_type(relation_type)

        elif query_type == "source_type":
            source_id = query_args.get("source_id")
            relation_type = query_args.get("relation_type")
            if source_id and relation_type:
                return self.relation_index.get_relations_by_source_and_type(
                    source_id, relation_type
                )

        elif query_type == "target_type":
            target_id = query_args.get("target_id")
            relation_type = query_args.get("relation_type")
            if target_id and relation_type:
                return self.relation_index.get_relations_by_target_and_type(
                    target_id, relation_type
                )

        elif query_type == "source_target":
            source_id = query_args.get("source_id")
            target_id = query_args.get("target_id")
            if source_id and target_id:
                return self.relation_index.get_relations_by_source_and_target(source_id, target_id)

        elif query_type == "id":
            relation_id = query_args.get("relation_id")
            if relation_id:
                return self.relation_index.get_relation(relation_id)

        elif query_type == "full":
            source_id = query_args.get("source_id")
            target_id = query_args.get("target_id")
            relation_type = query_args.get("relation_type")
            if source_id and target_id and relation_type:
                return self.relation_index.get_relation_by_endpoints_and_type(
                    source_id, target_id, relation_type
                )

        # 不支持的查询类型或缺少参数
        return None

    def update_index(self, relation: Any) -> None:
        """
        更新关系索引

        Args:
            relation: 关系对象
        """
        self.relation_index.add_relation(relation)

    def remove_from_index(self, relation_id: str) -> bool:
        """
        从索引中移除关系

        Args:
            relation_id: 关系ID

        Returns:
            是否成功移除
        """
        return self.relation_index.remove_relation(relation_id)

    def invalidate_cache(self, prefix: str) -> int:
        """
        使缓存失效

        Args:
            prefix: 缓存键前缀

        Returns:
            失效条目数量
        """
        return self.cache.invalidate_pattern(prefix)

    def _update_query_time_stats(self, query_time: float) -> None:
        """更新查询时间统计"""
        with self.lock:
            # 计算新的平均查询时间
            old_avg = self.stats["avg_query_time"]
            old_count = self.stats["query_count"]

            # 更新总查询时间
            self.stats["total_query_time"] += query_time

            # 计算新的平均值
            if old_count > 0:
                new_avg = (old_avg * (old_count - 1) + query_time) / old_count
                self.stats["avg_query_time"] = new_avg

    def _update_hot_relations(self, cache_key: str, query_args: Dict[str, Any]) -> None:
        """
        更新热点关系

        检测频繁访问的关系模式，更新热点关系集合。

        Args:
            cache_key: 缓存键
            query_args: 查询参数
        """
        # 提取相关查询信息
        if "relation_type" in query_args:
            relation_type = query_args["relation_type"]

            # 更新频率计数
            counter_key = f"relation_type:{relation_type}"
            if not hasattr(self, "_relation_type_counter"):
                self._relation_type_counter = Counter()

            self._relation_type_counter[counter_key] += 1

            # 检查是否达到热点阈值
            if (
                self._relation_type_counter[counter_key] > 10
                and counter_key not in self.hot_relations
            ):
                self.hot_relations.add(counter_key)

                with self.lock:
                    self.stats["hot_relations_count"] = len(self.hot_relations)

                logger.info(f"关系类型 '{relation_type}' 已成为热点关系")

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息
        """
        with self.lock:
            # 计算命中率
            total_queries = self.stats["query_count"] or 1  # 防止除零
            cache_hit_ratio = self.stats["cache_hit_count"] / total_queries
            index_hit_ratio = self.stats["index_hit_count"] / total_queries
            db_query_ratio = self.stats["db_query_count"] / total_queries

            # 基础统计
            stats = {
                "query_count": self.stats["query_count"],
                "cache_hit_count": self.stats["cache_hit_count"],
                "index_hit_count": self.stats["index_hit_count"],
                "db_query_count": self.stats["db_query_count"],
                "cache_hit_ratio": cache_hit_ratio,
                "index_hit_ratio": index_hit_ratio,
                "db_query_ratio": db_query_ratio,
                "avg_query_time_ms": self.stats["avg_query_time"] * 1000,
                "total_query_time_ms": self.stats["total_query_time"] * 1000,
                "hot_relations_count": self.stats["hot_relations_count"],
                "relation_index_size": self.relation_index.size,
            }

            # 添加缓存统计
            stats["cache_stats"] = self.cache.get_stats()

            # 添加热点关系统计
            if hasattr(self, "_relation_type_counter") and self._relation_type_counter:
                # 获取前10个热点关系类型
                top_relations = self._relation_type_counter.most_common(10)
                stats["top_relation_types"] = [{"key": k, "count": v} for k, v in top_relations]

            return stats

    def clear(self) -> None:
        """清空缓存和索引"""
        self.cache.clear()
        self.relation_index.clear()
        self.hot_relations = set()

        with self.lock:
            self.stats = {
                "query_count": 0,
                "cache_hit_count": 0,
                "index_hit_count": 0,
                "db_query_count": 0,
                "avg_query_time": 0.0,
                "total_query_time": 0.0,
                "hot_relations_count": 0,
            }

        if hasattr(self, "_relation_type_counter"):
            self._relation_type_counter = Counter()

        logger.info("已清空查询优化器的缓存和索引")
