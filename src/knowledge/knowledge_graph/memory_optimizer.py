"""
知识图谱内存优化和索引性能模块
-----------------------------

提供知识图谱的内存使用优化和索引性能提升功能。
包括索引压缩、选择性加载、分层缓存和智能索引等技术。
"""

import gc
import logging
import mmap
import pickle
import sys
import threading
import time
import weakref
from collections import Counter, defaultdict
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import networkx as nx

from ..ontology.security_ontology import SecurityOntologyManager
from .entity_model import Entity, EntityType, Relationship, RelationshipType
from .graph_store import KnowledgeGraphStore
from .query_cache import CacheKey, KnowledgeGraphQueryCache


logger = logging.getLogger(__name__)


class MemoryUsageTracker:
    """内存使用跟踪器，监控图谱内存使用情况"""

    def __init__(self) -> None:
        """初始化内存使用跟踪器"""
        self.snapshots = []
        self.components = {}
        self.last_gc_time = time.time()

    def take_snapshot(self, label: str = "") -> Dict[str, Any]:
        """
        记录当前内存使用快照

        Args:
            label: 快照标签

        Returns:
            内存使用信息
        """
        # 强制进行垃圾回收
        if time.time() - self.last_gc_time > 60:  # 每分钟最多进行一次GC
            gc.collect()
            self.last_gc_time = time.time()

        # 获取内存使用信息
        memory_info = {}
        memory_info["timestamp"] = time.time()
        memory_info["label"] = label
        memory_info["total_objects"] = len(gc.get_objects())
        memory_info["total_size_bytes"] = self._get_total_memory_usage()
        memory_info["component_sizes"] = {
            name: sys.getsizeof(obj) for name, obj in self.components.items()
        }

        # 记录快照
        self.snapshots.append(memory_info)

        return memory_info

    def _get_total_memory_usage(self) -> int:
        """
        获取进程总内存使用

        Returns:
            内存使用量（字节）
        """
        # 这里简化处理，实际应用中可能需要使用psutil库获取更准确的数据
        return sum(sys.getsizeof(obj) for obj in gc.get_objects())

    def register_component(self, name: str, obj: Any) -> None:
        """
        注册组件进行内存监控

        Args:
            name: 组件名称
            obj: 组件对象
        """
        self.components[name] = obj

    def unregister_component(self, name: str) -> None:
        """
        取消注册组件

        Args:
            name: 组件名称
        """
        if name in self.components:
            del self.components[name]

    def analyze_growth(self, window: int = 10) -> Dict[str, float]:
        """
        分析内存增长趋势

        Args:
            window: 分析窗口大小

        Returns:
            内存增长信息
        """
        if len(self.snapshots) < 2:
            return {"growth_rate": 0.0, "trend": "stable"}

        # 取最近的窗口
        recent = self.snapshots[-window:] if len(self.snapshots) >= window else self.snapshots

        # 计算增长率
        start_size = recent[0]["total_size_bytes"]
        end_size = recent[-1]["total_size_bytes"]
        time_diff = recent[-1]["timestamp"] - recent[0]["timestamp"]

        if time_diff > 0:
            growth_rate = (
                (end_size - start_size) / (time_diff * start_size) if start_size > 0 else 0
            )
        else:
            growth_rate = 0

        # 增长趋势分类
        trend = "stable"
        if growth_rate > 0.1:  # 10%/秒以上
            trend = "rapid_growth"
        elif growth_rate > 0.01:  # 1%/秒以上
            trend = "moderate_growth"
        elif growth_rate < -0.01:  # -1%/秒以下
            trend = "shrinking"

        # 组件增长情况
        component_growth = {}
        for name in self.components:
            if all(name in s["component_sizes"] for s in recent):
                start_comp = recent[0]["component_sizes"].get(name, 0)
                end_comp = recent[-1]["component_sizes"].get(name, 0)

                if start_comp > 0:
                    comp_growth = (end_comp - start_comp) / (time_diff * start_comp)
                    component_growth[name] = comp_growth

        return {"growth_rate": growth_rate, "trend": trend, "component_growth": component_growth}

    def get_snapshots(self) -> List[Dict[str, Any]]:
        """
        获取所有快照

        Returns:
            快照列表
        """
        return self.snapshots

    def clear_history(self) -> None:
        """清除历史快照"""
        self.snapshots = []

    def get_memory_report(self) -> Dict[str, Any]:
        """
        生成内存使用报告

        Returns:
            内存报告
        """
        if not self.snapshots:
            return {"status": "no_data"}

        current = self.snapshots[-1]

        # 计算统计信息
        if len(self.snapshots) >= 2:
            initial = self.snapshots[0]

            # 计算增长率
            time_diff = current["timestamp"] - initial["timestamp"]
            if time_diff > 0 and initial["total_size_bytes"] > 0:
                growth_rate = (current["total_size_bytes"] - initial["total_size_bytes"]) / (
                    time_diff * initial["total_size_bytes"]
                )
            else:
                growth_rate = 0

            # 收集组件信息
            components_info = {}
            for name in self.components:
                if name in current["component_sizes"] and name in initial["component_sizes"]:
                    initial_size = initial["component_sizes"][name]
                    current_size = current["component_sizes"][name]

                    components_info[name] = {
                        "initial_size_bytes": initial_size,
                        "current_size_bytes": current_size,
                        "growth_percent": (
                            ((current_size - initial_size) / initial_size * 100)
                            if initial_size > 0
                            else 0
                        ),
                        "percent_of_total": (
                            (current_size / current["total_size_bytes"] * 100)
                            if current["total_size_bytes"] > 0
                            else 0
                        ),
                    }
        else:
            growth_rate = 0
            components_info = {
                name: {"current_size_bytes": size}
                for name, size in current["component_sizes"].items()
            }

        # 生成报告
        return {
            "status": "active",
            "snapshot_count": len(self.snapshots),
            "current_memory_bytes": current["total_size_bytes"],
            "current_memory_mb": current["total_size_bytes"] / (1024 * 1024),
            "growth_rate_per_second": growth_rate,
            "growth_analysis": self.analyze_growth(),
            "components": components_info,
            "timestamp": time.time(),
        }


class IndexCompressor:
    """索引压缩器，优化索引存储空间"""

    def __init__(self) -> None:
        """初始化索引压缩器"""
        self.compression_stats = {}
        self.index_sizes_before = {}
        self.index_sizes_after = {}

    def compress_node_indices(self, graph: nx.MultiDiGraph) -> nx.MultiDiGraph:
        """
        压缩节点索引

        Args:
            graph: 待优化图

        Returns:
            优化后的图
        """
        # 记录压缩前大小
        self.index_sizes_before["nodes"] = sys.getsizeof(graph._node)

        # 创建新的优化图
        optimized_graph = nx.MultiDiGraph()

        # 添加节点并优化属性存储
        for node, data in graph.nodes(data=True):
            # 过滤掉空值属性
            filtered_data = {k: v for k, v in data.items() if v is not None}

            # 合并相似的属性集
            if "properties" in filtered_data and isinstance(filtered_data["properties"], dict):
                props = filtered_data["properties"]

                # 合并包含共同键的小型字典
                common_keys = []
                for key in list(props.keys()):
                    if isinstance(props[key], str) and len(props[key]) < 5:
                        common_keys.append(key)

                if common_keys:
                    # 创建合并字段
                    merged_value = "_".join(f"{k}:{props[k]}" for k in common_keys)
                    filtered_data["_merged"] = merged_value

                    # 移除原字段
                    for k in common_keys:
                        props.pop(k)

            optimized_graph.add_node(node, **filtered_data)

        # 添加边
        for u, v, key, data in graph.edges(keys=True, data=True):
            optimized_graph.add_edge(u, v, key=key, **data)

        # 记录压缩后大小
        self.index_sizes_after["nodes"] = sys.getsizeof(optimized_graph._node)

        # 更新统计信息
        self.compression_stats["nodes"] = {
            "before_bytes": self.index_sizes_before["nodes"],
            "after_bytes": self.index_sizes_after["nodes"],
            "reduction_percent": (
                (1 - self.index_sizes_after["nodes"] / self.index_sizes_before["nodes"]) * 100
                if self.index_sizes_before["nodes"] > 0
                else 0
            ),
        }

        return optimized_graph

    def compress_edge_indices(self, graph: nx.MultiDiGraph) -> nx.MultiDiGraph:
        """
        压缩边索引

        Args:
            graph: 待优化图

        Returns:
            优化后的图
        """
        # 记录压缩前大小
        self.index_sizes_before["edges"] = sys.getsizeof(graph._adj)

        # 创建新的优化图
        optimized_graph = nx.MultiDiGraph()

        # 复制节点
        for node, data in graph.nodes(data=True):
            optimized_graph.add_node(node, **data)

        # 添加边并优化属性存储
        for u, v, key, data in graph.edges(keys=True, data=True):
            # 过滤掉空值属性
            filtered_data = {k: v for k, v in data.items() if v is not None}

            # 属性压缩处理
            if "properties" in filtered_data and isinstance(filtered_data["properties"], dict):
                props = filtered_data["properties"]

                # 对于常见的键值组合使用更紧凑的表示
                common_props = ["weight", "timestamp", "confidence"]
                if all(k in props for k in common_props):
                    # 创建压缩字符串表示
                    compact_str = (
                        f"{props['weight']:.2f}_{props['timestamp']}_{props['confidence']:.2f}"
                    )
                    filtered_data["_compact"] = compact_str

                    # 移除原字段
                    for k in common_props:
                        props.pop(k)

            optimized_graph.add_edge(u, v, key=key, **filtered_data)

        # 记录压缩后大小
        self.index_sizes_after["edges"] = sys.getsizeof(optimized_graph._adj)

        # 更新统计信息
        self.compression_stats["edges"] = {
            "before_bytes": self.index_sizes_before["edges"],
            "after_bytes": self.index_sizes_after["edges"],
            "reduction_percent": (
                (1 - self.index_sizes_after["edges"] / self.index_sizes_before["edges"]) * 100
                if self.index_sizes_before["edges"] > 0
                else 0
            ),
        }

        return optimized_graph

    def compress_graph(self, graph: nx.MultiDiGraph) -> nx.MultiDiGraph:
        """
        压缩整个图索引

        Args:
            graph: 待优化图

        Returns:
            优化后的图
        """
        # 记录原图大小
        original_size = sys.getsizeof(pickle.dumps(graph))

        # 压缩节点索引
        optimized_graph = self.compress_node_indices(graph)

        # 压缩边索引
        optimized_graph = self.compress_edge_indices(optimized_graph)

        # 记录优化后大小
        compressed_size = sys.getsizeof(pickle.dumps(optimized_graph))

        # 更新统计信息
        self.compression_stats["total"] = {
            "before_bytes": original_size,
            "after_bytes": compressed_size,
            "reduction_percent": (
                (1 - compressed_size / original_size) * 100 if original_size > 0 else 0
            ),
        }

        return optimized_graph

    def get_compression_stats(self) -> Dict[str, Any]:
        """
        获取压缩统计信息

        Returns:
            压缩统计信息
        """
        return self.compression_stats


class SmartIndexManager:
    """智能索引管理器，优化索引访问性能"""

    def __init__(self, index_ttl: int = 3600) -> None:
        """
        初始化智能索引管理器

        Args:
            index_ttl: 索引过期时间（秒）
        """
        self.indices: Dict[str, Dict[str, Any]] = {}
        self.index_stats: Dict[str, Dict[str, Any]] = {}
        self.last_access: Dict[str, float] = {}
        self.index_ttl = index_ttl
        self.index_locks: Dict[str, threading.RLock] = {}

    def create_index(
        self, name: str, graph: nx.MultiDiGraph, key_function: Callable[[Any], str]
    ) -> bool:
        """
        创建新索引

        Args:
            name: 索引名称
            graph: 图对象
            key_function: 键生成函数

        Returns:
            是否成功创建
        """
        if name in self.indices:
            logger.warning(f"索引'{name}'已存在")
            return False

        # 创建索引锁
        self.index_locks[name] = threading.RLock()

        with self.index_locks[name]:
            # 构建索引
            start_time = time.time()
            index = {}

            # 针对节点构建索引
            if name.startswith("node_"):
                for node, data in graph.nodes(data=True):
                    key = key_function(data)
                    if key:
                        if key not in index:
                            index[key] = []
                        index[key].append(node)

            # 针对边构建索引
            elif name.startswith("edge_"):
                for u, v, key, data in graph.edges(keys=True, data=True):
                    idx_key = key_function(data)
                    if idx_key:
                        if idx_key not in index:
                            index[idx_key] = []
                        index[idx_key].append((u, v, key))

            # 记录索引统计信息
            build_time = time.time() - start_time

            self.indices[name] = index
            self.last_access[name] = time.time()
            self.index_stats[name] = {
                "created_at": time.time(),
                "build_time_seconds": build_time,
                "key_count": len(index),
                "entry_count": sum(len(values) for values in index.values()),
                "size_bytes": sys.getsizeof(index),
                "access_count": 0,
            }

            logger.info(f"创建索引'{name}'，包含{len(index)}个键，用时{build_time:.3f}秒")
            return True

    def get_from_index(self, name: str, key: str) -> Optional[List[Any]]:
        """
        从索引获取数据

        Args:
            name: 索引名称
            key: 索引键

        Returns:
            匹配的值列表
        """
        if name not in self.indices:
            logger.warning(f"索引'{name}'不存在")
            return None

        with self.index_locks[name]:
            # 更新访问统计
            self.last_access[name] = time.time()
            self.index_stats[name]["access_count"] += 1

            # 返回索引数据
            return self.indices[name].get(key, [])

    def update_index(
        self, name: str, updates: Dict[str, List[Any]], operation: str = "add"
    ) -> bool:
        """
        更新索引

        Args:
            name: 索引名称
            updates: 更新数据
            operation: 操作类型，可选："add", "remove", "replace"

        Returns:
            是否成功更新
        """
        if name not in self.indices:
            logger.warning(f"索引'{name}'不存在")
            return False

        with self.index_locks[name]:
            start_time = time.time()
            modified_keys = 0

            if operation == "add":
                # 添加新条目
                for key, values in updates.items():
                    if key not in self.indices[name]:
                        self.indices[name][key] = []

                    # 添加不存在的值
                    for value in values:
                        if value not in self.indices[name][key]:
                            self.indices[name][key].append(value)

                    modified_keys += 1

            elif operation == "remove":
                # 移除条目
                for key, values in updates.items():
                    if key in self.indices[name]:
                        # 移除指定的值
                        self.indices[name][key] = [
                            v for v in self.indices[name][key] if v not in values
                        ]

                        # 如果列表为空，移除键
                        if not self.indices[name][key]:
                            del self.indices[name][key]

                        modified_keys += 1

            elif operation == "replace":
                # 替换条目
                for key, values in updates.items():
                    self.indices[name][key] = values
                    modified_keys += 1

            else:
                logger.error(f"未知的索引更新操作类型: {operation}")
                return False

            # 更新统计信息
            update_time = time.time() - start_time
            self.last_access[name] = time.time()

            self.index_stats[name]["last_updated"] = time.time()
            self.index_stats[name]["last_update_time_seconds"] = update_time
            self.index_stats[name]["key_count"] = len(self.indices[name])
            self.index_stats[name]["entry_count"] = sum(
                len(values) for values in self.indices[name].values()
            )
            self.index_stats[name]["size_bytes"] = sys.getsizeof(self.indices[name])

            logger.info(f"更新索引'{name}'，修改了{modified_keys}个键，用时{update_time:.3f}秒")
            return True

    def delete_index(self, name: str) -> bool:
        """
        删除索引

        Args:
            name: 索引名称

        Returns:
            是否成功删除
        """
        if name not in self.indices:
            logger.warning(f"索引'{name}'不存在")
            return False

        with self.index_locks[name]:
            del self.indices[name]
            del self.index_stats[name]
            del self.last_access[name]

            logger.info(f"删除索引'{name}'")
            return True

    def cleanup_expired_indices(self) -> int:
        """
        清理过期的索引

        Returns:
            清理的索引数量
        """
        now = time.time()
        expired_indices = [
            name
            for name, last_access in self.last_access.items()
            if now - last_access > self.index_ttl
        ]

        for name in expired_indices:
            self.delete_index(name)

        logger.info(f"清理了{len(expired_indices)}个过期索引")
        return len(expired_indices)

    def get_index_stats(self, name: Optional[str] = None) -> Dict[str, Any]:
        """
        获取索引统计信息

        Args:
            name: 索引名称，None则返回所有

        Returns:
            索引统计信息
        """
        if name:
            return self.index_stats.get(name, {})
        return {
            "indices": list(self.indices.keys()),
            "total_count": len(self.indices),
            "total_size_bytes": sum(stats["size_bytes"] for stats in self.index_stats.values()),
            "individual_stats": self.index_stats,
        }

    def has_index(self, name: str) -> bool:
        """
        检查索引是否存在

        Args:
            name: 索引名称

        Returns:
            是否存在
        """
        return name in self.indices


class LayeredMemoryCache:
    """分层内存缓存，管理不同重要性的数据"""

    def __init__(
        self,
        l1_size: int = 10 * 1024 * 1024,  # 10MB
        l2_size: int = 100 * 1024 * 1024,  # 100MB
        l3_size: int = 500 * 1024 * 1024,
    ):  # 500MB
        """
        初始化分层内存缓存

        Args:
            l1_size: L1缓存大小（字节）
            l2_size: L2缓存大小（字节）
            l3_size: L3缓存大小（字节）
        """
        self.l1_cache = {}  # 高优先级，热点数据
        self.l2_cache = {}  # 中优先级，常用数据
        self.l3_cache = {}  # 低优先级，冷数据

        self.l1_size = l1_size
        self.l2_size = l2_size
        self.l3_size = l3_size

        self.stats = {
            "l1": {"hits": 0, "misses": 0, "size_bytes": 0},
            "l2": {"hits": 0, "misses": 0, "size_bytes": 0},
            "l3": {"hits": 0, "misses": 0, "size_bytes": 0},
        }

        self.lock = threading.RLock()
        self.access_counts = Counter()
        self.last_cleanup = time.time()

    def get(self, key: str) -> Optional[Any]:
        """
        获取缓存数据

        Args:
            key: 缓存键

        Returns:
            缓存数据或None
        """
        with self.lock:
            # 先检查L1缓存
            if key in self.l1_cache:
                self.stats["l1"]["hits"] += 1
                self.access_counts[key] += 1
                return self.l1_cache[key]

            # 再检查L2缓存
            if key in self.l2_cache:
                self.stats["l2"]["hits"] += 1
                self.access_counts[key] += 1

                # 如果访问频繁，考虑提升到L1
                if self.access_counts[key] > 10:
                    self._promote_to_l1(key)

                return self.l2_cache[key]

            # 最后检查L3缓存
            if key in self.l3_cache:
                self.stats["l3"]["hits"] += 1
                self.access_counts[key] += 1

                # 如果访问频繁，考虑提升到L2
                if self.access_counts[key] > 5:
                    self._promote_to_l2(key)

                return self.l3_cache[key]

            # 未找到
            self.stats["l1"]["misses"] += 1
            self.stats["l2"]["misses"] += 1
            self.stats["l3"]["misses"] += 1
            return None

    def put(self, key: str, value: Any, priority: str = "auto") -> None:
        """
        添加缓存数据

        Args:
            key: 缓存键
            value: 缓存数据
            priority: 优先级，可选："high", "medium", "low", "auto"
        """
        with self.lock:
            # 计算数据大小
            size = sys.getsizeof(pickle.dumps(value))

            # 根据优先级或大小决定放入哪层缓存
            if priority == "auto":
                if size < 1024:  # 小于1KB的数据
                    priority = "high"
                elif size < 1024 * 1024:  # 小于1MB的数据
                    priority = "medium"
                else:
                    priority = "low"

            if priority == "high":
                self.l1_cache[key] = value
                self.stats["l1"]["size_bytes"] += size
                self._enforce_l1_size_limit()
            elif priority == "medium":
                self.l2_cache[key] = value
                self.stats["l2"]["size_bytes"] += size
                self._enforce_l2_size_limit()
            else:  # low
                self.l3_cache[key] = value
                self.stats["l3"]["size_bytes"] += size
                self._enforce_l3_size_limit()

            # 初始化访问计数
            self.access_counts[key] = 1

            # 定期清理
            if time.time() - self.last_cleanup > 300:  # 5分钟
                self._cleanup_unused()

    def _promote_to_l1(self, key: str) -> None:
        """
        将键从L2提升到L1

        Args:
            key: 缓存键
        """
        if key in self.l2_cache:
            value = self.l2_cache[key]
            size = sys.getsizeof(pickle.dumps(value))

            # 添加到L1
            self.l1_cache[key] = value
            self.stats["l1"]["size_bytes"] += size

            # 从L2移除
            del self.l2_cache[key]
            self.stats["l2"]["size_bytes"] -= size

            # 检查大小限制
            self._enforce_l1_size_limit()

    def _promote_to_l2(self, key: str) -> None:
        """
        将键从L3提升到L2

        Args:
            key: 缓存键
        """
        if key in self.l3_cache:
            value = self.l3_cache[key]
            size = sys.getsizeof(pickle.dumps(value))

            # 添加到L2
            self.l2_cache[key] = value
            self.stats["l2"]["size_bytes"] += size

            # 从L3移除
            del self.l3_cache[key]
            self.stats["l3"]["size_bytes"] -= size

            # 检查大小限制
            self._enforce_l2_size_limit()

    def _enforce_l1_size_limit(self) -> None:
        """强制执行L1大小限制"""
        if self.stats["l1"]["size_bytes"] <= self.l1_size:
            return

        # 按访问频率排序，移除访问最少的项
        items = sorted(self.l1_cache.items(), key=lambda x: self.access_counts[x[0]])

        while self.stats["l1"]["size_bytes"] > self.l1_size and items:
            key, value = items.pop(0)
            size = sys.getsizeof(pickle.dumps(value))

            # 降级到L2
            self.l2_cache[key] = value
            self.stats["l2"]["size_bytes"] += size

            # 从L1移除
            del self.l1_cache[key]
            self.stats["l1"]["size_bytes"] -= size

        # 检查L2大小限制
        self._enforce_l2_size_limit()

    def _enforce_l2_size_limit(self) -> None:
        """强制执行L2大小限制"""
        if self.stats["l2"]["size_bytes"] <= self.l2_size:
            return

        # 按访问频率排序，移除访问最少的项
        items = sorted(self.l2_cache.items(), key=lambda x: self.access_counts[x[0]])

        while self.stats["l2"]["size_bytes"] > self.l2_size and items:
            key, value = items.pop(0)
            size = sys.getsizeof(pickle.dumps(value))

            # 降级到L3
            self.l3_cache[key] = value
            self.stats["l3"]["size_bytes"] += size

            # 从L2移除
            del self.l2_cache[key]
            self.stats["l2"]["size_bytes"] -= size

        # 检查L3大小限制
        self._enforce_l3_size_limit()

    def _enforce_l3_size_limit(self) -> None:
        """强制执行L3大小限制"""
        if self.stats["l3"]["size_bytes"] <= self.l3_size:
            return

        # 按访问频率排序，移除访问最少的项
        items = sorted(self.l3_cache.items(), key=lambda x: self.access_counts[x[0]])

        while self.stats["l3"]["size_bytes"] > self.l3_size and items:
            key, value = items.pop(0)
            size = sys.getsizeof(pickle.dumps(value))

            # 完全移除
            del self.l3_cache[key]
            self.stats["l3"]["size_bytes"] -= size

            # 清理访问计数
            del self.access_counts[key]

    def _cleanup_unused(self) -> None:
        """清理长时间未使用的项"""
        self.last_cleanup = time.time()

        # 获取所有访问次数为1的键
        unused_keys = [k for k, count in self.access_counts.items() if count == 1]

        # 从各层缓存中移除
        for key in unused_keys:
            if key in self.l1_cache:
                size = sys.getsizeof(pickle.dumps(self.l1_cache[key]))
                del self.l1_cache[key]
                self.stats["l1"]["size_bytes"] -= size
            elif key in self.l2_cache:
                size = sys.getsizeof(pickle.dumps(self.l2_cache[key]))
                del self.l2_cache[key]
                self.stats["l2"]["size_bytes"] -= size
            elif key in self.l3_cache:
                size = sys.getsizeof(pickle.dumps(self.l3_cache[key]))
                del self.l3_cache[key]
                self.stats["l3"]["size_bytes"] -= size

            # 清理访问计数
            del self.access_counts[key]

        logger.info(f"清理了{len(unused_keys)}个未使用的缓存项")

    def clear(self) -> None:
        """清空所有缓存"""
        with self.lock:
            self.l1_cache = {}
            self.l2_cache = {}
            self.l3_cache = {}

            self.stats["l1"]["size_bytes"] = 0
            self.stats["l2"]["size_bytes"] = 0
            self.stats["l3"]["size_bytes"] = 0

            self.access_counts.clear()
            logger.info("清空了所有缓存")

    def get_stats(self) -> Dict[str, Any]:
        """
        获取缓存统计信息

        Returns:
            缓存统计信息
        """
        with self.lock:
            l1_hit_ratio = (
                self.stats["l1"]["hits"] / (self.stats["l1"]["hits"] + self.stats["l1"]["misses"])
                if (self.stats["l1"]["hits"] + self.stats["l1"]["misses"]) > 0
                else 0
            )
            l2_hit_ratio = (
                self.stats["l2"]["hits"] / (self.stats["l2"]["hits"] + self.stats["l2"]["misses"])
                if (self.stats["l2"]["hits"] + self.stats["l2"]["misses"]) > 0
                else 0
            )
            l3_hit_ratio = (
                self.stats["l3"]["hits"] / (self.stats["l3"]["hits"] + self.stats["l3"]["misses"])
                if (self.stats["l3"]["hits"] + self.stats["l3"]["misses"]) > 0
                else 0
            )

            return {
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
                    "size_bytes": self.stats["l1"]["size_bytes"]
                    + self.stats["l2"]["size_bytes"]
                    + self.stats["l3"]["size_bytes"],
                    "unique_keys": len(self.access_counts),
                },
            }


class MemoryOptimizer:
    """内存优化器，集成所有内存优化和索引性能功能"""

    def __init__(
        self,
        enable_memory_tracking: bool = True,
        enable_compression: bool = True,
        enable_smart_index: bool = True,
        enable_layered_cache: bool = True,
    ):
        """
        初始化内存优化器

        Args:
            enable_memory_tracking: 是否启用内存跟踪
            enable_compression: 是否启用索引压缩
            enable_smart_index: 是否启用智能索引
            enable_layered_cache: 是否启用分层缓存
        """
        # 初始化各组件
        self.memory_tracker = MemoryUsageTracker() if enable_memory_tracking else None
        self.index_compressor = IndexCompressor() if enable_compression else None
        self.smart_index = SmartIndexManager() if enable_smart_index else None
        self.layered_cache = LayeredMemoryCache() if enable_layered_cache else None

        # 记录配置
        self.config = {
            "enable_memory_tracking": enable_memory_tracking,
            "enable_compression": enable_compression,
            "enable_smart_index": enable_smart_index,
            "enable_layered_cache": enable_layered_cache,
        }

        logger.info("初始化内存优化器")

        # 注册组件进行内存监控
        if self.memory_tracker:
            if self.index_compressor:
                self.memory_tracker.register_component("index_compressor", self.index_compressor)
            if self.smart_index:
                self.memory_tracker.register_component("smart_index", self.smart_index)
            if self.layered_cache:
                self.memory_tracker.register_component("layered_cache", self.layered_cache)

    def optimize_graph(self, graph: nx.MultiDiGraph) -> nx.MultiDiGraph:
        """
        优化图内存使用

        Args:
            graph: 待优化图

        Returns:
            优化后的图
        """
        if self.memory_tracker:
            self.memory_tracker.take_snapshot("before_optimization")

        # 应用索引压缩
        if self.index_compressor:
            logger.info("应用索引压缩优化...")
            graph = self.index_compressor.compress_graph(graph)

        if self.memory_tracker:
            self.memory_tracker.take_snapshot("after_optimization")

        return graph

    def create_common_indices(self, graph: nx.MultiDiGraph) -> bool:
        """
        创建常用索引

        Args:
            graph: 图对象

        Returns:
            是否成功创建
        """
        if not self.smart_index:
            logger.warning("智能索引未启用")
            return False

        created = 0

        # 按实体类型创建索引
        if not self.smart_index.has_index("node_entity_type"):
            self.smart_index.create_index(
                "node_entity_type", graph, lambda data: data.get("entity_type", "")
            )
            created += 1

        # 按关系类型创建索引
        if not self.smart_index.has_index("edge_relationship_type"):
            self.smart_index.create_index(
                "edge_relationship_type", graph, lambda data: data.get("relationship_type", "")
            )
            created += 1

        # 按标签创建索引
        if not self.smart_index.has_index("node_tags"):
            self.smart_index.create_index(
                "node_tags",
                graph,
                lambda data: ";".join(data.get("properties", {}).get("tags", [])),
            )
            created += 1

        # 按创建时间创建索引
        if not self.smart_index.has_index("node_created_at"):
            self.smart_index.create_index(
                "node_created_at",
                graph,
                lambda data: data.get("properties", {}).get("created_at", "")[
                    :10
                ],  # 只使用日期部分
            )
            created += 1

        logger.info(f"创建了{created}个常用索引")
        return created > 0

    def query_with_index(self, index_name: str, key: str) -> Optional[List[Any]]:
        """
        使用索引查询

        Args:
            index_name: 索引名称
            key: 索引键

        Returns:
            匹配的值列表
        """
        if not self.smart_index:
            logger.warning("智能索引未启用")
            return None

        # 先检查缓存
        if self.layered_cache:
            cache_key = f"index:{index_name}:{key}"
            cached_result = self.layered_cache.get(cache_key)
            if cached_result is not None:
                return cached_result

        # 从索引查询
        result = self.smart_index.get_from_index(index_name, key)

        # 保存到缓存
        if result is not None and self.layered_cache:
            cache_key = f"index:{index_name}:{key}"
            self.layered_cache.put(cache_key, result, "medium")

        return result

    def cache_graph_data(self, key: str, data: Any, priority: str = "auto") -> None:
        """
        缓存图数据

        Args:
            key: 缓存键
            data: 缓存数据
            priority: 优先级，可选："high", "medium", "low", "auto"
        """
        if not self.layered_cache:
            logger.warning("分层缓存未启用")
            return

        self.layered_cache.put(key, data, priority)

    def get_cached_graph_data(self, key: str) -> Optional[Any]:
        """
        获取缓存的图数据

        Args:
            key: 缓存键

        Returns:
            缓存数据或None
        """
        if not self.layered_cache:
            logger.warning("分层缓存未启用")
            return None

        return self.layered_cache.get(key)

    def clear_caches(self) -> None:
        """清空所有缓存"""
        if self.layered_cache:
            self.layered_cache.clear()

        if self.smart_index:
            # 仅保留常用索引
            keep_indices = [
                "node_entity_type",
                "edge_relationship_type",
                "node_tags",
                "node_created_at",
            ]

            all_indices = list(self.smart_index.indices.keys())
            for index_name in all_indices:
                if index_name not in keep_indices:
                    self.smart_index.delete_index(index_name)

    def collect_memory_stats(self) -> Dict[str, Any]:
        """
        收集内存统计信息

        Returns:
            内存统计信息
        """
        stats = {"timestamp": time.time()}

        # 收集内存跟踪统计
        if self.memory_tracker:
            self.memory_tracker.take_snapshot("collect_stats")
            stats["memory_tracking"] = self.memory_tracker.get_memory_report()

        # 收集索引压缩统计
        if self.index_compressor:
            stats["index_compression"] = self.index_compressor.get_compression_stats()

        # 收集智能索引统计
        if self.smart_index:
            stats["smart_index"] = self.smart_index.get_index_stats()

        # 收集分层缓存统计
        if self.layered_cache:
            stats["layered_cache"] = self.layered_cache.get_stats()

        return stats

    def analyze_performance(self) -> Dict[str, Any]:
        """
        分析性能情况

        Returns:
            性能分析信息
        """
        analysis = {"timestamp": time.time(), "recommendations": []}

        # 内存增长分析
        if self.memory_tracker:
            growth = self.memory_tracker.analyze_growth()
            analysis["memory_growth"] = growth

            # 根据增长趋势提供建议
            if growth["trend"] == "rapid_growth":
                analysis["recommendations"].append(
                    {
                        "priority": "high",
                        "area": "memory",
                        "message": "内存使用快速增长，建议清理缓存并检查可能的内存泄漏",
                        "action": "clear_caches",
                    }
                )
            elif growth["trend"] == "moderate_growth":
                analysis["recommendations"].append(
                    {
                        "priority": "medium",
                        "area": "memory",
                        "message": "内存使用持续增长，考虑优化大对象存储",
                        "action": "optimize_large_objects",
                    }
                )

        # 缓存效率分析
        if self.layered_cache:
            cache_stats = self.layered_cache.get_stats()
            analysis["cache_efficiency"] = {
                "l1_hit_ratio": cache_stats["l1"]["hit_ratio"],
                "l2_hit_ratio": cache_stats["l2"]["hit_ratio"],
                "l3_hit_ratio": cache_stats["l3"]["hit_ratio"],
            }

            # 根据缓存命中率提供建议
            if cache_stats["l1"]["hit_ratio"] < 0.5:
                analysis["recommendations"].append(
                    {
                        "priority": "medium",
                        "area": "cache",
                        "message": "L1缓存命中率低，考虑调整L1缓存大小或优化热点数据缓存策略",
                        "action": "adjust_l1_cache",
                    }
                )

        # 索引效率分析
        if self.smart_index:
            index_stats = self.smart_index.get_index_stats()

            # 检查大型索引
            large_indices = []
            for name, stats in index_stats.get("individual_stats", {}).items():
                if stats.get("size_bytes", 0) > 10 * 1024 * 1024:  # 大于10MB
                    large_indices.append(name)

            if large_indices:
                analysis["large_indices"] = large_indices
                analysis["recommendations"].append(
                    {
                        "priority": "medium",
                        "area": "index",
                        "message": f"发现大型索引：{', '.join(large_indices)}，考虑分割或优化",
                        "action": "optimize_large_indices",
                    }
                )

        return analysis

    def apply_optimization_recommendation(
        self, graph: nx.MultiDiGraph, recommendation: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        应用优化建议

        Args:
            graph: 图对象
            recommendation: 优化建议

        Returns:
            优化结果
        """
        result = {"recommendation": recommendation, "success": False, "details": {}}

        action = recommendation.get("action", "")

        if action == "clear_caches":
            # 清理缓存
            self.clear_caches()
            result["success"] = True
            result["details"]["message"] = "已清理所有缓存"

        elif action == "optimize_large_objects":
            # 优化图
            original_size = sys.getsizeof(pickle.dumps(graph))
            optimized_graph = self.optimize_graph(graph)
            new_size = sys.getsizeof(pickle.dumps(optimized_graph))

            result["success"] = True
            result["details"] = {
                "original_size_bytes": original_size,
                "new_size_bytes": new_size,
                "reduction_percent": (
                    (1 - new_size / original_size) * 100 if original_size > 0 else 0
                ),
            }

        elif action == "adjust_l1_cache" and self.layered_cache:
            # 调整L1缓存大小
            old_size = self.layered_cache.l1_size
            new_size = old_size * 2  # 增加一倍
            self.layered_cache.l1_size = new_size

            result["success"] = True
            result["details"] = {"old_l1_size_bytes": old_size, "new_l1_size_bytes": new_size}

        elif action == "optimize_large_indices" and self.smart_index:
            # 优化大型索引
            optimized = 0

            large_indices = recommendation.get("large_indices", [])
            for index_name in large_indices:
                if self.smart_index.has_index(index_name):
                    # 获取索引
                    index = self.smart_index.indices.get(index_name, {})

                    # 将大值列表分割为更小的块
                    updates = {}
                    for key, values in index.items():
                        if len(values) > 1000:
                            # 简单地只保留前1000项
                            updates[key] = values[:1000]

                    # 更新索引
                    if updates:
                        self.smart_index.update_index(index_name, updates, "replace")
                        optimized += 1

            result["success"] = True
            result["details"] = {"optimized_indices_count": optimized}

        return result


class GraphMemoryOptimizer:
    """图知识内存优化器，与知识图谱系统集成"""

    def __init__(self, kg_system: Any, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化图知识内存优化器

        Args:
            kg_system: 知识图谱系统
            config: 配置字典
        """
        self.kg_system = kg_system
        self.config = config or {}

        # 创建内存优化器
        self.memory_optimizer = MemoryOptimizer(
            enable_memory_tracking=self.config.get("enable_memory_tracking", True),
            enable_compression=self.config.get("enable_compression", True),
            enable_smart_index=self.config.get("enable_smart_index", True),
            enable_layered_cache=self.config.get("enable_layered_cache", True),
        )

        logger.info("初始化图知识内存优化器")

    def optimize_knowledge_graph(self) -> Dict[str, Any]:
        """
        优化知识图谱

        Returns:
            优化结果
        """
        # 获取图
        original_graph = self.kg_system.get_graph()

        # 记录原始大小
        original_size = sys.getsizeof(pickle.dumps(original_graph))

        # 应用优化
        optimized_graph = self.memory_optimizer.optimize_graph(original_graph)

        # 记录优化后大小
        optimized_size = sys.getsizeof(pickle.dumps(optimized_graph))

        # 创建常用索引
        indices_created = self.memory_optimizer.create_common_indices(optimized_graph)

        # 返回结果
        return {
            "original_size_bytes": original_size,
            "optimized_size_bytes": optimized_size,
            "reduction_bytes": original_size - optimized_size,
            "reduction_percent": (
                (original_size - optimized_size) / original_size * 100 if original_size > 0 else 0
            ),
            "indices_created": indices_created,
            "timestamp": time.time(),
        }

    def optimize_query_processing(self, use_cached_graph: bool = True) -> Dict[str, Any]:
        """
        优化查询处理

        Args:
            use_cached_graph: 是否使用缓存图

        Returns:
            优化结果
        """
        # 获取图
        graph = None
        if use_cached_graph:
            graph = self.memory_optimizer.get_cached_graph_data("main_graph")

        if graph is None:
            graph = self.kg_system.get_graph()

            # 缓存图
            if use_cached_graph:
                self.memory_optimizer.cache_graph_data("main_graph", graph, "high")

        # 预热常用查询结果
        self._prewarm_common_queries(graph)

        # 分析性能
        performance = self.memory_optimizer.analyze_performance()

        # 应用建议
        applied_recommendations = []
        for recommendation in performance.get("recommendations", []):
            result = self.memory_optimizer.apply_optimization_recommendation(graph, recommendation)
            applied_recommendations.append(result)

        # 返回结果
        return {
            "performance_analysis": performance,
            "applied_recommendations": applied_recommendations,
            "timestamp": time.time(),
        }

    def _prewarm_common_queries(self, graph: nx.MultiDiGraph) -> None:
        """
        预热常用查询

        Args:
            graph: 图对象
        """
        # 获取实体类型分布
        entity_types = {}
        for node, data in graph.nodes(data=True):
            entity_type = data.get("entity_type", "unknown")
            if entity_type not in entity_types:
                entity_types[entity_type] = 0
            entity_types[entity_type] += 1

        # 缓存结果
        self.memory_optimizer.cache_graph_data("entity_type_distribution", entity_types, "high")

        # 获取关系类型分布
        relationship_types = {}
        for u, v, key, data in graph.edges(keys=True, data=True):
            rel_type = data.get("relationship_type", "unknown")
            if rel_type not in relationship_types:
                relationship_types[rel_type] = 0
            relationship_types[rel_type] += 1

        # 缓存结果
        self.memory_optimizer.cache_graph_data(
            "relationship_type_distribution", relationship_types, "high"
        )

    def get_optimization_stats(self) -> Dict[str, Any]:
        """
        获取优化统计信息

        Returns:
            优化统计信息
        """
        return self.memory_optimizer.collect_memory_stats()

    def clear_optimization_caches(self) -> None:
        """清空优化缓存"""
        self.memory_optimizer.clear_caches()
