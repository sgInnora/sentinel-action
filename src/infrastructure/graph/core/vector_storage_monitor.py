"""
向量存储监控仪表板模块

提供向量存储性能监控、统计分析和可视化功能。
支持实时监控、历史数据分析和性能指标收集。
"""

import datetime
import json
import logging
import os
import threading
import time
from collections import defaultdict, deque
from enum import Enum
from typing import Any, Deque, Dict, List, Optional, Set, Tuple, Union

# 导入线程安全单例
from .utils import Singleton

# 导入向量存储管理器
from .vector_storage import EmbeddingConfig, SearchResult, VectorStorageManager


logger = logging.getLogger(__name__)


class MetricType(Enum):
    """指标类型"""

    COUNT = "count"  # 计数
    LATENCY = "latency"  # 延迟
    MEMORY = "memory"  # 内存使用
    HIT_RATE = "hit_rate"  # 命中率
    ERROR_RATE = "error_rate"  # 错误率


class OperationType(Enum):
    """操作类型"""

    ADD = "add"  # 添加
    ADD_BATCH = "add_batch"  # 批量添加
    GET = "get"  # 获取
    DELETE = "delete"  # 删除
    SEARCH = "search"  # 搜索
    SEARCH_VECTOR = "search_vector"  # 向量搜索
    NEAREST = "nearest"  # 最近邻


class MetricsCollector(metaclass=Singleton):
    """
    指标收集器

    收集向量存储性能指标，提供实时监控和历史数据分析。
    """

    def __init__(self, max_history: int = 1000) -> None:
        """
        初始化指标收集器

        Args:
            max_history: 最大历史记录数量
        """
        self.max_history = max_history

        # 指标存储
        self.metrics: Dict[MetricType, Dict[OperationType, Deque[Tuple[float, float]]]] = {
            metric_type: {op_type: deque(maxlen=max_history) for op_type in OperationType}
            for metric_type in MetricType
        }

        # 错误计数
        self.errors: Dict[OperationType, int] = {op_type: 0 for op_type in OperationType}

        # 缓存命中计数
        self.cache_hits: Dict[OperationType, int] = {op_type: 0 for op_type in OperationType}
        self.cache_misses: Dict[OperationType, int] = {op_type: 0 for op_type in OperationType}

        # 总操作计数
        self.total_operations: Dict[OperationType, int] = {op_type: 0 for op_type in OperationType}

        # 最近的平均值
        self.recent_avg: Dict[MetricType, Dict[OperationType, float]] = {
            metric_type: {op_type: 0.0 for op_type in OperationType} for metric_type in MetricType
        }

        # 开始时间
        self.start_time = time.time()

        # 锁
        self.lock = threading.Lock()

    def record_latency(self, operation: OperationType, latency: float) -> None:
        """
        记录操作延迟

        Args:
            operation: 操作类型
            latency: 延迟（秒）
        """
        with self.lock:
            # 记录延迟
            current_time = time.time()
            self.metrics[MetricType.LATENCY][operation].append((current_time, latency))

            # 更新总操作计数
            self.total_operations[operation] += 1

            # 更新最近平均值
            values = [v for _, v in self.metrics[MetricType.LATENCY][operation]]
            if values:
                self.recent_avg[MetricType.LATENCY][operation] = sum(values) / len(values)

    def record_memory(self, operation: OperationType, memory_usage: float) -> None:
        """
        记录内存使用

        Args:
            operation: 操作类型
            memory_usage: 内存使用（MB）
        """
        with self.lock:
            current_time = time.time()
            self.metrics[MetricType.MEMORY][operation].append((current_time, memory_usage))

            # 更新最近平均值
            values = [v for _, v in self.metrics[MetricType.MEMORY][operation]]
            if values:
                self.recent_avg[MetricType.MEMORY][operation] = sum(values) / len(values)

    def record_error(self, operation: OperationType) -> None:
        """
        记录错误

        Args:
            operation: 操作类型
        """
        with self.lock:
            self.errors[operation] += 1

            # 更新错误率
            if self.total_operations[operation] > 0:
                error_rate = self.errors[operation] / self.total_operations[operation]
                current_time = time.time()
                self.metrics[MetricType.ERROR_RATE][operation].append((current_time, error_rate))
                self.recent_avg[MetricType.ERROR_RATE][operation] = error_rate

    def record_cache_hit(self, operation: OperationType) -> None:
        """
        记录缓存命中

        Args:
            operation: 操作类型
        """
        with self.lock:
            self.cache_hits[operation] += 1

            # 更新命中率
            total = self.cache_hits[operation] + self.cache_misses[operation]
            if total > 0:
                hit_rate = self.cache_hits[operation] / total
                current_time = time.time()
                self.metrics[MetricType.HIT_RATE][operation].append((current_time, hit_rate))
                self.recent_avg[MetricType.HIT_RATE][operation] = hit_rate

    def record_cache_miss(self, operation: OperationType) -> None:
        """
        记录缓存未命中

        Args:
            operation: 操作类型
        """
        with self.lock:
            self.cache_misses[operation] += 1

            # 更新命中率
            total = self.cache_hits[operation] + self.cache_misses[operation]
            if total > 0:
                hit_rate = self.cache_hits[operation] / total
                current_time = time.time()
                self.metrics[MetricType.HIT_RATE][operation].append((current_time, hit_rate))
                self.recent_avg[MetricType.HIT_RATE][operation] = hit_rate

    def get_latency_stats(self, operation: Optional[OperationType] = None) -> Dict[str, Any]:
        """
        获取延迟统计信息

        Args:
            operation: 操作类型，如果为None则返回所有操作

        Returns:
            统计信息
        """
        with self.lock:
            if operation:
                values = [v for _, v in self.metrics[MetricType.LATENCY][operation]]
                if not values:
                    return {"avg": 0, "min": 0, "max": 0, "count": 0, "p50": 0, "p95": 0, "p99": 0}

                values.sort()
                n = len(values)

                return {
                    "avg": sum(values) / n,
                    "min": values[0],
                    "max": values[-1],
                    "count": n,
                    "p50": values[n // 2],
                    "p95": values[int(n * 0.95)],
                    "p99": values[int(n * 0.99)],
                }
            return {op.value: self.get_latency_stats(op) for op in OperationType}

    def get_error_stats(self, operation: Optional[OperationType] = None) -> Dict[str, Any]:
        """
        获取错误统计信息

        Args:
            operation: 操作类型，如果为None则返回所有操作

        Returns:
            统计信息
        """
        with self.lock:
            if operation:
                total = self.total_operations[operation]
                errors = self.errors[operation]
                error_rate = errors / total if total > 0 else 0

                return {"count": errors, "total": total, "rate": error_rate}
            return {op.value: self.get_error_stats(op) for op in OperationType}

    def get_cache_stats(self, operation: Optional[OperationType] = None) -> Dict[str, Any]:
        """
        获取缓存统计信息

        Args:
            operation: 操作类型，如果为None则返回所有操作

        Returns:
            统计信息
        """
        with self.lock:
            if operation:
                hits = self.cache_hits[operation]
                misses = self.cache_misses[operation]
                total = hits + misses
                hit_rate = hits / total if total > 0 else 0

                return {"hits": hits, "misses": misses, "total": total, "hit_rate": hit_rate}
            return {op.value: self.get_cache_stats(op) for op in OperationType}

    def get_operation_counts(self) -> Dict[str, int]:
        """
        获取操作计数

        Returns:
            操作计数字典
        """
        with self.lock:
            return {op.value: self.total_operations[op] for op in OperationType}

    def get_recent_metrics(
        self, metric_type: MetricType, operation: OperationType, limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        获取最近的指标

        Args:
            metric_type: 指标类型
            operation: 操作类型
            limit: 返回数量限制

        Returns:
            指标数据列表
        """
        with self.lock:
            data = list(self.metrics[metric_type][operation])[-limit:]
            return [{"timestamp": ts, "value": val} for ts, val in data]

    def get_summary(self) -> Dict[str, Any]:
        """
        获取概要统计信息

        Returns:
            概要统计信息
        """
        with self.lock:
            # 计算总运行时间
            uptime = time.time() - self.start_time

            # 计算总操作数
            total_ops = sum(self.total_operations.values())

            # 计算总错误数
            total_errors = sum(self.errors.values())

            # 计算总体错误率
            error_rate = total_errors / total_ops if total_ops > 0 else 0

            # 计算总缓存命中和未命中
            total_hits = sum(self.cache_hits.values())
            total_misses = sum(self.cache_misses.values())
            total_cache = total_hits + total_misses

            # 计算总体缓存命中率
            hit_rate = total_hits / total_cache if total_cache > 0 else 0

            # 计算每秒操作数
            ops_per_second = total_ops / uptime if uptime > 0 else 0

            # 获取平均延迟
            avg_latency = {
                op.value: self.recent_avg[MetricType.LATENCY][op] for op in OperationType
            }

            return {
                "uptime": uptime,
                "total_operations": total_ops,
                "operations_per_second": ops_per_second,
                "total_errors": total_errors,
                "error_rate": error_rate,
                "cache_hit_rate": hit_rate,
                "average_latency": avg_latency,
                "operations": self.get_operation_counts(),
            }

    def reset(self) -> None:
        """重置所有指标"""
        with self.lock:
            # 重置指标存储
            self.metrics = {
                metric_type: {op_type: deque(maxlen=self.max_history) for op_type in OperationType}
                for metric_type in MetricType
            }

            # 重置错误计数
            self.errors = {op_type: 0 for op_type in OperationType}

            # 重置缓存命中计数
            self.cache_hits = {op_type: 0 for op_type in OperationType}
            self.cache_misses = {op_type: 0 for op_type in OperationType}

            # 重置总操作计数
            self.total_operations = {op_type: 0 for op_type in OperationType}

            # 重置最近的平均值
            self.recent_avg = {
                metric_type: {op_type: 0.0 for op_type in OperationType}
                for metric_type in MetricType
            }

            # 重置开始时间
            self.start_time = time.time()


class VectorStorageMonitor:
    """
    向量存储监控器

    监控向量存储的操作和性能，提供实时指标和分析。
    """

    def __init__(
        self,
        vector_storage: VectorStorageManager,
        enable_monitoring: bool = True,
        metrics_export_interval: int = 300,
        metrics_export_path: Optional[str] = "./metrics",
    ):
        """
        初始化向量存储监控器

        Args:
            vector_storage: 向量存储管理器
            enable_monitoring: 是否启用监控
            metrics_export_interval: 指标导出间隔（秒）
            metrics_export_path: 指标导出路径
        """
        self.vector_storage = vector_storage
        self.enable_monitoring = enable_monitoring
        self.metrics_export_interval = metrics_export_interval
        self.metrics_export_path = metrics_export_path

        # 初始化指标收集器
        self.metrics = MetricsCollector()

        # 导出线程
        self.export_thread = None
        self.stop_event = threading.Event()

        # 如果启用监控，启动指标导出线程
        if enable_monitoring and metrics_export_path:
            self._start_metrics_export()

    def _start_metrics_export(self) -> None:
        """启动指标导出线程"""

        def export_metrics() -> None:
            while not self.stop_event.is_set():
                try:
                    self._export_metrics()
                except Exception as e:
                    logger.error(f"导出指标时发生错误: {e}")

                # 等待导出间隔
                self.stop_event.wait(self.metrics_export_interval)

        self.export_thread = threading.Thread(target=export_metrics, daemon=True)
        self.export_thread.start()

    def _export_metrics(self) -> None:
        """导出指标"""
        if not self.metrics_export_path:
            return

        try:
            # 确保导出目录存在
            os.makedirs(self.metrics_export_path, exist_ok=True)

            # 获取当前时间
            now = datetime.datetime.now()
            timestamp = now.strftime("%Y%m%d%H%M%S")

            # 导出概要统计信息
            summary_path = os.path.join(self.metrics_export_path, f"summary_{timestamp}.json")
            with open(summary_path, "w", encoding="utf-8") as f:
                json.dump(self.metrics.get_summary(), f, indent=2)

            # 导出详细指标
            metrics_path = os.path.join(self.metrics_export_path, f"metrics_{timestamp}.json")
            detailed_metrics = {
                "latency": self.metrics.get_latency_stats(),
                "errors": self.metrics.get_error_stats(),
                "cache": self.metrics.get_cache_stats(),
                "operations": self.metrics.get_operation_counts(),
            }
            with open(metrics_path, "w", encoding="utf-8") as f:
                json.dump(detailed_metrics, f, indent=2)

            # 更新最新指标链接
            latest_summary_path = os.path.join(self.metrics_export_path, "latest_summary.json")
            latest_metrics_path = os.path.join(self.metrics_export_path, "latest_metrics.json")

            # 复制最新指标
            with open(latest_summary_path, "w", encoding="utf-8") as f:
                json.dump(self.metrics.get_summary(), f, indent=2)

            with open(latest_metrics_path, "w", encoding="utf-8") as f:
                json.dump(detailed_metrics, f, indent=2)

            logger.info(f"指标已导出到 {self.metrics_export_path}")

        except Exception as e:
            logger.error(f"导出指标时发生错误: {e}")

    def stop(self) -> None:
        """停止监控"""
        if self.export_thread and self.export_thread.is_alive():
            self.stop_event.set()
            self.export_thread.join(timeout=5)

    # 包装向量存储方法以收集指标
    def add_entity(
        self,
        id: str,
        content: str,
        metadata: Dict[str, Any],
        embedding: Optional[List[float]] = None,
    ) -> bool:
        """
        添加实体到向量存储并监控性能

        Args:
            id: 实体ID
            content: 实体内容
            metadata: 元数据
            embedding: 可选的预计算嵌入

        Returns:
            是否成功添加
        """
        if not self.enable_monitoring:
            return self.vector_storage.add_entity(id, content, metadata, embedding)

        start_time = time.time()
        try:
            result = self.vector_storage.add_entity(id, content, metadata, embedding)
            latency = time.time() - start_time
            self.metrics.record_latency(OperationType.ADD, latency)
            return result
        except Exception as e:
            self.metrics.record_error(OperationType.ADD)
            raise

    def add_entities(
        self,
        ids: List[str],
        contents: List[str],
        metadatas: List[Dict[str, Any]],
        embeddings: Optional[List[List[float]]] = None,
    ) -> bool:
        """
        批量添加实体到向量存储并监控性能

        Args:
            ids: 实体ID列表
            contents: 实体内容列表
            metadatas: 元数据列表
            embeddings: 可选的预计算嵌入列表

        Returns:
            是否成功添加
        """
        if not self.enable_monitoring:
            return self.vector_storage.add_entities(ids, contents, metadatas, embeddings)

        start_time = time.time()
        try:
            result = self.vector_storage.add_entities(ids, contents, metadatas, embeddings)
            latency = time.time() - start_time
            self.metrics.record_latency(OperationType.ADD_BATCH, latency)
            return result
        except Exception as e:
            self.metrics.record_error(OperationType.ADD_BATCH)
            raise

    def get(self, id: str) -> Optional[Dict[str, Any]]:
        """
        获取实体并监控性能

        Args:
            id: 实体ID

        Returns:
            实体数据或None
        """
        if not self.enable_monitoring:
            return self.vector_storage.get(id)

        start_time = time.time()
        try:
            result = self.vector_storage.get(id)
            latency = time.time() - start_time
            self.metrics.record_latency(OperationType.GET, latency)

            # 记录缓存命中/未命中
            if result is not None:
                self.metrics.record_cache_hit(OperationType.GET)
            else:
                self.metrics.record_cache_miss(OperationType.GET)

            return result
        except Exception as e:
            self.metrics.record_error(OperationType.GET)
            raise

    def delete(self, id: str) -> bool:
        """
        删除实体并监控性能

        Args:
            id: 实体ID

        Returns:
            是否成功删除
        """
        if not self.enable_monitoring:
            return self.vector_storage.delete(id)

        start_time = time.time()
        try:
            result = self.vector_storage.delete(id)
            latency = time.time() - start_time
            self.metrics.record_latency(OperationType.DELETE, latency)
            return result
        except Exception as e:
            self.metrics.record_error(OperationType.DELETE)
            raise

    def search(
        self,
        query: str,
        filter: Optional[Dict[str, Any]] = None,
        n_results: int = 10,
        include_embeddings: bool = False,
    ) -> List[SearchResult]:
        """
        搜索最相似的实体并监控性能

        Args:
            query: 查询文本
            filter: 元数据过滤器
            n_results: 结果数量
            include_embeddings: 是否包含嵌入向量

        Returns:
            搜索结果列表
        """
        if not self.enable_monitoring:
            return self.vector_storage.search(query, filter, n_results, include_embeddings)

        start_time = time.time()
        try:
            results = self.vector_storage.search(query, filter, n_results, include_embeddings)
            latency = time.time() - start_time
            self.metrics.record_latency(OperationType.SEARCH, latency)
            return results
        except Exception as e:
            self.metrics.record_error(OperationType.SEARCH)
            raise

    def search_by_vector(
        self,
        embedding: List[float],
        filter: Optional[Dict[str, Any]] = None,
        n_results: int = 10,
        include_embeddings: bool = False,
    ) -> List[SearchResult]:
        """
        使用向量搜索最相似的实体并监控性能

        Args:
            embedding: 查询向量
            filter: 元数据过滤器
            n_results: 结果数量
            include_embeddings: 是否包含嵌入向量

        Returns:
            搜索结果列表
        """
        if not self.enable_monitoring:
            return self.vector_storage.search_by_vector(
                embedding, filter, n_results, include_embeddings
            )

        start_time = time.time()
        try:
            results = self.vector_storage.search_by_vector(
                embedding, filter, n_results, include_embeddings
            )
            latency = time.time() - start_time
            self.metrics.record_latency(OperationType.SEARCH_VECTOR, latency)
            return results
        except Exception as e:
            self.metrics.record_error(OperationType.SEARCH_VECTOR)
            raise

    def get_nearest_neighbors(
        self, id: str, n_results: int = 10, filter: Optional[Dict[str, Any]] = None
    ) -> List[SearchResult]:
        """
        获取最近邻实体并监控性能

        Args:
            id: 实体ID
            n_results: 结果数量
            filter: 元数据过滤器

        Returns:
            搜索结果列表
        """
        if not self.enable_monitoring:
            return self.vector_storage.get_nearest_neighbors(id, n_results, filter)

        start_time = time.time()
        try:
            results = self.vector_storage.get_nearest_neighbors(id, n_results, filter)
            latency = time.time() - start_time
            self.metrics.record_latency(OperationType.NEAREST, latency)
            return results
        except Exception as e:
            self.metrics.record_error(OperationType.NEAREST)
            raise

    def get_dashboard_data(self) -> Dict[str, Any]:
        """
        获取仪表盘数据

        Returns:
            仪表盘数据
        """
        # 获取概要统计信息
        summary = self.metrics.get_summary()

        # 获取延迟统计信息
        latency_stats = self.metrics.get_latency_stats()

        # 获取错误统计信息
        error_stats = self.metrics.get_error_stats()

        # 获取缓存统计信息
        cache_stats = self.metrics.get_cache_stats()

        # 获取最近的延迟数据用于图表
        latency_data = {
            op.value: self.metrics.get_recent_metrics(MetricType.LATENCY, op, 100)
            for op in OperationType
        }

        # 获取最近的错误率数据用于图表
        error_data = {
            op.value: self.metrics.get_recent_metrics(MetricType.ERROR_RATE, op, 100)
            for op in OperationType
        }

        # 获取最近的命中率数据用于图表
        hit_rate_data = {
            op.value: self.metrics.get_recent_metrics(MetricType.HIT_RATE, op, 100)
            for op in OperationType
        }

        # 获取向量存储统计信息
        vector_stats = self.vector_storage.get_stats()

        return {
            "summary": summary,
            "latency_stats": latency_stats,
            "error_stats": error_stats,
            "cache_stats": cache_stats,
            "latency_data": latency_data,
            "error_data": error_data,
            "hit_rate_data": hit_rate_data,
            "vector_stats": vector_stats,
            "timestamp": time.time(),
        }

    def export_dashboard_data(self, filepath: str) -> bool:
        """
        导出仪表盘数据到文件

        Args:
            filepath: 文件路径

        Returns:
            是否成功导出
        """
        try:
            data = self.get_dashboard_data()

            # 确保目录存在
            os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)

            # 写入文件
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)

            logger.info(f"仪表盘数据已导出到 {filepath}")
            return True

        except Exception as e:
            logger.error(f"导出仪表盘数据时发生错误: {e}")
            return False

    def generate_html_dashboard(
        self, data: Optional[Dict[str, Any]] = None, output_path: str = "vector_dashboard.html"
    ) -> bool:
        """
        生成HTML仪表盘

        Args:
            data: 仪表盘数据，如果为None则获取当前数据
            output_path: 输出路径

        Returns:
            是否成功生成
        """
        try:
            # 获取数据
            dashboard_data = data or self.get_dashboard_data()

            # 生成HTML
            html = self._generate_dashboard_html(dashboard_data)

            # 写入文件
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(html)

            logger.info(f"HTML仪表盘已生成到 {output_path}")
            return True

        except Exception as e:
            logger.error(f"生成HTML仪表盘时发生错误: {e}")
            return False

    def _generate_dashboard_html(self, data: Dict[str, Any]) -> str:
        """
        生成仪表盘HTML

        Args:
            data: 仪表盘数据

        Returns:
            HTML字符串
        """
        # 格式化日期时间
        timestamp = datetime.datetime.fromtimestamp(data["timestamp"]).strftime("%Y-%m-%d %H:%M:%S")

        # 格式化运行时间
        uptime_seconds = data["summary"]["uptime"]
        days = int(uptime_seconds // 86400)
        hours = int((uptime_seconds % 86400) // 3600)
        minutes = int((uptime_seconds % 3600) // 60)
        seconds = int(uptime_seconds % 60)
        uptime_str = f"{days}天 {hours}小时 {minutes}分钟 {seconds}秒"

        # 生成HTML
        html = f"""
        <!DOCTYPE html>
        <html lang="zh-CN">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>向量存储监控仪表盘</title>
            <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
            <script src="https://cdn.jsdelivr.net/npm/moment"></script>
            <style>
                body {{
                    font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                    margin: 0;
                    padding: 20px;
                    background-color: #f5f5f5;
                    color: #333;
                }}
                .dashboard {{
                    max-width: 1200px;
                    margin: 0 auto;
                }}
                .header {{
                    display: flex;
                    justify-content: space-between;
                    align-items: center;
                    margin-bottom: 20px;
                    padding-bottom: 10px;
                    border-bottom: 1px solid #ddd;
                }}
                .title {{
                    font-size: 24px;
                    font-weight: bold;
                }}
                .timestamp {{
                    font-size: 14px;
                    color: #666;
                }}
                .card {{
                    background-color: white;
                    border-radius: 8px;
                    box-shadow: 0 2px 4px rgba(0,0,0,0.1);
                    padding: 20px;
                    margin-bottom: 20px;
                }}
                .card-title {{
                    font-size: 18px;
                    font-weight: bold;
                    margin-bottom: 15px;
                    color: #333;
                }}
                .stats-grid {{
                    display: grid;
                    grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
                    gap: 20px;
                }}
                .stat-card {{
                    background-color: #f9f9f9;
                    border-radius: 6px;
                    padding: 15px;
                }}
                .stat-title {{
                    font-size: 14px;
                    color: #666;
                    margin-bottom: 5px;
                }}
                .stat-value {{
                    font-size: 20px;
                    font-weight: bold;
                    color: #333;
                }}
                .chart-grid {{
                    display: grid;
                    grid-template-columns: repeat(auto-fill, minmax(500px, 1fr));
                    gap: 20px;
                }}
                .chart-container {{
                    position: relative;
                    height: 300px;
                    margin-bottom: 20px;
                }}
                .table {{
                    width: 100%;
                    border-collapse: collapse;
                }}
                .table th, .table td {{
                    padding: 10px;
                    text-align: left;
                    border-bottom: 1px solid #ddd;
                }}
                .table th {{
                    background-color: #f2f2f2;
                }}
                .table tr:hover {{
                    background-color: #f5f5f5;
                }}
            </style>
        </head>
        <body>
            <div class="dashboard">
                <div class="header">
                    <div class="title">向量存储监控仪表盘</div>
                    <div class="timestamp">生成时间: {timestamp}</div>
                </div>

                <div class="card">
                    <div class="card-title">系统概览</div>
                    <div class="stats-grid">
                        <div class="stat-card">
                            <div class="stat-title">运行时间</div>
                            <div class="stat-value">{uptime_str}</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-title">总操作数</div>
                            <div class="stat-value">{data["summary"]["total_operations"]}</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-title">每秒操作数</div>
                            <div class="stat-value">{data["summary"]["operations_per_second"]:.2f}</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-title">错误率</div>
                            <div class="stat-value">{data["summary"]["error_rate"] * 100:.2f}%</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-title">缓存命中率</div>
                            <div class="stat-value">{data["summary"]["cache_hit_rate"] * 100:.2f}%</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-title">向量存储条目数</div>
                            <div class="stat-value">{data["vector_stats"].get("count", 0)}</div>
                        </div>
                    </div>
                </div>

                <div class="card">
                    <div class="card-title">操作延迟</div>
                    <div class="chart-container">
                        <canvas id="latencyChart"></canvas>
                    </div>
                    <table class="table">
                        <thead>
                            <tr>
                                <th>操作</th>
                                <th>平均延迟 (毫秒)</th>
                                <th>最小值 (毫秒)</th>
                                <th>最大值 (毫秒)</th>
                                <th>p50 (毫秒)</th>
                                <th>p95 (毫秒)</th>
                                <th>p99 (毫秒)</th>
                                <th>调用次数</th>
                            </tr>
                        </thead>
                        <tbody>
        """

        # 添加延迟统计表格行
        for op, stats in data["latency_stats"].items():
            html += f"""
                            <tr>
                                <td>{self._operation_name(op)}</td>
                                <td>{stats["avg"] * 1000:.2f}</td>
                                <td>{stats["min"] * 1000:.2f}</td>
                                <td>{stats["max"] * 1000:.2f}</td>
                                <td>{stats["p50"] * 1000:.2f}</td>
                                <td>{stats["p95"] * 1000:.2f}</td>
                                <td>{stats["p99"] * 1000:.2f}</td>
                                <td>{stats["count"]}</td>
                            </tr>
            """

        html += """
                        </tbody>
                    </table>
                </div>

                <div class="card">
                    <div class="card-title">错误统计</div>
                    <div class="chart-container">
                        <canvas id="errorRateChart"></canvas>
                    </div>
                    <table class="table">
                        <thead>
                            <tr>
                                <th>操作</th>
                                <th>错误数</th>
                                <th>总调用次数</th>
                                <th>错误率</th>
                            </tr>
                        </thead>
                        <tbody>
        """

        # 添加错误统计表格行
        for op, stats in data["error_stats"].items():
            html += f"""
                            <tr>
                                <td>{self._operation_name(op)}</td>
                                <td>{stats["count"]}</td>
                                <td>{stats["total"]}</td>
                                <td>{stats["rate"] * 100:.2f}%</td>
                            </tr>
            """

        html += """
                        </tbody>
                    </table>
                </div>

                <div class="card">
                    <div class="card-title">缓存统计</div>
                    <div class="chart-container">
                        <canvas id="cacheHitRateChart"></canvas>
                    </div>
                    <table class="table">
                        <thead>
                            <tr>
                                <th>操作</th>
                                <th>命中次数</th>
                                <th>未命中次数</th>
                                <th>总请求次数</th>
                                <th>命中率</th>
                            </tr>
                        </thead>
                        <tbody>
        """

        # 添加缓存统计表格行
        for op, stats in data["cache_stats"].items():
            html += f"""
                            <tr>
                                <td>{self._operation_name(op)}</td>
                                <td>{stats["hits"]}</td>
                                <td>{stats["misses"]}</td>
                                <td>{stats["total"]}</td>
                                <td>{stats["hit_rate"] * 100:.2f}%</td>
                            </tr>
            """

        html += """
                        </tbody>
                    </table>
                </div>

                <div class="card">
                    <div class="card-title">向量存储信息</div>
                    <table class="table">
                        <tbody>
        """

        # 添加向量存储信息表格行
        for key, value in data["vector_stats"].items():
            html += f"""
                            <tr>
                                <td>{key}</td>
                                <td>{value}</td>
                            </tr>
            """

        html += """
                        </tbody>
                    </table>
                </div>
            </div>

            <script>
        """

        # 添加延迟图表数据
        html += self._generate_latency_chart_js(data)

        # 添加错误率图表数据
        html += self._generate_error_rate_chart_js(data)

        # 添加缓存命中率图表数据
        html += self._generate_cache_hit_rate_chart_js(data)

        html += """
            </script>
        </body>
        </html>
        """

        return html

    def _generate_latency_chart_js(self, data: Dict[str, Any]) -> str:
        """
        生成延迟图表JavaScript代码

        Args:
            data: 仪表盘数据

        Returns:
            JavaScript代码
        """
        # 准备图表数据集
        datasets = []
        for op, latency_data in data["latency_data"].items():
            if not latency_data:
                continue

            color = self._get_color_for_operation(op)
            datasets.append(
                f"""
                {{
                    label: '{self._operation_name(op)}',
                    data: {
                    json.dumps(
                        [
                            {"x": item["timestamp"] * 1000, "y": item["value"] * 1000}
                            for item in latency_data
                        ]
                    )
                },
                    borderColor: '{color}',
                    backgroundColor: '{color}33',
                    borderWidth: 2,
                    tension: 0.4,
                    pointRadius: 0,
                    pointHoverRadius: 4
                }}
            """
            )

        # 生成图表JavaScript
        return f"""
                // 延迟图表
                const latencyCtx = document.getElementById('latencyChart').getContext('2d');
                new Chart(latencyCtx, {{
                    type: 'line',
                    data: {{
                        datasets: [{",".join(datasets)}]
                    }},
                    options: {{
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: {{
                            title: {{
                                display: true,
                                text: '操作延迟 (毫秒)'
                            }},
                            tooltip: {{
                                mode: 'index',
                                intersect: false,
                                callbacks: {{
                                    title: function(tooltipItems) {{
                                        return new Date(tooltipItems[0].parsed.x).toLocaleString();
                                    }}
                                }}
                            }}
                        }},
                        scales: {{
                            x: {{
                                type: 'time',
                                time: {{
                                    unit: 'minute',
                                    displayFormats: {{
                                        minute: 'HH:mm:ss'
                                    }}
                                }},
                                title: {{
                                    display: true,
                                    text: '时间'
                                }}
                            }},
                            y: {{
                                beginAtZero: true,
                                title: {{
                                    display: true,
                                    text: '延迟 (毫秒)'
                                }}
                            }}
                        }}
                    }}
                }});
        """

    def _generate_error_rate_chart_js(self, data: Dict[str, Any]) -> str:
        """
        生成错误率图表JavaScript代码

        Args:
            data: 仪表盘数据

        Returns:
            JavaScript代码
        """
        # 准备图表数据集
        datasets = []
        for op, error_data in data["error_data"].items():
            if not error_data:
                continue

            color = self._get_color_for_operation(op)
            datasets.append(
                f"""
                {{
                    label: '{self._operation_name(op)}',
                    data: {
                    json.dumps(
                        [
                            {"x": item["timestamp"] * 1000, "y": item["value"] * 100}
                            for item in error_data
                        ]
                    )
                },
                    borderColor: '{color}',
                    backgroundColor: '{color}33',
                    borderWidth: 2,
                    tension: 0.4,
                    pointRadius: 0,
                    pointHoverRadius: 4
                }}
            """
            )

        # 生成图表JavaScript
        return f"""
                // 错误率图表
                const errorRateCtx = document.getElementById('errorRateChart').getContext('2d');
                new Chart(errorRateCtx, {{
                    type: 'line',
                    data: {{
                        datasets: [{",".join(datasets)}]
                    }},
                    options: {{
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: {{
                            title: {{
                                display: true,
                                text: '错误率 (%)'
                            }},
                            tooltip: {{
                                mode: 'index',
                                intersect: false,
                                callbacks: {{
                                    title: function(tooltipItems) {{
                                        return new Date(tooltipItems[0].parsed.x).toLocaleString();
                                    }}
                                }}
                            }}
                        }},
                        scales: {{
                            x: {{
                                type: 'time',
                                time: {{
                                    unit: 'minute',
                                    displayFormats: {{
                                        minute: 'HH:mm:ss'
                                    }}
                                }},
                                title: {{
                                    display: true,
                                    text: '时间'
                                }}
                            }},
                            y: {{
                                beginAtZero: true,
                                title: {{
                                    display: true,
                                    text: '错误率 (%)'
                                }},
                                max: 100
                            }}
                        }}
                    }}
                }});
        """

    def _generate_cache_hit_rate_chart_js(self, data: Dict[str, Any]) -> str:
        """
        生成缓存命中率图表JavaScript代码

        Args:
            data: 仪表盘数据

        Returns:
            JavaScript代码
        """
        # 准备图表数据集
        datasets = []
        for op, hit_rate_data in data["hit_rate_data"].items():
            if not hit_rate_data:
                continue

            color = self._get_color_for_operation(op)
            datasets.append(
                f"""
                {{
                    label: '{self._operation_name(op)}',
                    data: {
                    json.dumps(
                        [
                            {"x": item["timestamp"] * 1000, "y": item["value"] * 100}
                            for item in hit_rate_data
                        ]
                    )
                },
                    borderColor: '{color}',
                    backgroundColor: '{color}33',
                    borderWidth: 2,
                    tension: 0.4,
                    pointRadius: 0,
                    pointHoverRadius: 4
                }}
            """
            )

        # 生成图表JavaScript
        return f"""
                // 缓存命中率图表
                const cacheHitRateCtx = document.getElementById('cacheHitRateChart').getContext('2d');
                new Chart(cacheHitRateCtx, {{
                    type: 'line',
                    data: {{
                        datasets: [{",".join(datasets)}]
                    }},
                    options: {{
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: {{
                            title: {{
                                display: true,
                                text: '缓存命中率 (%)'
                            }},
                            tooltip: {{
                                mode: 'index',
                                intersect: false,
                                callbacks: {{
                                    title: function(tooltipItems) {{
                                        return new Date(tooltipItems[0].parsed.x).toLocaleString();
                                    }}
                                }}
                            }}
                        }},
                        scales: {{
                            x: {{
                                type: 'time',
                                time: {{
                                    unit: 'minute',
                                    displayFormats: {{
                                        minute: 'HH:mm:ss'
                                    }}
                                }},
                                title: {{
                                    display: true,
                                    text: '时间'
                                }}
                            }},
                            y: {{
                                beginAtZero: true,
                                title: {{
                                    display: true,
                                    text: '命中率 (%)'
                                }},
                                max: 100
                            }}
                        }}
                    }}
                }});
        """

    def _operation_name(self, op: str) -> str:
        """
        获取操作名称

        Args:
            op: 操作类型

        Returns:
            操作名称
        """
        name_map = {
            "add": "添加实体",
            "add_batch": "批量添加",
            "get": "获取实体",
            "delete": "删除实体",
            "search": "文本搜索",
            "search_vector": "向量搜索",
            "nearest": "最近邻搜索",
        }
        return name_map.get(op, op)

    def _get_color_for_operation(self, op: str) -> str:
        """
        获取操作对应的颜色

        Args:
            op: 操作类型

        Returns:
            颜色代码
        """
        color_map = {
            "add": "#4CAF50",
            "add_batch": "#8BC34A",
            "get": "#2196F3",
            "delete": "#F44336",
            "search": "#9C27B0",
            "search_vector": "#673AB7",
            "nearest": "#FF9800",
        }
        return color_map.get(op, "#607D8B")
