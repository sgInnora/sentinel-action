"""
向量存储趋势分析和异常检测模块

提供向量存储性能数据的历史趋势分析、
异常检测告警和性能预测功能。
"""

import datetime
import io
import json
import logging
import os
import threading
import time
from collections import deque
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Generic, List, Optional, Set, Tuple, TypeVar, Union, cast

import numpy as np
from scipy import stats
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from .utils import Singleton

# 导入向量存储监控器
from .vector_storage_monitor import MetricType, OperationType, VectorStorageMonitor


# 设置日志
logger = logging.getLogger(__name__)


class TrendDirection(Enum):
    """趋势方向"""

    INCREASING = "increasing"  # 上升
    DECREASING = "decreasing"  # 下降
    STABLE = "stable"  # 稳定
    FLUCTUATING = "fluctuating"  # 波动


class TrendMagnitude(Enum):
    """趋势幅度"""

    LARGE = "large"  # 大幅
    MODERATE = "moderate"  # 中等
    SMALL = "small"  # 微小


class AnomalyType(Enum):
    """异常类型"""

    SPIKE = "spike"  # 突发峰值
    DROP = "drop"  # 突然下降
    LEVEL_SHIFT = "level_shift"  # 水平移动
    TREND_CHANGE = "trend_change"  # 趋势变化
    VARIANCE_CHANGE = "variance_change"  # 方差变化


class AnomalySeverity(Enum):
    """异常严重程度"""

    CRITICAL = "critical"  # 严重
    HIGH = "high"  # 高
    MEDIUM = "medium"  # 中
    LOW = "low"  # 低


@dataclass
class TrendConfig:
    """趋势分析配置"""

    window_size: int = 24  # 分析窗口大小（小时）
    min_data_points: int = 10  # 最小数据点数量
    stable_threshold: float = 0.05  # 稳定阈值（变化率）
    trend_threshold: float = 0.1  # 趋势阈值（变化率）
    large_change_threshold: float = 0.3  # 大幅变化阈值


@dataclass
class AnomalyConfig:
    """异常检测配置"""

    z_score_threshold: float = 3.0  # Z分数阈值
    isolation_forest_contamination: float = 0.05  # 隔离森林污染参数
    window_size: int = 100  # 检测窗口大小
    min_data_points: int = 20  # 最小数据点数量
    latency_threshold: float = 1.0  # 延迟阈值（秒）
    error_rate_threshold: float = 0.05  # 错误率阈值
    cache_hit_rate_threshold: float = 0.7  # 缓存命中率阈值


class Anomaly:
    """异常记录"""

    def __init__(
        self,
        metric_type: str,
        operation: str,
        timestamp: float,
        value: float,
        anomaly_type: AnomalyType,
        severity: AnomalySeverity,
        expected_value: Optional[float] = None,
        description: Optional[str] = None,
    ):
        """
        初始化异常记录

        Args:
            metric_type: 指标类型
            operation: 操作类型
            timestamp: 时间戳
            value: 异常值
            anomaly_type: 异常类型
            severity: 严重程度
            expected_value: 预期值
            description: 异常描述
        """
        self.metric_type = metric_type
        self.operation = operation
        self.timestamp = timestamp
        self.value = value
        self.anomaly_type = anomaly_type
        self.severity = severity
        self.expected_value = expected_value
        self.description = description or self._generate_description()
        self.acknowledged = False
        self.acknowledge_time = None
        self.acknowledge_user = None

    def _generate_description(self) -> str:
        """生成异常描述"""
        metric_name = {
            "latency": "延迟",
            "error_rate": "错误率",
            "cache_hit_rate": "缓存命中率",
        }.get(self.metric_type, self.metric_type)

        anomaly_desc = {
            AnomalyType.SPIKE: "突发峰值",
            AnomalyType.DROP: "突然下降",
            AnomalyType.LEVEL_SHIFT: "水平移动",
            AnomalyType.TREND_CHANGE: "趋势变化",
            AnomalyType.VARIANCE_CHANGE: "方差变化",
        }.get(self.anomaly_type, "异常")

        value_str = f"{self.value:.3f}" if self.metric_type == "latency" else f"{self.value:.2%}"
        expected_str = ""
        if self.expected_value is not None:
            expected_value = (
                f"{self.expected_value:.3f}"
                if self.metric_type == "latency"
                else f"{self.expected_value:.2%}"
            )
            expected_str = f"，预期值: {expected_value}"

        return f"{self.operation}操作的{metric_name}出现{anomaly_desc}，当前值: {value_str}{expected_str}"

    def acknowledge(self, user: str) -> None:
        """
        确认异常

        Args:
            user: 确认用户
        """
        self.acknowledged = True
        self.acknowledge_time = time.time()
        self.acknowledge_user = user

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            异常字典
        """
        return {
            "metric_type": self.metric_type,
            "operation": self.operation,
            "timestamp": self.timestamp,
            "datetime": datetime.datetime.fromtimestamp(self.timestamp).strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "value": self.value,
            "anomaly_type": self.anomaly_type.value,
            "severity": self.severity.value,
            "expected_value": self.expected_value,
            "description": self.description,
            "acknowledged": self.acknowledged,
            "acknowledge_time": self.acknowledge_time,
            "acknowledge_user": self.acknowledge_user,
        }


class TrendAnalysis:
    """趋势分析结果"""

    def __init__(
        self, metric_type: str, operation: str, data: List[Tuple[float, float]], config: TrendConfig
    ):
        """
        初始化趋势分析

        Args:
            metric_type: 指标类型
            operation: 操作类型
            data: 数据点列表 [(timestamp, value), ...]
            config: 趋势分析配置
        """
        self.metric_type = metric_type
        self.operation = operation
        self.data = data
        self.config = config

        # 提取时间和值
        self.timestamps = np.array([item[0] for item in data])
        self.values = np.array([item[1] for item in data])

        # 计算基本统计信息
        self.mean = np.mean(self.values)
        self.median = np.median(self.values)
        self.min = np.min(self.values)
        self.max = np.max(self.values)
        self.std = np.std(self.values)

        # 计算趋势
        self.direction = self._calculate_direction()
        self.magnitude = self._calculate_magnitude()
        self.slope, self.intercept, self.r_value = self._calculate_regression()

        # 计算异常值
        self.outliers = self._detect_outliers()

    def _calculate_direction(self) -> TrendDirection:
        """
        计算趋势方向

        Returns:
            趋势方向
        """
        # 如果数据点不足，则无法确定趋势
        if len(self.values) < self.config.min_data_points:
            return TrendDirection.STABLE

        # 计算变化率
        first_value = self.values[0]
        last_value = self.values[-1]

        # 防止除零错误
        if abs(first_value) < 1e-10:
            if abs(last_value) < 1e-10:
                change_rate = 0
            else:
                change_rate = 1.0 if last_value > 0 else -1.0
        else:
            change_rate = (last_value - first_value) / abs(first_value)

        # 计算相对标准差（变异系数）
        relative_std = self.std / abs(self.mean) if abs(self.mean) > 1e-10 else 0

        # 判断是否波动
        if relative_std > 0.3:  # 如果变异系数较大，则认为是波动
            return TrendDirection.FLUCTUATING

        # 判断趋势方向
        if abs(change_rate) < self.config.stable_threshold:
            return TrendDirection.STABLE
        if change_rate > 0:
            return TrendDirection.INCREASING
        return TrendDirection.DECREASING

    def _calculate_magnitude(self) -> TrendMagnitude:
        """
        计算趋势幅度

        Returns:
            趋势幅度
        """
        # 如果数据点不足，则无法确定幅度
        if len(self.values) < self.config.min_data_points:
            return TrendMagnitude.SMALL

        # 计算变化率
        first_value = self.values[0]
        last_value = self.values[-1]

        # 防止除零错误
        if abs(first_value) < 1e-10:
            if abs(last_value) < 1e-10:
                change_rate = 0
            else:
                change_rate = 1.0 if last_value > 0 else -1.0
        else:
            change_rate = (last_value - first_value) / abs(first_value)

        # 判断趋势幅度
        change_rate = abs(change_rate)
        if change_rate < self.config.trend_threshold:
            return TrendMagnitude.SMALL
        if change_rate < self.config.large_change_threshold:
            return TrendMagnitude.MODERATE
        return TrendMagnitude.LARGE

    def _calculate_regression(self) -> Tuple[float, float, float]:
        """
        计算线性回归参数

        Returns:
            (斜率, 截距, 相关系数)
        """
        # 如果数据点不足，则无法计算回归
        if len(self.values) < self.config.min_data_points:
            return 0, 0, 0

        # 标准化时间戳
        x = (self.timestamps - self.timestamps[0]) / (24 * 3600)  # 转换为天数
        y = self.values

        # 计算线性回归
        slope, intercept, r_value, p_value, std_err = stats.linregress(x, y)

        return slope, intercept, r_value

    def _detect_outliers(self) -> List[Tuple[float, float]]:
        """
        检测异常值

        Returns:
            异常点列表 [(timestamp, value), ...]
        """
        # 如果数据点不足，则无法检测异常值
        if len(self.values) < self.config.min_data_points:
            return []

        # 使用Z分数检测异常值
        z_scores = np.abs((self.values - self.mean) / self.std)
        outlier_indices = np.where(z_scores > 3.0)[0]

        # 提取异常点
        outliers = [(self.timestamps[i], self.values[i]) for i in outlier_indices]

        return outliers

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            趋势分析字典
        """
        return {
            "metric_type": self.metric_type,
            "operation": self.operation,
            "statistics": {
                "mean": float(self.mean),
                "median": float(self.median),
                "min": float(self.min),
                "max": float(self.max),
                "std": float(self.std),
            },
            "trend": {
                "direction": self.direction.value,
                "magnitude": self.magnitude.value,
                "slope": float(self.slope),
                "r_value": float(self.r_value),
                "daily_change": float(self.slope),  # 每天变化量
            },
            "outliers": {
                "count": len(self.outliers),
                "points": [{"timestamp": ts, "value": val} for ts, val in self.outliers],
            },
            "data_points": len(self.data),
            "time_range": {
                "start": self.timestamps[0],
                "end": self.timestamps[-1],
                "duration_hours": (self.timestamps[-1] - self.timestamps[0]) / 3600,
            },
        }

    def generate_trend_chart(self) -> bytes:
        """
        生成趋势图表

        Returns:
            图表图像字节数据
        """
        # matplotlib is imported here, not at module scope: this module is on the LangGraph
        # tool-registry import path, and pulling pyplot in there cost ~10s of cold start.
        import matplotlib

        matplotlib.use("Agg")  # 使用非交互式后端
        import matplotlib.pyplot as plt

        # 创建图表
        plt.figure(figsize=(10, 6))

        # 转换时间戳为日期时间
        dates = [datetime.datetime.fromtimestamp(ts) for ts in self.timestamps]

        # 绘制数据点
        plt.plot(dates, self.values, "o-", label="数据点", markersize=4)

        # 绘制回归线
        if len(self.values) >= self.config.min_data_points:
            x = (self.timestamps - self.timestamps[0]) / (24 * 3600)  # 转换为天数
            y_pred = self.intercept + self.slope * x
            plt.plot(dates, y_pred, "r--", label=f"趋势线 (斜率={self.slope:.4f}/天)")

        # 绘制异常点
        if self.outliers:
            outlier_dates = [datetime.datetime.fromtimestamp(ts) for ts, _ in self.outliers]
            outlier_values = [val for _, val in self.outliers]
            plt.scatter(outlier_dates, outlier_values, color="red", s=80, zorder=5, label="异常点")

        # 绘制均值线
        plt.axhline(y=self.mean, color="g", linestyle="-", label=f"均值 ({self.mean:.4f})")

        # 添加标题和标签
        title_map = {"latency": "延迟 (秒)", "error_rate": "错误率", "cache_hit_rate": "缓存命中率"}
        title = f"{title_map.get(self.metric_type, self.metric_type)} - {self.operation} 趋势分析"
        plt.title(title)
        plt.xlabel("时间")
        plt.ylabel(title_map.get(self.metric_type, self.metric_type))

        # 格式化y轴
        if self.metric_type in ["error_rate", "cache_hit_rate"]:
            plt.gca().yaxis.set_major_formatter(plt.FuncFormatter(lambda y, _: f"{y:.0%}"))

        # 添加网格
        plt.grid(True, linestyle="--", alpha=0.7)

        # 旋转x轴标签
        plt.xticks(rotation=45)

        # 添加图例
        plt.legend()

        # 自动调整布局
        plt.tight_layout()

        # 将图表转换为字节
        buf = io.BytesIO()
        plt.savefig(buf, format="png", dpi=100)
        buf.seek(0)
        img_bytes = buf.read()
        buf.close()
        plt.close()

        return img_bytes


class VectorStorageTrendAnalyzer(metaclass=Singleton):
    """
    向量存储趋势分析器

    分析向量存储性能数据的历史趋势，提供性能预测和异常检测。
    """

    def __init__(
        self,
        vector_monitor: VectorStorageMonitor,
        trend_config: Optional[TrendConfig] = None,
        anomaly_config: Optional[AnomalyConfig] = None,
        max_history_hours: int = 168,  # 默认保存7天的历史数据
        anomaly_check_interval: int = 60,  # 异常检测间隔（秒）
        enable_anomaly_detection: bool = True,
        save_path: Optional[str] = "./trend_analysis",
    ):
        """
        初始化向量存储趋势分析器

        Args:
            vector_monitor: 向量存储监控器
            trend_config: 趋势分析配置
            anomaly_config: 异常检测配置
            max_history_hours: 最大历史数据保存时间（小时）
            anomaly_check_interval: 异常检测间隔（秒）
            enable_anomaly_detection: 是否启用异常检测
            save_path: 保存路径
        """
        self.vector_monitor = vector_monitor
        self.trend_config = trend_config or TrendConfig()
        self.anomaly_config = anomaly_config or AnomalyConfig()
        self.max_history_hours = max_history_hours
        self.anomaly_check_interval = anomaly_check_interval
        self.enable_anomaly_detection = enable_anomaly_detection
        self.save_path = save_path

        # 历史数据（每分钟1个点）
        # {metric_type: {operation: [(timestamp, value), ...], ...}, ...}
        self.history: Dict[str, Dict[str, List[Tuple[float, float]]]] = {
            "latency": {},
            "error_rate": {},
            "cache_hit_rate": {},
            "operations_per_second": [],
        }

        # 初始化每个操作类型的历史数据
        for op in OperationType:
            op_value = op.value
            self.history["latency"][op_value] = []
            self.history["error_rate"][op_value] = []
            self.history["cache_hit_rate"][op_value] = []

        # 异常记录
        self.anomalies: List[Anomaly] = []
        self.max_anomalies = 1000  # 最多保存1000个异常记录

        # 监控线程
        self.monitor_thread = None
        self.stop_event = threading.Event()

        # 上次数据收集时间
        self.last_collection_time = time.time()

        # 启动监控线程
        if self.enable_anomaly_detection:
            self._start_monitoring()

        # 加载历史数据
        self._load_history()

    def _start_monitoring(self) -> None:
        """启动监控线程"""

        def monitor() -> None:
            while not self.stop_event.is_set():
                try:
                    # 收集数据
                    self._collect_data()

                    # 检测异常
                    if self.enable_anomaly_detection:
                        self._detect_anomalies()

                    # 保存历史数据
                    self._save_history()

                    # 清理过期数据
                    self._cleanup_history()

                except Exception as e:
                    logger.error(f"监控线程发生错误: {e}")

                # 等待检查间隔
                self.stop_event.wait(self.anomaly_check_interval)

        self.monitor_thread = threading.Thread(target=monitor, daemon=True)
        self.monitor_thread.start()

    def _collect_data(self) -> None:
        """收集数据"""
        # 每分钟收集一次数据
        now = time.time()
        if now - self.last_collection_time < 60:
            return

        try:
            # 获取当前概要
            summary = self.vector_monitor.metrics.get_summary()

            # 收集每秒操作数
            self.history["operations_per_second"].append((now, summary["operations_per_second"]))

            # 收集每个操作类型的数据
            for op in OperationType:
                op_value = op.value

                # 延迟
                avg_latency = summary["average_latency"].get(op_value, 0)
                self.history["latency"][op_value].append((now, avg_latency))

                # 错误率
                error_stats = self.vector_monitor.metrics.get_error_stats(op)
                error_rate = error_stats["rate"] if "rate" in error_stats else 0
                self.history["error_rate"][op_value].append((now, error_rate))

                # 缓存命中率
                cache_stats = self.vector_monitor.metrics.get_cache_stats(op)
                hit_rate = cache_stats["hit_rate"] if "hit_rate" in cache_stats else 0
                self.history["cache_hit_rate"][op_value].append((now, hit_rate))

            # 更新上次收集时间
            self.last_collection_time = now

        except Exception as e:
            logger.error(f"收集数据时发生错误: {e}")

    def _detect_anomalies(self) -> None:
        """检测异常"""
        try:
            # 对每个指标和操作类型检测异常
            for metric_type in ["latency", "error_rate", "cache_hit_rate"]:
                for op_value in self.history[metric_type]:
                    data = self.history[metric_type][op_value]

                    # 如果数据点不足，则跳过
                    if len(data) < self.anomaly_config.min_data_points:
                        continue

                    # 根据数据类型选择不同的异常检测方法
                    if metric_type == "latency":
                        self._detect_latency_anomalies(metric_type, op_value, data)
                    elif metric_type == "error_rate":
                        self._detect_error_rate_anomalies(metric_type, op_value, data)
                    elif metric_type == "cache_hit_rate":
                        self._detect_cache_hit_rate_anomalies(metric_type, op_value, data)

        except Exception as e:
            logger.error(f"检测异常时发生错误: {e}")

    def _detect_latency_anomalies(
        self, metric_type: str, operation: str, data: List[Tuple[float, float]]
    ) -> None:
        """
        检测延迟异常

        Args:
            metric_type: 指标类型
            operation: 操作类型
            data: 数据点列表 [(timestamp, value), ...]
        """
        # 获取最近的窗口数据
        window_data = data[-self.anomaly_config.window_size :]
        timestamps = [item[0] for item in window_data]
        values = [item[1] for item in window_data]

        # 检查是否有绝对阈值异常
        latest_timestamp, latest_value = window_data[-1]
        if latest_value > self.anomaly_config.latency_threshold:
            # 创建异常记录
            anomaly = Anomaly(
                metric_type=metric_type,
                operation=operation,
                timestamp=latest_timestamp,
                value=latest_value,
                anomaly_type=AnomalyType.SPIKE,
                severity=(
                    AnomalySeverity.HIGH
                    if latest_value > self.anomaly_config.latency_threshold * 2
                    else AnomalySeverity.MEDIUM
                ),
                expected_value=self.anomaly_config.latency_threshold,
                description=f"{operation}操作的延迟({latest_value:.3f}秒)超过阈值({self.anomaly_config.latency_threshold:.3f}秒)",
            )

            # 添加到异常记录列表
            self._add_anomaly(anomaly)
            return

        # 统计检测
        self._statistical_anomaly_detection(metric_type, operation, window_data)

    def _detect_error_rate_anomalies(
        self, metric_type: str, operation: str, data: List[Tuple[float, float]]
    ) -> None:
        """
        检测错误率异常

        Args:
            metric_type: 指标类型
            operation: 操作类型
            data: 数据点列表 [(timestamp, value), ...]
        """
        # 获取最近的窗口数据
        window_data = data[-self.anomaly_config.window_size :]
        timestamps = [item[0] for item in window_data]
        values = [item[1] for item in window_data]

        # 检查是否有绝对阈值异常
        latest_timestamp, latest_value = window_data[-1]
        if latest_value > self.anomaly_config.error_rate_threshold:
            # 创建异常记录
            anomaly = Anomaly(
                metric_type=metric_type,
                operation=operation,
                timestamp=latest_timestamp,
                value=latest_value,
                anomaly_type=AnomalyType.SPIKE,
                severity=(
                    AnomalySeverity.HIGH
                    if latest_value > self.anomaly_config.error_rate_threshold * 2
                    else AnomalySeverity.MEDIUM
                ),
                expected_value=self.anomaly_config.error_rate_threshold,
                description=f"{operation}操作的错误率({latest_value:.2%})超过阈值({self.anomaly_config.error_rate_threshold:.2%})",
            )

            # 添加到异常记录列表
            self._add_anomaly(anomaly)
            return

        # 统计检测
        self._statistical_anomaly_detection(metric_type, operation, window_data)

    def _detect_cache_hit_rate_anomalies(
        self, metric_type: str, operation: str, data: List[Tuple[float, float]]
    ) -> None:
        """
        检测缓存命中率异常

        Args:
            metric_type: 指标类型
            operation: 操作类型
            data: 数据点列表 [(timestamp, value), ...]
        """
        # 获取最近的窗口数据
        window_data = data[-self.anomaly_config.window_size :]
        timestamps = [item[0] for item in window_data]
        values = [item[1] for item in window_data]

        # 检查是否有绝对阈值异常
        latest_timestamp, latest_value = window_data[-1]
        if latest_value < self.anomaly_config.cache_hit_rate_threshold:
            # 创建异常记录
            anomaly = Anomaly(
                metric_type=metric_type,
                operation=operation,
                timestamp=latest_timestamp,
                value=latest_value,
                anomaly_type=AnomalyType.DROP,
                severity=(
                    AnomalySeverity.HIGH
                    if latest_value < self.anomaly_config.cache_hit_rate_threshold * 0.5
                    else AnomalySeverity.MEDIUM
                ),
                expected_value=self.anomaly_config.cache_hit_rate_threshold,
                description=f"{operation}操作的缓存命中率({latest_value:.2%})低于阈值({self.anomaly_config.cache_hit_rate_threshold:.2%})",
            )

            # 添加到异常记录列表
            self._add_anomaly(anomaly)
            return

        # 统计检测
        self._statistical_anomaly_detection(metric_type, operation, window_data)

    def _statistical_anomaly_detection(
        self, metric_type: str, operation: str, data: List[Tuple[float, float]]
    ) -> None:
        """
        统计异常检测

        Args:
            metric_type: 指标类型
            operation: 操作类型
            data: 数据点列表 [(timestamp, value), ...]
        """
        # 提取时间和值
        timestamps = np.array([item[0] for item in data])
        values = np.array([item[1] for item in data])

        # 计算均值和标准差
        mean = np.mean(values)
        std = np.std(values)

        # 如果标准差过小，则不进行检测
        if std < 1e-6:
            return

        # 计算Z分数
        z_scores = np.abs((values - mean) / std)

        # 检查是否有异常值
        latest_index = len(values) - 1
        latest_z_score = z_scores[latest_index]

        if latest_z_score > self.anomaly_config.z_score_threshold:
            latest_timestamp = timestamps[latest_index]
            latest_value = values[latest_index]

            # 判断异常类型
            anomaly_type = AnomalyType.SPIKE if latest_value > mean else AnomalyType.DROP

            # 判断严重程度
            if latest_z_score > self.anomaly_config.z_score_threshold * 2:
                severity = AnomalySeverity.HIGH
            elif latest_z_score > self.anomaly_config.z_score_threshold * 1.5:
                severity = AnomalySeverity.MEDIUM
            else:
                severity = AnomalySeverity.LOW

            # 创建异常记录
            anomaly = Anomaly(
                metric_type=metric_type,
                operation=operation,
                timestamp=latest_timestamp,
                value=latest_value,
                anomaly_type=anomaly_type,
                severity=severity,
                expected_value=mean,
                description=f"{operation}操作的{self._get_metric_name(metric_type)}出现统计异常，Z分数为{latest_z_score:.2f}",
            )

            # 添加到异常记录列表
            self._add_anomaly(anomaly)

    def _get_metric_name(self, metric_type: str) -> str:
        """获取指标名称"""
        metric_name = {
            "latency": "延迟",
            "error_rate": "错误率",
            "cache_hit_rate": "缓存命中率",
        }.get(metric_type, metric_type)
        return metric_name

    def _add_anomaly(self, anomaly: Anomaly) -> None:
        """
        添加异常记录

        Args:
            anomaly: 异常记录
        """
        # 检查是否已存在类似的异常（防止重复告警）
        time_threshold = 60 * 10  # 10分钟内不重复告警
        for existing in self.anomalies:
            if (
                existing.metric_type == anomaly.metric_type
                and existing.operation == anomaly.operation
                and existing.anomaly_type == anomaly.anomaly_type
                and anomaly.timestamp - existing.timestamp < time_threshold
            ):
                return

        # 添加到异常记录列表
        self.anomalies.append(anomaly)

        # 限制异常记录数量
        if len(self.anomalies) > self.max_anomalies:
            self.anomalies = self.anomalies[-self.max_anomalies :]

        # 记录日志
        logger.warning(f"检测到异常: {anomaly.description}")

    def _save_history(self) -> None:
        """保存历史数据"""
        if not self.save_path:
            return

        try:
            # 确保保存目录存在
            os.makedirs(self.save_path, exist_ok=True)

            # 获取当前日期
            today = datetime.datetime.now().strftime("%Y%m%d")

            # 保存历史数据
            history_path = os.path.join(self.save_path, f"history_{today}.json")
            with open(history_path, "w", encoding="utf-8") as f:
                # 转换为可序列化的格式
                serializable_history = {}
                for metric_type, operations in self.history.items():
                    if metric_type == "operations_per_second":
                        serializable_history[metric_type] = self.history[metric_type]
                    else:
                        serializable_history[metric_type] = {}
                        for op, data in operations.items():
                            serializable_history[metric_type][op] = data

                json.dump(serializable_history, f, indent=2)

            # 保存异常记录
            anomalies_path = os.path.join(self.save_path, f"anomalies_{today}.json")
            with open(anomalies_path, "w", encoding="utf-8") as f:
                json.dump([anomaly.to_dict() for anomaly in self.anomalies], f, indent=2)

            logger.info(f"保存历史数据到 {self.save_path}")

        except Exception as e:
            logger.error(f"保存历史数据时发生错误: {e}")

    def _load_history(self) -> None:
        """加载历史数据"""
        if not self.save_path:
            return

        try:
            # 获取最近的历史数据文件
            history_files = []
            if os.path.exists(self.save_path):
                for filename in os.listdir(self.save_path):
                    if filename.startswith("history_") and filename.endswith(".json"):
                        history_files.append(os.path.join(self.save_path, filename))

            if not history_files:
                return

            # 按日期排序，找出最新的文件
            history_files.sort(reverse=True)
            latest_file = history_files[0]

            # 加载历史数据
            with open(latest_file, encoding="utf-8") as f:
                loaded_history = json.load(f)

                # 转换为内部格式
                for metric_type, operations in loaded_history.items():
                    if metric_type == "operations_per_second":
                        self.history[metric_type] = operations
                    else:
                        for op, data in operations.items():
                            if op in self.history[metric_type]:
                                self.history[metric_type][op] = data

            # 加载异常记录
            anomalies_file = latest_file.replace("history_", "anomalies_")
            if os.path.exists(anomalies_file):
                with open(anomalies_file, encoding="utf-8") as f:
                    anomaly_dicts = json.load(f)
                    for anomaly_dict in anomaly_dicts:
                        # 创建Anomaly对象
                        anomaly = Anomaly(
                            metric_type=anomaly_dict["metric_type"],
                            operation=anomaly_dict["operation"],
                            timestamp=anomaly_dict["timestamp"],
                            value=anomaly_dict["value"],
                            anomaly_type=AnomalyType(anomaly_dict["anomaly_type"]),
                            severity=AnomalySeverity(anomaly_dict["severity"]),
                            expected_value=anomaly_dict.get("expected_value"),
                            description=anomaly_dict.get("description"),
                        )
                        if anomaly_dict.get("acknowledged"):
                            anomaly.acknowledged = True
                            anomaly.acknowledge_time = anomaly_dict.get("acknowledge_time")
                            anomaly.acknowledge_user = anomaly_dict.get("acknowledge_user")
                        self.anomalies.append(anomaly)

            logger.info(f"加载历史数据: {len(self.history['operations_per_second'])} 个数据点")

        except Exception as e:
            logger.error(f"加载历史数据时发生错误: {e}")

    def _cleanup_history(self) -> None:
        """清理过期历史数据"""
        now = time.time()
        max_age = self.max_history_hours * 3600

        # 清理全局数据
        self.history["operations_per_second"] = [
            (ts, val) for ts, val in self.history["operations_per_second"] if now - ts <= max_age
        ]

        # 清理每个指标和操作类型的数据
        for metric_type in ["latency", "error_rate", "cache_hit_rate"]:
            for op_value in self.history[metric_type]:
                self.history[metric_type][op_value] = [
                    (ts, val)
                    for ts, val in self.history[metric_type][op_value]
                    if now - ts <= max_age
                ]

        # 清理过期的异常记录（保留90天）
        max_anomaly_age = 90 * 24 * 3600  # 90天
        self.anomalies = [
            anomaly for anomaly in self.anomalies if now - anomaly.timestamp <= max_anomaly_age
        ]

    def analyze_trend(self, metric_type: str, operation: str, hours: int = 24) -> TrendAnalysis:
        """
        分析趋势

        Args:
            metric_type: 指标类型
            operation: 操作类型
            hours: 分析时间窗口（小时）

        Returns:
            趋势分析结果
        """
        # 验证指标类型
        if metric_type not in self.history:
            raise ValueError(f"无效的指标类型: {metric_type}")

        # 验证操作类型
        if metric_type != "operations_per_second" and operation not in self.history[metric_type]:
            raise ValueError(f"无效的操作类型: {operation}")

        # 获取数据
        if metric_type == "operations_per_second":
            data = self.history[metric_type]
        else:
            data = self.history[metric_type][operation]

        # 计算时间窗口
        now = time.time()
        window_start = now - hours * 3600

        # 过滤数据
        window_data = [(ts, val) for ts, val in data if ts >= window_start]

        # 创建趋势分析
        analysis = TrendAnalysis(
            metric_type=metric_type, operation=operation, data=window_data, config=self.trend_config
        )

        return analysis

    def generate_trend_chart(self, metric_type: str, operation: str, hours: int = 24) -> bytes:
        """
        生成趋势图表

        Args:
            metric_type: 指标类型
            operation: 操作类型
            hours: 分析时间窗口（小时）

        Returns:
            图表图像字节数据
        """
        # 分析趋势
        analysis = self.analyze_trend(metric_type, operation, hours)

        # 生成图表
        return analysis.generate_trend_chart()

    def get_anomalies(
        self,
        metric_type: Optional[str] = None,
        operation: Optional[str] = None,
        severity: Optional[AnomalySeverity] = None,
        acknowledged: Optional[bool] = None,
        hours: Optional[int] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """
        获取异常记录

        Args:
            metric_type: 指标类型
            operation: 操作类型
            severity: 严重程度
            acknowledged: 是否已确认
            hours: 时间窗口（小时）
            limit: 返回数量限制

        Returns:
            异常记录列表
        """
        # 计算时间窗口
        now = time.time()
        window_start = now - (hours * 3600 if hours else float("inf"))

        # 过滤异常记录
        filtered_anomalies = []
        for anomaly in self.anomalies:
            # 检查时间
            if anomaly.timestamp < window_start:
                continue

            # 检查指标类型
            if metric_type and anomaly.metric_type != metric_type:
                continue

            # 检查操作类型
            if operation and anomaly.operation != operation:
                continue

            # 检查严重程度
            if severity and anomaly.severity != severity:
                continue

            # 检查确认状态
            if acknowledged is not None and anomaly.acknowledged != acknowledged:
                continue

            # 添加到结果列表
            filtered_anomalies.append(anomaly.to_dict())

        # 按时间戳倒序排序
        filtered_anomalies.sort(key=lambda x: x["timestamp"], reverse=True)

        # 限制返回数量
        return filtered_anomalies[:limit]

    def get_historical_data(
        self,
        metric_type: str,
        operation: Optional[str] = None,
        hours: int = 24,
        resample: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        获取历史数据

        Args:
            metric_type: 指标类型
            operation: 操作类型
            hours: 时间窗口（小时）
            resample: 重采样间隔（1m, 5m, 15m, 1h, 6h, 1d）

        Returns:
            历史数据列表
        """
        # 验证指标类型
        if metric_type not in self.history:
            raise ValueError(f"无效的指标类型: {metric_type}")

        # 获取数据
        if metric_type == "operations_per_second":
            if operation:
                raise ValueError("operations_per_second不需要指定操作类型")
            data = self.history[metric_type]
        else:
            if not operation:
                raise ValueError(f"{metric_type}需要指定操作类型")
            if operation not in self.history[metric_type]:
                raise ValueError(f"无效的操作类型: {operation}")
            data = self.history[metric_type][operation]

        # 计算时间窗口
        now = time.time()
        window_start = now - hours * 3600

        # 过滤数据
        window_data = [(ts, val) for ts, val in data if ts >= window_start]

        # 如果需要重采样
        if resample:
            window_data = self._resample_data(window_data, resample)

        # 转换为字典列表
        return [{"timestamp": ts, "value": val} for ts, val in window_data]

    def _resample_data(
        self, data: List[Tuple[float, float]], interval: str
    ) -> List[Tuple[float, float]]:
        """
        重采样数据

        Args:
            data: 数据点列表 [(timestamp, value), ...]
            interval: 重采样间隔（1m, 5m, 15m, 1h, 6h, 1d）

        Returns:
            重采样后的数据
        """
        if not data:
            return []

        # 解析间隔
        seconds = 0
        if interval == "1m":
            seconds = 60
        elif interval == "5m":
            seconds = 300
        elif interval == "15m":
            seconds = 900
        elif interval == "1h":
            seconds = 3600
        elif interval == "6h":
            seconds = 21600
        elif interval == "1d":
            seconds = 86400
        else:
            raise ValueError(f"无效的重采样间隔: {interval}")

        # 提取时间和值
        timestamps = np.array([item[0] for item in data])
        values = np.array([item[1] for item in data])

        # 计算时间范围
        min_time = np.min(timestamps)
        max_time = np.max(timestamps)

        # 创建时间桶
        bins = np.arange(min_time, max_time + seconds, seconds)

        # 初始化结果
        resampled_data = []

        # 重采样
        for start in bins[:-1]:
            end = start + seconds
            mask = (timestamps >= start) & (timestamps < end)
            if np.any(mask):
                bucket_values = values[mask]
                resampled_data.append((start, np.mean(bucket_values)))

        return resampled_data

    def acknowledge_anomaly(self, anomaly_id: int, user: str) -> bool:
        """
        确认异常

        Args:
            anomaly_id: 异常ID
            user: 用户名

        Returns:
            是否成功确认
        """
        if anomaly_id < 0 or anomaly_id >= len(self.anomalies):
            return False

        # 确认异常
        self.anomalies[anomaly_id].acknowledge(user)

        # 保存历史数据
        self._save_history()

        return True

    def stop(self) -> None:
        """停止趋势分析器"""
        # 停止监控线程
        if self.monitor_thread and self.monitor_thread.is_alive():
            self.stop_event.set()
            self.monitor_thread.join(timeout=5)

        # 保存历史数据
        self._save_history()

        logger.info("趋势分析器已停止")


# 单元测试
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建趋势分析配置
    trend_config = TrendConfig()

    # 创建异常检测配置
    anomaly_config = AnomalyConfig()

    # 创建向量存储趋势分析器
    analyzer = VectorStorageTrendAnalyzer(
        vector_monitor=None,  # 这里需要提供实际的监控器
        trend_config=trend_config,
        anomaly_config=anomaly_config,
        enable_anomaly_detection=True,
        save_path="./trend_analysis",
    )

    # 打印异常记录
    anomalies = analyzer.get_anomalies()
    print(f"异常记录数量: {len(anomalies)}")

    # 停止趋势分析器
    analyzer.stop()
