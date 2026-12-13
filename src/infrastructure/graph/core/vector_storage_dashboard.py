"""
向量存储监控仪表盘生成器模块

提供可配置的高级仪表盘生成功能，整合监控指标、
趋势分析、异常检测和性能预测于一体。
"""

import datetime
import json
import logging
import os
import time

import matplotlib
import numpy as np


matplotlib.use("Agg")  # 使用非交互式后端
import base64
import io
from dataclasses import dataclass, field
from typing import Any, Dict, Generic, List, Optional, Set, Tuple, TypeVar, Union, cast

import matplotlib.pyplot as plt

from .vector_storage_alerting import VectorStorageAlertManager

# 导入向量存储组件
from .vector_storage_monitor import MetricType, OperationType, VectorStorageMonitor
from .vector_storage_scaler import VectorStorageScaler
from .vector_storage_trend_analyzer import AnomalySeverity, AnomalyType, VectorStorageTrendAnalyzer


# 设置日志
logger = logging.getLogger(__name__)


@dataclass
class DashboardConfig:
    """仪表盘配置"""

    title: str = "向量存储性能监控仪表盘"  # 仪表盘标题
    refresh_interval: int = 60  # 自动刷新间隔（秒）
    max_metrics_points: int = 100  # 最大指标点数量
    default_time_range: str = "24h"  # 默认时间范围
    show_anomalies: bool = True  # 是否显示异常
    show_predictions: bool = True  # 是否显示预测
    show_alerts: bool = True  # 是否显示告警
    custom_css: Optional[str] = None  # 自定义CSS
    custom_js: Optional[str] = None  # 自定义JavaScript
    theme: str = "light"  # 主题（light, dark）
    layout_columns: int = 2  # 布局列数


class VectorStorageDashboardGenerator:
    """
    向量存储仪表盘生成器

    生成综合性能监控仪表盘，整合监控指标、趋势分析和异常检测。
    """

    def __init__(
        self,
        vector_monitor: VectorStorageMonitor,
        trend_analyzer: Optional[VectorStorageTrendAnalyzer] = None,
        alert_manager: Optional[VectorStorageAlertManager] = None,
        scaler: Optional[VectorStorageScaler] = None,
        config: Optional[DashboardConfig] = None,
        output_dir: Optional[str] = "./dashboard",
    ):
        """
        初始化向量存储仪表盘生成器

        Args:
            vector_monitor: 向量存储监控器
            trend_analyzer: 向量存储趋势分析器
            alert_manager: 向量存储告警管理器
            scaler: 向量存储扩展器
            config: 仪表盘配置
            output_dir: 输出目录
        """
        self.vector_monitor = vector_monitor
        self.trend_analyzer = trend_analyzer
        self.alert_manager = alert_manager
        self.scaler = scaler
        self.config = config or DashboardConfig()
        self.output_dir = output_dir

        # 确保输出目录存在
        if self.output_dir:
            os.makedirs(self.output_dir, exist_ok=True)

    def generate_dashboard(self, output_path: Optional[str] = None) -> str:
        """
        生成仪表盘

        Args:
            output_path: 输出文件路径

        Returns:
            HTML文本
        """
        try:
            # 收集数据
            dashboard_data = self._collect_dashboard_data()

            # 生成HTML
            html = self._generate_html(dashboard_data)

            # 如果指定了输出路径，保存HTML
            if output_path:
                with open(output_path, "w", encoding="utf-8") as f:
                    f.write(html)
                logger.info(f"仪表盘已保存到 {output_path}")

            # 返回HTML
            return html

        except Exception as e:
            logger.error(f"生成仪表盘时发生错误: {e}")
            raise

    def generate_interactive_dashboard(self, port: int = 8000) -> None:
        """
        生成交互式仪表盘（启动一个简单的Web服务器）

        Args:
            port: 端口号
        """
        try:
            # 生成仪表盘HTML
            dashboard_file = os.path.join(self.output_dir, "index.html")
            self.generate_dashboard(dashboard_file)

            # 生成自动刷新脚本
            refresh_script = f"""
#!/usr/bin/env python3
import os
import time
import threading
import webbrowser
import http.server
import socketserver

# 仪表盘目录
dashboard_dir = {self.output_dir!r}

# 启动HTTP服务器
class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=dashboard_dir, **kwargs)

httpd = socketserver.TCPServer(("", {port}), Handler)
print(f"服务已启动: http://localhost:{port}")

# 打开浏览器
webbrowser.open(f"http://localhost:{port}")

# 启动服务器
httpd.serve_forever()
            """

            # 保存脚本
            script_file = os.path.join(self.output_dir, "run_dashboard.py")
            with open(script_file, "w", encoding="utf-8") as f:
                f.write(refresh_script)

            # 使脚本可执行
            os.chmod(script_file, 0o755)

            logger.info(f"交互式仪表盘已准备就绪，运行 {script_file} 启动服务器")

        except Exception as e:
            logger.error(f"生成交互式仪表盘时发生错误: {e}")
            raise

    def _collect_dashboard_data(self) -> Dict[str, Any]:
        """
        收集仪表盘数据

        Returns:
            仪表盘数据
        """
        data = {
            "timestamp": time.time(),
            "datetime": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "config": {
                "title": self.config.title,
                "refresh_interval": self.config.refresh_interval,
                "theme": self.config.theme,
                "layout_columns": self.config.layout_columns,
            },
            "monitoring": {},
            "trend_analysis": {},
            "anomalies": {},
            "alerts": {},
            "scaling": {},
        }

        # 收集监控数据
        data["monitoring"] = self._collect_monitoring_data()

        # 收集趋势分析数据
        if self.trend_analyzer:
            data["trend_analysis"] = self._collect_trend_analysis_data()

        # 收集异常数据
        if self.trend_analyzer:
            data["anomalies"] = self._collect_anomaly_data()

        # 收集告警数据
        if self.alert_manager:
            data["alerts"] = self._collect_alert_data()

        # 收集扩展数据
        if self.scaler:
            data["scaling"] = self._collect_scaling_data()

        return data

    def _collect_monitoring_data(self) -> Dict[str, Any]:
        """
        收集监控数据

        Returns:
            监控数据
        """
        # 获取仪表盘数据
        return self.vector_monitor.get_dashboard_data()

    def _collect_trend_analysis_data(self) -> Dict[str, Any]:
        """
        收集趋势分析数据

        Returns:
            趋势分析数据
        """
        trend_data = {}

        # 获取支持的指标类型
        metric_types = ["latency", "error_rate", "cache_hit_rate"]

        # 为每个指标类型和操作类型收集趋势数据
        for metric_type in metric_types:
            trend_data[metric_type] = {}

            for op in OperationType:
                op_value = op.value

                try:
                    # 分析趋势
                    analysis = self.trend_analyzer.analyze_trend(
                        metric_type=metric_type,
                        operation=op_value,
                        hours=int(self.config.default_time_range.replace("h", "")),
                    )

                    # 添加趋势数据
                    trend_data[metric_type][op_value] = analysis.to_dict()

                except Exception as e:
                    logger.error(f"分析 {metric_type}/{op_value} 趋势时发生错误: {e}")
                    trend_data[metric_type][op_value] = {"error": str(e), "status": "error"}

        # 添加每秒操作数趋势
        try:
            # 获取历史数据
            ops_data = self.trend_analyzer.get_historical_data(
                metric_type="operations_per_second",
                hours=int(self.config.default_time_range.replace("h", "")),
            )

            # 提取值
            values = [item["value"] for item in ops_data]

            # 计算基本统计信息
            if values:
                mean_value = np.mean(values)
                median_value = np.median(values)
                min_value = np.min(values)
                max_value = np.max(values)
                std_value = np.std(values)

                # 计算变化趋势
                if len(values) > 1:
                    first_value = values[0]
                    last_value = values[-1]

                    if abs(first_value) > 0:
                        change_rate = (last_value - first_value) / abs(first_value)
                    else:
                        change_rate = 0

                    if abs(change_rate) < 0.05:
                        trend = "stable"
                    elif change_rate > 0:
                        trend = "increasing"
                    else:
                        trend = "decreasing"
                else:
                    change_rate = 0
                    trend = "unknown"

                # 添加统计信息
                trend_data["operations_per_second"] = {
                    "data_points": len(values),
                    "statistics": {
                        "mean": float(mean_value),
                        "median": float(median_value),
                        "min": float(min_value),
                        "max": float(max_value),
                        "std": float(std_value),
                    },
                    "trend": {"direction": trend, "change_rate": float(change_rate)},
                    "historical_data": ops_data,
                }
            else:
                trend_data["operations_per_second"] = {"data_points": 0, "status": "no_data"}

        except Exception as e:
            logger.error(f"分析每秒操作数趋势时发生错误: {e}")
            trend_data["operations_per_second"] = {"error": str(e), "status": "error"}

        return trend_data

    def _collect_anomaly_data(self) -> Dict[str, Any]:
        """
        收集异常数据

        Returns:
            异常数据
        """
        try:
            # 获取未确认的异常
            unacked_anomalies = self.trend_analyzer.get_anomalies(acknowledged=False)

            # 获取所有异常
            all_anomalies = self.trend_analyzer.get_anomalies(
                hours=int(self.config.default_time_range.replace("h", ""))
            )

            # 按指标类型和操作类型分组
            grouped_anomalies = {}
            for anomaly in all_anomalies:
                metric_type = anomaly["metric_type"]
                operation = anomaly["operation"]

                if metric_type not in grouped_anomalies:
                    grouped_anomalies[metric_type] = {}

                if operation not in grouped_anomalies[metric_type]:
                    grouped_anomalies[metric_type][operation] = []

                grouped_anomalies[metric_type][operation].append(anomaly)

            # 统计异常数量
            anomaly_counts = {
                "total": len(all_anomalies),
                "unacknowledged": len(unacked_anomalies),
                "by_severity": {
                    "critical": len([a for a in all_anomalies if a["severity"] == "critical"]),
                    "high": len([a for a in all_anomalies if a["severity"] == "high"]),
                    "medium": len([a for a in all_anomalies if a["severity"] == "medium"]),
                    "low": len([a for a in all_anomalies if a["severity"] == "low"]),
                },
                "by_type": {
                    "spike": len([a for a in all_anomalies if a["anomaly_type"] == "spike"]),
                    "drop": len([a for a in all_anomalies if a["anomaly_type"] == "drop"]),
                    "level_shift": len(
                        [a for a in all_anomalies if a["anomaly_type"] == "level_shift"]
                    ),
                    "trend_change": len(
                        [a for a in all_anomalies if a["anomaly_type"] == "trend_change"]
                    ),
                    "variance_change": len(
                        [a for a in all_anomalies if a["anomaly_type"] == "variance_change"]
                    ),
                },
            }

            return {
                "recent": all_anomalies[:10],  # 最近10个异常
                "unacknowledged": unacked_anomalies,
                "grouped": grouped_anomalies,
                "counts": anomaly_counts,
            }

        except Exception as e:
            logger.error(f"收集异常数据时发生错误: {e}")
            return {"error": str(e), "status": "error"}

    def _collect_alert_data(self) -> Dict[str, Any]:
        """
        收集告警数据

        Returns:
            告警数据
        """
        try:
            # 获取最近的告警
            recent_alerts = self.alert_manager.get_alerts(
                hours=int(self.config.default_time_range.replace("h", ""))
            )

            # 统计告警数量
            alert_counts = {
                "total": len(recent_alerts),
                "by_severity": {
                    "critical": len(
                        [a for a in recent_alerts if a["anomaly"]["severity"] == "critical"]
                    ),
                    "high": len([a for a in recent_alerts if a["anomaly"]["severity"] == "high"]),
                    "medium": len(
                        [a for a in recent_alerts if a["anomaly"]["severity"] == "medium"]
                    ),
                    "low": len([a for a in recent_alerts if a["anomaly"]["severity"] == "low"]),
                },
            }

            return {
                "recent": recent_alerts[:10],  # 最近10个告警
                "counts": alert_counts,
                "config": {
                    "enabled": self.alert_manager.config.enabled,
                    "min_interval": self.alert_manager.config.min_interval,
                    "max_daily": self.alert_manager.config.max_daily,
                    "daily_count": self.alert_manager.daily_alert_count,
                },
            }

        except Exception as e:
            logger.error(f"收集告警数据时发生错误: {e}")
            return {"error": str(e), "status": "error"}

    def _collect_scaling_data(self) -> Dict[str, Any]:
        """
        收集扩展数据

        Returns:
            扩展数据
        """
        try:
            # 获取扩展状态
            scaling_status = self.scaler.get_scaling_status()

            # 获取资源使用历史
            cpu_history = self.scaler.get_resource_usage_history("cpu", 100)
            memory_history = self.scaler.get_resource_usage_history("memory", 100)
            replicas_history = self.scaler.get_resource_usage_history("replicas", 100)

            # 获取扩展事件
            scaling_events = self.scaler.get_scaling_events(10)

            return {
                "status": scaling_status,
                "cpu_history": cpu_history,
                "memory_history": memory_history,
                "replicas_history": replicas_history,
                "events": scaling_events,
            }

        except Exception as e:
            logger.error(f"收集扩展数据时发生错误: {e}")
            return {"error": str(e), "status": "error"}

    def _generate_html(self, data: Dict[str, Any]) -> str:
        """
        生成HTML

        Args:
            data: 仪表盘数据

        Returns:
            HTML文本
        """
        # 根据主题选择样式
        if self.config.theme == "dark":
            background_color = "#1e1e1e"
            text_color = "#ffffff"
            card_bg = "#2d2d2d"
            border_color = "#444444"
            highlight_color = "#4caf50"
            chart_grid_color = "rgba(255, 255, 255, 0.1)"
        else:
            background_color = "#f5f5f5"
            text_color = "#333333"
            card_bg = "#ffffff"
            border_color = "#dddddd"
            highlight_color = "#4caf50"
            chart_grid_color = "rgba(0, 0, 0, 0.1)"

        # 生成图表
        latency_chart = self._generate_chart_js("latency", data)
        error_rate_chart = self._generate_chart_js("error_rate", data)
        cache_hit_rate_chart = self._generate_chart_js("cache_hit_rate", data)
        ops_chart = self._generate_ops_chart_js(data)

        # 生成异常表格
        anomalies_table = self._generate_anomalies_table(data)

        # 生成告警表格
        alerts_table = self._generate_alerts_table(data)

        # 生成扩展状态
        scaling_status = self._generate_scaling_status(data)

        # 基本页面布局
        html = f"""
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{data["config"]["title"]}</title>
    <!-- 引入Chart.js库 -->
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/chartjs-adapter-date-fns"></script>
    <!-- 引入Moment.js库 -->
    <script src="https://cdn.jsdelivr.net/npm/moment/min/moment.min.js"></script>
    <!-- 自动刷新 -->
    <meta http-equiv="refresh" content="{data["config"]["refresh_interval"]}">
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 0;
            padding: 20px;
            background-color: {background_color};
            color: {text_color};
        }}
        .dashboard {{
            max-width: 1800px;
            margin: 0 auto;
        }}
        .header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 20px;
            padding-bottom: 10px;
            border-bottom: 1px solid {border_color};
        }}
        .title {{
            font-size: 24px;
            font-weight: bold;
        }}
        .timestamp {{
            font-size: 14px;
            color: {text_color}99;
        }}
        .grid {{
            display: grid;
            grid-template-columns: repeat({data["config"]["layout_columns"]}, 1fr);
            gap: 20px;
        }}
        .card {{
            background-color: {card_bg};
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            padding: 20px;
            margin-bottom: 20px;
        }}
        .card-title {{
            font-size: 18px;
            font-weight: bold;
            margin-bottom: 15px;
            color: {text_color};
        }}
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
            gap: 15px;
        }}
        .stat-card {{
            background-color: {card_bg}cc;
            border-radius: 6px;
            border: 1px solid {border_color};
            padding: 15px;
        }}
        .stat-title {{
            font-size: 14px;
            color: {text_color}99;
            margin-bottom: 5px;
        }}
        .stat-value {{
            font-size: 20px;
            font-weight: bold;
            color: {text_color};
        }}
        .chart-container {{
            position: relative;
            height: 300px;
            margin-bottom: 20px;
        }}
        .small-chart-container {{
            position: relative;
            height: 150px;
            margin-bottom: 10px;
        }}
        .table {{
            width: 100%;
            border-collapse: collapse;
        }}
        .table th, .table td {{
            padding: 10px;
            text-align: left;
            border-bottom: 1px solid {border_color};
        }}
        .table th {{
            background-color: {card_bg}ee;
        }}
        .table tr:hover {{
            background-color: {card_bg}88;
        }}
        .badge {{
            display: inline-block;
            padding: 3px 8px;
            border-radius: 4px;
            font-size: 12px;
            font-weight: bold;
        }}
        .badge-success {{
            background-color: #4caf50;
            color: white;
        }}
        .badge-warning {{
            background-color: #ff9800;
            color: white;
        }}
        .badge-danger {{
            background-color: #f44336;
            color: white;
        }}
        .badge-info {{
            background-color: #2196f3;
            color: white;
        }}
        .badge-low {{
            background-color: #9e9e9e;
            color: white;
        }}
        .badge-medium {{
            background-color: #ff9800;
            color: white;
        }}
        .badge-high {{
            background-color: #f44336;
            color: white;
        }}
        .badge-critical {{
            background-color: #9c27b0;
            color: white;
        }}
        .grid-full {{
            grid-column: 1 / -1;
        }}
        .trend-info {{
            display: flex;
            align-items: center;
            margin-bottom: 10px;
        }}
        .trend-arrow {{
            font-size: 20px;
            margin-right: 10px;
        }}
        .trend-increasing {{
            color: #f44336;
        }}
        .trend-decreasing {{
            color: #4caf50;
        }}
        .trend-stable {{
            color: #2196f3;
        }}
        .trend-text {{
            font-size: 14px;
        }}
        /* 自定义CSS */
        {self.config.custom_css or ""}
    </style>
</head>
<body>
    <div class="dashboard">
        <div class="header">
            <div class="title">{data["config"]["title"]}</div>
            <div class="timestamp">最后更新: {data["datetime"]} (每 {data["config"]["refresh_interval"]} 秒自动刷新)</div>
        </div>

        <!-- 系统概览 -->
        <div class="card grid-full">
            <div class="card-title">系统概览</div>
            <div class="stats-grid">
                <div class="stat-card">
                    <div class="stat-title">运行时间</div>
                    <div class="stat-value">{self._format_uptime(data["monitoring"]["summary"]["uptime"])}</div>
                </div>
                <div class="stat-card">
                    <div class="stat-title">总操作数</div>
                    <div class="stat-value">{data["monitoring"]["summary"]["total_operations"]}</div>
                </div>
                <div class="stat-card">
                    <div class="stat-title">每秒操作数</div>
                    <div class="stat-value">{data["monitoring"]["summary"]["operations_per_second"]:.2f}</div>
                </div>
                <div class="stat-card">
                    <div class="stat-title">错误率</div>
                    <div class="stat-value">{data["monitoring"]["summary"]["error_rate"] * 100:.2f}%</div>
                </div>
                <div class="stat-card">
                    <div class="stat-title">缓存命中率</div>
                    <div class="stat-value">{data["monitoring"]["summary"]["cache_hit_rate"] * 100:.2f}%</div>
                </div>
                <div class="stat-card">
                    <div class="stat-title">向量存储条目数</div>
                    <div class="stat-value">{data["monitoring"]["vector_stats"].get("count", 0)}</div>
                </div>
                <div class="stat-card">
                    <div class="stat-title">当前副本数</div>
                    <div class="stat-value">{data["scaling"].get("status", {}).get("current_replicas", 1)}</div>
                </div>
                <div class="stat-card">
                    <div class="stat-title">未确认异常</div>
                    <div class="stat-value">{data["anomalies"].get("counts", {}).get("unacknowledged", 0)}</div>
                </div>
            </div>
        </div>

        <div class="grid">
            <!-- 每秒操作数趋势 -->
            <div class="card">
                <div class="card-title">每秒操作数</div>
                {self._generate_trend_info("operations_per_second", data)}
                <div class="chart-container">
                    <canvas id="opsChart"></canvas>
                </div>
            </div>

            <!-- 延迟趋势 -->
            <div class="card">
                <div class="card-title">操作延迟 (秒)</div>
                <div class="chart-container">
                    <canvas id="latencyChart"></canvas>
                </div>
            </div>

            <!-- 错误率趋势 -->
            <div class="card">
                <div class="card-title">错误率</div>
                <div class="chart-container">
                    <canvas id="errorRateChart"></canvas>
                </div>
            </div>

            <!-- 缓存命中率趋势 -->
            <div class="card">
                <div class="card-title">缓存命中率</div>
                <div class="chart-container">
                    <canvas id="cacheHitRateChart"></canvas>
                </div>
            </div>

            <!-- 异常检测 -->
            <div class="card">
                <div class="card-title">
                    异常检测
                    <span class="badge {self._get_anomaly_badge_class(data)}">{data["anomalies"].get("counts", {}).get("total", 0)} 个异常</span>
                </div>
                {anomalies_table}
            </div>

            <!-- 告警状态 -->
            <div class="card">
                <div class="card-title">
                    告警状态
                    <span class="badge {self._get_alert_badge_class(data)}">{data["alerts"].get("counts", {}).get("total", 0)} 个告警</span>
                </div>
                {alerts_table}
            </div>

            <!-- 扩展状态 -->
            <div class="card grid-full">
                <div class="card-title">资源与扩展状态</div>
                {scaling_status}
            </div>

            <!-- 操作延迟统计 -->
            <div class="card grid-full">
                <div class="card-title">操作延迟统计</div>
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
                        {self._generate_latency_table_rows(data)}
                    </tbody>
                </table>
            </div>

            <!-- 错误统计 -->
            <div class="card">
                <div class="card-title">错误统计</div>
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
                        {self._generate_error_table_rows(data)}
                    </tbody>
                </table>
            </div>

            <!-- 缓存统计 -->
            <div class="card">
                <div class="card-title">缓存统计</div>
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
                        {self._generate_cache_table_rows(data)}
                    </tbody>
                </table>
            </div>
        </div>

    </div>

    <script>
        // 图表配置
        const chartOptions = {{
            responsive: true,
            maintainAspectRatio: false,
            interaction: {{
                mode: 'index',
                intersect: false,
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
                    }},
                    grid: {{
                        color: '{chart_grid_color}'
                    }}
                }},
                y: {{
                    beginAtZero: true,
                    grid: {{
                        color: '{chart_grid_color}'
                    }}
                }}
            }},
            plugins: {{
                tooltip: {{
                    callbacks: {{
                        title: function(tooltipItems) {{
                            return new Date(tooltipItems[0].parsed.x).toLocaleString();
                        }}
                    }}
                }}
            }}
        }};

        {latency_chart}

        {error_rate_chart}

        {cache_hit_rate_chart}

        {ops_chart}

        // 自定义JavaScript
        {self.config.custom_js or ""}
    </script>
</body>
</html>
        """

        return html

    def _format_uptime(self, seconds: float) -> str:
        """
        格式化运行时间

        Args:
            seconds: 秒数

        Returns:
            格式化后的运行时间
        """
        days = int(seconds // 86400)
        hours = int((seconds % 86400) // 3600)
        minutes = int((seconds % 3600) // 60)
        secs = int(seconds % 60)

        if days > 0:
            return f"{days}天 {hours}小时"
        if hours > 0:
            return f"{hours}小时 {minutes}分钟"
        return f"{minutes}分钟 {secs}秒"

    def _get_operation_name(self, op: str) -> str:
        """获取操作名称"""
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
        """获取操作对应的颜色"""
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

    def _generate_chart_js(self, metric_type: str, data: Dict[str, Any]) -> str:
        """
        生成图表JavaScript

        Args:
            metric_type: 指标类型
            data: 仪表盘数据

        Returns:
            JavaScript代码
        """
        # 图表ID
        chart_id = f"{metric_type}Chart"

        # 获取数据
        metric_data = data["monitoring"][f"{metric_type}_data"]

        # 准备数据集
        datasets = []
        for op, op_data in metric_data.items():
            # 跳过没有数据的操作
            if not op_data:
                continue

            # 获取颜色
            color = self._get_color_for_operation(op)

            # 转换数据格式
            chart_data = [
                {
                    "x": item["timestamp"] * 1000,
                    "y": item["value"] * (1 if metric_type == "latency" else 100),
                }
                for item in op_data
            ]

            # 添加数据集
            datasets.append(
                f"""
                {{
                    label: '{self._operation_name(op)}',
                    data: {json.dumps(chart_data)},
                    borderColor: '{color}',
                    backgroundColor: '{color}33',
                    borderWidth: 2,
                    tension: 0.4,
                    pointRadius: 0,
                    pointHoverRadius: 4
                }}
            """
            )

        # 设置Y轴标签
        y_label = metric_type
        if metric_type == "latency":
            y_label = "延迟 (秒)"
        elif metric_type == "error_rate":
            y_label = "错误率 (%)"
        elif metric_type == "cache_hit_rate":
            y_label = "命中率 (%)"

        # 生成JavaScript
        js = f"""
        // {metric_type}图表
        const {chart_id}Ctx = document.getElementById('{chart_id}').getContext('2d');
        const {chart_id} = new Chart({chart_id}Ctx, {{
            type: 'line',
            data: {{
                datasets: [{",".join(datasets)}]
            }},
            options: {{
                ...chartOptions,
                scales: {{
                    ...chartOptions.scales,
                    y: {{
                        ...chartOptions.scales.y,
                        title: {{
                            display: true,
                            text: '{y_label}'
                        }},
                        {"max: 100," if metric_type in ["error_rate", "cache_hit_rate"] else ""}
                        {"ticks: { callback: function(value) { return value + '%'; } }," if metric_type in ["error_rate", "cache_hit_rate"] else ""}
                    }}
                }}
            }}
        }});
        """

        return js

    def _generate_ops_chart_js(self, data: Dict[str, Any]) -> str:
        """
        生成每秒操作数图表JavaScript

        Args:
            data: 仪表盘数据

        Returns:
            JavaScript代码
        """
        # 获取历史数据
        ops_data = []
        if "trend_analysis" in data and "operations_per_second" in data["trend_analysis"]:
            ops_data = data["trend_analysis"]["operations_per_second"].get("historical_data", [])

        # 如果没有数据，使用空数组
        if not ops_data:
            return """
            // 每秒操作数图表（无数据）
            const opsChartCtx = document.getElementById('opsChart').getContext('2d');
            const opsChart = new Chart(opsChartCtx, {
                type: 'line',
                data: {
                    datasets: []
                },
                options: chartOptions
            });
            """

        # 转换数据格式
        chart_data = [{"x": item["timestamp"] * 1000, "y": item["value"]} for item in ops_data]

        # 生成JavaScript
        js = f"""
        // 每秒操作数图表
        const opsChartCtx = document.getElementById('opsChart').getContext('2d');
        const opsChart = new Chart(opsChartCtx, {{
            type: 'line',
            data: {{
                datasets: [{{
                    label: '每秒操作数',
                    data: {json.dumps(chart_data)},
                    borderColor: '#2196F3',
                    backgroundColor: '#2196F333',
                    borderWidth: 2,
                    tension: 0.4,
                    pointRadius: 0,
                    pointHoverRadius: 4
                }}]
            }},
            options: {{
                ...chartOptions,
                scales: {{
                    ...chartOptions.scales,
                    y: {{
                        ...chartOptions.scales.y,
                        title: {{
                            display: true,
                            text: '每秒操作数'
                        }}
                    }}
                }}
            }}
        }});
        """

        return js

    def _generate_latency_table_rows(self, data: Dict[str, Any]) -> str:
        """
        生成延迟表格行

        Args:
            data: 仪表盘数据

        Returns:
            HTML表格行
        """
        rows = []

        for op, stats in data["monitoring"]["latency_stats"].items():
            rows.append(
                f"""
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
            )

        return "".join(rows)

    def _generate_error_table_rows(self, data: Dict[str, Any]) -> str:
        """
        生成错误表格行

        Args:
            data: 仪表盘数据

        Returns:
            HTML表格行
        """
        rows = []

        for op, stats in data["monitoring"]["error_stats"].items():
            rows.append(
                f"""
                <tr>
                    <td>{self._operation_name(op)}</td>
                    <td>{stats["count"]}</td>
                    <td>{stats["total"]}</td>
                    <td>{stats["rate"] * 100:.2f}%</td>
                </tr>
            """
            )

        return "".join(rows)

    def _generate_cache_table_rows(self, data: Dict[str, Any]) -> str:
        """
        生成缓存表格行

        Args:
            data: 仪表盘数据

        Returns:
            HTML表格行
        """
        rows = []

        for op, stats in data["monitoring"]["cache_stats"].items():
            rows.append(
                f"""
                <tr>
                    <td>{self._operation_name(op)}</td>
                    <td>{stats["hits"]}</td>
                    <td>{stats["misses"]}</td>
                    <td>{stats["total"]}</td>
                    <td>{stats["hit_rate"] * 100:.2f}%</td>
                </tr>
            """
            )

        return "".join(rows)

    def _generate_anomalies_table(self, data: Dict[str, Any]) -> str:
        """
        生成异常表格

        Args:
            data: 仪表盘数据

        Returns:
            HTML表格
        """
        # 获取最近的未确认异常
        anomalies = data["anomalies"].get("unacknowledged", [])

        # 如果没有异常
        if not anomalies:
            return "<p>当前没有未确认的异常。</p>"

        # 限制显示数量
        anomalies = anomalies[:5]

        # 生成表格
        table = """
        <table class="table">
            <thead>
                <tr>
                    <th>时间</th>
                    <th>指标</th>
                    <th>操作</th>
                    <th>值</th>
                    <th>严重程度</th>
                    <th>异常类型</th>
                </tr>
            </thead>
            <tbody>
        """

        for anomaly in anomalies:
            # 格式化时间
            timestamp = datetime.datetime.fromtimestamp(anomaly["timestamp"]).strftime("%H:%M:%S")

            # 格式化值
            if anomaly["metric_type"] == "latency":
                value = f"{anomaly['value']:.3f} 秒"
            else:
                value = f"{anomaly['value'] * 100:.2f}%"

            # 获取指标名称
            metric_name = {
                "latency": "延迟",
                "error_rate": "错误率",
                "cache_hit_rate": "缓存命中率",
            }.get(anomaly["metric_type"], anomaly["metric_type"])

            # 获取操作名称
            operation_name = self._operation_name(anomaly["operation"])

            # 获取异常类型名称
            anomaly_type_name = {
                "spike": "突发峰值",
                "drop": "突然下降",
                "level_shift": "水平移动",
                "trend_change": "趋势变化",
                "variance_change": "方差变化",
            }.get(anomaly["anomaly_type"], anomaly["anomaly_type"])

            # 添加行
            table += f"""
            <tr>
                <td>{timestamp}</td>
                <td>{metric_name}</td>
                <td>{operation_name}</td>
                <td>{value}</td>
                <td><span class="badge badge-{anomaly["severity"]}">{anomaly["severity"].upper()}</span></td>
                <td>{anomaly_type_name}</td>
            </tr>
            """

        table += """
            </tbody>
        </table>
        """

        return table

    def _generate_alerts_table(self, data: Dict[str, Any]) -> str:
        """
        生成告警表格

        Args:
            data: 仪表盘数据

        Returns:
            HTML表格
        """
        # 获取最近的告警
        alerts = data["alerts"].get("recent", [])

        # 如果没有告警
        if not alerts:
            return "<p>当前没有告警。</p>"

        # 限制显示数量
        alerts = alerts[:5]

        # 生成表格
        table = """
        <table class="table">
            <thead>
                <tr>
                    <th>时间</th>
                    <th>指标</th>
                    <th>操作</th>
                    <th>描述</th>
                    <th>严重程度</th>
                </tr>
            </thead>
            <tbody>
        """

        for alert in alerts:
            # 格式化时间
            timestamp = datetime.datetime.fromtimestamp(alert["timestamp"]).strftime("%H:%M:%S")

            # 获取指标名称
            metric_name = {
                "latency": "延迟",
                "error_rate": "错误率",
                "cache_hit_rate": "缓存命中率",
            }.get(alert["anomaly"]["metric_type"], alert["anomaly"]["metric_type"])

            # 获取操作名称
            operation_name = self._operation_name(alert["anomaly"]["operation"])

            # 添加行
            table += f"""
            <tr>
                <td>{timestamp}</td>
                <td>{metric_name}</td>
                <td>{operation_name}</td>
                <td title="{alert["anomaly"]["description"]}">{alert["anomaly"]["description"][:50]}...</td>
                <td><span class="badge badge-{alert["anomaly"]["severity"]}">{alert["anomaly"]["severity"].upper()}</span></td>
            </tr>
            """

        table += """
            </tbody>
        </table>
        """

        return table

    def _generate_scaling_status(self, data: Dict[str, Any]) -> str:
        """
        生成扩展状态

        Args:
            data: 仪表盘数据

        Returns:
            HTML片段
        """
        # 如果没有扩展数据
        if "error" in data["scaling"]:
            return "<p>扩展数据不可用。</p>"

        # 获取扩展状态
        status = data["scaling"]["status"]

        # 获取扩展事件
        events = data["scaling"].get("events", [])

        # 生成资源使用图表
        cpu_history = data["scaling"].get("cpu_history", [])
        memory_history = data["scaling"].get("memory_history", [])
        replicas_history = data["scaling"].get("replicas_history", [])

        # 格式化CPU和内存使用
        cpu_usage = f"{status.get('cpu_usage', 0):.1f}%"
        memory_usage = f"{status.get('memory_usage', 0):.1f}%"

        # 生成策略名称
        policy_name = {"fixed": "固定资源", "reactive": "响应式", "predictive": "预测式"}.get(
            status.get("policy", "reactive"), "响应式"
        )

        # 生成HTML
        html = f"""
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 20px;">
            <div>
                <h3>当前资源状态</h3>
                <table class="table">
                    <tbody>
                        <tr>
                            <th>当前副本数</th>
                            <td>{status.get("current_replicas", 1)}</td>
                        </tr>
                        <tr>
                            <th>CPU使用率</th>
                            <td>{cpu_usage}</td>
                        </tr>
                        <tr>
                            <th>内存使用率</th>
                            <td>{memory_usage}</td>
                        </tr>
                        <tr>
                            <th>扩展策略</th>
                            <td>{policy_name}</td>
                        </tr>
                        <tr>
                            <th>最小副本数</th>
                            <td>{status.get("min_replicas", 1)}</td>
                        </tr>
                        <tr>
                            <th>最大副本数</th>
                            <td>{status.get("max_replicas", 5)}</td>
                        </tr>
                        <tr>
                            <th>CPU扩容阈值</th>
                            <td>{status.get("cpu_threshold_up", 70)}%</td>
                        </tr>
                        <tr>
                            <th>CPU缩容阈值</th>
                            <td>{status.get("cpu_threshold_down", 30)}%</td>
                        </tr>
                    </tbody>
                </table>
            </div>

            <div>
                <h3>最近扩展事件</h3>
        """

        # 添加事件表格
        if events:
            html += """
                <table class="table">
                    <thead>
                        <tr>
                            <th>时间</th>
                            <th>操作</th>
                            <th>变更</th>
                            <th>原因</th>
                        </tr>
                    </thead>
                    <tbody>
            """

            for event in events:
                # 格式化时间
                timestamp = datetime.datetime.fromtimestamp(event["timestamp"]).strftime("%H:%M:%S")

                # 获取操作名称
                action_name = {"scale_up": "扩容", "scale_down": "缩容", "no_change": "无变化"}.get(
                    event["action"], event["action"]
                )

                # 格式化变更
                change = f"{event['old_value']} → {event['new_value']}"

                # 添加行
                html += f"""
                <tr>
                    <td>{timestamp}</td>
                    <td>{action_name}</td>
                    <td>{change}</td>
                    <td>{event["reason"]}</td>
                </tr>
                """

            html += """
                    </tbody>
                </table>
            """
        else:
            html += "<p>没有最近的扩展事件。</p>"

        html += """
            </div>
        </div>
        """

        return html

    def _generate_trend_info(self, metric_type: str, data: Dict[str, Any]) -> str:
        """
        生成趋势信息

        Args:
            metric_type: 指标类型
            data: 仪表盘数据

        Returns:
            HTML片段
        """
        if metric_type != "operations_per_second":
            return ""

        # 获取趋势数据
        trend_data = data["trend_analysis"].get(metric_type, {})

        # 如果没有趋势数据
        if "trend" not in trend_data:
            return ""

        # 获取趋势方向
        direction = trend_data["trend"]["direction"]

        # 获取变化率
        change_rate = trend_data["trend"]["change_rate"]

        # 生成趋势箭头
        arrow = "→"
        trend_class = "trend-stable"
        if direction == "increasing":
            arrow = "↑"
            trend_class = "trend-increasing"
        elif direction == "decreasing":
            arrow = "↓"
            trend_class = "trend-decreasing"

        # 生成趋势描述
        if abs(change_rate) < 0.05:
            description = "近期稳定"
        elif direction == "increasing":
            description = f"近期上升 ({change_rate * 100:.1f}%)"
        elif direction == "decreasing":
            description = f"近期下降 ({abs(change_rate) * 100:.1f}%)"
        else:
            description = "数据不足"

        # 生成HTML
        html = f"""
        <div class="trend-info">
            <span class="trend-arrow {trend_class}">{arrow}</span>
            <span class="trend-text">{description}</span>
        </div>
        """

        return html

    def _get_anomaly_badge_class(self, data: Dict[str, Any]) -> str:
        """
        获取异常徽章样式

        Args:
            data: 仪表盘数据

        Returns:
            CSS类名
        """
        # 获取异常数量
        total = data["anomalies"].get("counts", {}).get("total", 0)

        # 获取严重程度分布
        critical = data["anomalies"].get("counts", {}).get("by_severity", {}).get("critical", 0)
        high = data["anomalies"].get("counts", {}).get("by_severity", {}).get("high", 0)

        # 决定徽章样式
        if critical > 0:
            return "badge-critical"
        if high > 0:
            return "badge-high"
        if total > 0:
            return "badge-warning"
        return "badge-success"

    def _get_alert_badge_class(self, data: Dict[str, Any]) -> str:
        """
        获取告警徽章样式

        Args:
            data: 仪表盘数据

        Returns:
            CSS类名
        """
        # 获取告警数量
        total = data["alerts"].get("counts", {}).get("total", 0)

        # 获取严重程度分布
        critical = data["alerts"].get("counts", {}).get("by_severity", {}).get("critical", 0)
        high = data["alerts"].get("counts", {}).get("by_severity", {}).get("high", 0)

        # 决定徽章样式
        if critical > 0:
            return "badge-critical"
        if high > 0:
            return "badge-high"
        if total > 0:
            return "badge-warning"
        return "badge-success"


# 单元测试
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建仪表盘配置
    config = DashboardConfig(
        title="向量存储监控仪表盘", refresh_interval=60, theme="dark", layout_columns=2
    )

    # 创建仪表盘生成器
    dashboard = VectorStorageDashboardGenerator(
        vector_monitor=None,  # 需要提供实际的组件
        trend_analyzer=None,
        alert_manager=None,
        scaler=None,
        config=config,
        output_dir="./dashboard",
    )

    # 生成交互式仪表盘
    dashboard.generate_interactive_dashboard(port=8000)
