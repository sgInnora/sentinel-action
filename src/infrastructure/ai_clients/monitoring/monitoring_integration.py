#!/usr/bin/env python3
"""
AI模型API监控集成模块
------------------

将AI模型API指标监控系统与Prometheus、Grafana等监控系统集成，提供标准化的指标
收集和监控体系。

设计原则:
1. 标准化: 使用标准的指标命名和格式
2. 可扩展性: 支持多种监控系统的集成
3. 最小侵入性: 对现有代码的修改最小化
4. 高可靠性: 监控系统的失败不应影响主要业务流程

作者: Claude
日期: 2025-05-21
"""

import json
import logging
import os
import sys
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 尝试导入可选依赖
try:
    import prometheus_client
    from prometheus_client import Counter, Gauge, Histogram, Summary

    HAS_PROMETHEUS = True
except ImportError:
    HAS_PROMETHEUS = False

try:
    import elasticsearch

    HAS_ELASTICSEARCH = True
except ImportError:
    HAS_ELASTICSEARCH = False

try:
    import statsd

    HAS_STATSD = True
except ImportError:
    HAS_STATSD = False

# 尝试导入指标收集器
try:
    from src.infrastructure.ai_clients.monitoring.metrics_collector import MetricsCollectorV2
except ImportError:
    try:
        from ai.monitoring.metrics_collector import MetricsCollectorV2
    except ImportError:
        # 创建虚拟类用于类型注解
        class MetricsCollectorV2:
            def get_metrics(self) -> Any:
                return {}


# 配置日志
logger = logging.getLogger(__name__)


class MonitoringSystems(Enum):
    """支持的监控系统"""

    PROMETHEUS = "prometheus"
    ELASTICSEARCH = "elasticsearch"
    STATSD = "statsd"
    CONSOLE = "console"
    FILE = "file"
    CUSTOM = "custom"


@dataclass
class MonitoringConfig:
    """AI模型API监控配置"""

    enabled: bool = True
    """是否启用监控"""

    systems: List[MonitoringSystems] = field(default_factory=list)
    """启用的监控系统列表"""

    prometheus_port: int = 8000
    """Prometheus导出器端口"""

    prometheus_path: str = "/metrics"
    """Prometheus指标路径"""

    elasticsearch_hosts: List[str] = field(default_factory=lambda: ["http://localhost:9200"])
    """Elasticsearch主机列表"""

    elasticsearch_index: str = "ai_model_api_metrics"
    """Elasticsearch索引名称"""

    statsd_host: str = "localhost"
    """StatsD主机"""

    statsd_port: int = 8125
    """StatsD端口"""

    statsd_prefix: str = "ai.model_api"
    """StatsD指标前缀"""

    log_file: Optional[str] = None
    """日志文件路径，如果为None则使用标准输出"""

    log_level: str = "INFO"
    """日志级别"""

    collection_interval: float = 10.0
    """收集间隔(秒)"""

    custom_exporter: Optional[Any] = None
    """自定义指标导出器"""

    labels: Dict[str, str] = field(default_factory=dict)
    """全局标签"""


class MonitoringIntegration:
    """AI模型API监控集成"""

    def __init__(
        self, metrics_collector: MetricsCollectorV2, config: Optional[MonitoringConfig] = None
    ):
        """
        初始化AI模型API监控集成

        Args:
            metrics_collector: 指标收集器
            config: 监控配置
        """
        self.metrics_collector = metrics_collector
        self.config = config or MonitoringConfig()

        # 初始化各监控系统
        self.prometheus_client = None
        self.elasticsearch_client = None
        self.statsd_client = None
        self.file_handler = None

        # 初始化Prometheus指标
        self.prometheus_metrics = {}

        # 执行初始化
        self._initialize_monitoring_systems()

        # 运行状态
        self.running = False
        self.collector_thread = None
        self.stop_event = threading.Event()

        # 如果启用，自动启动收集
        if self.config.enabled:
            self.start()

    def _initialize_monitoring_systems(self) -> None:
        """初始化各监控系统"""
        systems = self.config.systems

        # 如果未指定，默认使用控制台
        if not systems:
            systems = [MonitoringSystems.CONSOLE]

        for system in systems:
            try:
                if system == MonitoringSystems.PROMETHEUS:
                    self._initialize_prometheus()
                elif system == MonitoringSystems.ELASTICSEARCH:
                    self._initialize_elasticsearch()
                elif system == MonitoringSystems.STATSD:
                    self._initialize_statsd()
                elif system == MonitoringSystems.FILE:
                    self._initialize_file_logging()
                elif system == MonitoringSystems.CUSTOM:
                    self._initialize_custom_exporter()
                # 控制台不需要特殊初始化
            except Exception as e:
                logger.error(f"初始化{system.value}监控系统失败: {e}", exc_info=True)

    def _initialize_prometheus(self) -> None:
        """初始化Prometheus客户端"""
        if not HAS_PROMETHEUS:
            logger.error("无法初始化Prometheus客户端: prometheus_client未安装")
            return

        try:
            # 创建核心指标
            self.prometheus_metrics = {
                # 计数器
                "total_requests": Counter(
                    "ai_model_api_total_requests", "AI模型API请求总数", ["model", "operation"]
                ),
                "successful_requests": Counter(
                    "ai_model_api_successful_requests",
                    "AI模型API成功请求数",
                    ["model", "operation"],
                ),
                "failed_requests": Counter(
                    "ai_model_api_failed_requests",
                    "AI模型API失败请求数",
                    ["model", "operation", "error_type"],
                ),
                "total_tokens": Counter(
                    "ai_model_api_total_tokens",
                    "AI模型API总令牌数",
                    ["model", "token_type"],  # token_type可以是input或output
                ),
                # 直方图
                "response_time": Histogram(
                    "ai_model_api_response_time_seconds",
                    "AI模型API响应时间(秒)",
                    ["model", "operation"],
                    buckets=(0.01, 0.05, 0.1, 0.5, 1, 2, 5, 10, 30, 60),
                ),
                "tokens_per_request": Histogram(
                    "ai_model_api_tokens_per_request",
                    "每个请求的令牌数",
                    ["model", "token_type"],
                    buckets=(10, 50, 100, 200, 500, 1000, 2000, 5000, 10000),
                ),
                # 仪表盘
                "current_requests": Gauge(
                    "ai_model_api_current_requests", "当前正在处理的请求数", ["model"]
                ),
                "cache_hit_ratio": Gauge("ai_model_api_cache_hit_ratio", "缓存命中率", ["model"]),
                # 摘要
                "response_time_summary": Summary(
                    "ai_model_api_response_time_summary_seconds",
                    "AI模型API响应时间摘要(秒)",
                    ["model"],
                ),
            }

            # 启动指标服务器
            prometheus_client.start_http_server(port=self.config.prometheus_port, addr="0.0.0.0")

            logger.info(
                f"Prometheus指标导出器已启动，端口: {self.config.prometheus_port}，路径: {self.config.prometheus_path}"
            )

        except Exception as e:
            logger.error(f"初始化Prometheus监控失败: {e}", exc_info=True)

    def _initialize_elasticsearch(self) -> None:
        """初始化Elasticsearch客户端"""
        if not HAS_ELASTICSEARCH:
            logger.error("无法初始化Elasticsearch客户端: elasticsearch未安装")
            return

        try:
            self.elasticsearch_client = elasticsearch.Elasticsearch(self.config.elasticsearch_hosts)

            # 检查连接
            if not self.elasticsearch_client.ping():
                logger.error("无法连接到Elasticsearch")
                self.elasticsearch_client = None
                return

            # 检查索引是否存在，如果不存在则创建
            if not self.elasticsearch_client.indices.exists(index=self.config.elasticsearch_index):
                # 创建索引
                index_settings = {
                    "settings": {"number_of_shards": 2, "number_of_replicas": 1},
                    "mappings": {
                        "properties": {
                            "@timestamp": {"type": "date"},
                            "model": {"type": "keyword"},
                            "operation": {"type": "keyword"},
                            "request_id": {"type": "keyword"},
                            "response_time": {"type": "float"},
                            "tokens": {"type": "integer"},
                            "input_tokens": {"type": "integer"},
                            "output_tokens": {"type": "integer"},
                            "status": {"type": "keyword"},
                            "error_type": {"type": "keyword"},
                            "error_message": {"type": "text"},
                        }
                    },
                }

                self.elasticsearch_client.indices.create(
                    index=self.config.elasticsearch_index, body=index_settings
                )

            logger.info(f"Elasticsearch客户端已初始化，索引: {self.config.elasticsearch_index}")

        except Exception as e:
            logger.error(f"初始化Elasticsearch监控失败: {e}", exc_info=True)
            self.elasticsearch_client = None

    def _initialize_statsd(self) -> None:
        """初始化StatsD客户端"""
        if not HAS_STATSD:
            logger.error("无法初始化StatsD客户端: statsd未安装")
            return

        try:
            self.statsd_client = statsd.StatsClient(
                host=self.config.statsd_host,
                port=self.config.statsd_port,
                prefix=self.config.statsd_prefix,
            )

            logger.info(
                f"StatsD客户端已初始化，主机: {self.config.statsd_host}:{self.config.statsd_port}"
            )

        except Exception as e:
            logger.error(f"初始化StatsD监控失败: {e}", exc_info=True)
            self.statsd_client = None

    def _initialize_file_logging(self) -> None:
        """初始化文件日志记录"""
        if self.config.log_file:
            try:
                # 确保目录存在
                os.makedirs(os.path.dirname(self.config.log_file), exist_ok=True)

                # 创建文件处理器
                file_handler = logging.FileHandler(self.config.log_file)
                file_handler.setLevel(getattr(logging, self.config.log_level))

                # 设置格式
                formatter = logging.Formatter(
                    "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
                )
                file_handler.setFormatter(formatter)

                # 添加处理器
                logger.addHandler(file_handler)
                self.file_handler = file_handler

                logger.info(f"文件日志记录已初始化，文件路径: {self.config.log_file}")

            except Exception as e:
                logger.error(f"初始化文件日志记录失败: {e}", exc_info=True)

    def _initialize_custom_exporter(self) -> None:
        """初始化自定义导出器"""
        if self.config.custom_exporter is None:
            logger.warning("未提供自定义导出器，跳过初始化")
            return

        try:
            # 调用自定义导出器的初始化方法
            if hasattr(self.config.custom_exporter, "initialize"):
                self.config.custom_exporter.initialize()

            logger.info("自定义导出器已初始化")

        except Exception as e:
            logger.error(f"初始化自定义导出器失败: {e}", exc_info=True)

    def _collect_and_export(self) -> None:
        """收集并导出指标"""
        try:
            # 从收集器获取指标
            metrics = self.metrics_collector.get_metrics()

            # 为各系统导出指标
            if MonitoringSystems.PROMETHEUS in self.config.systems and HAS_PROMETHEUS:
                self._export_to_prometheus(metrics)

            if MonitoringSystems.ELASTICSEARCH in self.config.systems and self.elasticsearch_client:
                self._export_to_elasticsearch(metrics)

            if MonitoringSystems.STATSD in self.config.systems and self.statsd_client:
                self._export_to_statsd(metrics)

            if MonitoringSystems.FILE in self.config.systems and self.file_handler:
                self._export_to_file(metrics)

            if MonitoringSystems.CONSOLE in self.config.systems:
                self._export_to_console(metrics)

            if MonitoringSystems.CUSTOM in self.config.systems and self.config.custom_exporter:
                self._export_to_custom(metrics)

        except Exception as e:
            logger.error(f"指标收集和导出失败: {e}", exc_info=True)

    def _export_to_prometheus(self, metrics: Dict[str, Any]) -> None:
        """导出指标到Prometheus"""
        try:
            # 导出全局指标
            global_metrics = metrics.get("global", {})

            # 获取模型特定指标
            models_data = metrics.get("models", {})

            # 更新在线模型列表
            active_models = list(models_data.keys())

            # 更新模型特定指标
            for model, model_data in models_data.items():
                # 更新请求计数器（增量更新）
                # 注意：为了避免重复计数，实际应用中需要仅增加上次收集以来的增量
                total_requests = model_data.get("total_requests", 0)
                successful_requests = model_data.get("successful_requests", 0)
                failed_requests = model_data.get("failed_requests", 0)

                # 更新活跃请求计数
                current_requests = model_data.get("current_requests", 0)
                self.prometheus_metrics["current_requests"].labels(model=model).set(
                    current_requests
                )

                # 更新缓存命中率
                cache_hit_ratio = model_data.get("cache_hit_ratio", 0)
                self.prometheus_metrics["cache_hit_ratio"].labels(model=model).set(cache_hit_ratio)

                # 记录响应时间
                avg_response_time = model_data.get("avg_response_time", 0)
                if avg_response_time > 0:
                    self.prometheus_metrics["response_time_summary"].labels(model=model).observe(
                        avg_response_time
                    )

        except Exception as e:
            logger.error(f"导出指标到Prometheus失败: {e}", exc_info=True)

    def _export_to_elasticsearch(self, metrics: Dict[str, Any]) -> None:
        """导出指标到Elasticsearch"""
        try:
            # 准备文档
            timestamp = time.time()
            iso_timestamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(timestamp))

            # 全局指标文档
            global_metrics = metrics.get("global", {})
            global_doc = {
                "@timestamp": iso_timestamp,
                "metric_type": "global",
                "total_requests": global_metrics.get("total_requests", 0),
                "successful_requests": global_metrics.get("successful_requests", 0),
                "failed_requests": global_metrics.get("failed_requests", 0),
                "total_tokens": global_metrics.get("total_tokens", 0),
                "avg_response_time": global_metrics.get("avg_response_time", 0),
                "requests_per_minute": global_metrics.get("requests_per_minute", 0),
                "error_rate": global_metrics.get("error_rate", 0),
            }

            # 添加全局标签
            for key, value in self.config.labels.items():
                global_doc[key] = value

            # 索引全局指标
            self.elasticsearch_client.index(
                index=self.config.elasticsearch_index, document=global_doc
            )

            # 索引模型特定指标
            models_data = metrics.get("models", {})
            for model, model_data in models_data.items():
                model_doc = {
                    "@timestamp": iso_timestamp,
                    "metric_type": "model",
                    "model": model,
                    "total_requests": model_data.get("total_requests", 0),
                    "successful_requests": model_data.get("successful_requests", 0),
                    "failed_requests": model_data.get("failed_requests", 0),
                    "avg_response_time": model_data.get("avg_response_time", 0),
                    "error_rate": model_data.get("error_rate", 0),
                    "avg_tokens_per_request": model_data.get("avg_tokens_per_request", 0),
                    "cache_hit_ratio": model_data.get("cache_hit_ratio", 0),
                }

                # 添加全局标签
                for key, value in self.config.labels.items():
                    model_doc[key] = value

                # 索引模型指标
                self.elasticsearch_client.index(
                    index=self.config.elasticsearch_index, document=model_doc
                )

        except Exception as e:
            logger.error(f"导出指标到Elasticsearch失败: {e}", exc_info=True)

    def _export_to_statsd(self, metrics: Dict[str, Any]) -> None:
        """导出指标到StatsD"""
        try:
            # 全局指标
            global_metrics = metrics.get("global", {})

            # 更新请求率
            self.statsd_client.gauge(
                "global.requests_per_minute", global_metrics.get("requests_per_minute", 0)
            )

            # 更新响应时间
            self.statsd_client.gauge(
                "global.avg_response_time", global_metrics.get("avg_response_time", 0)
            )

            # 更新错误率
            self.statsd_client.gauge(
                "global.error_rate", global_metrics.get("error_rate", 0) * 100
            )  # 转换为百分比

            # 模型特定指标
            models_data = metrics.get("models", {})
            for model, model_data in models_data.items():
                # 清理模型名称(StatsD不喜欢点、冒号等字符)
                safe_model = model.replace(".", "_").replace(":", "_")

                # 更新请求计数
                self.statsd_client.gauge(
                    f"model.{safe_model}.requests", model_data.get("total_requests", 0)
                )

                # 更新响应时间
                self.statsd_client.gauge(
                    f"model.{safe_model}.avg_response_time", model_data.get("avg_response_time", 0)
                )

                # 更新错误率
                self.statsd_client.gauge(
                    f"model.{safe_model}.error_rate", model_data.get("error_rate", 0) * 100
                )

                # 更新缓存命中率
                self.statsd_client.gauge(
                    f"model.{safe_model}.cache_hit_ratio",
                    model_data.get("cache_hit_ratio", 0) * 100,
                )

        except Exception as e:
            logger.error(f"导出指标到StatsD失败: {e}", exc_info=True)

    def _export_to_file(self, metrics: Dict[str, Any]) -> None:
        """导出指标到文件"""
        try:
            # 格式化指标为JSON
            metrics_json = json.dumps(metrics, indent=2)

            # 记录到日志
            logger.info(f"AI模型API指标收集: {metrics_json}")

        except Exception as e:
            logger.error(f"导出指标到文件失败: {e}", exc_info=True)

    def _export_to_console(self, metrics: Dict[str, Any]) -> None:
        """导出指标到控制台"""
        try:
            # 提取关键指标
            global_metrics = metrics.get("global", {})
            total_requests = global_metrics.get("total_requests", 0)
            rpm = global_metrics.get("requests_per_minute", 0)
            avg_time = global_metrics.get("avg_response_time", 0)
            error_rate = global_metrics.get("error_rate", 0) * 100

            # 简单输出
            logger.info(
                f"AI模型API指标: 总请求数={total_requests}, 每分钟请求数={rpm:.2f}, "
                f"平均响应时间={avg_time:.3f}秒, 错误率={error_rate:.2f}%"
            )

            # 模型特定输出
            models_data = metrics.get("models", {})
            for model, model_data in models_data.items():
                model_requests = model_data.get("total_requests", 0)
                model_time = model_data.get("avg_response_time", 0)
                model_error = model_data.get("error_rate", 0) * 100

                logger.info(
                    f"  模型 {model}: 请求数={model_requests}, "
                    f"平均响应时间={model_time:.3f}秒, 错误率={model_error:.2f}%"
                )

        except Exception as e:
            logger.error(f"导出指标到控制台失败: {e}", exc_info=True)

    def _export_to_custom(self, metrics: Dict[str, Any]) -> None:
        """导出指标到自定义导出器"""
        try:
            if hasattr(self.config.custom_exporter, "export"):
                self.config.custom_exporter.export(metrics)
            else:
                logger.warning("自定义导出器没有export方法")

        except Exception as e:
            logger.error(f"导出指标到自定义导出器失败: {e}", exc_info=True)

    def _collector_loop(self) -> None:
        """指标收集循环"""
        while not self.stop_event.is_set():
            try:
                # 收集并导出指标
                self._collect_and_export()

                # 等待下一个收集周期
                self.stop_event.wait(self.config.collection_interval)
            except Exception as e:
                logger.error(f"指标收集循环发生错误: {e}", exc_info=True)
                # 短暂暂停避免CPU过载
                time.sleep(1)

    def start(self) -> None:
        """启动监控集成"""
        if self.running:
            logger.warning("监控集成已在运行中")
            return

        # 重置停止事件
        self.stop_event.clear()

        # 启动收集线程
        self.collector_thread = threading.Thread(
            target=self._collector_loop, daemon=True, name="AIModelAPIMonitoringThread"
        )
        self.collector_thread.start()

        self.running = True
        logger.info("AI模型API监控集成已启动")

    def stop(self) -> None:
        """停止监控集成"""
        if not self.running:
            logger.warning("监控集成未在运行中")
            return

        # 设置停止事件
        self.stop_event.set()

        # 等待线程结束
        if self.collector_thread:
            self.collector_thread.join(timeout=2.0)

        self.running = False
        logger.info("AI模型API监控集成已停止")

    def restart(self) -> None:
        """重启监控集成"""
        self.stop()
        self.start()

    def update_config(self, config: MonitoringConfig) -> None:
        """
        更新监控配置

        Args:
            config: 新的监控配置
        """
        self.config = config

        # 重新初始化
        self._initialize_monitoring_systems()

        # 重启收集
        if self.running:
            self.restart()

    def force_collect(self) -> None:
        """强制执行一次指标收集"""
        self._collect_and_export()


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建模拟指标收集器
    class MockMetricsCollector:
        def get_metrics(self) -> Any:
            # 返回模拟指标
            return {
                "global": {
                    "total_requests": 1000,
                    "successful_requests": 980,
                    "failed_requests": 20,
                    "total_tokens": 500000,
                    "avg_response_time": 0.75,
                    "requests_per_minute": 60,
                    "error_rate": 0.02,
                },
                "models": {
                    "gpt-3.5-turbo": {
                        "total_requests": 600,
                        "successful_requests": 590,
                        "failed_requests": 10,
                        "avg_response_time": 0.65,
                        "error_rate": 0.0167,
                        "avg_tokens_per_request": 150,
                        "cache_hit_ratio": 0.3,
                    },
                    "gpt-4": {
                        "total_requests": 400,
                        "successful_requests": 390,
                        "failed_requests": 10,
                        "avg_response_time": 0.9,
                        "error_rate": 0.025,
                        "avg_tokens_per_request": 250,
                        "cache_hit_ratio": 0.2,
                    },
                },
            }

    # 创建配置
    config = MonitoringConfig(
        systems=[MonitoringSystems.CONSOLE, MonitoringSystems.FILE],
        log_file="ai_model_api_metrics.log",
        collection_interval=5.0,
    )

    # 创建监控集成
    monitoring = MonitoringIntegration(metrics_collector=MockMetricsCollector(), config=config)

    # 启动监控
    monitoring.start()

    # 运行一段时间
    try:
        print("监控系统已启动，按Ctrl+C退出...")
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("正在停止监控系统...")
        monitoring.stop()
        print("监控系统已停止")
