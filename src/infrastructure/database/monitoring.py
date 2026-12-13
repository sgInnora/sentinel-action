"""
数据库监控模块

提供数据库性能监控、健康检查和告警功能，
记录数据库操作指标并识别潜在问题。
"""

import json
import logging
import os
import queue
import statistics
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from sqlalchemy import MetaData, Table, event, func, select, text
from sqlalchemy.exc import SQLAlchemyError

from .config import DATABASE_URL, ENABLE_QUERY_MONITORING, SLOW_QUERY_THRESHOLD_MS
from .connection import DatabaseConnection, get_db_session
from .models import Base, SystemMetrics


logger = logging.getLogger(__name__)

# 指标存储目录
METRICS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "logs", "metrics"
)
os.makedirs(METRICS_DIR, exist_ok=True)

# 全局查询统计信息
QUERY_STATS = {
    "total_queries": 0,
    "slow_queries": 0,
    "error_queries": 0,
    "query_times": [],  # 最近1000个查询的时间
    "slow_query_ratio": 0.0,
    "avg_query_time": 0.0,
    "p95_query_time": 0.0,
    "recent_slow_queries": [],  # 最近10个慢查询
    "recent_errors": [],  # 最近10个错误
    "start_time": datetime.now(),
}

# 查询监控队列
query_queue = queue.Queue(maxsize=10000)


class DatabaseMonitor:
    """
    数据库监控系统，提供性能监控、健康检查和告警功能
    """

    _instance = None

    def __new__(cls) -> Any:
        """单例模式，确保全局只有一个监控器实例"""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self) -> None:
        """初始化监控系统"""
        if self._initialized:
            return

        # 确保指标目录存在
        os.makedirs(METRICS_DIR, exist_ok=True)

        # 告警配置
        self.alert_config = {
            "slow_query_threshold_ms": SLOW_QUERY_THRESHOLD_MS,
            "slow_query_ratio_threshold": 0.05,  # 5%的查询是慢查询时告警
            "error_rate_threshold": 0.01,  # 1%的查询出错时告警
            "connection_timeout_threshold": 5000,  # 连接超时阈值（毫秒）
            "max_connection_usage": 0.9,  # 连接池使用率告警阈值
            "high_cpu_threshold": 0.8,  # CPU使用率告警阈值
            "high_memory_threshold": 0.85,  # 内存使用率告警阈值
        }

        # 告警处理器
        self.alert_handlers = {
            "slow_query": [],
            "error_rate": [],
            "connection_pool": [],
            "connection_timeout": [],
            "system_resource": [],
        }

        # 监控标志
        self.is_monitoring = False
        self.monitor_thread = None

        # 收集的指标数据
        self.metrics = {
            "query_count": 0,
            "slow_query_count": 0,
            "error_count": 0,
            "avg_query_time_ms": 0,
            "p95_query_time_ms": 0,
            "connection_usage": 0,
            "connection_wait_time_ms": 0,
            "cpu_usage": 0,
            "memory_usage": 0,
            "disk_usage": 0,
            "disk_io_operations": 0,
            "table_sizes": {},
            "last_update": datetime.now(),
        }

        # 初始化监控器
        self._setup_monitoring()

        # 记录初始化完成
        self._initialized = True
        logger.info("数据库监控系统已初始化")

    def _setup_monitoring(self) -> None:
        """设置数据库监控"""
        # 监控SQLAlchemy事件
        self._setup_sqlalchemy_events()

        # 启动指标处理线程
        self._start_metrics_processor()

    def _setup_sqlalchemy_events(self) -> None:
        """设置SQLAlchemy事件监听"""
        if not ENABLE_QUERY_MONITORING:
            logger.info("查询监控已禁用，跳过事件监听设置")
            return

        connection = DatabaseConnection()
        if not getattr(connection, "_connected", False):
            logger.warning("数据库未连接，跳过查询监控事件监听设置")
            return

        # 监听连接池事件
        @event.listens_for(connection._write_engine, "checkout")
        def receive_checkout(
            dbapi_connection: Any, connection_record: Any, connection_proxy: Any
        ) -> None:
            connection_record.info["checkout_time"] = time.time()

        @event.listens_for(connection._write_engine, "checkin")
        def receive_checkin(dbapi_connection: Any, connection_record: Any) -> None:
            checkout_time = connection_record.info.get("checkout_time")
            if checkout_time is not None:
                total_time = time.time() - checkout_time
                # 记录连接使用时间
                self._record_connection_time(total_time)

        # 监听查询执行
        @event.listens_for(connection._write_engine, "before_cursor_execute")
        def before_cursor_execute(
            conn: Any, cursor: Any, statement: Any, parameters: Any, context: Any, executemany: Any
        ) -> None:
            conn.info.setdefault("query_start_time", []).append(time.time())

        @event.listens_for(connection._write_engine, "after_cursor_execute")
        def after_cursor_execute(
            conn: Any, cursor: Any, statement: Any, parameters: Any, context: Any, executemany: Any
        ) -> None:
            start_time = conn.info["query_start_time"].pop()
            total_time = time.time() - start_time
            total_time_ms = total_time * 1000

            # 将查询信息放入队列
            query_info = {
                "query": statement,
                "parameters": str(parameters),
                "execution_time_ms": total_time_ms,
                "is_slow": total_time_ms > SLOW_QUERY_THRESHOLD_MS,
                "timestamp": datetime.now().isoformat(),
                "error": None,
            }

            try:
                query_queue.put_nowait(query_info)
            except queue.Full:
                logger.warning("查询监控队列已满，丢弃查询信息")

    def _start_metrics_processor(self) -> None:
        """启动指标处理线程"""
        if not ENABLE_QUERY_MONITORING:
            logger.info("查询监控已禁用，跳过指标处理线程")
            return

        connection = DatabaseConnection()
        if not getattr(connection, "_connected", False):
            logger.warning("数据库未连接，跳过指标处理线程启动")
            return

        def process_metrics() -> None:
            """处理指标数据"""
            while self.is_monitoring:
                try:
                    # 批量处理队列中的查询信息
                    queries = []
                    while len(queries) < 100:
                        try:
                            query_info = query_queue.get(timeout=0.1)
                            queries.append(query_info)
                            query_queue.task_done()
                        except queue.Empty:
                            break

                    if queries:
                        self._process_query_batch(queries)

                    # 每10秒更新一次系统指标
                    current_time = time.time()
                    if current_time - self.metrics["last_update"].timestamp() > 10:
                        self._update_system_metrics()
                        self.metrics["last_update"] = datetime.now()

                    # 检查告警条件
                    self._check_alerts()

                    # 每5分钟保存一次指标数据
                    static_hour = datetime.now().strftime("%Y%m%d_%H")
                    metrics_file = os.path.join(METRICS_DIR, f"db_metrics_{static_hour}.json")

                    if not os.path.exists(metrics_file) or datetime.now().minute % 5 == 0:
                        self._save_metrics(metrics_file)

                    time.sleep(1)
                except Exception as e:
                    logger.error(f"指标处理线程发生错误: {e!s}")
                    time.sleep(5)

        # 启动监控
        self.is_monitoring = True
        self.monitor_thread = threading.Thread(target=process_metrics, daemon=True)
        self.monitor_thread.start()
        logger.info("数据库监控线程已启动")

    def _process_query_batch(self, queries: List[Dict[str, Any]]) -> None:
        """
        处理一批查询信息

        Args:
            queries: 查询信息列表
        """
        global QUERY_STATS

        # 更新全局统计信息
        QUERY_STATS["total_queries"] += len(queries)

        for query in queries:
            # 更新查询时间列表（保留最近1000个）
            QUERY_STATS["query_times"].append(query["execution_time_ms"])
            if len(QUERY_STATS["query_times"]) > 1000:
                QUERY_STATS["query_times"] = QUERY_STATS["query_times"][-1000:]

            # 记录慢查询
            if query["is_slow"]:
                QUERY_STATS["slow_queries"] += 1

                # 保留最近10个慢查询
                QUERY_STATS["recent_slow_queries"].append(
                    {
                        "query": query["query"],
                        "execution_time_ms": query["execution_time_ms"],
                        "timestamp": query["timestamp"],
                    }
                )

                if len(QUERY_STATS["recent_slow_queries"]) > 10:
                    QUERY_STATS["recent_slow_queries"] = QUERY_STATS["recent_slow_queries"][-10:]

                # 记录到慢查询日志
                self._log_slow_query(query)

            # 记录错误查询
            if query.get("error"):
                QUERY_STATS["error_queries"] += 1

                # 保留最近10个错误
                QUERY_STATS["recent_errors"].append(
                    {
                        "query": query["query"],
                        "error": query["error"],
                        "timestamp": query["timestamp"],
                    }
                )

                if len(QUERY_STATS["recent_errors"]) > 10:
                    QUERY_STATS["recent_errors"] = QUERY_STATS["recent_errors"][-10:]

        # 计算统计指标
        if QUERY_STATS["query_times"]:
            QUERY_STATS["avg_query_time"] = statistics.mean(QUERY_STATS["query_times"])

            # 计算95分位数（至少需要20个样本）
            if len(QUERY_STATS["query_times"]) >= 20:
                QUERY_STATS["p95_query_time"] = statistics.quantiles(
                    QUERY_STATS["query_times"], n=20
                )[-1]

            # 计算慢查询比率
            if QUERY_STATS["total_queries"] > 0:
                QUERY_STATS["slow_query_ratio"] = (
                    QUERY_STATS["slow_queries"] / QUERY_STATS["total_queries"]
                )

        # 更新指标
        self.metrics["query_count"] = QUERY_STATS["total_queries"]
        self.metrics["slow_query_count"] = QUERY_STATS["slow_queries"]
        self.metrics["error_count"] = QUERY_STATS["error_queries"]
        self.metrics["avg_query_time_ms"] = QUERY_STATS["avg_query_time"]
        self.metrics["p95_query_time_ms"] = QUERY_STATS["p95_query_time"]

    def _update_system_metrics(self) -> None:
        """更新系统指标"""
        try:
            # 更新连接池使用情况
            engine = DatabaseConnection()._write_engine
            self.metrics["connection_usage"] = engine.pool.checkedout() / engine.pool.size()

            # 更新表大小信息
            self._update_table_sizes()

            # 存储系统指标到数据库
            self._store_metrics()
        except Exception as e:
            logger.error(f"更新系统指标失败: {e!s}")

    def _update_table_sizes(self) -> None:
        """更新表大小信息"""
        try:
            with get_db_session() as session:
                if "sqlite" in DATABASE_URL.lower():
                    # SQLite不支持直接获取表大小，使用行数估算
                    metadata = MetaData()
                    metadata.reflect(bind=session.bind)

                    for table_name in metadata.tables:
                        try:
                            if not table_name.isidentifier():
                                continue
                            result = session.execute(
                                text(f"SELECT COUNT(*) FROM [{table_name}]")
                            ).scalar()
                            self.metrics["table_sizes"][table_name] = {"row_count": result or 0}
                        except Exception:
                            pass

                elif "mysql" in DATABASE_URL.lower() or "mariadb" in DATABASE_URL.lower():
                    result = session.execute(
                        text(
                            """
                        SELECT
                            table_name,
                            table_rows,
                            data_length,
                            index_length
                        FROM information_schema.tables
                        WHERE table_schema = DATABASE()
                    """
                        )
                    )

                    for row in result:
                        self.metrics["table_sizes"][row.table_name] = {
                            "row_count": row.table_rows or 0,
                            "data_size_bytes": row.data_length or 0,
                            "index_size_bytes": row.index_length or 0,
                            "total_size_bytes": (row.data_length or 0) + (row.index_length or 0),
                        }

                elif "postgresql" in DATABASE_URL.lower():
                    result = session.execute(
                        text(
                            """
                        SELECT
                            relname as table_name,
                            n_live_tup as row_count,
                            pg_table_size(c.oid) as table_size,
                            pg_indexes_size(c.oid) as index_size
                        FROM pg_class c
                        JOIN pg_namespace n ON n.oid = c.relnamespace
                        WHERE relkind = 'r' AND n.nspname = 'public'
                    """
                        )
                    )

                    for row in result:
                        self.metrics["table_sizes"][row.table_name] = {
                            "row_count": row.row_count or 0,
                            "data_size_bytes": row.table_size or 0,
                            "index_size_bytes": row.index_size or 0,
                            "total_size_bytes": (row.table_size or 0) + (row.index_size or 0),
                        }
        except Exception as e:
            logger.error(f"更新表大小信息失败: {e!s}")

    def _store_metrics(self) -> None:
        """将指标存储到数据库"""
        try:
            # 准备指标数据
            metrics_data = {
                "query_count": self.metrics["query_count"],
                "slow_query_count": self.metrics["slow_query_count"],
                "error_count": self.metrics["error_count"],
                "avg_query_time_ms": self.metrics["avg_query_time_ms"],
                "p95_query_time_ms": self.metrics["p95_query_time_ms"],
                "connection_usage": self.metrics["connection_usage"],
                "connection_wait_time_ms": self.metrics["connection_wait_time_ms"],
            }

            # 存储到数据库
            with get_db_session() as session:
                # 存储主机指标
                for metric_name, metric_value in metrics_data.items():
                    metric = SystemMetrics(
                        host_name=os.uname().nodename,
                        metric_name=f"db_{metric_name}",
                        metric_value=float(metric_value),
                        metric_timestamp=datetime.now(),
                    )
                    session.add(metric)

                # 存储表大小指标
                for table_name, table_data in self.metrics["table_sizes"].items():
                    if "row_count" in table_data:
                        row_count_metric = SystemMetrics(
                            host_name=os.uname().nodename,
                            metric_name=f"db_table_{table_name}_row_count",
                            metric_value=float(table_data["row_count"]),
                            metric_timestamp=datetime.now(),
                        )
                        session.add(row_count_metric)

                    if "total_size_bytes" in table_data:
                        size_metric = SystemMetrics(
                            host_name=os.uname().nodename,
                            metric_name=f"db_table_{table_name}_size_bytes",
                            metric_value=float(table_data["total_size_bytes"]),
                            metric_timestamp=datetime.now(),
                        )
                        session.add(size_metric)

                session.commit()
        except Exception as e:
            logger.error(f"存储指标到数据库失败: {e!s}")

    def _save_metrics(self, file_path: str) -> None:
        """
        保存指标数据到文件

        Args:
            file_path: 文件路径
        """
        try:
            metrics_data = {
                "timestamp": datetime.now().isoformat(),
                "metrics": self.metrics,
                "query_stats": {
                    "total_queries": QUERY_STATS["total_queries"],
                    "slow_queries": QUERY_STATS["slow_queries"],
                    "error_queries": QUERY_STATS["error_queries"],
                    "slow_query_ratio": QUERY_STATS["slow_query_ratio"],
                    "avg_query_time": QUERY_STATS["avg_query_time"],
                    "p95_query_time": QUERY_STATS["p95_query_time"],
                    "uptime_seconds": (datetime.now() - QUERY_STATS["start_time"]).total_seconds(),
                },
            }

            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(metrics_data, f, indent=2, ensure_ascii=False, default=str)
        except Exception as e:
            logger.error(f"保存指标数据到文件失败: {e!s}")

    def _record_connection_time(self, time_seconds: float) -> None:
        """
        记录数据库连接使用时间

        Args:
            time_seconds: 连接使用时间（秒）
        """
        # 记录连接等待时间（毫秒）
        self.metrics["connection_wait_time_ms"] = time_seconds * 1000

        # 检查连接超时
        if time_seconds * 1000 > self.alert_config["connection_timeout_threshold"]:
            self._trigger_alert(
                "connection_timeout",
                {
                    "connection_time_ms": time_seconds * 1000,
                    "threshold_ms": self.alert_config["connection_timeout_threshold"],
                    "timestamp": datetime.now().isoformat(),
                },
            )

    def _log_slow_query(self, query: Dict[str, Any]) -> None:
        """
        记录慢查询到日志文件

        Args:
            query: 查询信息
        """
        try:
            slow_query_log = os.path.join(METRICS_DIR, "slow_queries.log")
            with open(slow_query_log, "a", encoding="utf-8") as f:
                f.write(
                    f"[{query['timestamp']}] {query['execution_time_ms']:.2f}ms: {query['query']}\n"
                )
                if query["parameters"] and query["parameters"] != "()":
                    f.write(f"Parameters: {query['parameters']}\n")
                f.write("-" * 80 + "\n")
        except Exception as e:
            logger.error(f"记录慢查询到日志文件失败: {e!s}")

    def _check_alerts(self) -> None:
        """检查告警条件并触发告警"""
        # 检查慢查询比率
        if QUERY_STATS["slow_query_ratio"] > self.alert_config["slow_query_ratio_threshold"]:
            self._trigger_alert(
                "slow_query",
                {
                    "slow_query_ratio": QUERY_STATS["slow_query_ratio"],
                    "threshold": self.alert_config["slow_query_ratio_threshold"],
                    "slow_query_count": QUERY_STATS["slow_queries"],
                    "total_query_count": QUERY_STATS["total_queries"],
                    "recent_slow_queries": QUERY_STATS["recent_slow_queries"],
                    "timestamp": datetime.now().isoformat(),
                },
            )

        # 检查错误率
        if QUERY_STATS["total_queries"] > 0:
            error_rate = QUERY_STATS["error_queries"] / QUERY_STATS["total_queries"]
            if error_rate > self.alert_config["error_rate_threshold"]:
                self._trigger_alert(
                    "error_rate",
                    {
                        "error_rate": error_rate,
                        "threshold": self.alert_config["error_rate_threshold"],
                        "error_count": QUERY_STATS["error_queries"],
                        "total_query_count": QUERY_STATS["total_queries"],
                        "recent_errors": QUERY_STATS["recent_errors"],
                        "timestamp": datetime.now().isoformat(),
                    },
                )

        # 检查连接池使用率
        if self.metrics["connection_usage"] > self.alert_config["max_connection_usage"]:
            self._trigger_alert(
                "connection_pool",
                {
                    "connection_usage": self.metrics["connection_usage"],
                    "threshold": self.alert_config["max_connection_usage"],
                    "timestamp": datetime.now().isoformat(),
                },
            )

    def _trigger_alert(self, alert_type: str, alert_data: Dict[str, Any]) -> None:
        """
        触发告警

        Args:
            alert_type: 告警类型
            alert_data: 告警数据
        """
        # 记录告警到日志
        logger.warning(f"数据库监控告警 [{alert_type}]: {alert_data}")

        # 调用注册的告警处理器
        for handler in self.alert_handlers.get(alert_type, []):
            try:
                handler(alert_data)
            except Exception as e:
                logger.error(f"调用告警处理器失败: {e!s}")

        # 记录告警到文件
        self._log_alert(alert_type, alert_data)

    def _log_alert(self, alert_type: str, alert_data: Dict[str, Any]) -> None:
        """
        记录告警到文件

        Args:
            alert_type: 告警类型
            alert_data: 告警数据
        """
        try:
            alert_log = os.path.join(METRICS_DIR, "alerts.log")
            with open(alert_log, "a", encoding="utf-8") as f:
                f.write(f"[{datetime.now().isoformat()}] {alert_type.upper()}:\n")
                for key, value in alert_data.items():
                    if key != "timestamp":
                        f.write(f"  {key}: {value}\n")
                f.write("-" * 80 + "\n")
        except Exception as e:
            logger.error(f"记录告警到文件失败: {e!s}")

    def register_alert_handler(
        self, alert_type: str, handler: Callable[[Dict[str, Any]], None]
    ) -> None:
        """
        注册告警处理器

        Args:
            alert_type: 告警类型
            handler: 处理器函数
        """
        if alert_type not in self.alert_handlers:
            logger.warning(f"未知的告警类型: {alert_type}")
            return

        self.alert_handlers[alert_type].append(handler)
        logger.info(f"已注册告警处理器: {alert_type}")

    def update_alert_config(self, config: Dict[str, Any]) -> None:
        """
        更新告警配置

        Args:
            config: 新的告警配置
        """
        # 更新配置
        for key, value in config.items():
            if key in self.alert_config:
                self.alert_config[key] = value

        logger.info("已更新告警配置")

    def stop_monitoring(self) -> None:
        """停止监控"""
        self.is_monitoring = False

        if self.monitor_thread:
            self.monitor_thread.join(timeout=5.0)
            logger.info("数据库监控线程已停止")

    def get_metrics(self) -> Dict[str, Any]:
        """
        获取当前指标数据

        Returns:
            Dict[str, Any]: 指标数据
        """
        return {
            "timestamp": datetime.now().isoformat(),
            "metrics": self.metrics,
            "query_stats": {
                "total_queries": QUERY_STATS["total_queries"],
                "slow_queries": QUERY_STATS["slow_queries"],
                "error_queries": QUERY_STATS["error_queries"],
                "slow_query_ratio": QUERY_STATS["slow_query_ratio"],
                "avg_query_time": QUERY_STATS["avg_query_time"],
                "p95_query_time": QUERY_STATS["p95_query_time"],
                "uptime_seconds": (datetime.now() - QUERY_STATS["start_time"]).total_seconds(),
                "recent_slow_queries_count": len(QUERY_STATS["recent_slow_queries"]),
                "recent_errors_count": len(QUERY_STATS["recent_errors"]),
            },
        }

    def get_slow_queries(self, limit: int = 100) -> List[Dict[str, Any]]:
        """
        获取最近的慢查询列表

        Args:
            limit: 返回的最大记录数

        Returns:
            List[Dict[str, Any]]: 慢查询列表
        """
        try:
            slow_query_log = os.path.join(METRICS_DIR, "slow_queries.log")

            if not os.path.exists(slow_query_log):
                return []

            # 解析慢查询日志
            queries = []
            current_query = None

            with open(slow_query_log, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()

                    if line.startswith("["):
                        # 新的查询记录
                        if current_query:
                            queries.append(current_query)

                        # 示例: [2025-07-25T12:34:56.789] 1234.56ms: SELECT * FROM table
                        try:
                            timestamp_end = line.find("]")
                            time_end = line.find("ms:", timestamp_end)

                            timestamp = line[1:timestamp_end].strip()
                            execution_time = float(line[timestamp_end + 1 : time_end].strip())
                            query_text = line[time_end + 3 :].strip()

                            current_query = {
                                "timestamp": timestamp,
                                "execution_time_ms": execution_time,
                                "query": query_text,
                                "parameters": None,
                            }
                        except Exception:
                            current_query = None

                    elif current_query and line.startswith("Parameters:"):
                        current_query["parameters"] = line[11:].strip()

                    elif line.startswith("-" * 10):
                        # 分隔符，忽略
                        pass

                    elif current_query:
                        # 可能是查询的连续行
                        current_query["query"] = current_query["query"] + "\n" + line

            # 添加最后一个查询
            if current_query:
                queries.append(current_query)

            # 按时间戳倒序排序
            queries.sort(key=lambda x: x["timestamp"], reverse=True)

            return queries[:limit]
        except Exception as e:
            logger.error(f"获取慢查询列表失败: {e!s}")
            return []

    def get_alerts(self, limit: int = 100) -> List[Dict[str, Any]]:
        """
        获取最近的告警列表

        Args:
            limit: 返回的最大记录数

        Returns:
            List[Dict[str, Any]]: 告警列表
        """
        try:
            alert_log = os.path.join(METRICS_DIR, "alerts.log")

            if not os.path.exists(alert_log):
                return []

            # 解析告警日志
            alerts = []
            current_alert = None

            with open(alert_log, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()

                    if line.startswith("["):
                        # 新的告警记录
                        if current_alert:
                            alerts.append(current_alert)

                        # 示例: [2025-07-25T12:34:56.789] SLOW_QUERY:
                        try:
                            timestamp_end = line.find("]")
                            type_end = line.find(":", timestamp_end)

                            timestamp = line[1:timestamp_end].strip()
                            alert_type = line[timestamp_end + 1 : type_end].strip()

                            current_alert = {
                                "timestamp": timestamp,
                                "type": alert_type,
                                "details": {},
                            }
                        except Exception:
                            current_alert = None

                    elif current_alert and line.startswith("  "):
                        # 告警详情
                        try:
                            # 示例:   slow_query_ratio: 0.1
                            key_end = line.find(":", 2)
                            key = line[2:key_end].strip()
                            value = line[key_end + 1 :].strip()

                            # 尝试转换值类型
                            try:
                                if value.lower() in ("true", "false"):
                                    value = value.lower() == "true"
                                elif "." in value:
                                    value = float(value)
                                else:
                                    value = int(value)
                            except ValueError:
                                pass

                            current_alert["details"][key] = value
                        except Exception:
                            pass

                    elif line.startswith("-" * 10):
                        # 分隔符，忽略
                        pass

            # 添加最后一个告警
            if current_alert:
                alerts.append(current_alert)

            # 按时间戳倒序排序
            alerts.sort(key=lambda x: x["timestamp"], reverse=True)

            return alerts[:limit]
        except Exception as e:
            logger.error(f"获取告警列表失败: {e!s}")
            return []

    def get_historical_metrics(self, hours: int = 24) -> List[Dict[str, Any]]:
        """
        获取历史指标数据

        Args:
            hours: 返回最近几小时的数据

        Returns:
            List[Dict[str, Any]]: 历史指标数据
        """
        try:
            # 确定时间范围
            end_time = datetime.now()
            start_time = end_time - timedelta(hours=hours)

            metrics = []

            # 加载指标文件
            for hour in range(hours):
                timestamp = end_time - timedelta(hours=hour)
                metrics_file = os.path.join(
                    METRICS_DIR, f"db_metrics_{timestamp.strftime('%Y%m%d_%H')}.json"
                )

                if os.path.exists(metrics_file):
                    try:
                        with open(metrics_file, encoding="utf-8") as f:
                            data = json.load(f)
                            metrics.append(data)
                    except Exception as e:
                        logger.error(f"加载指标文件失败: {metrics_file}, {e!s}")

            # 按时间戳排序
            metrics.sort(key=lambda x: x["timestamp"])

            return metrics
        except Exception as e:
            logger.error(f"获取历史指标数据失败: {e!s}")
            return []

    def generate_metrics_report(self) -> Dict[str, Any]:
        """
        生成指标报告

        Returns:
            Dict[str, Any]: 指标报告
        """
        try:
            # 获取当前指标
            current_metrics = self.get_metrics()

            # 获取历史指标（最近24小时）
            historical_metrics = self.get_historical_metrics(hours=24)

            # 获取最近的慢查询
            slow_queries = self.get_slow_queries(limit=10)

            # 获取最近的告警
            alerts = self.get_alerts(limit=10)

            # 计算趋势
            query_count_trend = []
            slow_query_trend = []
            avg_time_trend = []

            for metrics in historical_metrics:
                timestamp = metrics["timestamp"]
                query_stats = metrics.get("query_stats", {})

                query_count_trend.append(
                    {"timestamp": timestamp, "value": query_stats.get("total_queries", 0)}
                )

                slow_query_trend.append(
                    {"timestamp": timestamp, "value": query_stats.get("slow_queries", 0)}
                )

                avg_time_trend.append(
                    {"timestamp": timestamp, "value": query_stats.get("avg_query_time", 0)}
                )

            # 生成报告
            report = {
                "generated_at": datetime.now().isoformat(),
                "current_metrics": current_metrics,
                "slow_queries": slow_queries,
                "alerts": alerts,
                "trends": {
                    "query_count": query_count_trend,
                    "slow_query": slow_query_trend,
                    "avg_time": avg_time_trend,
                },
                "summary": {
                    "uptime_hours": round(
                        current_metrics["query_stats"]["uptime_seconds"] / 3600, 2
                    ),
                    "total_queries": current_metrics["query_stats"]["total_queries"],
                    "slow_query_ratio": current_metrics["query_stats"]["slow_query_ratio"],
                    "avg_query_time_ms": current_metrics["query_stats"]["avg_query_time"],
                    "alert_count": len(alerts),
                },
            }

            return report
        except Exception as e:
            logger.error(f"生成指标报告失败: {e!s}")
            return {"error": str(e), "generated_at": datetime.now().isoformat()}


# 创建监控器工厂函数
def get_database_monitor() -> DatabaseMonitor:
    """
    获取数据库监控器单例

    Returns:
        DatabaseMonitor: 监控器实例
    """
    return DatabaseMonitor()


# 注册默认的告警处理器
def register_default_handlers() -> None:
    """注册默认的告警处理器"""
    monitor = get_database_monitor()

    # 慢查询告警处理器
    def slow_query_handler(alert_data: Any) -> None:
        logger.warning(
            f"慢查询率过高: {alert_data['slow_query_ratio']:.2%} > {alert_data['threshold']:.2%}, "
            f"慢查询数: {alert_data['slow_query_count']}, 总查询数: {alert_data['total_query_count']}"
        )

    # 错误率告警处理器
    def error_rate_handler(alert_data: Any) -> None:
        logger.warning(
            f"查询错误率过高: {alert_data['error_rate']:.2%} > {alert_data['threshold']:.2%}, "
            f"错误数: {alert_data['error_count']}, 总查询数: {alert_data['total_query_count']}"
        )

    # 连接池告警处理器
    def connection_pool_handler(alert_data: Any) -> None:
        logger.warning(
            f"连接池使用率过高: {alert_data['connection_usage']:.2%} > {alert_data['threshold']:.2%}"
        )

    # 连接超时告警处理器
    def connection_timeout_handler(alert_data: Any) -> None:
        logger.warning(
            f"数据库连接超时: {alert_data['connection_time_ms']:.2f}ms > {alert_data['threshold_ms']}ms"
        )

    # 注册处理器
    monitor.register_alert_handler("slow_query", slow_query_handler)
    monitor.register_alert_handler("error_rate", error_rate_handler)
    monitor.register_alert_handler("connection_pool", connection_pool_handler)
    monitor.register_alert_handler("connection_timeout", connection_timeout_handler)


# 初始化
def initialize_monitoring() -> None:
    """初始化监控系统"""
    if not ENABLE_QUERY_MONITORING:
        logger.info("数据库监控功能已禁用")
        return

    # 检查数据库是否可连接
    try:
        conn = DatabaseConnection()
        if not getattr(conn, "_connected", False):
            logger.warning("数据库未连接，监控系统延迟初始化")
            return
    except Exception as e:
        logger.warning(f"数据库连接检查失败，监控系统延迟初始化: {e}")
        return

    # 获取监控器
    monitor = get_database_monitor()

    # 注册默认处理器
    register_default_handlers()

    logger.info("数据库监控系统已初始化")


if __name__ == "__main__":
    # 作为脚本运行时的简单命令行界面
    import argparse

    parser = argparse.ArgumentParser(description="数据库监控工具")
    parser.add_argument("--metrics", action="store_true", help="显示当前指标")
    parser.add_argument("--slow-queries", action="store_true", help="显示慢查询列表")
    parser.add_argument("--alerts", action="store_true", help="显示告警列表")
    parser.add_argument("--report", action="store_true", help="生成指标报告")
    parser.add_argument("--save", help="保存报告到指定文件")

    args = parser.parse_args()

    # 初始化监控
    initialize_monitoring()

    monitor = get_database_monitor()

    if args.metrics:
        metrics = monitor.get_metrics()
        print(json.dumps(metrics, indent=2, ensure_ascii=False))

    if args.slow_queries:
        slow_queries = monitor.get_slow_queries(limit=20)
        print("最近的慢查询:")
        for i, query in enumerate(slow_queries, 1):
            print(f"{i}. [{query['timestamp']}] {query['execution_time_ms']:.2f}ms")
            print(f"   {query['query']}")
            if query["parameters"]:
                print(f"   参数: {query['parameters']}")
            print()

    if args.alerts:
        alerts = monitor.get_alerts(limit=20)
        print("最近的告警:")
        for i, alert in enumerate(alerts, 1):
            print(f"{i}. [{alert['timestamp']}] {alert['type']}")
            for key, value in alert["details"].items():
                print(f"   {key}: {value}")
            print()

    if args.report:
        report = monitor.generate_metrics_report()

        # 显示报告摘要
        summary = report["summary"]
        print("数据库性能报告摘要:")
        print(f"运行时间: {summary['uptime_hours']:.2f}小时")
        print(f"总查询数: {summary['total_queries']}")
        print(f"慢查询比率: {summary['slow_query_ratio']:.2%}")
        print(f"平均查询时间: {summary['avg_query_time_ms']:.2f}ms")
        print(f"告警数: {summary['alert_count']}")

        if args.save:
            try:
                with open(args.save, "w", encoding="utf-8") as f:
                    json.dump(report, f, indent=2, ensure_ascii=False)
                print(f"报告已保存到: {args.save}")
            except Exception as e:
                print(f"保存报告失败: {e!s}")

    # 默认情况下显示简要信息
    if not (args.metrics or args.slow_queries or args.alerts or args.report):
        metrics = monitor.get_metrics()
        query_stats = metrics["query_stats"]

        print("数据库监控系统状态:")
        print(f"总查询数: {query_stats['total_queries']}")
        print(f"慢查询数: {query_stats['slow_queries']} ({query_stats['slow_query_ratio']:.2%})")
        print(f"错误查询数: {query_stats['error_queries']}")
        print(f"平均查询时间: {query_stats['avg_query_time']:.2f}ms")
        print(f"P95查询时间: {query_stats['p95_query_time']:.2f}ms")
        print(f"运行时间: {query_stats['uptime_seconds'] / 3600:.2f}小时")

        # 显示最近的告警
        recent_alerts = monitor.get_alerts(limit=5)
        if recent_alerts:
            print("\n最近告警:")
            for i, alert in enumerate(recent_alerts, 1):
                print(f"{i}. [{alert['timestamp']}] {alert['type']}")

        print("\n使用--help查看更多选项")
