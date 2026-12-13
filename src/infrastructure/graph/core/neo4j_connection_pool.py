"""
Neo4j连接池管理系统

本模块提供高性能、容错的Neo4j连接池管理，支持读写分离、自动故障转移和负载均衡。
适用于生产环境中的高并发场景，确保稳定的数据库连接和最佳性能。
"""

import json
import logging
import os
import random
import threading
import time
from collections.abc import Callable
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Union

from neo4j import Driver, GraphDatabase, Session, Transaction
from neo4j.exceptions import ServiceUnavailable, SessionExpired, TransactionError


# 配置日志
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("Neo4jConnectionPool")


class ConnectionMode(Enum):
    """连接模式枚举"""

    READ_WRITE = "READ_WRITE"  # 读写模式
    READ_ONLY = "READ_ONLY"  # 只读模式
    AUTO = "AUTO"  # 自动模式 (基于查询类型选择读写或只读)


class DriverStatus(Enum):
    """驱动状态枚举"""

    ACTIVE = "ACTIVE"  # 活跃状态
    FAILED = "FAILED"  # 失败状态
    RECOVERING = "RECOVERING"  # 恢复中状态


class Neo4jDriver:
    """Neo4j驱动封装类"""

    def __init__(
        self, uri: str, auth: Tuple[str, str], config: Dict[str, Any], is_writer: bool = False
    ):
        """
        初始化Neo4j驱动

        Args:
            uri: Neo4j服务器URI
            auth: 认证信息 (用户名, 密码)
            config: 驱动配置
            is_writer: 是否为写入节点
        """
        self.uri = uri
        self.auth = auth
        self.config = config
        self.is_writer = is_writer
        self.driver = GraphDatabase.driver(uri, auth=auth, **config)
        self.status = DriverStatus.ACTIVE
        self.last_check_time = datetime.now()
        self.failure_count = 0
        self.recovery_threshold = 3  # 恢复检查阈值
        self.max_failures = 5  # 最大失败次数
        self.metrics = {
            "created_at": datetime.now().isoformat(),
            "last_active": datetime.now().isoformat(),
            "total_sessions": 0,
            "active_sessions": 0,
            "successful_transactions": 0,
            "failed_transactions": 0,
            "total_queries": 0,
            "average_query_time_ms": 0,
            "total_query_time_ms": 0,
        }
        logger.info(f"创建Neo4j驱动: {uri} (是否写入节点: {is_writer})")

    def check_connectivity(self) -> bool:
        """
        检查与Neo4j服务器的连接状态

        Returns:
            连接是否正常
        """
        try:
            with self.driver.session() as session:
                result = session.run("RETURN 1 as n")
                result.single()

            self.status = DriverStatus.ACTIVE
            self.failure_count = 0
            self.last_check_time = datetime.now()
            self.metrics["last_active"] = datetime.now().isoformat()
            return True
        except (ServiceUnavailable, SessionExpired) as e:
            self.failure_count += 1
            if self.failure_count >= self.max_failures:
                self.status = DriverStatus.FAILED
            logger.warning(
                f"Neo4j连接检查失败: {self.uri}, 错误: {e}, 失败次数: {self.failure_count}"
            )
            return False

    def get_metrics(self) -> Dict[str, Any]:
        """
        获取驱动指标

        Returns:
            指标数据字典
        """
        return {
            **self.metrics,
            "uri": self.uri,
            "is_writer": self.is_writer,
            "status": self.status.value,
            "failure_count": self.failure_count,
            "last_check_time": self.last_check_time.isoformat(),
        }

    def update_metrics(
        self,
        session_created: bool = False,
        session_closed: bool = False,
        transaction_success: bool = False,
        transaction_failed: bool = False,
        query_time_ms: Optional[float] = None,
    ) -> None:
        """
        更新驱动指标

        Args:
            session_created: 是否创建了新会话
            session_closed: 是否关闭了会话
            transaction_success: 事务是否成功
            transaction_failed: 事务是否失败
            query_time_ms: 查询时间(毫秒)
        """
        if session_created:
            self.metrics["total_sessions"] += 1
            self.metrics["active_sessions"] += 1
        if session_closed:
            self.metrics["active_sessions"] = max(0, self.metrics["active_sessions"] - 1)
        if transaction_success:
            self.metrics["successful_transactions"] += 1
        if transaction_failed:
            self.metrics["failed_transactions"] += 1
        if query_time_ms is not None:
            self.metrics["total_queries"] += 1

            # 计算平均查询时间
            total_queries = self.metrics["total_queries"]
            current_avg = self.metrics["average_query_time_ms"]
            self.metrics["total_query_time_ms"] += query_time_ms

            if total_queries > 0:
                new_avg = self.metrics["total_query_time_ms"] / total_queries
                self.metrics["average_query_time_ms"] = new_avg

        self.metrics["last_active"] = datetime.now().isoformat()

    def close(self) -> None:
        """关闭驱动"""
        try:
            self.driver.close()
            logger.info(f"已关闭Neo4j驱动: {self.uri}")
        except Exception as e:
            logger.error(f"关闭Neo4j驱动失败: {self.uri}, 错误: {e}")


class Neo4jConnectionPool:
    """Neo4j连接池管理器"""

    _instance = None
    _lock = threading.RLock()

    def __new__(cls, *args: Any, **kwargs: Any) -> Any:
        with cls._lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(
        self,
        writer_uri: Optional[str] = None,
        reader_uris: Optional[List[str]] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        config: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化Neo4j连接池

        Args:
            writer_uri: 主写入节点URI，默认从环境变量获取
            reader_uris: 只读节点URI列表，默认从环境变量获取
            username: 用户名，默认从环境变量获取
            password: 密码，默认从环境变量获取
            config: 连接配置，默认使用推荐配置
        """
        with self._lock:
            if self._initialized:
                return

            # 从环境变量或参数获取连接信息
            self.writer_uri = writer_uri or os.environ.get(
                "NEO4J_WRITER_URI", "bolt://neo4j-core:7687"
            )

            if reader_uris:
                self.reader_uris = reader_uris
            else:
                # 从环境变量获取读取节点URI列表，格式为逗号分隔的URI列表
                reader_uris_env = os.environ.get("NEO4J_READER_URIS", "")
                if reader_uris_env:
                    self.reader_uris = [uri.strip() for uri in reader_uris_env.split(",")]
                else:
                    # 默认的读取节点
                    self.reader_uris = [
                        "bolt://neo4j-read-replica:7687",
                        "bolt://neo4j-core-1:7687",
                        "bolt://neo4j-core-2:7687",
                    ]

            self.username = username or os.environ.get("NEO4J_USERNAME", "neo4j")
            self.password = password or os.environ.get("NEO4J_PASSWORD", "")
            if not self.password:
                logger.warning("NEO4J_PASSWORD not set — connection will likely fail")

            # 默认连接配置
            self.default_config = {
                "max_connection_pool_size": 50,
                "max_transaction_retry_time": 30,
                "connection_timeout": 15,
                "connection_acquisition_timeout": 60,
                "keep_alive": True,
            }

            # 更新配置
            if config:
                self.default_config.update(config)

            # 驱动实例池
            self.writer_driver = None
            self.reader_drivers = []

            # 驱动状态追踪
            self.driver_status = {}

            # 驱动指标：用于智能驱动选择
            self._driver_metrics: Dict[str, Dict[str, Any]] = {}

            # 驱动失败追踪：用于隔离异常驱动
            self._driver_failure_tracking: Dict[str, Dict[str, Any]] = {}

            # 连接池状态
            self.status = {
                "created_at": datetime.now().isoformat(),
                "last_health_check": None,
                "total_sessions_created": 0,
                "active_sessions": 0,
                "connection_failures": 0,
                "last_writer_failover": None,
            }

            # 创建驱动实例
            self._initialize_drivers()

            # 健康检查线程。`_shutdown_event` 是必要的：原来是 `while True` + daemon 线程，
            # `close()` 不停它，于是每个连接池实例都会留下一个永远每 30 秒刷
            # "恢复读取驱动失败" 的后台线程（测试里表现为日志被刷爆、进程收尾卡住）。
            self.health_check_interval = 30  # 秒
            self._shutdown_event = threading.Event()
            # 受管后台线程：进程级有上限（全量测试里曾累积 30 个健康检查线程），
            # 超出上限则不启动并记录原因——比无声累积到进程被杀诚实。
            from src.core.background import BackgroundWorker

            self._health_worker = BackgroundWorker(
                f"neo4j-pool-health-{id(self):x}",
                self._health_check_loop,
                interval=self.health_check_interval,
            )
            self.health_check_thread = self._health_worker._thread
            if not self._health_worker.started:
                logger.warning(
                    "neo4j pool health check not started: %s",
                    self._health_worker.refused_reason or "unknown reason",
                )

            self._initialized = True
            logger.info("Neo4j连接池初始化完成")

    def _initialize_drivers(self) -> None:
        """初始化所有驱动实例"""
        auth = (self.username, self.password)

        # 初始化写入驱动
        try:
            self.writer_driver = Neo4jDriver(
                self.writer_uri, auth, self.default_config, is_writer=True
            )
            self.driver_status[self.writer_uri] = True
            # 初始化驱动指标
            self._driver_metrics[self.writer_uri] = {
                "active_connections": 0,
                "avg_latency_ms": 0.0,
                "last_success": time.time(),
            }
            # 初始化失败追踪
            self._driver_failure_tracking[self.writer_uri] = {
                "failure_count": 0,
                "last_failure_time": None,
                "is_degraded": False,
                "recovery_time": None,
            }
            logger.info(f"初始化写入驱动成功: {self.writer_uri}")
        except Exception as e:
            self.driver_status[self.writer_uri] = False
            self.status["connection_failures"] += 1
            logger.error(f"初始化写入驱动失败: {self.writer_uri}, 错误: {e}")

        # 初始化读取驱动
        for uri in self.reader_uris:
            try:
                reader_driver = Neo4jDriver(uri, auth, self.default_config, is_writer=False)
                self.reader_drivers.append(reader_driver)
                self.driver_status[uri] = True
                # 初始化驱动指标
                self._driver_metrics[uri] = {
                    "active_connections": 0,
                    "avg_latency_ms": 0.0,
                    "last_success": time.time(),
                }
                # 初始化失败追踪
                self._driver_failure_tracking[uri] = {
                    "failure_count": 0,
                    "last_failure_time": None,
                    "is_degraded": False,
                    "recovery_time": None,
                }
                logger.info(f"初始化读取驱动成功: {uri}")
            except Exception as e:
                self.driver_status[uri] = False
                self.status["connection_failures"] += 1
                logger.error(f"初始化读取驱动失败: {uri}, 错误: {e}")

    def _health_check_loop(self, stop: "threading.Event | None" = None) -> None:
        """健康检查循环，`close()` 或受管 worker 的 stop 置位后退出。"""
        stop = stop if stop is not None else self._shutdown_event
        while not stop.wait(self.health_check_interval):
            try:
                self._perform_health_check()
            except Exception as e:
                logger.error(f"健康检查异常: {e}")

    def _perform_health_check(self) -> None:
        """执行健康检查"""
        logger.debug("执行Neo4j连接池健康检查...")

        # 检查写入驱动
        if self.writer_driver:
            writer_status = self.writer_driver.check_connectivity()
            self.driver_status[self.writer_uri] = writer_status

            if not writer_status and self.writer_driver.status == DriverStatus.FAILED:
                self._handle_writer_failure()

        # 检查读取驱动
        active_readers = []
        for driver in self.reader_drivers:
            reader_status = driver.check_connectivity()
            self.driver_status[driver.uri] = reader_status

            if reader_status or driver.status != DriverStatus.FAILED:
                active_readers.append(driver)

        # 更新读取驱动列表
        self.reader_drivers = active_readers

        # 尝试恢复失败的驱动
        self._try_recover_failed_drivers()

        # 更新健康检查时间
        self.status["last_health_check"] = datetime.now().isoformat()
        logger.debug("Neo4j连接池健康检查完成")

    def _handle_writer_failure(self) -> None:
        """处理写入驱动故障"""
        logger.warning(f"写入驱动故障: {self.writer_uri}")
        self.status["connection_failures"] += 1
        self.status["last_writer_failover"] = datetime.now().isoformat()

        # 从读取驱动中选择一个作为新的写入驱动
        available_readers = [d for d in self.reader_drivers if d.status == DriverStatus.ACTIVE]

        if available_readers:
            # 找到一个可用的读取节点作为新的写入节点
            new_writer = random.choice(available_readers)
            logger.info(f"故障转移: 将 {new_writer.uri} 提升为新的写入驱动")

            # 从读取驱动列表中移除新的写入驱动
            self.reader_drivers = [d for d in self.reader_drivers if d.uri != new_writer.uri]

            # 将原写入驱动添加到恢复列表
            failed_driver = self.writer_driver

            # 设置新的写入驱动
            self.writer_driver = new_writer
            self.writer_driver.is_writer = True

            # 添加原写入驱动到读取列表以便后续恢复
            if failed_driver.status != DriverStatus.FAILED:
                failed_driver.is_writer = False
                self.reader_drivers.append(failed_driver)
        else:
            logger.error("严重错误: 所有Neo4j驱动均不可用!")

    def _try_recover_failed_drivers(self) -> None:
        """尝试恢复失败的驱动"""
        auth = (self.username, self.password)

        # 检查写入驱动是否需要重新创建
        if self.writer_driver is None or self.writer_driver.status == DriverStatus.FAILED:
            try:
                logger.info(f"尝试重新创建写入驱动: {self.writer_uri}")
                self.writer_driver = Neo4jDriver(
                    self.writer_uri, auth, self.default_config, is_writer=True
                )
                self.driver_status[self.writer_uri] = True
                logger.info(f"重新创建写入驱动成功: {self.writer_uri}")
            except Exception as e:
                logger.error(f"重新创建写入驱动失败: {self.writer_uri}, 错误: {e}")

        # 尝试恢复所有配置的读取驱动
        for uri in self.reader_uris:
            # 如果是当前的写入驱动，跳过
            if self.writer_driver and uri == self.writer_driver.uri:
                continue

            # 检查是否已经在读取驱动列表中
            if any(d.uri == uri for d in self.reader_drivers):
                continue

            # 尝试创建新的读取驱动
            try:
                logger.info(f"尝试恢复读取驱动: {uri}")
                reader_driver = Neo4jDriver(uri, auth, self.default_config, is_writer=False)

                if reader_driver.check_connectivity():
                    self.reader_drivers.append(reader_driver)
                    self.driver_status[uri] = True
                    logger.info(f"恢复读取驱动成功: {uri}")
                else:
                    logger.warning(f"恢复读取驱动失败，连接不可用: {uri}")
            except Exception as e:
                logger.error(f"恢复读取驱动异常: {uri}, 错误: {e}")

    def get_session(
        self, mode: ConnectionMode = ConnectionMode.AUTO, database: str = "neo4j"
    ) -> Session:
        """
        获取Neo4j会话

        Args:
            mode: 连接模式
            database: 数据库名称

        Returns:
            Neo4j会话

        Raises:
            ServiceUnavailable: 无可用连接时抛出
        """
        # 更新会话计数
        self.status["total_sessions_created"] += 1
        self.status["active_sessions"] += 1

        # 根据模式选择驱动
        driver = self._select_driver(mode)
        if driver is None:
            raise ServiceUnavailable("没有可用的Neo4j连接")

        # 创建会话并更新指标
        driver.update_metrics(session_created=True)

        # 返回会话，使用自定义会话类包装以便于跟踪
        return ManagedSession(driver, driver.driver.session(database=database), self)

    def _select_by_least_connections(
        self, available_drivers: List[Neo4jDriver]
    ) -> Optional[Neo4jDriver]:
        """
        使用least-connections策略选择驱动

        Args:
            available_drivers: 可用驱动列表

        Returns:
            选择的驱动或None
        """
        if not available_drivers:
            return None

        # 找到活跃连接数最少的驱动
        min_connections = float("inf")
        selected_driver = None

        for driver in available_drivers:
            metrics = self._driver_metrics.get(driver.uri, {})
            active_connections = metrics.get("active_connections", 0)

            if active_connections < min_connections:
                min_connections = active_connections
                selected_driver = driver

        return selected_driver

    def _select_by_latency(self, available_drivers: List[Neo4jDriver]) -> Optional[Neo4jDriver]:
        """
        使用延迟反馈策略选择驱动

        Args:
            available_drivers: 可用驱动列表

        Returns:
            选择的驱动或None
        """
        if not available_drivers:
            return None

        # 找到平均延迟最低的驱动
        min_latency = float("inf")
        selected_driver = None

        for driver in available_drivers:
            metrics = self._driver_metrics.get(driver.uri, {})
            avg_latency = metrics.get("avg_latency_ms", float("inf"))

            if avg_latency < min_latency:
                min_latency = avg_latency
                selected_driver = driver

        return selected_driver

    def _select_driver_smart(self, available_drivers: List[Neo4jDriver]) -> Optional[Neo4jDriver]:
        """
        智能驱动选择：70%权重least-connections + 30%权重latency

        Args:
            available_drivers: 可用驱动列表

        Returns:
            选择的驱动或None
        """
        if not available_drivers:
            return None

        if len(available_drivers) == 1:
            return available_drivers[0]

        # 优先使用least-connections（70%权重）
        lc_driver = self._select_by_least_connections(available_drivers)

        # 随机选择是否使用latency策略（30%概率）
        if random.random() < 0.3:
            latency_driver = self._select_by_latency(available_drivers)
            if latency_driver:
                return latency_driver

        return lc_driver

    def update_driver_metrics(
        self, driver_uri: str, latency_ms: float, success: bool = True
    ) -> None:
        """
        更新驱动指标

        Args:
            driver_uri: 驱动URI
            latency_ms: 响应延迟（毫秒）
            success: 是否成功
        """
        if driver_uri not in self._driver_metrics:
            self._driver_metrics[driver_uri] = {
                "active_connections": 0,
                "avg_latency_ms": 0.0,
                "last_success": time.time(),
            }

        metrics = self._driver_metrics[driver_uri]

        # 更新平均延迟（使用指数移动平均）
        if metrics["avg_latency_ms"] == 0:
            metrics["avg_latency_ms"] = latency_ms
        else:
            # EMA公式：新值 = 0.7 * 旧值 + 0.3 * 新延迟
            metrics["avg_latency_ms"] = 0.7 * metrics["avg_latency_ms"] + 0.3 * latency_ms

        # 更新成功时间
        if success:
            metrics["last_success"] = time.time()
            # 成功时降低失败计数
            if driver_uri in self._driver_failure_tracking:
                self._driver_failure_tracking[driver_uri]["failure_count"] = max(
                    0, self._driver_failure_tracking[driver_uri]["failure_count"] - 1
                )
                # 如果恢复，解除DEGRADED状态
                if self._driver_failure_tracking[driver_uri]["is_degraded"]:
                    self._driver_failure_tracking[driver_uri]["is_degraded"] = False
                    self._driver_failure_tracking[driver_uri]["recovery_time"] = time.time()
                    logger.info(f"驱动 {driver_uri} 已恢复正常")
        else:
            # 记录失败
            if driver_uri in self._driver_failure_tracking:
                failure_tracking = self._driver_failure_tracking[driver_uri]
                failure_tracking["failure_count"] += 1
                failure_tracking["last_failure_time"] = time.time()

                # 连续3次失败后标记为DEGRADED
                if failure_tracking["failure_count"] >= 3 and not failure_tracking["is_degraded"]:
                    failure_tracking["is_degraded"] = True
                    logger.warning(f"驱动 {driver_uri} 标记为DEGRADED状态，将在30秒后重试")

    def _check_degraded_drivers_recovery(self) -> None:
        """
        检查DEGRADED驱动是否可以恢复（30秒后重试）
        """
        current_time = time.time()

        for driver_uri, tracking in self._driver_failure_tracking.items():
            if tracking["is_degraded"] and tracking["last_failure_time"]:
                # 检查是否超过30秒
                if current_time - tracking["last_failure_time"] >= 30:
                    logger.info(f"尝试恢复DEGRADED驱动: {driver_uri}")
                    # 重置失败计数，允许重新尝试
                    tracking["failure_count"] = 0
                    tracking["last_failure_time"] = None

    def _select_driver(self, mode: ConnectionMode) -> Optional[Neo4jDriver]:
        """
        根据模式选择合适的驱动

        Args:
            mode: 连接模式

        Returns:
            选择的Neo4j驱动
        """
        # 定期检查DEGRADED驱动的恢复
        self._check_degraded_drivers_recovery()

        if mode == ConnectionMode.READ_WRITE or (
            mode == ConnectionMode.AUTO and not self.reader_drivers
        ):
            return self.writer_driver

        if mode == ConnectionMode.READ_ONLY:
            # 选择一个可用的读取驱动
            available_readers = [
                d
                for d in self.reader_drivers
                if d.status == DriverStatus.ACTIVE
                and not self._driver_failure_tracking.get(d.uri, {}).get("is_degraded", False)
            ]

            if not available_readers:
                # 如果没有完全健康的驱动，尝试使用DEGRADED但仍然活跃的驱动
                available_readers = [
                    d for d in self.reader_drivers if d.status == DriverStatus.ACTIVE
                ]

            if available_readers:
                # 使用智能选择策略
                selected = self._select_driver_smart(available_readers)
                if selected:
                    return selected

            # 没有可用的读取驱动，使用写入驱动
            logger.warning("没有可用的读取驱动，使用写入驱动作为备选")
            return self.writer_driver

        # 自动模式 - 智能选择
        available_readers = [
            d
            for d in self.reader_drivers
            if d.status == DriverStatus.ACTIVE
            and not self._driver_failure_tracking.get(d.uri, {}).get("is_degraded", False)
        ]

        if not available_readers:
            available_readers = [d for d in self.reader_drivers if d.status == DriverStatus.ACTIVE]

        if available_readers:
            selected = self._select_driver_smart(available_readers)
            if selected:
                return selected

        return self.writer_driver

    def get_metrics(self) -> Dict[str, Any]:
        """
        获取连接池指标

        Returns:
            连接池指标数据
        """
        metrics = {
            "pool_status": self.status,
            "writer_driver": self.writer_driver.get_metrics() if self.writer_driver else None,
            "reader_drivers": [d.get_metrics() for d in self.reader_drivers],
            "driver_status": self.driver_status,
        }
        return metrics

    def close(self) -> None:
        """关闭所有连接并停止健康检查线程"""
        logger.info("关闭Neo4j连接池...")

        event = getattr(self, "_shutdown_event", None)
        if event is not None:
            event.set()
        worker = getattr(self, "_health_worker", None)
        if worker is not None:
            # Stops the poll loop and removes it from the process-wide registry, so a pool that is
            # constructed and closed repeatedly cannot pin the worker cap.
            worker.stop(timeout=5)
        thread = getattr(self, "health_check_thread", None)
        if thread is not None and thread.is_alive():
            thread.join(timeout=5)

        # 关闭写入驱动
        if self.writer_driver:
            self.writer_driver.close()

        # 关闭所有读取驱动
        for driver in self.reader_drivers:
            driver.close()

        logger.info("Neo4j连接池已关闭")


class ManagedSession:
    """
    托管会话类，封装Neo4j会话，提供指标收集和错误处理

    确保会话在使用后正确关闭，防止资源泄漏
    """

    def __init__(self, driver: Neo4jDriver, session: Session, pool: Neo4jConnectionPool) -> None:
        """
        初始化托管会话

        Args:
            driver: Neo4j驱动实例
            session: Neo4j会话
            pool: 连接池引用
        """
        self.driver = driver
        self.session = session
        self.pool = pool
        self.closed = False
        # 记录创建跟踪
        logger.debug(f"创建托管会话: {id(self)}")

    def run(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Any:
        """
        执行查询

        Args:
            query: Cypher查询
            parameters: 查询参数
            **kwargs: 其他参数

        Returns:
            查询结果
        """
        start_time = time.time()
        try:
            result = self.session.run(query, parameters, **kwargs)
            query_time_ms = (time.time() - start_time) * 1000
            self.driver.update_metrics(query_time_ms=query_time_ms)
            return result
        except Exception as e:
            query_time_ms = (time.time() - start_time) * 1000
            self.driver.update_metrics(query_time_ms=query_time_ms, transaction_failed=True)
            raise

    def begin_transaction(self, **kwargs: Any) -> Transaction:
        """
        开始事务

        Args:
            **kwargs: 事务参数

        Returns:
            Neo4j事务
        """
        return ManagedTransaction(self.session.begin_transaction(**kwargs), self.driver)

    def read_transaction(self, func: Callable, *args: Any, **kwargs: Any) -> Any:
        """
        在读事务中执行函数

        Args:
            func: 要执行的函数
            *args: 函数位置参数
            **kwargs: 函数关键字参数

        Returns:
            函数返回值
        """
        start_time = time.time()
        try:
            result = self.session.read_transaction(func, *args, **kwargs)
            query_time_ms = (time.time() - start_time) * 1000
            self.driver.update_metrics(query_time_ms=query_time_ms, transaction_success=True)
            return result
        except Exception as e:
            query_time_ms = (time.time() - start_time) * 1000
            self.driver.update_metrics(query_time_ms=query_time_ms, transaction_failed=True)
            raise

    def write_transaction(self, func: Callable, *args: Any, **kwargs: Any) -> Any:
        """
        在写事务中执行函数

        Args:
            func: 要执行的函数
            *args: 函数位置参数
            **kwargs: 函数关键字参数

        Returns:
            函数返回值
        """
        if not self.driver.is_writer:
            logger.warning("在只读驱动上尝试写事务，将转发到写入驱动")
            # 尝试从池中获取写入会话
            with self.pool.get_session(mode=ConnectionMode.READ_WRITE) as write_session:
                return write_session.write_transaction(func, *args, **kwargs)

        start_time = time.time()
        try:
            result = self.session.write_transaction(func, *args, **kwargs)
            query_time_ms = (time.time() - start_time) * 1000
            self.driver.update_metrics(query_time_ms=query_time_ms, transaction_success=True)
            return result
        except Exception as e:
            query_time_ms = (time.time() - start_time) * 1000
            self.driver.update_metrics(query_time_ms=query_time_ms, transaction_failed=True)
            raise

    def close(self) -> None:
        """
        关闭会话，确保资源被释放

        此方法是幂等的，可以安全地多次调用
        """
        if not self.closed:
            try:
                self.session.close()
                logger.debug(f"关闭托管会话: {id(self)}")
            except Exception as e:
                logger.error(f"关闭会话时出错: {e}")
            finally:
                self.driver.update_metrics(session_closed=True)
                self.pool.status["active_sessions"] = max(
                    0, self.pool.status["active_sessions"] - 1
                )
                self.closed = True

    def __enter__(self) -> Any:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        """析构函数，确保会话被关闭"""
        self.close()


class ManagedTransaction:
    """
    托管事务，封装Neo4j事务并收集指标

    确保事务在完成后被正确提交或回滚，防止资源泄漏
    """

    def __init__(self, tx: Transaction, driver: Neo4jDriver) -> None:
        """
        初始化托管事务

        Args:
            tx: Neo4j事务
            driver: Neo4j驱动实例
        """
        self.tx = tx
        self.driver = driver
        self.closed = False
        logger.debug(f"创建托管事务: {id(self)}")

    def run(self, query: str, parameters: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Any:
        """
        在事务中执行查询

        Args:
            query: Cypher查询
            parameters: 查询参数
            **kwargs: 其他参数

        Returns:
            查询结果
        """
        start_time = time.time()
        try:
            result = self.tx.run(query, parameters, **kwargs)
            query_time_ms = (time.time() - start_time) * 1000
            self.driver.update_metrics(query_time_ms=query_time_ms)
            return result
        except Exception as e:
            query_time_ms = (time.time() - start_time) * 1000
            self.driver.update_metrics(query_time_ms=query_time_ms, transaction_failed=True)
            raise

    def commit(self) -> None:
        """
        提交事务

        如果提交失败，自动尝试回滚
        """
        if self.closed:
            logger.warning("尝试提交已关闭的事务")
            return

        try:
            self.tx.commit()
            self.driver.update_metrics(transaction_success=True)
            self.closed = True
            logger.debug(f"事务提交成功: {id(self)}")
        except Exception as e:
            logger.error(f"事务提交失败: {e}")
            self.driver.update_metrics(transaction_failed=True)
            # 尝试回滚
            try:
                self.rollback()
            except Exception:
                pass  # 已经尝试了回滚，忽略异常
            raise

    def rollback(self) -> None:
        """
        回滚事务

        此方法是幂等的，可以安全地多次调用
        """
        if self.closed:
            logger.warning("尝试回滚已关闭的事务")
            return

        try:
            self.tx.rollback()
            logger.debug(f"事务回滚成功: {id(self)}")
        except Exception as e:
            logger.error(f"事务回滚失败: {e}")
        finally:
            self.driver.update_metrics(transaction_failed=True)
            self.closed = True

    def __enter__(self) -> Any:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """
        上下文管理器退出方法

        异常情况下回滚事务，正常情况下提交事务
        """
        if self.closed:
            return

        if exc_type:
            # 发生异常，回滚事务
            self.rollback()
        else:
            # 正常退出，提交事务
            try:
                self.commit()
            except Exception:
                # 提交失败，尝试回滚
                self.rollback()
                raise

    def __del__(self) -> None:
        """
        析构函数，确保事务被关闭

        如果事务既没有提交也没有回滚，则尝试回滚
        """
        if not self.closed:
            logger.warning(f"事务在垃圾回收时仍未关闭: {id(self)}")
            try:
                self.rollback()
            except Exception:
                pass  # 忽略异常，尽最大努力释放资源


# 使用示例
if __name__ == "__main__":
    # 初始化连接池
    pool = Neo4jConnectionPool()

    try:
        # 执行读操作
        with pool.get_session(mode=ConnectionMode.READ_ONLY) as session:
            result = session.run("MATCH (n:Entity) RETURN count(n) AS count")
            count = result.single()["count"]
            print(f"实体数量: {count}")

        # 执行写操作
        with pool.get_session(mode=ConnectionMode.READ_WRITE) as session:
            result = session.run(
                "MERGE (e:Entity {id: $id}) SET e.name = $name RETURN e",
                {"id": "test-entity", "name": "测试实体"},
            )
            entity = result.single()["e"]
            print(f"创建的实体: {entity}")

        # 获取连接池指标
        metrics = pool.get_metrics()
        print(json.dumps(metrics, indent=2))

    finally:
        # 关闭连接池
        pool.close()
