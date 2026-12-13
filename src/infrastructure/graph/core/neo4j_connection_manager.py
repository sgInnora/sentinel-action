"""
Neo4j连接池管理器

提供Neo4j图数据库的连接池管理、自动重试和读写分离功能。
此模块用于生产环境，优化资源使用和提高性能。
"""

import logging
import os
import random
import threading
import time
from collections.abc import Callable
from typing import Any, Dict, List, Optional, TypeVar, Union


# 导入Neo4j驱动
try:
    from neo4j import Driver, GraphDatabase, Session, Transaction

    NEO4J_AVAILABLE = True
except ImportError:
    NEO4J_AVAILABLE = False

# 配置日志
logger = logging.getLogger(__name__)

# 定义泛型类型变量
T = TypeVar("T")


class Neo4jConnectionManager:
    """
    Neo4j连接池管理器

    提供连接池管理、自动重试和读写分离功能。
    支持多数据库和多节点配置。
    """

    # 单例模式
    _instance = None
    _lock = threading.Lock()

    def __new__(cls, *args: Any, **kwargs: Any) -> Any:
        """实现单例模式"""
        with cls._lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(
        self,
        write_uri: Optional[str] = None,
        read_uris: Optional[List[str]] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        database: Optional[str] = None,
        config: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化Neo4j连接池管理器

        Args:
            write_uri: 写节点URI
            read_uris: 读节点URI列表
            username: 用户名
            password: 密码
            database: 数据库名称
            config: 连接配置
        """
        # 避免重复初始化
        if self._initialized:
            return

        # 从环境变量或参数获取连接信息
        self.write_uri = (
            write_uri
            or os.environ.get("NEO4J_WRITE_URI")
            or os.environ.get("NEO4J_URI", "bolt://192.168.80.2:7687")
        )
        self.read_uris = read_uris or self._parse_read_uris() or [self.write_uri]
        self.username = username or os.environ.get("NEO4J_USERNAME", "neo4j")
        self.password = password or os.environ.get("NEO4J_PASSWORD", "")
        if not self.password:
            logger.warning("NEO4J_PASSWORD not set — connection will likely fail")
        self.database = database or os.environ.get("NEO4J_DATABASE", "neo4j")

        # 默认配置
        self.config = {
            "max_connection_pool_size": 50,  # 连接池大小
            "max_transaction_retry_time": 30,  # 事务重试时间（秒）
            "connection_timeout": 30,  # 连接超时时间（秒）
            "connection_acquisition_timeout": 60,  # 连接获取超时（秒）
            "keep_alive": True,  # 保持连接活跃
        }

        # 更新配置
        if config:
            self.config.update(config)

        # 驱动实例
        self.write_driver = None
        self.read_drivers = []

        # 读节点索引（用于负载均衡）
        self.read_index = 0

        # 连接状态监控
        self.connection_status = {
            "write": False,
            "read": [False] * len(self.read_uris),
            "last_check": 0,
        }

        # 连接池统计
        self.stats = {
            "write_sessions_created": 0,
            "read_sessions_created": 0,
            "successful_transactions": 0,
            "failed_transactions": 0,
            "retried_transactions": 0,
        }

        # 初始化连接
        self._connect_all()

        # 启动健康检查线程
        self._start_health_check()

        self._initialized = True
        logger.info(
            f"Neo4j连接池管理器初始化完成: 写节点={self.write_uri}, 读节点数量={len(self.read_uris)}"
        )

    def _parse_read_uris(self) -> List[str]:
        """
        从环境变量解析读节点URI列表

        Returns:
            读节点URI列表
        """
        read_uris_env = os.environ.get("NEO4J_READ_URIS", "")
        if read_uris_env:
            return [uri.strip() for uri in read_uris_env.split(",") if uri.strip()]
        return []

    def _connect_all(self) -> None:
        """
        连接所有Neo4j节点
        """
        if not NEO4J_AVAILABLE:
            logger.error("Neo4j Python驱动未安装，请使用pip install neo4j")
            return

        # 连接写节点
        try:
            self.write_driver = GraphDatabase.driver(
                self.write_uri, auth=(self.username, self.password), **self.config
            )
            # 验证连接
            with self.write_driver.session(database=self.database) as session:
                session.run("RETURN 1")
            self.connection_status["write"] = True
            logger.info(f"成功连接到Neo4j写节点: {self.write_uri}")
        except Exception as e:
            logger.error(f"连接Neo4j写节点失败: {e}")
            self.connection_status["write"] = False

        # 连接读节点
        self.read_drivers = []
        for i, uri in enumerate(self.read_uris):
            try:
                driver = GraphDatabase.driver(
                    uri, auth=(self.username, self.password), **self.config
                )
                # 验证连接
                with driver.session(database=self.database) as session:
                    session.run("RETURN 1")
                self.read_drivers.append(driver)
                self.connection_status["read"][i] = True
                logger.info(f"成功连接到Neo4j读节点{i + 1}: {uri}")
            except Exception as e:
                logger.error(f"连接Neo4j读节点{i + 1}失败: {e}")
                self.connection_status["read"][i] = False

    def _start_health_check(self) -> None:
        """
        启动健康检查线程

        定期检查连接状态并尝试重新连接失败的节点
        增加了退出机制，在连接池关闭时可以正确终止
        """

        def health_check_task() -> None:
            logger.info("Neo4j连接健康检查线程已启动")
            while self._initialized:  # 使用_initialized作为线程运行标志
                try:
                    # 检查写节点
                    if self.write_driver:
                        try:
                            with self.write_driver.session(database=self.database) as session:
                                session.run("RETURN 1")
                            self.connection_status["write"] = True
                        except Exception:
                            logger.warning(f"写节点连接检查失败: {self.write_uri}")
                            self.connection_status["write"] = False
                            # 尝试重新连接
                            try:
                                if self.write_driver:
                                    self.write_driver.close()
                                self.write_driver = GraphDatabase.driver(
                                    self.write_uri,
                                    auth=(self.username, self.password),
                                    **self.config,
                                )
                                with self.write_driver.session(database=self.database) as session:
                                    session.run("RETURN 1")
                                self.connection_status["write"] = True
                                logger.info(f"成功重新连接到写节点: {self.write_uri}")
                            except Exception as e:
                                logger.error(f"重新连接写节点失败: {e}")

                    # 检查读节点
                    for i, driver in enumerate(self.read_drivers):
                        # 如果连接池已关闭，提前退出
                        if not self._initialized:
                            break

                        try:
                            with driver.session(database=self.database) as session:
                                session.run("RETURN 1")
                            self.connection_status["read"][i] = True
                        except Exception:
                            logger.warning(f"读节点{i + 1}连接检查失败: {self.read_uris[i]}")
                            self.connection_status["read"][i] = False
                            # 尝试重新连接
                            try:
                                if driver:
                                    driver.close()
                                new_driver = GraphDatabase.driver(
                                    self.read_uris[i],
                                    auth=(self.username, self.password),
                                    **self.config,
                                )
                                with new_driver.session(database=self.database) as session:
                                    session.run("RETURN 1")
                                self.read_drivers[i] = new_driver
                                self.connection_status["read"][i] = True
                                logger.info(f"成功重新连接到读节点{i + 1}: {self.read_uris[i]}")
                            except Exception as e:
                                logger.error(f"重新连接读节点{i + 1}失败: {e}")

                    self.connection_status["last_check"] = time.time()

                except Exception as e:
                    logger.error(f"健康检查任务出错: {e}")

                # 如果连接池已关闭，退出循环
                if not self._initialized:
                    logger.info("连接池已关闭，健康检查线程退出")
                    break

                # 等待60秒
                for _ in range(60):  # 分解等待时间，便于更快响应关闭信号
                    if not self._initialized:
                        break
                    time.sleep(1)

            logger.info("Neo4j健康检查线程已终止")

        # 创建并启动线程
        health_thread = threading.Thread(target=health_check_task, daemon=True)
        health_thread.start()
        logger.info("Neo4j连接健康检查线程已启动")

    def get_write_session(self) -> Session:
        """
        获取写会话

        Returns:
            Neo4j会话

        Raises:
            Exception: 如果无法获取会话
        """
        if not self.write_driver:
            raise Exception("Neo4j写节点未连接")

        session = self.write_driver.session(database=self.database)
        self.stats["write_sessions_created"] += 1
        return session

    def get_read_session(self) -> Session:
        """
        获取读会话（使用轮询负载均衡）

        Returns:
            Neo4j会话

        Raises:
            Exception: 如果无法获取会话
        """
        if not self.read_drivers:
            raise Exception("Neo4j读节点未连接")

        # 查找可用的读驱动
        available_drivers = []
        for i, status in enumerate(self.connection_status["read"]):
            if status and i < len(self.read_drivers):
                available_drivers.append(i)

        if not available_drivers:
            logger.warning("所有读节点不可用，尝试使用写节点")
            return self.get_write_session()

        # 轮询选择读驱动
        self.read_index = (self.read_index + 1) % len(available_drivers)
        driver_index = available_drivers[self.read_index]

        session = self.read_drivers[driver_index].session(database=self.database)
        self.stats["read_sessions_created"] += 1
        return session

    def execute_read(self, func: Callable[[Session], T], max_retries: int = 3, **kwargs: Any) -> T:
        """
        执行读操作

        Args:
            func: 读操作函数，接收会话作为参数
            max_retries: 最大重试次数
            **kwargs: 传递给读操作函数的参数

        Returns:
            函数返回值

        Raises:
            Exception: 如果操作失败且达到最大重试次数
        """
        return self._execute_with_retry(
            lambda: self._execute_read_internal(func, **kwargs), max_retries
        )

    def _execute_read_internal(self, func: Callable[[Session], T], **kwargs: Any) -> T:
        """
        内部执行读操作

        Args:
            func: 读操作函数
            **kwargs: 传递给读操作函数的参数

        Returns:
            函数返回值
        """
        with self.get_read_session() as session:
            return func(session, **kwargs)

    def execute_write(self, func: Callable[[Session], T], max_retries: int = 3, **kwargs: Any) -> T:
        """
        执行写操作

        Args:
            func: 写操作函数，接收会话作为参数
            max_retries: 最大重试次数
            **kwargs: 传递给写操作函数的参数

        Returns:
            函数返回值

        Raises:
            Exception: 如果操作失败且达到最大重试次数
        """
        return self._execute_with_retry(
            lambda: self._execute_write_internal(func, **kwargs), max_retries
        )

    def _execute_write_internal(self, func: Callable[[Session], T], **kwargs: Any) -> T:
        """
        内部执行写操作

        Args:
            func: 写操作函数
            **kwargs: 传递给写操作函数的参数

        Returns:
            函数返回值
        """
        with self.get_write_session() as session:
            return func(session, **kwargs)

    def execute_transaction(
        self, mode: str, func: Callable[[Transaction], T], max_retries: int = 3, **kwargs: Any
    ) -> T:
        """
        执行事务

        Args:
            mode: 事务模式 ("read" or "write")
            func: 事务函数，接收事务对象作为参数
            max_retries: 最大重试次数
            **kwargs: 传递给事务函数的参数

        Returns:
            函数返回值

        Raises:
            Exception: 如果操作失败且达到最大重试次数
        """
        if mode not in ["read", "write"]:
            raise ValueError("事务模式必须是'read'或'write'")

        return self._execute_with_retry(
            lambda: self._execute_transaction_internal(mode, func, **kwargs), max_retries
        )

    def _execute_transaction_internal(
        self, mode: str, func: Callable[[Transaction], T], **kwargs: Any
    ) -> T:
        """
        内部执行事务

        增强的会话和事务管理，确保资源正确释放

        Args:
            mode: 事务模式 ("read" or "write")
            func: 事务函数
            **kwargs: 传递给事务函数的参数

        Returns:
            函数返回值

        Raises:
            Exception: 事务执行失败时抛出
        """
        session = None
        result = None
        try:
            # 获取会话
            if mode == "read":
                session = self.get_read_session()
                result = session.read_transaction(func, **kwargs)
            else:
                session = self.get_write_session()
                result = session.write_transaction(func, **kwargs)

            self.stats["successful_transactions"] += 1
            return result

        except Exception as e:
            self.stats["failed_transactions"] += 1
            logger.error(f"执行{mode}事务失败: {e}")
            raise

        finally:
            # 确保会话始终被关闭，即使在异常情况下
            if session:
                try:
                    session.close()
                    logger.debug("事务完成后关闭会话")
                except Exception as close_error:
                    logger.error(f"关闭会话时出错: {close_error}")

    def _execute_with_retry(self, operation: Callable[[], T], max_retries: int) -> T:
        """
        使用重试机制执行操作

        Args:
            operation: 要执行的操作
            max_retries: 最大重试次数

        Returns:
            操作返回值

        Raises:
            Exception: 如果操作失败且达到最大重试次数
        """
        attempt = 0
        last_error = None

        while attempt < max_retries:
            try:
                if attempt > 0:
                    self.stats["retried_transactions"] += 1
                return operation()

            except Exception as e:
                last_error = e
                attempt += 1

                # 指数退避（加随机抖动）
                wait_time = (0.5 * (2**attempt)) + (random.random() * 0.5)

                # 如果是最后一次尝试，则记录错误
                if attempt == max_retries:
                    logger.error(f"操作失败，达到最大重试次数({max_retries}): {e}")
                else:
                    logger.warning(
                        f"操作失败({attempt}/{max_retries})，{wait_time:.2f}秒后重试: {e}"
                    )
                    time.sleep(wait_time)

        # 达到最大重试次数，抛出最后一个错误
        raise last_error

    def run_cypher_query(
        self, query: str, params: Optional[Dict[str, Any]] = None, read_only: bool = True
    ) -> List[Dict[str, Any]]:
        """
        执行Cypher查询

        Args:
            query: Cypher查询
            params: 查询参数
            read_only: 是否为只读查询

        Returns:
            查询结果列表
        """
        mode = "read" if read_only else "write"

        def _run_query(tx: Any) -> Any:
            result = tx.run(query, params or {})
            return [record.data() for record in result]

        return self.execute_transaction(mode, _run_query)

    def batch_operation(
        self, operations: List[Dict[str, Any]], batch_size: int = 1000
    ) -> List[Any]:
        """
        批量执行操作

        Args:
            operations: 操作列表，每个操作是一个包含query和params的字典
            batch_size: 批处理大小

        Returns:
            执行结果列表
        """
        results = []
        total_operations = len(operations)

        for i in range(0, total_operations, batch_size):
            batch = operations[i : i + batch_size]
            batch_results = self._execute_batch(batch)
            results.extend(batch_results)

            # 日志记录批处理进度
            progress = min(100, (i + len(batch)) / total_operations * 100)
            logger.info(f"批处理进度: {progress:.1f}% ({i + len(batch)}/{total_operations})")

        return results

    def _execute_batch(self, batch: List[Dict[str, Any]]) -> List[Any]:
        """
        执行批处理

        Args:
            batch: 批处理操作列表

        Returns:
            执行结果列表
        """

        def _run_batch(tx: Any) -> Any:
            results = []
            for op in batch:
                query = op.get("query")
                params = op.get("params", {})
                result = tx.run(query, params)

                # 根据操作类型处理结果
                op_type = op.get("type", "query")
                if op_type == "query":
                    results.append([record.data() for record in result])
                elif op_type == "update":
                    results.append(result.consume().counters)
                else:
                    results.append(result)
            return results

        return self.execute_transaction("write", _run_batch)

    def get_stats(self) -> Dict[str, Any]:
        """
        获取连接池统计信息

        Returns:
            统计信息字典
        """
        stats = self.stats.copy()
        stats["connection_status"] = self.connection_status.copy()
        stats["write_uri"] = self.write_uri
        stats["read_uris"] = self.read_uris
        stats["database"] = self.database

        # 获取连接池状态
        if self.write_driver:
            try:
                # 由于Neo4j驱动API限制，这里只能获取有限的连接信息
                stats["write_driver_info"] = {
                    "encrypted": self.write_driver._encrypted,
                    "uri": self.write_driver._address.host_port(),
                    "pool_config": {"max_size": self.config.get("max_connection_pool_size")},
                }
            except Exception:
                stats["write_driver_info"] = "无法获取"

        return stats

    def close(self) -> None:
        """
        关闭所有连接并停止健康检查线程

        确保所有Neo4j资源被正确释放，防止内存泄漏
        """
        # 标记关闭状态，通知健康检查线程停止
        self._initialized = False

        # 关闭写驱动
        if self.write_driver:
            try:
                self.write_driver.close()
                logger.info(f"已关闭Neo4j写节点连接: {self.write_uri}")
            except Exception as e:
                logger.error(f"关闭Neo4j写节点连接失败: {e}")

        # 关闭读驱动
        for i, driver in enumerate(self.read_drivers):
            try:
                driver.close()
                logger.info(f"已关闭Neo4j读节点{i + 1}连接: {self.read_uris[i]}")
            except Exception as e:
                logger.error(f"关闭Neo4j读节点{i + 1}连接失败: {e}")

        # 清空驱动列表，帮助垃圾收集器
        self.write_driver = None
        self.read_drivers = []

        logger.info("已关闭所有Neo4j连接")

    def __del__(self) -> None:
        """析构函数，确保连接被关闭（静默，避免logging I/O error）"""
        try:
            if getattr(self, "_initialized", False):
                self._initialized = False
                if getattr(self, "write_driver", None):
                    self.write_driver.close()
                    self.write_driver = None
                for driver in getattr(self, "read_drivers", []):
                    driver.close()
                self.read_drivers = []
        except Exception:
            pass


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    )

    import os

    # 创建连接管理器
    manager = Neo4jConnectionManager(
        write_uri=os.environ.get("NEO4J_WRITE_URI", "bolt://localhost:7687"),
        read_uris=[os.environ.get("NEO4J_READ_URI", "bolt://localhost:7687")],
        username=os.environ.get("NEO4J_USERNAME", "neo4j"),
        password=os.environ.get("NEO4J_PASSWORD", ""),
        database=os.environ.get("NEO4J_DATABASE", "neo4j"),
        config={"max_connection_pool_size": 20},
    )

    try:
        # 示例1: 执行读操作
        def get_entity_count(session: Any) -> Any:
            result = session.run("MATCH (n:Entity) RETURN count(n) as count")
            return result.single()["count"]

        count = manager.execute_read(get_entity_count)
        print(f"实体数量: {count}")

        # 示例2: 执行写操作
        def add_test_entity(session: Any) -> Any:
            result = session.run(
                "CREATE (e:Entity {id: $id, name: $name, entity_type: $type}) RETURN e.id",
                {"id": "test-001", "name": "Test Entity", "type": "TEST"},
            )
            return result.single()[0]

        entity_id = manager.execute_write(add_test_entity)
        print(f"已添加实体: {entity_id}")

        # 示例3: 执行读事务
        def get_entity_by_id(tx: Any, entity_id: Any) -> Any:
            result = tx.run("MATCH (e:Entity {id: $id}) RETURN e", {"id": entity_id})
            record = result.single()
            return record[0] if record else None

        entity = manager.execute_transaction("read", get_entity_by_id, entity_id=entity_id)
        print(f"查询实体: {entity}")

        # 示例4: 批量操作
        operations = [
            {
                "query": "CREATE (e:Entity {id: $id, name: $name, entity_type: $type}) RETURN e.id",
                "params": {"id": f"batch-{i}", "name": f"Batch Entity {i}", "type": "BATCH"},
                "type": "query",
            }
            for i in range(5)
        ]

        batch_results = manager.batch_operation(operations, batch_size=2)
        print(f"批量操作结果: {batch_results}")

        # 示例5: 获取统计信息
        stats = manager.get_stats()
        print(f"连接池统计: {stats}")

    finally:
        # 关闭连接
        manager.close()
