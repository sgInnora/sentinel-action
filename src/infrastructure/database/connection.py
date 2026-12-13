"""
数据库连接管理模块

提供数据库连接池和会话管理功能。
"""

import logging
import random
import time
from collections.abc import Generator
from contextlib import contextmanager
from typing import Any, Optional

from sqlalchemy import create_engine, event
from sqlalchemy.exc import DisconnectionError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session, scoped_session, sessionmaker
from sqlalchemy.pool import QueuePool

from .config import (
    DATABASE_MAX_OVERFLOW,
    DATABASE_POOL_PRE_PING,
    DATABASE_POOL_RECYCLE,
    DATABASE_POOL_SIZE,
    DATABASE_TIMEOUT,
    DATABASE_URL,
    ENABLE_QUERY_MONITORING,
    ENABLE_READ_REPLICAS,
    READ_REPLICA_URLS,
    SLOW_QUERY_THRESHOLD_MS,
)


logger = logging.getLogger(__name__)


class DatabaseConnection:
    """数据库连接管理类，提供连接池和会话创建功能"""

    _instance = None
    _write_engine = None
    _read_engines = []
    _session_factory = None
    _connected = False

    def __new__(cls) -> Any:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialize()
        return cls._instance

    def _initialize(self) -> None:
        """初始化数据库连接和会话工厂，连接失败时优雅降级"""
        try:
            self._create_engines()
            # 验证连接可用
            with self._write_engine.connect() as conn:
                conn.execute(__import__("sqlalchemy").text("SELECT 1"))
            self._setup_session_factory()
            self._setup_engine_events()
            self._connected = True
            logger.info("数据库连接已初始化")
        except Exception as e:
            self._connected = False
            logger.warning(f"数据库连接初始化失败(将以离线模式运行): {e}")
            # 仍然设置session factory以避免AttributeError，但标记为未连接
            if self._write_engine is not None:
                try:
                    self._setup_session_factory()
                except Exception:
                    pass

    def _create_engines(self) -> None:
        """创建主写入引擎和只读副本引擎"""
        # 创建主写入引擎
        self._write_engine = create_engine(
            DATABASE_URL,
            poolclass=QueuePool,
            pool_size=DATABASE_POOL_SIZE,
            max_overflow=DATABASE_MAX_OVERFLOW,
            pool_recycle=DATABASE_POOL_RECYCLE,
            pool_pre_ping=DATABASE_POOL_PRE_PING,
            pool_timeout=DATABASE_TIMEOUT,
            echo=False,  # 生产环境应设为False
        )

        # 创建只读副本引擎（如果配置了）
        if ENABLE_READ_REPLICAS and READ_REPLICA_URLS:
            for url in READ_REPLICA_URLS:
                if url:  # 跳过空字符串
                    read_engine = create_engine(
                        url,
                        poolclass=QueuePool,
                        pool_size=DATABASE_POOL_SIZE // 2,  # 读取副本使用较小的连接池
                        max_overflow=DATABASE_MAX_OVERFLOW // 2,
                        pool_recycle=DATABASE_POOL_RECYCLE,
                        pool_pre_ping=DATABASE_POOL_PRE_PING,
                        pool_timeout=DATABASE_TIMEOUT,
                        echo=False,
                    )
                    self._read_engines.append(read_engine)
                    logger.info(f"创建读取副本引擎: {url}")

    def _setup_session_factory(self) -> None:
        """设置会话工厂"""
        self._session_factory = scoped_session(
            sessionmaker(autocommit=False, autoflush=False, bind=self._write_engine)
        )

    def _setup_engine_events(self) -> None:
        """设置引擎事件监听器"""

        # 监听写入引擎的连接事件
        @event.listens_for(self._write_engine, "connect")
        def connect(dbapi_connection: Any, connection_record: Any) -> None:
            logger.debug("数据库连接已建立")

        @event.listens_for(self._write_engine, "checkout")
        def checkout(dbapi_connection: Any, connection_record: Any, connection_proxy: Any) -> None:
            connection_record.info["checkout_time"] = time.time()

        @event.listens_for(self._write_engine, "checkin")
        def checkin(dbapi_connection: Any, connection_record: Any) -> None:
            checkout_time = connection_record.info.get("checkout_time")
            if checkout_time is not None:
                connection_duration = time.time() - checkout_time
                if connection_duration > DATABASE_TIMEOUT * 0.8:
                    logger.warning(f"数据库连接使用时间过长: {connection_duration:.2f}秒")

        # 监听查询执行（用于性能监控）
        if ENABLE_QUERY_MONITORING:

            @event.listens_for(self._write_engine, "before_cursor_execute")
            def before_cursor_execute(
                conn: Any,
                cursor: Any,
                statement: Any,
                parameters: Any,
                context: Any,
                executemany: Any,
            ) -> None:
                conn.info.setdefault("query_start_time", []).append(time.time())

            @event.listens_for(self._write_engine, "after_cursor_execute")
            def after_cursor_execute(
                conn: Any,
                cursor: Any,
                statement: Any,
                parameters: Any,
                context: Any,
                executemany: Any,
            ) -> None:
                total_time = time.time() - conn.info["query_start_time"].pop()
                if total_time * 1000 > SLOW_QUERY_THRESHOLD_MS:
                    logger.warning(f"慢查询检测 ({total_time * 1000:.2f}ms): {statement}")

    def get_session(self) -> Session:
        """获取数据库会话"""
        return self._session_factory()

    def get_read_engine(self) -> Optional:
        """获取只读引擎（随机选择一个副本）"""
        if self._read_engines:
            return random.choice(self._read_engines)
        return self._write_engine  # 如果没有读取副本，则返回主引擎

    def dispose(self) -> None:
        """释放所有数据库连接"""
        if self._write_engine:
            self._write_engine.dispose()

        for engine in self._read_engines:
            engine.dispose()

        logger.info("数据库连接已释放")


@contextmanager
def get_db_session() -> Generator[Session]:
    """提供数据库会话的上下文管理器"""
    db = DatabaseConnection()
    session = db.get_session()
    try:
        yield session
        session.commit()
    except Exception as e:
        session.rollback()
        logger.error(f"数据库会话错误: {e!s}")
        raise
    finally:
        session.close()
