#!/usr/bin/env python3
"""
Performance Metrics System - Collects, analyzes, and visualizes performance data for the project
"""

import contextlib
import datetime
import functools
import hashlib
import inspect
import json
import logging
import os
import random
import sqlite3
import statistics
import threading
import time
import traceback
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Type, Union


# Set up logging
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("performance_metrics")

# Default configuration
DEFAULT_CONFIG = {
    "db_path": "metrics/performance.db",
    "retention_days": 30,
    "collection_enabled": True,
    "log_level": "INFO",
    "sampling_rate": 1.0,  # Collect all metrics by default
    "alert_thresholds": {
        "execution_time": 10.0,  # Alert if execution time exceeds 10 seconds
        "memory_usage": 500,  # Alert if memory usage exceeds 500 MB
        "error_rate": 0.05,  # Alert if error rate exceeds 5%
    },
}


class MetricsRegistry:
    """Registry for maintaining performance metrics configurations and instances."""

    _instance = None
    _lock = threading.Lock()

    @classmethod
    def get_instance(cls) -> Any:
        """Get the singleton instance of the metrics registry."""
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    def __init__(self) -> None:
        """Initialize the metrics registry."""
        self.metrics_db = None
        self.config = DEFAULT_CONFIG.copy()
        self.collectors = {}
        self.is_initialized = False
        self.observers = []

        # Initialize components if configuration exists
        self._check_config_file()

    def _check_config_file(self) -> None:
        """Check if a configuration file exists and load it."""
        config_paths = [
            Path("api_unified/core/metrics.json"),
            Path("metrics/config.json"),
            Path("metrics.json"),
        ]

        for path in config_paths:
            if path.exists():
                try:
                    with open(path, encoding="utf-8") as f:
                        custom_config = json.load(f)

                    # Merge custom config with defaults
                    self.config.update(custom_config)
                    logger.info(f"Loaded metrics configuration from {path}")
                    break
                except Exception as e:
                    logger.warning(f"Failed to load metrics config from {path}: {e}")

    def initialize(self, custom_config: Optional[Dict[str, Any]] = None) -> None:
        """Initialize the metrics system with optional custom configuration.

        Args:
            custom_config: Optional custom configuration to override defaults
        """
        if custom_config:
            self.config.update(custom_config)

        # Set log level
        log_level = getattr(logging, self.config["log_level"].upper(), logging.INFO)
        logger.setLevel(log_level)

        # Ensure metrics directory exists
        db_path = Path(self.config["db_path"])
        db_path.parent.mkdir(parents=True, exist_ok=True)

        # Initialize database connection
        self.metrics_db = MetricsDatabase(str(db_path))

        # Mark as initialized BEFORE constructing collectors.
        # BaseMetricsCollector.__init__ calls registry.get_database(), which
        # guards with `if not self.is_initialized: self.initialize()`.  Setting
        # this flag here prevents infinite recursion during collector creation.
        self.is_initialized = True

        # Clear old metrics based on retention policy
        self.metrics_db.cleanup_old_data(self.config["retention_days"])

        # Register built-in collectors
        self.collectors["time"] = TimeMetricsCollector(self)
        self.collectors["memory"] = MemoryMetricsCollector(self)
        self.collectors["error"] = ErrorMetricsCollector(self)
        self.collectors["throughput"] = ThroughputMetricsCollector(self)

        self.is_initialized = True
        logger.info("Metrics system initialized")

    def get_collector(self, name: str) -> None:
        """Get a metrics collector by name.

        Args:
            name: Name of the collector to retrieve

        Returns:
            The requested metrics collector
        """
        if not self.is_initialized:
            self.initialize()

        if name not in self.collectors:
            logger.warning(f"Collector '{name}' not found")
            return None

        return self.collectors[name]

    def register_collector(self, name: str, collector: Any) -> None:
        """Register a custom metrics collector.

        Args:
            name: Name for the collector
            collector: Collector instance to register
        """
        if not self.is_initialized:
            self.initialize()

        self.collectors[name] = collector
        logger.info(f"Registered metrics collector: {name}")

    def get_database(self) -> Any:
        """Get the metrics database connection.

        Returns:
            The metrics database instance
        """
        if not self.is_initialized:
            self.initialize()

        return self.metrics_db

    def register_observer(self, observer: Any) -> None:
        """Register an observer for metrics alerts.

        Args:
            observer: Observer object with update method
        """
        self.observers.append(observer)

    def notify_observers(self, event_type: str, data: Dict[str, Any]) -> None:
        """Notify all observers about a metrics event.

        Args:
            event_type: Type of event
            data: Event data
        """
        for observer in self.observers:
            try:
                observer.update(event_type, data)
            except Exception as e:
                logger.error(f"Error notifying observer {observer}: {e}")


class MetricsDatabase:
    """Database for storing and retrieving performance metrics data."""

    def __init__(self, db_path: str) -> None:
        """Initialize the metrics database.

        Args:
            db_path: Path to the SQLite database file
        """
        self.db_path = db_path
        self._initialize_database()

    @staticmethod
    def _table_columns(cursor: Any, table: str) -> set[str]:
        """Column names of an existing table (empty set when the table does not exist)."""
        cursor.execute(f"PRAGMA table_info({table})")
        return {row[1] for row in cursor.fetchall()}

    def _migrate_execution_metrics(self, cursor: Any) -> None:
        """Rebuild a legacy execution_metrics table that predates the current schema.

        Legacy shape: operation_id / operation_name / component / duration / success ...
        Current shape: timestamp / category / operation / execution_time / status ...
        Rows are copied with a best-effort column mapping instead of being dropped.
        """
        columns = self._table_columns(cursor, "execution_metrics")
        if not columns or "category" in columns:
            return  # fresh or already-current schema

        legacy_table = f"execution_metrics_legacy_{int(time.time())}"
        logger.warning(
            "performance_metrics: migrating legacy execution_metrics schema (%s) -> %s",
            ",".join(sorted(columns)),
            legacy_table,
        )
        cursor.execute(f"ALTER TABLE execution_metrics RENAME TO {legacy_table}")
        cursor.execute(
            """
            CREATE TABLE execution_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                category TEXT NOT NULL,
                operation TEXT NOT NULL,
                execution_time REAL NOT NULL,
                status TEXT NOT NULL,
                source_file TEXT,
                function_name TEXT,
                line_number INTEGER,
                context TEXT,
                metadata TEXT
            )
        """
        )

        def pick(source: list[str], *candidates: str) -> str:
            for name in candidates:
                if name in source:
                    return name
            return "NULL"

        cursor.execute(
            f"""
            INSERT INTO execution_metrics
                (timestamp, category, operation, execution_time, status,
                 source_file, function_name, line_number, context, metadata)
            SELECT
                {pick(sorted(columns), "timestamp")},
                COALESCE({pick(sorted(columns), "component", "category")}, 'unknown'),
                COALESCE({pick(sorted(columns), "operation_name", "operation")}, 'unknown'),
                COALESCE({pick(sorted(columns), "duration", "execution_time")}, 0),
                CASE WHEN {pick(sorted(columns), "success", "status")} IN (0, 1)
                     THEN CASE WHEN {pick(sorted(columns), "success", "status")} = 1
                               THEN 'success' ELSE 'failure' END
                     ELSE COALESCE(CAST({pick(sorted(columns), "success", "status")} AS TEXT),
                                   'unknown') END,
                {pick(sorted(columns), "file_path", "source_file")},
                {pick(sorted(columns), "function_name")},
                {pick(sorted(columns), "line_number")},
                {pick(sorted(columns), "tags", "context")},
                {pick(sorted(columns), "metadata")}
            FROM {legacy_table}
        """
        )

    def _initialize_database(self) -> None:
        """Initialize the database schema if needed."""
        with self._get_connection() as conn:
            cursor = conn.cursor()

            # Create tables if they don't exist
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS execution_metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    category TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    execution_time REAL NOT NULL,
                    status TEXT NOT NULL,
                    source_file TEXT,
                    function_name TEXT,
                    line_number INTEGER,
                    context TEXT,
                    metadata TEXT
                )
            """
            )

            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS resource_metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    category TEXT NOT NULL,
                    metric_type TEXT NOT NULL,
                    metric_name TEXT NOT NULL,
                    metric_value REAL NOT NULL,
                    context TEXT,
                    metadata TEXT
                )
            """
            )

            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS error_metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    category TEXT NOT NULL,
                    error_type TEXT NOT NULL,
                    error_message TEXT NOT NULL,
                    source_file TEXT,
                    function_name TEXT,
                    line_number INTEGER,
                    stack_trace TEXT,
                    context TEXT,
                    metadata TEXT
                )
            """
            )

            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS throughput_metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    category TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    count INTEGER NOT NULL,
                    duration REAL,
                    rate REAL,
                    context TEXT,
                    metadata TEXT
                )
            """
            )

            # Create indexes for efficient querying.
            # An older release shipped a *different* execution_metrics schema (operation_id /
            # component / duration ...). `CREATE TABLE IF NOT EXISTS` silently kept that table and
            # the index on (category) then failed with `sqlite3.OperationalError: no such column:
            # category` — the whole metrics system was unusable on any host upgraded from it.
            # Migrate first, then index only columns that actually exist.
            self._migrate_execution_metrics(cursor)
            execution_columns = self._table_columns(cursor, "execution_metrics")

            for index_name, column in (
                ("idx_execution_metrics_timestamp", "timestamp"),
                ("idx_execution_metrics_category", "category"),
            ):
                if column in execution_columns:
                    cursor.execute(
                        f"CREATE INDEX IF NOT EXISTS {index_name} ON execution_metrics ({column})"
                    )

            cursor.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_resource_metrics_timestamp
                ON resource_metrics (timestamp)
            """
            )

            cursor.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_error_metrics_timestamp
                ON error_metrics (timestamp)
            """
            )

            cursor.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_throughput_metrics_timestamp
                ON throughput_metrics (timestamp)
            """
            )

            conn.commit()

    @contextlib.contextmanager
    def _get_connection(self) -> None:
        """Get a database connection with context management.

        Yields:
            SQLite database connection
        """
        conn = None
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            yield conn
        finally:
            if conn:
                conn.close()

    def cleanup_old_data(self, retention_days: int) -> None:
        """Clean up data older than the specified retention period.

        Args:
            retention_days: Number of days to retain data
        """
        if retention_days <= 0:
            return

        cutoff_date = (
            datetime.datetime.now() - datetime.timedelta(days=retention_days)
        ).isoformat()

        with self._get_connection() as conn:
            cursor = conn.cursor()

            tables = [
                "execution_metrics",
                "resource_metrics",
                "error_metrics",
                "throughput_metrics",
            ]

            for table in tables:
                cursor.execute(f"DELETE FROM {table} WHERE timestamp < ?", (cutoff_date,))

            conn.commit()

            logger.info(f"Cleaned up metrics data older than {cutoff_date}")

    def record_execution_time(
        self,
        category: str,
        operation: str,
        execution_time: float,
        status: str = "success",
        source_file: str = None,
        function_name: str = None,
        line_number: int = None,
        context: Dict[str, Any] = None,
        metadata: Dict[str, Any] = None,
    ) -> None:
        """Record execution time metrics.

        Args:
            category: Category of the operation (e.g., 'api', 'database')
            operation: Name of the operation or function
            execution_time: Execution time in seconds
            status: Status of the operation (success, error, etc.)
            source_file: Source file path
            function_name: Function name
            line_number: Line number
            context: Contextual information
            metadata: Additional metadata
        """
        context_json = json.dumps(context) if context else None
        metadata_json = json.dumps(metadata) if metadata else None

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO execution_metrics
                (timestamp, category, operation, execution_time, status,
                 source_file, function_name, line_number, context, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    datetime.datetime.now().isoformat(),
                    category,
                    operation,
                    execution_time,
                    status,
                    source_file,
                    function_name,
                    line_number,
                    context_json,
                    metadata_json,
                ),
            )
            conn.commit()

    def record_resource_metric(
        self,
        category: str,
        metric_type: str,
        metric_name: str,
        metric_value: float,
        context: Dict[str, Any] = None,
        metadata: Dict[str, Any] = None,
    ) -> None:
        """Record resource usage metrics.

        Args:
            category: Category of the metric (e.g., 'memory', 'cpu')
            metric_type: Type of metric (e.g., 'usage', 'allocation')
            metric_name: Name of the specific metric
            metric_value: Value of the metric
            context: Contextual information
            metadata: Additional metadata
        """
        context_json = json.dumps(context) if context else None
        metadata_json = json.dumps(metadata) if metadata else None

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO resource_metrics
                (timestamp, category, metric_type, metric_name, metric_value, context, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    datetime.datetime.now().isoformat(),
                    category,
                    metric_type,
                    metric_name,
                    metric_value,
                    context_json,
                    metadata_json,
                ),
            )
            conn.commit()

    def record_error(
        self,
        category: str,
        error_type: str,
        error_message: str,
        source_file: str = None,
        function_name: str = None,
        line_number: int = None,
        stack_trace: str = None,
        context: Dict[str, Any] = None,
        metadata: Dict[str, Any] = None,
    ) -> None:
        """Record error metrics.

        Args:
            category: Category of the error (e.g., 'api', 'database')
            error_type: Type of error
            error_message: Error message
            source_file: Source file path
            function_name: Function name
            line_number: Line number
            stack_trace: Stack trace string
            context: Contextual information
            metadata: Additional metadata
        """
        context_json = json.dumps(context) if context else None
        metadata_json = json.dumps(metadata) if metadata else None

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO error_metrics
                (timestamp, category, error_type, error_message, source_file,
                 function_name, line_number, stack_trace, context, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    datetime.datetime.now().isoformat(),
                    category,
                    error_type,
                    error_message,
                    source_file,
                    function_name,
                    line_number,
                    stack_trace,
                    context_json,
                    metadata_json,
                ),
            )
            conn.commit()

    def record_throughput(
        self,
        category: str,
        operation: str,
        count: int,
        duration: float = None,
        context: Dict[str, Any] = None,
        metadata: Dict[str, Any] = None,
    ) -> None:
        """Record throughput metrics.

        Args:
            category: Category of the operation (e.g., 'api', 'database')
            operation: Name of the operation
            count: Number of operations
            duration: Duration over which operations were performed
            context: Contextual information
            metadata: Additional metadata
        """
        context_json = json.dumps(context) if context else None
        metadata_json = json.dumps(metadata) if metadata else None

        # Calculate rate if both count and duration are provided
        rate = None
        if duration is not None and duration > 0:
            rate = count / duration

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO throughput_metrics
                (timestamp, category, operation, count, duration, rate, context, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    datetime.datetime.now().isoformat(),
                    category,
                    operation,
                    count,
                    duration,
                    rate,
                    context_json,
                    metadata_json,
                ),
            )
            conn.commit()

    def get_execution_metrics(
        self,
        category: Optional[str] = None,
        operation: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        limit: int = 1000,
    ) -> List[Dict[str, Any]]:
        """Get execution metrics data with optional filtering.

        Args:
            category: Optional category filter
            operation: Optional operation name filter
            start_time: Optional start time filter
            end_time: Optional end time filter
            limit: Maximum number of records to return

        Returns:
            List of execution metrics data
        """
        query = "SELECT * FROM execution_metrics WHERE 1=1"
        params = []

        if category:
            query += " AND category = ?"
            params.append(category)

        if operation:
            query += " AND operation = ?"
            params.append(operation)

        if start_time:
            query += " AND timestamp >= ?"
            params.append(start_time)

        if end_time:
            query += " AND timestamp <= ?"
            params.append(end_time)

        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)

            result = []
            for row in cursor.fetchall():
                item = dict(row)
                if item["context"]:
                    item["context"] = json.loads(item["context"])
                if item["metadata"]:
                    item["metadata"] = json.loads(item["metadata"])
                result.append(item)

            return result

    def get_resource_metrics(
        self,
        category: Optional[str] = None,
        metric_type: Optional[str] = None,
        metric_name: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        limit: int = 1000,
    ) -> List[Dict[str, Any]]:
        """Get resource metrics data with optional filtering.

        Args:
            category: Optional category filter
            metric_type: Optional metric type filter
            metric_name: Optional metric name filter
            start_time: Optional start time filter
            end_time: Optional end time filter
            limit: Maximum number of records to return

        Returns:
            List of resource metrics data
        """
        query = "SELECT * FROM resource_metrics WHERE 1=1"
        params = []

        if category:
            query += " AND category = ?"
            params.append(category)

        if metric_type:
            query += " AND metric_type = ?"
            params.append(metric_type)

        if metric_name:
            query += " AND metric_name = ?"
            params.append(metric_name)

        if start_time:
            query += " AND timestamp >= ?"
            params.append(start_time)

        if end_time:
            query += " AND timestamp <= ?"
            params.append(end_time)

        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)

            result = []
            for row in cursor.fetchall():
                item = dict(row)
                if item["context"]:
                    item["context"] = json.loads(item["context"])
                if item["metadata"]:
                    item["metadata"] = json.loads(item["metadata"])
                result.append(item)

            return result

    def get_error_metrics(
        self,
        category: Optional[str] = None,
        error_type: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        limit: int = 1000,
    ) -> List[Dict[str, Any]]:
        """Get error metrics data with optional filtering.

        Args:
            category: Optional category filter
            error_type: Optional error type filter
            start_time: Optional start time filter
            end_time: Optional end time filter
            limit: Maximum number of records to return

        Returns:
            List of error metrics data
        """
        query = "SELECT * FROM error_metrics WHERE 1=1"
        params = []

        if category:
            query += " AND category = ?"
            params.append(category)

        if error_type:
            query += " AND error_type = ?"
            params.append(error_type)

        if start_time:
            query += " AND timestamp >= ?"
            params.append(start_time)

        if end_time:
            query += " AND timestamp <= ?"
            params.append(end_time)

        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)

            result = []
            for row in cursor.fetchall():
                item = dict(row)
                if item["context"]:
                    item["context"] = json.loads(item["context"])
                if item["metadata"]:
                    item["metadata"] = json.loads(item["metadata"])
                result.append(item)

            return result

    def get_throughput_metrics(
        self,
        category: Optional[str] = None,
        operation: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        limit: int = 1000,
    ) -> List[Dict[str, Any]]:
        """Get throughput metrics data with optional filtering.

        Args:
            category: Optional category filter
            operation: Optional operation name filter
            start_time: Optional start time filter
            end_time: Optional end time filter
            limit: Maximum number of records to return

        Returns:
            List of throughput metrics data
        """
        query = "SELECT * FROM throughput_metrics WHERE 1=1"
        params = []

        if category:
            query += " AND category = ?"
            params.append(category)

        if operation:
            query += " AND operation = ?"
            params.append(operation)

        if start_time:
            query += " AND timestamp >= ?"
            params.append(start_time)

        if end_time:
            query += " AND timestamp <= ?"
            params.append(end_time)

        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)

            result = []
            for row in cursor.fetchall():
                item = dict(row)
                if item["context"]:
                    item["context"] = json.loads(item["context"])
                if item["metadata"]:
                    item["metadata"] = json.loads(item["metadata"])
                result.append(item)

            return result

    def get_aggregated_execution_metrics(
        self,
        category: Optional[str] = None,
        operation: Optional[str] = None,
        group_by: str = "operation",
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get aggregated execution metrics.

        Args:
            category: Optional category filter
            operation: Optional operation name filter
            group_by: Field to group by (operation, category)
            start_time: Optional start time filter
            end_time: Optional end time filter

        Returns:
            List of aggregated metrics data
        """
        valid_group_by = ["operation", "category", "status"]
        if group_by not in valid_group_by:
            group_by = "operation"

        query = f"""
            SELECT
                {group_by},
                COUNT(*) as count,
                AVG(execution_time) as avg_time,
                MIN(execution_time) as min_time,
                MAX(execution_time) as max_time,
                SUM(execution_time) as total_time
            FROM execution_metrics
            WHERE 1=1
        """
        params = []

        if category:
            query += " AND category = ?"
            params.append(category)

        if operation:
            query += " AND operation = ?"
            params.append(operation)

        if start_time:
            query += " AND timestamp >= ?"
            params.append(start_time)

        if end_time:
            query += " AND timestamp <= ?"
            params.append(end_time)

        query += f" GROUP BY {group_by} ORDER BY count DESC"

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)

            result = []
            for row in cursor.fetchall():
                result.append(dict(row))

            return result

    def get_error_rate(
        self,
        category: Optional[str] = None,
        operation: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
    ) -> float:
        """Calculate error rate as a percentage.

        Args:
            category: Optional category filter
            operation: Optional operation name filter
            start_time: Optional start time filter
            end_time: Optional end time filter

        Returns:
            Error rate as a percentage
        """
        # Count total executions
        total_query = "SELECT COUNT(*) as total FROM execution_metrics WHERE 1=1"
        error_query = "SELECT COUNT(*) as errors FROM execution_metrics WHERE status = 'error'"

        params = []

        if category:
            total_query += " AND category = ?"
            error_query += " AND category = ?"
            params.append(category)

        if operation:
            total_query += " AND operation = ?"
            error_query += " AND operation = ?"
            params.append(operation)

        if start_time:
            total_query += " AND timestamp >= ?"
            error_query += " AND timestamp >= ?"
            params.append(start_time)

        if end_time:
            total_query += " AND timestamp <= ?"
            error_query += " AND timestamp <= ?"
            params.append(end_time)

        with self._get_connection() as conn:
            cursor = conn.cursor()

            cursor.execute(total_query, params)
            total = cursor.fetchone()["total"]

            cursor.execute(error_query, params)
            errors = cursor.fetchone()["errors"]

            if total == 0:
                return 0.0

            return (errors / total) * 100.0


class BaseMetricsCollector:
    """Base class for all metrics collectors."""

    def __init__(self, registry: Any) -> None:
        """Initialize the metrics collector.

        Args:
            registry: The metrics registry
        """
        self.registry = registry
        self.db = registry.get_database()
        self.config = registry.config
        self.enabled = self.config.get("collection_enabled", True)
        self.sampling_rate = self.config.get("sampling_rate", 1.0)

    def should_collect(self) -> bool:
        """Determine if metrics should be collected based on sampling rate.

        Returns:
            True if metrics should be collected, False otherwise
        """
        if not self.enabled:
            return False

        if self.sampling_rate >= 1.0:
            return True

        return random.random() < self.sampling_rate

    def get_caller_info(self, stack_depth: int = 2) -> Dict[str, Any]:
        """Get information about the caller function.

        Args:
            stack_depth: How far up the stack to look for caller info

        Returns:
            Dictionary with caller information
        """
        caller_frame = inspect.currentframe()
        try:
            for _ in range(stack_depth):
                if caller_frame is not None:
                    caller_frame = caller_frame.f_back

            if caller_frame is not None:
                frame_info = inspect.getframeinfo(caller_frame)
                return {
                    "file": frame_info.filename,
                    "function": frame_info.function,
                    "line": frame_info.lineno,
                }

            return {}
        finally:
            del caller_frame  # Avoid reference cycles

    def get_stack_trace(self) -> str:
        """Get the current stack trace as a string.

        Returns:
            Stack trace as a string
        """
        return "".join(traceback.format_stack())


class TimeMetricsCollector(BaseMetricsCollector):
    """Collector for execution time metrics."""

    def __init__(self, registry: Any) -> None:
        """Initialize the time metrics collector.

        Args:
            registry: The metrics registry
        """
        super().__init__(registry)

    @contextlib.contextmanager
    def measure(
        self,
        category: str,
        operation: str,
        context: Optional[Dict[str, Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """Context manager for measuring execution time.

        Args:
            category: Category of the operation
            operation: Name of the operation
            context: Optional context information
            metadata: Optional metadata

        Yields:
            Context for the operation timing
        """
        if not self.should_collect():
            yield
            return

        # perf_counter, not time(): wall-clock resolution gave a 0.0s duration for fast
        # operations, so sub-millisecond work was recorded as "0.0ms" and never tripped the
        # slow-execution threshold.
        start_time = time.perf_counter()
        status = "success"
        try:
            yield
        except Exception as e:
            status = "error"
            # Don't swallow the exception
            raise
        finally:
            execution_time = time.perf_counter() - start_time

            # Get caller information
            caller_info = self.get_caller_info(stack_depth=3)

            self.db.record_execution_time(
                category=category,
                operation=operation,
                execution_time=execution_time,
                status=status,
                source_file=caller_info.get("file"),
                function_name=caller_info.get("function"),
                line_number=caller_info.get("line"),
                context=context,
                metadata=metadata,
            )

            # Check if execution time exceeds threshold
            threshold = self.config.get("alert_thresholds", {}).get("execution_time")
            if threshold and execution_time > threshold:
                self.registry.notify_observers(
                    "slow_execution",
                    {
                        "category": category,
                        "operation": operation,
                        "execution_time": execution_time,
                        "threshold": threshold,
                        "context": context,
                    },
                )

    def time_function(
        self,
        category: str = None,
        operation: str = None,
        context: Dict[str, Any] = None,
        metadata: Dict[str, Any] = None,
    ):
        """Decorator for timing function execution.

        Args:
            category: Category of the operation (defaults to module name)
            operation: Name of the operation (defaults to function name)
            context: Optional context information
            metadata: Optional metadata

        Returns:
            Decorated function
        """

        def decorator(func: Any) -> Any:
            @functools.wraps(func)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                if not self.should_collect():
                    return func(*args, **kwargs)

                nonlocal category, operation
                if category is None:
                    category = func.__module__
                if operation is None:
                    operation = func.__name__

                with self.measure(category, operation, context, metadata):
                    return func(*args, **kwargs)

            return wrapper

        return decorator


class MemoryMetricsCollector(BaseMetricsCollector):
    """Collector for memory usage metrics."""

    def __init__(self, registry: Any) -> None:
        """Initialize the memory metrics collector.

        Args:
            registry: The metrics registry
        """
        super().__init__(registry)
        try:
            import psutil

            self.psutil = psutil
        except ImportError:
            logger.warning("psutil module not available for memory metrics")
            self.psutil = None

    def record_current_memory_usage(
        self, context: Optional[Dict[str, Any]] = None, metadata: Optional[Dict[str, Any]] = None
    ) -> float:
        """Record current memory usage.

        Args:
            context: Optional context information
            metadata: Optional metadata

        Returns:
            Current memory usage in MB
        """
        if not self.should_collect() or self.psutil is None:
            return 0.0

        # Get current process
        process = self.psutil.Process(os.getpid())

        # Get memory info in MB
        memory_info = process.memory_info()
        memory_mb = memory_info.rss / (1024 * 1024)

        self.db.record_resource_metric(
            category="memory",
            metric_type="usage",
            metric_name="process_memory",
            metric_value=memory_mb,
            context=context,
            metadata=metadata,
        )

        # Check if memory usage exceeds threshold
        threshold = self.config.get("alert_thresholds", {}).get("memory_usage")
        if threshold and memory_mb > threshold:
            self.registry.notify_observers(
                "high_memory_usage",
                {"memory_usage": memory_mb, "threshold": threshold, "context": context},
            )

        return memory_mb

    @contextlib.contextmanager
    def measure_allocation(
        self, context: Optional[Dict[str, Any]] = None, metadata: Optional[Dict[str, Any]] = None
    ):
        """Context manager for measuring memory allocation.

        Args:
            context: Optional context information
            metadata: Optional metadata

        Yields:
            Context for the memory allocation measurement
        """
        if not self.should_collect() or self.psutil is None:
            yield
            return

        process = self.psutil.Process(os.getpid())
        start_memory = process.memory_info().rss / (1024 * 1024)

        try:
            yield
        finally:
            end_memory = process.memory_info().rss / (1024 * 1024)
            allocation = end_memory - start_memory

            self.db.record_resource_metric(
                category="memory",
                metric_type="allocation",
                metric_name="memory_delta",
                metric_value=allocation,
                context=context,
                metadata=metadata,
            )


class ErrorMetricsCollector(BaseMetricsCollector):
    """Collector for error metrics."""

    def __init__(self, registry: Any) -> None:
        """Initialize the error metrics collector.

        Args:
            registry: The metrics registry
        """
        super().__init__(registry)

    def record_error(
        self,
        error: Exception,
        category: str = "general",
        context: Optional[Dict[str, Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Record an error that occurred.

        Args:
            error: The exception that occurred
            category: Category of the error
            context: Optional context information
            metadata: Optional metadata
        """
        if not self.should_collect():
            return

        error_type = type(error).__name__
        error_message = str(error)

        # Get traceback information
        tb = traceback.extract_tb(error.__traceback__)
        if tb:
            frame = tb[-1]
            source_file = frame.filename
            function_name = frame.name
            line_number = frame.lineno
        else:
            # Get caller information if traceback is not available
            caller_info = self.get_caller_info()
            source_file = caller_info.get("file")
            function_name = caller_info.get("function")
            line_number = caller_info.get("line")

        stack_trace = "".join(traceback.format_exception(type(error), error, error.__traceback__))

        self.db.record_error(
            category=category,
            error_type=error_type,
            error_message=error_message,
            source_file=source_file,
            function_name=function_name,
            line_number=line_number,
            stack_trace=stack_trace,
            context=context,
            metadata=metadata,
        )

    def exception_handler(
        self,
        category: str = "general",
        context: Optional[Dict[str, Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """Decorator for handling and recording exceptions.

        Args:
            category: Category of the error
            context: Optional context information
            metadata: Optional metadata

        Returns:
            Decorated function
        """

        def decorator(func: Any) -> Any:
            @functools.wraps(func)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                try:
                    return func(*args, **kwargs)
                except Exception as e:
                    # Record the error
                    self.record_error(e, category, context, metadata)
                    # Re-raise the exception
                    raise

            return wrapper

        return decorator


class ThroughputMetricsCollector(BaseMetricsCollector):
    """Collector for throughput metrics."""

    def __init__(self, registry: Any) -> None:
        """Initialize the throughput metrics collector.

        Args:
            registry: The metrics registry
        """
        super().__init__(registry)
        self.counters = {}
        self.counter_lock = threading.Lock()

    def increment_counter(
        self,
        category: str,
        operation: str,
        count: int = 1,
        context: Optional[Dict[str, Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Increment a throughput counter.

        Args:
            category: Category of the operation
            operation: Name of the operation
            count: Number to increment by
            context: Optional context information
            metadata: Optional metadata
        """
        if not self.should_collect():
            return

        counter_key = f"{category}:{operation}"

        with self.counter_lock:
            if counter_key not in self.counters:
                self.counters[counter_key] = {
                    "count": 0,
                    "start_time": time.time(),
                    "category": category,
                    "operation": operation,
                    "context": context,
                    "metadata": metadata,
                }

            self.counters[counter_key]["count"] += count

    def flush_counters(self, force_all: bool = False) -> None:
        """Flush counters to the database.

        Args:
            force_all: Whether to force flush all counters
        """
        with self.counter_lock:
            current_time = time.time()
            keys_to_remove = []

            for key, counter in self.counters.items():
                # Calculate duration
                duration = current_time - counter["start_time"]

                # Only flush if there have been updates or forced
                if force_all or counter.get("last_update", 0) < counter["start_time"]:
                    self.db.record_throughput(
                        category=counter["category"],
                        operation=counter["operation"],
                        count=counter["count"],
                        duration=duration,
                        context=counter["context"],
                        metadata=counter["metadata"],
                    )

                    # Reset counter
                    counter["count"] = 0
                    counter["start_time"] = current_time
                    counter["last_update"] = current_time

                # Remove counters with no recent activity
                if duration > 3600 and counter["count"] == 0:
                    keys_to_remove.append(key)

            # Remove inactive counters
            for key in keys_to_remove:
                del self.counters[key]

    @contextlib.contextmanager
    def measure_throughput(
        self,
        category: str,
        operation: str,
        context: Optional[Dict[str, Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """Context manager for measuring operation throughput.

        Args:
            category: Category of the operation
            operation: Name of the operation
            context: Optional context information
            metadata: Optional metadata

        Yields:
            Counter object for tracking operations
        """
        if not self.should_collect():
            yield None
            return

        class Counter:
            def __init__(self, collector: Any, category: Any, operation: Any) -> None:
                self.collector = collector
                self.category = category
                self.operation = operation
                self.count = 0

            def increment(self, count: int = 1) -> None:
                self.count += count

        counter = Counter(self, category, operation)
        start_time = time.time()

        try:
            yield counter
        finally:
            duration = time.time() - start_time

            if counter.count > 0:
                self.db.record_throughput(
                    category=category,
                    operation=operation,
                    count=counter.count,
                    duration=duration,
                    context=context,
                    metadata=metadata,
                )


class MetricsAnalyzer:
    """Analyzer for performance metrics data."""

    def __init__(self, registry: Optional[Any] = None) -> None:
        """Initialize the metrics analyzer.

        Args:
            registry: Optional metrics registry
        """
        self.registry = registry or MetricsRegistry.get_instance()
        self.db = self.registry.get_database()

    def get_performance_summary(self, days: int = 7) -> Dict[str, Any]:
        """Get a summary of performance metrics for the specified time period.

        Args:
            days: Number of days to include in the summary

        Returns:
            Dictionary with performance summary
        """
        start_time = (datetime.datetime.now() - datetime.timedelta(days=days)).isoformat()

        # Get aggregated execution metrics
        execution_metrics = self.db.get_aggregated_execution_metrics(start_time=start_time)

        # Get error rate
        error_rate = self.db.get_error_rate(start_time=start_time)

        # Get slowest operations
        slowest_operations = sorted(execution_metrics, key=lambda x: x["avg_time"], reverse=True)[
            :10
        ]

        # Get most frequent operations
        most_frequent = sorted(execution_metrics, key=lambda x: x["count"], reverse=True)[:10]

        # Get recent errors
        recent_errors = self.db.get_error_metrics(start_time=start_time, limit=50)

        # Summarize errors by type
        error_types = {}
        for error in recent_errors:
            error_type = error["error_type"]
            if error_type not in error_types:
                error_types[error_type] = 0
            error_types[error_type] += 1

        # Format error types for output
        error_type_summary = [
            {"type": error_type, "count": count}
            for error_type, count in sorted(error_types.items(), key=lambda x: x[1], reverse=True)
        ]

        return {
            "time_period": {
                "start": start_time,
                "end": datetime.datetime.now().isoformat(),
                "days": days,
            },
            "operations": {
                "total_count": sum(op["count"] for op in execution_metrics),
                "unique_operations": len(execution_metrics),
                "slowest_operations": slowest_operations,
                "most_frequent": most_frequent,
            },
            "errors": {
                "error_rate": error_rate,
                "total_errors": len(recent_errors),
                "error_types": error_type_summary,
                "recent_errors": recent_errors[:10],  # Limit to 10 most recent errors
            },
        }

    def get_operation_stats(
        self, operation: str, category: Optional[str] = None, days: int = 7
    ) -> Dict[str, Any]:
        """Get detailed statistics for a specific operation.

        Args:
            operation: Operation name
            category: Optional category filter
            days: Number of days to include

        Returns:
            Dictionary with operation statistics
        """
        start_time = (datetime.datetime.now() - datetime.timedelta(days=days)).isoformat()

        # Get execution metrics for the operation
        metrics = self.db.get_execution_metrics(
            operation=operation, category=category, start_time=start_time
        )

        if not metrics:
            return {
                "operation": operation,
                "category": category,
                "error": "No data found for the specified operation",
            }

        # Calculate statistics
        execution_times = [m["execution_time"] for m in metrics]

        return {
            "operation": operation,
            "category": category,
            "time_period": {
                "start": start_time,
                "end": datetime.datetime.now().isoformat(),
                "days": days,
            },
            "invocation_count": len(metrics),
            "execution_time": {
                "min": min(execution_times),
                "max": max(execution_times),
                "avg": statistics.mean(execution_times),
                "median": statistics.median(execution_times),
                "p95": (
                    statistics.quantiles(execution_times, n=20)[18]
                    if len(execution_times) >= 20
                    else None
                ),
                "p99": (
                    statistics.quantiles(execution_times, n=100)[98]
                    if len(execution_times) >= 100
                    else None
                ),
            },
            "error_count": sum(1 for m in metrics if m["status"] == "error"),
            "success_rate": (sum(1 for m in metrics if m["status"] == "success") / len(metrics))
            * 100,
        }

    def get_trends(self, metric_type: str, period: str = "day", days: int = 30) -> Dict[str, Any]:
        """Get trends for a specific metric type over time.

        Args:
            metric_type: Type of metric ('execution', 'error', 'throughput')
            period: Aggregation period ('hour', 'day', 'week')
            days: Number of days to include

        Returns:
            Dictionary with trend data
        """
        start_time = (datetime.datetime.now() - datetime.timedelta(days=days)).isoformat()

        # Define time format based on period
        if period == "hour":
            time_format = "%Y-%m-%d %H:00:00"
            group_sql = "strftime('%Y-%m-%d %H:00:00', timestamp)"
        elif period == "week":
            time_format = "%Y-%W"
            group_sql = "strftime('%Y-%W', timestamp)"
        else:  # Default to day
            time_format = "%Y-%m-%d"
            group_sql = "strftime('%Y-%m-%d', timestamp)"

        # Define query based on metric type
        if metric_type == "execution":
            query = f"""
                SELECT
                    {group_sql} as period,
                    COUNT(*) as count,
                    AVG(execution_time) as avg_time,
                    MAX(execution_time) as max_time
                FROM execution_metrics
                WHERE timestamp >= ?
                GROUP BY period
                ORDER BY period
            """
        elif metric_type == "error":
            query = f"""
                SELECT
                    {group_sql} as period,
                    COUNT(*) as count
                FROM error_metrics
                WHERE timestamp >= ?
                GROUP BY period
                ORDER BY period
            """
        elif metric_type == "throughput":
            query = f"""
                SELECT
                    {group_sql} as period,
                    SUM(count) as total_count,
                    AVG(rate) as avg_rate
                FROM throughput_metrics
                WHERE timestamp >= ?
                GROUP BY period
                ORDER BY period
            """
        else:
            return {"error": f"Invalid metric_type: {metric_type}"}

        # Execute query
        with self.db._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, (start_time,))

            results = []
            for row in cursor.fetchall():
                results.append(dict(row))

        return {
            "metric_type": metric_type,
            "period": period,
            "time_period": {
                "start": start_time,
                "end": datetime.datetime.now().isoformat(),
                "days": days,
            },
            "data": results,
        }

    def get_resource_usage_trends(
        self, resource_type: str = "memory", period: str = "day", days: int = 30
    ) -> Dict[str, Any]:
        """Get resource usage trends over time.

        Args:
            resource_type: Type of resource ('memory', 'cpu')
            period: Aggregation period ('hour', 'day', 'week')
            days: Number of days to include

        Returns:
            Dictionary with resource usage trend data
        """
        start_time = (datetime.datetime.now() - datetime.timedelta(days=days)).isoformat()

        # Define time format based on period
        if period == "hour":
            time_format = "%Y-%m-%d %H:00:00"
            group_sql = "strftime('%Y-%m-%d %H:00:00', timestamp)"
        elif period == "week":
            time_format = "%Y-%W"
            group_sql = "strftime('%Y-%W', timestamp)"
        else:  # Default to day
            time_format = "%Y-%m-%d"
            group_sql = "strftime('%Y-%m-%d', timestamp)"

        query = f"""
            SELECT
                {group_sql} as period,
                AVG(metric_value) as avg_value,
                MAX(metric_value) as max_value,
                MIN(metric_value) as min_value
            FROM resource_metrics
            WHERE timestamp >= ?
                AND category = ?
            GROUP BY period
            ORDER BY period
        """

        # Execute query
        with self.db._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, (start_time, resource_type))

            results = []
            for row in cursor.fetchall():
                results.append(dict(row))

        return {
            "resource_type": resource_type,
            "period": period,
            "time_period": {
                "start": start_time,
                "end": datetime.datetime.now().isoformat(),
                "days": days,
            },
            "data": results,
        }

    def export_metrics_data(self, format: str = "json", days: int = 30) -> Dict[str, Any]:
        """Export metrics data for reporting.

        Args:
            format: Output format ('json', 'csv')
            days: Number of days to include

        Returns:
            Dictionary with export information and data
        """
        start_time = (datetime.datetime.now() - datetime.timedelta(days=days)).isoformat()

        # Get metrics data
        execution_metrics = self.db.get_execution_metrics(
            start_time=start_time,
            limit=10000,  # Increased limit for export
        )

        error_metrics = self.db.get_error_metrics(start_time=start_time, limit=10000)

        resource_metrics = self.db.get_resource_metrics(start_time=start_time, limit=10000)

        throughput_metrics = self.db.get_throughput_metrics(start_time=start_time, limit=10000)

        # Create export data
        export_data = {
            "metadata": {
                "export_time": datetime.datetime.now().isoformat(),
                "time_period": {
                    "start": start_time,
                    "end": datetime.datetime.now().isoformat(),
                    "days": days,
                },
                "format": format,
                "counts": {
                    "execution_metrics": len(execution_metrics),
                    "error_metrics": len(error_metrics),
                    "resource_metrics": len(resource_metrics),
                    "throughput_metrics": len(throughput_metrics),
                },
            },
            "execution_metrics": execution_metrics,
            "error_metrics": error_metrics,
            "resource_metrics": resource_metrics,
            "throughput_metrics": throughput_metrics,
        }

        # Generate a unique ID for the export
        export_id = str(uuid.uuid4())
        export_data["metadata"]["export_id"] = export_id

        # Create export directory if it doesn't exist
        export_dir = Path("metrics/exports")
        export_dir.mkdir(parents=True, exist_ok=True)

        # Generate filename
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        if format == "csv":
            # For CSV, create multiple files
            export_files = {}

            # Save each metric type to a separate CSV file
            for metric_type in [
                "execution_metrics",
                "error_metrics",
                "resource_metrics",
                "throughput_metrics",
            ]:
                filename = f"metrics_export_{metric_type}_{timestamp}.csv"
                file_path = export_dir / filename
                export_files[metric_type] = str(file_path)

                # Implement CSV export logic here
                # (This would require a function to convert the data to CSV format)
                pass

            export_data["export_files"] = export_files

        else:  # Default to JSON
            filename = f"metrics_export_{timestamp}.json"
            file_path = export_dir / filename

            # Save export data to file
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(export_data, f, indent=2)

            export_data["export_file"] = str(file_path)

        return export_data


class PerformanceMetricsAPI:
    """API for interacting with the performance metrics system."""

    @staticmethod
    def initialize(custom_config: Optional[Dict[str, Any]] = None) -> None:
        """Initialize the performance metrics system.

        Args:
            custom_config: Optional custom configuration
        """
        registry = MetricsRegistry.get_instance()
        registry.initialize(custom_config)

    @staticmethod
    def measure_time(
        category: str,
        operation: str,
        context: Optional[Dict[str, Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """Context manager for measuring execution time.

        Args:
            category: Category of the operation
            operation: Name of the operation
            context: Optional context information
            metadata: Optional metadata

        Returns:
            Context manager
        """
        registry = MetricsRegistry.get_instance()
        time_collector = registry.get_collector("time")
        return time_collector.measure(category, operation, context, metadata)

    @staticmethod
    def time_function(
        category: str = None,
        operation: str = None,
        context: Optional[Dict[str, Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Callable:
        """Decorator for timing function execution.

        Args:
            category: Category of the operation
            operation: Name of the operation
            context: Optional context information
            metadata: Optional metadata

        Returns:
            Decorator function
        """
        registry = MetricsRegistry.get_instance()
        time_collector = registry.get_collector("time")
        return time_collector.time_function(category, operation, context, metadata)

    @staticmethod
    def record_memory_usage(
        context: Optional[Dict[str, Any]] = None, metadata: Optional[Dict[str, Any]] = None
    ) -> float:
        """Record current memory usage.

        Args:
            context: Optional context information
            metadata: Optional metadata

        Returns:
            Current memory usage in MB
        """
        registry = MetricsRegistry.get_instance()
        memory_collector = registry.get_collector("memory")
        return memory_collector.record_current_memory_usage(context, metadata)

    @staticmethod
    def measure_memory_allocation(
        context: Optional[Dict[str, Any]] = None, metadata: Optional[Dict[str, Any]] = None
    ):
        """Context manager for measuring memory allocation.

        Args:
            context: Optional context information
            metadata: Optional metadata

        Returns:
            Context manager
        """
        registry = MetricsRegistry.get_instance()
        memory_collector = registry.get_collector("memory")
        return memory_collector.measure_allocation(context, metadata)

    @staticmethod
    def record_error(
        error: Exception,
        category: str = "general",
        context: Optional[Dict[str, Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Record an error.

        Args:
            error: The exception that occurred
            category: Category of the error
            context: Optional context information
            metadata: Optional metadata
        """
        registry = MetricsRegistry.get_instance()
        error_collector = registry.get_collector("error")
        error_collector.record_error(error, category, context, metadata)

    @staticmethod
    def exception_handler(
        category: str = "general",
        context: Optional[Dict[str, Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Callable:
        """Decorator for handling and recording exceptions.

        Args:
            category: Category of the error
            context: Optional context information
            metadata: Optional metadata

        Returns:
            Decorator function
        """
        registry = MetricsRegistry.get_instance()
        error_collector = registry.get_collector("error")
        return error_collector.exception_handler(category, context, metadata)

    @staticmethod
    def increment_counter(
        category: str,
        operation: str,
        count: int = 1,
        context: Optional[Dict[str, Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Increment a throughput counter.

        Args:
            category: Category of the operation
            operation: Name of the operation
            count: Number to increment by
            context: Optional context information
            metadata: Optional metadata
        """
        registry = MetricsRegistry.get_instance()
        throughput_collector = registry.get_collector("throughput")
        throughput_collector.increment_counter(category, operation, count, context, metadata)

    @staticmethod
    def measure_throughput(
        category: str,
        operation: str,
        context: Optional[Dict[str, Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """Context manager for measuring operation throughput.

        Args:
            category: Category of the operation
            operation: Name of the operation
            context: Optional context information
            metadata: Optional metadata

        Returns:
            Context manager
        """
        registry = MetricsRegistry.get_instance()
        throughput_collector = registry.get_collector("throughput")
        return throughput_collector.measure_throughput(category, operation, context, metadata)

    @staticmethod
    def get_analyzer() -> MetricsAnalyzer:
        """Get a metrics analyzer instance.

        Returns:
            MetricsAnalyzer instance
        """
        registry = MetricsRegistry.get_instance()
        return MetricsAnalyzer(registry)

    @staticmethod
    def flush_metrics() -> None:
        """Flush all pending metrics to storage."""
        registry = MetricsRegistry.get_instance()
        throughput_collector = registry.get_collector("throughput")
        throughput_collector.flush_counters(force_all=True)


# Alias for easier access
metrics = PerformanceMetricsAPI
