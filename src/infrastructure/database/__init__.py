"""
数据库基础结构模块

本模块提供Innora Sentinel的数据库连接、配置和模型定义，
以及索引优化、分区管理、备份恢复、数据归档和监控功能。
"""

# 导入数据归档工具
from .archive_manager import run_archive_maintenance

# 导入备份恢复工具
from .backup import (
    clean_old_backups,
    create_full_backup,
    list_backups,
    restore_backup,
    verify_backup,
)
from .config import (
    DATABASE_POOL_PRE_PING,
    DATABASE_POOL_RECYCLE,
    DATABASE_POOL_SIZE,
    DATABASE_TIMEOUT,
    DATABASE_URL,
)
from .config_manager import DatabaseConfigManager, get_config_manager
from .connection import DatabaseConnection, get_db_session

# 导入数据库管理器
from .database_manager import DatabaseManager, get_database_manager

# 导入索引优化工具
from .index_optimizer import generate_index_report, optimize_database_indexes
from .models import (
    AnalysisCache,
    AnalysisResult,
    BackupRecord,
    Base,
    DataPartition,
    SensitiveData,
    SystemMetrics,
    VulnerabilityRecord,
)
from .monitoring import DatabaseMonitor, get_database_monitor, initialize_monitoring

# 导入分区管理工具
from .partitioning import create_new_partition, create_partition_table, manage_partitions


# 注意: 不在模块导入时自动初始化监控。
# 监控需要数据库连接,如果PostgreSQL未运行会导致持续的连接错误。
# 需要监控时请显式调用 initialize_monitoring()。

__all__ = [
    # 核心组件
    "DatabaseConnection",
    "get_db_session",
    "Base",
    # 模型类
    "SystemMetrics",
    "AnalysisResult",
    "VulnerabilityRecord",
    "AnalysisCache",
    "DataPartition",
    "BackupRecord",
    "SensitiveData",
    # 配置参数
    "DATABASE_URL",
    "DATABASE_POOL_SIZE",
    "DATABASE_TIMEOUT",
    "DATABASE_POOL_RECYCLE",
    "DATABASE_POOL_PRE_PING",
    # 集成管理系统
    "get_database_manager",
    "DatabaseManager",
    "get_config_manager",
    "DatabaseConfigManager",
    "get_database_monitor",
    "DatabaseMonitor",
    "initialize_monitoring",
    # 工具函数
    "optimize_database_indexes",
    "generate_index_report",
    "manage_partitions",
    "create_partition_table",
    "create_new_partition",
    "create_full_backup",
    "restore_backup",
    "verify_backup",
    "list_backups",
    "clean_old_backups",
    "run_archive_maintenance",
]
