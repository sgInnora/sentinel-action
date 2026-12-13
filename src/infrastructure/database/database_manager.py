"""
数据库管理系统

提供统一的数据库管理接口，集成索引优化、分区管理、备份恢复、
数据归档和敏感数据加密等功能，确保数据库性能、安全性和可靠性。
"""

import json
import logging
import os
import time
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple, Union

from sqlalchemy import Column, MetaData, Table, func, inspect, select, text
from sqlalchemy.exc import SQLAlchemyError

from .archive_manager import ArchiveManager, run_archive_maintenance
from .backup import (
    backup_database_schema,
    clean_old_backups,
    create_full_backup,
    list_backups,
    restore_backup,
    verify_backup,
)
from .config import (
    ARCHIVE_OLDER_THAN_DAYS,
    ARCHIVE_STORAGE_PATH,
    DATABASE_URL,
    ENABLE_PARTITIONING,
    ENABLE_SENSITIVE_DATA_ENCRYPTION,
)
from .connection import DatabaseConnection, get_db_session
from .encryption import data_encryption
from .index_optimizer import IndexAnalyzer, optimize_database_indexes
from .models import Base
from .partitioning import create_new_partition, create_partition_table, manage_partitions


logger = logging.getLogger(__name__)


class DatabaseManager:
    """
    数据库管理系统，提供统一的数据库管理接口

    集成索引优化、分区管理、备份恢复、数据归档和敏感数据加密等功能，
    确保数据库性能、安全性和可靠性。
    """

    _instance = None

    def __new__(cls, *args: Any, **kwargs: Any) -> Any:
        """单例模式，确保全局只有一个数据库管理器实例"""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化数据库管理器

        Args:
            config: 配置字典，如果为None则使用默认配置
        """
        if self._initialized:
            return

        self.config = config or {}

        # 获取数据库连接
        self._connection = DatabaseConnection()

        # 初始化各组件
        self._index_optimizer = IndexAnalyzer()
        self._archive_manager = ArchiveManager(self.config.get("archive"))

        # 初始化监控系统
        self._last_health_check = None
        self._health_status = {}

        # 记录初始化完成
        self._initialized = True
        logger.info("数据库管理系统已初始化")

    def get_session(self) -> Any:
        """
        获取数据库会话

        Returns:
            Session: 数据库会话对象
        """
        return self._connection.get_session()

    def get_read_engine(self) -> Any:
        """
        获取只读数据库引擎（适用于读写分离场景）

        Returns:
            Engine: 数据库引擎对象
        """
        return self._connection.get_read_engine()

    # ==================== 索引优化功能 ====================

    def optimize_indexes(self, apply_changes: bool = False) -> Dict[str, Any]:
        """
        运行索引优化周期

        Args:
            apply_changes: 是否应用建议的索引变更

        Returns:
            Dict[str, Any]: 优化结果摘要
        """
        logger.info(f"开始索引优化周期，apply_changes={apply_changes}")

        try:
            results = self._index_optimizer.run_optimization_cycle(apply_changes=apply_changes)
            logger.info(f"索引优化完成: {results['summary']}")
            return results
        except Exception as e:
            logger.error(f"索引优化失败: {e!s}")
            return {"error": str(e), "summary": "索引优化失败"}

    def analyze_query_patterns(self, days: int = 7) -> Dict[str, Any]:
        """
        分析查询模式以识别优化机会

        Args:
            days: 分析最近几天的查询日志

        Returns:
            Dict[str, Any]: 查询分析结果
        """
        logger.info(f"分析最近 {days} 天的查询模式")

        try:
            results = self._index_optimizer.parse_query_logs(days=days)
            return results
        except Exception as e:
            logger.error(f"查询模式分析失败: {e!s}")
            return {"error": str(e)}

    def generate_index_suggestions(self) -> List[Dict[str, Any]]:
        """
        基于查询模式生成索引建议

        Returns:
            List[Dict[str, Any]]: 索引建议列表
        """
        logger.info("生成索引建议")

        try:
            suggestions = self._index_optimizer.generate_index_suggestions()
            logger.info(f"生成了 {len(suggestions)} 条索引建议")
            return suggestions
        except Exception as e:
            logger.error(f"生成索引建议失败: {e!s}")
            return []

    def analyze_index_usage(self) -> Dict[str, Any]:
        """
        分析索引使用情况，识别未使用或低效的索引

        Returns:
            Dict[str, Any]: 索引使用分析结果
        """
        logger.info("分析索引使用情况")

        try:
            results = self._index_optimizer.analyze_index_usage()
            logger.info(f"识别了 {len(results.get('unused_indexes', []))} 个未使用或低效的索引")
            return results
        except Exception as e:
            logger.error(f"分析索引使用情况失败: {e!s}")
            return {"error": str(e), "unused_indexes": []}

    def apply_index_suggestion(self, suggestion: Dict[str, Any], dry_run: bool = True) -> bool:
        """
        应用索引建议

        Args:
            suggestion: 索引建议
            dry_run: 是否只模拟执行

        Returns:
            bool: 操作是否成功
        """
        if dry_run:
            logger.info(f"模拟应用索引建议: {suggestion.get('creation_sql', '')}")
        else:
            logger.info(f"应用索引建议: {suggestion.get('creation_sql', '')}")

        try:
            result = self._index_optimizer.apply_index_suggestion(suggestion, dry_run=dry_run)
            return result
        except Exception as e:
            logger.error(f"应用索引建议失败: {e!s}")
            return False

    def remove_unused_index(self, table_name: str, index_name: str, dry_run: bool = True) -> bool:
        """
        删除未使用的索引

        Args:
            table_name: 表名
            index_name: 索引名
            dry_run: 是否只模拟执行

        Returns:
            bool: 操作是否成功
        """
        if dry_run:
            logger.info(f"模拟删除未使用的索引: {table_name}.{index_name}")
        else:
            logger.info(f"删除未使用的索引: {table_name}.{index_name}")

        try:
            result = self._index_optimizer.remove_unused_index(
                table_name, index_name, dry_run=dry_run
            )
            return result
        except Exception as e:
            logger.error(f"删除未使用的索引失败: {e!s}")
            return False

    # ==================== 分区管理功能 ====================

    def manage_partitions(self) -> Dict[str, int]:
        """
        管理所有表的分区，创建新分区并归档旧分区

        Returns:
            Dict[str, int]: 每个操作的统计信息
        """
        if not ENABLE_PARTITIONING:
            logger.info("分区功能已禁用，跳过分区管理")
            return {"disabled": 1}

        logger.info("开始分区管理操作")

        try:
            results = manage_partitions()
            logger.info(
                f"分区管理完成: 创建了 {results.get('partitions_created', 0)} 个分区, "
                f"归档了 {results.get('partitions_archived', 0)} 个分区"
            )
            return results
        except Exception as e:
            logger.error(f"分区管理失败: {e!s}")
            return {
                "error": str(e),
                "tables_checked": 0,
                "partitions_created": 0,
                "partitions_archived": 0,
                "errors": 1,
            }

    def create_partition_table(self, table_name: str, date_column: str, id_column: str) -> bool:
        """
        将表转换为分区表

        Args:
            table_name: 表名
            date_column: 日期列名
            id_column: 主键列名

        Returns:
            bool: 操作是否成功
        """
        if not ENABLE_PARTITIONING:
            logger.info(f"分区功能已禁用，跳过表 {table_name} 的分区创建")
            return False

        logger.info(f"将表 {table_name} 转换为分区表")

        try:
            result = create_partition_table(table_name, date_column, id_column)
            if result:
                logger.info(f"表 {table_name} 已成功转换为分区表")
            else:
                logger.warning(f"表 {table_name} 转换为分区表失败")
            return result
        except Exception as e:
            logger.error(f"将表 {table_name} 转换为分区表失败: {e!s}")
            return False

    def create_new_partition(self, table_name: str, date_column: str, start_date: datetime) -> bool:
        """
        为表创建新的时间范围分区

        Args:
            table_name: 表名
            date_column: 日期列名
            start_date: 分区开始日期

        Returns:
            bool: 操作是否成功
        """
        if not ENABLE_PARTITIONING:
            logger.info(f"分区功能已禁用，跳过表 {table_name} 的分区创建")
            return False

        logger.info(f"为表 {table_name} 创建新分区，开始日期: {start_date.isoformat()}")

        try:
            result = create_new_partition(table_name, date_column, start_date)
            if result:
                logger.info(f"已为表 {table_name} 创建新分区")
            else:
                logger.warning(f"为表 {table_name} 创建新分区失败")
            return result
        except Exception as e:
            logger.error(f"为表 {table_name} 创建新分区失败: {e!s}")
            return False

    # ==================== 备份恢复功能 ====================

    def create_backup(self, description: str = "") -> Optional[str]:
        """
        创建数据库完整备份

        Args:
            description: 备份描述

        Returns:
            Optional[str]: 备份文件路径，如果失败则返回None
        """
        logger.info(f"开始创建数据库完整备份: {description}")

        try:
            backup_path = create_full_backup(description)
            if backup_path:
                logger.info(f"数据库完整备份成功: {backup_path}")
            else:
                logger.error("数据库完整备份失败")
            return backup_path
        except Exception as e:
            logger.error(f"创建数据库备份失败: {e!s}")
            return None

    def restore_backup(self, backup_path: str, verify: bool = True) -> bool:
        """
        从备份文件恢复数据库

        Args:
            backup_path: 备份文件路径
            verify: 是否验证备份完整性

        Returns:
            bool: 恢复是否成功
        """
        logger.info(f"开始从备份恢复数据库: {backup_path}")

        try:
            if verify:
                # 先验证备份完整性
                if not self.verify_backup(backup_path):
                    logger.error(f"备份验证失败，中止恢复操作: {backup_path}")
                    return False

            result = restore_backup(backup_path, verify_checksum=verify)
            if result:
                logger.info(f"数据库恢复成功: {backup_path}")
            else:
                logger.error(f"数据库恢复失败: {backup_path}")
            return result
        except Exception as e:
            logger.error(f"恢复数据库备份失败: {e!s}")
            return False

    def verify_backup(self, backup_path: str) -> bool:
        """
        验证备份文件完整性

        Args:
            backup_path: 备份文件路径

        Returns:
            bool: 验证是否成功
        """
        logger.info(f"验证备份文件完整性: {backup_path}")

        try:
            result = verify_backup(backup_path)
            if result:
                logger.info(f"备份验证成功: {backup_path}")
            else:
                logger.error(f"备份验证失败: {backup_path}")
            return result
        except Exception as e:
            logger.error(f"验证备份失败: {e!s}")
            return False

    def list_backups(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        列出最近的备份记录

        Args:
            limit: 返回的记录数量限制

        Returns:
            List[Dict[str, Any]]: 备份记录列表
        """
        logger.debug(f"列出最近 {limit} 个备份记录")

        try:
            backups = list_backups(limit)
            logger.debug(f"找到 {len(backups)} 个备份记录")
            return backups
        except Exception as e:
            logger.error(f"列出备份记录失败: {e!s}")
            return []

    def clean_old_backups(self, days: int = 30) -> int:
        """
        清理指定天数前的旧备份

        Args:
            days: 天数阈值，默认30天

        Returns:
            int: 已删除的备份数量
        """
        logger.info(f"清理 {days} 天前的旧备份")

        try:
            deleted_count = clean_old_backups(days)
            logger.info(f"已清理 {deleted_count} 个旧备份")
            return deleted_count
        except Exception as e:
            logger.error(f"清理旧备份失败: {e!s}")
            return 0

    def backup_schema(self) -> Optional[str]:
        """
        备份数据库架构（不包含数据）

        Returns:
            Optional[str]: 架构备份文件路径，如果失败则返回None
        """
        logger.info("开始备份数据库架构")

        try:
            schema_file = backup_database_schema()
            if schema_file:
                logger.info(f"数据库架构备份成功: {schema_file}")
            else:
                logger.error("数据库架构备份失败")
            return schema_file
        except Exception as e:
            logger.error(f"备份数据库架构失败: {e!s}")
            return None

    # ==================== 数据归档功能 ====================

    def run_archiving(self) -> Dict[str, Any]:
        """
        运行数据归档周期

        Returns:
            Dict[str, Any]: 归档操作统计
        """
        logger.info("开始数据归档周期")

        try:
            stats = self._archive_manager.run_archive_cycle()
            logger.info(
                f"数据归档完成: 归档了 {stats.get('rows_archived', 0)} 行数据, "
                f"{round(stats.get('bytes_archived', 0) / (1024 * 1024), 2)} MB"
            )
            return stats
        except Exception as e:
            logger.error(f"数据归档失败: {e!s}")
            return {
                "error": str(e),
                "tables_processed": 0,
                "rows_archived": 0,
                "bytes_archived": 0,
                "errors": 1,
            }

    def list_archives(
        self, table_name: Optional[str] = None, limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        列出归档文件

        Args:
            table_name: 可选的表名过滤
            limit: 返回的最大记录数

        Returns:
            List[Dict[str, Any]]: 归档文件列表
        """
        logger.debug(f"列出归档文件，表名过滤: {table_name}, 限制: {limit}")

        try:
            archives = self._archive_manager.list_archives(table_name, limit)
            logger.debug(f"找到 {len(archives)} 个归档文件")
            return archives
        except Exception as e:
            logger.error(f"列出归档文件失败: {e!s}")
            return []

    def restore_archived_data(self, archive_file: str) -> Dict[str, Any]:
        """
        从归档文件恢复数据

        Args:
            archive_file: 归档文件路径

        Returns:
            Dict[str, Any]: 恢复结果统计
        """
        logger.info(f"从归档文件恢复数据: {archive_file}")

        try:
            result = self._archive_manager.restore_archived_data(archive_file)
            if result.get("success"):
                logger.info(
                    f"从归档文件恢复成功: {archive_file}, 恢复了 {result.get('rows_restored', 0)} 行数据"
                )
            else:
                logger.error(f"从归档文件恢复失败: {archive_file}, 错误: {result.get('error')}")
            return result
        except Exception as e:
            logger.error(f"从归档文件恢复数据失败: {e!s}")
            return {
                "archive_file": archive_file,
                "rows_restored": 0,
                "success": False,
                "error": str(e),
            }

    def get_archive_statistics(self) -> Dict[str, Any]:
        """
        获取归档统计信息

        Returns:
            Dict[str, Any]: 归档统计信息
        """
        logger.debug("获取归档统计信息")

        try:
            stats = self._archive_manager.get_archive_statistics()
            return stats
        except Exception as e:
            logger.error(f"获取归档统计信息失败: {e!s}")
            return {"error": str(e)}

    # ==================== 敏感数据加密功能 ====================

    def encrypt_sensitive_data(
        self,
        data_type: str,
        reference_id: str,
        data: Union[str, Dict],
        access_level: str = "standard",
    ) -> str:
        """
        安全存储敏感数据

        Args:
            data_type: 数据类型
            reference_id: 引用ID
            data: 要存储的敏感数据
            access_level: 访问级别

        Returns:
            str: 数据记录ID
        """
        if not ENABLE_SENSITIVE_DATA_ENCRYPTION:
            logger.warning("敏感数据加密功能已禁用，无法加密存储")
            return reference_id

        logger.info(f"加密存储敏感数据: {data_type} - {reference_id}")

        try:
            record_id = data_encryption.store_sensitive_data(
                data_type, reference_id, data, access_level
            )
            logger.info(f"敏感数据加密存储成功: {data_type} - {reference_id}")
            return record_id
        except Exception as e:
            logger.error(f"加密存储敏感数据失败: {e!s}")
            raise

    def decrypt_sensitive_data(
        self, data_type: str, reference_id: str
    ) -> Optional[Union[str, Dict]]:
        """
        检索敏感数据

        Args:
            data_type: 数据类型
            reference_id: 引用ID

        Returns:
            Optional[Union[str, Dict]]: 解密后的敏感数据，如果不存在则返回None
        """
        if not ENABLE_SENSITIVE_DATA_ENCRYPTION:
            logger.warning("敏感数据加密功能已禁用，无法检索加密数据")
            return None

        logger.info(f"检索敏感数据: {data_type} - {reference_id}")

        try:
            data = data_encryption.retrieve_sensitive_data(data_type, reference_id)
            if data:
                logger.info(f"敏感数据检索成功: {data_type} - {reference_id}")
            else:
                logger.warning(f"未找到敏感数据: {data_type} - {reference_id}")
            return data
        except Exception as e:
            logger.error(f"检索敏感数据失败: {e!s}")
            return None

    def delete_sensitive_data(self, data_type: str, reference_id: str) -> bool:
        """
        删除敏感数据

        Args:
            data_type: 数据类型
            reference_id: 引用ID

        Returns:
            bool: 删除是否成功
        """
        if not ENABLE_SENSITIVE_DATA_ENCRYPTION:
            logger.warning("敏感数据加密功能已禁用，无法删除加密数据")
            return False

        logger.info(f"删除敏感数据: {data_type} - {reference_id}")

        try:
            result = data_encryption.delete_sensitive_data(data_type, reference_id)
            if result:
                logger.info(f"敏感数据删除成功: {data_type} - {reference_id}")
            else:
                logger.warning(f"敏感数据删除失败，可能不存在: {data_type} - {reference_id}")
            return result
        except Exception as e:
            logger.error(f"删除敏感数据失败: {e!s}")
            return False

    def rotate_encryption_key(self) -> bool:
        """
        轮换加密密钥并重新加密所有敏感数据

        Returns:
            bool: 操作是否成功
        """
        if not ENABLE_SENSITIVE_DATA_ENCRYPTION:
            logger.warning("敏感数据加密功能已禁用，无法轮换密钥")
            return False

        logger.info("开始轮换加密密钥")

        try:
            result = data_encryption.rotate_encryption_key()
            if result:
                logger.info("加密密钥轮换成功")
            else:
                logger.error("加密密钥轮换失败")
            return result
        except Exception as e:
            logger.error(f"轮换加密密钥失败: {e!s}")
            return False

    # ==================== 健康状态监控功能 ====================

    def get_health_status(self, force_refresh: bool = False) -> Dict[str, Any]:
        """
        获取数据库健康状态

        Args:
            force_refresh: 是否强制刷新状态

        Returns:
            Dict[str, Any]: 健康状态信息
        """
        # 如果强制刷新或上次检查时间超过5分钟，则重新检查
        current_time = datetime.now()
        if (
            force_refresh
            or self._last_health_check is None
            or (current_time - self._last_health_check).total_seconds() > 300
        ):
            self._run_health_check()

        return self._health_status

    def _run_health_check(self) -> None:
        """执行健康状态检查"""
        logger.debug("执行数据库健康状态检查")

        health = {
            "status": "healthy",
            "timestamp": datetime.now().isoformat(),
            "connection": self._check_connection(),
            "indexes": self._check_indexes(),
            "partitions": self._check_partitions(),
            "backups": self._check_backups(),
            "archives": self._check_archives(),
            "encryption": self._check_encryption(),
            "performance": self._check_performance(),
        }

        # 汇总状态
        issues = []
        for component, check in health.items():
            if isinstance(check, dict) and check.get("status") == "unhealthy":
                issues.append(f"{component}: {check.get('message', 'unknown issue')}")

        if issues:
            health["status"] = "unhealthy"
            health["issues"] = issues

        self._health_status = health
        self._last_health_check = datetime.now()

    def _check_connection(self) -> Dict[str, Any]:
        """检查数据库连接健康状态"""
        try:
            start_time = time.time()

            with get_db_session() as session:
                # 执行简单查询
                result = session.execute(text("SELECT 1")).scalar()

                response_time = (time.time() - start_time) * 1000  # 毫秒

                if result == 1:
                    return {
                        "status": "healthy",
                        "response_time_ms": round(response_time, 2),
                        "message": "连接正常",
                    }
                return {
                    "status": "unhealthy",
                    "response_time_ms": round(response_time, 2),
                    "message": "查询结果异常",
                }
        except Exception as e:
            return {"status": "unhealthy", "message": f"连接失败: {e!s}"}

    def _check_indexes(self) -> Dict[str, Any]:
        """检查索引健康状态"""
        try:
            # 获取未使用的索引数量
            index_usage = self._index_optimizer.analyze_index_usage()
            unused_indexes = index_usage.get("unused_indexes", [])

            if len(unused_indexes) > 5:
                return {
                    "status": "warning",
                    "message": f"发现 {len(unused_indexes)} 个未使用或低效的索引",
                    "details": {
                        "unused_indexes_count": len(unused_indexes),
                        "total_indexes": index_usage.get("total_existing_indexes", 0),
                    },
                }
            return {
                "status": "healthy",
                "message": "索引状态良好",
                "details": {
                    "unused_indexes_count": len(unused_indexes),
                    "total_indexes": index_usage.get("total_existing_indexes", 0),
                },
            }
        except Exception as e:
            return {"status": "unknown", "message": f"索引检查失败: {e!s}"}

    def _check_partitions(self) -> Dict[str, Any]:
        """检查分区健康状态"""
        if not ENABLE_PARTITIONING:
            return {"status": "disabled", "message": "分区功能已禁用"}

        try:
            with get_db_session() as session:
                # 获取分区数和过期分区数
                from .models import DataPartition

                total_partitions = session.query(func.count(DataPartition.id)).scalar() or 0

                archive_date = datetime.now() - timedelta(days=ARCHIVE_OLDER_THAN_DAYS)
                expired_partitions = (
                    session.query(func.count(DataPartition.id))
                    .filter(
                        DataPartition.end_date < archive_date,
                        not DataPartition.is_archived,
                        DataPartition.is_active,
                    )
                    .scalar()
                    or 0
                )

                if expired_partitions > 3:
                    return {
                        "status": "warning",
                        "message": f"有 {expired_partitions} 个过期分区需要归档",
                        "details": {
                            "total_partitions": total_partitions,
                            "expired_partitions": expired_partitions,
                        },
                    }
                return {
                    "status": "healthy",
                    "message": "分区状态良好",
                    "details": {
                        "total_partitions": total_partitions,
                        "expired_partitions": expired_partitions,
                    },
                }
        except Exception as e:
            return {"status": "unknown", "message": f"分区检查失败: {e!s}"}

    def _check_backups(self) -> Dict[str, Any]:
        """检查备份健康状态"""
        try:
            # 获取最近的备份
            backups = list_backups(5)

            if not backups:
                return {
                    "status": "warning",
                    "message": "未找到最近的备份",
                    "details": {"last_backup": None},
                }

            last_backup = backups[0]
            last_backup_time = datetime.fromisoformat(last_backup["start_time"])
            days_since_last_backup = (datetime.now() - last_backup_time).days

            verified_backups = sum(1 for b in backups if b["is_verified"])

            if days_since_last_backup > 7:
                return {
                    "status": "warning",
                    "message": f"上次备份是 {days_since_last_backup} 天前",
                    "details": {
                        "last_backup": last_backup,
                        "days_since_last_backup": days_since_last_backup,
                        "verified_backups": verified_backups,
                    },
                }
            if verified_backups == 0:
                return {
                    "status": "warning",
                    "message": "没有经过验证的备份",
                    "details": {
                        "last_backup": last_backup,
                        "days_since_last_backup": days_since_last_backup,
                        "verified_backups": verified_backups,
                    },
                }
            return {
                "status": "healthy",
                "message": "备份状态良好",
                "details": {
                    "last_backup": last_backup,
                    "days_since_last_backup": days_since_last_backup,
                    "verified_backups": verified_backups,
                },
            }
        except Exception as e:
            return {"status": "unknown", "message": f"备份检查失败: {e!s}"}

    def _check_archives(self) -> Dict[str, Any]:
        """检查归档健康状态"""
        try:
            # 获取归档统计信息
            stats = self._archive_manager.get_archive_statistics()

            storage_usage_gb = stats.get("storage_usage", {}).get("total_size_gb", 0)

            if storage_usage_gb > 100:
                return {
                    "status": "warning",
                    "message": f"归档存储使用了 {storage_usage_gb:.2f} GB",
                    "details": stats,
                }
            return {"status": "healthy", "message": "归档状态良好", "details": stats}
        except Exception as e:
            return {"status": "unknown", "message": f"归档检查失败: {e!s}"}

    def _check_encryption(self) -> Dict[str, Any]:
        """检查加密健康状态"""
        if not ENABLE_SENSITIVE_DATA_ENCRYPTION:
            return {"status": "disabled", "message": "敏感数据加密功能已禁用"}

        try:
            # 尝试简单的加密解密操作
            test_data = f"test_data_{datetime.now().isoformat()}"
            test_type = "health_check"
            test_id = "test_encryption"

            # 加密测试数据
            start_time = time.time()
            record_id = data_encryption.store_sensitive_data(test_type, test_id, test_data)
            encryption_time = time.time() - start_time

            # 解密测试数据
            start_time = time.time()
            decrypted_data = data_encryption.retrieve_sensitive_data(test_type, test_id)
            decryption_time = time.time() - start_time

            # 删除测试数据
            data_encryption.delete_sensitive_data(test_type, test_id)

            if decrypted_data == test_data:
                return {
                    "status": "healthy",
                    "message": "加密系统正常",
                    "details": {
                        "encryption_time_ms": round(encryption_time * 1000, 2),
                        "decryption_time_ms": round(decryption_time * 1000, 2),
                    },
                }
            return {
                "status": "unhealthy",
                "message": "加密解密测试失败，数据不匹配",
                "details": {"expected": test_data, "actual": decrypted_data},
            }
        except Exception as e:
            return {"status": "unhealthy", "message": f"加密系统检查失败: {e!s}"}

    def _check_performance(self) -> Dict[str, Any]:
        """检查性能健康状态"""
        try:
            with get_db_session() as session:
                # 执行简单性能测试
                start_time = time.time()

                # 简单查询
                session.execute(text("SELECT 1"))
                simple_query_time = time.time() - start_time

                # 更复杂的查询
                start_time = time.time()
                result = session.execute(
                    text(
                        """
                    SELECT count(*) FROM information_schema.tables
                    WHERE table_schema = DATABASE()
                """
                    )
                )
                complex_query_time = time.time() - start_time

                table_count = result.scalar() or 0

                # 获取连接池状态
                pool_size = self._connection._write_engine.pool.size()
                pool_checkedin = self._connection._write_engine.pool.checkedin()
                pool_overflow = self._connection._write_engine.pool.overflow()

                # 判断性能状态
                if complex_query_time > 1.0:
                    return {
                        "status": "warning",
                        "message": f"查询性能较慢，复杂查询耗时 {complex_query_time:.2f} 秒",
                        "details": {
                            "simple_query_time_ms": round(simple_query_time * 1000, 2),
                            "complex_query_time_ms": round(complex_query_time * 1000, 2),
                            "table_count": table_count,
                            "pool_size": pool_size,
                            "pool_checkedin": pool_checkedin,
                            "pool_overflow": pool_overflow,
                        },
                    }
                return {
                    "status": "healthy",
                    "message": "查询性能正常",
                    "details": {
                        "simple_query_time_ms": round(simple_query_time * 1000, 2),
                        "complex_query_time_ms": round(complex_query_time * 1000, 2),
                        "table_count": table_count,
                        "pool_size": pool_size,
                        "pool_checkedin": pool_checkedin,
                        "pool_overflow": pool_overflow,
                    },
                }
        except Exception as e:
            return {"status": "unknown", "message": f"性能检查失败: {e!s}"}

    # ==================== 数据库维护功能 ====================

    def vacuum_database(self) -> bool:
        """
        对数据库执行VACUUM操作，回收空间并优化性能

        Returns:
            bool: 操作是否成功
        """
        logger.info("开始执行数据库VACUUM操作")

        try:
            with get_db_session() as session:
                if "sqlite" in DATABASE_URL.lower():
                    # SQLite VACUUM
                    session.execute(text("VACUUM"))
                    logger.info("SQLite VACUUM操作完成")
                    return True
                if "postgresql" in DATABASE_URL.lower():
                    # PostgreSQL VACUUM ANALYZE
                    session.execute(text("VACUUM ANALYZE"))
                    logger.info("PostgreSQL VACUUM ANALYZE操作完成")
                    return True
                if "mysql" in DATABASE_URL.lower() or "mariadb" in DATABASE_URL.lower():
                    # MySQL OPTIMIZE TABLE
                    # 获取所有表名
                    tables = (
                        session.execute(
                            text(
                                """
                        SELECT table_name FROM information_schema.tables
                        WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE'
                    """
                            )
                        )
                        .scalars()
                        .all()
                    )

                    for table in tables:
                        if table.isidentifier():
                            session.execute(text(f"OPTIMIZE TABLE `{table}`"))

                    logger.info(f"MySQL OPTIMIZE TABLE操作完成，优化了 {len(tables)} 个表")
                    return True
                logger.warning(f"不支持的数据库类型: {DATABASE_URL}")
                return False
        except Exception as e:
            logger.error(f"执行VACUUM操作失败: {e!s}")
            return False

    def analyze_tables(self) -> bool:
        """
        对数据库表执行统计信息分析，优化查询计划

        Returns:
            bool: 操作是否成功
        """
        logger.info("开始执行数据库表统计信息分析")

        try:
            with get_db_session() as session:
                if "sqlite" in DATABASE_URL.lower():
                    # SQLite ANALYZE
                    session.execute(text("ANALYZE"))
                    logger.info("SQLite ANALYZE操作完成")
                    return True
                if "postgresql" in DATABASE_URL.lower():
                    # PostgreSQL ANALYZE
                    session.execute(text("ANALYZE"))
                    logger.info("PostgreSQL ANALYZE操作完成")
                    return True
                if "mysql" in DATABASE_URL.lower() or "mariadb" in DATABASE_URL.lower():
                    # MySQL ANALYZE TABLE
                    # 获取所有表名
                    tables = (
                        session.execute(
                            text(
                                """
                        SELECT table_name FROM information_schema.tables
                        WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE'
                    """
                            )
                        )
                        .scalars()
                        .all()
                    )

                    for table in tables:
                        if table.isidentifier():
                            session.execute(text(f"ANALYZE TABLE `{table}`"))

                    logger.info(f"MySQL ANALYZE TABLE操作完成，分析了 {len(tables)} 个表")
                    return True
                logger.warning(f"不支持的数据库类型: {DATABASE_URL}")
                return False
        except Exception as e:
            logger.error(f"执行表统计信息分析失败: {e!s}")
            return False

    def check_integrity(self) -> Dict[str, Any]:
        """
        检查数据库完整性

        Returns:
            Dict[str, Any]: 完整性检查结果
        """
        logger.info("开始检查数据库完整性")

        results = {"status": "healthy", "issues": []}

        try:
            with get_db_session() as session:
                if "sqlite" in DATABASE_URL.lower():
                    # SQLite完整性检查
                    check_result = session.execute(text("PRAGMA integrity_check")).scalar()

                    if check_result != "ok":
                        results["status"] = "unhealthy"
                        results["issues"].append(f"SQLite完整性检查失败: {check_result}")
                        logger.error(f"SQLite完整性检查失败: {check_result}")
                elif "mysql" in DATABASE_URL.lower() or "mariadb" in DATABASE_URL.lower():
                    # MySQL CHECK TABLE
                    tables = (
                        session.execute(
                            text(
                                """
                        SELECT table_name FROM information_schema.tables
                        WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE'
                    """
                            )
                        )
                        .scalars()
                        .all()
                    )

                    for table in tables:
                        if not table.isidentifier():
                            continue
                        check_result = session.execute(text(f"CHECK TABLE `{table}`")).fetchall()

                        for result in check_result:
                            if result[3] not in ("OK", "Table is already up to date"):
                                results["status"] = "unhealthy"
                                results["issues"].append(f"表 {table} 检查失败: {result[3]}")
                                logger.error(f"表 {table} 检查失败: {result[3]}")

                # 检查模型定义与数据库架构的一致性
                inspector = inspect(session.bind)

                for model in Base.__subclasses__():
                    tablename = model.__tablename__

                    # 跳过没有定义__tablename__的模型
                    if not tablename:
                        continue

                    # 检查表是否存在
                    if not inspector.has_table(tablename):
                        results["status"] = "unhealthy"
                        results["issues"].append(f"表 {tablename} 在数据库中不存在")
                        logger.error(f"表 {tablename} 在数据库中不存在")
                        continue

                    # 获取数据库表列
                    columns = {c["name"]: c for c in inspector.get_columns(tablename)}

                    # 获取模型列
                    for column_name, column in model.__table__.columns.items():
                        # 检查列是否存在
                        if column_name not in columns:
                            results["status"] = "unhealthy"
                            results["issues"].append(
                                f"表 {tablename} 中列 {column_name} 在数据库中不存在"
                            )
                            logger.error(f"表 {tablename} 中列 {column_name} 在数据库中不存在")

            # 完整性检查无问题
            if results["status"] == "healthy":
                logger.info("数据库完整性检查通过")
                results["message"] = "数据库完整性检查通过"
            else:
                logger.warning(f"数据库完整性检查发现 {len(results['issues'])} 个问题")
                results["message"] = f"数据库完整性检查发现 {len(results['issues'])} 个问题"

            return results
        except Exception as e:
            logger.error(f"执行完整性检查失败: {e!s}")
            return {"status": "error", "message": f"执行完整性检查失败: {e!s}", "issues": []}

    def get_database_size(self) -> Dict[str, Any]:
        """
        获取数据库大小信息

        Returns:
            Dict[str, Any]: 数据库大小信息
        """
        logger.debug("获取数据库大小信息")

        result = {
            "database_size_bytes": 0,
            "database_size_mb": 0,
            "database_size_gb": 0,
            "tables": [],
        }

        try:
            with get_db_session() as session:
                if "sqlite" in DATABASE_URL.lower():
                    # SQLite数据库大小
                    db_path = DATABASE_URL.replace("sqlite:///", "")
                    if os.path.exists(db_path):
                        size_bytes = os.path.getsize(db_path)
                        result["database_size_bytes"] = size_bytes
                        result["database_size_mb"] = round(size_bytes / (1024 * 1024), 2)
                        result["database_size_gb"] = round(size_bytes / (1024 * 1024 * 1024), 2)

                        # 获取表大小（SQLite不直接支持，使用估算）
                        tables = (
                            session.execute(
                                text("SELECT name FROM sqlite_master WHERE type='table'")
                            )
                            .scalars()
                            .all()
                        )

                        for table in tables:
                            if not table.isidentifier():
                                continue
                            count = (
                                session.execute(text(f"SELECT COUNT(*) FROM [{table}]")).scalar()
                                or 0
                            )

                            table_info = {
                                "name": table,
                                "rows": count,
                                "size_bytes": 0,  # SQLite不支持直接获取表大小
                                "size_mb": 0,
                            }

                            result["tables"].append(table_info)

                elif "postgresql" in DATABASE_URL.lower():
                    # PostgreSQL数据库大小
                    size_query = text(
                        """
                        SELECT pg_database_size(current_database()) as size
                    """
                    )

                    size_bytes = session.execute(size_query).scalar() or 0
                    result["database_size_bytes"] = size_bytes
                    result["database_size_mb"] = round(size_bytes / (1024 * 1024), 2)
                    result["database_size_gb"] = round(size_bytes / (1024 * 1024 * 1024), 2)

                    # 获取表大小
                    table_query = text(
                        """
                        SELECT
                            relname as table_name,
                            pg_total_relation_size(c.oid) as size_bytes,
                            reltuples as row_estimate
                        FROM pg_class c
                        LEFT JOIN pg_namespace n ON n.oid = c.relnamespace
                        WHERE relkind = 'r' AND n.nspname = 'public'
                    """
                    )

                    for row in session.execute(table_query):
                        table_info = {
                            "name": row.table_name,
                            "size_bytes": row.size_bytes,
                            "size_mb": round(row.size_bytes / (1024 * 1024), 2),
                            "rows": int(row.row_estimate),
                        }

                        result["tables"].append(table_info)

                elif "mysql" in DATABASE_URL.lower() or "mariadb" in DATABASE_URL.lower():
                    # MySQL数据库大小
                    size_query = text(
                        """
                        SELECT
                            SUM(data_length + index_length) as size
                        FROM information_schema.tables
                        WHERE table_schema = DATABASE()
                    """
                    )

                    size_bytes = session.execute(size_query).scalar() or 0
                    result["database_size_bytes"] = size_bytes
                    result["database_size_mb"] = round(size_bytes / (1024 * 1024), 2)
                    result["database_size_gb"] = round(size_bytes / (1024 * 1024 * 1024), 2)

                    # 获取表大小
                    table_query = text(
                        """
                        SELECT
                            table_name,
                            table_rows as rows,
                            data_length + index_length as size_bytes
                        FROM information_schema.tables
                        WHERE table_schema = DATABASE()
                    """
                    )

                    for row in session.execute(table_query):
                        table_info = {
                            "name": row.table_name,
                            "size_bytes": row.size_bytes,
                            "size_mb": round(row.size_bytes / (1024 * 1024), 2),
                            "rows": row.rows or 0,
                        }

                        result["tables"].append(table_info)

            # 按大小降序排序
            result["tables"].sort(key=lambda x: x["size_bytes"], reverse=True)

            return result
        except Exception as e:
            logger.error(f"获取数据库大小信息失败: {e!s}")
            return {
                "error": str(e),
                "database_size_bytes": 0,
                "database_size_mb": 0,
                "database_size_gb": 0,
                "tables": [],
            }

    def generate_performance_report(self) -> Dict[str, Any]:
        """
        生成数据库性能报告

        Returns:
            Dict[str, Any]: 性能报告数据
        """
        logger.info("生成数据库性能报告")

        report = {
            "generated_at": datetime.now().isoformat(),
            "health_status": self.get_health_status(force_refresh=True),
            "database_size": self.get_database_size(),
            "index_analysis": {},
            "slow_queries": [],
            "recommendations": [],
        }

        try:
            # 索引分析
            report["index_analysis"] = self._index_optimizer.analyze_index_usage()

            # 慢查询分析
            if "mysql" in DATABASE_URL.lower() or "mariadb" in DATABASE_URL.lower():
                with get_db_session() as session:
                    slow_query_result = session.execute(text("SHOW FULL PROCESSLIST"))

                    for row in slow_query_result:
                        if row.Time > 1 and row.Command.lower() != "sleep":
                            report["slow_queries"].append(
                                {
                                    "id": row.Id,
                                    "user": row.User,
                                    "host": row.Host,
                                    "db": row.db,
                                    "command": row.Command,
                                    "time_seconds": row.Time,
                                    "state": row.State,
                                    "info": row.Info,
                                }
                            )

            # 生成建议
            unused_indexes = report["index_analysis"].get("unused_indexes", [])
            if unused_indexes:
                report["recommendations"].append(
                    {
                        "type": "index",
                        "message": f"移除 {len(unused_indexes)} 个未使用的索引，可以提高写入性能",
                        "details": unused_indexes,
                    }
                )

            if report["health_status"]["backups"]["status"] == "warning":
                report["recommendations"].append(
                    {
                        "type": "backup",
                        "message": report["health_status"]["backups"]["message"],
                        "details": report["health_status"]["backups"]["details"],
                    }
                )

            if report["database_size"]["database_size_gb"] > 1:
                report["recommendations"].append(
                    {
                        "type": "maintenance",
                        "message": "定期运行VACUUM操作以回收空间并优化性能",
                        "details": {"current_size_gb": report["database_size"]["database_size_gb"]},
                    }
                )

            return report
        except Exception as e:
            logger.error(f"生成性能报告失败: {e!s}")
            report["error"] = str(e)
            return report


# 创建管理器工厂函数
def get_database_manager(config: Optional[Dict[str, Any]] = None) -> DatabaseManager:
    """
    获取数据库管理器单例

    Args:
        config: 配置字典，如果为None则使用默认配置

    Returns:
        DatabaseManager: 数据库管理器实例
    """
    return DatabaseManager(config)


if __name__ == "__main__":
    # 作为脚本运行时的简单命令行界面
    import argparse
    import json

    parser = argparse.ArgumentParser(description="数据库管理工具")
    parser.add_argument("--health", action="store_true", help="检查数据库健康状态")
    parser.add_argument("--optimize-indexes", action="store_true", help="优化数据库索引")
    parser.add_argument("--apply-changes", action="store_true", help="应用索引优化建议")
    parser.add_argument("--manage-partitions", action="store_true", help="管理数据库分区")
    parser.add_argument("--run-archiving", action="store_true", help="运行数据归档")
    parser.add_argument("--backup", action="store_true", help="创建数据库备份")
    parser.add_argument("--integrity", action="store_true", help="检查数据库完整性")
    parser.add_argument("--vacuum", action="store_true", help="执行VACUUM操作")
    parser.add_argument("--analyze", action="store_true", help="执行表统计信息分析")
    parser.add_argument("--report", action="store_true", help="生成性能报告")

    args = parser.parse_args()

    db_manager = get_database_manager()

    if args.health:
        health = db_manager.get_health_status(force_refresh=True)
        print(json.dumps(health, indent=2))

    if args.optimize_indexes:
        results = db_manager.optimize_indexes(apply_changes=args.apply_changes)
        print(json.dumps(results, indent=2))

    if args.manage_partitions:
        results = db_manager.manage_partitions()
        print(json.dumps(results, indent=2))

    if args.run_archiving:
        results = db_manager.run_archiving()
        print(json.dumps(results, indent=2))

    if args.backup:
        backup_path = db_manager.create_backup(description="命令行触发的备份")
        if backup_path:
            print(f"备份成功: {backup_path}")
        else:
            print("备份失败")

    if args.integrity:
        results = db_manager.check_integrity()
        print(json.dumps(results, indent=2))

    if args.vacuum:
        result = db_manager.vacuum_database()
        print(f"VACUUM操作{'成功' if result else '失败'}")

    if args.analyze:
        result = db_manager.analyze_tables()
        print(f"表统计信息分析{'成功' if result else '失败'}")

    if args.report:
        report = db_manager.generate_performance_report()
        report_file = f"database_performance_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"

        with open(report_file, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

        print(f"性能报告已保存到: {report_file}")
