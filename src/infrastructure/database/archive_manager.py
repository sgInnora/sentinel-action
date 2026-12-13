"""
数据归档管理模块

提供自动数据归档、查询和恢复功能，支持按时间、用量等策略管理数据生命周期。
包括定期归档、冷热数据分离和自动清理功能。
"""

import json
import logging
import os
import shutil
import tempfile
import time
import zlib
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from sqlalchemy import MetaData, Table, and_, func, inspect, select, text
from sqlalchemy.exc import SQLAlchemyError

from .config import ARCHIVE_OLDER_THAN_DAYS, ARCHIVE_STORAGE_PATH, DATABASE_URL, ENABLE_PARTITIONING
from .connection import DatabaseConnection, get_db_session
from .models import BackupRecord, Base, DataPartition
from .partitioning import (
    export_partition_data,
    import_archived_data,
    manage_partitions,
    parse_database_url,
)


logger = logging.getLogger(__name__)

# 归档策略常量
ARCHIVE_POLICY_TIME = "time"  # 基于时间的归档
ARCHIVE_POLICY_SIZE = "size"  # 基于数据量的归档
ARCHIVE_POLICY_ACTIVITY = "activity"  # 基于访问活跃度的归档

# 默认归档配置
DEFAULT_ARCHIVE_CONFIG = {
    "analysis_results": {
        "policy": ARCHIVE_POLICY_TIME,
        "retention_days": 365,
        "max_size_gb": 10,
        "inactivity_days": 180,
    },
    "vulnerability_records": {
        "policy": ARCHIVE_POLICY_TIME,
        "retention_days": 365,
        "max_size_gb": 5,
        "inactivity_days": 180,
    },
    "system_metrics": {
        "policy": ARCHIVE_POLICY_TIME,
        "retention_days": 90,
        "max_size_gb": 2,
        "inactivity_days": 30,
    },
}


class ArchiveManager:
    """数据归档管理器，提供数据生命周期管理功能"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化归档管理器

        Args:
            config: 归档配置，如果为None则使用默认配置
        """
        self.config = config or DEFAULT_ARCHIVE_CONFIG

        # 确保归档存储目录存在
        os.makedirs(ARCHIVE_STORAGE_PATH, exist_ok=True)

        # 数据库信息
        self.db_info = parse_database_url(DATABASE_URL)
        self.metadata = MetaData()

        # 创建归档日志目录
        self.log_dir = os.path.join(ARCHIVE_STORAGE_PATH, "logs")
        os.makedirs(self.log_dir, exist_ok=True)

    def run_archive_cycle(self) -> Dict[str, Any]:
        """
        执行一个完整的归档周期

        Returns:
            Dict[str, Any]: 归档操作统计
        """
        stats = {
            "started_at": datetime.now().isoformat(),
            "tables_processed": 0,
            "rows_archived": 0,
            "bytes_archived": 0,
            "errors": 0,
            "tables": {},
        }

        try:
            # 分析数据库表结构
            inspector = inspect(DatabaseConnection()._write_engine)
            tables = inspector.get_table_names()

            # 处理配置中的每个表
            for table_name, table_config in self.config.items():
                if table_name not in tables:
                    logger.warning(f"配置中的表不存在: {table_name}")
                    continue

                stats["tables_processed"] += 1
                table_stats = {
                    "policy": table_config["policy"],
                    "rows_archived": 0,
                    "bytes_archived": 0,
                    "archive_files": [],
                    "errors": [],
                }

                try:
                    # 根据归档策略执行归档
                    policy = table_config["policy"]

                    if policy == ARCHIVE_POLICY_TIME:
                        # 基于时间的归档
                        retention_days = table_config.get("retention_days", ARCHIVE_OLDER_THAN_DAYS)
                        archive_date = datetime.now() - timedelta(days=retention_days)

                        if ENABLE_PARTITIONING:
                            # 使用分区机制归档
                            archive_results = self._archive_partitioned_table_by_time(
                                table_name, archive_date
                            )
                        else:
                            # 直接基于日期范围归档
                            archive_results = self._archive_table_by_time(table_name, archive_date)

                    elif policy == ARCHIVE_POLICY_SIZE:
                        # 基于大小的归档
                        max_size_gb = table_config.get("max_size_gb", 10)
                        archive_results = self._archive_table_by_size(table_name, max_size_gb)

                    elif policy == ARCHIVE_POLICY_ACTIVITY:
                        # 基于活跃度的归档
                        inactivity_days = table_config.get("inactivity_days", 180)
                        archive_results = self._archive_table_by_activity(
                            table_name, inactivity_days
                        )

                    else:
                        logger.warning(f"不支持的归档策略: {policy}")
                        archive_results = {"error": f"不支持的归档策略: {policy}"}

                    # 更新统计信息
                    table_stats["rows_archived"] = archive_results.get("rows_archived", 0)
                    table_stats["bytes_archived"] = archive_results.get("bytes_archived", 0)
                    table_stats["archive_files"] = archive_results.get("archive_files", [])

                    if "error" in archive_results:
                        table_stats["errors"].append(archive_results["error"])
                        stats["errors"] += 1

                    stats["rows_archived"] += table_stats["rows_archived"]
                    stats["bytes_archived"] += table_stats["bytes_archived"]

                except Exception as e:
                    error_msg = f"归档表 {table_name} 失败: {e!s}"
                    logger.error(error_msg)
                    table_stats["errors"].append(error_msg)
                    stats["errors"] += 1

                stats["tables"][table_name] = table_stats

            # 如果启用了分区，管理分区
            if ENABLE_PARTITIONING:
                partition_stats = manage_partitions()
                stats["partition_management"] = partition_stats

            # 记录归档操作完成时间
            stats["completed_at"] = datetime.now().isoformat()
            stats["duration_seconds"] = (
                datetime.fromisoformat(stats["completed_at"])
                - datetime.fromisoformat(stats["started_at"])
            ).total_seconds()

            # 保存归档日志
            self._save_archive_log(stats)

            return stats

        except Exception as e:
            error_msg = f"执行归档周期失败: {e!s}"
            logger.error(error_msg)

            stats["completed_at"] = datetime.now().isoformat()
            stats["duration_seconds"] = (
                datetime.fromisoformat(stats["completed_at"])
                - datetime.fromisoformat(stats["started_at"])
            ).total_seconds()
            stats["fatal_error"] = error_msg
            stats["errors"] += 1

            # 保存归档日志
            self._save_archive_log(stats)

            return stats

    def _archive_partitioned_table_by_time(
        self, table_name: str, archive_date: datetime
    ) -> Dict[str, Any]:
        """
        归档分区表中早于指定日期的数据

        Args:
            table_name: 表名
            archive_date: 归档截止日期

        Returns:
            Dict[str, Any]: 归档结果统计
        """
        results = {"rows_archived": 0, "bytes_archived": 0, "archive_files": []}

        try:
            with get_db_session() as session:
                # 查找需要归档的分区
                partitions = (
                    session.query(DataPartition)
                    .filter(
                        DataPartition.table_name == table_name,
                        DataPartition.end_date < archive_date,
                        not DataPartition.is_archived,
                        DataPartition.is_active,
                    )
                    .all()
                )

                for partition in partitions:
                    # 导出分区数据
                    partition_name = partition.partition_name
                    date_column = self._get_date_column(table_name)

                    archive_file = os.path.join(
                        ARCHIVE_STORAGE_PATH,
                        f"{table_name}_{partition_name}_{datetime.now().strftime('%Y%m%d')}.json.gz",
                    )

                    # 导出数据
                    export_success = export_partition_data(
                        table_name,
                        partition_name,
                        date_column,
                        partition.start_date,
                        partition.end_date,
                    )

                    if export_success:
                        # 获取归档文件大小
                        file_size = os.path.getsize(archive_file)

                        # 清空分区数据
                        truncate_sql = text(
                            f"""
                            ALTER TABLE {table_name} TRUNCATE PARTITION {partition_name}
                        """
                        )

                        session.execute(truncate_sql)

                        # 更新分区记录
                        partition.is_archived = True
                        partition.archive_path = archive_file

                        # 更新统计
                        results["rows_archived"] += partition.row_count or 0
                        results["bytes_archived"] += file_size
                        results["archive_files"].append(archive_file)

                if partitions:
                    session.commit()
                    logger.info(f"已归档表 {table_name} 的 {len(partitions)} 个分区")
                else:
                    logger.info(f"表 {table_name} 没有需要归档的分区")

            return results

        except Exception as e:
            error_msg = f"归档分区表 {table_name} 失败: {e!s}"
            logger.error(error_msg)
            results["error"] = error_msg
            return results

    def _archive_table_by_time(self, table_name: str, archive_date: datetime) -> Dict[str, Any]:
        """
        归档表中早于指定日期的数据

        Args:
            table_name: 表名
            archive_date: 归档截止日期

        Returns:
            Dict[str, Any]: 归档结果统计
        """
        results = {"rows_archived": 0, "bytes_archived": 0, "archive_files": []}

        try:
            date_column = self._get_date_column(table_name)

            if not date_column:
                error_msg = f"表 {table_name} 没有找到日期列"
                logger.error(error_msg)
                results["error"] = error_msg
                return results

            # 生成归档文件名
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            archive_file = os.path.join(
                ARCHIVE_STORAGE_PATH,
                f"{table_name}_before_{archive_date.strftime('%Y%m%d')}_{timestamp}.json.gz",
            )

            with get_db_session() as session:
                # 查询要归档的数据
                query = text(
                    f"""
                    SELECT * FROM {table_name}
                    WHERE {date_column} < :archive_date
                """
                )

                result = session.execute(query, {"archive_date": archive_date})

                # 将结果转换为字典列表
                data = [dict(row) for row in result]

                # 记录行数
                row_count = len(data)

                if row_count == 0:
                    logger.info(f"表 {table_name} 没有早于 {archive_date} 的数据需要归档")
                    return results

                # 格式化日期时间字段（JSON序列化）
                for row in data:
                    for key, value in row.items():
                        if isinstance(value, datetime):
                            row[key] = value.isoformat()

                # 压缩导出
                with open(archive_file, "wb") as f:
                    json_data = json.dumps(data, ensure_ascii=False).encode("utf-8")
                    compressed_data = zlib.compress(json_data)
                    f.write(compressed_data)

                # 获取归档文件大小
                file_size = os.path.getsize(archive_file)

                # 从数据库中删除已归档的数据
                delete_query = text(
                    f"""
                    DELETE FROM {table_name}
                    WHERE {date_column} < :archive_date
                """
                )

                session.execute(delete_query, {"archive_date": archive_date})
                session.commit()

                # 创建归档记录
                archive_record = DataPartition(
                    table_name=table_name,
                    partition_name=f"time_archive_{timestamp}",
                    start_date=datetime.min,
                    end_date=archive_date,
                    is_active=False,
                    is_archived=True,
                    archive_path=archive_file,
                    row_count=row_count,
                )

                session.add(archive_record)
                session.commit()

                # 更新统计
                results["rows_archived"] = row_count
                results["bytes_archived"] = file_size
                results["archive_files"].append(archive_file)

                logger.info(f"已归档表 {table_name} 的 {row_count} 行数据到 {archive_file}")

            return results

        except Exception as e:
            error_msg = f"归档表 {table_name} 失败: {e!s}"
            logger.error(error_msg)
            results["error"] = error_msg
            return results

    def _archive_table_by_size(self, table_name: str, max_size_gb: float) -> Dict[str, Any]:
        """
        当表大小超过阈值时归档最旧的数据

        Args:
            table_name: 表名
            max_size_gb: 最大表大小（GB）

        Returns:
            Dict[str, Any]: 归档结果统计
        """
        results = {"rows_archived": 0, "bytes_archived": 0, "archive_files": []}

        try:
            # 获取表大小
            table_size_gb = self._get_table_size_gb(table_name)

            if table_size_gb <= max_size_gb:
                logger.info(
                    f"表 {table_name} 大小 ({table_size_gb:.2f} GB) 未超过阈值 ({max_size_gb} GB)"
                )
                return results

            # 计算需要归档的数据量
            excess_size_gb = table_size_gb - max_size_gb

            # 获取日期列
            date_column = self._get_date_column(table_name)

            if not date_column:
                error_msg = f"表 {table_name} 没有找到日期列，无法按大小归档"
                logger.error(error_msg)
                results["error"] = error_msg
                return results

            with get_db_session() as session:
                # 估算每条记录的平均大小
                count_query = text(f"SELECT COUNT(*) FROM {table_name}")
                total_rows = session.execute(count_query).scalar() or 1

                avg_row_size_bytes = (table_size_gb * 1024 * 1024 * 1024) / total_rows

                # 计算需要归档的记录数
                rows_to_archive = int((excess_size_gb * 1024 * 1024 * 1024) / avg_row_size_bytes)

                # 查找日期阈值（保留最新的记录）
                cutoff_query = text(
                    f"""
                    SELECT {date_column} FROM {table_name}
                    ORDER BY {date_column} ASC
                    LIMIT 1 OFFSET :offset
                """
                )

                try:
                    cutoff_date = session.execute(
                        cutoff_query, {"offset": rows_to_archive}
                    ).scalar()

                    if not cutoff_date:
                        # 如果无法确定日期阈值，使用当前日期减去一年
                        cutoff_date = datetime.now() - timedelta(days=365)
                except Exception as e:
                    logger.warning(f"无法确定日期阈值: {e!s}")
                    cutoff_date = datetime.now() - timedelta(days=365)

                # 使用基于时间的归档方法
                return self._archive_table_by_time(table_name, cutoff_date)

        except Exception as e:
            error_msg = f"按大小归档表 {table_name} 失败: {e!s}"
            logger.error(error_msg)
            results["error"] = error_msg
            return results

    def _archive_table_by_activity(self, table_name: str, inactivity_days: int) -> Dict[str, Any]:
        """
        归档长时间不活跃的数据

        Args:
            table_name: 表名
            inactivity_days: 不活跃天数阈值

        Returns:
            Dict[str, Any]: 归档结果统计
        """
        results = {"rows_archived": 0, "bytes_archived": 0, "archive_files": []}

        try:
            # 处理不活跃数据的不同方法
            # 1. 如果表有最后访问时间列，使用该列
            # 2. 如果表没有访问时间列，退化为基于创建时间的归档

            # 尝试查找最后访问时间列
            activity_column = self._get_activity_column(table_name)

            if not activity_column:
                # 退化为基于创建时间的归档
                logger.info(f"表 {table_name} 没有找到活跃度列，退化为基于创建时间的归档")
                date_column = self._get_date_column(table_name)

                if not date_column:
                    error_msg = f"表 {table_name} 没有找到创建时间列，无法按活跃度归档"
                    logger.error(error_msg)
                    results["error"] = error_msg
                    return results

                # 使用基于时间的归档方法
                inactivity_date = datetime.now() - timedelta(days=inactivity_days)
                return self._archive_table_by_time(table_name, inactivity_date)

            # 使用活跃度列归档
            inactivity_date = datetime.now() - timedelta(days=inactivity_days)

            # 生成归档文件名
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            archive_file = os.path.join(
                ARCHIVE_STORAGE_PATH,
                f"{table_name}_inactive_{inactivity_days}days_{timestamp}.json.gz",
            )

            with get_db_session() as session:
                # 查询要归档的数据
                query = text(
                    f"""
                    SELECT * FROM {table_name}
                    WHERE {activity_column} < :inactivity_date OR {activity_column} IS NULL
                """
                )

                result = session.execute(query, {"inactivity_date": inactivity_date})

                # 将结果转换为字典列表
                data = [dict(row) for row in result]

                # 记录行数
                row_count = len(data)

                if row_count == 0:
                    logger.info(f"表 {table_name} 没有不活跃的数据需要归档")
                    return results

                # 格式化日期时间字段（JSON序列化）
                for row in data:
                    for key, value in row.items():
                        if isinstance(value, datetime):
                            row[key] = value.isoformat()

                # 压缩导出
                with open(archive_file, "wb") as f:
                    json_data = json.dumps(data, ensure_ascii=False).encode("utf-8")
                    compressed_data = zlib.compress(json_data)
                    f.write(compressed_data)

                # 获取归档文件大小
                file_size = os.path.getsize(archive_file)

                # 从数据库中删除已归档的数据
                delete_query = text(
                    f"""
                    DELETE FROM {table_name}
                    WHERE {activity_column} < :inactivity_date OR {activity_column} IS NULL
                """
                )

                session.execute(delete_query, {"inactivity_date": inactivity_date})
                session.commit()

                # 创建归档记录
                archive_record = DataPartition(
                    table_name=table_name,
                    partition_name=f"activity_archive_{timestamp}",
                    start_date=datetime.min,
                    end_date=inactivity_date,
                    is_active=False,
                    is_archived=True,
                    archive_path=archive_file,
                    row_count=row_count,
                )

                session.add(archive_record)
                session.commit()

                # 更新统计
                results["rows_archived"] = row_count
                results["bytes_archived"] = file_size
                results["archive_files"].append(archive_file)

                logger.info(f"已归档表 {table_name} 的 {row_count} 行不活跃数据到 {archive_file}")

            return results

        except Exception as e:
            error_msg = f"按活跃度归档表 {table_name} 失败: {e!s}"
            logger.error(error_msg)
            results["error"] = error_msg
            return results

    def _get_date_column(self, table_name: str) -> Optional[str]:
        """
        获取表的日期列（优先级：created_at > updated_at > timestamp > date）

        Args:
            table_name: 表名

        Returns:
            Optional[str]: 日期列名，如果没有找到则返回None
        """
        inspector = inspect(DatabaseConnection()._write_engine)
        columns = inspector.get_columns(table_name)

        date_columns = []
        for column in columns:
            column_name = column["name"]
            column_type = str(column["type"]).lower()

            if any(date_keyword in column_type for date_keyword in ["date", "time", "timestamp"]):
                date_columns.append(column_name)

        # 优先级排序
        priority_names = [
            "created_at",
            "creation_date",
            "created",
            "timestamp",
            "date",
            "updated_at",
        ]

        for name in priority_names:
            if name in date_columns:
                return name

        # 如果没有优先级名称，返回第一个日期列
        return date_columns[0] if date_columns else None

    def _get_activity_column(self, table_name: str) -> Optional[str]:
        """
        获取表的活跃度列（优先级：last_accessed > accessed_at > updated_at）

        Args:
            table_name: 表名

        Returns:
            Optional[str]: 活跃度列名，如果没有找到则返回None
        """
        inspector = inspect(DatabaseConnection()._write_engine)
        columns = inspector.get_columns(table_name)

        # 活跃度列名列表
        activity_names = [
            "last_accessed",
            "accessed_at",
            "last_update",
            "updated_at",
            "update_time",
        ]

        for name in activity_names:
            for column in columns:
                if column["name"] == name:
                    return name

        return None

    def _get_table_size_gb(self, table_name: str) -> float:
        """
        获取表大小（GB）

        Args:
            table_name: 表名

        Returns:
            float: 表大小（GB）
        """
        try:
            with get_db_session() as session:
                # 不同数据库系统的表大小查询
                if "mysql" in DATABASE_URL.lower() or "mariadb" in DATABASE_URL.lower():
                    query = text(
                        """
                        SELECT
                            ROUND(((data_length + index_length) / 1024 / 1024 / 1024), 2) AS size_gb
                        FROM
                            information_schema.tables
                        WHERE
                            table_schema = DATABASE() AND table_name = :table_name
                    """
                    )

                    result = session.execute(query, {"table_name": table_name}).scalar()
                    return float(result or 0)

                if "postgresql" in DATABASE_URL.lower():
                    query = text(
                        """
                        SELECT
                            pg_total_relation_size(c.oid) / 1024 / 1024 / 1024.0 AS size_gb
                        FROM
                            pg_class c
                        LEFT JOIN
                            pg_namespace n ON n.oid = c.relnamespace
                        WHERE
                            c.relkind = 'r' AND n.nspname = 'public' AND c.relname = :table_name
                    """
                    )

                    result = session.execute(query, {"table_name": table_name}).scalar()
                    return float(result or 0)

                if "sqlite" in DATABASE_URL.lower():
                    # SQLite不直接提供表大小，使用文件大小和估算
                    db_path = self.db_info["database"]

                    # 获取数据库文件大小
                    if os.path.exists(db_path):
                        file_size = os.path.getsize(db_path)

                        # 获取表的行数占总行数的比例
                        table_count = (
                            session.execute(text(f"SELECT COUNT(*) FROM [{table_name}]")).scalar()
                            or 1
                        )
                        total_count = 1

                        # 获取所有表的总行数（粗略估计）
                        for t in inspector.get_table_names():
                            try:
                                t_count = (
                                    session.execute(text(f"SELECT COUNT(*) FROM {t}")).scalar() or 0
                                )
                                total_count += t_count
                            except Exception:
                                pass

                        # 估算表大小
                        if total_count > 0:
                            ratio = table_count / total_count
                            table_size = (file_size * ratio) / (1024 * 1024 * 1024)  # 转换为GB
                            return float(table_size)

                    # 如果无法估算，使用行数和平均行大小估算
                    row_count = (
                        session.execute(text(f"SELECT COUNT(*) FROM [{table_name}]")).scalar() or 0
                    )
                    avg_row_size = 1024  # 假设平均每行1KB

                    return (row_count * avg_row_size) / (1024 * 1024 * 1024)  # 转换为GB

                # 通用方法：使用行数和估计的平均行大小
                row_count = (
                    session.execute(text(f"SELECT COUNT(*) FROM [{table_name}]")).scalar() or 0
                )

                # 获取列数
                columns = inspector.get_columns(table_name)
                column_count = len(columns)

                # 估计平均行大小（每列约100字节）
                avg_row_size = column_count * 100

                return (row_count * avg_row_size) / (1024 * 1024 * 1024)  # 转换为GB

        except Exception as e:
            logger.warning(f"获取表 {table_name} 大小失败: {e!s}")
            return 0.0

    def _save_archive_log(self, stats: Dict[str, Any]) -> None:
        """
        保存归档操作日志

        Args:
            stats: 归档操作统计
        """
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            log_file = os.path.join(self.log_dir, f"archive_log_{timestamp}.json")

            with open(log_file, "w", encoding="utf-8") as f:
                json.dump(stats, f, indent=2)

            logger.info(f"归档操作日志已保存到: {log_file}")

            # 清理旧日志文件（保留最近30个）
            self._cleanup_old_logs()
        except Exception as e:
            logger.error(f"保存归档操作日志失败: {e!s}")

    def _cleanup_old_logs(self, keep_count: int = 30) -> None:
        """
        清理旧日志文件，只保留最近的几个

        Args:
            keep_count: 保留的日志文件数量
        """
        try:
            # 获取所有日志文件
            log_files = [
                os.path.join(self.log_dir, f)
                for f in os.listdir(self.log_dir)
                if f.startswith("archive_log_") and f.endswith(".json")
            ]

            # 按修改时间排序
            log_files.sort(key=os.path.getmtime, reverse=True)

            # 删除旧文件
            for log_file in log_files[keep_count:]:
                os.remove(log_file)
                logger.debug(f"已删除旧日志文件: {log_file}")
        except Exception as e:
            logger.error(f"清理旧日志文件失败: {e!s}")

    def restore_archived_data(self, archive_file: str) -> Dict[str, Any]:
        """
        从归档文件恢复数据

        Args:
            archive_file: 归档文件路径

        Returns:
            Dict[str, Any]: 恢复结果统计
        """
        results = {
            "archive_file": archive_file,
            "rows_restored": 0,
            "success": False,
            "error": None,
        }

        try:
            if not os.path.exists(archive_file):
                error_msg = f"归档文件不存在: {archive_file}"
                logger.error(error_msg)
                results["error"] = error_msg
                return results

            # 提取表名
            archive_filename = os.path.basename(archive_file)
            table_name_match = archive_filename.split("_")[0]

            # 验证表名
            inspector = inspect(DatabaseConnection()._write_engine)
            if table_name_match not in inspector.get_table_names():
                error_msg = f"找不到表: {table_name_match}"
                logger.error(error_msg)
                results["error"] = error_msg
                return results

            # 读取归档文件内容
            with open(archive_file, "rb") as f:
                compressed_data = f.read()
                json_data = zlib.decompress(compressed_data).decode("utf-8")
                data = json.loads(json_data)

            if not data:
                logger.warning(f"归档文件 {archive_file} 中没有数据")
                results["success"] = True
                return results

            # 将数据插入表中
            with get_db_session() as session:
                # 获取表的列信息
                columns = inspector.get_columns(table_name_match)
                column_names = [column["name"] for column in columns]

                # 对于每个记录，构建插入语句
                for record in data:
                    # 过滤掉不在表结构中的列
                    filtered_record = {k: v for k, v in record.items() if k in column_names}

                    # 处理日期时间字段
                    for key, value in filtered_record.items():
                        if isinstance(value, str) and "T" in value:
                            # 尝试解析ISO格式的日期时间字符串
                            try:
                                # 处理带时区和不带时区的情况
                                if value.endswith("Z"):
                                    filtered_record[key] = datetime.fromisoformat(
                                        value.replace("Z", "+00:00")
                                    )
                                else:
                                    filtered_record[key] = datetime.fromisoformat(value)
                            except ValueError:
                                pass

                    # 构建INSERT语句
                    columns_str = ", ".join(filtered_record.keys())
                    placeholders = ", ".join(f":{key}" for key in filtered_record.keys())

                    insert_query = text(
                        f"""
                        INSERT INTO {table_name_match} ({columns_str})
                        VALUES ({placeholders})
                    """
                    )

                    session.execute(insert_query, filtered_record)

                session.commit()

                # 更新统计
                results["rows_restored"] = len(data)
                results["success"] = True

                logger.info(f"已从 {archive_file} 恢复 {len(data)} 行数据到表 {table_name_match}")

            return results

        except Exception as e:
            error_msg = f"恢复归档数据失败: {e!s}"
            logger.error(error_msg)
            results["error"] = error_msg
            return results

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
        try:
            with get_db_session() as session:
                # 构建查询
                query = session.query(DataPartition).filter(
                    DataPartition.is_archived, DataPartition.archive_path.isnot(None)
                )

                # 应用表名过滤
                if table_name:
                    query = query.filter(DataPartition.table_name == table_name)

                # 按时间倒序，限制数量
                archives = query.order_by(DataPartition.end_date.desc()).limit(limit).all()

                # 格式化结果
                results = []
                for archive in archives:
                    # 检查文件是否存在
                    file_exists = (
                        os.path.exists(archive.archive_path) if archive.archive_path else False
                    )

                    # 获取文件大小
                    file_size = 0
                    if file_exists and archive.archive_path:
                        file_size = os.path.getsize(archive.archive_path)

                    results.append(
                        {
                            "id": archive.id,
                            "table_name": archive.table_name,
                            "partition_name": archive.partition_name,
                            "start_date": (
                                archive.start_date.isoformat() if archive.start_date else None
                            ),
                            "end_date": archive.end_date.isoformat() if archive.end_date else None,
                            "row_count": archive.row_count,
                            "archive_path": archive.archive_path,
                            "file_exists": file_exists,
                            "file_size_bytes": file_size,
                            "file_size_mb": (
                                round(file_size / (1024 * 1024), 2) if file_size > 0 else 0
                            ),
                        }
                    )

                return results

        except Exception as e:
            logger.error(f"列出归档文件失败: {e!s}")
            return []

    def get_archive_statistics(self) -> Dict[str, Any]:
        """
        获取归档统计信息

        Returns:
            Dict[str, Any]: 归档统计信息
        """
        try:
            with get_db_session() as session:
                # 获取归档总数
                total_archives = (
                    session.query(DataPartition).filter(DataPartition.is_archived).count()
                )

                # 按表统计归档数量
                table_stats = {}
                table_query = text(
                    """
                    SELECT
                        table_name,
                        COUNT(*) as archive_count,
                        SUM(row_count) as total_rows
                    FROM
                        data_partitions
                    WHERE
                        is_archived = 1
                    GROUP BY
                        table_name
                """
                )

                table_results = session.execute(table_query)

                for row in table_results:
                    table_stats[row.table_name] = {
                        "archive_count": row.archive_count,
                        "total_rows": row.total_rows or 0,
                    }

                # 获取归档存储使用情况
                total_size = 0
                file_count = 0

                # 遍历归档目录
                for root, _, files in os.walk(ARCHIVE_STORAGE_PATH):
                    for file in files:
                        if file.endswith(".json.gz"):
                            file_path = os.path.join(root, file)
                            total_size += os.path.getsize(file_path)
                            file_count += 1

                # 最近的归档操作
                recent_archives = []
                recent_query = (
                    session.query(DataPartition)
                    .filter(DataPartition.is_archived)
                    .order_by(DataPartition.id.desc())
                    .limit(5)
                    .all()
                )

                for archive in recent_query:
                    recent_archives.append(
                        {
                            "table_name": archive.table_name,
                            "partition_name": archive.partition_name,
                            "row_count": archive.row_count,
                            "end_date": archive.end_date.isoformat() if archive.end_date else None,
                        }
                    )

                return {
                    "total_archives": total_archives,
                    "table_statistics": table_stats,
                    "storage_usage": {
                        "total_size_bytes": total_size,
                        "total_size_mb": round(total_size / (1024 * 1024), 2),
                        "total_size_gb": round(total_size / (1024 * 1024 * 1024), 2),
                        "file_count": file_count,
                    },
                    "recent_archives": recent_archives,
                }

        except Exception as e:
            logger.error(f"获取归档统计信息失败: {e!s}")
            return {
                "error": str(e),
                "total_archives": 0,
                "table_statistics": {},
                "storage_usage": {
                    "total_size_bytes": 0,
                    "total_size_mb": 0,
                    "total_size_gb": 0,
                    "file_count": 0,
                },
                "recent_archives": [],
            }


def run_archive_maintenance(config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    运行归档维护任务

    Args:
        config: 归档配置，如果为None则使用默认配置

    Returns:
        Dict[str, Any]: 归档操作统计
    """
    archive_manager = ArchiveManager(config)
    return archive_manager.run_archive_cycle()


if __name__ == "__main__":
    # 作为脚本运行时的简单命令行界面
    import argparse

    parser = argparse.ArgumentParser(description="数据归档管理工具")
    parser.add_argument("--run", action="store_true", help="运行归档维护任务")
    parser.add_argument("--restore", help="从归档文件恢复数据")
    parser.add_argument("--list", action="store_true", help="列出归档文件")
    parser.add_argument("--table", help="指定表名（与--list一起使用）")
    parser.add_argument("--stats", action="store_true", help="显示归档统计信息")

    args = parser.parse_args()

    archive_manager = ArchiveManager()

    if args.run:
        print("正在运行归档维护任务...")
        stats = archive_manager.run_archive_cycle()
        print(
            f"归档任务完成: 处理了 {stats['tables_processed']} 个表, 归档了 {stats['rows_archived']} 行数据"
        )
        print(f"总计归档: {round(stats['bytes_archived'] / (1024 * 1024), 2)} MB")

    elif args.restore:
        print(f"正在从 {args.restore} 恢复数据...")
        result = archive_manager.restore_archived_data(args.restore)
        if result["success"]:
            print(f"成功恢复 {result['rows_restored']} 行数据")
        else:
            print(f"恢复失败: {result['error']}")

    elif args.list:
        print("归档文件列表:")
        archives = archive_manager.list_archives(args.table)
        for i, archive in enumerate(archives, 1):
            print(f"{i}. 表: {archive['table_name']}, 分区: {archive['partition_name']}")
            print(f"   日期范围: {archive['start_date']} 到 {archive['end_date']}")
            print(f"   行数: {archive['row_count']}, 大小: {archive['file_size_mb']} MB")
            print(
                f"   文件: {archive['archive_path']} ({'存在' if archive['file_exists'] else '缺失'})"
            )
            print()

    elif args.stats:
        print("归档统计信息:")
        stats = archive_manager.get_archive_statistics()
        print(f"总归档数: {stats['total_archives']}")
        print(
            f"存储使用: {stats['storage_usage']['total_size_gb']:.2f} GB ({stats['storage_usage']['file_count']} 个文件)"
        )
        print("\n表统计:")
        for table, table_stats in stats["table_statistics"].items():
            print(
                f"  {table}: {table_stats['archive_count']} 个归档, {table_stats['total_rows']} 行数据"
            )

    else:
        parser.print_help()
