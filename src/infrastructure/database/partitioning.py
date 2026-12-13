"""
数据分区和归档策略模块

提供数据表分区管理、自动分区创建和数据归档功能。
适用于数据量大的表，如分析结果和系统指标。
"""

import json
import logging
import os
import shutil
import zlib
from datetime import UTC, datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import and_, func, insert, select, text
from sqlalchemy.exc import SQLAlchemyError

from .config import (
    ARCHIVE_OLDER_THAN_DAYS,
    ARCHIVE_STORAGE_PATH,
    ENABLE_PARTITIONING,
    PARTITION_INTERVAL_DAYS,
)
from .connection import get_db_session
from .models import AnalysisResult, Base, DataPartition, SystemMetrics


logger = logging.getLogger(__name__)


def parse_database_url(url: str) -> Dict[str, Any]:
    """解析数据库连接URL为组件字典"""
    from urllib.parse import urlparse

    parsed = urlparse(url)
    return {
        "scheme": parsed.scheme,
        "host": parsed.hostname or "localhost",
        "port": parsed.port or 5432,
        "database": (parsed.path or "/").lstrip("/"),
        "user": parsed.username or "",
        "password": parsed.password or "",
    }


# 需要分区的表列表（表名和主键列）
PARTITIONED_TABLES = [
    ("analysis_results", "created_at", "id"),
    ("system_metrics", "metric_timestamp", "id"),
    ("vulnerability_records", "created_at", "id"),
]


def create_partition_table(table_name: str, date_column: str, id_column: str) -> bool:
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

    try:
        with get_db_session() as session:
            # 检查表是否已经是分区表
            check_sql = text(
                """
                SELECT 1 FROM information_schema.partitions
                WHERE table_schema = DATABASE() AND table_name = :table_name
                AND partition_name IS NOT NULL LIMIT 1
            """
            )

            result = session.execute(check_sql, {"table_name": table_name}).fetchone()

            if result:
                logger.info(f"表 {table_name} 已经是分区表")
                return True

            # 创建分区表（使用PARTITION BY RANGE）
            # 注意: 此操作需要表为InnoDB引擎且有主键
            alter_sql = text(
                f"""
                ALTER TABLE {table_name}
                PARTITION BY RANGE (TO_DAYS({date_column})) (
                    PARTITION p_future VALUES LESS THAN (MAXVALUE)
                )
            """
            )

            session.execute(alter_sql)
            session.commit()

            logger.info(f"成功将表 {table_name} 转换为分区表")
            return True

    except SQLAlchemyError as e:
        logger.error(f"创建分区表 {table_name} 失败: {e!s}")
        return False


def create_new_partition(table_name: str, date_column: str, start_date: datetime) -> bool:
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
        return False

    try:
        end_date = start_date + timedelta(days=PARTITION_INTERVAL_DAYS)
        partition_name = f"p_{start_date.strftime('%Y%m%d')}"

        with get_db_session() as session:
            # 检查分区是否已存在
            check_sql = text(
                """
                SELECT 1 FROM information_schema.partitions
                WHERE table_schema = DATABASE() AND table_name = :table_name
                AND partition_name = :partition_name LIMIT 1
            """
            )

            result = session.execute(
                check_sql, {"table_name": table_name, "partition_name": partition_name}
            ).fetchone()

            if result:
                logger.info(f"分区 {partition_name} 已经存在于表 {table_name}")
                return False

            # 计算结束日期对应的TO_DAYS值
            to_days_value = (end_date - datetime(1, 1, 1)).days + 366

            # 创建新分区
            alter_sql = text(
                f"""
                ALTER TABLE {table_name}
                REORGANIZE PARTITION p_future INTO (
                    PARTITION {partition_name} VALUES LESS THAN ({to_days_value}),
                    PARTITION p_future VALUES LESS THAN (MAXVALUE)
                )
            """
            )

            session.execute(alter_sql)

            # 记录分区元数据
            partition_record = DataPartition(
                table_name=table_name,
                partition_name=partition_name,
                start_date=start_date,
                end_date=end_date,
                is_active=True,
                is_archived=False,
                row_count=0,
            )

            session.add(partition_record)
            session.commit()

            logger.info(f"成功为表 {table_name} 创建分区 {partition_name}")
            return True

    except SQLAlchemyError as e:
        logger.error(f"为表 {table_name} 创建分区 {partition_name} 失败: {e!s}")
        return False


def manage_partitions() -> Dict[str, int]:
    """
    管理所有表的分区，创建新分区并归档旧分区

    Returns:
        Dict[str, int]: 每个操作的统计信息
    """
    if not ENABLE_PARTITIONING:
        logger.info("分区功能已禁用，跳过分区管理")
        return {"disabled": 1}

    stats = {"tables_checked": 0, "partitions_created": 0, "partitions_archived": 0, "errors": 0}

    try:
        # 确保存档目录存在
        os.makedirs(ARCHIVE_STORAGE_PATH, exist_ok=True)

        # 对每个需要分区的表进行管理
        for table_name, date_column, id_column in PARTITIONED_TABLES:
            stats["tables_checked"] += 1

            # 确保表是分区表
            if not create_partition_table(table_name, date_column, id_column):
                stats["errors"] += 1
                continue

            # 创建未来分区（预先创建未来3个月的分区）
            now = datetime.now(UTC)
            for i in range(3):
                start_date = now.replace(day=1) + timedelta(days=i * PARTITION_INTERVAL_DAYS)
                if create_new_partition(table_name, date_column, start_date):
                    stats["partitions_created"] += 1

            # 归档旧分区
            archive_count = archive_old_partitions(table_name, date_column)
            stats["partitions_archived"] += archive_count

        return stats

    except Exception as e:
        logger.error(f"分区管理过程中发生错误: {e!s}")
        stats["errors"] += 1
        return stats


def archive_old_partitions(table_name: str, date_column: str) -> int:
    """
    归档老旧分区数据

    Args:
        table_name: 表名
        date_column: 日期列名

    Returns:
        int: 归档的分区数量
    """
    archived_count = 0
    archive_date = datetime.now(UTC) - timedelta(days=ARCHIVE_OLDER_THAN_DAYS)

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
                # 导出分区数据到JSON文件
                export_success = export_partition_data(
                    table_name,
                    partition.partition_name,
                    date_column,
                    partition.start_date,
                    partition.end_date,
                )

                if export_success:
                    # 更新分区状态
                    partition.is_archived = True
                    partition.archive_path = os.path.join(
                        ARCHIVE_STORAGE_PATH, f"{table_name}_{partition.partition_name}.json.gz"
                    )

                    # 从数据库中删除分区数据（可选）
                    # 注意：在生产环境中应谨慎执行此操作
                    archive_sql = text(
                        f"""
                        ALTER TABLE {table_name} TRUNCATE PARTITION {partition.partition_name}
                    """
                    )

                    session.execute(archive_sql)
                    archived_count += 1

                    logger.info(f"已成功归档表 {table_name} 的分区 {partition.partition_name}")

            if partitions:
                session.commit()

        return archived_count

    except SQLAlchemyError as e:
        logger.error(f"归档表 {table_name} 的旧分区失败: {e!s}")
        return 0


def export_partition_data(
    table_name: str, partition_name: str, date_column: str, start_date: datetime, end_date: datetime
) -> bool:
    """
    导出分区数据到压缩文件

    Args:
        table_name: 表名
        partition_name: 分区名
        date_column: 日期列名
        start_date: 分区开始日期
        end_date: 分区结束日期

    Returns:
        bool: 导出是否成功
    """
    try:
        # 导出文件路径
        export_file = os.path.join(ARCHIVE_STORAGE_PATH, f"{table_name}_{partition_name}.json.gz")

        with get_db_session() as session:
            # 查询分区数据
            query_sql = text(
                f"""
                SELECT * FROM {table_name} PARTITION({partition_name})
            """
            )

            result = session.execute(query_sql)

            # 将结果转换为字典列表
            data = [dict(row) for row in result]

            # 记录行数
            partition_record = (
                session.query(DataPartition)
                .filter(
                    DataPartition.table_name == table_name,
                    DataPartition.partition_name == partition_name,
                )
                .first()
            )

            if partition_record:
                partition_record.row_count = len(data)

            # 格式化日期时间字段（JSON序列化）
            for row in data:
                for key, value in row.items():
                    if isinstance(value, datetime):
                        row[key] = value.isoformat()

            # 压缩导出
            with open(export_file, "wb") as f:
                json_data = json.dumps(data, ensure_ascii=False).encode("utf-8")
                compressed_data = zlib.compress(json_data)
                f.write(compressed_data)

            logger.info(f"已导出表 {table_name} 分区 {partition_name} 的 {len(data)} 条记录")
            return True

    except Exception as e:
        logger.error(f"导出表 {table_name} 分区 {partition_name} 数据失败: {e!s}")
        return False


def import_archived_data(archive_file: str, table_name: str) -> bool:
    """
    从归档文件导入数据回表

    Args:
        archive_file: 归档文件路径
        table_name: 表名

    Returns:
        bool: 导入是否成功
    """
    try:
        if not os.path.exists(archive_file):
            logger.error(f"归档文件不存在: {archive_file}")
            return False

        # 读取并解压数据
        with open(archive_file, "rb") as f:
            compressed_data = f.read()
            json_data = zlib.decompress(compressed_data).decode("utf-8")
            data = json.loads(json_data)

        if not data:
            logger.warning(f"归档文件 {archive_file} 中没有数据")
            return True

        # 获取表模型
        model_map = {
            "analysis_results": AnalysisResult,
            "system_metrics": SystemMetrics,
        }

        model_class = model_map.get(table_name)
        if not model_class:
            logger.error(f"未找到表 {table_name} 对应的模型类")
            return False

        # 导入数据
        with get_db_session() as session:
            for item in data:
                # 将日期时间字符串转回datetime对象
                for key, value in item.items():
                    if isinstance(value, str) and "T" in value and value.endswith("Z"):
                        try:
                            item[key] = datetime.fromisoformat(value.replace("Z", "+00:00"))
                        except ValueError:
                            pass

                stmt = insert(model_class).values(**item)
                session.execute(stmt)

            session.commit()
            logger.info(f"成功从 {archive_file} 导入 {len(data)} 条记录到表 {table_name}")
            return True

    except Exception as e:
        logger.error(f"从归档文件 {archive_file} 导入数据到表 {table_name} 失败: {e!s}")
        return False


def get_partition_statistics() -> List[Dict[str, Any]]:
    """
    获取所有分区的统计信息

    Returns:
        List[Dict[str, Any]]: 分区统计信息列表
    """
    try:
        with get_db_session() as session:
            # 获取分区信息
            stats_query = text(
                """
                SELECT
                    p.table_name,
                    p.partition_name,
                    p.start_date,
                    p.end_date,
                    p.is_active,
                    p.is_archived,
                    COALESCE(p.row_count, 0) AS recorded_count,
                    pt.rows AS current_count,
                    pt.data_length AS size_bytes
                FROM
                    data_partitions p
                LEFT JOIN
                    information_schema.partitions pt
                    ON pt.table_schema = DATABASE()
                    AND pt.table_name = p.table_name
                    AND pt.partition_name = p.partition_name
                ORDER BY
                    p.table_name, p.start_date DESC
            """
            )

            result = session.execute(stats_query)

            stats = []
            for row in result:
                stats.append(
                    {
                        "table_name": row.table_name,
                        "partition_name": row.partition_name,
                        "start_date": row.start_date.isoformat() if row.start_date else None,
                        "end_date": row.end_date.isoformat() if row.end_date else None,
                        "is_active": row.is_active,
                        "is_archived": row.is_archived,
                        "recorded_count": row.recorded_count,
                        "current_count": row.current_count,
                        "size_bytes": row.size_bytes,
                        "size_mb": (
                            round(row.size_bytes / (1024 * 1024), 2) if row.size_bytes else 0
                        ),
                    }
                )

            return stats

    except SQLAlchemyError as e:
        logger.error(f"获取分区统计信息失败: {e!s}")
        return []


def rotate_partitions(table_name: str, keep_partitions: int = 12) -> bool:
    """
    轮转分区，保留指定数量的分区，归档其余分区

    Args:
        table_name: 表名
        keep_partitions: 保留的分区数量

    Returns:
        bool: 操作是否成功
    """
    try:
        with get_db_session() as session:
            # 获取所有活动分区
            partitions = (
                session.query(DataPartition)
                .filter(
                    DataPartition.table_name == table_name,
                    DataPartition.is_active,
                    not DataPartition.is_archived,
                )
                .order_by(DataPartition.start_date.desc())
                .all()
            )

            # 如果分区数量小于等于保留数量，不需要轮转
            if len(partitions) <= keep_partitions:
                logger.info(
                    f"表 {table_name} 的分区数量 ({len(partitions)}) 未达到轮转阈值 ({keep_partitions})"
                )
                return True

            # 要归档的分区
            partitions_to_archive = partitions[keep_partitions:]

            archived_count = 0
            for partition in partitions_to_archive:
                date_column = next(
                    (col for table, col, _ in PARTITIONED_TABLES if table == table_name),
                    "created_at",
                )

                # 导出分区数据
                if export_partition_data(
                    table_name,
                    partition.partition_name,
                    date_column,
                    partition.start_date,
                    partition.end_date,
                ):
                    # 更新分区状态
                    partition.is_archived = True
                    partition.archive_path = os.path.join(
                        ARCHIVE_STORAGE_PATH, f"{table_name}_{partition.partition_name}.json.gz"
                    )

                    # 清空分区数据
                    clear_sql = text(
                        f"""
                        ALTER TABLE {table_name} TRUNCATE PARTITION {partition.partition_name}
                    """
                    )

                    session.execute(clear_sql)
                    archived_count += 1

            if archived_count > 0:
                session.commit()
                logger.info(f"已轮转表 {table_name} 的 {archived_count} 个分区")

            return True

    except SQLAlchemyError as e:
        logger.error(f"轮转表 {table_name} 的分区失败: {e!s}")
        return False
