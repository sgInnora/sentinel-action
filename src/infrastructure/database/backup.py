"""
数据库备份和恢复模块

提供数据库备份、恢复和维护功能，支持全量备份、增量备份和日志备份。
"""

import hashlib
import json
import logging
import os
import shutil
import subprocess
import tempfile
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from .config import ARCHIVE_STORAGE_PATH, DATABASE_URL
from .connection import DatabaseConnection, get_db_session
from .models import BackupRecord


logger = logging.getLogger(__name__)

# 备份存储路径
BACKUP_STORAGE_PATH = os.path.join(ARCHIVE_STORAGE_PATH, "backups")


def create_full_backup(description: str = "") -> Optional[str]:
    """
    创建完整数据库备份

    Args:
        description: 备份描述

    Returns:
        Optional[str]: 备份文件路径，如果失败则返回None
    """
    try:
        # 确保备份目录存在
        os.makedirs(BACKUP_STORAGE_PATH, exist_ok=True)

        # 创建备份子目录
        backup_timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        backup_dir = os.path.join(BACKUP_STORAGE_PATH, f"full_{backup_timestamp}")
        os.makedirs(backup_dir, exist_ok=True)

        # 备份文件路径
        backup_file = os.path.join(backup_dir, f"full_backup_{backup_timestamp}.sql")

        # 从DATABASE_URL提取数据库连接信息
        db_info = parse_database_url(DATABASE_URL)

        if db_info["type"] == "sqlite":
            # SQLite备份
            return create_sqlite_backup(
                db_info["database"], backup_file, backup_timestamp, description
            )
        if db_info["type"] == "mysql":
            # MySQL备份
            return create_mysql_backup(db_info, backup_file, backup_timestamp, description)
        if db_info["type"] == "postgresql":
            # PostgreSQL备份
            return create_postgresql_backup(db_info, backup_file, backup_timestamp, description)
        logger.error(f"不支持的数据库类型: {db_info['type']}")
        return None
    except Exception as e:
        logger.error(f"创建完整备份失败: {e!s}")
        return None


def create_sqlite_backup(
    db_path: str, backup_file: str, backup_timestamp: str, description: str
) -> Optional[str]:
    """
    创建SQLite数据库备份

    Args:
        db_path: 数据库文件路径
        backup_file: 备份文件路径
        backup_timestamp: 备份时间戳
        description: 备份描述

    Returns:
        Optional[str]: 备份文件路径，如果失败则返回None
    """
    try:
        start_time = time.time()

        # 使用.backup命令进行备份
        backup_cmd = ["sqlite3", db_path, f".backup {backup_file}"]
        process = subprocess.Popen(backup_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stdout, stderr = process.communicate()

        if process.returncode != 0:
            logger.error(f"SQLite备份失败: {stderr.decode('utf-8')}")
            return None

        # 计算文件校验和
        with open(backup_file, "rb") as f:
            file_hash = hashlib.sha256(f.read()).hexdigest()

        # 获取文件大小
        file_size = os.path.getsize(backup_file)

        # 创建备份记录
        end_time = time.time()
        with get_db_session() as session:
            backup_record = BackupRecord(
                backup_type="full",
                backup_path=backup_file,
                start_time=datetime.fromtimestamp(start_time, tz=UTC),
                end_time=datetime.fromtimestamp(end_time, tz=UTC),
                size_bytes=file_size,
                status="success",
                checksum=file_hash,
                is_verified=False,
            )
            session.add(backup_record)
            session.commit()

        logger.info(f"成功创建SQLite备份: {backup_file} ({file_size} 字节)")
        return backup_file
    except Exception as e:
        logger.error(f"创建SQLite备份失败: {e!s}")
        return None


def create_mysql_backup(
    db_info: Dict[str, str], backup_file: str, backup_timestamp: str, description: str
) -> Optional[str]:
    """
    创建MySQL数据库备份

    Args:
        db_info: 数据库连接信息
        backup_file: 备份文件路径
        backup_timestamp: 备份时间戳
        description: 备份描述

    Returns:
        Optional[str]: 备份文件路径，如果失败则返回None
    """
    try:
        start_time = time.time()

        # 构建mysqldump命令（使用列表参数避免命令注入）
        mysqldump_cmd = [
            "mysqldump",
            f"--host={db_info['host']}",
            f"--port={db_info['port']}",
            f"--user={db_info['username']}",
            f"--password={db_info['password']}",
            "--single-transaction",
            "--routines",
            "--triggers",
            "--events",
            "--databases",
            db_info["database"],
        ]

        with open(backup_file, "wb") as outf:
            process = subprocess.Popen(mysqldump_cmd, stdout=outf, stderr=subprocess.PIPE)
            _, stderr = process.communicate()

        if process.returncode != 0:
            logger.error(f"MySQL备份失败: {stderr.decode('utf-8')}")
            return None

        # 计算文件校验和
        with open(backup_file, "rb") as f:
            file_hash = hashlib.sha256(f.read()).hexdigest()

        # 获取文件大小
        file_size = os.path.getsize(backup_file)

        # 创建备份记录
        end_time = time.time()
        with get_db_session() as session:
            backup_record = BackupRecord(
                backup_type="full",
                backup_path=backup_file,
                start_time=datetime.fromtimestamp(start_time, tz=UTC),
                end_time=datetime.fromtimestamp(end_time, tz=UTC),
                size_bytes=file_size,
                status="success",
                checksum=file_hash,
                is_verified=False,
            )
            session.add(backup_record)
            session.commit()

        logger.info(f"成功创建MySQL备份: {backup_file} ({file_size} 字节)")
        return backup_file
    except Exception as e:
        logger.error(f"创建MySQL备份失败: {e!s}")
        return None


def create_postgresql_backup(
    db_info: Dict[str, str], backup_file: str, backup_timestamp: str, description: str
) -> Optional[str]:
    """
    创建PostgreSQL数据库备份

    Args:
        db_info: 数据库连接信息
        backup_file: 备份文件路径
        backup_timestamp: 备份时间戳
        description: 备份描述

    Returns:
        Optional[str]: 备份文件路径，如果失败则返回None
    """
    try:
        start_time = time.time()

        # 设置环境变量
        env = os.environ.copy()
        env["PGPASSWORD"] = db_info["password"]

        # 构建pg_dump命令
        pg_dump_cmd = [
            "pg_dump",
            f"--host={db_info['host']}",
            f"--port={db_info['port']}",
            f"--username={db_info['username']}",
            "--format=custom",
            "--compress=9",
            "--no-owner",
            "--no-privileges",
            f"--file={backup_file}",
            db_info["database"],
        ]

        process = subprocess.Popen(
            pg_dump_cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        stdout, stderr = process.communicate()

        if process.returncode != 0:
            logger.error(f"PostgreSQL备份失败: {stderr.decode('utf-8')}")
            return None

        # 计算文件校验和
        with open(backup_file, "rb") as f:
            file_hash = hashlib.sha256(f.read()).hexdigest()

        # 获取文件大小
        file_size = os.path.getsize(backup_file)

        # 创建备份记录
        end_time = time.time()
        with get_db_session() as session:
            backup_record = BackupRecord(
                backup_type="full",
                backup_path=backup_file,
                start_time=datetime.fromtimestamp(start_time, tz=UTC),
                end_time=datetime.fromtimestamp(end_time, tz=UTC),
                size_bytes=file_size,
                status="success",
                checksum=file_hash,
                is_verified=False,
            )
            session.add(backup_record)
            session.commit()

        logger.info(f"成功创建PostgreSQL备份: {backup_file} ({file_size} 字节)")
        return backup_file
    except Exception as e:
        logger.error(f"创建PostgreSQL备份失败: {e!s}")
        return None


def restore_backup(backup_path: str, verify_checksum: bool = True) -> bool:
    """
    从备份文件恢复数据库

    Args:
        backup_path: 备份文件路径
        verify_checksum: 是否验证校验和

    Returns:
        bool: 恢复是否成功
    """
    try:
        if not os.path.exists(backup_path):
            logger.error(f"备份文件不存在: {backup_path}")
            return False

        # 查询备份记录
        with get_db_session() as session:
            backup_record = (
                session.query(BackupRecord).filter(BackupRecord.backup_path == backup_path).first()
            )

            if not backup_record:
                logger.warning(f"未找到备份记录: {backup_path}")
                # 尝试继续恢复，但不进行校验和验证
                verify_checksum = False

            # 验证校验和
            if verify_checksum and backup_record:
                with open(backup_path, "rb") as f:
                    file_hash = hashlib.sha256(f.read()).hexdigest()

                if file_hash != backup_record.checksum:
                    logger.error(f"备份文件校验和不匹配: {backup_path}")
                    return False

        # 从DATABASE_URL提取数据库连接信息
        db_info = parse_database_url(DATABASE_URL)

        if db_info["type"] == "sqlite":
            # SQLite恢复
            return restore_sqlite_backup(db_info["database"], backup_path)
        if db_info["type"] == "mysql":
            # MySQL恢复
            return restore_mysql_backup(db_info, backup_path)
        if db_info["type"] == "postgresql":
            # PostgreSQL恢复
            return restore_postgresql_backup(db_info, backup_path)
        logger.error(f"不支持的数据库类型: {db_info['type']}")
        return False
    except Exception as e:
        logger.error(f"恢复备份失败: {e!s}")
        return False


def restore_sqlite_backup(db_path: str, backup_path: str) -> bool:
    """
    恢复SQLite数据库备份

    Args:
        db_path: 数据库文件路径
        backup_path: 备份文件路径

    Returns:
        bool: 恢复是否成功
    """
    try:
        # 关闭所有数据库连接
        DatabaseConnection().dispose()

        # 备份当前数据库文件
        temp_backup = f"{db_path}.temp_backup"
        shutil.copy2(db_path, temp_backup)

        try:
            # 替换数据库文件
            shutil.copy2(backup_path, db_path)

            logger.info(f"成功恢复SQLite备份: {backup_path}")
            return True
        except Exception as e:
            # 恢复失败，还原原始文件
            logger.error(f"恢复SQLite备份失败，正在回滚: {e!s}")
            shutil.copy2(temp_backup, db_path)
            return False
        finally:
            # 删除临时备份
            if os.path.exists(temp_backup):
                os.remove(temp_backup)
    except Exception as e:
        logger.error(f"恢复SQLite备份失败: {e!s}")
        return False


def restore_mysql_backup(db_info: Dict[str, str], backup_path: str) -> bool:
    """
    恢复MySQL数据库备份

    Args:
        db_info: 数据库连接信息
        backup_path: 备份文件路径

    Returns:
        bool: 恢复是否成功
    """
    try:
        # 构建mysql命令（使用列表参数避免命令注入）
        mysql_cmd = [
            "mysql",
            f"--host={db_info['host']}",
            f"--port={db_info['port']}",
            f"--user={db_info['username']}",
            f"--password={db_info['password']}",
        ]

        with open(backup_path, "rb") as inf:
            process = subprocess.Popen(
                mysql_cmd, stdin=inf, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            _, stderr = process.communicate()

        if process.returncode != 0:
            logger.error(f"恢复MySQL备份失败: {stderr.decode('utf-8')}")
            return False

        logger.info(f"成功恢复MySQL备份: {backup_path}")
        return True
    except Exception as e:
        logger.error(f"恢复MySQL备份失败: {e!s}")
        return False


def restore_postgresql_backup(db_info: Dict[str, str], backup_path: str) -> bool:
    """
    恢复PostgreSQL数据库备份

    Args:
        db_info: 数据库连接信息
        backup_path: 备份文件路径

    Returns:
        bool: 恢复是否成功
    """
    try:
        # 设置环境变量
        env = os.environ.copy()
        env["PGPASSWORD"] = db_info["password"]

        # 构建pg_restore命令
        pg_restore_cmd = [
            "pg_restore",
            f"--host={db_info['host']}",
            f"--port={db_info['port']}",
            f"--username={db_info['username']}",
            "--clean",
            "--if-exists",
            "--no-owner",
            "--no-privileges",
            f"--dbname={db_info['database']}",
            backup_path,
        ]

        process = subprocess.Popen(
            pg_restore_cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        stdout, stderr = process.communicate()

        if process.returncode != 0:
            logger.error(f"恢复PostgreSQL备份失败: {stderr.decode('utf-8')}")
            return False

        logger.info(f"成功恢复PostgreSQL备份: {backup_path}")
        return True
    except Exception as e:
        logger.error(f"恢复PostgreSQL备份失败: {e!s}")
        return False


def verify_backup(backup_path: str) -> bool:
    """
    验证备份文件完整性

    Args:
        backup_path: 备份文件路径

    Returns:
        bool: 验证是否成功
    """
    try:
        if not os.path.exists(backup_path):
            logger.error(f"备份文件不存在: {backup_path}")
            return False

        # 查询备份记录
        with get_db_session() as session:
            backup_record = (
                session.query(BackupRecord).filter(BackupRecord.backup_path == backup_path).first()
            )

            if not backup_record:
                logger.error(f"未找到备份记录: {backup_path}")
                return False

            # 验证校验和
            with open(backup_path, "rb") as f:
                file_hash = hashlib.sha256(f.read()).hexdigest()

            if file_hash != backup_record.checksum:
                logger.error(f"备份文件校验和不匹配: {backup_path}")
                return False

            # 更新验证状态
            backup_record.is_verified = True
            session.commit()

            logger.info(f"备份验证成功: {backup_path}")
            return True
    except Exception as e:
        logger.error(f"验证备份失败: {e!s}")
        return False


def parse_database_url(url: str) -> Dict[str, str]:
    """
    解析数据库连接URL

    Args:
        url: 数据库连接URL

    Returns:
        Dict[str, str]: 解析后的数据库连接信息
    """
    result = {"type": "", "username": "", "password": "", "host": "", "port": "", "database": ""}

    if url.startswith("sqlite:///"):
        result["type"] = "sqlite"
        result["database"] = url[10:]
    elif url.startswith(("mysql://", "mysql+pymysql://")):
        result["type"] = "mysql"
        url = url.replace("mysql://", "").replace("mysql+pymysql://", "")
        auth_db = url.split("@")
        if len(auth_db) == 2:
            auth, db = auth_db
            if ":" in auth:
                result["username"], result["password"] = auth.split(":", 1)
            host_db = db.split("/")
            if len(host_db) == 2:
                host, database = host_db
                if ":" in host:
                    result["host"], result["port"] = host.split(":", 1)
                else:
                    result["host"] = host
                    result["port"] = "3306"
                result["database"] = database
    elif url.startswith(("postgresql://", "postgres://")):
        result["type"] = "postgresql"
        url = url.replace("postgresql://", "").replace("postgres://", "")
        auth_db = url.split("@")
        if len(auth_db) == 2:
            auth, db = auth_db
            if ":" in auth:
                result["username"], result["password"] = auth.split(":", 1)
            host_db = db.split("/")
            if len(host_db) == 2:
                host, database = host_db
                if ":" in host:
                    result["host"], result["port"] = host.split(":", 1)
                else:
                    result["host"] = host
                    result["port"] = "5432"
                result["database"] = database

    return result


def list_backups(limit: int = 10) -> List[Dict[str, Any]]:
    """
    列出最近的备份记录

    Args:
        limit: 返回的记录数量限制

    Returns:
        List[Dict[str, Any]]: 备份记录列表
    """
    try:
        with get_db_session() as session:
            backups = (
                session.query(BackupRecord)
                .order_by(BackupRecord.start_time.desc())
                .limit(limit)
                .all()
            )

            result = []
            for backup in backups:
                result.append(
                    {
                        "id": backup.id,
                        "type": backup.backup_type,
                        "path": backup.backup_path,
                        "start_time": backup.start_time.isoformat(),
                        "end_time": backup.end_time.isoformat(),
                        "size_bytes": backup.size_bytes,
                        "size_mb": round(backup.size_bytes / (1024 * 1024), 2),
                        "status": backup.status,
                        "is_verified": backup.is_verified,
                    }
                )

            return result
    except SQLAlchemyError as e:
        logger.error(f"列出备份记录失败: {e!s}")
        return []


def clean_old_backups(days: int = 30) -> int:
    """
    清理指定天数前的旧备份

    Args:
        days: 天数阈值，默认30天

    Returns:
        int: 已删除的备份数量
    """
    try:
        threshold_date = datetime.now(UTC) - timedelta(days=days)

        with get_db_session() as session:
            # 查找旧备份
            old_backups = (
                session.query(BackupRecord).filter(BackupRecord.start_time < threshold_date).all()
            )

            deleted_count = 0
            for backup in old_backups:
                # 删除备份文件
                if os.path.exists(backup.backup_path):
                    os.remove(backup.backup_path)

                # 删除记录
                session.delete(backup)
                deleted_count += 1

            if deleted_count > 0:
                session.commit()
                logger.info(f"已清理 {deleted_count} 个旧备份")

            return deleted_count
    except Exception as e:
        logger.error(f"清理旧备份失败: {e!s}")
        return 0


def backup_database_schema() -> Optional[str]:
    """
    备份数据库架构（不包含数据）

    Returns:
        Optional[str]: 架构备份文件路径，如果失败则返回None
    """
    try:
        # 确保备份目录存在
        os.makedirs(BACKUP_STORAGE_PATH, exist_ok=True)

        # 创建备份文件路径
        backup_timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        schema_file = os.path.join(BACKUP_STORAGE_PATH, f"schema_{backup_timestamp}.sql")

        # 从DATABASE_URL提取数据库连接信息
        db_info = parse_database_url(DATABASE_URL)

        if db_info["type"] == "sqlite":
            # SQLite架构备份
            with get_db_session() as session:
                schema_query = text(
                    """
                    SELECT sql FROM sqlite_master
                    WHERE sql IS NOT NULL AND type IN ('table', 'index', 'trigger', 'view')
                """
                )

                result = session.execute(schema_query)
                schema_statements = [row[0] + ";" for row in result]

                with open(schema_file, "w", encoding="utf-8") as f:
                    f.write("\n".join(schema_statements))

                logger.info(f"已创建SQLite架构备份: {schema_file}")
                return schema_file
        elif db_info["type"] == "mysql":
            # MySQL架构备份
            mysqldump_cmd = [
                "mysqldump",
                f"--host={db_info['host']}",
                f"--port={db_info['port']}",
                f"--user={db_info['username']}",
                f"--password={db_info['password']}",
                "--no-data",
                "--routines",
                "--triggers",
                "--events",
                "--databases",
                db_info["database"],
            ]

            with open(schema_file, "wb") as outf:
                process = subprocess.Popen(mysqldump_cmd, stdout=outf, stderr=subprocess.PIPE)
                _, stderr = process.communicate()

            if process.returncode != 0:
                logger.error(f"MySQL架构备份失败: {stderr.decode('utf-8')}")
                return None

            logger.info(f"已创建MySQL架构备份: {schema_file}")
            return schema_file
        elif db_info["type"] == "postgresql":
            # PostgreSQL架构备份
            env = os.environ.copy()
            env["PGPASSWORD"] = db_info["password"]

            pg_dump_cmd = [
                "pg_dump",
                f"--host={db_info['host']}",
                f"--port={db_info['port']}",
                f"--username={db_info['username']}",
                "--schema-only",
                "--no-owner",
                "--no-privileges",
                f"--file={schema_file}",
                db_info["database"],
            ]

            process = subprocess.Popen(
                pg_dump_cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            stdout, stderr = process.communicate()

            if process.returncode != 0:
                logger.error(f"PostgreSQL架构备份失败: {stderr.decode('utf-8')}")
                return None

            logger.info(f"已创建PostgreSQL架构备份: {schema_file}")
            return schema_file
        else:
            logger.error(f"不支持的数据库类型: {db_info['type']}")
            return None
    except Exception as e:
        logger.error(f"创建数据库架构备份失败: {e!s}")
        return None
