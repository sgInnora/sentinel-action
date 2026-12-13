#!/usr/bin/env python3

"""
增量缓存管理器

此模块提供增量缓存管理功能，支持更高效的缓存存储和增量分析。
主要特性包括：
- 分层缓存结构：将分析结果分为元数据、主要结果和详细数据三层
- 增量更新：只更新变化的部分，减少存储需求
- 缓存索引：通过索引加速缓存查找
- 时间戳管理：跟踪缓存项的创建和修改时间
- 垃圾回收：自动清理过期或无效的缓存项

作者: Claude
日期: 2025-04-14
"""

import hashlib
import json
import logging
import os
import shutil
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


# 配置日志
logger = logging.getLogger(__name__)


class IncrementalCacheManager:
    """增量缓存管理器类"""

    def __init__(self, cache_dir: str, ttl_days: int = 30, db_name: str = "cache_index.db") -> None:
        """
        初始化增量缓存管理器

        Args:
            cache_dir: 缓存目录路径
            ttl_days: 缓存项有效期（天数）
            db_name: 缓存索引数据库文件名
        """
        self.cache_dir = Path(cache_dir)
        self.ttl_days = ttl_days
        self.db_path = self.cache_dir / db_name

        # 确保缓存目录存在
        self.cache_dir.mkdir(parents=True, exist_ok=True)

        # 创建缓存索引数据库
        self._init_cache_db()

        logger.info(f"增量缓存管理器初始化完成：{cache_dir}")

    def _init_cache_db(self) -> None:
        """初始化缓存索引数据库"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()

                # 创建缓存项表
                cursor.execute(
                    """
                CREATE TABLE IF NOT EXISTS cache_items (
                    cache_id TEXT PRIMARY KEY,
                    object_id TEXT NOT NULL,
                    object_type TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    last_accessed REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    metadata_path TEXT NOT NULL,
                    result_path TEXT,
                    details_path TEXT
                )
                """
                )

                # 创建对象ID索引
                cursor.execute(
                    """
                CREATE INDEX IF NOT EXISTS idx_object_id ON cache_items (object_id)
                """
                )

                # 创建过期时间索引（用于垃圾回收）
                cursor.execute(
                    """
                CREATE INDEX IF NOT EXISTS idx_expires_at ON cache_items (expires_at)
                """
                )

                conn.commit()

            logger.debug("缓存索引数据库初始化成功")
        except sqlite3.Error as e:
            logger.error(f"缓存索引数据库初始化失败: {e}")
            raise

    def _generate_cache_id(self, object_id: str, object_type: str) -> str:
        """
        生成缓存ID

        Args:
            object_id: 对象ID（如文件哈希）
            object_type: 对象类型（如'apk'）

        Returns:
            缓存ID字符串
        """
        # 使用对象ID和类型生成唯一的缓存ID
        combined = f"{object_id}:{object_type}"
        return hashlib.sha256(combined.encode()).hexdigest()

    def _get_paths(self, cache_id: str) -> Tuple[Path, Path, Path]:
        """
        获取缓存项的文件路径

        Args:
            cache_id: 缓存ID

        Returns:
            元数据、主要结果和详细数据的路径元组
        """
        # 使用缓存ID的前两个字符作为子目录，避免单个目录下文件过多
        subdir = cache_id[:2]
        cache_dir = self.cache_dir / subdir / cache_id
        cache_dir.mkdir(parents=True, exist_ok=True)

        metadata_path = cache_dir / "metadata.json"
        result_path = cache_dir / "result.json"
        details_path = cache_dir / "details.json"

        return metadata_path, result_path, details_path

    def has_cache(self, object_id: str, object_type: str = "apk") -> bool:
        """
        检查是否存在有效的缓存

        Args:
            object_id: 对象ID（如文件哈希）
            object_type: 对象类型（如'apk'）

        Returns:
            如果存在有效缓存则返回True，否则返回False
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()

                # 查询缓存项
                cursor.execute(
                    "SELECT cache_id, expires_at FROM cache_items WHERE object_id = ? AND object_type = ?",
                    (object_id, object_type),
                )
                result = cursor.fetchone()

                # 如果没有找到缓存项
                if not result:
                    return False

                cache_id, expires_at = result
                current_time = time.time()

                # 如果缓存已过期
                if current_time > expires_at:
                    logger.debug(f"缓存项 {cache_id} 已过期")
                    return False

                # 检查文件是否存在
                metadata_path, result_path, _ = self._get_paths(cache_id)
                if not metadata_path.exists() or not result_path.exists():
                    logger.debug(f"缓存项 {cache_id} 文件不完整或已丢失")
                    return False

                # 更新最后访问时间
                cursor.execute(
                    "UPDATE cache_items SET last_accessed = ? WHERE cache_id = ?",
                    (current_time, cache_id),
                )
                conn.commit()

                return True
        except sqlite3.Error as e:
            logger.error(f"检查缓存时出错: {e}")
            return False

    def get_cache(self, object_id: str, object_type: str = "apk") -> Optional[Dict[str, Any]]:
        """
        获取缓存内容

        Args:
            object_id: 对象ID（如文件哈希）
            object_type: 对象类型（如'apk'）

        Returns:
            如果存在有效缓存则返回缓存内容，否则返回None
        """
        if not self.has_cache(object_id, object_type):
            return None

        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()

                # 查询缓存项
                cursor.execute(
                    "SELECT cache_id, metadata_path, result_path, details_path FROM cache_items WHERE object_id = ? AND object_type = ?",
                    (object_id, object_type),
                )
                result = cursor.fetchone()

                if not result:
                    return None

                cache_id, metadata_db_path, result_db_path, details_db_path = result

                # 获取缓存文件路径
                metadata_path, result_path, details_path = self._get_paths(cache_id)

                # 读取元数据
                try:
                    with open(metadata_path, encoding="utf-8") as f:
                        metadata = json.load(f)
                except (OSError, json.JSONDecodeError) as e:
                    logger.error(f"读取缓存元数据失败: {e}")
                    return None

                # 读取主要结果
                try:
                    with open(result_path, encoding="utf-8") as f:
                        result_data = json.load(f)
                except (OSError, json.JSONDecodeError) as e:
                    logger.error(f"读取缓存结果失败: {e}")
                    return None

                # 读取详细数据（如果存在）
                details_data = None
                if details_path.exists():
                    try:
                        with open(details_path, encoding="utf-8") as f:
                            details_data = json.load(f)
                    except (OSError, json.JSONDecodeError) as e:
                        logger.warning(f"读取缓存详细数据失败: {e}")

                # 合并数据
                cache_data = {**result_data, "cache_metadata": metadata}

                # 添加详细数据（如果存在）
                if details_data:
                    cache_data["details"] = details_data

                # 标记为缓存数据
                cache_data["from_cache"] = True

                return cache_data
        except sqlite3.Error as e:
            logger.error(f"获取缓存时出错: {e}")
            return None

    def save_cache(
        self,
        object_id: str,
        data: Dict[str, Any],
        object_type: str = "apk",
        ttl_days: Optional[int] = None,
    ) -> bool:
        """
        保存数据到缓存

        Args:
            object_id: 对象ID（如文件哈希）
            data: 要缓存的数据
            object_type: 对象类型（如'apk'）
            ttl_days: 可选的缓存有效期（天）

        Returns:
            如果保存成功则返回True，否则返回False
        """
        if ttl_days is None:
            ttl_days = self.ttl_days

        cache_id = self._generate_cache_id(object_id, object_type)
        metadata_path, result_path, details_path = self._get_paths(cache_id)

        current_time = time.time()
        expires_at = current_time + (ttl_days * 24 * 60 * 60)

        # 提取元数据
        metadata = data.get("cache_metadata", {})
        if not metadata:
            # 创建基本元数据
            metadata = {
                "timestamp": current_time,
                "object_id": object_id,
                "object_type": object_type,
                "cached_at": current_time,
            }

        # 更新元数据
        metadata.update({"last_updated": current_time, "expires_at": expires_at})

        # 提取详细数据
        details_data = data.pop("details", None)

        # 移除缓存元数据
        result_data = dict(data)
        if "cache_metadata" in result_data:
            del result_data["cache_metadata"]
        if "from_cache" in result_data:
            del result_data["from_cache"]

        try:
            # 写入元数据
            with open(metadata_path, "w", encoding="utf-8") as f:
                json.dump(metadata, f, indent=2)

            # 写入主要结果
            with open(result_path, "w", encoding="utf-8") as f:
                json.dump(result_data, f, indent=2)

            # 写入详细数据（如果存在）
            details_db_path = None
            if details_data:
                with open(details_path, "w", encoding="utf-8") as f:
                    json.dump(details_data, f, indent=2)
                details_db_path = str(details_path)

            # 更新缓存索引数据库
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()

                # 检查是否已存在
                cursor.execute("SELECT cache_id FROM cache_items WHERE cache_id = ?", (cache_id,))
                existing = cursor.fetchone()

                if existing:
                    # 更新现有记录
                    cursor.execute(
                        """
                        UPDATE cache_items SET
                            last_accessed = ?,
                            expires_at = ?,
                            metadata_path = ?,
                            result_path = ?,
                            details_path = ?
                        WHERE cache_id = ?
                        """,
                        (
                            current_time,
                            expires_at,
                            str(metadata_path),
                            str(result_path),
                            details_db_path,
                            cache_id,
                        ),
                    )
                else:
                    # 插入新记录
                    cursor.execute(
                        """
                        INSERT INTO cache_items
                            (cache_id, object_id, object_type, created_at, last_accessed,
                             expires_at, metadata_path, result_path, details_path)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            cache_id,
                            object_id,
                            object_type,
                            current_time,
                            current_time,
                            expires_at,
                            str(metadata_path),
                            str(result_path),
                            details_db_path,
                        ),
                    )

                conn.commit()

            logger.info(f"成功保存缓存: {object_id} ({object_type})")
            return True
        except (OSError, json.JSONDecodeError, sqlite3.Error) as e:
            logger.error(f"保存缓存失败: {e}")
            # 清理部分写入的文件
            self._clean_cache_files(cache_id)
            return False

    def update_cache(
        self, object_id: str, update_data: Dict[str, Any], object_type: str = "apk"
    ) -> bool:
        """
        增量更新缓存

        Args:
            object_id: 对象ID（如文件哈希）
            update_data: 要更新的数据
            object_type: 对象类型（如'apk'）

        Returns:
            如果更新成功则返回True，否则返回False
        """
        # 获取现有缓存
        existing_data = self.get_cache(object_id, object_type)
        if not existing_data:
            logger.warning(f"无法更新缓存: 找不到缓存项 {object_id} ({object_type})")
            return False

        # 递归更新字典
        def update_dict(target: Any, source: Any) -> None:
            for key, value in source.items():
                if isinstance(value, dict) and key in target and isinstance(target[key], dict):
                    # 如果两边都是字典，递归更新
                    update_dict(target[key], value)
                else:
                    # 否则直接替换或添加
                    target[key] = value

        # 更新缓存数据
        update_dict(existing_data, update_data)

        # 保存更新后的缓存
        return self.save_cache(object_id, existing_data, object_type)

    def invalidate_cache(self, object_id: str, object_type: str = "apk") -> bool:
        """
        使缓存失效

        Args:
            object_id: 对象ID（如文件哈希）
            object_type: 对象类型（如'apk'）

        Returns:
            如果操作成功则返回True，否则返回False
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()

                # 查询缓存项
                cursor.execute(
                    "SELECT cache_id FROM cache_items WHERE object_id = ? AND object_type = ?",
                    (object_id, object_type),
                )
                result = cursor.fetchone()

                if not result:
                    logger.warning(f"无法使缓存失效: 找不到缓存项 {object_id} ({object_type})")
                    return False

                cache_id = result[0]

                # 删除缓存文件
                self._clean_cache_files(cache_id)

                # 从数据库中删除记录
                cursor.execute("DELETE FROM cache_items WHERE cache_id = ?", (cache_id,))

                conn.commit()

                logger.info(f"成功使缓存失效: {object_id} ({object_type})")
                return True
        except sqlite3.Error as e:
            logger.error(f"使缓存失效时出错: {e}")
            return False

    def _clean_cache_files(self, cache_id: str) -> None:
        """
        清理缓存文件

        Args:
            cache_id: 缓存ID
        """
        # 获取缓存目录
        subdir = cache_id[:2]
        cache_dir = self.cache_dir / subdir / cache_id

        # 如果目录存在，尝试删除
        if cache_dir.exists():
            try:
                shutil.rmtree(cache_dir)
                logger.debug(f"已删除缓存文件: {cache_dir}")
            except OSError as e:
                logger.error(f"删除缓存文件时出错: {e}")

    def collect_garbage(self, force: bool = False) -> int:
        """
        清理过期的缓存项

        Args:
            force: 是否强制执行垃圾回收

        Returns:
            清理的缓存项数量
        """
        try:
            last_gc_path = self.cache_dir / "last_gc_time"
            # 只有在强制执行或距离上次执行超过1天时才执行垃圾回收
            if not force:
                if last_gc_path.exists():
                    try:
                        with open(last_gc_path, encoding="utf-8") as f:
                            last_gc_time = float(f.read().strip())

                        # 如果距离上次执行不到1天，跳过
                        if time.time() - last_gc_time < 24 * 60 * 60:
                            logger.debug("跳过垃圾回收: 距离上次执行不到1天")
                            return 0
                    except (OSError, ValueError) as e:
                        logger.warning(f"读取上次垃圾回收时间失败: {e}")

            current_time = time.time()
            deleted_count = 0

            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()

                # 查询过期的缓存项
                cursor.execute(
                    "SELECT cache_id FROM cache_items WHERE expires_at < ?", (current_time,)
                )
                expired_items = cursor.fetchall()

                # 删除过期的缓存项
                for item in expired_items:
                    cache_id = item[0]

                    # 删除缓存文件
                    self._clean_cache_files(cache_id)

                    # 从数据库中删除记录
                    cursor.execute("DELETE FROM cache_items WHERE cache_id = ?", (cache_id,))

                    deleted_count += 1

                conn.commit()

            # 更新上次执行时间
            with open(last_gc_path, "w", encoding="utf-8") as f:
                f.write(str(current_time))

            logger.info(f"垃圾回收完成: 清理了 {deleted_count} 个过期缓存项")
            return deleted_count
        except (OSError, sqlite3.Error) as e:
            logger.error(f"垃圾回收时出错: {e}")
            return 0

    def get_stats(self) -> Dict[str, Any]:
        """
        获取缓存统计信息

        Returns:
            包含统计信息的字典
        """
        stats = {
            "total_items": 0,
            "active_items": 0,
            "expired_items": 0,
            "storage_usage_bytes": 0,
            "oldest_item_age_days": 0,
            "newest_item_age_days": 0,
            "average_item_size_bytes": 0,
        }

        try:
            current_time = time.time()

            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()

                # 获取总缓存项数
                cursor.execute("SELECT COUNT(*) FROM cache_items")
                stats["total_items"] = cursor.fetchone()[0]

                # 获取活跃缓存项数
                cursor.execute(
                    "SELECT COUNT(*) FROM cache_items WHERE expires_at >= ?", (current_time,)
                )
                stats["active_items"] = cursor.fetchone()[0]

                # 获取过期缓存项数
                cursor.execute(
                    "SELECT COUNT(*) FROM cache_items WHERE expires_at < ?", (current_time,)
                )
                stats["expired_items"] = cursor.fetchone()[0]

                # 获取最旧缓存项年龄
                cursor.execute("SELECT MIN(created_at) FROM cache_items")
                oldest_time = cursor.fetchone()[0]
                if oldest_time:
                    stats["oldest_item_age_days"] = (current_time - oldest_time) / (24 * 60 * 60)

                # 获取最新缓存项年龄
                cursor.execute("SELECT MAX(created_at) FROM cache_items")
                newest_time = cursor.fetchone()[0]
                if newest_time:
                    stats["newest_item_age_days"] = (current_time - newest_time) / (24 * 60 * 60)

            # 计算存储使用量
            total_size = 0
            item_count = 0

            for subdir in self.cache_dir.iterdir():
                if not subdir.is_dir() or len(subdir.name) != 2:
                    continue

                for item_dir in subdir.iterdir():
                    if not item_dir.is_dir():
                        continue

                    # 计算该缓存项的大小
                    item_size = 0
                    for file_path in item_dir.glob("**/*"):
                        if file_path.is_file():
                            item_size += file_path.stat().st_size

                    total_size += item_size
                    item_count += 1

            stats["storage_usage_bytes"] = total_size

            if item_count > 0:
                stats["average_item_size_bytes"] = total_size / item_count

            return stats
        except (sqlite3.Error, OSError) as e:
            logger.error(f"获取缓存统计信息时出错: {e}")
            return stats
