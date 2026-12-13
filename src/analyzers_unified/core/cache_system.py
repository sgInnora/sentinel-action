#!/usr/bin/env python3
"""
智能缓存系统

提供高效的分析结果缓存，支持文件指纹、LRU策略和持久化存储。
"""

import hashlib
import json
import logging
import os
import pickle
import sqlite3
import tempfile
import threading
import time
from collections import OrderedDict
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from ..models.base_models import AnalysisResult


# 配置日志
logger = logging.getLogger(__name__)


@dataclass
class CacheEntry:
    """缓存条目"""

    key: str
    file_path: str
    file_hash: str
    file_size: int
    file_mtime: float
    analyzer_id: str
    analyzer_version: str
    result_data: bytes  # 序列化的分析结果
    created_time: datetime
    last_accessed: datetime
    access_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        data = asdict(self)
        data["created_time"] = self.created_time.isoformat()
        data["last_accessed"] = self.last_accessed.isoformat()
        return data


class FileHasher:
    """文件哈希计算器"""

    @staticmethod
    def calculate_file_hash(file_path: str, chunk_size: int = 8192) -> str:
        """计算文件MD5哈希

        Args:
            file_path: 文件路径
            chunk_size: 读取块大小

        Returns:
            str: MD5哈希值
        """
        hasher = hashlib.md5(usedforsecurity=False)

        try:
            with open(file_path, "rb") as f:
                while chunk := f.read(chunk_size):
                    hasher.update(chunk)
            return hasher.hexdigest()

        except Exception as e:
            logger.error(f"计算文件哈希失败 {file_path}: {e}")
            return ""

    @staticmethod
    def get_file_info(file_path: str) -> Tuple[str, int, float]:
        """获取文件信息

        Args:
            file_path: 文件路径

        Returns:
            Tuple[hash, size, mtime]: 文件哈希、大小、修改时间
        """
        try:
            stat = os.stat(file_path)
            file_hash = FileHasher.calculate_file_hash(file_path)
            return file_hash, stat.st_size, stat.st_mtime

        except Exception as e:
            logger.error(f"获取文件信息失败 {file_path}: {e}")
            return "", 0, 0.0

    @staticmethod
    def generate_cache_key(file_path: str, analyzer_id: str, options: Dict[str, Any]) -> str:
        """生成缓存键

        Args:
            file_path: 文件路径
            analyzer_id: 分析器ID
            options: 分析选项

        Returns:
            str: 缓存键
        """
        # 标准化文件路径
        normalized_path = os.path.normpath(os.path.abspath(file_path))

        # 创建选项哈希
        options_str = json.dumps(options, sort_keys=True, default=str)
        options_hash = hashlib.md5(options_str.encode()).hexdigest()[:8]  # nosec B324

        # 组合缓存键
        key_data = f"{normalized_path}:{analyzer_id}:{options_hash}"
        cache_key = hashlib.md5(key_data.encode()).hexdigest()  # nosec B324

        return cache_key


class LRUCache:
    """LRU缓存实现"""

    def __init__(self, max_size: int = 1000) -> None:
        """初始化LRU缓存

        Args:
            max_size: 最大缓存条目数
        """
        self.max_size = max_size
        self.cache = OrderedDict()
        self.lock = threading.RLock()

    def get(self, key: str) -> Optional[Any]:
        """获取缓存项

        Args:
            key: 缓存键

        Returns:
            缓存值或None
        """
        with self.lock:
            if key in self.cache:
                # 移动到末尾（最近访问）
                self.cache.move_to_end(key)
                return self.cache[key]
            return None

    def put(self, key: str, value: Any) -> None:
        """添加缓存项

        Args:
            key: 缓存键
            value: 缓存值
        """
        with self.lock:
            if key in self.cache:
                # 更新现有项并移动到末尾
                self.cache.move_to_end(key)
            else:
                # 检查是否需要清理空间
                if len(self.cache) >= self.max_size:
                    # 删除最久未使用的项（开头的项）
                    self.cache.popitem(last=False)

            self.cache[key] = value

    def remove(self, key: str) -> bool:
        """删除缓存项

        Args:
            key: 缓存键

        Returns:
            bool: 是否成功删除
        """
        with self.lock:
            if key in self.cache:
                del self.cache[key]
                return True
            return False

    def clear(self) -> None:
        """清空缓存"""
        with self.lock:
            self.cache.clear()

    def size(self) -> int:
        """获取缓存大小"""
        return len(self.cache)

    def keys(self) -> List[str]:
        """获取所有键"""
        with self.lock:
            return list(self.cache.keys())


class PersistentCache:
    """持久化缓存"""

    def __init__(self, cache_dir: str = None) -> None:
        """初始化持久化缓存

        Args:
            cache_dir: 缓存目录
        """
        if cache_dir is None:
            cache_dir = os.path.join(tempfile.gettempdir(), "innora_cache")

        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)

        self.db_path = self.cache_dir / "cache.db"
        self.data_dir = self.cache_dir / "data"
        self.data_dir.mkdir(exist_ok=True)

        self._init_database()
        logger.info(f"持久化缓存初始化完成: {self.cache_dir}")

    def _init_database(self) -> None:
        """初始化数据库"""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cache_entries (
                    key TEXT PRIMARY KEY,
                    file_path TEXT NOT NULL,
                    file_hash TEXT NOT NULL,
                    file_size INTEGER NOT NULL,
                    file_mtime REAL NOT NULL,
                    analyzer_id TEXT NOT NULL,
                    analyzer_version TEXT NOT NULL,
                    data_file TEXT NOT NULL,
                    created_time TEXT NOT NULL,
                    last_accessed TEXT NOT NULL,
                    access_count INTEGER DEFAULT 0
                )
            """
            )

            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_file_path ON cache_entries(file_path)
            """
            )

            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_last_accessed ON cache_entries(last_accessed)
            """
            )

    def put(self, entry: CacheEntry) -> bool:
        """存储缓存条目

        Args:
            entry: 缓存条目

        Returns:
            bool: 是否成功存储
        """
        try:
            # 生成数据文件路径
            data_file = f"{entry.key}.pkl"
            data_path = self.data_dir / data_file

            # 保存分析结果数据
            with open(data_path, "wb") as f:
                f.write(entry.result_data)

            # 保存元数据到数据库
            with sqlite3.connect(self.db_path) as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO cache_entries
                    (key, file_path, file_hash, file_size, file_mtime,
                     analyzer_id, analyzer_version, data_file,
                     created_time, last_accessed, access_count)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                    (
                        entry.key,
                        entry.file_path,
                        entry.file_hash,
                        entry.file_size,
                        entry.file_mtime,
                        entry.analyzer_id,
                        entry.analyzer_version,
                        data_file,
                        entry.created_time.isoformat(),
                        entry.last_accessed.isoformat(),
                        entry.access_count,
                    ),
                )

            logger.debug(f"缓存条目已保存: {entry.key}")
            return True

        except Exception as e:
            logger.error(f"保存缓存条目失败 {entry.key}: {e}")
            return False

    def get(self, key: str) -> Optional[CacheEntry]:
        """获取缓存条目

        Args:
            key: 缓存键

        Returns:
            CacheEntry or None: 缓存条目
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute("SELECT * FROM cache_entries WHERE key = ?", (key,))
                row = cursor.fetchone()

                if not row:
                    return None

                # 读取分析结果数据
                data_path = self.data_dir / row["data_file"]
                if not data_path.exists():
                    logger.warning(f"缓存数据文件不存在: {data_path}")
                    self.remove(key)
                    return None

                with open(data_path, "rb") as f:
                    result_data = f.read()

                # 更新访问时间和计数
                now = datetime.now()
                access_count = row["access_count"] + 1

                conn.execute(
                    """
                    UPDATE cache_entries
                    SET last_accessed = ?, access_count = ?
                    WHERE key = ?
                """,
                    (now.isoformat(), access_count, key),
                )

                # 构造缓存条目
                entry = CacheEntry(
                    key=row["key"],
                    file_path=row["file_path"],
                    file_hash=row["file_hash"],
                    file_size=row["file_size"],
                    file_mtime=row["file_mtime"],
                    analyzer_id=row["analyzer_id"],
                    analyzer_version=row["analyzer_version"],
                    result_data=result_data,
                    created_time=datetime.fromisoformat(row["created_time"]),
                    last_accessed=now,
                    access_count=access_count,
                )

                return entry

        except Exception as e:
            logger.error(f"获取缓存条目失败 {key}: {e}")
            return None

    def remove(self, key: str) -> bool:
        """删除缓存条目

        Args:
            key: 缓存键

        Returns:
            bool: 是否成功删除
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                # 获取数据文件路径
                cursor = conn.execute("SELECT data_file FROM cache_entries WHERE key = ?", (key,))
                row = cursor.fetchone()

                if row:
                    # 删除数据文件
                    data_path = self.data_dir / row[0]
                    if data_path.exists():
                        data_path.unlink()

                    # 删除数据库记录
                    conn.execute("DELETE FROM cache_entries WHERE key = ?", (key,))
                    return True

                return False

        except Exception as e:
            logger.error(f"删除缓存条目失败 {key}: {e}")
            return False

    def cleanup_expired(self, max_age_days: int = 30) -> None:
        """清理过期缓存

        Args:
            max_age_days: 最大保存天数
        """
        try:
            cutoff_time = datetime.now() - timedelta(days=max_age_days)

            with sqlite3.connect(self.db_path) as conn:
                # 获取过期条目
                cursor = conn.execute(
                    """
                    SELECT key, data_file FROM cache_entries
                    WHERE last_accessed < ?
                """,
                    (cutoff_time.isoformat(),),
                )

                expired_entries = cursor.fetchall()

                # 删除过期条目
                for key, data_file in expired_entries:
                    data_path = self.data_dir / data_file
                    if data_path.exists():
                        data_path.unlink()

                # 删除数据库记录
                conn.execute(
                    """
                    DELETE FROM cache_entries WHERE last_accessed < ?
                """,
                    (cutoff_time.isoformat(),),
                )

                logger.info(f"清理了 {len(expired_entries)} 个过期缓存条目")

        except Exception as e:
            logger.error(f"清理过期缓存失败: {e}")

    def get_statistics(self) -> Dict[str, Any]:
        """获取缓存统计信息"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.execute("SELECT COUNT(*) FROM cache_entries")
                total_entries = cursor.fetchone()[0]

                cursor = conn.execute("SELECT SUM(file_size) FROM cache_entries")
                total_size = cursor.fetchone()[0] or 0

                return {
                    "total_entries": total_entries,
                    "total_size_bytes": total_size,
                    "cache_dir": str(self.cache_dir),
                }

        except Exception as e:
            logger.error(f"获取缓存统计失败: {e}")
            return {}


class AnalysisCache:
    """分析结果缓存"""

    def __init__(
        self, cache_dir: str = None, memory_cache_size: int = 1000, enable_persistent: bool = True
    ):
        """初始化分析缓存

        Args:
            cache_dir: 缓存目录
            memory_cache_size: 内存缓存大小（默认1000，支持更多重复文件缓存）
            enable_persistent: 是否启用持久化
        """
        self.memory_cache = LRUCache(memory_cache_size)
        self.persistent_cache = PersistentCache(cache_dir) if enable_persistent else None
        self.hasher = FileHasher()

        # 统计信息
        self.stats = {"hits": 0, "misses": 0, "stores": 0}

        logger.info(
            f"分析缓存初始化完成 - 内存缓存: {memory_cache_size}, 持久化: {enable_persistent}"
        )

    def get(
        self,
        file_path: str,
        analyzer_id: str,
        analyzer_version: str,
        options: Dict[str, Any] = None,
    ) -> Optional[AnalysisResult]:
        """获取缓存的分析结果

        Args:
            file_path: 文件路径
            analyzer_id: 分析器ID
            analyzer_version: 分析器版本
            options: 分析选项

        Returns:
            AnalysisResult or None: 分析结果
        """
        if options is None:
            options = {}

        # 生成缓存键
        cache_key = self.hasher.generate_cache_key(file_path, analyzer_id, options)

        # 首先尝试内存缓存
        entry = self.memory_cache.get(cache_key)
        if entry:
            # 验证文件是否被修改
            if self._is_entry_valid(entry, file_path, analyzer_version):
                self.stats["hits"] += 1
                try:
                    result = pickle.loads(entry.result_data)
                    logger.debug(f"内存缓存命中: {cache_key}")
                    return result
                except Exception as e:
                    logger.error(f"反序列化内存缓存失败: {e}")

        # 尝试持久化缓存
        if self.persistent_cache:
            entry = self.persistent_cache.get(cache_key)
            if entry and self._is_entry_valid(entry, file_path, analyzer_version):
                self.stats["hits"] += 1
                try:
                    result = pickle.loads(entry.result_data)
                    # 加载到内存缓存
                    self.memory_cache.put(cache_key, entry)
                    logger.debug(f"持久化缓存命中: {cache_key}")
                    return result
                except Exception as e:
                    logger.error(f"反序列化持久化缓存失败: {e}")

        self.stats["misses"] += 1
        return None

    def put(
        self,
        file_path: str,
        analyzer_id: str,
        analyzer_version: str,
        result: AnalysisResult,
        options: Dict[str, Any] = None,
    ):
        """存储分析结果到缓存

        Args:
            file_path: 文件路径
            analyzer_id: 分析器ID
            analyzer_version: 分析器版本
            result: 分析结果
            options: 分析选项
        """
        if options is None:
            options = {}

        try:
            # 生成缓存键和文件信息
            cache_key = self.hasher.generate_cache_key(file_path, analyzer_id, options)
            file_hash, file_size, file_mtime = self.hasher.get_file_info(file_path)

            # 序列化分析结果
            result_data = pickle.dumps(result)

            # 创建缓存条目
            now = datetime.now()
            entry = CacheEntry(
                key=cache_key,
                file_path=file_path,
                file_hash=file_hash,
                file_size=file_size,
                file_mtime=file_mtime,
                analyzer_id=analyzer_id,
                analyzer_version=analyzer_version,
                result_data=result_data,
                created_time=now,
                last_accessed=now,
            )

            # 存储到内存缓存
            self.memory_cache.put(cache_key, entry)

            # 存储到持久化缓存
            if self.persistent_cache:
                self.persistent_cache.put(entry)

            self.stats["stores"] += 1
            logger.debug(f"分析结果已缓存: {cache_key}")

        except Exception as e:
            logger.error(f"存储分析结果到缓存失败: {e}")

    def _is_entry_valid(self, entry: CacheEntry, file_path: str, analyzer_version: str) -> bool:
        """验证缓存条目是否有效

        Args:
            entry: 缓存条目
            file_path: 文件路径
            analyzer_version: 分析器版本

        Returns:
            bool: 是否有效
        """
        try:
            # 检查分析器版本
            if entry.analyzer_version != analyzer_version:
                return False

            # 检查文件是否存在
            if not os.path.exists(file_path):
                return False

            # 检查文件修改时间
            stat = os.stat(file_path)
            if abs(stat.st_mtime - entry.file_mtime) > 1:  # 1秒容差
                return False

            # 检查文件大小
            if stat.st_size != entry.file_size:
                return False

            return True

        except Exception as e:
            logger.error(f"验证缓存条目失败: {e}")
            return False

    def invalidate(self, file_path: str) -> None:
        """使文件的所有缓存失效

        Args:
            file_path: 文件路径
        """
        # 内存缓存中查找相关键
        keys_to_remove = []
        for key in self.memory_cache.keys():
            entry = self.memory_cache.get(key)
            if entry and entry.file_path == file_path:
                keys_to_remove.append(key)

        # 删除内存缓存
        for key in keys_to_remove:
            self.memory_cache.remove(key)

        # 删除持久化缓存
        if self.persistent_cache:
            # 这里应该实现基于文件路径的批量删除
            # 为简化起见，暂时跳过
            pass

        logger.info(f"已使文件缓存失效: {file_path}")

    def clear(self) -> None:
        """清空所有缓存"""
        self.memory_cache.clear()

        if self.persistent_cache:
            # 删除所有持久化缓存文件
            try:
                import shutil

                shutil.rmtree(self.persistent_cache.cache_dir)
                self.persistent_cache._init_database()
            except Exception as e:
                logger.error(f"清空持久化缓存失败: {e}")

        # 重置统计信息
        self.stats = {"hits": 0, "misses": 0, "stores": 0}
        logger.info("已清空所有缓存")

    def cleanup(self, max_age_days: int = 30) -> None:
        """清理过期缓存

        Args:
            max_age_days: 最大保存天数
        """
        if self.persistent_cache:
            self.persistent_cache.cleanup_expired(max_age_days)

    def get_statistics(self) -> Dict[str, Any]:
        """获取缓存统计信息"""
        stats = self.stats.copy()
        stats["memory_cache_size"] = self.memory_cache.size()

        if self.persistent_cache:
            persistent_stats = self.persistent_cache.get_statistics()
            stats.update(persistent_stats)

        # 计算命中率
        total_requests = stats["hits"] + stats["misses"]
        if total_requests > 0:
            stats["hit_rate"] = stats["hits"] / total_requests
        else:
            stats["hit_rate"] = 0.0

        return stats


# 模块级别别名兼容性
CacheSystem = AnalysisCache
