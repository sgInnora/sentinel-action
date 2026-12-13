#!/usr/bin/env python3
"""
缓存管理模块

提供缓存管理功能，支持内存缓存和文件系统缓存，
用于提高分析性能、实现增量分析和结果复用。
"""

import asyncio
import hashlib
import json
import logging
import os
import pickle
import time
from collections.abc import Callable
from functools import wraps
from pathlib import Path
from threading import RLock
from typing import Any, Dict, Optional, Union


logger = logging.getLogger(__name__)


class CacheManager:
    """
    缓存管理器类，提供内存和文件系统缓存功能
    """

    def __init__(
        self,
        cache_dir: str = "analysis_cache",
        default_ttl: int = 3600,
        memory_cache_size: int = 1000,
        use_memory_cache: bool = True,
        use_file_cache: bool = True,
        compression: bool = True,
    ):
        """
        初始化缓存管理器

        Args:
            cache_dir: 缓存目录路径
            default_ttl: 默认缓存过期时间（秒）
            memory_cache_size: 内存缓存最大条目数
            use_memory_cache: 是否使用内存缓存
            use_file_cache: 是否使用文件缓存
            compression: 是否压缩缓存数据
        """
        self.cache_dir = cache_dir
        self.default_ttl = default_ttl
        self.memory_cache_size = memory_cache_size
        self.use_memory_cache = use_memory_cache
        self.use_file_cache = use_file_cache
        self.compression = compression

        # 创建缓存目录
        if self.use_file_cache and not os.path.exists(self.cache_dir):
            os.makedirs(self.cache_dir, exist_ok=True)

        # 初始化内存缓存
        self._memory_cache: Dict[str, Dict[str, Any]] = {}
        self._cache_lock = RLock()  # 用于内存缓存的线程锁

        # 缓存统计
        self.stats = {
            "hits": 0,
            "misses": 0,
            "memory_hits": 0,
            "file_hits": 0,
            "sets": 0,
            "deletes": 0,
            "cleanups": 0,
        }

    def _get_cache_file_path(self, key: str) -> str:
        """
        获取缓存文件路径

        Args:
            key: 缓存键

        Returns:
            缓存文件路径
        """
        # 对键进行哈希以保证文件名安全
        key_hash = hashlib.sha256(key.encode()).hexdigest()

        # 使用前两位作为子目录，避免单个目录中文件过多
        subdir = os.path.join(self.cache_dir, key_hash[:2])
        if not os.path.exists(subdir):
            os.makedirs(subdir, exist_ok=True)

        # 返回缓存文件路径
        return os.path.join(subdir, f"{key_hash}.cache")

    async def get(self, key: str, default: Any = None) -> Any:
        """
        获取缓存项

        Args:
            key: 缓存键
            default: 默认值，如果缓存不存在则返回

        Returns:
            缓存值或默认值
        """
        # 首先检查内存缓存
        if self.use_memory_cache:
            with self._cache_lock:
                if key in self._memory_cache:
                    item = self._memory_cache[key]

                    # 检查是否过期
                    if "expire_time" not in item or item["expire_time"] > time.time():
                        self.stats["hits"] += 1
                        self.stats["memory_hits"] += 1
                        return item["value"]
                    # 已过期，从内存缓存中删除
                    del self._memory_cache[key]

        # 然后检查文件缓存
        if self.use_file_cache:
            try:
                cache_file = self._get_cache_file_path(key)

                if os.path.exists(cache_file):
                    # 检查文件是否过期
                    mtime = os.path.getmtime(cache_file)
                    if mtime + self.default_ttl > time.time():
                        # 读取缓存文件
                        with open(cache_file, "rb") as f:
                            if self.compression:
                                import gzip

                                data = pickle.loads(gzip.decompress(f.read()))
                            else:
                                data = pickle.load(f)

                        # 更新内存缓存
                        if self.use_memory_cache:
                            with self._cache_lock:
                                self._memory_cache[key] = {
                                    "value": data,
                                    "expire_time": mtime + self.default_ttl,
                                }

                        self.stats["hits"] += 1
                        self.stats["file_hits"] += 1
                        return data
                    # 缓存文件已过期，删除它
                    os.remove(cache_file)
            except Exception as e:
                logger.warning(f"Error reading cache file for key {key}: {e}")

        # 缓存未命中
        self.stats["misses"] += 1
        return default

    async def set(self, key: str, value: Any, ttl: Optional[int] = None) -> bool:
        """
        设置缓存项

        Args:
            key: 缓存键
            value: 要缓存的值
            ttl: 过期时间（秒），如果不指定则使用默认值

        Returns:
            是否成功设置缓存
        """
        expire_time = time.time() + (ttl if ttl is not None else self.default_ttl)

        # 更新内存缓存
        if self.use_memory_cache:
            with self._cache_lock:
                # 检查内存缓存大小
                if len(self._memory_cache) >= self.memory_cache_size:
                    # 简单的过期策略：移除最早过期的项
                    expired_keys = []
                    for k, v in self._memory_cache.items():
                        if "expire_time" in v and v["expire_time"] <= time.time():
                            expired_keys.append(k)

                    # 删除已过期的项
                    for k in expired_keys:
                        del self._memory_cache[k]

                    # 如果仍然超过大小限制，删除一些项
                    if len(self._memory_cache) >= self.memory_cache_size:
                        # 按过期时间排序，删除最早过期的项
                        sorted_items = sorted(
                            self._memory_cache.items(), key=lambda x: x[1].get("expire_time", 0)
                        )

                        # 删除 10% 的项
                        items_to_remove = max(1, int(self.memory_cache_size * 0.1))
                        for i in range(items_to_remove):
                            if i < len(sorted_items):
                                del self._memory_cache[sorted_items[i][0]]

                # 添加新缓存项
                self._memory_cache[key] = {"value": value, "expire_time": expire_time}

        # 更新文件缓存
        if self.use_file_cache:
            try:
                cache_file = self._get_cache_file_path(key)

                # 序列化和写入数据
                with open(cache_file, "wb") as f:
                    if self.compression:
                        import gzip

                        data = gzip.compress(pickle.dumps(value, protocol=pickle.HIGHEST_PROTOCOL))
                    else:
                        data = pickle.dumps(value, protocol=pickle.HIGHEST_PROTOCOL)
                    f.write(data)

                self.stats["sets"] += 1
                return True
            except Exception as e:
                logger.warning(f"Error writing cache file for key {key}: {e}")
                return False

        self.stats["sets"] += 1
        return True

    async def delete(self, key: str) -> bool:
        """
        删除缓存项

        Args:
            key: 缓存键

        Returns:
            是否成功删除
        """
        success = False

        # 从内存缓存删除
        if self.use_memory_cache:
            with self._cache_lock:
                if key in self._memory_cache:
                    del self._memory_cache[key]
                    success = True

        # 从文件缓存删除
        if self.use_file_cache:
            try:
                cache_file = self._get_cache_file_path(key)
                if os.path.exists(cache_file):
                    os.remove(cache_file)
                    success = True
            except Exception as e:
                logger.warning(f"Error deleting cache file for key {key}: {e}")

        if success:
            self.stats["deletes"] += 1

        return success

    async def clear(self) -> bool:
        """
        清除所有缓存

        Returns:
            是否成功清除
        """
        # 清除内存缓存
        if self.use_memory_cache:
            with self._cache_lock:
                self._memory_cache.clear()

        # 清除文件缓存
        if self.use_file_cache:
            try:
                for root, dirs, files in os.walk(self.cache_dir):
                    for file in files:
                        if file.endswith(".cache"):
                            os.remove(os.path.join(root, file))

                # 重新创建缓存目录
                os.makedirs(self.cache_dir, exist_ok=True)

                self.stats["cleanups"] += 1
                return True
            except Exception as e:
                logger.error(f"Error clearing cache directory: {e}")
                return False

        self.stats["cleanups"] += 1
        return True

    async def cleanup_expired(self) -> int:
        """
        清理过期的缓存项

        Returns:
            删除的缓存项数量
        """
        deleted_count = 0

        # 清理内存缓存
        if self.use_memory_cache:
            with self._cache_lock:
                now = time.time()
                expired_keys = [
                    k
                    for k, v in self._memory_cache.items()
                    if "expire_time" in v and v["expire_time"] <= now
                ]

                for key in expired_keys:
                    del self._memory_cache[key]
                    deleted_count += 1

        # 清理文件缓存
        if self.use_file_cache:
            try:
                now = time.time()

                for root, dirs, files in os.walk(self.cache_dir):
                    for file in files:
                        if file.endswith(".cache"):
                            file_path = os.path.join(root, file)

                            # 检查文件修改时间
                            if os.path.getmtime(file_path) + self.default_ttl <= now:
                                try:
                                    os.remove(file_path)
                                    deleted_count += 1
                                except OSError:
                                    pass
            except Exception as e:
                logger.error(f"Error cleaning up expired cache files: {e}")

        if deleted_count > 0:
            self.stats["cleanups"] += 1

        return deleted_count

    def get_stats(self) -> Dict[str, Any]:
        """
        获取缓存统计信息

        Returns:
            统计信息字典
        """
        stats = self.stats.copy()

        # 添加额外的统计信息
        if self.use_memory_cache:
            with self._cache_lock:
                stats["memory_cache_size"] = len(self._memory_cache)
                stats["memory_cache_limit"] = self.memory_cache_size

                # 计算内存使用量（粗略估计）
                import sys

                memory_usage = sum(
                    sys.getsizeof(v.get("value", "")) for v in self._memory_cache.values()
                )
                stats["memory_usage_bytes"] = memory_usage

        if self.use_file_cache:
            # 计算文件缓存大小
            file_count = 0
            total_size = 0

            try:
                for root, dirs, files in os.walk(self.cache_dir):
                    for file in files:
                        if file.endswith(".cache"):
                            file_path = os.path.join(root, file)
                            file_count += 1
                            total_size += os.path.getsize(file_path)

                stats["file_cache_count"] = file_count
                stats["file_cache_size_bytes"] = total_size
            except Exception as e:
                logger.warning(f"Error calculating file cache stats: {e}")

        # 计算命中率
        total_requests = stats["hits"] + stats["misses"]
        if total_requests > 0:
            stats["hit_ratio"] = stats["hits"] / total_requests
        else:
            stats["hit_ratio"] = 0

        return stats


def cached(key_fn: Optional[Callable] = None, ttl: Optional[int] = None) -> Any:
    """
    函数结果缓存装饰器

    Args:
        key_fn: 缓存键生成函数，如果不指定则使用函数名和参数
        ttl: 缓存过期时间（秒）

    Returns:
        装饰器函数
    """

    def decorator(func: Any) -> Any:
        @wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            # 获取缓存管理器实例
            cache_manager = None
            try:
                # 导入容器或者自己创建一个缓存管理器
                from src.core.di.container import container

                if container.has_registration("cache_manager"):
                    cache_manager = container.resolve("cache_manager")
            except ImportError:
                pass

            if cache_manager is None:
                cache_manager = CacheManager()

            # 生成缓存键
            if key_fn:
                cache_key = key_fn(*args, **kwargs)
            else:
                # 默认使用函数名和参数哈希
                arg_str = str(args) + str(sorted(kwargs.items()))
                key_hash = hashlib.md5(arg_str.encode()).hexdigest()  # nosec B324
                cache_key = f"{func.__module__}.{func.__name__}:{key_hash}"

            # 尝试从缓存获取结果
            cached_result = await cache_manager.get(cache_key)
            if cached_result is not None:
                return cached_result

            # 缓存未命中，执行原函数
            result = await func(*args, **kwargs)

            # 缓存结果
            await cache_manager.set(cache_key, result, ttl)

            return result

        return wrapper

    # 允许直接使用 @cached 而不带参数
    if callable(key_fn):
        func = key_fn
        key_fn = None
        return decorator(func)

    return decorator


class FileCacheMixin:
    """
    文件缓存混入类，用于向类添加文件缓存功能
    """

    def __init__(
        self, cache_dir: str = "cache", default_ttl: int = 3600, *args: Any, **kwargs: Any
    ) -> None:
        """
        初始化文件缓存混入

        Args:
            cache_dir: 缓存目录
            default_ttl: 默认缓存过期时间（秒）
        """
        self.cache_dir = cache_dir
        self.default_ttl = default_ttl

        # 创建缓存目录
        os.makedirs(self.cache_dir, exist_ok=True)

        # 调用下一个混入的初始化方法
        super().__init__(*args, **kwargs)

    def _get_cache_path(self, cache_key: str) -> str:
        """
        获取缓存文件路径

        Args:
            cache_key: 缓存键

        Returns:
            缓存文件路径
        """
        # 生成安全的文件名
        safe_key = cache_key.replace("/", "_").replace("\\", "_")

        # 使用键的哈希作为文件名
        key_hash = hashlib.md5(cache_key.encode()).hexdigest()  # nosec B324

        # 使用键的前两位作为子目录
        subdir = os.path.join(self.cache_dir, key_hash[:2])
        os.makedirs(subdir, exist_ok=True)

        return os.path.join(subdir, f"{key_hash}.json")

    async def get_from_cache(self, cache_key: str, default: Any = None) -> Any:
        """
        从缓存获取数据

        Args:
            cache_key: 缓存键
            default: 默认值

        Returns:
            缓存的数据或默认值
        """
        cache_path = self._get_cache_path(cache_key)

        if not os.path.exists(cache_path):
            return default

        # 检查缓存是否过期
        mtime = os.path.getmtime(cache_path)
        if time.time() - mtime > self.default_ttl:
            return default

        try:
            with open(cache_path, encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            return default

    async def save_to_cache(self, cache_key: str, data: Any, ttl: Optional[int] = None) -> bool:
        """
        保存数据到缓存

        Args:
            cache_key: 缓存键
            data: 要缓存的数据
            ttl: 过期时间（秒）

        Returns:
            是否成功保存
        """
        cache_path = self._get_cache_path(cache_key)

        try:
            with open(cache_path, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)

            # 设置文件的修改时间为当前时间
            os.utime(cache_path, None)

            return True
        except OSError:
            return False

    async def remove_from_cache(self, cache_key: str) -> bool:
        """
        从缓存中删除数据

        Args:
            cache_key: 缓存键

        Returns:
            是否成功删除
        """
        cache_path = self._get_cache_path(cache_key)

        if os.path.exists(cache_path):
            try:
                os.remove(cache_path)
                return True
            except OSError:
                return False

        return False
