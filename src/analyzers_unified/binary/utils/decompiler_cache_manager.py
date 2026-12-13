#!/usr/bin/env python3
"""
反编译缓存管理器

专为二进制反编译结果设计的缓存管理系统，支持增量和多层次缓存，
以提高反编译性能和减少重复计算。
"""

import gzip
import hashlib
import json
import logging
import os
import shutil
import tempfile
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event, RLock, Timer, current_thread
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 日志配置
logger = logging.getLogger("binary_analyzer.decompiler_cache")


CLEANUP_THREAD_PREFIX = "decompiler-cache-cleanup-"


class DecompilerCacheManager:
    """反编译缓存管理器，针对反编译结果进行优化的缓存实现"""

    def __init__(
        self,
        cache_dir: str = "decompiler_cache",
        default_ttl: int = 7 * 24 * 3600,  # 默认7天缓存
        max_memory_items: int = 100,
        enable_compression: bool = True,
        max_workers: int = 2,
        auto_cleanup: bool = True,
    ):
        """
        初始化反编译缓存管理器

        Args:
            cache_dir: 缓存目录
            default_ttl: 默认缓存有效期（秒）
            max_memory_items: 内存缓存最大项数
            enable_compression: 是否启用压缩存储
            max_workers: 并行工作线程数
            auto_cleanup: 是否自动清理过期缓存
        """
        self.cache_dir = Path(cache_dir)
        self.default_ttl = default_ttl
        self.max_memory_items = max_memory_items
        self.enable_compression = enable_compression
        self.auto_cleanup = auto_cleanup

        # 创建缓存目录
        self.cache_dir.mkdir(parents=True, exist_ok=True)

        # 初始化内存缓存
        self._memory_cache: Dict[str, Dict[str, Any]] = {}
        self._file_info_cache: Dict[str, Dict[str, Any]] = {}
        self._access_count: Dict[str, int] = {}

        # 互斥锁
        self._cache_lock = RLock()

        # 线程池
        self._executor = ThreadPoolExecutor(max_workers=max_workers)
        # 自动清理的等待必须可中断。这里曾经用 `submit(lambda: (time.sleep(86400),
        # self._cleanup_expired_cache()))` 把「明天再清理」排进同一个池，于是任何 destroy 时的
        # shutdown()（含 __del__）都要等这个睡满 24 小时的 task，析构在工具调用中途触发就把
        # 整次扫描钉死（实测 analyze_native_libs 被记成 300s 超时，本体 0.3s）。
        self._cleanup_stop = Event()
        # The pending cleanup lives on its own daemon timer, not in the pool above: a pool worker
        # waiting hours for the next sweep is a non-daemon thread, and interpreter exit joins it
        # (`concurrent.futures.thread._python_exit`), so a manager nobody ever shuts down would hang
        # the process at exit. A daemon timer cannot hold the process open.
        self._cleanup_timer: Optional[Timer] = None

        # 统计信息
        self.stats = {"memory_hits": 0, "file_hits": 0, "misses": 0, "writes": 0, "deletes": 0}

        # 如果开启自动清理，则初始化时运行一次
        if self.auto_cleanup:
            self._executor.submit(self._cleanup_expired_cache)

        logger.info(f"反编译缓存管理器初始化: {cache_dir}")

    def _get_cache_key(
        self,
        binary_path: str,
        function_name: Optional[str] = None,
        engine: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        生成缓存键

        Args:
            binary_path: 二进制文件路径
            function_name: 函数名（可选）
            engine: 反编译引擎名（可选）
            options: 反编译选项（可选）

        Returns:
            缓存键字符串
        """
        # 获取文件元数据
        stat = os.stat(binary_path)
        file_size = stat.st_size
        mtime = stat.st_mtime

        # 生成基础键
        if function_name:
            key_parts = [os.path.basename(binary_path), str(file_size), str(mtime), function_name]
        else:
            key_parts = [os.path.basename(binary_path), str(file_size), str(mtime)]

        # 添加引擎名称
        if engine:
            key_parts.append(engine)

        # 添加选项哈希（如果有）
        if options:
            # 将选项排序后转换为JSON字符串
            options_str = json.dumps(options, sort_keys=True)
            options_hash = hashlib.md5(options_str.encode()).hexdigest()[:8]  # nosec B324
            key_parts.append(options_hash)

        # 生成最终键
        key_str = "-".join(key_parts)
        return hashlib.sha256(key_str.encode()).hexdigest()

    def _get_cache_path(self, cache_key: str) -> Tuple[Path, Path, Path]:
        """
        获取缓存文件路径

        Args:
            cache_key: 缓存键

        Returns:
            元数据文件、结果文件和详细数据文件的路径元组
        """
        # 使用键的前4个字符作为子目录
        subdir = self.cache_dir / cache_key[:4]
        subdir.mkdir(parents=True, exist_ok=True)

        # 创建缓存项目录
        item_dir = subdir / cache_key
        item_dir.mkdir(exist_ok=True)

        # 返回各级缓存文件路径
        meta_path = item_dir / "meta.json"
        result_path = item_dir / "result.json"
        detail_path = (
            item_dir / "detail.json.gz" if self.enable_compression else item_dir / "detail.json"
        )

        return meta_path, result_path, detail_path

    def _load_json_file(self, file_path: Path) -> Optional[Dict[str, Any]]:
        """
        加载JSON文件

        Args:
            file_path: 文件路径

        Returns:
            加载的JSON数据，失败则返回None
        """
        if not file_path.exists():
            return None

        try:
            if file_path.name.endswith(".gz"):
                with gzip.open(file_path, "rt", encoding="utf-8") as f:
                    return json.load(f)
            else:
                with open(file_path, encoding="utf-8") as f:
                    return json.load(f)
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as e:
            logger.warning(f"加载JSON文件失败 {file_path}: {e}")
            return None

    def _save_json_file(self, file_path: Path, data: Dict[str, Any]) -> bool:
        """
        保存JSON文件

        Args:
            file_path: 文件路径
            data: 要保存的数据

        Returns:
            是否成功保存
        """
        try:
            if file_path.name.endswith(".gz"):
                with gzip.open(file_path, "wt", encoding="utf-8") as f:
                    json.dump(data, f, ensure_ascii=False, indent=2)
            else:
                with open(file_path, "w", encoding="utf-8") as f:
                    json.dump(data, f, ensure_ascii=False, indent=2)
            return True
        except (OSError, TypeError) as e:
            logger.warning(f"保存JSON文件失败 {file_path}: {e}")
            return False

    def has_cache(
        self,
        binary_path: str,
        function_name: Optional[str] = None,
        engine: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """
        检查是否存在有效的缓存

        Args:
            binary_path: 二进制文件路径
            function_name: 函数名（可选）
            engine: 反编译引擎名（可选）
            options: 反编译选项（可选）

        Returns:
            如果存在有效缓存则返回True，否则返回False
        """
        cache_key = self._get_cache_key(binary_path, function_name, engine, options)

        # 检查内存缓存
        with self._cache_lock:
            if cache_key in self._memory_cache:
                item = self._memory_cache[cache_key]
                # 检查过期时间
                if "expire_time" in item and item["expire_time"] > time.time():
                    # 更新访问计数
                    self._access_count[cache_key] = self._access_count.get(cache_key, 0) + 1
                    return True
                # 已过期，从内存缓存中删除
                del self._memory_cache[cache_key]
                if cache_key in self._access_count:
                    del self._access_count[cache_key]

        # 检查文件缓存
        meta_path, result_path, _ = self._get_cache_path(cache_key)

        # 首先检查缓存信息缓存
        with self._cache_lock:
            if cache_key in self._file_info_cache:
                file_info = self._file_info_cache[cache_key]
                if file_info.get("expire_time", 0) > time.time():
                    return True
                del self._file_info_cache[cache_key]

        # 检查元数据和结果文件是否存在
        if not meta_path.exists() or not result_path.exists():
            return False

        # 加载元数据
        meta_data = self._load_json_file(meta_path)
        if not meta_data:
            return False

        # 检查过期时间
        expire_time = meta_data.get("expire_time", 0)
        if expire_time < time.time():
            return False

        # 缓存文件信息
        with self._cache_lock:
            self._file_info_cache[cache_key] = {"expire_time": expire_time, "meta_data": meta_data}

        return True

    def get_cache(
        self,
        binary_path: str,
        function_name: Optional[str] = None,
        engine: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
        include_detail: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """
        获取缓存数据

        Args:
            binary_path: 二进制文件路径
            function_name: 函数名（可选）
            engine: 反编译引擎名（可选）
            options: 反编译选项（可选）
            include_detail: 是否包含详细数据

        Returns:
            缓存数据，不存在则返回None
        """
        if not os.path.exists(binary_path):
            return None

        cache_key = self._get_cache_key(binary_path, function_name, engine, options)

        # 检查内存缓存
        with self._cache_lock:
            if cache_key in self._memory_cache:
                item = self._memory_cache[cache_key]
                # 检查过期时间
                if "expire_time" in item and item["expire_time"] > time.time():
                    # 更新访问计数和统计
                    self._access_count[cache_key] = self._access_count.get(cache_key, 0) + 1
                    self.stats["memory_hits"] += 1
                    self.stats["hits"] = self.stats.get("memory_hits", 0) + self.stats.get(
                        "file_hits", 0
                    )

                    # 如果需要详细数据但内存缓存中没有，则从文件加载
                    if include_detail and "detail" not in item["data"]:
                        _, _, detail_path = self._get_cache_path(cache_key)
                        detail_data = self._load_json_file(detail_path)
                        if detail_data:
                            item["data"]["detail"] = detail_data

                    return item["data"]
                # 已过期，从内存缓存中删除
                del self._memory_cache[cache_key]
                if cache_key in self._access_count:
                    del self._access_count[cache_key]

        # 检查文件缓存
        meta_path, result_path, detail_path = self._get_cache_path(cache_key)

        # 文件必须存在
        if not meta_path.exists() or not result_path.exists():
            self.stats["misses"] += 1
            return None

        # 加载元数据
        meta_data = self._load_json_file(meta_path)
        if not meta_data:
            self.stats["misses"] += 1
            return None

        # 检查过期时间
        expire_time = meta_data.get("expire_time", 0)
        if expire_time < time.time():
            self.stats["misses"] += 1
            return None

        # 加载结果数据
        result_data = self._load_json_file(result_path)
        if not result_data:
            self.stats["misses"] += 1
            return None

        # 加载详细数据（如果需要）
        if include_detail and detail_path.exists():
            detail_data = self._load_json_file(detail_path)
            if detail_data:
                result_data["detail"] = detail_data

        # 组合返回数据
        cache_data = {"meta": meta_data, "result": result_data, "from_cache": True}

        # 保存到内存缓存
        with self._cache_lock:
            self._memory_cache[cache_key] = {
                "data": cache_data,
                "expire_time": expire_time,
                "added_time": time.time(),
            }
            self._access_count[cache_key] = 1

            # 管理内存缓存大小
            self._manage_memory_cache()

        # 更新统计
        self.stats["file_hits"] += 1
        self.stats["hits"] = self.stats.get("memory_hits", 0) + self.stats.get("file_hits", 0)

        return cache_data

    def save_cache(
        self,
        binary_path: str,
        data: Dict[str, Any],
        function_name: Optional[str] = None,
        engine: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
        ttl: Optional[int] = None,
    ) -> bool:
        """
        保存数据到缓存

        Args:
            binary_path: 二进制文件路径
            data: 反编译数据
            function_name: 函数名（可选）
            engine: 反编译引擎名（可选）
            options: 反编译选项（可选）
            ttl: 缓存有效期（秒）

        Returns:
            是否成功保存
        """
        if not os.path.exists(binary_path):
            return False

        ttl = ttl or self.default_ttl
        cache_key = self._get_cache_key(binary_path, function_name, engine, options)

        # 准备元数据
        current_time = time.time()
        expire_time = current_time + ttl

        meta_data = {
            "binary_path": binary_path,
            "function_name": function_name,
            "engine": engine,
            "options": options,
            "created_time": current_time,
            "expire_time": expire_time,
            "version": "1.0",
        }

        # 准备结果数据
        result_data = data.get("result", {})
        if not result_data and "meta" in data:
            del data["meta"]
            result_data = data

        # 提取详细数据
        detail_data = data.get("detail", {})

        # 获取缓存文件路径
        meta_path, result_path, detail_path = self._get_cache_path(cache_key)

        # 保存到文件
        meta_success = self._save_json_file(meta_path, meta_data)
        result_success = self._save_json_file(result_path, result_data)

        # 保存详细数据（如果有）
        detail_success = True
        if detail_data:
            detail_success = self._save_json_file(detail_path, detail_data)

        # 只有当元数据和结果都保存成功才算成功
        success = meta_success and result_success

        # 如果保存成功，同时更新内存缓存
        if success:
            # 组合缓存数据
            cache_data = {"meta": meta_data, "result": result_data, "from_cache": True}

            if detail_data and detail_success:
                cache_data["detail"] = detail_data

            # 更新内存缓存
            with self._cache_lock:
                self._memory_cache[cache_key] = {
                    "data": cache_data,
                    "expire_time": expire_time,
                    "added_time": current_time,
                }
                self._access_count[cache_key] = 1

                # 文件信息缓存
                self._file_info_cache[cache_key] = {
                    "expire_time": expire_time,
                    "meta_data": meta_data,
                }

                # 管理内存缓存大小
                self._manage_memory_cache()

            # 更新统计
            self.stats["writes"] += 1

        return success

    def invalidate_cache(
        self,
        binary_path: str,
        function_name: Optional[str] = None,
        engine: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """
        使缓存失效

        Args:
            binary_path: 二进制文件路径
            function_name: 函数名（可选）
            engine: 反编译引擎名（可选）
            options: 反编译选项（可选）

        Returns:
            是否成功使缓存失效
        """
        cache_key = self._get_cache_key(binary_path, function_name, engine, options)

        # 从内存缓存中删除
        with self._cache_lock:
            if cache_key in self._memory_cache:
                del self._memory_cache[cache_key]
            if cache_key in self._access_count:
                del self._access_count[cache_key]
            if cache_key in self._file_info_cache:
                del self._file_info_cache[cache_key]

        # 从文件缓存中删除
        meta_path, result_path, detail_path = self._get_cache_path(cache_key)
        success = True

        # 删除目录
        try:
            cache_dir = meta_path.parent
            if cache_dir.exists():
                shutil.rmtree(cache_dir)
        except OSError:
            success = False

            # 如果删除目录失败，尝试删除单个文件
            for path in [meta_path, result_path, detail_path]:
                if path.exists():
                    try:
                        path.unlink()
                    except Exception:
                        success = False

        if success:
            self.stats["deletes"] += 1

        return success

    def invalidate_all(self, binary_path: str) -> int:
        """
        使二进制文件的所有缓存失效

        Args:
            binary_path: 二进制文件路径

        Returns:
            失效的缓存项数量
        """
        count = 0

        # 获取基本文件信息
        try:
            stat = os.stat(binary_path)
            file_size = stat.st_size
            mtime = stat.st_mtime
            basename = os.path.basename(binary_path)
        except OSError:
            return 0

        # 从内存缓存中清除
        with self._cache_lock:
            to_remove = []
            for cache_key, item in self._memory_cache.items():
                meta = item.get("data", {}).get("meta", {})
                if meta.get("binary_path") == binary_path:
                    to_remove.append(cache_key)

            # 删除匹配的项
            for cache_key in to_remove:
                del self._memory_cache[cache_key]
                if cache_key in self._access_count:
                    del self._access_count[cache_key]
                if cache_key in self._file_info_cache:
                    del self._file_info_cache[cache_key]
                count += 1

        # 从文件缓存中清除
        # 遍历所有可能的缓存子目录
        for subdir in self.cache_dir.glob("*"):
            if not subdir.is_dir() or len(subdir.name) != 4:
                continue

            # 遍历子目录中的所有缓存项
            for cache_item_dir in subdir.glob("*"):
                if not cache_item_dir.is_dir():
                    continue

                # 检查元数据
                meta_path = cache_item_dir / "meta.json"
                if meta_path.exists():
                    meta_data = self._load_json_file(meta_path)
                    if meta_data and meta_data.get("binary_path") == binary_path:
                        try:
                            shutil.rmtree(cache_item_dir)
                            count += 1
                        except OSError:
                            pass

        self.stats["deletes"] += count
        return count

    def _manage_memory_cache(self) -> None:
        """管理内存缓存大小，删除过期或最少使用的项"""
        if len(self._memory_cache) <= self.max_memory_items:
            return

        # 当前时间
        now = time.time()

        # 首先删除过期项
        expired_keys = []
        for key, item in self._memory_cache.items():
            if item.get("expire_time", 0) <= now:
                expired_keys.append(key)

        # 删除过期项
        for key in expired_keys:
            del self._memory_cache[key]
            if key in self._access_count:
                del self._access_count[key]

        # 如果仍然超过限制，删除最少使用的项
        if len(self._memory_cache) > self.max_memory_items:
            # 按访问计数排序
            sorted_keys = sorted(
                self._memory_cache.keys(),
                key=lambda k: (
                    self._access_count.get(k, 0),
                    -self._memory_cache[k].get("added_time", 0),
                ),
            )

            # 删除最少使用的项，直到达到限制
            to_remove = len(self._memory_cache) - self.max_memory_items
            for key in sorted_keys[:to_remove]:
                del self._memory_cache[key]
                if key in self._access_count:
                    del self._access_count[key]

    def _cleanup_expired_cache(self) -> None:
        """清理过期的缓存文件"""
        now = time.time()
        count = 0

        # 遍历所有缓存子目录
        for subdir in self.cache_dir.glob("*"):
            if not subdir.is_dir() or len(subdir.name) != 4:
                continue

            # 遍历子目录中的所有缓存项
            for cache_item_dir in subdir.glob("*"):
                if not cache_item_dir.is_dir():
                    continue

                # 检查元数据
                meta_path = cache_item_dir / "meta.json"
                if meta_path.exists():
                    meta_data = self._load_json_file(meta_path)
                    if meta_data and meta_data.get("expire_time", 0) <= now:
                        try:
                            shutil.rmtree(cache_item_dir)
                            count += 1
                        except OSError:
                            pass

        if count > 0:
            logger.info(f"清理了 {count} 个过期缓存项")

        # 如果启用了自动清理，则安排下一次清理
        if self.auto_cleanup:
            # 计算下一次清理时间（每天）
            next_day = 24 * 3600
            self._schedule_cleanup(next_day)

    def get_stats(self) -> Dict[str, Any]:
        """
        获取缓存统计信息

        Returns:
            包含统计信息的字典
        """
        stats = dict(self.stats)

        with self._cache_lock:
            stats.update(
                {
                    "memory_cache_size": len(self._memory_cache),
                    "memory_cache_limit": self.max_memory_items,
                    "hit_ratio": stats.get("hits", 0)
                    / (stats.get("hits", 0) + stats.get("misses", 0) + 0.001),
                }
            )

        # 计算文件缓存统计信息
        file_count = 0
        total_size = 0

        # 遍历所有缓存子目录
        for subdir in self.cache_dir.glob("*"):
            if not subdir.is_dir() or len(subdir.name) != 4:
                continue

            # 遍历子目录中的所有缓存项
            for cache_item_dir in subdir.glob("*"):
                if not cache_item_dir.is_dir():
                    continue

                file_count += 1

                # 累计文件大小
                for file_path in cache_item_dir.glob("*"):
                    if file_path.is_file():
                        total_size += file_path.stat().st_size

        stats.update({"file_cache_count": file_count, "file_cache_size_bytes": total_size})

        return stats

    def clear_all(self) -> bool:
        """
        清除所有缓存

        Returns:
            是否成功清除
        """
        success = True

        # 清除内存缓存
        with self._cache_lock:
            self._memory_cache.clear()
            self._access_count.clear()
            self._file_info_cache.clear()

        # 清除文件缓存
        try:
            # 删除并重新创建缓存目录
            shutil.rmtree(self.cache_dir)
            self.cache_dir.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            logger.warning(f"清除文件缓存失败: {e}")
            success = False

        return success

    def _schedule_cleanup(self, delay_seconds: float) -> None:
        """安排下一次清理；shutdown() 会取消它。"""

        def _run() -> None:
            if self._cleanup_stop.is_set():
                return
            try:
                self._cleanup_expired_cache()
            except Exception as exc:  # ratchet: broad-ok sweep failure is reported on the next line and never propagates
                logger.debug(f"自动清理失败: {exc}")

        previous = self._cleanup_timer
        timer = Timer(delay_seconds, _run)
        # 命名线程：线程转储和「有没有残留线程」这类断言都要能认出它是谁的。
        timer.name = f"{CLEANUP_THREAD_PREFIX}{id(self):x}"
        timer.daemon = True  # must be set before start(), and must be daemon: see __init__
        self._cleanup_timer = timer
        timer.start()
        # Only one sweep should ever be pending. Without this the earlier timer keeps waiting for
        # its full delay while the manager has already forgotten about it (the sweep itself calls
        # _schedule_cleanup, so this path is reached in normal use).
        if previous is not None and previous is not timer:
            previous.cancel()
            if previous.is_alive() and previous is not current_thread():
                previous.join(timeout=0.5)

    def shutdown(self, wait: bool = False) -> None:
        """关闭缓存管理器，释放资源。

        默认不等：等待会让一个还在 sleep 的清理任务把调用方卡住（__del__ 里就是死锁）。
        """
        self._cleanup_stop.set()
        timer = self._cleanup_timer
        if timer is not None:
            timer.cancel()
            # Bounded join only: the timer is daemon, so it cannot outlive the process, but leaving
            # it alive past shutdown() makes teardown non-deterministic (and any "no threads left"
            # assertion flaky). cancel() wakes it immediately, so this normally returns at once.
            if timer.is_alive() and timer is not current_thread():
                timer.join(timeout=0.5)  # is_alive() is False for a not-yet-started Timer
        self._executor.shutdown(wait=wait, cancel_futures=True)
        logger.info("反编译缓存管理器已关闭")

    def __del__(self) -> None:
        """析构函数，确保线程池正常关闭"""
        try:
            self.shutdown(wait=False)
        except Exception:
            pass


# 导出
__all__ = ["DecompilerCacheManager"]
