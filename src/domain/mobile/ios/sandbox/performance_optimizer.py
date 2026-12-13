#!/usr/bin/env python3
"""
iOS沙盒分析性能优化器

优化大型iOS应用沙盒分析的性能，提供增量分析、并行处理和缓存机制。

作者: Claude
日期: 2025-05-28
版本: 0.1.0
"""

import hashlib
import json
import logging
import multiprocessing
import os
import tempfile
import threading
import time
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# 配置日志
logger = logging.getLogger(__name__)


class AnalysisCache:
    """分析结果缓存"""

    def __init__(self, cache_dir: Optional[str] = None, max_age_days: int = 7) -> None:
        """
        初始化缓存

        参数:
            cache_dir: 缓存目录路径，None表示使用默认路径
            max_age_days: 缓存最大保留天数
        """
        # 设置缓存目录
        if cache_dir:
            self.cache_dir = cache_dir
        else:
            self.cache_dir = os.path.join(tempfile.gettempdir(), "ios_sandbox_analysis_cache")

        # 确保缓存目录存在
        os.makedirs(self.cache_dir, exist_ok=True)

        # 设置缓存最大保留时间
        self.max_age_seconds = max_age_days * 24 * 60 * 60

        # 清理过期缓存
        self._clean_expired_cache()

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        """
        获取缓存项

        参数:
            key: 缓存键

        返回:
            缓存内容或None
        """
        cache_path = self._get_cache_path(key)

        if os.path.exists(cache_path):
            try:
                # 检查缓存是否过期
                if time.time() - os.path.getmtime(cache_path) > self.max_age_seconds:
                    logger.debug(f"缓存过期: {key}")
                    return None

                # 读取缓存
                with open(cache_path, encoding="utf-8") as f:
                    cache_data = json.load(f)

                logger.debug(f"从缓存读取: {key}")
                return cache_data

            except Exception as e:
                logger.warning(f"读取缓存时出错: {e}")
                return None

        return None

    def set(self, key: str, data: Dict[str, Any]) -> bool:
        """
        设置缓存项

        参数:
            key: 缓存键
            data: 缓存内容

        返回:
            是否成功设置
        """
        cache_path = self._get_cache_path(key)

        try:
            # 写入缓存
            with open(cache_path, "w", encoding="utf-8") as f:
                json.dump(data, f)

            logger.debug(f"写入缓存: {key}")
            return True

        except Exception as e:
            logger.warning(f"写入缓存时出错: {e}")
            return False

    def invalidate(self, key: str) -> bool:
        """
        使缓存项失效

        参数:
            key: 缓存键

        返回:
            是否成功使缓存项失效
        """
        cache_path = self._get_cache_path(key)

        if os.path.exists(cache_path):
            try:
                os.remove(cache_path)
                logger.debug(f"删除缓存: {key}")
                return True
            except Exception as e:
                logger.warning(f"删除缓存时出错: {e}")
                return False

        return True  # 缓存项不存在也视为成功

    def clear(self) -> bool:
        """
        清空所有缓存

        返回:
            是否成功清空缓存
        """
        try:
            for file in os.listdir(self.cache_dir):
                file_path = os.path.join(self.cache_dir, file)
                if os.path.isfile(file_path):
                    os.remove(file_path)

            logger.debug("清空缓存")
            return True

        except Exception as e:
            logger.warning(f"清空缓存时出错: {e}")
            return False

    def _get_cache_path(self, key: str) -> str:
        """
        获取缓存文件路径

        参数:
            key: 缓存键

        返回:
            缓存文件路径
        """
        # 使用MD5哈希作为文件名
        hash_obj = hashlib.md5(key.encode())  # nosec B324
        cache_filename = hash_obj.hexdigest() + ".json"

        return os.path.join(self.cache_dir, cache_filename)

    def _clean_expired_cache(self) -> None:
        """清理过期缓存"""
        try:
            current_time = time.time()

            for file in os.listdir(self.cache_dir):
                file_path = os.path.join(self.cache_dir, file)
                if os.path.isfile(file_path):
                    # 检查文件修改时间
                    if current_time - os.path.getmtime(file_path) > self.max_age_seconds:
                        os.remove(file_path)
                        logger.debug(f"删除过期缓存: {file}")

        except Exception as e:
            logger.warning(f"清理过期缓存时出错: {e}")


class FileChangeDetector:
    """文件变更检测器"""

    def __init__(self, snapshot_dir: Optional[str] = None) -> None:
        """
        初始化变更检测器

        参数:
            snapshot_dir: 快照目录路径，None表示使用默认路径
        """
        # 设置快照目录
        if snapshot_dir:
            self.snapshot_dir = snapshot_dir
        else:
            self.snapshot_dir = os.path.join(tempfile.gettempdir(), "ios_sandbox_snapshots")

        # 确保快照目录存在
        os.makedirs(self.snapshot_dir, exist_ok=True)

    def has_changes(self, path: str, snapshot_name: str) -> bool:
        """
        检查路径是否有变更

        参数:
            path: 要检查的路径
            snapshot_name: 快照名称

        返回:
            是否有变更
        """
        # 获取当前状态
        current_state = self._get_directory_state(path)

        # 获取快照路径
        snapshot_path = self._get_snapshot_path(snapshot_name)

        # 如果快照不存在，认为有变更
        if not os.path.exists(snapshot_path):
            # 保存当前状态作为快照
            self._save_directory_state(current_state, snapshot_name)
            return True

        try:
            # 读取快照
            with open(snapshot_path, encoding="utf-8") as f:
                snapshot_state = json.load(f)

            # 比较状态
            if current_state != snapshot_state:
                # 保存新状态
                self._save_directory_state(current_state, snapshot_name)
                return True

            return False

        except Exception as e:
            logger.warning(f"检查变更时出错: {e}")
            # 出错时默认认为有变更
            return True

    def update_snapshot(self, path: str, snapshot_name: str) -> bool:
        """
        更新快照

        参数:
            path: 要更新的路径
            snapshot_name: 快照名称

        返回:
            是否成功更新
        """
        try:
            # 获取当前状态
            current_state = self._get_directory_state(path)

            # 保存状态
            return self._save_directory_state(current_state, snapshot_name)

        except Exception as e:
            logger.warning(f"更新快照时出错: {e}")
            return False

    def clear_snapshot(self, snapshot_name: str) -> bool:
        """
        清除快照

        参数:
            snapshot_name: 快照名称

        返回:
            是否成功清除
        """
        snapshot_path = self._get_snapshot_path(snapshot_name)

        if os.path.exists(snapshot_path):
            try:
                os.remove(snapshot_path)
                logger.debug(f"删除快照: {snapshot_name}")
                return True
            except Exception as e:
                logger.warning(f"删除快照时出错: {e}")
                return False

        return True  # 快照不存在也视为成功

    def _get_directory_state(self, path: str) -> Dict[str, Any]:
        """
        获取目录状态

        参数:
            path: 目录路径

        返回:
            目录状态字典
        """
        if not os.path.exists(path):
            return {}

        state = {}

        if os.path.isfile(path):
            # 如果是文件，记录文件状态
            stat = os.stat(path)
            state[os.path.basename(path)] = {
                "type": "file",
                "size": stat.st_size,
                "modified": stat.st_mtime,
            }
            return state

        # 遍历目录
        for root, dirs, files in os.walk(path):
            rel_root = os.path.relpath(root, path)
            if rel_root == ".":
                rel_root = ""

            # 记录文件状态
            for file in files:
                file_path = os.path.join(root, file)
                rel_path = os.path.join(rel_root, file)

                try:
                    stat = os.stat(file_path)
                    state[rel_path] = {
                        "type": "file",
                        "size": stat.st_size,
                        "modified": stat.st_mtime,
                    }
                except Exception as e:
                    logger.warning(f"获取文件状态时出错: {file_path} - {e}")

            # 记录目录状态
            for dir_name in dirs:
                dir_path = os.path.join(root, dir_name)
                rel_path = os.path.join(rel_root, dir_name)

                try:
                    stat = os.stat(dir_path)
                    state[rel_path] = {"type": "directory", "modified": stat.st_mtime}
                except Exception as e:
                    logger.warning(f"获取目录状态时出错: {dir_path} - {e}")

        return state

    def _save_directory_state(self, state: Dict[str, Any], snapshot_name: str) -> bool:
        """
        保存目录状态

        参数:
            state: 目录状态字典
            snapshot_name: 快照名称

        返回:
            是否成功保存
        """
        snapshot_path = self._get_snapshot_path(snapshot_name)

        try:
            # 写入快照
            with open(snapshot_path, "w", encoding="utf-8") as f:
                json.dump(state, f)

            logger.debug(f"保存快照: {snapshot_name}")
            return True

        except Exception as e:
            logger.warning(f"保存快照时出错: {e}")
            return False

    def _get_snapshot_path(self, snapshot_name: str) -> str:
        """
        获取快照路径

        参数:
            snapshot_name: 快照名称

        返回:
            快照文件路径
        """
        # 使用MD5哈希作为文件名
        hash_obj = hashlib.md5(snapshot_name.encode())  # nosec B324
        snapshot_filename = hash_obj.hexdigest() + ".json"

        return os.path.join(self.snapshot_dir, snapshot_filename)


class ParallelProcessor:
    """并行处理器"""

    def __init__(self, max_threads: int = 0, max_processes: int = 0) -> None:
        """
        初始化并行处理器

        参数:
            max_threads: 最大线程数，0表示使用默认值（CPU核心数*2）
            max_processes: 最大进程数，0表示使用默认值（CPU核心数）
        """
        # 设置最大线程数
        if max_threads <= 0:
            self.max_threads = multiprocessing.cpu_count() * 2
        else:
            self.max_threads = max_threads

        # 设置最大进程数
        if max_processes <= 0:
            self.max_processes = multiprocessing.cpu_count()
        else:
            self.max_processes = max_processes

        logger.debug(
            f"初始化并行处理器: 最大线程数={self.max_threads}, 最大进程数={self.max_processes}"
        )

    def map_threads(self, func: Callable, items: List[Any], *args: Any, **kwargs: Any) -> List[Any]:
        """
        使用线程池并行处理项目

        参数:
            func: 处理函数
            items: 项目列表
            *args, **kwargs: 传递给处理函数的额外参数

        返回:
            处理结果列表
        """
        with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            # 创建任务
            futures = [executor.submit(func, item, *args, **kwargs) for item in items]

            # 获取结果
            results = []
            for future in futures:
                try:
                    result = future.result()
                    results.append(result)
                except Exception as e:
                    logger.error(f"线程执行出错: {e}")
                    results.append(None)

            return results

    def map_processes(
        self, func: Callable, items: List[Any], *args: Any, **kwargs: Any
    ) -> List[Any]:
        """
        使用进程池并行处理项目

        参数:
            func: 处理函数
            items: 项目列表
            *args, **kwargs: 传递给处理函数的额外参数

        返回:
            处理结果列表
        """
        with ProcessPoolExecutor(max_workers=self.max_processes) as executor:
            # 创建任务
            futures = [executor.submit(func, item, *args, **kwargs) for item in items]

            # 获取结果
            results = []
            for future in futures:
                try:
                    result = future.result()
                    results.append(result)
                except Exception as e:
                    logger.error(f"进程执行出错: {e}")
                    results.append(None)

            return results


class FileSystemBatcher:
    """文件系统批处理器"""

    def __init__(self, batch_size: int = 100, max_depth: int = 5) -> None:
        """
        初始化批处理器

        参数:
            batch_size: 批量大小
            max_depth: 最大递归深度
        """
        self.batch_size = batch_size
        self.max_depth = max_depth

    def batch_directory(self, path: str) -> List[List[str]]:
        """
        将目录中的文件分批

        参数:
            path: 目录路径

        返回:
            文件路径批次列表
        """
        if not os.path.exists(path) or not os.path.isdir(path):
            return []

        all_files = []

        # 遍历目录
        for root, dirs, files in os.walk(path):
            # 检查深度
            rel_path = os.path.relpath(root, path)
            depth = len(rel_path.split(os.sep)) if rel_path != "." else 0

            if depth > self.max_depth:
                continue

            # 添加文件
            for file in files:
                file_path = os.path.join(root, file)
                all_files.append(file_path)

        # 分批
        batches = []
        for i in range(0, len(all_files), self.batch_size):
            batch = all_files[i : i + self.batch_size]
            batches.append(batch)

        return batches


class PerformanceOptimizer:
    """性能优化器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化性能优化器

        参数:
            config: 配置字典
        """
        self.config = config or {}

        # 初始化组件
        cache_dir = self.config.get("cache_dir")
        max_age_days = self.config.get("max_age_days", 7)
        self.cache = AnalysisCache(cache_dir, max_age_days)

        snapshot_dir = self.config.get("snapshot_dir")
        self.change_detector = FileChangeDetector(snapshot_dir)

        max_threads = self.config.get("max_threads", 0)
        max_processes = self.config.get("max_processes", 0)
        self.parallel_processor = ParallelProcessor(max_threads, max_processes)

        batch_size = self.config.get("batch_size", 100)
        max_depth = self.config.get("max_depth", 5)
        self.fs_batcher = FileSystemBatcher(batch_size, max_depth)

        # 设置配置参数
        self.enable_caching = self.config.get("enable_caching", True)
        self.enable_incremental = self.config.get("enable_incremental", True)
        self.enable_parallelism = self.config.get("enable_parallelism", True)
        self.enable_batching = self.config.get("enable_batching", True)

        logger.debug(
            f"初始化性能优化器: 缓存={self.enable_caching}, 增量={self.enable_incremental}, 并行={self.enable_parallelism}, 批处理={self.enable_batching}"
        )

    def optimize_sandbox_analysis(
        self,
        analyzer_func: Callable,
        sandbox_path: str,
        app_bundle_path: str,
        *args: Any,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """
        优化沙盒分析

        参数:
            analyzer_func: 分析函数
            sandbox_path: 沙盒路径
            app_bundle_path: 应用包路径
            *args, **kwargs: 传递给分析函数的额外参数

        返回:
            分析结果
        """
        # 生成缓存键
        cache_key = self._generate_cache_key(sandbox_path, app_bundle_path)

        # 检查缓存
        if self.enable_caching:
            cached_result = self.cache.get(cache_key)
            if cached_result:
                # 如果启用增量分析，检查是否有变更
                if self.enable_incremental:
                    if not self.change_detector.has_changes(sandbox_path, cache_key):
                        logger.info(f"使用缓存结果: {cache_key}")
                        return cached_result
                else:
                    logger.info(f"使用缓存结果: {cache_key}")
                    return cached_result

        # 没有可用缓存或有变更，执行分析
        logger.info(f"执行沙盒分析: {sandbox_path}")

        start_time = time.time()

        # 分批处理大型沙盒
        if self.enable_batching and os.path.exists(sandbox_path) and os.path.isdir(sandbox_path):
            batches = self.fs_batcher.batch_directory(sandbox_path)

            if batches:
                logger.info(f"将沙盒分为 {len(batches)} 批进行处理")

                # 创建批处理函数
                def process_batch(
                    batch: Any,
                    analyzer_func: Any,
                    sandbox_path: Any,
                    app_bundle_path: Any,
                    *args: Any,
                    **kwargs: Any,
                ):
                    # 使用相同的参数调用分析函数，但限制文件范围
                    batch_kwargs = dict(kwargs)
                    batch_kwargs["file_list"] = batch
                    return analyzer_func(sandbox_path, app_bundle_path, *args, **batch_kwargs)

                # 使用并行处理器处理批次
                if self.enable_parallelism:
                    batch_results = self.parallel_processor.map_threads(
                        process_batch,
                        batches,
                        analyzer_func,
                        sandbox_path,
                        app_bundle_path,
                        *args,
                        **kwargs,
                    )
                else:
                    batch_results = []
                    for batch in batches:
                        result = process_batch(
                            batch, analyzer_func, sandbox_path, app_bundle_path, *args, **kwargs
                        )
                        batch_results.append(result)

                # 合并结果
                result = self._merge_batch_results(batch_results)
            else:
                # 如果没有批次（空目录），直接调用分析函数
                result = analyzer_func(sandbox_path, app_bundle_path, *args, **kwargs)
        else:
            # 直接调用分析函数
            result = analyzer_func(sandbox_path, app_bundle_path, *args, **kwargs)

        end_time = time.time()
        duration = end_time - start_time

        # 记录性能统计信息
        result["performance_stats"] = {
            "duration_seconds": duration,
            "optimized": True,
            "caching_enabled": self.enable_caching,
            "incremental_enabled": self.enable_incremental,
            "parallelism_enabled": self.enable_parallelism,
            "batching_enabled": self.enable_batching,
        }

        logger.info(f"沙盒分析完成，耗时 {duration:.2f} 秒")

        # 缓存结果
        if self.enable_caching and result.get("success", False):
            self.cache.set(cache_key, result)

            # 更新变更快照
            if self.enable_incremental:
                self.change_detector.update_snapshot(sandbox_path, cache_key)

        return result

    def _generate_cache_key(self, sandbox_path: str, app_bundle_path: str) -> str:
        """
        生成缓存键

        参数:
            sandbox_path: 沙盒路径
            app_bundle_path: 应用包路径

        返回:
            缓存键
        """
        # 使用路径和修改时间生成唯一键
        sandbox_mtime = 0
        app_mtime = 0

        if os.path.exists(sandbox_path):
            sandbox_mtime = os.path.getmtime(sandbox_path)

        if os.path.exists(app_bundle_path):
            app_mtime = os.path.getmtime(app_bundle_path)

        key = f"{sandbox_path}:{sandbox_mtime}:{app_bundle_path}:{app_mtime}"

        # 添加配置参数
        key += f":{self.enable_caching}:{self.enable_incremental}:{self.enable_parallelism}:{self.enable_batching}"

        return key

    def _merge_batch_results(self, batch_results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        合并批处理结果

        参数:
            batch_results: 批处理结果列表

        返回:
            合并后的结果
        """
        if not batch_results:
            return {"success": False, "error": "没有批处理结果"}

        # 使用第一个结果作为基础
        merged_result = batch_results[0].copy()

        # 合并所有结果
        for result in batch_results[1:]:
            if not result or not result.get("success", False):
                continue

            # 合并sensitive_files
            if "sensitive_files" in result and "sensitive_files" in merged_result:
                merged_result["sensitive_files"].extend(result["sensitive_files"])

            # 合并security_findings
            if "security_findings" in result and "security_findings" in merged_result:
                merged_result["security_findings"].extend(result["security_findings"])

            # 合并data_storage中的数据库、plist等
            if "data_storage" in result and "data_storage" in merged_result:
                for key in [
                    "databases",
                    "plists",
                    "user_defaults",
                    "keychain_items",
                    "certificates",
                ]:
                    if key in result["data_storage"] and key in merged_result["data_storage"]:
                        merged_result["data_storage"][key].extend(result["data_storage"][key])

            # 合并insecure_storage
            if "insecure_storage" in result and "insecure_storage" in merged_result:
                merged_result["insecure_storage"].extend(result["insecure_storage"])

            # 更新file_protection计数
            if "file_protection" in result and "file_protection" in merged_result:
                for key in [
                    "complete",
                    "complete_unless_open",
                    "complete_until_first_login",
                    "none",
                    "unknown",
                ]:
                    if key in result["file_protection"] and key in merged_result["file_protection"]:
                        merged_result["file_protection"][key] += result["file_protection"][key]

        # 重新评估总体风险
        # 注意：这里假设原始分析函数有一个内部的_assess_risk方法
        # 如果没有，需要实现一个合并风险评估的逻辑
        if "risk_assessment" in merged_result:
            # 更新风险评估
            findings = merged_result.get("integrated_findings", [])

            # 临时解决方案，使用最高风险级别
            risk_levels = ["critical", "high", "medium", "low", "info"]
            highest_risk = "info"

            for result in batch_results:
                risk_level = result.get("risk_assessment", {}).get("overall_risk_level", "info")
                if risk_levels.index(risk_level) < risk_levels.index(highest_risk):
                    highest_risk = risk_level

            merged_result["risk_assessment"]["overall_risk_level"] = highest_risk

        return merged_result


# 使用示例
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="iOS沙盒分析性能优化器")
    parser.add_argument("sandbox_path", help="沙盒路径")
    parser.add_argument("app_bundle_path", help="应用包路径")
    parser.add_argument("--no-cache", action="store_true", help="禁用缓存")
    parser.add_argument("--no-incremental", action="store_true", help="禁用增量分析")
    parser.add_argument("--no-parallel", action="store_true", help="禁用并行处理")
    parser.add_argument("--no-batch", action="store_true", help="禁用批处理")
    parser.add_argument("--threads", type=int, default=0, help="最大线程数")
    parser.add_argument("--processes", type=int, default=0, help="最大进程数")
    parser.add_argument("--batch-size", type=int, default=100, help="批量大小")

    args = parser.parse_args()

    # 配置日志级别
    logging.basicConfig(level=logging.INFO)

    # 创建性能优化器
    optimizer = PerformanceOptimizer(
        {
            "enable_caching": not args.no_cache,
            "enable_incremental": not args.no_incremental,
            "enable_parallelism": not args.no_parallel,
            "enable_batching": not args.no_batch,
            "max_threads": args.threads,
            "max_processes": args.processes,
            "batch_size": args.batch_size,
        }
    )

    # 示例分析函数
    def analyze_sandbox(sandbox_path: Any, app_bundle_path: Any, *args: Any, **kwargs: Any) -> Any:
        # 模拟分析
        time.sleep(1)  # 模拟耗时操作
        return {
            "success": True,
            "sandbox_path": sandbox_path,
            "app_bundle_path": app_bundle_path,
            "sensitive_files": [],
            "security_findings": [],
            "file_protection": {
                "complete": 0,
                "complete_unless_open": 0,
                "complete_until_first_login": 0,
                "none": 0,
                "unknown": 0,
            },
            "data_storage": {
                "databases": [],
                "plists": [],
                "user_defaults": [],
                "keychain_items": [],
                "certificates": [],
            },
            "risk_assessment": {"overall_risk_level": "low"},
        }

    # 优化分析
    result = optimizer.optimize_sandbox_analysis(
        analyze_sandbox, args.sandbox_path, args.app_bundle_path
    )

    # 打印结果摘要
    print(
        f"分析完成，耗时: {result.get('performance_stats', {}).get('duration_seconds', 0):.2f} 秒"
    )
    print(f"风险级别: {result.get('risk_assessment', {}).get('overall_risk_level', 'unknown')}")
