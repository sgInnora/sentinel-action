#!/usr/bin/env python3
"""
DuckDuckGo API Module
-------------------

提供DuckDuckGo搜索和信息获取功能的高级接口。
支持各种类型的搜索、定期监控和自定义过滤。
"""

import hashlib
import json
import logging
import os
import re
import time
import urllib.parse
from collections.abc import Callable, Generator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import requests

from .search_api import SearchClient


# 配置日志记录
logger = logging.getLogger(__name__)


class DuckDuckGoAPI:
    """DuckDuckGo API接口，提供搜索和信息获取功能"""

    def __init__(
        self,
        cache_dir: Optional[str] = None,
        rate_limit: float = 1.0,
        timeout: int = 30,
        max_retries: int = 3,
    ):
        """
        初始化DuckDuckGo API

        Args:
            cache_dir: 缓存目录
            rate_limit: 请求速率限制（每秒请求数）
            timeout: 请求超时时间（秒）
            max_retries: 最大重试次数
        """
        self.rate_limit = rate_limit
        self.timeout = timeout
        self.max_retries = max_retries
        self.last_request_time = 0

        # 初始化搜索客户端
        self.search_client = SearchClient(timeout=timeout, app_name="innora_sentinel_duckduckgo")

        # 设置缓存目录
        if cache_dir:
            self.cache_dir = cache_dir
        else:
            self.cache_dir = os.path.join(os.getcwd(), "cache", "duckduckgo")

        os.makedirs(self.cache_dir, exist_ok=True)

        # 加载缓存索引
        self.cache_index_path = os.path.join(self.cache_dir, "cache_index.json")
        self.cache_index = self._load_cache_index()

        logger.info(f"DuckDuckGoAPI 初始化完成，缓存目录: {self.cache_dir}")

    def search(
        self,
        query: str,
        search_type: str = "text",
        region: str = "wt-wt",
        max_results: int = 10,
        time_period: Optional[str] = None,
        use_cache: bool = True,
        cache_ttl: int = 86400,
    ) -> List[Dict[str, Any]]:
        """
        执行搜索

        Args:
            query: 搜索查询
            search_type: 搜索类型（text, news, images, videos, suggestions）
            region: 区域代码
            max_results: 最大结果数
            time_period: 时间段 (d=日, w=周, m=月)
            use_cache: 是否使用缓存
            cache_ttl: 缓存有效期（秒）

        Returns:
            搜索结果列表
        """
        # 构建缓存键
        cache_key = self._get_cache_key(
            method="search",
            params={
                "query": query,
                "search_type": search_type,
                "region": region,
                "max_results": max_results,
                "time_period": time_period,
            },
        )

        # 检查缓存
        if use_cache and self._is_cache_valid(cache_key, cache_ttl):
            results = self._get_from_cache(cache_key)
            if results:
                logger.info(f"从缓存获取搜索结果: {query}")
                return results

        # 限制请求频率
        self._rate_limit()

        # 执行搜索
        retry_count = 0
        while retry_count < self.max_retries:
            try:
                results = self.search_client.search(
                    query=query,
                    search_type=search_type,
                    region=region,
                    max_results=max_results,
                    time_period=time_period,
                )

                # 缓存结果
                if use_cache:
                    self._save_to_cache(cache_key, results)

                return results

            except Exception as e:
                retry_count += 1
                logger.warning(f"搜索失败 (尝试 {retry_count}/{self.max_retries}): {e!s}")

                if retry_count < self.max_retries:
                    # 指数退避
                    time.sleep(2**retry_count)
                else:
                    logger.error(f"搜索失败，已达到最大重试次数: {query}")
                    raise

    def instant_answer(
        self, query: str, use_cache: bool = True, cache_ttl: int = 86400
    ) -> Dict[str, Any]:
        """
        获取即时回答结果

        Args:
            query: 查询
            use_cache: 是否使用缓存
            cache_ttl: 缓存有效期（秒）

        Returns:
            即时回答结果
        """
        # 构建缓存键
        cache_key = self._get_cache_key(method="instant_answer", params={"query": query})

        # 检查缓存
        if use_cache and self._is_cache_valid(cache_key, cache_ttl):
            result = self._get_from_cache(cache_key)
            if result:
                logger.info(f"从缓存获取即时回答: {query}")
                return result

        # 限制请求频率
        self._rate_limit()

        # 请求即时回答API
        retry_count = 0
        while retry_count < self.max_retries:
            try:
                url = "https://api.duckduckgo.com/"
                params = {"q": query, "format": "json", "no_redirect": 1, "t": "innora_sentinel"}

                response = requests.get(url, params=params, timeout=self.timeout)
                response.raise_for_status()
                result = response.json()

                # 缓存结果
                if use_cache:
                    self._save_to_cache(cache_key, result)

                return result

            except Exception as e:
                retry_count += 1
                logger.warning(f"获取即时回答失败 (尝试 {retry_count}/{self.max_retries}): {e!s}")

                if retry_count < self.max_retries:
                    # 指数退避
                    time.sleep(2**retry_count)
                else:
                    logger.error(f"获取即时回答失败，已达到最大重试次数: {query}")
                    raise

    def monitor_search(
        self,
        query: str,
        search_type: str = "text",
        check_interval: int = 86400,
        max_results: int = 20,
    ) -> List[Dict[str, Any]]:
        """
        监控搜索结果变化

        Args:
            query: 搜索查询
            search_type: 搜索类型
            check_interval: 检查间隔（秒）
            max_results: 最大结果数

        Returns:
            新的搜索结果
        """
        # 构建监控键
        monitor_key = self._get_cache_key(
            method="monitor",
            params={"query": query, "search_type": search_type, "max_results": max_results},
        )

        # 获取上次结果
        last_results = self._get_from_cache(monitor_key) or []
        last_check_time = self._get_cache_meta(monitor_key).get("timestamp", 0)

        # 检查是否需要更新
        now = time.time()
        if now - last_check_time < check_interval:
            # 尚未到检查时间
            return []

        # 执行新搜索
        new_results = self.search(
            query=query, search_type=search_type, max_results=max_results, use_cache=False
        )

        # 找出新结果
        last_urls = {r.get("url", ""): r for r in last_results}
        truly_new_results = []

        for result in new_results:
            url = result.get("url", "")
            if url and url not in last_urls:
                truly_new_results.append(result)

        # 更新监控缓存
        self._save_to_cache(monitor_key, new_results)

        logger.info(f"监控搜索 '{query}' 发现 {len(truly_new_results)} 个新结果")
        return truly_new_results

    def search_and_filter(
        self,
        query: str,
        filter_func: Callable[[Dict[str, Any]], bool],
        search_type: str = "text",
        max_results: int = 50,
        use_cache: bool = True,
    ) -> List[Dict[str, Any]]:
        """
        搜索并过滤结果

        Args:
            query: 搜索查询
            filter_func: 过滤函数
            search_type: 搜索类型
            max_results: 最大结果数
            use_cache: 是否使用缓存

        Returns:
            过滤后的结果
        """
        # 获取搜索结果
        results = self.search(
            query=query, search_type=search_type, max_results=max_results, use_cache=use_cache
        )

        # 应用过滤器
        filtered_results = [r for r in results if filter_func(r)]

        logger.info(f"搜索 '{query}' 获取 {len(results)} 个结果，过滤后 {len(filtered_results)} 个")
        return filtered_results

    def batch_search(
        self,
        queries: List[str],
        search_type: str = "text",
        max_results_per_query: int = 10,
        use_cache: bool = True,
    ) -> Dict[str, List[Dict[str, Any]]]:
        """
        批量执行搜索

        Args:
            queries: 搜索查询列表
            search_type: 搜索类型
            max_results_per_query: 每个查询的最大结果数
            use_cache: 是否使用缓存

        Returns:
            查询到结果的映射
        """
        results = {}

        for query in queries:
            try:
                # 执行搜索
                query_results = self.search(
                    query=query,
                    search_type=search_type,
                    max_results=max_results_per_query,
                    use_cache=use_cache,
                )

                results[query] = query_results

                # 间隔以遵守速率限制
                time.sleep(1.0 / self.rate_limit)

            except Exception as e:
                logger.error(f"批量搜索查询失败 '{query}': {e!s}")
                results[query] = []

        return results

    def search_by_site(
        self, query: str, site: str, max_results: int = 10, use_cache: bool = True
    ) -> List[Dict[str, Any]]:
        """
        在特定网站中搜索

        Args:
            query: 搜索查询
            site: 网站域名
            max_results: 最大结果数
            use_cache: 是否使用缓存

        Returns:
            搜索结果
        """
        # 构建特定站点的查询
        site_query = f"{query} site:{site}"

        # 执行搜索
        return self.search(
            query=site_query, search_type="text", max_results=max_results, use_cache=use_cache
        )

    def search_related(
        self, query: str, max_results: int = 10, use_cache: bool = True
    ) -> List[str]:
        """
        获取相关搜索建议

        Args:
            query: 搜索查询
            max_results: 最大结果数
            use_cache: 是否使用缓存

        Returns:
            相关搜索建议列表
        """
        # 获取搜索建议
        suggestions = self.search(
            query=query, search_type="suggestions", max_results=max_results, use_cache=use_cache
        )

        # 提取建议文本
        return [s.get("suggestion", "") for s in suggestions if "suggestion" in s]

    def clear_cache(self, older_than: Optional[int] = None) -> int:
        """
        清除缓存

        Args:
            older_than: 只清除此时间（秒）之前的缓存

        Returns:
            清除的缓存项数量
        """
        if older_than is None:
            # 清除所有缓存
            cleared_count = len(self.cache_index)
            self.cache_index = {}
            self._save_cache_index()

            # 清除文件
            for filename in os.listdir(self.cache_dir):
                if filename != "cache_index.json":
                    try:
                        os.remove(os.path.join(self.cache_dir, filename))
                    except Exception:
                        pass

            return cleared_count
        # 只清除旧缓存
        now = time.time()
        cutoff = now - older_than

        keys_to_remove = []
        for key, meta in self.cache_index.items():
            if meta.get("timestamp", 0) < cutoff:
                keys_to_remove.append(key)

                # 删除缓存文件
                try:
                    cache_file = os.path.join(self.cache_dir, f"{key}.json")
                    if os.path.exists(cache_file):
                        os.remove(cache_file)
                except Exception:
                    pass

        # 更新索引
        for key in keys_to_remove:
            if key in self.cache_index:
                del self.cache_index[key]

        self._save_cache_index()

        return len(keys_to_remove)

    def get_cache_stats(self) -> Dict[str, Any]:
        """
        获取缓存统计信息

        Returns:
            缓存统计信息
        """
        total_items = len(self.cache_index)
        total_size = 0
        oldest_timestamp = time.time()
        newest_timestamp = 0

        # 计算缓存大小和时间戳范围
        for key, meta in self.cache_index.items():
            total_size += meta.get("size", 0)
            timestamp = meta.get("timestamp", 0)

            if timestamp < oldest_timestamp:
                oldest_timestamp = timestamp

            if timestamp > newest_timestamp:
                newest_timestamp = timestamp

        return {
            "total_items": total_items,
            "total_size_bytes": total_size,
            "total_size_mb": round(total_size / (1024 * 1024), 2),
            "oldest_item": (
                datetime.fromtimestamp(oldest_timestamp).isoformat() if total_items > 0 else None
            ),
            "newest_item": (
                datetime.fromtimestamp(newest_timestamp).isoformat() if total_items > 0 else None
            ),
        }

    def _get_cache_key(self, method: str, params: Dict[str, Any]) -> str:
        """
        生成缓存键

        Args:
            method: 方法名
            params: 参数

        Returns:
            缓存键
        """
        # 对参数进行规范化排序
        sorted_params = json.dumps(params, sort_keys=True, ensure_ascii=False)

        # 生成哈希
        key_hash = hashlib.md5(
            (method + sorted_params).encode("utf-8"), usedforsecurity=False
        ).hexdigest()  # nosec B324

        return f"{method}_{key_hash}"

    def _rate_limit(self) -> None:
        """执行请求频率限制"""
        if self.rate_limit <= 0:
            return

        # 计算需要等待的时间
        now = time.time()
        elapsed = now - self.last_request_time
        wait_time = max(0, (1.0 / self.rate_limit) - elapsed)

        if wait_time > 0:
            time.sleep(wait_time)

        self.last_request_time = time.time()

    def _is_cache_valid(self, cache_key: str, ttl: int) -> bool:
        """
        检查缓存是否有效

        Args:
            cache_key: 缓存键
            ttl: 有效期（秒）

        Returns:
            是否有效
        """
        if cache_key not in self.cache_index:
            return False

        timestamp = self.cache_index[cache_key].get("timestamp", 0)
        now = time.time()

        return (now - timestamp) < ttl

    def _get_from_cache(self, cache_key: str) -> Any:
        """
        从缓存获取数据

        Args:
            cache_key: 缓存键

        Returns:
            缓存数据或None
        """
        if cache_key not in self.cache_index:
            return None

        cache_file = os.path.join(self.cache_dir, f"{cache_key}.json")

        try:
            if os.path.exists(cache_file):
                with open(cache_file, encoding="utf-8") as f:
                    return json.load(f)
            else:
                return None
        except Exception as e:
            logger.warning(f"读取缓存失败: {cache_key}, 错误: {e!s}")
            return None

    def _save_to_cache(self, cache_key: str, data: Any) -> None:
        """
        保存数据到缓存

        Args:
            cache_key: 缓存键
            data: 数据
        """
        cache_file = os.path.join(self.cache_dir, f"{cache_key}.json")

        try:
            with open(cache_file, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)

            # 更新索引
            file_size = os.path.getsize(cache_file)
            self.cache_index[cache_key] = {"timestamp": time.time(), "size": file_size}

            self._save_cache_index()

        except Exception as e:
            logger.warning(f"保存缓存失败: {cache_key}, 错误: {e!s}")

    def _get_cache_meta(self, cache_key: str) -> Dict[str, Any]:
        """
        获取缓存元数据

        Args:
            cache_key: 缓存键

        Returns:
            缓存元数据
        """
        return self.cache_index.get(cache_key, {})

    def _load_cache_index(self) -> Dict[str, Dict[str, Any]]:
        """
        加载缓存索引

        Returns:
            缓存索引
        """
        if os.path.exists(self.cache_index_path):
            try:
                with open(self.cache_index_path, encoding="utf-8") as f:
                    return json.load(f)
            except Exception as e:
                logger.warning(f"加载缓存索引失败: {e!s}")

        return {}

    def _save_cache_index(self) -> None:
        """保存缓存索引"""
        try:
            with open(self.cache_index_path, "w", encoding="utf-8") as f:
                json.dump(self.cache_index, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.warning(f"保存缓存索引失败: {e!s}")
