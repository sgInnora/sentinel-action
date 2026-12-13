#!/usr/bin/env python3

"""
Bing 搜索与下载服务
-----------------

提供通过 Bing API 进行搜索和下载文件的能力，支持从Azure CLI获取API密钥。
"""

import asyncio
import hashlib
import json
import logging
import os
import re
import subprocess
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Union
from urllib.parse import unquote, urlparse

import httpx
import requests

from src.api.services.config import get_config
from src.utils.http_client import HTTPClient


# 配置日志
logger = logging.getLogger(__name__)
config = get_config()


class BingSearchClient(HTTPClient):
    """Bing搜索客户端"""

    def __init__(
        self,
        api_key: Optional[str] = None,
        endpoint: Optional[str] = None,
        custom_config: Optional[str] = None,
        timeout: int = 30,
    ):
        """
        初始化Bing搜索客户端

        Args:
            api_key: Bing Search API密钥，如果未提供则尝试从配置或Azure CLI获取
            endpoint: Bing Search API端点
            custom_config: 自定义配置ID
            timeout: 请求超时时间（秒）
        """
        self.api_key = api_key or config.bing_search_api_key or self._get_api_key_from_azure_cli()
        self.endpoint = endpoint or config.bing_search_endpoint
        self.custom_config = custom_config or config.bing_search_custom_config
        self.download_dir = config.bing_download_dir

        # 确保下载目录存在
        os.makedirs(self.download_dir, exist_ok=True)

        # 调用父类初始化
        super().__init__(base_url=self.endpoint, timeout=timeout)

        # 添加API密钥到标头
        self.session.headers.update({"Ocp-Apim-Subscription-Key": self.api_key})

    def _get_api_key_from_azure_cli(self) -> Optional[str]:
        """
        从Azure CLI获取Bing搜索API密钥

        Returns:
            str: API密钥或None（如果无法获取）
        """
        try:
            # 尝试使用Azure CLI获取凭证
            logger.info("尝试从Azure CLI获取Bing Search API密钥")

            # 检查用户是否已登录Azure
            logged_in_cmd = ["az", "account", "show"]
            result = subprocess.run(logged_in_cmd, capture_output=True, text=True)

            if result.returncode != 0:
                logger.warning("未登录Azure CLI，跳过Bing API密钥获取")
                return None

            # 获取Bing Search资源列表
            search_cmd = [
                "az",
                "cognitiveservices",
                "account",
                "list",
                "--query",
                "[?kind=='Bing.Search.v7']",
            ]
            result = subprocess.run(search_cmd, capture_output=True, text=True)

            if result.returncode == 0 and result.stdout.strip():
                resources = json.loads(result.stdout)
                if resources:
                    # 从第一个资源获取API密钥
                    resource_name = resources[0]["name"]
                    resource_group = resources[0]["resourceGroup"]

                    key_cmd = [
                        "az",
                        "cognitiveservices",
                        "account",
                        "keys",
                        "list",
                        "--name",
                        resource_name,
                        "--resource-group",
                        resource_group,
                    ]

                    key_result = subprocess.run(key_cmd, capture_output=True, text=True)
                    if key_result.returncode == 0:
                        keys = json.loads(key_result.stdout)
                        api_key = keys.get("key1")
                        if api_key:
                            logger.info("成功从Azure CLI获取Bing搜索API密钥")
                            return api_key

            logger.warning("无法从Azure CLI获取Bing搜索API密钥")
            return None

        except Exception as e:
            logger.error(f"从Azure CLI获取API密钥时出错: {e!s}")
            return None

    def search(
        self,
        query: str,
        search_type: str = "web",
        count: int = 10,
        offset: int = 0,
        market: str = "zh-CN",
        safe_search: str = "Moderate",
        response_filter: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        执行Bing搜索

        Args:
            query: 搜索查询
            search_type: 搜索类型 (web, image, news, video)
            count: 结果数量
            offset: 结果偏移量
            market: 市场代码
            safe_search: 安全搜索级别 (Off, Moderate, Strict)
            response_filter: 响应筛选器 (webpages, images, videos, news)

        Returns:
            Dict: 搜索结果
        """
        # 移除演示模式检查，使用真实API
        try:
            params = {
                "q": query,
                "count": count,
                "offset": offset,
                "mkt": market,
                "safeSearch": safe_search,
            }

            # 添加自定义配置（如果有）
            if self.custom_config:
                params["customConfig"] = self.custom_config

            # 添加响应筛选器（如果有）
            if response_filter:
                params["responseFilter"] = response_filter

            # 根据搜索类型设置端点
            if search_type == "web":
                # 默认web搜索直接使用基础URL
                endpoint = ""
            elif search_type in ["image", "images"]:
                endpoint = "images"
            elif search_type in ["news"]:
                endpoint = "news"
            elif search_type in ["video", "videos"]:
                endpoint = "videos"
            else:
                # 未知类型使用默认web搜索
                endpoint = ""

            # 执行请求
            if endpoint:
                # 特殊类型使用完整URL
                full_url = f"{self.base_url}/{endpoint}"
                response = self.session.get(full_url, params=params, timeout=self.timeout)
            else:
                # web搜索使用基础URL
                response = self.session.get(self.base_url, params=params, timeout=self.timeout)

            response.raise_for_status()
            result = response.json()

            # 添加元数据
            result["_meta"] = {
                "timestamp": datetime.now().isoformat(),
                "query": query,
                "search_type": search_type,
            }

            return result

        except Exception as e:
            logger.error(f"Bing搜索出错: {e!s}")
            return {"error": str(e), "query": query}

    def _get_mock_search_result(
        self, query: str, search_type: str = "web", count: int = 10
    ) -> Dict[str, Any]:
        """
        生成模拟搜索结果，用于演示模式

        Args:
            query: 搜索查询
            search_type: 搜索类型
            count: 结果数量

        Returns:
            Dict: 模拟搜索结果
        """
        # 基本元数据
        mock_result = {
            "_meta": {
                "timestamp": datetime.now().isoformat(),
                "query": query,
                "search_type": search_type,
                "mock": True,
            },
            "_type": "MockSearch",
        }

        # 根据搜索类型生成不同的模拟结果
        if search_type in ["image", "images"]:
            mock_result["value"] = [
                {
                    "name": f"模拟图片结果 {i + 1} - {query}",
                    "contentUrl": f"https://example.com/images/{i + 1}.jpg",
                    "thumbnailUrl": f"https://example.com/thumbnails/{i + 1}.jpg",
                    "hostPageUrl": f"https://example.com/image-page/{i + 1}",
                    "width": 800,
                    "height": 600,
                    "mock": True,
                }
                for i in range(min(count, 5))
            ]
        elif search_type == "news":
            mock_result["value"] = [
                {
                    "name": f"模拟新闻标题 {i + 1} 关于 {query}",
                    "url": f"https://example.com/news/{i + 1}",
                    "description": f"这是关于{query}的模拟新闻内容第{i + 1}条，仅用于测试目的。这不是真实的新闻内容。",
                    "provider": [{"name": "模拟新闻提供商"}],
                    "datePublished": (datetime.now() - timedelta(days=i)).isoformat(),
                    "mock": True,
                }
                for i in range(min(count, 5))
            ]
        elif search_type in ["video", "videos"]:
            mock_result["value"] = [
                {
                    "name": f"模拟视频结果 {i + 1} - {query}",
                    "contentUrl": f"https://example.com/videos/{i + 1}.mp4",
                    "thumbnailUrl": f"https://example.com/video-thumbnails/{i + 1}.jpg",
                    "publisher": [{"name": "模拟视频提供商"}],
                    "duration": f"PT{i + 1}M30S",
                    "mock": True,
                }
                for i in range(min(count, 5))
            ]
        else:
            # 默认web搜索结果
            mock_result["webPages"] = {
                "webSearchUrl": f"https://www.bing.com/search?q={query}",
                "totalEstimatedMatches": 100,
                "value": [
                    {
                        "id": f"https://example.com/result/{i + 1}",
                        "name": f"模拟搜索结果 {i + 1} - {query}",
                        "url": f"https://example.com/result/{i + 1}",
                        "snippet": f"这是关于{query}的模拟搜索结果第{i + 1}条，仅用于测试目的。这不是真实的搜索结果。",
                        "dateLastCrawled": datetime.now().isoformat(),
                        "mock": True,
                    }
                    for i in range(min(count, 5))
                ],
            }

        return mock_result

    def download_file(
        self, url: str, filename: Optional[str] = None, force: bool = False
    ) -> Dict[str, Any]:
        """
        下载文件

        Args:
            url: 文件URL
            filename: 保存的文件名（如果未提供，将从URL中提取）
            force: 如果为True，覆盖现有文件

        Returns:
            Dict: 下载结果信息
        """
        # 移除演示模式检查，使用真实API
        try:
            # 从URL中提取文件名（如果未指定）
            if not filename:
                parsed_url = urlparse(url)
                filename = os.path.basename(unquote(parsed_url.path))

                # 如果文件名为空或无效，使用URL的MD5哈希
                if not filename or filename == "":
                    filename = hashlib.md5(url.encode()).hexdigest()[:10]  # nosec B324

                    # 尝试从内容类型推断扩展名
                    response = requests.head(url, allow_redirects=True, timeout=30)
                    content_type = response.headers.get("Content-Type", "")

                    # 为常见MIME类型添加扩展名
                    mime_extensions = {
                        "image/jpeg": ".jpg",
                        "image/png": ".png",
                        "image/gif": ".gif",
                        "application/pdf": ".pdf",
                        "text/plain": ".txt",
                        "text/html": ".html",
                        "application/zip": ".zip",
                        "application/x-msdownload": ".exe",
                        "application/vnd.android.package-archive": ".apk",
                    }

                    # 为文件名添加合适的扩展名
                    for mime, ext in mime_extensions.items():
                        if mime in content_type:
                            filename += ext
                            break

            # 构建完整文件路径
            file_path = os.path.join(self.download_dir, filename)

            # 检查文件是否已存在
            if os.path.exists(file_path) and not force:
                return {
                    "status": "exists",
                    "message": f"文件已存在: {file_path}",
                    "file_path": file_path,
                    "file_name": filename,
                    "size": os.path.getsize(file_path),
                }

            # 下载文件
            with requests.get(url, stream=True, timeout=60) as response:
                response.raise_for_status()
                total_size = int(response.headers.get("content-length", 0))

                with open(file_path, "wb") as f:
                    downloaded_size = 0
                    for chunk in response.iter_content(chunk_size=8192):
                        if chunk:
                            f.write(chunk)
                            downloaded_size += len(chunk)

            # 返回下载结果
            return {
                "status": "success",
                "message": f"文件下载成功: {file_path}",
                "file_path": file_path,
                "file_name": filename,
                "size": os.path.getsize(file_path),
                "url": url,
            }

        except Exception as e:
            logger.error(f"下载文件出错 ({url}): {e!s}")
            return {
                "status": "error",
                "message": f"下载文件出错: {e!s}",
                "url": url,
                "error": str(e),
            }

    def _create_mock_file(
        self, url: str, filename: Optional[str] = None, force: bool = False
    ) -> Dict[str, Any]:
        """
        创建模拟文件，用于演示模式

        Args:
            url: 文件URL
            filename: 保存的文件名
            force: 是否覆盖现有文件

        Returns:
            Dict: 模拟下载结果
        """
        # 从URL中提取文件名（如果未指定）
        if not filename:
            parsed_url = urlparse(url)
            filename = os.path.basename(unquote(parsed_url.path))

            # 如果文件名为空或无效，使用URL的MD5哈希
            if not filename or filename == "":
                filename = hashlib.md5(url.encode()).hexdigest()[:10]  # nosec B324

                # 根据URL推断文件类型
                if (
                    "image" in url
                    or "img" in url
                    or url.endswith((".jpg", ".jpeg", ".png", ".gif"))
                ):
                    filename += ".jpg"
                elif "pdf" in url or url.endswith(".pdf"):
                    filename += ".pdf"
                elif "doc" in url or url.endswith((".doc", ".docx")):
                    filename += ".docx"
                elif "apk" in url or url.endswith(".apk"):
                    filename += ".apk"
                else:
                    filename += ".txt"

        # 构建完整文件路径
        file_path = os.path.join(self.download_dir, filename)

        # 检查文件是否已存在
        if os.path.exists(file_path) and not force:
            return {
                "status": "exists",
                "message": f"文件已存在: {file_path}",
                "file_path": file_path,
                "file_name": filename,
                "size": os.path.getsize(file_path),
                "mock": True,
            }

        # 创建一个模拟文件
        extension = os.path.splitext(filename)[1].lower()

        # 根据文件类型创建不同的模拟内容
        if extension in [".jpg", ".jpeg", ".png", ".gif"]:
            # 创建简单的文本文件，说明这是模拟图片
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(f"这是一个模拟图片文件，从URL {url} 下载。\n")
                f.write("在真实环境中，这里会是图片内容。\n")
                f.write("这个文件是由Bing搜索API演示模式创建的。\n")
        elif extension == ".pdf":
            # 创建简单的文本文件，说明这是模拟PDF
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(f"这是一个模拟PDF文件，从URL {url} 下载。\n")
                f.write("在真实环境中，这里会是PDF内容。\n")
                f.write("这个文件是由Bing搜索API演示模式创建的。\n")
        else:
            # 创建通用文本文件
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(f"这是一个模拟文件({extension})，从URL {url} 下载。\n")
                f.write(f"文件名: {filename}\n")
                f.write("这个文件是由Bing搜索API演示模式创建的。\n")
                f.write(f"当前时间: {datetime.now().isoformat()}\n")

        # 返回下载结果
        return {
            "status": "success",
            "message": f"模拟文件创建成功: {file_path}",
            "file_path": file_path,
            "file_name": filename,
            "size": os.path.getsize(file_path),
            "url": url,
            "mock": True,
        }

    async def async_download_file(
        self, url: str, filename: Optional[str] = None, force: bool = False
    ) -> Dict[str, Any]:
        """
        异步下载文件

        Args:
            url: 文件URL
            filename: 保存的文件名（如果未提供，将从URL中提取）
            force: 如果为True，覆盖现有文件

        Returns:
            Dict: 下载结果信息
        """
        # 移除演示模式检查，使用真实API
        try:
            # 从URL中提取文件名（如果未指定）
            if not filename:
                parsed_url = urlparse(url)
                filename = os.path.basename(unquote(parsed_url.path))

                # 如果文件名为空或无效，使用URL的MD5哈希
                if not filename or filename == "":
                    filename = hashlib.md5(url.encode()).hexdigest()[:10]  # nosec B324

                    # 尝试从内容类型推断扩展名
                    async with httpx.AsyncClient() as client:
                        response = await client.head(url, follow_redirects=True)
                        content_type = response.headers.get("Content-Type", "")

                    # 为常见MIME类型添加扩展名
                    mime_extensions = {
                        "image/jpeg": ".jpg",
                        "image/png": ".png",
                        "image/gif": ".gif",
                        "application/pdf": ".pdf",
                        "text/plain": ".txt",
                        "text/html": ".html",
                        "application/zip": ".zip",
                        "application/x-msdownload": ".exe",
                        "application/vnd.android.package-archive": ".apk",
                    }

                    # 为文件名添加合适的扩展名
                    for mime, ext in mime_extensions.items():
                        if mime in content_type:
                            filename += ext
                            break

            # 构建完整文件路径
            file_path = os.path.join(self.download_dir, filename)

            # 检查文件是否已存在
            if os.path.exists(file_path) and not force:
                return {
                    "status": "exists",
                    "message": f"文件已存在: {file_path}",
                    "file_path": file_path,
                    "file_name": filename,
                    "size": os.path.getsize(file_path),
                }

            # 异步下载文件
            async with httpx.AsyncClient() as client:
                async with client.stream("GET", url) as response:
                    response.raise_for_status()
                    total_size = int(response.headers.get("content-length", 0))

                    with open(file_path, "wb") as f:
                        downloaded_size = 0
                        async for chunk in response.aiter_bytes(chunk_size=8192):
                            if chunk:
                                f.write(chunk)
                                downloaded_size += len(chunk)

            # 返回下载结果
            return {
                "status": "success",
                "message": f"文件下载成功: {file_path}",
                "file_path": file_path,
                "file_name": filename,
                "size": os.path.getsize(file_path),
                "url": url,
            }

        except Exception as e:
            logger.error(f"异步下载文件出错 ({url}): {e!s}")
            return {
                "status": "error",
                "message": f"下载文件出错: {e!s}",
                "url": url,
                "error": str(e),
            }

    async def batch_download(self, urls: List[str], force: bool = False) -> List[Dict[str, Any]]:
        """
        批量异步下载多个文件

        Args:
            urls: 文件URL列表
            force: 如果为True，覆盖现有文件

        Returns:
            List[Dict]: 下载结果列表
        """
        tasks = [self.async_download_file(url, force=force) for url in urls]
        return await asyncio.gather(*tasks)

    def search_and_download(
        self, query: str, search_type: str = "web", max_downloads: int = 5, force: bool = False
    ) -> Dict[str, Any]:
        """
        搜索并下载匹配的文件

        Args:
            query: 搜索查询
            search_type: 搜索类型 (web, image, news, video)
            max_downloads: 最大下载数量
            force: 如果为True，覆盖现有文件

        Returns:
            Dict: 搜索和下载结果
        """
        try:
            # 执行搜索
            search_results = self.search(query, search_type=search_type, count=max_downloads)

            # 提取URL
            urls = []
            if search_type == "web" and "webPages" in search_results:
                urls = [
                    result.get("url")
                    for result in search_results["webPages"]["value"][:max_downloads]
                ]
            elif search_type in ["image", "images"] and "value" in search_results:
                urls = [
                    result.get("contentUrl") for result in search_results["value"][:max_downloads]
                ]
            elif search_type == "news" and "value" in search_results:
                urls = [result.get("url") for result in search_results["value"][:max_downloads]]
            elif search_type in ["video", "videos"] and "value" in search_results:
                urls = [
                    result.get("contentUrl") for result in search_results["value"][:max_downloads]
                ]

            # 下载文件
            download_results = []
            for url in urls:
                if url:
                    result = self.download_file(url, force=force)
                    download_results.append(result)

            # 返回结果
            return {
                "query": query,
                "search_type": search_type,
                "search_results": search_results,
                "download_results": download_results,
            }

        except Exception as e:
            logger.error(f"搜索并下载出错: {e!s}")
            return {
                "status": "error",
                "message": f"搜索并下载出错: {e!s}",
                "query": query,
                "error": str(e),
            }

    async def async_search_and_download(
        self, query: str, search_type: str = "web", max_downloads: int = 5, force: bool = False
    ) -> Dict[str, Any]:
        """
        异步搜索并下载匹配的文件

        Args:
            query: 搜索查询
            search_type: 搜索类型 (web, image, news, video)
            max_downloads: 最大下载数量
            force: 如果为True，覆盖现有文件

        Returns:
            Dict: 搜索和下载结果
        """
        try:
            # 执行搜索（非异步，因为Bing Search API请求相对较快）
            search_results = self.search(query, search_type=search_type, count=max_downloads)

            # 提取URL
            urls = []
            if search_type == "web" and "webPages" in search_results:
                urls = [
                    result.get("url")
                    for result in search_results["webPages"]["value"][:max_downloads]
                ]
            elif search_type in ["image", "images"] and "value" in search_results:
                urls = [
                    result.get("contentUrl") for result in search_results["value"][:max_downloads]
                ]
            elif search_type == "news" and "value" in search_results:
                urls = [result.get("url") for result in search_results["value"][:max_downloads]]
            elif search_type in ["video", "videos"] and "value" in search_results:
                urls = [
                    result.get("contentUrl") for result in search_results["value"][:max_downloads]
                ]

            # 异步下载文件
            download_results = await self.batch_download([url for url in urls if url], force=force)

            # 返回结果
            return {
                "query": query,
                "search_type": search_type,
                "search_results": search_results,
                "download_results": download_results,
            }

        except Exception as e:
            logger.error(f"异步搜索并下载出错: {e!s}")
            return {
                "status": "error",
                "message": f"搜索并下载出错: {e!s}",
                "query": query,
                "error": str(e),
            }

    def check_availability(self) -> bool:
        """
        检查Bing搜索API是否可用

        Returns:
            bool: API是否可用
        """
        try:
            # 始终进行真实检查
            # 尝试执行简单搜索
            response = self.search("test", count=1)
            return "error" not in response
        except Exception as e:
            logger.warning(f"API可用性检查失败: {e!s}")
            return False


# 惰性初始化：避免模块导入时触发 Azure CLI 阻塞
_bing_client = None


def _get_client() -> Any:
    global _bing_client
    if _bing_client is None:
        _bing_client = BingSearchClient()
    return _bing_client


class _LazyBingClient:
    """惰性代理，首次属性访问时才初始化 BingSearchClient"""

    def __getattr__(self, name: Any) -> Any:
        return getattr(_get_client(), name)


bing_client = _LazyBingClient()


# 提供便捷函数
def search(query: Any, **kwargs: Any) -> Any:
    """执行Bing搜索的便捷函数"""
    return bing_client.search(query, **kwargs)


def download(url: Any, filename: Optional[Any] = None, force: bool = False) -> Any:
    """下载文件的便捷函数"""
    return bing_client.download_file(url, filename, force)


async def async_download(url: Any, filename: Optional[Any] = None, force: bool = False) -> Any:
    """异步下载文件的便捷函数"""
    return await bing_client.async_download_file(url, filename, force)


def search_and_download(query: Any, **kwargs: Any) -> Any:
    """搜索并下载的便捷函数"""
    return bing_client.search_and_download(query, **kwargs)


async def async_search_and_download(query: Any, **kwargs: Any) -> Any:
    """异步搜索并下载的便捷函数"""
    return await bing_client.async_search_and_download(query, **kwargs)
