import json
import os
from typing import Any, Dict, List, Optional

import aiohttp
from dotenv import load_dotenv


load_dotenv()


class GoogleSearchService:
    def __init__(self) -> None:
        self.api_key = os.getenv("GOOGLE_SEARCH_API_KEY")
        self.search_engine_id = os.getenv("GOOGLE_SEARCH_ENGINE_ID")
        self.base_url = "https://www.googleapis.com/customsearch/v1"

    async def search(self, query: str, num_results: int = 10) -> List[Dict[str, Any]]:
        """
        使用 Google Custom Search API 执行搜索

        Args:
            query: 搜索查询
            num_results: 返回结果数量（最大值为10）

        Returns:
            搜索结果列表
        """
        if not self.api_key or not self.search_engine_id:
            raise ValueError("Google Search API key or Search Engine ID not configured")

        params = {
            "key": self.api_key,
            "cx": self.search_engine_id,
            "q": query,
            "num": min(num_results, 10),  # Google CSE API 限制最多10个结果
        }

        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(self.base_url, params=params) as response:
                    if response.status == 200:
                        data = await response.json()
                        if "items" in data:
                            return [
                                {
                                    "title": item.get("title", ""),
                                    "link": item.get("link", ""),
                                    "snippet": item.get("snippet", ""),
                                    "source": "google",
                                }
                                for item in data["items"]
                            ]
                        return []
                    error_data = await response.text()
                    raise Exception(f"Google Search API error: {response.status} - {error_data}")

        except Exception as e:
            print(f"Error performing Google search: {e!s}")
            return []

    async def search_apks(self, app_name: str, num_results: int = 10) -> List[Dict[str, Any]]:
        """
        专门用于搜索 APK 文件的方法

        Args:
            app_name: 应用名称
            num_results: 返回结果数量

        Returns:
            APK 搜索结果列表
        """
        # 构建针对 APK 的搜索查询
        query = f"{app_name} APK download"
        results = await self.search(query, num_results)

        # 过滤和处理结果
        filtered_results = []
        for result in results:
            # 检查是否是常见的 APK 下载网站
            if any(
                domain in result["link"].lower()
                for domain in [
                    "apkpure.com",
                    "apkmirror.com",
                    "apkcombo.com",
                    "apkfollow.com",
                    "apkmonk.com",
                    "androidapksfree.com",
                    "uptodown.com",
                ]
            ):
                filtered_results.append(result)

        return filtered_results
