#!/usr/bin/env python3

"""
Bing搜索服务测试示例
-----------------

展示如何使用Bing搜索和下载服务的示例脚本。
"""

import asyncio
import json
import os
import sys

from dotenv import load_dotenv


# 确保能够导入项目模块
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..")))

# 加载环境变量
load_dotenv()

# 导入Bing搜索服务
from src.api.services.bing_search_service import (
    async_download,
    async_search_and_download,
    bing_client,
    download,
    search,
    search_and_download,
)


async def main() -> None:
    # 检查API密钥状态
    if bing_client.api_key is None:
        print("未检测到Bing搜索API密钥，尝试从Azure CLI获取...")
        bing_client._get_api_key_from_azure_cli()

    if bing_client.api_key is None:
        print("无法获取Bing搜索API密钥，请设置BING_SEARCH_API_KEY环境变量或登录Azure CLI")
        return

    print(f"Bing搜索API密钥: {'*' * (len(bing_client.api_key) - 8)}{bing_client.api_key[-8:]}")

    # 测试1: 基本搜索
    print("\n=== 测试1: 基本搜索 ===")
    query = "Android APK security analysis"
    print(f"搜索查询: {query}")

    results = search(query, count=3)
    if "webPages" in results:
        for i, result in enumerate(results["webPages"]["value"], 1):
            print(f"结果 {i}: {result['name']}")
            print(f"  URL: {result['url']}")
            print(f"  摘要: {result['snippet']}")
            print()
    else:
        print(f"搜索出错: {results.get('error', '未知错误')}")

    # 测试2: 图片搜索
    print("\n=== 测试2: 图片搜索 ===")
    query = "Android security vulnerabilities"
    print(f"图片搜索: {query}")

    results = search(query, search_type="image", count=3)
    if "value" in results:
        for i, result in enumerate(results["value"], 1):
            print(f"图片 {i}: {result['name']}")
            print(f"  URL: {result['contentUrl']}")
            print(f"  缩略图: {result['thumbnailUrl']}")
            print()
    else:
        print(f"图片搜索出错: {results.get('error', '未知错误')}")

    # 测试3: 文件下载
    print("\n=== 测试3: 文件下载 ===")
    test_url = "https://www.researchgate.net/profile/William-Enck/publication/221609583_A_Study_of_Android_Application_Security/links/54476ead0cf2f14fb8142a7c/A-Study-of-Android-Application-Security.pdf"
    print(f"下载文件: {test_url}")

    result = download(test_url)
    print(f"下载结果: {result['status']}")
    if result["status"] == "success":
        print(f"  保存路径: {result['file_path']}")
        print(f"  文件大小: {result['size'] / 1024:.2f} KB")
    else:
        print(f"  错误信息: {result.get('message', '未知错误')}")

    # 测试4: 异步文件下载
    print("\n=== 测试4: 异步文件下载 ===")
    test_url = (
        "https://developer.android.com/static/images/guide/topics/security/security-storage.png"
    )
    print(f"异步下载文件: {test_url}")

    result = await async_download(test_url)
    print(f"异步下载结果: {result['status']}")
    if result["status"] == "success":
        print(f"  保存路径: {result['file_path']}")
        print(f"  文件大小: {result['size'] / 1024:.2f} KB")
    else:
        print(f"  错误信息: {result.get('message', '未知错误')}")

    # 测试5: 搜索并下载
    print("\n=== 测试5: 搜索并下载 ===")
    query = "Android security whitepaper filetype:pdf"
    print(f"搜索并下载: {query}")

    result = search_and_download(query, max_downloads=2)
    print("搜索并下载结果:")
    for i, download_result in enumerate(result["download_results"], 1):
        print(f"  文件 {i}: {download_result['status']}")
        if download_result["status"] == "success":
            print(f"    路径: {download_result['file_path']}")
            print(f"    大小: {download_result['size'] / 1024:.2f} KB")

    # 测试6: 异步搜索并下载
    print("\n=== 测试6: 异步搜索并下载 ===")
    query = "Android APK analysis tools"
    print(f"异步搜索并下载: {query}")

    result = await async_search_and_download(query, search_type="image", max_downloads=2)
    print("异步搜索并下载结果:")
    for i, download_result in enumerate(result["download_results"], 1):
        print(f"  文件 {i}: {download_result['status']}")
        if download_result["status"] == "success":
            print(f"    路径: {download_result['file_path']}")
            print(f"    大小: {download_result['size'] / 1024:.2f} KB")


if __name__ == "__main__":
    asyncio.run(main())
