#!/usr/bin/env python3

"""
Bing搜索路由
----------

提供Bing搜索和下载功能的API端点。
"""

import logging
import os
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from src.api.services.bing_search_service import (
    async_download,
    async_search_and_download,
    bing_client,
    download,
    search,
    search_and_download,
)


# 配置日志
logger = logging.getLogger(__name__)

# 创建路由
router = APIRouter()


# 模型定义
class SearchQuery(BaseModel):
    """搜索查询模型"""

    query: str = Field(..., description="搜索查询")
    search_type: str = Field("web", description="搜索类型 (web, image, news, video)")
    count: int = Field(10, description="结果数量")
    offset: int = Field(0, description="结果偏移量")
    market: str = Field("zh-CN", description="市场代码")
    safe_search: str = Field("Moderate", description="安全搜索级别 (Off, Moderate, Strict)")
    response_filter: Optional[str] = Field(
        None, description="响应筛选器 (webpages, images, videos, news)"
    )


class DownloadRequest(BaseModel):
    """下载请求模型"""

    url: str = Field(..., description="文件URL")
    filename: Optional[str] = Field(None, description="保存的文件名")
    force: bool = Field(False, description="如果为True，覆盖现有文件")


class BatchDownloadRequest(BaseModel):
    """批量下载请求模型"""

    urls: List[str] = Field(..., description="文件URL列表")
    force: bool = Field(False, description="如果为True，覆盖现有文件")


class SearchAndDownloadRequest(BaseModel):
    """搜索并下载请求模型"""

    query: str = Field(..., description="搜索查询")
    search_type: str = Field("web", description="搜索类型 (web, image, news, video)")
    max_downloads: int = Field(5, description="最大下载数量")
    force: bool = Field(False, description="如果为True，覆盖现有文件")


# 路由实现
@router.post("/search", tags=["bing"])
async def api_search(request: SearchQuery) -> Dict[str, Any]:
    """
    执行Bing搜索
    """
    try:
        result = search(
            query=request.query,
            search_type=request.search_type,
            count=request.count,
            offset=request.offset,
            market=request.market,
            safe_search=request.safe_search,
            response_filter=request.response_filter,
        )

        if "error" in result:
            raise HTTPException(status_code=500, detail=f"搜索出错: {result['error']}")

        return result
    except Exception as e:
        logger.error(f"搜索出错: {e!s}")
        raise HTTPException(status_code=500, detail=f"搜索出错: {e!s}")


@router.post("/download", tags=["bing"])
async def api_download(request: DownloadRequest) -> Dict[str, Any]:
    """
    下载文件
    """
    try:
        result = download(url=request.url, filename=request.filename, force=request.force)

        if result.get("status") == "error":
            raise HTTPException(status_code=500, detail=f"下载出错: {result.get('error')}")

        return result
    except Exception as e:
        logger.error(f"下载出错: {e!s}")
        raise HTTPException(status_code=500, detail=f"下载出错: {e!s}")


@router.post("/download/async", tags=["bing"])
async def api_async_download(request: DownloadRequest) -> Dict[str, Any]:
    """
    异步下载文件
    """
    try:
        result = await async_download(
            url=request.url, filename=request.filename, force=request.force
        )

        if result.get("status") == "error":
            raise HTTPException(status_code=500, detail=f"下载出错: {result.get('error')}")

        return result
    except Exception as e:
        logger.error(f"异步下载出错: {e!s}")
        raise HTTPException(status_code=500, detail=f"异步下载出错: {e!s}")


@router.post("/download/batch", tags=["bing"])
async def api_batch_download(
    request: BatchDownloadRequest, background_tasks: BackgroundTasks
) -> Dict[str, Any]:
    """
    批量下载文件（后台任务）
    """
    try:
        # 启动后台任务
        task_id = f"batch_download_{os.urandom(4).hex()}"

        # 添加下载任务到后台
        background_tasks.add_task(
            bing_client.batch_download, urls=request.urls, force=request.force
        )

        return {
            "task_id": task_id,
            "status": "accepted",
            "message": "批量下载任务已接受，正在后台处理",
            "urls_count": len(request.urls),
        }
    except Exception as e:
        logger.error(f"创建批量下载任务出错: {e!s}")
        raise HTTPException(status_code=500, detail=f"创建批量下载任务出错: {e!s}")


@router.post("/search-and-download", tags=["bing"])
async def api_search_and_download(request: SearchAndDownloadRequest) -> Dict[str, Any]:
    """
    搜索并下载文件
    """
    try:
        result = search_and_download(
            query=request.query,
            search_type=request.search_type,
            max_downloads=request.max_downloads,
            force=request.force,
        )

        if "error" in result:
            raise HTTPException(status_code=500, detail=f"搜索并下载出错: {result['error']}")

        return result
    except Exception as e:
        logger.error(f"搜索并下载出错: {e!s}")
        raise HTTPException(status_code=500, detail=f"搜索并下载出错: {e!s}")


@router.post("/search-and-download/async", tags=["bing"])
async def api_async_search_and_download(request: SearchAndDownloadRequest) -> Dict[str, Any]:
    """
    异步搜索并下载文件
    """
    try:
        result = await async_search_and_download(
            query=request.query,
            search_type=request.search_type,
            max_downloads=request.max_downloads,
            force=request.force,
        )

        if "error" in result:
            raise HTTPException(status_code=500, detail=f"异步搜索并下载出错: {result['error']}")

        return result
    except Exception as e:
        logger.error(f"异步搜索并下载出错: {e!s}")
        raise HTTPException(status_code=500, detail=f"异步搜索并下载出错: {e!s}")


@router.get("/azure-key-status", tags=["bing"])
async def api_check_azure_key_status() -> Dict[str, Any]:
    """
    检查Azure API密钥状态
    """
    try:
        has_key = bing_client.api_key is not None
        api_available = bing_client.check_availability() if has_key else False

        return {
            "has_key": has_key,
            "api_available": api_available,
            "from_azure_cli": has_key
            and bing_client.api_key != bing_client.config.bing_search_api_key,
        }
    except Exception as e:
        logger.error(f"检查API密钥状态出错: {e!s}")
        raise HTTPException(status_code=500, detail=f"检查API密钥状态出错: {e!s}")
