"""
API应用创建模块

提供FastAPI应用创建功能。
"""

import logging
import os
from typing import Any, List

from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from src.core.config import get_cors_origins

from .endpoints import routers


logger = logging.getLogger(__name__)


def create_app() -> FastAPI:
    """
    创建FastAPI应用

    Returns:
        FastAPI应用实例
    """
    app = FastAPI(
        title="Innora Sentinel API", description="自学习AI安全分析平台API", version="1.0.0"
    )

    # 配置CORS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=get_cors_origins(),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # 注册所有端点路由
    for router in routers:
        app.include_router(router)

    # 添加健康检查端点
    @app.get("/health", tags=["健康检查"])
    async def health_check() -> Any:
        return {"status": "ok"}

    # 添加错误处理器
    @app.exception_handler(Exception)
    async def global_exception_handler(request: Any, exc: Any) -> Any:
        logger.exception("API请求异常")
        return JSONResponse(
            status_code=500, content={"error": "服务器内部错误", "detail": str(exc)}
        )

    return app


# Create the app instance
app = create_app()
