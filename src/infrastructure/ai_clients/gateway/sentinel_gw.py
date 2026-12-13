#!/usr/bin/env python3
"""
Sentinel-GW: AI Gateway FastAPI服务

提供:
- 统一LLM API入口
- 路由与负载均衡
- 速率限制
- 请求/响应日志
- 计量中间件

作者: Planning Engine v4.0
日期: 2026-02-18
"""

import asyncio
import logging
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from ..cache.redis_vss import VSSConfig, get_redis_vss_cache
from ..metering import get_metering_system


logger = logging.getLogger("sentinel_gw")


# ============ 数据模型 ============


class LLMRequest(BaseModel):
    """LLM请求模型"""

    model: str = Field(..., description="模型名称")
    messages: list = Field(..., description="消息列表")
    temperature: float = Field(0.7, ge=0.0, le=2.0)
    max_tokens: Optional[int] = Field(None, ge=1)
    top_p: float = Field(0.9, ge=0.0, le=1.0)
    stream: bool = Field(False, description="是否流式输出")
    tenant_id: str = Field("default", description="租户ID")


class LLMResponse(BaseModel):
    """LLM响应模型"""

    id: str
    object: str = "chat.completion"
    created: int
    model: str
    choices: list
    usage: Dict[str, int]


class HealthResponse(BaseModel):
    """健康检查响应"""

    status: str
    version: str
    timestamp: float


# ============ 中间件 ============


class MeteringMiddleware:
    """计量中间件"""

    def __init__(self, app: FastAPI, metering_system: Any) -> None:
        self.app = app
        self.metering = metering_system

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        # 获取请求信息
        request = Request(scope, receive)

        # 开始计时
        start_time = time.time()

        # 记录请求开始
        tenant_id = request.headers.get("X-Tenant-ID", "default")
        model = request.headers.get("X-Model", "unknown")
        provider = request.headers.get("X-Provider", "unknown")

        event_id = self.metering.record_request_start(
            tenant_id=tenant_id, model_name=model, provider=provider
        )

        # 添加到scope供后续使用
        scope["event_id"] = event_id
        scope["start_time"] = start_time

        # 继续处理请求
        await self.app(scope, receive, send)

        # 计算延迟
        latency_ms = (time.time() - start_time) * 1000

        # 记录请求结束
        # 注意: 实际token数需要从响应中获取
        self.metering.record_request_end(event_id=event_id, latency_ms=latency_ms)


class CacheMiddleware:
    """缓存中间件"""

    def __init__(self, app: FastAPI, cache: Any) -> None:
        self.app = app
        self.cache = cache

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request = Request(scope, receive)

        # 只对POST请求进行缓存检查
        if request.method == "POST" and request.url.path == "/v1/chat/completions":
            # 读取请求体
            body = await request.body()

            if body:
                import json

                try:
                    body_json = json.loads(body)
                    messages = body_json.get("messages", [])
                    model = body_json.get("model", "unknown")

                    # 生成缓存键
                    from ..cache.redis_vss import CacheKeyFormat

                    cache_key = CacheKeyFormat.generate(
                        tenant=request.headers.get("X-Tenant-ID", "default"),
                        model_version=model,
                        normalized_query=str(messages),
                    )

                    # 尝试从缓存获取
                    cached_response = self.cache.get(
                        cache_key, tenant=request.headers.get("X-Tenant-ID", "default")
                    )

                    if cached_response:
                        # 返回缓存的响应
                        logger.info(f"Cache hit: {cache_key}")
                        response = Response(content=cached_response, media_type="application/json")
                        await response(scope, receive, send)
                        return

                    # 缓存未命中，存储响应
                    scope["cache_key"] = cache_key
                    scope["cache_enabled"] = True

                except Exception as e:
                    logger.warning(f"Cache check failed: {e}")

        await self.app(scope, receive, send)


# ============ 应用工厂 ============


def create_app(
    redis_url: str = "redis://localhost:6379",
    enable_cache: bool = True,
    enable_metering: bool = True,
) -> FastAPI:
    """创建Sentinel-GW应用

    Args:
        redis_url: Redis连接URL
        enable_cache: 启用缓存
        enable_metering: 启用计量

    Returns:
        FastAPI应用实例
    """
    # 初始化组件
    cache = get_redis_vss_cache(VSSConfig(host="localhost", port=6379))
    metering = get_metering_system(redis_url)

    # 创建应用
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> None:
        # 启动时
        logger.info("Starting Sentinel-GW...")
        cache.create_index(dimension=384)
        yield
        # 关闭时
        logger.info("Shutting down Sentinel-GW...")
        cache.close()
        metering.close()

    app = FastAPI(
        title="Sentinel-GW",
        description="AI Gateway for Innora Sentinel",
        version="0.1.0",
        lifespan=lifespan,
    )

    # 添加CORS中间件
    # 生产环境应配置具体域名，禁止使用 ["*"] + credentials
    cors_origins = (
        os.environ.get("CORS_ORIGINS", "").split(",")
        if os.environ.get("CORS_ORIGINS")
        else ["http://localhost:3000", "http://localhost:8000"]
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # 添加计量中间件
    if enable_metering:
        app.middleware("http")(MeteringMiddleware(app, metering))

    # 添加缓存中间件
    if enable_cache:
        app.middleware("http")(CacheMiddleware(app, cache))

    # ============ 路由 ============

    @app.get("/health", response_model=HealthResponse)
    async def health_check() -> Any:
        """健康检查"""
        return HealthResponse(status="healthy", version="0.1.0", timestamp=time.time())

    @app.post("/v1/chat/completions", response_model=LLMResponse)
    async def chat_completions(request: LLMRequest) -> Any:
        """Chat Completion API

        统一入口，路由到不同provider
        """
        # 生成请求ID
        request_id = f"chatcmpl-{uuid.uuid4().hex}"

        # TODO: 实现实际的路由逻辑
        # 这里返回模拟响应
        return LLMResponse(
            id=request_id,
            object="chat.completion",
            created=int(time.time()),
            model=request.model,
            choices=[
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": "This is a placeholder response from Sentinel-GW",
                    },
                    "finish_reason": "stop",
                }
            ],
            usage={"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        )

    @app.get("/v1/models")
    async def list_models() -> Any:
        """列出可用模型"""
        return {
            "object": "list",
            "data": [
                {
                    "id": "qwen2.5-32b",
                    "object": "model",
                    "created": 1700000000,
                    "owned_by": "sentinel",
                },
                {
                    "id": "ollama-cloud:kimi-k2",
                    "object": "model",
                    "created": 1700000000,
                    "owned_by": "ollama",
                },
                {"id": "zai:glm-5", "object": "model", "created": 1700000000, "owned_by": "zai"},
            ],
        }

    @app.get("/stats/metering")
    async def get_metering_stats(tenant_id: Optional[str] = None) -> Any:
        """获取计量统计"""
        return metering.get_realtime_stats(tenant_id)

    @app.get("/stats/cache")
    async def get_cache_stats() -> Any:
        """获取缓存统计"""
        return cache.get_stats()

    @app.post("/admin/cache/clear/{tenant_id}")
    async def clear_tenant_cache(tenant_id: str) -> Any:
        """清除租户缓存"""
        count = cache.clear_tenant(tenant_id)
        return {"cleared": count}

    @app.post("/admin/reconciliation")
    async def run_reconciliation(date: Optional[str] = None) -> Any:
        """运行对账"""
        report = metering.run_reconciliation(date)
        return report

    return app


# ============ 主入口 ============

if __name__ == "__main__":
    import uvicorn

    logging.basicConfig(level=logging.INFO)

    app = create_app()
    uvicorn.run(app, host="0.0.0.0", port=8000)
