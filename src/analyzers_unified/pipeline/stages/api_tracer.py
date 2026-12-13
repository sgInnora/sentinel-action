"""
API Tracer Pipeline Stage - API调用链追踪 Pipeline Stage

此模块实现 Pipeline Stage 接口，用于与 AnalysisPipeline 集成。
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Optional

from ..context import PipelineContext
from .base import BasePipelineStage


logger = logging.getLogger(__name__)


class ApiTracerStage(BasePipelineStage):
    """API调用链追踪 Stage

    在 Pipeline 中执行API调用链追踪，包括：
    - HTTP/HTTPS请求识别
    - WebSocket连接追踪
    - 自定义协议识别
    - 调用图生成
    """

    name = "api_tracer"
    description = "API调用链追踪 - HTTP/WebSocket/自定义协议"
    required = False  # 可选阶段

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._tracer = None
        self._config = kwargs.get("config", {})

    @property
    def tracer(self) -> Any:
        """延迟初始化追踪器"""
        if self._tracer is None:
            try:
                from ...api_tracer import ApiCallChainTracer

                self._tracer = ApiCallChainTracer(config=self._config)
            except ImportError as e:
                logger.warning(f"ApiCallChainTracer not available: {e}")
        return self._tracer

    async def execute(self, context: PipelineContext) -> PipelineContext:
        """执行API调用链追踪

        Args:
            context: Pipeline 上下文

        Returns:
            更新后的上下文
        """
        if not self.tracer:
            logger.warning("ApiCallChainTracer not available, skipping stage")
            context.set_result(self.name, {"error": "Tracer not available"})
            return context

        try:
            # 获取输入（二进制文件路径）
            binary_path = context.target_path
            if not binary_path:
                binary_path = context.config.get("target_path")

            if not binary_path or not Path(binary_path).exists():
                logger.warning(f"Binary path not found: {binary_path}")
                context.set_result(self.name, {"error": "Binary path not found"})
                return context

            self.logger.info(f"Tracing API calls for: {binary_path}")

            # 执行追踪
            result = self.tracer.trace(binary_path)

            # 将结果存入上下文
            result_data = result.to_dict()
            context.set_result(self.name, result_data)

            # 更新上下文中的API相关信息
            if not hasattr(context, "api_data"):
                context.api_data = {}

            context.api_data["endpoints"] = [
                {"url": e.url, "method": e.method, "protocol": e.protocol.name}
                for e in result.endpoints
            ]
            context.api_data["domains"] = result.domains
            context.api_data["call_chains"] = len(result.call_chains)
            context.api_data["suspicious"] = result.suspicious_endpoints

            self.logger.info(
                f"API tracing complete: {len(result.endpoints)} endpoints, "
                f"{len(result.domains)} domains, confidence: {result.confidence:.2f}"
            )

        except Exception as e:
            self.logger.error(f"API tracing failed: {e}")
            context.set_result(self.name, {"error": str(e)})

        return context

    def should_skip(self, context: PipelineContext) -> bool:
        """判断是否跳过此 Stage"""
        if context.config.get("skip_api_tracer", False):
            return True
        return super().should_skip(context)


# ==================== 导出 ====================


__all__ = ["ApiTracerStage"]
