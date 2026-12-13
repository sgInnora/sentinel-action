"""
Protocol Reverser Pipeline Stage - 协议逆向 Pipeline Stage

此模块实现 Pipeline Stage 接口，用于与 AnalysisPipeline 集成。
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Optional

from ..context import PipelineContext
from .base import BasePipelineStage


logger = logging.getLogger(__name__)


class ProtocolReverserStage(BasePipelineStage):
    """协议逆向 Stage

    在 Pipeline 中执行协议逆向分析，包括：
    - 协议类型检测
    - 加密算法识别
    - 编码方式检测
    - 协议字段提取
    """

    name = "protocol_reverser"
    description = "协议逆向 - 协议类型/加密/编码检测"
    required = False  # 可选阶段

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._reverser = None
        self._config = kwargs.get("config", {})

    @property
    def reverser(self) -> Any:
        """延迟初始化逆向器"""
        if self._reverser is None:
            try:
                from ...protocol_reverser import ProtocolReverser

                self._reverser = ProtocolReverser(config=self._config)
            except ImportError as e:
                logger.warning(f"ProtocolReverser not available: {e}")
        return self._reverser

    async def execute(self, context: PipelineContext) -> PipelineContext:
        """执行协议逆向分析

        Args:
            context: Pipeline 上下文

        Returns:
            更新后的上下文
        """
        if not self.reverser:
            logger.warning("ProtocolReverser not available, skipping stage")
            context.set_result(self.name, {"error": "Reverser not available"})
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

            self.logger.info(f"Analyzing protocols for: {binary_path}")

            # 执行分析
            result = self.reverser.analyze(binary_path)

            # 将结果存入上下文
            result_data = result.to_dict()
            context.set_result(self.name, result_data)

            # 更新上下文中的协议相关信息
            if not hasattr(context, "protocol_data"):
                context.protocol_data = {}

            context.protocol_data["detected_protocols"] = [
                p.name for p in result.detected_protocols
            ]
            context.protocol_data["encryption"] = [e.algorithm.name for e in result.encryption]
            context.protocol_data["confidence"] = result.confidence

            self.logger.info(
                f"Protocol analysis complete: {len(result.detected_protocols)} protocols, "
                f"confidence: {result.confidence:.2f}"
            )

        except Exception as e:
            self.logger.error(f"Protocol analysis failed: {e}")
            context.set_result(self.name, {"error": str(e)})

        return context

    def should_skip(self, context: PipelineContext) -> bool:
        """判断是否跳过此 Stage"""
        if context.config.get("skip_protocol_reverser", False):
            return True
        return super().should_skip(context)


# ==================== 导出 ====================

__all__ = ["ProtocolReverserStage"]
