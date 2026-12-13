"""
Business Logic Pipeline Stage - 业务逻辑分析 Pipeline Stage

此模块实现 Pipeline Stage 接口，用于与 AnalysisPipeline 集成。
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Optional

from ..context import PipelineContext
from .base import BasePipelineStage


logger = logging.getLogger(__name__)


class BusinessLogicStage(BasePipelineStage):
    """业务逻辑分析 Stage

    在 Pipeline 中执行业务逻辑分析，包括：
    - 登录/认证流程识别
    - 支付流程识别
    - 风控检测点识别
    - API端点发现
    """

    name = "business_logic"
    description = "业务逻辑分析 - 识别登录/支付/风控流程"
    required = False  # 可选阶段

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._analyzer = None
        self._config = kwargs.get("config", {})

    @property
    def analyzer(self) -> Any:
        """延迟初始化分析器"""
        if self._analyzer is None:
            try:
                from ...business import BusinessLogicAnalyzer

                self._analyzer = BusinessLogicAnalyzer(config=self._config)
            except ImportError as e:
                logger.warning(f"BusinessLogicAnalyzer not available: {e}")
        return self._analyzer

    async def execute(self, context: PipelineContext) -> PipelineContext:
        """执行业务逻辑分析

        Args:
            context: Pipeline 上下文

        Returns:
            更新后的上下文
        """
        if not self.analyzer:
            logger.warning("BusinessLogicAnalyzer not available, skipping stage")
            context.set_result(self.name, {"error": "Analyzer not available"})
            return context

        try:
            # 获取输入（二进制文件路径）
            binary_path = context.target_path
            if not binary_path:
                # 尝试从配置或之前阶段获取
                binary_path = context.config.get("target_path")

            if not binary_path or not Path(binary_path).exists():
                logger.warning(f"Binary path not found: {binary_path}")
                context.set_result(self.name, {"error": "Binary path not found"})
                return context

            self.logger.info(f"Analyzing business logic for: {binary_path}")

            # 执行分析
            result = self.analyzer.analyze(binary_path)

            # 将结果存入上下文
            result_data = result.to_dict()
            context.set_result(self.name, result_data)

            # 更新上下文中的业务相关信息
            if not hasattr(context, "business_data"):
                context.business_data = {}

            context.business_data["components"] = result.components
            context.business_data["flows"] = result.business_flows
            context.business_data["risk_indicators"] = result.risk_indicators
            context.business_data["api_endpoints"] = result.api_endpoints

            # 提取高价值目标供后续阶段使用
            high_value_targets = self.analyzer.get_high_value_targets(binary_path)
            context.business_data["high_value_targets"] = [
                {
                    "name": t.name,
                    "type": t.business_type.name,
                    "confidence": t.confidence,
                }
                for t in high_value_targets
            ]

            self.logger.info(
                f"Business logic analysis complete: {len(result.components)} components, "
                f"{len(result.business_flows)} flows, confidence: {result.confidence:.2f}"
            )

        except Exception as e:
            self.logger.error(f"Business logic analysis failed: {e}")
            context.set_result(self.name, {"error": str(e)})

        return context

    def should_skip(self, context: PipelineContext) -> bool:
        """判断是否跳过此 Stage"""
        # 如果没有业务逻辑分析需求，可以跳过
        if context.config.get("skip_business_logic", False):
            return True
        return super().should_skip(context)


# ==================== 导出 ====================


__all__ = ["BusinessLogicStage"]
