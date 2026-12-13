"""
Risk Bypass Pipeline Stage - 风控绕过评估 Pipeline Stage

此模块实现 Pipeline Stage 接口，用于与 AnalysisPipeline 集成。
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Optional

from ..context import PipelineContext
from .base import BasePipelineStage


logger = logging.getLogger(__name__)


class RiskBypassStage(BasePipelineStage):
    """风控绕过评估 Stage

    在 Pipeline 中执行风控绕过评估，包括：
    - 设备指纹检测分析
    - 模拟器/调试器检测分析
    - Root/VM检测分析
    - 环境检测分析
    - GPS位置检测分析
    """

    name = "risk_bypass"
    description = "风控绕过评估 - 设备指纹/模拟器检测/环境检测"
    required = False  # 可选阶段

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._assessor = None
        self._config = kwargs.get("config", {})

    @property
    def assessor(self) -> Any:
        """延迟初始化评估器"""
        if self._assessor is None:
            try:
                from ...risk_bypass import RiskBypassAssessor

                self._assessor = RiskBypassAssessor(config=self._config)
            except ImportError as e:
                logger.warning(f"RiskBypassAssessor not available: {e}")
        return self._assessor

    async def execute(self, context: PipelineContext) -> PipelineContext:
        """执行风控绕过评估

        Args:
            context: Pipeline 上下文

        Returns:
            更新后的上下文
        """
        if not self.assessor:
            logger.warning("RiskBypassAssessor not available, skipping stage")
            context.set_result(self.name, {"error": "Assessor not available"})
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

            self.logger.info(f"Assessing risk bypass for: {binary_path}")

            # 执行评估
            result = self.assessor.assess(binary_path)

            # 将结果存入上下文
            result_data = result.to_dict()
            context.set_result(self.name, result_data)

            # 更新上下文中的安全相关信息
            if not hasattr(context, "security_data"):
                context.security_data = {}

            context.security_data["bypass_difficulty"] = result.overall_difficulty.name
            context.security_data["detection_points"] = result.detection_points
            context.security_data["bypass_recommendations"] = result.recommendations

            self.logger.info(
                f"Risk bypass assessment complete: {len(result.detection_points)} detection points, "
                f"overall difficulty: {result.overall_difficulty.name}"
            )

        except Exception as e:
            self.logger.error(f"Risk bypass assessment failed: {e}")
            context.set_result(self.name, {"error": str(e)})

        return context

    def should_skip(self, context: PipelineContext) -> bool:
        """判断是否跳过此 Stage"""
        if context.config.get("skip_risk_bypass", False):
            return True
        return super().should_skip(context)


# ==================== 导出 ====================

__all__ = ["RiskBypassStage"]
