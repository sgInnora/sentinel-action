"""
BasePipelineStage - Pipeline Stage 抽象基类
============================================

所有分析 Stage 的公共接口和默认行为。
"""

from __future__ import annotations

import asyncio
import logging
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, Optional

from ..context import PipelineContext, StageRecord, StageStatus


logger = logging.getLogger(__name__)


class BasePipelineStage(ABC):
    """Pipeline Stage 抽象基类。

    每个 Stage 必须实现 execute() 方法。
    Stage 通过 PipelineContext 读取上游结果、写入自身结果。
    """

    name: str = "base"
    description: str = "Base pipeline stage"
    required: bool = False  # 是否为必须阶段（失败则中断）

    def __init__(self, **kwargs: Any) -> None:
        self.logger = logging.getLogger(f"pipeline.{self.name}")
        self._options = kwargs

    @abstractmethod
    async def execute(self, context: PipelineContext) -> PipelineContext:
        """执行分析阶段。

        Args:
            context: 共享上下文，包含所有前序阶段的结果。

        Returns:
            更新后的上下文（同一对象）。

        Raises:
            Exception: 分析过程中的任何错误。
        """
        ...

    def should_skip(self, context: PipelineContext) -> bool:
        """判断是否应跳过此 Stage。

        子类可覆盖此方法添加自定义跳过逻辑。
        """
        if self.name in context.config.skip_stages:
            return True
        enabled_stages = context.config.stages_for_mode()
        if self.name not in enabled_stages:
            return True
        return False

    async def run(self, context: PipelineContext) -> PipelineContext:
        """运行 Stage，包含生命周期管理。

        不应被子类覆盖。
        """
        record = StageRecord(name=self.name)
        context.stage_records.append(record)

        if self.should_skip(context):
            record.status = StageStatus.SKIPPED
            record.result_summary = "Skipped by configuration"
            self.logger.info(f"Stage [{self.name}] skipped")
            return context

        record.status = StageStatus.RUNNING
        record.start_time = time.time()
        self.logger.info(f"Stage [{self.name}] starting...")

        try:
            timeout = context.config.max_stage_timeout
            context = await asyncio.wait_for(
                self.execute(context),
                timeout=timeout,
            )
            record.status = StageStatus.COMPLETED
            record.result_summary = self._get_result_summary(context)
            self.logger.info(
                f"Stage [{self.name}] completed in {time.time() - record.start_time:.1f}s"
            )
        except TimeoutError:
            record.status = StageStatus.FAILED
            record.error_message = f"Timeout after {context.config.max_stage_timeout}s"
            self.logger.error(f"Stage [{self.name}] timed out")
            if self.required:
                raise
        except Exception as e:
            record.status = StageStatus.FAILED
            record.error_message = str(e)
            self.logger.error(f"Stage [{self.name}] failed: {e}")
            if self.required:
                raise
        finally:
            record.end_time = time.time()

        return context

    def _get_result_summary(self, context: PipelineContext) -> str:
        """生成 Stage 结果摘要。子类可覆盖。"""
        return "Completed"

    def _check_dependency(self, name: str, module: Any) -> bool:
        """检查可选依赖是否可用。"""
        if module is None:
            self.logger.warning(f"Optional dependency '{name}' not available")
            return False
        return True
