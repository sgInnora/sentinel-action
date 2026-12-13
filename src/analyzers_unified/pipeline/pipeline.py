"""
AnalysisPipeline - 端到端分析编排器
=====================================

支持并行执行(DAG层级调度)、Map-Reduce结果合并、Workspace隔离。

Usage:
    config = PipelineConfig(mode=AnalysisMode.DEEP)
    pipeline = AnalysisPipeline(config)
    result = await pipeline.run("/path/to/target.apk")
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
import uuid
from typing import Any, Dict, List, Optional, Set

from .context import AnalysisMode, PipelineConfig, PipelineContext, StageStatus
from .stages.base import BasePipelineStage
from .stages.compliance import ComplianceStage
from .stages.cross_validation import CrossValidationStage
from .stages.dynamic_hook import DynamicHookStage
from .stages.jni_analysis import JNIAnalysisStage
from .stages.protocol_analysis import ProtocolAnalysisStage
from .stages.report import ReportStage
from .stages.secret_scan import SecretScanStage
from .stages.static_analysis import StaticAnalysisStage
from .stages.unpack import UnpackStage


logger = logging.getLogger(__name__)


# DAG依赖计划: 层级(Layer)内可并行, 层级间串行
# Layer 0: 预处理
# Layer 1: 并行分析 (Static/JNI/Dynamic可同时执行)
# Layer 2: 协议分析 (依赖Layer 1结果)
# Layer 3: 交叉验证 (依赖所有分析结果)
# Layer 4: 合规映射 (依赖Layer 3结果，将所有findings映射到MASVS+6框架)
# Layer 5: 报告生成
STAGE_PLAN: Dict[int, List[str]] = {
    0: ["unpack"],  # 必须首先完成
    1: ["static_analysis", "jni_analysis", "dynamic_hook", "secret_scan"],  # 可并行
    2: ["protocol_analysis"],  # 依赖Layer 1
    3: ["cross_validation"],  # 依赖所有分析
    4: ["compliance"],  # MASVS + 6-framework mapping (依赖Layer 3)
    5: ["report"],  # 最后执行
}


class AnalysisPipeline:
    """端到端分析编排器。

    支持并行执行: 按照STAGE_PLAN定义的DAG层级调度,
    同一层级内的Stage并行执行, 层级间串行。
    """

    # 所有可用 Stage（按执行顺序）
    ALL_STAGES: List[BasePipelineStage] = [
        UnpackStage(),
        StaticAnalysisStage(),
        JNIAnalysisStage(),
        DynamicHookStage(),
        SecretScanStage(),
        ProtocolAnalysisStage(),
        CrossValidationStage(),
        ComplianceStage(),
        ReportStage(),
    ]

    # Stage name -> Stage instance 映射
    _STAGE_MAP: Dict[str, BasePipelineStage] = {s.name: s for s in ALL_STAGES}

    def __init__(self, config: Optional[PipelineConfig] = None) -> None:
        self.config = config or PipelineConfig()
        self.logger = logging.getLogger("pipeline")

    async def run(self, target_path: str) -> PipelineContext:
        """执行端到端分析(并行优化版).

        Args:
            target_path: 分析目标路径（APK/ELF/PE/Mach-O 文件）。

        Returns:
            包含所有分析结果的 PipelineContext。
        """
        # 初始化上下文
        context = PipelineContext(
            target_path=os.path.abspath(target_path),
            config=self.config,
            pipeline_id=str(uuid.uuid4())[:8],
            start_time=time.time(),
        )

        self.logger.info(
            f"Pipeline [{context.pipeline_id}] starting: "
            f"target={target_path}, mode={self.config.mode.value}"
        )

        try:
            # 获取要执行的 Stage 列表
            enabled_stage_names = set(self.config.stages_for_mode())

            # 按DAG层级调度执行
            for layer_idx in sorted(STAGE_PLAN.keys()):
                layer_stages = STAGE_PLAN[layer_idx]

                # 过滤出本轮启用的stages
                stages_to_run = [
                    name
                    for name in layer_stages
                    if name in enabled_stage_names and name in self._STAGE_MAP
                ]

                if not stages_to_run:
                    continue

                self.logger.info(
                    f"Pipeline [{context.pipeline_id}] Layer {layer_idx}: "
                    f"executing {stages_to_run} in parallel"
                )

                # 并行执行同一层级的stages
                if len(stages_to_run) > 1:
                    # 多个stage并行: 创建独立workspace并并行执行
                    tasks = []
                    for stage_name in stages_to_run:
                        stage = self._STAGE_MAP[stage_name]
                        # 为每个stage创建隔离的workspace
                        workspace = self._create_stage_workspace(context, stage_name)
                        task = asyncio.create_task(
                            self._run_stage_with_workspace(stage, context, workspace)
                        )
                        tasks.append((stage_name, task))

                    # 等待所有并行任务完成
                    results = await asyncio.gather(*[t[1] for t in tasks], return_exceptions=True)

                    # 处理结果和异常
                    for (stage_name, _), result in zip(tasks, results):
                        if isinstance(result, Exception):
                            self.logger.error(f"Stage [{stage_name}] failed: {result}")
                            # 非必须stage失败不影响其他stages
                            stage = self._STAGE_MAP[stage_name]
                            if stage.required:
                                raise result
                else:
                    # 单个stage串行执行(与原来逻辑兼容)
                    stage_name = stages_to_run[0]
                    stage = self._STAGE_MAP[stage_name]
                    workspace = self._create_stage_workspace(context, stage_name)
                    await self._run_stage_with_workspace(stage, context, workspace)

                # 层级执行完成后保存checkpoint(减少IO竞争)
                self._save_checkpoint(context)

        finally:
            # 统一清理所有 Stage 注册的临时资源
            await context.cleanup()

        context.end_time = time.time()

        self.logger.info(
            f"Pipeline [{context.pipeline_id}] completed in "
            f"{context.duration_seconds:.1f}s: "
            f"{len(context.vulnerabilities)} vulnerabilities found"
        )

        return context

    async def _run_stage_with_workspace(
        self, stage: BasePipelineStage, context: PipelineContext, workspace: str
    ) -> PipelineContext:
        """执行单个Stage, 注入workspace隔离环境."""
        # 将workspace注入到context的extra_options中, 供stage使用
        original_options = context.config.extra_options.copy()
        context.config.extra_options["workspace"] = workspace

        try:
            context = await stage.run(context)
            return context
        finally:
            # 恢复原始options
            context.config.extra_options = original_options

    def _create_stage_workspace(self, context: PipelineContext, stage_name: str) -> str:
        """为每个Stage创建隔离的工作目录, 避免文件竞争."""
        if not context.config.output_dir:
            # 无输出目录时使用临时目录
            import tempfile

            base_dir = tempfile.gettempdir()
        else:
            base_dir = context.config.output_dir

        workspace = os.path.join(base_dir, f"pipeline_{context.pipeline_id}", stage_name)
        os.makedirs(workspace, exist_ok=True)

        # 注册到临时目录列表, 清理时统一删除
        context.register_temp_dir(workspace)

        return workspace

    async def resume(self, checkpoint_path: str) -> PipelineContext:
        """从断点恢复分析。

        Args:
            checkpoint_path: 断点文件路径。

        Returns:
            恢复后继续分析的结果。
        """
        with open(checkpoint_path, encoding="utf-8") as f:
            checkpoint_data = json.load(f)

        context = PipelineContext.from_checkpoint(checkpoint_data)
        completed_stages = set(checkpoint_data.get("stages_completed", []))

        self.logger.info(
            f"Resuming pipeline [{context.pipeline_id}] "
            f"from checkpoint, {len(completed_stages)} stages completed"
        )

        enabled_stage_names = set(self.config.stages_for_mode())

        for stage in self.ALL_STAGES:
            if stage.name not in enabled_stage_names:
                continue
            if stage.name in completed_stages:
                self.logger.info(f"Skipping completed stage [{stage.name}]")
                continue

            try:
                context = await stage.run(context)
            except Exception as e:
                self.logger.error(f"Pipeline aborted at stage [{stage.name}]: {e}")
                break

            self._save_checkpoint(context)

        context.end_time = time.time()
        return context

    def _save_checkpoint(self, context: PipelineContext) -> None:
        """保存断点用于恢复。"""
        if not context.config.output_dir:
            return

        checkpoint_dir = context.config.output_dir
        os.makedirs(checkpoint_dir, exist_ok=True)

        checkpoint_path = os.path.join(checkpoint_dir, "pipeline_checkpoint.json")
        try:
            with open(checkpoint_path, "w", encoding="utf-8") as f:
                json.dump(context.to_checkpoint(), f, indent=2)
        except Exception as e:
            self.logger.warning(f"Failed to save checkpoint: {e}")

    @staticmethod
    def list_stages() -> List[Dict[str, str]]:
        """列出所有可用 Stage 及其描述。"""
        return [
            {"name": stage.name, "description": stage.description}
            for stage in AnalysisPipeline.ALL_STAGES
        ]
