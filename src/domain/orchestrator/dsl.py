"""
Orchestrator DSL - 分析管道声明式定义
=====================================

支持构建可复用的分析管道，使用builder模式进行链式调用。
核心特性:
1. 声明式阶段定义 (Stage)
2. 依赖关系管理 (depends_on)
3. 超时设置和可选阶段
4. 条件跳过逻辑
5. Checkpoint断点恢复

使用示例:
    pipeline = (PipelineBuilder("apk_full")
        .stage("unpack", UnpackStage, timeout=60)
        .stage("static", StaticAnalysisStage, depends_on=["unpack"])
        .stage("dynamic", DynamicAnalysisStage, depends_on=["unpack"], optional=True)
        .stage("ai_analysis", AIAnalysisStage, depends_on=["static", "dynamic"])
        .stage("report", ReportStage, depends_on=["ai_analysis"])
        .build())

    result = pipeline.run(apk_path)
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Type

import structlog

from src.core.exceptions import AnalysisError, AnalysisTimeoutError


# 避免循环导入：直接导入state模块
try:
    from src.domain.orchestrator.state import WorkerResult
except ImportError:
    # Fallback：定义WorkerResult结构
    from typing import Any, Dict, Optional

    from pydantic import BaseModel, Field

    class WorkerResult(BaseModel):
        """Worker 执行结果 (Fallback定义)"""

        worker_name: str
        success: bool = True
        output: str = ""
        artifacts: Dict[str, Any] = Field(default_factory=dict)
        confidence: float = 0.0
        execution_time_ms: float = 0.0
        error: Optional[str] = None


logger = structlog.get_logger(__name__)


# ============================================================================
# 枚举定义
# ============================================================================


class StageStatus(StrEnum):
    """阶段执行状态"""

    PENDING = "pending"  # 等待执行
    RUNNING = "running"  # 运行中
    COMPLETED = "completed"  # 已完成
    FAILED = "failed"  # 执行失败
    SKIPPED = "skipped"  # 已跳过 (可选阶段)
    TIMEOUT = "timeout"  # 超时


class StageType(StrEnum):
    """阶段类型分类"""

    UNPACK = "unpack"  # 解包
    STATIC_ANALYSIS = "static"  # 静态分析
    DYNAMIC_ANALYSIS = "dynamic"  # 动态分析
    AI_ANALYSIS = "ai"  # AI增强分析
    REPORTING = "reporting"  # 报告生成


# ============================================================================
# 数据结构
# ============================================================================


@dataclass
class StageConfig:
    """阶段配置

    Attributes:
        stage_id: 阶段唯一标识符
        stage_type: 阶段类型
        stage_class: 阶段类 (Stage的子类)
        timeout: 超时时间 (秒), None表示无超时限制
        optional: 是否为可选阶段 (False时失败会终止管道)
        depends_on: 依赖的阶段列表
        condition: 条件函数，返回True时执行阶段
        retry_count: 失败重试次数
        skip_on_error: True时前置依赖失败则自动跳过此阶段
    """

    stage_id: str
    stage_type: StageType
    stage_class: Type[Stage]
    timeout: Optional[int] = None
    optional: bool = False
    depends_on: List[str] = field(default_factory=list)
    condition: Optional[Callable[[Dict[str, Any]], bool]] = None
    retry_count: int = 1
    skip_on_error: bool = False


@dataclass
class StageResult:
    """单个阶段执行结果

    Attributes:
        stage_id: 阶段ID
        status: 执行状态
        output: 阶段输出
        artifacts: 生成的产物 (如分析结果)
        execution_time_ms: 执行耗时 (ms)
        error: 错误信息 (如果失败)
        confidence: 结果置信度 (0.0-1.0)
    """

    stage_id: str
    status: StageStatus
    output: str = ""
    artifacts: Dict[str, Any] = field(default_factory=dict)
    execution_time_ms: float = 0.0
    error: Optional[str] = None
    confidence: float = 0.0


@dataclass
class PipelineResult:
    """完整管道执行结果

    Attributes:
        pipeline_id: 管道ID
        status: 管道状态 (completed/failed/partial)
        stages: 各阶段执行结果 {stage_id -> StageResult}
        total_execution_time_ms: 总耗时
        error: 终止错误 (如果失败)
        artifacts: 汇总产物
    """

    pipeline_id: str
    status: str  # "completed" | "failed" | "partial"
    stages: Dict[str, StageResult] = field(default_factory=dict)
    total_execution_time_ms: float = 0.0
    error: Optional[str] = None
    artifacts: Dict[str, Any] = field(default_factory=dict)


# ============================================================================
# 基类定义
# ============================================================================


class Stage(ABC):
    """分析阶段基类

    所有具体的分析阶段必须继承此类，实现 execute 方法。

    阶段设计原则:
    1. 无状态: 阶段本身不维护状态
    2. 纯函数式: 仅基于输入产生输出
    3. 可重复执行: 同样输入产生同样输出
    4. 异常处理: 主动抛出SentinelError或其子类
    """

    def __init__(self, config: StageConfig) -> None:
        """初始化阶段

        Args:
            config: 阶段配置
        """
        self.config = config
        self.logger = structlog.get_logger(f"stage.{config.stage_id}")

    @abstractmethod
    def execute(
        self,
        context: Dict[str, Any],
        upstream_artifacts: Dict[str, StageResult],
    ) -> StageResult:
        """执行阶段逻辑

        Args:
            context: 执行上下文 (如target_file等)
            upstream_artifacts: 上游阶段的执行结果

        Returns:
            StageResult: 此阶段的执行结果

        Raises:
            AnalysisError: 分析失败
            AnalysisTimeoutError: 执行超时
        """
        pass

    def validate_dependencies(
        self,
        upstream_artifacts: Dict[str, StageResult],
    ) -> None:
        """验证依赖阶段是否成功完成

        Args:
            upstream_artifacts: 上游阶段结果

        Raises:
            AnalysisError: 依赖验证失败
        """
        for dep_id in self.config.depends_on:
            if dep_id not in upstream_artifacts:
                raise AnalysisError(
                    f"Stage '{self.config.stage_id}' 依赖 '{dep_id}' 未执行",
                    context={"stage": self.config.stage_id, "missing_dep": dep_id},
                )

            dep_result = upstream_artifacts[dep_id]
            if dep_result.status == StageStatus.FAILED:
                if not self.config.skip_on_error:
                    raise AnalysisError(
                        f"Stage '{self.config.stage_id}' 依赖 '{dep_id}' 失败",
                        context={"stage": self.config.stage_id, "failed_dep": dep_id},
                    )


# ============================================================================
# Pipeline 管道执行器
# ============================================================================


class Pipeline:
    """分析管道执行器

    管理多个阶段的执行、依赖解析、断点恢复等。

    执行流程:
    1. 验证阶段依赖关系 (DAG)
    2. 拓扑排序阶段
    3. 逐阶段执行 (考虑超时和可选性)
    4. 收集结果和产物
    5. 保存checkpoint供恢复
    """

    def __init__(
        self,
        pipeline_id: str,
        configs: List[StageConfig],
        checkpoint_store: Optional[Any] = None,
    ):
        """初始化管道

        Args:
            pipeline_id: 管道唯一标识
            configs: 阶段配置列表
            checkpoint_store: Checkpoint存储器 (用于恢复)
        """
        self.pipeline_id = pipeline_id
        self.configs = {cfg.stage_id: cfg for cfg in configs}
        self.checkpoint_store = checkpoint_store
        self.logger = structlog.get_logger(f"pipeline.{pipeline_id}")

        # 验证DAG
        self._validate_dag()

        # 拓扑排序
        self.execution_order = self._topological_sort()

    def _validate_dag(self) -> None:
        """验证阶段依赖关系是否形成DAG (无环)

        Raises:
            AnalysisError: 如果存在循环依赖
        """
        visited = set()
        rec_stack = set()

        def has_cycle(node: str) -> bool:
            visited.add(node)
            rec_stack.add(node)

            for dep in self.configs[node].depends_on:
                if dep not in self.configs:
                    raise AnalysisError(
                        f"Stage '{node}' 依赖未定义的阶段 '{dep}'",
                        context={"stage": node, "undefined_dep": dep},
                    )

                if dep not in visited and has_cycle(dep):
                    return True

                if dep in rec_stack:
                    return True

            rec_stack.remove(node)
            return False

        for stage_id in self.configs:
            if stage_id not in visited:
                if has_cycle(stage_id):
                    raise AnalysisError(
                        f"Pipeline '{self.pipeline_id}' 存在循环依赖",
                        context={"pipeline_id": self.pipeline_id},
                    )

    def _topological_sort(self) -> List[str]:
        """拓扑排序阶段

        Returns:
            排序后的阶段ID列表
        """
        visited = set()
        result = []

        def visit(node: str) -> None:
            if node in visited:
                return
            visited.add(node)

            for dep in self.configs[node].depends_on:
                visit(dep)

            result.append(node)

        for stage_id in self.configs:
            visit(stage_id)

        return result

    def run(
        self,
        context: Dict[str, Any],
        resume_from_checkpoint: Optional[str] = None,
    ) -> PipelineResult:
        """执行管道

        Args:
            context: 执行上下文 (如target_file、analysis_params等)
            resume_from_checkpoint: Checkpoint ID，用于恢复执行

        Returns:
            PipelineResult: 完整的执行结果
        """
        pipeline_start = time.time()
        result = PipelineResult(pipeline_id=self.pipeline_id, status="completed")

        # 恢复从checkpoint
        if resume_from_checkpoint and self.checkpoint_store:
            try:
                checkpoint = self.checkpoint_store.load(
                    resume_from_checkpoint, session_id=self.pipeline_id
                )
                if checkpoint is not None:
                    snapshot = checkpoint.state_snapshot
                    stages_data = snapshot.get("stages", {})
                    for sid, sdata in stages_data.items():
                        result.stages[sid] = StageResult(
                            stage_id=sdata["stage_id"],
                            status=StageStatus(sdata["status"]),
                            output=sdata.get("output", ""),
                            artifacts=sdata.get("artifacts", {}),
                            execution_time_ms=sdata.get("execution_time_ms", 0),
                            error=sdata.get("error"),
                        )
                    self.logger.info(
                        "pipeline_resumed",
                        checkpoint_id=resume_from_checkpoint,
                        stages_count=len(result.stages),
                    )
            except Exception as e:
                self.logger.warning(
                    "checkpoint_load_failed",
                    error=str(e),
                )

        # 执行各阶段
        upstream_artifacts = {}
        failed_stages = set()

        for stage_id in self.execution_order:
            # 跳过已完成的阶段 (来自恢复)
            if stage_id in result.stages:
                upstream_artifacts[stage_id] = result.stages[stage_id]
                continue

            config = self.configs[stage_id]

            try:
                # 检查条件
                if config.condition and not config.condition(context):
                    self.logger.info("stage_skipped_by_condition", stage_id=stage_id)
                    stage_result = StageResult(
                        stage_id=stage_id, status=StageStatus.SKIPPED, output="Skipped by condition"
                    )
                    result.stages[stage_id] = stage_result
                    upstream_artifacts[stage_id] = stage_result
                    continue

                # 验证依赖
                stage = config.stage_class(config)
                try:
                    stage.validate_dependencies(upstream_artifacts)
                except AnalysisError as e:
                    if config.skip_on_error:
                        self.logger.info("stage_skipped_by_dependency_failure", stage_id=stage_id)
                        stage_result = StageResult(
                            stage_id=stage_id,
                            status=StageStatus.SKIPPED,
                            output="Skipped due to dependency failure",
                        )
                        result.stages[stage_id] = stage_result
                        upstream_artifacts[stage_id] = stage_result
                        continue
                    raise

                # 执行阶段 (支持超时和重试)
                stage_result = self._execute_with_retry(
                    stage, context, upstream_artifacts, config.retry_count, config.timeout
                )

                result.stages[stage_id] = stage_result
                upstream_artifacts[stage_id] = stage_result

                # 非可选阶段失败则标记
                if stage_result.status == StageStatus.FAILED and not config.optional:
                    failed_stages.add(stage_id)

                # 保存checkpoint
                if self.checkpoint_store:
                    self._save_checkpoint(result)

            except Exception as e:
                self.logger.error(
                    "stage_execution_error", stage_id=stage_id, error=str(e), exc_info=True
                )

                stage_result = StageResult(
                    stage_id=stage_id, status=StageStatus.FAILED, error=str(e)
                )
                result.stages[stage_id] = stage_result

                if not config.optional:
                    failed_stages.add(stage_id)
                    result.status = "failed"
                    result.error = str(e)
                    break  # 非可选阶段失败，终止管道

        # 汇总产物
        for stage_result in result.stages.values():
            if stage_result.status == StageStatus.COMPLETED:
                result.artifacts.update(stage_result.artifacts)

        # 计算总耗时
        result.total_execution_time_ms = (time.time() - pipeline_start) * 1000

        # 更新状态
        if result.status == "completed" and failed_stages:
            result.status = "partial"  # 部分失败

        self.logger.info(
            "pipeline_completed",
            pipeline_id=self.pipeline_id,
            status=result.status,
            stages_count=len(result.stages),
            execution_time_ms=result.total_execution_time_ms,
        )

        return result

    def _execute_with_retry(
        self,
        stage: Stage,
        context: Dict[str, Any],
        upstream_artifacts: Dict[str, StageResult],
        retry_count: int,
        timeout: Optional[int],
    ) -> StageResult:
        """执行阶段，支持重试和超时

        Args:
            stage: 阶段实例
            context: 执行上下文
            upstream_artifacts: 上游结果
            retry_count: 重试次数
            timeout: 超时时间 (秒)

        Returns:
            StageResult: 执行结果
        """
        stage_id = stage.config.stage_id
        last_error = None

        for attempt in range(1, retry_count + 1):
            try:
                self.logger.info(
                    "stage_started", stage_id=stage_id, attempt=attempt, timeout=timeout
                )

                start_time = time.time()

                # 执行阶段 (简单超时处理，实际应使用signal或multiprocessing)
                stage_result = stage.execute(context, upstream_artifacts)

                elapsed = (time.time() - start_time) * 1000
                stage_result.execution_time_ms = elapsed

                # 检查超时
                if timeout and elapsed > (timeout * 1000):
                    raise AnalysisTimeoutError(
                        f"Stage '{stage_id}' 执行耗时 {elapsed:.0f}ms，超过限制 {timeout * 1000:.0f}ms",
                        context={
                            "stage": stage_id,
                            "execution_time_ms": elapsed,
                            "timeout_ms": timeout * 1000,
                        },
                    )

                self.logger.info(
                    "stage_completed",
                    stage_id=stage_id,
                    status=stage_result.status,
                    execution_time_ms=elapsed,
                )

                return stage_result

            except Exception as e:
                last_error = e
                self.logger.warning(
                    "stage_execution_failed", stage_id=stage_id, attempt=attempt, error=str(e)
                )

                if attempt < retry_count:
                    self.logger.info(
                        "stage_retrying",
                        stage_id=stage_id,
                        attempt=attempt,
                        max_retries=retry_count,
                    )

        # 所有重试均失败
        return StageResult(stage_id=stage_id, status=StageStatus.FAILED, error=str(last_error))

    def _save_checkpoint(self, result: PipelineResult) -> None:
        """保存checkpoint供恢复

        Args:
            result: 当前执行结果
        """
        if not self.checkpoint_store:
            return

        try:
            from datetime import datetime
            from uuid import uuid4

            from src.domain.orchestrator.checkpoint_store import CheckpointRecord

            # Create a CheckpointRecord from pipeline result
            checkpoint = CheckpointRecord(
                checkpoint_id=str(uuid4()),
                session_id=self.pipeline_id,
                state_snapshot={
                    "pipeline_id": self.pipeline_id,
                    "stages": {
                        sid: {
                            "stage_id": sr.stage_id,
                            "status": sr.status.value,
                            "output": sr.output,
                            "artifacts": sr.artifacts,
                            "execution_time_ms": sr.execution_time_ms,
                            "error": sr.error,
                        }
                        for sid, sr in result.stages.items()
                    },
                },
                timestamp=datetime.now().isoformat(),
                node_name="pipeline_checkpoint",
                iteration=len(result.stages),
                description=f"Pipeline checkpoint after {len(result.stages)} stages",
            )

            # Save to checkpoint store
            self.checkpoint_store.save(checkpoint)
            self.logger.info(
                "checkpoint_saved",
                checkpoint_id=checkpoint.checkpoint_id,
                stages_count=len(result.stages),
            )
        except Exception as e:
            self.logger.warning("checkpoint_save_failed", error=str(e))


# ============================================================================
# Builder 模式 - DSL
# ============================================================================


class PipelineBuilder:
    """Pipeline构建器 - 支持DSL链式调用

    使用builder模式简化管道构建，支持方法链：

    Example:
        pipeline = (PipelineBuilder("apk_analysis")
            .stage("unpack", UnpackStage, timeout=60)
            .stage("static", StaticAnalysisStage, depends_on=["unpack"])
            .stage("ai", AIAnalysisStage, depends_on=["static"])
            .build())
    """

    def __init__(self, pipeline_id: str) -> None:
        """初始化构建器

        Args:
            pipeline_id: 管道唯一标识
        """
        self.pipeline_id = pipeline_id
        self.configs: List[StageConfig] = []
        self.checkpoint_store: Optional[Any] = None

    def stage(
        self,
        stage_id: str,
        stage_class: Type[Stage],
        stage_type: Optional[StageType] = None,
        timeout: Optional[int] = None,
        optional: bool = False,
        depends_on: Optional[List[str]] = None,
        condition: Optional[Callable[[Dict[str, Any]], bool]] = None,
        retry_count: int = 1,
        skip_on_error: bool = False,
    ) -> PipelineBuilder:
        """添加一个阶段

        Args:
            stage_id: 阶段ID (在管道内唯一)
            stage_class: 阶段类
            stage_type: 阶段类型 (可选，自动推导)
            timeout: 超时时间 (秒)
            optional: 是否为可选阶段
            depends_on: 依赖的阶段ID列表
            condition: 条件函数
            retry_count: 失败重试次数
            skip_on_error: 依赖失败时跳过此阶段

        Returns:
            self (支持链式调用)
        """
        # 自动推导stage_type
        if stage_type is None:
            # 尝试从stage_class名称推导
            class_name = stage_class.__name__.lower()
            if "unpack" in class_name:
                stage_type = StageType.UNPACK
            elif "static" in class_name:
                stage_type = StageType.STATIC_ANALYSIS
            elif "dynamic" in class_name:
                stage_type = StageType.DYNAMIC_ANALYSIS
            elif "ai" in class_name:
                stage_type = StageType.AI_ANALYSIS
            elif "report" in class_name or "reporting" in class_name:
                stage_type = StageType.REPORTING
            else:
                stage_type = StageType.STATIC_ANALYSIS  # 默认

        config = StageConfig(
            stage_id=stage_id,
            stage_type=stage_type,
            stage_class=stage_class,
            timeout=timeout,
            optional=optional,
            depends_on=depends_on or [],
            condition=condition,
            retry_count=retry_count,
            skip_on_error=skip_on_error,
        )

        self.configs.append(config)
        return self

    def with_checkpoint_store(self, checkpoint_store: Any) -> PipelineBuilder:
        """设置Checkpoint存储器

        Args:
            checkpoint_store: CheckpointStore实例

        Returns:
            self (支持链式调用)
        """
        self.checkpoint_store = checkpoint_store
        return self

    def build(self) -> Pipeline:
        """构建管道

        Returns:
            Pipeline实例，可直接执行
        """
        return Pipeline(
            pipeline_id=self.pipeline_id,
            configs=self.configs,
            checkpoint_store=self.checkpoint_store,
        )


__all__ = [
    "Stage",
    "Pipeline",
    "PipelineBuilder",
    "StageConfig",
    "StageResult",
    "PipelineResult",
    "StageStatus",
    "StageType",
]
