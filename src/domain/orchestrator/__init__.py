"""
Orchestrator Package - Cortex-Mind 蜂群编排层
==============================================

基于 LangGraph 的 Stateful Agentic Swarm 核心模块。

包含:
- state: 全局状态定义 (GraphState)
- supervisor: Manager Agent 分诊路由
- graph: StateGraph 组装与执行
- checkpoint_store: 状态持久化与会话恢复
"""

from .dsl import (
    Pipeline,
    PipelineBuilder,
    PipelineResult,
    Stage,
    StageConfig,
    StageResult,
    StageStatus,
    StageType,
)
from .graph import build_sentinel_graph, run_analysis, stream_analysis
from .state import (
    ApprovalStatus,
    CheckpointData,
    GraphState,
    OperationType,
    PendingApproval,
    WorkerResult,
    create_checkpoint,
    create_initial_state,
    request_approval,
)
from .supervisor import (
    WORKER_REGISTRY,
    NextAction,
    RoutingDecision,
    infer_file_type,
    supervisor_node,
)


try:
    from .checkpoint_store import AnalysisSession, CheckpointRecord, CheckpointStore
except ImportError:
    CheckpointStore = None
    AnalysisSession = None
    CheckpointRecord = None

__all__ = [
    # State
    "GraphState",
    "ApprovalStatus",
    "PendingApproval",
    "CheckpointData",
    "WorkerResult",
    "OperationType",
    "create_initial_state",
    "create_checkpoint",
    "request_approval",
    # Supervisor
    "NextAction",
    "RoutingDecision",
    "WORKER_REGISTRY",
    "supervisor_node",
    "infer_file_type",
    # DSL
    "Stage",
    "Pipeline",
    "PipelineBuilder",
    "StageConfig",
    "StageResult",
    "PipelineResult",
    "StageStatus",
    "StageType",
    # Graph
    "build_sentinel_graph",
    "run_analysis",
    "stream_analysis",
    # Checkpoint Persistence
    "CheckpointStore",
    "AnalysisSession",
    "CheckpointRecord",
]
