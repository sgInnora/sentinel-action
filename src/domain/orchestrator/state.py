"""
GraphState - Cortex-Mind 全局状态定义
======================================

LangGraph 状态机核心数据结构，支持:
1. 消息历史追踪
2. 分析产物积累
3. 确定性路由控制
4. HITL (Human-in-the-Loop) 审批流程
5. 状态回滚 (Checkpoint)

设计原则:
- 防御 LLM06 (Excessive Agency): 所有 WRITE 操作需人工审批
- 确定性控制: 每个节点执行状态可追踪
- 回滚能力: 状态快照支持错误恢复
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, TypedDict

from pydantic import BaseModel, Field


# ============================================================================
# HITL 审批相关类型
# ============================================================================


class ApprovalStatus(StrEnum):
    """HITL 审批状态"""

    PENDING = "pending"  # 等待审批
    APPROVED = "approved"  # 已批准
    REJECTED = "rejected"  # 已拒绝
    AUTO_APPROVED = "auto_approved"  # READ 操作自动批准
    EXPIRED = "expired"  # 超时未处理


class OperationType(StrEnum):
    """操作类型 - 用于权限边界判定"""

    READ = "read"  # 允许: 查询、分析、检索
    WRITE = "write"  # 需审批: 修改、删除、更新
    EXECUTE = "execute"  # 需审批: 部署、调用外部API、执行脚本


class PendingApproval(BaseModel):
    """待审批项

    当 AI 请求执行 WRITE/EXECUTE 操作时，创建此对象进入审批队列。

    Attributes:
        id: 唯一标识符
        operation: 操作名称 (如 "delete_file", "deploy_contract")
        operation_type: 操作类型 (READ/WRITE/EXECUTE)
        params: 操作参数
        reason: AI 请求此操作的理由
        requested_at: 请求时间
        status: 当前审批状态
        approved_by: 审批人 (用户ID或系统)
        approved_at: 审批时间
        rejection_reason: 拒绝原因
    """

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    operation: str
    operation_type: OperationType
    params: Dict[str, Any] = Field(default_factory=dict)
    reason: str = ""
    requested_at: datetime = Field(default_factory=datetime.now)
    status: ApprovalStatus = ApprovalStatus.PENDING
    approved_by: Optional[str] = None
    approved_at: Optional[datetime] = None
    rejection_reason: Optional[str] = None

    model_config = {"use_enum_values": True}


# ============================================================================
# 回滚检查点
# ============================================================================


class CheckpointData(BaseModel):
    """回滚检查点

    在关键操作前保存状态快照，支持错误恢复。

    Attributes:
        id: 检查点唯一标识
        created_at: 创建时间
        state_snapshot: 状态快照 (序列化的 GraphState)
        description: 检查点描述 (如 "执行合约审计前")
        trigger: 触发检查点的操作
    """

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    created_at: datetime = Field(default_factory=datetime.now)
    state_snapshot: Dict[str, Any] = Field(default_factory=dict)
    description: str = ""
    trigger: str = ""

    model_config = {"arbitrary_types_allowed": True}


# ============================================================================
# Worker 执行结果
# ============================================================================


class WorkerResult(BaseModel):
    """Worker 执行结果

    每个 Specialized Worker 完成任务后返回的标准化结果。

    Attributes:
        worker_name: Worker 名称 (如 "MobileAnalyst")
        success: 执行是否成功
        output: 输出内容
        artifacts: 生成的产物 (如分析报告)
        confidence: 结果置信度 (0.0-1.0)
        execution_time_ms: 执行耗时
        error: 错误信息 (如果失败)
    """

    worker_name: str
    success: bool = True
    output: str = ""
    artifacts: Dict[str, Any] = Field(default_factory=dict)
    confidence: float = 0.0
    execution_time_ms: float = 0.0
    error: Optional[str] = None


# ============================================================================
# 核心: GraphState 定义
# ============================================================================


class GraphState(TypedDict, total=False):
    """
    Global Swarm State - 蜂群全局状态

    这是 LangGraph 状态机的核心数据结构。
    所有 Agent 节点读写此状态进行协作。

    设计要点:
    1. total=False: 允许字段可选，支持增量更新
    2. TypedDict: LangGraph 原生支持，确保类型安全
    3. HITL 字段: pending_approvals + requires_human_input

    分区说明:
    - 消息与上下文: 用户交互历史
    - 分析产物: Worker 输出积累
    - 路由控制: 确定性执行路径
    - HITL 支持: 人机协作
    - 回滚支持: 错误恢复
    - 元数据: 会话管理
    """

    # === 消息与上下文 ===
    messages: List[Dict[str, Any]]  # 聊天历史 [{role, content, timestamp}]
    current_input: str  # 当前用户输入 (原始文本)
    system_prompt: str  # 系统级指令 (影响所有 Worker)

    # === 分析产物 ===
    artifacts: Dict[str, WorkerResult]  # 各 Worker 产出 {worker_name: result}
    target_file: str  # 分析目标文件路径
    target_type: str  # 目标类型 (apk, elf, pe, sol)
    analysis_context: Dict[str, Any]  # 分析上下文 (函数签名、CFG等)

    # === 路由控制 ===
    next_step: str  # 下一步决策 (worker_name | "end" | "human")
    routing_history: List[str]  # 路由历史追踪
    current_worker: str  # 当前活跃的 Worker
    available_workers: List[str]  # 可用 Worker 列表
    max_iterations: int  # 最大迭代次数 (防止无限循环)
    iteration_count: int  # 当前迭代计数

    # === HITL 支持 (防御 LLM06) ===
    pending_approvals: List[Dict[str, Any]]  # 待审批队列 (序列化的 PendingApproval)
    requires_human_input: bool  # 是否阻塞等待人工输入
    human_feedback: str  # 人工反馈内容

    # === 回滚支持 ===
    checkpoints: List[Dict[str, Any]]  # 状态快照列表 (序列化的 CheckpointData)
    can_rollback: bool  # 是否可回滚
    rollback_target: str  # 回滚目标检查点 ID

    # === 元数据 ===
    session_id: str  # 会话唯一标识
    created_at: str  # 创建时间 (ISO 格式)
    last_updated: str  # 最后更新时间
    error: str  # 错误信息
    final_output: str  # 最终输出 (用于结束节点)


# ============================================================================
# 工厂函数
# ============================================================================


def create_initial_state(
    user_input: str,
    target_file: Optional[str] = None,
    session_id: Optional[str] = None,
) -> GraphState:
    """
    创建初始状态

    Args:
        user_input: 用户输入
        target_file: 分析目标文件
        session_id: 会话ID (可选，自动生成)

    Returns:
        初始化的 GraphState
    """
    now = datetime.now().isoformat()
    return GraphState(
        # 消息与上下文
        messages=[{"role": "user", "content": user_input, "timestamp": now}],
        current_input=user_input,
        system_prompt="",
        # 分析产物
        artifacts={},
        target_file=target_file or "",
        target_type="",
        analysis_context={},
        # 路由控制
        next_step="supervisor",  # 首先进入 Supervisor 分诊
        routing_history=[],
        current_worker="",
        available_workers=["MobileAnalyst", "BinaryExpert", "ContractAuditor", "ThreatIntelAgent"],
        max_iterations=10,
        iteration_count=0,
        # HITL 支持
        pending_approvals=[],
        requires_human_input=False,
        human_feedback="",
        # 回滚支持
        checkpoints=[],
        can_rollback=False,
        rollback_target="",
        # 元数据
        session_id=session_id or str(uuid.uuid4()),
        created_at=now,
        last_updated=now,
        error="",
        final_output="",
    )


def create_checkpoint(
    state: GraphState,
    description: str,
    trigger: str = "",
) -> CheckpointData:
    """
    创建状态检查点

    在执行关键操作前调用，保存当前状态快照。

    Args:
        state: 当前状态
        description: 检查点描述
        trigger: 触发操作

    Returns:
        CheckpointData 对象
    """
    # 深拷贝状态 (排除 checkpoints 避免递归)
    snapshot = {k: v for k, v in state.items() if k != "checkpoints"}

    return CheckpointData(
        state_snapshot=snapshot,
        description=description,
        trigger=trigger,
    )


def request_approval(
    operation: str,
    operation_type: OperationType,
    params: Dict[str, Any],
    reason: str = "",
) -> PendingApproval:
    """
    创建审批请求

    当 AI 需要执行 WRITE/EXECUTE 操作时调用。

    Args:
        operation: 操作名称
        operation_type: 操作类型
        params: 操作参数
        reason: 请求理由

    Returns:
        PendingApproval 对象
    """
    return PendingApproval(
        operation=operation,
        operation_type=operation_type,
        params=params,
        reason=reason,
    )
