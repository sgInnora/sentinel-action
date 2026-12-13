"""
Agentic Workflow State Definition
================================
基于 TypedDict 的分析状态定义，供 LangGraph 使用。

核心设计:
- AnalysisState: 单一状态源 (TypedDict)
- messages: LangGraph add_messages reducer 驱动 ReAct 循环
- workspace_id: 共享工作区标识
- 强制熔断: max_iterations
- 指针化状态: 大型artifacts落盘

iter6 CONVERGED方案: R1(Oracle)+R2(Critic)+R3(Mediator)+R5(Review) 共识
- 添加 messages 字段 (add_messages reducer) 以支持 ToolNode ReAct Loop
- 添加 workspace_id 字段以关联 SharedWorkspace
- 保留旧字段 (plan/reflection 等) 向后兼容
"""

import operator
from datetime import datetime
from enum import Enum, StrEnum
from typing import Annotated, Any, Dict, List, Optional, TypedDict

from langgraph.graph.message import add_messages


class AnalysisStatus(StrEnum):
    """分析状态枚举"""

    INITIALIZING = "initializing"
    PLANNING = "planning"
    EXECUTING = "executing"
    REFLECTING = "reflecting"
    COMPLETED = "completed"
    FAILED = "failed"
    TERMINATED = "terminated"


class AnalysisState(TypedDict):
    """
    AI自主分析工作流的统一状态容器

    设计原则:
    - 所有字段必须可JSON序列化
    - 大型artifacts只存储路径指针，不存储内容
    - 强制max_iterations防止无限循环

    核心字段:
    - messages: ReAct循环的消息历史 (add_messages reducer)
    - workspace_id: 关联SharedWorkspace的APK解压工作区
    """

    # ===== 输入参数 =====
    task_id: str  # 任务唯一ID
    input_data: str  # 分析目标(APK路径/描述)
    analysis_type: str  # 分析类型(security/malware/privacy)
    target_info: Dict[str, Any]  # 目标元信息

    # ===== ReAct Agent 消息链 (iter6新增) =====
    # add_messages reducer: 自动累积消息,支持ID去重
    messages: Annotated[list, add_messages]

    # ===== 工作区标识 (iter6新增) =====
    workspace_id: str  # SharedWorkspace路径标识

    # ===== 执行控制 =====
    status: str  # 当前状态字符串
    iteration: int  # 当前迭代轮次
    max_iterations: int  # 最大迭代次数(熔断阈值)
    started_at: str  # 开始时间ISO格式

    # ===== Planner outputs (保留向后兼容) =====
    plan: List[Dict[str, Any]]  # 生成的计划步骤
    current_step_index: int  # 当前执行步骤索引

    # ===== Executor outputs =====
    # 使用operator.add在迭代中累积
    results: Annotated[List[Dict[str, Any]], operator.add]

    # ===== Reflector outputs =====
    reflection: Optional[Dict[str, Any]]  # 反思结果

    # ===== 决策标志 =====
    should_continue: bool  # 是否继续下一轮
    should_terminate: bool  # 是否强制终止
    terminate_reason: Optional[str]  # 终止原因

    # ===== 错误处理 =====
    # 使用operator.add在迭代中累积
    errors: Annotated[List[str], operator.add]

    # ===== 产出 =====
    findings: Annotated[List[Dict[str, Any]], operator.add]  # 发现的安全问题
    final_report: Optional[Dict[str, Any]]  # 最终报告

    # ===== Tool轮次控制 (iter17新增) =====
    tool_rounds: int  # 当前Agent→Tool往返轮次

    # ===== 元数据 =====
    metadata: Dict[str, Any]  # 通用元数据


def create_initial_state(
    task_id: str,
    input_data: str,
    analysis_type: str = "security",
    max_iterations: int = 10,
    workspace_id: str = "",
) -> AnalysisState:
    """创建初始状态

    Args:
        task_id: 任务唯一ID
        input_data: APK路径或分析目标描述
        analysis_type: 分析类型 (security/malware/privacy)
        max_iterations: 最大迭代次数 (熔断阈值)
        workspace_id: SharedWorkspace工作区路径 (空字符串=由Planner初始化)
    """
    return {
        "task_id": task_id,
        "input_data": input_data,
        "analysis_type": analysis_type,
        "target_info": {},
        "messages": [],
        "workspace_id": workspace_id,
        "status": "initializing",
        "iteration": 0,
        "max_iterations": max_iterations,
        "started_at": datetime.now().isoformat(),
        "plan": [],
        "current_step_index": 0,
        "results": [],
        "reflection": None,
        "should_continue": True,
        "should_terminate": False,
        "terminate_reason": None,
        "errors": [],
        "findings": [],
        "final_report": None,
        "tool_rounds": 0,
        "metadata": {},
    }
