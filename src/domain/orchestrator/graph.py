"""
Graph - Cortex-Mind StateGraph 组装
====================================

使用 LangGraph 构建有状态的 Agentic Swarm 图谱。

图结构:
```
                    ┌─────────────────┐
                    │   Entry Point   │
                    └────────┬────────┘
                             │
                             ▼
                    ┌─────────────────┐
              ┌────►│   Supervisor    │◄────────┐
              │     └────────┬────────┘         │
              │              │ (路由决策)        │
              │              ▼                  │
              │     ┌─────────────────┐         │
              │     │  Conditional    │         │
              │     │    Router       │         │
              │     └───┬───┬───┬─────┘         │
              │         │   │   │               │
              │         ▼   ▼   ▼               │
              │     ┌───┴───┴───┴───┐           │
              │     │   Workers     │           │
              │     │ ┌───────────┐ │           │
              │     │ │  Mobile   │ │───────────┤
              │     │ │  Analyst  │ │           │
              │     │ └───────────┘ │           │
              │     │ ┌───────────┐ │           │
              │     │ │  Binary   │ │───────────┤
              │     │ │  Expert   │ │           │
              │     │ └───────────┘ │           │
              │     │ ┌───────────┐ │           │
              │     │ │ Contract  │ │───────────┤
              │     │ │  Auditor  │ │           │
              │     │ └───────────┘ │           │
              │     └───────────────┘           │
              │                                 │
              │     ┌─────────────────┐         │
              └─────│  Human Review   │─────────┘
                    └─────────────────┘
                             │
                             ▼
                    ┌─────────────────┐
                    │     FINISH      │
                    └─────────────────┘
```

特性:
1. 确定性路由: 基于文件类型和用户意图的规则路由
2. Checkpointing: 支持长程任务的中断与恢复
3. HITL: 高风险操作需人工审批
4. 循环防护: 最大迭代次数限制

作者: Antigravity (Innora.ai CTO)
创建: 2026-02-06
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from typing import Any, Dict, Literal, Optional

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, StateGraph

from src.domain.orchestrator.state import GraphState, WorkerResult, create_initial_state
from src.domain.orchestrator.supervisor import (
    NextAction,
    RoutingDecision,
    infer_file_type,
    supervisor_node,
)


# ============================================================================
# Worker 节点骨架
# ============================================================================


def create_worker_node(worker_name: str) -> Callable[[GraphState], Dict[str, Any]]:
    """
    工厂函数: 创建 Worker 节点

    每个 Worker 节点遵循统一的输入输出协议。
    具体的分析逻辑通过适配器注入。

    Args:
        worker_name: Worker 名称

    Returns:
        节点函数
    """

    def worker_node(state: GraphState) -> Dict[str, Any]:
        """
        Worker 节点通用实现

        实际的分析逻辑应该通过领域服务注入。
        这里是骨架实现，返回占位结果。
        """
        import time

        start_time = time.time()

        target_file = state.get("target_file", "")
        current_input = state.get("current_input", "")

        # 占位: 实际逻辑应调用对应的领域分析器

        result = WorkerResult(
            worker_name=worker_name,
            success=True,
            output=f"[{worker_name}] 已完成对 `{target_file}` 的分析。",
            artifacts={
                "analysis_type": worker_name,
                "target": target_file,
                "findings": [],  # 占位
            },
            confidence=0.85,
            execution_time_ms=(time.time() - start_time) * 1000,
        )

        # 更新状态
        artifacts = dict(state.get("artifacts", {}))
        artifacts[worker_name] = result.model_dump()

        routing_history = list(state.get("routing_history", []))
        routing_history.append(f"{worker_name} → supervisor (汇报完成)")

        return {
            "artifacts": artifacts,
            "current_worker": "",
            "next_step": "supervisor",  # 汇报回 Supervisor
            "routing_history": routing_history,
            "last_updated": datetime.now().isoformat(),
        }

    return worker_node


def human_review_node(state: GraphState) -> Dict[str, Any]:
    """
    人工审批节点

    当检测到高风险操作时，暂停流程等待人工输入。
    """
    return {
        "requires_human_input": True,
        "next_step": "human_pending",
        "routing_history": state.get("routing_history", []) + ["进入人工审批流程"],
        "last_updated": datetime.now().isoformat(),
    }


def finish_node(state: GraphState) -> Dict[str, Any]:
    """
    结束节点

    汇总所有分析结果，生成最终输出。
    """
    artifacts = state.get("artifacts", {})

    # 构建最终报告
    summary_lines = ["## 分析完成\n"]

    for worker_name, result in artifacts.items():
        if isinstance(result, dict):
            success = result.get("success", False)
            output = result.get("output", "")
            confidence = result.get("confidence", 0)

            status = "✅" if success else "❌"
            summary_lines.append(f"### {status} {worker_name}")
            summary_lines.append(f"- 置信度: {confidence:.0%}")
            summary_lines.append(f"- 输出: {output}\n")

    final_output = "\n".join(summary_lines)

    return {
        "final_output": final_output,
        "next_step": "END",
        "routing_history": state.get("routing_history", []) + ["FINISH"],
        "last_updated": datetime.now().isoformat(),
    }


# ============================================================================
# 条件路由函数
# ============================================================================


def route_after_supervisor(
    state: GraphState,
) -> Literal[
    "MobileAnalyst", "BinaryExpert", "ContractAuditor", "ThreatIntelAgent", "HumanReview", "finish"
]:
    """
    Supervisor 后的条件路由

    根据 state["next_step"] 决定下一个节点。
    """
    next_step = state.get("next_step", "finish")

    # 标准化路由名称
    route_map = {
        "MobileAnalyst": "MobileAnalyst",
        "BinaryExpert": "BinaryExpert",
        "ContractAuditor": "ContractAuditor",
        "ThreatIntelAgent": "ThreatIntelAgent",
        "HumanReview": "HumanReview",
        "FINISH": "finish",
        "finish": "finish",
        "END": "finish",
    }

    return route_map.get(next_step, "finish")


def should_continue(state: GraphState) -> Literal["supervisor", "finish"]:
    """
    Worker 完成后的路由决策

    检查是否需要继续迭代或结束。
    """
    # 达到最大迭代次数
    if state.get("iteration_count", 0) >= state.get("max_iterations", 10):
        return "finish"

    # 有错误
    if state.get("error"):
        return "finish"

    # 需要人工输入
    if state.get("requires_human_input"):
        return "finish"  # 暂时结束，等待人工输入后重启

    # 继续路由
    return "supervisor"


# ============================================================================
# 图构建
# ============================================================================


def build_sentinel_graph(
    checkpointer: Optional[MemorySaver] = None,
    enable_human_review: bool = True,
) -> StateGraph:
    """
    构建 Cortex-Mind 状态图

    Args:
        checkpointer: 检查点存储器 (用于持久化状态)
        enable_human_review: 是否启用人工审批节点

    Returns:
        编译后的 StateGraph
    """
    # 创建状态图
    graph = StateGraph(GraphState)

    # 添加节点
    graph.add_node("supervisor", supervisor_node)
    graph.add_node("MobileAnalyst", create_worker_node("MobileAnalyst"))
    graph.add_node("BinaryExpert", create_worker_node("BinaryExpert"))
    graph.add_node("ContractAuditor", create_worker_node("ContractAuditor"))
    graph.add_node("ThreatIntelAgent", create_worker_node("ThreatIntelAgent"))
    graph.add_node("finish", finish_node)

    if enable_human_review:
        graph.add_node("HumanReview", human_review_node)

    # 设置入口点
    graph.set_entry_point("supervisor")

    # 添加条件边: Supervisor → Workers
    if enable_human_review:
        graph.add_conditional_edges(
            "supervisor",
            route_after_supervisor,
            {
                "MobileAnalyst": "MobileAnalyst",
                "BinaryExpert": "BinaryExpert",
                "ContractAuditor": "ContractAuditor",
                "ThreatIntelAgent": "ThreatIntelAgent",
                "HumanReview": "HumanReview",
                "finish": "finish",
            },
        )
        # HumanReview → finish (等待人工输入)
        graph.add_edge("HumanReview", "finish")
    else:
        graph.add_conditional_edges(
            "supervisor",
            route_after_supervisor,
            {
                "MobileAnalyst": "MobileAnalyst",
                "BinaryExpert": "BinaryExpert",
                "ContractAuditor": "ContractAuditor",
                "ThreatIntelAgent": "ThreatIntelAgent",
                "finish": "finish",
            },
        )

    # Workers → Supervisor (循环)
    for worker in ["MobileAnalyst", "BinaryExpert", "ContractAuditor", "ThreatIntelAgent"]:
        graph.add_conditional_edges(
            worker,
            should_continue,
            {
                "supervisor": "supervisor",
                "finish": "finish",
            },
        )

    # 结束节点
    graph.add_edge("finish", END)

    # 编译图
    if checkpointer:
        return graph.compile(checkpointer=checkpointer)

    return graph.compile()


# ============================================================================
# 执行入口
# ============================================================================


def run_analysis(
    user_input: str,
    target_file: Optional[str] = None,
    session_id: Optional[str] = None,
    checkpointer: Optional[MemorySaver] = None,
) -> Dict[str, Any]:
    """
    执行分析流程

    这是 Cortex-Mind 的主入口。

    Args:
        user_input: 用户输入
        target_file: 分析目标文件
        session_id: 会话ID (用于持久化)
        checkpointer: 检查点存储器

    Returns:
        最终状态

    Example:
        >>> result = run_analysis("分析这个 APK 的安全性", target_file="/path/to/app.apk")
        >>> print(result["final_output"])
    """
    # 构建图
    graph = build_sentinel_graph(checkpointer=checkpointer)

    # 创建初始状态
    initial_state = create_initial_state(
        user_input=user_input,
        target_file=target_file,
        session_id=session_id,
    )

    # 执行图
    config = {"configurable": {"thread_id": session_id or "default"}}

    final_state = graph.invoke(initial_state, config)

    return final_state


def stream_analysis(
    user_input: str,
    target_file: Optional[str] = None,
    session_id: Optional[str] = None,
    checkpointer: Optional[MemorySaver] = None,
):
    """
    流式执行分析流程

    返回生成器，逐步 yield 每个节点的执行结果。

    Yields:
        (node_name, state_update) 元组
    """
    graph = build_sentinel_graph(checkpointer=checkpointer)

    initial_state = create_initial_state(
        user_input=user_input,
        target_file=target_file,
        session_id=session_id,
    )

    config = {"configurable": {"thread_id": session_id or "default"}}

    yield from graph.stream(initial_state, config)


# ============================================================================
# 导出
# ============================================================================

__all__ = [
    "build_sentinel_graph",
    "run_analysis",
    "stream_analysis",
    "create_worker_node",
    "human_review_node",
    "finish_node",
]
