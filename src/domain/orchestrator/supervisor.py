"""
Supervisor - Cortex-Mind 路由核心
=================================

Supervisor 是 Agentic Swarm 的"大脑"。
它**不使用任何工具**，唯一职责是决定下一步将任务派发给哪个 Worker。

设计原则:
1. 零工具调用: Supervisor 仅做路由决策，不执行任何实际操作
2. 结构化输出: 使用 Pydantic 强制 JSON Schema 输出
3. 确定性追踪: 记录每次路由决策的理由

路由策略:
- 根据文件类型 (APK/ELF/PE/.sol) 选择对应 Worker
- 根据用户意图 (分析/审计/威胁情报) 选择对应 Worker
- 检测任务完成信号，返回 FINISH

作者: Antigravity (Innora.ai CTO)
创建: 2026-02-06
"""

from __future__ import annotations

import json
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.domain.orchestrator.state import GraphState


# ============================================================================
# 路由决策结构
# ============================================================================


class NextAction(StrEnum):
    """可选的下一步动作"""

    MOBILE_ANALYST = "MobileAnalyst"  # APK/移动应用分析
    BINARY_EXPERT = "BinaryExpert"  # ELF/PE/二进制分析
    CONTRACT_AUDITOR = "ContractAuditor"  # Solidity/智能合约审计
    THREAT_INTEL = "ThreatIntelAgent"  # 威胁情报查询
    HUMAN_REVIEW = "HumanReview"  # 需要人工介入
    FINISH = "FINISH"  # 任务完成


class RoutingDecision(BaseModel):
    """
    路由决策结构 (Supervisor 输出)

    使用 Pydantic 强制 LLM 输出符合此 Schema 的 JSON。
    防止 LLM 产生意外格式。
    """

    next_action: NextAction = Field(description="下一步执行的 Worker 或结束信号")
    reasoning: str = Field(description="决策理由（简洁说明为何选择此路由）", max_length=200)
    confidence: float = Field(ge=0.0, le=1.0, description="决策置信度 (0.0-1.0)")
    requires_human_approval: bool = Field(
        default=False, description="是否需要人工审批（针对高风险操作）"
    )
    context_for_worker: Optional[Dict[str, Any]] = Field(
        default=None, description="传递给下一个 Worker 的上下文信息"
    )


# ============================================================================
# Worker 注册表
# ============================================================================

WORKER_REGISTRY: Dict[str, Dict[str, Any]] = {
    "MobileAnalyst": {
        "description": "移动应用安全分析专家，擅长 APK 逆向、DEX 分析、权限审计",
        "supported_types": ["apk", "aab", "ipa", "dex"],
        "capabilities": ["反编译", "权限分析", "组件扫描", "恶意行为检测"],
    },
    "BinaryExpert": {
        "description": "二进制分析专家，擅长 ELF/PE 逆向、漏洞挖掘、恶意代码分析",
        "supported_types": ["elf", "pe", "exe", "dll", "so", "bin"],
        "capabilities": ["反汇编", "CFG 分析", "漏洞检测", ".NET 反编译"],
    },
    "ContractAuditor": {
        "description": "智能合约安全审计专家，擅长 Solidity/Vyper 漏洞检测",
        "supported_types": ["sol", "vy", "bytecode"],
        "capabilities": ["重入检测", "整数溢出", "访问控制", "闪电贷攻击"],
    },
    "ThreatIntelAgent": {
        "description": "威胁情报分析师，负责 IoC 查询、APT 关联、MITRE ATT&CK 映射",
        "supported_types": ["*"],  # 支持所有类型
        "capabilities": ["Hash 查询", "IP/Domain 信誉", "YARA 规则", "MITRE 映射"],
    },
}


# ============================================================================
# Supervisor System Prompt
# ============================================================================

SUPERVISOR_SYSTEM_PROMPT = """你是 Innora-Sentinel 的 **Supervisor (指挥官)**。

## 你的职责
你是 Agentic Swarm 的大脑。你的唯一任务是：
1. 分析用户请求和当前上下文
2. 决定将任务派发给哪个 Specialized Worker
3. 如果任务已完成，返回 FINISH

## 可用的 Workers
{worker_descriptions}

## 路由规则
1. **根据文件类型选择**:
   - APK/AAB/IPA → MobileAnalyst
   - ELF/PE/EXE/DLL → BinaryExpert
   - .sol/.vy/Bytecode → ContractAuditor

2. **根据用户意图选择**:
   - "分析这个恶意软件" → BinaryExpert
   - "审计这个合约" → ContractAuditor
   - "查这个 IP 的威胁情报" → ThreatIntelAgent

3. **判断任务完成**:
   - 用户说"谢谢"/"好的"/"没其他问题了" → FINISH
   - 所有分析工作已完成 → FINISH

4. **人工介入**:
   - 涉及删除/部署/写入操作 → 设置 requires_human_approval=true

## 输出格式
必须输出 JSON:
{{
  "next_action": "MobileAnalyst" | "BinaryExpert" | "ContractAuditor" | "ThreatIntelAgent" | "HumanReview" | "FINISH",
  "reasoning": "简洁说明选择理由",
  "confidence": 0.95,
  "requires_human_approval": false,
  "context_for_worker": null
}}

## 当前上下文
- 目标文件: {target_file}
- 文件类型: {target_type}
- 已完成的分析: {completed_workers}
- 迭代次数: {iteration_count}/{max_iterations}

请根据用户最新输入做出决策。
"""


def build_supervisor_prompt(state: GraphState) -> str:
    """
    根据当前状态构建 Supervisor Prompt

    Args:
        state: 当前图状态

    Returns:
        格式化后的 System Prompt
    """
    # 构建 Worker 描述
    worker_desc_lines = []
    for name, info in WORKER_REGISTRY.items():
        types_str = ", ".join(info["supported_types"])
        worker_desc_lines.append(f"- **{name}**: {info['description']} (支持: {types_str})")
    worker_descriptions = "\n".join(worker_desc_lines)

    # 已完成的 Workers
    completed = list(state.get("artifacts", {}).keys())
    completed_str = ", ".join(completed) if completed else "无"

    return SUPERVISOR_SYSTEM_PROMPT.format(
        worker_descriptions=worker_descriptions,
        target_file=state.get("target_file", "未指定"),
        target_type=state.get("target_type", "未知"),
        completed_workers=completed_str,
        iteration_count=state.get("iteration_count", 0),
        max_iterations=state.get("max_iterations", 10),
    )


# ============================================================================
# 文件类型推断
# ============================================================================

FILE_TYPE_MAPPING = {
    ".apk": ("apk", "MobileAnalyst"),
    ".aab": ("aab", "MobileAnalyst"),
    ".ipa": ("ipa", "MobileAnalyst"),
    ".dex": ("dex", "MobileAnalyst"),
    ".elf": ("elf", "BinaryExpert"),
    ".so": ("so", "BinaryExpert"),
    ".exe": ("pe", "BinaryExpert"),
    ".dll": ("dll", "BinaryExpert"),
    ".bin": ("bin", "BinaryExpert"),
    ".sol": ("sol", "ContractAuditor"),
    ".vy": ("vy", "ContractAuditor"),
}


def infer_file_type(file_path: str) -> tuple[str, str]:
    """
    根据文件扩展名推断类型和推荐的 Worker

    Args:
        file_path: 文件路径

    Returns:
        (file_type, recommended_worker)
    """
    import os

    _, ext = os.path.splitext(file_path.lower())

    if ext in FILE_TYPE_MAPPING:
        return FILE_TYPE_MAPPING[ext]

    return ("unknown", "BinaryExpert")  # 默认交给 Binary Expert


# ============================================================================
# Supervisor Node 实现
# ============================================================================


def parse_llm_response(response_text: str) -> RoutingDecision:
    """
    解析 LLM 输出为 RoutingDecision

    支持容错处理，即使 LLM 输出格式略有偏差也能解析。

    Args:
        response_text: LLM 原始输出

    Returns:
        RoutingDecision 对象

    Raises:
        ValueError: 无法解析时抛出
    """
    # 尝试提取 JSON 块
    import re

    json_match = re.search(r"\{[\s\S]*\}", response_text)

    if not json_match:
        # 回退: 尝试从文本中提取关键信息
        if "finish" in response_text.lower():
            return RoutingDecision(
                next_action=NextAction.FINISH, reasoning="从响应中检测到完成信号", confidence=0.7
            )
        raise ValueError(f"无法从响应中提取 JSON: {response_text[:200]}...")

    try:
        data = json.loads(json_match.group())
        return RoutingDecision(**data)
    except json.JSONDecodeError as e:
        raise ValueError(f"JSON 解析失败: {e}")
    except Exception as e:
        raise ValueError(f"路由决策解析失败: {e}")


def supervisor_node(state: GraphState) -> Dict[str, Any]:
    """
    Supervisor 节点函数

    这是 LangGraph 节点的核心实现。
    接收状态，调用 LLM 进行路由决策，返回状态更新。

    Args:
        state: 当前图状态

    Returns:
        状态更新字典
    """
    from datetime import datetime

    # 检查迭代限制
    iteration = state.get("iteration_count", 0)
    max_iter = state.get("max_iterations", 10)

    if iteration >= max_iter:
        return {
            "next_step": "FINISH",
            "error": f"已达到最大迭代次数 ({max_iter})",
            "routing_history": state.get("routing_history", []) + ["FINISH (max iterations)"],
            "last_updated": datetime.now().isoformat(),
        }

    # 获取用户输入
    user_input = state.get("current_input", "")
    target_file = state.get("target_file", "")

    # 快速路由: 如果能从文件类型直接确定
    if target_file and not state.get("artifacts"):
        file_type, recommended_worker = infer_file_type(target_file)

        # 首次分析，直接路由到推荐的 Worker
        return {
            "next_step": recommended_worker,
            "target_type": file_type,
            "current_worker": recommended_worker,
            "routing_history": state.get("routing_history", [])
            + [f"supervisor → {recommended_worker} (文件类型推断)"],
            "iteration_count": iteration + 1,
            "last_updated": datetime.now().isoformat(),
        }

    # 复杂路由: 需要 LLM 决策
    # 这里返回待 LLM 处理的状态
    # 实际 LLM 调用在 graph.py 中通过 LangGraph 完成

    # 默认行为: 如果有产物且用户没有新请求，结束
    if state.get("artifacts") and not user_input.strip():
        return {
            "next_step": "FINISH",
            "routing_history": state.get("routing_history", []) + ["FINISH (任务完成)"],
            "last_updated": datetime.now().isoformat(),
        }

    # 返回需要 LLM 决策的标记
    return {
        "requires_llm_routing": True,
        "supervisor_prompt": build_supervisor_prompt(state),
        "iteration_count": iteration + 1,
        "last_updated": datetime.now().isoformat(),
    }


# ============================================================================
# 导出
# ============================================================================

__all__ = [
    "NextAction",
    "RoutingDecision",
    "WORKER_REGISTRY",
    "build_supervisor_prompt",
    "infer_file_type",
    "parse_llm_response",
    "supervisor_node",
]
