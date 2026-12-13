"""
AnalysisDecisionEngine - LLM 驱动的分析决策引擎
=================================================

基于当前分析上下文（PipelineContext），使用 LLM 智能决定下一步分析动作。
整合 AIStrategist 的启发式规则 + LLM 推理能力。

决策类型:
- DEEPER_STATIC: 对特定函数做更深入的静态分析
- HOOK_FUNCTION: 生成并执行 Frida Hook
- ANALYZE_PROTOCOL: 深入分析协议结构
- GENERATE_FUZZ_SEEDS: 生成 Fuzzing 种子
- CROSS_VALIDATE: 触发多 LLM 验证
- REPORT: 分析足够，生成报告
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional

from .context import FunctionInfo, PipelineContext


logger = logging.getLogger(__name__)


class DecisionAction(StrEnum):
    """LLM 决策动作。"""

    DEEPER_STATIC = "deeper_static"
    HOOK_FUNCTION = "hook_function"
    ANALYZE_PROTOCOL = "analyze_protocol"
    GENERATE_FUZZ_SEEDS = "generate_fuzz_seeds"
    CROSS_VALIDATE = "cross_validate"
    REPORT = "report"
    STOP = "stop"


@dataclass
class AnalysisDecision:
    """分析决策结果。"""

    action: DecisionAction
    target: Optional[str] = None  # 目标函数/模块
    reason: str = ""
    confidence: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)


class AnalysisDecisionEngine:
    """LLM + 启发式混合决策引擎。

    优先使用启发式规则（零延迟），LLM 仅在需要复杂判断时调用。
    """

    # 高优先级函数模式
    HIGH_PRIORITY_PATTERNS = {
        "crypto": ["encrypt", "decrypt", "aes", "rsa", "sign", "verify", "cipher", "key"],
        "auth": ["login", "auth", "token", "session", "password", "credential"],
        "network": ["send", "recv", "connect", "http", "ssl", "tls", "socket"],
        "protocol": ["pack", "unpack", "serialize", "deserialize", "encode", "decode"],
        "payment": ["pay", "wallet", "transaction", "order", "billing", "charge"],
    }

    def __init__(self, use_llm: bool = False) -> None:
        self.use_llm = use_llm
        self.logger = logging.getLogger("decision_engine")

    async def decide_next_action(self, context: PipelineContext) -> AnalysisDecision:
        """基于当前分析状态决定下一步。"""

        # 规则 1: 如果没有函数数据，先做静态分析
        if not context.functions:
            return AnalysisDecision(
                action=DecisionAction.DEEPER_STATIC,
                reason="No functions analyzed yet",
                confidence=1.0,
            )

        # 规则 2: 有加密函数但没 hook 数据，建议 hook
        crypto_funcs = [f for f in context.functions if "crypto" in f.tags]
        if crypto_funcs and not context.hook_results:
            return AnalysisDecision(
                action=DecisionAction.HOOK_FUNCTION,
                target=crypto_funcs[0].name,
                reason=f"Found {len(crypto_funcs)} crypto functions, no runtime data",
                confidence=0.85,
                metadata={"functions": [f.name for f in crypto_funcs[:5]]},
            )

        # 规则 3: 有协议相关函数但没协议分析结果
        protocol_funcs = [f for f in context.functions if "protocol" in f.tags]
        if protocol_funcs and not context.protocols:
            return AnalysisDecision(
                action=DecisionAction.ANALYZE_PROTOCOL,
                target=protocol_funcs[0].name,
                reason=f"Found {len(protocol_funcs)} protocol functions, no protocol analysis",
                confidence=0.80,
            )

        # 规则 4: 有漏洞但未验证
        unverified = [v for v in context.vulnerabilities if not v.verified]
        if len(unverified) >= 3:
            return AnalysisDecision(
                action=DecisionAction.CROSS_VALIDATE,
                reason=f"{len(unverified)} unverified vulnerabilities",
                confidence=0.75,
            )

        # 规则 5: 高价值目标较多，建议 fuzzing
        high_value = context.get_high_value_targets()
        if len(high_value) >= 5 and not context.runtime_data.get("fuzz_seeds"):
            return AnalysisDecision(
                action=DecisionAction.GENERATE_FUZZ_SEEDS,
                reason=f"{len(high_value)} high-value targets available for fuzzing",
                confidence=0.70,
            )

        # 默认: 生成报告
        return AnalysisDecision(
            action=DecisionAction.REPORT,
            reason="Analysis sufficient, generating report",
            confidence=0.90,
        )

    def prioritize_functions(
        self, functions: List[FunctionInfo], top_n: int = 20
    ) -> List[FunctionInfo]:
        """对函数按分析优先级排序。"""

        def score(func: FunctionInfo) -> float:
            s = 0.0
            if "crypto" in func.tags:
                s += 10
            if "payment" in func.tags:
                s += 9
            if "auth" in func.tags:
                s += 8
            if "protocol" in func.tags:
                s += 7
            if "network" in func.tags:
                s += 6
            if "jni" in func.tags:
                s += 5
            if func.is_exported:
                s += 2
            if func.size > 500:
                s += 1
            return s

        sorted_funcs = sorted(functions, key=score, reverse=True)
        return sorted_funcs[:top_n]
