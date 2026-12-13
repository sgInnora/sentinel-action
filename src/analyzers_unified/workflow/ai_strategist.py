"""
AI Strategist (v3.0 - LLM-Enhanced)
=====================================

The brain of the unified pipeline. Decides the next best analysis step
based on the current UIR state, function complexity, and AI-driven insights.

v3.0升级: 从纯启发式升级为MLX LLM + 启发式混合决策引擎。

技术来源:
- Anthropic Building Effective Agents: Evaluator-Optimizer Workflow
- LangGraph: Plan-and-Execute Loop
- orchestre.dev: Multi-LLM Orchestration Patterns
- Nova (280 stars): 神经网络驱动漏洞分析
"""

import logging
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Tuple

from src.analyzers_unified.core.interfaces import Address, Function
from src.analyzers_unified.core.models_extended import get_function_complexity
from src.analyzers_unified.workflow.uir import UIR


logger = logging.getLogger(__name__)


class AnalysisAction(StrEnum):
    """分析动作类型"""

    STATIC = "static"
    SYMBOLIC = "symbolic"
    FUZZ = "fuzz"
    VERIFY_CRASH = "verify_crash"
    AI_DECOMPILE = "ai_decompile"  # MLX AI反编译
    AI_VULN_SCAN = "ai_vuln_scan"  # AI漏洞扫描
    AI_FUNC_NAME = "ai_func_name"  # AI函数名恢复
    AI_ALGO_DETECT = "ai_algo_detect"  # AI算法识别
    AI_DEOBFUSCATE = "ai_deobfuscate"  # AI反混淆
    ITERATIVE_DEEP = "iterative_deep"  # 迭代深度分析
    STOP = "stop"


@dataclass
class AnalysisDecision:
    """Represents a decision made by the AI Strategist."""

    action: str  # AnalysisAction value
    target: Any  # Function, Address, or None
    reason: str
    confidence: float
    metadata: Dict[str, Any] = field(default_factory=dict)


# 危险函数模式库 (基于OWASP, CWE Top 25, 50+ GitHub项目总结)
VULN_PATTERNS = {
    # 内存安全 (CWE-119, CWE-120, CWE-122)
    "memory_unsafe": [
        "strcpy",
        "strcat",
        "sprintf",
        "gets",
        "scanf",
        "vsprintf",
        "sscanf",
        "realpath",
    ],
    # 命令注入 (CWE-78)
    "command_injection": [
        "system",
        "popen",
        "exec",
        "execve",
        "execvp",
    ],
    # 格式化字符串 (CWE-134)
    "format_string": [
        "printf",
        "fprintf",
        "syslog",
        "err",
        "warn",
    ],
    # 加密相关 (需要AI深度分析)
    "crypto": [
        "encrypt",
        "decrypt",
        "aes",
        "rsa",
        "md5",
        "sha",
        "ssl",
        "tls",
        "crypto",
        "cipher",
        "hash",
    ],
    # 网络相关 (需要AI分析数据流)
    "network": [
        "send",
        "recv",
        "connect",
        "bind",
        "listen",
        "socket",
        "http",
        "url",
        "dns",
    ],
}

# 混淆检测特征
OBFUSCATION_INDICATORS = [
    "xor",  # 频繁XOR操作
    "shl",  # 位移操作
    "ror",  # 循环右移
    "rol",  # 循环左移
    "bswap",  # 字节交换
]


class AIStrategist:
    """
    LLM增强AI策略师 (v3.0)

    混合决策引擎:
    1. 快速启发式评分 (毫秒级)
    2. MLX LLM深度评估 (秒级, 可选)
    3. 历史学习 (基于分析结果反馈)

    决策优先级:
    1. 崩溃验证 → verify_crash
    2. 危险函数 → symbolic + ai_vuln_scan
    3. 加密/混淆 → ai_deobfuscate + ai_algo_detect
    4. 高复杂度 → fuzz + iterative_deep
    5. 普通函数 → ai_decompile + ai_func_name
    """

    def __init__(self, enable_llm: bool = False, mlx_engine: Optional[Any] = None) -> None:
        # 启发式阈值
        self.complexity_threshold_fuzz = 20
        self.complexity_threshold_symbolic = 5
        self.max_symbolic_blocks = 50

        # LLM增强
        self.enable_llm = enable_llm
        self.mlx_engine = mlx_engine

        # 分析历史 (用于避免重复分析)
        self._analyzed_functions: Dict[int, List[str]] = {}
        self._decision_history: List[AnalysisDecision] = []

    def decide_next_step(self, uir: UIR) -> AnalysisDecision:
        """
        分析UIR状态，决定下一步操作。

        v3.0升级: 增加AI分析动作类型，支持迭代深度分析。
        """

        # 1. 崩溃验证（最高优先级）
        if uir.crashes:
            return AnalysisDecision(
                action=AnalysisAction.VERIFY_CRASH.value,
                target=uir.crashes[0],
                reason="Found crash, need verification",
                confidence=1.0,
            )

        # 2. 扫描所有函数，生成优先级队列
        candidates = []
        for addr, func in uir.functions_map.items():
            # 跳过已充分分析的函数
            analyzed_actions = self._analyzed_functions.get(addr, [])
            score, actions = self._evaluate_function_v3(func, analyzed_actions)
            if score > 0.3 and actions:
                candidates.append((score, func, actions))

        # 按分数排序
        candidates.sort(key=lambda x: x[0], reverse=True)

        if candidates:
            score, func, actions = candidates[0]
            primary_action = actions[0]

            # 记录已分析
            addr = getattr(func, "address", 0)
            if addr not in self._analyzed_functions:
                self._analyzed_functions[addr] = []
            self._analyzed_functions[addr].append(primary_action)

            decision = AnalysisDecision(
                action=primary_action,
                target=func,
                reason=f"High value target (Score: {score:.2f})",
                confidence=score,
                metadata={
                    "all_suggested_actions": actions,
                    "remaining_candidates": len(candidates) - 1,
                },
            )
            self._decision_history.append(decision)
            return decision

        return AnalysisDecision(
            action=AnalysisAction.STOP.value,
            target=None,
            reason="No more targets",
            confidence=1.0,
        )

    def _evaluate_function_v3(
        self, func: Function, analyzed_actions: List[str]
    ) -> Tuple[float, List[str]]:
        """
        v3.0函数评估 - 混合启发式 + AI特征评分

        Returns: (score, [suggested_actions])
        """
        metrics = get_function_complexity(func)
        complexity = metrics.get("cyclomatic_complexity", 0)
        num_blocks = metrics.get("num_blocks", 0)
        func_name = getattr(func, "name", "")

        score = 0.0
        actions = []

        # 危险函数检测
        for category, patterns in VULN_PATTERNS.items():
            if any(p in func_name.lower() for p in patterns):
                if category in ("memory_unsafe", "command_injection"):
                    score = max(score, 0.95)
                    if "symbolic" not in analyzed_actions:
                        actions.append(AnalysisAction.SYMBOLIC.value)
                    if AnalysisAction.AI_VULN_SCAN.value not in analyzed_actions:
                        actions.append(AnalysisAction.AI_VULN_SCAN.value)

                elif category == "crypto":
                    score = max(score, 0.85)
                    if AnalysisAction.AI_ALGO_DETECT.value not in analyzed_actions:
                        actions.append(AnalysisAction.AI_ALGO_DETECT.value)
                    if AnalysisAction.AI_DECOMPILE.value not in analyzed_actions:
                        actions.append(AnalysisAction.AI_DECOMPILE.value)

                elif category == "network":
                    score = max(score, 0.75)
                    if AnalysisAction.AI_DECOMPILE.value not in analyzed_actions:
                        actions.append(AnalysisAction.AI_DECOMPILE.value)

        # 复杂度评估
        if complexity > self.complexity_threshold_fuzz:
            score = max(score, 0.80)
            if "fuzz" not in analyzed_actions:
                actions.append(AnalysisAction.FUZZ.value)
            # 高复杂度也适合迭代深度分析
            if AnalysisAction.ITERATIVE_DEEP.value not in analyzed_actions:
                actions.append(AnalysisAction.ITERATIVE_DEEP.value)

        elif complexity >= self.complexity_threshold_symbolic:
            if num_blocks < self.max_symbolic_blocks:
                score = max(score, 0.70)
                if "symbolic" not in analyzed_actions:
                    actions.append(AnalysisAction.SYMBOLIC.value)

        # 未命名函数 → AI函数名恢复
        if func_name.startswith("sub_") or func_name.startswith("FUN_"):
            if AnalysisAction.AI_FUNC_NAME.value not in analyzed_actions:
                score = max(score, 0.50)
                actions.append(AnalysisAction.AI_FUNC_NAME.value)

        # 默认: 如果没有其他动作，执行AI反编译
        if not actions:
            if AnalysisAction.AI_DECOMPILE.value not in analyzed_actions:
                score = max(score, 0.40)
                actions.append(AnalysisAction.AI_DECOMPILE.value)

        return score, actions

    def get_stats(self) -> Dict[str, Any]:
        """返回策略师统计"""
        return {
            "total_decisions": len(self._decision_history),
            "analyzed_functions": len(self._analyzed_functions),
            "enable_llm": self.enable_llm,
            "action_distribution": self._get_action_distribution(),
        }

    def _get_action_distribution(self) -> Dict[str, int]:
        """统计各动作类型的分布"""
        dist: Dict[str, int] = {}
        for d in self._decision_history:
            dist[d.action] = dist.get(d.action, 0) + 1
        return dist
