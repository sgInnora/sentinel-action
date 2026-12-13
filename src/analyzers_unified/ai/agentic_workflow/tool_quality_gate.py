"""
ToolQualityGate — Phase 28.2
工具质量门控系统: 525工具自动评估 + Tier1/2/3分级

CIC共识(5-LLM Phase 28, R11 Sonnet详细设计):
- 5维度评估: 可执行性/输出质量/后端覆盖/性能/可靠性
- 加权公式: 0.30*exec + 0.25*quality + 0.25*backend + 0.10*perf + 0.10*reliability
- Tier1>=0.70, Tier2>=0.40, Tier3<0.40
- KPI: >=100 tools evaluated, >=10 Tier1 production-ready
"""

from __future__ import annotations

import ast
import inspect
import json
import logging
import re
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, StrEnum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ============================================================
# 枚举
# ============================================================


class ToolTier(StrEnum):
    """工具质量等级"""

    TIER1 = "tier1"  # 生产可用
    TIER2 = "tier2"  # 需修复
    TIER3 = "tier3"  # 废弃/stub


class EvalDimension(StrEnum):
    """评估维度"""

    EXECUTABILITY = "executability"
    OUTPUT_QUALITY = "output_quality"
    BACKEND_COVERAGE = "backend_coverage"
    PERFORMANCE = "performance"
    RELIABILITY = "reliability"


class ToolFlag(StrEnum):
    """工具标记"""

    IMPORT_ERROR = "IMPORT_ERROR"
    CRASH = "CRASH"
    TIMEOUT = "TIMEOUT"
    STUB = "STUB"
    MOCK_RETURN = "MOCK_RETURN"
    NO_BACKEND = "NO_BACKEND"
    HARDCODED_RETURN = "HARDCODED_RETURN"
    MISSING_SCHEMA = "MISSING_SCHEMA"
    SLOW = "SLOW"
    FLAKY = "FLAKY"
    PRODUCTION_READY = "PRODUCTION_READY"


# ============================================================
# 权重配置
# ============================================================

DEFAULT_WEIGHTS: Dict[str, float] = {
    EvalDimension.EXECUTABILITY.value: 0.30,
    EvalDimension.OUTPUT_QUALITY.value: 0.25,
    EvalDimension.BACKEND_COVERAGE.value: 0.25,
    EvalDimension.PERFORMANCE.value: 0.10,
    EvalDimension.RELIABILITY.value: 0.10,
}

TIER_THRESHOLDS: Dict[str, float] = {
    ToolTier.TIER1.value: 0.70,
    ToolTier.TIER2.value: 0.40,
}


# ============================================================
# 数据模型
# ============================================================


@dataclass
class DimensionResult:
    """单维度评估结果"""

    dimension: str
    raw_score: float = 0.0
    evidence: Dict[str, Any] = field(default_factory=dict)
    flags: List[str] = field(default_factory=list)
    force_tier: Optional[int] = None  # 强制降级到指定Tier

    def to_dict(self) -> Dict[str, Any]:
        return {
            "dimension": self.dimension,
            "raw_score": round(self.raw_score, 4),
            "evidence": self.evidence,
            "flags": self.flags,
            "force_tier": self.force_tier,
        }


@dataclass
class ToolEvalResult:
    """单工具完整评估结果"""

    tool_name: str
    eval_id: str = ""
    tier: ToolTier = ToolTier.TIER3
    total_score: float = 0.0
    dimension_scores: Dict[str, DimensionResult] = field(default_factory=dict)
    flags: List[str] = field(default_factory=list)
    evaluated_at: str = ""
    evaluation_time_ms: float = 0.0

    def __post_init__(self) -> None:
        if not self.eval_id:
            self.eval_id = f"EVAL-{uuid.uuid4().hex[:8]}"
        if not self.evaluated_at:
            self.evaluated_at = datetime.now(UTC).isoformat(timespec="seconds")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "eval_id": self.eval_id,
            "tier": self.tier.value,
            "total_score": round(self.total_score, 4),
            "dimensions": {k: v.to_dict() for k, v in self.dimension_scores.items()},
            "flags": self.flags,
            "evaluated_at": self.evaluated_at,
            "evaluation_time_ms": round(self.evaluation_time_ms, 2),
        }


@dataclass
class GateReport:
    """门控评估报告"""

    report_id: str = ""
    total_tools: int = 0
    tier1_count: int = 0
    tier2_count: int = 0
    tier3_count: int = 0
    results: List[ToolEvalResult] = field(default_factory=list)
    generated_at: str = ""
    evaluation_time_s: float = 0.0

    def __post_init__(self) -> None:
        if not self.report_id:
            self.report_id = f"GATE-{uuid.uuid4().hex[:8]}"
        if not self.generated_at:
            self.generated_at = datetime.now(UTC).isoformat(timespec="seconds")

    @property
    def tier1_tools(self) -> List[str]:
        return [r.tool_name for r in self.results if r.tier == ToolTier.TIER1]

    @property
    def tier2_tools(self) -> List[str]:
        return [r.tool_name for r in self.results if r.tier == ToolTier.TIER2]

    @property
    def tier3_tools(self) -> List[str]:
        return [r.tool_name for r in self.results if r.tier == ToolTier.TIER3]

    @property
    def tier1_percentage(self) -> float:
        if not self.total_tools:
            return 0.0
        return self.tier1_count / self.total_tools * 100

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_id": self.report_id,
            "total_tools": self.total_tools,
            "tier_distribution": {
                "tier1": self.tier1_count,
                "tier2": self.tier2_count,
                "tier3": self.tier3_count,
            },
            "tier1_percentage": round(self.tier1_percentage, 1),
            "top_tools": [
                r.to_dict()
                for r in sorted(self.results, key=lambda x: x.total_score, reverse=True)[:20]
            ],
            "generated_at": self.generated_at,
            "evaluation_time_s": round(self.evaluation_time_s, 2),
        }


# ============================================================
# Stub检测模式
# ============================================================

STUB_PATTERNS: List[str] = [
    r'return\s+["\'].*(?:mock|stub|TODO|placeholder|dummy).*["\']',
    r'return\s+\{\s*["\']status["\']:\s*["\']ok["\']',
    r"return\s+\[\]",
    r"return\s+\{\}",
    r"return\s+None",
    r"raise\s+NotImplementedError",
    r"pass\s*$",
    r"#\s*TODO.*implement",
    r"#\s*FIXME",
    r"#\s*STUB",
]

BACKEND_IMPORT_PATTERNS: Dict[str, str] = {
    "r2pipe": "radare2",
    "angr": "angr",
    "capstone": "capstone",
    "unicorn": "unicorn",
    "yara": "yara",
    "lief": "lief",
    "frida": "frida",
    "androguard": "androguard",
    "keystone": "keystone",
    "scapy": "scapy",
    "volatility3": "volatility",
    "impacket": "impacket",
    "pwnlib": "pwntools",
    "ropper": "ropper",
}


# ============================================================
# 源码分析器
# ============================================================


class SourceAnalyzer:
    """工具源码静态分析"""

    @staticmethod
    def detect_stubs(source_code: str) -> List[str]:
        """检测stub模式"""
        found = []
        for pattern in STUB_PATTERNS:
            if re.search(pattern, source_code, re.MULTILINE | re.IGNORECASE):
                found.append(pattern)
        return found

    @staticmethod
    def detect_backends(source_code: str) -> Dict[str, bool]:
        """检测后端依赖导入"""
        backends: Dict[str, bool] = {}
        for import_name, backend_name in BACKEND_IMPORT_PATTERNS.items():
            pattern = rf"(?:import\s+{import_name}|from\s+{import_name})"
            has_import = bool(re.search(pattern, source_code, re.MULTILINE))
            # 也检查 _HAS_* 标志
            has_flag = bool(
                re.search(
                    rf"_HAS_{backend_name.upper()}\s*=\s*True",
                    source_code,
                    re.MULTILINE,
                )
            ) or bool(
                re.search(
                    rf"_HAS_{import_name.upper()}\s*=\s*True",
                    source_code,
                    re.MULTILINE,
                )
            )
            backends[backend_name] = has_import or has_flag
        return backends

    @staticmethod
    def count_functions(source_code: str) -> int:
        """统计函数数量"""
        try:
            tree = ast.parse(source_code)
            return sum(
                1
                for node in ast.walk(tree)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            )
        except SyntaxError:
            return 0

    @staticmethod
    def has_error_handling(source_code: str) -> bool:
        """检查是否有异常处理"""
        try:
            tree = ast.parse(source_code)
            return any(isinstance(node, ast.Try) for node in ast.walk(tree))
        except SyntaxError:
            return False

    @staticmethod
    def has_type_annotations(source_code: str) -> bool:
        """检查是否有类型注解"""
        try:
            tree = ast.parse(source_code)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if node.returns is not None:
                        return True
                    for arg in node.args.args:
                        if arg.annotation is not None:
                            return True
        except SyntaxError:
            pass
        return False

    @staticmethod
    def estimate_complexity(source_code: str) -> int:
        """估算代码复杂度(分支数)"""
        try:
            tree = ast.parse(source_code)
            branches = sum(
                1
                for node in ast.walk(tree)
                if isinstance(node, (ast.If, ast.For, ast.While, ast.Try))
            )
            return branches
        except SyntaxError:
            return 0


# ============================================================
# 核心: ToolQualityGate
# ============================================================


class ToolQualityGate:
    """
    工具质量门控系统

    评估525个LangGraph工具的真实可用率，自动分级为:
    - Tier1 (生产可用): score >= 0.70
    - Tier2 (需修复): 0.40 <= score < 0.70
    - Tier3 (废弃): score < 0.40
    """

    def __init__(
        self,
        weights: Optional[Dict[str, float]] = None,
        thresholds: Optional[Dict[str, float]] = None,
        timeout_per_tool: float = 30.0,
    ):
        self.weights = weights or dict(DEFAULT_WEIGHTS)
        self.thresholds = thresholds or dict(TIER_THRESHOLDS)
        self.timeout_per_tool = timeout_per_tool
        self._analyzer = SourceAnalyzer()

    def evaluate_tool(
        self,
        tool_name: str,
        source_code: str,
        tool_func: Optional[Callable] = None,
        invoke_results: Optional[List[Dict]] = None,
    ) -> ToolEvalResult:
        """
        评估单个工具

        Args:
            tool_name: 工具名称
            source_code: 工具源代码
            tool_func: 可选的工具调用函数(用于动态评估)
            invoke_results: 可选的历史调用结果(用于可靠性评估)

        Returns:
            ToolEvalResult with tier classification
        """
        start_time = time.monotonic()
        all_flags: List[str] = []
        force_tier: Optional[int] = None

        # 评估5个维度
        d_exec = self._score_executability(tool_name, source_code, tool_func)
        d_quality = self._score_output_quality(tool_name, source_code, invoke_results)
        d_backend = self._score_backend_coverage(tool_name, source_code)
        d_perf = self._score_performance(tool_name, source_code, invoke_results)
        d_reliability = self._score_reliability(tool_name, invoke_results)

        dimensions = {
            EvalDimension.EXECUTABILITY.value: d_exec,
            EvalDimension.OUTPUT_QUALITY.value: d_quality,
            EvalDimension.BACKEND_COVERAGE.value: d_backend,
            EvalDimension.PERFORMANCE.value: d_perf,
            EvalDimension.RELIABILITY.value: d_reliability,
        }

        # 收集所有flags
        for dim in dimensions.values():
            all_flags.extend(dim.flags)
            if dim.force_tier is not None:
                if force_tier is None or dim.force_tier > force_tier:
                    force_tier = dim.force_tier

        # 加权计算总分
        total_score = sum(
            dimensions[dim].raw_score * self.weights.get(dim, 0.0) for dim in dimensions
        )

        # 分级
        tier = self._classify_tier(total_score, force_tier)

        elapsed_ms = (time.monotonic() - start_time) * 1000

        result = ToolEvalResult(
            tool_name=tool_name,
            tier=tier,
            total_score=total_score,
            dimension_scores=dimensions,
            flags=list(set(all_flags)),
            evaluation_time_ms=elapsed_ms,
        )

        logger.info(
            "Tool evaluated: %s -> %s (%.3f)",
            tool_name,
            tier.value,
            total_score,
        )
        return result

    def evaluate_batch(
        self,
        tools: Dict[str, str],
        tool_funcs: Optional[Dict[str, Callable]] = None,
        invoke_history: Optional[Dict[str, List[Dict]]] = None,
    ) -> GateReport:
        """
        批量评估工具

        Args:
            tools: {tool_name: source_code}
            tool_funcs: {tool_name: callable}
            invoke_history: {tool_name: [invocation_results]}

        Returns:
            GateReport with tier distribution
        """
        start_time = time.monotonic()
        tool_funcs = tool_funcs or {}
        invoke_history = invoke_history or {}
        results: List[ToolEvalResult] = []

        for name, source in tools.items():
            try:
                result = self.evaluate_tool(
                    tool_name=name,
                    source_code=source,
                    tool_func=tool_funcs.get(name),
                    invoke_results=invoke_history.get(name),
                )
                results.append(result)
            except Exception as e:
                logger.error("Failed to evaluate tool %s: %s", name, e)
                results.append(
                    ToolEvalResult(
                        tool_name=name,
                        tier=ToolTier.TIER3,
                        total_score=0.0,
                        flags=[ToolFlag.CRASH.value],
                    )
                )

        elapsed_s = time.monotonic() - start_time

        report = GateReport(
            total_tools=len(results),
            tier1_count=sum(1 for r in results if r.tier == ToolTier.TIER1),
            tier2_count=sum(1 for r in results if r.tier == ToolTier.TIER2),
            tier3_count=sum(1 for r in results if r.tier == ToolTier.TIER3),
            results=results,
            evaluation_time_s=elapsed_s,
        )

        logger.info(
            "Batch evaluation complete: %d tools, T1=%d T2=%d T3=%d",
            report.total_tools,
            report.tier1_count,
            report.tier2_count,
            report.tier3_count,
        )
        return report

    # ============================================================
    # 维度评分方法
    # ============================================================

    def _score_executability(
        self,
        tool_name: str,
        source_code: str,
        tool_func: Optional[Callable],
    ) -> DimensionResult:
        """
        可执行性评分 (0.0-1.0)
        - Schema完整性: 0.20
        - 可导入性: 0.30
        - 异常处理: 0.20
        - 类型注解: 0.15
        - 代码量: 0.15
        """
        score = 0.0
        evidence: Dict[str, Any] = {}

        # Schema检查: 函数是否有docstring和参数
        func_count = self._analyzer.count_functions(source_code)
        evidence["function_count"] = func_count
        if func_count > 0:
            score += 0.10
        if func_count >= 3:
            score += 0.10

        # 可导入性检查
        if tool_func is not None:
            score += 0.30
            evidence["importable"] = True
        else:
            # 静态检查: 是否有SyntaxError
            try:
                ast.parse(source_code)
                score += 0.15  # 至少能parse
                evidence["parseable"] = True
            except SyntaxError:
                evidence["parseable"] = False

        # 异常处理
        has_try = self._analyzer.has_error_handling(source_code)
        evidence["has_error_handling"] = has_try
        if has_try:
            score += 0.20

        # 类型注解
        has_types = self._analyzer.has_type_annotations(source_code)
        evidence["has_type_annotations"] = has_types
        if has_types:
            score += 0.15

        # 代码量 (太少=可能是stub)
        lines = len(source_code.strip().splitlines())
        evidence["line_count"] = lines
        if lines >= 50:
            score += 0.15
        elif lines >= 20:
            score += 0.08

        flags = []
        if not evidence.get("parseable", True):
            flags.append(ToolFlag.CRASH.value)

        return DimensionResult(
            dimension=EvalDimension.EXECUTABILITY.value,
            raw_score=min(score, 1.0),
            evidence=evidence,
            flags=flags,
        )

    def _score_output_quality(
        self,
        tool_name: str,
        source_code: str,
        invoke_results: Optional[List[Dict]],
    ) -> DimensionResult:
        """
        输出质量评分 (0.0-1.0)
        - 非空返回: 0.30
        - 结构化输出: 0.30
        - 内容丰富度: 0.20
        - 一致性: 0.20
        """
        score = 0.0
        evidence: Dict[str, Any] = {}
        flags: List[str] = []

        # Stub检测
        stubs = self._analyzer.detect_stubs(source_code)
        evidence["stub_patterns_found"] = len(stubs)
        if stubs:
            flags.append(ToolFlag.STUB.value)
            if any("mock" in s or "stub" in s for s in stubs):
                flags.append(ToolFlag.MOCK_RETURN.value)
                return DimensionResult(
                    dimension=EvalDimension.OUTPUT_QUALITY.value,
                    raw_score=0.0,
                    evidence=evidence,
                    flags=flags,
                    force_tier=3,
                )

        # 基于源码的静态分析
        has_dict_return = bool(re.search(r"return\s+\{", source_code, re.MULTILINE))
        has_list_return = bool(re.search(r"return\s+\[", source_code, re.MULTILINE))
        evidence["has_structured_return"] = has_dict_return or has_list_return
        if has_dict_return or has_list_return:
            score += 0.30

        # 基于历史调用结果
        if invoke_results:
            non_empty = sum(
                1 for r in invoke_results if r and r.get("content") not in (None, "", "null", "{}")
            )
            evidence["non_empty_results"] = non_empty
            evidence["total_invocations"] = len(invoke_results)
            if non_empty > 0:
                ratio = non_empty / len(invoke_results)
                score += 0.30 * ratio

                # 内容丰富度: 平均输出长度
                avg_len = sum(
                    len(str(r.get("content", ""))) for r in invoke_results if r.get("content")
                ) / max(non_empty, 1)
                evidence["avg_output_length"] = round(avg_len)
                if avg_len > 100:
                    score += 0.20
                elif avg_len > 20:
                    score += 0.10

                # 一致性: 输出格式是否稳定
                types_seen = set(
                    type(r.get("content")).__name__
                    for r in invoke_results
                    if r.get("content") is not None
                )
                evidence["output_types"] = list(types_seen)
                if len(types_seen) <= 2:
                    score += 0.20
        else:
            # 无历史数据, 基于代码判断
            complexity = self._analyzer.estimate_complexity(source_code)
            evidence["code_complexity"] = complexity
            if complexity >= 5:
                score += 0.20

        return DimensionResult(
            dimension=EvalDimension.OUTPUT_QUALITY.value,
            raw_score=min(score, 1.0),
            evidence=evidence,
            flags=flags,
        )

    def _score_backend_coverage(
        self,
        tool_name: str,
        source_code: str,
    ) -> DimensionResult:
        """
        后端覆盖评分 (0.0-1.0)
        - 真实后端导入: 0.40
        - 非stub实现: 0.30
        - _HAS_* 条件检查: 0.15
        - 多后端集成: 0.15
        """
        score = 0.0
        evidence: Dict[str, Any] = {}
        flags: List[str] = []

        # Stub检测 (更严格)
        stub_indicators = [
            r'return\s+["\'].*(?:mock|stub|TODO|placeholder).*["\']',
            r"raise\s+NotImplementedError",
        ]
        is_stub = any(
            re.search(p, source_code, re.MULTILINE | re.IGNORECASE) for p in stub_indicators
        )
        if is_stub:
            flags.append(ToolFlag.STUB.value)
            return DimensionResult(
                dimension=EvalDimension.BACKEND_COVERAGE.value,
                raw_score=0.0,
                evidence={"is_stub": True},
                flags=flags,
                force_tier=3,
            )

        # 后端导入检测
        backends = self._analyzer.detect_backends(source_code)
        active_backends = [b for b, has in backends.items() if has]
        evidence["detected_backends"] = active_backends
        evidence["backend_count"] = len(active_backends)

        if active_backends:
            score += 0.40
            if len(active_backends) >= 2:
                score += 0.15  # 多后端集成
        else:
            # 检查是否是纯Python计算工具(不需要后端)
            has_subprocess = bool(re.search(r"subprocess\.|os\.popen\(", source_code))
            if has_subprocess:
                score += 0.20
                evidence["uses_subprocess"] = True

        # _HAS_* 条件检查 (优雅降级)
        has_flags = re.findall(r"_HAS_(\w+)\s*=", source_code, re.MULTILINE)
        evidence["has_flags"] = has_flags
        if has_flags:
            score += 0.15

        # 非stub实现: 代码复杂度
        complexity = self._analyzer.estimate_complexity(source_code)
        evidence["complexity"] = complexity
        if complexity >= 10:
            score += 0.30
        elif complexity >= 5:
            score += 0.15
        elif complexity >= 2:
            score += 0.05

        return DimensionResult(
            dimension=EvalDimension.BACKEND_COVERAGE.value,
            raw_score=min(score, 1.0),
            evidence=evidence,
            flags=flags,
        )

    def _score_performance(
        self,
        tool_name: str,
        source_code: str,
        invoke_results: Optional[List[Dict]],
    ) -> DimensionResult:
        """
        性能评分 (0.0-1.0)
        基于历史调用延迟和代码特征
        """
        score = 0.5  # 默认中等
        evidence: Dict[str, Any] = {}
        flags: List[str] = []

        if invoke_results:
            latencies = [r.get("latency_ms", 0) for r in invoke_results if r.get("latency_ms")]
            if latencies:
                avg_lat = sum(latencies) / len(latencies)
                p95_lat = sorted(latencies)[int(len(latencies) * 0.95)]
                evidence["avg_latency_ms"] = round(avg_lat, 2)
                evidence["p95_latency_ms"] = round(p95_lat, 2)
                evidence["sample_count"] = len(latencies)

                if p95_lat <= 1000:
                    score = 1.0
                elif p95_lat <= 5000:
                    score = 0.7
                elif p95_lat <= 30000:
                    score = 0.4
                else:
                    score = 0.1
                    flags.append(ToolFlag.SLOW.value)
        else:
            # 静态估算: 代码中是否有昂贵操作
            has_loop = bool(re.search(r"\bfor\b.*\bfor\b", source_code))
            has_sleep = bool(re.search(r"time\.sleep\(", source_code))
            if has_loop:
                score = 0.4
            if has_sleep:
                score = max(score - 0.2, 0.0)
                flags.append(ToolFlag.SLOW.value)

        return DimensionResult(
            dimension=EvalDimension.PERFORMANCE.value,
            raw_score=min(max(score, 0.0), 1.0),
            evidence=evidence,
            flags=flags,
        )

    def _score_reliability(
        self,
        tool_name: str,
        invoke_results: Optional[List[Dict]],
    ) -> DimensionResult:
        """
        可靠性评分 (0.0-1.0)
        基于历史调用成功率
        """
        score = 0.5  # 默认中等(无数据)
        evidence: Dict[str, Any] = {}
        flags: List[str] = []

        if invoke_results and len(invoke_results) >= 3:
            successes = sum(
                1 for r in invoke_results if r.get("status") == "success" or r.get("error") is None
            )
            total = len(invoke_results)
            success_rate = successes / total
            evidence["success_rate"] = round(success_rate, 3)
            evidence["total_invocations"] = total
            evidence["successes"] = successes

            score = success_rate
            if success_rate < 0.8:
                flags.append(ToolFlag.FLAKY.value)
        elif invoke_results:
            evidence["insufficient_data"] = True
            evidence["total_invocations"] = len(invoke_results)

        return DimensionResult(
            dimension=EvalDimension.RELIABILITY.value,
            raw_score=min(max(score, 0.0), 1.0),
            evidence=evidence,
            flags=flags,
        )

    # ============================================================
    # 辅助方法
    # ============================================================

    def _classify_tier(self, total_score: float, force_tier: Optional[int]) -> ToolTier:
        """根据总分和强制降级确定Tier"""
        if force_tier == 3:
            return ToolTier.TIER3

        if total_score >= self.thresholds[ToolTier.TIER1.value]:
            if force_tier == 2:
                return ToolTier.TIER2
            return ToolTier.TIER1
        if total_score >= self.thresholds[ToolTier.TIER2.value]:
            return ToolTier.TIER2
        return ToolTier.TIER3

    def export_report(self, report: GateReport, output_path: str) -> str:
        """导出报告为JSON"""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report.to_dict(), f, indent=2, ensure_ascii=False)
        logger.info("Report exported to %s", path)
        return str(path)

    @staticmethod
    def load_tool_sources(tools_dir: str, pattern: str = "tools_*.py") -> Dict[str, str]:
        """从目录加载工具源码"""
        result: Dict[str, str] = {}
        tools_path = Path(tools_dir)
        if not tools_path.exists():
            return result

        for py_file in tools_path.glob(pattern):
            tool_name = py_file.stem
            try:
                result[tool_name] = py_file.read_text(encoding="utf-8")
            except Exception as e:
                logger.warning("Failed to read %s: %s", py_file, e)
        return result
