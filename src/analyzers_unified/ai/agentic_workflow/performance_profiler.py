"""
PerformanceProfiler — Phase 27.1
工具性能分析: 瓶颈识别 + 优化建议 + 基准测试

CIC共识(3-LLM 10轮):
- 4种瓶颈类型(CPU/IO/Memory/Network)
- Profiling + Metrics + Bottleneck检测
- 与ConcurrentToolNode/ArtifactRegistry集成
- 自动优化建议生成
"""

from __future__ import annotations

import json
import statistics
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Tuple


# ============================================================
# 枚举
# ============================================================


class BottleneckType(StrEnum):
    CPU = "cpu"
    IO = "io"
    MEMORY = "memory"
    NETWORK = "network"


class MetricUnit(StrEnum):
    PERCENT = "percent"
    MEGABYTES = "mb"
    MILLISECONDS = "ms"
    COUNT = "count"
    BYTES_PER_SEC = "bytes_per_sec"


class ProfileLevel(StrEnum):
    BASIC = "basic"
    DETAILED = "detailed"
    FULL = "full"


class OptimizationPriority(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# ============================================================
# 数据模型
# ============================================================


@dataclass
class PerformanceMetric:
    name: str = ""
    value: float = 0.0
    unit: MetricUnit = MetricUnit.MILLISECONDS
    timestamp: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.timestamp:
            self.timestamp = datetime.now(UTC).isoformat(timespec="seconds")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "value": self.value,
            "unit": self.unit.value,
            "timestamp": self.timestamp,
            "metadata": self.metadata,
        }


@dataclass
class Bottleneck:
    bottleneck_type: BottleneckType = BottleneckType.CPU
    location: str = ""
    severity: float = 0.0
    description: str = ""
    metrics: List[PerformanceMetric] = field(default_factory=list)

    @property
    def priority(self) -> OptimizationPriority:
        if self.severity >= 0.8:
            return OptimizationPriority.CRITICAL
        if self.severity >= 0.6:
            return OptimizationPriority.HIGH
        if self.severity >= 0.3:
            return OptimizationPriority.MEDIUM
        return OptimizationPriority.LOW

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.bottleneck_type.value,
            "location": self.location,
            "severity": self.severity,
            "priority": self.priority.value,
            "description": self.description,
            "metrics": [m.to_dict() for m in self.metrics],
        }


@dataclass
class OptimizationSuggestion:
    title: str = ""
    description: str = ""
    priority: OptimizationPriority = OptimizationPriority.MEDIUM
    estimated_improvement: str = ""
    bottleneck_ref: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "title": self.title,
            "description": self.description,
            "priority": self.priority.value,
            "estimated_improvement": self.estimated_improvement,
            "bottleneck_ref": self.bottleneck_ref,
        }


@dataclass
class ToolProfile:
    tool_name: str = ""
    execution_times: List[float] = field(default_factory=list)
    memory_samples: List[float] = field(default_factory=list)
    call_count: int = 0
    error_count: int = 0
    bottlenecks: List[Bottleneck] = field(default_factory=list)
    suggestions: List[OptimizationSuggestion] = field(default_factory=list)

    @property
    def avg_time(self) -> float:
        if not self.execution_times:
            return 0.0
        return statistics.mean(self.execution_times)

    @property
    def p95_time(self) -> float:
        if len(self.execution_times) < 2:
            return self.avg_time
        sorted_times = sorted(self.execution_times)
        idx = int(len(sorted_times) * 0.95)
        return sorted_times[min(idx, len(sorted_times) - 1)]

    @property
    def max_memory(self) -> float:
        if not self.memory_samples:
            return 0.0
        return max(self.memory_samples)

    @property
    def error_rate(self) -> float:
        if self.call_count == 0:
            return 0.0
        return self.error_count / self.call_count

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "call_count": self.call_count,
            "error_count": self.error_count,
            "error_rate": round(self.error_rate, 4),
            "avg_time_ms": round(self.avg_time, 2),
            "p95_time_ms": round(self.p95_time, 2),
            "max_memory_mb": round(self.max_memory, 2),
            "bottleneck_count": len(self.bottlenecks),
            "suggestion_count": len(self.suggestions),
        }

    @property
    def summary(self) -> str:
        return (
            f"{self.tool_name}: {self.call_count} calls, "
            f"avg={self.avg_time:.1f}ms, p95={self.p95_time:.1f}ms, "
            f"mem={self.max_memory:.1f}MB"
        )


@dataclass
class BenchmarkResult:
    benchmark_id: str = ""
    tool_name: str = ""
    iterations: int = 0
    total_time: float = 0.0
    avg_time: float = 0.0
    min_time: float = 0.0
    max_time: float = 0.0
    std_dev: float = 0.0
    throughput: float = 0.0
    passed: bool = True
    threshold_ms: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.benchmark_id:
            self.benchmark_id = f"BENCH-{uuid.uuid4().hex[:8].upper()}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "benchmark_id": self.benchmark_id,
            "tool_name": self.tool_name,
            "iterations": self.iterations,
            "total_time_ms": round(self.total_time, 2),
            "avg_time_ms": round(self.avg_time, 2),
            "min_time_ms": round(self.min_time, 2),
            "max_time_ms": round(self.max_time, 2),
            "std_dev_ms": round(self.std_dev, 2),
            "throughput_ops_sec": round(self.throughput, 2),
            "passed": self.passed,
            "threshold_ms": self.threshold_ms,
        }


@dataclass
class ProfileReport:
    report_id: str = ""
    profiles: List[ToolProfile] = field(default_factory=list)
    benchmarks: List[BenchmarkResult] = field(default_factory=list)
    total_bottlenecks: int = 0
    total_suggestions: int = 0
    created_at: str = ""

    def __post_init__(self) -> None:
        if not self.report_id:
            self.report_id = f"PROF-{uuid.uuid4().hex[:8].upper()}"
        if not self.created_at:
            self.created_at = datetime.now(UTC).isoformat(timespec="seconds")

    @property
    def summary(self) -> str:
        return (
            f"[{self.report_id}] {len(self.profiles)} tools profiled, "
            f"{self.total_bottlenecks} bottlenecks, "
            f"{self.total_suggestions} suggestions"
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_id": self.report_id,
            "tool_count": len(self.profiles),
            "benchmark_count": len(self.benchmarks),
            "total_bottlenecks": self.total_bottlenecks,
            "total_suggestions": self.total_suggestions,
            "profiles": [p.to_dict() for p in self.profiles],
            "benchmarks": [b.to_dict() for b in self.benchmarks],
            "created_at": self.created_at,
        }


# ============================================================
# PerformanceProfiler
# ============================================================


class PerformanceProfiler:
    """工具性能分析器"""

    # 性能阈值
    DEFAULT_THRESHOLDS = {
        "slow_tool_ms": 5000,
        "high_memory_mb": 500,
        "high_error_rate": 0.1,
        "max_p95_ms": 10000,
    }

    def __init__(self, thresholds: Optional[Dict[str, float]] = None) -> None:
        self._profiles: Dict[str, ToolProfile] = {}
        self._thresholds = {**self.DEFAULT_THRESHOLDS}
        if thresholds:
            self._thresholds.update(thresholds)

    def record_execution(
        self,
        tool_name: str,
        execution_time_ms: float,
        memory_mb: float = 0.0,
        success: bool = True,
    ) -> None:
        """记录工具执行数据"""
        if tool_name not in self._profiles:
            self._profiles[tool_name] = ToolProfile(tool_name=tool_name)
        profile = self._profiles[tool_name]
        profile.execution_times.append(execution_time_ms)
        if memory_mb > 0:
            profile.memory_samples.append(memory_mb)
        profile.call_count += 1
        if not success:
            profile.error_count += 1

    def profile_function(
        self,
        tool_name: str,
        func: Callable,
        *args: Any,
        **kwargs: Any,
    ) -> Tuple[Any, float]:
        """Profile一个函数调用"""
        start = time.perf_counter()
        try:
            result = func(*args, **kwargs)
            elapsed = (time.perf_counter() - start) * 1000
            self.record_execution(tool_name, elapsed, success=True)
            return result, elapsed
        except Exception as e:
            elapsed = (time.perf_counter() - start) * 1000
            self.record_execution(tool_name, elapsed, success=False)
            raise

    def analyze(self) -> ProfileReport:
        """分析所有profile数据,生成报告"""
        report = ProfileReport()

        for profile in self._profiles.values():
            self._detect_bottlenecks(profile)
            self._generate_suggestions(profile)
            report.profiles.append(profile)
            report.total_bottlenecks += len(profile.bottlenecks)
            report.total_suggestions += len(profile.suggestions)

        report.profiles.sort(key=lambda p: p.avg_time, reverse=True)
        return report

    def benchmark(
        self,
        tool_name: str,
        func: Callable,
        iterations: int = 10,
        threshold_ms: float = 0.0,
        *args: Any,
        **kwargs: Any,
    ) -> BenchmarkResult:
        """对工具进行基准测试"""
        times: List[float] = []

        for _ in range(iterations):
            start = time.perf_counter()
            try:
                func(*args, **kwargs)
            except Exception:
                pass
            elapsed = (time.perf_counter() - start) * 1000
            times.append(elapsed)

        total = sum(times)
        avg = statistics.mean(times)
        std = statistics.stdev(times) if len(times) > 1 else 0.0

        result = BenchmarkResult(
            tool_name=tool_name,
            iterations=iterations,
            total_time=total,
            avg_time=avg,
            min_time=min(times),
            max_time=max(times),
            std_dev=std,
            throughput=(iterations / total * 1000) if total > 0 else 0,
            threshold_ms=threshold_ms,
            passed=(avg <= threshold_ms) if threshold_ms > 0 else True,
        )
        return result

    def get_top_slow(self, n: int = 10) -> List[ToolProfile]:
        """获取最慢的N个工具"""
        profiles = list(self._profiles.values())
        profiles.sort(key=lambda p: p.avg_time, reverse=True)
        return profiles[:n]

    def get_high_memory(self, n: int = 10) -> List[ToolProfile]:
        """获取内存占用最高的N个工具"""
        profiles = [p for p in self._profiles.values() if p.memory_samples]
        profiles.sort(key=lambda p: p.max_memory, reverse=True)
        return profiles[:n]

    def get_error_prone(self, min_rate: float = 0.05) -> List[ToolProfile]:
        """获取高错误率工具"""
        return [
            p for p in self._profiles.values() if p.error_rate >= min_rate and p.call_count >= 3
        ]

    def get_statistics(self) -> Dict[str, Any]:
        """获取整体统计"""
        if not self._profiles:
            return {"total_tools": 0}

        all_times = []
        for p in self._profiles.values():
            all_times.extend(p.execution_times)

        return {
            "total_tools": len(self._profiles),
            "total_calls": sum(p.call_count for p in self._profiles.values()),
            "total_errors": sum(p.error_count for p in self._profiles.values()),
            "global_avg_ms": round(statistics.mean(all_times), 2) if all_times else 0,
            "global_p95_ms": round(
                (
                    sorted(all_times)[int(len(all_times) * 0.95)]
                    if len(all_times) >= 2
                    else (all_times[0] if all_times else 0)
                ),
                2,
            ),
            "tools_with_bottlenecks": sum(1 for p in self._profiles.values() if p.bottlenecks),
        }

    def export_json(self, output_path: str) -> str:
        """导出分析结果为JSON"""
        report = self.analyze()
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report.to_dict(), f, indent=2, ensure_ascii=False)
        return output_path

    def reset(self) -> None:
        """重置所有profile数据"""
        self._profiles.clear()

    def _detect_bottlenecks(self, profile: ToolProfile) -> None:
        """检测瓶颈"""
        profile.bottlenecks.clear()

        if profile.avg_time > self._thresholds["slow_tool_ms"]:
            profile.bottlenecks.append(
                Bottleneck(
                    bottleneck_type=BottleneckType.CPU,
                    location=profile.tool_name,
                    severity=min(profile.avg_time / self._thresholds["max_p95_ms"], 1.0),
                    description=(
                        f"Average execution time {profile.avg_time:.0f}ms "
                        f"exceeds threshold {self._thresholds['slow_tool_ms']}ms"
                    ),
                    metrics=[
                        PerformanceMetric(
                            name="avg_time",
                            value=profile.avg_time,
                            unit=MetricUnit.MILLISECONDS,
                        )
                    ],
                )
            )

        if profile.max_memory > self._thresholds["high_memory_mb"]:
            profile.bottlenecks.append(
                Bottleneck(
                    bottleneck_type=BottleneckType.MEMORY,
                    location=profile.tool_name,
                    severity=min(profile.max_memory / 2000, 1.0),
                    description=(
                        f"Peak memory {profile.max_memory:.0f}MB "
                        f"exceeds threshold {self._thresholds['high_memory_mb']}MB"
                    ),
                    metrics=[
                        PerformanceMetric(
                            name="max_memory",
                            value=profile.max_memory,
                            unit=MetricUnit.MEGABYTES,
                        )
                    ],
                )
            )

        if profile.error_rate > self._thresholds["high_error_rate"]:
            profile.bottlenecks.append(
                Bottleneck(
                    bottleneck_type=BottleneckType.IO,
                    location=profile.tool_name,
                    severity=min(profile.error_rate * 2, 1.0),
                    description=(
                        f"Error rate {profile.error_rate:.1%} "
                        f"exceeds threshold {self._thresholds['high_error_rate']:.1%}"
                    ),
                )
            )

        if profile.p95_time > self._thresholds["max_p95_ms"]:
            profile.bottlenecks.append(
                Bottleneck(
                    bottleneck_type=BottleneckType.CPU,
                    location=profile.tool_name,
                    severity=min(profile.p95_time / (self._thresholds["max_p95_ms"] * 2), 1.0),
                    description=(
                        f"P95 latency {profile.p95_time:.0f}ms "
                        f"exceeds threshold {self._thresholds['max_p95_ms']}ms"
                    ),
                )
            )

    def _generate_suggestions(self, profile: ToolProfile) -> None:
        """生成优化建议"""
        profile.suggestions.clear()

        for bn in profile.bottlenecks:
            if bn.bottleneck_type == BottleneckType.CPU:
                profile.suggestions.append(
                    OptimizationSuggestion(
                        title=f"Optimize {profile.tool_name} execution",
                        description=(
                            "Consider caching results, reducing redundant computation, "
                            "or parallelizing subtasks with asyncio.gather"
                        ),
                        priority=bn.priority,
                        estimated_improvement="30-50% latency reduction",
                        bottleneck_ref=bn.location,
                    )
                )
            elif bn.bottleneck_type == BottleneckType.MEMORY:
                profile.suggestions.append(
                    OptimizationSuggestion(
                        title=f"Reduce memory for {profile.tool_name}",
                        description=(
                            "Use streaming/chunked processing, reduce data copies, "
                            "or implement memory-mapped file access"
                        ),
                        priority=bn.priority,
                        estimated_improvement="40-60% memory reduction",
                        bottleneck_ref=bn.location,
                    )
                )
            elif bn.bottleneck_type == BottleneckType.IO:
                profile.suggestions.append(
                    OptimizationSuggestion(
                        title=f"Improve reliability for {profile.tool_name}",
                        description=(
                            "Add retry logic with exponential backoff, "
                            "implement circuit breaker pattern, "
                            "or add input validation"
                        ),
                        priority=bn.priority,
                        estimated_improvement="50-80% error reduction",
                        bottleneck_ref=bn.location,
                    )
                )


# ============================================================
# 便捷函数
# ============================================================


def create_profiler(
    thresholds: Optional[Dict[str, float]] = None,
) -> PerformanceProfiler:
    """创建性能分析器"""
    return PerformanceProfiler(thresholds)


def profile_tool(
    tool_name: str,
    func: Callable,
    *args: Any,
    **kwargs: Any,
) -> Tuple[Any, float]:
    """快速profile一个工具"""
    profiler = PerformanceProfiler()
    return profiler.profile_function(tool_name, func, *args, **kwargs)


def benchmark_tool(
    tool_name: str,
    func: Callable,
    iterations: int = 10,
    threshold_ms: float = 0.0,
) -> BenchmarkResult:
    """快速基准测试"""
    profiler = PerformanceProfiler()
    return profiler.benchmark(tool_name, func, iterations, threshold_ms)
