"""
Prometheus运行时指标导出器 (iter61 R2-20)
=========================================

将Agent工作流运行时指标导出为 Prometheus text exposition format.
不依赖 prometheus_client 库,直接生成 text/plain 格式.

集成:
- ToolPerformanceTracker: 工具执行时间/内存
- ToolCircuitBreaker: 熔断器状态
- LLMOutputGuard: 注入检测统计

用法:
    from .metrics_exporter import MetricsExporter
    text = MetricsExporter.export_prometheus()
    # 或通过 FastAPI 端点:
    # @app.get("/metrics")
    # def metrics(): return PlainTextResponse(MetricsExporter.export_prometheus())
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional


class MetricsExporter:
    """Prometheus text format 指标导出器"""

    @classmethod
    def export_prometheus(cls) -> str:
        """导出所有指标为 Prometheus text exposition format

        Returns:
            text/plain 格式的指标文本
        """
        lines: List[str] = []
        lines.append("# Innora-Sentinel Agent Workflow Metrics")
        lines.append(f"# Generated at {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")
        lines.append("")

        cls._export_tool_performance(lines)
        cls._export_circuit_breaker(lines)
        cls._export_injection_guard(lines)

        return "\n".join(lines) + "\n"

    @classmethod
    def _export_tool_performance(cls, lines: List[str]) -> None:
        """导出工具性能指标"""
        try:
            from .tool_output import ToolPerformanceTracker

            tracker = ToolPerformanceTracker()
            all_stats = tracker.get_all_stats()
        except Exception:
            return

        if not all_stats:
            return

        # sentinel_tool_duration_seconds
        lines.append("# HELP sentinel_tool_duration_seconds Tool execution duration in seconds")
        lines.append("# TYPE sentinel_tool_duration_seconds gauge")
        for tool_name, stats in sorted(all_stats.items()):
            avg = stats.get("avg_seconds", 0)
            lines.append(
                f'sentinel_tool_duration_seconds{{tool="{tool_name}",quantile="avg"}} {avg:.6f}'
            )
            p95 = stats.get("p95_seconds", 0)
            lines.append(
                f'sentinel_tool_duration_seconds{{tool="{tool_name}",quantile="p95"}} {p95:.6f}'
            )

        # sentinel_tool_invocations_total
        lines.append("")
        lines.append("# HELP sentinel_tool_invocations_total Total tool invocations")
        lines.append("# TYPE sentinel_tool_invocations_total counter")
        for tool_name, stats in sorted(all_stats.items()):
            count = stats.get("count", 0)
            lines.append(f'sentinel_tool_invocations_total{{tool="{tool_name}"}} {count}')

        # sentinel_tool_memory_mb
        lines.append("")
        lines.append("# HELP sentinel_tool_memory_mb Tool memory usage in MB")
        lines.append("# TYPE sentinel_tool_memory_mb gauge")
        for tool_name, stats in sorted(all_stats.items()):
            max_mem = stats.get("max_memory_mb", 0)
            if max_mem > 0:
                lines.append(
                    f'sentinel_tool_memory_mb{{tool="{tool_name}",quantile="max"}} {max_mem:.2f}'
                )

        lines.append("")

    @classmethod
    def _export_circuit_breaker(cls, lines: List[str]) -> None:
        """导出熔断器指标"""
        try:
            from .tool_output import ToolCircuitBreaker

            cb = ToolCircuitBreaker()
            all_status = cb.get_all_status()
        except Exception:
            return

        if not all_status:
            return

        _STATE_MAP = {"closed": 0, "open": 1, "half_open": 2}

        # sentinel_circuit_breaker_state
        lines.append(
            "# HELP sentinel_circuit_breaker_state Circuit breaker state (0=closed, 1=open, 2=half_open)"
        )
        lines.append("# TYPE sentinel_circuit_breaker_state gauge")
        for tool_name, status in sorted(all_status.items()):
            state_val = _STATE_MAP.get(status["state"], -1)
            lines.append(f'sentinel_circuit_breaker_state{{tool="{tool_name}"}} {state_val}')

        # sentinel_circuit_breaker_trips_total
        lines.append("")
        lines.append("# HELP sentinel_circuit_breaker_trips_total Total circuit breaker trips")
        lines.append("# TYPE sentinel_circuit_breaker_trips_total counter")
        for tool_name, status in sorted(all_status.items()):
            trips = status.get("total_trips", 0)
            lines.append(f'sentinel_circuit_breaker_trips_total{{tool="{tool_name}"}} {trips}')

        # sentinel_circuit_breaker_failures
        lines.append("")
        lines.append("# HELP sentinel_circuit_breaker_failures Current consecutive failures")
        lines.append("# TYPE sentinel_circuit_breaker_failures gauge")
        for tool_name, status in sorted(all_status.items()):
            failures = status.get("failures", 0)
            lines.append(f'sentinel_circuit_breaker_failures{{tool="{tool_name}"}} {failures}')

        lines.append("")

    @classmethod
    def _export_injection_guard(cls, lines: List[str]) -> None:
        """导出LLM注入防护指标"""
        try:
            from .tool_output import LLMOutputGuard

            injection_log = LLMOutputGuard.get_injection_log()
        except Exception:
            return

        # sentinel_injection_detections_total
        lines.append(
            "# HELP sentinel_injection_detections_total Total injection pattern detections"
        )
        lines.append("# TYPE sentinel_injection_detections_total counter")
        lines.append(f"sentinel_injection_detections_total {len(injection_log)}")
        lines.append("")

    @classmethod
    def get_metrics_dict(cls) -> Dict[str, Any]:
        """获取结构化指标字典(用于JSON API)"""
        result: Dict[str, Any] = {"timestamp": time.time()}

        try:
            from .tool_output import ToolPerformanceTracker

            tracker = ToolPerformanceTracker()
            result["tool_performance"] = tracker.get_all_stats()
        except Exception:
            result["tool_performance"] = {}

        try:
            from .tool_output import ToolCircuitBreaker

            cb = ToolCircuitBreaker()
            result["circuit_breakers"] = cb.get_all_status()
            result["open_breakers"] = cb.get_open_breakers()
        except Exception:
            result["circuit_breakers"] = {}
            result["open_breakers"] = []

        try:
            from .tool_output import LLMOutputGuard

            result["injection_detections"] = len(LLMOutputGuard.get_injection_log())
        except Exception:
            result["injection_detections"] = 0

        return result
