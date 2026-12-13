#!/usr/bin/env python3

"""
模型性能评估引擎 v0.4.0

提供模型性能评估、基准测试和成本追踪功能。

作者: Claude
日期: 2026-02-17
版本: 0.4.0-beta
"""

import json
import logging
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional


logger = logging.getLogger("model_evaluator")


@dataclass
class ModelMetrics:
    """模型指标"""

    model_id: str
    total_requests: int = 0
    successful_requests: int = 0
    failed_requests: int = 0
    total_latency: float = 0.0
    min_latency: float = float("inf")
    max_latency: float = 0.0
    total_tokens: int = 0
    total_cost: float = 0.0

    @property
    def success_rate(self) -> float:
        if self.total_requests == 0:
            return 0.0
        return self.successful_requests / self.total_requests

    @property
    def avg_latency(self) -> float:
        if self.total_requests == 0:
            return 0.0
        return self.total_latency / self.total_requests


@dataclass
class BenchmarkResult:
    """基准测试结果"""

    model_id: str
    test_name: str
    timestamp: float
    latency: float
    success: bool
    tokens: int
    error: Optional[str] = None


class ModelEvaluator:
    """
    模型性能评估器

    功能：
    - 实时性能追踪
    - 基准测试
    - 成本分析
    - 模型对比
    """

    def __init__(self, window_size: int = 1000) -> None:
        """
        初始化评估器

        Args:
            window_size: 滑动窗口大小
        """
        self.window_size = window_size
        self._metrics: Dict[str, ModelMetrics] = {}
        self._benchmarks: deque = deque(maxlen=100)
        self._cost_per_1k: Dict[str, float] = {
            "mlx-qwen3-32b-abliterated": 0.0,
            "nas-kimi-k2": 0.0,
            "nas-qwen3-coder": 0.0,
            "nas-deepseek-v3": 0.0,
            "nas-glm-5": 0.0,
            "cloud-gpt-4o": 10.0,
            "cloud-claude-sonnet": 15.0,
        }

    def record_request(
        self,
        model_id: str,
        latency: float,
        success: bool,
        tokens: int = 0,
        cost: Optional[float] = None,
    ):
        """记录请求"""
        if model_id not in self._metrics:
            self._metrics[model_id] = ModelMetrics(model_id=model_id)

        m = self._metrics[model_id]
        m.total_requests += 1

        if success:
            m.successful_requests += 1
        else:
            m.failed_requests += 1

        m.total_latency += latency
        m.min_latency = min(m.min_latency, latency)
        m.max_latency = max(m.max_latency, latency)
        m.total_tokens += tokens

        # 计算成本
        if cost is not None:
            m.total_cost += cost
        elif tokens > 0:
            m.total_cost += (tokens / 1000) * self._cost_per_1k.get(model_id, 0)

    def get_metrics(self, model_id: str) -> Optional[ModelMetrics]:
        """获取模型指标"""
        return self._metrics.get(model_id)

    def get_all_metrics(self) -> Dict[str, ModelMetrics]:
        """获取所有模型指标"""
        return self._metrics.copy()

    def get_leaderboard(self, metric: str = "success_rate") -> List[tuple]:
        """
        获取排行榜

        Args:
            metric: 指标 (success_rate, avg_latency, cost_efficiency)

        Returns:
            [(model_id, value), ...]
        """
        results = []

        for model_id, m in self._metrics.items():
            if m.total_requests == 0:
                continue

            if metric == "success_rate":
                value = m.success_rate
            elif metric == "avg_latency":
                value = m.avg_latency
            elif metric == "cost_efficiency":
                # 成功率/成本
                value = m.success_rate / max(m.total_cost, 0.001)
            else:
                value = 0

            results.append((model_id, value))

        # 排序
        if metric == "avg_latency":
            results.sort(key=lambda x: x[1])  # 越低越好
        else:
            results.sort(key=lambda x: x[1], reverse=True)  # 越高越好

        return results

    async def run_benchmark(
        self,
        model_id: str,
        test_name: str,
        execute_func: Callable,
        prompt: str,
        expected_success: bool = True,
    ) -> BenchmarkResult:
        """
        运行基准测试

        Args:
            model_id: 模型ID
            test_name: 测试名称
            execute_func: 执行函数
            prompt: 测试提示
            expected_success: 期望成功

        Returns:
            BenchmarkResult
        """
        start_time = time.time()

        try:
            result = await execute_func(model_id, prompt)
            latency = time.time() - start_time

            # 提取tokens（如果有）
            tokens = 0
            if hasattr(result, "usage"):
                tokens = getattr(result.usage, "completion_tokens", 0)

            success = True
            error = None

        except Exception as e:
            latency = time.time() - start_time
            success = False
            error = str(e)
            tokens = 0

        # 记录结果
        benchmark_result = BenchmarkResult(
            model_id=model_id,
            test_name=test_name,
            timestamp=time.time(),
            latency=latency,
            success=success,
            tokens=tokens,
            error=error,
        )

        self._benchmarks.append(benchmark_result)

        # 更新指标
        self.record_request(model_id, latency, success, tokens)

        return benchmark_result

    def get_summary(self) -> Dict[str, Any]:
        """获取汇总报告"""
        total_requests = sum(m.total_requests for m in self._metrics.values())
        total_cost = sum(m.total_cost for m in self._metrics.values())

        return {
            "timestamp": datetime.now().isoformat(),
            "total_requests": total_requests,
            "total_cost": round(total_cost, 4),
            "models": {
                model_id: {
                    "requests": m.total_requests,
                    "success_rate": round(m.success_rate * 100, 2),
                    "avg_latency": round(m.avg_latency * 1000, 2),  # ms
                    "min_latency": round(m.min_latency * 1000, 2),
                    "max_latency": round(m.max_latency * 1000, 2),
                    "total_tokens": m.total_tokens,
                    "total_cost": round(m.total_cost, 4),
                }
                for model_id, m in self._metrics.items()
                if m.total_requests > 0
            },
            "leaderboard": {
                "by_success_rate": self.get_leaderboard("success_rate")[:5],
                "by_latency": self.get_leaderboard("avg_latency")[:5],
                "by_cost_efficiency": self.get_leaderboard("cost_efficiency")[:5],
            },
        }

    def export_json(self, filepath: str) -> None:
        """导出JSON报告"""
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(self.get_summary(), f, indent=2)


# 便捷函数
def create_evaluator(window_size: int = 1000) -> ModelEvaluator:
    """创建评估器"""
    return ModelEvaluator(window_size)


# 导出
__all__ = [
    "ModelEvaluator",
    "ModelMetrics",
    "BenchmarkResult",
    "create_evaluator",
]
