import json
import os
import statistics
import threading
import time
from collections import deque
from typing import Any, Dict, List, Optional


class MetricsCollector:
    """AI服务性能指标收集器"""

    def __init__(self, max_history: int = 100, save_path: Optional[str] = None) -> None:
        """初始化指标收集器

        Args:
            max_history: 每个指标保留的最大历史记录数
            save_path: 指标数据保存路径，如果不指定则不自动保存
        """
        self.max_history = max_history
        self.save_path = save_path

        # 使用线程锁保护共享数据结构
        self._lock = threading.RLock()

        # 保存各种指标数据
        self._latency_data = {}  # 类型: Dict[str, deque[float]]
        self._error_data = {}  # 类型: Dict[str, deque[Dict]]
        self._token_counts = {}  # 类型: Dict[str, Dict[str, int]]
        self._request_counts = {}  # 类型: Dict[str, Dict[str, int]]

        # 如果有保存路径，尝试加载已有数据
        if save_path and os.path.exists(save_path):
            self._load_data()

    def record_latency(self, provider: str, operation: str, latency_ms: float) -> None:
        """记录延迟数据

        Args:
            provider: AI服务提供商名称
            operation: 操作类型
            latency_ms: 延迟时间，单位为毫秒
        """
        with self._lock:
            key = f"{provider}:{operation}"
            if key not in self._latency_data:
                self._latency_data[key] = deque(maxlen=self.max_history)

            self._latency_data[key].append(latency_ms)

            # 更新请求计数
            if provider not in self._request_counts:
                self._request_counts[provider] = {}
            if operation not in self._request_counts[provider]:
                self._request_counts[provider][operation] = 0
            self._request_counts[provider][operation] += 1

            # 如果有保存路径，则自动保存
            if self.save_path:
                self._save_data()

    def record_error(self, provider: str, operation: str, error_type: str, message: str) -> None:
        """记录错误数据

        Args:
            provider: AI服务提供商名称
            operation: 操作类型
            error_type: 错误类型
            message: 错误信息
        """
        with self._lock:
            key = f"{provider}:{operation}"
            if key not in self._error_data:
                self._error_data[key] = deque(maxlen=self.max_history)

            error_data = {"timestamp": time.time(), "type": error_type, "message": message}

            self._error_data[key].append(error_data)

            # 如果有保存路径，则自动保存
            if self.save_path:
                self._save_data()

    def record_tokens(self, provider: str, input_tokens: int, output_tokens: int) -> None:
        """记录令牌使用数据

        Args:
            provider: AI服务提供商名称
            input_tokens: 输入令牌数
            output_tokens: 输出令牌数
        """
        with self._lock:
            if provider not in self._token_counts:
                self._token_counts[provider] = {"input": 0, "output": 0, "total": 0}

            self._token_counts[provider]["input"] += input_tokens
            self._token_counts[provider]["output"] += output_tokens
            self._token_counts[provider]["total"] += input_tokens + output_tokens

            # 如果有保存路径，则自动保存
            if self.save_path:
                self._save_data()

    def get_latency_stats(
        self, provider: Optional[str] = None, operation: Optional[str] = None
    ) -> Dict[str, Dict[str, float]]:
        """获取延迟统计数据

        Args:
            provider: 可选的提供商筛选
            operation: 可选的操作类型筛选

        Returns:
            按键分组的延迟统计数据（最小值、最大值、平均值、中位数、p95、p99）
        """
        with self._lock:
            result = {}

            for key, data in self._latency_data.items():
                key_provider, key_operation = key.split(":", 1)

                # 如果指定了筛选条件，跳过不匹配的项
                if provider and key_provider != provider:
                    continue
                if operation and key_operation != operation:
                    continue

                if not data:  # 空数据跳过
                    continue

                values = list(data)

                # 计算统计值
                result[key] = {
                    "min": min(values),
                    "max": max(values),
                    "avg": statistics.mean(values),
                    "median": statistics.median(values),
                    "p95": self._percentile(values, 95),
                    "p99": self._percentile(values, 99),
                    "count": len(values),
                }

            return result

    def get_error_rate(
        self, provider: Optional[str] = None, operation: Optional[str] = None
    ) -> Dict[str, float]:
        """获取错误率统计

        Args:
            provider: 可选的提供商筛选
            operation: 可选的操作类型筛选

        Returns:
            各键的错误率（错误数/请求总数）
        """
        with self._lock:
            result = {}

            for key in self._latency_data.keys():
                key_provider, key_operation = key.split(":", 1)

                # 如果指定了筛选条件，跳过不匹配的项
                if provider and key_provider != provider:
                    continue
                if operation and key_operation != operation:
                    continue

                # 计算请求总数和错误数
                request_count = len(self._latency_data.get(key, []))
                error_count = len(self._error_data.get(key, []))

                if request_count > 0:
                    result[key] = error_count / request_count
                else:
                    result[key] = 0.0

            return result

    def get_token_usage(self, provider: Optional[str] = None) -> Dict[str, Dict[str, int]]:
        """获取令牌使用统计

        Args:
            provider: 可选的提供商筛选

        Returns:
            各提供商的令牌使用情况
        """
        with self._lock:
            if provider:
                return {
                    provider: self._token_counts.get(
                        provider, {"input": 0, "output": 0, "total": 0}
                    )
                }
            return self._token_counts.copy()

    def get_request_counts(self, provider: Optional[str] = None) -> Dict[str, Dict[str, int]]:
        """获取请求计数统计

        Args:
            provider: 可选的提供商筛选

        Returns:
            各提供商的请求计数
        """
        with self._lock:
            if provider:
                return {provider: self._request_counts.get(provider, {})}
            return self._request_counts.copy()

    def _percentile(self, values: List[float], p: float) -> float:
        """计算百分位数

        Args:
            values: 输入值列表
            p: 百分位（0-100）

        Returns:
            指定百分位的值
        """
        sorted_values = sorted(values)
        k = (len(sorted_values) - 1) * (p / 100.0)
        f = int(k)
        c = int(k) + 1 if k != int(k) else int(k)

        if f == c:
            return sorted_values[f]

        d0 = sorted_values[f] * (c - k)
        d1 = sorted_values[c] * (k - f)
        return d0 + d1

    def _save_data(self) -> None:
        """保存指标数据到文件"""
        if not self.save_path:
            return

        try:
            # 转换数据结构以便序列化
            data = {
                "latency_data": {k: list(v) for k, v in self._latency_data.items()},
                "error_data": {k: list(v) for k, v in self._error_data.items()},
                "token_counts": self._token_counts,
                "request_counts": self._request_counts,
            }

            # 确保目录存在
            os.makedirs(os.path.dirname(os.path.abspath(self.save_path)), exist_ok=True)

            # 写入临时文件然后重命名，避免潜在的文件损坏
            temp_path = f"{self.save_path}.tmp"
            with open(temp_path, "w", encoding="utf-8") as f:
                json.dump(data, f)

            # 在Windows上可能需要先删除目标文件
            if os.path.exists(self.save_path):
                os.remove(self.save_path)

            os.rename(temp_path, self.save_path)
        except Exception as e:
            print(f"保存指标数据失败: {e}")

    def _load_data(self) -> None:
        """从文件加载指标数据"""
        if not self.save_path or not os.path.exists(self.save_path):
            return

        try:
            with open(self.save_path, encoding="utf-8") as f:
                data = json.load(f)

            # 转换回原始数据结构
            self._latency_data = {
                k: deque(v, maxlen=self.max_history)
                for k, v in data.get("latency_data", {}).items()
            }
            self._error_data = {
                k: deque(v, maxlen=self.max_history) for k, v in data.get("error_data", {}).items()
            }
            self._token_counts = data.get("token_counts", {})
            self._request_counts = data.get("request_counts", {})
        except Exception as e:
            print(f"加载指标数据失败: {e}")
            # 初始化空数据
            self._latency_data = {}
            self._error_data = {}
            self._token_counts = {}
            self._request_counts = {}


# 全局单例实例
_metrics_collector = None
_metrics_lock = threading.Lock()


def get_metrics_collector(
    max_history: int = 100, save_path: Optional[str] = None
) -> MetricsCollector:
    """获取全局单例指标收集器

    Args:
        max_history: 每个指标保留的最大历史记录数
        save_path: 指标数据保存路径

    Returns:
        全局单例MetricsCollector实例
    """
    global _metrics_collector

    with _metrics_lock:
        if _metrics_collector is None:
            _metrics_collector = MetricsCollector(max_history, save_path)
        return _metrics_collector
