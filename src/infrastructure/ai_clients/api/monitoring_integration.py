#!/usr/bin/env python3
"""
AI模型API监控集成模块
--------------------

该模块提供AI模型API与监控系统的集成，结合metrics_collector_v2和unified_api组件，
实现全面的性能监控、指标收集和可视化。

主要功能:
1. 为UnifiedModelAPI添加监控中间件，自动记录调用指标
2. 集成Prometheus指标导出，支持标准监控工具
3. 提供API性能和使用报告生成
4. 支持高级监控面板集成
5. 提供关键指标告警机制

作者: Claude
日期: 2025-04-18
"""

import asyncio
import json
import logging
import os
import threading
import time
from collections.abc import AsyncIterator, Callable
from functools import wraps
from typing import Any, Dict, List, Optional, Union

# 导入监控相关组件
from src.infrastructure.ai_clients.monitoring.metrics_collector_v2 import (
    MetricsCollectionMiddleware,
    MetricsCollectorV2,
    get_metrics_collector_v2,
    track_metrics_v2,
)
from src.infrastructure.ai_clients.monitoring.sla_monitor import SLAMonitor, SLAViolation


try:
    from src.infrastructure.ai_clients.monitoring.prometheus_exporter import (
        PrometheusMetricsExporter,
    )

    PROMETHEUS_AVAILABLE = True
except ImportError:
    PROMETHEUS_AVAILABLE = False

# 导入统一API接口
from src.infrastructure.ai_clients.api.unified_api import (
    ModelClientConfig,
    ModelType,
    UnifiedModelAPI,
    default_model_api,
)


# 配置日志
logger = logging.getLogger(__name__)


class MonitoredModelAPI:
    """
    为UnifiedModelAPI添加监控功能的包装器类

    该类包装了UnifiedModelAPI，添加了全面的监控功能，包括:
    - 对所有API调用进行性能和使用指标收集
    - SLA监控和违规检测
    - 定期指标报告生成
    """

    def __init__(
        self,
        api: Optional[UnifiedModelAPI] = None,
        metrics_collector: Optional[MetricsCollectorV2] = None,
        sla_monitor: Optional[SLAMonitor] = None,
        prometheus_port: Optional[int] = None,
        enable_periodic_reports: bool = True,
        report_interval_minutes: int = 60,
        report_path: Optional[str] = None,
    ):
        """
        初始化监控包装器

        Args:
            api: 要包装的UnifiedModelAPI实例
            metrics_collector: 指标收集器实例
            sla_monitor: SLA监控器实例
            prometheus_port: Prometheus指标服务器端口
            enable_periodic_reports: 是否启用定期报告
            report_interval_minutes: 报告间隔时间(分钟)
            report_path: 报告保存路径
        """
        # 使用提供的API或默认API
        self.api = api or default_model_api

        # 使用提供的指标收集器或默认收集器
        self.metrics_collector = metrics_collector or get_metrics_collector_v2()

        # 使用提供的SLA监控器或创建新的
        self.sla_monitor = sla_monitor or SLAMonitor()

        # 如果提供了Prometheus端口，启动Prometheus服务器
        if prometheus_port and PROMETHEUS_AVAILABLE:
            self.prometheus_exporter = PrometheusMetricsExporter(
                sla_monitor=self.sla_monitor, metrics_collector=self.metrics_collector
            )
            self.prometheus_exporter.start_http_server(prometheus_port)
            logger.info(f"Prometheus指标服务器已启动，端口: {prometheus_port}")

        # 报告设置
        self.enable_periodic_reports = enable_periodic_reports
        self.report_interval_minutes = report_interval_minutes
        self.report_path = report_path

        # 如果启用了定期报告，启动报告生成线程
        if enable_periodic_reports:
            self._start_report_thread()

        logger.info("已初始化监控包装器")

    def _start_report_thread(self) -> None:
        """启动定期报告生成线程"""

        def report_thread() -> None:
            """报告生成线程函数"""
            while self.enable_periodic_reports:
                # 休眠指定的时间间隔
                time.sleep(self.report_interval_minutes * 60)

                try:
                    # 生成报告
                    self.generate_report()
                except Exception as e:
                    logger.error(f"生成报告时出错: {e}")

        # 创建并启动线程
        thread = threading.Thread(target=report_thread, daemon=True)
        thread.start()
        logger.info(f"已启动定期报告生成线程，间隔: {self.report_interval_minutes}分钟")

    def _get_provider_for_model(self, model_name: str) -> str:
        """
        根据模型名称推断提供商

        Args:
            model_name: 模型名称

        Returns:
            提供商名称
        """
        # 尝试从配置中获取提供商信息
        try:
            config = self.api.get_model_config(model_name)
            model_type = config.model_type.value

            # 根据模型类型映射到提供商
            provider_map = {
                "claude": "anthropic",
                "gpt": "openai",
                "llama": "meta",
                "qwen": "aliyun",
            }

            return provider_map.get(model_type, "unknown")
        except Exception:
            # 根据模型名称猜测提供商
            model_name_lower = model_name.lower()
            if "gpt" in model_name_lower:
                return "openai"
            if "claude" in model_name_lower:
                return "anthropic"
            if "llama" in model_name_lower:
                return "meta"
            if "qwen" in model_name_lower:
                return "aliyun"
            return "custom"

    def _track_request(self, model_name: str, operation: str) -> str:
        """
        开始跟踪请求

        Args:
            model_name: 模型名称
            operation: 操作名称

        Returns:
            请求ID
        """
        provider = self._get_provider_for_model(model_name)
        return self.metrics_collector.track_request(
            provider=provider, operation=operation, model=model_name
        )

    def _end_request(
        self, request_id: str, success: bool, result: Any = None, error: Optional[Exception] = None
    ) -> None:
        """
        结束请求跟踪

        Args:
            request_id: 请求ID
            success: 是否成功
            result: 调用结果(成功时)
            error: 异常(失败时)
        """
        # 从结果中提取令牌数和成本信息
        input_tokens, output_tokens, cost = self._extract_usage_info(result)

        # 提取错误类别
        error_category = self._categorize_error(error) if error else None

        # 记录请求结束
        self.metrics_collector.end_request(
            request_id=request_id,
            success=success,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            error_category=error_category,
            cost=cost,
        )

    def _extract_usage_info(self, result: Any) -> tuple:
        """
        从结果中提取使用信息

        Args:
            result: 调用结果

        Returns:
            (输入令牌数, 输出令牌数, 成本)元组
        """
        input_tokens, output_tokens, cost = 0, 0, 0.0

        if result is None:
            return input_tokens, output_tokens, cost

        # 尝试提取令牌信息
        try:
            # 检查是否有usage属性
            if hasattr(result, "usage"):
                usage = result.usage
                input_tokens = getattr(usage, "prompt_tokens", 0)
                output_tokens = getattr(usage, "completion_tokens", 0)
                cost = getattr(usage, "total_cost", 0.0)

            # 检查是否是字典
            elif isinstance(result, dict):
                # 检查是否有usage键
                if "usage" in result:
                    usage = result["usage"]
                    input_tokens = usage.get("prompt_tokens", 0)
                    output_tokens = usage.get("completion_tokens", 0)
                    cost = usage.get("total_cost", 0.0)

                # 直接检查令牌字段
                elif "input_tokens" in result or "output_tokens" in result:
                    input_tokens = result.get("input_tokens", 0)
                    output_tokens = result.get("output_tokens", 0)
                    cost = result.get("cost", 0.0)
        except Exception as e:
            logger.debug(f"从结果中提取使用信息时出错: {e}")

        return input_tokens, output_tokens, cost

    def _categorize_error(self, error: Exception) -> str:
        """
        对错误进行分类

        Args:
            error: 异常

        Returns:
            错误类别
        """
        if error is None:
            return "unknown"

        error_str = str(error).lower()

        # 常见错误类别
        if any(term in error_str for term in ["api key", "authentication", "auth", "unauthorized"]):
            return "authentication"
        if any(term in error_str for term in ["rate limit", "quota", "too many requests"]):
            return "rate_limit"
        if any(term in error_str for term in ["timeout", "connection", "network"]):
            return "network"
        if any(term in error_str for term in ["context length", "tokens", "too long"]):
            return "context_length"
        if any(term in error_str for term in ["content filter", "policy", "moderation"]):
            return "content_filter"
        if any(term in error_str for term in ["invalid", "parameter", "argument"]):
            return "invalid_request"
        if any(term in error_str for term in ["server", "internal", "500"]):
            return "server_error"

        # 使用异常类型名称作为备选
        return error.__class__.__name__.lower()

    def call(self, model_name: str, input_data: Any, **kwargs: Any) -> Any:
        """
        带监控的同步调用

        Args:
            model_name: 模型名称
            input_data: 输入数据
            **kwargs: 其他参数

        Returns:
            调用结果
        """
        request_id = self._track_request(model_name, "call")

        try:
            # 调用原始API
            result = self.api.call(model_name, input_data, **kwargs)

            # 记录成功请求
            self._end_request(request_id, True, result=result)

            return result
        except Exception as e:
            # 记录失败请求
            self._end_request(request_id, False, error=e)

            # 重新抛出异常
            raise

    async def call_async(self, model_name: str, input_data: Any, **kwargs: Any) -> Any:
        """
        带监控的异步调用

        Args:
            model_name: 模型名称
            input_data: 输入数据
            **kwargs: 其他参数

        Returns:
            调用结果
        """
        request_id = self._track_request(model_name, "call_async")

        try:
            # 调用原始API
            result = await self.api.call_async(model_name, input_data, **kwargs)

            # 记录成功请求
            self._end_request(request_id, True, result=result)

            return result
        except Exception as e:
            # 记录失败请求
            self._end_request(request_id, False, error=e)

            # 重新抛出异常
            raise

    async def stream_async(
        self, model_name: str, input_data: Any, **kwargs: Any
    ) -> AsyncIterator[Any]:
        """
        带监控的流式调用

        Args:
            model_name: 模型名称
            input_data: 输入数据
            **kwargs: 其他参数

        Returns:
            异步迭代器
        """
        request_id = self._track_request(model_name, "stream_async")

        # 跟踪累计令牌数
        total_input_tokens = 0
        total_output_tokens = 0

        try:
            # 调用原始API流式接口
            async for chunk in self.api.stream_async(model_name, input_data, **kwargs):
                # 累计令牌数
                chunk_input, chunk_output, _ = self._extract_usage_info(chunk)
                total_input_tokens += chunk_input
                total_output_tokens += chunk_output

                # 将块传递给调用者
                yield chunk

            # 流式传输成功完成
            self._end_request(
                request_id,
                True,
                result={"input_tokens": total_input_tokens, "output_tokens": total_output_tokens},
            )
        except Exception as e:
            # 记录失败请求
            self._end_request(
                request_id,
                False,
                error=e,
                result={"input_tokens": total_input_tokens, "output_tokens": total_output_tokens},
            )

            # 重新抛出异常
            raise

    def call_batch(self, model_name: str, inputs: List[Any], **kwargs: Any) -> List[Any]:
        """
        带监控的批量调用

        Args:
            model_name: 模型名称
            inputs: 输入数据列表
            **kwargs: 其他参数

        Returns:
            结果列表
        """
        request_id = self._track_request(model_name, "call_batch")

        try:
            # 调用原始API
            results = self.api.call_batch(model_name, inputs, **kwargs)

            # 累计所有批次的使用量
            total_input_tokens = 0
            total_output_tokens = 0
            total_cost = 0.0

            for result in results:
                input_tokens, output_tokens, cost = self._extract_usage_info(result)
                total_input_tokens += input_tokens
                total_output_tokens += output_tokens
                total_cost += cost

            # 记录成功请求
            self._end_request(
                request_id,
                True,
                result={
                    "input_tokens": total_input_tokens,
                    "output_tokens": total_output_tokens,
                    "cost": total_cost,
                },
            )

            return results
        except Exception as e:
            # 记录失败请求
            self._end_request(request_id, False, error=e)

            # 重新抛出异常
            raise

    async def call_batch_async(
        self, model_name: str, inputs: List[Any], **kwargs: Any
    ) -> List[Any]:
        """
        带监控的异步批量调用

        Args:
            model_name: 模型名称
            inputs: 输入数据列表
            **kwargs: 其他参数

        Returns:
            结果列表
        """
        request_id = self._track_request(model_name, "call_batch_async")

        try:
            # 调用原始API
            results = await self.api.call_batch_async(model_name, inputs, **kwargs)

            # 累计所有批次的使用量
            total_input_tokens = 0
            total_output_tokens = 0
            total_cost = 0.0

            for result in results:
                input_tokens, output_tokens, cost = self._extract_usage_info(result)
                total_input_tokens += input_tokens
                total_output_tokens += output_tokens
                total_cost += cost

            # 记录成功请求
            self._end_request(
                request_id,
                True,
                result={
                    "input_tokens": total_input_tokens,
                    "output_tokens": total_output_tokens,
                    "cost": total_cost,
                },
            )

            return results
        except Exception as e:
            # 记录失败请求
            self._end_request(request_id, False, error=e)

            # 重新抛出异常
            raise

    def generate_report(
        self, format: str = "markdown", window_seconds: int = 3600, save_to_file: bool = True
    ) -> str:
        """
        生成性能报告

        Args:
            format: 报告格式("json", "markdown", "text")
            window_seconds: 时间窗口(秒)
            save_to_file: 是否保存到文件

        Returns:
            报告内容
        """
        # 生成性能报告
        report = self.metrics_collector.generate_report(
            format=format, window_seconds=window_seconds, include_models=True
        )

        # 如果需要保存到文件
        if save_to_file and self.report_path:
            try:
                # 确保目录存在
                os.makedirs(os.path.dirname(self.report_path), exist_ok=True)

                # 生成带时间戳的文件名
                timestamp = time.strftime("%Y%m%d-%H%M%S")
                file_ext = {"json": ".json", "markdown": ".md", "text": ".txt"}.get(format, ".txt")
                report_file = f"{self.report_path}/ai_performance_report_{timestamp}{file_ext}"

                # 保存到文件
                with open(report_file, "w", encoding="utf-8") as f:
                    f.write(report)

                logger.info(f"已保存性能报告到: {report_file}")
            except Exception as e:
                logger.error(f"保存报告到文件时出错: {e}")

        return report

    def get_model_client(self, model_name: str) -> Any:
        """获取模型客户端"""
        return self.api.get_model_client(model_name)

    def get_model_config(self, model_name: str) -> ModelClientConfig:
        """获取模型配置"""
        return self.api.get_model_config(model_name)

    def get_registered_models(self) -> List[str]:
        """获取已注册的模型列表"""
        return self.api.get_registered_models()

    def clear_cache(self, model_name: Optional[str] = None) -> None:
        """清除缓存"""
        return self.api.clear_cache(model_name)

    def register_model(
        self, model_name: str, client: Any, config: Optional[ModelClientConfig] = None
    ) -> bool:
        """注册模型客户端"""
        return self.api.register_model(model_name, client, config)


# 创建带监控的模型API实例
monitored_model_api = MonitoredModelAPI(
    api=default_model_api,
    enable_periodic_reports=True,
    report_interval_minutes=60,
    report_path="performance_results/ai_model_api",
)


def get_monitored_model_api() -> MonitoredModelAPI:
    """
    获取带监控的模型API实例

    Returns:
        带监控的模型API
    """
    return monitored_model_api


# 装饰器工厂，用于给任意函数添加API调用指标跟踪
def track_model_api_usage(provider: Optional[str] = None, model: Optional[str] = None) -> Any:
    """
    装饰器工厂，为函数添加API调用监控

    Args:
        provider: 提供商名称
        model: 模型名称

    Returns:
        装饰器函数
    """
    middleware = MetricsCollectionMiddleware(get_metrics_collector_v2())

    def decorator(func: Any) -> Any:
        # 获取原始装饰器
        original_decorator = track_metrics_v2(
            provider=provider, operation=func.__name__, model=model
        )

        # 应用装饰器
        return original_decorator(func)

    return decorator


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建监控API实例
    api = MonitoredModelAPI(
        prometheus_port=8000,  # 启动Prometheus导出器
        report_path="./reports",
    )

    # 注册模拟模型
    class MockModelClient:
        def generate(self, input_data: Any, **kwargs: Any) -> Any:
            # 模拟生成响应
            return {
                "text": f"Response to: {input_data}",
                "usage": {
                    "prompt_tokens": len(input_data.split()),
                    "completion_tokens": 20,
                    "total_tokens": len(input_data.split()) + 20,
                    "total_cost": 0.01,
                },
            }

    # 注册模型
    api.register_model(
        model_name="gpt-3.5-turbo",
        client=MockModelClient(),
        config=ModelClientConfig(
            model_name="gpt-3.5-turbo", model_type=ModelType.GPT, enable_cache=True
        ),
    )

    # 使用带监控的API
    for _ in range(5):
        response = api.call("gpt-3.5-turbo", "This is a test prompt")
        print(f"响应: {response}")

    # 生成并打印报告
    report = api.generate_report(format="markdown", window_seconds=3600)
    print("\n性能报告:")
    print(report)
