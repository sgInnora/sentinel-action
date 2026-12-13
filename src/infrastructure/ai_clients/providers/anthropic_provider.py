"""
Anthropic API提供商
---------------

实现Anthropic Claude API接口的提供商。
"""

import json
import logging
import os
import random
import time
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Tuple, Union

import backoff

from .base_provider import AIModelType, AIProvider, AIRequestConfig, AIResponse


# 配置日志
logger = logging.getLogger(__name__)

try:
    import anthropic
    from anthropic import (
        Anthropic,
        APIConnectionError,
        APIStatusError,
        APITimeoutError,
        RateLimitError,
    )

    ANTHROPIC_AVAILABLE = True
except ImportError:
    logger.warning("Anthropic包未安装，请使用pip安装: pip install anthropic")
    ANTHROPIC_AVAILABLE = False


class AnthropicProvider(AIProvider):
    """Anthropic API提供商"""

    def __init__(self, api_key: Optional[str] = None, base_url: Optional[str] = None) -> None:
        """
        初始化Anthropic提供商

        Args:
            api_key: Anthropic API密钥
            base_url: 自定义API基础URL（Anthropic通常不需要）
        """
        super().__init__(api_key, base_url)

        if not ANTHROPIC_AVAILABLE:
            logger.error("无法初始化Anthropic提供商，Anthropic包未安装")
            return

        # 初始化客户端
        self.client_args = {"api_key": self.api_key}

        if self.base_url:
            self.client_args["base_url"] = self.base_url

        try:
            self.client = Anthropic(**self.client_args)
            self._verify_connection()
            logger.info("已初始化Anthropic客户端")
        except Exception as e:
            logger.error(f"初始化Anthropic客户端失败: {e}")
            self.client = None

        # 模型信息
        self._token_limits = {
            "claude-3-opus-20240229": 200000,
            "claude-3-sonnet-20240229": 200000,
            "claude-3-haiku-20240307": 200000,
            "claude-3.5-sonnet-20240620": 200000,
            "claude-3.7-sonnet-20240219": 200000,
            "claude-2.1": 100000,
            "claude-2.0": 100000,
            "claude-instant-1.2": 100000,
        }

        # 性能基准测试数据
        self.benchmark_data = {
            "total_requests": 0,
            "successful_requests": 0,
            "failed_requests": 0,
            "total_latency": 0.0,
            "avg_latency": 0.0,
            "total_input_tokens": 0,
            "total_output_tokens": 0,
            "latencies": [],  # 存储最近100个请求的延迟
            "requests_by_model": {},
            "errors_by_type": {},
        }

    def _verify_connection(self) -> bool:
        """
        验证API连接

        Returns:
            连接是否正常
        """
        if not self.client:
            return False

        try:
            # 使用轻量级调用验证连接
            models = self.list_models()
            return len(models) > 0
        except Exception as e:
            logger.error(f"验证Anthropic API连接失败: {e}")
            return False

    def _load_api_key_from_env(self) -> None:
        """从环境变量加载API密钥"""
        self.api_key = os.environ.get("ANTHROPIC_API_KEY")
        if self.client and self.api_key:
            self.client.api_key = self.api_key
            logger.debug("已从环境变量加载Anthropic API密钥")

    @backoff.on_exception(
        backoff.expo,
        (RateLimitError, APITimeoutError, APIConnectionError),
        max_tries=5,
        factor=2,
        jitter=backoff.full_jitter,
    )
    def _execute_with_backoff(self, func: Any, *args: Any, **kwargs: Any) -> Any:
        """
        使用指数退避重试执行函数

        Args:
            func: 要执行的函数
            *args: 位置参数
            **kwargs: 关键字参数

        Returns:
            函数执行结果

        Raises:
            Exception: 重试耗尽后仍然失败
        """
        return func(*args, **kwargs)

    def _handle_retries(
        self,
        func: Callable,
        *args: Any,
        retry_count: int = 3,
        retry_delay: float = 1.0,
        timeout: float = 60.0,
        **kwargs: Any,
    ):
        """
        处理请求重试

        Args:
            func: 要执行的函数
            *args: 位置参数
            retry_count: 重试次数
            retry_delay: 重试延迟（秒）
            timeout: 超时时间（秒）
            **kwargs: 关键字参数

        Returns:
            函数执行结果

        Raises:
            Exception: 重试耗尽后仍然失败
        """
        kwargs["timeout"] = timeout

        # 首先尝试使用backoff库的自动重试
        try:
            return self._execute_with_backoff(func, *args, **kwargs)
        except (RateLimitError, APITimeoutError, APIConnectionError) as e:
            # backoff已经尝试重试，但仍然失败
            logger.warning(f"自动重试失败, 错误: {e}, 切换到手动重试")

            # 继续使用手动重试策略作为备份
            attempt = 0
            last_exception = None

            while attempt < retry_count:
                attempt += 1

                try:
                    return func(*args, **kwargs)
                except (RateLimitError, APITimeoutError, APIConnectionError) as e:
                    last_exception = e
                    delay = retry_delay * (1.5**attempt) + random.uniform(0, 0.5)
                    logger.warning(
                        f"请求失败 (尝试 {attempt}/{retry_count}): {e}, 延迟 {delay:.2f}秒后重试"
                    )
                    time.sleep(delay)
                except Exception as e:
                    # 其他异常不重试
                    logger.error(f"请求失败，异常类型不在重试范围内: {e}")
                    raise

            # 重试次数耗尽后仍然失败
            if last_exception:
                logger.error(f"所有重试均失败 ({retry_count}次尝试): {last_exception}")
                raise last_exception

            # 这种情况不应该发生
            raise RuntimeError("重试失败，但没有异常记录")

    def chat(
        self,
        messages: List[Dict[str, str]],
        model: str = "claude-3-opus-20240229",
        config: Optional[AIRequestConfig] = None,
    ) -> AIResponse:
        """
        发送聊天请求

        Args:
            messages: 消息列表
            model: 模型名称
            config: 请求配置

        Returns:
            AI响应
        """
        if not ANTHROPIC_AVAILABLE or not self.client:
            raise RuntimeError("Anthropic客户端未初始化")

        config = config or AIRequestConfig()

        # 转换消息格式
        anthropic_messages = []
        system_content = None

        for msg in messages:
            role = msg["role"]
            # 转换角色名称
            if role == "system":
                # 系统消息需要特殊处理
                system_content = msg["content"]
                continue
            elif role == "user":
                anthropic_role = "user"
            elif role == "assistant":
                anthropic_role = "assistant"
            else:
                logger.warning(f"未知的消息角色: {role}，将作为用户消息处理")
                anthropic_role = "user"

            anthropic_messages.append({"role": anthropic_role, "content": msg["content"]})

        # 构建请求参数
        request_params = {
            "model": model,
            "messages": anthropic_messages,
            "temperature": config.temperature,
        }

        # 添加系统提示
        if system_content:
            request_params["system"] = system_content

        # 添加可选参数
        if config.max_tokens:
            request_params["max_tokens"] = config.max_tokens

        if config.top_p:
            request_params["top_p"] = config.top_p

        if config.top_k:
            request_params["top_k"] = config.top_k

        if config.stop_sequences:
            request_params["stop_sequences"] = config.stop_sequences

        if config.stream:
            request_params["stream"] = True

        # 添加额外参数
        for key, value in config.extra_params.items():
            request_params[key] = value

        # 更新性能指标
        self.benchmark_data["total_requests"] += 1
        self._update_model_metrics(model)

        # 发送请求
        start_time = time.time()
        request_id = f"req_{int(start_time * 1000)}"

        try:
            response = self._handle_retries(
                self.client.messages.create,
                **request_params,
                retry_count=config.retry_count,
                retry_delay=config.retry_delay,
                timeout=config.timeout,
            )

            # 处理流式响应
            if config.stream:
                return self._handle_streaming_response(response, model, start_time, request_id)

            # 处理普通响应
            latency = time.time() - start_time

            # 更新性能指标
            self.benchmark_data["successful_requests"] += 1
            self.benchmark_data["total_latency"] += latency
            self.benchmark_data["total_input_tokens"] += response.usage.input_tokens
            self.benchmark_data["total_output_tokens"] += response.usage.output_tokens
            self._update_latency_metrics(latency)

            # 构建响应对象
            result = AIResponse(
                content=response.content[0].text,
                model=response.model,
                finish_reason=response.stop_reason,
                usage={
                    "input_tokens": response.usage.input_tokens,
                    "output_tokens": response.usage.output_tokens,
                    "total_tokens": response.usage.input_tokens + response.usage.output_tokens,
                },
                request_id=response.id or request_id,
                latency=latency,
                raw_response=response,
            )

            return result

        except Exception as e:
            latency = time.time() - start_time

            # 更新性能指标
            self.benchmark_data["failed_requests"] += 1
            self.benchmark_data["total_latency"] += latency
            self._update_latency_metrics(latency)
            self._update_error_metrics(e)

            logger.error(f"Anthropic请求失败: {e}")

            # 构建错误响应
            return AIResponse(
                content=f"Anthropic API 错误: {e!s}",
                model=model,
                finish_reason="error",
                usage={},
                latency=latency,
                request_id=request_id,
                metadata={"error": str(e), "error_type": type(e).__name__},
            )

    def _handle_streaming_response(
        self, response: Any, model: str, start_time: float, request_id: str
    ) -> AIResponse:
        """
        处理流式响应

        Args:
            response: 流式响应对象
            model: 模型名称
            start_time: 开始时间戳
            request_id: 请求ID

        Returns:
            合并的响应
        """
        # 收集流式响应
        collected_content = []
        stop_reason = None
        input_tokens = 0
        output_tokens = 0

        try:
            for chunk in response:
                if hasattr(chunk, "delta") and hasattr(chunk.delta, "text"):
                    collected_content.append(chunk.delta.text)

                if hasattr(chunk, "stop_reason") and chunk.stop_reason:
                    stop_reason = chunk.stop_reason

                # 尝试获取token计数（可能不在每个chunk中）
                if hasattr(chunk, "usage"):
                    if hasattr(chunk.usage, "input_tokens"):
                        input_tokens = chunk.usage.input_tokens
                    if hasattr(chunk.usage, "output_tokens"):
                        output_tokens = chunk.usage.output_tokens

        except Exception as e:
            logger.error(f"处理流式响应时出错: {e}")

            # 更新性能指标
            latency = time.time() - start_time
            self.benchmark_data["failed_requests"] += 1
            self._update_error_metrics(e)

            return AIResponse(
                content="".join(collected_content) + f"\n[处理流式响应时出错: {e}]",
                model=model,
                finish_reason="error",
                usage={},
                latency=latency,
                request_id=request_id,
                metadata={"error": str(e), "streaming": True, "error_type": type(e).__name__},
            )

        # 构建完整响应
        latency = time.time() - start_time
        content = "".join(collected_content)

        # 更新性能指标
        self.benchmark_data["successful_requests"] += 1
        self.benchmark_data["total_latency"] += latency
        self.benchmark_data["total_input_tokens"] += input_tokens
        self.benchmark_data["total_output_tokens"] += output_tokens
        self._update_latency_metrics(latency)

        return AIResponse(
            content=content,
            model=model,
            finish_reason=stop_reason,
            usage={
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "total_tokens": input_tokens + output_tokens,
            },
            latency=latency,
            request_id=request_id,
            metadata={"streaming": True},
        )

    def completion(
        self,
        prompt: str,
        model: str = "claude-3-opus-20240229",
        config: Optional[AIRequestConfig] = None,
    ) -> AIResponse:
        """
        发送补全请求（通过chat API模拟）

        Args:
            prompt: 提示词
            model: 模型名称
            config: 请求配置

        Returns:
            AI响应
        """
        # Anthropic没有独立的completion API，使用chat API模拟
        messages = [{"role": "user", "content": prompt}]
        return self.chat(messages, model, config)

    def embedding(
        self,
        texts: Union[str, List[str]],
        model: str = "claude-3-opus-20240229",
        config: Optional[AIRequestConfig] = None,
    ) -> Union[List[float], List[List[float]]]:
        """
        获取文本嵌入向量（目前Anthropic不支持）

        Args:
            texts: 文本或文本列表
            model: 模型名称
            config: 请求配置

        Returns:
            嵌入向量或向量列表

        Raises:
            NotImplementedError: Anthropic目前不支持嵌入API
        """
        # Anthropic目前没有官方的嵌入API
        raise NotImplementedError("Anthropic目前不支持嵌入API")

    def list_models(self) -> List[Dict[str, Any]]:
        """
        获取可用模型列表

        Returns:
            模型信息列表
        """
        # Anthropic API没有列举模型的接口，返回已知模型
        models = [
            {
                "id": "claude-3-opus-20240229",
                "owned_by": "anthropic",
                "family": "claude-3",
                "variant": "opus",
                "capabilities": ["chat", "reasoning"],
            },
            {
                "id": "claude-3-sonnet-20240229",
                "owned_by": "anthropic",
                "family": "claude-3",
                "variant": "sonnet",
                "capabilities": ["chat"],
            },
            {
                "id": "claude-3-haiku-20240307",
                "owned_by": "anthropic",
                "family": "claude-3",
                "variant": "haiku",
                "capabilities": ["chat"],
            },
            {
                "id": "claude-3.5-sonnet-20240620",
                "owned_by": "anthropic",
                "family": "claude-3.5",
                "variant": "sonnet",
                "capabilities": ["chat", "reasoning"],
            },
            {
                "id": "claude-3.7-sonnet-20240219",
                "owned_by": "anthropic",
                "family": "claude-3.7",
                "variant": "sonnet",
                "capabilities": ["chat", "reasoning"],
            },
            {
                "id": "claude-2.1",
                "owned_by": "anthropic",
                "family": "claude-2",
                "variant": "standard",
                "capabilities": ["chat"],
            },
            {
                "id": "claude-2.0",
                "owned_by": "anthropic",
                "family": "claude-2",
                "variant": "standard",
                "capabilities": ["chat"],
            },
            {
                "id": "claude-instant-1.2",
                "owned_by": "anthropic",
                "family": "claude-instant",
                "variant": "standard",
                "capabilities": ["chat"],
            },
        ]

        # 添加token限制
        for model in models:
            model["token_limit"] = self.get_token_limit(model["id"])

        return models

    def get_token_limit(self, model: str) -> int:
        """
        获取模型的token限制

        Args:
            model: 模型名称

        Returns:
            最大token数
        """
        return self._token_limits.get(model, 100000)  # 默认限制

    def _update_latency_metrics(self, latency: float) -> None:
        """
        更新延迟指标

        Args:
            latency: 请求延迟（秒）
        """
        # 最多保存最近100个延迟值
        self.benchmark_data["latencies"].append(latency)
        if len(self.benchmark_data["latencies"]) > 100:
            self.benchmark_data["latencies"] = self.benchmark_data["latencies"][-100:]

        # 计算平均延迟
        if self.benchmark_data["total_requests"] > 0:
            self.benchmark_data["avg_latency"] = (
                self.benchmark_data["total_latency"] / self.benchmark_data["total_requests"]
            )

    def _update_model_metrics(self, model: str) -> None:
        """
        更新模型指标

        Args:
            model: 模型名称
        """
        if model not in self.benchmark_data["requests_by_model"]:
            self.benchmark_data["requests_by_model"][model] = 1
        else:
            self.benchmark_data["requests_by_model"][model] += 1

    def _update_error_metrics(self, error: Exception) -> None:
        """
        更新错误指标

        Args:
            error: 错误异常
        """
        error_type = type(error).__name__
        if error_type not in self.benchmark_data["errors_by_type"]:
            self.benchmark_data["errors_by_type"][error_type] = 1
        else:
            self.benchmark_data["errors_by_type"][error_type] += 1

    def get_benchmark_data(self) -> Dict[str, Any]:
        """
        获取性能基准数据

        Returns:
            性能基准数据
        """
        data = self.benchmark_data.copy()

        # 增加额外的计算值
        if data["total_requests"] > 0:
            data["success_rate"] = data["successful_requests"] / data["total_requests"]
        else:
            data["success_rate"] = 0.0

        # 计算延迟统计
        if data["latencies"]:
            data["min_latency"] = min(data["latencies"])
            data["max_latency"] = max(data["latencies"])
            data["median_latency"] = sorted(data["latencies"])[len(data["latencies"]) // 2]

            # 计算p95和p99延迟
            sorted_latencies = sorted(data["latencies"])
            p95_index = int(len(sorted_latencies) * 0.95)
            p99_index = int(len(sorted_latencies) * 0.99)

            data["p95_latency"] = sorted_latencies[min(p95_index, len(sorted_latencies) - 1)]
            data["p99_latency"] = sorted_latencies[min(p99_index, len(sorted_latencies) - 1)]

        # 不返回完整延迟数组
        if "latencies" in data:
            del data["latencies"]

        return data

    def run_performance_test(
        self, prompt: str, model: str = "claude-3-haiku-20240307", iterations: int = 5
    ) -> Dict[str, Any]:
        """
        运行性能测试

        Args:
            prompt: 测试提示词
            model: 测试模型
            iterations: 测试次数

        Returns:
            测试结果
        """
        results = {
            "model": model,
            "iterations": iterations,
            "latencies": [],
            "input_tokens": [],
            "output_tokens": [],
            "success_count": 0,
            "error_count": 0,
            "total_time": 0.0,
        }

        logger.info(f"开始性能测试: 模型={model}, 迭代次数={iterations}")

        total_start = time.time()

        for i in range(iterations):
            logger.info(f"性能测试 迭代 {i + 1}/{iterations}")

            try:
                # 使用较严格的超时设置
                config = AIRequestConfig(
                    temperature=0.0,  # 使用确定性输出
                    max_tokens=100,  # 限制输出长度
                    timeout=30.0,  # 较短的超时
                )

                start_time = time.time()
                response = self.chat([{"role": "user", "content": prompt}], model, config)
                latency = time.time() - start_time

                results["latencies"].append(latency)

                # 记录token使用情况
                input_tokens = response.usage.get("input_tokens", 0)
                output_tokens = response.usage.get("output_tokens", 0)

                results["input_tokens"].append(input_tokens)
                results["output_tokens"].append(output_tokens)

                if response.finish_reason != "error":
                    results["success_count"] += 1
                else:
                    results["error_count"] += 1

                # 添加短暂延迟避免速率限制
                time.sleep(0.5)

            except Exception as e:
                logger.error(f"性能测试迭代失败: {e}")
                results["error_count"] += 1

        results["total_time"] = time.time() - total_start

        # 计算统计数据
        if results["latencies"]:
            results["min_latency"] = min(results["latencies"])
            results["max_latency"] = max(results["latencies"])
            results["avg_latency"] = sum(results["latencies"]) / len(results["latencies"])
            results["median_latency"] = sorted(results["latencies"])[len(results["latencies"]) // 2]

        if results["input_tokens"]:
            results["avg_input_tokens"] = sum(results["input_tokens"]) / len(
                results["input_tokens"]
            )

        if results["output_tokens"]:
            results["avg_output_tokens"] = sum(results["output_tokens"]) / len(
                results["output_tokens"]
            )

        # 计算成功率
        results["success_rate"] = results["success_count"] / iterations if iterations > 0 else 0.0

        return results

    def format_prompt(self, system_prompt: str, user_prompt: str) -> List[Dict[str, str]]:
        """
        格式化提示词为消息格式

        Args:
            system_prompt: 系统提示词
            user_prompt: 用户提示词

        Returns:
            消息列表
        """
        messages = []

        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})

        if user_prompt:
            messages.append({"role": "user", "content": user_prompt})

        return messages
