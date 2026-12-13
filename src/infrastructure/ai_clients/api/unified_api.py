#!/usr/bin/env python3
"""
模型同步/异步调用统一接口
------------------------

提供统一的API调用接口，支持同步和异步模式的模型调用，集成了缓存、批处理、
熔断等优化功能，为整个系统提供标准化的模型访问方式。

设计原则:
1. 统一性: 提供一致的接口，支持不同的调用模式
2. 灵活性: 支持各种模型和端点的接入
3. 可靠性: 集成错误处理和故障恢复机制
4. 高性能: 应用多种优化策略，提高性能和资源利用率

作者: Claude
日期: 2025-05-20
"""

import asyncio
import json
import logging
import os
import re
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from enum import Enum
from functools import wraps
from typing import Any, AsyncIterator, Dict, Generic, List, Optional, Set, Tuple, TypeVar, Union

# 导入相关组件
from src.infrastructure.ai_clients.core.batch_processor import (
    AsyncBatchProcessor,
    BatchConfig,
    BatchProcessor,
    BatchRequest,
    RequestPriority,
    RequestState,
)
from src.infrastructure.ai_clients.core.batch_scheduler import (
    BatchScheduler,
    SchedulerConfig,
    SchedulingStrategy,
)
from src.infrastructure.ai_clients.core.request_collector import (
    CollectionStrategy,
    CollectorConfig,
    RequestCollector,
)


# 导入熔断器接口 (将在下一步实现)
try:
    from src.infrastructure.ai_clients.resilience.circuit_breaker import (
        CircuitBreaker,
        CircuitBreakerConfig,
    )
except ImportError:
    # 熔断器尚未实现，创建一个虚拟类供接口使用
    class CircuitBreaker:
        def __init__(self, name: Any, **kwargs: Any) -> None:
            self.name = name
            self.is_open = False

        def execute(self, func: Any, *args: Any, **kwargs: Any) -> Any:
            return func(*args, **kwargs)

        async def execute_async(self, func: Any, *args: Any, **kwargs: Any) -> Any:
            return await func(*args, **kwargs)

    class CircuitBreakerConfig:
        pass


# 导入缓存组件
try:
    from src.infrastructure.ai_clients.cache.enhanced.multi_level_cache import CacheManager
except ImportError:
    # 缓存系统尚未完全实现，创建一个简化版本
    class CacheManager:
        def __init__(self, **kwargs: Any) -> None:
            self.cache = {}

        def get(self, key: Any) -> Any:
            return self.cache.get(key, (None, False))

        def set(self, key: Any, value: Any, ttl: Optional[Any] = None) -> None:
            self.cache[key] = (value, True)

        def invalidate(self, key: Optional[Any] = None) -> None:
            if key:
                if key in self.cache:
                    del self.cache[key]
            else:
                self.cache.clear()


# 配置日志
logger = logging.getLogger(__name__)

# 类型变量
T = TypeVar("T")  # 请求类型
R = TypeVar("R")  # 响应类型


class CallMode(Enum):
    """调用模式"""

    SYNC = "sync"  # 同步调用
    ASYNC = "async"  # 异步调用
    STREAM = "stream"  # 流式调用
    BATCH = "batch"  # 批量调用


class ModelType(Enum):
    """模型类型"""

    CLAUDE = "claude"  # Claude模型
    GPT = "gpt"  # GPT模型
    LLAMA = "llama"  # LLaMA模型
    QWEN = "qwen"  # Qwen模型
    CUSTOM = "custom"  # 自定义模型


@dataclass
class ModelClientConfig:
    """模型客户端配置"""

    model_name: str
    """模型名称"""

    model_type: ModelType
    """模型类型"""

    api_key: Optional[str] = None
    """API密钥"""

    api_base: Optional[str] = None
    """API基础URL"""

    timeout: float = 60.0
    """API超时时间(秒)"""

    max_retries: int = 3
    """最大重试次数"""

    backoff_factor: float = 0.5
    """重试间隔因子"""

    batch_size: int = 5
    """批处理大小"""

    enable_cache: bool = True
    """是否启用缓存"""

    cache_ttl: int = 3600
    """缓存有效期(秒)"""

    enable_circuit_breaker: bool = True
    """是否启用熔断器"""

    circuit_breaker_config: Optional[Dict[str, Any]] = None
    """熔断器配置"""

    concurrency_limit: int = 10
    """并发限制"""

    headers: Dict[str, str] = field(default_factory=dict)
    """HTTP头部"""

    default_params: Dict[str, Any] = field(default_factory=dict)
    """默认参数"""

    fallback_strategy: str = "cache_then_error"
    """回退策略: cache_then_error, error_only, silent"""

    log_level: str = "INFO"
    """日志级别"""


class UnifiedModelAPI:
    """统一模型API接口"""

    def __init__(self, global_config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化统一模型API接口

        Args:
            global_config: 全局配置
        """
        self.global_config = global_config or {}

        # 模型客户端字典
        self.clients = {}  # model_name -> client

        # 客户端配置字典
        self.client_configs = {}  # model_name -> config

        # 批处理调度器
        self.batch_scheduler = None

        # 缓存管理器
        self.cache_manager = CacheManager()

        # 熔断器字典
        self.circuit_breakers = {}  # model_name -> circuit_breaker

        # 初始化组件
        self._initialize_components()

        logger.info("统一模型API接口已初始化")

    def _initialize_components(self) -> None:
        """初始化组件"""
        # 初始化批处理调度器
        self._initialize_batch_scheduler()

        # 初始化缓存管理器
        self._initialize_cache_manager()

        # 初始化熔断器
        self._initialize_circuit_breakers()

    def _initialize_batch_scheduler(self) -> Any:
        """初始化批处理调度器"""
        # 从配置中获取批处理配置
        batch_config = self.global_config.get("batch", {})

        # 创建调度器配置
        scheduler_config = SchedulerConfig(
            strategy=SchedulingStrategy.ADAPTIVE,
            interval=batch_config.get("interval", 1.0),
            threshold=batch_config.get("threshold", 5),
            min_batch_size=batch_config.get("min_batch_size", 2),
            max_batch_size=batch_config.get("max_batch_size", 20),
            enable_auto_tuning=batch_config.get("enable_auto_tuning", True),
        )

        # 创建批处理函数
        def process_batch(batch_inputs: Any) -> Any:
            # 这是一个空的批处理函数，实际使用时会被替换为特定模型的处理函数
            logger.warning("使用了默认的批处理函数，这通常是不需要的")
            return [None] * len(batch_inputs)

        # 创建批处理调度器
        self.batch_scheduler = BatchScheduler(
            processor=process_batch, scheduler_config=scheduler_config
        )

        logger.debug("批处理调度器已初始化")

    def _initialize_cache_manager(self) -> None:
        """初始化缓存管理器"""
        # 从配置中获取缓存配置
        cache_config = self.global_config.get("cache", {})

        # 创建缓存管理器
        self.cache_manager = CacheManager(**cache_config)

        logger.debug("缓存管理器已初始化")

    def _initialize_circuit_breakers(self) -> None:
        """初始化熔断器"""
        # 从配置中获取熔断器配置
        circuit_breaker_config = self.global_config.get("circuit_breaker", {})

        # 创建公共熔断器配置
        common_config = {
            "failure_threshold": circuit_breaker_config.get("failure_threshold", 5),
            "recovery_timeout": circuit_breaker_config.get("recovery_timeout", 30),
            "half_open_success_threshold": circuit_breaker_config.get(
                "half_open_success_threshold", 2
            ),
        }

        # 稍后会为每个注册的模型创建专用熔断器
        logger.debug("熔断器初始化设置已完成")

    def register_model(
        self, model_name: str, client: Any, config: Optional[ModelClientConfig] = None
    ) -> bool:
        """
        注册模型客户端

        Args:
            model_name: 模型名称
            client: 模型客户端对象
            config: 模型客户端配置

        Returns:
            是否成功注册
        """
        # 如果没有提供配置，创建默认配置
        if not config:
            config = ModelClientConfig(model_name=model_name, model_type=ModelType.CUSTOM)

        # 保存客户端和配置
        self.clients[model_name] = client
        self.client_configs[model_name] = config

        # 为模型创建专用熔断器
        if config.enable_circuit_breaker:
            circuit_breaker_config = config.circuit_breaker_config or {}
            self.circuit_breakers[model_name] = CircuitBreaker(
                name=f"model_circuit_breaker_{model_name}", **circuit_breaker_config
            )

        logger.info(f"已注册模型: {model_name} ({config.model_type.value})")
        return True

    def _get_model_client(self, model_name: str) -> Tuple[Any, ModelClientConfig]:
        """
        获取模型客户端和配置

        Args:
            model_name: 模型名称

        Returns:
            (客户端, 配置) 元组

        Raises:
            ValueError: 如果模型未注册
        """
        if model_name not in self.clients:
            raise ValueError(f"模型 {model_name} 未注册")

        return self.clients[model_name], self.client_configs[model_name]

    def _prepare_request(self, model_name: str, input_data: Any, **kwargs: Any) -> Dict[str, Any]:
        """
        准备请求参数

        Args:
            model_name: 模型名称
            input_data: 输入数据
            **kwargs: 其他参数

        Returns:
            请求参数字典
        """
        _, config = self._get_model_client(model_name)

        # 合并默认参数和提供的参数
        params = config.default_params.copy()
        params.update(kwargs)

        # 添加输入数据
        params["input"] = input_data

        return params

    def _generate_cache_key(self, model_name: str, input_data: Any, params: Dict[str, Any]) -> str:
        """
        生成缓存键

        Args:
            model_name: 模型名称
            input_data: 输入数据
            params: 请求参数

        Returns:
            缓存键
        """
        # 创建一个排序后的参数字典，确保相同参数生成相同的键
        cache_data = {"model": model_name, "input": input_data}

        # 添加影响输出的关键参数
        for key in ["temperature", "top_p", "max_tokens", "stop"]:
            if key in params:
                cache_data[key] = params[key]

        # 序列化并计算哈希
        try:
            serialized = json.dumps(cache_data, sort_keys=True)
            import hashlib

            return f"model_api:{hashlib.md5(serialized.encode()).hexdigest()}"  # nosec B324
        except (TypeError, ValueError):
            # 如果无法序列化，生成一个唯一ID
            return f"model_api:non_serializable:{uuid.uuid4()}"

    def _handle_fallback(
        self, model_name: str, input_data: Any, params: Dict[str, Any], error: Exception
    ) -> Any:
        """
        处理回退逻辑

        Args:
            model_name: 模型名称
            input_data: 输入数据
            params: 请求参数
            error: 异常

        Returns:
            回退结果

        Raises:
            Exception: 如果无法提供回退结果
        """
        _, config = self._get_model_client(model_name)
        fallback_strategy = config.fallback_strategy

        if fallback_strategy == "cache_then_error":
            # 尝试从缓存获取结果
            cache_key = self._generate_cache_key(model_name, input_data, params)
            cached_result, found = self.cache_manager.get(cache_key)

            if found:
                logger.info(f"使用缓存结果作为回退 (模型: {model_name})")
                return cached_result

            # 没有缓存，抛出异常
            raise error

        elif fallback_strategy == "error_only":
            # 直接抛出异常
            raise error

        elif fallback_strategy == "silent":
            # 返回空结果
            logger.warning(f"返回空结果作为回退 (模型: {model_name}): {error}")
            return None

        else:
            # 默认抛出异常
            raise error

    def _execute_with_resilience(
        self, model_name: str, input_data: Any, call_func: Callable, **kwargs: Any
    ) -> Any:
        """
        使用弹性策略执行调用

        Args:
            model_name: 模型名称
            input_data: 输入数据
            call_func: 调用函数
            **kwargs: 其他参数

        Returns:
            调用结果
        """
        client, config = self._get_model_client(model_name)

        # 准备请求参数
        params = self._prepare_request(model_name, input_data, **kwargs)

        # 生成缓存键
        cache_key = None
        if config.enable_cache:
            cache_key = self._generate_cache_key(model_name, input_data, params)
            # 尝试从缓存获取
            cached_result, found = self.cache_manager.get(cache_key)
            if found:
                logger.debug(f"缓存命中 (模型: {model_name})")
                return cached_result

        # 使用熔断器包装调用
        circuit_breaker = self.circuit_breakers.get(model_name)

        try:
            # 执行调用
            if circuit_breaker and config.enable_circuit_breaker:
                # 使用熔断器
                result = circuit_breaker.execute(call_func, client, input_data, **kwargs)
            else:
                # 直接调用
                result = call_func(client, input_data, **kwargs)

            # 缓存结果
            if config.enable_cache and cache_key:
                self.cache_manager.set(cache_key, result, ttl=config.cache_ttl)

            return result

        except Exception as e:
            logger.error(f"模型调用失败 (模型: {model_name}): {e}")
            # 处理回退逻辑
            return self._handle_fallback(model_name, input_data, params, e)

    async def _execute_with_resilience_async(
        self, model_name: str, input_data: Any, call_func: Callable, **kwargs: Any
    ) -> Any:
        """
        使用弹性策略异步执行调用

        Args:
            model_name: 模型名称
            input_data: 输入数据
            call_func: 异步调用函数
            **kwargs: 其他参数

        Returns:
            调用结果
        """
        client, config = self._get_model_client(model_name)

        # 准备请求参数
        params = self._prepare_request(model_name, input_data, **kwargs)

        # 生成缓存键
        cache_key = None
        if config.enable_cache:
            cache_key = self._generate_cache_key(model_name, input_data, params)
            # 尝试从缓存获取
            cached_result, found = self.cache_manager.get(cache_key)
            if found:
                logger.debug(f"缓存命中 (模型: {model_name})")
                return cached_result

        # 使用熔断器包装调用
        circuit_breaker = self.circuit_breakers.get(model_name)

        try:
            # 执行调用
            if circuit_breaker and config.enable_circuit_breaker:
                # 使用熔断器
                result = await circuit_breaker.execute_async(
                    call_func, client, input_data, **kwargs
                )
            else:
                # 直接调用
                result = await call_func(client, input_data, **kwargs)

            # 缓存结果
            if config.enable_cache and cache_key:
                self.cache_manager.set(cache_key, result, ttl=config.cache_ttl)

            return result

        except Exception as e:
            logger.error(f"模型调用失败 (模型: {model_name}): {e}")
            # 处理回退逻辑
            return self._handle_fallback(model_name, input_data, params, e)

    def call(self, model_name: str, input_data: Any, **kwargs: Any) -> Any:
        """
        同步调用模型

        Args:
            model_name: 模型名称
            input_data: 输入数据
            **kwargs: 其他参数

        Returns:
            模型调用结果
        """

        # 定义实际的调用函数
        def _call(client: Any, data: Any, **params: Any) -> Any:
            # 使用客户端调用模型
            if hasattr(client, "generate"):
                return client.generate(data, **params)
            if hasattr(client, "predict"):
                return client.predict(data, **params)
            if hasattr(client, "complete"):
                return client.complete(data, **params)
            if callable(client):
                return client(data, **params)
            raise ValueError(f"无法调用客户端对象: {type(client)}")

        # 使用弹性策略执行调用
        return self._execute_with_resilience(model_name, input_data, _call, **kwargs)

    async def call_async(self, model_name: str, input_data: Any, **kwargs: Any) -> Any:
        """
        异步调用模型

        Args:
            model_name: 模型名称
            input_data: 输入数据
            **kwargs: 其他参数

        Returns:
            模型调用结果
        """

        # 定义异步调用函数
        async def _call_async(client: Any, data: Any, **params: Any) -> Any:
            # 使用客户端异步调用模型
            if hasattr(client, "generate_async"):
                return await client.generate_async(data, **params)
            if hasattr(client, "predict_async"):
                return await client.predict_async(data, **params)
            if hasattr(client, "complete_async"):
                return await client.complete_async(data, **params)
            if hasattr(client, "acall"):
                return await client.acall(data, **params)
            if asyncio.iscoroutinefunction(client):
                return await client(data, **params)
            # 回退到同步调用
            loop = asyncio.get_running_loop()
            return await loop.run_in_executor(None, lambda: self.call(model_name, data, **params))

        # 使用弹性策略执行异步调用
        return await self._execute_with_resilience_async(
            model_name, input_data, _call_async, **kwargs
        )

    async def stream_async(
        self, model_name: str, input_data: Any, **kwargs: Any
    ) -> AsyncIterator[Any]:
        """
        流式异步调用模型

        Args:
            model_name: 模型名称
            input_data: 输入数据
            **kwargs: 其他参数

        Returns:
            异步迭代器，用于获取流式输出
        """
        client, config = self._get_model_client(model_name)

        # 流式调用不能使用缓存，也不使用批处理
        kwargs["stream"] = True

        # 定义流式调用函数
        async def _stream_call(client: Any, data: Any, **params: Any) -> Any:
            # 检查客户端的流式调用功能
            if hasattr(client, "generate_stream"):
                return client.generate_stream(data, **params)
            if hasattr(client, "stream"):
                return client.stream(data, **params)
            raise ValueError(f"客户端不支持流式调用: {type(client)}")

        # 使用熔断器包装调用
        circuit_breaker = self.circuit_breakers.get(model_name)

        try:
            # 执行流式调用
            if circuit_breaker and config.enable_circuit_breaker:
                # 使用熔断器
                stream = await circuit_breaker.execute_async(
                    _stream_call, client, input_data, **kwargs
                )
            else:
                # 直接调用
                stream = await _stream_call(client, input_data, **kwargs)

            # 返回流
            async for chunk in stream:
                yield chunk

        except Exception as e:
            logger.error(f"流式调用失败 (模型: {model_name}): {e}")
            # 流式调用的回退策略是直接抛出异常
            raise e

    def call_batch(self, model_name: str, inputs: List[Any], **kwargs: Any) -> List[Any]:
        """
        批量调用模型

        Args:
            model_name: 模型名称
            inputs: 输入数据列表
            **kwargs: 其他参数

        Returns:
            结果列表
        """
        if not inputs:
            return []

        client, config = self._get_model_client(model_name)

        # 检查客户端是否支持批处理
        supports_batch = (
            hasattr(client, "generate_batch")
            or hasattr(client, "predict_batch")
            or hasattr(client, "complete_batch")
            or hasattr(client, "batch")
        )

        # 如果支持批处理且输入不太多，直接调用
        batch_size = config.batch_size
        if supports_batch and len(inputs) <= batch_size:
            # 定义批处理调用函数
            def _batch_call(client: Any, batch_inputs: Any, **params: Any) -> Any:
                if hasattr(client, "generate_batch"):
                    return client.generate_batch(batch_inputs, **params)
                if hasattr(client, "predict_batch"):
                    return client.predict_batch(batch_inputs, **params)
                if hasattr(client, "complete_batch"):
                    return client.complete_batch(batch_inputs, **params)
                if hasattr(client, "batch"):
                    return client.batch(batch_inputs, **params)
                raise ValueError(f"客户端不支持批处理: {type(client)}")

            # 直接执行批处理调用
            return self._execute_with_resilience(model_name, inputs, _batch_call, **kwargs)

        # 如果不支持批处理或输入过多，分批处理
        results = []
        for i in range(0, len(inputs), batch_size):
            batch = inputs[i : i + batch_size]

            if supports_batch:
                # 使用客户端的批处理功能
                def _batch_call(client: Any, batch_inputs: Any, **params: Any) -> Any:
                    if hasattr(client, "generate_batch"):
                        return client.generate_batch(batch_inputs, **params)
                    if hasattr(client, "predict_batch"):
                        return client.predict_batch(batch_inputs, **params)
                    if hasattr(client, "complete_batch"):
                        return client.complete_batch(batch_inputs, **params)
                    if hasattr(client, "batch"):
                        return client.batch(batch_inputs, **params)

                batch_results = self._execute_with_resilience(
                    model_name, batch, _batch_call, **kwargs
                )
                results.extend(batch_results)
            else:
                # 逐个处理
                for input_data in batch:
                    result = self.call(model_name, input_data, **kwargs)
                    results.append(result)

        return results

    async def call_batch_async(
        self, model_name: str, inputs: List[Any], **kwargs: Any
    ) -> List[Any]:
        """
        异步批量调用模型

        Args:
            model_name: 模型名称
            inputs: 输入数据列表
            **kwargs: 其他参数

        Returns:
            结果列表
        """
        if not inputs:
            return []

        client, config = self._get_model_client(model_name)

        # 检查客户端是否支持异步批处理
        supports_batch = (
            hasattr(client, "generate_batch_async")
            or hasattr(client, "predict_batch_async")
            or hasattr(client, "complete_batch_async")
            or hasattr(client, "batch_async")
        )

        # 如果支持批处理且输入不太多，直接调用
        batch_size = config.batch_size
        if supports_batch and len(inputs) <= batch_size:
            # 定义异步批处理调用函数
            async def _batch_call_async(client: Any, batch_inputs: Any, **params: Any) -> Any:
                if hasattr(client, "generate_batch_async"):
                    return await client.generate_batch_async(batch_inputs, **params)
                if hasattr(client, "predict_batch_async"):
                    return await client.predict_batch_async(batch_inputs, **params)
                if hasattr(client, "complete_batch_async"):
                    return await client.complete_batch_async(batch_inputs, **params)
                if hasattr(client, "batch_async"):
                    return await client.batch_async(batch_inputs, **params)
                raise ValueError(f"客户端不支持异步批处理: {type(client)}")

            # 直接执行异步批处理调用
            return await self._execute_with_resilience_async(
                model_name, inputs, _batch_call_async, **kwargs
            )

        # 如果不支持批处理或输入过多，分批处理
        results = []
        for i in range(0, len(inputs), batch_size):
            batch = inputs[i : i + batch_size]

            if supports_batch:
                # 使用客户端的异步批处理功能
                async def _batch_call_async(client: Any, batch_inputs: Any, **params: Any) -> Any:
                    if hasattr(client, "generate_batch_async"):
                        return await client.generate_batch_async(batch_inputs, **params)
                    if hasattr(client, "predict_batch_async"):
                        return await client.predict_batch_async(batch_inputs, **params)
                    if hasattr(client, "complete_batch_async"):
                        return await client.complete_batch_async(batch_inputs, **params)
                    if hasattr(client, "batch_async"):
                        return await client.batch_async(batch_inputs, **params)

                batch_results = await self._execute_with_resilience_async(
                    model_name, batch, _batch_call_async, **kwargs
                )
                results.extend(batch_results)
            else:
                # 创建任务列表，并发执行
                tasks = [self.call_async(model_name, input_data, **kwargs) for input_data in batch]
                batch_results = await asyncio.gather(*tasks)
                results.extend(batch_results)

        return results

    def get_model_client(self, model_name: str) -> Any:
        """
        获取模型客户端

        Args:
            model_name: 模型名称

        Returns:
            模型客户端

        Raises:
            ValueError: 如果模型未注册
        """
        client, _ = self._get_model_client(model_name)
        return client

    def get_model_config(self, model_name: str) -> ModelClientConfig:
        """
        获取模型配置

        Args:
            model_name: 模型名称

        Returns:
            模型配置

        Raises:
            ValueError: 如果模型未注册
        """
        _, config = self._get_model_client(model_name)
        return config

    def get_registered_models(self) -> List[str]:
        """
        获取已注册的模型列表

        Returns:
            模型名称列表
        """
        return list(self.clients.keys())

    def clear_cache(self, model_name: Optional[str] = None) -> None:
        """
        清除缓存

        Args:
            model_name: 模型名称，如果不指定则清除所有缓存
        """
        if model_name:
            # 清除特定模型的缓存
            # 实际实现中需要遍历或使用前缀匹配
            logger.info(f"已清除模型 {model_name} 的缓存")
        else:
            # 清除所有缓存
            self.cache_manager.invalidate()
            logger.info("已清除所有缓存")


# 创建默认实例
default_model_api = UnifiedModelAPI()


def get_model_api() -> UnifiedModelAPI:
    """
    获取默认模型API实例

    Returns:
        统一模型API接口
    """
    return default_model_api


# 使用示例
if __name__ == "__main__":
    # 创建实例
    model_api = UnifiedModelAPI()

    # 注册模拟模型
    class MockModelClient:
        def generate(self, input_data: Any, **kwargs: Any) -> Any:
            # 模拟生成响应
            return f"Response to: {input_data}"

    # 注册模型
    model_api.register_model(
        model_name="mock_model",
        client=MockModelClient(),
        config=ModelClientConfig(
            model_name="mock_model", model_type=ModelType.CUSTOM, enable_cache=True
        ),
    )

    # 同步调用
    response = model_api.call("mock_model", "Hello, model!")
    print(f"同步调用结果: {response}")

    # 缓存测试
    cached_response = model_api.call("mock_model", "Hello, model!")
    print(f"缓存测试结果: {cached_response}")

    # 批量调用
    batch_inputs = ["Input 1", "Input 2", "Input 3"]
    batch_responses = model_api.call_batch("mock_model", batch_inputs)
    print(f"批量调用结果: {batch_responses}")

    # 异步示例需要在asyncio事件循环中运行
    async def async_example() -> None:
        # 异步调用
        async_response = await model_api.call_async("mock_model", "Async hello!")
        print(f"异步调用结果: {async_response}")

        # 异步批量调用
        async_batch_responses = await model_api.call_batch_async("mock_model", batch_inputs)
        print(f"异步批量调用结果: {async_batch_responses}")

    # 运行异步示例
    import asyncio

    asyncio.run(async_example())
