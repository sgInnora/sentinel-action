#!/usr/bin/env python3
"""
AI服务API装饰器
-------------

提供参数标准化、结果格式化和兼容性装饰器。
"""

import functools
import json
import logging
from collections.abc import Callable
from typing import Any, Dict, Generic, List, Optional, TypeVar, Union


# 配置日志
logger = logging.getLogger(__name__)

# 类型变量
T = TypeVar("T")
R = TypeVar("R")


# 参数标准化装饰器
def normalize_params(func: Any) -> Any:
    """标准化API参数，确保兼容性"""

    @functools.wraps(func)
    def wrapper(self, *args: Any, **kwargs: Any) -> Any:
        # 处理温度参数 - 确保一致性
        if "temperature" in kwargs:
            temp = kwargs["temperature"]
            # 不同服务有不同的温度范围，标准化为0-1
            if temp > 2.0:  # 可能是错误值
                logger.warning(f"Temperature {temp} exceeds maximum, clamping to 1.0")
                kwargs["temperature"] = 1.0
            elif temp < 0.0:
                logger.warning(f"Temperature {temp} below minimum, clamping to 0.0")
                kwargs["temperature"] = 0.0

        # 处理模型名称 - 支持别名
        if "model" in kwargs:
            model_name = kwargs["model"]

            # 统一模型名称映射
            MODEL_ALIASES = {
                # OpenAI别名
                "gpt4": "gpt-4",
                "gpt-4-turbo": "gpt-4-0613",
                "turbo": "gpt-3.5-turbo",
                # Anthropic别名
                "claude": "claude-3-sonnet-20240229",
                "claude-opus": "claude-3-opus-20240229",
                "claude-haiku": "claude-3-haiku-20240307",
                # Ollama别名
                "llama": "llama3",
                "mistral-7b": "mistral:7b",
            }

            if model_name in MODEL_ALIASES:
                kwargs["model"] = MODEL_ALIASES[model_name]
                logger.debug(f"Normalized model name from {model_name} to {kwargs['model']}")

        # 处理最大令牌数量 - 确保合理值
        if "max_tokens" in kwargs:
            max_tokens = kwargs["max_tokens"]
            if max_tokens <= 0:
                logger.warning(f"Invalid max_tokens {max_tokens}, setting to default")
                kwargs.pop("max_tokens")
            elif max_tokens > 8192:
                logger.warning(f"max_tokens {max_tokens} may exceed some model limits")

        # 处理各种形式的system prompt参数
        if "system_prompt" in kwargs and "system_message" not in kwargs:
            kwargs["system_message"] = kwargs["system_prompt"]
        elif "system_message" in kwargs and "system_prompt" not in kwargs:
            kwargs["system_prompt"] = kwargs["system_message"]

        return func(self, *args, **kwargs)

    return wrapper


# 结果格式化装饰器
def format_result(output_format: Optional[Any] = None) -> Any:
    """格式化API结果，确保一致输出"""

    def decorator(func: Any) -> Any:
        @functools.wraps(func)
        def wrapper(self, *args: Any, **kwargs: Any) -> Any:
            # 提取所需的输出格式
            format_type = kwargs.pop("output_format", output_format)

            # 执行原始函数
            result = func(self, *args, **kwargs)

            # 对结果应用格式化
            if format_type:
                try:
                    formatted_result = self._format_output(result, format_type)
                    return formatted_result
                except Exception as e:
                    logger.error(f"Error formatting output: {e}")
                    # 返回原始结果
                    return result
            return result

        return wrapper

    return decorator


# 应用兼容装饰器到服务类
def apply_compatibility(service_class: Any) -> Any:
    """将兼容装饰器应用到服务类的所有API方法"""
    methods_to_wrap = [
        "generate_response",
        "analyze_code",
        "analyze_binary",
        "generate_verification_code",
        "generate_security_report",
    ]

    for method_name in methods_to_wrap:
        if hasattr(service_class, method_name):
            original_method = getattr(service_class, method_name)
            # 应用参数标准化
            normalized_method = normalize_params(original_method)
            setattr(service_class, method_name, normalized_method)

    logger.debug(f"Applied compatibility decorators to {service_class.__name__}")
    return service_class
