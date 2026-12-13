#!/usr/bin/env python3
"""
参数标准化工具
------------

提供用于标准化不同AI服务之间参数差异的工具函数。
"""

import json
import logging
from typing import Any, Dict, List, Optional, Union


# 配置日志
logger = logging.getLogger(__name__)

# 模型名称映射
MODEL_ALIASES = {
    # OpenAI别名
    "gpt4": "gpt-4",
    "gpt-4-turbo": "gpt-4-0613",
    "turbo": "gpt-3.5-turbo",
    "gpt3": "gpt-3.5-turbo",
    # Anthropic别名
    "claude": "claude-3-sonnet-20240229",
    "claude-opus": "claude-3-opus-20240229",
    "claude-haiku": "claude-3-haiku-20240307",
    "claude3": "claude-3-sonnet-20240229",
    "claude-3": "claude-3-sonnet-20240229",
    "claude2": "claude-2.1",
    # Ollama别名
    "llama": "llama3",
    "llama3": "llama3",
    "mistral": "mistral:7b",
    "mistral-7b": "mistral:7b",
}

# 提供者到模型的映射
PROVIDER_MODELS = {
    "openai": ["gpt-4", "gpt-4-turbo", "gpt-3.5-turbo"],
    "anthropic": [
        "claude-3-opus-20240229",
        "claude-3-sonnet-20240229",
        "claude-3-haiku-20240307",
        "claude-2.1",
    ],
    "ollama": ["llama3", "mistral:7b", "falcon:7b", "orca-mini"],
}


def normalize_temperature(temperature: float, provider: str = None) -> float:
    """
    标准化温度参数以适应不同服务提供者

    Args:
        temperature: 原始温度值
        provider: 服务提供者名称（可选）

    Returns:
        标准化的温度值
    """
    # 确保基本范围是0-1
    if temperature < 0:
        return 0.0
    if temperature > 1.0:
        if provider == "openai" and temperature <= 2.0:
            # OpenAI接受0-2范围
            return temperature
        return 1.0

    return temperature


def normalize_model_name(model_name: str, provider: Optional[str] = None) -> str:
    """
    标准化模型名称，将别名转换为规范名称

    Args:
        model_name: 模型名称或别名
        provider: 提供者名称（如果已知）

    Returns:
        标准化的模型名称
    """
    # 检查是否有直接别名映射
    if model_name in MODEL_ALIASES:
        return MODEL_ALIASES[model_name]

    # 如果提供者已知，检查是否为该提供者的有效模型
    if provider:
        # 检查模型是否已经是有效的提供者模型
        if provider in PROVIDER_MODELS and any(
            model_name in full_name for full_name in PROVIDER_MODELS[provider]
        ):
            # 已经是有效模型，不需要更改
            return model_name

        # 尝试基于前缀匹配
        if provider == "openai" and model_name.startswith("gpt"):
            # 可能是有效的OpenAI模型，不更改
            return model_name
        if provider == "anthropic" and model_name.startswith("claude"):
            # 可能是有效的Anthropic模型，不更改
            return model_name

        # 提供者特定的默认模型
        provider_defaults = {
            "openai": "gpt-3.5-turbo",
            "anthropic": "claude-3-sonnet-20240229",
            "ollama": "llama3",
        }

        if provider in provider_defaults:
            logger.warning(
                f"Model '{model_name}' may not be valid for {provider}, using default: {provider_defaults[provider]}"
            )
            return provider_defaults[provider]

    # 无法确定，返回原始值
    return model_name


def normalize_prompt(
    prompt: Union[str, Dict[str, Any], List[Dict[str, Any]]], provider: Optional[str] = None
) -> Union[str, Dict[str, Any], List[Dict[str, Any]]]:
    """
    标准化提示，适应不同服务提供者的格式

    Args:
        prompt: 提示文本或消息对象/列表
        provider: 提供者名称（如果已知）

    Returns:
        标准化的提示
    """
    # 如果已经是字符串，保持不变
    if isinstance(prompt, str):
        return prompt

    # 处理OpenAI类型的消息格式
    if isinstance(prompt, list) and provider != "openai":
        # 将OpenAI格式的消息列表转换为纯文本提示
        # 仅在提供者不是OpenAI时执行此操作
        try:
            formatted_prompt = ""
            system_messages = []
            user_messages = []

            for msg in prompt:
                if isinstance(msg, dict) and "role" in msg and "content" in msg:
                    if msg["role"] == "system":
                        system_messages.append(msg["content"])
                    elif msg["role"] == "user":
                        user_messages.append(msg["content"])
                    elif msg["role"] == "assistant":
                        user_messages.append(f"Previous assistant response: {msg['content']}")

            # 组装提示
            if system_messages:
                formatted_prompt += "Instructions: " + " ".join(system_messages) + "\n\n"

            if user_messages:
                formatted_prompt += " ".join(user_messages)

            return formatted_prompt.strip()
        except Exception as e:
            logger.error(f"Error converting message format: {e}")
            # 如果转换失败，返回原始提示
            return prompt

    # 处理Claude类型的消息格式（如果是字典）
    if isinstance(prompt, dict) and provider == "openai":
        try:
            # 将Claude格式的字典转换为OpenAI格式
            messages = []

            if "system" in prompt:
                messages.append({"role": "system", "content": prompt["system"]})

            if "human" in prompt:
                messages.append({"role": "user", "content": prompt["human"]})

            if "assistant" in prompt:
                messages.append({"role": "assistant", "content": prompt["assistant"]})

            return messages
        except Exception as e:
            logger.error(f"Error converting Claude format: {e}")
            return prompt

    # 无法转换，返回原始值
    return prompt
