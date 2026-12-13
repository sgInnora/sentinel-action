#!/usr/bin/env python3
"""
AI服务API兼容层
-------------

确保所有服务提供者实现统一接口，包括参数标准化和格式转换。
"""

from .decorators import apply_compatibility, format_result, normalize_params
from .param_normalizer import normalize_model_name, normalize_prompt, normalize_temperature
from .result_formatter import convert_claude_format, convert_openai_format, format_output


__all__ = [
    "normalize_params",
    "format_result",
    "apply_compatibility",
    "normalize_temperature",
    "normalize_model_name",
    "normalize_prompt",
    "format_output",
    "convert_openai_format",
    "convert_claude_format",
]
