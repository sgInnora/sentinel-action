#!/usr/bin/env python3
"""
结果格式化工具
------------

提供用于格式化不同AI服务输出结果的工具函数。
"""

import json
import logging
from typing import Any, Dict, List, Optional, Union


# 配置日志
logger = logging.getLogger(__name__)


def format_output(result: Any, format_type: str) -> Any:
    """
    根据指定格式转换输出结果

    Args:
        result: 原始结果
        format_type: 目标格式类型 ('json', 'dict', 'string', etc.)

    Returns:
        格式化后的结果
    """
    if format_type == "json":
        # 尝试将结果转换为JSON字符串
        if isinstance(result, (dict, list)):
            try:
                return json.dumps(result, ensure_ascii=False, indent=2)
            except Exception as e:
                logger.error(f"Error converting to JSON: {e}")
                return result
        elif isinstance(result, str):
            # 检查是否已经是有效的JSON字符串
            try:
                json.loads(result)
                return result  # 已经是JSON字符串
            except Exception:
                # 不是有效的JSON，尝试作为文本转换
                return json.dumps({"text": result}, ensure_ascii=False)
        else:
            # 其他类型，尝试转换
            try:
                return json.dumps({"result": result}, ensure_ascii=False)
            except Exception as e:
                logger.error(f"Error converting to JSON: {e}")
                return str(result)

    elif format_type == "dict":
        # 尝试将结果转换为字典
        if isinstance(result, dict):
            return result
        if isinstance(result, str):
            # 尝试解析JSON字符串为字典
            try:
                parsed = json.loads(result)
                if isinstance(parsed, dict):
                    return parsed
                return {"text": result}
            except Exception:
                # 不是有效的JSON，作为文本返回
                return {"text": result}
        else:
            # 其他类型，打包到字典中
            return {"result": result}

    elif format_type == "string" or format_type == "text":
        # 确保结果是字符串
        if isinstance(result, str):
            return result
        # 尝试转换为字符串
        try:
            if isinstance(result, (dict, list)):
                return json.dumps(result, ensure_ascii=False)
            return str(result)
        except Exception as e:
            logger.error(f"Error converting to string: {e}")
            return str(result)

    elif format_type == "markdown":
        # 尝试将结果格式化为Markdown
        if isinstance(result, str):
            # 已经是字符串，假设它可能已经包含Markdown
            return result
        if isinstance(result, dict):
            # 尝试将字典转换为Markdown
            try:
                md_output = ""
                # 如果有标题，添加为一级标题
                if "title" in result:
                    md_output += f"# {result['title']}\n\n"

                # 如果有摘要，添加为引用
                if "summary" in result:
                    md_output += f"> {result['summary']}\n\n"

                # 处理主要内容
                if "content" in result:
                    md_output += result["content"]
                elif "text" in result:
                    md_output += result["text"]
                else:
                    # 没有明确的内容字段，尝试格式化整个对象
                    for key, value in result.items():
                        if key not in ["title", "summary"]:
                            md_output += f"## {key.capitalize()}\n\n"
                            if isinstance(value, str):
                                md_output += f"{value}\n\n"
                            else:
                                md_output += f"```json\n{json.dumps(value, ensure_ascii=False, indent=2)}\n```\n\n"

                return md_output
            except Exception as e:
                logger.error(f"Error formatting as markdown: {e}")
                return str(result)
        else:
            # 其他类型，简单转换为字符串
            return str(result)

    # 未知格式或不支持，返回原始结果
    logger.warning(f"Unknown output format: {format_type}, returning original result")
    return result


def convert_openai_format(response: Any) -> Dict[str, Any]:
    """
    将OpenAI API响应格式转换为标准格式

    Args:
        response: OpenAI API响应

    Returns:
        标准化的响应字典
    """
    try:
        # 处理不同的OpenAI响应格式
        if isinstance(response, str):
            # 已经是文本，直接返回
            return {"text": response}

        if isinstance(response, dict):
            # 检查是否是OpenAI的预期响应格式
            if "choices" in response:
                choices = response["choices"]
                if choices and len(choices) > 0:
                    choice = choices[0]

                    # 检查不同的响应格式
                    if "text" in choice:
                        # 老版本的completions API
                        return {"text": choice["text"]}

                    if "message" in choice and "content" in choice["message"]:
                        # 新版chatCompletions API
                        return {"text": choice["message"]["content"]}

                    if "delta" in choice and "content" in choice["delta"]:
                        # 流式响应片段
                        return {"text": choice["delta"]["content"]}

            # 如果响应不符合预期格式，尝试提取text字段
            if "text" in response:
                return {"text": response["text"]}

        # 无法识别格式，返回原始响应
        logger.warning("Unknown OpenAI response format, returning unchanged")
        return {"original": response, "text": str(response)}

    except Exception as e:
        logger.error(f"Error converting OpenAI format: {e}")
        # 发生异常，返回原始响应
        return {"error": str(e), "original": response}


def convert_claude_format(response: Any) -> Dict[str, Any]:
    """
    将Claude API响应格式转换为标准格式

    Args:
        response: Claude API响应

    Returns:
        标准化的响应字典
    """
    try:
        # 处理不同的Claude响应格式
        if isinstance(response, str):
            # 已经是文本，直接返回
            return {"text": response}

        if isinstance(response, dict):
            # 检查Claude API的预期响应格式
            if "content" in response and isinstance(response["content"], list):
                # Claude 3 API格式
                content_parts = response["content"]
                texts = []

                for part in content_parts:
                    if part.get("type") == "text":
                        texts.append(part.get("text", ""))

                return {"text": "".join(texts)}

            if "completion" in response:
                # 旧版Claude API格式
                return {"text": response["completion"]}

            if "text" in response:
                # 可能是简化的响应格式
                return {"text": response["text"]}

        # 无法识别格式，返回原始响应
        logger.warning("Unknown Claude response format, returning unchanged")
        return {"original": response, "text": str(response)}

    except Exception as e:
        logger.error(f"Error converting Claude format: {e}")
        # 发生异常，返回原始响应
        return {"error": str(e), "original": response}
