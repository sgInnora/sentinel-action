#!/usr/bin/env python3

"""
二进制分析熵值计算工具

此模块提供计算二进制数据熵值的函数，用于检测加密、压缩或混淆的数据。
熵值范围从0.0（完全可预测）到8.0（完全随机）。

作者: Claude
日期: 2025-04-06
"""

import logging
import math
from collections import defaultdict
from typing import Any, BinaryIO, Dict, List, Optional, Union


logger = logging.getLogger("binary_analysis.utils.entropy")


def calculate_entropy(data: bytes) -> float:
    """计算二进制数据的熵值

    Args:
        data: 二进制数据

    Returns:
        熵值 (0.0-8.0)
    """
    if not data:
        return 0.0

    size = len(data)
    byte_count = defaultdict(int)

    # 统计每个字节出现的次数
    for byte in data:
        byte_count[byte] += 1

    # 计算熵值
    entropy = 0.0
    for count in byte_count.values():
        probability = count / size
        entropy -= probability * math.log2(probability)

    return entropy


def calculate_file_entropy(file_path: str) -> float:
    """计算整个文件的熵值

    Args:
        file_path: 文件路径

    Returns:
        熵值 (0.0-8.0)
    """
    try:
        with open(file_path, "rb") as f:
            data = f.read()
        return calculate_entropy(data)
    except Exception as e:
        logger.error(f"计算文件熵值时出错: {e!s}")
        return 0.0


def calculate_file_section_entropy(file_path: str, offset: int, size: int) -> float:
    """计算文件指定区域的熵值

    Args:
        file_path: 文件路径
        offset: 区域起始偏移
        size: 区域大小

    Returns:
        熵值 (0.0-8.0)
    """
    if size == 0:
        return 0.0

    try:
        with open(file_path, "rb") as f:
            f.seek(offset)
            data = f.read(size)
        return calculate_entropy(data)
    except Exception as e:
        logger.error(f"计算文件区域熵值时出错: {e!s}")
        return 0.0


def is_probably_packed(entropy: float) -> bool:
    """根据熵值判断数据是否可能被加密或打包

    Args:
        entropy: 熵值

    Returns:
        如果熵值高于阈值，返回True，否则返回False
    """
    # 熵值高于7.0通常表示数据被加密或打包
    return entropy > 7.0


def analyze_section_entropy(file_path: str, sections: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """分析文件的各个区域的熵值

    Args:
        file_path: 文件路径
        sections: 区域信息列表，每个区域要包含offset和size字段

    Returns:
        包含熵值和是否可能加密的区域信息列表
    """
    results = []

    for section in sections:
        offset = section.get("offset", 0)
        size = section.get("size", 0)

        if size > 0:
            entropy = calculate_file_section_entropy(file_path, offset, size)
            packed = is_probably_packed(entropy)

            result = section.copy()
            result["entropy"] = entropy
            result["possibly_packed"] = packed

            results.append(result)

    return results
