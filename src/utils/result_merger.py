#!/usr/bin/env python3

"""
结果合并工具

提供合并来自不同分析引擎的分析结果的工具函数，支持基于关键字段的智能合并和重复消除。
"""

import logging
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 配置日志
logger = logging.getLogger(__name__)


def merge_analysis_results(
    results_a: List[Dict[str, Any]],
    results_b: List[Dict[str, Any]],
    key_fields: List[str] = None,
    priority_fields: List[str] = None,
    merge_duplicates: bool = True,
) -> List[Dict[str, Any]]:
    """
    智能合并两个结果列表，避免重复并整合信息

    Args:
        results_a: 第一个结果列表
        results_b: 第二个结果列表
        key_fields: 用于比较的关键字段
        priority_fields: 在冲突时优先保留的字段
        merge_duplicates: 是否合并重复项

    Returns:
        合并后的结果列表
    """
    if not results_a:
        return results_b or []

    if not results_b:
        return results_a or []

    key_fields = key_fields or ["name", "type"]
    priority_fields = priority_fields or ["severity", "description"]

    # 用于跟踪重复项
    merged_results = []
    processed_keys = set()

    # 创建结果B的索引
    results_b_index = {}
    for item in results_b:
        key = _create_item_key(item, key_fields)
        if key:
            results_b_index[key] = item

    # 处理结果A中的项
    for item_a in results_a:
        key = _create_item_key(item_a, key_fields)

        if not key:
            merged_results.append(item_a)
            continue

        # 检查是否在结果B中有匹配项
        if key in results_b_index:
            item_b = results_b_index[key]

            if merge_duplicates:
                # 合并两个项
                merged_item = _merge_items(item_a, item_b, priority_fields)
                merged_results.append(merged_item)
            else:
                # 添加两个项，标记可能的重复
                item_a["possible_duplicate"] = True
                item_b["possible_duplicate"] = True
                merged_results.append(item_a)
                merged_results.append(item_b)

            processed_keys.add(key)
        else:
            # 结果B中没有匹配项，直接添加
            merged_results.append(item_a)

    # 添加结果B中未处理的项
    for item_b in results_b:
        key = _create_item_key(item_b, key_fields)
        if key and key not in processed_keys:
            merged_results.append(item_b)

    return merged_results


def _create_item_key(item: Dict[str, Any], key_fields: List[str]) -> Optional[str]:
    """
    为项创建唯一键

    Args:
        item: 字典项
        key_fields: 关键字段列表

    Returns:
        唯一键字符串
    """
    if not item:
        return None

    key_parts = []
    for field in key_fields:
        if field in item:
            value = item[field]
            # 将复杂类型转换为字符串
            if isinstance(value, (dict, list, tuple, set)):
                value = str(value)
            key_parts.append(f"{field}:{value}")

    if not key_parts:
        return None

    return "||".join(key_parts)


def _merge_items(
    item_a: Dict[str, Any],
    item_b: Dict[str, Any],
    priority_fields: List[str],
) -> Dict[str, Any]:
    """
    合并两个项

    Args:
        item_a: 第一个项
        item_b: 第二个项
        priority_fields: 优先字段列表

    Returns:
        合并后的项
    """
    # 创建基础项
    merged = item_a.copy()

    # 加入item_b中的附加字段
    for key, value in item_b.items():
        if key not in merged:
            # 如果字段在item_a中不存在，则添加
            merged[key] = value
        elif key in priority_fields:
            # 如果是优先字段，使用更明确的值
            merged_value = _select_better_value(merged[key], value)
            if merged_value != merged[key]:
                merged[key] = merged_value
        elif isinstance(merged[key], list) and isinstance(value, list):
            # 如果都是列表，则合并去重
            merged[key] = list(set(merged[key] + value))
        elif isinstance(merged[key], dict) and isinstance(value, dict):
            # 如果都是字典，则递归合并
            merged[key] = {**merged[key], **value}

    # 添加来源标记
    sources = set()
    if "source" in item_a:
        sources.add(item_a["source"])
    if "source" in item_b:
        sources.add(item_b["source"])

    if sources:
        merged["sources"] = list(sources)

    return merged


def _select_better_value(value_a: Any, value_b: Any) -> Any:
    """
    选择两个值中更好的一个

    Args:
        value_a: 第一个值
        value_b: 第二个值

    Returns:
        选择的值
    """
    # 如果一个值为空，选择非空值
    if not value_a:
        return value_b
    if not value_b:
        return value_a

    # 对于严重性，选择更高的值
    if isinstance(value_a, str) and isinstance(value_b, str):
        if "severity" in str(value_a).lower() or "severity" in str(value_b).lower():
            severity_levels = {
                "critical": 4,
                "high": 3,
                "medium": 2,
                "low": 1,
                "info": 0,
            }

            level_a = 0
            level_b = 0

            for level, score in severity_levels.items():
                if level in value_a.lower():
                    level_a = score
                if level in value_b.lower():
                    level_b = score

            return value_a if level_a >= level_b else value_b

    # 长度更长的描述通常更详细
    if isinstance(value_a, str) and isinstance(value_b, str):
        if len(value_a) > len(value_b) * 1.5:
            return value_a
        if len(value_b) > len(value_a) * 1.5:
            return value_b

    # 默认保留value_a
    return value_a
