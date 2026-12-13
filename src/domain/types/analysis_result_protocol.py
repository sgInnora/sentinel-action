"""
AnalysisResult Protocol — 21个分散定义的最小公共接口

5LLM共识(R23 Architect PROCEED + R25 Coder):
- 使用Protocol(runtime_checkable)定义最小公共接口
- 不修改现有21个实现,保持向后兼容
- 提供 to_unified_result() 转换函数,将任意变体转为统一版本
- 提供 is_analysis_result() 检查函数

21个变体的公共字段(Protocol只包含这些):
- findings: 分析发现列表
- errors: 错误信息
- metadata: 元数据
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from typing import Any, Dict, List, Protocol, Union, runtime_checkable


logger = logging.getLogger(__name__)


@runtime_checkable
class AnalysisResultProtocol(Protocol):
    """AnalysisResult 最小公共接口

    所有21个变体都应满足此接口(至少包含findings和errors)。
    不要求computed properties(critical_count等),因为多数变体没有实现。

    Usage:
        if isinstance(result, AnalysisResultProtocol):
            for finding in result.findings:
                process(finding)
    """

    findings: List[Any]
    errors: List[str]
    metadata: Dict[str, Any]


def is_analysis_result(obj: Any) -> bool:
    """检查对象是否满足 AnalysisResult 最小接口

    支持: Pydantic model, dataclass, namedtuple, plain object, dict
    """
    if isinstance(obj, AnalysisResultProtocol):
        return True

    # dict-like 对象
    if isinstance(obj, dict):
        return "findings" in obj

    # 含 findings 属性的对象
    return hasattr(obj, "findings")


def to_unified_result(obj: Any) -> AnalysisResult:
    """将任意 AnalysisResult 变体转换为统一版本

    转换策略:
    1. 如果已是统一 AnalysisResult → 直接返回
    2. 如果是 dict → 用 AnalysisResult(**filtered_fields) 构建
    3. 如果是对象 → 提取已知字段构建

    未知字段放入 metadata 保留。
    """
    from .entities import AnalysisResult, SecurityFinding
    from .finding_adapter import FindingAdapter

    if isinstance(obj, AnalysisResult):
        return obj

    # 提取数据
    if isinstance(obj, dict):
        data = obj
    elif hasattr(obj, "__dict__"):
        data = {k: v for k, v in obj.__dict__.items() if not k.startswith("_")}
    elif hasattr(obj, "_asdict"):
        data = obj._asdict()
    else:
        logger.warning("Cannot convert %s to AnalysisResult", type(obj).__name__)
        return AnalysisResult()

    # 已知字段
    known_fields = {"findings", "scan_duration", "scanned_files", "errors", "warnings", "metadata"}
    mapped = {}
    extra = {}

    for key, value in data.items():
        if key in known_fields:
            mapped[key] = value
        else:
            extra[key] = value

    # 转换 findings 为统一格式
    raw_findings = mapped.get("findings", [])
    if raw_findings:
        unified_findings = []
        for f in raw_findings:
            try:
                sf = FindingAdapter.from_any(f)
                unified_findings.append(sf)
            except Exception:
                # 保留无法转换的 finding 作为最小实例
                unified_findings.append(SecurityFinding(rule_id=str(f)[:100]))
        mapped["findings"] = unified_findings

    # 额外字段合入 metadata
    existing_meta = mapped.get("metadata", {})
    if isinstance(existing_meta, dict):
        existing_meta.update(extra)
    elif extra:
        existing_meta = extra
    mapped["metadata"] = existing_meta

    # 确保类型正确
    if "scan_duration" in mapped:
        try:
            mapped["scan_duration"] = float(mapped["scan_duration"])
        except (TypeError, ValueError):
            mapped["scan_duration"] = 0.0

    if "scanned_files" in mapped:
        try:
            mapped["scanned_files"] = int(mapped["scanned_files"])
        except (TypeError, ValueError):
            mapped["scanned_files"] = 0

    for list_field in ("errors", "warnings"):
        if list_field in mapped and not isinstance(mapped[list_field], list):
            mapped[list_field] = [str(mapped[list_field])]

    return AnalysisResult(**mapped)
