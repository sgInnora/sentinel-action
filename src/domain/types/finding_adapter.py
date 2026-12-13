"""
SecurityFinding 适配器 — 将17种分散定义无损转换为统一实体

5LLM共识(R9 Architect推荐路径B):
- 旧代码无需立即重构
- 转换逻辑可单元测试
- 在pipeline边界统一格式

Usage:
    from src.domain.types.finding_adapter import FindingAdapter

    # 从 dataclass 转换
    unified = FindingAdapter.from_any(old_finding)

    # 从 dict 转换
    unified = FindingAdapter.from_dict({"title": "SQLi", "severity": "high"})

    # 批量转换
    unified_list = FindingAdapter.from_list(old_findings)
"""

from __future__ import annotations

import logging
import re
from collections.abc import Sequence
from typing import Any, Dict, List, Optional, Union

from .entities import SecurityFinding
from .enums import Severity


logger = logging.getLogger(__name__)

# 常见字段名映射: 旧名称 → SecurityFinding字段名
_FIELD_MAPPING = {
    # rule_id 候选
    "vuln_type": "rule_id",
    "vulnerability_type": "rule_id",
    "category": "rule_id",
    "requirement_id": "rule_id",
    "id": "rule_id",
    "rule_name": "rule_id",
    # title 候选
    "name": "title",
    # description 保持不变
    # severity 候选
    "severity_level": "severity",
    # evidence 候选
    "match_text": "evidence",
    "line_content": "evidence",
    "details": "evidence",
    # file_path 候选
    "location": "file_path",
    "resource": "file_path",
    "source_file": "file_path",
    # cwe_id 保持不变
    # cvss 候选
    "cvss_score": "cvss",
    # remediation 候选
    "recommendation": "remediation",
    "fix": "remediation",
}

# 统一 SecurityFinding 的已知字段
_KNOWN_FIELDS = {
    "rule_id",
    "title",
    "description",
    "severity",
    "risk_level",
    "confidence",
    "file_path",
    "line_number",
    "cwe_id",
    "cvss",
    "evidence",
    "remediation",
    "references",
    "module",
    "metadata",
    "created_at",
}


def _normalize_severity(value: Any) -> Severity:
    """将任意严重级别值规范化为统一Severity枚举"""
    if isinstance(value, Severity):
        return value
    if value is None:
        return Severity.INFO

    # 字符串形式
    if isinstance(value, str):
        try:
            return Severity.from_string(value)
        except ValueError:
            logger.warning("Unknown severity value: %r, defaulting to INFO", value)
            return Severity.INFO

    # 整数形式 (旧代码: CRITICAL=5, HIGH=4, MEDIUM=3, LOW=2, INFO=1)
    if isinstance(value, int):
        int_map = {
            5: Severity.CRITICAL,
            4: Severity.HIGH,
            3: Severity.MEDIUM,
            2: Severity.LOW,
            1: Severity.INFO,
            0: Severity.INFO,
        }
        return int_map.get(value, Severity.INFO)

    # Enum形式 (旧的非统一Enum)
    if hasattr(value, "value"):
        return _normalize_severity(value.value)
    if hasattr(value, "name"):
        return _normalize_severity(value.name)

    return Severity.INFO


def _parse_location(location: str) -> tuple[Optional[str], Optional[int]]:
    """解析 'file:line' 或路径字符串"""
    if not location:
        return None, None

    # 尝试 file:line 格式
    match = re.match(r"^(.+):(\d+)$", location)
    if match:
        return match.group(1), int(match.group(2))

    return location, None


def _clamp_confidence(value: Any) -> float:
    """钳制置信度到 0.0-1.0"""
    if value is None:
        return 0.0
    try:
        v = float(value)
    except (TypeError, ValueError):
        return 0.0
    # 百分比转小数
    if v > 1.0 and v <= 100.0:
        v = v / 100.0
    return max(0.0, min(1.0, v))


class FindingAdapter:
    """将分散的SecurityFinding定义无损转换为统一实体"""

    @staticmethod
    def from_any(obj: Any) -> SecurityFinding:
        """从任意对象转换(dataclass/namedtuple/dict/Pydantic model)"""
        if isinstance(obj, SecurityFinding):
            return obj

        if isinstance(obj, dict):
            return FindingAdapter.from_dict(obj)

        # dataclass / namedtuple / 任意对象 → dict
        if hasattr(obj, "__dict__"):
            data = {}
            for key, val in obj.__dict__.items():
                if not key.startswith("_"):
                    data[key] = val
            return FindingAdapter.from_dict(data)

        if hasattr(obj, "_asdict"):
            return FindingAdapter.from_dict(obj._asdict())

        logger.warning("Cannot adapt %s to SecurityFinding", type(obj).__name__)
        return SecurityFinding(rule_id=str(obj))

    @staticmethod
    def from_dict(data: Dict[str, Any]) -> SecurityFinding:
        """从字典转换，处理字段名映射和值规范化"""
        mapped: Dict[str, Any] = {}
        extra: Dict[str, Any] = {}

        for key, value in data.items():
            # 映射到统一字段名
            target = _FIELD_MAPPING.get(key, key)

            if target in _KNOWN_FIELDS:
                mapped[target] = value
            else:
                extra[target] = value

        # 规范化特殊字段
        if "severity" in mapped:
            mapped["severity"] = _normalize_severity(mapped["severity"])

        if "confidence" in mapped:
            mapped["confidence"] = _clamp_confidence(mapped["confidence"])

        if "file_path" in mapped and "line_number" not in mapped:
            fp, ln = _parse_location(str(mapped["file_path"]))
            mapped["file_path"] = fp
            if ln is not None:
                mapped["line_number"] = ln

        # 额外字段放入metadata
        if extra:
            existing_meta = mapped.get("metadata", {})
            if isinstance(existing_meta, dict):
                existing_meta.update(extra)
            mapped["metadata"] = existing_meta

        return SecurityFinding(**mapped)

    @staticmethod
    def from_list(items: Sequence[Any]) -> List[SecurityFinding]:
        """批量转换"""
        return [FindingAdapter.from_any(item) for item in items]
