"""
FindingConverter — SecurityFinding ↔ UnifiedFinding 双向无损转换

3-LLM CIC共识:
- Opus: Bridge Pattern双写+渐进迁移
- Gemini: Anti-Corruption Layer隔离新旧模型
- Sonnet: 双写并发需事务保证, severity归一化

用法:
    from src.domain.types.finding_converter import FindingConverter

    # SecurityFinding → UnifiedFinding
    uf = FindingConverter.to_unified(sf, tool_name="scan_secrets")

    # UnifiedFinding → SecurityFinding (向后兼容)
    sf = FindingConverter.to_legacy(uf)

    # 从原始dict转换
    uf = FindingConverter.from_tool_output(raw_dict, tool_name="analyze_binary")

    # 批量转换
    unified_list = FindingConverter.batch_to_unified(findings, tool_name="scan")

    # 展开嵌套漏洞列表(76个Easy-adapt工具)
    multi = FindingConverter.from_tool_output_multi(tool_result, tool_name="audit_di")
"""

from __future__ import annotations

import logging
import re
from collections.abc import Sequence
from typing import Any, Dict, List, Optional

from .entities import SecurityFinding
from .enums import Severity
from .unified_finding import AttackVector, TargetRef, UnifiedFinding


logger = logging.getLogger(__name__)

# Severity双向映射
_SEV_TO_LITERAL = {
    Severity.CRITICAL: "CRITICAL",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MEDIUM",
    Severity.LOW: "LOW",
    Severity.INFO: "INFO",
}
_LITERAL_TO_SEV = {v: k for k, v in _SEV_TO_LITERAL.items()}

# CWE/CVE格式规范化
_CWE_RE = re.compile(r"^(?:CWE-?)?(\d+)$", re.IGNORECASE)
_CVE_RE = re.compile(r"^(?:CVE-?)?(\d{4})-?(\d{4,})$", re.IGNORECASE)


def _normalize_cwe_id(value: Any) -> Optional[str]:
    """规范化CWE ID: 89 → CWE-89, CWE89 → CWE-89, cwe-798 → CWE-798"""
    s = str(value).strip()
    m = _CWE_RE.match(s)
    return f"CWE-{m.group(1)}" if m else None


def _normalize_cve_id(value: Any) -> Optional[str]:
    """规范化CVE ID: 2024-1234 → CVE-2024-1234"""
    s = str(value).strip()
    m = _CVE_RE.match(s)
    return f"CVE-{m.group(1)}-{m.group(2)}" if m else None


# 通用字段名映射(工具输出dict → UnifiedFinding)
_FIELD_ALIASES = {
    # severity
    "severity": "severity",
    "risk": "severity",
    "risk_level": "severity",
    "threat_level": "severity",
    "priority": "severity",
    # title
    "title": "title",
    "name": "title",
    "summary": "title",
    "finding": "title",
    "issue": "title",
    "vuln_name": "title",
    # description
    "description": "description",
    "desc": "description",
    "detail": "description",
    "details": "description",
    "message": "description",
    "msg": "description",
    "info": "description",
    # file_path → target.path
    "file_path": "_target_path",
    "filepath": "_target_path",
    "file": "_target_path",
    "path": "_target_path",
    "target_file": "_target_path",
    "source_file": "_target_path",
    "filename": "_target_path",
    "location": "_target_path",
    "resource": "_target_path",
    # line_number → target.offset
    "line_number": "_target_offset",
    "line": "_target_offset",
    "lineno": "_target_offset",
    "line_no": "_target_offset",
    # identifiers
    "cwe_id": "cwe_id",
    "cwe": "cwe_id",
    "cve_id": "cve_id",
    "cve": "cve_id",
    "mitre_technique": "mitre_technique",
    "mitre": "mitre_technique",
    "technique_id": "mitre_technique",
    # confidence
    "confidence": "confidence",
    "score": "confidence",
    # evidence
    "evidence": "_evidence",
    "match_text": "_evidence",
    "line_content": "_evidence",
    "proof": "_evidence",
    # remediation
    "remediation": "remediation",
    "recommendation": "remediation",
    "fix": "remediation",
    "mitigation": "remediation",
    # category
    "category": "_category",
    "type": "_category",
    "finding_type": "_category",
    "vuln_type": "_category",
    "vulnerability_type": "_category",
    # masvs
    "masvs_category": "masvs_category",
    "masvs": "masvs_category",
}

# UnifiedFinding的已知字段
_UF_FIELDS = {
    "id",
    "tool_name",
    "tool_category",
    "target",
    "timestamp",
    "severity",
    "cvss3_vector",
    "cvss3_score",
    "confidence",
    "cwe_id",
    "cve_id",
    "mitre_technique",
    "masvs_category",
    "title",
    "description",
    "evidence",
    "attack_chain",
    "raw_output",
    "poc_code",
    "patch_suggestion",
    "remediation",
    "verification_status",
    "validator_tool",
    "chain_id",
    "related_findings",
    "legacy_rule_id",
    "legacy_module",
    "references",
    "metadata",
}


# 这些字段在 UnifiedFinding 里是字符串。工具常把结构化结果挂在 `summary`/`finding` 这类键上，
# 别名一映射就成了 `title=<dict>`：pydantic 校验失败，落进兜底分支，**发现本身被压平成
# description**（实测 1 warning、0 error，全量扫描里没人会注意）。所以非字符串值不许直接进这些字段。
_TEXT_FIELDS = frozenset(
    {
        "title",
        "description",
        "remediation",
        "cwe_id",
        "cve_id",
        "mitre_technique",
        "masvs_category",
        "verification_status",
        "validator_tool",
        "chain_id",
        "legacy_rule_id",
        "legacy_module",
    }
)

# 结构化 summary 里可以当标题用的键，按优先级。
_TITLE_CANDIDATES = ("title", "name", "rule", "rule_name", "type", "kind", "vuln_type")


def _title_from(value: Any, tool_name: str) -> str:
    """Derive a readable title from a structured value instead of handing a dict to pydantic."""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    if isinstance(value, dict):
        for key in _TITLE_CANDIDATES:
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return candidate
        keys = ", ".join(sorted(str(k) for k in value)[:6])
        return f"{tool_name or 'tool'}: structured result ({keys})"
    if isinstance(value, (list, tuple)):
        return f"{tool_name or 'tool'}: {len(value)} item(s)"
    return str(value)


class FindingConverter:
    """SecurityFinding ↔ UnifiedFinding 双向无损转换器"""

    @staticmethod
    def to_unified(
        sf: SecurityFinding,
        tool_name: str = "",
        tool_category: str = "vuln",
    ) -> UnifiedFinding:
        """SecurityFinding → UnifiedFinding"""
        return UnifiedFinding(
            tool_name=tool_name or sf.module or "",
            tool_category=tool_category,
            target=TargetRef(
                path=sf.file_path,
                offset=f"L{sf.line_number}" if sf.line_number else None,
            ),
            timestamp=sf.created_at,
            severity=_SEV_TO_LITERAL.get(sf.severity, "INFO"),
            cvss3_score=sf.cvss,
            confidence=sf.confidence,
            cwe_id=sf.cwe_id,
            title=sf.title,
            description=sf.description,
            evidence=[sf.evidence] if sf.evidence else [],
            remediation=sf.remediation,
            references=sf.references,
            legacy_rule_id=sf.rule_id,
            legacy_module=sf.module,
            metadata=sf.metadata if isinstance(sf.metadata, dict) else {},
        )

    @staticmethod
    def to_legacy(uf: UnifiedFinding) -> SecurityFinding:
        """UnifiedFinding → SecurityFinding (向后兼容)"""
        sev = _LITERAL_TO_SEV.get(uf.severity, Severity.INFO)
        line_num = None
        if uf.target.offset and uf.target.offset.startswith("L"):
            try:
                line_num = int(uf.target.offset[1:])
            except ValueError:
                pass
        return SecurityFinding(
            rule_id=uf.legacy_rule_id or uf.id[:12],
            title=uf.title,
            description=uf.description,
            severity=sev,
            confidence=uf.confidence,
            file_path=uf.target.path,
            line_number=line_num,
            cwe_id=uf.cwe_id,
            cvss=uf.cvss3_score,
            evidence=uf.evidence[0] if uf.evidence else "",
            remediation=uf.remediation,
            references=uf.references,
            module=uf.legacy_module or uf.tool_name,
            metadata=uf.metadata,
            created_at=uf.timestamp,
        )

    @staticmethod
    def from_tool_output(
        data: Any,
        tool_name: str = "",
        tool_category: str = "vuln",
    ) -> Optional[UnifiedFinding]:
        """从工具原始输出(dict/str/list) → UnifiedFinding

        返回None表示该输出不包含有价值的发现(如error-only输出)。

        3层标准化:
        Layer 0: error-only过滤(CIC R2: 248个工具仅返回{error})
        Layer 1: 结构标准化(dict/str/list → dict)
        Layer 2: 字段映射(别名 → UnifiedFinding字段)
        Layer 3: 兜底默认值
        """
        # Layer 0: error-only过滤 (CIC R2共识: 248个工具仅返回{error})
        if isinstance(data, dict):
            meaningful_keys = set(data.keys()) - {
                "error",
                "success",
                "status",
                "message",
                "raw_output",
            }
            has_error = bool(data.get("error"))
            has_error_status = data.get("status") == "error"
            if (has_error or has_error_status) and not meaningful_keys:
                return None  # error-only输出不产生Finding

        # Layer 1: 结构标准化
        if isinstance(data, str):
            raw_dict: Dict[str, Any] = {
                "description": data[:2000],
                "raw_output": data,
            }
        elif isinstance(data, list):
            raw_dict = {
                "description": f"Found {len(data)} items",
                "raw_output": data,
                "evidence": [str(item)[:500] for item in data[:10]],
            }
        elif isinstance(data, dict):
            raw_dict = dict(data)
        else:
            raw_dict = {"description": str(data)[:2000], "raw_output": data}

        # Layer 2: 字段映射
        mapped: Dict[str, Any] = {
            "tool_name": tool_name,
            "tool_category": tool_category,
            "raw_output": raw_dict.get("raw_output", data),
        }
        target_path = None
        target_offset = None
        evidence_items: List[str] = []
        extra: Dict[str, Any] = {}

        for key, value in raw_dict.items():
            alias = _FIELD_ALIASES.get(key)
            if alias == "_target_path":
                target_path = str(value) if value else None
            elif alias == "_target_offset":
                if value is not None:
                    target_offset = f"L{value}" if isinstance(value, int) else str(value)
            elif alias == "_evidence":
                if isinstance(value, list):
                    evidence_items.extend(str(v)[:500] for v in value)
                elif value:
                    evidence_items.append(str(value)[:500])
            elif alias == "_category":
                mapped.setdefault("legacy_rule_id", str(value))
            elif alias in _TEXT_FIELDS:
                # A dict in a text field loses the whole finding, not just the field.
                if isinstance(value, str):
                    mapped[alias] = value
                elif alias == "title":
                    mapped["title"] = _title_from(value, tool_name)
                    if not isinstance(value, (int, float, bool)):
                        extra.setdefault("raw_title", value)
                elif isinstance(value, (int, float, bool)):
                    mapped[alias] = str(value)
                else:
                    extra.setdefault(alias, value)
            elif alias and alias in _UF_FIELDS:
                mapped[alias] = value
            elif key not in ("raw_output",):
                extra[key] = value

        # 组装target
        mapped["target"] = TargetRef(path=target_path, offset=target_offset)
        if evidence_items:
            mapped["evidence"] = evidence_items
        if extra:
            mapped["metadata"] = extra

        # Layer 2.5: CWE/CVE格式规范化
        if "cwe_id" in mapped and mapped["cwe_id"]:
            mapped["cwe_id"] = _normalize_cwe_id(mapped["cwe_id"])
        if "cve_id" in mapped and mapped["cve_id"]:
            mapped["cve_id"] = _normalize_cve_id(mapped["cve_id"])

        # 标题是必填字符串：没有就别让整条发现降级成 description。
        mapped.setdefault("title", f"{tool_name or 'tool'}: finding")

        # Layer 3: 构建UnifiedFinding（Pydantic validator自动归一化）
        try:
            return UnifiedFinding(**mapped)
        except Exception as e:
            logger.warning("UnifiedFinding construction failed: %s", e)
            return UnifiedFinding(
                tool_name=tool_name,
                tool_category=tool_category,
                description=str(data)[:2000],
                raw_output=data,
            )

    # 嵌套漏洞列表的常见key名
    _NESTED_FINDING_KEYS = frozenset(
        {
            "findings",
            "vulnerabilities",
            "issues",
            "results",
            "security_issues",
            "alerts",
            "detections",
            "violations",
        }
    )

    @staticmethod
    def from_tool_output_multi(
        data: Any,
        tool_name: str = "",
        tool_category: str = "vuln",
    ) -> List[UnifiedFinding]:
        """从工具输出提取所有漏洞 — 展开嵌套vulnerabilities列表。

        支持两种输入格式:
        1. 标准化工具输出: {"status": "success", "data": {"findings": [...]}}
        2. 原始dict: {"risk_level": "high", "vulnerabilities": [...]}

        返回: 每个嵌套漏洞展开为独立UnifiedFinding，继承父级context。
        """
        if not isinstance(data, dict):
            uf = FindingConverter.from_tool_output(data, tool_name, tool_category)
            return [uf] if uf else []

        # 解包标准化工具输出格式 {"status": ..., "data": {...}}
        inner = data
        if "data" in data and isinstance(data["data"], dict):
            inner = data["data"]

        # 提取父级context(risk_level, remediation等)
        parent_severity = inner.get("risk_level", inner.get("severity", ""))
        parent_remediation = inner.get("remediation", "")
        if isinstance(parent_remediation, list):
            parent_remediation = "; ".join(str(r) for r in parent_remediation[:5])
        parent_target = inner.get("file_path", inner.get("path", inner.get("location", "")))

        # 查找嵌套漏洞列表
        nested_items: List[dict] = []
        nested_key = ""
        for key in FindingConverter._NESTED_FINDING_KEYS:
            val = inner.get(key)
            if isinstance(val, list) and val:
                nested_items = val
                nested_key = key
                break

        if not nested_items:
            # 无嵌套，走单条转换
            uf = FindingConverter.from_tool_output(inner, tool_name, tool_category)
            return [uf] if uf else []

        results: List[UnifiedFinding] = []
        for item in nested_items:
            if not isinstance(item, dict):
                continue
            # 继承父级context
            enriched = dict(item)
            if not enriched.get("severity") and not enriched.get("risk_level"):
                enriched.setdefault("severity", parent_severity)
            if not enriched.get("remediation") and parent_remediation:
                enriched["remediation"] = parent_remediation
            if not enriched.get("file_path") and parent_target:
                enriched.setdefault("file_path", parent_target)
            uf = FindingConverter.from_tool_output(enriched, tool_name, tool_category)
            if uf is not None:
                results.append(uf)

        # 如果嵌套列表全部为error-only，回退到父级
        if not results:
            uf = FindingConverter.from_tool_output(data, tool_name, tool_category)
            if uf:
                results.append(uf)

        return results

    @staticmethod
    def batch_to_unified(
        items: Sequence[Any],
        tool_name: str = "",
        tool_category: str = "vuln",
    ) -> List[UnifiedFinding]:
        """批量转换(自动过滤None/error-only)"""
        results = []
        for item in items:
            if isinstance(item, UnifiedFinding):
                results.append(item)
            elif isinstance(item, SecurityFinding):
                results.append(FindingConverter.to_unified(item, tool_name, tool_category))
            else:
                uf = FindingConverter.from_tool_output(item, tool_name, tool_category)
                if uf is not None:
                    results.append(uf)
        return results
