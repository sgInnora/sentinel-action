"""
SARIFFindingBridge — Phase 29.3
UnifiedFinding ↔ SARIF 2.1.0 完整双向映射 + 验证状态集成

集成点:
- UnifiedFinding (Phase 21.1) → SARIF result
- DeterministicValidator (Phase 28.3) → SARIF suppression
- FalsePositiveSuppressionEngine (Phase 29.1) → SARIF suppression
- ContextAwareFilter (Phase 29.2) → SARIF properties
- 现有 sarif_renderer.py → 共享 SARIF schema constants
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)

# SARIF 2.1.0 schema constants (与 sarif_renderer.py 共享)
SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "Innora-Sentinel"
TOOL_INFO_URI = "https://innora.ai/sentinel"
TOOL_VERSION = "0.3.8-beta"

# Severity → SARIF level 映射
_SEVERITY_TO_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

# VerificationStatus → SARIF suppression kind
_VERIFICATION_TO_SUPPRESSION = {
    "false_positive": "inSource",
    "confirmed": None,  # 不抑制
    "unverified": None,
    "hypothesis": None,
    "generating": None,
    "executing": None,
    "analyzing": None,
}


# ============================================================
# 数据模型
# ============================================================


@dataclass
class SarifConversionResult:
    """SARIF转换结果"""

    sarif_document: Dict[str, Any] = field(default_factory=dict)
    total_results: int = 0
    suppressed_count: int = 0
    rule_count: int = 0
    conversion_time_ms: float = 0.0
    errors: List[str] = field(default_factory=list)

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(
            self.sarif_document,
            indent=indent,
            ensure_ascii=False,
            default=str,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_results": self.total_results,
            "suppressed_count": self.suppressed_count,
            "rule_count": self.rule_count,
            "conversion_time_ms": round(self.conversion_time_ms, 2),
            "errors": self.errors,
        }


@dataclass
class SarifRule:
    """SARIF规则定义"""

    id: str
    name: str = ""
    short_description: str = ""
    full_description: str = ""
    help_uri: str = ""
    default_level: str = "warning"
    cwe_ids: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)

    def to_sarif(self) -> Dict[str, Any]:
        rule: Dict[str, Any] = {
            "id": self.id,
        }
        if self.name:
            rule["name"] = self.name
        if self.short_description:
            rule["shortDescription"] = {"text": self.short_description}
        if self.full_description:
            rule["fullDescription"] = {"text": self.full_description}
        if self.help_uri:
            rule["helpUri"] = self.help_uri
        rule["defaultConfiguration"] = {
            "level": self.default_level,
        }
        props: Dict[str, Any] = {}
        if self.tags:
            props["tags"] = self.tags
        if self.cwe_ids:
            props["cwe"] = self.cwe_ids
        if props:
            rule["properties"] = props
        return rule


# ============================================================
# 核心: SARIFFindingBridge
# ============================================================


class SARIFFindingBridge:
    """
    UnifiedFinding ↔ SARIF 2.1.0 双向桥

    支持:
    - UnifiedFinding → SARIF result (正向)
    - SARIF result → UnifiedFinding (反向, partial)
    - DeterministicValidator结果 → SARIF suppression
    - FP抑制结果 → SARIF suppression
    """

    def __init__(
        self,
        tool_name: str = TOOL_NAME,
        tool_version: str = TOOL_VERSION,
        include_suppressions: bool = True,
        include_graphs: bool = True,
    ):
        self._tool_name = tool_name
        self._tool_version = tool_version
        self._include_suppressions = include_suppressions
        self._include_graphs = include_graphs

    def convert_findings(
        self,
        findings: List[Dict[str, Any]],
        validation_results: Optional[Dict[str, Dict[str, Any]]] = None,
        suppression_results: Optional[Dict[str, Dict[str, Any]]] = None,
        context_results: Optional[Dict[str, Dict[str, Any]]] = None,
        target_name: str = "analysis",
    ) -> SarifConversionResult:
        """
        将一批UnifiedFinding转换为完整SARIF文档

        Args:
            findings: UnifiedFinding.to_dict() 列表
            validation_results: {finding_id: FindingValidationReport.to_dict()}
            suppression_results: {finding_id: SuppressionResult.to_dict()}
            context_results: {finding_id: ContextAnalysis.to_dict()}
            target_name: 分析目标名称

        Returns:
            SarifConversionResult
        """
        import time

        start = time.monotonic()

        validation_results = validation_results or {}
        suppression_results = suppression_results or {}
        context_results = context_results or {}

        results: List[Dict[str, Any]] = []
        rules: Dict[str, Dict[str, Any]] = {}
        suppressed_count = 0
        errors: List[str] = []

        for i, finding in enumerate(findings):
            try:
                result, rule = self._finding_to_result(
                    finding,
                    i,
                    target_name,
                    validation_results.get(finding.get("id", ""), {}),
                    suppression_results.get(finding.get("id", ""), {}),
                    context_results.get(finding.get("id", ""), {}),
                )
                results.append(result)
                if rule["id"] not in rules:
                    rules[rule["id"]] = rule

                # 计数suppression
                if "suppressions" in result and result["suppressions"]:
                    suppressed_count += 1
            except Exception as e:
                errors.append(f"Finding {i}: {e!s}")
                logger.warning("SARIF conversion error for finding %d: %s", i, e)

        # 构建完整SARIF文档
        sarif_doc = self._build_sarif_document(results, list(rules.values()), target_name)

        elapsed = (time.monotonic() - start) * 1000
        return SarifConversionResult(
            sarif_document=sarif_doc,
            total_results=len(results),
            suppressed_count=suppressed_count,
            rule_count=len(rules),
            conversion_time_ms=elapsed,
            errors=errors,
        )

    def convert_single(
        self,
        finding: Dict[str, Any],
        validation: Optional[Dict[str, Any]] = None,
        suppression: Optional[Dict[str, Any]] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """转换单个finding为SARIF result + rule"""
        return self._finding_to_result(
            finding,
            0,
            "analysis",
            validation or {},
            suppression or {},
            context or {},
        )

    def parse_sarif_result(
        self,
        result: Dict[str, Any],
        rule: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        从SARIF result解析回UnifiedFinding格式(部分字段)

        Returns:
            Dict compatible with UnifiedFinding constructor
        """
        level = result.get("level", "note")
        severity = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW"}.get(level, "INFO")

        # 提取CWE
        cwe_id = None
        taxa = result.get("taxa", [])
        if taxa:
            cwe_num = taxa[0].get("id", "")
            if cwe_num:
                cwe_id = f"CWE-{cwe_num}"

        # 提取位置
        target_path = ""
        locations = result.get("locations", [])
        if locations:
            phys = locations[0].get("physicalLocation", {})
            artifact = phys.get("artifactLocation", {})
            target_path = artifact.get("uri", "")

        # 提取描述
        msg = result.get("message", {})
        description = msg.get("text", msg.get("markdown", ""))

        finding_dict: Dict[str, Any] = {
            "tool_name": result.get("properties", {}).get("sourceTool", "unknown"),
            "severity": severity,
            "cwe_id": cwe_id,
            "title": result.get("ruleId", ""),
            "description": description,
            "target": {
                "path": target_path,
            },
        }

        # 验证状态
        suppressions = result.get("suppressions", [])
        if suppressions:
            finding_dict["verification_status"] = "false_positive"
        else:
            finding_dict["verification_status"] = "unverified"

        return finding_dict

    def write_to_file(
        self,
        conversion_result: SarifConversionResult,
        output_path: str,
    ) -> str:
        """写入SARIF文件"""
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            f.write(conversion_result.to_json())
        logger.info("SARIF written to %s", out)
        return str(out)

    # ============================================================
    # 内部方法
    # ============================================================

    def _finding_to_result(
        self,
        finding: Dict[str, Any],
        index: int,
        target_name: str,
        validation: Dict[str, Any],
        suppression: Dict[str, Any],
        context: Dict[str, Any],
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """将单个UnifiedFinding转换为SARIF result + rule"""
        finding_id = finding.get("id", f"F-{index}")
        severity = finding.get("severity", "INFO")
        if isinstance(severity, str):
            severity = severity.upper()
        cwe_id = finding.get("cwe_id", "")
        title = finding.get("title", f"Finding-{index + 1}")
        description = finding.get("description", "")
        tool_name = finding.get("tool_name", "")
        target = finding.get("target", {})
        if isinstance(target, dict):
            target_path = target.get("path", "")
            target_component = target.get("component", "")
            target_offset = target.get("offset", "")
        else:
            target_path = str(target)
            target_component = ""
            target_offset = ""

        cvss_score = finding.get("cvss3_score")
        cvss_vector = finding.get("cvss3_vector", "")
        confidence = finding.get("confidence", 0.5)
        mitre = finding.get("mitre_technique", "")
        masvs = finding.get("masvs_category", "")
        remediation = finding.get("remediation", "")

        # --- 构建Rule ---
        rule_id = cwe_id or f"SENTINEL-{tool_name}" or "SENTINEL-GENERIC"
        rule: Dict[str, Any] = {
            "id": rule_id,
            "shortDescription": {"text": title[:200]},
            "defaultConfiguration": {
                "level": _SEVERITY_TO_LEVEL.get(severity, "note"),
            },
            "properties": {
                "tags": ["security"],
            },
        }
        if cwe_id:
            rule["properties"]["cwe"] = [cwe_id]
        if masvs:
            rule["properties"]["masvs"] = masvs
        if mitre:
            rule["properties"]["mitre"] = mitre

        # --- 构建Result ---
        # 指纹
        fp_input = f"{cwe_id}:{target_path}:{target_component}:{title[:100]}"
        fingerprint = hashlib.sha256(fp_input.encode()).hexdigest()[:32]

        result: Dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": 0,
            "level": _SEVERITY_TO_LEVEL.get(severity, "note"),
            "message": {
                "text": f"{title}: {description[:500]}" if description else title,
            },
            "fingerprints": {
                "innoraSentinel/v2": fingerprint,
            },
            "properties": {
                "findingId": finding_id,
                "severity": severity,
                "confidence": confidence,
                "sourceTool": tool_name,
            },
        }

        # CVSS
        if cvss_score is not None:
            result["properties"]["cvssScore"] = cvss_score
        if cvss_vector:
            result["properties"]["cvssVector"] = cvss_vector

        # 位置
        if target_path:
            location: Dict[str, Any] = {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": self._normalize_uri(target_path),
                    },
                },
            }
            # 行号
            if target_offset:
                try:
                    line = int(target_offset)
                    location["physicalLocation"]["region"] = {
                        "startLine": line,
                    }
                except (ValueError, TypeError):
                    pass
            # 逻辑位置
            if target_component:
                location["logicalLocations"] = [
                    {
                        "name": target_component,
                        "kind": "function",
                    }
                ]
            result["locations"] = [location]

        # 证据
        evidence = finding.get("evidence", [])
        if isinstance(evidence, list) and evidence:
            snippets = []
            for ev in evidence[:3]:
                if isinstance(ev, dict):
                    content = ev.get("content", "")
                    if content:
                        snippets.append(content[:500])
            if snippets:
                result["properties"]["evidence"] = snippets

        # CWE taxonomy
        if cwe_id:
            cwe_num = cwe_id.replace("CWE-", "")
            result["taxa"] = [
                {
                    "id": cwe_num,
                    "index": 0,
                    "toolComponent": {"name": "cwe", "index": 0},
                }
            ]

        # 修复建议
        if remediation:
            rem_text = remediation if isinstance(remediation, str) else str(remediation)
            result["fixes"] = [{"description": {"text": rem_text[:500]}}]

        # MITRE ATT&CK
        if mitre:
            result["properties"]["mitreTechnique"] = mitre

        # --- 验证状态 → suppression ---
        if self._include_suppressions:
            suppressions = self._build_suppressions(finding, validation, suppression, context)
            if suppressions:
                result["suppressions"] = suppressions

        # --- 攻击链 → graph ---
        if self._include_graphs:
            attack_chain = finding.get("attack_chain", [])
            if attack_chain:
                result["graphs"] = self._attack_chain_to_graph(attack_chain)

        return result, rule

    def _build_suppressions(
        self,
        finding: Dict[str, Any],
        validation: Dict[str, Any],
        suppression: Dict[str, Any],
        context: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        """构建SARIF suppressions"""
        suppressions = []

        # 1. 来自 VerificationStatus
        vs = finding.get("verification_status", "")
        kind = _VERIFICATION_TO_SUPPRESSION.get(vs)
        if kind:
            suppressions.append(
                {
                    "kind": kind,
                    "justification": f"Verification status: {vs}",
                }
            )

        # 2. 来自 DeterministicValidator
        if validation.get("is_rejected"):
            suppressions.append(
                {
                    "kind": "inSource",
                    "justification": (
                        f"Deterministic validation: {validation.get('final_verdict', 'rejected')}"
                    ),
                }
            )

        # 3. 来自 FP抑制引擎
        if suppression.get("suppressed"):
            reasons = suppression.get("reasons", [])
            rules = suppression.get("matched_rules", [])
            suppressions.append(
                {
                    "kind": "inSource",
                    "justification": (
                        f"FP suppression rules: {', '.join(rules[:3])}; "
                        f"reasons: {', '.join(reasons[:3])}"
                    ),
                }
            )

        # 4. 来自 ContextAwareFilter
        if context.get("is_safe"):
            verdict = context.get("verdict", "")
            suppressions.append(
                {
                    "kind": "inSource",
                    "justification": (
                        f"Context analysis: {verdict}; {context.get('explanation', '')}"
                    ),
                }
            )

        return suppressions

    def _attack_chain_to_graph(
        self,
        attack_chain: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """攻击链 → SARIF graph"""
        if not attack_chain:
            return []

        nodes = []
        edges = []
        for step in attack_chain:
            step_id = step.get("step_id", 0)
            technique = step.get("technique", f"Step-{step_id}")
            tool = step.get("tool_used", "")
            label = f"{technique} ({tool})" if tool else technique
            node_id = f"n{step_id}"
            nodes.append(
                {
                    "id": node_id,
                    "label": {"text": label[:100]},
                }
            )
            if step_id > 0:
                edges.append(
                    {
                        "sourceNodeId": f"n{step_id - 1}",
                        "targetNodeId": node_id,
                    }
                )

        return [
            {
                "id": "attack-chain",
                "description": {"text": "Attack chain from analysis"},
                "nodes": nodes,
                "edges": edges,
            }
        ]

    def _build_sarif_document(
        self,
        results: List[Dict[str, Any]],
        rules: List[Dict[str, Any]],
        target_name: str,
    ) -> Dict[str, Any]:
        """构建完整SARIF 2.1.0文档"""
        # 更新ruleIndex
        rule_index_map = {r["id"]: i for i, r in enumerate(rules)}
        for result in results:
            rule_id = result.get("ruleId", "")
            if rule_id in rule_index_map:
                result["ruleIndex"] = rule_index_map[rule_id]

        # CWE taxonomy
        cwe_taxonomy = {
            "name": "cwe",
            "version": "4.14",
            "informationUri": "https://cwe.mitre.org/",
            "organization": "MITRE",
            "shortDescription": {"text": "Common Weakness Enumeration"},
        }

        run: Dict[str, Any] = {
            "tool": {
                "driver": {
                    "name": self._tool_name,
                    "version": self._tool_version,
                    "informationUri": TOOL_INFO_URI,
                    "rules": rules,
                    "supportedTaxonomies": [
                        {"name": "cwe", "index": 0},
                    ],
                },
            },
            "results": results,
            "taxonomies": [cwe_taxonomy],
            "invocations": [
                {
                    "executionSuccessful": True,
                    "endTimeUtc": datetime.now(UTC).isoformat(timespec="seconds"),
                    "toolExecutionNotifications": [],
                },
            ],
            "artifacts": [
                {
                    "location": {"uri": target_name},
                    "roles": ["analysisTarget"],
                }
            ],
        }

        return {
            "$schema": SARIF_SCHEMA,
            "version": SARIF_VERSION,
            "runs": [run],
        }

    def _normalize_uri(self, path: str) -> str:
        """标准化URI"""
        if not path:
            return ""
        normalized = path.replace("\\", "/")
        # 移除绝对路径前缀
        if normalized.startswith("/"):
            parts = normalized.strip("/").split("/")
            if len(parts) > 3:
                normalized = "/".join(parts[-3:])
        return normalized
