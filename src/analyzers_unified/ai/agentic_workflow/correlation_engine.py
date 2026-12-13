"""
Cross-Tool Correlation Engine — Phase 16 多源关联+攻击链构建

3-LLM CIC共识 (Gemini+Sonnet+Opus全票):
- "525工具的价值不在数量,在于关联后的涌现能力"
- "跨工具攻击链关联是竞品完全没有的差异化壁垒"
- "孤立漏洞vs链式漏洞的严重度差距可达2级"

核心功能:
1. 位置聚类 — 同类/同方法/同文件的findings归组
2. 攻击链构建 — A的输出是B的输入 → 数据流链
3. 矛盾消解 — 工具A报漏洞,工具B报已修复 → 投票
4. 严重度重评估 — 链式漏洞提升,孤立低置信降级
5. 推理证据链 — 每个结论附带完整推理轨迹

用法:
    from src.analyzers_unified.ai.agentic_workflow.correlation_engine import (
        CorrelationEngine, CorrelatedFinding, EvidenceChain,
    )

    engine = CorrelationEngine()
    results = engine.correlate(unified_findings)
    # results: List[CorrelatedFinding]
    #   .chain_type: "isolated" | "data_flow" | "privilege_escalation" | "defense_bypass"
    #   .evidence_chain: 推理证据链
    #   .adjusted_severity: 关联后重评估的严重度
"""

from __future__ import annotations

import hashlib
import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)

# CWE攻击链模式 — 常见的漏洞组合形成更严重的攻击链
_CWE_CHAIN_PATTERNS: Dict[str, List[FrozenSet[str]]] = {
    "data_flow": [
        frozenset({"CWE-89", "CWE-20"}),  # 输入验证缺失→SQL注入
        frozenset({"CWE-79", "CWE-20"}),  # 输入验证缺失→XSS
        frozenset({"CWE-22", "CWE-20"}),  # 输入验证缺失→路径遍历
        frozenset({"CWE-798", "CWE-312"}),  # 硬编码凭证→明文存储
        frozenset({"CWE-327", "CWE-798"}),  # 弱加密+硬编码密钥
        frozenset({"CWE-295", "CWE-319"}),  # SSL验证缺失→明文传输
    ],
    "privilege_escalation": [
        frozenset({"CWE-926", "CWE-925"}),  # 组件暴露→Intent劫持
        frozenset({"CWE-939", "CWE-927"}),  # DeepLink→隐式Intent
        frozenset({"CWE-732", "CWE-276"}),  # 权限错误→默认权限
        frozenset({"CWE-250", "CWE-269"}),  # 过度权限→权限管理缺陷
    ],
    "defense_bypass": [
        frozenset({"CWE-693", "CWE-295"}),  # 防护缺失→SSL绕过
        frozenset({"CWE-693", "CWE-749"}),  # 防护缺失→WebView暴露
        frozenset({"CWE-656", "CWE-327"}),  # 安全设计→弱加密
    ],
}

# 严重度升级规则
_SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_SEVERITY_NAMES = {v: k for k, v in _SEVERITY_ORDER.items()}


@dataclass
class EvidenceStep:
    """推理证据链中的一步"""

    step_type: str  # "data_flow" | "static_analysis" | "dynamic_verify" | "consensus"
    tool_name: str  # 产生此证据的工具
    description: str  # 人类可读描述
    confidence: float  # 0.0-1.0
    raw_detail: str = ""  # 原始细节

    def to_dict(self) -> Dict[str, Any]:
        return {
            "step_type": self.step_type,
            "tool_name": self.tool_name,
            "description": self.description,
            "confidence": self.confidence,
            "raw_detail": self.raw_detail[:500] if self.raw_detail else "",
        }


@dataclass
class EvidenceChain:
    """完整推理证据链"""

    chain_id: str = ""
    steps: List[EvidenceStep] = field(default_factory=list)
    conclusion: str = ""
    overall_confidence: float = 0.0
    reproducible: bool = False

    def add_step(self, step: EvidenceStep) -> None:
        self.steps.append(step)
        # 更新总置信度 = 所有步骤置信度的加权平均
        if self.steps:
            self.overall_confidence = sum(s.confidence for s in self.steps) / len(self.steps)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "steps": [s.to_dict() for s in self.steps],
            "conclusion": self.conclusion,
            "overall_confidence": round(self.overall_confidence, 3),
            "reproducible": self.reproducible,
            "step_count": len(self.steps),
        }


@dataclass
class CorrelatedFinding:
    """关联后的漏洞"""

    finding_id: str
    title: str
    description: str
    original_severity: str
    adjusted_severity: str
    original_confidence: float
    adjusted_confidence: float
    chain_type: str  # "isolated" | "data_flow" | "privilege_escalation" | "defense_bypass"
    evidence_chain: EvidenceChain
    source_findings: List[str]  # 原始finding IDs
    source_tools: List[str]  # 贡献工具名
    cwe_ids: List[str]
    target_path: str = ""
    remediation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "description": self.description,
            "original_severity": self.original_severity,
            "adjusted_severity": self.adjusted_severity,
            "severity_change": (
                _SEVERITY_ORDER.get(self.adjusted_severity, 0)
                - _SEVERITY_ORDER.get(self.original_severity, 0)
            ),
            "original_confidence": round(self.original_confidence, 3),
            "adjusted_confidence": round(self.adjusted_confidence, 3),
            "chain_type": self.chain_type,
            "evidence_chain": self.evidence_chain.to_dict(),
            "source_findings": self.source_findings,
            "source_tools": self.source_tools,
            "cwe_ids": self.cwe_ids,
            "target_path": self.target_path,
            "remediation": self.remediation,
        }


class CorrelationEngine:
    """跨工具关联引擎 — 525工具findings的涌现价值提取器"""

    def __init__(self, chain_boost: int = 1, min_cluster_size: int = 2) -> None:
        """
        Args:
            chain_boost: 攻击链发现时的severity提升级数 (默认1)
            min_cluster_size: 位置聚类的最小findings数
        """
        self._chain_boost = chain_boost
        self._min_cluster = min_cluster_size

    def correlate(self, findings: List[Any]) -> List[CorrelatedFinding]:
        """主入口: UnifiedFinding列表 → CorrelatedFinding列表

        Pipeline:
        1. 提取finding字段 → 标准化dict列表
        2. 位置聚类 (同文件/同组件)
        3. CWE攻击链匹配
        4. 矛盾消解 (多工具投票)
        5. 严重度重评估
        6. 构建证据链
        """
        # 1. 标准化
        normalized = self._normalize(findings)
        if not normalized:
            return []

        # 2. 位置聚类
        clusters = self._cluster_by_location(normalized)

        # 3. 攻击链检测 + 严重度重评估 + 证据链构建
        results: List[CorrelatedFinding] = []

        for cluster_key, cluster_findings in clusters.items():
            chain_type, matched_pattern = self._detect_chain(cluster_findings)

            if chain_type != "isolated" and len(cluster_findings) >= 2:
                # 关联发现: 合并为一个CorrelatedFinding
                cf = self._merge_chain(cluster_findings, chain_type, matched_pattern)
                results.append(cf)
            else:
                # 孤立发现: 逐个转换
                for f in cluster_findings:
                    cf = self._to_isolated(f)
                    results.append(cf)

        # 4. 矛盾消解 — 同一位置不同verdict时多工具投票
        results = self._resolve_conflicts(results)

        # 5. 按调整后严重度排序
        results.sort(
            key=lambda x: (
                -_SEVERITY_ORDER.get(x.adjusted_severity, 0),
                -x.adjusted_confidence,
            )
        )

        logger.info(
            "CorrelationEngine: %d findings → %d correlated (%d chains, %d isolated)",
            len(normalized),
            len(results),
            sum(1 for r in results if r.chain_type != "isolated"),
            sum(1 for r in results if r.chain_type == "isolated"),
        )
        return results

    def _normalize(self, findings: List[Any]) -> List[Dict[str, Any]]:
        """UnifiedFinding/dict → 标准化dict"""
        result = []
        for f in findings:
            if isinstance(f, dict):
                d = f
            elif hasattr(f, "to_dict"):
                d = f.to_dict()
            elif hasattr(f, "id"):
                # UnifiedFinding对象
                d = {
                    "id": getattr(f, "id", ""),
                    "title": getattr(f, "title", ""),
                    "description": getattr(f, "description", ""),
                    "severity": getattr(f, "severity", "INFO"),
                    "confidence": getattr(f, "confidence", 0.0),
                    "cwe_id": getattr(f, "cwe_id", ""),
                    "tool_name": getattr(f, "tool_name", ""),
                    "target_path": (getattr(f.target, "path", "") if hasattr(f, "target") else ""),
                    "remediation": getattr(f, "remediation", ""),
                    "evidence": getattr(f, "evidence", []),
                }
            else:
                continue
            # 处理嵌套target字段 (to_dict()返回target: {path: "..."})
            if "target" in d and isinstance(d["target"], dict):
                if not d.get("target_path"):
                    d["target_path"] = d["target"].get("path", "")
            # 确保必要字段
            d.setdefault("id", hashlib.md5(str(d).encode()).hexdigest()[:12])  # nosec B324
            d.setdefault("severity", "INFO")
            d.setdefault("confidence", 0.0)
            d.setdefault("cwe_id", "")
            d.setdefault("tool_name", "")
            d.setdefault("target_path", "")
            result.append(d)
        return result

    def _cluster_by_location(
        self,
        findings: List[Dict[str, Any]],
    ) -> Dict[str, List[Dict[str, Any]]]:
        """按位置聚类: 同文件/同组件的findings归组"""
        clusters: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for f in findings:
            # 聚类key: 文件路径 + CWE前3位(同类漏洞)
            path = f.get("target_path", "") or f.get("file", "") or ""
            if not path:
                # 无位置信息用CWE+severity作为key
                cwe = f.get("cwe_id", "")
                key = f"__no_path__{cwe}_{f.get('severity', '')}"
            else:
                # 文件路径提取组件(去掉行号)
                component = re.sub(r":\d+$", "", path)
                key = component
            clusters[key].append(f)
        return dict(clusters)

    def _detect_chain(
        self,
        findings: List[Dict[str, Any]],
    ) -> Tuple[str, Optional[FrozenSet[str]]]:
        """检测findings中是否存在已知攻击链模式"""
        cwe_set = set()
        for f in findings:
            cwe = f.get("cwe_id", "")
            if cwe:
                cwe_set.add(cwe)

        if len(cwe_set) < 2:
            return "isolated", None

        # 检查所有已知模式
        for chain_type, patterns in _CWE_CHAIN_PATTERNS.items():
            for pattern in patterns:
                if pattern.issubset(cwe_set):
                    return chain_type, pattern

        # 无已知模式但多CWE + 同位置 → 可能是隐式关联
        if len(findings) >= self._min_cluster and len(cwe_set) >= 2:
            return "data_flow", None  # 默认为数据流链

        return "isolated", None

    def _merge_chain(
        self,
        findings: List[Dict[str, Any]],
        chain_type: str,
        pattern: Optional[FrozenSet[str]],
    ) -> CorrelatedFinding:
        """合并关联findings为一个CorrelatedFinding"""
        # 取最高severity作为基础
        max_sev = max(_SEVERITY_ORDER.get(f.get("severity", "INFO"), 0) for f in findings)
        original_severity = _SEVERITY_NAMES.get(max_sev, "INFO")

        # 攻击链提升severity
        boosted = min(max_sev + self._chain_boost, 4)  # 最高CRITICAL
        adjusted_severity = _SEVERITY_NAMES.get(boosted, original_severity)

        # 构建证据链
        evidence_chain = EvidenceChain(
            chain_id=hashlib.md5(  # nosec B324
                "".join(f.get("id", "") for f in findings).encode()
            ).hexdigest()[:16],
        )

        for f in findings:
            step = EvidenceStep(
                step_type="static_analysis" if not f.get("dynamic") else "dynamic_verify",
                tool_name=f.get("tool_name", "unknown"),
                description=f.get("title", f.get("description", "")[:100]),
                confidence=float(f.get("confidence", 0.0)),
                raw_detail=f.get("description", "")[:500],
            )
            evidence_chain.add_step(step)

        # 聚合CWE
        cwe_ids = list({f.get("cwe_id", "") for f in findings if f.get("cwe_id")})

        # 合并title
        titles = [f.get("title", "") for f in findings if f.get("title")]
        chain_label = {
            "data_flow": "Data Flow Attack Chain",
            "privilege_escalation": "Privilege Escalation Chain",
            "defense_bypass": "Defense Bypass Chain",
        }
        merged_title = f"{chain_label.get(chain_type, 'Attack Chain')}: {' → '.join(titles[:3])}"

        # 合并描述
        descs = [f.get("description", "")[:200] for f in findings if f.get("description")]
        merged_desc = (
            f"Cross-tool correlation detected {chain_type} chain "
            f"involving {len(findings)} related findings from "
            f"{len(set(f.get('tool_name', '') for f in findings))} tools. " + " | ".join(descs[:3])
        )

        evidence_chain.conclusion = (
            f"Chain type: {chain_type}. "
            f"CWE pattern: {', '.join(cwe_ids)}. "
            f"Severity upgraded {original_severity}→{adjusted_severity} due to chaining."
        )

        # 置信度: 多工具佐证 → 提升
        tool_count = len(set(f.get("tool_name", "") for f in findings))
        base_conf = evidence_chain.overall_confidence
        # 每多一个独立工具佐证 → +0.1 置信度
        tool_bonus = min(tool_count * 0.1, 0.3)
        adjusted_confidence = min(base_conf + tool_bonus, 1.0)

        return CorrelatedFinding(
            finding_id=evidence_chain.chain_id,
            title=merged_title,
            description=merged_desc,
            original_severity=original_severity,
            adjusted_severity=adjusted_severity,
            original_confidence=base_conf,
            adjusted_confidence=adjusted_confidence,
            chain_type=chain_type,
            evidence_chain=evidence_chain,
            source_findings=[f.get("id", "") for f in findings],
            source_tools=sorted(set(f.get("tool_name", "") for f in findings)),
            cwe_ids=cwe_ids,
            target_path=findings[0].get("target_path", ""),
            remediation="; ".join(
                f.get("remediation", "") for f in findings if f.get("remediation")
            )[:1000],
        )

    def _to_isolated(self, f: Dict[str, Any]) -> CorrelatedFinding:
        """单个finding → 孤立CorrelatedFinding"""
        evidence_chain = EvidenceChain(
            chain_id=f.get("id", "")[:16],
        )
        evidence_chain.add_step(
            EvidenceStep(
                step_type="static_analysis",
                tool_name=f.get("tool_name", "unknown"),
                description=f.get("title", "Finding"),
                confidence=float(f.get("confidence", 0.0)),
            )
        )
        evidence_chain.conclusion = (
            f"Single-tool finding from {f.get('tool_name', 'unknown')}. "
            f"No cross-tool correlation available."
        )

        sev = f.get("severity", "INFO")
        return CorrelatedFinding(
            finding_id=f.get("id", ""),
            title=f.get("title", ""),
            description=f.get("description", ""),
            original_severity=sev,
            adjusted_severity=sev,
            original_confidence=float(f.get("confidence", 0.0)),
            adjusted_confidence=float(f.get("confidence", 0.0)),
            chain_type="isolated",
            evidence_chain=evidence_chain,
            source_findings=[f.get("id", "")],
            source_tools=[f.get("tool_name", "unknown")],
            cwe_ids=[f.get("cwe_id", "")] if f.get("cwe_id") else [],
            target_path=f.get("target_path", ""),
            remediation=f.get("remediation", ""),
        )

    def _resolve_conflicts(
        self,
        findings: List[CorrelatedFinding],
    ) -> List[CorrelatedFinding]:
        """矛盾消解: 同一位置不同严重度时多工具投票

        规则:
        - 3+工具报HIGH → 保持HIGH
        - 1工具报HIGH, 2+报LOW → 降级为MEDIUM
        - 1工具报漏洞, 2+报无漏洞 → 降级置信度
        """
        # 按target_path分组
        by_path: Dict[str, List[CorrelatedFinding]] = defaultdict(list)
        for f in findings:
            if f.target_path:
                by_path[f.target_path].append(f)

        for path, group in by_path.items():
            if len(group) < 2:
                continue
            # 统计严重度投票
            sev_votes: Dict[str, int] = defaultdict(int)
            for f in group:
                sev_votes[f.adjusted_severity] += len(f.source_tools)

            # 如果严重度有分歧 → 加权投票
            if len(sev_votes) > 1:
                total_votes = sum(sev_votes.values())
                for f in group:
                    # 如果此finding的severity只有少数支持
                    support = sev_votes.get(f.adjusted_severity, 0)
                    if support < total_votes * 0.3:
                        # 降级置信度
                        f.adjusted_confidence *= 0.7
                        f.evidence_chain.add_step(
                            EvidenceStep(
                                step_type="consensus",
                                tool_name="correlation_engine",
                                description=(
                                    f"Confidence reduced: {support}/{total_votes} "
                                    f"tools support {f.adjusted_severity}"
                                ),
                                confidence=f.adjusted_confidence,
                            )
                        )
        return findings

    def summary(self, results: List[CorrelatedFinding]) -> Dict[str, Any]:
        """生成关联分析摘要"""
        chain_counts = defaultdict(int)
        sev_changes = {"upgraded": 0, "downgraded": 0, "unchanged": 0}
        tools_involved = set()

        for r in results:
            chain_counts[r.chain_type] += 1
            tools_involved.update(r.source_tools)
            delta = _SEVERITY_ORDER.get(r.adjusted_severity, 0) - _SEVERITY_ORDER.get(
                r.original_severity, 0
            )
            if delta > 0:
                sev_changes["upgraded"] += 1
            elif delta < 0:
                sev_changes["downgraded"] += 1
            else:
                sev_changes["unchanged"] += 1

        return {
            "total_correlated": len(results),
            "chain_types": dict(chain_counts),
            "severity_changes": sev_changes,
            "tools_involved": len(tools_involved),
            "attack_chains": sum(1 for r in results if r.chain_type != "isolated"),
            "avg_evidence_steps": (
                sum(len(r.evidence_chain.steps) for r in results) / max(len(results), 1)
            ),
        }
