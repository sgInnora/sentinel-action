#!/usr/bin/env python3
"""
Threat Model Engine — Phase 19.1
==================================

自动化STRIDE威胁建模引擎 (5-LLM CIC共识: 3/5 P0, Critic建议半自动)

核心能力:
1. DataFlowExtractor — 从代码/分析结果提取数据流图
2. TrustBoundaryDetector — 自动识别信任边界
3. STRIDEClassifier — STRIDE六维威胁分类
4. AttackTreeBuilder — 攻击树自动构建
5. ThreatModelReport — 结构化威胁模型报告

差异化(vs竞品):
- Microsoft Threat Modeling Tool: 手动绘图,无代码分析
- OWASP Threat Dragon: 手动建模,无自动化
- IriusRisk: 问卷驱动,非代码驱动
- 我们: 代码→数据流→信任边界→STRIDE→攻击树→修复建议 全自动

集成点:
- exploit_verifier.py — 威胁可利用性验证
- sbom_attack_graph.py — 供应链组件威胁
- correlation_engine.py — 攻击链关联
- ide_sentinel_lsp.py — IDE内威胁hover信息
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ============================================================================
# 1. Enums & Constants
# ============================================================================


class STRIDECategory(StrEnum):
    """STRIDE六维威胁分类"""

    SPOOFING = "spoofing"  # 伪造身份
    TAMPERING = "tampering"  # 篡改数据
    REPUDIATION = "repudiation"  # 抵赖
    INFORMATION_DISCLOSURE = "info_disclosure"  # 信息泄露
    DENIAL_OF_SERVICE = "denial_of_service"  # 拒绝服务
    ELEVATION_OF_PRIVILEGE = "elevation_of_privilege"  # 权限提升


class TrustLevel(StrEnum):
    """信任级别"""

    UNTRUSTED = "untrusted"  # 外部输入/网络
    PARTIAL = "partial"  # 认证但未授权
    TRUSTED = "trusted"  # 内部可信组件
    PRIVILEGED = "privileged"  # 特权组件


class DataFlowType(StrEnum):
    """数据流类型"""

    HTTP_REQUEST = "http_request"
    DATABASE_QUERY = "database_query"
    FILE_IO = "file_io"
    IPC = "ipc"
    NETWORK = "network"
    MEMORY = "memory"
    USER_INPUT = "user_input"
    CRYPTO = "crypto"
    EXTERNAL_API = "external_api"


# STRIDE威胁模式库 — 基于CWE映射
STRIDE_THREAT_PATTERNS: Dict[str, Dict[str, Any]] = {
    # Spoofing
    "S-AUTH-BYPASS": {
        "category": STRIDECategory.SPOOFING,
        "name": "Authentication Bypass",
        "cwe_ids": ["CWE-287", "CWE-306"],
        "indicators": ["login", "auth", "authenticate", "verify_token", "session"],
        "severity": "HIGH",
        "mitigation": "Implement multi-factor authentication and secure session management",
    },
    "S-CREDENTIAL-FORGE": {
        "category": STRIDECategory.SPOOFING,
        "name": "Credential Forgery",
        "cwe_ids": ["CWE-798", "CWE-256"],
        "indicators": ["token", "jwt", "cookie", "api_key", "certificate"],
        "severity": "HIGH",
        "mitigation": "Use cryptographically signed tokens with expiration",
    },
    # Tampering
    "T-SQL-INJECTION": {
        "category": STRIDECategory.TAMPERING,
        "name": "SQL Injection",
        "cwe_ids": ["CWE-89"],
        "indicators": ["query", "execute", "sql", "cursor", "database"],
        "severity": "CRITICAL",
        "mitigation": "Use parameterized queries and input validation",
    },
    "T-DATA-MODIFICATION": {
        "category": STRIDECategory.TAMPERING,
        "name": "Unauthorized Data Modification",
        "cwe_ids": ["CWE-284", "CWE-639"],
        "indicators": ["update", "delete", "write", "modify", "patch"],
        "severity": "HIGH",
        "mitigation": "Implement authorization checks and data integrity verification",
    },
    "T-FILE-TAMPERING": {
        "category": STRIDECategory.TAMPERING,
        "name": "File Tampering",
        "cwe_ids": ["CWE-22", "CWE-434"],
        "indicators": ["upload", "file_write", "save", "path", "filename"],
        "severity": "HIGH",
        "mitigation": "Validate file paths, types, and implement integrity checks",
    },
    # Repudiation
    "R-MISSING-AUDIT": {
        "category": STRIDECategory.REPUDIATION,
        "name": "Missing Audit Trail",
        "cwe_ids": ["CWE-778", "CWE-223"],
        "indicators": ["admin", "delete", "transfer", "payment", "critical"],
        "severity": "MEDIUM",
        "mitigation": "Implement comprehensive audit logging with tamper-proof storage",
    },
    # Information Disclosure
    "I-DATA-LEAK": {
        "category": STRIDECategory.INFORMATION_DISCLOSURE,
        "name": "Sensitive Data Exposure",
        "cwe_ids": ["CWE-200", "CWE-532"],
        "indicators": ["password", "secret", "key", "token", "ssn", "credit_card"],
        "severity": "HIGH",
        "mitigation": "Encrypt sensitive data at rest and in transit",
    },
    "I-ERROR-INFO": {
        "category": STRIDECategory.INFORMATION_DISCLOSURE,
        "name": "Error Information Leakage",
        "cwe_ids": ["CWE-209", "CWE-215"],
        "indicators": ["traceback", "stack_trace", "debug", "verbose", "exception"],
        "severity": "MEDIUM",
        "mitigation": "Use generic error messages in production, log details server-side",
    },
    # Denial of Service
    "D-RESOURCE-EXHAUSTION": {
        "category": STRIDECategory.DENIAL_OF_SERVICE,
        "name": "Resource Exhaustion",
        "cwe_ids": ["CWE-400", "CWE-770"],
        "indicators": ["loop", "recursion", "alloc", "memory", "connection"],
        "severity": "MEDIUM",
        "mitigation": "Implement rate limiting, resource quotas, and timeouts",
    },
    "D-REGEX-DOS": {
        "category": STRIDECategory.DENIAL_OF_SERVICE,
        "name": "ReDoS",
        "cwe_ids": ["CWE-1333"],
        "indicators": ["regex", "pattern", "match", "re.compile"],
        "severity": "MEDIUM",
        "mitigation": "Use atomic groups or set regex timeout limits",
    },
    # Elevation of Privilege
    "E-PRIV-ESCALATION": {
        "category": STRIDECategory.ELEVATION_OF_PRIVILEGE,
        "name": "Privilege Escalation",
        "cwe_ids": ["CWE-269", "CWE-862"],
        "indicators": ["admin", "root", "sudo", "privilege", "role", "permission"],
        "severity": "CRITICAL",
        "mitigation": "Apply principle of least privilege and validate authorization at every level",
    },
    "E-COMMAND-INJECTION": {
        "category": STRIDECategory.ELEVATION_OF_PRIVILEGE,
        "name": "Command Injection",
        "cwe_ids": ["CWE-78", "CWE-77"],
        "indicators": ["system", "exec", "spawn", "popen", "shell"],
        "severity": "CRITICAL",
        "mitigation": "Avoid shell commands with user input, use parameterized alternatives",
    },
}

# STRIDE分类 → DREAD评分权重
STRIDE_DREAD_WEIGHTS: Dict[str, Dict[str, float]] = {
    "spoofing": {
        "damage": 0.7,
        "reproducibility": 0.8,
        "exploitability": 0.7,
        "affected_users": 0.6,
        "discoverability": 0.5,
    },
    "tampering": {
        "damage": 0.9,
        "reproducibility": 0.7,
        "exploitability": 0.6,
        "affected_users": 0.8,
        "discoverability": 0.6,
    },
    "repudiation": {
        "damage": 0.5,
        "reproducibility": 0.9,
        "exploitability": 0.8,
        "affected_users": 0.4,
        "discoverability": 0.3,
    },
    "info_disclosure": {
        "damage": 0.7,
        "reproducibility": 0.8,
        "exploitability": 0.7,
        "affected_users": 0.7,
        "discoverability": 0.7,
    },
    "denial_of_service": {
        "damage": 0.6,
        "reproducibility": 0.9,
        "exploitability": 0.8,
        "affected_users": 0.9,
        "discoverability": 0.7,
    },
    "elevation_of_privilege": {
        "damage": 1.0,
        "reproducibility": 0.6,
        "exploitability": 0.5,
        "affected_users": 1.0,
        "discoverability": 0.4,
    },
}


# ============================================================================
# 2. Data Structures
# ============================================================================


@dataclass
class DataFlowNode:
    """数据流图节点"""

    node_id: str = ""
    name: str = ""
    node_type: str = ""  # process / datastore / external_entity / data_flow
    trust_level: TrustLevel = TrustLevel.UNTRUSTED
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.node_id:
            self.node_id = f"DFN-{uuid.uuid4().hex[:8]}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "name": self.name,
            "node_type": self.node_type,
            "trust_level": self.trust_level.value,
        }


@dataclass
class DataFlow:
    """数据流"""

    flow_id: str = ""
    source: str = ""  # node_id
    target: str = ""  # node_id
    flow_type: DataFlowType = DataFlowType.NETWORK
    data_classification: str = ""  # public / internal / confidential / restricted
    crosses_trust_boundary: bool = False

    def __post_init__(self) -> None:
        if not self.flow_id:
            self.flow_id = f"DF-{uuid.uuid4().hex[:8]}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "source": self.source,
            "target": self.target,
            "flow_type": self.flow_type.value,
            "data_classification": self.data_classification,
            "crosses_trust_boundary": self.crosses_trust_boundary,
        }


@dataclass
class TrustBoundary:
    """信任边界"""

    boundary_id: str = ""
    name: str = ""
    trust_level: TrustLevel = TrustLevel.UNTRUSTED
    enclosed_nodes: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.boundary_id:
            self.boundary_id = f"TB-{uuid.uuid4().hex[:8]}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "boundary_id": self.boundary_id,
            "name": self.name,
            "trust_level": self.trust_level.value,
            "enclosed_nodes": self.enclosed_nodes,
        }


@dataclass
class Threat:
    """识别的威胁"""

    threat_id: str = ""
    pattern_id: str = ""  # STRIDE_THREAT_PATTERNS key
    category: STRIDECategory = STRIDECategory.SPOOFING
    name: str = ""
    description: str = ""
    severity: str = "MEDIUM"
    cwe_ids: List[str] = field(default_factory=list)
    affected_flows: List[str] = field(default_factory=list)
    affected_nodes: List[str] = field(default_factory=list)
    dread_score: float = 0.0
    mitigation: str = ""
    status: str = "identified"  # identified / mitigated / accepted / transferred

    def __post_init__(self) -> None:
        if not self.threat_id:
            self.threat_id = f"THR-{uuid.uuid4().hex[:8]}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "threat_id": self.threat_id,
            "pattern_id": self.pattern_id,
            "category": self.category.value,
            "name": self.name,
            "severity": self.severity,
            "cwe_ids": self.cwe_ids,
            "dread_score": round(self.dread_score, 2),
            "mitigation": self.mitigation,
            "status": self.status,
            "affected_flows_count": len(self.affected_flows),
        }


@dataclass
class AttackTreeNode:
    """攻击树节点"""

    node_id: str = ""
    label: str = ""
    node_type: str = "and"  # and / or / leaf
    probability: float = 0.0
    cost: float = 0.0  # 攻击成本(0-10)
    children: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.node_id:
            self.node_id = f"ATN-{uuid.uuid4().hex[:8]}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "label": self.label,
            "node_type": self.node_type,
            "probability": round(self.probability, 3),
            "cost": round(self.cost, 1),
            "children": self.children,
        }


@dataclass
class ThreatModel:
    """完整威胁模型"""

    model_id: str = ""
    target: str = ""
    nodes: Dict[str, DataFlowNode] = field(default_factory=dict)
    flows: List[DataFlow] = field(default_factory=list)
    boundaries: List[TrustBoundary] = field(default_factory=list)
    threats: List[Threat] = field(default_factory=list)
    attack_tree: Dict[str, AttackTreeNode] = field(default_factory=dict)
    # 统计
    stride_summary: Dict[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.model_id:
            self.model_id = f"TM-{uuid.uuid4().hex[:8]}"

    @property
    def threat_count(self) -> int:
        return len(self.threats)

    @property
    def critical_threat_count(self) -> int:
        return sum(1 for t in self.threats if t.severity == "CRITICAL")

    @property
    def boundary_crossing_count(self) -> int:
        return sum(1 for f in self.flows if f.crosses_trust_boundary)

    def get_threats_by_category(self, category: STRIDECategory) -> List[Threat]:
        return [t for t in self.threats if t.category == category]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "model_id": self.model_id,
            "target": self.target,
            "node_count": len(self.nodes),
            "flow_count": len(self.flows),
            "boundary_count": len(self.boundaries),
            "threat_count": self.threat_count,
            "critical_threats": self.critical_threat_count,
            "boundary_crossings": self.boundary_crossing_count,
            "stride_summary": self.stride_summary,
            "threats": [t.to_dict() for t in self.threats],
            "nodes": {nid: n.to_dict() for nid, n in self.nodes.items()},
            "flows": [f.to_dict() for f in self.flows],
            "boundaries": [b.to_dict() for b in self.boundaries],
        }


# ============================================================================
# 3. Data Flow Extractor
# ============================================================================


class DataFlowExtractor:
    """从代码/分析结果提取数据流图"""

    # 数据流模式 — 从代码中识别
    FLOW_PATTERNS: Dict[str, Dict[str, Any]] = {
        "http_endpoint": {
            "patterns": [
                r"@(?:app|router)\.(?:route|get|post|put|delete|patch)\s*\(",
                r"@(?:api_view|action)\s*\(",
                r"def\s+\w+.*?request",
            ],
            "node_type": "process",
            "flow_type": DataFlowType.HTTP_REQUEST,
            "trust_level": TrustLevel.UNTRUSTED,
        },
        "database": {
            "patterns": [
                r"(?:cursor|db|session)\.(?:execute|query|find|insert|update|delete)\s*\(",
                r"(?:SELECT|INSERT|UPDATE|DELETE)\s+",
            ],
            "node_type": "datastore",
            "flow_type": DataFlowType.DATABASE_QUERY,
            "trust_level": TrustLevel.TRUSTED,
        },
        "file_io": {
            "patterns": [
                r"(?:open|read|write|save)\s*\(",
                r"(?:Path|os\.path)\.",
            ],
            "node_type": "datastore",
            "flow_type": DataFlowType.FILE_IO,
            "trust_level": TrustLevel.PARTIAL,
        },
        "external_api": {
            "patterns": [
                r"(?:requests|httpx|urllib|aiohttp)\.\w+\s*\(",
                r"(?:fetch|axios)\s*\(",
            ],
            "node_type": "external_entity",
            "flow_type": DataFlowType.EXTERNAL_API,
            "trust_level": TrustLevel.UNTRUSTED,
        },
        "user_input": {
            "patterns": [
                r"(?:request\.|input\(|sys\.argv|getenv)",
                r"(?:form|params|query|body)\[",
            ],
            "node_type": "external_entity",
            "flow_type": DataFlowType.USER_INPUT,
            "trust_level": TrustLevel.UNTRUSTED,
        },
        "crypto": {
            "patterns": [
                r"(?:encrypt|decrypt|hash|sign|verify|hmac)",
                r"(?:AES|RSA|SHA|MD5|bcrypt)\b",
            ],
            "node_type": "process",
            "flow_type": DataFlowType.CRYPTO,
            "trust_level": TrustLevel.TRUSTED,
        },
    }

    def __init__(self) -> None:
        self._compiled: Dict[str, List[re.Pattern]] = {}
        for name, config in self.FLOW_PATTERNS.items():
            self._compiled[name] = [re.compile(p, re.IGNORECASE) for p in config["patterns"]]

    def extract_from_code(
        self, code: str, source_name: str = ""
    ) -> Tuple[Dict[str, DataFlowNode], List[DataFlow]]:
        """从代码中提取数据流节点和边"""
        nodes: Dict[str, DataFlowNode] = {}
        flows: List[DataFlow] = []
        lines = code.split("\n")

        # 检测到的组件
        detected: List[Tuple[str, int, str]] = []  # (pattern_name, line_num, matched)

        for line_num, line in enumerate(lines):
            for pattern_name, compiled_patterns in self._compiled.items():
                for pattern in compiled_patterns:
                    if pattern.search(line):
                        detected.append((pattern_name, line_num, line.strip()))
                        break

        # 创建节点
        seen_types: Set[str] = set()
        for pattern_name, line_num, matched_line in detected:
            if pattern_name in seen_types:
                continue
            seen_types.add(pattern_name)
            config = self.FLOW_PATTERNS[pattern_name]
            func_name = self._extract_func_name(matched_line) or pattern_name
            node = DataFlowNode(
                name=func_name,
                node_type=config["node_type"],
                trust_level=config["trust_level"],
                metadata={"source": source_name, "line": line_num},
            )
            nodes[node.node_id] = node

        # 创建数据流边(基于代码顺序的启发式)
        node_list = list(nodes.values())
        for i in range(len(node_list) - 1):
            src = node_list[i]
            tgt = node_list[i + 1]
            crosses = src.trust_level != tgt.trust_level
            flow = DataFlow(
                source=src.node_id,
                target=tgt.node_id,
                flow_type=self.FLOW_PATTERNS.get(src.name, {"flow_type": DataFlowType.NETWORK}).get(
                    "flow_type", DataFlowType.NETWORK
                ),
                crosses_trust_boundary=crosses,
            )
            flows.append(flow)

        return nodes, flows

    def _extract_func_name(self, line: str) -> str:
        """从行中提取函数/组件名"""
        # def func_name(...)
        m = re.search(r"def\s+(\w+)", line)
        if m:
            return m.group(1)
        # @app.route(...)
        m = re.search(r"@\w+\.(?:route|get|post|put|delete)\s*\(['\"]([^'\"]+)", line)
        if m:
            return m.group(1)
        # 模块调用
        m = re.search(r"(\w+)\.(?:execute|query|get|post|read|write)", line)
        if m:
            return m.group(1)
        return ""


# ============================================================================
# 4. Trust Boundary Detector
# ============================================================================


class TrustBoundaryDetector:
    """自动识别信任边界"""

    def detect(
        self,
        nodes: Dict[str, DataFlowNode],
        flows: List[DataFlow],
    ) -> List[TrustBoundary]:
        """基于节点信任级别自动分组为信任边界"""
        level_groups: Dict[TrustLevel, List[str]] = defaultdict(list)
        for nid, node in nodes.items():
            level_groups[node.trust_level].append(nid)

        boundaries: List[TrustBoundary] = []
        boundary_names = {
            TrustLevel.UNTRUSTED: "External/Untrusted Zone",
            TrustLevel.PARTIAL: "DMZ/Partial Trust Zone",
            TrustLevel.TRUSTED: "Internal/Trusted Zone",
            TrustLevel.PRIVILEGED: "Privileged Zone",
        }

        for level, node_ids in level_groups.items():
            if node_ids:
                boundary = TrustBoundary(
                    name=boundary_names.get(level, "Unknown Zone"),
                    trust_level=level,
                    enclosed_nodes=node_ids,
                )
                boundaries.append(boundary)

        # 标记跨边界数据流
        node_levels = {nid: node.trust_level for nid, node in nodes.items()}
        for flow in flows:
            src_level = node_levels.get(flow.source)
            tgt_level = node_levels.get(flow.target)
            if src_level and tgt_level and src_level != tgt_level:
                flow.crosses_trust_boundary = True

        return boundaries


# ============================================================================
# 5. STRIDE Classifier
# ============================================================================


class STRIDEClassifier:
    """STRIDE六维威胁分类器"""

    def __init__(self, patterns: Optional[Dict[str, Dict]] = None) -> None:
        self.patterns = patterns or STRIDE_THREAT_PATTERNS

    def classify(
        self,
        nodes: Dict[str, DataFlowNode],
        flows: List[DataFlow],
        boundaries: List[TrustBoundary],
        code: str = "",
    ) -> List[Threat]:
        """基于数据流和代码分析,分类STRIDE威胁"""
        threats: List[Threat] = []
        code_lower = code.lower()
        node_names = " ".join(n.name.lower() for n in nodes.values())
        context = code_lower + " " + node_names

        for pattern_id, pattern in self.patterns.items():
            indicators = pattern.get("indicators", [])
            # 计算指标匹配度
            matched_indicators = [ind for ind in indicators if ind in context]
            if not matched_indicators:
                continue

            match_ratio = len(matched_indicators) / len(indicators) if indicators else 0
            if match_ratio < 0.3:  # 至少30%指标匹配
                continue

            # 找受影响的数据流
            affected_flow_ids: List[str] = []
            for flow in flows:
                if flow.crosses_trust_boundary:
                    affected_flow_ids.append(flow.flow_id)

            # 找受影响的节点
            affected_node_ids: List[str] = []
            for nid, node in nodes.items():
                if any(ind in node.name.lower() for ind in matched_indicators):
                    affected_node_ids.append(nid)

            # 计算DREAD分数
            dread = self._calculate_dread(
                pattern["category"],
                match_ratio,
                len(affected_flow_ids),
            )

            threat = Threat(
                pattern_id=pattern_id,
                category=pattern["category"],
                name=pattern["name"],
                description=f"Detected {pattern['name']} based on {len(matched_indicators)} indicators: {', '.join(matched_indicators[:3])}",
                severity=pattern.get("severity", "MEDIUM"),
                cwe_ids=pattern.get("cwe_ids", []),
                affected_flows=affected_flow_ids,
                affected_nodes=affected_node_ids,
                dread_score=dread,
                mitigation=pattern.get("mitigation", ""),
            )
            threats.append(threat)

        return threats

    def _calculate_dread(
        self,
        category: STRIDECategory,
        match_confidence: float,
        boundary_crossings: int,
    ) -> float:
        """计算DREAD风险评分(0-10)"""
        weights = STRIDE_DREAD_WEIGHTS.get(category.value, {})
        if not weights:
            return 5.0

        damage = weights.get("damage", 0.5) * 10
        reproducibility = weights.get("reproducibility", 0.5) * 10
        exploitability = weights.get("exploitability", 0.5) * 10 * match_confidence
        affected = weights.get("affected_users", 0.5) * 10
        discoverability = weights.get("discoverability", 0.5) * 10

        # 边界穿越加权
        boundary_bonus = min(boundary_crossings * 0.5, 2.0)

        dread = (damage + reproducibility + exploitability + affected + discoverability) / 5.0
        return min(round(dread + boundary_bonus, 2), 10.0)


# ============================================================================
# 6. Attack Tree Builder
# ============================================================================


class AttackTreeBuilder:
    """攻击树自动构建"""

    def build(self, threats: List[Threat], target: str = "") -> Dict[str, AttackTreeNode]:
        """从威胁列表构建攻击树"""
        if not threats:
            return {}

        tree: Dict[str, AttackTreeNode] = {}

        # 根节点: 攻击目标
        root = AttackTreeNode(
            label=f"Compromise {target or 'Application'}",
            node_type="or",
            probability=min(max(t.dread_score for t in threats) / 10.0, 1.0),
        )
        tree[root.node_id] = root

        # 按STRIDE分类创建子树
        categories = defaultdict(list)
        for threat in threats:
            categories[threat.category].append(threat)

        for category, category_threats in categories.items():
            # 分类节点(OR: 任一威胁可实现)
            cat_node = AttackTreeNode(
                label=f"Via {category.value.replace('_', ' ').title()}",
                node_type="or",
                probability=max(t.dread_score / 10.0 for t in category_threats),
            )
            tree[cat_node.node_id] = cat_node
            root.children.append(cat_node.node_id)

            # 具体威胁叶节点
            for threat in category_threats:
                leaf = AttackTreeNode(
                    label=threat.name,
                    node_type="leaf",
                    probability=threat.dread_score / 10.0,
                    cost=self._estimate_attack_cost(threat),
                )
                tree[leaf.node_id] = leaf
                cat_node.children.append(leaf.node_id)

        return tree

    def _estimate_attack_cost(self, threat: Threat) -> float:
        """估算攻击成本(0-10, 越低越容易)"""
        cost_by_severity = {
            "CRITICAL": 2.0,
            "HIGH": 4.0,
            "MEDIUM": 6.0,
            "LOW": 8.0,
        }
        base_cost = cost_by_severity.get(threat.severity, 5.0)
        # CWE数量越多,攻击面越广,成本越低
        if len(threat.cwe_ids) > 1:
            base_cost -= 1.0
        return max(round(base_cost, 1), 1.0)


# ============================================================================
# 7. Threat Model Engine (端到端管线)
# ============================================================================


class ThreatModelEngine:
    """威胁建模引擎 — 端到端管线"""

    def __init__(
        self,
        extractor: Optional[DataFlowExtractor] = None,
        boundary_detector: Optional[TrustBoundaryDetector] = None,
        classifier: Optional[STRIDEClassifier] = None,
        tree_builder: Optional[AttackTreeBuilder] = None,
    ):
        self.extractor = extractor or DataFlowExtractor()
        self.boundary_detector = boundary_detector or TrustBoundaryDetector()
        self.classifier = classifier or STRIDEClassifier()
        self.tree_builder = tree_builder or AttackTreeBuilder()

    def analyze(self, code: str, target: str = "") -> ThreatModel:
        """
        端到端威胁建模

        流程:
        1. 数据流提取 → 节点+边
        2. 信任边界检测 → 分组
        3. STRIDE分类 → 威胁列表
        4. DREAD评分 → 优先级
        5. 攻击树构建 → 可视化
        6. 统计+报告
        """
        # Step 1: 数据流提取
        nodes, flows = self.extractor.extract_from_code(code, target)

        # Step 2: 信任边界检测
        boundaries = self.boundary_detector.detect(nodes, flows)

        # Step 3: STRIDE分类
        threats = self.classifier.classify(nodes, flows, boundaries, code)

        # Step 4: 攻击树
        attack_tree = self.tree_builder.build(threats, target)

        # Step 5: STRIDE统计
        stride_summary: Dict[str, int] = defaultdict(int)
        for threat in threats:
            stride_summary[threat.category.value] += 1

        # 构建模型
        model = ThreatModel(
            target=target,
            nodes=nodes,
            flows=flows,
            boundaries=boundaries,
            threats=threats,
            attack_tree=attack_tree,
            stride_summary=dict(stride_summary),
        )

        return model

    def analyze_with_findings(
        self,
        code: str,
        findings: List[Dict[str, Any]],
        target: str = "",
    ) -> ThreatModel:
        """
        结合分析发现的增强威胁建模

        Args:
            code: 源代码
            findings: 已有分析发现(来自ExploitVerifier等)
            target: 分析目标名
        """
        model = self.analyze(code, target)

        # 用已有发现增强威胁
        for finding in findings:
            cwe_id = finding.get("cwe_id", "")
            for threat in model.threats:
                if cwe_id in threat.cwe_ids:
                    threat.status = "confirmed"
                    # 提升DREAD分数(已验证的威胁风险更高)
                    threat.dread_score = min(threat.dread_score + 1.0, 10.0)

        return model


# ============================================================================
# 8. Convenience Functions
# ============================================================================


def generate_threat_model(
    code: str,
    target: str = "",
    findings: Optional[List[Dict]] = None,
) -> Dict[str, Any]:
    """
    便捷函数 — 一键威胁建模

    Args:
        code: 源代码
        target: 目标名
        findings: 已有分析发现

    Returns:
        ThreatModel dict
    """
    engine = ThreatModelEngine()
    if findings:
        model = engine.analyze_with_findings(code, findings, target)
    else:
        model = engine.analyze(code, target)
    return model.to_dict()
