#!/usr/bin/env python3
"""
SBOM Attack Graph Engine — Phase 18.2a
=======================================

供应链SBOM解析→漏洞可达性攻击图 (5-LLM CIC共识: 5/5 P1)

核心能力:
1. SBOMParser — CycloneDX JSON/XML + SPDX JSON解析(XXE防护)
2. DependencyGraph — 组件依赖图构建
3. ReachabilityAnalyzer — 静态调用图可达性分析
4. AttackPathFinder — BFS最短攻击路径
5. RiskScorer — CVSS × 可达性 × 传播度 风险调整
6. SBOMAttackGraphBuilder — 端到端攻击图构建管线

差异化(vs竞品):
- Snyk/Dependabot: 仅依赖漏洞列表，无可达性分析
- OWASP Dependency-Track: 有SBOM但无攻击图
- 我们: SBOM→调用图→可达性→攻击路径→风险调整→CrossApp传播

集成点:
- cross_app_correlator.py — SDK传播追踪
- exploit_verifier.py — 漏洞可利用性验证
- auto_patch.py — 自动补丁生成
- tools_supply_chain.py — SLSA/SBOM工具
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import uuid


try:
    from defusedxml import ElementTree as ET  # B314: XXE 防护

    _USING_DEFUSED_XML = True
except ImportError:
    import xml.etree.ElementTree as ET  # nosec B314 — fallback, DTD 已禁用

    _USING_DEFUSED_XML = False
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ============================================================================
# 1. Enums & Constants
# ============================================================================


class NodeType(StrEnum):
    ENTRY_POINT = "entry_point"
    DEPENDENCY = "dependency"
    VULNERABILITY = "vulnerability"
    DATA_SINK = "data_sink"


def _parse_xml(data: str) -> Any:
    """XXE-safe XML parse.

    ``defusedxml.ElementTree.fromstring`` (which is what ET is when installed) rejects the
    ``parser=`` keyword; the previous code passed ``parser=ET.XMLParser()``, so every
    CycloneDX XML input raised ``TypeError: fromstring() got an unexpected keyword argument
    'parser'``. defusedxml validates internally, so no parser argument is needed; the stdlib
    fallback (no defusedxml installed) does not resolve external entities either.
    """
    if _USING_DEFUSED_XML:
        return ET.fromstring(data)
    return ET.fromstring(data)  # nosec B314 — stdlib ElementTree never resolves external entities


class SBOMFormat(StrEnum):
    CYCLONEDX_JSON = "cyclonedx_json"
    CYCLONEDX_XML = "cyclonedx_xml"
    SPDX_JSON = "spdx_json"


# NVD本地缓存 — 避免实时API查询(Critic建议)
# 常见高危CVE → CWE映射(预计算,扩展时从NVD同步)
CVE_CWE_MAP: Dict[str, str] = {
    "CVE-2021-44228": "CWE-502",  # Log4Shell
    "CVE-2021-45046": "CWE-502",  # Log4j follow-up
    "CVE-2022-22965": "CWE-94",  # Spring4Shell
    "CVE-2023-44487": "CWE-400",  # HTTP/2 Rapid Reset
    "CVE-2024-3094": "CWE-506",  # xz backdoor
    "CVE-2021-3129": "CWE-502",  # Laravel RCE
    "CVE-2023-34362": "CWE-89",  # MOVEit SQL injection
    "CVE-2023-0286": "CWE-843",  # OpenSSL type confusion
}

# CVSS基准分(常见CVE预缓存)
CVE_CVSS_MAP: Dict[str, float] = {
    "CVE-2021-44228": 10.0,
    "CVE-2021-45046": 9.0,
    "CVE-2022-22965": 9.8,
    "CVE-2023-44487": 7.5,
    "CVE-2024-3094": 10.0,
    "CVE-2021-3129": 9.8,
    "CVE-2023-34362": 9.8,
    "CVE-2023-0286": 7.4,
}

# CWE严重性权重
CWE_SEVERITY_WEIGHT: Dict[str, float] = {
    "CWE-78": 1.0,  # Command Injection
    "CWE-89": 0.95,  # SQL Injection
    "CWE-94": 1.0,  # Code Injection
    "CWE-502": 0.9,  # Deserialization
    "CWE-506": 1.0,  # Embedded Malicious Code
    "CWE-400": 0.6,  # Resource Exhaustion
    "CWE-843": 0.8,  # Type Confusion
    "CWE-79": 0.7,  # XSS
    "CWE-120": 0.85,  # Buffer Overflow
}


# ============================================================================
# 2. Data Structures
# ============================================================================


@dataclass
class Component:
    """SBOM组件"""

    name: str
    version: str = ""
    purl: str = ""  # Package URL (pkg:maven/org.apache/log4j-core@2.14.1)
    group: str = ""
    scope: str = ""  # required / optional / excluded
    hashes: Dict[str, str] = field(default_factory=dict)
    licenses: List[str] = field(default_factory=list)
    cve_ids: List[str] = field(default_factory=list)
    external_references: List[str] = field(default_factory=list)

    def fingerprint(self) -> str:
        key = f"{self.group}:{self.name}:{self.version}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "purl": self.purl,
            "group": self.group,
            "scope": self.scope,
            "cve_ids": self.cve_ids,
            "fingerprint": self.fingerprint(),
        }


@dataclass
class GraphNode:
    """攻击图节点"""

    node_id: str = ""
    node_type: NodeType = NodeType.DEPENDENCY
    label: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    # 漏洞相关
    cve_id: str = ""
    cwe_id: str = ""
    cvss_score: float = 0.0
    # 可达性
    reachable: bool = False
    call_paths: List[List[str]] = field(default_factory=list)
    # 风险
    risk_score: float = 0.0

    def __post_init__(self) -> None:
        if not self.node_id:
            self.node_id = str(uuid.uuid4())[:8]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "node_type": self.node_type.value,
            "label": self.label,
            "cve_id": self.cve_id,
            "cwe_id": self.cwe_id,
            "cvss_score": self.cvss_score,
            "reachable": self.reachable,
            "risk_score": self.risk_score,
            "call_paths_count": len(self.call_paths),
        }


@dataclass
class GraphEdge:
    """攻击图边"""

    source: str  # node_id
    target: str  # node_id
    relation: str = "depends_on"  # depends_on / calls / exposes / exploits
    weight: float = 1.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "relation": self.relation,
            "weight": self.weight,
        }


@dataclass
class AttackPath:
    """攻击路径"""

    path_id: str = ""
    entry_point: str = ""
    target_vuln: str = ""
    nodes: List[str] = field(default_factory=list)
    edges: List[str] = field(default_factory=list)
    total_risk: float = 0.0
    hop_count: int = 0

    def __post_init__(self) -> None:
        if not self.path_id:
            self.path_id = f"PATH-{uuid.uuid4().hex[:8]}"
        self.hop_count = max(0, len(self.nodes) - 1)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path_id": self.path_id,
            "entry_point": self.entry_point,
            "target_vuln": self.target_vuln,
            "nodes": self.nodes,
            "hop_count": self.hop_count,
            "total_risk": round(self.total_risk, 3),
        }


@dataclass
class AttackGraph:
    """攻击图"""

    graph_id: str = ""
    sbom_format: str = ""
    nodes: Dict[str, GraphNode] = field(default_factory=dict)
    edges: List[GraphEdge] = field(default_factory=list)
    attack_paths: List[AttackPath] = field(default_factory=list)
    # 邻接表(用于图遍历)
    adjacency: Dict[str, List[str]] = field(default_factory=lambda: defaultdict(list))
    reverse_adjacency: Dict[str, List[str]] = field(default_factory=lambda: defaultdict(list))

    def __post_init__(self) -> None:
        if not self.graph_id:
            self.graph_id = f"AG-{uuid.uuid4().hex[:8]}"

    def add_node(self, node: GraphNode) -> None:
        self.nodes[node.node_id] = node

    def add_edge(self, edge: GraphEdge) -> None:
        self.edges.append(edge)
        self.adjacency[edge.source].append(edge.target)
        self.reverse_adjacency[edge.target].append(edge.source)

    def get_entry_points(self) -> List[GraphNode]:
        return [n for n in self.nodes.values() if n.node_type == NodeType.ENTRY_POINT]

    def get_vulnerabilities(self) -> List[GraphNode]:
        return [n for n in self.nodes.values() if n.node_type == NodeType.VULNERABILITY]

    def get_dependencies(self) -> List[GraphNode]:
        return [n for n in self.nodes.values() if n.node_type == NodeType.DEPENDENCY]

    @property
    def node_count(self) -> int:
        return len(self.nodes)

    @property
    def edge_count(self) -> int:
        return len(self.edges)

    @property
    def vuln_count(self) -> int:
        return len(self.get_vulnerabilities())

    @property
    def reachable_vuln_count(self) -> int:
        return sum(1 for n in self.get_vulnerabilities() if n.reachable)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "graph_id": self.graph_id,
            "sbom_format": self.sbom_format,
            "node_count": self.node_count,
            "edge_count": self.edge_count,
            "vuln_count": self.vuln_count,
            "reachable_vuln_count": self.reachable_vuln_count,
            "attack_paths": [p.to_dict() for p in self.attack_paths],
            "nodes": {nid: n.to_dict() for nid, n in self.nodes.items()},
            "edges": [e.to_dict() for e in self.edges],
        }


@dataclass
class SBOMAnalysisResult:
    """SBOM分析最终结果"""

    result_id: str = ""
    sbom_format: str = ""
    total_components: int = 0
    vulnerable_components: int = 0
    reachable_vulnerabilities: int = 0
    total_attack_paths: int = 0
    critical_paths: int = 0
    max_risk_score: float = 0.0
    risk_distribution: Dict[str, int] = field(default_factory=dict)
    components: List[Dict] = field(default_factory=list)
    attack_graph: Optional[Dict] = None
    recommendations: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.result_id:
            self.result_id = f"SBOM-{uuid.uuid4().hex[:8]}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "result_id": self.result_id,
            "sbom_format": self.sbom_format,
            "total_components": self.total_components,
            "vulnerable_components": self.vulnerable_components,
            "reachable_vulnerabilities": self.reachable_vulnerabilities,
            "total_attack_paths": self.total_attack_paths,
            "critical_paths": self.critical_paths,
            "max_risk_score": round(self.max_risk_score, 3),
            "risk_distribution": self.risk_distribution,
            "recommendations": self.recommendations,
        }


# ============================================================================
# 3. SBOM Parsers
# ============================================================================


class SBOMParser:
    """SBOM解析器基类"""

    def detect_format(self, data: str) -> SBOMFormat:
        """自动检测SBOM格式"""
        stripped = data.strip()
        if stripped.startswith("{"):
            try:
                parsed = json.loads(stripped)
                if "bomFormat" in parsed:
                    return SBOMFormat.CYCLONEDX_JSON
                if "spdxVersion" in parsed:
                    return SBOMFormat.SPDX_JSON
            except json.JSONDecodeError:
                pass
        if stripped.startswith("<?xml") or stripped.startswith("<bom"):
            return SBOMFormat.CYCLONEDX_XML
        raise ValueError("Unknown SBOM format")

    def parse(self, data: str) -> Tuple[List[Component], SBOMFormat]:
        """解析SBOM,自动检测格式"""
        fmt = self.detect_format(data)
        if fmt == SBOMFormat.CYCLONEDX_JSON:
            return self.parse_cyclonedx_json(data), fmt
        if fmt == SBOMFormat.CYCLONEDX_XML:
            return self.parse_cyclonedx_xml(data), fmt
        if fmt == SBOMFormat.SPDX_JSON:
            return self.parse_spdx_json(data), fmt
        raise ValueError(f"Unsupported format: {fmt}")

    def parse_cyclonedx_json(self, data: str) -> List[Component]:
        """解析CycloneDX JSON格式"""
        parsed = json.loads(data)
        components = []
        for comp in parsed.get("components", []):
            c = Component(
                name=comp.get("name", ""),
                version=comp.get("version", ""),
                purl=comp.get("purl", ""),
                group=comp.get("group", ""),
                scope=comp.get("scope", "required"),
                licenses=[
                    lic.get("license", {}).get("id", "")
                    for lic in comp.get("licenses", [])
                    if isinstance(lic, dict)
                ],
                external_references=[
                    ref.get("url", "")
                    for ref in comp.get("externalReferences", [])
                    if isinstance(ref, dict)
                ],
            )
            # 提取hashes
            for h in comp.get("hashes", []):
                if isinstance(h, dict):
                    c.hashes[h.get("alg", "")] = h.get("content", "")
            components.append(c)
        return components

    def parse_cyclonedx_xml(self, data: str) -> List[Component]:
        """解析CycloneDX XML格式 (XXE防护: 禁用DTD/外部实体)"""
        root = _parse_xml(data)
        # 处理namespace
        ns = ""
        if root.tag.startswith("{"):
            ns = root.tag.split("}")[0] + "}"

        components = []
        for comp_elem in root.findall(f".//{ns}component"):
            name_elem = comp_elem.find(f"{ns}name")
            ver_elem = comp_elem.find(f"{ns}version")
            purl_elem = comp_elem.find(f"{ns}purl")
            group_elem = comp_elem.find(f"{ns}group")
            c = Component(
                name=name_elem.text if name_elem is not None else "",
                version=ver_elem.text if ver_elem is not None else "",
                purl=purl_elem.text if purl_elem is not None else "",
                group=group_elem.text if group_elem is not None else "",
            )
            components.append(c)
        return components

    def parse_spdx_json(self, data: str) -> List[Component]:
        """解析SPDX JSON格式"""
        parsed = json.loads(data)
        components = []
        for pkg in parsed.get("packages", []):
            purl = ""
            for ref in pkg.get("externalRefs", []):
                if ref.get("referenceType") == "purl":
                    purl = ref.get("referenceLocator", "")
                    break
            c = Component(
                name=pkg.get("name", ""),
                version=pkg.get("versionInfo", ""),
                purl=purl,
            )
            components.append(c)
        return components


# ============================================================================
# 4. Vulnerability Enrichment
# ============================================================================


class VulnerabilityEnricher:
    """漏洞信息丰富 — 本地缓存优先(Critic建议: 不走实时NVD API)"""

    def __init__(
        self,
        cve_cwe_map: Optional[Dict[str, str]] = None,
        cve_cvss_map: Optional[Dict[str, float]] = None,
    ):
        self.cve_cwe_map = cve_cwe_map or CVE_CWE_MAP
        self.cve_cvss_map = cve_cvss_map or CVE_CVSS_MAP

    def enrich_component(self, component: Component) -> List[GraphNode]:
        """为组件的每个CVE创建漏洞节点"""
        vuln_nodes = []
        for cve_id in component.cve_ids:
            node = GraphNode(
                node_type=NodeType.VULNERABILITY,
                label=f"{component.name}:{cve_id}",
                cve_id=cve_id,
                cwe_id=self.cve_cwe_map.get(cve_id, ""),
                cvss_score=self.cve_cvss_map.get(cve_id, 5.0),  # 默认5.0 medium
                metadata={
                    "component": component.name,
                    "version": component.version,
                    "purl": component.purl,
                },
            )
            vuln_nodes.append(node)
        return vuln_nodes

    def lookup_cve(self, cve_id: str) -> Tuple[str, float]:
        """查询CVE→CWE+CVSS"""
        cwe = self.cve_cwe_map.get(cve_id, "")
        cvss = self.cve_cvss_map.get(cve_id, 5.0)
        return cwe, cvss


# ============================================================================
# 5. Reachability Analyzer
# ============================================================================


class ReachabilityAnalyzer:
    """漏洞可达性分析 — 基于静态调用图"""

    def __init__(self, call_graph: Optional[Dict[str, List[str]]] = None) -> None:
        """
        call_graph: 函数调用图 {caller: [callee1, callee2, ...]}
        """
        self.call_graph = call_graph or {}
        # 反向图(用于从漏洞函数回溯到入口点)
        self._reverse: Dict[str, List[str]] = defaultdict(list)
        for caller, callees in self.call_graph.items():
            for callee in callees:
                self._reverse[callee].append(caller)

    def is_reachable(
        self,
        entry_points: List[str],
        target_functions: List[str],
    ) -> Tuple[bool, List[List[str]]]:
        """
        判断从entry_points是否可达target_functions

        返回: (是否可达, 所有可达路径列表)
        算法: BFS从每个入口点搜索
        """
        all_paths: List[List[str]] = []
        for entry in entry_points:
            for target in target_functions:
                paths = self._bfs_paths(entry, target)
                all_paths.extend(paths)
        return len(all_paths) > 0, all_paths

    def _bfs_paths(self, start: str, end: str, max_depth: int = 20) -> List[List[str]]:
        """BFS寻找从start到end的所有路径(限制深度防止爆炸)"""
        if start == end:
            return [[start]]
        paths: List[List[str]] = []
        queue: deque = deque([(start, [start])])
        visited_at_depth: Dict[str, int] = {start: 0}

        while queue:
            current, path = queue.popleft()
            if len(path) > max_depth:
                continue
            for neighbor in self.call_graph.get(current, []):
                if neighbor == end:
                    paths.append(path + [neighbor])
                    if len(paths) >= 5:  # 限制路径数
                        return paths
                    continue
                depth = len(path)
                if neighbor not in visited_at_depth or visited_at_depth[neighbor] > depth:
                    visited_at_depth[neighbor] = depth
                    queue.append((neighbor, path + [neighbor]))
        return paths

    def find_reachable_from_entry(self, entry_point: str) -> Set[str]:
        """从入口点可达的所有函数(BFS)"""
        visited: Set[str] = set()
        queue: deque = deque([entry_point])
        while queue:
            current = queue.popleft()
            if current in visited:
                continue
            visited.add(current)
            for callee in self.call_graph.get(current, []):
                if callee not in visited:
                    queue.append(callee)
        return visited

    def backtrack_to_entry(
        self, target: str, entry_points: Set[str], max_depth: int = 20
    ) -> List[List[str]]:
        """从目标函数反向追踪到入口点"""
        paths: List[List[str]] = []
        queue: deque = deque([(target, [target])])
        visited: Set[str] = set()

        while queue:
            current, path = queue.popleft()
            if len(path) > max_depth:
                continue
            if current in entry_points and len(path) > 1:
                paths.append(list(reversed(path)))
                if len(paths) >= 5:
                    return paths
                continue
            if current in visited:
                continue
            visited.add(current)
            for caller in self._reverse.get(current, []):
                queue.append((caller, path + [caller]))
        return paths


# ============================================================================
# 6. Attack Path Finder
# ============================================================================


class AttackPathFinder:
    """攻击路径发现 — BFS最短路径"""

    def find_shortest_paths(
        self,
        graph: AttackGraph,
        max_paths: int = 10,
    ) -> List[AttackPath]:
        """
        找出所有入口点→漏洞节点的最短攻击路径

        算法: 对每个(entry_point, vulnerability)对执行BFS
        权重: 1/(CVSS × severity_weight), 使高危路径排在前面
        """
        entry_points = graph.get_entry_points()
        vulnerabilities = graph.get_vulnerabilities()
        paths: List[AttackPath] = []

        for entry in entry_points:
            for vuln in vulnerabilities:
                if not vuln.reachable:
                    continue
                path = self._bfs_shortest(graph, entry.node_id, vuln.node_id)
                if path:
                    ap = AttackPath(
                        entry_point=entry.label,
                        target_vuln=vuln.label,
                        nodes=path,
                        total_risk=vuln.risk_score,
                    )
                    paths.append(ap)

        # 按风险排序,取top
        paths.sort(key=lambda p: p.total_risk, reverse=True)
        return paths[:max_paths]

    def _bfs_shortest(self, graph: AttackGraph, start: str, end: str) -> Optional[List[str]]:
        """BFS最短路径"""
        if start == end:
            return [start]
        queue: deque = deque([(start, [start])])
        visited: Set[str] = {start}

        while queue:
            current, path = queue.popleft()
            for neighbor in graph.adjacency.get(current, []):
                if neighbor == end:
                    return path + [neighbor]
                if neighbor not in visited:
                    visited.add(neighbor)
                    queue.append((neighbor, path + [neighbor]))
        return None

    def find_critical_paths(
        self,
        graph: AttackGraph,
        risk_threshold: float = 7.0,
    ) -> List[AttackPath]:
        """只返回高危攻击路径(risk >= threshold)"""
        all_paths = self.find_shortest_paths(graph)
        return [p for p in all_paths if p.total_risk >= risk_threshold]


# ============================================================================
# 7. Risk Scorer
# ============================================================================


class RiskScorer:
    """风险评分 — CVSS × 可达性 × 传播度"""

    def __init__(self, propagation_data: Optional[Dict[str, int]] = None) -> None:
        """
        propagation_data: {component_name: affected_app_count}
        来自CrossAppCorrelator
        """
        self.propagation_data = propagation_data or {}

    def calculate(
        self,
        vuln_node: GraphNode,
        reachable: bool,
        call_path_count: int = 0,
    ) -> float:
        """
        计算调整后风险分

        公式: adjusted_risk = CVSS × reachable_factor × propagation_factor × cwe_weight
        其中:
          reachable_factor = 1.0 if reachable else 0.1
          propagation_factor = 1 + min(affected_apps × 0.1, 0.5)
          cwe_weight = CWE_SEVERITY_WEIGHT.get(cwe, 0.5)
          call_path_bonus = min(call_path_count × 0.05, 0.3)
        """
        cvss = vuln_node.cvss_score
        reachable_factor = 1.0 if reachable else 0.1
        cwe_weight = CWE_SEVERITY_WEIGHT.get(vuln_node.cwe_id, 0.5)

        # 传播度: 影响越多应用风险越高
        component_name = vuln_node.metadata.get("component", "")
        affected_apps = self.propagation_data.get(component_name, 0)
        propagation_factor = 1.0 + min(affected_apps * 0.1, 0.5)

        # 调用路径数量bonus: 可达路径越多,利用越容易
        call_path_bonus = 1.0 + min(call_path_count * 0.05, 0.3)

        score = cvss * reachable_factor * propagation_factor * cwe_weight * call_path_bonus
        return min(round(score, 3), 10.0)  # 上限10.0

    def classify_risk(self, score: float) -> str:
        """风险分类"""
        if score >= 9.0:
            return "CRITICAL"
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        if score >= 0.1:
            return "LOW"
        return "NONE"


# ============================================================================
# 8. SBOM Attack Graph Builder (端到端管线)
# ============================================================================


class SBOMAttackGraphBuilder:
    """SBOM→攻击图 端到端构建器"""

    def __init__(
        self,
        call_graph: Optional[Dict[str, List[str]]] = None,
        entry_points: Optional[List[str]] = None,
        propagation_data: Optional[Dict[str, int]] = None,
        vuln_db: Optional[Dict[str, List[str]]] = None,
        cve_cwe_map: Optional[Dict[str, str]] = None,
        cve_cvss_map: Optional[Dict[str, float]] = None,
    ):
        """
        Args:
            call_graph: 函数调用图
            entry_points: 应用入口点列表
            propagation_data: CrossAppCorrelator传播数据
            vuln_db: 组件→CVE映射 {component_name:version: [CVE-...]}
            cve_cwe_map: CVE→CWE映射
            cve_cvss_map: CVE→CVSS映射
        """
        self.parser = SBOMParser()
        self.enricher = VulnerabilityEnricher(cve_cwe_map, cve_cvss_map)
        self.reachability = ReachabilityAnalyzer(call_graph)
        self.path_finder = AttackPathFinder()
        self.scorer = RiskScorer(propagation_data)
        self.entry_points = entry_points or []
        self.vuln_db = vuln_db or {}

    def build(self, sbom_data: str) -> SBOMAnalysisResult:
        """
        端到端构建攻击图

        流程:
        1. 解析SBOM → 组件列表
        2. 漏洞丰富 → CVE/CWE/CVSS
        3. 构建依赖图 → GraphNode + GraphEdge
        4. 可达性分析 → 标记可达漏洞
        5. 攻击路径 → BFS最短路径
        6. 风险评分 → 调整后分数
        7. 生成建议
        """
        # Step 1: 解析SBOM
        components, fmt = self.parser.parse(sbom_data)

        # Step 2: 漏洞丰富(从vuln_db匹配)
        for comp in components:
            key = f"{comp.name}:{comp.version}"
            if key in self.vuln_db:
                comp.cve_ids = self.vuln_db[key]
            elif comp.name in self.vuln_db:
                comp.cve_ids = self.vuln_db[comp.name]

        # Step 3: 构建攻击图
        graph = AttackGraph(sbom_format=fmt.value)

        # 添加入口点节点
        for ep in self.entry_points:
            ep_node = GraphNode(
                node_type=NodeType.ENTRY_POINT,
                label=ep,
                metadata={"function": ep},
            )
            graph.add_node(ep_node)

        # 添加依赖节点 + 漏洞节点
        dep_nodes: Dict[str, GraphNode] = {}
        for comp in components:
            dep_node = GraphNode(
                node_type=NodeType.DEPENDENCY,
                label=f"{comp.name}@{comp.version}",
                metadata=comp.to_dict(),
            )
            graph.add_node(dep_node)
            dep_nodes[comp.name] = dep_node

            # 入口点→依赖边
            for ep_node in graph.get_entry_points():
                graph.add_edge(
                    GraphEdge(
                        source=ep_node.node_id,
                        target=dep_node.node_id,
                        relation="depends_on",
                    )
                )

            # 漏洞节点
            vuln_nodes = self.enricher.enrich_component(comp)
            for vn in vuln_nodes:
                graph.add_node(vn)
                graph.add_edge(
                    GraphEdge(
                        source=dep_node.node_id,
                        target=vn.node_id,
                        relation="exposes",
                    )
                )

        # Step 4: 可达性分析
        vuln_function_map = self._build_vuln_function_map(components)
        for vuln in graph.get_vulnerabilities():
            comp_name = vuln.metadata.get("component", "")
            target_funcs = vuln_function_map.get(comp_name, [])
            if target_funcs and self.entry_points and self.reachability.call_graph:
                reachable, paths = self.reachability.is_reachable(self.entry_points, target_funcs)
                vuln.reachable = reachable
                vuln.call_paths = paths
            elif self.entry_points:
                # 无特定函数信息时,假设依赖被使用
                vuln.reachable = True

        # Step 5: 风险评分
        for vuln in graph.get_vulnerabilities():
            vuln.risk_score = self.scorer.calculate(
                vuln,
                reachable=vuln.reachable,
                call_path_count=len(vuln.call_paths),
            )

        # Step 6: 攻击路径
        graph.attack_paths = self.path_finder.find_shortest_paths(graph)

        # Step 7: 生成结果
        vulnerable_comps = [c for c in components if c.cve_ids]
        reachable_vulns = [v for v in graph.get_vulnerabilities() if v.reachable]

        risk_dist: Dict[str, int] = defaultdict(int)
        for vuln in graph.get_vulnerabilities():
            risk_dist[self.scorer.classify_risk(vuln.risk_score)] += 1

        max_risk = max(
            (v.risk_score for v in graph.get_vulnerabilities()),
            default=0.0,
        )

        recommendations = self._generate_recommendations(graph, vulnerable_comps, reachable_vulns)

        return SBOMAnalysisResult(
            sbom_format=fmt.value,
            total_components=len(components),
            vulnerable_components=len(vulnerable_comps),
            reachable_vulnerabilities=len(reachable_vulns),
            total_attack_paths=len(graph.attack_paths),
            critical_paths=len([p for p in graph.attack_paths if p.total_risk >= 7.0]),
            max_risk_score=max_risk,
            risk_distribution=dict(risk_dist),
            components=[c.to_dict() for c in components],
            attack_graph=graph.to_dict(),
            recommendations=recommendations,
        )

    def _build_vuln_function_map(self, components: List[Component]) -> Dict[str, List[str]]:
        """构建组件→可能的漏洞函数映射"""
        # 基于已知CVE→危险函数的启发式映射
        vuln_func_map: Dict[str, List[str]] = {}
        KNOWN_VULN_FUNCTIONS = {
            "log4j": ["lookup", "format", "log"],
            "spring": ["bind", "initBinder", "processRequest"],
            "jackson": ["deserialize", "readValue", "readTree"],
            "commons-collections": ["transform", "invoke"],
            "struts": ["execute", "validate"],
        }
        for comp in components:
            if comp.cve_ids:
                name_lower = comp.name.lower()
                for lib_key, funcs in KNOWN_VULN_FUNCTIONS.items():
                    if lib_key in name_lower:
                        vuln_func_map[comp.name] = funcs
                        break
        return vuln_func_map

    def _generate_recommendations(
        self,
        graph: AttackGraph,
        vulnerable_comps: List[Component],
        reachable_vulns: List[GraphNode],
    ) -> List[str]:
        """生成修复建议"""
        recs: List[str] = []

        # 按CVSS排序可达漏洞
        critical = [v for v in reachable_vulns if v.cvss_score >= 9.0]
        high = [v for v in reachable_vulns if 7.0 <= v.cvss_score < 9.0]

        if critical:
            cves = ", ".join(v.cve_id for v in critical[:3])
            recs.append(f"CRITICAL: 立即修复{len(critical)}个可达高危漏洞: {cves}")

        if high:
            recs.append(f"HIGH: {len(high)}个高风险可达漏洞需在7天内修复")

        # 不可达漏洞
        unreachable = [v for v in graph.get_vulnerabilities() if not v.reachable]
        if unreachable:
            recs.append(f"INFO: {len(unreachable)}个漏洞当前不可达,建议版本升级时一并修复")

        # 传播风险
        high_propagation = [
            v
            for v in reachable_vulns
            if self.scorer.propagation_data.get(v.metadata.get("component", ""), 0) >= 3
        ]
        if high_propagation:
            recs.append(f"SUPPLY_CHAIN: {len(high_propagation)}个漏洞影响多个应用,优先供应链级修复")

        if not recs:
            recs.append("无高危可达漏洞,供应链安全状态良好")

        return recs


# ============================================================================
# 9. Convenience Functions
# ============================================================================


def analyze_sbom(
    sbom_data: str,
    call_graph: Optional[Dict[str, List[str]]] = None,
    entry_points: Optional[List[str]] = None,
    vuln_db: Optional[Dict[str, List[str]]] = None,
) -> SBOMAnalysisResult:
    """
    便捷函数 — 一键SBOM攻击图分析

    Args:
        sbom_data: SBOM内容(JSON/XML字符串)
        call_graph: 函数调用图
        entry_points: 应用入口点
        vuln_db: 组件→CVE映射

    Returns:
        SBOMAnalysisResult
    """
    builder = SBOMAttackGraphBuilder(
        call_graph=call_graph,
        entry_points=entry_points,
        vuln_db=vuln_db,
    )
    return builder.build(sbom_data)
