"""数据血缘追踪（TOP30 方案 25，P2，c249）。

每个报告结论可回溯到原始工具输出 → 二进制偏移 → 训练数据批次。

血缘图模型:
- LineageNode: 血缘节点（origin 原始数据 / tool_output 工具输出 /
  finding 分析发现 / report 报告结论 / training_data 训练数据）
- LineageEdge: 血缘边（derived_from 派生自 / transformed_by 变换自 /
  aggregated_from 聚合自）

追踪能力:
- record_origin: 记录数据源头（如二进制文件）
- record_transformation: 记录变换（如工具执行: 二进制 → 工具输出）
- record_derivation: 记录派生（如工具输出 → finding）
- record_aggregation: 记录聚合（如多个 finding → 报告结论）
- trace_lineage: 追溯数据项的完整血缘链（向后追溯到源头）
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import StrEnum


logger = logging.getLogger(__name__)


class LineageNodeType(StrEnum):
    """血缘节点类型。"""

    ORIGIN = "origin"  # 原始数据（如二进制文件）
    TOOL_OUTPUT = "tool_output"  # 工具输出
    FINDING = "finding"  # 分析发现
    REPORT = "report"  # 报告结论
    TRAINING_DATA = "training_data"  # 训练数据


class LineageEdgeType(StrEnum):
    """血缘边类型。"""

    DERIVED_FROM = "derived_from"  # 派生自
    TRANSFORMED_BY = "transformed_by"  # 变换自（工具执行）
    AGGREGATED_FROM = "aggregated_from"  # 聚合自


@dataclass
class LineageNode:
    """血缘节点。"""

    node_id: str
    node_type: LineageNodeType
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "node_id": self.node_id,
            "node_type": self.node_type.value,
            "metadata": self.metadata,
        }


@dataclass
class LineageEdge:
    """血缘边。"""

    source_id: str
    target_id: str
    edge_type: LineageEdgeType
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "source_id": self.source_id,
            "target_id": self.target_id,
            "edge_type": self.edge_type.value,
            "metadata": self.metadata,
        }


class DataLineageTracker:
    """数据血缘追踪器。

    管理数据项的血缘关系图:
    - record_origin: 记录数据源头
    - record_transformation: 记录变换
    - record_derivation: 记录派生
    - record_aggregation: 记录聚合
    - trace_lineage: 追溯完整血缘链
    """

    def __init__(self) -> None:
        self._nodes: dict[str, LineageNode] = {}
        self._edges: list[LineageEdge] = []

    def _infer_node_type(self, node_id: str) -> LineageNodeType:
        """从节点 ID 前缀推断节点类型。"""
        if node_id.startswith("binary:"):
            return LineageNodeType.ORIGIN
        if node_id.startswith("tool_output:"):
            return LineageNodeType.TOOL_OUTPUT
        if node_id.startswith("finding:"):
            return LineageNodeType.FINDING
        if node_id.startswith("report:"):
            return LineageNodeType.REPORT
        if node_id.startswith("training_data:"):
            return LineageNodeType.TRAINING_DATA
        return LineageNodeType.TOOL_OUTPUT  # 默认

    def _ensure_node(
        self,
        node_id: str,
        node_type: LineageNodeType | None = None,
        metadata: dict | None = None,
    ) -> LineageNode:
        """确保节点存在（不存在则创建; 类型未指定时从 ID 前缀推断）。"""
        if node_id not in self._nodes:
            if node_type is None:
                node_type = self._infer_node_type(node_id)
            self._nodes[node_id] = LineageNode(
                node_id=node_id,
                node_type=node_type,
                metadata=metadata or {},
            )
        return self._nodes[node_id]

    def record_origin(
        self,
        node_id: str,
        metadata: dict | None = None,
    ) -> LineageNode:
        """记录数据源头（如二进制文件）。"""
        return self._ensure_node(node_id, LineageNodeType.ORIGIN, metadata)

    def record_transformation(
        self,
        source_id: str,
        target_id: str,
        tool_name: str,
        metadata: dict | None = None,
    ) -> LineageEdge:
        """记录变换（工具执行: source → target）。"""
        self._ensure_node(source_id)
        self._ensure_node(
            target_id, LineageNodeType.TOOL_OUTPUT, {"tool_name": tool_name, **(metadata or {})}
        )
        edge = LineageEdge(
            source_id=source_id,
            target_id=target_id,
            edge_type=LineageEdgeType.TRANSFORMED_BY,
            metadata={"tool_name": tool_name},
        )
        self._edges.append(edge)
        return edge

    def record_derivation(
        self,
        source_id: str,
        target_id: str,
        metadata: dict | None = None,
    ) -> LineageEdge:
        """记录派生（如工具输出 → finding）。"""
        self._ensure_node(source_id)
        self._ensure_node(target_id)
        edge = LineageEdge(
            source_id=source_id,
            target_id=target_id,
            edge_type=LineageEdgeType.DERIVED_FROM,
            metadata=metadata or {},
        )
        self._edges.append(edge)
        return edge

    def record_aggregation(
        self,
        source_ids: list[str],
        target_id: str,
        metadata: dict | None = None,
    ) -> list[LineageEdge]:
        """记录聚合（如多个 finding → 报告结论）。"""
        edges = []
        for src in source_ids:
            self._ensure_node(src)
            self._ensure_node(target_id)
            edge = LineageEdge(
                source_id=src,
                target_id=target_id,
                edge_type=LineageEdgeType.AGGREGATED_FROM,
                metadata=metadata or {},
            )
            self._edges.append(edge)
            edges.append(edge)
        return edges

    def trace_lineage(
        self,
        node_id: str,
    ) -> list[dict]:
        """追溯数据项的完整血缘链（向后追溯到源头）。

        Args:
            node_id: 起始节点 ID

        Returns:
            list[dict]: 血缘链（从起始节点向后追溯到源头,
            每个元素含 node 信息 + edge 信息）
        """
        chain: list[dict] = []
        visited: set[str] = set()
        queue = [node_id]

        while queue:
            current = queue.pop(0)
            if current in visited:
                continue
            visited.add(current)

            node = self._nodes.get(current)
            if node is None:
                continue

            # 找到指向当前节点的所有边（向后追溯）
            incoming = [e for e in self._edges if e.target_id == current]
            if incoming:
                for edge in incoming:
                    chain.append(
                        {
                            "node": node.to_dict(),
                            "edge": edge.to_dict(),
                        }
                    )
                    queue.append(edge.source_id)
            else:
                # 无入边 → 这是源头节点
                chain.append(
                    {
                        "node": node.to_dict(),
                        "edge": None,
                    }
                )

        return chain

    def get_lineage_graph(self) -> dict:
        """获取完整血缘图。"""
        return {
            "nodes": [n.to_dict() for n in self._nodes.values()],
            "edges": [e.to_dict() for e in self._edges],
            "total_nodes": len(self._nodes),
            "total_edges": len(self._edges),
        }

    def get_statistics(self) -> dict:
        """获取统计信息。"""
        type_counts: dict[str, int] = {}
        for node in self._nodes.values():
            t = node.node_type.value
            type_counts[t] = type_counts.get(t, 0) + 1
        return {
            "total_nodes": len(self._nodes),
            "total_edges": len(self._edges),
            "node_type_counts": type_counts,
        }


def verify_lineage_pipeline() -> dict:
    """数据血缘管道正向触发自检。

    构造完整的血缘链（二进制文件 → 工具输出 → finding →
    报告结论 → 训练数据），过血缘追踪管道，验证:
    - 血缘链构建（节点 + 边）
    - 血缘追溯（从报告结论向后追溯到二进制源头）
    - 统计信息正确

    Returns:
        自检结果 dict: passed / details
    """
    tracker = DataLineageTracker()

    # 1. 记录数据源头（二进制文件）
    tracker.record_origin(
        "binary:mini_test.apk",
        metadata={"file_path": "tests/samples/mini_test.apk", "sha256": "abc123"},
    )

    # 2. 记录变换（工具执行: 二进制 → 工具输出）
    tracker.record_transformation(
        "binary:mini_test.apk", "tool_output:detect_data_leakage", tool_name="detect_data_leakage"
    )

    # 3. 记录派生（工具输出 → finding）
    tracker.record_derivation("tool_output:detect_data_leakage", "finding:hardcoded_credential")

    # 4. 记录聚合（多个 finding → 报告结论）
    tracker.record_aggregation(["finding:hardcoded_credential"], "report:security_report")

    # 5. 记录派生（报告结论 → 训练数据）
    tracker.record_derivation("report:security_report", "training_data:trajectory_001")

    # 验证 1: 血缘链构建
    stats = tracker.get_statistics()
    graph_built = stats["total_nodes"] == 5 and stats["total_edges"] == 4

    # 验证 2: 血缘追溯（从训练数据向后追溯到二进制源头）
    lineage = tracker.trace_lineage("training_data:trajectory_001")
    # 完整链: training_data → report → finding → tool_output → binary
    trace_complete = len(lineage) == 5
    # 验证源头节点是二进制文件
    origin_nodes = [step for step in lineage if step["node"]["node_type"] == "origin"]
    origin_reached = len(origin_nodes) == 1

    # 验证 3: 统计信息正确
    stats_correct = (
        stats["node_type_counts"].get("origin", 0) == 1
        and stats["node_type_counts"].get("tool_output", 0) == 1
        and stats["node_type_counts"].get("finding", 0) == 1
        and stats["node_type_counts"].get("report", 0) == 1
        and stats["node_type_counts"].get("training_data", 0) == 1
    )

    # 验证 4: 血缘图获取
    graph = tracker.get_lineage_graph()
    graph_accessible = (
        graph["total_nodes"] == 5
        and graph["total_edges"] == 4
        and len(graph["nodes"]) == 5
        and len(graph["edges"]) == 4
    )

    passed = (
        graph_built and trace_complete and origin_reached and stats_correct and graph_accessible
    )
    return {
        "passed": passed,
        "graph_built": graph_built,
        "trace_complete": trace_complete,
        "origin_reached": origin_reached,
        "stats_correct": stats_correct,
        "graph_accessible": graph_accessible,
        "statistics": stats,
        "lineage_chain_length": len(lineage),
    }
