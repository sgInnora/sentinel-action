#!/usr/bin/env python3
"""
Web3图谱查询构建器

为Web3安全分析构建知识图谱查询。

作者: Claude
日期: 2025-04-15
"""

from typing import Any, Dict, List, Optional

from src.domain.web3.models import FindingSeverity


class Web3GraphQueryBuilder:
    """为Web3安全分析构建知识图谱查询的构建器类"""

    def __init__(self) -> None:
        """初始化查询构建器"""
        pass

    def build_contract_query(self, contract_id: str) -> Dict[str, Any]:
        """
        构建合约查询

        Args:
            contract_id: 合约ID

        Returns:
            Dict[str, Any]: 查询字典
        """
        return {"type": "entity", "filters": {"id": f"contract:{contract_id}", "type": "Contract"}}

    def build_similar_vulnerability_query(
        self, category: str, severity: FindingSeverity, limit: int = 10
    ) -> Dict[str, Any]:
        """
        构建类似漏洞查询

        Args:
            category: 漏洞类别
            severity: 漏洞严重程度
            limit: 返回结果数量限制

        Returns:
            Dict[str, Any]: 查询字典
        """
        return {
            "type": "entity",
            "filters": {
                "type": "Finding",
                "properties": {"category": category, "severity": severity.value},
            },
            "limit": limit,
            "order_by": {"field": "created_at", "direction": "desc"},
        }

    def build_contract_vulnerability_history_query(self, contract_id: str) -> Dict[str, Any]:
        """
        构建合约漏洞历史查询

        Args:
            contract_id: 合约ID

        Returns:
            Dict[str, Any]: 查询字典
        """
        return {
            "type": "path",
            "start": {"type": "Contract", "id": f"contract:{contract_id}"},
            "path": [
                {
                    "relationship": "ANALYZES",
                    "direction": "incoming",
                    "target_alias": "session",
                    "properties": {"timestamp": "*"},
                },
                {"relationship": "FOUND_IN", "direction": "incoming", "target_alias": "finding"},
            ],
        }

    def build_related_contracts_query(
        self, contract_id: str, relationship_types: List[str]
    ) -> Dict[str, Any]:
        """
        构建相关合约查询

        Args:
            contract_id: 合约ID
            relationship_types: 关系类型列表

        Returns:
            Dict[str, Any]: 查询字典
        """
        return {
            "type": "path",
            "start": {"type": "Contract", "id": f"contract:{contract_id}"},
            "path": [
                {
                    "relationship": relationship_types,
                    "direction": "outgoing",
                    "target_alias": "related_contract",
                    "alias": "relationship",
                }
            ],
        }

    def build_contract_subgraph_query(self, contract_id: str, depth: int = 2) -> Dict[str, Any]:
        """
        构建合约子图查询

        Args:
            contract_id: 合约ID
            depth: 图的深度

        Returns:
            Dict[str, Any]: 查询字典
        """
        return {
            "type": "subgraph",
            "start": {"type": "Contract", "id": f"contract:{contract_id}"},
            "depth": depth,
            "include_relationships": [
                "ANALYZES",
                "DEPENDS_ON",
                "IMPLEMENTS",
                "FOUND_IN",
                "LOCATED_IN",
            ],
            "return_entities": True,
            "return_relationships": True,
        }

    def build_similar_contracts_query(
        self, language: str, contract_type: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        构建类似合约查询

        Args:
            language: 编程语言
            contract_type: 合约类型

        Returns:
            Dict[str, Any]: 查询字典
        """
        filters = {"type": "Contract", "properties": {"language": language}}

        if contract_type:
            filters["properties"]["contract_type"] = contract_type

        return {
            "type": "entity",
            "filters": filters,
            "limit": 10,
            "order_by": {"field": "created_at", "direction": "desc"},
        }

    def build_security_patterns_query(self, contract_type: str) -> Dict[str, Any]:
        """
        构建安全模式查询

        Args:
            contract_type: 合约类型

        Returns:
            Dict[str, Any]: 查询字典
        """
        return {
            "type": "entity",
            "filters": {"type": "SecurityPattern", "properties": {"applicable_to": contract_type}},
        }

    def build_security_recommendations_query(
        self, category: str, severity: FindingSeverity
    ) -> Dict[str, Any]:
        """
        构建安全建议查询

        Args:
            category: 漏洞类别
            severity: 漏洞严重程度

        Returns:
            Dict[str, Any]: 查询字典
        """
        return {
            "type": "entity",
            "filters": {
                "type": "SecurityRecommendation",
                "properties": {"category": category, "severity": severity.value},
            },
        }

    def build_finding_context_query(self, finding_id: str) -> Dict[str, Any]:
        """
        构建发现上下文查询

        Args:
            finding_id: 发现ID

        Returns:
            Dict[str, Any]: 查询字典
        """
        return {
            "type": "subgraph",
            "start": {"type": "Finding", "id": f"finding:{finding_id}"},
            "depth": 3,
            "include_relationships": ["FOUND_IN", "ANALYZES", "LOCATED_IN", "CLASSIFIED_AS"],
            "return_entities": True,
            "return_relationships": True,
        }
