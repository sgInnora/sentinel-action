#!/usr/bin/env python3
"""
Web3安全知识图谱适配器

连接Web3安全分析与知识图谱系统，实现智能合约安全知识的集成、查询和推理。

作者: Claude
日期: 2025-04-15
"""

import logging
import os
import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

from src.domain.web3.knowledge.entity_mapper import Web3EntityMapper
from src.domain.web3.knowledge.query_builder import Web3GraphQueryBuilder
from src.domain.web3.models import (
    AggregatedResult,
    AnalysisResult,
    ContractModel,
    FindingSeverity,
    SecurityFinding,
)
from src.knowledge.knowledge_graph.entity_model import Entity, Relationship
from src.knowledge.knowledge_graph.graph_builder import KnowledgeGraphBuilder
from src.knowledge.knowledge_graph.graph_query import KnowledgeGraphQuery
from src.knowledge.knowledge_graph.graph_store import KnowledgeGraphStore


logger = logging.getLogger(__name__)


class Web3KnowledgeGraphAdapter:
    """Web3安全知识图谱适配器类

    负责连接Web3安全分析模块与知识图谱系统，提供智能合约安全知识的管理功能。
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化适配器

        Args:
            config: 配置字典
        """
        self.config = config or {}

        # 初始化知识图谱组件
        self.graph_store = KnowledgeGraphStore(self.config.get("graph_store", {}))
        self.graph_builder = KnowledgeGraphBuilder(self.graph_store)
        self.graph_query = KnowledgeGraphQuery(self.graph_store)

        # 初始化实体映射器和查询构建器
        self.entity_mapper = Web3EntityMapper()
        self.query_builder = Web3GraphQueryBuilder()

        # 缓存设置
        self.enable_cache = self.config.get("enable_cache", True)
        self.cache_ttl = self.config.get("cache_ttl", 3600)  # 默认缓存1小时
        self._cache = {}
        self._cache_timestamps = {}

        logger.info("Web3安全知识图谱适配器初始化完成")

    def integrate_contract(self, contract: ContractModel) -> str:
        """
        将智能合约集成到知识图谱

        Args:
            contract: 智能合约模型

        Returns:
            str: 实体ID
        """
        # 映射为实体和关系
        entity, relationships = self.entity_mapper.map_contract(contract)

        # 添加到知识图谱
        entity_id = self.graph_builder.add_entity(entity)
        for rel in relationships:
            self.graph_builder.add_relationship(rel)

        logger.info(
            f"智能合约 {contract.name} (ID: {contract.id}) 已集成到知识图谱，实体ID: {entity_id}"
        )
        return entity_id

    def integrate_analysis_result(self, result: AggregatedResult) -> List[str]:
        """
        将分析结果集成到知识图谱

        Args:
            result: 聚合的分析结果

        Returns:
            List[str]: 添加的实体ID列表
        """
        entity_ids = []

        # 获取合约实体ID
        contract_entity_id = self.find_contract_entity_id(result.contract_id)
        if not contract_entity_id:
            logger.warning(f"找不到合约实体 ID: {result.contract_id}，无法集成分析结果")
            return entity_ids

        # 添加分析会话实体
        session_entity, session_rels = self.entity_mapper.map_analysis_session(result)
        session_id = self.graph_builder.add_entity(session_entity)
        entity_ids.append(session_id)

        # 添加与合约的关系
        contract_rel = Relationship(
            source_id=session_id,
            target_id=contract_entity_id,
            type="ANALYZES",
            properties={"timestamp": result.created_at, "tools": ",".join(result.tools_used)},
        )
        self.graph_builder.add_relationship(contract_rel)

        # 处理所有发现
        for finding in result.findings:
            finding_entity, finding_rels = self.entity_mapper.map_finding(finding, session_id)
            finding_id = self.graph_builder.add_entity(finding_entity)
            entity_ids.append(finding_id)

            # 添加关系
            for rel in finding_rels:
                self.graph_builder.add_relationship(rel)

        logger.info(
            f"分析结果 ID: {result.analysis_id} 已集成到知识图谱，添加了 {len(entity_ids)} 个实体"
        )
        return entity_ids

    def find_contract_entity_id(self, contract_id: str) -> Optional[str]:
        """
        查找合约实体ID

        Args:
            contract_id: 合约ID

        Returns:
            Optional[str]: 实体ID，如果未找到则返回None
        """
        query = self.query_builder.build_contract_query(contract_id)
        results = self.graph_query.query(query)

        if results and len(results) > 0:
            return results[0].get("id")
        return None

    def find_similar_vulnerabilities(
        self, finding: SecurityFinding, limit: int = 10
    ) -> List[Dict[str, Any]]:
        """
        查找类似的漏洞

        Args:
            finding: 安全发现
            limit: 返回结果限制

        Returns:
            List[Dict[str, Any]]: 类似漏洞列表
        """
        cache_key = f"similar_vuln_{finding.id}_{limit}"
        if self.enable_cache and cache_key in self._cache:
            if time.time() - self._cache_timestamps[cache_key] < self.cache_ttl:
                return self._cache[cache_key]

        query = self.query_builder.build_similar_vulnerability_query(
            category=finding.category, severity=finding.severity, limit=limit
        )
        results = self.graph_query.query(query)

        # 将实体转换为字典
        findings = []
        for result in results:
            if "entity" in result and result["entity"].type == "Vulnerability":
                findings.append(result["entity"].to_dict())

        # 缓存结果
        if self.enable_cache:
            self._cache[cache_key] = findings
            self._cache_timestamps[cache_key] = time.time()

        return findings

    def get_contract_vulnerability_history(self, contract_id: str) -> List[Dict[str, Any]]:
        """
        获取合约的漏洞历史

        Args:
            contract_id: 合约ID

        Returns:
            List[Dict[str, Any]]: 漏洞历史记录
        """
        cache_key = f"vuln_history_{contract_id}"
        if self.enable_cache and cache_key in self._cache:
            if time.time() - self._cache_timestamps[cache_key] < self.cache_ttl:
                return self._cache[cache_key]

        query = self.query_builder.build_contract_vulnerability_history_query(contract_id)
        results = self.graph_query.query(query)

        history = []
        for result in results:
            if "finding" in result and "session" in result:
                history.append(
                    {
                        "finding": result["finding"].to_dict(),
                        "session": result["session"].to_dict(),
                        "timestamp": result.get("timestamp"),
                    }
                )

        # 按时间戳排序
        history.sort(key=lambda x: x.get("timestamp", ""), reverse=True)

        # 缓存结果
        if self.enable_cache:
            self._cache[cache_key] = history
            self._cache_timestamps[cache_key] = time.time()

        return history

    def find_related_contracts(
        self, contract_id: str, relationship_types: Optional[List[str]] = None
    ) -> List[Dict[str, Any]]:
        """
        查找相关合约

        Args:
            contract_id: 合约ID
            relationship_types: 关系类型列表

        Returns:
            List[Dict[str, Any]]: 相关合约列表
        """
        if relationship_types is None:
            relationship_types = ["IMPORTS", "INHERITS_FROM", "USES_LIBRARY"]

        query = self.query_builder.build_related_contracts_query(
            contract_id=contract_id, relationship_types=relationship_types
        )
        results = self.graph_query.query(query)

        related_contracts = []
        for result in results:
            if "related_contract" in result and "relationship" in result:
                related_contracts.append(
                    {
                        "contract": result["related_contract"].to_dict(),
                        "relationship": result["relationship"].to_dict(),
                    }
                )

        return related_contracts

    def generate_contract_knowledge_subgraph(
        self, contract_id: str, depth: int = 2
    ) -> Dict[str, Any]:
        """
        生成合约知识子图

        Args:
            contract_id: 合约ID
            depth: 图的深度

        Returns:
            Dict[str, Any]: 包含节点和边的子图
        """
        query = self.query_builder.build_contract_subgraph_query(contract_id, depth)
        results = self.graph_query.query(query)

        nodes = {}
        edges = []

        # 处理结果，构建子图
        for result in results:
            if "entities" in result and "relationships" in result:
                for entity in result["entities"]:
                    if entity.id not in nodes:
                        nodes[entity.id] = {
                            "id": entity.id,
                            "label": entity.type,
                            "properties": entity.properties,
                        }

                for rel in result["relationships"]:
                    edges.append(
                        {
                            "source": rel.source_id,
                            "target": rel.target_id,
                            "type": rel.type,
                            "properties": rel.properties,
                        }
                    )

        return {"nodes": list(nodes.values()), "edges": edges}

    def enrich_analysis_context(self, contract: ContractModel) -> Dict[str, Any]:
        """
        使用知识图谱丰富分析上下文

        Args:
            contract: 合约模型

        Returns:
            Dict[str, Any]: 丰富的上下文信息
        """
        enriched_context = {
            "known_vulnerabilities": [],
            "similar_contracts": [],
            "security_patterns": [],
        }

        # 查找类似合约
        query = self.query_builder.build_similar_contracts_query(
            language=contract.language.value, contract_type=contract.contract_type
        )
        similar_contracts = self.graph_query.query(query)

        if similar_contracts:
            # 提取类似合约的已知漏洞
            for sim_contract in similar_contracts[:5]:  # 限制为前5个最相似的
                if "entity" in sim_contract and sim_contract["entity"].type == "Contract":
                    contract_id = sim_contract["entity"].id
                    vulnerabilities = self.get_contract_vulnerability_history(contract_id)
                    enriched_context["known_vulnerabilities"].extend(vulnerabilities)

                    # 添加类似合约信息
                    enriched_context["similar_contracts"].append(
                        {
                            "id": contract_id,
                            "name": sim_contract["entity"].properties.get("name", ""),
                            "similarity_score": sim_contract.get("similarity", 0),
                        }
                    )

        # 查找安全模式
        if contract.contract_type:
            query = self.query_builder.build_security_patterns_query(contract.contract_type)
            patterns = self.graph_query.query(query)

            for pattern in patterns:
                if "entity" in pattern and pattern["entity"].type == "SecurityPattern":
                    enriched_context["security_patterns"].append(pattern["entity"].to_dict())

        return enriched_context

    def get_security_recommendations(self, finding: SecurityFinding) -> List[Dict[str, Any]]:
        """
        获取安全建议

        Args:
            finding: 安全发现

        Returns:
            List[Dict[str, Any]]: 安全建议列表
        """
        query = self.query_builder.build_security_recommendations_query(
            category=finding.category, severity=finding.severity
        )
        results = self.graph_query.query(query)

        recommendations = []
        for result in results:
            if "recommendation" in result:
                recommendations.append(
                    {
                        "title": result["recommendation"].properties.get("title", ""),
                        "description": result["recommendation"].properties.get("description", ""),
                        "code_example": result["recommendation"].properties.get("code_example", ""),
                        "references": result["recommendation"].properties.get("references", []),
                    }
                )

        return recommendations

    def visualize_finding_context(self, finding_id: str) -> Dict[str, Any]:
        """
        获取漏洞发现的可视化上下文

        Args:
            finding_id: 发现ID

        Returns:
            Dict[str, Any]: 可视化数据
        """
        query = self.query_builder.build_finding_context_query(finding_id)
        results = self.graph_query.query(query)

        # 构建视图数据
        nodes = {}
        edges = []

        for result in results:
            if "entities" in result and "relationships" in result:
                for entity in result["entities"]:
                    if entity.id not in nodes:
                        # 为不同实体类型分配不同颜色
                        color = "#3498db"  # 默认蓝色
                        if entity.type == "Finding":
                            color = "#e74c3c"  # 红色
                        elif entity.type == "Contract":
                            color = "#2ecc71"  # 绿色
                        elif entity.type == "Function":
                            color = "#f39c12"  # 橙色

                        nodes[entity.id] = {
                            "id": entity.id,
                            "label": entity.properties.get("name", entity.type),
                            "type": entity.type,
                            "color": color,
                            "properties": entity.properties,
                        }

                for rel in result["relationships"]:
                    edges.append(
                        {
                            "source": rel.source_id,
                            "target": rel.target_id,
                            "label": rel.type,
                            "properties": rel.properties,
                        }
                    )

        return {"nodes": list(nodes.values()), "edges": edges}

    def clear_cache(self) -> None:
        """
        清除内部缓存
        """
        self._cache = {}
        self._cache_timestamps = {}
        logger.info("适配器缓存已清除")

    def shutdown(self) -> None:
        """
        关闭适配器和相关资源
        """
        self.graph_store.close()
        logger.info("Web3安全知识图谱适配器已关闭")
