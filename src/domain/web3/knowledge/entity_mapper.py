#!/usr/bin/env python3
"""
Web3实体映射器

将Web3安全分析模型转换为知识图谱实体和关系。

作者: Claude
日期: 2025-04-15
"""

import datetime
import uuid
from typing import Any, Dict, List, Optional, Tuple

from src.domain.web3.models import (
    AggregatedResult,
    AnalysisResult,
    ContractModel,
    FindingSeverity,
    SecurityFinding,
)
from src.knowledge.knowledge_graph.entity_model import Entity, Relationship


class Web3EntityMapper:
    """将Web3模型转换为知识图谱实体的映射器类"""

    def __init__(self) -> None:
        """初始化映射器"""
        pass

    def map_contract(self, contract: ContractModel) -> Tuple[Entity, List[Relationship]]:
        """
        将合约模型映射为实体和关系

        Args:
            contract: 合约模型

        Returns:
            Tuple[Entity, List[Relationship]]: 实体和关系列表
        """
        # 创建合约实体
        contract_entity = Entity(
            id=f"contract:{contract.id}",
            type="Contract",
            properties={
                "name": contract.name,
                "version": contract.version or "",
                "language": contract.language.value,
                "contract_type": contract.contract_type or "unknown",
                "compiler_version": contract.compiler_version or "",
                "chain_id": contract.chain_id or 0,
                "source_count": len(contract.source_code),
                "created_at": datetime.datetime.now().isoformat(),
            },
        )

        # 创建相关关系
        relationships = []

        # 处理依赖关系
        for dep_name, dep_version in contract.dependencies.items():
            dep_entity = Entity(
                id=f"library:{dep_name}:{dep_version}",
                type="Library",
                properties={"name": dep_name, "version": dep_version},
            )

            # 添加关系
            rel = Relationship(
                source_id=contract_entity.id,
                target_id=dep_entity.id,
                type="DEPENDS_ON",
                properties={"created_at": datetime.datetime.now().isoformat()},
            )
            relationships.append(rel)

        # 处理接口关系
        for interface in contract.interfaces:
            interface_entity = Entity(
                id=f"interface:{interface}", type="Interface", properties={"name": interface}
            )

            # 添加关系
            rel = Relationship(
                source_id=contract_entity.id,
                target_id=interface_entity.id,
                type="IMPLEMENTS",
                properties={"created_at": datetime.datetime.now().isoformat()},
            )
            relationships.append(rel)

        return contract_entity, relationships

    def map_finding(
        self, finding: SecurityFinding, session_id: str
    ) -> Tuple[Entity, List[Relationship]]:
        """
        将安全发现映射为实体和关系

        Args:
            finding: 安全发现
            session_id: 分析会话ID

        Returns:
            Tuple[Entity, List[Relationship]]: 实体和关系列表
        """
        # 创建发现实体
        finding_entity = Entity(
            id=f"finding:{finding.id}",
            type="Finding",
            properties={
                "title": finding.title,
                "description": finding.description,
                "severity": finding.severity.value,
                "confidence": finding.confidence.value,
                "category": finding.category,
                "file_path": finding.location.file_path,
                "start_line": finding.location.start_line,
                "end_line": finding.location.end_line,
                "function_name": finding.location.function_name or "",
                "contract_name": finding.location.contract_name or "",
                "detector": finding.detector,
                "impact": finding.impact,
                "remediation": finding.remediation or "",
                "cwe_id": finding.cwe_id or "",
                "created_at": finding.created_at,
            },
        )

        # 创建关系
        relationships = []

        # 与分析会话的关系
        session_rel = Relationship(
            source_id=finding_entity.id,
            target_id=session_id,
            type="FOUND_IN",
            properties={"created_at": datetime.datetime.now().isoformat()},
        )
        relationships.append(session_rel)

        # 如果有CWE ID，添加关联
        if finding.cwe_id:
            cwe_entity = Entity(
                id=f"cwe:{finding.cwe_id}", type="CWE", properties={"cwe_id": finding.cwe_id}
            )

            cwe_rel = Relationship(
                source_id=finding_entity.id,
                target_id=cwe_entity.id,
                type="CLASSIFIED_AS",
                properties={"created_at": datetime.datetime.now().isoformat()},
            )
            relationships.append(cwe_rel)

        # 添加函数实体（如果有函数名）
        if finding.location.function_name and finding.location.contract_name:
            function_id = (
                f"function:{finding.location.contract_name}:{finding.location.function_name}"
            )
            function_entity = Entity(
                id=function_id,
                type="Function",
                properties={
                    "name": finding.location.function_name,
                    "contract_name": finding.location.contract_name,
                    "file_path": finding.location.file_path,
                },
            )

            # 发现与函数的关系
            func_rel = Relationship(
                source_id=finding_entity.id,
                target_id=function_id,
                type="LOCATED_IN",
                properties={"created_at": datetime.datetime.now().isoformat()},
            )
            relationships.append(func_rel)

        return finding_entity, relationships

    def map_analysis_session(self, result: AggregatedResult) -> Tuple[Entity, List[Relationship]]:
        """
        将分析结果映射为分析会话实体

        Args:
            result: 聚合的分析结果

        Returns:
            Tuple[Entity, List[Relationship]]: 实体和关系列表
        """
        # 创建分析会话实体
        session_entity = Entity(
            id=f"session:{result.analysis_id}",
            type="AnalysisSession",
            properties={
                "analysis_id": result.analysis_id,
                "contract_id": result.contract_id,
                "tools_used": ",".join(result.tools_used),
                "findings_count": len(result.findings),
                "critical_count": len(
                    [f for f in result.findings if f.severity == FindingSeverity.CRITICAL]
                ),
                "high_count": len(
                    [f for f in result.findings if f.severity == FindingSeverity.HIGH]
                ),
                "medium_count": len(
                    [f for f in result.findings if f.severity == FindingSeverity.MEDIUM]
                ),
                "low_count": len([f for f in result.findings if f.severity == FindingSeverity.LOW]),
                "created_at": result.created_at,
            },
        )

        # 暂时没有回退关系
        relationships = []

        return session_entity, relationships
