"""领域管理 — 从 connector.py 拆分（T4，Cycle 4）。

原文件: connector.py（4199 行）→ 拆分为 7 个 ≤1500 行子模块（mixin pattern）。
行为等价: 所有方法经 MRO 仍可用；self 属性访问跨 mixin 生效（同一实例）。
"""

from __future__ import annotations


"""
跨领域连接模块

提供知识图谱中跨领域知识连接功能，支持不同领域间的知识关联和迁移，
实现跨领域推理和知识融合。
"""

import json
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

# 导入相关模块 (三层: cross_domain → inference → core)
from ...entity_model import EntityModel, EntityType
from ...graph_query import GraphQuery
from ...relation_manager import RelationManager, RelationQuery
from ...relation_model import RelationModel, RelationType
from ...vector_storage import SearchResult, VectorStorageManager

# 导入基础推理结果
from ..models import InferenceResult


# 配置日志
logger = logging.getLogger(__name__)

from .connector_utils import (
    build_enhanced_graph,
    calculate_centrality,
    calculate_distances_with_paths,
    deduplicate_connections,
    generate_transitive_connection_description,
)
from .models import DomainConnection, DomainConnectorConfig, DomainInfo, DomainType


class ConnectorDomainsMixin:
    """领域管理（mixin）。"""

    def _deduplicate_connections(self, connections: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """去除重复连接（委托 connector_utils）"""
        return deduplicate_connections(connections)

    def add_domain(self, domain_info: DomainInfo) -> bool:
        """
        添加领域

        Args:
            domain_info: 领域信息

        Returns:
            是否成功添加
        """
        # 检查领域是否已存在
        if domain_info.type.value in self.connector_config.domains:
            logger.warning(f"领域 {domain_info.type.value} 已存在")
            return False

        # 添加领域
        self.connector_config.domains[domain_info.type.value] = domain_info

        # 清除缓存
        self._clear_caches()

        logger.info(f"添加领域: {domain_info.name} [{domain_info.type.value}]")
        return True

    def update_domain(self, domain_info: DomainInfo) -> bool:
        """
        更新领域

        Args:
            domain_info: 领域信息

        Returns:
            是否成功更新
        """
        # 检查领域是否存在
        if domain_info.type.value not in self.connector_config.domains:
            logger.warning(f"领域 {domain_info.type.value} 不存在")
            return False

        # 更新领域
        self.connector_config.domains[domain_info.type.value] = domain_info

        # 清除缓存
        self._clear_caches()

        logger.info(f"更新领域: {domain_info.name} [{domain_info.type.value}]")
        return True

    def add_connection(self, connection: DomainConnection) -> bool:
        """
        添加领域连接

        Args:
            connection: 领域连接

        Returns:
            是否成功添加
        """
        # 检查源领域和目标领域是否存在
        if connection.source_domain.value not in self.connector_config.domains:
            logger.warning(f"源领域 {connection.source_domain.value} 不存在")
            return False

        if connection.target_domain.value not in self.connector_config.domains:
            logger.warning(f"目标领域 {connection.target_domain.value} 不存在")
            return False

        # 添加连接
        self.connector_config.connections.append(connection)

        # 清除缓存
        self._clear_caches()

        logger.info(
            f"添加领域连接: {connection.source_domain.value} -> {connection.target_domain.value}"
        )
        return True

    def create_domain_connection(
        self,
        source_id: str,
        target_id: str,
        relation_type: Union[RelationType, str],
        confidence: float = 0.8,
    ) -> Optional[Dict[str, Any]]:
        """
        创建跨领域连接关系

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            relation_type: 关系类型
            confidence: 置信度

        Returns:
            创建的关系信息或None
        """
        # 转换关系类型
        if isinstance(relation_type, str):
            try:
                relation_type = RelationType(relation_type)
            except ValueError:
                logger.warning(f"无效的关系类型: {relation_type}")
                return None

        # 确定实体领域
        source_domain = self._identify_entity_domain(source_id)
        target_domain = self._identify_entity_domain(target_id)

        if not source_domain or not target_domain:
            logger.warning(f"无法确定实体领域: {source_id}, {target_id}")
            return None

        # 创建关系
        relation = RelationModel.create(
            relation_type=relation_type,
            source_id=source_id,
            target_id=target_id,
            confidence=confidence,
            description=f"跨领域连接: {source_domain.value} -> {target_domain.value}",
            provenance="cross_domain_connector",
            source_domain=source_domain.value,
            target_domain=target_domain.value,
        )

        # 添加关系到关系管理器
        relation_id = self.relation_manager.add_relation(relation)

        # 清除缓存
        self._clear_caches()

        # 返回关系信息
        return {
            "relation_id": relation_id,
            "source_id": source_id,
            "target_id": target_id,
            "relation_type": relation_type.value,
            "source_domain": source_domain.value,
            "target_domain": target_domain.value,
            "confidence": confidence,
        }

    def create_batch_connections(self, connections: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        批量创建跨领域连接

        Args:
            connections: 连接列表，每个连接应包含source_id, target_id, relation_type

        Returns:
            批处理结果
        """
        start_time = time.time()

        results = {"total": len(connections), "successful": 0, "failed": 0, "created_relations": []}

        # 批量处理
        batch_size = self.connector_config.batch_size
        for i in range(0, len(connections), batch_size):
            batch = connections[i : i + batch_size]

            # 创建关系
            for conn in batch:
                source_id = conn.get("source_id")
                target_id = conn.get("target_id")
                relation_type = conn.get("relation_type")
                confidence = conn.get("confidence", 0.8)

                if not source_id or not target_id or not relation_type:
                    results["failed"] += 1
                    continue

                # 创建连接
                result = self.create_domain_connection(
                    source_id=source_id,
                    target_id=target_id,
                    relation_type=relation_type,
                    confidence=confidence,
                )

                if result:
                    results["successful"] += 1
                    results["created_relations"].append(result)
                else:
                    results["failed"] += 1

        # 更新统计信息
        self.stats["batch_operations"] += 1

        # 计算处理时间
        processing_time = time.time() - start_time
        results["processing_time"] = processing_time

        logger.info(
            f"批量创建连接完成，总计 {results['total']} 个，成功 {results['successful']} 个，失败 {results['failed']} 个，耗时 {processing_time:.2f}秒"
        )

        return results

    def infer_domains(self, entity_ids: List[str]) -> Dict[str, Any]:
        """
        批量推断实体的领域

        Args:
            entity_ids: 实体ID列表

        Returns:
            实体领域映射
        """
        results = {"total": len(entity_ids), "inferred": 0, "entity_domains": {}}

        # 批量处理
        batch_size = self.connector_config.batch_size
        for i in range(0, len(entity_ids), batch_size):
            batch = entity_ids[i : i + batch_size]

            # 推断领域
            for entity_id in batch:
                domain = self._identify_entity_domain(entity_id)
                if domain:
                    results["inferred"] += 1
                    results["entity_domains"][entity_id] = domain.value

        return results

    def get_domain_info(self, domain_type: Union[DomainType, str]) -> Optional[Dict[str, Any]]:
        """
        获取领域信息

        Args:
            domain_type: 领域类型

        Returns:
            领域信息或None
        """
        # 转换领域类型
        if isinstance(domain_type, str):
            try:
                domain_type = DomainType(domain_type)
            except ValueError:
                logger.warning(f"无效的领域类型: {domain_type}")
                return None

        # 获取领域信息
        domain_info = self.connector_config.domains.get(domain_type.value)
        if not domain_info:
            return None

        return domain_info.to_dict()

    def get_all_domains(self) -> List[Dict[str, Any]]:
        """
        获取所有领域信息

        Returns:
            领域信息列表
        """
        return [domain.to_dict() for domain in self.connector_config.domains.values()]

    def get_domain_connections(
        self, domain_type: Union[DomainType, str] = None
    ) -> List[Dict[str, Any]]:
        """
        获取领域连接

        Args:
            domain_type: 领域类型（可选）

        Returns:
            领域连接列表
        """
        if domain_type is None:
            # 返回所有连接
            return [conn.to_dict() for conn in self.connector_config.connections]

        # 转换领域类型
        if isinstance(domain_type, str):
            try:
                domain_type = DomainType(domain_type)
            except ValueError:
                logger.warning(f"无效的领域类型: {domain_type}")
                return []

        # 返回与指定领域相关的连接
        connections = []
        for conn in self.connector_config.connections:
            if conn.source_domain == domain_type or conn.target_domain == domain_type:
                connections.append(conn.to_dict())

        return connections

    def get_entity_domain_info(self, entity_id: str) -> Optional[Dict[str, Any]]:
        """
        获取实体的领域信息

        Args:
            entity_id: 实体ID

        Returns:
            领域信息或None
        """
        # 确定实体领域
        domain_type = self._identify_entity_domain(entity_id)
        if not domain_type:
            return None

        # 获取领域信息
        domain_info = self.connector_config.domains.get(domain_type.value)
        if not domain_info:
            return None

        # 获取实体的跨领域连接数量
        connection_count = 0
        connections = self.relation_manager.get_entity_relations(entity_id, direction="both")

        cross_domain_connections = []
        for relation in connections:
            # 检查是否为跨领域连接
            if hasattr(relation, "source_domain") and hasattr(relation, "target_domain"):
                if relation.source_domain != relation.target_domain:
                    connection_count += 1

                    # 收集详细信息
                    cross_domain_connections.append(
                        {
                            "relation_id": relation.id,
                            "relation_type": relation.relation_type.value,
                            "source_id": relation.source_id,
                            "target_id": relation.target_id,
                            "source_domain": relation.source_domain,
                            "target_domain": relation.target_domain,
                        }
                    )

        # 返回结果
        result = domain_info.to_dict()
        result["entity_id"] = entity_id
        result["cross_domain_connection_count"] = connection_count
        result["cross_domain_connections"] = cross_domain_connections[:10]  # 限制数量

        return result
