"""基础（init/config） — 从 connector.py 拆分（T4，Cycle 4）。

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


class ConnectorBase:
    """基础（init/config）（mixin）。"""

    def __init__(
        self,
        relation_manager: RelationManager,
        graph_query: GraphQuery,
        vector_storage: VectorStorageManager,
        config: Dict[str, Any] = None,
    ):
        """
        初始化跨领域连接器

        Args:
            relation_manager: 关系管理器
            graph_query: 图查询
            vector_storage: 向量存储管理器
            config: 配置参数
        """
        self.relation_manager = relation_manager
        self.graph_query = graph_query
        self.vector_storage = vector_storage

        # 加载配置
        self.config = config or {}
        self.connector_config = self._load_config()

        # 统计信息
        self.stats = {
            "total_inferences": 0,
            "successful_connections": 0,
            "connection_by_domain": {},
            "semantic_searches": 0,
            "successful_semantic_matches": 0,
            "total_processing_time": 0.0,
            "batch_operations": 0,
            "start_time": time.time(),
        }

        # 初始化缓存
        self.entity_domain_cache = {}
        self.connection_cache = {}
        self.semantic_cache = {}

        logger.info(
            f"跨领域连接器初始化完成，已加载 {len(self.connector_config.domains)} 个领域和 {len(self.connector_config.connections)} 个连接"
        )

    def _load_config(self) -> DomainConnectorConfig:
        """加载配置"""
        # 从配置加载
        if "domain_connector" in self.config:
            try:
                return DomainConnectorConfig.from_dict(self.config["domain_connector"])
            except Exception as e:
                logger.error(f"加载跨领域连接器配置时出错: {e}")

        # 创建默认配置
        return self._create_default_config()

    def _create_default_config(self) -> DomainConnectorConfig:
        """创建默认配置"""
        # 默认领域
        domains = {
            DomainType.SECURITY.value: DomainInfo(
                type=DomainType.SECURITY,
                name="安全领域",
                description="安全相关的实体和关系",
                entity_types=["vulnerability", "threat", "exploit", "mitigation"],
                relation_types=["exploits", "affects", "mitigates"],
            ),
            DomainType.CODE.value: DomainInfo(
                type=DomainType.CODE,
                name="代码领域",
                description="代码相关的实体和关系",
                entity_types=["function", "class", "module", "variable"],
                relation_types=["calls", "imports", "contains", "extends"],
            ),
            DomainType.WEB3.value: DomainInfo(
                type=DomainType.WEB3,
                name="Web3领域",
                description="Web3相关的实体和关系",
                entity_types=["contract", "token", "transaction", "wallet"],
                relation_types=["transfers_to", "interacts_with", "deployed_on"],
            ),
            DomainType.APPLICATION.value: DomainInfo(
                type=DomainType.APPLICATION,
                name="应用领域",
                description="应用相关的实体和关系",
                entity_types=["app", "activity", "service", "receiver"],
                relation_types=["uses_permission", "registers", "sends", "receives"],
            ),
        }

        # 默认连接
        connections = [
            # 安全与代码领域连接
            DomainConnection(
                source_domain=DomainType.SECURITY,
                target_domain=DomainType.CODE,
                relation_type=RelationType.AFFECTS,
                confidence=0.8,
                description="安全漏洞影响代码组件",
                mapping_rules={
                    "entity_mappings": {
                        "vulnerability": ["function", "class", "module"],
                        "threat": ["function", "class"],
                    },
                    "relation_mappings": {"exploits": "calls", "affects": "contains"},
                },
            ),
            # 代码与应用领域连接
            DomainConnection(
                source_domain=DomainType.CODE,
                target_domain=DomainType.APPLICATION,
                relation_type=RelationType.IMPLEMENTS,
                confidence=0.9,
                description="代码实现应用组件",
                mapping_rules={
                    "entity_mappings": {
                        "function": ["activity", "service"],
                        "class": ["activity", "service", "receiver"],
                    },
                    "relation_mappings": {"calls": "sends", "contains": "registers"},
                },
            ),
            # Web3与安全领域连接
            DomainConnection(
                source_domain=DomainType.WEB3,
                target_domain=DomainType.SECURITY,
                relation_type=RelationType.RELATED_TO,
                confidence=0.7,
                description="Web3合约与安全漏洞相关",
                mapping_rules={
                    "entity_mappings": {
                        "contract": ["vulnerability", "exploit"],
                        "transaction": ["exploit"],
                    },
                    "relation_mappings": {"interacts_with": "exploits", "deployed_on": "affects"},
                },
            ),
        ]

        return DomainConnectorConfig(
            domains=domains,
            connections=connections,
            semantic_threshold=0.7,
            connection_limit=10,
            use_vector_search=True,
            batch_size=100,
            transitive_inference=True,
        )
