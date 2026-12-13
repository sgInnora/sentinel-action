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
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

# 导入相关模块 (三层: cross_domain → inference → core)
from ...entity_model import EntityModel, EntityType
from ...graph_query import GraphQuery
from ...relation_manager import RelationManager, RelationQuery
from ...relation_model import RelationModel, RelationType
from ...vector_storage import SearchResult, VectorStorageManager

# 导入基础推理结果 (从 inference 包的 models 模块)
from ..models import InferenceResult


# 配置日志
logger = logging.getLogger(__name__)


class DomainType(StrEnum):
    """领域类型"""

    SECURITY = "security"  # 安全领域
    CODE = "code"  # 代码领域
    WEB3 = "web3"  # Web3领域
    PERMISSION = "permission"  # 权限领域
    NETWORK = "network"  # 网络领域
    APPLICATION = "application"  # 应用领域
    SYSTEM = "system"  # 系统领域
    VULNERABILITY = "vulnerability"  # 漏洞领域
    CUSTOM = "custom"  # 自定义领域


@dataclass
class DomainInfo:
    """领域信息"""

    type: DomainType  # 领域类型
    name: str  # 领域名称
    description: str = ""  # 领域描述
    entity_types: List[str] = field(default_factory=list)  # 实体类型列表
    relation_types: List[str] = field(default_factory=list)  # 关系类型列表

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        return {
            "type": self.type.value,
            "name": self.name,
            "description": self.description,
            "entity_types": self.entity_types,
            "relation_types": self.relation_types,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DomainInfo":
        """从字典创建领域信息"""
        return cls(
            type=DomainType(data["type"]),
            name=data["name"],
            description=data.get("description", ""),
            entity_types=data.get("entity_types", []),
            relation_types=data.get("relation_types", []),
        )


@dataclass
class DomainConnection:
    """领域连接"""

    source_domain: DomainType  # 源领域
    target_domain: DomainType  # 目标领域
    relation_type: RelationType  # 连接关系类型
    confidence: float  # 置信度
    description: str = ""  # 连接描述
    mapping_rules: Dict[str, Any] = field(default_factory=dict)  # 映射规则

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        return {
            "source_domain": self.source_domain.value,
            "target_domain": self.target_domain.value,
            "relation_type": self.relation_type.value,
            "confidence": self.confidence,
            "description": self.description,
            "mapping_rules": self.mapping_rules,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DomainConnection":
        """从字典创建领域连接"""
        return cls(
            source_domain=DomainType(data["source_domain"]),
            target_domain=DomainType(data["target_domain"]),
            relation_type=RelationType(data["relation_type"]),
            confidence=data["confidence"],
            description=data.get("description", ""),
            mapping_rules=data.get("mapping_rules", {}),
        )


@dataclass
class DomainConnectorConfig:
    """领域连接器配置"""

    domains: Dict[str, DomainInfo] = field(default_factory=dict)  # 领域信息
    connections: List[DomainConnection] = field(default_factory=list)  # 领域连接
    semantic_threshold: float = 0.7  # 语义相似度阈值
    connection_limit: int = 10  # 连接数量限制
    use_vector_search: bool = True  # 是否使用向量搜索
    batch_size: int = 100  # 批处理大小
    transitive_inference: bool = True  # 是否启用传递推理

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典表示"""
        return {
            "domains": {k: v.to_dict() for k, v in self.domains.items()},
            "connections": [c.to_dict() for c in self.connections],
            "semantic_threshold": self.semantic_threshold,
            "connection_limit": self.connection_limit,
            "use_vector_search": self.use_vector_search,
            "batch_size": self.batch_size,
            "transitive_inference": self.transitive_inference,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DomainConnectorConfig":
        """从字典创建配置"""
        domains = {}
        if "domains" in data:
            for k, v in data["domains"].items():
                domains[k] = DomainInfo.from_dict(v)

        connections = []
        if "connections" in data:
            for c in data["connections"]:
                connections.append(DomainConnection.from_dict(c))

        return cls(
            domains=domains,
            connections=connections,
            semantic_threshold=data.get("semantic_threshold", 0.7),
            connection_limit=data.get("connection_limit", 10),
            use_vector_search=data.get("use_vector_search", True),
            batch_size=data.get("batch_size", 100),
            transitive_inference=data.get("transitive_inference", True),
        )


# CrossDomainConnector 定义在 connector.py 中
