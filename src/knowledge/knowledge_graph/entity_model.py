"""
实体与关系模型定义模块
定义知识图谱中的实体类型、关系类型和属性。
"""

import datetime
import json
import logging
import uuid
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Union


logger = logging.getLogger(__name__)


class EntityType(Enum):
    """实体类型枚举"""

    BINARY_FILE = "binary_file"  # 二进制文件
    FUNCTION = "function"  # 函数
    VARIABLE = "variable"  # 变量
    API = "api"  # API接口
    VULNERABILITY = "vulnerability"  # 漏洞
    CODE_PATTERN = "code_pattern"  # 代码模式
    ALGORITHM = "algorithm"  # 算法
    SECTION = "section"  # 文件节区
    STRING = "string"  # 字符串
    STRUCTURE = "structure"  # 数据结构
    CLASS = "class"  # 类
    METHOD = "method"  # 方法
    PACKAGE = "package"  # 包/模块
    LIBRARY = "library"  # 库
    SYSTEM_CALL = "system_call"  # 系统调用
    # IOC types (VirusTotal Graph style)
    IP_ADDRESS = "ip_address"  # IP地址
    DOMAIN = "domain"  # 域名
    URL = "url"  # URL
    FILE_HASH = "file_hash"  # 文件哈希 (MD5/SHA1/SHA256)
    CERTIFICATE = "certificate"  # 数字证书
    C2_SERVER = "c2_server"  # C2服务器
    CAMPAIGN = "campaign"  # 攻击活动/Campaign
    THREAT_ACTOR = "threat_actor"  # 威胁行为者
    MITRE_TECHNIQUE = "mitre_technique"  # MITRE ATT&CK技术

    @classmethod
    def from_string(cls, value: str) -> "EntityType":
        """从字符串创建枚举值"""
        try:
            return cls(value.lower())
        except ValueError:
            logger.warning(f"未知的实体类型: {value}，使用默认值CODE_PATTERN")
            return cls.CODE_PATTERN


class RelationshipType(Enum):
    """关系类型枚举"""

    CONTAINS = "contains"  # 包含关系
    CALLS = "calls"  # 调用关系
    IMPORTS = "imports"  # 导入关系
    REFERENCES = "references"  # 引用关系
    INHERITS_FROM = "inherits_from"  # 继承关系
    DEPENDS_ON = "depends_on"  # 依赖关系
    HAS_VULNERABILITY = "has_vulnerability"  # 具有漏洞
    IMPLEMENTS = "implements"  # 实现关系
    USES = "uses"  # 使用关系
    CONNECTS_TO = "connects_to"  # 连接关系
    SIMILAR_TO = "similar_to"  # 相似关系
    COMPILED_TO = "compiled_to"  # 编译关系
    DEFINED_IN = "defined_in"  # 定义于
    ACCESSES = "accesses"  # 访问关系
    MODIFIES = "modifies"  # 修改关系
    # IOC relationships (VirusTotal Graph style)
    COMMUNICATES_WITH = "communicates_with"  # 通信关系 (sample→C2/IP)
    RESOLVES_TO = "resolves_to"  # 解析关系 (domain→IP)
    SIGNED_BY = "signed_by"  # 签名关系 (binary→cert)
    DOWNLOADS = "downloads"  # 下载关系 (URL→file)
    HOSTS = "hosts"  # 托管关系 (IP→domain/URL)
    BELONGS_TO_CAMPAIGN = "belongs_to_campaign"  # Campaign归属
    EXPLOITS = "exploits"  # 利用关系 (technique→vuln)
    ATTRIBUTED_TO = "attributed_to"  # 归因关系 (campaign→actor)
    DROPS = "drops"  # 释放关系 (binary→binary)

    @classmethod
    def from_string(cls, value: str) -> "RelationshipType":
        """从字符串创建枚举值"""
        try:
            return cls(value.lower())
        except ValueError:
            logger.warning(f"未知的关系类型: {value}，使用默认值REFERENCES")
            return cls.REFERENCES

    @classmethod
    def get_inverse(cls, rel_type: "RelationshipType") -> "RelationshipType":
        """获取关系的反向类型"""
        inverse_map = {
            cls.CONTAINS: cls.DEFINED_IN,
            cls.DEFINED_IN: cls.CONTAINS,
            cls.CALLS: cls.CALLED_BY if hasattr(cls, "CALLED_BY") else cls.REFERENCES,
            cls.IMPORTS: cls.IMPORTED_BY if hasattr(cls, "IMPORTED_BY") else cls.REFERENCES,
            cls.INHERITS_FROM: cls.HAS_SUBCLASS if hasattr(cls, "HAS_SUBCLASS") else cls.REFERENCES,
            cls.DEPENDS_ON: cls.REQUIRED_BY if hasattr(cls, "REQUIRED_BY") else cls.REFERENCES,
            cls.IMPLEMENTS: (
                cls.IMPLEMENTED_BY if hasattr(cls, "IMPLEMENTED_BY") else cls.REFERENCES
            ),
            cls.USES: cls.USED_BY if hasattr(cls, "USED_BY") else cls.REFERENCES,
            cls.ACCESSES: cls.ACCESSED_BY if hasattr(cls, "ACCESSED_BY") else cls.REFERENCES,
            cls.MODIFIES: cls.MODIFIED_BY if hasattr(cls, "MODIFIED_BY") else cls.REFERENCES,
        }
        return inverse_map.get(rel_type, rel_type)


@dataclass
class Entity:
    """实体类，代表知识图谱中的节点"""

    id: str  # 唯一标识符
    name: str  # 实体名称
    entity_type: EntityType  # 实体类型
    properties: Dict[str, Any] = field(default_factory=dict)  # 属性字典
    created_at: datetime.datetime = field(default_factory=datetime.datetime.now)  # 创建时间
    updated_at: Optional[datetime.datetime] = None  # 更新时间

    def __post_init__(self) -> None:
        """初始化后处理"""
        # 确保ID存在
        if not self.id:
            self.id = str(uuid.uuid4())

        # 确保实体类型是EntityType枚举
        if isinstance(self.entity_type, str):
            self.entity_type = EntityType.from_string(self.entity_type)

    def update(self, properties: Dict[str, Any]) -> None:
        """
        更新实体属性

        Args:
            properties: 要更新的属性字典
        """
        self.properties.update(properties)
        self.updated_at = datetime.datetime.now()

    def get_property(self, key: str, default: Any = None) -> Any:
        """
        获取属性值

        Args:
            key: 属性键
            default: 默认值

        Returns:
            属性值或默认值
        """
        return self.properties.get(key, default)

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            实体字典表示
        """
        return {
            "id": self.id,
            "name": self.name,
            "entity_type": self.entity_type.value,
            "properties": self.properties,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Entity":
        """
        从字典创建实体

        Args:
            data: 实体字典

        Returns:
            实体对象
        """
        # 解析日期时间
        created_at = (
            datetime.datetime.fromisoformat(data["created_at"])
            if "created_at" in data
            else datetime.datetime.now()
        )

        updated_at = (
            datetime.datetime.fromisoformat(data["updated_at"])
            if "updated_at" in data and data["updated_at"]
            else None
        )

        # 创建实体
        return cls(
            id=data["id"],
            name=data["name"],
            entity_type=EntityType.from_string(data["entity_type"]),
            properties=data.get("properties", {}),
            created_at=created_at,
            updated_at=updated_at,
        )


@dataclass
class Relationship:
    """关系类，代表知识图谱中的边"""

    id: str  # 唯一标识符
    source_id: str  # 源实体ID
    target_id: str  # 目标实体ID
    relationship_type: RelationshipType  # 关系类型
    properties: Dict[str, Any] = field(default_factory=dict)  # 属性字典
    created_at: datetime.datetime = field(default_factory=datetime.datetime.now)  # 创建时间
    updated_at: Optional[datetime.datetime] = None  # 更新时间

    def __post_init__(self) -> None:
        """初始化后处理"""
        # 确保ID存在
        if not self.id:
            self.id = str(uuid.uuid4())

        # 确保关系类型是RelationshipType枚举
        if isinstance(self.relationship_type, str):
            self.relationship_type = RelationshipType.from_string(self.relationship_type)

    def update(self, properties: Dict[str, Any]) -> None:
        """
        更新关系属性

        Args:
            properties: 要更新的属性字典
        """
        self.properties.update(properties)
        self.updated_at = datetime.datetime.now()

    def get_property(self, key: str, default: Any = None) -> Any:
        """
        获取属性值

        Args:
            key: 属性键
            default: 默认值

        Returns:
            属性值或默认值
        """
        return self.properties.get(key, default)

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            关系字典表示
        """
        return {
            "id": self.id,
            "source_id": self.source_id,
            "target_id": self.target_id,
            "relationship_type": self.relationship_type.value,
            "properties": self.properties,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Relationship":
        """
        从字典创建关系

        Args:
            data: 关系字典

        Returns:
            关系对象
        """
        # 解析日期时间
        created_at = (
            datetime.datetime.fromisoformat(data["created_at"])
            if "created_at" in data
            else datetime.datetime.now()
        )

        updated_at = (
            datetime.datetime.fromisoformat(data["updated_at"])
            if "updated_at" in data and data["updated_at"]
            else None
        )

        # 创建关系
        return cls(
            id=data["id"],
            source_id=data["source_id"],
            target_id=data["target_id"],
            relationship_type=RelationshipType.from_string(data["relationship_type"]),
            properties=data.get("properties", {}),
            created_at=created_at,
            updated_at=updated_at,
        )


class KnowledgeEntityManager:
    """知识实体管理器，提供实体和关系的基本操作"""

    def __init__(self) -> None:
        """初始化知识实体管理器"""
        self.entities: Dict[str, Entity] = {}
        self.relationships: Dict[str, Relationship] = {}

        # 索引
        self._entity_by_name: Dict[str, List[str]] = {}  # 按名称索引的实体ID
        self._entity_by_type: Dict[EntityType, List[str]] = {
            et: [] for et in EntityType
        }  # 按类型索引的实体ID
        self._relationship_by_type: Dict[RelationshipType, List[str]] = {
            rt: [] for rt in RelationshipType
        }  # 按类型索引的关系ID
        self._outgoing_relationships: Dict[str, List[str]] = {}  # 实体ID -> 出边关系ID列表
        self._incoming_relationships: Dict[str, List[str]] = {}  # 实体ID -> 入边关系ID列表

        logger.info("初始化知识实体管理器")

    def add_entity(self, entity: Entity) -> str:
        """
        添加实体

        Args:
            entity: 实体对象

        Returns:
            实体ID
        """
        # 存储实体
        self.entities[entity.id] = entity

        # 更新索引
        name = entity.name.lower()
        if name not in self._entity_by_name:
            self._entity_by_name[name] = []
        self._entity_by_name[name].append(entity.id)

        self._entity_by_type[entity.entity_type].append(entity.id)

        return entity.id

    def add_relationship(self, relationship: Relationship) -> str:
        """
        添加关系

        Args:
            relationship: 关系对象

        Returns:
            关系ID
        """
        # 确保源实体和目标实体存在
        if relationship.source_id not in self.entities:
            raise ValueError(f"源实体不存在: {relationship.source_id}")
        if relationship.target_id not in self.entities:
            raise ValueError(f"目标实体不存在: {relationship.target_id}")

        # 存储关系
        self.relationships[relationship.id] = relationship

        # 更新索引
        self._relationship_by_type[relationship.relationship_type].append(relationship.id)

        # 更新实体的出入边索引
        source_id = relationship.source_id
        target_id = relationship.target_id

        if source_id not in self._outgoing_relationships:
            self._outgoing_relationships[source_id] = []
        self._outgoing_relationships[source_id].append(relationship.id)

        if target_id not in self._incoming_relationships:
            self._incoming_relationships[target_id] = []
        self._incoming_relationships[target_id].append(relationship.id)

        return relationship.id

    def get_entity(self, entity_id: str) -> Optional[Entity]:
        """
        获取实体

        Args:
            entity_id: 实体ID

        Returns:
            实体对象或None
        """
        return self.entities.get(entity_id)

    def get_relationship(self, relationship_id: str) -> Optional[Relationship]:
        """
        获取关系

        Args:
            relationship_id: 关系ID

        Returns:
            关系对象或None
        """
        return self.relationships.get(relationship_id)

    def find_entities_by_name(self, name: str) -> List[Entity]:
        """
        按名称查找实体

        Args:
            name: 实体名称

        Returns:
            实体列表
        """
        name = name.lower()
        entity_ids = self._entity_by_name.get(name, [])
        return [self.entities[eid] for eid in entity_ids]

    def find_entities_by_type(self, entity_type: EntityType) -> List[Entity]:
        """
        按类型查找实体

        Args:
            entity_type: 实体类型

        Returns:
            实体列表
        """
        entity_ids = self._entity_by_type.get(entity_type, [])
        return [self.entities[eid] for eid in entity_ids]

    def find_entities_by_property(self, prop_key: str, prop_value: Any) -> List[Entity]:
        """
        按属性查找实体

        Args:
            prop_key: 属性键
            prop_value: 属性值

        Returns:
            实体列表
        """
        return [
            entity
            for entity in self.entities.values()
            if prop_key in entity.properties and entity.properties[prop_key] == prop_value
        ]

    def find_relationships_by_type(self, relationship_type: RelationshipType) -> List[Relationship]:
        """
        按类型查找关系

        Args:
            relationship_type: 关系类型

        Returns:
            关系列表
        """
        rel_ids = self._relationship_by_type.get(relationship_type, [])
        return [self.relationships[rid] for rid in rel_ids]

    def find_relationships_by_property(self, prop_key: str, prop_value: Any) -> List[Relationship]:
        """
        按属性查找关系

        Args:
            prop_key: 属性键
            prop_value: 属性值

        Returns:
            关系列表
        """
        return [
            rel
            for rel in self.relationships.values()
            if prop_key in rel.properties and rel.properties[prop_key] == prop_value
        ]

    def get_entity_relationships(
        self,
        entity_id: str,
        direction: str = "all",
        rel_types: Optional[List[RelationshipType]] = None,
    ) -> List[Relationship]:
        """
        获取实体的关系

        Args:
            entity_id: 实体ID
            direction: 关系方向，"outgoing"(出)、"incoming"(入)或"all"(全部)
            rel_types: 关系类型列表，为None则返回所有类型

        Returns:
            关系列表
        """
        if entity_id not in self.entities:
            return []

        relationships = []

        # 根据方向获取关系ID
        if direction in ["outgoing", "all"]:
            outgoing_ids = self._outgoing_relationships.get(entity_id, [])
            for rel_id in outgoing_ids:
                rel = self.relationships[rel_id]
                if rel_types is None or rel.relationship_type in rel_types:
                    relationships.append(rel)

        if direction in ["incoming", "all"]:
            incoming_ids = self._incoming_relationships.get(entity_id, [])
            for rel_id in incoming_ids:
                rel = self.relationships[rel_id]
                if rel_types is None or rel.relationship_type in rel_types:
                    relationships.append(rel)

        return relationships

    def get_related_entities(
        self,
        entity_id: str,
        direction: str = "all",
        rel_types: Optional[List[RelationshipType]] = None,
        entity_types: Optional[List[EntityType]] = None,
    ) -> List[Entity]:
        """
        获取相关实体

        Args:
            entity_id: 实体ID
            direction: 关系方向，"outgoing"(出)、"incoming"(入)或"all"(全部)
            rel_types: 关系类型列表，为None则返回所有类型
            entity_types: 实体类型列表，为None则返回所有类型

        Returns:
            相关实体列表
        """
        relationships = self.get_entity_relationships(entity_id, direction, rel_types)
        related_entity_ids = set()

        for rel in relationships:
            if rel.source_id == entity_id:
                related_entity_ids.add(rel.target_id)
            else:
                related_entity_ids.add(rel.source_id)

        related_entities = [
            self.entities[eid] for eid in related_entity_ids if eid in self.entities
        ]

        # 按实体类型过滤
        if entity_types:
            related_entities = [
                entity for entity in related_entities if entity.entity_type in entity_types
            ]

        return related_entities

    def update_entity(self, entity_id: str, properties: Dict[str, Any]) -> bool:
        """
        更新实体属性

        Args:
            entity_id: 实体ID
            properties: 要更新的属性字典

        Returns:
            是否成功更新
        """
        entity = self.get_entity(entity_id)
        if entity:
            entity.update(properties)
            return True
        return False

    def update_relationship(self, relationship_id: str, properties: Dict[str, Any]) -> bool:
        """
        更新关系属性

        Args:
            relationship_id: 关系ID
            properties: 要更新的属性字典

        Returns:
            是否成功更新
        """
        rel = self.get_relationship(relationship_id)
        if rel:
            rel.update(properties)
            return True
        return False

    def delete_entity(self, entity_id: str) -> bool:
        """
        删除实体

        Args:
            entity_id: 实体ID

        Returns:
            是否成功删除
        """
        entity = self.get_entity(entity_id)
        if not entity:
            return False

        # 获取相关的所有关系
        relationships = self.get_entity_relationships(entity_id)

        # 删除所有相关关系
        for rel in relationships:
            self.delete_relationship(rel.id)

        # 更新索引
        name = entity.name.lower()
        if name in self._entity_by_name:
            self._entity_by_name[name].remove(entity_id)
            if not self._entity_by_name[name]:
                del self._entity_by_name[name]

        self._entity_by_type[entity.entity_type].remove(entity_id)

        # 删除实体
        del self.entities[entity_id]

        return True

    def delete_relationship(self, relationship_id: str) -> bool:
        """
        删除关系

        Args:
            relationship_id: 关系ID

        Returns:
            是否成功删除
        """
        rel = self.get_relationship(relationship_id)
        if not rel:
            return False

        # 更新索引
        self._relationship_by_type[rel.relationship_type].remove(relationship_id)

        source_id = rel.source_id
        target_id = rel.target_id

        if source_id in self._outgoing_relationships:
            self._outgoing_relationships[source_id].remove(relationship_id)
            if not self._outgoing_relationships[source_id]:
                del self._outgoing_relationships[source_id]

        if target_id in self._incoming_relationships:
            self._incoming_relationships[target_id].remove(relationship_id)
            if not self._incoming_relationships[target_id]:
                del self._incoming_relationships[target_id]

        # 删除关系
        del self.relationships[relationship_id]

        return True

    def to_dict(self) -> Dict[str, Any]:
        """
        将知识实体管理器转换为字典

        Returns:
            知识实体管理器字典表示
        """
        return {
            "entities": {eid: entity.to_dict() for eid, entity in self.entities.items()},
            "relationships": {rid: rel.to_dict() for rid, rel in self.relationships.items()},
        }

    def save_to_json(self, filepath: str) -> None:
        """
        保存到JSON文件

        Args:
            filepath: 文件路径
        """
        data = self.to_dict()

        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    @classmethod
    def load_from_json(cls, filepath: str) -> "KnowledgeEntityManager":
        """
        从JSON文件加载

        Args:
            filepath: 文件路径

        Returns:
            知识实体管理器实例
        """
        manager = cls()

        with open(filepath, encoding="utf-8") as f:
            data = json.load(f)

        # 加载实体
        for entity_data in data.get("entities", {}).values():
            entity = Entity.from_dict(entity_data)
            manager.add_entity(entity)

        # 加载关系
        for rel_data in data.get("relationships", {}).values():
            rel = Relationship.from_dict(rel_data)
            try:
                manager.add_relationship(rel)
            except ValueError as e:
                logger.warning(f"加载关系时出错: {e}")

        return manager
