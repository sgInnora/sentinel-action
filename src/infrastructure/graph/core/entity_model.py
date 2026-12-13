"""
实体模型模块

定义知识图谱中的实体模型和相关结构，支持实体的创建、更新、
查询和持久化存储。实体包含属性、关系引用和向量嵌入。
"""

import datetime
import json
import uuid
from dataclasses import asdict, dataclass, field
from enum import Enum, StrEnum, auto
from typing import Any, ClassVar, Dict, Generic, List, Optional, Set, TypeVar, Union


class EntityType(StrEnum):
    """实体类型枚举"""

    # 安全相关实体
    VULNERABILITY = "vulnerability"  # 漏洞
    EXPLOIT = "exploit"  # 利用方式
    MALWARE = "malware"  # 恶意软件
    CVE = "cve"  # CVE条目

    # 代码实体
    CODE_FUNCTION = "code_function"  # 代码函数
    CODE_CLASS = "code_class"  # 代码类
    CODE_FILE = "code_file"  # 代码文件
    CODE_MODULE = "code_module"  # 代码模块
    CODE_API = "code_api"  # API接口

    # 应用实体
    APP = "app"  # 应用程序
    APP_COMPONENT = "app_component"  # 应用组件
    PERMISSION = "permission"  # 权限
    INTENT = "intent"  # Intent

    # Web3 实体
    SMART_CONTRACT = "smart_contract"  # 智能合约
    WALLET = "wallet"  # 钱包
    BLOCKCHAIN = "blockchain"  # 区块链

    # 通用实体
    CONCEPT = "concept"  # 概念
    TOOL = "tool"  # 工具
    ATTACK = "attack"  # 攻击
    MITIGATION = "mitigation"  # 缓解措施
    CUSTOM = "custom"  # 自定义类型


@dataclass
class EntityAttribute:
    """实体属性"""

    name: str  # 属性名称
    value: Any  # 属性值
    data_type: str  # 数据类型
    description: str = ""  # 属性描述
    is_index: bool = False  # 是否索引
    created_at: str = field(default_factory=lambda: datetime.datetime.now().isoformat())
    updated_at: str = field(default_factory=lambda: datetime.datetime.now().isoformat())

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EntityAttribute":
        """从字典创建属性"""
        return cls(**data)


@dataclass
class EntityModel:
    """实体模型"""

    # 实体类型的模式定义 (类型 -> 属性列表)
    SCHEMA: ClassVar[Dict[EntityType, List[str]]] = {
        EntityType.VULNERABILITY: [
            "name",
            "description",
            "severity",
            "cve_id",
            "cvss_score",
            "affected_components",
            "disclosure_date",
            "status",
        ],
        EntityType.CODE_FUNCTION: [
            "name",
            "signature",
            "source_file",
            "line_start",
            "line_end",
            "complexity",
            "description",
            "return_type",
            "parameters",
        ],
        EntityType.APP_COMPONENT: ["name", "type", "package", "description", "permissions"],
        EntityType.SMART_CONTRACT: [
            "name",
            "address",
            "network",
            "abi",
            "bytecode",
            "source",
            "compiler_version",
        ],
    }

    entity_type: EntityType  # 实体类型
    name: str  # 实体名称
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    description: str = ""  # 实体描述
    attributes: Dict[str, EntityAttribute] = field(default_factory=dict)  # 属性字典
    relations: List[str] = field(default_factory=list)  # 关系ID列表
    embedding: Optional[List[float]] = None  # 向量嵌入
    created_at: str = field(default_factory=lambda: datetime.datetime.now().isoformat())
    updated_at: str = field(default_factory=lambda: datetime.datetime.now().isoformat())

    def __post_init__(self) -> None:
        """初始化后的处理"""
        # 确保entity_type是枚举类型
        if isinstance(self.entity_type, str):
            self.entity_type = EntityType(self.entity_type)

        # 确保relations是列表
        if isinstance(self.relations, str):
            self.relations = json.loads(self.relations)
        elif self.relations is None:
            self.relations = []

        # 确保attributes是字典
        if self.attributes is None:
            self.attributes = {}
        elif isinstance(self.attributes, list):
            # 将列表转换为字典
            attrs = {}
            for attr in self.attributes:
                if isinstance(attr, dict):
                    attr_obj = EntityAttribute(**attr)
                    attrs[attr_obj.name] = attr_obj
                elif isinstance(attr, EntityAttribute):
                    attrs[attr.name] = attr
            self.attributes = attrs

    def add_attribute(
        self, name: str, value: Any, data_type: str, description: str = "", is_index: bool = False
    ) -> None:
        """
        添加或更新实体属性

        Args:
            name: 属性名称
            value: 属性值
            data_type: 数据类型
            description: 属性描述
            is_index: 是否索引
        """
        self.attributes[name] = EntityAttribute(
            name=name, value=value, data_type=data_type, description=description, is_index=is_index
        )
        self.updated_at = datetime.datetime.now().isoformat()

    def get_attribute(self, name: str) -> Optional[Any]:
        """
        获取属性值

        Args:
            name: 属性名称

        Returns:
            属性值或None
        """
        attr = self.attributes.get(name)
        return attr.value if attr else None

    def add_relation(self, relation_id: str) -> None:
        """
        添加关系引用

        Args:
            relation_id: 关系ID
        """
        if relation_id not in self.relations:
            self.relations.append(relation_id)
            self.updated_at = datetime.datetime.now().isoformat()

    def remove_relation(self, relation_id: str) -> bool:
        """
        移除关系引用

        Args:
            relation_id: 关系ID

        Returns:
            是否成功移除
        """
        if relation_id in self.relations:
            self.relations.remove(relation_id)
            self.updated_at = datetime.datetime.now().isoformat()
            return True
        return False

    def set_embedding(self, embedding: List[float]) -> None:
        """
        设置实体的向量嵌入

        Args:
            embedding: 向量嵌入
        """
        self.embedding = embedding
        self.updated_at = datetime.datetime.now().isoformat()

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典表示

        Returns:
            实体的字典表示
        """
        result = {
            "id": self.id,
            "entity_type": self.entity_type.value,
            "name": self.name,
            "description": self.description,
            "attributes": {k: v.to_dict() for k, v in self.attributes.items()},
            "relations": self.relations,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

        if self.embedding is not None:
            result["embedding"] = self.embedding

        return result

    def to_json(self) -> str:
        """
        转换为JSON字符串

        Returns:
            JSON字符串
        """
        return json.dumps(self.to_dict(), ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EntityModel":
        """
        从字典创建实体

        Args:
            data: 字典数据

        Returns:
            实体对象
        """
        # 处理属性
        attributes = {}
        if "attributes" in data:
            if isinstance(data["attributes"], dict):
                for name, attr_data in data["attributes"].items():
                    if isinstance(attr_data, dict):
                        attributes[name] = EntityAttribute.from_dict(attr_data)
                    else:
                        attributes[name] = attr_data
            elif isinstance(data["attributes"], list):
                for attr in data["attributes"]:
                    if isinstance(attr, dict) and "name" in attr:
                        attributes[attr["name"]] = EntityAttribute.from_dict(attr)

        # 复制字典并更新属性
        entity_data = data.copy()
        entity_data["attributes"] = attributes

        # 处理关系列表
        if "relations" in data and isinstance(data["relations"], str):
            try:
                entity_data["relations"] = json.loads(data["relations"])
            except Exception:
                entity_data["relations"] = []

        return cls(**entity_data)

    @classmethod
    def from_json(cls, json_str: str) -> "EntityModel":
        """
        从JSON字符串创建实体

        Args:
            json_str: JSON字符串

        Returns:
            实体对象
        """
        data = json.loads(json_str)
        return cls.from_dict(data)

    @classmethod
    def create_from_schema(
        cls,
        entity_type: Union[EntityType, str],
        name: str,
        description: str = "",
        **attributes: Any,
    ) -> "EntityModel":
        """
        根据预定义模式创建实体

        Args:
            entity_type: 实体类型
            name: 实体名称
            description: 实体描述
            **attributes: 属性键值对

        Returns:
            实体对象
        """
        if isinstance(entity_type, str):
            entity_type = EntityType(entity_type)

        entity = cls(entity_type=entity_type, name=name, description=description)

        # 添加模式中定义的属性
        if entity_type in cls.SCHEMA:
            schema_attrs = cls.SCHEMA[entity_type]
            # 只处理模式中定义的属性
            for attr_name, attr_value in attributes.items():
                if attr_name in schema_attrs:
                    # 简单类型推断
                    data_type = "string"
                    if isinstance(attr_value, bool):
                        data_type = "boolean"
                    elif isinstance(attr_value, (int, float)):
                        data_type = "number"
                    elif isinstance(attr_value, (list, dict)):
                        data_type = "object"
                        attr_value = json.dumps(attr_value)

                    entity.add_attribute(attr_name, attr_value, data_type)

        return entity

    def validate(self) -> bool:
        """
        验证实体是否符合其类型的模式

        Returns:
            是否有效
        """
        if self.entity_type not in self.SCHEMA:
            return True  # 没有定义的模式，默认有效

        required_attrs = self.SCHEMA[self.entity_type]
        for attr_name in required_attrs:
            if attr_name not in self.attributes and attr_name not in ["name", "description"]:
                # 缺少必需属性
                return False

        return True

    def merge(self, other: "EntityModel") -> None:
        """
        合并两个实体的属性和关系

        Args:
            other: 要合并的实体
        """
        if self.entity_type != other.entity_type:
            raise ValueError(f"无法合并不同类型的实体: {self.entity_type} 和 {other.entity_type}")

        # 合并属性
        for name, attr in other.attributes.items():
            if name not in self.attributes or other.updated_at > self.attributes[name].updated_at:
                self.attributes[name] = attr

        # 合并关系
        for relation_id in other.relations:
            if relation_id not in self.relations:
                self.relations.append(relation_id)

        # 更新嵌入（如果其他实体有更新的嵌入）
        if other.embedding is not None and (
            self.embedding is None or other.updated_at > self.updated_at
        ):
            self.embedding = other.embedding

        self.updated_at = datetime.datetime.now().isoformat()


# Alias for backward compatibility (inference modules use Entity naming)
Entity = EntityModel
