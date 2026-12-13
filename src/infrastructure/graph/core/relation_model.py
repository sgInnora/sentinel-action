"""
关系模型模块

定义知识图谱中实体之间的关系模型和相关结构，支持关系的创建、
更新、查询和持久化存储。关系连接两个实体，包含属性和权重。
"""

import datetime
import json
import uuid
from dataclasses import asdict, dataclass, field
from enum import Enum, StrEnum, auto
from typing import Any, Dict, List, Optional, Set, TypeVar, Union


class RelationType(StrEnum):
    """关系类型枚举"""

    # 安全关系
    EXPLOITS = "exploits"  # 利用 (漏洞被利用)
    AFFECTS = "affects"  # 影响 (漏洞影响组件)
    MITIGATES = "mitigates"  # 缓解 (缓解措施缓解漏洞)
    IMPLEMENTS = "implements"  # 实现 (组件实现漏洞)
    RELATED_TO = "related_to"  # 相关 (概念相关)

    # 代码关系
    CALLS = "calls"  # 调用 (函数调用函数)
    IMPORTS = "imports"  # 导入 (模块导入模块)
    CONTAINS = "contains"  # 包含 (文件包含函数)
    EXTENDS = "extends"  # 继承 (类继承类)
    IMPLEMENTS_INTERFACE = "implements_interface"  # 实现接口

    # 应用关系
    USES_PERMISSION = "uses_permission"  # 使用权限
    REGISTERS = "registers"  # 注册 (组件注册接收器)
    SENDS = "sends"  # 发送 (组件发送Intent)
    RECEIVES = "receives"  # 接收 (组件接收Intent)

    # Web3关系
    TRANSFERS_TO = "transfers_to"  # 转账给
    INTERACTS_WITH = "interacts_with"  # 交互
    DEPENDS_ON = "depends_on"  # 依赖
    DEPLOYED_ON = "deployed_on"  # 部署在

    # 通用关系
    IS_A = "is_a"  # 是一种
    PART_OF = "part_of"  # 是部分
    PROVIDES = "provides"  # 提供
    REQUIRES = "requires"  # 需要
    CREATED_BY = "created_by"  # 创建于
    UPDATED_BY = "updated_by"  # 更新于
    CUSTOM = "custom"  # 自定义关系


@dataclass
class RelationAttribute:
    """关系属性"""

    name: str  # 属性名称
    value: Any  # 属性值
    data_type: str  # 数据类型
    description: str = ""  # 属性描述
    created_at: str = field(default_factory=lambda: datetime.datetime.now().isoformat())
    updated_at: str = field(default_factory=lambda: datetime.datetime.now().isoformat())

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RelationAttribute":
        """从字典创建属性"""
        return cls(**data)


@dataclass
class RelationModel:
    """关系模型"""

    relation_type: RelationType  # 关系类型
    source_id: str  # 源实体ID
    target_id: str  # 目标实体ID
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    directed: bool = True  # 是否有向
    weight: float = 1.0  # 关系权重
    description: str = ""  # 关系描述
    attributes: Dict[str, RelationAttribute] = field(default_factory=dict)  # 属性字典
    provenance: Optional[str] = None  # 关系来源
    confidence: float = 1.0  # 置信度(0-1)
    created_at: str = field(default_factory=lambda: datetime.datetime.now().isoformat())
    updated_at: str = field(default_factory=lambda: datetime.datetime.now().isoformat())

    def __post_init__(self) -> None:
        """初始化后的处理"""
        # 确保relation_type是枚举类型
        if isinstance(self.relation_type, str):
            self.relation_type = RelationType(self.relation_type)

        # 确保attributes是字典
        if self.attributes is None:
            self.attributes = {}
        elif isinstance(self.attributes, list):
            # 将列表转换为字典
            attrs = {}
            for attr in self.attributes:
                if isinstance(attr, dict):
                    attr_obj = RelationAttribute(**attr)
                    attrs[attr_obj.name] = attr_obj
                elif isinstance(attr, RelationAttribute):
                    attrs[attr.name] = attr
            self.attributes = attrs

    def add_attribute(self, name: str, value: Any, data_type: str, description: str = "") -> None:
        """
        添加或更新关系属性

        Args:
            name: 属性名称
            value: 属性值
            data_type: 数据类型
            description: 属性描述
        """
        self.attributes[name] = RelationAttribute(
            name=name, value=value, data_type=data_type, description=description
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

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典表示

        Returns:
            关系的字典表示
        """
        return {
            "id": self.id,
            "relation_type": self.relation_type.value,
            "source_id": self.source_id,
            "target_id": self.target_id,
            "directed": self.directed,
            "weight": self.weight,
            "description": self.description,
            "attributes": {k: v.to_dict() for k, v in self.attributes.items()},
            "provenance": self.provenance,
            "confidence": self.confidence,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    def to_json(self) -> str:
        """
        转换为JSON字符串

        Returns:
            JSON字符串
        """
        return json.dumps(self.to_dict(), ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RelationModel":
        """
        从字典创建关系

        Args:
            data: 字典数据

        Returns:
            关系对象
        """
        # 处理属性
        attributes = {}
        if "attributes" in data:
            if isinstance(data["attributes"], dict):
                for name, attr_data in data["attributes"].items():
                    if isinstance(attr_data, dict):
                        attributes[name] = RelationAttribute.from_dict(attr_data)
                    else:
                        attributes[name] = attr_data
            elif isinstance(data["attributes"], list):
                for attr in data["attributes"]:
                    if isinstance(attr, dict) and "name" in attr:
                        attributes[attr["name"]] = RelationAttribute.from_dict(attr)

        # 复制字典并更新属性
        relation_data = data.copy()
        relation_data["attributes"] = attributes

        return cls(**relation_data)

    @classmethod
    def from_json(cls, json_str: str) -> "RelationModel":
        """
        从JSON字符串创建关系

        Args:
            json_str: JSON字符串

        Returns:
            关系对象
        """
        data = json.loads(json_str)
        return cls.from_dict(data)

    @classmethod
    def create(
        cls,
        relation_type: Union[RelationType, str],
        source_id: str,
        target_id: str,
        directed: bool = True,
        weight: float = 1.0,
        description: str = "",
        confidence: float = 1.0,
        provenance: Optional[str] = None,
        **attributes: Any,
    ) -> "RelationModel":
        """
        创建关系

        Args:
            relation_type: 关系类型
            source_id: 源实体ID
            target_id: 目标实体ID
            directed: 是否有向
            weight: 关系权重
            description: 关系描述
            confidence: 置信度
            provenance: 关系来源
            **attributes: 属性键值对

        Returns:
            关系对象
        """
        if isinstance(relation_type, str):
            relation_type = RelationType(relation_type)

        relation = cls(
            relation_type=relation_type,
            source_id=source_id,
            target_id=target_id,
            directed=directed,
            weight=weight,
            description=description,
            confidence=confidence,
            provenance=provenance,
        )

        # 添加属性
        for attr_name, attr_value in attributes.items():
            # 简单类型推断
            data_type = "string"
            if isinstance(attr_value, bool):
                data_type = "boolean"
            elif isinstance(attr_value, (int, float)):
                data_type = "number"
            elif isinstance(attr_value, (list, dict)):
                data_type = "object"
                attr_value = json.dumps(attr_value)

            relation.add_attribute(attr_name, attr_value, data_type)

        return relation

    def reverse(self) -> "RelationModel":
        """
        创建反向关系

        Returns:
            反向关系对象
        """
        # 创建新的关系对象
        reversed_relation = RelationModel(
            relation_type=self.relation_type,
            source_id=self.target_id,  # 交换源和目标
            target_id=self.source_id,
            directed=self.directed,
            weight=self.weight,
            description=self.description,
            attributes=self.attributes.copy(),
            provenance=self.provenance,
            confidence=self.confidence,
        )

        return reversed_relation

    def merge(self, other: "RelationModel") -> None:
        """
        合并两个关系的属性

        Args:
            other: 要合并的关系
        """
        if (
            self.relation_type != other.relation_type
            or self.source_id != other.source_id
            or self.target_id != other.target_id
        ):
            raise ValueError("无法合并不匹配的关系")

        # 合并属性
        for name, attr in other.attributes.items():
            if name not in self.attributes or other.updated_at > self.attributes[name].updated_at:
                self.attributes[name] = attr

        # 更新置信度为最大值
        if other.confidence > self.confidence:
            self.confidence = other.confidence

        # 更新权重为平均值
        self.weight = (self.weight + other.weight) / 2.0

        # 更新时间
        self.updated_at = datetime.datetime.now().isoformat()


# Alias for backward compatibility (inference modules use Relationship naming)
Relationship = RelationModel
