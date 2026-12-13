"""
知识图谱存储模块
实现知识图谱持久化存储和查询功能。
"""

import datetime
import json
import logging
import os
import sqlite3
import uuid
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import networkx as nx

from .entity_model import Entity, EntityType, KnowledgeEntityManager, Relationship, RelationshipType


logger = logging.getLogger(__name__)


class GraphStore(ABC):
    """知识图谱存储抽象基类，定义存储接口"""

    @abstractmethod
    def add_entity(self, entity: Entity) -> str:
        """添加实体"""
        pass

    @abstractmethod
    def add_relationship(self, relationship: Relationship) -> str:
        """添加关系"""
        pass

    @abstractmethod
    def get_entity(self, entity_id: str) -> Optional[Entity]:
        """获取实体"""
        pass

    @abstractmethod
    def get_relationship(self, relationship_id: str) -> Optional[Relationship]:
        """获取关系"""
        pass

    @abstractmethod
    def find_entities(self, **kwargs: Any) -> List[Entity]:
        """查找实体"""
        pass

    @abstractmethod
    def find_relationships(self, **kwargs: Any) -> List[Relationship]:
        """查找关系"""
        pass

    @abstractmethod
    def update_entity(self, entity_id: str, properties: Dict[str, Any]) -> bool:
        """更新实体"""
        pass

    @abstractmethod
    def update_relationship(self, relationship_id: str, properties: Dict[str, Any]) -> bool:
        """更新关系"""
        pass

    @abstractmethod
    def delete_entity(self, entity_id: str) -> bool:
        """删除实体"""
        pass

    @abstractmethod
    def delete_relationship(self, relationship_id: str) -> bool:
        """删除关系"""
        pass

    @abstractmethod
    def clear(self) -> None:
        """清空存储"""
        pass

    @abstractmethod
    def save(self) -> None:
        """保存数据"""
        pass

    @abstractmethod
    def load(self) -> None:
        """加载数据"""
        pass


class SQLiteGraphStore(GraphStore):
    """SQLite实现的知识图谱存储"""

    def __init__(self, db_path: str) -> None:
        """
        初始化SQLite图谱存储

        Args:
            db_path: 数据库文件路径
        """
        self.db_path = db_path
        self.conn = None
        self.entity_manager = KnowledgeEntityManager()

        # 初始化数据库
        self._init_db()

        logger.info(f"初始化SQLite图谱存储: {db_path}")

    def _init_db(self) -> None:
        """初始化数据库"""
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row

        # 创建实体表
        self.conn.execute(
            """
        CREATE TABLE IF NOT EXISTS entities (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            properties TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT
        )
        """
        )

        # 创建关系表
        self.conn.execute(
            """
        CREATE TABLE IF NOT EXISTS relationships (
            id TEXT PRIMARY KEY,
            source_id TEXT NOT NULL,
            target_id TEXT NOT NULL,
            relationship_type TEXT NOT NULL,
            properties TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT,
            FOREIGN KEY (source_id) REFERENCES entities (id),
            FOREIGN KEY (target_id) REFERENCES entities (id)
        )
        """
        )

        # 创建索引
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_entities_name ON entities (name)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_entities_type ON entities (entity_type)")
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_relationships_source ON relationships (source_id)"
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_relationships_target ON relationships (target_id)"
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_relationships_type ON relationships (relationship_type)"
        )

        self.conn.commit()

    def add_entity(self, entity: Entity) -> str:
        """
        添加实体

        Args:
            entity: 实体对象

        Returns:
            实体ID
        """
        # 添加到内存管理器
        self.entity_manager.add_entity(entity)

        # 添加到数据库
        properties_json = json.dumps(entity.properties)
        created_at = entity.created_at.isoformat()
        updated_at = entity.updated_at.isoformat() if entity.updated_at else None

        self.conn.execute(
            "INSERT OR REPLACE INTO entities (id, name, entity_type, properties, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                entity.id,
                entity.name,
                entity.entity_type.value,
                properties_json,
                created_at,
                updated_at,
            ),
        )
        self.conn.commit()

        return entity.id

    def add_relationship(self, relationship: Relationship) -> str:
        """
        添加关系

        Args:
            relationship: 关系对象

        Returns:
            关系ID
        """
        # 添加到内存管理器
        self.entity_manager.add_relationship(relationship)

        # 添加到数据库
        properties_json = json.dumps(relationship.properties)
        created_at = relationship.created_at.isoformat()
        updated_at = relationship.updated_at.isoformat() if relationship.updated_at else None

        self.conn.execute(
            "INSERT OR REPLACE INTO relationships (id, source_id, target_id, relationship_type, properties, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                relationship.id,
                relationship.source_id,
                relationship.target_id,
                relationship.relationship_type.value,
                properties_json,
                created_at,
                updated_at,
            ),
        )
        self.conn.commit()

        return relationship.id

    def get_entity(self, entity_id: str) -> Optional[Entity]:
        """
        获取实体

        Args:
            entity_id: 实体ID

        Returns:
            实体对象或None
        """
        # 先从内存管理器获取
        entity = self.entity_manager.get_entity(entity_id)
        if entity:
            return entity

        # 从数据库查询
        cursor = self.conn.execute("SELECT * FROM entities WHERE id = ?", (entity_id,))

        row = cursor.fetchone()
        if not row:
            return None

        # 解析数据
        properties = json.loads(row["properties"])
        created_at = datetime.datetime.fromisoformat(row["created_at"])
        updated_at = (
            datetime.datetime.fromisoformat(row["updated_at"]) if row["updated_at"] else None
        )

        # 创建实体
        entity = Entity(
            id=row["id"],
            name=row["name"],
            entity_type=EntityType.from_string(row["entity_type"]),
            properties=properties,
            created_at=created_at,
            updated_at=updated_at,
        )

        # 添加到内存管理器
        self.entity_manager.add_entity(entity)

        return entity

    def get_relationship(self, relationship_id: str) -> Optional[Relationship]:
        """
        获取关系

        Args:
            relationship_id: 关系ID

        Returns:
            关系对象或None
        """
        # 先从内存管理器获取
        rel = self.entity_manager.get_relationship(relationship_id)
        if rel:
            return rel

        # 从数据库查询
        cursor = self.conn.execute("SELECT * FROM relationships WHERE id = ?", (relationship_id,))

        row = cursor.fetchone()
        if not row:
            return None

        # 解析数据
        properties = json.loads(row["properties"])
        created_at = datetime.datetime.fromisoformat(row["created_at"])
        updated_at = (
            datetime.datetime.fromisoformat(row["updated_at"]) if row["updated_at"] else None
        )

        # 创建关系
        rel = Relationship(
            id=row["id"],
            source_id=row["source_id"],
            target_id=row["target_id"],
            relationship_type=RelationshipType.from_string(row["relationship_type"]),
            properties=properties,
            created_at=created_at,
            updated_at=updated_at,
        )

        # 添加到内存管理器
        try:
            self.entity_manager.add_relationship(rel)
        except ValueError:
            # 源实体或目标实体可能不在内存管理器中
            source = self.get_entity(rel.source_id)
            target = self.get_entity(rel.target_id)

            if source and target:
                self.entity_manager.add_relationship(rel)

        return rel

    def find_entities(self, **kwargs: Any) -> List[Entity]:
        """
        查找实体

        Args:
            **kwargs: 查询参数，支持name, entity_type, property_key, property_value等

        Returns:
            实体列表
        """
        # 构建SQL查询
        query = "SELECT * FROM entities WHERE 1=1"
        params = []

        if "name" in kwargs:
            query += " AND name = ?"
            params.append(kwargs["name"])

        if "entity_type" in kwargs:
            entity_type = kwargs["entity_type"]
            if isinstance(entity_type, EntityType):
                entity_type = entity_type.value
            query += " AND entity_type = ?"
            params.append(entity_type)

        if "property_key" in kwargs and "property_value" in kwargs:
            # 注意：这是一个简化的属性查询，实际实现可能需要更复杂的JSON查询
            key = kwargs["property_key"]
            value = kwargs["property_value"]
            query += f" AND json_extract(properties, '$.{key}') = ?"
            params.append(json.dumps(value))

        # 执行查询
        cursor = self.conn.execute(query, params)

        # 构建结果
        entities = []
        for row in cursor:
            properties = json.loads(row["properties"])
            created_at = datetime.datetime.fromisoformat(row["created_at"])
            updated_at = (
                datetime.datetime.fromisoformat(row["updated_at"]) if row["updated_at"] else None
            )

            entity = Entity(
                id=row["id"],
                name=row["name"],
                entity_type=EntityType.from_string(row["entity_type"]),
                properties=properties,
                created_at=created_at,
                updated_at=updated_at,
            )

            entities.append(entity)

            # 添加到内存管理器
            if entity.id not in self.entity_manager.entities:
                self.entity_manager.add_entity(entity)

        return entities

    def find_relationships(self, **kwargs: Any) -> List[Relationship]:
        """
        查找关系

        Args:
            **kwargs: 查询参数，支持source_id, target_id, relationship_type等

        Returns:
            关系列表
        """
        # 构建SQL查询
        query = "SELECT * FROM relationships WHERE 1=1"
        params = []

        if "source_id" in kwargs:
            query += " AND source_id = ?"
            params.append(kwargs["source_id"])

        if "target_id" in kwargs:
            query += " AND target_id = ?"
            params.append(kwargs["target_id"])

        if "relationship_type" in kwargs:
            rel_type = kwargs["relationship_type"]
            if isinstance(rel_type, RelationshipType):
                rel_type = rel_type.value
            query += " AND relationship_type = ?"
            params.append(rel_type)

        if "property_key" in kwargs and "property_value" in kwargs:
            key = kwargs["property_key"]
            value = kwargs["property_value"]
            query += f" AND json_extract(properties, '$.{key}') = ?"
            params.append(json.dumps(value))

        # 执行查询
        cursor = self.conn.execute(query, params)

        # 构建结果
        relationships = []
        for row in cursor:
            properties = json.loads(row["properties"])
            created_at = datetime.datetime.fromisoformat(row["created_at"])
            updated_at = (
                datetime.datetime.fromisoformat(row["updated_at"]) if row["updated_at"] else None
            )

            rel = Relationship(
                id=row["id"],
                source_id=row["source_id"],
                target_id=row["target_id"],
                relationship_type=RelationshipType.from_string(row["relationship_type"]),
                properties=properties,
                created_at=created_at,
                updated_at=updated_at,
            )

            relationships.append(rel)

        return relationships

    def update_entity(self, entity_id: str, properties: Dict[str, Any]) -> bool:
        """
        更新实体属性

        Args:
            entity_id: 实体ID
            properties: 要更新的属性字典

        Returns:
            是否成功更新
        """
        # 获取实体
        entity = self.get_entity(entity_id)
        if not entity:
            return False

        # 更新内存管理器中的实体
        self.entity_manager.update_entity(entity_id, properties)

        # 更新数据库
        updated_at = datetime.datetime.now().isoformat()

        # 合并原有属性和新属性
        merged_properties = entity.properties.copy()
        merged_properties.update(properties)
        properties_json = json.dumps(merged_properties)

        self.conn.execute(
            "UPDATE entities SET properties = ?, updated_at = ? WHERE id = ?",
            (properties_json, updated_at, entity_id),
        )
        self.conn.commit()

        return True

    def update_relationship(self, relationship_id: str, properties: Dict[str, Any]) -> bool:
        """
        更新关系属性

        Args:
            relationship_id: 关系ID
            properties: 要更新的属性字典

        Returns:
            是否成功更新
        """
        # 获取关系
        rel = self.get_relationship(relationship_id)
        if not rel:
            return False

        # 更新内存管理器中的关系
        self.entity_manager.update_relationship(relationship_id, properties)

        # 更新数据库
        updated_at = datetime.datetime.now().isoformat()

        # 合并原有属性和新属性
        merged_properties = rel.properties.copy()
        merged_properties.update(properties)
        properties_json = json.dumps(merged_properties)

        self.conn.execute(
            "UPDATE relationships SET properties = ?, updated_at = ? WHERE id = ?",
            (properties_json, updated_at, relationship_id),
        )
        self.conn.commit()

        return True

    def delete_entity(self, entity_id: str) -> bool:
        """
        删除实体

        Args:
            entity_id: 实体ID

        Returns:
            是否成功删除
        """
        # 先删除关联的所有关系
        self.conn.execute(
            "DELETE FROM relationships WHERE source_id = ? OR target_id = ?", (entity_id, entity_id)
        )

        # 删除实体
        cursor = self.conn.execute("DELETE FROM entities WHERE id = ?", (entity_id,))

        self.conn.commit()

        # 从内存管理器删除
        self.entity_manager.delete_entity(entity_id)

        return cursor.rowcount > 0

    def delete_relationship(self, relationship_id: str) -> bool:
        """
        删除关系

        Args:
            relationship_id: 关系ID

        Returns:
            是否成功删除
        """
        # 删除关系
        cursor = self.conn.execute("DELETE FROM relationships WHERE id = ?", (relationship_id,))

        self.conn.commit()

        # 从内存管理器删除
        self.entity_manager.delete_relationship(relationship_id)

        return cursor.rowcount > 0

    def clear(self) -> None:
        """清空存储"""
        self.conn.execute("DELETE FROM relationships")
        self.conn.execute("DELETE FROM entities")
        self.conn.commit()

        # 重置内存管理器
        self.entity_manager = KnowledgeEntityManager()

    def save(self) -> None:
        """保存数据"""
        self.conn.commit()

    def load(self) -> None:
        """加载数据到内存"""
        # 重置内存管理器
        self.entity_manager = KnowledgeEntityManager()

        # 加载所有实体
        cursor = self.conn.execute("SELECT * FROM entities")
        for row in cursor:
            properties = json.loads(row["properties"])
            created_at = datetime.datetime.fromisoformat(row["created_at"])
            updated_at = (
                datetime.datetime.fromisoformat(row["updated_at"]) if row["updated_at"] else None
            )

            entity = Entity(
                id=row["id"],
                name=row["name"],
                entity_type=EntityType.from_string(row["entity_type"]),
                properties=properties,
                created_at=created_at,
                updated_at=updated_at,
            )

            self.entity_manager.add_entity(entity)

        # 加载所有关系
        cursor = self.conn.execute("SELECT * FROM relationships")
        for row in cursor:
            properties = json.loads(row["properties"])
            created_at = datetime.datetime.fromisoformat(row["created_at"])
            updated_at = (
                datetime.datetime.fromisoformat(row["updated_at"]) if row["updated_at"] else None
            )

            rel = Relationship(
                id=row["id"],
                source_id=row["source_id"],
                target_id=row["target_id"],
                relationship_type=RelationshipType.from_string(row["relationship_type"]),
                properties=properties,
                created_at=created_at,
                updated_at=updated_at,
            )

            try:
                self.entity_manager.add_relationship(rel)
            except ValueError as e:
                logger.warning(f"加载关系时出错: {e}")

    def close(self) -> None:
        """关闭数据库连接"""
        if self.conn:
            self.conn.close()


class InMemoryGraphStore(GraphStore):
    """内存实现的知识图谱存储，使用NetworkX图结构"""

    def __init__(self) -> None:
        """初始化内存图谱存储"""
        self.entity_manager = KnowledgeEntityManager()
        self.graph = nx.MultiDiGraph()  # 多重有向图

        logger.info("初始化内存图谱存储")

    def add_entity(self, entity: Entity) -> str:
        """添加实体"""
        # 添加到实体管理器
        self.entity_manager.add_entity(entity)

        # 添加到图
        self.graph.add_node(
            entity.id,
            entity=entity,
            name=entity.name,
            entity_type=entity.entity_type.value,
            properties=entity.properties,
        )

        return entity.id

    def add_relationship(self, relationship: Relationship) -> str:
        """添加关系"""
        # 添加到实体管理器
        self.entity_manager.add_relationship(relationship)

        # 添加到图
        self.graph.add_edge(
            relationship.source_id,
            relationship.target_id,
            key=relationship.id,
            relationship=relationship,
            relationship_type=relationship.relationship_type.value,
            properties=relationship.properties,
        )

        return relationship.id

    def get_entity(self, entity_id: str) -> Optional[Entity]:
        """获取实体"""
        return self.entity_manager.get_entity(entity_id)

    def get_relationship(self, relationship_id: str) -> Optional[Relationship]:
        """获取关系"""
        return self.entity_manager.get_relationship(relationship_id)

    def find_entities(self, **kwargs: Any) -> List[Entity]:
        """查找实体"""
        entities = list(self.entity_manager.entities.values())

        # 根据参数过滤
        if "name" in kwargs:
            entities = [e for e in entities if e.name == kwargs["name"]]

        if "entity_type" in kwargs:
            entity_type = kwargs["entity_type"]
            if isinstance(entity_type, str):
                entity_type = EntityType.from_string(entity_type)
            entities = [e for e in entities if e.entity_type == entity_type]

        if "property_key" in kwargs and "property_value" in kwargs:
            key = kwargs["property_key"]
            value = kwargs["property_value"]
            entities = [e for e in entities if key in e.properties and e.properties[key] == value]

        return entities

    def find_relationships(self, **kwargs: Any) -> List[Relationship]:
        """查找关系"""
        relationships = list(self.entity_manager.relationships.values())

        # 根据参数过滤
        if "source_id" in kwargs:
            relationships = [r for r in relationships if r.source_id == kwargs["source_id"]]

        if "target_id" in kwargs:
            relationships = [r for r in relationships if r.target_id == kwargs["target_id"]]

        if "relationship_type" in kwargs:
            rel_type = kwargs["relationship_type"]
            if isinstance(rel_type, str):
                rel_type = RelationshipType.from_string(rel_type)
            relationships = [r for r in relationships if r.relationship_type == rel_type]

        if "property_key" in kwargs and "property_value" in kwargs:
            key = kwargs["property_key"]
            value = kwargs["property_value"]
            relationships = [
                r for r in relationships if key in r.properties and r.properties[key] == value
            ]

        return relationships

    def update_entity(self, entity_id: str, properties: Dict[str, Any]) -> bool:
        """更新实体属性"""
        success = self.entity_manager.update_entity(entity_id, properties)

        if success and entity_id in self.graph.nodes:
            # 更新图中的节点属性
            entity = self.entity_manager.get_entity(entity_id)
            self.graph.nodes[entity_id]["properties"].update(properties)
            self.graph.nodes[entity_id]["entity"] = entity

        return success

    def update_relationship(self, relationship_id: str, properties: Dict[str, Any]) -> bool:
        """更新关系属性"""
        success = self.entity_manager.update_relationship(relationship_id, properties)

        if success:
            # 更新图中的边属性
            rel = self.entity_manager.get_relationship(relationship_id)

            # 在MultiDiGraph中，需要找到具体的边
            for u, v, k, data in self.graph.edges(data=True, keys=True):
                if k == relationship_id:
                    data["properties"].update(properties)
                    data["relationship"] = rel
                    break

        return success

    def delete_entity(self, entity_id: str) -> bool:
        """删除实体"""
        success = self.entity_manager.delete_entity(entity_id)

        if success and entity_id in self.graph.nodes:
            # 从图中删除节点（会自动删除相关的边）
            self.graph.remove_node(entity_id)

        return success

    def delete_relationship(self, relationship_id: str) -> bool:
        """删除关系"""
        rel = self.entity_manager.get_relationship(relationship_id)

        if rel:
            source_id = rel.source_id
            target_id = rel.target_id

            # 从图中删除边
            success = self.graph.has_edge(source_id, target_id, key=relationship_id)
            if success:
                self.graph.remove_edge(source_id, target_id, key=relationship_id)

            # 从实体管理器中删除
            self.entity_manager.delete_relationship(relationship_id)
            return True

        return False

    def clear(self) -> None:
        """清空存储"""
        self.entity_manager = KnowledgeEntityManager()
        self.graph = nx.MultiDiGraph()

    def save(self) -> None:
        """保存数据（内存实现不需要）"""
        pass

    def load(self) -> None:
        """加载数据（内存实现不需要）"""
        pass

    def get_networkx_graph(self) -> nx.MultiDiGraph:
        """
        获取NetworkX图对象

        Returns:
            NetworkX图对象
        """
        return self.graph

    def to_json(self, filepath: str) -> None:
        """
        保存图到JSON文件

        Args:
            filepath: 文件路径
        """
        # 使用实体管理器的序列化方法
        self.entity_manager.save_to_json(filepath)


class KnowledgeGraphStore:
    """
    知识图谱存储管理器，提供实体和关系的存取操作
    """

    def __init__(self, storage_type: str = "memory", storage_path: str = None) -> None:
        """
        初始化知识图谱存储管理器

        Args:
            storage_type: 存储类型，"memory"或"sqlite"
            storage_path: 存储路径，SQLite存储类型需要
        """
        self.storage_type = storage_type

        if storage_type == "sqlite":
            if not storage_path:
                storage_path = "knowledge_graph.db"
            self.store = SQLiteGraphStore(storage_path)
        else:
            self.store = InMemoryGraphStore()

        logger.info(f"初始化知识图谱存储管理器，存储类型: {storage_type}")

    def add_entity(
        self, name: str, entity_type: Union[str, EntityType], properties: Dict[str, Any] = None
    ) -> str:
        """
        添加实体

        Args:
            name: 实体名称
            entity_type: 实体类型
            properties: 实体属性

        Returns:
            实体ID
        """
        # 确保实体类型是枚举类型
        if isinstance(entity_type, str):
            entity_type = EntityType.from_string(entity_type)

        # 创建实体
        entity = Entity(
            id=str(uuid.uuid4()), name=name, entity_type=entity_type, properties=properties or {}
        )

        # 添加到存储
        return self.store.add_entity(entity)

    def add_relationship(
        self,
        source_id: str,
        target_id: str,
        relationship_type: Union[str, RelationshipType],
        properties: Dict[str, Any] = None,
    ) -> str:
        """
        添加关系

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            relationship_type: 关系类型
            properties: 关系属性

        Returns:
            关系ID
        """
        # 确保关系类型是枚举类型
        if isinstance(relationship_type, str):
            relationship_type = RelationshipType.from_string(relationship_type)

        # 创建关系
        relationship = Relationship(
            id=str(uuid.uuid4()),
            source_id=source_id,
            target_id=target_id,
            relationship_type=relationship_type,
            properties=properties or {},
        )

        # 添加到存储
        return self.store.add_relationship(relationship)

    def get_entity(self, entity_id: str) -> Optional[Entity]:
        """
        获取实体

        Args:
            entity_id: 实体ID

        Returns:
            实体对象或None
        """
        return self.store.get_entity(entity_id)

    def get_relationship(self, relationship_id: str) -> Optional[Relationship]:
        """
        获取关系

        Args:
            relationship_id: 关系ID

        Returns:
            关系对象或None
        """
        return self.store.get_relationship(relationship_id)

    def find_entities(self, **kwargs: Any) -> List[Entity]:
        """
        查找实体

        Args:
            **kwargs: 查询参数，支持name, entity_type, property_key, property_value等

        Returns:
            实体列表
        """
        return self.store.find_entities(**kwargs)

    def find_relationships(self, **kwargs: Any) -> List[Relationship]:
        """
        查找关系

        Args:
            **kwargs: 查询参数，支持source_id, target_id, relationship_type等

        Returns:
            关系列表
        """
        return self.store.find_relationships(**kwargs)

    def find_entities_by_name(self, name: str) -> List[Entity]:
        """
        按名称查找实体

        Args:
            name: 实体名称

        Returns:
            实体列表
        """
        return self.store.find_entities(name=name)

    def find_entities_by_type(self, entity_type: Union[str, EntityType]) -> List[Entity]:
        """
        按类型查找实体

        Args:
            entity_type: 实体类型

        Returns:
            实体列表
        """
        return self.store.find_entities(entity_type=entity_type)

    def find_related_entities(
        self,
        entity_id: str,
        relationship_type: Optional[Union[str, RelationshipType]] = None,
        direction: str = "outgoing",
    ) -> List[Entity]:
        """
        查找关联实体

        Args:
            entity_id: 实体ID
            relationship_type: 关系类型
            direction: 关系方向，"outgoing"(出)、"incoming"(入)或"both"(双向)

        Returns:
            关联实体列表
        """
        # 查找关系
        filter_args = {}

        if direction == "outgoing":
            filter_args["source_id"] = entity_id
        elif direction == "incoming":
            filter_args["target_id"] = entity_id
        else:  # both
            # 需要分两次查询
            outgoing = self.find_relationships(source_id=entity_id)
            incoming = self.find_relationships(target_id=entity_id)
            all_rels = outgoing + incoming

            # 按关系类型过滤
            if relationship_type:
                if isinstance(relationship_type, str):
                    relationship_type = RelationshipType.from_string(relationship_type)
                all_rels = [r for r in all_rels if r.relationship_type == relationship_type]

            # 获取相关实体ID
            related_ids = set()
            for rel in all_rels:
                if rel.source_id == entity_id:
                    related_ids.add(rel.target_id)
                else:
                    related_ids.add(rel.source_id)

            # 获取实体对象
            return [self.get_entity(eid) for eid in related_ids if self.get_entity(eid)]

        # 添加关系类型过滤
        if relationship_type:
            filter_args["relationship_type"] = relationship_type

        # 获取关系
        relationships = self.find_relationships(**filter_args)

        # 获取相关实体ID
        related_ids = set()
        for rel in relationships:
            if direction == "outgoing":
                related_ids.add(rel.target_id)
            else:  # incoming
                related_ids.add(rel.source_id)

        # 获取实体对象
        return [self.get_entity(eid) for eid in related_ids if self.get_entity(eid)]

    def update_entity(self, entity_id: str, properties: Dict[str, Any]) -> bool:
        """
        更新实体属性

        Args:
            entity_id: 实体ID
            properties: 要更新的属性字典

        Returns:
            是否成功更新
        """
        return self.store.update_entity(entity_id, properties)

    def update_relationship(self, relationship_id: str, properties: Dict[str, Any]) -> bool:
        """
        更新关系属性

        Args:
            relationship_id: 关系ID
            properties: 要更新的属性字典

        Returns:
            是否成功更新
        """
        return self.store.update_relationship(relationship_id, properties)

    def delete_entity(self, entity_id: str) -> bool:
        """
        删除实体

        Args:
            entity_id: 实体ID

        Returns:
            是否成功删除
        """
        return self.store.delete_entity(entity_id)

    def delete_relationship(self, relationship_id: str) -> bool:
        """
        删除关系

        Args:
            relationship_id: 关系ID

        Returns:
            是否成功删除
        """
        return self.store.delete_relationship(relationship_id)

    def clear(self) -> None:
        """清空存储"""
        self.store.clear()

    def save(self) -> None:
        """保存数据"""
        self.store.save()

    def load(self) -> None:
        """加载数据"""
        self.store.load()

    def close(self) -> None:
        """关闭存储"""
        if hasattr(self.store, "close"):
            self.store.close()

    def get_graph(self) -> nx.MultiDiGraph:
        """
        获取NetworkX图对象

        Returns:
            NetworkX图对象
        """
        if hasattr(self.store, "get_networkx_graph"):
            return self.store.get_networkx_graph()

        # 如果存储不直接支持NetworkX，创建一个图
        graph = nx.MultiDiGraph()

        # 添加节点
        for entity in self.find_entities():
            graph.add_node(
                entity.id,
                entity=entity,
                name=entity.name,
                entity_type=entity.entity_type.value,
                properties=entity.properties,
            )

        # 添加边
        for rel in self.find_relationships():
            graph.add_edge(
                rel.source_id,
                rel.target_id,
                key=rel.id,
                relationship=rel,
                relationship_type=rel.relationship_type.value,
                properties=rel.properties,
            )

        return graph

    def export_to_json(self, filepath: str) -> None:
        """
        导出到JSON文件

        Args:
            filepath: 文件路径
        """
        if hasattr(self.store, "to_json"):
            self.store.to_json(filepath)
        else:
            # 使用实体管理器的序列化方法
            self.store.entity_manager.save_to_json(filepath)
