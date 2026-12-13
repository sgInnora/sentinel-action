"""
向量数据库集成模块
提供知识图谱与向量数据库的双向集成能力。
"""

import datetime
import json
import logging
import os
import uuid
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np

from ...ontology.security_ontology import SecurityEntityType, SecurityRelationshipType
from ..entity_model import Entity, EntityType, Relationship, RelationshipType


logger = logging.getLogger(__name__)


class VectorIntegration(ABC):
    """向量数据库集成抽象基类"""

    @abstractmethod
    def entity_to_vector(self, entity: Entity) -> np.ndarray:
        """
        将实体转换为向量

        Args:
            entity: 实体对象

        Returns:
            实体向量
        """
        pass

    @abstractmethod
    def vector_to_entity(
        self, vector: np.ndarray, entity_type: Optional[EntityType] = None
    ) -> Optional[Entity]:
        """
        将向量转换为实体

        Args:
            vector: 向量
            entity_type: 实体类型

        Returns:
            实体对象
        """
        pass

    @abstractmethod
    def store_entity_vector(self, entity: Entity, vector: Optional[np.ndarray] = None) -> bool:
        """
        存储实体向量

        Args:
            entity: 实体对象
            vector: 实体向量，为None时自动生成

        Returns:
            是否成功存储
        """
        pass

    @abstractmethod
    def find_similar_entities(
        self,
        entity_or_vector: Union[Entity, np.ndarray],
        entity_type: Optional[EntityType] = None,
        limit: int = 10,
    ) -> List[Tuple[Entity, float]]:
        """
        查找相似实体

        Args:
            entity_or_vector: 实体对象或向量
            entity_type: 实体类型
            limit: 结果数量限制

        Returns:
            实体与相似度的元组列表
        """
        pass

    @abstractmethod
    def relationship_to_vector(self, relationship: Relationship) -> np.ndarray:
        """
        将关系转换为向量

        Args:
            relationship: 关系对象

        Returns:
            关系向量
        """
        pass

    @abstractmethod
    def vector_to_relationship(
        self, vector: np.ndarray, source_entity: Entity, target_entity: Entity
    ) -> Optional[Relationship]:
        """
        将向量转换为关系

        Args:
            vector: 向量
            source_entity: 源实体
            target_entity: 目标实体

        Returns:
            关系对象
        """
        pass

    @abstractmethod
    def store_relationship_vector(
        self, relationship: Relationship, vector: Optional[np.ndarray] = None
    ) -> bool:
        """
        存储关系向量

        Args:
            relationship: 关系对象
            vector: 关系向量，为None时自动生成

        Returns:
            是否成功存储
        """
        pass

    @abstractmethod
    def find_similar_relationships(
        self,
        relationship_or_vector: Union[Relationship, np.ndarray],
        source_entity_type: Optional[EntityType] = None,
        target_entity_type: Optional[EntityType] = None,
        limit: int = 10,
    ) -> List[Tuple[Relationship, float]]:
        """
        查找相似关系

        Args:
            relationship_or_vector: 关系对象或向量
            source_entity_type: 源实体类型
            target_entity_type: 目标实体类型
            limit: 结果数量限制

        Returns:
            关系与相似度的元组列表
        """
        pass

    @abstractmethod
    def hybrid_search(
        self, query: str, entity_types: Optional[List[EntityType]] = None, limit: int = 10
    ) -> List[Tuple[Union[Entity, Relationship], float]]:
        """
        混合搜索实体和关系

        Args:
            query: 查询字符串
            entity_types: 实体类型列表
            limit: 结果数量限制

        Returns:
            实体/关系与相似度的元组列表
        """
        pass

    @abstractmethod
    def update_graph_from_vectors(
        self, query: str, threshold: float = 0.7
    ) -> Tuple[List[Entity], List[Relationship]]:
        """
        从向量数据库更新知识图谱

        Args:
            query: 查询字符串
            threshold: 相似度阈值

        Returns:
            新添加的实体和关系列表
        """
        pass

    @abstractmethod
    def enhance_graph_with_vectors(
        self, entities: List[Entity], relationships: List[Relationship]
    ) -> bool:
        """
        用知识图谱数据增强向量数据库

        Args:
            entities: 实体列表
            relationships: 关系列表

        Returns:
            是否成功增强
        """
        pass


class VectorDBAdapter(ABC):
    """向量数据库适配器抽象基类"""

    @abstractmethod
    def initialize(self) -> bool:
        """
        初始化向量数据库

        Returns:
            是否成功初始化
        """
        pass

    @abstractmethod
    def store_vector(
        self, id: str, vector: np.ndarray, metadata: Dict[str, Any], collection: str
    ) -> bool:
        """
        存储向量

        Args:
            id: 向量ID
            vector: 向量数据
            metadata: 元数据
            collection: 集合名称

        Returns:
            是否成功存储
        """
        pass

    @abstractmethod
    def get_vector(self, id: str, collection: str) -> Optional[Tuple[np.ndarray, Dict[str, Any]]]:
        """
        获取向量

        Args:
            id: 向量ID
            collection: 集合名称

        Returns:
            向量和元数据的元组
        """
        pass

    @abstractmethod
    def search_vectors(
        self,
        vector: np.ndarray,
        collection: str,
        filter_criteria: Optional[Dict[str, Any]] = None,
        limit: int = 10,
    ) -> List[Tuple[str, np.ndarray, Dict[str, Any], float]]:
        """
        搜索向量

        Args:
            vector: 查询向量
            collection: 集合名称
            filter_criteria: 过滤条件
            limit: 结果数量限制

        Returns:
            ID、向量、元数据和相似度的元组列表
        """
        pass

    @abstractmethod
    def text_to_vector(self, text: str) -> np.ndarray:
        """
        将文本转换为向量

        Args:
            text: 文本

        Returns:
            文本向量
        """
        pass

    @abstractmethod
    def delete_vector(self, id: str, collection: str) -> bool:
        """
        删除向量

        Args:
            id: 向量ID
            collection: 集合名称

        Returns:
            是否成功删除
        """
        pass

    @abstractmethod
    def update_vector(
        self, id: str, vector: np.ndarray, metadata: Dict[str, Any], collection: str
    ) -> bool:
        """
        更新向量

        Args:
            id: 向量ID
            vector: 向量数据
            metadata: 元数据
            collection: 集合名称

        Returns:
            是否成功更新
        """
        pass

    @abstractmethod
    def close(self) -> None:
        """关闭连接"""
        pass


class GraphVectorIntegration(VectorIntegration):
    """知识图谱与向量数据库集成实现"""

    ENTITY_COLLECTION = "entities"
    RELATIONSHIP_COLLECTION = "relationships"

    def __init__(self, vector_db_adapter: VectorDBAdapter) -> None:
        """
        初始化知识图谱与向量数据库集成

        Args:
            vector_db_adapter: 向量数据库适配器
        """
        self.vector_db = vector_db_adapter
        self.vector_db.initialize()

        logger.info("初始化知识图谱与向量数据库集成")

    def entity_to_vector(self, entity: Entity) -> np.ndarray:
        """
        将实体转换为向量

        Args:
            entity: 实体对象

        Returns:
            实体向量
        """
        # 构建实体描述文本
        text = f"{entity.name} {entity.entity_type.value} "

        # 添加实体属性
        for key, value in entity.properties.items():
            if isinstance(value, (str, int, float, bool)):
                text += f"{key}: {value} "
            elif isinstance(value, list):
                text += f"{key}: {', '.join(str(v) for v in value)} "

        # 转换为向量
        return self.vector_db.text_to_vector(text)

    def vector_to_entity(
        self, vector: np.ndarray, entity_type: Optional[EntityType] = None
    ) -> Optional[Entity]:
        """
        将向量转换为实体（查找最相似的实体）

        Args:
            vector: 向量
            entity_type: 实体类型

        Returns:
            实体对象
        """
        # 构建过滤条件
        filter_criteria = {}
        if entity_type:
            filter_criteria["entity_type"] = entity_type.value

        # 搜索最相似的实体
        results = self.vector_db.search_vectors(
            vector, self.ENTITY_COLLECTION, filter_criteria=filter_criteria, limit=1
        )

        if not results:
            return None

        # 获取最相似实体的元数据
        _, _, metadata, _ = results[0]

        # 创建实体
        entity_id = metadata.get("id")
        entity_name = metadata.get("name")
        entity_type_value = metadata.get("entity_type")
        properties = metadata.get("properties", {})
        created_at_str = metadata.get("created_at")
        updated_at_str = metadata.get("updated_at")

        if not entity_id or not entity_name or not entity_type_value:
            return None

        # 解析日期
        created_at = (
            datetime.datetime.fromisoformat(created_at_str)
            if created_at_str
            else datetime.datetime.now()
        )
        updated_at = datetime.datetime.fromisoformat(updated_at_str) if updated_at_str else None

        return Entity(
            id=entity_id,
            name=entity_name,
            entity_type=EntityType.from_string(entity_type_value),
            properties=properties,
            created_at=created_at,
            updated_at=updated_at,
        )

    def store_entity_vector(self, entity: Entity, vector: Optional[np.ndarray] = None) -> bool:
        """
        存储实体向量

        Args:
            entity: 实体对象
            vector: 实体向量，为None时自动生成

        Returns:
            是否成功存储
        """
        # 获取或生成向量
        if vector is None:
            vector = self.entity_to_vector(entity)

        # 准备元数据
        metadata = {
            "id": entity.id,
            "name": entity.name,
            "entity_type": entity.entity_type.value,
            "properties": entity.properties,
            "created_at": entity.created_at.isoformat(),
            "updated_at": entity.updated_at.isoformat() if entity.updated_at else None,
        }

        # 存储向量
        return self.vector_db.store_vector(entity.id, vector, metadata, self.ENTITY_COLLECTION)

    def find_similar_entities(
        self,
        entity_or_vector: Union[Entity, np.ndarray],
        entity_type: Optional[EntityType] = None,
        limit: int = 10,
    ) -> List[Tuple[Entity, float]]:
        """
        查找相似实体

        Args:
            entity_or_vector: 实体对象或向量
            entity_type: 实体类型
            limit: 结果数量限制

        Returns:
            实体与相似度的元组列表
        """
        # 获取查询向量
        if isinstance(entity_or_vector, Entity):
            vector = self.entity_to_vector(entity_or_vector)
        else:
            vector = entity_or_vector

        # 构建过滤条件
        filter_criteria = {}
        if entity_type:
            filter_criteria["entity_type"] = entity_type.value

        # 搜索相似向量
        results = self.vector_db.search_vectors(
            vector, self.ENTITY_COLLECTION, filter_criteria=filter_criteria, limit=limit
        )

        # 转换为实体列表
        similar_entities = []
        for id, _, metadata, similarity in results:
            entity_id = metadata.get("id")
            entity_name = metadata.get("name")
            entity_type_value = metadata.get("entity_type")
            properties = metadata.get("properties", {})
            created_at_str = metadata.get("created_at")
            updated_at_str = metadata.get("updated_at")

            if not entity_id or not entity_name or not entity_type_value:
                continue

            # 解析日期
            created_at = (
                datetime.datetime.fromisoformat(created_at_str)
                if created_at_str
                else datetime.datetime.now()
            )
            updated_at = datetime.datetime.fromisoformat(updated_at_str) if updated_at_str else None

            entity = Entity(
                id=entity_id,
                name=entity_name,
                entity_type=EntityType.from_string(entity_type_value),
                properties=properties,
                created_at=created_at,
                updated_at=updated_at,
            )

            similar_entities.append((entity, similarity))

        return similar_entities

    def relationship_to_vector(self, relationship: Relationship) -> np.ndarray:
        """
        将关系转换为向量

        Args:
            relationship: 关系对象

        Returns:
            关系向量
        """
        # 构建关系描述文本
        text = f"{relationship.relationship_type.value} {relationship.source_id} {relationship.target_id} "

        # 添加关系属性
        for key, value in relationship.properties.items():
            if isinstance(value, (str, int, float, bool)):
                text += f"{key}: {value} "
            elif isinstance(value, list):
                text += f"{key}: {', '.join(str(v) for v in value)} "

        # 转换为向量
        return self.vector_db.text_to_vector(text)

    def vector_to_relationship(
        self, vector: np.ndarray, source_entity: Entity, target_entity: Entity
    ) -> Optional[Relationship]:
        """
        将向量转换为关系（查找最相似的关系）

        Args:
            vector: 向量
            source_entity: 源实体
            target_entity: 目标实体

        Returns:
            关系对象
        """
        # 构建过滤条件
        filter_criteria = {"source_id": source_entity.id, "target_id": target_entity.id}

        # 搜索最相似的关系
        results = self.vector_db.search_vectors(
            vector, self.RELATIONSHIP_COLLECTION, filter_criteria=filter_criteria, limit=1
        )

        if not results:
            return None

        # 获取最相似关系的元数据
        _, _, metadata, _ = results[0]

        # 创建关系
        relationship_id = metadata.get("id")
        source_id = metadata.get("source_id")
        target_id = metadata.get("target_id")
        relationship_type_value = metadata.get("relationship_type")
        properties = metadata.get("properties", {})
        created_at_str = metadata.get("created_at")
        updated_at_str = metadata.get("updated_at")

        if not relationship_id or not source_id or not target_id or not relationship_type_value:
            return None

        # 解析日期
        created_at = (
            datetime.datetime.fromisoformat(created_at_str)
            if created_at_str
            else datetime.datetime.now()
        )
        updated_at = datetime.datetime.fromisoformat(updated_at_str) if updated_at_str else None

        return Relationship(
            id=relationship_id,
            source_id=source_id,
            target_id=target_id,
            relationship_type=RelationshipType.from_string(relationship_type_value),
            properties=properties,
            created_at=created_at,
            updated_at=updated_at,
        )

    def store_relationship_vector(
        self, relationship: Relationship, vector: Optional[np.ndarray] = None
    ) -> bool:
        """
        存储关系向量

        Args:
            relationship: 关系对象
            vector: 关系向量，为None时自动生成

        Returns:
            是否成功存储
        """
        # 获取或生成向量
        if vector is None:
            vector = self.relationship_to_vector(relationship)

        # 准备元数据
        metadata = {
            "id": relationship.id,
            "source_id": relationship.source_id,
            "target_id": relationship.target_id,
            "relationship_type": relationship.relationship_type.value,
            "properties": relationship.properties,
            "created_at": relationship.created_at.isoformat(),
            "updated_at": relationship.updated_at.isoformat() if relationship.updated_at else None,
        }

        # 存储向量
        return self.vector_db.store_vector(
            relationship.id, vector, metadata, self.RELATIONSHIP_COLLECTION
        )

    def find_similar_relationships(
        self,
        relationship_or_vector: Union[Relationship, np.ndarray],
        source_entity_type: Optional[EntityType] = None,
        target_entity_type: Optional[EntityType] = None,
        limit: int = 10,
    ) -> List[Tuple[Relationship, float]]:
        """
        查找相似关系

        Args:
            relationship_or_vector: 关系对象或向量
            source_entity_type: 源实体类型
            target_entity_type: 目标实体类型
            limit: 结果数量限制

        Returns:
            关系与相似度的元组列表
        """
        # 获取查询向量
        if isinstance(relationship_or_vector, Relationship):
            vector = self.relationship_to_vector(relationship_or_vector)
        else:
            vector = relationship_or_vector

        # 构建过滤条件
        filter_criteria = {}
        if source_entity_type:
            filter_criteria["source_entity_type"] = source_entity_type.value
        if target_entity_type:
            filter_criteria["target_entity_type"] = target_entity_type.value

        # 搜索相似向量
        results = self.vector_db.search_vectors(
            vector, self.RELATIONSHIP_COLLECTION, filter_criteria=filter_criteria, limit=limit
        )

        # 转换为关系列表
        similar_relationships = []
        for id, _, metadata, similarity in results:
            relationship_id = metadata.get("id")
            source_id = metadata.get("source_id")
            target_id = metadata.get("target_id")
            relationship_type_value = metadata.get("relationship_type")
            properties = metadata.get("properties", {})
            created_at_str = metadata.get("created_at")
            updated_at_str = metadata.get("updated_at")

            if not relationship_id or not source_id or not target_id or not relationship_type_value:
                continue

            # 解析日期
            created_at = (
                datetime.datetime.fromisoformat(created_at_str)
                if created_at_str
                else datetime.datetime.now()
            )
            updated_at = datetime.datetime.fromisoformat(updated_at_str) if updated_at_str else None

            relationship = Relationship(
                id=relationship_id,
                source_id=source_id,
                target_id=target_id,
                relationship_type=RelationshipType.from_string(relationship_type_value),
                properties=properties,
                created_at=created_at,
                updated_at=updated_at,
            )

            similar_relationships.append((relationship, similarity))

        return similar_relationships

    def hybrid_search(
        self, query: str, entity_types: Optional[List[EntityType]] = None, limit: int = 10
    ) -> List[Tuple[Union[Entity, Relationship], float]]:
        """
        混合搜索实体和关系

        Args:
            query: 查询字符串
            entity_types: 实体类型列表
            limit: 结果数量限制

        Returns:
            实体/关系与相似度的元组列表
        """
        # 转换查询为向量
        query_vector = self.vector_db.text_to_vector(query)

        # 结果列表
        results = []

        # 查询实体
        entity_filter = {}
        if entity_types:
            entity_filter["entity_type"] = [et.value for et in entity_types]

        entity_results = self.vector_db.search_vectors(
            query_vector, self.ENTITY_COLLECTION, filter_criteria=entity_filter, limit=limit
        )

        # 转换为实体并添加到结果
        for id, _, metadata, similarity in entity_results:
            entity_id = metadata.get("id")
            entity_name = metadata.get("name")
            entity_type_value = metadata.get("entity_type")
            properties = metadata.get("properties", {})
            created_at_str = metadata.get("created_at")
            updated_at_str = metadata.get("updated_at")

            if not entity_id or not entity_name or not entity_type_value:
                continue

            # 解析日期
            created_at = (
                datetime.datetime.fromisoformat(created_at_str)
                if created_at_str
                else datetime.datetime.now()
            )
            updated_at = datetime.datetime.fromisoformat(updated_at_str) if updated_at_str else None

            entity = Entity(
                id=entity_id,
                name=entity_name,
                entity_type=EntityType.from_string(entity_type_value),
                properties=properties,
                created_at=created_at,
                updated_at=updated_at,
            )

            results.append((entity, similarity))

        # 查询关系
        relationship_filter = {}
        if entity_types:
            relationship_filter["source_entity_type"] = [et.value for et in entity_types]

        relationship_results = self.vector_db.search_vectors(
            query_vector,
            self.RELATIONSHIP_COLLECTION,
            filter_criteria=relationship_filter,
            limit=limit,
        )

        # 转换为关系并添加到结果
        for id, _, metadata, similarity in relationship_results:
            relationship_id = metadata.get("id")
            source_id = metadata.get("source_id")
            target_id = metadata.get("target_id")
            relationship_type_value = metadata.get("relationship_type")
            properties = metadata.get("properties", {})
            created_at_str = metadata.get("created_at")
            updated_at_str = metadata.get("updated_at")

            if not relationship_id or not source_id or not target_id or not relationship_type_value:
                continue

            # 解析日期
            created_at = (
                datetime.datetime.fromisoformat(created_at_str)
                if created_at_str
                else datetime.datetime.now()
            )
            updated_at = datetime.datetime.fromisoformat(updated_at_str) if updated_at_str else None

            relationship = Relationship(
                id=relationship_id,
                source_id=source_id,
                target_id=target_id,
                relationship_type=RelationshipType.from_string(relationship_type_value),
                properties=properties,
                created_at=created_at,
                updated_at=updated_at,
            )

            results.append((relationship, similarity))

        # 按相似度排序并限制结果数
        results.sort(key=lambda x: x[1], reverse=True)
        return results[:limit]

    def update_graph_from_vectors(
        self, query: str, threshold: float = 0.7
    ) -> Tuple[List[Entity], List[Relationship]]:
        """
        从向量数据库更新知识图谱

        Args:
            query: 查询字符串
            threshold: 相似度阈值

        Returns:
            新添加的实体和关系列表
        """
        # 转换查询为向量
        query_vector = self.vector_db.text_to_vector(query)

        # 查询实体
        entity_results = self.vector_db.search_vectors(
            query_vector,
            self.ENTITY_COLLECTION,
            limit=50,  # 获取更多候选实体
        )

        # 查询关系
        relationship_results = self.vector_db.search_vectors(
            query_vector,
            self.RELATIONSHIP_COLLECTION,
            limit=50,  # 获取更多候选关系
        )

        # 筛选出符合阈值的实体和关系
        new_entities = []
        for id, _, metadata, similarity in entity_results:
            if similarity >= threshold:
                entity_id = metadata.get("id")
                entity_name = metadata.get("name")
                entity_type_value = metadata.get("entity_type")
                properties = metadata.get("properties", {})
                created_at_str = metadata.get("created_at")
                updated_at_str = metadata.get("updated_at")

                if not entity_id or not entity_name or not entity_type_value:
                    continue

                # 解析日期
                created_at = (
                    datetime.datetime.fromisoformat(created_at_str)
                    if created_at_str
                    else datetime.datetime.now()
                )
                updated_at = (
                    datetime.datetime.fromisoformat(updated_at_str) if updated_at_str else None
                )

                entity = Entity(
                    id=entity_id,
                    name=entity_name,
                    entity_type=EntityType.from_string(entity_type_value),
                    properties=properties,
                    created_at=created_at,
                    updated_at=updated_at,
                )

                new_entities.append(entity)

        # 筛选出符合阈值的关系
        new_relationships = []
        for id, _, metadata, similarity in relationship_results:
            if similarity >= threshold:
                relationship_id = metadata.get("id")
                source_id = metadata.get("source_id")
                target_id = metadata.get("target_id")
                relationship_type_value = metadata.get("relationship_type")
                properties = metadata.get("properties", {})
                created_at_str = metadata.get("created_at")
                updated_at_str = metadata.get("updated_at")

                if (
                    not relationship_id
                    or not source_id
                    or not target_id
                    or not relationship_type_value
                ):
                    continue

                # 解析日期
                created_at = (
                    datetime.datetime.fromisoformat(created_at_str)
                    if created_at_str
                    else datetime.datetime.now()
                )
                updated_at = (
                    datetime.datetime.fromisoformat(updated_at_str) if updated_at_str else None
                )

                relationship = Relationship(
                    id=relationship_id,
                    source_id=source_id,
                    target_id=target_id,
                    relationship_type=RelationshipType.from_string(relationship_type_value),
                    properties=properties,
                    created_at=created_at,
                    updated_at=updated_at,
                )

                new_relationships.append(relationship)

        return new_entities, new_relationships

    def enhance_graph_with_vectors(
        self, entities: List[Entity], relationships: List[Relationship]
    ) -> bool:
        """
        用知识图谱数据增强向量数据库

        Args:
            entities: 实体列表
            relationships: 关系列表

        Returns:
            是否成功增强
        """
        success = True

        # 存储实体向量
        for entity in entities:
            entity_success = self.store_entity_vector(entity)
            success = success and entity_success

        # 存储关系向量
        for relationship in relationships:
            relationship_success = self.store_relationship_vector(relationship)
            success = success and relationship_success

        return success
