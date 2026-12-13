"""
知识图谱查询API模块

提供统一的知识图谱查询接口，支持实体查询、关系查询和推理查询。
该模块可以通过RESTful API或直接在Python代码中使用。
"""

import datetime
import json
import logging
import os
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, Generic, List, Optional, Set, Tuple, TypeVar, Union

# 导入核心组件
from ..core.entity_model import EntityAttribute, EntityModel, EntityType
from ..core.graph_query import GraphQuery
from ..core.inference.inference_engine import InferenceEngine, InferenceResult, InferenceType
from ..core.relation_manager import RelationManager, RelationQuery, RelationStorage
from ..core.relation_model import RelationModel, RelationType
from ..core.vector_storage import VectorStorageManager


# 设置日志
logger = logging.getLogger(__name__)


@dataclass
class APIResponse:
    """API响应数据结构"""

    success: bool
    data: Any = None
    message: str = ""
    error_code: int = 0
    request_id: str = field(
        default_factory=lambda: datetime.datetime.now().strftime("%Y%m%d%H%M%S%f")
    )

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "success": self.success,
            "data": self.data,
            "message": self.message,
            "error_code": self.error_code,
            "request_id": self.request_id,
        }

    def to_json(self) -> str:
        """转换为JSON字符串"""
        return json.dumps(self.to_dict(), ensure_ascii=False)


class APIError(Exception):
    """API错误类"""

    def __init__(self, message: str, error_code: int = 500) -> None:
        super().__init__(message)
        self.message = message
        self.error_code = error_code


class FilterOperator(StrEnum):
    """过滤操作符枚举"""

    EQUALS = "eq"  # 等于
    NOT_EQUALS = "neq"  # 不等于
    GREATER_THAN = "gt"  # 大于
    GREATER_THAN_EQUALS = "gte"  # 大于等于
    LESS_THAN = "lt"  # 小于
    LESS_THAN_EQUALS = "lte"  # 小于等于
    CONTAINS = "contains"  # 包含
    NOT_CONTAINS = "not_contains"  # 不包含
    STARTS_WITH = "starts_with"  # 开头是
    ENDS_WITH = "ends_with"  # 结尾是
    IN = "in"  # 在列表中
    NOT_IN = "not_in"  # 不在列表中
    EXISTS = "exists"  # 字段存在
    NOT_EXISTS = "not_exists"  # 字段不存在


class SortOrder(StrEnum):
    """排序顺序枚举"""

    ASC = "asc"  # 升序
    DESC = "desc"  # 降序


@dataclass
class FilterCondition:
    """过滤条件"""

    field: str
    operator: FilterOperator
    value: Any = None

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        result = {"field": self.field, "operator": self.operator.value}
        if self.value is not None:
            result["value"] = self.value
        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FilterCondition":
        """从字典创建"""
        return cls(
            field=data["field"], operator=FilterOperator(data["operator"]), value=data.get("value")
        )


@dataclass
class SortOption:
    """排序选项"""

    field: str
    order: SortOrder = SortOrder.ASC

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {"field": self.field, "order": self.order.value}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SortOption":
        """从字典创建"""
        return cls(field=data["field"], order=SortOrder(data.get("order", "asc")))


@dataclass
class PaginationOption:
    """分页选项"""

    limit: int = 20
    offset: int = 0

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {"limit": self.limit, "offset": self.offset}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PaginationOption":
        """从字典创建"""
        return cls(limit=data.get("limit", 20), offset=data.get("offset", 0))


@dataclass
class QueryOptions:
    """查询选项"""

    filters: List[FilterCondition] = field(default_factory=list)
    sorts: List[SortOption] = field(default_factory=list)
    pagination: PaginationOption = field(default_factory=PaginationOption)
    include_relations: bool = False
    include_attributes: bool = True

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "filters": [f.to_dict() for f in self.filters],
            "sorts": [s.to_dict() for s in self.sorts],
            "pagination": self.pagination.to_dict(),
            "include_relations": self.include_relations,
            "include_attributes": self.include_attributes,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "QueryOptions":
        """从字典创建"""
        options = cls()

        if "filters" in data:
            options.filters = [FilterCondition.from_dict(f) for f in data["filters"]]

        if "sorts" in data:
            options.sorts = [SortOption.from_dict(s) for s in data["sorts"]]

        if "pagination" in data:
            options.pagination = PaginationOption.from_dict(data["pagination"])

        if "include_relations" in data:
            options.include_relations = data["include_relations"]

        if "include_attributes" in data:
            options.include_attributes = data["include_attributes"]

        return options


@dataclass
class SemanticSearchOptions:
    """语义搜索选项"""

    query_text: str
    similarity_threshold: float = 0.7
    max_results: int = 20
    include_relations: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "query_text": self.query_text,
            "similarity_threshold": self.similarity_threshold,
            "max_results": self.max_results,
            "include_relations": self.include_relations,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SemanticSearchOptions":
        """从字典创建"""
        return cls(
            query_text=data["query_text"],
            similarity_threshold=data.get("similarity_threshold", 0.7),
            max_results=data.get("max_results", 20),
            include_relations=data.get("include_relations", False),
        )


class EntityQueryAPI:
    """实体查询API"""

    def __init__(self, graph_query: GraphQuery, vector_storage: VectorStorageManager) -> None:
        """
        初始化实体查询API

        Args:
            graph_query: 图查询组件
            vector_storage: 向量存储管理器
        """
        self.graph_query = graph_query
        self.vector_storage = vector_storage

    def get_entity_by_id(self, entity_id: str) -> Optional[EntityModel]:
        """
        通过ID获取实体

        Args:
            entity_id: 实体ID

        Returns:
            实体对象或None
        """
        try:
            entity = self.graph_query.get_entity(entity_id)
            return entity
        except Exception as e:
            logger.error(f"获取实体 {entity_id} 失败: {e}")
            return None

    def get_entities_by_ids(self, entity_ids: List[str]) -> Dict[str, Optional[EntityModel]]:
        """
        通过ID列表批量获取实体

        Args:
            entity_ids: 实体ID列表

        Returns:
            实体对象字典 {id: entity}
        """
        result = {}
        for entity_id in entity_ids:
            result[entity_id] = self.get_entity_by_id(entity_id)
        return result

    def query_entities(self, options: QueryOptions) -> Tuple[List[EntityModel], int]:
        """
        根据条件查询实体

        Args:
            options: 查询选项

        Returns:
            实体列表和总数
        """
        try:
            # 转换过滤条件
            filters = {}
            for condition in options.filters:
                filters[condition.field] = {
                    "operator": condition.operator.value,
                    "value": condition.value,
                }

            # 转换排序选项
            sorts = []
            for sort in options.sorts:
                sorts.append({"field": sort.field, "order": sort.order.value})

            # 执行查询
            entities, total = self.graph_query.query_entities(
                filters=filters,
                sorts=sorts,
                limit=options.pagination.limit,
                offset=options.pagination.offset,
                include_relations=options.include_relations,
            )

            return entities, total
        except Exception as e:
            logger.error(f"查询实体失败: {e}")
            raise APIError(f"查询实体失败: {e}")

    def search_entities_by_text(
        self, search_text: str, entity_type: Optional[EntityType] = None, limit: int = 20
    ) -> List[EntityModel]:
        """
        通过文本搜索实体

        Args:
            search_text: 搜索文本
            entity_type: 实体类型(可选)
            limit: 最大结果数

        Returns:
            实体列表
        """
        try:
            return self.graph_query.search_entities(
                text=search_text, entity_type=entity_type, limit=limit
            )
        except Exception as e:
            logger.error(f"文本搜索实体失败: {e}")
            raise APIError(f"文本搜索实体失败: {e}")

    def semantic_search(self, options: SemanticSearchOptions) -> List[Tuple[EntityModel, float]]:
        """
        语义搜索实体

        Args:
            options: 语义搜索选项

        Returns:
            实体和相似度得分列表
        """
        try:
            # 向量嵌入查询
            results = self.vector_storage.search(
                query=options.query_text,
                similarity_threshold=options.similarity_threshold,
                limit=options.max_results,
            )

            # 获取实体详情
            entities_with_scores = []
            for entity_id, score in results:
                entity = self.get_entity_by_id(entity_id)
                if entity:
                    if options.include_relations:
                        # 加载关系
                        relations = self.graph_query.get_entity_relations(entity_id)
                        entity.relations = [r.id for r in relations]

                    entities_with_scores.append((entity, score))

            return entities_with_scores
        except Exception as e:
            logger.error(f"语义搜索实体失败: {e}")
            raise APIError(f"语义搜索实体失败: {e}")

    def create_entity(self, entity_data: Dict[str, Any]) -> EntityModel:
        """
        创建新实体

        Args:
            entity_data: 实体数据字典

        Returns:
            创建的实体
        """
        try:
            # 创建实体
            entity = EntityModel.from_dict(entity_data)

            # 存储实体
            self.graph_query.save_entity(entity)

            # 如果有embedding字段，则存储向量
            if entity.embedding:
                self.vector_storage.add_entity(
                    entity_id=entity.id,
                    embedding=entity.embedding,
                    metadata={"entity_type": entity.entity_type.value, "name": entity.name},
                )

            return entity
        except Exception as e:
            logger.error(f"创建实体失败: {e}")
            raise APIError(f"创建实体失败: {e}")

    def update_entity(self, entity_id: str, update_data: Dict[str, Any]) -> EntityModel:
        """
        更新实体

        Args:
            entity_id: 实体ID
            update_data: 更新数据

        Returns:
            更新后的实体
        """
        try:
            # 获取现有实体
            entity = self.get_entity_by_id(entity_id)
            if not entity:
                raise APIError(f"实体 {entity_id} 不存在", error_code=404)

            # 更新字段
            if "name" in update_data:
                entity.name = update_data["name"]

            if "description" in update_data:
                entity.description = update_data["description"]

            if "attributes" in update_data and isinstance(update_data["attributes"], dict):
                for name, attr_data in update_data["attributes"].items():
                    if isinstance(attr_data, dict):
                        entity.attributes[name] = EntityAttribute.from_dict(attr_data)
                    else:
                        # 简单属性，自动推断类型
                        value = attr_data
                        data_type = "string"
                        if isinstance(value, bool):
                            data_type = "boolean"
                        elif isinstance(value, (int, float)):
                            data_type = "number"
                        elif isinstance(value, (list, dict)):
                            data_type = "object"

                        entity.add_attribute(name, value, data_type)

            # 如果有新的embedding，则更新向量
            if "embedding" in update_data:
                entity.embedding = update_data["embedding"]
                self.vector_storage.update_entity(
                    entity_id=entity.id,
                    embedding=entity.embedding,
                    metadata={"entity_type": entity.entity_type.value, "name": entity.name},
                )

            # 保存更新后的实体
            self.graph_query.save_entity(entity)

            return entity
        except APIError:
            raise
        except Exception as e:
            logger.error(f"更新实体 {entity_id} 失败: {e}")
            raise APIError(f"更新实体失败: {e}")

    def delete_entity(self, entity_id: str) -> bool:
        """
        删除实体

        Args:
            entity_id: 实体ID

        Returns:
            是否成功删除
        """
        try:
            # 删除实体
            success = self.graph_query.delete_entity(entity_id)

            # 删除向量索引中的实体
            self.vector_storage.delete_entity(entity_id)

            return success
        except Exception as e:
            logger.error(f"删除实体 {entity_id} 失败: {e}")
            raise APIError(f"删除实体失败: {e}")

    def get_entity_types(self) -> List[str]:
        """
        获取所有实体类型

        Returns:
            实体类型列表
        """
        return [t.value for t in EntityType]

    def get_entity_schema(self, entity_type: Union[EntityType, str]) -> Optional[List[str]]:
        """
        获取实体类型的模式

        Args:
            entity_type: 实体类型

        Returns:
            属性列表或None
        """
        if isinstance(entity_type, str):
            try:
                entity_type = EntityType(entity_type)
            except Exception:
                return None

        return EntityModel.SCHEMA.get(entity_type)


class RelationQueryAPI:
    """关系查询API"""

    def __init__(self, graph_query: GraphQuery, relation_manager: RelationManager) -> None:
        """
        初始化关系查询API

        Args:
            graph_query: 图查询组件
            relation_manager: 关系管理器
        """
        self.graph_query = graph_query
        self.relation_manager = relation_manager

    def get_relation_by_id(self, relation_id: str) -> Optional[RelationModel]:
        """
        通过ID获取关系

        Args:
            relation_id: 关系ID

        Returns:
            关系对象或None
        """
        try:
            relation = self.relation_manager.get_relation(relation_id)
            return relation
        except Exception as e:
            logger.error(f"获取关系 {relation_id} 失败: {e}")
            return None

    def get_entity_relations(
        self,
        entity_id: str,
        relation_type: Optional[RelationType] = None,
        direction: str = "all",
        include_entities: bool = False,
    ) -> List[RelationModel]:
        """
        获取实体的关系

        Args:
            entity_id: 实体ID
            relation_type: 关系类型(可选)
            direction: 方向("in", "out", "all")
            include_entities: 是否包含关联实体

        Returns:
            关系列表
        """
        try:
            relations = self.graph_query.get_entity_relations(
                entity_id=entity_id, relation_type=relation_type, direction=direction
            )

            if include_entities:
                # 补充实体信息
                entity_ids = set()
                for relation in relations:
                    entity_ids.add(relation.source_id)
                    entity_ids.add(relation.target_id)

                entities = {}
                for eid in entity_ids:
                    entity = self.graph_query.get_entity(eid)
                    if entity:
                        entities[eid] = entity

                # 扩展关系对象，添加实体信息
                for relation in relations:
                    relation.source_entity = entities.get(relation.source_id)
                    relation.target_entity = entities.get(relation.target_id)

            return relations
        except Exception as e:
            logger.error(f"获取实体 {entity_id} 的关系失败: {e}")
            raise APIError(f"获取实体关系失败: {e}")

    def query_relations(self, options: QueryOptions) -> Tuple[List[RelationModel], int]:
        """
        根据条件查询关系

        Args:
            options: 查询选项

        Returns:
            关系列表和总数
        """
        try:
            # 转换过滤条件
            filters = {}
            for condition in options.filters:
                filters[condition.field] = {
                    "operator": condition.operator.value,
                    "value": condition.value,
                }

            # 执行查询
            relations, total = self.relation_manager.query_relations(
                filters=filters, limit=options.pagination.limit, offset=options.pagination.offset
            )

            # 如果需要包含实体
            if options.include_relations:
                entity_ids = set()
                for relation in relations:
                    entity_ids.add(relation.source_id)
                    entity_ids.add(relation.target_id)

                entities = {}
                for eid in entity_ids:
                    entity = self.graph_query.get_entity(eid)
                    if entity:
                        entities[eid] = entity

                # 扩展关系对象，添加实体信息
                for relation in relations:
                    relation.source_entity = entities.get(relation.source_id)
                    relation.target_entity = entities.get(relation.target_id)

            return relations, total
        except Exception as e:
            logger.error(f"查询关系失败: {e}")
            raise APIError(f"查询关系失败: {e}")

    def create_relation(self, relation_data: Dict[str, Any]) -> RelationModel:
        """
        创建新关系

        Args:
            relation_data: 关系数据字典

        Returns:
            创建的关系
        """
        try:
            # 创建关系
            relation = RelationModel.from_dict(relation_data)

            # 存储关系
            self.relation_manager.add_relation(relation)

            # 更新实体的关系引用
            try:
                source_entity = self.graph_query.get_entity(relation.source_id)
                if source_entity:
                    source_entity.add_relation(relation.id)
                    self.graph_query.save_entity(source_entity)

                target_entity = self.graph_query.get_entity(relation.target_id)
                if target_entity:
                    target_entity.add_relation(relation.id)
                    self.graph_query.save_entity(target_entity)
            except Exception as e:
                logger.warning(f"更新实体的关系引用失败: {e}")

            return relation
        except Exception as e:
            logger.error(f"创建关系失败: {e}")
            raise APIError(f"创建关系失败: {e}")

    def update_relation(self, relation_id: str, update_data: Dict[str, Any]) -> RelationModel:
        """
        更新关系

        Args:
            relation_id: 关系ID
            update_data: 更新数据

        Returns:
            更新后的关系
        """
        try:
            # 获取现有关系
            relation = self.get_relation_by_id(relation_id)
            if not relation:
                raise APIError(f"关系 {relation_id} 不存在", error_code=404)

            # 更新字段
            old_source_id = relation.source_id
            old_target_id = relation.target_id

            if "relation_type" in update_data:
                if isinstance(update_data["relation_type"], str):
                    relation.relation_type = RelationType(update_data["relation_type"])
                else:
                    relation.relation_type = update_data["relation_type"]

            if "source_id" in update_data:
                relation.source_id = update_data["source_id"]

            if "target_id" in update_data:
                relation.target_id = update_data["target_id"]

            if "properties" in update_data and isinstance(update_data["properties"], dict):
                if relation.properties is None:
                    relation.properties = {}
                relation.properties.update(update_data["properties"])

            if "confidence" in update_data:
                relation.confidence = float(update_data["confidence"])

            # 保存更新后的关系
            self.relation_manager.update_relation(relation)

            # 如果源实体或目标实体发生变化，则更新关系引用
            if old_source_id != relation.source_id or old_target_id != relation.target_id:
                try:
                    # 移除旧实体引用
                    if old_source_id != relation.source_id:
                        old_source = self.graph_query.get_entity(old_source_id)
                        if old_source:
                            old_source.remove_relation(relation.id)
                            self.graph_query.save_entity(old_source)

                    if old_target_id != relation.target_id:
                        old_target = self.graph_query.get_entity(old_target_id)
                        if old_target:
                            old_target.remove_relation(relation.id)
                            self.graph_query.save_entity(old_target)

                    # 添加新实体引用
                    if old_source_id != relation.source_id:
                        new_source = self.graph_query.get_entity(relation.source_id)
                        if new_source:
                            new_source.add_relation(relation.id)
                            self.graph_query.save_entity(new_source)

                    if old_target_id != relation.target_id:
                        new_target = self.graph_query.get_entity(relation.target_id)
                        if new_target:
                            new_target.add_relation(relation.id)
                            self.graph_query.save_entity(new_target)
                except Exception as e:
                    logger.warning(f"更新实体的关系引用失败: {e}")

            return relation
        except APIError:
            raise
        except Exception as e:
            logger.error(f"更新关系 {relation_id} 失败: {e}")
            raise APIError(f"更新关系失败: {e}")

    def delete_relation(self, relation_id: str) -> bool:
        """
        删除关系

        Args:
            relation_id: 关系ID

        Returns:
            是否成功删除
        """
        try:
            # 获取关系信息，用于更新实体引用
            relation = self.get_relation_by_id(relation_id)
            if relation:
                # 删除实体的关系引用
                try:
                    source_entity = self.graph_query.get_entity(relation.source_id)
                    if source_entity:
                        source_entity.remove_relation(relation_id)
                        self.graph_query.save_entity(source_entity)

                    target_entity = self.graph_query.get_entity(relation.target_id)
                    if target_entity:
                        target_entity.remove_relation(relation_id)
                        self.graph_query.save_entity(target_entity)
                except Exception as e:
                    logger.warning(f"更新实体的关系引用失败: {e}")

            # 删除关系
            success = self.relation_manager.delete_relation(relation_id)
            return success
        except Exception as e:
            logger.error(f"删除关系 {relation_id} 失败: {e}")
            raise APIError(f"删除关系失败: {e}")

    def get_relation_types(self) -> List[str]:
        """
        获取所有关系类型

        Returns:
            关系类型列表
        """
        return [t.value for t in RelationType]


class InferenceQueryAPI:
    """推理查询API"""

    def __init__(self, inference_engine: InferenceEngine) -> None:
        """
        初始化推理查询API

        Args:
            inference_engine: 推理引擎
        """
        self.inference_engine = inference_engine

    def infer_relations(self, entity_id: str) -> List[InferenceResult]:
        """
        推理实体的关系

        Args:
            entity_id: 实体ID

        Returns:
            推理结果列表
        """
        try:
            return self.inference_engine.infer_new_relations(entity_id)
        except Exception as e:
            logger.error(f"推理实体 {entity_id} 的关系失败: {e}")
            raise APIError(f"推理关系失败: {e}")

    def apply_rules(self, entity_id: str) -> List[InferenceResult]:
        """
        对实体应用规则

        Args:
            entity_id: 实体ID

        Returns:
            推理结果列表
        """
        try:
            return self.inference_engine.apply_rules(entity_id)
        except Exception as e:
            logger.error(f"对实体 {entity_id} 应用规则失败: {e}")
            raise APIError(f"应用规则失败: {e}")

    def find_cross_domain_connections(self, entity_id: str) -> InferenceResult:
        """
        查找实体的跨领域连接

        Args:
            entity_id: 实体ID

        Returns:
            推理结果
        """
        try:
            return self.inference_engine.find_cross_domain_connections(entity_id)
        except Exception as e:
            logger.error(f"查找实体 {entity_id} 的跨领域连接失败: {e}")
            raise APIError(f"查找跨领域连接失败: {e}")

    def explain_inference(self, inference_id: str) -> Dict[str, Any]:
        """
        解释推理结果

        Args:
            inference_id: 推理结果ID

        Returns:
            解释详情
        """
        try:
            explanation = self.inference_engine.explain_inference(inference_id)
            if explanation:
                return explanation
            raise APIError(f"推理结果 {inference_id} 不存在", error_code=404)
        except APIError:
            raise
        except Exception as e:
            logger.error(f"解释推理结果 {inference_id} 失败: {e}")
            raise APIError(f"解释推理结果失败: {e}")

    def get_inference_types(self) -> List[str]:
        """
        获取所有推理类型

        Returns:
            推理类型列表
        """
        return [t.value for t in InferenceType]


class KnowledgeGraphAPI:
    """知识图谱统一API"""

    def __init__(self, config: Dict[str, Any]) -> None:
        """
        初始化知识图谱API

        Args:
            config: 配置字典
        """
        # 创建关系管理器
        relation_config = config.get("relation_manager", {})
        storage_type_str = relation_config.get("storage_type", "memory")
        storage_path = relation_config.get("storage_path", "./data/relations")
        graph_db_config = relation_config.get("graph_db_config", {})

        # 确定存储类型
        storage_type = RelationStorage.MEMORY
        if storage_type_str == "json":
            storage_type = RelationStorage.JSON
        elif storage_type_str == "graph_db":
            storage_type = RelationStorage.GRAPH_DB

        # 创建关系管理器
        relation_manager = RelationManager(
            storage_type=storage_type, storage_path=storage_path, graph_db_config=graph_db_config
        )

        # 创建向量存储管理器
        vector_config = config.get("vector_storage", {})
        vector_storage = VectorStorageManager(config=vector_config)

        # 创建图查询
        graph_query = GraphQuery(relation_manager=relation_manager, vector_storage=vector_storage)

        # 创建推理引擎
        inference_engine = InferenceEngine(
            relation_manager=relation_manager,
            graph_query=graph_query,
            vector_storage=vector_storage,
            config=config.get("inference_engine", {}),
        )

        # 创建API组件
        self.entity_api = EntityQueryAPI(graph_query=graph_query, vector_storage=vector_storage)

        self.relation_api = RelationQueryAPI(
            graph_query=graph_query, relation_manager=relation_manager
        )

        self.inference_api = InferenceQueryAPI(inference_engine=inference_engine)

        # 存储组件引用
        self.graph_query = graph_query
        self.relation_manager = relation_manager
        self.vector_storage = vector_storage
        self.inference_engine = inference_engine

        logger.info("知识图谱API初始化完成")

    def close(self) -> None:
        """关闭API和相关资源"""
        try:
            if hasattr(self, "inference_engine"):
                self.inference_engine.close()

            if hasattr(self, "vector_storage"):
                self.vector_storage.close()

            if hasattr(self, "relation_manager"):
                self.relation_manager.close()

            logger.info("知识图谱API已关闭")
        except Exception as e:
            logger.error(f"关闭知识图谱API时出错: {e}")

    def search(
        self,
        query: str,
        entity_type: Optional[Union[EntityType, str]] = None,
        semantic: bool = True,
        limit: int = 20,
    ) -> List[Dict[str, Any]]:
        """
        统一搜索接口

        Args:
            query: 查询字符串
            entity_type: 实体类型(可选)
            semantic: 是否使用语义搜索
            limit: 最大结果数

        Returns:
            结果列表
        """
        try:
            results = []

            if semantic:
                # 语义搜索
                semantic_options = SemanticSearchOptions(
                    query_text=query, max_results=limit, include_relations=True
                )

                semantic_results = self.entity_api.semantic_search(semantic_options)

                for entity, score in semantic_results:
                    if entity_type and (
                        (isinstance(entity_type, EntityType) and entity.entity_type != entity_type)
                        or (
                            isinstance(entity_type, str) and entity.entity_type.value != entity_type
                        )
                    ):
                        continue

                    results.append(
                        {"entity": entity.to_dict(), "score": score, "source": "semantic"}
                    )
            else:
                # 文本搜索
                entities = self.entity_api.search_entities_by_text(
                    search_text=query, entity_type=entity_type, limit=limit
                )

                for entity in entities:
                    results.append({"entity": entity.to_dict(), "score": 1.0, "source": "text"})

            return results
        except Exception as e:
            logger.error(f"统一搜索失败: {e}")
            raise APIError(f"搜索失败: {e}")

    def get_metadata(self) -> Dict[str, Any]:
        """
        获取知识图谱元数据

        Returns:
            元数据字典
        """
        try:
            # 获取统计信息
            stats = {
                "entity_count": 0,
                "relation_count": 0,
                "entity_types": {},
                "relation_types": {},
            }

            # 获取实体类型和关系类型
            entity_types = self.entity_api.get_entity_types()
            relation_types = self.relation_api.get_relation_types()

            # 获取实体和关系数量
            try:
                # 可能需要根据存储类型不同采用不同方式获取
                stats["entity_count"] = self.graph_query.count_entities()
                stats["relation_count"] = self.relation_manager.count_relations()

                # 统计各类型的数量
                for et in entity_types:
                    options = QueryOptions()
                    options.filters.append(
                        FilterCondition(
                            field="entity_type", operator=FilterOperator.EQUALS, value=et
                        )
                    )
                    count = self.graph_query.count_entities(entity_type=et)
                    stats["entity_types"][et] = count

                for rt in relation_types:
                    options = QueryOptions()
                    options.filters.append(
                        FilterCondition(
                            field="relation_type", operator=FilterOperator.EQUALS, value=rt
                        )
                    )
                    _, count = self.relation_api.query_relations(options)
                    stats["relation_types"][rt] = count
            except Exception as e:
                logger.warning(f"获取统计信息失败: {e}")

            return {
                "entity_types": entity_types,
                "relation_types": relation_types,
                "stats": stats,
                "storage_info": {
                    "relation_storage": self.relation_manager.storage_type.value,
                    "vector_storage": self.vector_storage.get_info(),
                },
            }
        except Exception as e:
            logger.error(f"获取知识图谱元数据失败: {e}")
            raise APIError(f"获取元数据失败: {e}")
