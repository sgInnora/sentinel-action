"""
向量数据库与现有系统的完整集成
-------------------------------

提供知识图谱系统与向量数据库的完整集成，支持实体和关系的向量化存储、检索和语义查询。
"""

import datetime
import json
import logging
import os
import time
import uuid
from functools import lru_cache
from typing import Any, Dict, Generic, List, Optional, Set, Tuple, TypeVar, Union, cast

import numpy as np

from ..entity_model import Entity, EntityType, Relationship
from ..entity_model import RelationshipType as RelationType
from ..graph_query import KnowledgeGraphQuery as GraphQuery
from .vector_integration import GraphVectorIntegration, VectorDBAdapter


try:
    from ..extraction_engine import EntityExtraction
except ImportError:
    EntityExtraction = None  # 模块已删除，类型注解降级

# 配置日志
logger = logging.getLogger(__name__)


class VectorDBIntegration:
    """向量数据库集成类"""

    def __init__(
        self,
        vector_integration: GraphVectorIntegration,
        graph_query: Optional[GraphQuery] = None,
        entity_extractor: Optional[EntityExtraction] = None,
        config: Dict[str, Any] = None,
    ):
        """
        初始化向量数据库集成

        Args:
            vector_integration: 图谱向量集成
            graph_query: 图查询
            entity_extractor: 实体提取器
            config: 配置参数
        """
        self.vector_integration = vector_integration
        self.graph_query = graph_query
        self.entity_extractor = entity_extractor
        self.config = config or {}

        # 缓存设置
        self.cache_ttl = self.config.get("cache_ttl", 3600)  # 默认缓存1小时
        self.cache_size = self.config.get("cache_size", 128)  # 默认缓存128项

        # 初始化统计指标
        self.metrics = {
            "entities_vectorized": 0,
            "relationships_vectorized": 0,
            "vector_queries": 0,
            "cache_hits": 0,
            "cache_misses": 0,
            "total_processing_time": 0,
            "started_at": datetime.datetime.now().isoformat(),
        }

        logger.info("向量数据库集成已初始化")

    def integrate_entity(self, entity: Entity) -> bool:
        """
        将实体集成到向量数据库

        Args:
            entity: 实体对象

        Returns:
            是否成功集成
        """
        start_time = time.time()

        try:
            # 将实体存储到向量数据库
            success = self.vector_integration.store_entity_vector(entity)

            if success:
                self.metrics["entities_vectorized"] += 1
                logger.info(f"实体 {entity.id} ({entity.name}) 已集成到向量数据库")
            else:
                logger.warning(f"实体 {entity.id} ({entity.name}) 集成到向量数据库失败")

            # 更新处理时间
            self.metrics["total_processing_time"] += time.time() - start_time

            return success

        except Exception as e:
            logger.error(f"集成实体到向量数据库时出错: {e}")
            self.metrics["total_processing_time"] += time.time() - start_time
            return False

    def integrate_relationship(self, relationship: Relationship) -> bool:
        """
        将关系集成到向量数据库

        Args:
            relationship: 关系对象

        Returns:
            是否成功集成
        """
        start_time = time.time()

        try:
            # 将关系存储到向量数据库
            success = self.vector_integration.store_relationship_vector(relationship)

            if success:
                self.metrics["relationships_vectorized"] += 1
                logger.info(
                    f"关系 {relationship.id} ({relationship.relationship_type.value}) 已集成到向量数据库"
                )
            else:
                logger.warning(
                    f"关系 {relationship.id} ({relationship.relationship_type.value}) 集成到向量数据库失败"
                )

            # 更新处理时间
            self.metrics["total_processing_time"] += time.time() - start_time

            return success

        except Exception as e:
            logger.error(f"集成关系到向量数据库时出错: {e}")
            self.metrics["total_processing_time"] += time.time() - start_time
            return False

    def integrate_batch(
        self, entities: List[Entity], relationships: List[Relationship]
    ) -> Tuple[int, int]:
        """
        批量集成实体和关系到向量数据库

        Args:
            entities: 实体列表
            relationships: 关系列表

        Returns:
            成功集成的实体数和关系数的元组
        """
        start_time = time.time()

        entity_count = 0
        relationship_count = 0

        try:
            # 批量集成实体
            for entity in entities:
                if self.integrate_entity(entity):
                    entity_count += 1

            # 批量集成关系
            for relationship in relationships:
                if self.integrate_relationship(relationship):
                    relationship_count += 1

            logger.info(f"批量集成完成: {entity_count} 个实体, {relationship_count} 个关系")

            # 更新处理时间
            self.metrics["total_processing_time"] += time.time() - start_time

            return entity_count, relationship_count

        except Exception as e:
            logger.error(f"批量集成到向量数据库时出错: {e}")
            self.metrics["total_processing_time"] += time.time() - start_time
            return entity_count, relationship_count

    @lru_cache(maxsize=128)
    def semantic_search(
        self, query: str, entity_types: Optional[List[EntityType]] = None, limit: int = 10
    ) -> List[Tuple[Entity, float]]:
        """
        语义搜索实体

        Args:
            query: 查询字符串
            entity_types: 实体类型列表
            limit: 结果数量限制

        Returns:
            实体和相似度的元组列表
        """
        start_time = time.time()
        self.metrics["vector_queries"] += 1

        try:
            # 将查询转换为向量
            query_vector = self.vector_integration.vector_db.text_to_vector(query)

            # 查找相似实体
            similar_entities = self.vector_integration.find_similar_entities(
                query_vector,
                entity_types[0] if entity_types and len(entity_types) > 0 else None,
                limit,
            )

            logger.info(f"语义搜索 '{query}' 找到 {len(similar_entities)} 个结果")

            # 更新处理时间
            self.metrics["total_processing_time"] += time.time() - start_time

            return similar_entities

        except Exception as e:
            logger.error(f"语义搜索时出错: {e}")
            self.metrics["total_processing_time"] += time.time() - start_time
            return []

    def hybrid_search(
        self,
        query: str,
        keyword_filters: Optional[Dict[str, Any]] = None,
        entity_types: Optional[List[EntityType]] = None,
        limit: int = 10,
    ) -> List[Tuple[Entity, float]]:
        """
        混合搜索（结合语义搜索和关键词过滤）

        Args:
            query: 查询字符串
            keyword_filters: 关键词过滤条件
            entity_types: 实体类型列表
            limit: 结果数量限制

        Returns:
            实体和相似度的元组列表
        """
        start_time = time.time()

        try:
            # 语义搜索结果
            semantic_results = self.semantic_search(query, entity_types, limit * 2)

            # 如果没有关键词过滤，直接返回语义搜索结果
            if not keyword_filters:
                # 更新处理时间
                self.metrics["total_processing_time"] += time.time() - start_time
                return semantic_results[:limit]

            # 根据关键词过滤
            filtered_results = []

            for entity, score in semantic_results:
                # 检查是否满足过滤条件
                match = True

                for key, value in keyword_filters.items():
                    if key == "name" and value and value.lower() not in entity.name.lower():
                        match = False
                        break

                    if key == "entity_type" and value and entity.entity_type != value:
                        match = False
                        break

                    if key in entity.properties:
                        prop_value = entity.properties[key]

                        if isinstance(value, list):
                            # 列表值，检查是否包含任一值
                            if not isinstance(prop_value, list) and prop_value not in value:
                                match = False
                                break
                            elif isinstance(prop_value, list) and not any(
                                v in value for v in prop_value
                            ):
                                match = False
                                break
                        else:
                            # 单一值，检查是否相等
                            if prop_value != value:
                                match = False
                                break

                if match:
                    filtered_results.append((entity, score))

                    # 如果已达到限制数量，停止过滤
                    if len(filtered_results) >= limit:
                        break

            logger.info(f"混合搜索 '{query}' 找到 {len(filtered_results)} 个结果")

            # 更新处理时间
            self.metrics["total_processing_time"] += time.time() - start_time

            return filtered_results

        except Exception as e:
            logger.error(f"混合搜索时出错: {e}")
            self.metrics["total_processing_time"] += time.time() - start_time
            return []

    def find_similar_entities(self, entity: Entity, limit: int = 10) -> List[Tuple[Entity, float]]:
        """
        查找与给定实体相似的实体

        Args:
            entity: 实体对象
            limit: 结果数量限制

        Returns:
            实体和相似度的元组列表
        """
        start_time = time.time()

        try:
            # 查找相似实体
            similar_entities = self.vector_integration.find_similar_entities(
                entity,
                entity.entity_type,
                limit + 1,  # 额外获取一个，因为可能包含自身
            )

            # 排除自身
            similar_entities = [(e, s) for e, s in similar_entities if e.id != entity.id]

            logger.info(
                f"找到 {len(similar_entities)} 个与实体 {entity.id} ({entity.name}) 相似的实体"
            )

            # 更新处理时间
            self.metrics["total_processing_time"] += time.time() - start_time

            return similar_entities[:limit]

        except Exception as e:
            logger.error(f"查找相似实体时出错: {e}")
            self.metrics["total_processing_time"] += time.time() - start_time
            return []

    def extract_and_integrate_entities(self, text: str) -> List[Entity]:
        """
        从文本提取并集成实体到向量数据库

        Args:
            text: 文本

        Returns:
            提取的实体列表
        """
        start_time = time.time()

        try:
            if not self.entity_extractor:
                logger.warning("实体提取器未初始化，无法提取实体")
                return []

            # 提取实体
            entities = self.entity_extractor.extract_entities(text)

            # 集成到向量数据库
            for entity in entities:
                self.integrate_entity(entity)

            logger.info(f"从文本提取并集成了 {len(entities)} 个实体")

            # 更新处理时间
            self.metrics["total_processing_time"] += time.time() - start_time

            return entities

        except Exception as e:
            logger.error(f"提取并集成实体时出错: {e}")
            self.metrics["total_processing_time"] += time.time() - start_time
            return []

    def update_system_from_vector_db(
        self, query: str, threshold: float = 0.7
    ) -> Tuple[List[Entity], List[Relationship]]:
        """
        从向量数据库更新知识图谱系统

        Args:
            query: 查询字符串
            threshold: 相似度阈值

        Returns:
            新添加的实体和关系列表
        """
        start_time = time.time()

        try:
            # 从向量数据库更新图谱
            entities, relationships = self.vector_integration.update_graph_from_vectors(
                query, threshold
            )

            logger.info(f"从向量数据库更新了 {len(entities)} 个实体和 {len(relationships)} 个关系")

            # 更新处理时间
            self.metrics["total_processing_time"] += time.time() - start_time

            return entities, relationships

        except Exception as e:
            logger.error(f"从向量数据库更新系统时出错: {e}")
            self.metrics["total_processing_time"] += time.time() - start_time
            return [], []

    def get_metrics(self) -> Dict[str, Any]:
        """
        获取统计指标

        Returns:
            统计指标
        """
        # 计算查询缓存命中率
        total_queries = self.metrics["cache_hits"] + self.metrics["cache_misses"]
        cache_hit_ratio = self.metrics["cache_hits"] / total_queries if total_queries > 0 else 0

        # 更新统计信息
        current_metrics = self.metrics.copy()
        current_metrics["cache_hit_ratio"] = round(cache_hit_ratio * 100, 2)
        current_metrics["current_time"] = datetime.datetime.now().isoformat()

        return current_metrics

    def clear_cache(self) -> None:
        """清除缓存"""
        self.semantic_search.cache_clear()
        logger.info("向量数据库集成缓存已清除")

    def refresh_vectors(self, entity_ids: Optional[List[str]] = None) -> int:
        """
        刷新实体向量

        Args:
            entity_ids: 实体ID列表，为None时刷新所有实体

        Returns:
            刷新的实体数量
        """
        start_time = time.time()

        try:
            if not entity_ids and not self.graph_query:
                logger.warning("未提供实体ID且图查询未初始化，无法刷新向量")
                return 0

            # 获取需要刷新的实体
            entities_to_refresh = []

            if entity_ids:
                # 按ID批量获取 — 依赖graph_query扩展(暂跳过)
                if self.graph_query:
                    pass
            else:
                # 全量获取 — 待分页接口就绪后实现
                pass

            # 刷新向量
            refresh_count = 0

            for entity in entities_to_refresh:
                if self.integrate_entity(entity):
                    refresh_count += 1

            logger.info(f"刷新了 {refresh_count} 个实体的向量")

            # 更新处理时间
            self.metrics["total_processing_time"] += time.time() - start_time

            return refresh_count

        except Exception as e:
            logger.error(f"刷新实体向量时出错: {e}")
            self.metrics["total_processing_time"] += time.time() - start_time
            return 0

    def close(self) -> None:
        """关闭向量数据库集成"""
        # 关闭向量集成
        if self.vector_integration:
            self.vector_integration.close()

        logger.info("向量数据库集成已关闭")
