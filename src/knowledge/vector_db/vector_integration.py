"""
向量数据库集成模块
提供知识图谱与向量数据库的集成功能，支持知识图谱节点的语义检索和向量化表示。
"""

import datetime
import json
import logging
import os
import time
import uuid
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import chromadb
import numpy as np
from chromadb.config import Settings
from chromadb.utils import embedding_functions

from ..knowledge_graph.entity_model import Entity, EntityType, Relationship, RelationshipType
from ..knowledge_graph.graph_query import KnowledgeGraphQuery
from ..knowledge_graph.graph_store import KnowledgeGraphStore


logger = logging.getLogger(__name__)


class VectorDBIntegration:
    """知识图谱与向量数据库集成功能"""

    def __init__(
        self,
        graph_store: KnowledgeGraphStore,
        vector_db_path: str = "./vector_db",
        embedding_function: Optional[Callable] = None,
        collection_name: str = "knowledge_graph",
    ):
        """
        初始化向量数据库集成

        Args:
            graph_store: 知识图谱存储
            vector_db_path: 向量数据库存储路径
            embedding_function: 嵌入函数，None时使用默认
            collection_name: 集合名称
        """
        self.graph_store = graph_store
        self.vector_db_path = vector_db_path
        self.collection_name = collection_name

        # 创建向量数据库存储路径
        os.makedirs(vector_db_path, exist_ok=True)

        # 初始化向量数据库客户端
        self.chroma_client = chromadb.PersistentClient(
            path=vector_db_path, settings=Settings(allow_reset=True)
        )

        # 设置嵌入函数
        if embedding_function:
            self.embedding_function = embedding_function
        else:
            # 默认使用OpenAI嵌入
            self.embedding_function = embedding_functions.OpenAIEmbeddingFunction(
                api_key=os.environ.get("OPENAI_API_KEY", ""), model_name="text-embedding-ada-002"
            )

        # 获取或创建集合
        try:
            self.collection = self.chroma_client.get_collection(name=collection_name)
        except ValueError:
            self.collection = self.chroma_client.create_collection(
                name=collection_name, embedding_function=self.embedding_function
            )

        logger.info(f"初始化向量数据库集成，路径: {vector_db_path}, 集合: {collection_name}")

    def _create_entity_document(self, entity: Entity) -> str:
        """
        从实体创建文本文档

        Args:
            entity: 实体对象

        Returns:
            文本文档
        """
        # 创建文本
        doc_parts = []
        doc_parts.append(f"Name: {entity.name}")
        doc_parts.append(f"Type: {entity.entity_type.value}")

        # 添加属性
        for key, value in entity.properties.items():
            if isinstance(value, (str, int, float, bool)):
                doc_parts.append(f"{key}: {value}")

        # 获取相关实体
        related_entities = self.graph_store.find_related_entities(entity.id, direction="both")
        if related_entities:
            doc_parts.append("Related Entities:")
            for related in related_entities[:10]:  # 限制数量
                doc_parts.append(f"- {related.name} ({related.entity_type.value})")

        return "\n".join(doc_parts)

    def _create_relationship_document(self, relationship: Relationship) -> str:
        """
        从关系创建文本文档

        Args:
            relationship: 关系对象

        Returns:
            文本文档
        """
        # 获取源实体和目标实体
        source_entity = self.graph_store.get_entity(relationship.source_id)
        target_entity = self.graph_store.get_entity(relationship.target_id)

        if not source_entity or not target_entity:
            return ""

        # 创建文本
        doc_parts = []
        doc_parts.append(f"Relationship Type: {relationship.relationship_type.value}")
        doc_parts.append(f"Source: {source_entity.name} ({source_entity.entity_type.value})")
        doc_parts.append(f"Target: {target_entity.name} ({target_entity.entity_type.value})")

        # 添加属性
        for key, value in relationship.properties.items():
            if isinstance(value, (str, int, float, bool)):
                doc_parts.append(f"{key}: {value}")

        return "\n".join(doc_parts)

    def index_all_entities(self, batch_size: int = 100) -> Dict[str, int]:
        """
        索引所有实体

        Args:
            batch_size: 批处理大小

        Returns:
            索引统计
        """
        # 获取所有实体
        all_entities = list(self.graph_store.find_entities())
        total = len(all_entities)
        logger.info(f"开始索引 {total} 个实体")

        # 分批处理
        processed = 0
        stats = {"total": total, "indexed": 0, "failed": 0, "time_taken": 0}

        start_time = time.time()

        for i in range(0, total, batch_size):
            batch = all_entities[i : i + batch_size]

            # 准备批数据
            ids = []
            documents = []
            metadatas = []

            for entity in batch:
                try:
                    # 创建文档
                    document = self._create_entity_document(entity)

                    # 跳过空文档
                    if not document:
                        stats["failed"] += 1
                        continue

                    # 准备元数据
                    metadata = {
                        "id": entity.id,
                        "name": entity.name,
                        "type": entity.entity_type.value,
                        "entity_type": "entity",
                        "created_at": entity.created_at.isoformat(),
                    }

                    # 添加到批数据
                    ids.append(f"entity_{entity.id}")
                    documents.append(document)
                    metadatas.append(metadata)

                    stats["indexed"] += 1
                except Exception as e:
                    logger.error(f"索引实体时出错: {e}")
                    stats["failed"] += 1

            # 添加到向量数据库
            if ids:
                try:
                    self.collection.add(ids=ids, documents=documents, metadatas=metadatas)
                except Exception as e:
                    logger.error(f"添加到向量数据库时出错: {e}")
                    stats["failed"] += len(ids)
                    stats["indexed"] -= len(ids)

            processed += len(batch)
            logger.info(f"已处理 {processed}/{total} 个实体")

        stats["time_taken"] = time.time() - start_time
        logger.info(f"实体索引完成，耗时 {stats['time_taken']:.2f} 秒")

        return stats

    def index_all_relationships(self, batch_size: int = 100) -> Dict[str, int]:
        """
        索引所有关系

        Args:
            batch_size: 批处理大小

        Returns:
            索引统计
        """
        # 获取所有关系
        all_relationships = list(self.graph_store.find_relationships())
        total = len(all_relationships)
        logger.info(f"开始索引 {total} 个关系")

        # 分批处理
        processed = 0
        stats = {"total": total, "indexed": 0, "failed": 0, "time_taken": 0}

        start_time = time.time()

        for i in range(0, total, batch_size):
            batch = all_relationships[i : i + batch_size]

            # 准备批数据
            ids = []
            documents = []
            metadatas = []

            for relationship in batch:
                try:
                    # 创建文档
                    document = self._create_relationship_document(relationship)

                    # 跳过空文档
                    if not document:
                        stats["failed"] += 1
                        continue

                    # 获取源实体和目标实体
                    source_entity = self.graph_store.get_entity(relationship.source_id)
                    target_entity = self.graph_store.get_entity(relationship.target_id)

                    if not source_entity or not target_entity:
                        stats["failed"] += 1
                        continue

                    # 准备元数据
                    metadata = {
                        "id": relationship.id,
                        "type": relationship.relationship_type.value,
                        "entity_type": "relationship",
                        "source_id": relationship.source_id,
                        "source_name": source_entity.name,
                        "source_type": source_entity.entity_type.value,
                        "target_id": relationship.target_id,
                        "target_name": target_entity.name,
                        "target_type": target_entity.entity_type.value,
                        "created_at": relationship.created_at.isoformat(),
                    }

                    # 添加到批数据
                    ids.append(f"relationship_{relationship.id}")
                    documents.append(document)
                    metadatas.append(metadata)

                    stats["indexed"] += 1
                except Exception as e:
                    logger.error(f"索引关系时出错: {e}")
                    stats["failed"] += 1

            # 添加到向量数据库
            if ids:
                try:
                    self.collection.add(ids=ids, documents=documents, metadatas=metadatas)
                except Exception as e:
                    logger.error(f"添加到向量数据库时出错: {e}")
                    stats["failed"] += len(ids)
                    stats["indexed"] -= len(ids)

            processed += len(batch)
            logger.info(f"已处理 {processed}/{total} 个关系")

        stats["time_taken"] = time.time() - start_time
        logger.info(f"关系索引完成，耗时 {stats['time_taken']:.2f} 秒")

        return stats

    def semantic_search(
        self,
        query: str,
        n_results: int = 10,
        entity_types: Optional[List[EntityType]] = None,
        include_relationships: bool = True,
    ) -> List[Dict[str, Any]]:
        """
        语义搜索

        Args:
            query: 搜索查询
            n_results: 结果数量
            entity_types: 实体类型限制，None表示无限制
            include_relationships: 是否包含关系

        Returns:
            搜索结果列表
        """
        # 构建查询过滤器
        where_clause = {}

        if entity_types:
            # 构建实体类型限制
            entity_type_values = [et.value for et in entity_types]
            where_clause["type"] = {"$in": entity_type_values}
            where_clause["entity_type"] = "entity"

        if not include_relationships:
            where_clause["entity_type"] = "entity"

        # 执行搜索
        try:
            results = self.collection.query(
                query_texts=[query],
                n_results=n_results,
                where=where_clause if where_clause else None,
            )
        except Exception as e:
            logger.error(f"执行语义搜索时出错: {e}")
            return []

        # 解析结果
        parsed_results = []

        if not results or "ids" not in results or not results["ids"]:
            return []

        for i, result_id in enumerate(results["ids"][0]):
            try:
                # 获取元数据和距离
                metadata = results["metadatas"][0][i]
                distance = results["distances"][0][i] if "distances" in results else None

                # 分离ID前缀和实际ID
                id_parts = result_id.split("_", 1)
                if len(id_parts) != 2:
                    continue

                prefix, entity_id = id_parts

                # 根据前缀获取不同类型的实体
                if prefix == "entity":
                    entity = self.graph_store.get_entity(entity_id)

                    if entity:
                        parsed_results.append(
                            {
                                "id": entity.id,
                                "name": entity.name,
                                "type": entity.entity_type.value,
                                "entity_type": "entity",
                                "properties": entity.properties,
                                "relevance": (
                                    1.0 - (distance or 0) if distance is not None else None
                                ),
                            }
                        )
                elif prefix == "relationship" and include_relationships:
                    relationship = self.graph_store.get_relationship(entity_id)

                    if relationship:
                        # 获取源实体和目标实体
                        source_entity = self.graph_store.get_entity(relationship.source_id)
                        target_entity = self.graph_store.get_entity(relationship.target_id)

                        if source_entity and target_entity:
                            parsed_results.append(
                                {
                                    "id": relationship.id,
                                    "type": relationship.relationship_type.value,
                                    "entity_type": "relationship",
                                    "properties": relationship.properties,
                                    "source": {
                                        "id": source_entity.id,
                                        "name": source_entity.name,
                                        "type": source_entity.entity_type.value,
                                    },
                                    "target": {
                                        "id": target_entity.id,
                                        "name": target_entity.name,
                                        "type": target_entity.entity_type.value,
                                    },
                                    "relevance": (
                                        1.0 - (distance or 0) if distance is not None else None
                                    ),
                                }
                            )
            except Exception as e:
                logger.error(f"解析搜索结果时出错: {e}")
                continue

        return parsed_results

    def hybrid_search(
        self, query: str, n_results: int = 10, entity_types: Optional[List[EntityType]] = None
    ) -> List[Dict[str, Any]]:
        """
        混合搜索（语义 + 图结构）

        Args:
            query: 搜索查询
            n_results: 结果数量
            entity_types: 实体类型限制，None表示无限制

        Returns:
            搜索结果列表
        """
        # 执行语义搜索
        semantic_results = self.semantic_search(
            query=query,
            n_results=n_results * 2,  # 扩大初始结果集
            entity_types=entity_types,
            include_relationships=False,  # 只关注实体
        )

        if not semantic_results:
            return []

        # 提取实体ID
        entity_ids = [r["id"] for r in semantic_results if r["entity_type"] == "entity"]

        if not entity_ids:
            return []

        # 创建图查询器
        graph_query = KnowledgeGraphQuery(self.graph_store)

        # 扩展相关实体
        expanded_entities = set(entity_ids)
        entity_scores = {e["id"]: e["relevance"] for e in semantic_results if "relevance" in e}

        # 对每个语义搜索结果，找到相关实体
        for entity_id in entity_ids:
            # 获取邻居实体
            neighborhood = graph_query.find_entity_neighborhood(
                entity_id=entity_id, depth=1, max_nodes=10, filters=None
            )

            # 添加邻居实体
            for node in neighborhood.get("nodes", []):
                if node["id"] not in expanded_entities:
                    expanded_entities.add(node["id"])

                    # 分配得分（基于原始实体的得分）
                    base_score = entity_scores.get(entity_id, 0.5)
                    entity_scores[node["id"]] = base_score * 0.8  # 降低相关实体的分数

        # 获取所有扩展实体
        results = []

        for entity_id in expanded_entities:
            entity = self.graph_store.get_entity(entity_id)

            if entity:
                # 判断是否符合类型限制
                if entity_types and entity.entity_type not in entity_types:
                    continue

                # 计算得分
                score = entity_scores.get(entity_id, 0.4)

                # 添加到结果
                results.append(
                    {
                        "id": entity.id,
                        "name": entity.name,
                        "type": entity.entity_type.value,
                        "entity_type": "entity",
                        "properties": entity.properties,
                        "relevance": score,
                    }
                )

        # 按相关性排序
        results.sort(key=lambda x: x["relevance"], reverse=True)

        return results[:n_results]

    def get_vector_representation(self, entity_id: str) -> Optional[List[float]]:
        """
        获取实体的向量表示

        Args:
            entity_id: 实体ID

        Returns:
            向量表示或None
        """
        try:
            # 查询实体
            results = self.collection.get(ids=[f"entity_{entity_id}"], include=["embeddings"])

            if results and "embeddings" in results and results["embeddings"]:
                return results["embeddings"][0]
        except Exception as e:
            logger.error(f"获取实体向量表示时出错: {e}")

        return None

    def add_entity_to_index(self, entity: Entity) -> bool:
        """
        将单个实体添加到索引

        Args:
            entity: 实体对象

        Returns:
            是否成功
        """
        try:
            # 创建文档
            document = self._create_entity_document(entity)

            # 跳过空文档
            if not document:
                return False

            # 准备元数据
            metadata = {
                "id": entity.id,
                "name": entity.name,
                "type": entity.entity_type.value,
                "entity_type": "entity",
                "created_at": entity.created_at.isoformat(),
            }

            # 添加到向量数据库
            self.collection.add(
                ids=[f"entity_{entity.id}"], documents=[document], metadatas=[metadata]
            )

            return True
        except Exception as e:
            logger.error(f"将实体添加到索引时出错: {e}")
            return False

    def add_relationship_to_index(self, relationship: Relationship) -> bool:
        """
        将单个关系添加到索引

        Args:
            relationship: 关系对象

        Returns:
            是否成功
        """
        try:
            # 创建文档
            document = self._create_relationship_document(relationship)

            # 跳过空文档
            if not document:
                return False

            # 获取源实体和目标实体
            source_entity = self.graph_store.get_entity(relationship.source_id)
            target_entity = self.graph_store.get_entity(relationship.target_id)

            if not source_entity or not target_entity:
                return False

            # 准备元数据
            metadata = {
                "id": relationship.id,
                "type": relationship.relationship_type.value,
                "entity_type": "relationship",
                "source_id": relationship.source_id,
                "source_name": source_entity.name,
                "source_type": source_entity.entity_type.value,
                "target_id": relationship.target_id,
                "target_name": target_entity.name,
                "target_type": target_entity.entity_type.value,
                "created_at": relationship.created_at.isoformat(),
            }

            # 添加到向量数据库
            self.collection.add(
                ids=[f"relationship_{relationship.id}"], documents=[document], metadatas=[metadata]
            )

            return True
        except Exception as e:
            logger.error(f"将关系添加到索引时出错: {e}")
            return False

    def remove_from_index(self, id_prefix: str, entity_id: str) -> bool:
        """
        从索引中移除

        Args:
            id_prefix: ID前缀，'entity'或'relationship'
            entity_id: 实体ID

        Returns:
            是否成功
        """
        try:
            self.collection.delete(ids=[f"{id_prefix}_{entity_id}"])
            return True
        except Exception as e:
            logger.error(f"从索引中移除时出错: {e}")
            return False

    def reset_index(self) -> bool:
        """
        重置索引

        Returns:
            是否成功
        """
        try:
            self.collection.delete(where={})
            return True
        except Exception as e:
            logger.error(f"重置索引时出错: {e}")
            return False

    def close(self) -> None:
        """关闭向量数据库"""
        pass  # ChromaDB 不需要显式关闭
