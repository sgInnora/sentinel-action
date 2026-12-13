#!/usr/bin/env python3
"""
Knowledge Graph AI Connector
---------------------------

Connects knowledge graph system with AI services for enhanced analysis capabilities.
"""

import json
import logging
import os
import time
from dataclasses import dataclass, field
from enum import Enum, auto
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


try:
    from src.infrastructure.ai_clients.core.base import AIService
    from src.infrastructure.ai_clients.services.factory import create_ai_service as AIServiceFactory
    from src.infrastructure.ai_clients.services.knowledge_enhanced_service import (
        KnowledgeEnhancedService,
    )
except ImportError:
    import warnings

    warnings.warn("src.ai 已迁移到 src.infrastructure.ai_clients，部分功能不可用", stacklevel=2)
    AIService = None
    AIServiceFactory = None
    KnowledgeEnhancedService = None
from src.knowledge.knowledge_graph.entity_model import (
    Entity,
    EntityType,
    Relationship,
    RelationshipType,
)
from src.knowledge.knowledge_graph.graph_query import GraphQuery
from src.knowledge.knowledge_graph.graph_store import GraphStore
from src.knowledge.ontology.security_ontology import SecurityEntityType, SecurityRelationshipType
from src.knowledge.rag.rag_manager import RAGConfig, RAGManager
from src.knowledge.retrieval.knowledge_retriever import KnowledgeRetriever
from src.knowledge.vector_db.vector_integration import VectorIntegration


# Configure logging
logger = logging.getLogger(__name__)


class AIQueryType(Enum):
    """AI查询类型"""

    BINARY_ANALYSIS = auto()  # 二进制分析
    VULNERABILITY_DETECTION = auto()  # 漏洞检测
    THREAT_INTELLIGENCE = auto()  # 威胁情报
    MITIGATION_ADVICE = auto()  # 缓解建议
    FRAMEWORK_IDENTIFICATION = auto()  # 框架识别
    CODE_ANALYSIS = auto()  # 代码分析
    GENERAL = auto()  # 通用查询


@dataclass
class AIQueryConfig:
    """AI查询配置"""

    query_type: AIQueryType = AIQueryType.GENERAL
    max_graph_entities: int = 10  # 最大图实体数量
    max_vector_results: int = 5  # 最大向量结果数量
    include_relationships: bool = True  # 是否包含关系
    max_depth: int = 2  # 最大深度
    knowledge_weight: float = 0.7  # 知识权重(vs AI生成权重)
    combine_strategy: str = "prefix"  # 组合策略: prefix, interleave, postfix
    format_output: bool = True  # 是否格式化输出
    entity_types: List[Union[EntityType, SecurityEntityType]] = field(default_factory=list)
    relationship_types: List[Union[RelationshipType, SecurityRelationshipType]] = field(
        default_factory=list
    )
    custom_params: Dict[str, Any] = field(default_factory=dict)


class GraphAIConnector:
    """知识图谱AI连接器，将知识图谱系统与AI服务集成"""

    def __init__(
        self,
        graph_store: GraphStore,
        vector_integration: Optional[VectorIntegration] = None,
        knowledge_retriever: Optional[KnowledgeRetriever] = None,
        rag_manager: Optional[RAGManager] = None,
        ai_service: Optional[AIService] = None,
        provider_name: Optional[str] = None,
        vector_db_path: Optional[str] = None,
        use_knowledge_enhanced: bool = True,
        cache_dir: str = ".ai_knowledge_cache",
    ):
        """
        初始化知识图谱AI连接器

        Args:
            graph_store: 图存储实例
            vector_integration: 向量集成实例
            knowledge_retriever: 知识检索器实例
            rag_manager: RAG管理器实例
            ai_service: AI服务实例
            provider_name: AI提供商名称，如果ai_service未提供
            vector_db_path: 向量数据库路径
            use_knowledge_enhanced: 是否使用知识增强服务
            cache_dir: 缓存目录
        """
        # 初始化图存储
        self.graph_store = graph_store

        # 初始化向量集成
        self.vector_integration = vector_integration

        # 初始化知识检索器
        self.knowledge_retriever = knowledge_retriever

        # 初始化RAG管理器
        self.rag_manager = rag_manager

        # 初始化AI服务
        self.use_knowledge_enhanced = use_knowledge_enhanced

        if ai_service:
            self.ai_service = ai_service
        elif use_knowledge_enhanced:
            # 创建知识增强型AI服务
            self.ai_service = KnowledgeEnhancedService(
                provider_name=provider_name or "openai",
                vector_db_path=vector_db_path,
                use_vector_db=True,
                enable_web_search=True,
            )
            logger.info(f"使用知识增强AI服务 - 模型: {self.ai_service.get_model_name()}")
        else:
            # 创建常规AI服务
            self.ai_service = AIServiceFactory.create_service(provider_name or "openai")
            logger.info(f"使用标准AI服务 - 模型: {self.ai_service.get_model_name()}")

        # 缓存目录
        self.cache_dir = cache_dir
        os.makedirs(cache_dir, exist_ok=True)

        # 统计数据
        self.stats = {"total_queries": 0, "knowledge_enhanced_queries": 0, "cache_hits": 0}

        logger.info("知识图谱AI连接器初始化完成")

    def query_with_knowledge(self, prompt: str, config: Optional[AIQueryConfig] = None) -> str:
        """
        使用知识图谱增强查询

        Args:
            prompt: 用户提示
            config: 查询配置

        Returns:
            增强后的响应
        """
        # 默认配置
        if config is None:
            config = AIQueryConfig()

        # 增加统计
        self.stats["total_queries"] += 1

        # 生成缓存键
        cache_key = self._generate_cache_key(prompt, config)

        # 检查缓存
        cached_response = self._check_cache(cache_key)
        if cached_response:
            self.stats["cache_hits"] += 1
            return cached_response

        # 提取查询实体和关系
        query_entities, query_relationships = self._extract_entities_and_relationships(prompt)

        # 根据查询类型设置实体和关系过滤器
        if not config.entity_types and config.query_type != AIQueryType.GENERAL:
            config.entity_types = self._get_entity_types_for_query_type(config.query_type)

        if not config.relationship_types and config.query_type != AIQueryType.GENERAL:
            config.relationship_types = self._get_relationship_types_for_query_type(
                config.query_type
            )

        # 获取知识图谱子图
        subgraph_entities = self._retrieve_relevant_subgraph(
            query_entities,
            config.entity_types,
            config.relationship_types,
            max_entities=config.max_graph_entities,
            include_relationships=config.include_relationships,
            max_depth=config.max_depth,
        )

        # 获取向量相似度结果
        vector_results = []
        if self.vector_integration:
            vector_results = self._retrieve_vector_results(
                prompt, config.entity_types, config.max_vector_results
            )

        # 如果有RAG管理器，使用它获取上下文
        rag_context = ""
        if self.rag_manager:
            rag_result = self.rag_manager.process_query(prompt)
            rag_context = rag_result.context

        # 构建增强提示
        enhanced_prompt = self._build_enhanced_prompt(
            prompt, subgraph_entities, vector_results, rag_context, config
        )

        # 使用AI服务生成响应
        if isinstance(self.ai_service, KnowledgeEnhancedService) and self.use_knowledge_enhanced:
            # 知识增强服务可以使用其内部检索机制
            response = self.ai_service.generate_response(
                prompt=enhanced_prompt,
                enhance_with_knowledge=False,  # 我们已经手动增强了
                **config.custom_params,
            )
            self.stats["knowledge_enhanced_queries"] += 1
        else:
            # 使用标准AI服务
            response = self.ai_service.generate_response(
                prompt=enhanced_prompt, **config.custom_params
            )

        # 缓存响应
        self._cache_response(cache_key, response)

        return response

    def analyze_with_knowledge_graph(
        self,
        content: Dict[str, Any],
        query_type: AIQueryType = AIQueryType.BINARY_ANALYSIS,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """
        使用知识图谱进行增强分析

        Args:
            content: 要分析的内容
            query_type: 查询类型
            **kwargs: 其他参数

        Returns:
            分析结果
        """
        # 创建默认配置
        config = AIQueryConfig(
            query_type=query_type,
            max_graph_entities=kwargs.get("max_graph_entities", 15),
            max_vector_results=kwargs.get("max_vector_results", 8),
            include_relationships=kwargs.get("include_relationships", True),
            max_depth=kwargs.get("max_depth", 2),
            combine_strategy="prefix",
            format_output=True,
        )

        # 提取关键信息
        content_str = self._content_to_string(content)

        # 根据内容类型构建分析提示
        analysis_prompt = self._build_analysis_prompt(content, query_type)

        # 使用知识图谱增强查询
        response = self.query_with_knowledge(analysis_prompt, config)

        # 处理结果
        if config.format_output:
            try:
                # 尝试将结果解析为结构化数据
                result = self._parse_analysis_response(response, query_type)
                return result
            except Exception as e:
                logger.error(f"解析分析响应时出错: {e}")
                return {"analysis": response, "error": "无法解析结构化响应"}
        else:
            return {"analysis": response}

    def add_analysis_to_knowledge_graph(
        self,
        entity_id: str,
        analysis_results: Dict[str, Any],
        entity_type: Optional[Union[EntityType, SecurityEntityType]] = None,
    ) -> List[str]:
        """
        将分析结果添加到知识图谱

        Args:
            entity_id: 实体ID
            analysis_results: 分析结果
            entity_type: 实体类型，如果未提供，将从现有实体获取

        Returns:
            新创建的实体ID列表
        """
        # 检查实体是否存在
        entity = self.graph_store.get_entity(entity_id)

        if not entity and not entity_type:
            logger.error(f"实体 {entity_id} 不存在，且未提供实体类型")
            return []

        if not entity:
            # 创建新实体
            entity_properties = {"id": entity_id}

            # 根据分析结果类型添加属性
            if "name" in analysis_results:
                entity_properties["name"] = analysis_results["name"]
            if "description" in analysis_results:
                entity_properties["description"] = analysis_results["description"]

            # 创建实体
            entity = Entity(id=entity_id, type=entity_type, properties=entity_properties)

            # 添加到图存储
            self.graph_store.add_entity(entity)
            logger.info(f"创建实体: {entity_id} 类型: {entity_type}")

        # 处理分析结果中的新知识
        new_entities = []

        # 处理漏洞
        if "vulnerabilities" in analysis_results:
            for vuln in analysis_results["vulnerabilities"]:
                if isinstance(vuln, dict):
                    vuln_id = self._create_vulnerability_entity(vuln)
                    if vuln_id:
                        new_entities.append(vuln_id)
                        # 创建关系
                        self._create_relationship(
                            entity_id, vuln_id, SecurityRelationshipType.HAS_VULNERABILITY
                        )

        # 处理功能
        if "functions" in analysis_results:
            for func in analysis_results["functions"]:
                if isinstance(func, dict):
                    func_id = self._create_function_entity(func)
                    if func_id:
                        new_entities.append(func_id)
                        # 创建关系
                        self._create_relationship(
                            entity_id, func_id, SecurityRelationshipType.CONTAINS
                        )

        # 处理加密算法
        if "crypto_algorithms" in analysis_results:
            for algo in analysis_results["crypto_algorithms"]:
                if isinstance(algo, dict):
                    algo_id = self._create_crypto_algorithm_entity(algo)
                    if algo_id:
                        new_entities.append(algo_id)
                        # 创建关系
                        self._create_relationship(
                            entity_id, algo_id, SecurityRelationshipType.USES_CRYPTO
                        )

        # 处理权限
        if "permissions" in analysis_results:
            for perm in analysis_results["permissions"]:
                if isinstance(perm, dict) or isinstance(perm, str):
                    perm_id = self._create_permission_entity(perm)
                    if perm_id:
                        new_entities.append(perm_id)
                        # 创建关系
                        self._create_relationship(
                            entity_id, perm_id, SecurityRelationshipType.REQUIRES_PERMISSION
                        )

        # 索引向量集成
        if self.vector_integration and new_entities:
            self.vector_integration.index_entities(new_entities)

        return new_entities

    def get_recommendations(self, entity_id: str, max_results: int = 5) -> List[Dict[str, Any]]:
        """
        基于知识图谱获取类似或相关的实体

        Args:
            entity_id: 实体ID
            max_results: 最大结果数

        Returns:
            推荐实体列表
        """
        # 获取实体
        entity = self.graph_store.get_entity(entity_id)

        if not entity:
            logger.warning(f"实体 {entity_id} 不存在")
            return []

        # 创建结果列表
        recommendations = []

        # 1. 获取直接关联的实体
        related_entities = self.graph_store.get_connected_entities(entity_id)

        for rel_entity in related_entities[: max_results * 2]:  # 获取两倍结果，后面排序筛选
            if rel_entity.id != entity_id:  # 排除自己
                recommendations.append(
                    {
                        "id": rel_entity.id,
                        "type": rel_entity.type,
                        "name": rel_entity.properties.get("name", rel_entity.id),
                        "description": rel_entity.properties.get("description", ""),
                        "relevance_score": 0.9,  # 直接关联实体给高分
                        "relationship": "直接关联",
                    }
                )

        # 2. 使用向量相似度查找相似实体
        if self.vector_integration:
            try:
                # 获取实体属性作为查询
                query_text = entity.properties.get("description", "")
                if not query_text and "name" in entity.properties:
                    query_text = entity.properties["name"]

                if query_text:
                    similar_entities = self.vector_integration.find_similar_entities(
                        query_text,
                        k=max_results,
                        entity_types=[entity.type],  # 优先查找相同类型的实体
                    )

                    for similar in similar_entities:
                        # 排除已经在直接关联中的和自身
                        if similar["id"] != entity_id and not any(
                            r["id"] == similar["id"] for r in recommendations
                        ):
                            recommendations.append(
                                {
                                    "id": similar["id"],
                                    "type": similar["type"],
                                    "name": similar.get("name", similar["id"]),
                                    "description": similar.get("description", ""),
                                    "relevance_score": similar["score"],
                                    "relationship": "语义相似",
                                }
                            )
            except Exception as e:
                logger.error(f"获取向量相似实体时出错: {e}")

        # 按相关性排序
        recommendations.sort(key=lambda x: x["relevance_score"], reverse=True)

        return recommendations[:max_results]

    def explain_entity_relationship(
        self, source_id: str, target_id: str, include_path_visualization: bool = True
    ) -> Dict[str, Any]:
        """
        解释两个实体之间的关系

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            include_path_visualization: 是否包含路径可视化

        Returns:
            关系解释
        """
        # 获取实体
        source_entity = self.graph_store.get_entity(source_id)
        target_entity = self.graph_store.get_entity(target_id)

        if not source_entity or not target_entity:
            missing = []
            if not source_entity:
                missing.append(f"源实体 {source_id}")
            if not target_entity:
                missing.append(f"目标实体 {target_id}")
            return {"error": f"找不到实体: {', '.join(missing)}"}

        # 查找两个实体之间的路径
        paths = self.graph_store.find_paths(source_id, target_id, max_depth=3)

        if not paths:
            # 如果没有直接路径，尝试找到共同邻居
            common_neighbors = self._find_common_neighbors(source_id, target_id)

            result = {
                "source": self._entity_to_dict(source_entity),
                "target": self._entity_to_dict(target_entity),
                "direct_path_exists": False,
                "common_neighbors": common_neighbors,
                "explanation": "没有找到这两个实体之间的直接连接路径，但它们有共同的关联实体。",
            }
        else:
            # 找到了路径
            formatted_paths = []
            for path in paths:
                formatted_path = []
                for i, node_id in enumerate(path):
                    node = self.graph_store.get_entity(node_id)
                    if node:
                        formatted_path.append(self._entity_to_dict(node))

                    # 添加关系（如果不是最后一个节点）
                    if i < len(path) - 1:
                        rels = self.graph_store.get_relationships_between(node_id, path[i + 1])
                        rel_info = []
                        for rel in rels:
                            rel_info.append({"type": rel.type, "properties": rel.properties})
                        if rel_info:
                            formatted_path.append({"relationships": rel_info})

                formatted_paths.append(formatted_path)

            # 准备提示以生成解释
            explanation_prompt = self._build_relationship_explanation_prompt(
                source_entity, target_entity, formatted_paths
            )

            # 使用AI服务生成解释
            explanation = self.ai_service.generate_response(
                prompt=explanation_prompt,
                system_prompt="你是一个专业的安全分析专家，负责解释不同安全实体之间的关系。请提供简洁、准确的解释。",
            )

            result = {
                "source": self._entity_to_dict(source_entity),
                "target": self._entity_to_dict(target_entity),
                "direct_path_exists": True,
                "paths": formatted_paths,
                "explanation": explanation,
            }

            # 添加可视化数据
            if include_path_visualization:
                result["visualization_data"] = self._generate_path_visualization_data(
                    formatted_paths
                )

        return result

    def _extract_entities_and_relationships(self, prompt: str) -> Tuple[List[str], List[str]]:
        """
        从提示中提取可能的实体和关系

        Args:
            prompt: 用户提示

        Returns:
            (实体列表, 关系列表)
        """
        entities = []
        relationships = []

        # 使用AI服务提取
        extraction_prompt = f"""
从以下文本中，提取所有可能是安全领域实体(如二进制文件、功能、漏洞、加密算法等)和关系(如"包含"、"使用"、"有漏洞"等)的术语。
以JSON格式返回结果，包含"entities"和"relationships"两个数组。

文本: {prompt}
"""
        try:
            response = self.ai_service.generate_response(
                prompt=extraction_prompt,
                system_prompt="你是一个专业的安全信息提取专家。请从文本中提取所有可能的安全实体和关系，以JSON格式返回。",
            )

            # 解析结果
            try:
                # 找到JSON部分
                json_start = response.find("{")
                json_end = response.rfind("}") + 1

                if json_start >= 0 and json_end > json_start:
                    json_response = response[json_start:json_end]
                    result = json.loads(json_response)
                    if "entities" in result:
                        entities = result["entities"]
                    if "relationships" in result:
                        relationships = result["relationships"]
            except Exception as e:
                logger.warning(f"解析实体提取结果时出错: {e}")
        except Exception as e:
            logger.warning(f"使用AI服务提取实体时出错: {e}")

        # 增加简单关键词匹配的备用方法
        if not entities:
            # 按照实体类型查找关键词
            entity_keywords = {
                "vulnerability": ["漏洞", "弱点", "缺陷", "vulnerability", "CVE", "风险"],
                "binary": ["二进制", "ELF", "PE", "可执行", "binary", "executable"],
                "function": ["函数", "方法", "功能", "function", "method", "routine"],
                "crypto": ["加密", "算法", "密钥", "crypto", "算法", "密码学"],
            }

            for entity_type, keywords in entity_keywords.items():
                for keyword in keywords:
                    if keyword.lower() in prompt.lower():
                        entities.append(keyword)

        return entities, relationships

    def _get_entity_types_for_query_type(
        self, query_type: AIQueryType
    ) -> List[Union[EntityType, SecurityEntityType]]:
        """
        根据查询类型获取实体类型

        Args:
            query_type: 查询类型

        Returns:
            实体类型列表
        """
        if query_type == AIQueryType.BINARY_ANALYSIS:
            return [
                SecurityEntityType.BINARY_FILE,
                SecurityEntityType.FUNCTION,
                SecurityEntityType.SECTION,
                SecurityEntityType.IMPORT,
            ]
        if query_type == AIQueryType.VULNERABILITY_DETECTION:
            return [
                SecurityEntityType.VULNERABILITY,
                SecurityEntityType.EXPLOIT,
                SecurityEntityType.MITIGATION,
            ]
        if query_type == AIQueryType.THREAT_INTELLIGENCE:
            return [
                SecurityEntityType.THREAT_ACTOR,
                SecurityEntityType.ATTACK_PATTERN,
                SecurityEntityType.CAMPAIGN,
            ]
        if query_type == AIQueryType.MITIGATION_ADVICE:
            return [
                SecurityEntityType.MITIGATION,
                SecurityEntityType.VULNERABILITY,
                SecurityEntityType.CONTROL,
            ]
        if query_type == AIQueryType.FRAMEWORK_IDENTIFICATION:
            return [
                SecurityEntityType.FRAMEWORK,
                SecurityEntityType.LIBRARY,
                SecurityEntityType.DEPENDENCY,
            ]
        if query_type == AIQueryType.CODE_ANALYSIS:
            return [
                SecurityEntityType.FUNCTION,
                SecurityEntityType.VARIABLE,
                SecurityEntityType.CLASS,
                SecurityEntityType.METHOD,
            ]
        # 通用查询，返回所有安全实体类型
        return list(SecurityEntityType)

    def _get_relationship_types_for_query_type(
        self, query_type: AIQueryType
    ) -> List[Union[RelationshipType, SecurityRelationshipType]]:
        """
        根据查询类型获取关系类型

        Args:
            query_type: 查询类型

        Returns:
            关系类型列表
        """
        if query_type == AIQueryType.BINARY_ANALYSIS:
            return [
                SecurityRelationshipType.CONTAINS,
                SecurityRelationshipType.CALLS,
                SecurityRelationshipType.IMPORTS,
            ]
        if query_type == AIQueryType.VULNERABILITY_DETECTION:
            return [
                SecurityRelationshipType.HAS_VULNERABILITY,
                SecurityRelationshipType.EXPLOITS,
                SecurityRelationshipType.MITIGATES,
            ]
        if query_type == AIQueryType.THREAT_INTELLIGENCE:
            return [
                SecurityRelationshipType.TARGETS,
                SecurityRelationshipType.USES,
                SecurityRelationshipType.ATTRIBUTED_TO,
            ]
        if query_type == AIQueryType.MITIGATION_ADVICE:
            return [
                SecurityRelationshipType.MITIGATES,
                SecurityRelationshipType.CONTROLS,
                SecurityRelationshipType.RECOMMENDS,
            ]
        if query_type == AIQueryType.FRAMEWORK_IDENTIFICATION:
            return [
                SecurityRelationshipType.USES,
                SecurityRelationshipType.DEPENDS_ON,
                SecurityRelationshipType.PART_OF,
            ]
        if query_type == AIQueryType.CODE_ANALYSIS:
            return [
                SecurityRelationshipType.CALLS,
                SecurityRelationshipType.DEFINES,
                SecurityRelationshipType.REFERENCES,
            ]
        # 通用查询，返回所有安全关系类型
        return list(SecurityRelationshipType)

    def _retrieve_relevant_subgraph(
        self,
        query_entities: List[str],
        entity_types: List[Union[EntityType, SecurityEntityType]],
        relationship_types: List[Union[RelationshipType, SecurityRelationshipType]],
        max_entities: int = 10,
        include_relationships: bool = True,
        max_depth: int = 2,
    ) -> List[Entity]:
        """
        检索相关子图

        Args:
            query_entities: 查询实体
            entity_types: 实体类型
            relationship_types: 关系类型
            max_entities: 最大实体数
            include_relationships: 是否包含关系
            max_depth: 最大深度

        Returns:
            实体列表
        """
        # 转换实体类型和关系类型为字符串
        entity_type_strings = [
            str(et.value) if hasattr(et, "value") else str(et) for et in entity_types
        ]
        relationship_type_strings = [
            str(rt.value) if hasattr(rt, "value") else str(rt) for rt in relationship_types
        ]

        # 创建结果集
        result_entities = []

        # 初始化查询
        query = GraphQuery(self.graph_store)

        # 1. 首先尝试精确匹配的实体
        for entity_name in query_entities:
            matching_entities = query.find_entities_by_property(
                "name",
                entity_name,
                entity_types=entity_type_strings if entity_type_strings else None,
            )

            # 如果没有精确匹配，尝试模糊匹配
            if not matching_entities:
                matching_entities = query.find_entities_by_property_pattern(
                    "name",
                    f".*{entity_name}.*",
                    entity_types=entity_type_strings if entity_type_strings else None,
                )

            result_entities.extend(matching_entities)

            # 检查是否达到最大实体数
            if len(result_entities) >= max_entities:
                break

        # 2. 如果还有空间，扩展获取关联实体
        if len(result_entities) < max_entities and include_relationships:
            initial_entities = result_entities.copy()
            for entity in initial_entities:
                related = query.get_neighbors(
                    entity.id,
                    max_depth=max_depth,
                    entity_types=entity_type_strings if entity_type_strings else None,
                    relationship_types=(
                        relationship_type_strings if relationship_type_strings else None
                    ),
                )

                # 添加尚未添加的实体
                for rel_entity in related:
                    if rel_entity not in result_entities:
                        result_entities.append(rel_entity)

                        # 检查是否达到最大实体数
                        if len(result_entities) >= max_entities:
                            break

                if len(result_entities) >= max_entities:
                    break

        # 3. 如果仍然没有足够的实体，获取类型匹配的实体
        if len(result_entities) < max_entities and entity_types:
            for entity_type in entity_type_strings:
                type_entities = query.find_entities_by_type(
                    entity_type, limit=max_entities - len(result_entities)
                )

                # 添加尚未添加的实体
                for type_entity in type_entities:
                    if type_entity not in result_entities:
                        result_entities.append(type_entity)

                # 检查是否达到最大实体数
                if len(result_entities) >= max_entities:
                    break

        return result_entities

    def _retrieve_vector_results(
        self,
        query: str,
        entity_types: List[Union[EntityType, SecurityEntityType]],
        max_results: int = 5,
    ) -> List[Dict[str, Any]]:
        """
        检索向量结果

        Args:
            query: 查询字符串
            entity_types: 实体类型
            max_results: 最大结果数

        Returns:
            结果列表
        """
        if not self.vector_integration:
            logger.warning("向量集成未配置，无法检索向量结果")
            return []

        # 转换实体类型为字符串
        entity_type_strings = [
            str(et.value) if hasattr(et, "value") else str(et) for et in entity_types
        ]

        try:
            return self.vector_integration.find_similar_entities(
                query,
                k=max_results,
                entity_types=entity_type_strings if entity_type_strings else None,
            )
        except Exception as e:
            logger.error(f"检索向量结果时出错: {e}")
            return []

    def _build_enhanced_prompt(
        self,
        original_prompt: str,
        graph_entities: List[Entity],
        vector_results: List[Dict[str, Any]],
        rag_context: str,
        config: AIQueryConfig,
    ) -> str:
        """
        构建增强提示

        Args:
            original_prompt: 原始提示
            graph_entities: 图实体
            vector_results: 向量结果
            rag_context: RAG上下文
            config: 查询配置

        Returns:
            增强提示
        """
        # 构建知识图谱上下文
        kg_context = ""
        if graph_entities:
            kg_context += "知识图谱信息:\n"
            for i, entity in enumerate(graph_entities, 1):
                kg_context += f"{i}. "
                if entity.type:
                    kg_context += f"[{entity.type}] "

                # 添加实体名称
                if "name" in entity.properties:
                    kg_context += f"{entity.properties['name']}"
                else:
                    kg_context += f"{entity.id}"

                # 添加描述
                if "description" in entity.properties:
                    kg_context += f": {entity.properties['description']}"

                # 添加其他重要属性
                important_props = {
                    k: v
                    for k, v in entity.properties.items()
                    if k not in ["name", "description", "id"]
                }
                if important_props:
                    kg_context += "\n   属性: "
                    props_str = ", ".join([f"{k}: {v}" for k, v in important_props.items()])
                    kg_context += props_str

                kg_context += "\n"

        # 构建向量结果上下文
        vector_context = ""
        if vector_results:
            vector_context += "相似知识:\n"
            for i, result in enumerate(vector_results, 1):
                vector_context += f"{i}. "
                if result.get("type"):
                    vector_context += f"[{result['type']}] "

                # 添加实体名称
                if "name" in result:
                    vector_context += f"{result['name']}"
                else:
                    vector_context += f"{result['id']}"

                # 添加描述
                if "description" in result:
                    vector_context += f": {result['description']}"

                # 添加相似度分数
                if "score" in result:
                    vector_context += f" (相似度: {result['score']:.2f})"

                vector_context += "\n"

        # 根据配置的组合策略构建最终提示
        if config.combine_strategy == "prefix":
            # 前缀策略：将知识放在提示前面
            combined_context = ""
            if kg_context:
                combined_context += kg_context + "\n"
            if vector_context:
                combined_context += vector_context + "\n"
            if rag_context:
                combined_context += rag_context + "\n"

            if combined_context:
                enhanced_prompt = (
                    "我会提供一些相关信息，请用它们帮助回答问题。\n\n"
                    f"{combined_context}\n"
                    f"原始问题: {original_prompt}\n\n"
                    "请使用上述信息回答原始问题。如果信息不足，请使用你自己的知识。"
                )
            else:
                enhanced_prompt = original_prompt

        elif config.combine_strategy == "interleave":
            # 交错策略：将原始提示与知识交错
            enhanced_prompt = f"{original_prompt}\n\n以下是可能相关的知识:\n"

            if kg_context:
                enhanced_prompt += f"\n{kg_context}"
            if vector_context:
                enhanced_prompt += f"\n{vector_context}"
            if rag_context:
                enhanced_prompt += f"\n{rag_context}"

            enhanced_prompt += "\n\n请综合考虑上述信息进行回答。"

        else:  # postfix或其他
            # 后缀策略：将知识放在提示后面
            enhanced_prompt = f"{original_prompt}\n\n"

            if kg_context or vector_context or rag_context:
                enhanced_prompt += "考虑以下附加信息:\n\n"

                if kg_context:
                    enhanced_prompt += f"{kg_context}\n"
                if vector_context:
                    enhanced_prompt += f"{vector_context}\n"
                if rag_context:
                    enhanced_prompt += f"{rag_context}\n"

        return enhanced_prompt

    def _build_analysis_prompt(self, content: Dict[str, Any], query_type: AIQueryType) -> str:
        """
        根据内容构建分析提示

        Args:
            content: 要分析的内容
            query_type: 查询类型

        Returns:
            分析提示
        """
        # 转换内容为字符串
        content_str = self._content_to_string(content)

        # 根据查询类型构建提示
        if query_type == AIQueryType.BINARY_ANALYSIS:
            prompt = (
                "请分析以下二进制文件信息，并提供详细的安全分析报告。我需要了解:\n"
                "1. 文件的基本功能和目的\n"
                "2. 可能的安全漏洞或薄弱环节\n"
                "3. 使用的加密或保护机制\n"
                "4. 可疑行为或潜在风险\n"
                "5. 安全强化建议\n\n"
                f"二进制信息:\n{content_str}"
            )
        elif query_type == AIQueryType.VULNERABILITY_DETECTION:
            prompt = (
                "请对以下内容进行漏洞检测分析。我需要了解:\n"
                "1. 发现的漏洞类型和严重程度\n"
                "2. 漏洞所在位置和触发条件\n"
                "3. 潜在的攻击向量和利用方法\n"
                "4. 漏洞修复建议\n"
                "5. 漏洞的CVSS评分(如果适用)\n\n"
                f"分析内容:\n{content_str}"
            )
        elif query_type == AIQueryType.THREAT_INTELLIGENCE:
            prompt = (
                "请分析以下信息，提供威胁情报分析。我需要了解:\n"
                "1. 识别的潜在威胁行为者或组织\n"
                "2. 使用的攻击技术和策略\n"
                "3. 与已知攻击活动的关联\n"
                "4. 时间线和攻击路径重建\n"
                "5. 防御和检测建议\n\n"
                f"分析内容:\n{content_str}"
            )
        elif query_type == AIQueryType.MITIGATION_ADVICE:
            prompt = (
                "请为以下安全问题提供详细的缓解建议。我需要:\n"
                "1. 针对每个问题的具体缓解措施\n"
                "2. 实施难度和优先级评估\n"
                "3. 缓解措施的技术实现指导\n"
                "4. 最佳实践和行业标准参考\n"
                "5. 可能的替代方案和权衡\n\n"
                f"安全问题:\n{content_str}"
            )
        elif query_type == AIQueryType.FRAMEWORK_IDENTIFICATION:
            prompt = (
                "请分析以下代码或二进制信息，识别使用的框架和库。我需要了解:\n"
                "1. 识别出的框架、库和依赖项\n"
                "2. 版本信息和兼容性分析\n"
                "3. 已知的与这些框架相关的漏洞\n"
                "4. 框架使用模式和配置安全性\n"
                "5. 升级或替换建议\n\n"
                f"分析内容:\n{content_str}"
            )
        elif query_type == AIQueryType.CODE_ANALYSIS:
            prompt = (
                "请对以下代码进行安全分析。我需要了解:\n"
                "1. 代码质量和安全问题\n"
                "2. 潜在的逻辑缺陷和漏洞\n"
                "3. 不安全的函数和API使用\n"
                "4. 代码中的敏感信息处理\n"
                "5. 改进建议和最佳实践\n\n"
                f"代码:\n{content_str}"
            )
        else:
            # 通用查询
            prompt = f"请分析以下内容，提供安全方面的详细评估和建议:\n\n{content_str}"

        return prompt

    def _content_to_string(self, content: Any) -> str:
        """
        将内容转换为字符串

        Args:
            content: 要转换的内容

        Returns:
            转换后的字符串
        """
        if isinstance(content, str):
            return content
        if isinstance(content, dict):
            return json.dumps(content, indent=2, ensure_ascii=False)
        if isinstance(content, list):
            return json.dumps(content, indent=2, ensure_ascii=False)
        return str(content)

    def _parse_analysis_response(self, response: str, query_type: AIQueryType) -> Dict[str, Any]:
        """
        解析分析响应为结构化数据

        Args:
            response: 分析响应
            query_type: 查询类型

        Returns:
            解析后的结构化数据
        """
        result = {"analysis": response}

        # 尝试提取JSON
        try:
            json_start = response.find("{")
            json_end = response.rfind("}") + 1

            if json_start >= 0 and json_end > json_start:
                json_response = response[json_start:json_end]
                parsed_json = json.loads(json_response)

                # 合并JSON数据
                result.update(parsed_json)
                return result
        except Exception:
            # JSON解析失败，继续使用规则解析
            pass

        # 根据查询类型进行特定解析
        if query_type == AIQueryType.BINARY_ANALYSIS:
            # 提取漏洞信息
            vulnerabilities = []
            vuln_section = self._extract_section(
                response, ["漏洞", "弱点", "脆弱性", "vulnerabilities", "weaknesses"]
            )
            if vuln_section:
                for line in vuln_section.split("\n"):
                    if line.strip() and any(char in line for char in ["•", "-", "*", "1.", "2."]):
                        vulnerabilities.append(line.strip())

            # 提取功能信息
            functions = []
            func_section = self._extract_section(
                response, ["功能", "函数", "purposes", "functions", "capabilities"]
            )
            if func_section:
                for line in func_section.split("\n"):
                    if line.strip() and any(char in line for char in ["•", "-", "*", "1.", "2."]):
                        functions.append(line.strip())

            # 提取加密算法信息
            crypto_algorithms = []
            crypto_section = self._extract_section(
                response, ["加密", "算法", "密码学", "crypto", "encryption"]
            )
            if crypto_section:
                for line in crypto_section.split("\n"):
                    if line.strip() and any(char in line for char in ["•", "-", "*", "1.", "2."]):
                        crypto_algorithms.append(line.strip())

            # 更新结果
            if vulnerabilities:
                result["vulnerabilities"] = vulnerabilities
            if functions:
                result["functions"] = functions
            if crypto_algorithms:
                result["crypto_algorithms"] = crypto_algorithms

        elif query_type == AIQueryType.VULNERABILITY_DETECTION:
            # 提取漏洞信息
            vulnerabilities = []
            vuln_section = self._extract_section(
                response, ["漏洞", "弱点", "脆弱性", "vulnerabilities", "findings"]
            )
            if vuln_section:
                current_vuln = {}
                for line in vuln_section.split("\n"):
                    if not line.strip():
                        continue

                    if any(char in line[:5] for char in ["•", "-", "*", "1.", "2."]):
                        # 保存前一个漏洞
                        if current_vuln:
                            vulnerabilities.append(current_vuln)
                            current_vuln = {}

                        # 开始新漏洞
                        current_vuln["name"] = line.strip().lstrip("•-*123456789. ")
                    elif current_vuln:
                        # 添加到当前漏洞的描述
                        if "description" not in current_vuln:
                            current_vuln["description"] = line.strip()
                        else:
                            current_vuln["description"] += " " + line.strip()

                # 保存最后一个漏洞
                if current_vuln:
                    vulnerabilities.append(current_vuln)

            # 更新结果
            if vulnerabilities:
                result["vulnerabilities"] = vulnerabilities

        return result

    def _extract_section(self, text: str, section_keywords: List[str]) -> Optional[str]:
        """
        从文本中提取特定部分

        Args:
            text: 文本
            section_keywords: 部分关键字

        Returns:
            提取的部分，如果没有找到则返回None
        """
        lines = text.split("\n")
        section_text = None
        capture = False

        for i, line in enumerate(lines):
            # 检查是否是部分标题
            lower_line = line.lower()
            if any(keyword.lower() in lower_line for keyword in section_keywords) and (
                ":" in line
                or "：" in line
                or line.strip().endswith("：")
                or line.strip().endswith(":")
                or any(char in line for char in ["#", "=", "-"])
            ):
                capture = True
                section_text = ""
                continue

            # 检查是否是下一个部分的开始
            if capture and i < len(lines) - 1:
                next_line = lines[i + 1]
                if (next_line.strip() and any(char in next_line for char in ["#", "=", "-"])) or (
                    line.strip()
                    and any(char in line for char in ["#", "=", "-"])
                    and not any(keyword.lower() in lower_line for keyword in section_keywords)
                ):
                    break

            # 捕获部分内容
            if capture:
                section_text += line + "\n"

        return section_text

    def _create_vulnerability_entity(self, vuln_data: Union[Dict[str, Any], str]) -> Optional[str]:
        """
        创建漏洞实体

        Args:
            vuln_data: 漏洞数据

        Returns:
            实体ID，如果创建失败则返回None
        """
        try:
            if isinstance(vuln_data, str):
                # 将字符串转换为字典
                vuln_dict = {"name": vuln_data}
            else:
                vuln_dict = vuln_data

            # 生成实体ID
            vuln_id = f"vuln_{hash(str(vuln_dict))}"

            # 创建属性
            properties = {"id": vuln_id}
            for key, value in vuln_dict.items():
                properties[key] = value

            # 确保有名称
            if "name" not in properties and "type" in properties:
                properties["name"] = properties["type"]
            elif "name" not in properties:
                properties["name"] = "Unknown Vulnerability"

            # 创建实体
            entity = Entity(
                id=vuln_id, type=SecurityEntityType.VULNERABILITY, properties=properties
            )

            # 添加到图存储
            self.graph_store.add_entity(entity)
            logger.info(f"创建漏洞实体: {vuln_id}")

            return vuln_id
        except Exception as e:
            logger.error(f"创建漏洞实体时出错: {e}")
            return None

    def _create_function_entity(self, func_data: Union[Dict[str, Any], str]) -> Optional[str]:
        """
        创建函数实体

        Args:
            func_data: 函数数据

        Returns:
            实体ID，如果创建失败则返回None
        """
        try:
            if isinstance(func_data, str):
                # 将字符串转换为字典
                func_dict = {"name": func_data}
            else:
                func_dict = func_data

            # 生成实体ID
            func_id = f"func_{hash(str(func_dict))}"

            # 创建属性
            properties = {"id": func_id}
            for key, value in func_dict.items():
                properties[key] = value

            # 确保有名称
            if "name" not in properties:
                properties["name"] = "Unknown Function"

            # 创建实体
            entity = Entity(id=func_id, type=SecurityEntityType.FUNCTION, properties=properties)

            # 添加到图存储
            self.graph_store.add_entity(entity)
            logger.info(f"创建函数实体: {func_id}")

            return func_id
        except Exception as e:
            logger.error(f"创建函数实体时出错: {e}")
            return None

    def _create_crypto_algorithm_entity(
        self, algo_data: Union[Dict[str, Any], str]
    ) -> Optional[str]:
        """
        创建加密算法实体

        Args:
            algo_data: 算法数据

        Returns:
            实体ID，如果创建失败则返回None
        """
        try:
            if isinstance(algo_data, str):
                # 将字符串转换为字典
                algo_dict = {"name": algo_data}
            else:
                algo_dict = algo_data

            # 生成实体ID
            algo_id = f"crypto_{hash(str(algo_dict))}"

            # 创建属性
            properties = {"id": algo_id}
            for key, value in algo_dict.items():
                properties[key] = value

            # 确保有名称
            if "name" not in properties:
                properties["name"] = "Unknown Crypto Algorithm"

            # 创建实体
            entity = Entity(
                id=algo_id, type=SecurityEntityType.CRYPTO_ALGORITHM, properties=properties
            )

            # 添加到图存储
            self.graph_store.add_entity(entity)
            logger.info(f"创建加密算法实体: {algo_id}")

            return algo_id
        except Exception as e:
            logger.error(f"创建加密算法实体时出错: {e}")
            return None

    def _create_permission_entity(self, perm_data: Union[Dict[str, Any], str]) -> Optional[str]:
        """
        创建权限实体

        Args:
            perm_data: 权限数据

        Returns:
            实体ID，如果创建失败则返回None
        """
        try:
            if isinstance(perm_data, str):
                # 将字符串转换为字典
                perm_dict = {"name": perm_data}
            else:
                perm_dict = perm_data

            # 生成实体ID
            perm_id = f"perm_{hash(str(perm_dict))}"

            # 创建属性
            properties = {"id": perm_id}
            for key, value in perm_dict.items():
                properties[key] = value

            # 确保有名称
            if "name" not in properties:
                properties["name"] = "Unknown Permission"

            # 创建实体
            entity = Entity(id=perm_id, type=SecurityEntityType.PERMISSION, properties=properties)

            # 添加到图存储
            self.graph_store.add_entity(entity)
            logger.info(f"创建权限实体: {perm_id}")

            return perm_id
        except Exception as e:
            logger.error(f"创建权限实体时出错: {e}")
            return None

    def _create_relationship(
        self,
        source_id: str,
        target_id: str,
        rel_type: Union[RelationshipType, SecurityRelationshipType],
        properties: Optional[Dict[str, Any]] = None,
    ) -> Optional[str]:
        """
        创建关系

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            rel_type: 关系类型
            properties: 关系属性

        Returns:
            关系ID，如果创建失败则返回None
        """
        try:
            # 检查实体是否存在
            source_entity = self.graph_store.get_entity(source_id)
            target_entity = self.graph_store.get_entity(target_id)

            if not source_entity or not target_entity:
                logger.warning(f"创建关系失败: 实体不存在 - 源: {source_id}, 目标: {target_id}")
                return None

            # 创建关系ID
            rel_id = f"{source_id}_{rel_type}_{target_id}"

            # 创建关系
            relationship = Relationship(
                id=rel_id,
                source_id=source_id,
                target_id=target_id,
                type=rel_type,
                properties=properties or {},
            )

            # 添加到图存储
            self.graph_store.add_relationship(relationship)
            logger.info(f"创建关系: {source_id} -[{rel_type}]-> {target_id}")

            return rel_id
        except Exception as e:
            logger.error(f"创建关系时出错: {e}")
            return None

    def _find_common_neighbors(
        self, entity1_id: str, entity2_id: str, max_count: int = 5
    ) -> List[Dict[str, Any]]:
        """
        查找两个实体的共同邻居

        Args:
            entity1_id: 实体1 ID
            entity2_id: 实体2 ID
            max_count: 最大结果数

        Returns:
            共同邻居列表
        """
        # 获取两个实体的邻居
        neighbors1 = set(self.graph_store.get_neighbors_ids(entity1_id))
        neighbors2 = set(self.graph_store.get_neighbors_ids(entity2_id))

        # 查找共同邻居
        common = neighbors1.intersection(neighbors2)

        results = []
        for neighbor_id in list(common)[:max_count]:
            neighbor = self.graph_store.get_entity(neighbor_id)
            if neighbor:
                # 获取与两个实体的关系
                rel1 = self.graph_store.get_relationships_between(entity1_id, neighbor_id)
                rel2 = self.graph_store.get_relationships_between(entity2_id, neighbor_id)

                results.append(
                    {
                        "id": neighbor_id,
                        "type": neighbor.type,
                        "name": neighbor.properties.get("name", neighbor_id),
                        "relationships": {
                            "with_entity1": [rel.type for rel in rel1],
                            "with_entity2": [rel.type for rel in rel2],
                        },
                    }
                )

        return results

    def _entity_to_dict(self, entity: Entity) -> Dict[str, Any]:
        """
        将实体转换为字典

        Args:
            entity: 实体

        Returns:
            字典表示
        """
        return {"id": entity.id, "type": entity.type, "properties": entity.properties}

    def _build_relationship_explanation_prompt(
        self, source_entity: Entity, target_entity: Entity, paths: List[List[Dict[str, Any]]]
    ) -> str:
        """
        构建关系解释提示

        Args:
            source_entity: 源实体
            target_entity: 目标实体
            paths: 路径

        Returns:
            解释提示
        """
        # 获取实体描述
        source_name = source_entity.properties.get("name", source_entity.id)
        source_type = source_entity.type
        source_desc = source_entity.properties.get("description", "")

        target_name = target_entity.properties.get("name", target_entity.id)
        target_type = target_entity.type
        target_desc = target_entity.properties.get("description", "")

        # 构建路径描述
        paths_desc = ""
        for i, path in enumerate(paths[:3], 1):  # 最多包含3条路径
            paths_desc += f"路径 {i}:\n"
            for item in path:
                if "relationships" in item:
                    # 关系项
                    rel_desc = []
                    for rel in item["relationships"]:
                        rel_desc.append(f"{rel['type']}")
                    paths_desc += f"  关系: {', '.join(rel_desc)}\n"
                else:
                    # 实体项
                    entity_name = item["properties"].get("name", item["id"])
                    entity_type = item["type"]
                    paths_desc += f"  实体: [{entity_type}] {entity_name}\n"
            paths_desc += "\n"

        # 构建提示
        prompt = (
            f"请解释以下两个安全实体之间的关系:\n\n"
            f"源实体: [{source_type}] {source_name}\n"
            f"描述: {source_desc}\n\n"
            f"目标实体: [{target_type}] {target_name}\n"
            f"描述: {target_desc}\n\n"
            f"它们之间的连接路径:\n{paths_desc}\n\n"
            f"请提供这两个实体之间关系的专业安全分析，包括:\n"
            f"1. 它们的关系性质\n"
            f"2. 安全含义和影响\n"
            f"3. 可能的风险和缓解措施\n"
            f"请简明扼要地回答，不超过200字。"
        )

        return prompt

    def _generate_path_visualization_data(
        self, paths: List[List[Dict[str, Any]]]
    ) -> Dict[str, Any]:
        """
        生成路径可视化数据

        Args:
            paths: 路径

        Returns:
            可视化数据
        """
        nodes = []
        edges = []
        node_ids = set()

        for path in paths:
            last_entity_id = None

            for item in path:
                if "relationships" not in item:
                    # 实体节点
                    entity_id = item["id"]
                    entity_name = item["properties"].get("name", entity_id)
                    entity_type = item["type"]

                    if entity_id not in node_ids:
                        nodes.append(
                            {
                                "id": entity_id,
                                "label": entity_name,
                                "type": entity_type,
                                "properties": item["properties"],
                            }
                        )
                        node_ids.add(entity_id)

                    # 添加边
                    if last_entity_id is not None and "relationships" in item:
                        for rel in item["relationships"]:
                            rel_type = rel["type"]
                            edges.append(
                                {"source": last_entity_id, "target": entity_id, "label": rel_type}
                            )

                    last_entity_id = entity_id

        return {"nodes": nodes, "edges": edges}

    def _generate_cache_key(self, prompt: str, config: AIQueryConfig) -> str:
        """
        生成缓存键

        Args:
            prompt: 提示
            config: 配置

        Returns:
            缓存键
        """
        # 创建缓存数据
        cache_data = {
            "prompt": prompt,
            "query_type": str(config.query_type),
            "entity_types": [str(et) for et in config.entity_types],
            "relationship_types": [str(rt) for rt in config.relationship_types],
            "model": self.ai_service.get_model_name(),
        }

        # 序列化并计算哈希
        cache_str = json.dumps(cache_data, sort_keys=True)
        import hashlib

        return hashlib.md5(cache_str.encode()).hexdigest()  # nosec B324

    def _check_cache(self, cache_key: str) -> Optional[str]:
        """
        检查缓存

        Args:
            cache_key: 缓存键

        Returns:
            缓存的响应，如果没有则返回None
        """
        cache_file = os.path.join(self.cache_dir, f"{cache_key}.json")

        if not os.path.exists(cache_file):
            return None

        # 检查是否过期 (24小时)
        cache_age = time.time() - os.path.getmtime(cache_file)
        if cache_age > 86400:  # 24小时
            try:
                os.remove(cache_file)
            except Exception:
                pass
            return None

        # 读取缓存
        try:
            with open(cache_file, encoding="utf-8") as f:
                cache_data = json.load(f)
                return cache_data.get("response", "")
        except Exception as e:
            logger.warning(f"读取缓存时出错: {e}")
            return None

    def _cache_response(self, cache_key: str, response: str) -> None:
        """
        缓存响应

        Args:
            cache_key: 缓存键
            response: 响应
        """
        cache_file = os.path.join(self.cache_dir, f"{cache_key}.json")

        try:
            cache_data = {
                "timestamp": time.time(),
                "model": self.ai_service.get_model_name(),
                "response": response,
            }

            with open(cache_file, "w", encoding="utf-8") as f:
                json.dump(cache_data, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.warning(f"写入缓存时出错: {e}")
