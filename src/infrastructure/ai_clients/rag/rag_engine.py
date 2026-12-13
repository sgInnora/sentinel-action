#!/usr/bin/env python3

"""
RAG (Retrieval-Augmented Generation) 引擎
========================================

提供检索增强生成能力，结合知识图谱和向量数据库：
- 语义检索和上下文增强
- 知识图谱集成
- 向量相似度搜索
- 多源知识融合
- 上下文学习能力
"""

import asyncio
import hashlib
import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import numpy as np


logger = logging.getLogger(__name__)


class RetrievalStrategy(Enum):
    """检索策略"""

    SEMANTIC = "semantic"  # 语义检索
    KEYWORD = "keyword"  # 关键词检索
    HYBRID = "hybrid"  # 混合检索
    GRAPH_BASED = "graph_based"  # 基于图的检索
    CONTEXTUAL = "contextual"  # 上下文检索


class KnowledgeSource(Enum):
    """知识来源"""

    VECTOR_DB = "vector_db"  # 向量数据库
    KNOWLEDGE_GRAPH = "knowledge_graph"  # 知识图谱
    DOCUMENT_STORE = "document_store"  # 文档存储
    MEMORY_BANK = "memory_bank"  # 记忆库
    EXTERNAL_API = "external_api"  # 外部API


@dataclass
class RetrievedKnowledge:
    """检索到的知识片段"""

    content: str
    source: KnowledgeSource
    relevance_score: float
    metadata: Dict[str, Any] = field(default_factory=dict)
    embedding: Optional[List[float]] = None
    timestamp: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "content": self.content,
            "source": self.source.value,
            "relevance_score": self.relevance_score,
            "metadata": self.metadata,
            "embedding": self.embedding,
            "timestamp": self.timestamp.isoformat(),
        }


@dataclass
class RAGRequest:
    """RAG请求"""

    query: str
    strategy: RetrievalStrategy = RetrievalStrategy.HYBRID
    max_results: int = 10
    min_relevance: float = 0.5
    knowledge_sources: List[KnowledgeSource] = field(
        default_factory=lambda: [KnowledgeSource.VECTOR_DB, KnowledgeSource.KNOWLEDGE_GRAPH]
    )
    context: Optional[Dict[str, Any]] = None
    filters: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "query": self.query,
            "strategy": self.strategy.value,
            "max_results": self.max_results,
            "min_relevance": self.min_relevance,
            "knowledge_sources": [source.value for source in self.knowledge_sources],
            "context": self.context,
            "filters": self.filters,
        }


@dataclass
class RAGResponse:
    """RAG响应"""

    query: str
    retrieved_knowledge: List[RetrievedKnowledge]
    augmented_prompt: str
    generation_context: Dict[str, Any]
    retrieval_time: float
    total_time: float
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "query": self.query,
            "retrieved_knowledge": [k.to_dict() for k in self.retrieved_knowledge],
            "augmented_prompt": self.augmented_prompt,
            "generation_context": self.generation_context,
            "retrieval_time": self.retrieval_time,
            "total_time": self.total_time,
            "metadata": self.metadata,
        }


class VectorRetriever:
    """向量检索器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}
        self.embeddings_cache = {}
        self.index = None
        self.dimension = self.config.get("embedding_dimension", 768)

        # 模拟向量数据库（实际应该连接到真实的向量DB）
        self.knowledge_vectors = []
        self.knowledge_metadata = []

        logger.info(f"向量检索器初始化完成，维度: {self.dimension}")

    def add_knowledge(self, content: str, embedding: List[float], metadata: Dict[str, Any]) -> None:
        """添加知识到向量数据库"""
        self.knowledge_vectors.append(embedding)
        self.knowledge_metadata.append(
            {"content": content, "metadata": metadata, "index": len(self.knowledge_vectors) - 1}
        )

    def compute_embedding(self, text: str) -> List[float]:
        """计算文本嵌入（模拟实现）"""
        # 实际应该使用真实的嵌入模型
        # 这里使用简化的词汇特征来模拟语义相似性

        # 预定义词汇特征空间
        vocab_features = {
            "security": [1.0, 0.0, 0.0, 0.8, 0.5],
            "vulnerability": [0.9, 0.1, 0.0, 0.9, 0.4],
            "attack": [0.8, 0.2, 0.1, 0.7, 0.6],
            "web": [0.3, 0.8, 0.0, 0.2, 0.1],
            "application": [0.2, 0.9, 0.0, 0.1, 0.2],
            "memory": [0.1, 0.0, 0.9, 0.6, 0.3],
            "buffer": [0.2, 0.1, 0.8, 0.7, 0.4],
            "overflow": [0.3, 0.0, 0.7, 0.8, 0.5],
            "database": [0.1, 0.6, 0.2, 0.3, 0.7],
            "injection": [0.7, 0.3, 0.1, 0.8, 0.2],
            "code": [0.1, 0.7, 0.4, 0.2, 0.8],
            "review": [0.0, 0.5, 0.3, 0.1, 0.9],
        }

        # 基础维度
        base_features = 5
        embedding = [0.0] * self.dimension

        # 分词并计算特征
        words = text.lower().split()
        word_count = 0

        for word in words:
            if word in vocab_features:
                features = vocab_features[word]
                for i, feature in enumerate(features):
                    if i < len(embedding):
                        embedding[i] += feature
                word_count += 1

        # 归一化
        if word_count > 0:
            for i in range(base_features):
                embedding[i] /= word_count

        # 填充剩余维度（用文本哈希模拟）
        if self.dimension > base_features:
            hash_value = hashlib.md5(text.encode()).hexdigest()  # nosec B324
            np.random.seed(int(hash_value[:8], 16))
            remaining = np.random.normal(0, 0.1, self.dimension - base_features).tolist()
            embedding[base_features:] = remaining

        # 添加少量噪声使向量多样化
        noise = np.random.normal(0, 0.05, self.dimension)
        embedding = [e + n for e, n in zip(embedding, noise)]

        return embedding

    async def retrieve(
        self, query_embedding: List[float], max_results: int = 10, min_relevance: float = 0.5
    ) -> List[RetrievedKnowledge]:
        """基于向量相似度检索知识"""
        if not self.knowledge_vectors:
            return []

        results = []
        query_array = np.array(query_embedding)

        for i, knowledge_vector in enumerate(self.knowledge_vectors):
            knowledge_array = np.array(knowledge_vector)

            # 计算余弦相似度
            similarity = np.dot(query_array, knowledge_array) / (
                np.linalg.norm(query_array) * np.linalg.norm(knowledge_array)
            )

            if similarity >= min_relevance:
                metadata_item = self.knowledge_metadata[i]
                results.append(
                    RetrievedKnowledge(
                        content=metadata_item["content"],
                        source=KnowledgeSource.VECTOR_DB,
                        relevance_score=float(similarity),
                        metadata=metadata_item["metadata"],
                        embedding=knowledge_vector,
                    )
                )

        # 按相似度排序
        results.sort(key=lambda x: x.relevance_score, reverse=True)

        return results[:max_results]


class KnowledgeGraphRetriever:
    """知识图谱检索器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}
        self.graph_data = {}  # 模拟图数据

        logger.info("知识图谱检索器初始化完成")

    def add_knowledge_relation(
        self, subject: str, predicate: str, object_: str, metadata: Dict[str, Any]
    ):
        """添加知识关系"""
        if subject not in self.graph_data:
            self.graph_data[subject] = []

        self.graph_data[subject].append(
            {"predicate": predicate, "object": object_, "metadata": metadata}
        )

    async def retrieve(
        self, query: str, max_results: int = 10, min_relevance: float = 0.5
    ) -> List[RetrievedKnowledge]:
        """基于知识图谱检索相关知识"""
        results = []
        query_lower = query.lower()

        for subject, relations in self.graph_data.items():
            subject_relevance = self._calculate_text_relevance(query_lower, subject.lower())

            if subject_relevance >= min_relevance:
                # 构建知识描述
                content = f"实体: {subject}\n"
                for relation in relations:
                    content += f"- {relation['predicate']}: {relation['object']}\n"

                results.append(
                    RetrievedKnowledge(
                        content=content,
                        source=KnowledgeSource.KNOWLEDGE_GRAPH,
                        relevance_score=subject_relevance,
                        metadata={
                            "entity": subject,
                            "relation_count": len(relations),
                            "relations": relations,
                        },
                    )
                )

            # 也检查关系中的对象
            for relation in relations:
                object_relevance = self._calculate_text_relevance(
                    query_lower, relation["object"].lower()
                )
                if object_relevance >= min_relevance:
                    content = f"关系: {subject} -> {relation['predicate']} -> {relation['object']}"

                    results.append(
                        RetrievedKnowledge(
                            content=content,
                            source=KnowledgeSource.KNOWLEDGE_GRAPH,
                            relevance_score=object_relevance,
                            metadata={
                                "subject": subject,
                                "predicate": relation["predicate"],
                                "object": relation["object"],
                                "relation_metadata": relation["metadata"],
                            },
                        )
                    )

        # 按相似度排序并限制结果数量
        results.sort(key=lambda x: x.relevance_score, reverse=True)
        return results[:max_results]

    def _calculate_text_relevance(self, query: str, text: str) -> float:
        """计算文本相关性（简化实现）"""
        query_words = set(query.split())
        text_words = set(text.split())

        if not query_words or not text_words:
            return 0.0

        intersection = query_words.intersection(text_words)
        union = query_words.union(text_words)

        return len(intersection) / len(union)


class ContextualRetriever:
    """上下文检索器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}
        self.context_memory = []  # 存储上下文记忆
        self.max_memory_size = self.config.get("max_memory_size", 100)

        logger.info("上下文检索器初始化完成")

    def add_context(self, content: str, context_type: str, metadata: Dict[str, Any]) -> None:
        """添加上下文记忆"""
        self.context_memory.append(
            {
                "content": content,
                "context_type": context_type,
                "metadata": metadata,
                "timestamp": datetime.now(),
                "access_count": 0,
            }
        )

        # 保持记忆大小限制
        if len(self.context_memory) > self.max_memory_size:
            # 移除最少访问且最旧的记忆
            self.context_memory.sort(key=lambda x: (x["access_count"], x["timestamp"]))
            self.context_memory = self.context_memory[1:]

    async def retrieve(
        self,
        query: str,
        context: Optional[Dict[str, Any]] = None,
        max_results: int = 10,
        min_relevance: float = 0.5,
    ) -> List[RetrievedKnowledge]:
        """基于上下文检索相关记忆"""
        results = []
        query_lower = query.lower()

        for memory in self.context_memory:
            relevance = self._calculate_contextual_relevance(query_lower, memory, context)

            if relevance >= min_relevance:
                memory["access_count"] += 1  # 更新访问计数

                results.append(
                    RetrievedKnowledge(
                        content=memory["content"],
                        source=KnowledgeSource.MEMORY_BANK,
                        relevance_score=relevance,
                        metadata={
                            "context_type": memory["context_type"],
                            "original_metadata": memory["metadata"],
                            "access_count": memory["access_count"],
                            "age_days": (datetime.now() - memory["timestamp"]).days,
                        },
                    )
                )

        # 按相关性和最近性排序
        results.sort(
            key=lambda x: (x.relevance_score, -x.metadata.get("age_days", 0)), reverse=True
        )
        return results[:max_results]

    def _calculate_contextual_relevance(
        self, query: str, memory: Dict[str, Any], context: Optional[Dict[str, Any]] = None
    ) -> float:
        """计算上下文相关性"""
        base_relevance = self._calculate_text_relevance(query, memory["content"].lower())

        # 上下文增强
        context_boost = 0.0
        if context and memory["metadata"]:
            for key, value in context.items():
                if key in memory["metadata"] and memory["metadata"][key] == value:
                    context_boost += 0.1

        # 访问频率增强
        access_boost = min(memory["access_count"] * 0.05, 0.2)

        # 时间衰减
        age_days = (datetime.now() - memory["timestamp"]).days
        time_decay = max(0, 1 - age_days * 0.01)

        final_relevance = (base_relevance + context_boost + access_boost) * time_decay
        return min(final_relevance, 1.0)

    def _calculate_text_relevance(self, query: str, text: str) -> float:
        """计算文本相关性"""
        query_words = set(query.split())
        text_words = set(text.split())

        if not query_words or not text_words:
            return 0.0

        intersection = query_words.intersection(text_words)
        union = query_words.union(text_words)

        return len(intersection) / len(union)


class RAGEngine:
    """RAG引擎主类"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化RAG引擎

        Args:
            config: 配置参数
        """
        self.config = config or {}

        # 初始化各个检索器
        self.vector_retriever = VectorRetriever(self.config.get("vector_config", {}))
        self.graph_retriever = KnowledgeGraphRetriever(self.config.get("graph_config", {}))
        self.contextual_retriever = ContextualRetriever(self.config.get("context_config", {}))

        # 检索权重配置
        self.retrieval_weights = self.config.get(
            "retrieval_weights",
            {
                KnowledgeSource.VECTOR_DB: 0.4,
                KnowledgeSource.KNOWLEDGE_GRAPH: 0.3,
                KnowledgeSource.MEMORY_BANK: 0.2,
                KnowledgeSource.DOCUMENT_STORE: 0.1,
            },
        )

        # 提示模板
        self.prompt_templates = {
            "default": """基于以下检索到的知识，回答用户问题：

## 用户问题
{query}

## 相关知识
{knowledge}

## 指导原则
- 综合利用提供的知识
- 如果知识不完整，请明确说明
- 提供准确、有用的回答
- 引用相关的知识来源

## 回答
""",
            "analysis": """作为安全分析专家，基于以下技术知识回答问题：

## 分析请求
{query}

## 技术知识库
{knowledge}

## 分析要求
- 提供详细的技术分析
- 引用具体的知识点
- 给出可操作的建议
- 评估安全风险等级

## 专业分析
""",
            "reasoning": """基于检索到的知识进行推理分析：

## 问题
{query}

## 背景知识
{knowledge}

## 推理过程
请逐步分析，包括：
1. 问题理解
2. 知识应用
3. 逻辑推导
4. 结论验证

## 推理结果
""",
        }

        # 性能统计
        self.stats = {
            "total_queries": 0,
            "successful_retrievals": 0,
            "average_retrieval_time": 0.0,
            "knowledge_source_usage": {source.value: 0 for source in KnowledgeSource},
        }

        logger.info("RAG引擎初始化完成")

    async def retrieve_and_generate(self, request: RAGRequest) -> RAGResponse:
        """
        执行检索增强生成

        Args:
            request: RAG请求

        Returns:
            RAG响应
        """
        start_time = time.time()

        try:
            # 执行知识检索
            retrieval_start = time.time()
            retrieved_knowledge = await self._retrieve_knowledge(request)
            retrieval_time = time.time() - retrieval_start

            # 生成增强提示
            augmented_prompt = self._generate_augmented_prompt(request.query, retrieved_knowledge)

            # 构建生成上下文
            generation_context = self._build_generation_context(request, retrieved_knowledge)

            total_time = time.time() - start_time

            # 更新统计
            self._update_stats(request, retrieved_knowledge, retrieval_time)

            response = RAGResponse(
                query=request.query,
                retrieved_knowledge=retrieved_knowledge,
                augmented_prompt=augmented_prompt,
                generation_context=generation_context,
                retrieval_time=retrieval_time,
                total_time=total_time,
                metadata={
                    "strategy": request.strategy.value,
                    "knowledge_count": len(retrieved_knowledge),
                    "avg_relevance": (
                        sum(k.relevance_score for k in retrieved_knowledge)
                        / len(retrieved_knowledge)
                        if retrieved_knowledge
                        else 0
                    ),
                },
            )

            logger.info(
                f"RAG完成，检索到 {len(retrieved_knowledge)} 个知识片段，耗时 {total_time:.2f}s"
            )
            return response

        except Exception as e:
            logger.error(f"RAG执行失败: {e}")
            raise

    async def _retrieve_knowledge(self, request: RAGRequest) -> List[RetrievedKnowledge]:
        """执行知识检索"""
        all_knowledge = []

        # 根据策略执行检索
        if (
            request.strategy == RetrievalStrategy.SEMANTIC
            or request.strategy == RetrievalStrategy.HYBRID
        ):
            if KnowledgeSource.VECTOR_DB in request.knowledge_sources:
                query_embedding = self.vector_retriever.compute_embedding(request.query)
                vector_results = await self.vector_retriever.retrieve(
                    query_embedding, request.max_results, request.min_relevance
                )
                all_knowledge.extend(vector_results)

        if (
            request.strategy == RetrievalStrategy.GRAPH_BASED
            or request.strategy == RetrievalStrategy.HYBRID
        ):
            if KnowledgeSource.KNOWLEDGE_GRAPH in request.knowledge_sources:
                graph_results = await self.graph_retriever.retrieve(
                    request.query, request.max_results, request.min_relevance
                )
                all_knowledge.extend(graph_results)

        if (
            request.strategy == RetrievalStrategy.CONTEXTUAL
            or request.strategy == RetrievalStrategy.HYBRID
        ):
            if KnowledgeSource.MEMORY_BANK in request.knowledge_sources:
                context_results = await self.contextual_retriever.retrieve(
                    request.query, request.context, request.max_results, request.min_relevance
                )
                all_knowledge.extend(context_results)

        # 应用过滤器
        if request.filters:
            all_knowledge = self._apply_filters(all_knowledge, request.filters)

        # 去重和重新排序
        all_knowledge = self._deduplicate_and_rerank(all_knowledge, request.max_results)

        return all_knowledge

    def _generate_augmented_prompt(self, query: str, knowledge: List[RetrievedKnowledge]) -> str:
        """生成增强提示"""
        # 选择合适的模板
        template_key = "default"
        if any(
            word in query.lower() for word in ["analyze", "analysis", "security", "vulnerability"]
        ):
            template_key = "analysis"
        elif any(word in query.lower() for word in ["explain", "why", "how", "reason"]):
            template_key = "reasoning"

        template = self.prompt_templates.get(template_key, self.prompt_templates["default"])

        # 格式化知识内容
        knowledge_text = ""
        for i, k in enumerate(knowledge, 1):
            knowledge_text += (
                f"\n### 知识片段 {i} (相关性: {k.relevance_score:.2f}, 来源: {k.source.value})\n"
            )
            knowledge_text += k.content
            knowledge_text += "\n"

        return template.format(query=query, knowledge=knowledge_text)

    def _build_generation_context(
        self, request: RAGRequest, knowledge: List[RetrievedKnowledge]
    ) -> Dict[str, Any]:
        """构建生成上下文"""
        return {
            "query_context": request.context or {},
            "retrieval_strategy": request.strategy.value,
            "knowledge_sources": [source.value for source in request.knowledge_sources],
            "knowledge_summary": {
                "total_count": len(knowledge),
                "by_source": {
                    source.value: len([k for k in knowledge if k.source == source])
                    for source in KnowledgeSource
                },
                "avg_relevance": (
                    sum(k.relevance_score for k in knowledge) / len(knowledge) if knowledge else 0
                ),
                "max_relevance": max(k.relevance_score for k in knowledge) if knowledge else 0,
            },
        }

    def _apply_filters(
        self, knowledge: List[RetrievedKnowledge], filters: Dict[str, Any]
    ) -> List[RetrievedKnowledge]:
        """应用过滤器"""
        filtered = knowledge.copy()

        # 按来源过滤
        if "sources" in filters:
            allowed_sources = set(filters["sources"])
            filtered = [k for k in filtered if k.source.value in allowed_sources]

        # 按最小相关性过滤
        if "min_relevance" in filters:
            min_rel = filters["min_relevance"]
            filtered = [k for k in filtered if k.relevance_score >= min_rel]

        # 按元数据过滤
        if "metadata_filters" in filters:
            for key, value in filters["metadata_filters"].items():
                filtered = [k for k in filtered if k.metadata.get(key) == value]

        return filtered

    def _deduplicate_and_rerank(
        self, knowledge: List[RetrievedKnowledge], max_results: int
    ) -> List[RetrievedKnowledge]:
        """去重和重新排序"""
        # 简单的内容去重
        seen_content = set()
        deduplicated = []

        for k in knowledge:
            content_hash = hashlib.md5(k.content.encode()).hexdigest()  # nosec B324
            if content_hash not in seen_content:
                seen_content.add(content_hash)
                deduplicated.append(k)

        # 按加权分数重新排序
        for k in deduplicated:
            source_weight = self.retrieval_weights.get(k.source, 1.0)
            k.relevance_score = k.relevance_score * source_weight

        deduplicated.sort(key=lambda x: x.relevance_score, reverse=True)

        return deduplicated[:max_results]

    def _update_stats(
        self, request: RAGRequest, knowledge: List[RetrievedKnowledge], retrieval_time: float
    ):
        """更新统计信息"""
        self.stats["total_queries"] += 1
        if knowledge:
            self.stats["successful_retrievals"] += 1

        # 更新平均检索时间
        total = self.stats["total_queries"]
        current_avg = self.stats["average_retrieval_time"]
        new_avg = (current_avg * (total - 1) + retrieval_time) / total
        self.stats["average_retrieval_time"] = new_avg

        # 更新知识来源使用统计
        for k in knowledge:
            self.stats["knowledge_source_usage"][k.source.value] += 1

    def add_knowledge_to_vector_db(self, content: str, metadata: Dict[str, Any]) -> None:
        """添加知识到向量数据库"""
        embedding = self.vector_retriever.compute_embedding(content)
        self.vector_retriever.add_knowledge(content, embedding, metadata)

    def add_knowledge_to_graph(
        self, subject: str, predicate: str, object_: str, metadata: Dict[str, Any]
    ):
        """添加知识到知识图谱"""
        self.graph_retriever.add_knowledge_relation(subject, predicate, object_, metadata)

    def add_context_memory(self, content: str, context_type: str, metadata: Dict[str, Any]) -> None:
        """添加上下文记忆"""
        self.contextual_retriever.add_context(content, context_type, metadata)

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        return self.stats.copy()

    def clear_caches(self) -> None:
        """清理缓存"""
        self.vector_retriever.embeddings_cache.clear()
        logger.info("RAG引擎缓存已清理")
