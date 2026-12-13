"""
增强知识提取器
-----------

提供更高准确性和更广覆盖率的知识提取功能，支持上下文感知和实体识别。
"""

import hashlib
import json
import logging
import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..embeddings import EmbeddingManager
from ..vector_store import VectorStore
from .chunker import ChunkingStrategy, TextChunker
from .knowledge_extractor import KnowledgeExtractor, KnowledgeItem


# 配置日志
logger = logging.getLogger(__name__)


@dataclass
class ExtractedEntity:
    """从文本中提取的实体"""

    name: str
    """实体名称"""

    type: str
    """实体类型"""

    context: str
    """实体上下文"""

    relevance: float
    """相关性得分 (0-1)"""

    positions: List[Tuple[int, int]] = field(default_factory=list)
    """文本中的位置 [(start, end), ...]"""

    attributes: Dict[str, str] = field(default_factory=dict)
    """实体属性"""


@dataclass
class EnhancedKnowledgeItem(KnowledgeItem):
    """增强的知识条目"""

    entities: List[ExtractedEntity] = field(default_factory=list)
    """提取的实体"""

    context_before: str = ""
    """前置上下文"""

    context_after: str = ""
    """后置上下文"""

    content_hash: str = ""
    """内容哈希值"""

    relatedness_score: float = 1.0
    """内容相关性得分 (0-1)"""

    def __post_init__(self) -> None:
        """初始化后处理"""
        if not self.content_hash:
            self.content_hash = self._generate_content_hash()

    def _generate_content_hash(self) -> str:
        """生成内容哈希"""
        content_str = self.content.encode("utf-8")
        return hashlib.md5(content_str, usedforsecurity=False).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        result = super().to_dict()
        result.update(
            {
                "entities": [self._entity_to_dict(entity) for entity in self.entities],
                "context_before": self.context_before,
                "context_after": self.context_after,
                "content_hash": self.content_hash,
                "relatedness_score": self.relatedness_score,
            }
        )
        return result

    @staticmethod
    def _entity_to_dict(entity: ExtractedEntity) -> Dict[str, Any]:
        """将实体转换为字典"""
        return {
            "name": entity.name,
            "type": entity.type,
            "context": entity.context,
            "relevance": entity.relevance,
            "positions": entity.positions,
            "attributes": entity.attributes,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EnhancedKnowledgeItem":
        """从字典创建知识条目"""
        # 创建基本条目
        item = super().from_dict(data)

        # 添加增强字段
        enhanced_item = cls(
            id=item.id,
            content=item.content,
            source=item.source,
            category=item.category,
            embedding=item.embedding,
            metadata=item.metadata,
            created_at=item.created_at,
            updated_at=item.updated_at,
            confidence=item.confidence,
            tags=item.tags,
            entities=[],
            context_before=data.get("context_before", ""),
            context_after=data.get("context_after", ""),
            content_hash=data.get("content_hash", ""),
            relatedness_score=data.get("relatedness_score", 1.0),
        )

        # 添加实体
        for entity_data in data.get("entities", []):
            entity = ExtractedEntity(
                name=entity_data["name"],
                type=entity_data["type"],
                context=entity_data["context"],
                relevance=entity_data["relevance"],
                positions=entity_data.get("positions", []),
                attributes=entity_data.get("attributes", {}),
            )
            enhanced_item.entities.append(entity)

        return enhanced_item

    @classmethod
    def from_knowledge_item(cls, item: KnowledgeItem) -> "EnhancedKnowledgeItem":
        """从基本知识条目创建增强条目"""
        return cls(
            id=item.id,
            content=item.content,
            source=item.source,
            category=item.category,
            embedding=item.embedding,
            metadata=item.metadata,
            created_at=item.created_at,
            updated_at=item.updated_at,
            confidence=item.confidence,
            tags=item.tags,
        )


class EntityExtractor:
    """实体提取器"""

    def __init__(self, entity_patterns: Optional[Dict[str, List[str]]] = None) -> None:
        """
        初始化实体提取器

        Args:
            entity_patterns: 实体模式字典 {entity_type: [regex_patterns]}
        """
        self.entity_patterns = entity_patterns or {}
        self._compile_patterns()

        # 添加默认模式
        self._add_default_patterns()

    def _compile_patterns(self) -> None:
        """编译正则表达式模式"""
        self.compiled_patterns = {}

        for entity_type, patterns in self.entity_patterns.items():
            self.compiled_patterns[entity_type] = [
                re.compile(pattern, re.IGNORECASE) for pattern in patterns
            ]

    def _add_default_patterns(self) -> None:
        """添加默认实体模式"""
        # 函数名模式
        if "function" not in self.entity_patterns:
            function_patterns = [
                r"\b[a-zA-Z_][a-zA-Z0-9_]*\s*\([^)]*\)",  # 函数调用
                r"(?:function|def)\s+([a-zA-Z_][a-zA-Z0-9_]*)",  # 函数定义
                r"\b(get|set|is|has|check|find|create|update|delete|process|handle)[A-Z][a-zA-Z0-9_]*\b",  # 驼峰命名法函数
            ]
            self.entity_patterns["function"] = function_patterns
            self.compiled_patterns["function"] = [
                re.compile(pattern, re.IGNORECASE) for pattern in function_patterns
            ]

        # 变量名模式
        if "variable" not in self.entity_patterns:
            variable_patterns = [
                r"\b(var|let|const)\s+([a-zA-Z_][a-zA-Z0-9_]*)",  # JS变量声明
                r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*[^=]",  # 变量赋值
                r"\b(int|string|float|double|bool|char)\s+([a-zA-Z_][a-zA-Z0-9_]*)",  # 类型声明
            ]
            self.entity_patterns["variable"] = variable_patterns
            self.compiled_patterns["variable"] = [
                re.compile(pattern, re.IGNORECASE) for pattern in variable_patterns
            ]

        # 类名模式
        if "class" not in self.entity_patterns:
            class_patterns = [
                r"\b(class|struct|interface)\s+([A-Z][a-zA-Z0-9_]*)",  # 类定义
                r"\bnew\s+([A-Z][a-zA-Z0-9_]*)\b",  # 实例化
                r"\b([A-Z][a-zA-Z0-9_]*)\.[a-zA-Z0-9_]+\b",  # 类方法调用
            ]
            self.entity_patterns["class"] = class_patterns
            self.compiled_patterns["class"] = [
                re.compile(pattern, re.IGNORECASE) for pattern in class_patterns
            ]

        # 文件路径模式
        if "filepath" not in self.entity_patterns:
            filepath_patterns = [
                r"\b(\/[a-zA-Z0-9_\-\.]+)+",  # Unix路径
                r"\b([a-zA-Z]:)?\\([a-zA-Z0-9_\-\.]+\\)+",  # Windows路径
                r"\b([a-zA-Z0-9_\-\.]+\.[a-zA-Z0-9]+)\b",  # 文件名
            ]
            self.entity_patterns["filepath"] = filepath_patterns
            self.compiled_patterns["filepath"] = [
                re.compile(pattern, re.IGNORECASE) for pattern in filepath_patterns
            ]

    def extract_entities(self, text: str) -> List[ExtractedEntity]:
        """
        从文本中提取实体

        Args:
            text: 要分析的文本

        Returns:
            提取的实体列表
        """
        entities = []

        # 对每种实体类型应用模式
        for entity_type, patterns in self.compiled_patterns.items():
            for pattern in patterns:
                # 查找所有匹配
                for match in pattern.finditer(text):
                    # 提取匹配文本
                    match_text = match.group(0).strip()
                    if not match_text:
                        continue

                    # 提取上下文 (最多100个字符)
                    start, end = match.span()
                    context_start = max(0, start - 50)
                    context_end = min(len(text), end + 50)

                    context = text[context_start:context_end]

                    # 检查是否为重复实体
                    is_duplicate = False
                    for entity in entities:
                        if entity.name == match_text and entity.type == entity_type:
                            # 更新位置列表
                            entity.positions.append(match.span())
                            is_duplicate = True
                            break

                    if not is_duplicate:
                        # 创建新实体
                        entity = ExtractedEntity(
                            name=match_text,
                            type=entity_type,
                            context=context,
                            relevance=0.8,  # 默认相关性
                            positions=[match.span()],
                        )
                        entities.append(entity)

        # 按相关性和名称长度对实体进行排序
        entities.sort(key=lambda x: (x.relevance, len(x.name)), reverse=True)

        return entities


class ContextExtractor:
    """上下文提取器"""

    def extract_context(
        self, text: str, chunk_text: str, window_size: int = 200
    ) -> Tuple[str, str]:
        """
        提取前后上下文

        Args:
            text: 原始完整文本
            chunk_text: 当前块文本
            window_size: 上下文窗口大小

        Returns:
            (前置上下文, 后置上下文)
        """
        # 找到块在原始文本中的位置
        chunk_start = text.find(chunk_text)

        # 如果找不到，返回空上下文
        if chunk_start == -1:
            return "", ""

        chunk_end = chunk_start + len(chunk_text)

        # 提取前置上下文
        context_before_start = max(0, chunk_start - window_size)
        context_before = text[context_before_start:chunk_start].strip()

        # 提取后置上下文
        context_after_end = min(len(text), chunk_end + window_size)
        context_after = text[chunk_end:context_after_end].strip()

        return context_before, context_after


class RelatednessCalculator:
    """内容相关性计算器"""

    def __init__(self, embedding_manager: EmbeddingManager) -> None:
        """
        初始化相关性计算器

        Args:
            embedding_manager: 嵌入管理器
        """
        self.embedding_manager = embedding_manager

    def calculate_relatedness(self, chunks: List[str]) -> List[float]:
        """
        计算文本块之间的相关性

        Args:
            chunks: 文本块列表

        Returns:
            相关性得分列表
        """
        if not chunks:
            return []

        # 计算嵌入
        embeddings = self.embedding_manager.embed_texts(chunks)

        # 如果只有一个块，返回满分
        if len(chunks) == 1:
            return [1.0]

        # 计算每个块与整体的相关性
        scores = []

        for i, emb in enumerate(embeddings):
            # 计算平均相似度
            total_sim = 0.0
            for j, other_emb in enumerate(embeddings):
                if i != j:
                    total_sim += self._cosine_similarity(emb, other_emb)

            avg_sim = total_sim / (len(embeddings) - 1)
            scores.append(avg_sim)

        return scores

    def _cosine_similarity(self, vec1: List[float], vec2: List[float]) -> float:
        """计算余弦相似度"""
        if not vec1 or not vec2:
            return 0.0

        dot_product = sum(a * b for a, b in zip(vec1, vec2))
        norm1 = sum(a * a for a in vec1) ** 0.5
        norm2 = sum(b * b for b in vec2) ** 0.5

        if norm1 * norm2 == 0:
            return 0.0

        return dot_product / (norm1 * norm2)


class EnhancedKnowledgeExtractor(KnowledgeExtractor):
    """增强知识提取器，提供更高准确性和更广覆盖率"""

    def __init__(
        self,
        vector_store: VectorStore,
        embedding_manager: EmbeddingManager,
        default_category: str = "general",
        default_chunking: ChunkingStrategy = ChunkingStrategy.INTELLIGENT,
        entity_patterns: Optional[Dict[str, List[str]]] = None,
        min_chunk_size: int = 100,
        context_window: int = 200,
        deduplication_threshold: float = 0.85,
    ):
        """
        初始化增强知识提取器

        Args:
            vector_store: 向量存储
            embedding_manager: 嵌入管理器
            default_category: 默认知识类别
            default_chunking: 默认分块策略
            entity_patterns: 实体模式字典
            min_chunk_size: 最小块大小
            context_window: 上下文窗口大小
            deduplication_threshold: 去重阈值
        """
        super().__init__(
            vector_store=vector_store,
            embedding_manager=embedding_manager,
            default_category=default_category,
            default_chunking=default_chunking,
        )

        # 初始化辅助组件
        self.entity_extractor = EntityExtractor(entity_patterns)
        self.context_extractor = ContextExtractor()
        self.relatedness_calculator = RelatednessCalculator(embedding_manager)

        # 配置参数
        self.min_chunk_size = min_chunk_size
        self.context_window = context_window
        self.deduplication_threshold = deduplication_threshold

        # 增强统计信息
        self.enhanced_stats = {
            "extracted_entities": 0,
            "duplicates_avoided": 0,
            "low_quality_filtered": 0,
        }

    def extract_from_text(
        self,
        text: str,
        source: str,
        category: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        chunking: Optional[ChunkingStrategy] = None,
        tags: Optional[List[str]] = None,
        extract_entities: bool = True,
        extract_context: bool = True,
        calculate_relatedness: bool = True,
        remove_duplicates: bool = True,
        min_quality_score: float = 0.5,
    ) -> List[EnhancedKnowledgeItem]:
        """
        从文本中提取知识，包括实体、上下文和相关性

        Args:
            text: 源文本
            source: 知识来源
            category: 知识类别
            metadata: 元数据
            chunking: 分块策略
            tags: 标签列表
            extract_entities: 是否提取实体
            extract_context: 是否提取上下文
            calculate_relatedness: 是否计算相关性
            remove_duplicates: 是否移除重复项
            min_quality_score: 最低质量得分

        Returns:
            增强知识条目列表
        """
        start_time = time.time()

        # 使用指定分块策略或默认策略
        if chunking and chunking != self.default_chunking:
            chunker = TextChunker(strategy=chunking)
        else:
            chunker = self.chunker

        # 分块
        chunks = chunker.chunk_text(text)

        # 过滤太小的块
        chunks = [chunk for chunk in chunks if len(chunk.strip()) >= self.min_chunk_size]

        # 计算相关性
        relatedness_scores = [1.0] * len(chunks)
        if calculate_relatedness and len(chunks) > 1:
            relatedness_scores = self.relatedness_calculator.calculate_relatedness(chunks)

        # 生成知识条目
        items = []

        for i, chunk in enumerate(chunks):
            # 只处理非空块
            chunk = chunk.strip()
            if not chunk:
                continue

            # 检查质量得分
            if relatedness_scores[i] < min_quality_score:
                self.enhanced_stats["low_quality_filtered"] += 1
                continue

            # 创建ID
            item_id = str(uuid.uuid4())

            # 提取上下文
            context_before, context_after = "", ""
            if extract_context:
                context_before, context_after = self.context_extractor.extract_context(
                    text, chunk, self.context_window
                )

            # 创建知识条目
            basic_item = KnowledgeItem(
                id=item_id,
                content=chunk,
                source=source,
                category=category or self.default_category,
                metadata=metadata or {},
                tags=tags or [],
            )

            # 增强为增强知识条目
            item = EnhancedKnowledgeItem.from_knowledge_item(basic_item)

            # 设置上下文
            item.context_before = context_before
            item.context_after = context_after

            # 设置相关性得分
            item.relatedness_score = relatedness_scores[i]

            # 提取实体
            if extract_entities:
                entities = self.entity_extractor.extract_entities(chunk)
                item.entities = entities
                self.enhanced_stats["extracted_entities"] += len(entities)

            items.append(item)

        # 去重
        if remove_duplicates and len(items) > 1:
            items = self._remove_duplicates(items)

        # 更新统计信息
        self.stats["extracted_items"] += len(items)
        self.stats["total_chunks"] += len(chunks)
        self.stats["processing_time"] += time.time() - start_time

        logger.info(f"从文本提取了 {len(items)} 个知识条目，源: {source}")

        return items

    def _remove_duplicates(self, items: List[EnhancedKnowledgeItem]) -> List[EnhancedKnowledgeItem]:
        """
        移除重复的知识条目

        Args:
            items: 知识条目列表

        Returns:
            去重后的条目列表
        """
        # 使用内容哈希进行初步过滤
        unique_items = {}
        duplicates = 0

        for item in items:
            if item.content_hash in unique_items:
                # 完全相同的内容
                duplicates += 1
                # 保留相关性更高的条目
                if item.relatedness_score > unique_items[item.content_hash].relatedness_score:
                    unique_items[item.content_hash] = item
            else:
                unique_items[item.content_hash] = item

        # 进一步检查内容相似度
        if self.embedding_manager:
            # 生成嵌入
            dedup_items = list(unique_items.values())
            content_list = [item.content for item in dedup_items]
            embeddings = self.embedding_manager.embed_texts(content_list)

            # 设置嵌入
            for i, item in enumerate(dedup_items):
                item.embedding = embeddings[i]

            # 构建相似度矩阵
            to_remove = set()
            for i in range(len(dedup_items)):
                if i in to_remove:
                    continue

                for j in range(i + 1, len(dedup_items)):
                    if j in to_remove:
                        continue

                    # 计算相似度
                    sim = self.relatedness_calculator._cosine_similarity(
                        dedup_items[i].embedding, dedup_items[j].embedding
                    )

                    # 如果相似度超过阈值，去除相关性较低的条目
                    if sim >= self.deduplication_threshold:
                        duplicates += 1
                        if dedup_items[i].relatedness_score >= dedup_items[j].relatedness_score:
                            to_remove.add(j)
                        else:
                            to_remove.add(i)
                            break  # i已被移除，退出内层循环

            # 移除重复项
            dedup_items = [item for i, item in enumerate(dedup_items) if i not in to_remove]

            # 更新统计信息
            duplicates_removed = len(unique_items) - len(dedup_items)
            self.enhanced_stats["duplicates_avoided"] += duplicates + duplicates_removed

            return dedup_items

        # 如果没有嵌入管理器，仅返回基于哈希的去重结果
        self.enhanced_stats["duplicates_avoided"] += duplicates
        return list(unique_items.values())

    def add_to_knowledge_base(self, items: List[EnhancedKnowledgeItem]) -> List[str]:
        """
        将增强知识条目添加到知识库

        Args:
            items: 增强知识条目列表

        Returns:
            添加的条目ID列表
        """
        if not items:
            return []

        # 生成嵌入
        contents = [item.content for item in items]
        embeddings = self.embedding_manager.embed_texts(contents)

        # 设置嵌入向量
        for item, embedding in zip(items, embeddings):
            item.embedding = embedding

        # 准备存储数据
        texts = contents
        vectors = embeddings
        metadata_list = []
        ids = []

        for item in items:
            # 增强元数据
            metadata = item.metadata.copy()

            # 添加基本信息
            metadata.update(
                {
                    "source": item.source,
                    "category": item.category,
                    "created_at": item.created_at,
                    "confidence": item.confidence,
                    "tags": item.tags,
                    "relatedness_score": item.relatedness_score,
                    "content_hash": item.content_hash,
                }
            )

            # 添加上下文信息
            if item.context_before:
                metadata["context_before"] = item.context_before[:200]  # 限制大小

            if item.context_after:
                metadata["context_after"] = item.context_after[:200]  # 限制大小

            # 添加实体信息
            if item.entities:
                # 提取最重要的实体（最多5个）
                top_entities = sorted(item.entities, key=lambda e: e.relevance, reverse=True)[:5]

                # 添加实体信息
                metadata["entities"] = [
                    {"name": entity.name, "type": entity.type, "relevance": entity.relevance}
                    for entity in top_entities
                ]

                # 从实体提取额外标签
                entity_tags = [
                    f"entity:{entity.type}:{entity.name.lower()}"
                    for entity in top_entities
                    if len(entity.name) < 30
                ]  # 避免过长的标签

                # 添加实体标签
                if "tags" not in metadata:
                    metadata["tags"] = []
                metadata["tags"].extend(entity_tags)

            metadata_list.append(metadata)
            ids.append(item.id)

        # 添加到向量存储
        stored_ids = self.vector_store.add(
            texts=texts, embeddings=vectors, metadata=metadata_list, ids=ids
        )

        logger.info(f"添加了 {len(stored_ids)} 个知识条目到知识库")

        return stored_ids

    def extract_and_add(
        self,
        text: str,
        source: str,
        category: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        chunking: Optional[ChunkingStrategy] = None,
        tags: Optional[List[str]] = None,
        extract_entities: bool = True,
        extract_context: bool = True,
        calculate_relatedness: bool = True,
        remove_duplicates: bool = True,
        min_quality_score: float = 0.5,
    ) -> List[str]:
        """
        从文本中提取知识并添加到知识库

        Args:
            text: 源文本
            source: 知识来源
            category: 知识类别
            metadata: 元数据
            chunking: 分块策略
            tags: 标签列表
            extract_entities: 是否提取实体
            extract_context: 是否提取上下文
            calculate_relatedness: 是否计算相关性
            remove_duplicates: 是否移除重复项
            min_quality_score: 最低质量得分

        Returns:
            添加的条目ID列表
        """
        # 提取知识
        items = self.extract_from_text(
            text=text,
            source=source,
            category=category,
            metadata=metadata,
            chunking=chunking,
            tags=tags,
            extract_entities=extract_entities,
            extract_context=extract_context,
            calculate_relatedness=calculate_relatedness,
            remove_duplicates=remove_duplicates,
            min_quality_score=min_quality_score,
        )

        # 添加到知识库
        return self.add_to_knowledge_base(items)

    def search_knowledge(
        self,
        query: str,
        top_k: int = 5,
        filter_metadata: Optional[Dict[str, Any]] = None,
        boost_by_relatedness: bool = True,
    ) -> List[Dict[str, Any]]:
        """
        搜索知识库，支持基于相关性的提升

        Args:
            query: 查询文本
            top_k: 返回的最大结果数
            filter_metadata: 元数据过滤条件
            boost_by_relatedness: 是否根据相关性提升分数

        Returns:
            匹配的知识条目列表
        """
        # 生成查询嵌入
        query_embedding = self.embedding_manager.embed_text(query)

        # 查询向量存储
        results = self.vector_store.query(
            query_embedding=query_embedding,
            top_k=top_k * 2,  # 获取更多结果进行重排序
            filter_metadata=filter_metadata,
        )

        # 提取实体（用于提升包含相同实体的结果）
        query_entities = self.entity_extractor.extract_entities(query)
        query_entity_names = {entity.name.lower() for entity in query_entities}

        # 重新评分
        scored_results = []

        for result in results:
            # 基础分数 (余弦相似度)
            base_score = 1.0 - (
                result.get("distance", 0) if result.get("distance") is not None else 0
            )

            # 提取元数据
            metadata = result.get("metadata", {})

            # 应用相关性提升
            score = base_score
            if boost_by_relatedness:
                # 相关性提升
                relatedness = metadata.get("relatedness_score", 0.5)
                score = base_score * 0.7 + relatedness * 0.3

                # 实体匹配提升
                result_entities = metadata.get("entities", [])
                matching_entities = 0
                for entity in result_entities:
                    if entity["name"].lower() in query_entity_names:
                        matching_entities += 1

                if matching_entities > 0:
                    entity_boost = min(0.2, matching_entities * 0.05)  # 最大提升0.2
                    score += entity_boost

            # 创建知识条目结构
            knowledge_result = {
                "id": result.get("id", ""),
                "content": result.get("text", ""),
                "source": metadata.get("source", "unknown"),
                "category": metadata.get("category", self.default_category),
                "similarity": score,
                "metadata": {
                    k: v
                    for k, v in metadata.items()
                    if k not in ["source", "category", "created_at", "confidence", "tags"]
                },
                "created_at": metadata.get("created_at"),
                "confidence": metadata.get("confidence", 1.0),
                "tags": metadata.get("tags", []),
                "context_before": metadata.get("context_before", ""),
                "context_after": metadata.get("context_after", ""),
                "entities": metadata.get("entities", []),
                "relatedness_score": metadata.get("relatedness_score", 1.0),
            }

            scored_results.append((knowledge_result, score))

        # 按分数排序
        scored_results.sort(key=lambda x: x[1], reverse=True)

        # 返回前K个结果
        return [item for item, _ in scored_results[:top_k]]

    def get_enhanced_stats(self) -> Dict[str, Any]:
        """
        获取增强提取器统计信息

        Returns:
            统计信息字典
        """
        # 获取基本统计信息
        stats = self.get_stats()

        # 添加增强统计信息
        stats.update(self.enhanced_stats)

        return stats
