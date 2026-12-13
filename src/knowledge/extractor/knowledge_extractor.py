"""
知识提取器
--------

从文本中提取结构化知识，并管理知识条目。
"""

import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..embeddings import EmbeddingManager
from ..vector_store import VectorStore
from .chunker import ChunkingStrategy, TextChunker


# 配置日志
logger = logging.getLogger(__name__)


@dataclass
class KnowledgeItem:
    """知识条目"""

    id: str
    """唯一标识符"""

    content: str
    """知识内容"""

    source: str
    """知识来源"""

    category: str
    """知识类别"""

    embedding: Optional[List[float]] = None
    """嵌入向量"""

    metadata: Dict[str, Any] = field(default_factory=dict)
    """元数据"""

    created_at: float = field(default_factory=time.time)
    """创建时间"""

    updated_at: Optional[float] = None
    """更新时间"""

    confidence: float = 1.0
    """可信度（0到1）"""

    tags: List[str] = field(default_factory=list)
    """标签列表"""

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "id": self.id,
            "content": self.content,
            "source": self.source,
            "category": self.category,
            "embedding": self.embedding,
            "metadata": self.metadata,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "confidence": self.confidence,
            "tags": self.tags,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "KnowledgeItem":
        """从字典创建知识条目"""
        return cls(
            id=data["id"],
            content=data["content"],
            source=data["source"],
            category=data["category"],
            embedding=data.get("embedding"),
            metadata=data.get("metadata", {}),
            created_at=data.get("created_at", time.time()),
            updated_at=data.get("updated_at"),
            confidence=data.get("confidence", 1.0),
            tags=data.get("tags", []),
        )


class KnowledgeExtractor:
    """知识提取器，负责从文本中提取和管理知识条目"""

    def __init__(
        self,
        vector_store: VectorStore,
        embedding_manager: EmbeddingManager,
        default_category: str = "general",
        default_chunking: ChunkingStrategy = ChunkingStrategy.PARAGRAPH,
    ):
        """
        初始化知识提取器

        Args:
            vector_store: 向量存储
            embedding_manager: 嵌入管理器
            default_category: 默认知识类别
            default_chunking: 默认分块策略
        """
        self.vector_store = vector_store
        self.embedding_manager = embedding_manager
        self.default_category = default_category
        self.default_chunking = default_chunking

        # 创建分块器
        self.chunker = TextChunker(strategy=default_chunking)

        # 提取统计信息
        self.stats = {"extracted_items": 0, "total_chunks": 0, "processing_time": 0.0}

    def extract_from_text(
        self,
        text: str,
        source: str,
        category: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        chunking: Optional[ChunkingStrategy] = None,
        tags: Optional[List[str]] = None,
    ) -> List[KnowledgeItem]:
        """
        从文本中提取知识

        Args:
            text: 源文本
            source: 知识来源
            category: 知识类别
            metadata: 元数据
            chunking: 分块策略
            tags: 标签列表

        Returns:
            提取的知识条目列表
        """
        start_time = time.time()

        # 使用指定分块策略或默认策略
        if chunking and chunking != self.default_chunking:
            chunker = TextChunker(strategy=chunking)
        else:
            chunker = self.chunker

        # 分块
        chunks = chunker.chunk_text(text)

        # 生成知识条目
        items = []

        for chunk in chunks:
            # 只处理非空块
            chunk = chunk.strip()
            if not chunk:
                continue

            # 创建ID
            item_id = str(uuid.uuid4())

            # 创建知识条目
            item = KnowledgeItem(
                id=item_id,
                content=chunk,
                source=source,
                category=category or self.default_category,
                metadata=metadata or {},
                tags=tags or [],
            )

            items.append(item)

        # 更新统计信息
        self.stats["extracted_items"] += len(items)
        self.stats["total_chunks"] += len(chunks)
        self.stats["processing_time"] += time.time() - start_time

        logger.info(f"从文本提取了 {len(items)} 个知识条目，源: {source}")

        return items

    def add_to_knowledge_base(self, items: List[KnowledgeItem]) -> List[str]:
        """
        将知识条目添加到知识库

        Args:
            items: 知识条目列表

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
            # 准备元数据
            metadata = item.metadata.copy()
            metadata.update(
                {
                    "source": item.source,
                    "category": item.category,
                    "created_at": item.created_at,
                    "confidence": item.confidence,
                    "tags": item.tags,
                }
            )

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
        )

        # 添加到知识库
        return self.add_to_knowledge_base(items)

    def search_knowledge(
        self, query: str, top_k: int = 5, filter_metadata: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """
        搜索知识库

        Args:
            query: 查询文本
            top_k: 返回的最大结果数
            filter_metadata: 元数据过滤条件

        Returns:
            匹配的知识条目列表
        """
        # 生成查询嵌入
        query_embedding = self.embedding_manager.embed_text(query)

        # 查询向量存储
        results = self.vector_store.query(
            query_embedding=query_embedding, top_k=top_k, filter_metadata=filter_metadata
        )

        # 转换结果格式
        knowledge_results = []

        for result in results:
            # 提取元数据
            metadata = result.get("metadata", {})

            # 创建知识条目结构
            knowledge_result = {
                "id": result.get("id", ""),
                "content": result.get("text", ""),
                "source": metadata.get("source", "unknown"),
                "category": metadata.get("category", self.default_category),
                "similarity": 1.0
                - (result.get("distance", 0) if result.get("distance") is not None else 0),
                "metadata": {
                    k: v
                    for k, v in metadata.items()
                    if k not in ["source", "category", "created_at", "confidence", "tags"]
                },
                "created_at": metadata.get("created_at"),
                "confidence": metadata.get("confidence", 1.0),
                "tags": metadata.get("tags", []),
            }

            knowledge_results.append(knowledge_result)

        logger.info(f"查询 '{query}' 返回了 {len(knowledge_results)} 个结果")

        return knowledge_results

    def get_knowledge_item(self, item_id: str) -> Optional[KnowledgeItem]:
        """
        获取特定知识条目

        Args:
            item_id: 知识条目ID

        Returns:
            知识条目，不存在时返回None
        """
        # 从向量存储获取
        result = self.vector_store.get(item_id)

        if not result:
            return None

        # 提取元数据
        metadata = result.get("metadata", {})

        # 创建知识条目
        item = KnowledgeItem(
            id=result.get("id", ""),
            content=result.get("text", ""),
            source=metadata.get("source", "unknown"),
            category=metadata.get("category", self.default_category),
            embedding=result.get("embedding"),
            metadata={
                k: v
                for k, v in metadata.items()
                if k not in ["source", "category", "created_at", "confidence", "tags"]
            },
            created_at=metadata.get("created_at", time.time()),
            updated_at=metadata.get("updated_at"),
            confidence=metadata.get("confidence", 1.0),
            tags=metadata.get("tags", []),
        )

        return item

    def update_knowledge_item(self, item: KnowledgeItem) -> bool:
        """
        更新知识条目

        Args:
            item: 更新后的知识条目

        Returns:
            是否成功更新
        """
        # 确保嵌入存在
        if item.embedding is None:
            item.embedding = self.embedding_manager.embed_text(item.content)

        # 设置更新时间
        item.updated_at = time.time()

        # 准备元数据
        metadata = item.metadata.copy()
        metadata.update(
            {
                "source": item.source,
                "category": item.category,
                "created_at": item.created_at,
                "updated_at": item.updated_at,
                "confidence": item.confidence,
                "tags": item.tags,
            }
        )

        # 更新向量存储
        return self.vector_store.update(
            id=item.id, text=item.content, embedding=item.embedding, metadata=metadata
        )

    def delete_knowledge_item(self, item_id: str) -> bool:
        """
        删除知识条目

        Args:
            item_id: 知识条目ID

        Returns:
            是否成功删除
        """
        return self.vector_store.delete([item_id])

    def get_stats(self) -> Dict[str, Any]:
        """
        获取提取器统计信息

        Returns:
            统计信息字典
        """
        # 获取向量存储统计信息
        store_stats = self.vector_store.get_collection_stats()

        # 合并统计信息
        stats = self.stats.copy()
        stats.update(
            {
                "total_stored_items": store_stats.get("count", 0),
                "collection_name": store_stats.get("name", "unknown"),
            }
        )

        return stats

    def set_chunking_strategy(
        self, strategy: ChunkingStrategy, chunk_size: int = 1024, chunk_overlap: int = 200
    ) -> None:
        """
        设置分块策略

        Args:
            strategy: 分块策略
            chunk_size: 块大小
            chunk_overlap: 块重叠大小
        """
        self.default_chunking = strategy
        self.chunker = TextChunker(
            strategy=strategy, chunk_size=chunk_size, chunk_overlap=chunk_overlap
        )

        logger.info(f"更新分块策略: {strategy.value}, 大小={chunk_size}, 重叠={chunk_overlap}")

    def get_categories(self) -> Set[str]:
        """
        获取所有知识类别

        Returns:
            类别集合
        """
        # 这里需要根据实际情况实现
        # 如果向量存储支持获取唯一字段值，可以直接调用
        # 否则需要遍历所有条目

        # 示例实现（假设没有API直接获取类别）
        return {self.default_category}  # 至少包含默认类别

    def get_sources(self) -> Set[str]:
        """
        获取所有知识来源

        Returns:
            来源集合
        """
        # 类似于get_categories的实现
        return set()  # 需要根据实际情况实现

    def get_tags(self) -> Set[str]:
        """
        获取所有标签

        Returns:
            标签集合
        """
        # 类似于get_categories的实现
        return set()  # 需要根据实际情况实现
