"""
向量存储管理器模块

提供与ChromaDB的集成，用于存储和检索实体和关系的向量表示。
支持语义搜索、最近邻查询和元数据过滤。
"""

import json
import logging
import os
import threading
import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, Generic, List, Optional, Set, Tuple, TypeVar, Union, cast


# 尝试导入ChromaDB (chromadb 1.5.0 on Python 3.14 raises ConfigError, not ImportError)
try:
    import chromadb
    from chromadb.config import Settings
    from chromadb.utils import embedding_functions

    CHROMADB_AVAILABLE = True
except Exception:
    CHROMADB_AVAILABLE = False

# 尝试导入sentence-transformers用于嵌入
try:
    from sentence_transformers import SentenceTransformer

    SENTENCE_TRANSFORMERS_AVAILABLE = True
except ImportError:
    SENTENCE_TRANSFORMERS_AVAILABLE = False

# 导入线程安全单例
from .utils import Singleton


logger = logging.getLogger(__name__)


@dataclass
class EmbeddingConfig:
    """向量嵌入配置"""

    model_name: str = "all-MiniLM-L6-v2"  # 嵌入模型名称
    dimension: int = 384  # 嵌入向量维度
    chunk_size: int = 512  # 文本分块大小
    batch_size: int = 16  # 批处理大小
    normalize: bool = True  # 是否规范化向量
    cache_dir: Optional[str] = None  # 缓存目录


@dataclass
class SearchResult:
    """搜索结果"""

    id: str  # 实体或关系ID
    score: float  # 相似度分数
    metadata: Dict[str, Any]  # 元数据
    distance: float  # 向量距离
    content: Optional[str] = None  # 内容
    embedding: Optional[List[float]] = None  # 向量


class VectorStorageManager(metaclass=Singleton):
    """
    向量存储管理器

    提供对ChromaDB的高级抽象，管理实体和关系的向量表示，
    支持语义搜索和基于向量相似度的推理。
    """

    def __init__(
        self,
        persist_directory: str = "./vector_db",
        embedding_config: Optional[EmbeddingConfig] = None,
        collection_name: str = "knowledge_graph",
        create_if_not_exists: bool = True,
    ):
        """
        初始化向量存储管理器

        Args:
            persist_directory: 持久化目录
            embedding_config: 嵌入配置
            collection_name: 集合名称
            create_if_not_exists: 如果不存在是否创建
        """
        self.persist_directory = persist_directory
        self.collection_name = collection_name
        self.embedding_config = embedding_config or EmbeddingConfig()

        # 初始化客户端和集合
        self.client = None
        self.collection = None
        self.embedding_function = None
        self.lock = threading.Lock()

        # 初始化ChromaDB
        if CHROMADB_AVAILABLE:
            self._init_chroma(create_if_not_exists)
        else:
            logger.warning("ChromaDB未安装，向量存储功能将不可用")

    def _init_chroma(self, create_if_not_exists: bool) -> None:
        """
        初始化ChromaDB客户端和集合

        Args:
            create_if_not_exists: 如果不存在是否创建
        """
        try:
            # 确保持久化目录存在
            os.makedirs(self.persist_directory, exist_ok=True)

            # 创建客户端
            self.client = chromadb.PersistentClient(
                path=self.persist_directory, settings=Settings(anonymized_telemetry=False)
            )

            # 设置嵌入函数
            self._setup_embedding_function()

            # 获取或创建集合
            if create_if_not_exists:
                self.collection = self.client.get_or_create_collection(
                    name=self.collection_name,
                    embedding_function=self.embedding_function,
                    metadata={"hnsw:space": "cosine"},  # 使用余弦相似度
                )
            else:
                try:
                    self.collection = self.client.get_collection(
                        name=self.collection_name, embedding_function=self.embedding_function
                    )
                except Exception as e:
                    logger.error(f"获取集合失败: {e}")
                    self.collection = None

            logger.info(f"ChromaDB初始化完成，集合: {self.collection_name}")

        except Exception as e:
            logger.error(f"初始化ChromaDB失败: {e}")
            self.client = None
            self.collection = None

    def _setup_embedding_function(self) -> None:
        """设置嵌入函数"""
        try:
            # 如果sentence-transformers可用，使用本地嵌入
            if SENTENCE_TRANSFORMERS_AVAILABLE:
                self.embedding_function = embedding_functions.SentenceTransformerEmbeddingFunction(
                    model_name=self.embedding_config.model_name,
                    normalize=self.embedding_config.normalize,
                )
            else:
                # 否则使用默认的OpenAI嵌入(需要API密钥)
                self.embedding_function = None
                logger.warning("SentenceTransformer未安装，将使用默认嵌入函数")
        except Exception as e:
            logger.error(f"设置嵌入函数失败: {e}")
            self.embedding_function = None

    def is_available(self) -> bool:
        """
        检查向量存储是否可用

        Returns:
            是否可用
        """
        return CHROMADB_AVAILABLE and self.client is not None and self.collection is not None

    def _prepare_metadata(self, metadata: Dict[str, Any]) -> Dict[str, Any]:
        """
        准备元数据，确保所有值是字符串

        Args:
            metadata: 原始元数据

        Returns:
            处理后的元数据
        """
        result = {}

        for key, value in metadata.items():
            if isinstance(value, (str, int, float, bool)):
                result[key] = str(value)
            elif isinstance(value, (list, dict)):
                result[key] = json.dumps(value, ensure_ascii=False)
            elif value is None:
                continue
            else:
                result[key] = str(value)

        return result

    def add_entity(
        self,
        id: str,
        content: str,
        metadata: Dict[str, Any],
        embedding: Optional[List[float]] = None,
    ) -> bool:
        """
        添加实体到向量存储

        Args:
            id: 实体ID
            content: 实体内容
            metadata: 元数据
            embedding: 可选的预计算嵌入

        Returns:
            是否成功添加
        """
        if not self.is_available():
            logger.error("向量存储不可用")
            return False

        try:
            # 准备元数据
            meta = self._prepare_metadata(metadata)

            with self.lock:
                # 添加到集合
                if embedding is not None:
                    self.collection.upsert(
                        ids=[id], embeddings=[embedding], metadatas=[meta], documents=[content]
                    )
                else:
                    self.collection.upsert(ids=[id], metadatas=[meta], documents=[content])

            return True

        except Exception as e:
            logger.error(f"添加实体到向量存储失败: {e}")
            return False

    def add_entities(
        self,
        ids: List[str],
        contents: List[str],
        metadatas: List[Dict[str, Any]],
        embeddings: Optional[List[List[float]]] = None,
    ) -> bool:
        """
        批量添加实体到向量存储

        Args:
            ids: 实体ID列表
            contents: 实体内容列表
            metadatas: 元数据列表
            embeddings: 可选的预计算嵌入列表

        Returns:
            是否成功添加
        """
        if not self.is_available():
            logger.error("向量存储不可用")
            return False

        if len(ids) != len(contents) or len(ids) != len(metadatas):
            logger.error("ID、内容和元数据数量不匹配")
            return False

        if embeddings is not None and len(ids) != len(embeddings):
            logger.error("ID和嵌入数量不匹配")
            return False

        try:
            # 准备元数据
            metas = [self._prepare_metadata(meta) for meta in metadatas]

            with self.lock:
                # 批量添加到集合
                if embeddings is not None:
                    self.collection.upsert(
                        ids=ids, embeddings=embeddings, metadatas=metas, documents=contents
                    )
                else:
                    self.collection.upsert(ids=ids, metadatas=metas, documents=contents)

            return True

        except Exception as e:
            logger.error(f"批量添加实体到向量存储失败: {e}")
            return False

    def get(self, id: str) -> Optional[Dict[str, Any]]:
        """
        获取实体

        Args:
            id: 实体ID

        Returns:
            实体数据或None
        """
        if not self.is_available():
            logger.error("向量存储不可用")
            return None

        try:
            result = self.collection.get(ids=[id], include=["metadatas", "documents", "embeddings"])

            if result["ids"] and len(result["ids"]) > 0:
                return {
                    "id": result["ids"][0],
                    "metadata": result["metadatas"][0] if result["metadatas"] else {},
                    "content": result["documents"][0] if result["documents"] else None,
                    "embedding": result["embeddings"][0] if result["embeddings"] else None,
                }

            return None

        except Exception as e:
            logger.error(f"获取实体失败: {e}")
            return None

    def delete(self, id: str) -> bool:
        """
        删除实体

        Args:
            id: 实体ID

        Returns:
            是否成功删除
        """
        if not self.is_available():
            logger.error("向量存储不可用")
            return False

        try:
            self.collection.delete(ids=[id])
            return True

        except Exception as e:
            logger.error(f"删除实体失败: {e}")
            return False

    def delete_many(self, ids: List[str]) -> bool:
        """
        批量删除实体

        Args:
            ids: 实体ID列表

        Returns:
            是否成功删除
        """
        if not self.is_available():
            logger.error("向量存储不可用")
            return False

        try:
            self.collection.delete(ids=ids)
            return True

        except Exception as e:
            logger.error(f"批量删除实体失败: {e}")
            return False

    def search(
        self,
        query: str,
        filter: Optional[Dict[str, Any]] = None,
        n_results: int = 10,
        include_embeddings: bool = False,
    ) -> List[SearchResult]:
        """
        搜索最相似的实体

        Args:
            query: 查询文本
            filter: 元数据过滤器
            n_results: 结果数量
            include_embeddings: 是否包含嵌入向量

        Returns:
            搜索结果列表
        """
        if not self.is_available():
            logger.error("向量存储不可用")
            return []

        try:
            include = ["metadatas", "documents", "distances"]
            if include_embeddings:
                include.append("embeddings")

            results = self.collection.query(
                query_texts=[query], n_results=n_results, where=filter, include=include
            )

            if not results["ids"] or not results["ids"][0]:
                return []

            search_results = []
            for i, item_id in enumerate(results["ids"][0]):
                result = SearchResult(
                    id=item_id,
                    score=1.0 - results["distances"][0][i],  # 转换距离为相似度
                    distance=results["distances"][0][i],
                    metadata=results["metadatas"][0][i] if results["metadatas"] else {},
                    content=results["documents"][0][i] if results["documents"] else None,
                )

                if include_embeddings and results.get("embeddings"):
                    result.embedding = results["embeddings"][0][i]

                search_results.append(result)

            return search_results

        except Exception as e:
            logger.error(f"搜索实体失败: {e}")
            return []

    def search_by_vector(
        self,
        embedding: List[float],
        filter: Optional[Dict[str, Any]] = None,
        n_results: int = 10,
        include_embeddings: bool = False,
    ) -> List[SearchResult]:
        """
        使用向量搜索最相似的实体

        Args:
            embedding: 查询向量
            filter: 元数据过滤器
            n_results: 结果数量
            include_embeddings: 是否包含嵌入向量

        Returns:
            搜索结果列表
        """
        if not self.is_available():
            logger.error("向量存储不可用")
            return []

        try:
            include = ["metadatas", "documents", "distances"]
            if include_embeddings:
                include.append("embeddings")

            results = self.collection.query(
                query_embeddings=[embedding], n_results=n_results, where=filter, include=include
            )

            if not results["ids"] or not results["ids"][0]:
                return []

            search_results = []
            for i, item_id in enumerate(results["ids"][0]):
                result = SearchResult(
                    id=item_id,
                    score=1.0 - results["distances"][0][i],  # 转换距离为相似度
                    distance=results["distances"][0][i],
                    metadata=results["metadatas"][0][i] if results["metadatas"] else {},
                    content=results["documents"][0][i] if results["documents"] else None,
                )

                if include_embeddings and results.get("embeddings"):
                    result.embedding = results["embeddings"][0][i]

                search_results.append(result)

            return search_results

        except Exception as e:
            logger.error(f"向量搜索实体失败: {e}")
            return []

    def get_nearest_neighbors(
        self, id: str, n_results: int = 10, filter: Optional[Dict[str, Any]] = None
    ) -> List[SearchResult]:
        """
        获取最近邻实体

        Args:
            id: 实体ID
            n_results: 结果数量
            filter: 元数据过滤器

        Returns:
            搜索结果列表
        """
        if not self.is_available():
            logger.error("向量存储不可用")
            return []

        # 先获取实体
        entity = self.get(id)
        if not entity or not entity.get("embedding"):
            logger.error(f"实体 {id} 不存在或没有嵌入向量")
            return []

        # 使用实体的嵌入向量进行搜索
        results = self.search_by_vector(
            embedding=entity["embedding"],
            filter=filter,
            n_results=n_results + 1,  # 额外获取一个结果，因为会包含自身
        )

        # 移除自身
        return [r for r in results if r.id != id]

    def list_collections(self) -> List[str]:
        """
        列出所有集合

        Returns:
            集合名称列表
        """
        if not self.is_available():
            logger.error("向量存储不可用")
            return []

        try:
            collections = self.client.list_collections()
            return [col.name for col in collections]

        except Exception as e:
            logger.error(f"列出集合失败: {e}")
            return []

    def get_stats(self) -> Dict[str, Any]:
        """
        获取向量存储统计信息

        Returns:
            统计信息
        """
        if not self.is_available():
            logger.error("向量存储不可用")
            return {}

        try:
            # 获取集合计数
            count = self.collection.count()

            stats = {
                "name": self.collection_name,
                "count": count,
                "embedding_model": self.embedding_config.model_name,
                "dimension": self.embedding_config.dimension,
                "persist_directory": self.persist_directory,
            }

            return stats

        except Exception as e:
            logger.error(f"获取统计信息失败: {e}")
            return {}

    def create_embedding(self, text: str) -> Optional[List[float]]:
        """
        为文本创建嵌入向量

        Args:
            text: 文本

        Returns:
            嵌入向量或None
        """
        if not self.embedding_function:
            logger.error("嵌入函数不可用")
            return None

        try:
            # 生成嵌入
            embeddings = self.embedding_function([text])
            if embeddings and len(embeddings) > 0:
                return cast(List[float], embeddings[0])
            return None

        except Exception as e:
            logger.error(f"创建嵌入向量失败: {e}")
            return None

    def create_embeddings(self, texts: List[str]) -> List[Optional[List[float]]]:
        """
        为多个文本创建嵌入向量

        Args:
            texts: 文本列表

        Returns:
            嵌入向量列表
        """
        if not self.embedding_function:
            logger.error("嵌入函数不可用")
            return [None] * len(texts)

        try:
            # 分批处理，避免内存问题
            batch_size = self.embedding_config.batch_size
            all_embeddings = []

            for i in range(0, len(texts), batch_size):
                batch = texts[i : i + batch_size]
                batch_embeddings = self.embedding_function(batch)
                all_embeddings.extend(batch_embeddings)

            return all_embeddings

        except Exception as e:
            logger.error(f"批量创建嵌入向量失败: {e}")
            return [None] * len(texts)

    def reset(self) -> bool:
        """
        重置向量存储（删除所有数据）

        Returns:
            是否成功重置
        """
        if not self.is_available():
            logger.error("向量存储不可用")
            return False

        try:
            with self.lock:
                # 删除集合
                self.client.delete_collection(self.collection_name)

                # 重新创建集合
                self.collection = self.client.create_collection(
                    name=self.collection_name,
                    embedding_function=self.embedding_function,
                    metadata={"hnsw:space": "cosine"},
                )

            return True

        except Exception as e:
            logger.error(f"重置向量存储失败: {e}")
            return False

    def persist(self) -> bool:
        """
        持久化向量存储

        Returns:
            是否成功持久化
        """
        if not self.is_available():
            logger.error("向量存储不可用")
            return False

        try:
            self.client.persist()
            return True

        except Exception as e:
            logger.error(f"持久化向量存储失败: {e}")
            return False
