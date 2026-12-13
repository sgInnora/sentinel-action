"""
Chroma向量数据库适配器
提供与Chroma向量数据库的集成。
"""

import json
import logging
import os
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np

# 【c704 性能优化】懒加载导入——重型依赖延迟到实际使用时才导入
# 【根因】chromadb + sentence_transformers 在模块级导入——拉入 torch/transformers
# 等重型依赖链——导致 API 模块导入时间 7.09s（其中 vector_integration 占 8.3s）
# 【修复】改为懒加载——在 initialize() 方法内延迟导入——模块导入时不再触发重型依赖加载
# 【效果】API 模块导入时间显著降低（知识图谱系统导入不再阻塞）
# 【注】numpy 保留模块级导入——已被 networkx 预加载（缓存命中——无额外开销）
from .vector_integration import VectorDBAdapter


def _lazy_import_chromadb() -> Any:
    """懒加载导入 chromadb（延迟到实际使用时）。"""
    import chromadb
    from chromadb.config import Settings
    from chromadb.utils import embedding_functions

    return chromadb, Settings, embedding_functions


def _lazy_import_sentence_transformers() -> Any:
    """懒加载导入 sentence_transformers（延迟到实际使用时）。"""
    from sentence_transformers import SentenceTransformer

    return SentenceTransformer


logger = logging.getLogger(__name__)


class ChromaAdapter(VectorDBAdapter):
    """Chroma向量数据库适配器"""

    def __init__(
        self,
        persist_directory: str = "chroma_db",
        embedding_model: str = "all-MiniLM-L6-v2",
        host: Optional[str] = None,
        port: Optional[int] = None,
        use_http: bool = False,
    ):
        """
        初始化Chroma适配器

        Args:
            persist_directory: 持久化目录
            embedding_model: 嵌入模型名称
            host: Chroma服务器主机，如果使用客户端模式
            port: Chroma服务器端口，如果使用客户端模式
            use_http: 是否使用HTTP协议，如果使用客户端模式
        """
        self.persist_directory = persist_directory
        self.embedding_model = embedding_model
        self.host = host
        self.port = port
        self.use_http = use_http

        self.client = None
        self.sentence_transformer = None
        self.embedding_function = None

        logger.info(f"初始化Chroma适配器，持久化目录: {persist_directory}")

    def initialize(self) -> bool:
        """
        初始化向量数据库

        Returns:
            是否成功初始化
        """
        try:
            # 【c704 性能优化】懒加载导入——在 initialize() 内延迟导入重型依赖
            chromadb, Settings, embedding_functions = _lazy_import_chromadb()
            SentenceTransformer = _lazy_import_sentence_transformers()

            # 初始化嵌入函数
            self.sentence_transformer = SentenceTransformer(self.embedding_model)
            self.embedding_function = embedding_functions.SentenceTransformerEmbeddingFunction(
                model_name=self.embedding_model
            )

            # 创建客户端
            if self.host and self.port:
                # 使用客户端模式
                settings = Settings(
                    chroma_api_impl="rest" if self.use_http else "grpc",
                    chroma_server_host=self.host,
                    chroma_server_http_port=self.port if self.use_http else None,
                    chroma_server_grpc_port=self.port if not self.use_http else None,
                )
                self.client = chromadb.Client(settings)
            else:
                # 使用持久化目录模式
                self.client = chromadb.PersistentClient(path=self.persist_directory)

            # 创建基本集合
            self._get_or_create_collection("entities")
            self._get_or_create_collection("relationships")

            logger.info("成功初始化Chroma向量数据库")
            return True

        except Exception as e:
            logger.error(f"初始化Chroma向量数据库失败: {e}")
            return False

    def _get_or_create_collection(self, name: str) -> Any:
        """
        获取或创建集合

        Args:
            name: 集合名称

        Returns:
            集合对象
        """
        try:
            return self.client.get_collection(name=name, embedding_function=self.embedding_function)
        except Exception:
            return self.client.create_collection(
                name=name, embedding_function=self.embedding_function
            )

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
        try:
            # 序列化嵌套字典中的datetime对象
            metadata_copy = json.loads(json.dumps(metadata, default=str))

            # 获取集合
            col = self._get_or_create_collection(collection)

            # 存储向量
            col.upsert(
                ids=[id],
                embeddings=[vector.tolist()] if vector is not None else None,
                metadatas=[metadata_copy],
            )

            return True

        except Exception as e:
            logger.error(f"存储向量失败: {e}")
            return False

    def get_vector(self, id: str, collection: str) -> Optional[Tuple[np.ndarray, Dict[str, Any]]]:
        """
        获取向量

        Args:
            id: 向量ID
            collection: 集合名称

        Returns:
            向量和元数据的元组
        """
        try:
            # 获取集合
            col = self._get_or_create_collection(collection)

            # 查询向量
            result = col.get(ids=[id], include=["embeddings", "metadatas"])

            if result["ids"] and len(result["ids"]) > 0:
                embeddings = result["embeddings"][0]
                metadata = result["metadatas"][0]

                return np.array(embeddings), metadata

            return None

        except Exception as e:
            logger.error(f"获取向量失败: {e}")
            return None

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
        try:
            # 获取集合
            col = self._get_or_create_collection(collection)

            # 转换过滤条件
            where_clause = (
                self._convert_filter_to_where(filter_criteria) if filter_criteria else None
            )

            # 搜索向量
            results = col.query(
                query_embeddings=[vector.tolist()],
                n_results=limit,
                where=where_clause,
                include=["embeddings", "metadatas", "distances"],
            )

            # 解析结果
            search_results = []
            if results["ids"] and len(results["ids"][0]) > 0:
                for i in range(len(results["ids"][0])):
                    id = results["ids"][0][i]
                    embedding = np.array(results["embeddings"][0][i])
                    metadata = results["metadatas"][0][i]
                    distance = results["distances"][0][i]

                    # 计算相似度（1 - 距离）
                    similarity = 1.0 - min(distance, 1.0)

                    search_results.append((id, embedding, metadata, similarity))

            return search_results

        except Exception as e:
            logger.error(f"搜索向量失败: {e}")
            return []

    def _convert_filter_to_where(self, filter_criteria: Dict[str, Any]) -> Dict[str, Any]:
        """
        转换过滤条件为where子句

        Args:
            filter_criteria: 过滤条件

        Returns:
            where子句
        """
        where_clause = {}

        for key, value in filter_criteria.items():
            if isinstance(value, list):
                # 列表值使用 $in 操作符
                where_clause[key] = {"$in": value}
            else:
                # 普通值使用相等匹配
                where_clause[key] = value

        return where_clause

    def text_to_vector(self, text: str) -> np.ndarray:
        """
        将文本转换为向量

        Args:
            text: 文本

        Returns:
            文本向量
        """
        try:
            return self.sentence_transformer.encode(text, normalize_embeddings=True)
        except Exception as e:
            logger.error(f"文本转换为向量失败: {e}")
            # 返回零向量，避免返回None导致程序崩溃
            return np.zeros(384)  # MiniLM-L6-v2 模型的维度是384

    def delete_vector(self, id: str, collection: str) -> bool:
        """
        删除向量

        Args:
            id: 向量ID
            collection: 集合名称

        Returns:
            是否成功删除
        """
        try:
            # 获取集合
            col = self._get_or_create_collection(collection)

            # 删除向量
            col.delete(ids=[id])

            return True

        except Exception as e:
            logger.error(f"删除向量失败: {e}")
            return False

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
        # Chroma中upsert会自动更新，所以直接调用store_vector
        return self.store_vector(id, vector, metadata, collection)

    def close(self) -> None:
        """关闭连接"""
        if self.client and hasattr(self.client, "close"):
            self.client.close()
            self.client = None
