"""
ChromaDB 向量存储实现
-------------------

基于ChromaDB的向量数据库实现。
"""

import logging
import os
import uuid
from typing import Any, Dict, List, Optional, Tuple, Union

import chromadb
from chromadb.api.models.Collection import Collection
from chromadb.config import Settings

from .base_store import VectorStore


# 配置日志
logger = logging.getLogger(__name__)


class ChromaStore(VectorStore):
    """ChromaDB向量存储实现"""

    def __init__(
        self,
        persist_directory: Optional[str] = None,
        host: Optional[str] = None,
        port: Optional[int] = None,
        collection_name: str = "binary_analysis",
    ):
        """
        初始化ChromaDB存储

        Args:
            persist_directory: 持久化目录（本地模式）
            host: ChromaDB服务器主机（客户端模式）
            port: ChromaDB服务器端口（客户端模式）
            collection_name: 默认集合名称
        """
        self.persist_directory = persist_directory
        self.host = host
        self.port = port
        self.default_collection_name = collection_name

        # 初始化客户端
        self.client = self._init_client()

        # 获取或创建默认集合
        self.collection = self._get_or_create_collection(collection_name)

    def add(
        self,
        texts: List[str],
        embeddings: List[List[float]],
        metadata: Optional[List[Dict[str, Any]]] = None,
        ids: Optional[List[str]] = None,
    ) -> List[str]:
        """
        添加文本和对应的向量到存储

        Args:
            texts: 文本列表
            embeddings: 向量列表
            metadata: 元数据列表
            ids: ID列表（可选）

        Returns:
            添加的文档ID列表
        """
        try:
            # 检查输入
            if len(texts) != len(embeddings):
                raise ValueError("文本和向量数量不匹配")

            # 生成IDs（如果未提供）
            if ids is None:
                ids = [str(uuid.uuid4()) for _ in range(len(texts))]

            # 确保元数据存在
            if metadata is None:
                metadata = [{} for _ in range(len(texts))]

            # 添加到集合
            self.collection.add(embeddings=embeddings, documents=texts, metadatas=metadata, ids=ids)

            logger.debug(f"添加了 {len(texts)} 个文档到 ChromaDB")
            return ids

        except Exception as e:
            logger.error(f"添加到ChromaDB失败: {e}")
            return []

    def query(
        self,
        query_embedding: List[float],
        top_k: int = 5,
        filter_metadata: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """
        使用向量查询最相似的文档

        Args:
            query_embedding: 查询向量
            top_k: 返回的最大结果数
            filter_metadata: 元数据过滤条件

        Returns:
            相似文档列表，每个文档包含id、text、metadata和distance字段
        """
        try:
            # 执行查询
            results = self.collection.query(
                query_embeddings=[query_embedding], n_results=top_k, where=filter_metadata
            )

            # 检查结果
            if not results or not results["ids"] or not results["ids"][0]:
                return []

            # 格式化结果
            formatted_results = []
            for i in range(len(results["ids"][0])):
                formatted_results.append(
                    {
                        "id": results["ids"][0][i],
                        "text": results["documents"][0][i],
                        "metadata": (
                            results["metadatas"][0][i]
                            if results["metadatas"] and results["metadatas"][0]
                            else {}
                        ),
                        "distance": (
                            results["distances"][0][i]
                            if "distances" in results
                            and results["distances"]
                            and results["distances"][0]
                            else None
                        ),
                    }
                )

            logger.debug(f"ChromaDB查询返回了 {len(formatted_results)} 个结果")
            return formatted_results

        except Exception as e:
            logger.error(f"查询ChromaDB失败: {e}")
            return []

    def delete(self, ids: List[str]) -> bool:
        """
        删除指定ID的文档

        Args:
            ids: 要删除的文档ID列表

        Returns:
            是否成功删除
        """
        try:
            self.collection.delete(ids=ids)
            logger.debug(f"从ChromaDB删除了 {len(ids)} 个文档")
            return True
        except Exception as e:
            logger.error(f"从ChromaDB删除失败: {e}")
            return False

    def update(
        self, id: str, text: str, embedding: List[float], metadata: Optional[Dict[str, Any]] = None
    ) -> bool:
        """
        更新指定ID的文档

        Args:
            id: 文档ID
            text: 更新后的文本
            embedding: 更新后的向量
            metadata: 更新后的元数据

        Returns:
            是否成功更新
        """
        try:
            # 在ChromaDB中，更新操作是通过删除和重新添加实现的
            self.collection.delete(ids=[id])

            # 添加更新后的文档
            self.collection.add(
                embeddings=[embedding], documents=[text], metadatas=[metadata or {}], ids=[id]
            )

            logger.debug(f"更新了ChromaDB中的文档 {id}")
            return True
        except Exception as e:
            logger.error(f"更新ChromaDB文档失败: {e}")
            return False

    def get(self, id: str) -> Optional[Dict[str, Any]]:
        """
        获取指定ID的文档

        Args:
            id: 文档ID

        Returns:
            文档内容，包含id、text、metadata和embedding字段
        """
        try:
            # 获取文档
            result = self.collection.get(ids=[id], include=["documents", "metadatas", "embeddings"])

            # 检查结果
            if not result or not result["ids"]:
                return None

            # 格式化返回
            return {
                "id": result["ids"][0],
                "text": result["documents"][0],
                "metadata": result["metadatas"][0] if result["metadatas"] else {},
                "embedding": result["embeddings"][0] if result["embeddings"] else [],
            }
        except Exception as e:
            logger.error(f"获取ChromaDB文档失败: {e}")
            return None

    def get_collection_stats(self) -> Dict[str, Any]:
        """
        获取集合统计信息

        Returns:
            集合统计信息，包含文档数量等
        """
        try:
            # 获取全部数据数量
            count = self.collection.count()

            # 获取集合名称
            name = self.collection.name

            return {"name": name, "count": count}
        except Exception as e:
            logger.error(f"获取ChromaDB集合统计信息失败: {e}")
            return {"count": 0, "name": "unknown"}

    def list_collections(self) -> List[str]:
        """
        获取所有集合名称

        Returns:
            集合名称列表
        """
        try:
            collections = self.client.list_collections()
            return [collection.name for collection in collections]
        except Exception as e:
            logger.error(f"列出ChromaDB集合失败: {e}")
            return []

    def create_collection(self, name: str, metadata: Optional[Dict[str, Any]] = None) -> bool:
        """
        创建新集合

        Args:
            name: 集合名称
            metadata: 集合元数据

        Returns:
            是否成功创建
        """
        try:
            self.client.create_collection(name=name, metadata=metadata)
            logger.debug(f"创建了ChromaDB集合 {name}")
            return True
        except Exception as e:
            logger.error(f"创建ChromaDB集合失败: {e}")
            return False

    def delete_collection(self, name: str) -> bool:
        """
        删除集合

        Args:
            name: 集合名称

        Returns:
            是否成功删除
        """
        try:
            self.client.delete_collection(name=name)
            logger.debug(f"删除了ChromaDB集合 {name}")

            # 如果删除的是当前集合，重新设置为默认集合
            if self.collection.name == name:
                self.collection = self._get_or_create_collection(self.default_collection_name)

            return True
        except Exception as e:
            logger.error(f"删除ChromaDB集合失败: {e}")
            return False

    def persist(self) -> bool:
        """
        持久化存储

        Returns:
            是否成功持久化
        """
        try:
            if self.persist_directory:
                self.client.persist()
                logger.debug(f"ChromaDB持久化到 {self.persist_directory}")
                return True
            return False
        except Exception as e:
            logger.error(f"ChromaDB持久化失败: {e}")
            return False

    def set_collection(self, collection_name: str) -> bool:
        """
        切换当前集合

        Args:
            collection_name: 集合名称

        Returns:
            是否成功切换
        """
        try:
            # 获取或创建集合
            self.collection = self._get_or_create_collection(collection_name)
            return True
        except Exception as e:
            logger.error(f"切换ChromaDB集合失败: {e}")
            return False

    def _init_client(self) -> chromadb.Client:
        """
        初始化ChromaDB客户端

        Returns:
            ChromaDB客户端实例
        """
        try:
            # 根据配置选择客户端类型
            if self.host:
                # 使用HTTP客户端
                logger.info(f"连接到ChromaDB服务器: {self.host}:{self.port}")
                return chromadb.HttpClient(host=self.host, port=self.port)
            if self.persist_directory:
                # 使用持久化客户端
                logger.info(f"使用本地持久化ChromaDB: {self.persist_directory}")
                return chromadb.PersistentClient(path=self.persist_directory)
            # 使用内存客户端
            logger.info("使用内存ChromaDB")
            return chromadb.Client()
        except Exception as e:
            logger.error(f"初始化ChromaDB客户端失败: {e}")
            # 尝试使用内存客户端作为回退
            return chromadb.Client()

    def _get_or_create_collection(self, name: str) -> Collection:
        """
        获取或创建集合

        Args:
            name: 集合名称

        Returns:
            ChromaDB集合实例
        """
        try:
            # 获取集合列表
            collections = self.client.list_collections()

            # 查找指定集合
            for collection in collections:
                if collection.name == name:
                    logger.debug(f"获取到已存在的ChromaDB集合: {name}")
                    return collection

            # 创建新集合
            logger.debug(f"创建新的ChromaDB集合: {name}")
            return self.client.create_collection(name=name)
        except Exception as e:
            logger.error(f"获取或创建ChromaDB集合失败: {e}")
            # 尝试创建默认集合
            return self.client.create_collection(name=self.default_collection_name)
