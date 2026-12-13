"""
向量存储基类
----------

定义向量数据库的通用接口。
"""

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple, Union


class VectorStore(ABC):
    """向量存储基类"""

    @abstractmethod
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
        pass

    @abstractmethod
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
        pass

    @abstractmethod
    def delete(self, ids: List[str]) -> bool:
        """
        删除指定ID的文档

        Args:
            ids: 要删除的文档ID列表

        Returns:
            是否成功删除
        """
        pass

    @abstractmethod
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
        pass

    @abstractmethod
    def get(self, id: str) -> Optional[Dict[str, Any]]:
        """
        获取指定ID的文档

        Args:
            id: 文档ID

        Returns:
            文档内容，包含id、text、metadata和embedding字段
        """
        pass

    @abstractmethod
    def get_collection_stats(self) -> Dict[str, Any]:
        """
        获取集合统计信息

        Returns:
            集合统计信息，包含文档数量等
        """
        pass

    @abstractmethod
    def list_collections(self) -> List[str]:
        """
        获取所有集合名称

        Returns:
            集合名称列表
        """
        pass

    @abstractmethod
    def create_collection(self, name: str, metadata: Optional[Dict[str, Any]] = None) -> bool:
        """
        创建新集合

        Args:
            name: 集合名称
            metadata: 集合元数据

        Returns:
            是否成功创建
        """
        pass

    @abstractmethod
    def delete_collection(self, name: str) -> bool:
        """
        删除集合

        Args:
            name: 集合名称

        Returns:
            是否成功删除
        """
        pass

    @abstractmethod
    def persist(self) -> bool:
        """
        持久化存储

        Returns:
            是否成功持久化
        """
        pass
