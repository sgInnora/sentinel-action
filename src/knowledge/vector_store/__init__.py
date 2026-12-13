"""
向量存储模块
----------

提供向量数据库相关的抽象和实现。
"""

from .base_store import VectorStore
from .chroma_store import ChromaStore
from .models import DocumentMetadata, QueryResult, VectorDocument


__all__ = ["VectorStore", "ChromaStore", "VectorDocument", "DocumentMetadata", "QueryResult"]
