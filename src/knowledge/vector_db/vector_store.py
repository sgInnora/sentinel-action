#!/usr/bin/env python3
"""
向量存储模块 (LanceDB 版)

此模块提供了基于 LanceDB 的向量数据库封装，用于存储和检索二进制分析结果。
已移除 ChromaDB 依赖，采用 LanceDB + Tantivy 实现高性能存储与检索。
"""

import asyncio
import hashlib
import json
import logging
import os
from typing import Any, Dict, List, Optional, Union


try:
    import lancedb
    import pyarrow as pa
    from sentence_transformers import SentenceTransformer

    LANCEDB_AVAILABLE = True
except ImportError as e:
    LANCEDB_AVAILABLE = False
    lancedb = None
    pa = None
    SentenceTransformer = None
    logger = logging.getLogger(__name__)
    logger.debug(f"LanceDB dependencies not available: {e}")

logger = logging.getLogger(__name__)


class VectorStore:
    """向量存储，使用 LanceDB 实现语义搜索和知识库功能"""

    def __init__(
        self,
        persist_directory: str = "data/vector_db_lancedb",
        collection_name: str = "binary_analysis",
        embedding_model: str = "all-MiniLM-L6-v2",
        **kwargs: Any,
    ):
        """初始化向量存储

        Args:
            persist_directory: 持久化目录 (LanceDB URI)
            collection_name: 表名称
            embedding_model: 嵌入模型名称
            **kwargs: 其他配置参数
        """
        self.persist_directory = persist_directory
        self.collection_name = collection_name
        self.embedding_model_name = embedding_model

        # 确保目录存在
        os.makedirs(persist_directory, exist_ok=True)

        # 连接 LanceDB
        self.db = lancedb.connect(persist_directory)

        # 加载嵌入模型
        try:
            self.encoder = SentenceTransformer(embedding_model)
            self.embedding_dim = self.encoder.get_sentence_embedding_dimension()
            logger.info(f"已加载嵌入模型: {embedding_model} (维度: {self.embedding_dim})")
        except Exception as e:
            logger.error(f"加载嵌入模型失败: {e}")
            raise

        # 定义 Schema
        # id: 文档ID
        # vector: 嵌入向量
        # content: 文本内容
        # metadata: 元数据 (JSON 字符串)
        self.schema = pa.schema(
            [
                pa.field("id", pa.string()),
                pa.field("vector", pa.list_(pa.float32(), self.embedding_dim)),
                pa.field("content", pa.string()),
                pa.field("metadata", pa.string()),  # 存储为 JSON 字符串以保持灵活性
            ]
        )

        # 获取或创建表
        try:
            if collection_name in self.db.table_names():
                self.table = self.db.open_table(collection_name)
                logger.info(f"已连接到现有 LanceDB 表: {collection_name}")
            else:
                self.table = self.db.create_table(collection_name, schema=self.schema)
                logger.info(f"已创建新 LanceDB 表: {collection_name}")
        except Exception as e:
            logger.error(f"初始化 LanceDB 表失败: {e}")
            raise

    async def add_document(
        self, document: Dict[str, Any], metadata: Optional[Dict[str, Any]] = None
    ) -> str:
        """添加文档到向量存储"""
        doc_id = self._generate_id(document)

        # 提取内容文本
        if isinstance(document, dict):
            content = self._extract_text_from_dict(document)
        elif isinstance(document, str):
            content = document
        else:
            content = str(document)

        # 准备元数据
        if metadata is None:
            metadata = {}
        if isinstance(document, dict):
            metadata["original_document"] = json.dumps(document, ensure_ascii=False)

        # 生成向量
        vector = await asyncio.to_thread(self.encoder.encode, content)

        # 构造数据项
        item = {
            "id": doc_id,
            "vector": vector.tolist(),
            "content": content,
            "metadata": json.dumps(metadata, ensure_ascii=False),
        }

        # 写入 LanceDB
        await asyncio.to_thread(self.table.add, [item])

        logger.debug(f"已添加文档: {doc_id}")
        return doc_id

    async def add_documents(
        self, documents: List[Dict[str, Any]], metadatas: Optional[List[Dict[str, Any]]] = None
    ) -> List[str]:
        """批量添加文档"""
        doc_ids = [self._generate_id(doc) for doc in documents]

        # 提取内容
        contents = [
            self._extract_text_from_dict(doc) if isinstance(doc, dict) else str(doc)
            for doc in documents
        ]

        # 准备元数据
        if metadatas is None:
            metadatas = [{} for _ in documents]
        for i, doc in enumerate(documents):
            if isinstance(doc, dict):
                metadatas[i]["original_document"] = json.dumps(doc, ensure_ascii=False)

        # 批量生成向量
        vectors = await asyncio.to_thread(self.encoder.encode, contents)

        # 构造数据列表
        items = []
        for i in range(len(documents)):
            items.append(
                {
                    "id": doc_ids[i],
                    "vector": vectors[i].tolist(),
                    "content": contents[i],
                    "metadata": json.dumps(metadatas[i], ensure_ascii=False),
                }
            )

        # 批量写入
        await asyncio.to_thread(self.table.add, items)

        logger.debug(f"已批量添加 {len(doc_ids)} 个文档")
        return doc_ids

    async def search(
        self, query: str, n_results: int = 5, filter: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """搜索相关文档"""
        # 生成查询向量
        query_vector = await asyncio.to_thread(self.encoder.encode, query)

        # 构建查询
        # LanceDB 的 filter 支持 SQL 语法
        # 这里简单处理：如果有 filter，目前仅支持简单的 SQL where 子句转换，
        # 或者在内存中过滤（LanceDB 支持 pre-filter，但语法需要转换）
        # 为简化，暂时忽略复杂 filter，或者假设 filter 是 SQL 字符串
        # 如果 filter 是 dict，尝试简单的 key='value' 转换

        where_clause = None
        if filter:
            conditions = []
            for k, v in filter.items():
                if isinstance(v, str):
                    conditions.append(f"{k} = '{v}'")
                elif isinstance(v, (int, float, bool)):
                    conditions.append(f"{k} = {v}")
            if conditions:
                where_clause = " AND ".join(conditions)

        # 执行搜索
        # LanceDB 搜索是同步的
        def _do_search() -> Any:
            search_builder = self.table.search(query_vector).limit(n_results)
            if where_clause:
                search_builder = search_builder.where(where_clause)
            return search_builder.to_list()

        results = await asyncio.to_thread(_do_search)

        # 格式化结果
        documents = []
        for r in results:
            metadata = {}
            try:
                if r["metadata"]:
                    metadata = json.loads(r["metadata"])
            except Exception:
                pass

            original_document = {}
            if "original_document" in metadata:
                try:
                    original_document = json.loads(metadata["original_document"])
                    del metadata["original_document"]
                except Exception:
                    pass

            doc = {
                "id": r["id"],
                "content": r["content"],
                "metadata": metadata,
                "score": (
                    1.0 - r["_distance"] if "_distance" in r else 0.0
                ),  # LanceDB 默认是 L2 距离，越小越近
            }
            if original_document:
                doc["original"] = original_document

            documents.append(doc)

        return documents

    async def get_document(self, doc_id: str) -> Optional[Dict[str, Any]]:
        """获取单个文档"""

        def _get() -> Any:
            return self.table.search().where(f"id = '{doc_id}'").limit(1).to_list()

        results = await asyncio.to_thread(_get)
        if not results:
            return None

        r = results[0]
        metadata = {}
        try:
            if r["metadata"]:
                metadata = json.loads(r["metadata"])
        except Exception:
            pass

        original_document = {}
        if "original_document" in metadata:
            try:
                original_document = json.loads(metadata["original_document"])
                del metadata["original_document"]
            except Exception:
                pass

        doc = {"id": r["id"], "content": r["content"], "metadata": metadata}
        if original_document:
            doc["original"] = original_document

        return doc

    async def get_documents(
        self, filter: Optional[Dict[str, Any]] = None, limit: Optional[int] = None
    ) -> List[Dict[str, Any]]:
        """获取文档列表 (非向量搜索)"""
        where_clause = None
        if filter:
            conditions = []
            for k, v in filter.items():
                if isinstance(v, str):
                    conditions.append(f"{k} = '{v}'")
                elif isinstance(v, (int, float, bool)):
                    conditions.append(f"{k} = {v}")
            if conditions:
                where_clause = " AND ".join(conditions)

        def _query() -> Any:
            q = self.table.search()
            if where_clause:
                q = q.where(where_clause)
            if limit:
                q = q.limit(limit)
            return q.to_list()

        results = await asyncio.to_thread(_query)

        documents = []
        for r in results:
            metadata = {}
            try:
                if r["metadata"]:
                    metadata = json.loads(r["metadata"])
            except Exception:
                pass

            original_document = {}
            if "original_document" in metadata:
                try:
                    original_document = json.loads(metadata["original_document"])
                    del metadata["original_document"]
                except Exception:
                    pass

            doc = {"id": r["id"], "content": r["content"], "metadata": metadata}
            if original_document:
                doc["original"] = original_document
            documents.append(doc)

        return documents

    async def delete_document(self, doc_id: str) -> bool:
        """删除文档"""
        try:
            await asyncio.to_thread(self.table.delete, f"id = '{doc_id}'")
            return True
        except Exception as e:
            logger.error(f"删除文档失败: {e}")
            return False

    async def delete_documents(self, filter: Optional[Dict[str, Any]] = None) -> int:
        """批量删除文档"""
        where_clause = None
        if filter:
            conditions = []
            for k, v in filter.items():
                if isinstance(v, str):
                    conditions.append(f"{k} = '{v}'")
                elif isinstance(v, (int, float, bool)):
                    conditions.append(f"{k} = {v}")
            if conditions:
                where_clause = " AND ".join(conditions)

        if not where_clause:
            logger.warning("未提供过滤条件，为了安全起见拒绝全部删除。请明确指定删除条件。")
            return 0

        try:
            # LanceDB delete 不返回删除行数，这里只能 assume success
            await asyncio.to_thread(self.table.delete, where_clause)
            return 1  # 无法准确返回数量
        except Exception as e:
            logger.error(f"批量删除失败: {e}")
            return 0

    def _generate_id(self, document: Any) -> str:
        if isinstance(document, dict):
            content = json.dumps(document, sort_keys=True)
        else:
            content = str(document)
        return hashlib.md5(content.encode()).hexdigest()  # nosec B324

    def _extract_text_from_dict(self, document: Dict[str, Any]) -> str:
        # 复用之前的逻辑
        if len(document) <= 5 and all(
            isinstance(v, (str, int, float, bool)) for v in document.values()
        ):
            return json.dumps(document, ensure_ascii=False)
        texts = []
        important_keys = ["title", "name", "description", "content", "text", "summary"]
        for key in important_keys:
            if key in document and isinstance(document[key], str):
                texts.append(f"{key}: {document[key]}")
        for key, value in document.items():
            if key not in important_keys:
                if isinstance(value, str) and len(value) < 1000:
                    texts.append(f"{key}: {value}")
        text = "\n".join(texts)
        if len(text) < 50:
            return json.dumps(document, ensure_ascii=False)
        return text

    async def close(self) -> None:
        """关闭连接"""
        # LanceDB 主要是基于文件的，connect 只是打开句柄，不需要显式 close
        pass
