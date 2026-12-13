"""
知识增量更新机制
-------------

提供知识库的增量更新、版本管理和冲突处理功能。
"""

import asyncio
import hashlib
import json
import logging
import time
from collections.abc import Callable
from datetime import datetime
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import chromadb
from chromadb.api.models.Collection import Collection

from .improved_chroma_schema import (
    ChromaDocument,
    CollectionType,
    DocumentSource,
    DocumentStatus,
    DocumentType,
)


# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class UpdateOperation(StrEnum):
    """更新操作类型"""

    ADD = "add"  # 添加新文档
    UPDATE = "update"  # 更新文档
    DELETE = "delete"  # 删除文档
    REPLACE = "replace"  # 完全替换文档
    MERGE = "merge"  # 合并文档


class UpdateResult:
    """更新操作结果"""

    def __init__(
        self,
        success: bool,
        operation: UpdateOperation,
        document_id: str,
        collection_name: str,
        error_message: Optional[str] = None,
        version: Optional[str] = None,
    ):
        """
        初始化更新结果

        Args:
            success: 是否成功
            operation: 更新操作类型
            document_id: 文档ID
            collection_name: 集合名称
            error_message: 错误消息 (如果失败)
            version: 文档版本 (如果成功)
        """
        self.success = success
        self.operation = operation
        self.document_id = document_id
        self.collection_name = collection_name
        self.error_message = error_message
        self.version = version
        self.timestamp = time.time()

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典表示

        Returns:
            字典表示
        """
        result = {
            "success": self.success,
            "operation": self.operation,
            "document_id": self.document_id,
            "collection_name": self.collection_name,
            "timestamp": datetime.fromtimestamp(self.timestamp).isoformat(),
        }

        if not self.success and self.error_message:
            result["error_message"] = self.error_message

        if self.success and self.version:
            result["version"] = self.version

        return result


class UpdateBatch:
    """更新批次"""

    def __init__(self, batch_id: Optional[str] = None) -> None:
        """
        初始化更新批次

        Args:
            batch_id: 批次ID (可选)
        """
        self.batch_id = (
            batch_id
            or f"batch_{int(time.time())}_{hashlib.md5(str(time.time()).encode()).hexdigest()[:8]}"
        )  # nosec B324
        self.operations: List[Dict[str, Any]] = []
        self.results: List[UpdateResult] = []
        self.created_at = time.time()
        self.completed_at: Optional[float] = None
        self.success_count = 0
        self.failure_count = 0

    def add_operation(
        self,
        operation: UpdateOperation,
        document: ChromaDocument,
        metadata_updates: Optional[Dict[str, Any]] = None,
    ) -> None:
        """
        添加更新操作

        Args:
            operation: 更新操作类型
            document: 要更新的文档
            metadata_updates: 元数据更新 (仅用于UPDATE和MERGE操作)
        """
        self.operations.append(
            {
                "operation": operation,
                "document": document,
                "metadata_updates": metadata_updates or {},
            }
        )

    def add_result(self, result: UpdateResult) -> None:
        """
        添加操作结果

        Args:
            result: 更新结果
        """
        self.results.append(result)

        if result.success:
            self.success_count += 1
        else:
            self.failure_count += 1

    def complete(self) -> None:
        """标记批次为已完成"""
        self.completed_at = time.time()

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典表示

        Returns:
            字典表示
        """
        return {
            "batch_id": self.batch_id,
            "created_at": datetime.fromtimestamp(self.created_at).isoformat(),
            "completed_at": (
                datetime.fromtimestamp(self.completed_at).isoformat() if self.completed_at else None
            ),
            "total_operations": len(self.operations),
            "success_count": self.success_count,
            "failure_count": self.failure_count,
            "results": [result.to_dict() for result in self.results],
        }


class KnowledgeUpdater:
    """知识增量更新器"""

    def __init__(self, client: chromadb.Client, embedding_function: Callable) -> None:
        """
        初始化知识更新器

        Args:
            client: ChromaDB客户端
            embedding_function: 文本到向量的嵌入函数
        """
        self.client = client
        self.embedding_function = embedding_function

        # 更新历史记录
        self.update_history: List[UpdateBatch] = []

        # 更新锁 (防止并发更新冲突)
        self.update_locks: Dict[str, asyncio.Lock] = {}

        # 更新限流 (防止过多更新)
        self.update_semaphore = asyncio.Semaphore(10)  # 最多同时进行10个更新

        logger.info("初始化知识增量更新器")

    async def get_document(self, doc_id: str, collection_name: str) -> Optional[ChromaDocument]:
        """
        获取文档

        Args:
            doc_id: 文档ID
            collection_name: 集合名称

        Returns:
            文档对象或None
        """
        try:
            # 获取集合
            collection = self.client.get_collection(name=collection_name)

            # 获取文档
            results = collection.get(ids=[doc_id], include=["documents", "metadatas", "embeddings"])

            # 检查是否有结果
            if not results or not results["ids"]:
                return None

            # 创建文档对象
            chroma_docs = ChromaDocument.from_chroma_result(results)

            return chroma_docs[0] if chroma_docs else None

        except Exception as e:
            logger.error(f"获取文档 {doc_id} 失败: {e!s}")
            return None

    async def get_document_history(self, doc_id: str, collection_name: str) -> List[ChromaDocument]:
        """
        获取文档历史版本

        Args:
            doc_id: 文档ID
            collection_name: 集合名称

        Returns:
            文档历史版本列表
        """
        try:
            # 获取集合
            collection = self.client.get_collection(name=collection_name)

            # 准备过滤器
            filters = {"$or": [{"id": doc_id}, {"previous_version_id": doc_id}]}

            # 获取相关文档
            results = collection.get(
                where=filters, include=["documents", "metadatas", "embeddings"]
            )

            # 检查是否有结果
            if not results or not results["ids"]:
                # 尝试查找当前文档
                doc = await self.get_document(doc_id, collection_name)
                return [doc] if doc else []

            # 创建文档对象
            chroma_docs = ChromaDocument.from_chroma_result(results)

            # 获取所有历史版本
            history = []
            visited = set()

            # 首先找到最新版本
            latest = None
            for doc in chroma_docs:
                if doc.id == doc_id or doc.metadata.get("is_latest", False):
                    latest = doc
                    break

            if not latest:
                latest = chroma_docs[0]

            # 从最新版本开始追踪历史
            current = latest
            while current:
                # 添加到历史
                history.append(current)
                visited.add(current.id)

                # 获取前一版本ID
                prev_id = current.metadata.get("previous_version_id")

                if not prev_id or prev_id in visited:
                    break

                # 查找前一版本
                current = None
                for doc in chroma_docs:
                    if doc.id == prev_id:
                        current = doc
                        break

                # 如果在已获取的文档中未找到，尝试直接获取
                if not current:
                    current = await self.get_document(prev_id, collection_name)

            # 逆序为时间顺序
            history.reverse()

            return history

        except Exception as e:
            logger.error(f"获取文档历史 {doc_id} 失败: {e!s}")
            return []

    async def add_document(
        self, document: ChromaDocument, collection_name: Optional[str] = None
    ) -> UpdateResult:
        """
        添加新文档

        Args:
            document: 要添加的文档
            collection_name: 集合名称 (可选，默认使用文档的collection_name)

        Returns:
            更新结果
        """
        # 使用文档的集合名称或指定的集合名称
        coll_name = collection_name or document.collection_name

        if not coll_name:
            return UpdateResult(
                success=False,
                operation=UpdateOperation.ADD,
                document_id=document.id,
                collection_name="unknown",
                error_message="未指定集合名称",
            )

        try:
            # 获取集合
            collection = self.client.get_collection(name=coll_name)

            # 检查文档是否已存在
            try:
                existing = collection.get(ids=[document.id])
                if existing and existing["ids"]:
                    return UpdateResult(
                        success=False,
                        operation=UpdateOperation.ADD,
                        document_id=document.id,
                        collection_name=coll_name,
                        error_message="文档ID已存在",
                    )
            except Exception:
                # 忽略错误，继续添加
                pass

            # 确保文档有嵌入向量
            if not document.embedding:
                document.embedding = await self.embedding_function(document.text)

            # 添加文档
            collection.add(
                ids=[document.id],
                documents=[document.text],
                metadatas=[document.metadata],
                embeddings=[document.embedding],
            )

            logger.info(f"添加文档 {document.id} 到集合 {coll_name}")

            return UpdateResult(
                success=True,
                operation=UpdateOperation.ADD,
                document_id=document.id,
                collection_name=coll_name,
                version=document.metadata.get("version", "1.0"),
            )

        except Exception as e:
            logger.error(f"添加文档 {document.id} 失败: {e!s}")

            return UpdateResult(
                success=False,
                operation=UpdateOperation.ADD,
                document_id=document.id,
                collection_name=coll_name,
                error_message=str(e),
            )

    async def update_document(
        self,
        doc_id: str,
        collection_name: str,
        text: Optional[str] = None,
        metadata_updates: Optional[Dict[str, Any]] = None,
        increment_version: bool = True,
    ) -> UpdateResult:
        """
        更新文档

        Args:
            doc_id: 文档ID
            collection_name: 集合名称
            text: 新文本 (可选)
            metadata_updates: 元数据更新 (可选)
            increment_version: 是否增加版本号

        Returns:
            更新结果
        """
        # 获取文档锁
        lock_key = f"{collection_name}:{doc_id}"
        if lock_key not in self.update_locks:
            self.update_locks[lock_key] = asyncio.Lock()

        # 使用锁防止并发更新
        async with self.update_locks[lock_key]:
            try:
                # 获取文档
                document = await self.get_document(doc_id, collection_name)

                if not document:
                    return UpdateResult(
                        success=False,
                        operation=UpdateOperation.UPDATE,
                        document_id=doc_id,
                        collection_name=collection_name,
                        error_message="文档不存在",
                    )

                # 检查是否有更新
                has_text_update = text is not None and text != document.text
                has_metadata_update = metadata_updates is not None and metadata_updates

                if not has_text_update and not has_metadata_update:
                    return UpdateResult(
                        success=True,
                        operation=UpdateOperation.UPDATE,
                        document_id=doc_id,
                        collection_name=collection_name,
                        version=document.metadata.get("version", "1.0"),
                    )

                # 检查版本冲突
                if increment_version:
                    # 创建新版本
                    new_text = text if text is not None else document.text
                    new_document = document.create_new_version(
                        text=new_text, metadata_updates=metadata_updates
                    )

                    # 更新元数据
                    new_document.metadata["updated_at"] = datetime.now().isoformat()
                    new_document.metadata["doc_source"] = DocumentSource.AUTO_UPDATE.value

                    # 添加新版本
                    result = await self.add_document(
                        document=new_document, collection_name=collection_name
                    )

                    # 将旧版本标记为非最新
                    try:
                        # 获取集合
                        collection = self.client.get_collection(name=collection_name)

                        # 更新旧文档元数据
                        old_metadata = dict(document.metadata)
                        old_metadata["is_latest"] = False
                        old_metadata["replaced_by"] = new_document.id

                        collection.update(ids=[doc_id], metadatas=[old_metadata])
                    except Exception as e:
                        logger.warning(f"更新旧文档元数据失败: {e!s}")

                    return UpdateResult(
                        success=result.success,
                        operation=UpdateOperation.UPDATE,
                        document_id=new_document.id,  # 返回新文档ID
                        collection_name=collection_name,
                        error_message=result.error_message,
                        version=new_document.metadata.get("version", "1.0"),
                    )
                # 原地更新
                collection = self.client.get_collection(name=collection_name)

                # 准备更新
                updates = {}

                # 更新文本
                if has_text_update:
                    updates["documents"] = text

                    # 需要重新计算嵌入向量
                    embedding = await self.embedding_function(text)
                    updates["embeddings"] = embedding

                # 更新元数据
                if has_metadata_update:
                    # 合并元数据
                    new_metadata = dict(document.metadata)
                    new_metadata.update(metadata_updates)
                    new_metadata["updated_at"] = datetime.now().isoformat()

                    updates["metadatas"] = new_metadata

                # 执行更新
                collection.update(ids=[doc_id], **updates)

                logger.info(f"原地更新文档 {doc_id}")

                return UpdateResult(
                    success=True,
                    operation=UpdateOperation.UPDATE,
                    document_id=doc_id,
                    collection_name=collection_name,
                    version=document.metadata.get("version", "1.0"),
                )

            except Exception as e:
                logger.error(f"更新文档 {doc_id} 失败: {e!s}")

                return UpdateResult(
                    success=False,
                    operation=UpdateOperation.UPDATE,
                    document_id=doc_id,
                    collection_name=collection_name,
                    error_message=str(e),
                )

    async def delete_document(
        self, doc_id: str, collection_name: str, hard_delete: bool = False
    ) -> UpdateResult:
        """
        删除文档

        Args:
            doc_id: 文档ID
            collection_name: 集合名称
            hard_delete: 是否硬删除 (从数据库中彻底删除)

        Returns:
            更新结果
        """
        try:
            # 获取集合
            collection = self.client.get_collection(name=collection_name)

            if hard_delete:
                # 硬删除
                collection.delete(ids=[doc_id])

                logger.info(f"硬删除文档 {doc_id}")

                return UpdateResult(
                    success=True,
                    operation=UpdateOperation.DELETE,
                    document_id=doc_id,
                    collection_name=collection_name,
                )
            # 软删除 (标记为已归档)
            document = await self.get_document(doc_id, collection_name)

            if not document:
                return UpdateResult(
                    success=False,
                    operation=UpdateOperation.DELETE,
                    document_id=doc_id,
                    collection_name=collection_name,
                    error_message="文档不存在",
                )

            # 更新元数据
            metadata = dict(document.metadata)
            metadata["status"] = DocumentStatus.ARCHIVED.value
            metadata["updated_at"] = datetime.now().isoformat()

            # 执行更新
            collection.update(ids=[doc_id], metadatas=[metadata])

            logger.info(f"软删除文档 {doc_id}")

            return UpdateResult(
                success=True,
                operation=UpdateOperation.DELETE,
                document_id=doc_id,
                collection_name=collection_name,
            )

        except Exception as e:
            logger.error(f"删除文档 {doc_id} 失败: {e!s}")

            return UpdateResult(
                success=False,
                operation=UpdateOperation.DELETE,
                document_id=doc_id,
                collection_name=collection_name,
                error_message=str(e),
            )

    async def merge_documents(
        self,
        doc_ids: List[str],
        collection_name: str,
        merged_text: Optional[str] = None,
        merged_metadata: Optional[Dict[str, Any]] = None,
    ) -> UpdateResult:
        """
        合并多个文档

        Args:
            doc_ids: 文档ID列表
            collection_name: 集合名称
            merged_text: 合并后的文本 (可选，默认连接所有文档)
            merged_metadata: 合并后的元数据 (可选)

        Returns:
            更新结果
        """
        if not doc_ids or len(doc_ids) < 2:
            return UpdateResult(
                success=False,
                operation=UpdateOperation.MERGE,
                document_id=doc_ids[0] if doc_ids else "",
                collection_name=collection_name,
                error_message="至少需要两个文档才能合并",
            )

        try:
            # 获取所有文档
            documents = []
            for doc_id in doc_ids:
                doc = await self.get_document(doc_id, collection_name)
                if doc:
                    documents.append(doc)

            if len(documents) < 2:
                return UpdateResult(
                    success=False,
                    operation=UpdateOperation.MERGE,
                    document_id=doc_ids[0],
                    collection_name=collection_name,
                    error_message="找不到足够的文档进行合并",
                )

            # 准备合并文本
            if merged_text is None:
                merged_text = "\n\n".join(doc.text for doc in documents)

            # 准备合并元数据
            base_metadata = dict(documents[0].metadata)

            # 合并标签
            all_tags = set()
            for doc in documents:
                all_tags.update(doc.metadata.get("tags", []))

            base_metadata["tags"] = list(all_tags)

            # 关联原始文档
            base_metadata["merged_from"] = doc_ids
            base_metadata["related_ids"] = doc_ids

            # 更新源和类型
            base_metadata["doc_source"] = DocumentSource.AUTO_UPDATE.value

            # 应用用户提供的元数据
            if merged_metadata:
                base_metadata.update(merged_metadata)

            # 创建新文档
            merged_doc = ChromaDocument(
                id=f"merged_{'_'.join(doc_id[:4] for doc_id in doc_ids)}_{int(time.time())}",
                text=merged_text,
                metadata=base_metadata,
                collection_name=collection_name,
            )

            # 添加合并文档
            result = await self.add_document(document=merged_doc, collection_name=collection_name)

            if result.success:
                # 更新原始文档，关联到合并文档
                for doc_id in doc_ids:
                    await self.update_document(
                        doc_id=doc_id,
                        collection_name=collection_name,
                        metadata_updates={
                            "related_ids": [merged_doc.id],
                            "merged_into": merged_doc.id,
                        },
                        increment_version=False,
                    )

            return UpdateResult(
                success=result.success,
                operation=UpdateOperation.MERGE,
                document_id=merged_doc.id,
                collection_name=collection_name,
                error_message=result.error_message,
                version=merged_doc.metadata.get("version", "1.0"),
            )

        except Exception as e:
            logger.error(f"合并文档失败: {e!s}")

            return UpdateResult(
                success=False,
                operation=UpdateOperation.MERGE,
                document_id=doc_ids[0],
                collection_name=collection_name,
                error_message=str(e),
            )

    async def replace_document(
        self, doc_id: str, collection_name: str, new_document: ChromaDocument
    ) -> UpdateResult:
        """
        完全替换文档

        Args:
            doc_id: 要替换的文档ID
            collection_name: 集合名称
            new_document: 新文档

        Returns:
            更新结果
        """
        try:
            # 获取文档
            document = await self.get_document(doc_id, collection_name)

            if not document:
                return UpdateResult(
                    success=False,
                    operation=UpdateOperation.REPLACE,
                    document_id=doc_id,
                    collection_name=collection_name,
                    error_message="文档不存在",
                )

            # 删除旧文档
            delete_result = await self.delete_document(
                doc_id=doc_id, collection_name=collection_name, hard_delete=True
            )

            if not delete_result.success:
                return UpdateResult(
                    success=False,
                    operation=UpdateOperation.REPLACE,
                    document_id=doc_id,
                    collection_name=collection_name,
                    error_message=f"删除旧文档失败: {delete_result.error_message}",
                )

            # 添加新文档
            new_document.id = doc_id  # 使用相同的ID
            new_document.metadata["replaced_at"] = datetime.now().isoformat()

            add_result = await self.add_document(
                document=new_document, collection_name=collection_name
            )

            return UpdateResult(
                success=add_result.success,
                operation=UpdateOperation.REPLACE,
                document_id=doc_id,
                collection_name=collection_name,
                error_message=add_result.error_message,
                version=new_document.metadata.get("version", "1.0"),
            )

        except Exception as e:
            logger.error(f"替换文档 {doc_id} 失败: {e!s}")

            return UpdateResult(
                success=False,
                operation=UpdateOperation.REPLACE,
                document_id=doc_id,
                collection_name=collection_name,
                error_message=str(e),
            )

    async def process_batch(self, batch: UpdateBatch, parallel: bool = True) -> UpdateBatch:
        """
        处理更新批次

        Args:
            batch: 更新批次
            parallel: 是否并行处理

        Returns:
            处理后的更新批次
        """
        async with self.update_semaphore:
            try:
                # 处理更新操作
                if parallel:
                    # 并行处理
                    tasks = []
                    for op in batch.operations:
                        operation = op["operation"]
                        document = op["document"]
                        metadata_updates = op.get("metadata_updates", {})

                        if operation == UpdateOperation.ADD:
                            task = self.add_document(
                                document=document, collection_name=document.collection_name
                            )
                        elif operation == UpdateOperation.UPDATE:
                            task = self.update_document(
                                doc_id=document.id,
                                collection_name=document.collection_name,
                                text=document.text,
                                metadata_updates=metadata_updates,
                            )
                        elif operation == UpdateOperation.DELETE:
                            task = self.delete_document(
                                doc_id=document.id, collection_name=document.collection_name
                            )
                        elif operation == UpdateOperation.REPLACE:
                            task = self.replace_document(
                                doc_id=document.id,
                                collection_name=document.collection_name,
                                new_document=document,
                            )
                        else:
                            # 不支持的操作
                            continue

                        tasks.append(task)

                    # 等待所有任务完成
                    results = await asyncio.gather(*tasks)

                    # 添加结果
                    for result in results:
                        batch.add_result(result)
                else:
                    # 串行处理
                    for op in batch.operations:
                        operation = op["operation"]
                        document = op["document"]
                        metadata_updates = op.get("metadata_updates", {})

                        if operation == UpdateOperation.ADD:
                            result = await self.add_document(
                                document=document, collection_name=document.collection_name
                            )
                        elif operation == UpdateOperation.UPDATE:
                            result = await self.update_document(
                                doc_id=document.id,
                                collection_name=document.collection_name,
                                text=document.text,
                                metadata_updates=metadata_updates,
                            )
                        elif operation == UpdateOperation.DELETE:
                            result = await self.delete_document(
                                doc_id=document.id, collection_name=document.collection_name
                            )
                        elif operation == UpdateOperation.REPLACE:
                            result = await self.replace_document(
                                doc_id=document.id,
                                collection_name=document.collection_name,
                                new_document=document,
                            )
                        else:
                            # 不支持的操作
                            result = UpdateResult(
                                success=False,
                                operation=operation,
                                document_id=document.id,
                                collection_name=document.collection_name,
                                error_message="不支持的操作类型",
                            )

                        batch.add_result(result)

                # 标记批次为已完成
                batch.complete()

                # 添加到历史记录
                self.update_history.append(batch)

                # 保留最近100个批次
                if len(self.update_history) > 100:
                    self.update_history = self.update_history[-100:]

                return batch

            except Exception as e:
                logger.error(f"处理更新批次 {batch.batch_id} 失败: {e!s}")

                # 标记批次为已完成
                batch.complete()

                # 添加到历史记录
                self.update_history.append(batch)

                return batch


class IncrementalUpdateManager:
    """增量更新管理器"""

    def __init__(self, client: chromadb.Client, embedding_function: Callable) -> None:
        """
        初始化增量更新管理器

        Args:
            client: ChromaDB客户端
            embedding_function: 文本到向量的嵌入函数
        """
        self.updater = KnowledgeUpdater(client=client, embedding_function=embedding_function)

        # 更新任务队列
        self.tasks: List[asyncio.Task] = []

        # 后台更新任务
        self.background_task: Optional[asyncio.Task] = None

        # 是否正在运行
        self.is_running = False

        logger.info("初始化增量更新管理器")

    def start(self) -> None:
        """
        启动后台更新任务
        """
        if not self.is_running:
            self.is_running = True
            self.background_task = asyncio.create_task(self._process_updates())
            logger.info("启动增量更新管理器")

    def stop(self) -> None:
        """
        停止后台更新任务
        """
        if self.is_running:
            self.is_running = False
            if self.background_task:
                self.background_task.cancel()
            logger.info("停止增量更新管理器")

    async def _process_updates(self) -> None:
        """
        处理更新任务队列
        """
        while self.is_running:
            try:
                # 检查是否有完成的任务
                completed_tasks = []
                for task in self.tasks:
                    if task.done():
                        completed_tasks.append(task)

                # 移除完成的任务
                for task in completed_tasks:
                    self.tasks.remove(task)

                    # 处理任务结果
                    try:
                        batch = await task
                        logger.info(
                            f"更新批次 {batch.batch_id} 完成: {batch.success_count} 成功, {batch.failure_count} 失败"
                        )
                    except Exception as e:
                        logger.error(f"处理更新任务结果时出错: {e!s}")

                # 等待一段时间
                await asyncio.sleep(1)

            except asyncio.CancelledError:
                logger.info("更新处理任务被取消")
                break
            except Exception as e:
                logger.error(f"处理更新队列时出错: {e!s}")
                await asyncio.sleep(5)

    async def apply_updates(self, batch: UpdateBatch, wait: bool = False) -> Optional[UpdateBatch]:
        """
        应用更新批次

        Args:
            batch: 更新批次
            wait: 是否等待完成

        Returns:
            如果wait=True，返回处理后的批次，否则返回None
        """
        if wait:
            # 直接处理并等待结果
            return await self.updater.process_batch(batch)
        # 创建异步任务
        task = asyncio.create_task(self.updater.process_batch(batch))
        self.tasks.append(task)
        return None

    async def get_document(self, doc_id: str, collection_name: str) -> Optional[ChromaDocument]:
        """
        获取文档

        Args:
            doc_id: 文档ID
            collection_name: 集合名称

        Returns:
            文档对象或None
        """
        return await self.updater.get_document(doc_id, collection_name)

    async def get_document_history(self, doc_id: str, collection_name: str) -> List[ChromaDocument]:
        """
        获取文档历史版本

        Args:
            doc_id: 文档ID
            collection_name: 集合名称

        Returns:
            文档历史版本列表
        """
        return await self.updater.get_document_history(doc_id, collection_name)

    async def get_recent_batches(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        获取最近的更新批次

        Args:
            limit: 返回数量限制

        Returns:
            批次字典列表
        """
        batches = self.updater.update_history[-limit:]
        return [batch.to_dict() for batch in reversed(batches)]

    async def create_batch(self) -> UpdateBatch:
        """
        创建新的更新批次

        Returns:
            更新批次
        """
        return UpdateBatch()
