"""
知识更新 API
-----------

提供统一的知识增量更新接口，支持多种更新操作和批处理。
"""

import asyncio
import logging
from typing import Any, Dict, List, Optional, Tuple, Union

import chromadb
from chromadb.utils import embedding_functions

from .embeddings.embedding_provider import get_embedding_function
from .vector_store.enhanced.improved_chroma_schema import (
    CollectionType,
    DocumentSource,
    DocumentStatus,
    DocumentType,
)
from .vector_store.enhanced.incremental_update import (
    ChromaDocument,
    IncrementalUpdateManager,
    KnowledgeUpdater,
    UpdateBatch,
    UpdateOperation,
    UpdateResult,
)


# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class KnowledgeUpdateAPI:
    """知识更新API"""

    def __init__(
        self,
        chroma_client: Optional[chromadb.Client] = None,
        embedding_provider: Optional[str] = None,
        chroma_host: Optional[str] = None,
        chroma_port: Optional[int] = None,
        persist_directory: Optional[str] = None,
    ):
        """
        初始化知识更新API

        Args:
            chroma_client: 可选的已存在ChromaDB客户端
            embedding_provider: 嵌入提供者名称，默认使用全局配置
            chroma_host: ChromaDB服务器主机
            chroma_port: ChromaDB服务器端口
            persist_directory: 本地持久化目录
        """
        # 初始化ChromaDB客户端
        if chroma_client:
            self.client = chroma_client
        elif chroma_host and chroma_port:
            self.client = chromadb.HttpClient(host=chroma_host, port=chroma_port)
            logger.info(f"连接到ChromaDB服务器: {chroma_host}:{chroma_port}")
        elif persist_directory:
            self.client = chromadb.PersistentClient(path=persist_directory)
            logger.info(f"使用本地持久化ChromaDB: {persist_directory}")
        else:
            self.client = chromadb.Client()
            logger.info("使用内存ChromaDB")

        # 获取嵌入函数
        self.embedding_function = get_embedding_function(embedding_provider)

        # 初始化增量更新管理器
        self.update_manager = IncrementalUpdateManager(
            client=self.client, embedding_function=self.embedding_function
        )

        # 启动后台更新任务
        self.update_manager.start()

        logger.info("初始化知识更新API完成")

    def close(self) -> None:
        """
        关闭API，停止后台任务
        """
        self.update_manager.stop()
        logger.info("知识更新API已关闭")

    async def add_document(
        self,
        text: str,
        collection_name: Union[str, CollectionType],
        doc_type: Union[str, DocumentType],
        metadata: Optional[Dict[str, Any]] = None,
        wait: bool = False,
    ) -> Dict[str, Any]:
        """
        添加新文档

        Args:
            text: 文档文本
            collection_name: 集合名称
            doc_type: 文档类型
            metadata: 文档元数据
            wait: 是否等待完成

        Returns:
            操作结果字典
        """
        try:
            # 处理集合名称
            if isinstance(collection_name, CollectionType):
                collection_name = collection_name.value

            # 处理文档类型
            if isinstance(doc_type, DocumentType):
                doc_type = doc_type.value

            # 创建文档
            document = ChromaDocument.create(
                text=text,
                doc_type=doc_type,
                doc_source=DocumentSource.USER_INPUT,
                collection_type=collection_name,
                metadata=metadata,
            )

            # 创建更新批次
            batch = await self.update_manager.create_batch()

            # 添加操作
            batch.add_operation(operation=UpdateOperation.ADD, document=document)

            # 应用更新
            result = await self.update_manager.apply_updates(batch, wait=wait)

            if wait and result:
                return {
                    "success": result.success_count > 0,
                    "batch_id": result.batch_id,
                    "document_id": result.results[0].document_id if result.results else None,
                    "operation": "add",
                }
            return {
                "success": True,
                "batch_id": batch.batch_id,
                "document_id": document.id,
                "operation": "add",
                "async": True,
            }

        except Exception as e:
            logger.error(f"添加文档失败: {e!s}")

            return {"success": False, "error": str(e), "operation": "add"}

    async def update_document(
        self,
        doc_id: str,
        collection_name: Union[str, CollectionType],
        text: Optional[str] = None,
        metadata_updates: Optional[Dict[str, Any]] = None,
        increment_version: bool = True,
        wait: bool = False,
    ) -> Dict[str, Any]:
        """
        更新文档

        Args:
            doc_id: 文档ID
            collection_name: 集合名称
            text: 新文本 (可选)
            metadata_updates: 元数据更新 (可选)
            increment_version: 是否增加版本号
            wait: 是否等待完成

        Returns:
            操作结果字典
        """
        try:
            # 处理集合名称
            if isinstance(collection_name, CollectionType):
                collection_name = collection_name.value

            # 获取文档
            document = await self.update_manager.get_document(doc_id, collection_name)

            if not document:
                return {"success": False, "error": "文档不存在", "operation": "update"}

            # 创建更新批次
            batch = await self.update_manager.create_batch()

            # 如果有文本更新，更新文档文本
            if text is not None:
                document.text = text

            # 添加操作
            batch.add_operation(
                operation=UpdateOperation.UPDATE,
                document=document,
                metadata_updates=metadata_updates,
            )

            # 应用更新
            result = await self.update_manager.apply_updates(batch, wait=wait)

            if wait and result:
                return {
                    "success": result.success_count > 0,
                    "batch_id": result.batch_id,
                    "document_id": result.results[0].document_id if result.results else None,
                    "version": result.results[0].version if result.results else None,
                    "operation": "update",
                }
            return {
                "success": True,
                "batch_id": batch.batch_id,
                "document_id": doc_id,
                "operation": "update",
                "async": True,
            }

        except Exception as e:
            logger.error(f"更新文档失败: {e!s}")

            return {"success": False, "error": str(e), "operation": "update"}

    async def delete_document(
        self,
        doc_id: str,
        collection_name: Union[str, CollectionType],
        hard_delete: bool = False,
        wait: bool = False,
    ) -> Dict[str, Any]:
        """
        删除文档

        Args:
            doc_id: 文档ID
            collection_name: 集合名称
            hard_delete: 是否硬删除
            wait: 是否等待完成

        Returns:
            操作结果字典
        """
        try:
            # 处理集合名称
            if isinstance(collection_name, CollectionType):
                collection_name = collection_name.value

            # 获取文档
            document = await self.update_manager.get_document(doc_id, collection_name)

            if not document:
                return {"success": False, "error": "文档不存在", "operation": "delete"}

            # 创建更新批次
            batch = await self.update_manager.create_batch()

            # 添加操作
            batch.add_operation(operation=UpdateOperation.DELETE, document=document)

            # 应用更新
            result = await self.update_manager.apply_updates(batch, wait=wait)

            if wait and result:
                return {
                    "success": result.success_count > 0,
                    "batch_id": result.batch_id,
                    "document_id": result.results[0].document_id if result.results else None,
                    "operation": "delete",
                }
            return {
                "success": True,
                "batch_id": batch.batch_id,
                "document_id": doc_id,
                "operation": "delete",
                "async": True,
            }

        except Exception as e:
            logger.error(f"删除文档失败: {e!s}")

            return {"success": False, "error": str(e), "operation": "delete"}

    async def get_document(
        self, doc_id: str, collection_name: Union[str, CollectionType]
    ) -> Dict[str, Any]:
        """
        获取文档

        Args:
            doc_id: 文档ID
            collection_name: 集合名称

        Returns:
            文档字典
        """
        try:
            # 处理集合名称
            if isinstance(collection_name, CollectionType):
                collection_name = collection_name.value

            # 获取文档
            document = await self.update_manager.get_document(doc_id, collection_name)

            if not document:
                return {"success": False, "error": "文档不存在"}

            return {
                "success": True,
                "document": {
                    "id": document.id,
                    "text": document.text,
                    "metadata": document.metadata,
                    "collection": collection_name,
                },
            }

        except Exception as e:
            logger.error(f"获取文档失败: {e!s}")

            return {"success": False, "error": str(e)}

    async def get_document_history(
        self, doc_id: str, collection_name: Union[str, CollectionType]
    ) -> Dict[str, Any]:
        """
        获取文档历史版本

        Args:
            doc_id: 文档ID
            collection_name: 集合名称

        Returns:
            文档历史版本字典
        """
        try:
            # 处理集合名称
            if isinstance(collection_name, CollectionType):
                collection_name = collection_name.value

            # 获取文档历史
            history = await self.update_manager.get_document_history(doc_id, collection_name)

            if not history:
                return {"success": False, "error": "文档不存在或没有历史版本"}

            return {
                "success": True,
                "document_id": doc_id,
                "collection_name": collection_name,
                "versions": [
                    {
                        "id": doc.id,
                        "text": doc.text,
                        "metadata": doc.metadata,
                        "version": doc.metadata.get("version", "1.0"),
                        "created_at": doc.metadata.get("created_at"),
                        "updated_at": doc.metadata.get("updated_at"),
                    }
                    for doc in history
                ],
                "version_count": len(history),
            }

        except Exception as e:
            logger.error(f"获取文档历史失败: {e!s}")

            return {"success": False, "error": str(e)}

    async def get_recent_updates(self, limit: int = 10) -> Dict[str, Any]:
        """
        获取最近的更新批次

        Args:
            limit: 返回数量限制

        Returns:
            最近更新批次字典
        """
        try:
            batches = await self.update_manager.get_recent_batches(limit=limit)

            return {"success": True, "batches": batches, "count": len(batches)}

        except Exception as e:
            logger.error(f"获取最近更新失败: {e!s}")

            return {"success": False, "error": str(e)}

    async def batch_operations(
        self, operations: List[Dict[str, Any]], wait: bool = False
    ) -> Dict[str, Any]:
        """
        批量操作

        Args:
            operations: 操作列表
            wait: 是否等待完成

        Returns:
            批量操作结果字典
        """
        try:
            # 创建更新批次
            batch = await self.update_manager.create_batch()

            # 处理每个操作
            for op_data in operations:
                operation_type = op_data.get("operation")
                collection_name = op_data.get("collection_name")
                doc_id = op_data.get("doc_id")

                # 处理集合名称
                if isinstance(collection_name, CollectionType):
                    collection_name = collection_name.value

                if operation_type in ["add", "ADD"]:
                    # 添加文档
                    text = op_data.get("text", "")
                    doc_type = op_data.get("doc_type", DocumentType.KNOWLEDGE.value)
                    metadata = op_data.get("metadata", {})

                    # 创建文档
                    document = ChromaDocument.create(
                        text=text,
                        doc_type=doc_type,
                        doc_source=DocumentSource.USER_INPUT,
                        collection_type=collection_name,
                        metadata=metadata,
                    )

                    # 添加操作
                    batch.add_operation(operation=UpdateOperation.ADD, document=document)

                elif operation_type in ["update", "UPDATE"]:
                    # 更新文档
                    text = op_data.get("text")
                    metadata_updates = op_data.get("metadata_updates", {})

                    # 获取文档
                    document = await self.update_manager.get_document(doc_id, collection_name)

                    if document:
                        # 如果有文本更新，更新文档文本
                        if text is not None:
                            document.text = text

                        # 添加操作
                        batch.add_operation(
                            operation=UpdateOperation.UPDATE,
                            document=document,
                            metadata_updates=metadata_updates,
                        )

                elif operation_type in ["delete", "DELETE"]:
                    # 删除文档
                    document = await self.update_manager.get_document(doc_id, collection_name)

                    if document:
                        # 添加操作
                        batch.add_operation(operation=UpdateOperation.DELETE, document=document)

            # 应用更新
            result = await self.update_manager.apply_updates(batch, wait=wait)

            if wait and result:
                return {
                    "success": result.success_count > 0,
                    "batch_id": result.batch_id,
                    "success_count": result.success_count,
                    "failure_count": result.failure_count,
                    "results": [r.to_dict() for r in result.results],
                }
            return {
                "success": True,
                "batch_id": batch.batch_id,
                "operation_count": len(batch.operations),
                "async": True,
            }

        except Exception as e:
            logger.error(f"批量操作失败: {e!s}")

            return {"success": False, "error": str(e)}


# 单例实例
_update_api_instance = None


def get_update_api(
    chroma_client: Optional[chromadb.Client] = None,
    embedding_provider: Optional[str] = None,
    chroma_host: Optional[str] = None,
    chroma_port: Optional[int] = None,
    persist_directory: Optional[str] = None,
    force_new: bool = False,
) -> KnowledgeUpdateAPI:
    """
    获取知识更新API单例

    Args:
        chroma_client: 可选的已存在ChromaDB客户端
        embedding_provider: 嵌入提供者名称
        chroma_host: ChromaDB服务器主机
        chroma_port: ChromaDB服务器端口
        persist_directory: 本地持久化目录
        force_new: 是否强制创建新实例

    Returns:
        知识更新API实例
    """
    global _update_api_instance

    if _update_api_instance is None or force_new:
        _update_api_instance = KnowledgeUpdateAPI(
            chroma_client=chroma_client,
            embedding_provider=embedding_provider,
            chroma_host=chroma_host,
            chroma_port=chroma_port,
            persist_directory=persist_directory,
        )

    return _update_api_instance


# 示例使用
async def example_usage() -> None:
    """示例代码"""
    # 获取API
    api = get_update_api(chroma_host="localhost", chroma_port=8000)

    try:
        # 添加文档
        add_result = await api.add_document(
            text="这是一个关于缓冲区溢出的知识条目",
            collection_name=CollectionType.BINARY_KNOWLEDGE,
            doc_type=DocumentType.KNOWLEDGE,
            metadata={"tags": ["漏洞", "缓冲区溢出", "安全"], "confidence": 0.95},
            wait=True,
        )

        print(f"添加文档结果: {add_result}")

        if add_result["success"]:
            doc_id = add_result["document_id"]

            # 更新文档
            update_result = await api.update_document(
                doc_id=doc_id,
                collection_name=CollectionType.BINARY_KNOWLEDGE,
                text="这是一个更新后的关于缓冲区溢出的知识条目，包含更多细节",
                metadata_updates={
                    "confidence": 0.98,
                    "tags": ["漏洞", "缓冲区溢出", "安全", "栈溢出"],
                },
                wait=True,
            )

            print(f"更新文档结果: {update_result}")

            # 获取文档历史
            history_result = await api.get_document_history(
                doc_id=doc_id, collection_name=CollectionType.BINARY_KNOWLEDGE
            )

            print(f"文档历史结果: {history_result}")
    finally:
        # 关闭API
        api.close()


if __name__ == "__main__":
    asyncio.run(example_usage())
