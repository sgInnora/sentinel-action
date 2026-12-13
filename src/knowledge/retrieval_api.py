"""
知识检索 API (LanceDB 版)
-----------

提供统一的知识检索接口，底层使用 LanceDB。
已移除 ChromaDB 依赖。
"""

import asyncio
import logging
from typing import Any, Dict, List, Optional, Union

# 引入新的 LanceDB VectorStore
from src.knowledge.vector_db.vector_store import VectorStore


# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class KnowledgeRetrievalAPI:
    """知识检索API (LanceDB Backend)"""

    def __init__(
        self,
        persist_directory: Optional[str] = "data/vector_db_lancedb",
        embedding_model: str = "all-MiniLM-L6-v2",
    ):
        """
        初始化知识检索API

        Args:
            persist_directory: 本地持久化目录
            embedding_model: 嵌入模型名称
        """
        self.vector_store = VectorStore(
            persist_directory=persist_directory, embedding_model=embedding_model
        )
        logger.info(f"知识检索API初始化完成 (LanceDB @ {persist_directory})")

    async def search(
        self,
        query: str,
        collection_names: Optional[List[str]] = None,  # 兼容接口，LanceDB目前单表
        strategy: Optional[str] = None,  # 忽略策略参数
        limit: int = 10,
        filters: Optional[Dict[str, Any]] = None,
        auto_mode: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        搜索知识
        """
        try:
            # 暂时忽略 collection_names 和 strategy，使用默认表
            results = await self.vector_store.search(query=query, n_results=limit, filter=filters)
            return results
        except Exception as e:
            logger.error(f"搜索知识时出错: {e!s}")
            return []

    async def search_multiple(
        self,
        queries: List[str],
        collection_names: Optional[List[str]] = None,
        strategy: Optional[str] = None,
        limit: int = 10,
        filters: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """
        搜索多个查询
        """
        try:
            tasks = []
            for query in queries:
                task = self.vector_store.search(query=query, n_results=limit, filter=filters)
                tasks.append(task)

            results_list = await asyncio.gather(*tasks)

            # 简单合并去重
            merged = []
            seen_ids = set()
            for results in results_list:
                for res in results:
                    if res["id"] not in seen_ids:
                        merged.append(res)
                        seen_ids.add(res["id"])

            # 按分数排序
            merged.sort(key=lambda x: x.get("score", 0), reverse=True)
            return merged[:limit]

        except Exception as e:
            logger.error(f"搜索多个查询时出错: {e!s}")
            return []

    async def get_document(
        self, doc_id: str, collection_name: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """
        通过ID获取文档
        """
        try:
            return await self.vector_store.get_document(doc_id)
        except Exception as e:
            logger.error(f"获取文档时出错: {e!s}")
            return None

    def get_available_collections(self) -> List[str]:
        """
        获取可用集合名称
        """
        try:
            # LanceDB table_names 是同步方法，但我们在 VectorStore 中没暴露
            # 直接访问 db 属性 (虽然不太好，但为了快速修复)
            return self.vector_store.db.table_names()
        except Exception as e:
            logger.error(f"获取可用集合时出错: {e!s}")
            return []

    def get_collection_stats(self, collection_name: Optional[str] = None) -> Dict[str, Any]:
        """
        获取集合统计信息
        """
        # 简化实现
        return {"status": "available", "backend": "lancedb"}

    def get_retrieval_stats(self) -> Dict[str, Any]:
        """
        获取检索统计信息
        """
        return {}

    def clear_cache(self) -> None:
        """
        清除检索缓存
        """
        pass


# 单例实例
_retrieval_api_instance = None


def get_retrieval_api(
    chroma_client: Any = None,  # 保留参数签名兼容性
    embedding_provider: Any = None,
    chroma_host: Any = None,
    chroma_port: Any = None,
    persist_directory: Optional[str] = None,
    force_new: bool = False,
) -> KnowledgeRetrievalAPI:
    """
    获取知识检索API单例
    """
    global _retrieval_api_instance

    if _retrieval_api_instance is None or force_new:
        _retrieval_api_instance = KnowledgeRetrievalAPI(
            persist_directory=persist_directory or "data/vector_db_lancedb"
        )

    return _retrieval_api_instance
