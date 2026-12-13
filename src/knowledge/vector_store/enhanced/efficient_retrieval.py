"""
高效知识检索机制
-------------

提供优化的向量检索方法，支持多种检索策略和混合搜索。
"""

import asyncio
import heapq
import json
import logging
import time
from collections.abc import Callable
from datetime import datetime
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import chromadb
from chromadb.api.models.Collection import Collection

from .improved_chroma_schema import ChromaDocument, CollectionType, DocumentStatus, DocumentType


# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class RetrievalStrategy(StrEnum):
    """检索策略枚举"""

    SEMANTIC = "semantic"  # 纯语义检索
    HYBRID = "hybrid"  # 混合检索 (语义+关键词)
    METADATA_BOOSTED = "metadata_boosted"  # 元数据增强检索
    ENSEMBLE = "ensemble"  # 集成检索
    MULTI_QUERY = "multi_query"  # 多查询扩展
    TWO_STAGE = "two_stage"  # 两阶段检索


class RetrievalResult:
    """知识检索结果"""

    def __init__(
        self,
        document: ChromaDocument,
        score: float,
        strategy: RetrievalStrategy,
        collection_name: str,
    ):
        """
        初始化检索结果

        Args:
            document: 检索到的文档
            score: 相似度得分
            strategy: 使用的检索策略
            collection_name: 文档所在集合名称
        """
        self.document = document
        self.score = score
        self.strategy = strategy
        self.collection_name = collection_name
        self.retrieval_time = time.time()

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典表示

        Returns:
            字典表示
        """
        return {
            "id": self.document.id,
            "text": self.document.text,
            "metadata": self.document.metadata,
            "score": self.score,
            "strategy": self.strategy,
            "collection": self.collection_name,
            "retrieval_time": datetime.fromtimestamp(self.retrieval_time).isoformat(),
        }


class QueryExpander:
    """查询扩展器，用于生成多样化的查询变体"""

    def __init__(self, embedding_function: Callable) -> None:
        """
        初始化查询扩展器

        Args:
            embedding_function: 文本到向量的嵌入函数
        """
        self.embedding_function = embedding_function

    async def generate_query_variants(
        self, query: str, num_variants: int = 3, collection_type: Optional[CollectionType] = None
    ) -> List[str]:
        """
        生成查询的变体

        Args:
            query: 原始查询
            num_variants: 要生成的变体数量
            collection_type: 目标集合类型 (用于特定领域的变体)

        Returns:
            查询变体列表 (包括原始查询)
        """
        variants = [query]

        # 根据集合类型生成特定领域的变体
        if collection_type == CollectionType.BINARY_KNOWLEDGE:
            # 二进制知识相关变体
            variants.extend(
                [
                    f"binary analysis of {query}",
                    f"{query} in executable code",
                    f"how does {query} work in binaries",
                ]
            )
        elif collection_type == CollectionType.VULNERABILITY_PATTERNS:
            # 漏洞模式相关变体
            variants.extend(
                [
                    f"vulnerability related to {query}",
                    f"security issues in {query}",
                    f"how to exploit {query}",
                ]
            )
        elif collection_type == CollectionType.CODE_SNIPPETS:
            # 代码片段相关变体
            variants.extend(
                [
                    f"code implementation of {query}",
                    f"{query} programming example",
                    f"how to code {query}",
                ]
            )
        else:
            # 通用变体
            variants.extend(
                [f"details about {query}", f"{query} explanation", f"examples of {query}"]
            )

        # 限制变体数量
        return variants[: min(len(variants), num_variants + 1)]


class EfficientRetrieval:
    """高效知识检索实现"""

    def __init__(
        self,
        client: chromadb.Client,
        embedding_function: Callable,
        default_strategy: RetrievalStrategy = RetrievalStrategy.HYBRID,
        enable_caching: bool = True,
        cache_ttl: int = 3600,  # 缓存生存时间(秒)
    ):
        """
        初始化高效检索器

        Args:
            client: ChromaDB客户端
            embedding_function: 文本到向量的嵌入函数
            default_strategy: 默认检索策略
            enable_caching: 是否启用缓存
            cache_ttl: 缓存生存时间(秒)
        """
        self.client = client
        self.embedding_function = embedding_function
        self.default_strategy = default_strategy
        self.enable_caching = enable_caching
        self.cache_ttl = cache_ttl

        # 查询缓存 {query_key: (results, timestamp)}
        self.query_cache: Dict[str, Tuple[List[RetrievalResult], float]] = {}

        # 查询扩展器
        self.query_expander = QueryExpander(embedding_function)

        # 检索性能统计
        self.performance_stats = {
            "total_queries": 0,
            "cache_hits": 0,
            "avg_retrieval_time": 0.0,
            "strategy_usage": {strategy.value: 0 for strategy in RetrievalStrategy},
        }

    def _get_cache_key(
        self,
        query: str,
        strategy: RetrievalStrategy,
        collection_names: List[str],
        limit: int,
        filters: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        生成查询缓存键

        Args:
            query: 查询文本
            strategy: 检索策略
            collection_names: 集合名称列表
            limit: 结果数量限制
            filters: 过滤条件

        Returns:
            缓存键
        """
        key_parts = [query, strategy.value, "|".join(sorted(collection_names)), str(limit)]

        if filters:
            # 将过滤器转换为稳定的字符串表示
            key_parts.append(json.dumps(filters, sort_keys=True))

        # 组合并哈希以获得固定长度的键
        return "|".join(key_parts)

    def _check_cache(self, cache_key: str) -> Optional[List[RetrievalResult]]:
        """
        检查缓存中是否存在查询结果

        Args:
            cache_key: 缓存键

        Returns:
            缓存的结果或None
        """
        if not self.enable_caching:
            return None

        # 检查是否命中缓存
        if cache_key in self.query_cache:
            results, timestamp = self.query_cache[cache_key]

            # 检查是否过期
            if time.time() - timestamp <= self.cache_ttl:
                self.performance_stats["cache_hits"] += 1
                return results

            # 已过期，删除
            del self.query_cache[cache_key]

        return None

    def _update_cache(self, cache_key: str, results: List[RetrievalResult]) -> None:
        """
        更新查询缓存

        Args:
            cache_key: 缓存键
            results: 查询结果
        """
        if not self.enable_caching:
            return

        # 更新缓存
        self.query_cache[cache_key] = (results, time.time())

        # 如果缓存过大，清理最旧的条目
        if len(self.query_cache) > 1000:  # 最多保留1000个查询
            # 按时间戳排序并保留最新的500个
            sorted_items = sorted(self.query_cache.items(), key=lambda x: x[1][1], reverse=True)

            self.query_cache = dict(sorted_items[:500])

    async def retrieve(
        self,
        query: str,
        collection_names: Optional[List[Union[str, CollectionType]]] = None,
        strategy: Optional[RetrievalStrategy] = None,
        limit: int = 10,
        filters: Optional[Dict[str, Any]] = None,
        include_embeddings: bool = False,
        skip_cache: bool = False,
    ) -> List[RetrievalResult]:
        """
        检索知识

        Args:
            query: 查询文本
            collection_names: 要搜索的集合名称列表 (默认所有集合)
            strategy: 检索策略 (默认使用实例默认策略)
            limit: 返回结果数量限制
            filters: 过滤条件
            include_embeddings: 是否在结果中包含嵌入向量
            skip_cache: 是否跳过缓存

        Returns:
            检索结果列表
        """
        start_time = time.time()

        # 更新查询统计
        self.performance_stats["total_queries"] += 1

        # 使用默认策略(如果未指定)
        if strategy is None:
            strategy = self.default_strategy

        # 更新策略使用统计
        self.performance_stats["strategy_usage"][strategy.value] += 1

        # 处理集合名称
        if collection_names is None:
            # 获取所有集合
            collections = self.client.list_collections()
            collection_names = [c.name for c in collections]
        else:
            # 处理枚举类型
            collection_names = [
                c.value if isinstance(c, CollectionType) else c for c in collection_names
            ]

        # 如果未指定过滤器，创建基本过滤器
        if filters is None:
            filters = {"status": {"$ne": DocumentStatus.ARCHIVED.value}}
        elif "status" not in filters:
            # 添加状态过滤器
            filters["status"] = {"$ne": DocumentStatus.ARCHIVED.value}

        # 默认只返回最新版本的文档
        if "is_latest" not in filters:
            filters["is_latest"] = True

        # 检查缓存
        if not skip_cache:
            cache_key = self._get_cache_key(query, strategy, collection_names, limit, filters)

            cached_results = self._check_cache(cache_key)
            if cached_results:
                return cached_results

        # 根据策略选择检索方法
        if strategy == RetrievalStrategy.SEMANTIC:
            results = await self._semantic_search(
                query, collection_names, limit, filters, include_embeddings
            )
        elif strategy == RetrievalStrategy.HYBRID:
            results = await self._hybrid_search(
                query, collection_names, limit, filters, include_embeddings
            )
        elif strategy == RetrievalStrategy.METADATA_BOOSTED:
            results = await self._metadata_boosted_search(
                query, collection_names, limit, filters, include_embeddings
            )
        elif strategy == RetrievalStrategy.ENSEMBLE:
            results = await self._ensemble_search(
                query, collection_names, limit, filters, include_embeddings
            )
        elif strategy == RetrievalStrategy.MULTI_QUERY:
            results = await self._multi_query_search(
                query, collection_names, limit, filters, include_embeddings
            )
        elif strategy == RetrievalStrategy.TWO_STAGE:
            results = await self._two_stage_search(
                query, collection_names, limit, filters, include_embeddings
            )
        else:
            # 默认使用语义搜索
            results = await self._semantic_search(
                query, collection_names, limit, filters, include_embeddings
            )

        # 更新性能统计
        elapsed_time = time.time() - start_time
        self.performance_stats["avg_retrieval_time"] = (
            self.performance_stats["avg_retrieval_time"]
            * (self.performance_stats["total_queries"] - 1)
            + elapsed_time
        ) / self.performance_stats["total_queries"]

        # 更新缓存
        if not skip_cache:
            cache_key = self._get_cache_key(query, strategy, collection_names, limit, filters)
            self._update_cache(cache_key, results)

        return results

    async def _semantic_search(
        self,
        query: str,
        collection_names: List[str],
        limit: int,
        filters: Dict[str, Any],
        include_embeddings: bool = False,
    ) -> List[RetrievalResult]:
        """
        执行语义搜索

        Args:
            query: 查询文本
            collection_names: 要搜索的集合名称列表
            limit: 返回结果数量限制
            filters: 过滤条件
            include_embeddings: 是否在结果中包含嵌入向量

        Returns:
            检索结果列表
        """
        # 获取查询嵌入向量
        query_embedding = await self.embedding_function(query)

        all_results = []

        # 为每个集合搜索
        for coll_name in collection_names:
            try:
                # 获取集合
                collection = self.client.get_collection(name=coll_name)

                # 准备查询参数
                include_params = ["documents", "metadatas", "distances"]
                if include_embeddings:
                    include_params.append("embeddings")

                # 执行查询
                results = collection.query(
                    query_embeddings=[query_embedding],
                    n_results=limit,
                    where=filters,
                    include=include_params,
                )

                # 检查是否有结果
                if not results or not results["ids"] or not results["ids"][0]:
                    continue

                # 将结果转换为文档对象
                chroma_docs = ChromaDocument.from_chroma_result(results)

                # 创建检索结果
                for i, doc in enumerate(chroma_docs):
                    # 获取距离分数
                    distance = results["distances"][0][i] if "distances" in results else 0.0

                    # 计算相似度分数 (1.0 - 距离)
                    score = 1.0 - distance

                    # 创建检索结果
                    result = RetrievalResult(
                        document=doc,
                        score=score,
                        strategy=RetrievalStrategy.SEMANTIC,
                        collection_name=coll_name,
                    )

                    all_results.append(result)

                    # 更新文档使用计数
                    doc.increment_usage()

            except Exception as e:
                logger.error(f"搜索集合 {coll_name} 时出错: {e!s}")

        # 按分数排序
        all_results.sort(key=lambda x: x.score, reverse=True)

        # 限制结果数量
        return all_results[:limit]

    async def _hybrid_search(
        self,
        query: str,
        collection_names: List[str],
        limit: int,
        filters: Dict[str, Any],
        include_embeddings: bool = False,
    ) -> List[RetrievalResult]:
        """
        执行混合搜索 (语义 + 关键词)

        Args:
            query: 查询文本
            collection_names: 要搜索的集合名称列表
            limit: 返回结果数量限制
            filters: 过滤条件
            include_embeddings: 是否在结果中包含嵌入向量

        Returns:
            检索结果列表
        """
        # 获取语义搜索结果
        semantic_results = await self._semantic_search(
            query, collection_names, limit * 2, filters, include_embeddings
        )

        # 关键词增强因子
        keyword_boost = 0.25

        # 提取关键词
        keywords = [word.lower() for word in query.split() if len(word) > 3]

        # 关键词增强
        for result in semantic_results:
            # 计算关键词匹配
            text_lower = result.document.text.lower()
            keyword_matches = sum(1 for keyword in keywords if keyword in text_lower)

            # 应用关键词增强
            keyword_score = min(keyword_matches * keyword_boost, 0.5)

            # 计算加权分数
            weighted_score = 0.7 * result.score + 0.3 * keyword_score

            # 更新分数
            result.score = min(weighted_score, 1.0)

        # 重新排序
        semantic_results.sort(key=lambda x: x.score, reverse=True)

        # 更新检索策略
        for result in semantic_results:
            result.strategy = RetrievalStrategy.HYBRID

        # 限制结果数量
        return semantic_results[:limit]

    async def _metadata_boosted_search(
        self,
        query: str,
        collection_names: List[str],
        limit: int,
        filters: Dict[str, Any],
        include_embeddings: bool = False,
    ) -> List[RetrievalResult]:
        """
        执行元数据增强搜索

        Args:
            query: 查询文本
            collection_names: 要搜索的集合名称列表
            limit: 返回结果数量限制
            filters: 过滤条件
            include_embeddings: 是否在结果中包含嵌入向量

        Returns:
            检索结果列表
        """
        # 获取基础搜索结果
        base_results = await self._semantic_search(
            query, collection_names, limit * 2, filters, include_embeddings
        )

        # 元数据增强因子
        confidence_boost = 0.15
        priority_boost = 0.10
        usage_boost = 0.05

        # 应用元数据增强
        for result in base_results:
            # 提取元数据
            metadata = result.document.metadata

            # 提取重要字段
            confidence = metadata.get("confidence", 0.8)
            priority = metadata.get("priority", DocumentStatus.MEDIUM.value)
            usage_count = metadata.get("usage_count", 0)
            success_rate = metadata.get("success_rate", 0.5)

            # 优先级增强
            priority_value = {
                DocumentStatus.LOW.value: 0.0,
                DocumentStatus.MEDIUM.value: 0.5,
                DocumentStatus.HIGH.value: 0.8,
                DocumentStatus.CRITICAL.value: 1.0,
            }.get(priority, 0.5)

            # 使用计数增强 (归一化)
            usage_value = min(usage_count / 100, 1.0)

            # 应用元数据增强
            metadata_score = (
                confidence * confidence_boost
                + priority_value * priority_boost
                + usage_value * usage_boost
                + success_rate * 0.1
            )

            # 计算加权分数
            weighted_score = 0.7 * result.score + 0.3 * metadata_score

            # 更新分数
            result.score = min(weighted_score, 1.0)

        # 重新排序
        base_results.sort(key=lambda x: x.score, reverse=True)

        # 更新检索策略
        for result in base_results:
            result.strategy = RetrievalStrategy.METADATA_BOOSTED

        # 限制结果数量
        return base_results[:limit]

    async def _ensemble_search(
        self,
        query: str,
        collection_names: List[str],
        limit: int,
        filters: Dict[str, Any],
        include_embeddings: bool = False,
    ) -> List[RetrievalResult]:
        """
        执行集成搜索 (多策略)

        Args:
            query: 查询文本
            collection_names: 要搜索的集合名称列表
            limit: 返回结果数量限制
            filters: 过滤条件
            include_embeddings: 是否在结果中包含嵌入向量

        Returns:
            检索结果列表
        """
        # 同时运行多个搜索策略
        results = await asyncio.gather(
            self._semantic_search(query, collection_names, limit, filters, include_embeddings),
            self._hybrid_search(query, collection_names, limit, filters, include_embeddings),
            self._metadata_boosted_search(
                query, collection_names, limit, filters, include_embeddings
            ),
        )

        semantic_results, hybrid_results, boosted_results = results

        # 创建ID到文档的映射
        id_to_result = {}

        # 合并所有结果
        for result_list in [semantic_results, hybrid_results, boosted_results]:
            for result in result_list:
                doc_id = result.document.id

                if doc_id in id_to_result:
                    # 已存在，取最高分数
                    id_to_result[doc_id].score = max(id_to_result[doc_id].score, result.score)
                else:
                    # 新文档
                    id_to_result[doc_id] = result

        # 从映射中提取结果
        ensemble_results = list(id_to_result.values())

        # 按分数排序
        ensemble_results.sort(key=lambda x: x.score, reverse=True)

        # 更新检索策略
        for result in ensemble_results:
            result.strategy = RetrievalStrategy.ENSEMBLE

        # 限制结果数量
        return ensemble_results[:limit]

    async def _multi_query_search(
        self,
        query: str,
        collection_names: List[str],
        limit: int,
        filters: Dict[str, Any],
        include_embeddings: bool = False,
    ) -> List[RetrievalResult]:
        """
        执行多查询搜索

        Args:
            query: 查询文本
            collection_names: 要搜索的集合名称列表
            limit: 返回结果数量限制
            filters: 过滤条件
            include_embeddings: 是否在结果中包含嵌入向量

        Returns:
            检索结果列表
        """
        # 生成查询变体
        variants = []

        # 为每个集合类型生成变体
        for coll_name in collection_names:
            try:
                # 尝试将集合名称转换为枚举
                coll_type = CollectionType(coll_name)

                # 生成特定领域的变体
                coll_variants = await self.query_expander.generate_query_variants(
                    query, num_variants=2, collection_type=coll_type
                )

                variants.extend(coll_variants)
            except ValueError:
                # 不是有效的集合类型枚举，使用通用变体
                pass

        # 确保包含原始查询
        if query not in variants:
            variants.append(query)

        # 去重
        variants = list(set(variants))

        # 限制变体数量
        variants = variants[: min(len(variants), 5)]

        # 为每个变体执行搜索
        all_results = []
        for variant in variants:
            # 使用语义搜索
            variant_results = await self._semantic_search(
                variant, collection_names, limit, filters, include_embeddings
            )

            all_results.extend(variant_results)

        # 去重 (按文档ID)
        unique_results = {}
        for result in all_results:
            doc_id = result.document.id

            if doc_id not in unique_results or result.score > unique_results[doc_id].score:
                unique_results[doc_id] = result

        # 按分数排序
        results = list(unique_results.values())
        results.sort(key=lambda x: x.score, reverse=True)

        # 更新检索策略
        for result in results:
            result.strategy = RetrievalStrategy.MULTI_QUERY

        # 限制结果数量
        return results[:limit]

    async def _two_stage_search(
        self,
        query: str,
        collection_names: List[str],
        limit: int,
        filters: Dict[str, Any],
        include_embeddings: bool = False,
    ) -> List[RetrievalResult]:
        """
        执行两阶段搜索

        Args:
            query: 查询文本
            collection_names: 要搜索的集合名称列表
            limit: 返回结果数量限制
            filters: 过滤条件
            include_embeddings: 是否在结果中包含嵌入向量

        Returns:
            检索结果列表
        """
        # 第一阶段：宽松搜索，获取更多候选结果
        first_stage_results = await self._hybrid_search(
            query, collection_names, limit * 3, filters, include_embeddings
        )

        # 第二阶段：对候选结果进行细化
        if not first_stage_results:
            return []

        # 从第一阶段提取文档文本
        candidate_texts = [result.document.text for result in first_stage_results]

        # 获取查询嵌入向量
        query_embedding = await self.embedding_function(query)

        # 获取候选文档嵌入向量
        candidate_embeddings = [
            (
                result.document.embedding
                if result.document.embedding
                else await self.embedding_function(result.document.text)
            )
            for result in first_stage_results
        ]

        # 计算精确相似度
        precise_scores = []
        for emb in candidate_embeddings:
            # 计算余弦相似度
            dot_product = sum(a * b for a, b in zip(query_embedding, emb))
            magnitude1 = sum(a * a for a in query_embedding) ** 0.5
            magnitude2 = sum(b * b for b in emb) ** 0.5

            if magnitude1 * magnitude2 == 0:
                score = 0
            else:
                score = dot_product / (magnitude1 * magnitude2)

            precise_scores.append(score)

        # 应用精确分数
        for i, result in enumerate(first_stage_results):
            # 更新分数 (混合原始分数和精确分数)
            result.score = 0.4 * result.score + 0.6 * precise_scores[i]

        # 重新排序
        first_stage_results.sort(key=lambda x: x.score, reverse=True)

        # 更新检索策略
        for result in first_stage_results:
            result.strategy = RetrievalStrategy.TWO_STAGE

        # 限制结果数量
        return first_stage_results[:limit]

    def get_performance_stats(self) -> Dict[str, Any]:
        """
        获取检索性能统计

        Returns:
            性能统计字典
        """
        stats = dict(self.performance_stats)

        # 添加缓存统计
        stats["cache_size"] = len(self.query_cache)
        stats["cache_hit_rate"] = (
            stats["cache_hits"] / stats["total_queries"] if stats["total_queries"] > 0 else 0.0
        )

        return stats

    def clear_cache(self) -> None:
        """
        清除查询缓存
        """
        self.query_cache.clear()
        logger.info("已清除查询缓存")


class AutoRetrieval:
    """自适应知识检索系统"""

    def __init__(
        self,
        retriever: EfficientRetrieval,
        min_results: int = 3,
        max_results: int = 20,
        fallback_threshold: float = 0.6,
    ):
        """
        初始化自适应检索

        Args:
            retriever: 效率检索器
            min_results: 最少结果数量
            max_results: 最多结果数量
            fallback_threshold: 回退阈值分数
        """
        self.retriever = retriever
        self.min_results = min_results
        self.max_results = max_results
        self.fallback_threshold = fallback_threshold

    async def retrieve(
        self,
        query: str,
        collection_names: Optional[List[Union[str, CollectionType]]] = None,
        filters: Optional[Dict[str, Any]] = None,
    ) -> List[RetrievalResult]:
        """
        自适应检索

        Args:
            query: 查询文本
            collection_names: 要搜索的集合名称列表 (默认所有集合)
            filters: 过滤条件

        Returns:
            检索结果列表
        """
        # 尝试策略顺序
        strategies = [
            RetrievalStrategy.HYBRID,
            RetrievalStrategy.METADATA_BOOSTED,
            RetrievalStrategy.MULTI_QUERY,
            RetrievalStrategy.ENSEMBLE,
            RetrievalStrategy.TWO_STAGE,
        ]

        # 首先尝试第一个策略
        results = await self.retriever.retrieve(
            query,
            collection_names=collection_names,
            strategy=strategies[0],
            limit=self.max_results,
            filters=filters,
        )

        # 检查结果是否满足要求
        if len(results) >= self.min_results and results[0].score >= self.fallback_threshold:
            return results

        # 尝试其他策略
        for strategy in strategies[1:]:
            logger.info(f"尝试回退策略: {strategy.value}")

            fallback_results = await self.retriever.retrieve(
                query,
                collection_names=collection_names,
                strategy=strategy,
                limit=self.max_results,
                filters=filters,
            )

            # 检查结果是否更好
            if len(fallback_results) > len(results) or (
                len(fallback_results) > 0 and fallback_results[0].score > results[0].score
            ):
                results = fallback_results

            # 检查是否已经满足要求
            if len(results) >= self.min_results and results[0].score >= self.fallback_threshold:
                break

        return results


# 辅助函数
def merge_results(
    results_list: List[List[RetrievalResult]], limit: int = 10
) -> List[RetrievalResult]:
    """
    合并多个结果列表

    Args:
        results_list: 结果列表的列表
        limit: 返回结果数量限制

    Returns:
        合并后的结果列表
    """
    # 创建ID到文档的映射
    id_to_result = {}

    # 合并所有结果
    for results in results_list:
        for result in results:
            doc_id = result.document.id

            if doc_id in id_to_result:
                # 已存在，取最高分数
                id_to_result[doc_id].score = max(id_to_result[doc_id].score, result.score)
            else:
                # 新文档
                id_to_result[doc_id] = result

    # 从映射中提取结果
    merged_results = list(id_to_result.values())

    # 按分数排序
    merged_results.sort(key=lambda x: x.score, reverse=True)

    # 限制结果数量
    return merged_results[:limit]
