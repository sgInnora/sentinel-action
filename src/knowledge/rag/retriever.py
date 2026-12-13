"""
检索器模块
提供多种检索策略，用于从向量数据库中检索相关文档。
"""

import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Union

import numpy as np

from ..vector_store.base_store import VectorStore


logger = logging.getLogger(__name__)


class RetrievalStrategy(Enum):
    """检索策略枚举"""

    SIMILARITY = "similarity"  # 相似度检索
    MMR = "mmr"  # 最大边际相关性
    HYBRID = "hybrid"  # 混合检索（相似度 + 关键词）
    MULTI_QUERY = "multi_query"  # 多查询扩展
    FILTER_FIRST = "filter_first"  # 先过滤后检索
    ENSEMBLE = "ensemble"  # 集成检索（多种策略结果合并）


@dataclass
class RetrievalResult:
    """检索结果"""

    document_id: str  # 文档ID
    content: Any  # 文档内容
    metadata: Dict[str, Any]  # 元数据
    score: float  # 相似度分数
    source: str = "vector"  # 来源（向量检索、关键词等）

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "document_id": self.document_id,
            "content": self.content,
            "metadata": self.metadata,
            "score": self.score,
            "source": self.source,
        }


@dataclass
class RetrievalConfig:
    """检索配置"""

    strategy: RetrievalStrategy = RetrievalStrategy.SIMILARITY  # 检索策略
    top_k: int = 5  # 返回结果数量
    similarity_threshold: float = 0.0  # 相似度阈值
    mmr_lambda: float = 0.5  # MMR多样性参数
    hybrid_weight: float = 0.5  # 混合检索权重（向量:关键词）
    use_metadata_filters: bool = True  # 是否使用元数据过滤
    reranking_function: Optional[Callable[[List[RetrievalResult]], List[RetrievalResult]]] = None
    custom_params: Dict[str, Any] = field(default_factory=dict)  # 自定义参数


class Retriever:
    """检索器类，提供多种检索策略"""

    def __init__(self, vector_store: VectorStore, config: RetrievalConfig = None) -> None:
        """
        初始化检索器

        Args:
            vector_store: 向量存储实例
            config: 检索配置
        """
        self.vector_store = vector_store
        self.config = config or RetrievalConfig()
        logger.info(f"初始化检索器，策略：{self.config.strategy.value}")

        # 注册检索策略
        self._retrieval_strategies = {
            RetrievalStrategy.SIMILARITY: self._similarity_search,
            RetrievalStrategy.MMR: self._mmr_search,
            RetrievalStrategy.HYBRID: self._hybrid_search,
            RetrievalStrategy.MULTI_QUERY: self._multi_query_search,
            RetrievalStrategy.FILTER_FIRST: self._filter_first_search,
            RetrievalStrategy.ENSEMBLE: self._ensemble_search,
        }

    def retrieve(
        self,
        query: str,
        query_vector: Optional[np.ndarray] = None,
        filters: Optional[Dict[str, Any]] = None,
        strategy: Optional[RetrievalStrategy] = None,
        top_k: Optional[int] = None,
    ) -> List[RetrievalResult]:
        """
        检索相关文档

        Args:
            query: 查询文本
            query_vector: 查询向量，如果为None则自动从查询文本生成
            filters: 元数据过滤条件
            strategy: 检索策略，如果为None则使用配置中的策略
            top_k: 返回结果数量，如果为None则使用配置中的值

        Returns:
            检索结果列表
        """
        # 使用指定策略或默认策略
        retrieval_strategy = strategy or self.config.strategy
        k = top_k or self.config.top_k

        # 获取对应的检索函数
        retrieval_func = self._retrieval_strategies.get(retrieval_strategy)
        if not retrieval_func:
            logger.warning(f"未知的检索策略: {retrieval_strategy}")
            retrieval_func = self._similarity_search

        # 执行检索
        try:
            results = retrieval_func(query, query_vector, filters, k)
        except Exception as e:
            logger.error(f"检索过程中出错: {e}")
            # 失败时回退到简单相似度搜索
            results = self._similarity_search(query, query_vector, filters, k)

        # 应用相似度阈值过滤
        if self.config.similarity_threshold > 0:
            results = [r for r in results if r.score >= self.config.similarity_threshold]

        # 应用自定义重排序
        if self.config.reranking_function:
            try:
                results = self.config.reranking_function(results)
            except Exception as e:
                logger.error(f"重排序过程中出错: {e}")

        return results

    def _similarity_search(
        self,
        query: str,
        query_vector: Optional[np.ndarray] = None,
        filters: Optional[Dict[str, Any]] = None,
        k: int = None,
    ) -> List[RetrievalResult]:
        """基于向量相似度的检索"""
        k = k or self.config.top_k

        # 获取查询向量
        if query_vector is None:
            query_vector = self.vector_store.embed_query(query)

        # 执行相似度搜索
        search_results = self.vector_store.similarity_search(
            query_vector=query_vector, k=k, filters=filters
        )

        # 转换为检索结果格式
        results = []
        for doc_id, content, metadata, score in search_results:
            results.append(
                RetrievalResult(
                    document_id=doc_id,
                    content=content,
                    metadata=metadata,
                    score=score,
                    source="vector",
                )
            )

        return results

    def _mmr_search(
        self,
        query: str,
        query_vector: Optional[np.ndarray] = None,
        filters: Optional[Dict[str, Any]] = None,
        k: int = None,
    ) -> List[RetrievalResult]:
        """最大边际相关性检索（增加多样性）"""
        k = k or self.config.top_k
        mmr_lambda = self.config.mmr_lambda

        # 获取查询向量
        if query_vector is None:
            query_vector = self.vector_store.embed_query(query)

        # 执行MMR搜索（如果向量存储支持）
        if hasattr(self.vector_store, "mmr_search"):
            search_results = self.vector_store.mmr_search(
                query_vector=query_vector, k=k, lambda_param=mmr_lambda, filters=filters
            )
        else:
            # 回退到自定义MMR实现
            # 先获取更多候选结果
            candidate_k = min(k * 3, 100)  # 获取更多候选，最多100个
            candidates = self._similarity_search(query, query_vector, filters, candidate_k)

            # 实现MMR算法
            selected = []
            candidate_vectors = [self.vector_store.get_vector(c.document_id) for c in candidates]

            while len(selected) < k and candidates:
                # 计算MMR分数
                mmr_scores = []
                for i, candidate in enumerate(candidates):
                    # 相似度项
                    similarity = candidate.score

                    # 多样性项
                    diversity = 1.0
                    if selected:
                        # 获取与已选文档的最大相似度
                        selected_vectors = [
                            self.vector_store.get_vector(s.document_id) for s in selected
                        ]
                        max_similarity = max(
                            self._cosine_similarity(candidate_vectors[i], sv)
                            for sv in selected_vectors
                        )
                        diversity = 1.0 - max_similarity

                    # MMR分数
                    mmr_score = mmr_lambda * similarity + (1 - mmr_lambda) * diversity
                    mmr_scores.append(mmr_score)

                # 选择最大MMR分数的文档
                best_idx = np.argmax(mmr_scores)
                selected.append(candidates.pop(best_idx))
                candidate_vectors.pop(best_idx)

            search_results = selected

        return search_results

    def _hybrid_search(
        self,
        query: str,
        query_vector: Optional[np.ndarray] = None,
        filters: Optional[Dict[str, Any]] = None,
        k: int = None,
    ) -> List[RetrievalResult]:
        """混合检索（向量相似度 + 关键词）"""
        k = k or self.config.top_k
        hybrid_weight = self.config.hybrid_weight

        # 获取查询向量
        if query_vector is None:
            query_vector = self.vector_store.embed_query(query)

        # 1. 向量相似度搜索
        vector_results = self._similarity_search(query, query_vector, filters, k * 2)

        # 2. 关键词搜索（如果向量存储支持）
        if hasattr(self.vector_store, "keyword_search"):
            keyword_results = self.vector_store.keyword_search(query, k=k * 2, filters=filters)

            # 转换为检索结果格式
            keyword_retrieval_results = []
            for doc_id, content, metadata, score in keyword_results:
                keyword_retrieval_results.append(
                    RetrievalResult(
                        document_id=doc_id,
                        content=content,
                        metadata=metadata,
                        score=score,
                        source="keyword",
                    )
                )
        else:
            # 如果不支持关键词搜索，可以尝试使用简单的文本匹配
            # 或者直接使用向量搜索结果
            keyword_retrieval_results = []

        # 3. 融合结果
        # 创建文档ID到结果的映射
        doc_map = {}

        # 添加向量结果，应用权重
        for result in vector_results:
            doc_map[result.document_id] = result
            doc_map[result.document_id].score *= hybrid_weight

        # 添加或融合关键词结果
        for result in keyword_retrieval_results:
            if result.document_id in doc_map:
                # 融合分数
                doc_map[result.document_id].score += result.score * (1 - hybrid_weight)
                doc_map[result.document_id].source = "hybrid"
            else:
                # 添加新结果
                result.score *= 1 - hybrid_weight
                doc_map[result.document_id] = result

        # 获取所有结果并排序
        all_results = list(doc_map.values())
        all_results.sort(key=lambda x: x.score, reverse=True)

        return all_results[:k]

    def _multi_query_search(
        self,
        query: str,
        query_vector: Optional[np.ndarray] = None,
        filters: Optional[Dict[str, Any]] = None,
        k: int = None,
    ) -> List[RetrievalResult]:
        """多查询扩展检索"""
        k = k or self.config.top_k

        # 查询扩展参数
        num_queries = self.config.custom_params.get("num_queries", 3)

        # 1. 生成多个查询变体
        if "query_variations" in self.config.custom_params:
            # 使用预定义的查询变体
            query_variations = self.config.custom_params["query_variations"]
        else:
            # 简单的查询变体生成
            query_variations = self._generate_query_variations(query, num_queries)

        # 2. 对每个查询变体执行检索
        all_results = []
        for q in query_variations:
            # 使用相似度搜索
            results = self._similarity_search(q, None, filters, k)
            all_results.extend(results)

        # 3. 合并去重
        doc_map = {}
        for result in all_results:
            if (
                result.document_id not in doc_map
                or result.score > doc_map[result.document_id].score
            ):
                doc_map[result.document_id] = result

        # 4. 排序并返回前k个结果
        merged_results = list(doc_map.values())
        merged_results.sort(key=lambda x: x.score, reverse=True)

        return merged_results[:k]

    def _filter_first_search(
        self,
        query: str,
        query_vector: Optional[np.ndarray] = None,
        filters: Optional[Dict[str, Any]] = None,
        k: int = None,
    ) -> List[RetrievalResult]:
        """先过滤后检索"""
        k = k or self.config.top_k

        # 获取查询向量
        if query_vector is None:
            query_vector = self.vector_store.embed_query(query)

        # 1. 应用过滤条件获取候选集
        if hasattr(self.vector_store, "filter_documents"):
            filtered_docs = self.vector_store.filter_documents(filters)

            if not filtered_docs:
                logger.warning(f"过滤条件 {filters} 没有匹配的文档")
                return []

            # 2. 在候选集上执行向量相似度搜索
            results = []

            # 获取所有候选文档的向量
            doc_vectors = []
            doc_contents = []
            doc_metadata = []

            for doc_id, content, metadata in filtered_docs:
                vector = self.vector_store.get_vector(doc_id)
                if vector is not None:
                    doc_vectors.append(vector)
                    doc_contents.append(content)
                    doc_metadata.append((doc_id, metadata))

            if not doc_vectors:
                return []

            # 计算相似度
            similarities = [self._cosine_similarity(query_vector, dv) for dv in doc_vectors]

            # 构建结果
            for i, similarity in enumerate(similarities):
                doc_id, metadata = doc_metadata[i]
                results.append(
                    RetrievalResult(
                        document_id=doc_id,
                        content=doc_contents[i],
                        metadata=metadata,
                        score=similarity,
                        source="filter_first",
                    )
                )

            # 排序并返回前k个结果
            results.sort(key=lambda x: x.score, reverse=True)
            return results[:k]
        # 回退到基本相似度搜索
        logger.warning("向量存储不支持filter_documents方法，回退到基本相似度搜索")
        return self._similarity_search(query, query_vector, filters, k)

    def _ensemble_search(
        self,
        query: str,
        query_vector: Optional[np.ndarray] = None,
        filters: Optional[Dict[str, Any]] = None,
        k: int = None,
    ) -> List[RetrievalResult]:
        """集成检索（多种策略结果合并）"""
        k = k or self.config.top_k

        # 获取查询向量
        if query_vector is None:
            query_vector = self.vector_store.embed_query(query)

        # 定义要使用的策略
        strategies = self.config.custom_params.get(
            "ensemble_strategies",
            [
                (RetrievalStrategy.SIMILARITY, 0.4),
                (RetrievalStrategy.MMR, 0.3),
                (RetrievalStrategy.HYBRID, 0.3),
            ],
        )

        # 执行每种策略的检索
        all_results = []
        for strategy, weight in strategies:
            # 跳过集成策略本身，避免递归
            if strategy == RetrievalStrategy.ENSEMBLE:
                continue

            # 获取策略对应的函数
            retrieval_func = self._retrieval_strategies.get(strategy)
            if not retrieval_func:
                logger.warning(f"未知的检索策略: {strategy}")
                continue

            # 执行检索
            try:
                results = retrieval_func(query, query_vector, filters, k)
                # 应用权重
                for result in results:
                    result.score *= weight
                all_results.extend(results)
            except Exception as e:
                logger.error(f"策略 {strategy.value} 检索过程中出错: {e}")

        if not all_results:
            logger.warning("所有策略均失败，回退到基本相似度搜索")
            return self._similarity_search(query, query_vector, filters, k)

        # 合并去重
        doc_map = {}
        for result in all_results:
            if result.document_id in doc_map:
                # 累加分数
                doc_map[result.document_id].score += result.score
            else:
                doc_map[result.document_id] = result

        # 重新标准化分数
        if all_results:
            max_score = max(r.score for r in doc_map.values())
            if max_score > 0:
                for result in doc_map.values():
                    result.score /= max_score

        # 排序并返回前k个结果
        merged_results = list(doc_map.values())
        merged_results.sort(key=lambda x: x.score, reverse=True)

        return merged_results[:k]

    def _generate_query_variations(self, query: str, num_variations: int) -> List[str]:
        """生成查询变体"""
        # 简单实现：添加/删除一些关键词或改变词序
        variations = [query]  # 原始查询

        words = query.split()
        if len(words) <= 1:
            return variations  # 单词查询无法生成变体

        # 生成变体
        if len(words) > 2:
            # 1. 删除一些词
            for i in range(len(words)):
                new_query = " ".join(words[:i] + words[i + 1 :])
                variations.append(new_query)

        # 2. 改变词序
        import random

        for _ in range(min(num_variations - len(variations), 2)):
            shuffled = words.copy()
            random.shuffle(shuffled)
            variations.append(" ".join(shuffled))

        # 3. 增加一些同义词（简单实现）
        common_synonyms = {
            "good": ["great", "excellent", "fine"],
            "bad": ["poor", "terrible", "awful"],
            "quick": ["fast", "rapid", "swift"],
            "slow": ["sluggish", "unhurried", "leisurely"],
            "big": ["large", "huge", "massive"],
            "small": ["tiny", "little", "miniature"],
        }

        for word in words:
            lower_word = word.lower()
            if lower_word in common_synonyms and len(variations) < num_variations:
                for synonym in common_synonyms[lower_word]:
                    new_words = [w if w.lower() != lower_word else synonym for w in words]
                    variations.append(" ".join(new_words))
                    if len(variations) >= num_variations:
                        break

        # 返回不重复的变体，最多num_variations个
        unique_variations = list(dict.fromkeys(variations))
        return unique_variations[:num_variations]

    def _cosine_similarity(self, vec1: np.ndarray, vec2: np.ndarray) -> float:
        """计算余弦相似度"""
        norm1 = np.linalg.norm(vec1)
        norm2 = np.linalg.norm(vec2)

        if norm1 == 0 or norm2 == 0:
            return 0.0

        return np.dot(vec1, vec2) / (norm1 * norm2)
