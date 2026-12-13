"""
向量相似度计算工具
--------------

提供高效的向量相似度计算方法，支持大规模特征向量的相似度搜索。
"""

import logging
import multiprocessing
import os
import pickle
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from functools import partial
from typing import Any, Dict, List, Optional, Tuple, Union

import numpy as np


# 配置日志
logger = logging.getLogger(__name__)

# 确定最佳线程数
NUM_WORKERS = min(multiprocessing.cpu_count(), 8)

# 尝试导入可选依赖
try:
    import faiss

    FAISS_AVAILABLE = True
except ImportError:
    logger.warning("FAISS未安装，部分高性能相似度搜索功能将不可用")
    FAISS_AVAILABLE = False

try:
    from sklearn.metrics.pairwise import cosine_similarity, euclidean_distances, manhattan_distances

    SKLEARN_AVAILABLE = True
except ImportError:
    logger.warning("scikit-learn未安装，将使用自定义相似度计算函数")
    SKLEARN_AVAILABLE = False


class SimilarityMetric(Enum):
    """相似度度量方法"""

    COSINE = "cosine"
    """余弦相似度"""

    EUCLIDEAN = "euclidean"
    """欧几里得距离"""

    MANHATTAN = "manhattan"
    """曼哈顿距离"""

    DOT_PRODUCT = "dot_product"
    """点积"""

    JACCARD = "jaccard"
    """Jaccard相似度"""


@dataclass
class SimilarityResult:
    """相似度计算结果"""

    index: int
    """相似向量的索引"""

    similarity: float
    """相似度分数"""

    metadata: Optional[Dict[str, Any]] = None
    """相关元数据"""


class VectorSimilaritySearch:
    """向量相似度搜索"""

    def __init__(
        self,
        metric: Union[SimilarityMetric, str] = SimilarityMetric.COSINE,
        use_faiss: bool = True,
        index_path: Optional[str] = None,
    ):
        """
        初始化相似度搜索工具

        Args:
            metric: 相似度度量方法
            use_faiss: 是否使用FAISS加速（如果可用）
            index_path: 索引文件保存路径
        """
        # 转换度量方法为枚举
        if isinstance(metric, str):
            try:
                self.metric = SimilarityMetric(metric.lower())
            except ValueError:
                logger.warning(f"未知的相似度度量方法: {metric}，将使用余弦相似度")
                self.metric = SimilarityMetric.COSINE
        else:
            self.metric = metric

        # 设置FAISS使用标志
        self.use_faiss = (
            use_faiss
            and FAISS_AVAILABLE
            and self.metric
            in [SimilarityMetric.COSINE, SimilarityMetric.EUCLIDEAN, SimilarityMetric.DOT_PRODUCT]
        )

        # 索引路径
        self.index_path = index_path

        # FAISS索引
        self.index = None

        # 向量存储
        self.vectors = []
        self.metadata = []

        # 归一化标志
        self.normalized = False

        # 加载索引
        if self.index_path and os.path.exists(self.index_path):
            self.load_index()

    def _normalize_vectors(self, vectors: List[List[float]]) -> np.ndarray:
        """
        归一化向量，用于余弦相似度

        Args:
            vectors: 向量列表

        Returns:
            归一化后的向量数组
        """
        X = np.array(vectors, dtype=np.float32)
        norms = np.linalg.norm(X, axis=1, keepdims=True)
        # 避免除以零
        norms[norms == 0] = 1.0
        return X / norms

    def _prepare_vectors(self, vectors: List[List[float]]) -> np.ndarray:
        """
        准备向量用于相似度计算

        Args:
            vectors: 向量列表

        Returns:
            预处理后的向量数组
        """
        # 转换为numpy数组
        X = np.array(vectors, dtype=np.float32)

        # 根据度量方法预处理向量
        if self.metric == SimilarityMetric.COSINE:
            # 对于余弦相似度，归一化向量
            return self._normalize_vectors(vectors)

        return X

    def _similarity_function(self, x: np.ndarray, y: np.ndarray) -> float:
        """
        计算两个向量的相似度

        Args:
            x: 第一个向量
            y: 第二个向量

        Returns:
            相似度分数
        """
        if self.metric == SimilarityMetric.COSINE:
            # 余弦相似度
            if self.normalized:
                # 如果向量已归一化，直接计算点积
                return np.dot(x, y)
            # 否则计算余弦相似度
            norm_x = np.linalg.norm(x)
            norm_y = np.linalg.norm(y)
            if norm_x == 0 or norm_y == 0:
                return 0.0
            return np.dot(x, y) / (norm_x * norm_y)

        if self.metric == SimilarityMetric.EUCLIDEAN:
            # 欧几里得距离，转换为相似度
            dist = np.linalg.norm(x - y)
            # 将距离转换为相似度分数
            return 1.0 / (1.0 + dist)

        if self.metric == SimilarityMetric.MANHATTAN:
            # 曼哈顿距离，转换为相似度
            dist = np.sum(np.abs(x - y))
            # 将距离转换为相似度分数
            return 1.0 / (1.0 + dist)

        if self.metric == SimilarityMetric.DOT_PRODUCT:
            # 点积
            return np.dot(x, y)

        if self.metric == SimilarityMetric.JACCARD:
            # Jaccard相似度
            intersection = np.sum(np.minimum(x, y))
            union = np.sum(np.maximum(x, y))
            if union == 0:
                return 0.0
            return intersection / union

        # 默认返回余弦相似度
        norm_x = np.linalg.norm(x)
        norm_y = np.linalg.norm(y)
        if norm_x == 0 or norm_y == 0:
            return 0.0
        return np.dot(x, y) / (norm_x * norm_y)

    def _batch_similarity(self, query: np.ndarray, vectors: np.ndarray) -> np.ndarray:
        """
        批量计算相似度，使用sklearn加速（如果可用）

        Args:
            query: 查询向量
            vectors: 向量集合

        Returns:
            相似度分数数组
        """
        if not SKLEARN_AVAILABLE:
            # 使用自定义函数
            scores = np.array([self._similarity_function(query, vec) for vec in vectors])
            return scores

        if self.metric == SimilarityMetric.COSINE:
            # 余弦相似度
            if self.normalized:
                # 如果向量已归一化，直接计算点积
                scores = np.dot(vectors, query)
            else:
                # 使用sklearn的余弦相似度
                scores = cosine_similarity(vectors, query.reshape(1, -1)).flatten()

        elif self.metric == SimilarityMetric.EUCLIDEAN:
            # 欧几里得距离，转换为相似度
            dist = euclidean_distances(vectors, query.reshape(1, -1)).flatten()
            scores = 1.0 / (1.0 + dist)

        elif self.metric == SimilarityMetric.MANHATTAN:
            # 曼哈顿距离，转换为相似度
            dist = manhattan_distances(vectors, query.reshape(1, -1)).flatten()
            scores = 1.0 / (1.0 + dist)

        elif self.metric == SimilarityMetric.DOT_PRODUCT:
            # 点积
            scores = np.dot(vectors, query)

        elif self.metric == SimilarityMetric.JACCARD:
            # Jaccard相似度 - 无sklearn加速，使用自定义函数
            scores = np.array([self._similarity_function(query, vec) for vec in vectors])

        else:
            # 默认使用余弦相似度
            scores = cosine_similarity(vectors, query.reshape(1, -1)).flatten()

        return scores

    def build_index(
        self, vectors: List[List[float]], metadata: Optional[List[Dict[str, Any]]] = None
    ):
        """
        构建向量索引

        Args:
            vectors: 向量列表
            metadata: 向量元数据列表
        """
        if not vectors:
            logger.warning("没有向量可用于构建索引")
            return

        start_time = datetime.now()
        logger.info(f"开始构建索引: {len(vectors)} 个向量")

        # 准备向量
        X = self._prepare_vectors(vectors)

        # 存储向量和元数据
        self.vectors = X
        self.metadata = metadata or [{} for _ in range(len(vectors))]

        # 对于余弦相似度，标记向量是否已归一化
        if self.metric == SimilarityMetric.COSINE:
            self.normalized = True

        # 使用FAISS构建索引
        if self.use_faiss:
            try:
                # 确定向量维度
                dim = X.shape[1]

                # 根据度量方法创建不同类型的索引
                if self.metric == SimilarityMetric.COSINE:
                    # 余弦相似度使用内积索引，向量已归一化
                    self.index = faiss.IndexFlatIP(dim)
                elif self.metric == SimilarityMetric.DOT_PRODUCT:
                    # 点积使用内积索引
                    self.index = faiss.IndexFlatIP(dim)
                else:
                    # 欧几里得距离使用L2索引
                    self.index = faiss.IndexFlatL2(dim)

                # 添加向量到索引
                self.index.add(X)

                logger.info(f"FAISS索引构建完成: {self.index.ntotal} 个向量, 维度: {dim}")

                # 保存索引
                if self.index_path:
                    self.save_index()

            except Exception as e:
                logger.error(f"FAISS索引构建失败: {e}")
                self.use_faiss = False

        processing_time = (datetime.now() - start_time).total_seconds()
        logger.info(f"索引构建完成，耗时: {processing_time:.2f}秒")

    def save_index(self) -> None:
        """保存索引到文件"""
        if not self.index_path:
            logger.warning("未指定索引路径，无法保存索引")
            return

        # 创建目录（如果不存在）
        os.makedirs(os.path.dirname(self.index_path), exist_ok=True)

        try:
            # 保存FAISS索引
            if self.use_faiss and self.index:
                faiss.write_index(self.index, self.index_path)
                logger.info(f"FAISS索引已保存到: {self.index_path}")

            # 保存向量和元数据
            data_path = self.index_path + ".data"
            with open(data_path, "wb") as f:
                pickle.dump(
                    {
                        "vectors": self.vectors if not self.use_faiss else None,
                        "metadata": self.metadata,
                        "metric": self.metric.value,
                        "normalized": self.normalized,
                    },
                    f,
                )
            logger.info(f"向量数据已保存到: {data_path}")

        except Exception as e:
            logger.error(f"保存索引失败: {e}")

    def load_index(self) -> bool:
        """从文件加载索引"""
        if not self.index_path or not os.path.exists(self.index_path):
            logger.warning(f"索引文件不存在: {self.index_path}")
            return False

        try:
            # 加载FAISS索引
            if self.use_faiss:
                self.index = faiss.read_index(self.index_path)
                logger.info(f"已加载FAISS索引: {self.index.ntotal} 个向量")

            # 加载向量和元数据
            data_path = self.index_path + ".data"
            if os.path.exists(data_path):
                with open(data_path, "rb") as f:
                    data = pickle.load(f)

                    if not self.use_faiss:
                        self.vectors = data.get("vectors", [])
                    self.metadata = data.get("metadata", [])

                    # 更新度量方法和归一化标志
                    metric_value = data.get("metric")
                    if metric_value:
                        try:
                            self.metric = SimilarityMetric(metric_value)
                        except ValueError:
                            pass

                    self.normalized = data.get("normalized", False)

                logger.info(f"已加载向量数据: {len(self.metadata)} 条元数据")

            return True

        except Exception as e:
            logger.error(f"加载索引失败: {e}")
            return False

    def search(self, query: List[float], top_k: int = 10) -> List[SimilarityResult]:
        """
        搜索最相似的向量

        Args:
            query: 查询向量
            top_k: 返回的最大结果数

        Returns:
            相似度结果列表
        """
        if not self.vectors and not self.index:
            logger.warning("索引为空，无法执行搜索")
            return []

        start_time = datetime.now()

        # 准备查询向量
        q = np.array(query, dtype=np.float32).reshape(1, -1)
        if self.metric == SimilarityMetric.COSINE and self.normalized:
            q = self._normalize_vectors([query])[0]

        results = []

        try:
            if self.use_faiss and self.index:
                # 使用FAISS搜索
                if self.metric == SimilarityMetric.EUCLIDEAN:
                    # 欧几里得距离搜索
                    distances, indices = self.index.search(q.reshape(1, -1), top_k)

                    # 转换距离为相似度分数
                    scores = 1.0 / (1.0 + distances[0])
                    indices = indices[0]
                else:
                    # 余弦相似度或点积搜索
                    scores, indices = self.index.search(q.reshape(1, -1), top_k)
                    scores = scores[0]
                    indices = indices[0]

                # 创建结果
                for i, (idx, score) in enumerate(zip(indices, scores)):
                    if idx < 0 or idx >= len(self.metadata):
                        continue

                    results.append(
                        SimilarityResult(
                            index=idx, similarity=float(score), metadata=self.metadata[idx]
                        )
                    )
            else:
                # 使用向量列表搜索
                scores = self._batch_similarity(q[0], self.vectors)

                # 获取top_k索引
                top_indices = np.argsort(scores)[::-1][:top_k]

                # 创建结果
                for idx in top_indices:
                    results.append(
                        SimilarityResult(
                            index=int(idx),
                            similarity=float(scores[idx]),
                            metadata=self.metadata[idx] if idx < len(self.metadata) else None,
                        )
                    )

        except Exception as e:
            logger.error(f"搜索失败: {e}")

        processing_time = (datetime.now() - start_time).total_seconds()
        logger.debug(f"搜索完成，耗时: {processing_time:.2f}秒")

        return results

    def batch_search(
        self, queries: List[List[float]], top_k: int = 10
    ) -> List[List[SimilarityResult]]:
        """
        批量搜索最相似的向量

        Args:
            queries: 查询向量列表
            top_k: 每个查询返回的最大结果数

        Returns:
            相似度结果列表的列表
        """
        if not queries:
            return []

        if not self.vectors and not self.index:
            logger.warning("索引为空，无法执行搜索")
            return [[] for _ in queries]

        # 对于少量查询，直接使用单一搜索
        if len(queries) <= 3:
            return [self.search(q, top_k) for q in queries]

        start_time = datetime.now()

        results = []

        try:
            if self.use_faiss and self.index:
                # 使用FAISS批量搜索
                q_arr = np.array(queries, dtype=np.float32)
                if self.metric == SimilarityMetric.COSINE and self.normalized:
                    q_arr = self._normalize_vectors(queries)

                if self.metric == SimilarityMetric.EUCLIDEAN:
                    # 欧几里得距离搜索
                    distances, indices = self.index.search(q_arr, top_k)

                    # 处理每个查询的结果
                    for i in range(len(queries)):
                        query_results = []
                        scores = 1.0 / (1.0 + distances[i])

                        for j, (idx, score) in enumerate(zip(indices[i], scores)):
                            if idx < 0 or idx >= len(self.metadata):
                                continue

                            query_results.append(
                                SimilarityResult(
                                    index=idx, similarity=float(score), metadata=self.metadata[idx]
                                )
                            )

                        results.append(query_results)
                else:
                    # 余弦相似度或点积搜索
                    scores, indices = self.index.search(q_arr, top_k)

                    # 处理每个查询的结果
                    for i in range(len(queries)):
                        query_results = []

                        for j, (idx, score) in enumerate(zip(indices[i], scores[i])):
                            if idx < 0 or idx >= len(self.metadata):
                                continue

                            query_results.append(
                                SimilarityResult(
                                    index=idx, similarity=float(score), metadata=self.metadata[idx]
                                )
                            )

                        results.append(query_results)
            else:
                # 使用并行处理加速批量搜索
                with ThreadPoolExecutor(max_workers=NUM_WORKERS) as executor:
                    results = list(executor.map(lambda q: self.search(q, top_k), queries))

        except Exception as e:
            logger.error(f"批量搜索失败: {e}")
            return [[] for _ in queries]

        processing_time = (datetime.now() - start_time).total_seconds()
        logger.debug(f"批量搜索完成，耗时: {processing_time:.2f}秒, {len(queries)}个查询")

        return results


# 创建常用相似度搜索器的工厂函数
def create_cosine_search(
    use_faiss: bool = True, index_path: Optional[str] = None
) -> VectorSimilaritySearch:
    """创建余弦相似度搜索器"""
    return VectorSimilaritySearch(SimilarityMetric.COSINE, use_faiss, index_path)


def create_euclidean_search(
    use_faiss: bool = True, index_path: Optional[str] = None
) -> VectorSimilaritySearch:
    """创建欧几里得距离搜索器"""
    return VectorSimilaritySearch(SimilarityMetric.EUCLIDEAN, use_faiss, index_path)
