"""
知识聚类器
--------

提供对知识条目进行聚类和组织的功能，使用多种聚类算法。
"""

import json
import logging
import math
import os
import random
import time
import uuid
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np
from sklearn.cluster import DBSCAN, AgglomerativeClustering, KMeans
from sklearn.decomposition import PCA
from sklearn.metrics import davies_bouldin_score, silhouette_score
from sklearn.mixture import GaussianMixture

from ..embeddings import EmbeddingManager
from ..extractor.knowledge_extractor import KnowledgeItem
from ..vector_store import VectorStore


# 配置日志
logger = logging.getLogger(__name__)


class ClusteringAlgorithm(StrEnum):
    """聚类算法枚举"""

    KMEANS = "kmeans"  # K均值聚类
    DBSCAN = "dbscan"  # 基于密度的聚类
    HIERARCHICAL = "hierarchical"  # 层次聚类
    GMM = "gmm"  # 高斯混合模型
    HDBSCAN = "hdbscan"  # 层次DBSCAN（如果可用）
    TOPIC = "topic"  # 主题建模
    SEMANTIC = "semantic"  # 语义聚类
    HYBRID = "hybrid"  # 混合聚类


@dataclass
class ClusteringResult:
    """聚类结果"""

    algorithm: ClusteringAlgorithm
    """使用的聚类算法"""

    clusters: Dict[int, List[str]]
    """聚类结果 {cluster_id: [item_id, ...]}"""

    cluster_metadata: Dict[int, Dict[str, Any]]
    """每个簇的元数据"""

    parameters: Dict[str, Any]
    """聚类参数"""

    item_map: Dict[str, Dict[str, Any]]
    """项目映射 {item_id: item_data}"""

    created_at: float = field(default_factory=time.time)
    """创建时间"""

    metrics: Dict[str, float] = field(default_factory=dict)
    """聚类评估指标"""

    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    """聚类结果ID"""

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "id": self.id,
            "algorithm": self.algorithm.value,
            "clusters": {str(k): v for k, v in self.clusters.items()},
            "cluster_metadata": {str(k): v for k, v in self.cluster_metadata.items()},
            "parameters": self.parameters,
            "created_at": self.created_at,
            "metrics": self.metrics,
        }

    @classmethod
    def from_dict(
        cls, data: Dict[str, Any], item_map: Dict[str, Dict[str, Any]]
    ) -> "ClusteringResult":
        """从字典创建聚类结果"""
        return cls(
            id=data.get("id", str(uuid.uuid4())),
            algorithm=ClusteringAlgorithm(data["algorithm"]),
            clusters={int(k): v for k, v in data["clusters"].items()},
            cluster_metadata={int(k): v for k, v in data["cluster_metadata"].items()},
            parameters=data["parameters"],
            created_at=data.get("created_at", time.time()),
            metrics=data.get("metrics", {}),
            item_map=item_map,
        )


class KnowledgeClusterer:
    """知识聚类器，提供多种聚类算法"""

    def __init__(
        self,
        vector_store: VectorStore,
        embedding_manager: EmbeddingManager,
        cache_dir: Optional[str] = None,
    ):
        """
        初始化知识聚类器

        Args:
            vector_store: 向量存储
            embedding_manager: 嵌入管理器
            cache_dir: 缓存目录
        """
        self.vector_store = vector_store
        self.embedding_manager = embedding_manager
        self.cache_dir = cache_dir

        # 存储最近的聚类结果
        self.recent_results: Dict[str, ClusteringResult] = {}

        # 创建缓存目录
        if cache_dir and not os.path.exists(cache_dir):
            os.makedirs(cache_dir, exist_ok=True)

    def cluster_items(
        self,
        items: List[Union[KnowledgeItem, Dict[str, Any]]],
        algorithm: ClusteringAlgorithm = ClusteringAlgorithm.KMEANS,
        n_clusters: Optional[int] = None,
        params: Optional[Dict[str, Any]] = None,
        embeddings: Optional[List[List[float]]] = None,
    ) -> ClusteringResult:
        """
        对知识条目进行聚类

        Args:
            items: 知识条目列表
            algorithm: 聚类算法
            n_clusters: 簇的数量
            params: 算法参数
            embeddings: 预计算的嵌入向量

        Returns:
            聚类结果
        """
        start_time = time.time()

        # 标准化参数
        params = params or {}

        # 预处理项目
        item_map, item_ids, item_texts, vec_matrix = self._preprocess_items(items, embeddings)

        # 如果没有足够的项目，直接返回单簇结果
        if len(item_ids) < 2:
            result = self._create_single_cluster_result(item_map, item_ids, algorithm)
            self.recent_results[result.id] = result
            return result

        # 推荐簇的数量（如果未指定）
        if n_clusters is None:
            n_clusters = self._recommend_cluster_count(vec_matrix, item_map)
            logger.info(f"推荐簇数量: {n_clusters}")

        # 根据算法聚类
        if algorithm == ClusteringAlgorithm.KMEANS:
            clusters, metrics = self._kmeans_clustering(vec_matrix, n_clusters, params)
        elif algorithm == ClusteringAlgorithm.DBSCAN:
            clusters, metrics = self._dbscan_clustering(vec_matrix, params)
        elif algorithm == ClusteringAlgorithm.HIERARCHICAL:
            clusters, metrics = self._hierarchical_clustering(vec_matrix, n_clusters, params)
        elif algorithm == ClusteringAlgorithm.GMM:
            clusters, metrics = self._gmm_clustering(vec_matrix, n_clusters, params)
        elif algorithm == ClusteringAlgorithm.TOPIC:
            clusters, metrics = self._topic_clustering(item_texts, n_clusters, params)
        elif algorithm == ClusteringAlgorithm.SEMANTIC:
            clusters, metrics = self._semantic_clustering(
                vec_matrix, item_texts, n_clusters, params
            )
        elif algorithm == ClusteringAlgorithm.HYBRID:
            clusters, metrics = self._hybrid_clustering(vec_matrix, item_texts, n_clusters, params)
        elif algorithm == ClusteringAlgorithm.HDBSCAN:
            try:
                import hdbscan

                clusters, metrics = self._hdbscan_clustering(vec_matrix, params)
            except ImportError:
                logger.warning("HDBSCAN 库未安装，回退到 DBSCAN 聚类")
                clusters, metrics = self._dbscan_clustering(vec_matrix, params)
        else:
            # 默认为 K-Means
            clusters, metrics = self._kmeans_clustering(vec_matrix, n_clusters, params)

        # 生成簇元数据
        cluster_metadata = self._generate_cluster_metadata(
            clusters, item_map, item_ids, item_texts, vec_matrix
        )

        # 创建聚类结果
        result = ClusteringResult(
            algorithm=algorithm,
            clusters=clusters,
            cluster_metadata=cluster_metadata,
            parameters=params,
            item_map=item_map,
            metrics=metrics,
        )

        # 保存最近结果
        self.recent_results[result.id] = result

        # 缓存结果
        self._cache_result(result)

        logger.info(
            f"使用 {algorithm.value} 算法聚类得到 {len(clusters)} 个簇（{len(item_ids)} 个项目）。耗时: {time.time() - start_time:.2f}秒"
        )
        return result

    def _preprocess_items(
        self,
        items: List[Union[KnowledgeItem, Dict[str, Any]]],
        embeddings: Optional[List[List[float]]] = None,
    ) -> Tuple[Dict[str, Dict[str, Any]], List[str], List[str], np.ndarray]:
        """
        预处理项目数据

        Args:
            items: 知识条目列表
            embeddings: 预计算的嵌入向量

        Returns:
            (项目映射, 项目ID列表, 项目文本列表, 嵌入矩阵)
        """
        # 创建项目映射
        item_map = {}
        item_ids = []
        item_texts = []

        # 处理每个项目
        for item in items:
            # 标准化为字典
            if isinstance(item, KnowledgeItem):
                item_dict = item.to_dict()
            else:
                item_dict = item

            item_id = item_dict["id"]
            item_map[item_id] = item_dict
            item_ids.append(item_id)
            item_texts.append(item_dict["content"])

        # 获取嵌入向量
        if embeddings is None:
            # 从项目获取嵌入
            vec_list = []
            for item_id in item_ids:
                emb = item_map[item_id].get("embedding")
                if emb is None:
                    # 生成嵌入
                    text = item_map[item_id]["content"]
                    emb = self.embedding_manager.embed_text(text)
                    item_map[item_id]["embedding"] = emb

                vec_list.append(emb)
        else:
            # 使用提供的嵌入
            vec_list = embeddings

            # 更新项目嵌入
            for i, item_id in enumerate(item_ids):
                item_map[item_id]["embedding"] = vec_list[i]

        # 转换为NumPy数组
        vec_matrix = np.array(vec_list)

        return item_map, item_ids, item_texts, vec_matrix

    def _create_single_cluster_result(
        self,
        item_map: Dict[str, Dict[str, Any]],
        item_ids: List[str],
        algorithm: ClusteringAlgorithm,
    ) -> ClusteringResult:
        """
        为单个项目创建聚类结果

        Args:
            item_map: 项目映射
            item_ids: 项目ID列表
            algorithm: 聚类算法

        Returns:
            聚类结果
        """
        # 创建单个簇
        clusters = {0: item_ids}

        # 生成簇的元数据
        cluster_metadata = {
            0: {
                "size": len(item_ids),
                "name": "单一簇",
                "description": "包含所有项目的单一簇",
                "central_item_id": item_ids[0] if item_ids else None,
            }
        }

        # 返回结果
        return ClusteringResult(
            algorithm=algorithm,
            clusters=clusters,
            cluster_metadata=cluster_metadata,
            parameters={},
            item_map=item_map,
            metrics={},
        )

    def _kmeans_clustering(
        self, vec_matrix: np.ndarray, n_clusters: int, params: Dict[str, Any]
    ) -> Tuple[Dict[int, List[str]], Dict[str, float]]:
        """
        使用K-means算法聚类

        Args:
            vec_matrix: 嵌入矩阵
            n_clusters: 簇的数量
            params: 参数字典

        Returns:
            (簇映射, 评估指标)
        """
        # 解析参数
        n_init = params.get("n_init", 10)
        random_state = params.get("random_state", 42)
        max_iter = params.get("max_iter", 300)

        # 创建并拟合模型
        kmeans = KMeans(
            n_clusters=n_clusters, n_init=n_init, random_state=random_state, max_iter=max_iter
        )

        labels = kmeans.fit_predict(vec_matrix)

        # 计算指标
        metrics = self._calculate_clustering_metrics(vec_matrix, labels)
        metrics["inertia"] = kmeans.inertia_

        # 构建簇映射
        clusters = defaultdict(list)
        for i, label in enumerate(labels):
            clusters[int(label)].append(i)

        return clusters, metrics

    def _dbscan_clustering(
        self, vec_matrix: np.ndarray, params: Dict[str, Any]
    ) -> Tuple[Dict[int, List[str]], Dict[str, float]]:
        """
        使用DBSCAN算法聚类

        Args:
            vec_matrix: 嵌入矩阵
            params: 参数字典

        Returns:
            (簇映射, 评估指标)
        """
        # 解析参数
        eps = params.get("eps", 0.5)
        min_samples = params.get("min_samples", 5)

        # 创建并拟合模型
        dbscan = DBSCAN(eps=eps, min_samples=min_samples)

        labels = dbscan.fit_predict(vec_matrix)

        # 计算指标
        metrics = self._calculate_clustering_metrics(vec_matrix, labels)

        # 构建簇映射
        clusters = defaultdict(list)
        for i, label in enumerate(labels):
            clusters[int(label)].append(i)

        return clusters, metrics

    def _hierarchical_clustering(
        self, vec_matrix: np.ndarray, n_clusters: int, params: Dict[str, Any]
    ) -> Tuple[Dict[int, List[str]], Dict[str, float]]:
        """
        使用层次聚类算法

        Args:
            vec_matrix: 嵌入矩阵
            n_clusters: 簇的数量
            params: 参数字典

        Returns:
            (簇映射, 评估指标)
        """
        # 解析参数
        linkage = params.get("linkage", "ward")

        # 创建并拟合模型
        hierarchical = AgglomerativeClustering(n_clusters=n_clusters, linkage=linkage)

        labels = hierarchical.fit_predict(vec_matrix)

        # 计算指标
        metrics = self._calculate_clustering_metrics(vec_matrix, labels)

        # 构建簇映射
        clusters = defaultdict(list)
        for i, label in enumerate(labels):
            clusters[int(label)].append(i)

        return clusters, metrics

    def _gmm_clustering(
        self, vec_matrix: np.ndarray, n_clusters: int, params: Dict[str, Any]
    ) -> Tuple[Dict[int, List[str]], Dict[str, float]]:
        """
        使用高斯混合模型聚类

        Args:
            vec_matrix: 嵌入矩阵
            n_clusters: 簇的数量
            params: 参数字典

        Returns:
            (簇映射, 评估指标)
        """
        # 解析参数
        covariance_type = params.get("covariance_type", "full")
        random_state = params.get("random_state", 42)

        # 创建并拟合模型
        gmm = GaussianMixture(
            n_components=n_clusters, covariance_type=covariance_type, random_state=random_state
        )

        labels = gmm.fit_predict(vec_matrix)

        # 计算指标
        metrics = self._calculate_clustering_metrics(vec_matrix, labels)
        metrics["bic"] = gmm.bic(vec_matrix)
        metrics["aic"] = gmm.aic(vec_matrix)

        # 构建簇映射
        clusters = defaultdict(list)
        for i, label in enumerate(labels):
            clusters[int(label)].append(i)

        return clusters, metrics

    def _hdbscan_clustering(
        self, vec_matrix: np.ndarray, params: Dict[str, Any]
    ) -> Tuple[Dict[int, List[str]], Dict[str, float]]:
        """
        使用HDBSCAN算法聚类

        Args:
            vec_matrix: 嵌入矩阵
            params: 参数字典

        Returns:
            (簇映射, 评估指标)
        """
        # 导入HDBSCAN
        import hdbscan

        # 解析参数
        min_cluster_size = params.get("min_cluster_size", 5)
        min_samples = params.get("min_samples", 5)

        # 创建并拟合模型
        hdb = hdbscan.HDBSCAN(min_cluster_size=min_cluster_size, min_samples=min_samples)

        labels = hdb.fit_predict(vec_matrix)

        # 计算指标
        metrics = self._calculate_clustering_metrics(vec_matrix, labels)

        # 构建簇映射
        clusters = defaultdict(list)
        for i, label in enumerate(labels):
            clusters[int(label)].append(i)

        return clusters, metrics

    def _topic_clustering(
        self, texts: List[str], n_clusters: int, params: Dict[str, Any]
    ) -> Tuple[Dict[int, List[str]], Dict[str, float]]:
        """
        使用主题建模进行聚类

        Args:
            texts: 文本列表
            n_clusters: 主题数量
            params: 参数字典

        Returns:
            (簇映射, 评估指标)
        """
        try:
            from sklearn.decomposition import NMF, LatentDirichletAllocation
            from sklearn.feature_extraction.text import TfidfVectorizer
        except ImportError:
            logger.warning("缺少主题建模所需的库，回退到K-means聚类")
            # 生成嵌入
            embeddings = self.embedding_manager.embed_texts(texts)
            vec_matrix = np.array(embeddings)
            return self._kmeans_clustering(vec_matrix, n_clusters, params)

        # 解析参数
        model_type = params.get("model_type", "lda")  # 'lda' 或 'nmf'
        max_features = params.get("max_features", 1000)
        random_state = params.get("random_state", 42)

        # 文本向量化
        vectorizer = TfidfVectorizer(max_features=max_features, stop_words="english")

        X = vectorizer.fit_transform(texts)

        # 选择模型
        if model_type == "nmf":
            model = NMF(n_components=n_clusters, random_state=random_state)
        else:  # default to LDA
            model = LatentDirichletAllocation(n_components=n_clusters, random_state=random_state)

        # 拟合模型
        topic_distribution = model.fit_transform(X)

        # 确定每个文档的主题
        labels = np.argmax(topic_distribution, axis=1)

        # 提取特征名称
        feature_names = vectorizer.get_feature_names_out()

        # 计算每个主题的关键词
        topic_keywords = []
        for topic_idx, topic in enumerate(model.components_):
            top_keywords_idx = topic.argsort()[: -10 - 1 : -1]
            top_keywords = [feature_names[i] for i in top_keywords_idx]
            topic_keywords.append(top_keywords)

        # 计算指标
        metrics = {}

        # 构建簇映射
        clusters = defaultdict(list)
        for i, label in enumerate(labels):
            clusters[int(label)].append(i)

        # 添加主题关键词到指标中
        metrics["topic_keywords"] = topic_keywords

        return clusters, metrics

    def _semantic_clustering(
        self, vec_matrix: np.ndarray, texts: List[str], n_clusters: int, params: Dict[str, Any]
    ) -> Tuple[Dict[int, List[str]], Dict[str, float]]:
        """
        使用语义相似度进行聚类

        Args:
            vec_matrix: 嵌入矩阵
            texts: 文本列表
            n_clusters: 簇的数量
            params: 参数字典

        Returns:
            (簇映射, 评估指标)
        """
        # 首先使用降维处理向量
        pca = PCA(n_components=min(50, vec_matrix.shape[1], vec_matrix.shape[0]))
        vec_reduced = pca.fit_transform(vec_matrix)

        # 然后使用K-means聚类
        kmeans = KMeans(n_clusters=n_clusters, random_state=params.get("random_state", 42))

        labels = kmeans.fit_predict(vec_reduced)

        # 计算指标
        metrics = self._calculate_clustering_metrics(vec_reduced, labels)

        # 构建簇映射
        clusters = defaultdict(list)
        for i, label in enumerate(labels):
            clusters[int(label)].append(i)

        # 提取每个簇的关键词
        cluster_keywords = self._extract_cluster_keywords(clusters, texts)
        metrics["cluster_keywords"] = cluster_keywords

        return clusters, metrics

    def _hybrid_clustering(
        self, vec_matrix: np.ndarray, texts: List[str], n_clusters: int, params: Dict[str, Any]
    ) -> Tuple[Dict[int, List[str]], Dict[str, float]]:
        """
        使用混合方法进行聚类（结合多种算法）

        Args:
            vec_matrix: 嵌入矩阵
            texts: 文本列表
            n_clusters: 簇的数量
            params: 参数字典

        Returns:
            (簇映射, 评估指标)
        """
        # 使用KMeans聚类
        kmeans_clusters, kmeans_metrics = self._kmeans_clustering(vec_matrix, n_clusters, params)

        # 使用层次聚类
        hierarchical_clusters, hierarchical_metrics = self._hierarchical_clustering(
            vec_matrix, n_clusters, params
        )

        # 比较和合并结果
        combined_clusters = self._combine_clustering_results(
            [kmeans_clusters, hierarchical_clusters], vec_matrix
        )

        # 计算合并后的指标
        combined_labels = np.zeros(vec_matrix.shape[0], dtype=int)
        for cluster_id, item_indices in combined_clusters.items():
            for idx in item_indices:
                combined_labels[idx] = cluster_id

        metrics = self._calculate_clustering_metrics(vec_matrix, combined_labels)

        # 从两种聚类中提取指标
        metrics["kmeans_silhouette"] = kmeans_metrics.get("silhouette", 0)
        metrics["hierarchical_silhouette"] = hierarchical_metrics.get("silhouette", 0)

        return combined_clusters, metrics

    def _combine_clustering_results(
        self, cluster_results: List[Dict[int, List[str]]], vec_matrix: np.ndarray
    ) -> Dict[int, List[str]]:
        """
        合并多个聚类结果

        Args:
            cluster_results: 聚类结果列表
            vec_matrix: 嵌入矩阵

        Returns:
            合并后的聚类结果
        """
        # 如果只有一个结果，直接返回
        if len(cluster_results) == 1:
            return cluster_results[0]

        # 创建项目到簇的映射
        item_clusters = {}

        # 收集每个项目在各个聚类中的簇ID
        for i in range(vec_matrix.shape[0]):
            item_clusters[i] = []

            for clusters in cluster_results:
                for cluster_id, items in clusters.items():
                    if i in items:
                        item_clusters[i].append(cluster_id)
                        break

        # 计算项目之间的共同簇数量
        item_similarities = {}

        for i in range(vec_matrix.shape[0]):
            for j in range(i + 1, vec_matrix.shape[0]):
                # 计算两个项目在不同聚类中被分到同一簇的次数
                agreement = sum(1 for c1, c2 in zip(item_clusters[i], item_clusters[j]) if c1 == c2)

                # 计算相似度分数
                similarity = agreement / len(cluster_results)

                item_similarities[(i, j)] = similarity

        # 创建最终的簇
        final_clusters = {}
        unassigned = set(range(vec_matrix.shape[0]))
        cluster_id = 0

        # 贪婪地创建簇
        while unassigned:
            # 选择一个未分配的项目作为种子
            seed = next(iter(unassigned))
            cluster = [seed]
            unassigned.remove(seed)

            # 找到所有相似的项目
            for i in unassigned.copy():
                # 计算与当前簇中每个项目的平均相似度
                avg_similarity = sum(
                    item_similarities.get((min(i, j), max(i, j)), 0) for j in cluster
                ) / len(cluster)

                # 如果相似度超过阈值，添加到簇
                if avg_similarity > 0.5:  # 可调整的阈值
                    cluster.append(i)
                    unassigned.remove(i)

            # 保存簇
            final_clusters[cluster_id] = cluster
            cluster_id += 1

        return final_clusters

    def _extract_cluster_keywords(
        self, clusters: Dict[int, List[str]], texts: List[str]
    ) -> Dict[int, List[str]]:
        """
        提取每个簇的关键词

        Args:
            clusters: 簇映射
            texts: 文本列表

        Returns:
            每个簇的关键词
        """
        try:
            from sklearn.feature_extraction.text import TfidfVectorizer
        except ImportError:
            return {}

        # 创建TF-IDF向量化器
        vectorizer = TfidfVectorizer(max_features=100, stop_words="english")

        # 所有文本的TF-IDF
        X = vectorizer.fit_transform(texts)
        feature_names = vectorizer.get_feature_names_out()

        # 提取每个簇的关键词
        cluster_keywords = {}

        for cluster_id, item_indices in clusters.items():
            if not item_indices:
                continue

            # 从这个簇中提取文本
            cluster_texts = [texts[i] for i in item_indices]

            # 计算这个簇的TF-IDF
            cluster_tfidf = vectorizer.transform(cluster_texts)

            # 计算平均TF-IDF
            avg_tfidf = cluster_tfidf.mean(axis=0).A1

            # 获取前10个关键词
            top_indices = avg_tfidf.argsort()[-10:][::-1]
            top_keywords = [feature_names[i] for i in top_indices]

            cluster_keywords[cluster_id] = top_keywords

        return cluster_keywords

    def _recommend_cluster_count(
        self, vec_matrix: np.ndarray, item_map: Dict[str, Dict[str, Any]]
    ) -> int:
        """
        推荐适当的簇数量

        Args:
            vec_matrix: 嵌入矩阵
            item_map: 项目映射

        Returns:
            推荐的簇数量
        """
        n_items = vec_matrix.shape[0]

        # 检查项目数量
        if n_items <= 5:
            return min(n_items, 2)  # 1或2个簇
        if n_items <= 10:
            return min(n_items // 2, 3)  # 最多3个簇
        if n_items <= 20:
            return min(n_items // 3, 5)  # 最多5个簇
        if n_items <= 50:
            return min(n_items // 5, 8)  # 最多8个簇
        if n_items <= 100:
            return min(n_items // 10, 15)  # 最多15个簇
        return min(n_items // 20 + 15, 50)  # 最多50个簇

    def _calculate_clustering_metrics(
        self, vec_matrix: np.ndarray, labels: np.ndarray
    ) -> Dict[str, float]:
        """
        计算聚类评估指标

        Args:
            vec_matrix: 嵌入矩阵
            labels: 聚类标签

        Returns:
            评估指标字典
        """
        metrics = {}

        # 只有当标签不全为-1（未聚类）且有2个以上的簇时才计算指标
        if len(set(labels)) > 1 and not all(l == -1 for l in labels):
            try:
                # 计算轮廓系数 (值越接近1越好)
                if len(set(labels)) > 1 and not all(l == -1 for l in labels):
                    metrics["silhouette"] = silhouette_score(vec_matrix, labels)
                else:
                    metrics["silhouette"] = 0

                # 计算Davies-Bouldin指数 (值越小越好)
                if len(set(labels)) > 1 and not all(l == -1 for l in labels):
                    metrics["davies_bouldin"] = davies_bouldin_score(vec_matrix, labels)
                else:
                    metrics["davies_bouldin"] = float("inf")
            except Exception as e:
                logger.warning(f"计算聚类指标时出错: {e!s}")

        # 计算簇的数量和未分类项目的数量
        n_clusters = len(set(labels) - {-1})
        n_noise = list(labels).count(-1)

        metrics["n_clusters"] = n_clusters
        metrics["n_noise"] = n_noise

        return metrics

    def _generate_cluster_metadata(
        self,
        clusters: Dict[int, List[str]],
        item_map: Dict[str, Dict[str, Any]],
        item_ids: List[str],
        texts: List[str],
        vec_matrix: np.ndarray,
    ) -> Dict[int, Dict[str, Any]]:
        """
        生成每个簇的元数据

        Args:
            clusters: 簇映射
            item_map: 项目映射
            item_ids: 项目ID列表
            texts: 文本列表
            vec_matrix: 嵌入矩阵

        Returns:
            簇元数据字典
        """
        metadata = {}

        # 提取簇关键词
        cluster_keywords = self._extract_cluster_keywords(clusters, texts)

        # 为每个簇生成元数据
        for cluster_id, item_indices in clusters.items():
            if not item_indices:
                continue

            # 簇中的项目ID
            cluster_item_ids = [item_ids[i] for i in item_indices]

            # 收集标签
            all_tags = []
            for idx in item_indices:
                item_id = item_ids[idx]
                tags = item_map[item_id].get("tags", [])
                all_tags.extend(tags)

            # 计算最常见的标签
            tag_counter = Counter(all_tags)
            common_tags = [tag for tag, count in tag_counter.most_common(5)]

            # 提取关键词
            keywords = cluster_keywords.get(cluster_id, [])

            # 找到最接近簇中心的项目
            if len(item_indices) > 1:
                cluster_vecs = vec_matrix[item_indices]
                centroid = np.mean(cluster_vecs, axis=0)

                # 计算到中心的距离
                distances = []
                for i, idx in enumerate(item_indices):
                    vec = vec_matrix[idx]
                    dist = np.linalg.norm(vec - centroid)
                    distances.append((idx, dist))

                # 找到最近的项目
                closest_idx, _ = min(distances, key=lambda x: x[1])
                central_item_id = item_ids[closest_idx]
            else:
                central_item_id = item_ids[item_indices[0]]

            # 生成簇名称
            if keywords:
                name = " ".join(keywords[:3])
                name = name.title()
            else:
                name = f"簇 {cluster_id + 1}"

            # 生成描述
            if keywords:
                description = f"包含关键词: {', '.join(keywords[:5])}"
            else:
                description = f"包含 {len(item_indices)} 个项目的簇"

            # 收集类别信息
            categories = []
            for idx in item_indices:
                item_id = item_ids[idx]
                category = item_map[item_id].get("category")
                if category:
                    categories.append(category)

            # 计算最常见的类别
            if categories:
                category_counter = Counter(categories)
                top_category, category_count = category_counter.most_common(1)[0]
                if category_count / len(categories) > 0.5:  # 超过50%的项目
                    description += f"，主要类别: {top_category}"

            # 创建元数据
            metadata[cluster_id] = {
                "size": len(item_indices),
                "name": name,
                "description": description,
                "central_item_id": central_item_id,
                "keywords": keywords,
                "common_tags": common_tags,
                "item_ids": cluster_item_ids,
            }

        return metadata

    def get_result_by_id(self, result_id: str) -> Optional[ClusteringResult]:
        """
        通过ID获取聚类结果

        Args:
            result_id: 聚类结果ID

        Returns:
            聚类结果或None
        """
        if result_id in self.recent_results:
            return self.recent_results[result_id]

        # 尝试从缓存加载
        loaded_result = self._load_result_from_cache(result_id)
        if loaded_result:
            self.recent_results[result_id] = loaded_result
            return loaded_result

        return None

    def get_recent_results(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        获取最近的聚类结果

        Args:
            limit: 结果数量限制

        Returns:
            聚类结果摘要列表
        """
        # 按时间排序结果
        sorted_results = sorted(
            self.recent_results.values(), key=lambda r: r.created_at, reverse=True
        )

        # 创建摘要
        summaries = []
        for result in sorted_results[:limit]:
            clusters_summary = {
                cluster_id: len(items) for cluster_id, items in result.clusters.items()
            }

            summaries.append(
                {
                    "id": result.id,
                    "algorithm": result.algorithm.value,
                    "created_at": result.created_at,
                    "num_clusters": len(result.clusters),
                    "num_items": sum(len(items) for items in result.clusters.values()),
                    "clusters_summary": clusters_summary,
                    "parameters": result.parameters,
                }
            )

        return summaries

    def get_cluster_details(self, result_id: str, cluster_id: int) -> Optional[Dict[str, Any]]:
        """
        获取特定簇的详细信息

        Args:
            result_id: 聚类结果ID
            cluster_id: 簇ID

        Returns:
            簇详细信息或None
        """
        result = self.get_result_by_id(result_id)
        if not result:
            return None

        if cluster_id not in result.clusters:
            return None

        # 获取簇元数据
        metadata = result.cluster_metadata.get(cluster_id, {})

        # 获取项目详细信息
        item_indices = result.clusters[cluster_id]
        items = []

        for item_id in metadata.get("item_ids", []):
            if item_id in result.item_map:
                items.append(
                    {
                        "id": item_id,
                        "content": result.item_map[item_id].get("content", ""),
                        "category": result.item_map[item_id].get("category", ""),
                        "source": result.item_map[item_id].get("source", ""),
                        "tags": result.item_map[item_id].get("tags", []),
                    }
                )

        # 制作详细信息
        details = {
            "cluster_id": cluster_id,
            "name": metadata.get("name", f"簇 {cluster_id}"),
            "description": metadata.get("description", ""),
            "size": metadata.get("size", len(item_indices)),
            "keywords": metadata.get("keywords", []),
            "common_tags": metadata.get("common_tags", []),
            "central_item_id": metadata.get("central_item_id"),
            "items": items,
        }

        return details

    def _cache_result(self, result: ClusteringResult) -> bool:
        """
        缓存聚类结果

        Args:
            result: 聚类结果

        Returns:
            是否成功缓存
        """
        if not self.cache_dir:
            return False

        try:
            # 准备数据
            result_dict = result.to_dict()

            # 创建文件路径
            file_path = os.path.join(self.cache_dir, f"cluster_result_{result.id}.json")

            # 保存JSON
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(result_dict, f, indent=2)

            # 单独保存项目映射（可能很大）
            items_path = os.path.join(self.cache_dir, f"cluster_items_{result.id}.json")

            with open(items_path, "w", encoding="utf-8") as f:
                json.dump(result.item_map, f, indent=2)

            return True

        except Exception as e:
            logger.error(f"缓存聚类结果时出错: {e!s}")
            return False

    def _load_result_from_cache(self, result_id: str) -> Optional[ClusteringResult]:
        """
        从缓存加载聚类结果

        Args:
            result_id: 聚类结果ID

        Returns:
            聚类结果或None
        """
        if not self.cache_dir:
            return None

        try:
            # 检查文件是否存在
            result_path = os.path.join(self.cache_dir, f"cluster_result_{result_id}.json")
            items_path = os.path.join(self.cache_dir, f"cluster_items_{result_id}.json")

            if not os.path.exists(result_path) or not os.path.exists(items_path):
                return None

            # 加载结果
            with open(result_path, encoding="utf-8") as f:
                result_dict = json.load(f)

            # 加载项目映射
            with open(items_path, encoding="utf-8") as f:
                item_map = json.load(f)

            # 创建聚类结果
            return ClusteringResult.from_dict(result_dict, item_map)

        except Exception as e:
            logger.error(f"从缓存加载聚类结果时出错: {e!s}")
            return None
