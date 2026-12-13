"""
增强知识聚类器
------------

提供改进的知识聚类功能，包含更多高级算法和评估方法。
"""

import logging
import time
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Tuple, Union

import numpy as np
from sklearn.metrics import adjusted_rand_score, normalized_mutual_info_score
from sklearn.metrics.pairwise import cosine_similarity

from ..embeddings import EmbeddingManager
from ..vector_store import VectorStore
from .knowledge_clusterer import ClusteringAlgorithm, ClusteringResult, KnowledgeClusterer


# 配置日志
logger = logging.getLogger(__name__)


class EnhancedClusteringAlgorithm(StrEnum):
    """增强聚类算法枚举"""

    BIRCH = "birch"  # BIRCH聚类 (适合大规模数据)
    SPECTRAL = "spectral"  # 谱聚类 (适合复杂形状数据)
    OPTICS = "optics"  # OPTICS聚类 (基于密度，适合复杂形状)
    AFFINITY_PROPAGATION = "affinity_propagation"  # 亲和力传播聚类 (自动确定簇数量)
    ENSEMBLE = "ensemble"  # 集成聚类 (组合多种聚类算法)
    HIERARCHICAL_DENSITY = "hierarchical_density"  # 层次密度聚类
    DYNAMICAL = "dynamical"  # 动态聚类 (时序数据)
    ADAPTIVE = "adaptive"  # 自适应聚类 (根据数据自动选择最佳算法)


class EnhancedKnowledgeClusterer(KnowledgeClusterer):
    """增强知识聚类器，提供更多高级算法和评估功能"""

    def __init__(
        self,
        vector_store: VectorStore,
        embedding_manager: EmbeddingManager,
        cache_dir: Optional[str] = None,
        enable_parallel: bool = True,
    ):
        """
        初始化增强知识聚类器

        Args:
            vector_store: 向量存储
            embedding_manager: 嵌入管理器
            cache_dir: 缓存目录
            enable_parallel: 是否启用并行处理
        """
        super().__init__(vector_store, embedding_manager, cache_dir)
        self.enable_parallel = enable_parallel

        # 缓存之前的聚类结果，用于比较
        self.previous_clusters: Dict[str, ClusteringResult] = {}

        # 时间序列聚类需要记住条目的时间顺序
        self.temporal_cache: Dict[str, List[Dict[str, Any]]] = {}

    def cluster_items_enhanced(
        self,
        items: List[Union[Dict[str, Any], Any]],
        algorithm: EnhancedClusteringAlgorithm,
        n_clusters: Optional[int] = None,
        params: Optional[Dict[str, Any]] = None,
        embeddings: Optional[List[List[float]]] = None,
        previous_result_id: Optional[str] = None,
    ) -> ClusteringResult:
        """
        使用增强算法对知识条目进行聚类

        Args:
            items: 知识条目列表
            algorithm: 增强聚类算法
            n_clusters: 簇的数量
            params: 算法参数
            embeddings: 预计算的嵌入向量
            previous_result_id: 之前聚类结果的ID，用于增量聚类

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
            result = self._create_single_cluster_result(
                item_map, item_ids, ClusteringAlgorithm.KMEANS
            )
            self.recent_results[result.id] = result
            return result

        # 推荐簇的数量（如果未指定）
        if n_clusters is None:
            n_clusters = self._recommend_cluster_count_enhanced(vec_matrix, item_map)
            logger.info(f"增强推荐簇数量: {n_clusters}")

        # 获取之前的聚类结果（如果有）
        previous_result = None
        if previous_result_id:
            previous_result = self.get_result_by_id(previous_result_id)

            if previous_result:
                # 保存到本地缓存
                self.previous_clusters[previous_result_id] = previous_result

        # 根据算法聚类
        try:
            if algorithm == EnhancedClusteringAlgorithm.BIRCH:
                clusters, metrics = self._birch_clustering(vec_matrix, n_clusters, params)
            elif algorithm == EnhancedClusteringAlgorithm.SPECTRAL:
                clusters, metrics = self._spectral_clustering(vec_matrix, n_clusters, params)
            elif algorithm == EnhancedClusteringAlgorithm.OPTICS:
                clusters, metrics = self._optics_clustering(vec_matrix, params)
            elif algorithm == EnhancedClusteringAlgorithm.AFFINITY_PROPAGATION:
                clusters, metrics = self._affinity_propagation_clustering(vec_matrix, params)
            elif algorithm == EnhancedClusteringAlgorithm.ENSEMBLE:
                clusters, metrics = self._ensemble_clustering(
                    vec_matrix, item_texts, n_clusters, params
                )
            elif algorithm == EnhancedClusteringAlgorithm.HIERARCHICAL_DENSITY:
                clusters, metrics = self._hierarchical_density_clustering(vec_matrix, params)
            elif algorithm == EnhancedClusteringAlgorithm.DYNAMICAL:
                clusters, metrics = self._dynamical_clustering(
                    vec_matrix, item_ids, item_map, params
                )
            elif algorithm == EnhancedClusteringAlgorithm.ADAPTIVE:
                clusters, metrics = self._adaptive_clustering(
                    vec_matrix, item_texts, item_map, params
                )
            else:
                # 回退到KMEANS
                logger.warning(f"未知的增强聚类算法: {algorithm}，回退到K-means聚类")
                clusters, metrics = self._kmeans_clustering(vec_matrix, n_clusters, params)
        except Exception as e:
            logger.error(f"增强聚类算法 {algorithm.value} 执行失败: {e!s}")
            logger.warning("回退到K-means聚类")
            clusters, metrics = self._kmeans_clustering(vec_matrix, n_clusters, params)

        # 如果有之前的结果，计算聚类稳定性
        if previous_result:
            stability_metrics = self._calculate_cluster_stability(
                clusters, previous_result.clusters, item_ids
            )
            metrics.update(stability_metrics)

        # 生成簇元数据
        cluster_metadata = self._generate_cluster_metadata_enhanced(
            clusters, item_map, item_ids, item_texts, vec_matrix
        )

        # 创建聚类结果
        result = ClusteringResult(
            algorithm=ClusteringAlgorithm.HYBRID,  # 使用HYBRID表示增强算法
            clusters=clusters,
            cluster_metadata=cluster_metadata,
            parameters={**params, "enhanced_algorithm": algorithm.value},
            item_map=item_map,
            metrics=metrics,
        )

        # 保存最近结果
        self.recent_results[result.id] = result

        # 缓存结果
        self._cache_result(result)

        logger.info(
            f"使用增强算法 {algorithm.value} 聚类得到 {len(clusters)} 个簇（{len(item_ids)} 个项目）。"
            f"耗时: {time.time() - start_time:.2f}秒"
        )
        return result

    def _recommend_cluster_count_enhanced(
        self, vec_matrix: np.ndarray, item_map: Dict[str, Dict[str, Any]]
    ) -> int:
        """
        增强版的簇数量推荐算法

        Args:
            vec_matrix: 嵌入矩阵
            item_map: 项目映射

        Returns:
            推荐的簇数量
        """
        n_items = vec_matrix.shape[0]

        try:
            # 使用轮廓分析法自动确定最佳簇数
            from sklearn.cluster import KMeans
            from sklearn.metrics import silhouette_score

            # 为不同的簇数量计算轮廓系数
            range_n_clusters = range(2, min(20, n_items // 3 + 1))
            silhouette_scores = []

            for n_clusters in range_n_clusters:
                if n_clusters >= n_items:
                    continue

                kmeans = KMeans(n_clusters=n_clusters, n_init=10, random_state=42)
                labels = kmeans.fit_predict(vec_matrix)

                if len(set(labels)) <= 1:
                    continue

                silhouette_avg = silhouette_score(vec_matrix, labels)
                silhouette_scores.append((n_clusters, silhouette_avg))

            if silhouette_scores:
                # 选择轮廓系数最高的簇数量
                best_n_clusters, best_score = max(silhouette_scores, key=lambda x: x[1])
                logger.debug(f"最佳簇数量: {best_n_clusters}，轮廓系数: {best_score:.4f}")
                return best_n_clusters
        except Exception as e:
            logger.warning(f"自动确定簇数量失败: {e!s}")

        # 如果自动方法失败，使用基础方法
        return super()._recommend_cluster_count(vec_matrix, item_map)

    def _birch_clustering(
        self, vec_matrix: np.ndarray, n_clusters: int, params: Dict[str, Any]
    ) -> Tuple[Dict[int, List[int]], Dict[str, float]]:
        """
        使用BIRCH聚类算法

        Args:
            vec_matrix: 嵌入矩阵
            n_clusters: 簇的数量
            params: 参数字典

        Returns:
            (簇映射, 评估指标)
        """
        try:
            from sklearn.cluster import Birch

            # 解析参数
            threshold = params.get("threshold", 0.5)
            branching_factor = params.get("branching_factor", 50)

            # 创建并拟合模型
            birch = Birch(
                n_clusters=n_clusters, threshold=threshold, branching_factor=branching_factor
            )

            labels = birch.fit_predict(vec_matrix)

            # 计算指标
            metrics = self._calculate_clustering_metrics(vec_matrix, labels)

            # 构建簇映射
            clusters = {}
            for i, label in enumerate(labels):
                if int(label) not in clusters:
                    clusters[int(label)] = []
                clusters[int(label)].append(i)

            return clusters, metrics

        except ImportError:
            logger.warning("BIRCH聚类需要scikit-learn库")
            return self._kmeans_clustering(vec_matrix, n_clusters, params)

    def _spectral_clustering(
        self, vec_matrix: np.ndarray, n_clusters: int, params: Dict[str, Any]
    ) -> Tuple[Dict[int, List[int]], Dict[str, float]]:
        """
        使用谱聚类算法

        Args:
            vec_matrix: 嵌入矩阵
            n_clusters: 簇的数量
            params: 参数字典

        Returns:
            (簇映射, 评估指标)
        """
        try:
            from sklearn.cluster import SpectralClustering

            # 解析参数
            n_neighbors = params.get("n_neighbors", 10)
            affinity = params.get("affinity", "nearest_neighbors")

            # 创建并拟合模型
            spectral = SpectralClustering(
                n_clusters=n_clusters, affinity=affinity, n_neighbors=n_neighbors, random_state=42
            )

            labels = spectral.fit_predict(vec_matrix)

            # 计算指标
            metrics = self._calculate_clustering_metrics(vec_matrix, labels)

            # 构建簇映射
            clusters = {}
            for i, label in enumerate(labels):
                if int(label) not in clusters:
                    clusters[int(label)] = []
                clusters[int(label)].append(i)

            return clusters, metrics

        except ImportError:
            logger.warning("谱聚类需要scikit-learn库")
            return self._kmeans_clustering(vec_matrix, n_clusters, params)

    def _optics_clustering(
        self, vec_matrix: np.ndarray, params: Dict[str, Any]
    ) -> Tuple[Dict[int, List[int]], Dict[str, float]]:
        """
        使用OPTICS聚类算法

        Args:
            vec_matrix: 嵌入矩阵
            params: 参数字典

        Returns:
            (簇映射, 评估指标)
        """
        try:
            from sklearn.cluster import OPTICS

            # 解析参数
            min_samples = params.get("min_samples", 5)
            max_eps = params.get("max_eps", np.inf)
            min_cluster_size = params.get("min_cluster_size", 5)

            # 创建并拟合模型
            optics = OPTICS(
                min_samples=min_samples, max_eps=max_eps, min_cluster_size=min_cluster_size
            )

            labels = optics.fit_predict(vec_matrix)

            # 计算指标
            metrics = self._calculate_clustering_metrics(vec_matrix, labels)

            # 构建簇映射
            clusters = {}
            for i, label in enumerate(labels):
                if int(label) not in clusters:
                    clusters[int(label)] = []
                clusters[int(label)].append(i)

            return clusters, metrics

        except ImportError:
            logger.warning("OPTICS聚类需要scikit-learn库")
            return self._dbscan_clustering(vec_matrix, params)

    def _affinity_propagation_clustering(
        self, vec_matrix: np.ndarray, params: Dict[str, Any]
    ) -> Tuple[Dict[int, List[int]], Dict[str, float]]:
        """
        使用亲和力传播聚类算法

        Args:
            vec_matrix: 嵌入矩阵
            params: 参数字典

        Returns:
            (簇映射, 评估指标)
        """
        try:
            from sklearn.cluster import AffinityPropagation

            # 解析参数
            damping = params.get("damping", 0.5)
            max_iter = params.get("max_iter", 200)

            # 创建并拟合模型
            affinity = AffinityPropagation(damping=damping, max_iter=max_iter, random_state=42)

            labels = affinity.fit_predict(vec_matrix)

            # 计算指标
            metrics = self._calculate_clustering_metrics(vec_matrix, labels)
            metrics["n_clusters_found"] = len(set(labels) - {-1})

            # 构建簇映射
            clusters = {}
            for i, label in enumerate(labels):
                if int(label) not in clusters:
                    clusters[int(label)] = []
                clusters[int(label)].append(i)

            return clusters, metrics

        except ImportError:
            logger.warning("亲和力传播聚类需要scikit-learn库")
            return self._kmeans_clustering(vec_matrix, params.get("n_clusters", 5), params)

    def _ensemble_clustering(
        self, vec_matrix: np.ndarray, item_texts: List[str], n_clusters: int, params: Dict[str, Any]
    ) -> Tuple[Dict[int, List[int]], Dict[str, float]]:
        """
        使用集成聚类方法

        Args:
            vec_matrix: 嵌入矩阵
            item_texts: 文本列表
            n_clusters: 簇的数量
            params: 参数字典

        Returns:
            (簇映射, 评估指标)
        """
        try:
            # 使用多种聚类算法并合并结果

            # 1. KMeans聚类
            kmeans_clusters, _ = self._kmeans_clustering(vec_matrix, n_clusters, params)

            # 2. 层次聚类
            hierarchical_clusters, _ = self._hierarchical_clustering(vec_matrix, n_clusters, params)

            # 3. 高斯混合模型
            gmm_clusters, _ = self._gmm_clustering(vec_matrix, n_clusters, params)

            # 尝试谱聚类
            spectral_clusters = None
            try:
                spectral_clusters, _ = self._spectral_clustering(vec_matrix, n_clusters, params)
            except Exception:
                logger.debug("谱聚类失败，在集成中跳过")

            # 合并聚类结果
            cluster_results = [kmeans_clusters, hierarchical_clusters, gmm_clusters]
            if spectral_clusters:
                cluster_results.append(spectral_clusters)

            combined_clusters = self._combine_clustering_results(cluster_results, vec_matrix)

            # 计算合并后的指标
            combined_labels = np.zeros(vec_matrix.shape[0], dtype=int)
            for cluster_id, item_indices in combined_clusters.items():
                for idx in item_indices:
                    combined_labels[idx] = cluster_id

            metrics = self._calculate_clustering_metrics(vec_matrix, combined_labels)
            metrics["ensemble_methods"] = len(cluster_results)

            return combined_clusters, metrics

        except Exception as e:
            logger.warning(f"集成聚类失败: {e!s}")
            return self._kmeans_clustering(vec_matrix, n_clusters, params)

    def _hierarchical_density_clustering(
        self, vec_matrix: np.ndarray, params: Dict[str, Any]
    ) -> Tuple[Dict[int, List[int]], Dict[str, float]]:
        """
        使用层次密度聚类

        Args:
            vec_matrix: 嵌入矩阵
            params: 参数字典

        Returns:
            (簇映射, 评估指标)
        """
        try:
            import hdbscan

            # 解析参数
            min_cluster_size = params.get("min_cluster_size", 5)
            min_samples = params.get("min_samples", 5)
            cluster_selection_epsilon = params.get("cluster_selection_epsilon", 0.0)

            # 创建并拟合模型
            clusterer = hdbscan.HDBSCAN(
                min_cluster_size=min_cluster_size,
                min_samples=min_samples,
                cluster_selection_epsilon=cluster_selection_epsilon,
            )

            labels = clusterer.fit_predict(vec_matrix)

            # 计算指标
            metrics = self._calculate_clustering_metrics(vec_matrix, labels)

            # 添加HDBSCAN特有的指标
            metrics["relative_validity"] = clusterer.relative_validity_
            metrics["n_clusters_found"] = len(set(labels) - {-1})
            metrics["noise_points"] = sum(1 for l in labels if l == -1)

            # 构建簇映射
            clusters = {}
            for i, label in enumerate(labels):
                if int(label) not in clusters:
                    clusters[int(label)] = []
                clusters[int(label)].append(i)

            return clusters, metrics

        except ImportError:
            logger.warning("层次密度聚类需要hdbscan库")
            return self._dbscan_clustering(vec_matrix, params)

    def _dynamical_clustering(
        self,
        vec_matrix: np.ndarray,
        item_ids: List[str],
        item_map: Dict[str, Dict[str, Any]],
        params: Dict[str, Any],
    ) -> Tuple[Dict[int, List[int]], Dict[str, float]]:
        """
        使用动态聚类 (考虑时间因素)

        Args:
            vec_matrix: 嵌入矩阵
            item_ids: 项目ID列表
            item_map: 项目映射
            params: 参数字典

        Returns:
            (簇映射, 评估指标)
        """
        # 首先使用标准聚类方法
        n_clusters = params.get("n_clusters", 5)
        base_clusters, base_metrics = self._kmeans_clustering(vec_matrix, n_clusters, params)

        try:
            # 获取项目的时间戳
            timestamps = []

            for i, item_id in enumerate(item_ids):
                # 获取时间戳
                timestamp = item_map[item_id].get("created_at", 0)
                if not timestamp:
                    metadata = item_map[item_id].get("metadata", {})
                    timestamp = metadata.get("created_at", 0)

                timestamps.append((i, timestamp))

            # 按时间排序
            timestamps.sort(key=lambda x: x[1])

            # 如果时间数据不足，直接返回基础聚类
            if len(set(ts[1] for ts in timestamps)) <= 1:
                return base_clusters, base_metrics

            # 按时间划分窗口
            window_size = params.get("window_size", len(timestamps) // 3)

            time_windows = []
            for i in range(0, len(timestamps), window_size):
                window = [ts[0] for ts in timestamps[i : i + window_size]]
                if window:
                    time_windows.append(window)

            # 如果只有一个窗口，直接返回基础聚类
            if len(time_windows) <= 1:
                return base_clusters, base_metrics

            # 在每个时间窗口内进行聚类
            window_clusters = []

            for window in time_windows:
                # 提取窗口内的向量
                window_vecs = vec_matrix[window]

                # 在窗口内聚类
                try:
                    from sklearn.cluster import KMeans

                    kmeans = KMeans(n_clusters=min(n_clusters, len(window)), random_state=42)
                    window_labels = kmeans.fit_predict(window_vecs)

                    # 构建窗口内的簇映射
                    window_cluster_map = {}
                    for i, label in enumerate(window_labels):
                        if int(label) not in window_cluster_map:
                            window_cluster_map[int(label)] = []
                        window_cluster_map[int(label)].append(window[i])

                    window_clusters.append(window_cluster_map)
                except Exception as e:
                    logger.debug(f"时间窗口聚类失败: {e!s}")

            # 跟踪簇的演变
            if len(window_clusters) > 1:
                # 合并窗口聚类结果，考虑簇的演变
                evolution_clusters = {}
                cluster_id = 0

                # 从第一个窗口开始
                for cluster in window_clusters[0].values():
                    evolution_clusters[cluster_id] = cluster.copy()
                    cluster_id += 1

                # 处理后续窗口
                for w_idx in range(1, len(window_clusters)):
                    current_window = window_clusters[w_idx]

                    # 跟踪上一个窗口的簇
                    for current_label, current_items in current_window.items():
                        # 找到最匹配的演变簇
                        best_match = -1
                        best_overlap = 0

                        for evolve_id, evolve_items in evolution_clusters.items():
                            # 计算重叠项目
                            overlap = len(set(current_items) & set(evolve_items))
                            if overlap > best_overlap:
                                best_overlap = overlap
                                best_match = evolve_id

                        # 如果找到匹配的簇，合并
                        if best_match >= 0 and best_overlap > 0:
                            for item in current_items:
                                if item not in evolution_clusters[best_match]:
                                    evolution_clusters[best_match].append(item)
                        else:
                            # 创建新簇
                            evolution_clusters[cluster_id] = current_items.copy()
                            cluster_id += 1

                # 使用演变簇替换基础簇
                metrics = {**base_metrics, "time_windows": len(time_windows)}
                return evolution_clusters, metrics

        except Exception as e:
            logger.warning(f"动态聚类失败: {e!s}")

        # 如果以上方法失败，返回基础聚类
        return base_clusters, base_metrics

    def _adaptive_clustering(
        self,
        vec_matrix: np.ndarray,
        item_texts: List[str],
        item_map: Dict[str, Dict[str, Any]],
        params: Dict[str, Any],
    ) -> Tuple[Dict[int, List[int]], Dict[str, float]]:
        """
        使用自适应聚类 (根据数据特性选择最佳算法)

        Args:
            vec_matrix: 嵌入矩阵
            item_texts: 文本列表
            item_map: 项目映射
            params: 参数字典

        Returns:
            (簇映射, 评估指标)
        """
        n_samples = vec_matrix.shape[0]
        n_features = vec_matrix.shape[1]

        # 根据数据特性选择算法
        selected_algorithm = "kmeans"  # 默认算法

        try:
            # 计算内部指标来决定使用哪种算法

            # 1. 计算特征维度
            if n_features > 100:
                # 高维数据，可能需要降维或使用特定算法
                selected_algorithm = "birch"

            # 2. 计算数据稀疏度
            sparsity = np.count_nonzero(vec_matrix == 0) / (n_samples * n_features)
            if sparsity > 0.5:
                # 稀疏数据
                selected_algorithm = "spectral"

            # 3. 检查数据分布
            try:
                # 计算点对之间的距离分布
                import numpy as np
                from sklearn.metrics import pairwise_distances

                # 计算样本的一个子集以节省计算资源
                subset_size = min(100, n_samples)
                subset_indices = np.random.choice(n_samples, subset_size, replace=False)
                subset_matrix = vec_matrix[subset_indices]

                # 计算距离矩阵
                distances = pairwise_distances(subset_matrix, metric="euclidean", n_jobs=-1)

                # 计算距离统计信息
                mean_dist = np.mean(distances)
                std_dist = np.std(distances)

                # 计算变异系数(CV) - 标准差/均值
                cv = std_dist / mean_dist if mean_dist > 0 else 0

                if cv > 0.7:
                    # 距离变异大，可能有密度不同的簇
                    selected_algorithm = "hierarchical_density"
                elif cv < 0.3:
                    # 距离变异小，适合K-means
                    selected_algorithm = "kmeans"

                # 检查是否有明显的密度聚集
                distance_hist, _ = np.histogram(distances.flatten(), bins=20)
                peaks = 0
                for i in range(1, len(distance_hist) - 1):
                    if (
                        distance_hist[i] > distance_hist[i - 1]
                        and distance_hist[i] > distance_hist[i + 1]
                    ):
                        peaks += 1

                if peaks >= 3:
                    # 多个密度峰值，可能有不同密度的簇
                    selected_algorithm = "optics"

            except Exception as e:
                logger.debug(f"计算距离分布时出错: {e!s}")

            # 4. 检查数据量
            if n_samples > 1000:
                # 大量数据
                selected_algorithm = "birch"
            elif n_samples < 50:
                # 小数据集
                selected_algorithm = "hierarchical"

            logger.info(f"自适应聚类选择算法: {selected_algorithm}")

            # 根据选择的算法执行聚类
            n_clusters = params.get("n_clusters", 5)

            if selected_algorithm == "kmeans":
                return self._kmeans_clustering(vec_matrix, n_clusters, params)
            if selected_algorithm == "hierarchical":
                return self._hierarchical_clustering(vec_matrix, n_clusters, params)
            if selected_algorithm == "spectral":
                return self._spectral_clustering(vec_matrix, n_clusters, params)
            if selected_algorithm == "birch":
                return self._birch_clustering(vec_matrix, n_clusters, params)
            if selected_algorithm == "hierarchical_density":
                return self._hierarchical_density_clustering(vec_matrix, params)
            if selected_algorithm == "optics":
                return self._optics_clustering(vec_matrix, params)
            # 默认使用集成方法
            return self._ensemble_clustering(vec_matrix, item_texts, n_clusters, params)

        except Exception as e:
            logger.warning(f"自适应聚类失败: {e!s}")

        # 如果自适应选择失败，使用集成方法
        n_clusters = params.get("n_clusters", 5)
        return self._ensemble_clustering(vec_matrix, item_texts, n_clusters, params)

    def _calculate_cluster_stability(
        self,
        current_clusters: Dict[int, List[int]],
        previous_clusters: Dict[int, List[str]],
        current_ids: List[str],
    ) -> Dict[str, float]:
        """
        计算聚类稳定性 (比较两次聚类结果)

        Args:
            current_clusters: 当前聚类结果
            previous_clusters: 之前的聚类结果
            current_ids: 当前项目ID列表

        Returns:
            稳定性指标
        """
        metrics = {}

        try:
            # 首先创建ID映射 (之前的结果使用ID而非索引)
            id_to_idx = {item_id: i for i, item_id in enumerate(current_ids)}

            # 找出两个聚类结果中的共同项目
            common_ids = set(id_to_idx.keys()) & set(
                [
                    item_id
                    for cluster_items in previous_clusters.values()
                    for item_id in cluster_items
                ]
            )

            if not common_ids:
                return {"stability": 0.0}

            # 创建标签数组
            n_items = len(current_ids)
            current_labels = np.full(n_items, -1)
            previous_labels = np.full(n_items, -1)

            # 填充当前标签
            for cluster_id, item_indices in current_clusters.items():
                for idx in item_indices:
                    current_labels[idx] = cluster_id

            # 填充之前的标签 (只处理共同项目)
            for cluster_id, item_ids in previous_clusters.items():
                for item_id in item_ids:
                    if item_id in id_to_idx:
                        previous_labels[id_to_idx[item_id]] = cluster_id

            # 过滤掉未分配的项目
            mask = (current_labels != -1) & (previous_labels != -1)
            if np.sum(mask) < 2:
                return {"stability": 0.0}

            current_filtered = current_labels[mask]
            previous_filtered = previous_labels[mask]

            # 计算调整兰德指数(ARI)
            ari = adjusted_rand_score(previous_filtered, current_filtered)

            # 计算归一化互信息(NMI)
            nmi = normalized_mutual_info_score(previous_filtered, current_filtered)

            # 计算共同项目比例
            common_ratio = len(common_ids) / len(current_ids)

            # 组合指标
            stability = (ari + nmi) / 2 if common_ratio > 0.5 else common_ratio * (ari + nmi) / 2

            metrics = {
                "stability": stability,
                "adjusted_rand_index": ari,
                "normalized_mutual_info": nmi,
                "common_item_ratio": common_ratio,
            }

        except Exception as e:
            logger.warning(f"计算聚类稳定性时出错: {e!s}")
            metrics = {"stability": 0.0}

        return metrics

    def _generate_cluster_metadata_enhanced(
        self,
        clusters: Dict[int, List[int]],
        item_map: Dict[str, Dict[str, Any]],
        item_ids: List[str],
        texts: List[str],
        vec_matrix: np.ndarray,
    ) -> Dict[int, Dict[str, Any]]:
        """
        增强版的簇元数据生成

        Args:
            clusters: 簇映射
            item_map: 项目映射
            item_ids: 项目ID列表
            texts: 文本列表
            vec_matrix: 嵌入矩阵

        Returns:
            簇元数据字典
        """
        # 使用基础方法生成元数据
        metadata = self._generate_cluster_metadata(clusters, item_map, item_ids, texts, vec_matrix)

        # 增强元数据
        for cluster_id, cluster_metadata in metadata.items():
            # 获取簇中的项目索引
            item_indices = clusters.get(cluster_id, [])
            if not item_indices:
                continue

            # 获取簇中的项目ID
            cluster_item_ids = [item_ids[i] for i in item_indices]

            # 获取簇中的向量
            cluster_vecs = vec_matrix[item_indices]

            # 计算簇内凝聚度 (向量的平均余弦相似度)
            try:
                centroid = np.mean(cluster_vecs, axis=0)
                similarities = cosine_similarity(cluster_vecs, centroid.reshape(1, -1))
                cohesion = float(np.mean(similarities))

                # 添加到元数据
                cluster_metadata["cohesion"] = cohesion
            except Exception as e:
                logger.debug(f"计算簇凝聚度时出错: {e!s}")

            # 提取实体 (如人物、组织、地点等)
            try:
                entities = self._extract_entities_from_texts([texts[i] for i in item_indices])
                if entities:
                    cluster_metadata["entities"] = entities
            except Exception as e:
                logger.debug(f"提取实体时出错: {e!s}")

            # 分析创建时间分布
            try:
                timestamps = []
                for item_id in cluster_item_ids:
                    ts = item_map.get(item_id, {}).get("created_at", 0)
                    if ts > 0:
                        timestamps.append(ts)

                if timestamps:
                    cluster_metadata["time_stats"] = {
                        "min": min(timestamps),
                        "max": max(timestamps),
                        "mean": sum(timestamps) / len(timestamps),
                    }
            except Exception as e:
                logger.debug(f"分析时间分布时出错: {e!s}")

        return metadata

    def _extract_entities_from_texts(self, texts: List[str]) -> Dict[str, List[str]]:
        """
        从文本中提取实体

        Args:
            texts: 文本列表

        Returns:
            实体字典 {实体类型: [实体列表]}
        """
        entities = {"person": [], "organization": [], "location": [], "misc": []}

        try:
            # 尝试使用spaCy进行实体识别
            import spacy

            # 检查是否已加载模型
            try:
                nlp = spacy.load("en_core_web_sm")
            except Exception:
                return entities  # 如果没有模型，返回空结果

            # 连接文本以进行批处理 (最多处理前10个文本，以控制计算量)
            sample_texts = texts[:10]

            # 处理文本
            for doc in nlp.pipe(sample_texts):
                for ent in doc.ents:
                    ent_text = ent.text.strip()

                    # 根据实体类型分类
                    if ent.label_ in ["PERSON", "PER"]:
                        if ent_text not in entities["person"]:
                            entities["person"].append(ent_text)
                    elif ent.label_ in ["ORG", "ORGANIZATION"]:
                        if ent_text not in entities["organization"]:
                            entities["organization"].append(ent_text)
                    elif ent.label_ in ["LOC", "GPE", "LOCATION"]:
                        if ent_text not in entities["location"]:
                            entities["location"].append(ent_text)
                    else:
                        if ent_text not in entities["misc"]:
                            entities["misc"].append(ent_text)

            # 只保留前5个实体
            for entity_type in entities:
                entities[entity_type] = entities[entity_type][:5]

        except ImportError:
            logger.debug("实体提取需要spaCy库")

        return entities

    def evaluate_clustering_quality(self, result_id: str) -> Dict[str, float]:
        """
        评估聚类质量

        Args:
            result_id: 聚类结果ID

        Returns:
            质量指标字典
        """
        result = self.get_result_by_id(result_id)
        if not result:
            return {"error": "未找到聚类结果"}

        metrics = {}

        try:
            # 从聚类结果重建向量矩阵
            item_ids = list(result.item_map.keys())
            embeddings = [result.item_map[item_id].get("embedding", []) for item_id in item_ids]

            # 确保所有嵌入维度一致
            if not all(len(emb) == len(embeddings[0]) for emb in embeddings):
                return {"error": "嵌入向量维度不一致"}

            vec_matrix = np.array(embeddings)

            # 重建标签数组
            labels = np.full(len(item_ids), -1)

            for cluster_id, item_list in result.clusters.items():
                for item_idx in item_list:
                    if 0 <= item_idx < len(labels):
                        labels[item_idx] = cluster_id

            # 计算内部评估指标
            try:
                from sklearn.metrics import (
                    calinski_harabasz_score,
                    davies_bouldin_score,
                    silhouette_score,
                )

                # 过滤掉未分配的项目
                mask = labels != -1
                filtered_vecs = vec_matrix[mask]
                filtered_labels = labels[mask]

                if len(set(filtered_labels)) > 1 and len(filtered_labels) > 1:
                    metrics["silhouette"] = float(silhouette_score(filtered_vecs, filtered_labels))
                    metrics["davies_bouldin"] = float(
                        davies_bouldin_score(filtered_vecs, filtered_labels)
                    )
                    metrics["calinski_harabasz"] = float(
                        calinski_harabasz_score(filtered_vecs, filtered_labels)
                    )
            except Exception as e:
                logger.warning(f"计算内部评估指标时出错: {e!s}")

            # 计算簇间距离
            try:
                from sklearn.metrics.pairwise import euclidean_distances

                # 计算簇质心
                centroids = {}
                for cluster_id, item_list in result.clusters.items():
                    if item_list:
                        cluster_vecs = vec_matrix[
                            [i for i in item_list if 0 <= i < len(vec_matrix)]
                        ]
                        if len(cluster_vecs) > 0:
                            centroids[cluster_id] = np.mean(cluster_vecs, axis=0)

                # 计算质心之间的距离
                centroid_list = np.array(list(centroids.values()))
                if len(centroid_list) > 1:
                    centroid_distances = euclidean_distances(centroid_list)
                    metrics["avg_inter_cluster_distance"] = float(np.mean(centroid_distances))
                    metrics["min_inter_cluster_distance"] = float(
                        np.min(centroid_distances[centroid_distances > 0])
                    )
            except Exception as e:
                logger.warning(f"计算簇间距离时出错: {e!s}")

            # 计算簇大小均衡性
            try:
                cluster_sizes = [len(items) for items in result.clusters.values()]
                if cluster_sizes:
                    mean_size = np.mean(cluster_sizes)
                    std_size = np.std(cluster_sizes)
                    cv = std_size / mean_size if mean_size > 0 else 0

                    metrics["cluster_size_cv"] = float(cv)  # 变异系数
                    metrics["size_imbalance"] = float(
                        max(cluster_sizes) / min(cluster_sizes) if min(cluster_sizes) > 0 else 0
                    )
            except Exception as e:
                logger.warning(f"计算簇大小均衡性时出错: {e!s}")

        except Exception as e:
            logger.error(f"评估聚类质量时出错: {e!s}")
            metrics["error"] = str(e)

        return metrics
