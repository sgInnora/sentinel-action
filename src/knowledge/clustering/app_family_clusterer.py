#!/usr/bin/env python3

"""
APP家族聚类器 v0.3.9

基于向量相似度的APP家族聚类分析。

作者: Claude
日期: 2026-02-17
版本: 0.3.9-beta
"""

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

import numpy as np


try:
    import chromadb

    _HAS_CHROMADB = True
except ImportError:
    _HAS_CHROMADB = False


logger = logging.getLogger("app_family_clustering")


class ClusterMethod(Enum):
    """聚类方法"""

    DBSCAN = "dbscan"
    KMEANS = "kmeans"
    HDBSCAN = "hdbscan"


@dataclass
class AppFeature:
    """APP特征向量"""

    app_id: str
    package_name: str
    version: Optional[str]
    vector: np.ndarray
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Cluster:
    """聚类结果"""

    cluster_id: int
    app_ids: List[str]
    centroid: Optional[np.ndarray] = None
    density: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)


class AppFamilyClusterer:
    """
    APP家族聚类器

    基于多维特征向量对APP进行家族聚类分析。
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化聚类器

        Args:
            config: 配置字典
        """
        self.config = config or {}
        self._feature_dimension = self.config.get("feature_dimension", 128)
        self._clusters: Dict[int, Cluster] = {}

        logger.info("AppFamilyClusterer initialized")

    def extract_features(self, app_data: Dict[str, Any]) -> AppFeature:
        """
        提取APP特征

        Args:
            app_data: APP数据

        Returns:
            特征向量
        """
        # 权限特征
        permissions = app_data.get("permissions", [])
        perm_vector = self._encode_permissions(permissions)

        # API调用特征
        api_calls = app_data.get("api_calls", [])
        api_vector = self._encode_api_calls(api_calls)

        # 网络端点特征
        endpoints = app_data.get("network_endpoints", [])
        net_vector = self._encode_endpoints(endpoints)

        # 加密使用特征
        crypto = app_data.get("crypto_usages", [])
        crypto_vector = self._encode_crypto(crypto)

        # 合并特征
        vector = np.concatenate(
            [
                perm_vector,
                api_vector,
                net_vector,
                crypto_vector,
            ]
        )

        # 归一化
        norm = np.linalg.norm(vector)
        if norm > 0:
            vector = vector / norm

        return AppFeature(
            app_id=app_data.get("app_id", ""),
            package_name=app_data.get("package_name", ""),
            version=app_data.get("version"),
            vector=vector,
            metadata=app_data,
        )

    def _encode_permissions(self, permissions: List[str]) -> np.ndarray:
        """编码权限特征"""
        # 危险权限权重
        dangerous_perms = {
            "READ_SMS": 1.0,
            "SEND_SMS": 1.0,
            "READ_CONTACTS": 0.9,
            "CAMERA": 0.8,
            "RECORD_AUDIO": 0.9,
            "ACCESS_FINE_LOCATION": 0.8,
            "READ_EXTERNAL_STORAGE": 0.7,
        }

        vector = np.zeros(self._feature_dimension // 4)
        for perm in permissions:
            perm_name = perm.replace("android.permission.", "")
            if perm_name in dangerous_perms:
                idx = hash(perm_name) % len(vector)
                vector[idx] = dangerous_perms[perm_name]

        return vector

    def _encode_api_calls(self, api_calls: List[str]) -> np.ndarray:
        """编码API调用特征"""
        sensitive_apis = {
            "getDeviceId": 1.0,
            "getSimSerialNumber": 1.0,
            "getSubscriberId": 0.9,
            "Runtime.exec": 0.8,
            "Process.exec": 0.8,
            "sendMultipartTextMessage": 0.9,
        }

        vector = np.zeros(self._feature_dimension // 4)
        for api in api_calls:
            for sensitive_api, weight in sensitive_apis.items():
                if sensitive_api in api:
                    idx = hash(sensitive_api) % len(vector)
                    vector[idx] = weight
                    break

        return vector

    def _encode_endpoints(self, endpoints: List[str]) -> np.ndarray:
        """编码网络端点特征"""
        vector = np.zeros(self._feature_dimension // 4)

        for endpoint in endpoints[:10]:  # 最多10个
            # 简单hash编码
            domain = endpoint.get("domain", "")
            if domain:
                idx = hash(domain) % len(vector)
                vector[idx] = 1.0

        return vector

    def _encode_crypto(self, crypto_usages: List[Dict]) -> np.ndarray:
        """编码加密使用特征"""
        vector = np.zeros(self._feature_dimension // 4)

        for crypto in crypto_usages:
            algo = crypto.get("algorithm", "").upper()
            if algo in ["AES", "RSA", "DES", "BLOWFISH"]:
                idx = hash(algo) % len(vector)
                vector[idx] = 1.0

        return vector

    def cluster(
        self,
        features: List[AppFeature],
        method: ClusterMethod = ClusterMethod.DBSCAN,
        eps: float = 0.5,
        min_samples: int = 3,
        n_clusters: int = 5,
    ) -> List[Cluster]:
        """
        聚类分析

        Args:
            features: APP特征列表
            method: 聚类方法
            eps: DBSCAN半径
            min_samples: DBSCAN最小样本数
            n_clusters: KMeans聚类数

        Returns:
            聚类结果列表
        """
        if len(features) < 2:
            logger.warning("Not enough samples for clustering")
            return []

        # 构建特征矩阵
        X = np.array([f.vector for f in features])
        app_ids = [f.app_id for f in features]

        if method == ClusterMethod.DBSCAN:
            clusters = self._dbscan_cluster(X, app_ids, eps, min_samples)
        elif method == ClusterMethod.KMEANS:
            clusters = self._kmeans_cluster(X, app_ids, n_clusters)
        else:
            # 默认使用DBSCAN
            clusters = self._dbscan_cluster(X, app_ids, eps, min_samples)

        self._clusters = {c.cluster_id: c for c in clusters}
        logger.info(f"Clustered {len(features)} apps into {len(clusters)} families")

        return clusters

    def _dbscan_cluster(
        self, X: np.ndarray, app_ids: List[str], eps: float, min_samples: int
    ) -> List[Cluster]:
        """DBSCAN聚类"""
        n = len(X)
        labels = np.full(n, -1)  # -1表示噪声点
        cluster_id = 0

        # 简单实现：基于距离的聚类
        for i in range(n):
            if labels[i] != -1:
                continue

            # 找邻居
            distances = np.linalg.norm(X - X[i], axis=1)
            neighbors = np.where(distances <= eps)[0]

            if len(neighbors) < min_samples:
                labels[i] = -1  # 噪声点
            else:
                # 扩展聚类
                labels[i] = cluster_id
                self._expand_cluster(X, labels, i, neighbors, cluster_id, eps, min_samples)
                cluster_id += 1

        # 构建聚类结果
        clusters = []
        for cid in range(cluster_id):
            cluster_apps = [app_ids[i] for i in range(n) if labels[i] == cid]
            if cluster_apps:
                centroid = np.mean(X[labels == cid], axis=0)
                clusters.append(
                    Cluster(
                        cluster_id=cid,
                        app_ids=cluster_apps,
                        centroid=centroid,
                        density=len(cluster_apps) / n,
                    )
                )

        # 处理噪声点
        noise_apps = [app_ids[i] for i in range(n) if labels[i] == -1]
        if noise_apps:
            clusters.append(
                Cluster(
                    cluster_id=-1,
                    app_ids=noise_apps,
                    density=len(noise_apps) / n,
                )
            )

        return clusters

    def _expand_cluster(
        self,
        X: np.ndarray,
        labels: np.ndarray,
        seed: int,
        neighbors: np.ndarray,
        cluster_id: int,
        eps: float,
        min_samples: int,
    ):
        """扩展DBSCAN聚类"""
        for neighbor in neighbors:
            if labels[neighbor] == -1:
                labels[neighbor] = cluster_id
                # 找邻居的邻居
                distances = np.linalg.norm(X - X[neighbor], axis=1)
                new_neighbors = np.where(distances <= eps)[0]
                if len(new_neighbors) >= min_samples:
                    neighbors = np.concatenate([neighbors, new_neighbors])

    def _kmeans_cluster(self, X: np.ndarray, app_ids: List[str], n_clusters: int) -> List[Cluster]:
        """KMeans聚类"""
        n = len(X)

        # 随机选择初始中心
        np.random.seed(42)
        indices = np.random.choice(n, min(n_clusters, n), replace=False)
        centroids = X[indices]

        # 迭代
        for _ in range(50):
            # 分配到最近中心
            distances = np.linalg.norm(X[:, np.newaxis] - centroids, axis=2)
            labels = np.argmin(distances, axis=1)

            # 更新中心
            new_centroids = np.array(
                [
                    np.mean(X[labels == i], axis=0) if np.any(labels == i) else centroids[i]
                    for i in range(n_clusters)
                ]
            )

            if np.allclose(centroids, new_centroids):
                break
            centroids = new_centroids

        # 构建聚类结果
        clusters = []
        for cid in range(n_clusters):
            cluster_apps = [app_ids[i] for i in range(n) if labels[i] == cid]
            if cluster_apps:
                clusters.append(
                    Cluster(
                        cluster_id=cid,
                        app_ids=cluster_apps,
                        centroid=centroids[cid],
                        density=len(cluster_apps) / n,
                    )
                )

        return clusters

    def find_similar_apps(self, app_id: str, top_k: int = 10) -> List[Tuple[str, float]]:
        """
        查找相似APP

        Args:
            app_id: 目标APP ID
            top_k: 返回前K个

        Returns:
            相似APP列表 (app_id, 相似度)
        """
        # 找APP的特征
        target_feature = None
        for cluster in self._clusters.values():
            if app_id in cluster.app_ids:
                # 需要外部传入特征
                break

        # 使用聚类中心计算相似度
        similarities = []
        target_cluster = None
        for cluster in self._clusters.values():
            if app_id in cluster.app_ids:
                target_cluster = cluster
                break

        if not target_cluster or target_cluster.centroid is None:
            return []

        for cluster in self._clusters.values():
            if cluster.centroid is None:
                continue

            similarity = float(np.dot(target_cluster.centroid, cluster.centroid))
            for app_id_in_cluster in cluster.app_ids:
                if app_id_in_cluster != app_id:
                    similarities.append((app_id_in_cluster, similarity))

        # 排序返回top_k
        similarities.sort(key=lambda x: x[1], reverse=True)
        return similarities[:top_k]

    def get_cluster_info(self, cluster_id: int) -> Optional[Cluster]:
        """获取聚类信息"""
        return self._clusters.get(cluster_id)


def cluster_apps(
    app_data_list: List[Dict[str, Any]], method: str = "dbscan", **kwargs: Any
) -> List[Cluster]:
    """
    便捷聚类函数

    Args:
        app_data_list: APP数据列表
        method: 聚类方法
        **kwargs: 其他参数

    Returns:
        聚类结果
    """
    clusterer = AppFamilyClusterer()

    # 提取特征
    features = [clusterer.extract_features(app) for app in app_data_list]

    # 聚类
    method_enum = ClusterMethod(method)
    return clusterer.cluster(features, method_enum, **kwargs)


# ---------------------------------------------------------------------------
# Binary Similarity DB — function-embedding malware family identification (G22)
# ---------------------------------------------------------------------------


@dataclass
class FamilyMatch:
    """A malware-family match returned by BinarySimilarityDB.find_similar()."""

    family: str
    score: float  # cosine similarity in [-1, 1] (nearest function)
    sample_id: Optional[str] = None
    function_name: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "family": self.family,
            "score": round(self.score, 6),
            "sample_id": self.sample_id,
            "function_name": self.function_name,
        }


class BinarySimilarityDB:
    """Function-embedding binary similarity database backed by ChromaDB.

    Stores per-function embeddings of malware samples in a ChromaDB
    ``malware_functions`` collection (cosine space) and identifies the malware
    family of an unknown sample by nearest-neighbour search over its functions.

    Embeddings come from the G06 ``SemanticCodeEmbedder`` (real contrastive
    code embeddings). For bulk ingest or query-latency benchmarking, precomputed
    vectors can be added directly via :meth:`add_sample_embeddings`.
    """

    def __init__(
        self,
        embedder: Optional[Any] = None,
        collection_name: str = "malware_functions",
        persist_directory: Optional[str] = None,
    ):
        if not _HAS_CHROMADB:
            raise RuntimeError("BinarySimilarityDB requires chromadb (pip install chromadb)")
        self.collection_name = collection_name
        if persist_directory:
            self._client = chromadb.PersistentClient(path=persist_directory)
        else:
            self._client = chromadb.EphemeralClient()
        self._collection = self._client.get_or_create_collection(
            name=collection_name, metadata={"hnsw:space": "cosine"}
        )
        self._embedder = embedder
        self._id_counter = 0

    def _get_embedder(self) -> Any:
        """Lazy-load the G06 semantic code embedder."""
        if self._embedder is None:
            from src.knowledge.vector_store.embeddings.code_embeddings import SemanticCodeEmbedder

            self._embedder = SemanticCodeEmbedder()
        return self._embedder

    def add_sample(
        self,
        sample_id: str,
        functions: List[str],
        family: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> int:
        """Extract (caller-provided) functions, embed them, and store.

        Args:
            sample_id: unique identifier of the binary sample.
            functions: list of function source/pseudocode strings.
            family: malware family label.
            metadata: extra metadata stored on every function entry.

        Returns:
            number of function entries stored.
        """
        if not functions:
            return 0
        vectors = self._get_embedder().embed_batch(functions)
        return self._store(sample_id, list(functions), vectors, family, metadata)

    def add_sample_embeddings(
        self,
        sample_id: str,
        embeddings: Any,
        family: str,
        function_names: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> int:
        """Store precomputed function embeddings (bulk ingest / benchmarking)."""
        docs = function_names or [f"fn{i}" for i in range(len(embeddings))]
        return self._store(sample_id, docs, embeddings, family, metadata)

    def _store(
        self,
        sample_id: str,
        documents: List[str],
        vectors: Any,
        family: str,
        metadata: Optional[Dict[str, Any]],
    ) -> int:
        base_meta = dict(metadata or {})
        ids: List[str] = []
        embs: List[List[float]] = []
        metas: List[Dict[str, Any]] = []
        docs: List[str] = []
        for i, vec in enumerate(vectors):
            self._id_counter += 1
            ids.append(f"{sample_id}:{i}:{self._id_counter}")
            embs.append([float(x) for x in vec])
            fn_name = documents[i] if i < len(documents) else f"fn{i}"
            m = dict(base_meta)
            m.update(
                {
                    "sample_id": sample_id,
                    "family": family,
                    "function_name": str(fn_name)[:80],
                }
            )
            metas.append(m)
            docs.append(str(documents[i]) if i < len(documents) else "")
        self._collection.add(ids=ids, embeddings=embs, metadatas=metas, documents=docs)
        return len(ids)

    def count(self) -> int:
        """Number of function entries in the DB."""
        return self._collection.count()

    def find_similar(self, functions: List[str], top_k: int = 5) -> List[FamilyMatch]:
        """Identify the malware family of a sample from its functions.

        Embeds each query function, finds nearest stored functions, and
        aggregates per family (best/nearest score wins).
        """
        if not functions:
            return []
        vectors = self._get_embedder().embed_batch(functions)
        return self.find_similar_embeddings(vectors, top_k=top_k)

    def find_similar_embeddings(
        self, embeddings: Any, top_k: int = 5, per_query: int = 10
    ) -> List[FamilyMatch]:
        """find_similar() variant operating on precomputed query embeddings."""
        if self._collection.count() == 0:
            return []
        query = [[float(x) for x in v] for v in embeddings]
        per_query = min(per_query, self._collection.count())
        res = self._collection.query(
            query_embeddings=query,
            n_results=per_query,
            include=["metadatas", "distances"],
        )

        best: Dict[str, FamilyMatch] = {}
        for qi in range(len(res["ids"])):
            for j, dist in enumerate(res["distances"][qi]):
                meta = res["metadatas"][qi][j]
                family = meta.get("family", "unknown")
                score = 1.0 - float(dist)  # cosine distance -> similarity
                if family not in best or score > best[family].score:
                    best[family] = FamilyMatch(
                        family=family,
                        score=score,
                        sample_id=meta.get("sample_id"),
                        function_name=meta.get("function_name"),
                    )
        matches = sorted(best.values(), key=lambda m: m.score, reverse=True)
        return matches[:top_k]
