"""
智能领域识别器模块

提供基于机器学习和语义分析的实体领域识别功能。
使用多种模型和启发式方法识别实体所属的领域。
"""

import json
import logging
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier

from ..entity_model import EntityModel, EntityType
from ..relation_model import RelationType
from ..vector_storage import VectorStorageManager
from .cross_domain import DomainType


# 配置日志
logger = logging.getLogger(__name__)


class IntelligentDomainRecognizer:
    """
    智能领域识别器

    使用机器学习和语义分析识别实体所属的领域。
    """

    def __init__(self, vector_storage: VectorStorageManager, cross_domain_connector: Any) -> None:
        """
        初始化智能领域识别器

        Args:
            vector_storage: 向量存储管理器
            cross_domain_connector: 跨领域连接器
        """
        self.vector_storage = vector_storage
        self.cross_domain_connector = cross_domain_connector

        # 领域特征
        self.domain_features = {}  # 领域 -> 特征
        self.entity_type_domains = {}  # 实体类型 -> 领域

        # 分类器
        self.classifier = None
        self.feature_names = []

        # 缓存
        self.recognition_cache = {}  # 实体ID -> 领域识别结果

        # 统计信息
        self.stats = {
            "total_recognitions": 0,
            "cache_hits": 0,
            "high_confidence_recognitions": 0,
            "model_trained": False,
            "start_time": time.time(),
        }

    def train_classifier(
        self,
        labeled_entities: Optional[List[Dict[str, Any]]] = None,
        min_samples_per_domain: int = 10,
    ) -> Dict[str, Any]:
        """
        训练领域分类器

        使用已标记的实体数据训练领域分类器。

        Args:
            labeled_entities: 已标记的实体数据列表
            min_samples_per_domain: 每个领域的最小样本数

        Returns:
            训练结果
        """
        start_time = time.time()

        # 如果未提供标记数据，从向量存储获取
        if not labeled_entities and self.vector_storage.is_available():
            labeled_entities = self._collect_labeled_entities()

        if not labeled_entities:
            return {"success": False, "error": "没有可用的标记数据", "duration": 0}

        # 分析标记数据
        domains = {}  # 领域 -> 实体列表

        for entity in labeled_entities:
            domain = entity.get("domain")
            entity_type = entity.get("entity_type")

            if domain and entity_type:
                # 添加到领域映射
                if domain not in domains:
                    domains[domain] = []

                domains[domain].append(entity)

                # 更新实体类型到领域的映射
                if entity_type not in self.entity_type_domains:
                    self.entity_type_domains[entity_type] = set()

                self.entity_type_domains[entity_type].add(domain)

        # 检查每个领域的样本数
        valid_domains = {}
        for domain, entities in domains.items():
            if len(entities) >= min_samples_per_domain:
                valid_domains[domain] = entities

        if not valid_domains:
            return {
                "success": False,
                "error": f"没有领域有足够的样本（最小 {min_samples_per_domain} 个）",
                "duration": time.time() - start_time,
            }

        # 提取特征和标记
        features, labels, feature_names = self._extract_features(valid_domains)

        if len(features) == 0:
            return {"success": False, "error": "无法提取特征", "duration": time.time() - start_time}

        # 训练随机森林分类器
        try:
            classifier = RandomForestClassifier(n_estimators=100, random_state=42)
            classifier.fit(features, labels)

            # 保存分类器和特征名称
            self.classifier = classifier
            self.feature_names = feature_names

            # 保存领域特征
            for domain, entities in valid_domains.items():
                domain_features = self._extract_domain_features(entities)
                self.domain_features[domain] = domain_features

            # 更新统计信息
            self.stats["model_trained"] = True

            return {
                "success": True,
                "domain_count": len(valid_domains),
                "sample_count": len(features),
                "features": feature_names,
                "domain_samples": {
                    domain: len(entities) for domain, entities in valid_domains.items()
                },
                "duration": time.time() - start_time,
            }

        except Exception as e:
            logger.error(f"训练分类器时出错: {e}")
            return {
                "success": False,
                "error": f"训练分类器时出错: {e!s}",
                "duration": time.time() - start_time,
            }

    def recognize_entity_domain(
        self,
        entity_id: str,
        entity_data: Optional[Dict[str, Any]] = None,
        confidence_threshold: float = 0.7,
    ) -> Dict[str, Any]:
        """
        识别实体领域

        Args:
            entity_id: 实体ID
            entity_data: 实体数据（可选）
            confidence_threshold: 置信度阈值

        Returns:
            领域识别结果
        """
        # 检查缓存
        if entity_id in self.recognition_cache:
            self.stats["cache_hits"] += 1
            return self.recognition_cache[entity_id]

        # 如果未提供实体数据，尝试获取
        if not entity_data:
            entity_data = self._get_entity_data(entity_id)

        if not entity_data:
            return {"entity_id": entity_id, "success": False, "error": "无法获取实体数据"}

        # 识别领域
        result = self._recognize_domain(entity_id, entity_data)

        # 判断置信度
        if result["success"] and result["confidence"] >= confidence_threshold:
            self.stats["high_confidence_recognitions"] += 1

        # 更新统计信息
        self.stats["total_recognitions"] += 1

        # 更新缓存
        self.recognition_cache[entity_id] = result

        return result

    def _recognize_domain(self, entity_id: str, entity_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        识别实体领域

        使用多种方法识别实体领域，并组合结果。

        Args:
            entity_id: 实体ID
            entity_data: 实体数据

        Returns:
            领域识别结果
        """
        # 定义识别方法和权重
        methods = [
            {"name": "entity_type", "func": self._recognize_by_entity_type, "weight": 0.4},
            {"name": "relations", "func": self._recognize_by_relations, "weight": 0.3},
            {"name": "content", "func": self._recognize_by_content, "weight": 0.2},
            {"name": "classifier", "func": self._recognize_by_classifier, "weight": 0.1},
        ]

        # 执行所有识别方法
        method_results = []

        for method in methods:
            try:
                result = method["func"](entity_id, entity_data)

                if result["success"]:
                    method_results.append(
                        {
                            "method": method["name"],
                            "domain": result["domain"],
                            "confidence": result["confidence"],
                            "weight": method["weight"],
                        }
                    )
            except Exception as e:
                logger.warning(f"使用 {method['name']} 方法识别领域时出错: {e}")

        # 如果没有结果，返回失败
        if not method_results:
            return {"entity_id": entity_id, "success": False, "error": "所有识别方法都失败"}

        # 组合结果
        domain_scores = defaultdict(float)

        for result in method_results:
            domain = result["domain"]
            score = result["confidence"] * result["weight"]
            domain_scores[domain] += score

        # 找出得分最高的领域
        total_weight = sum(
            method["weight"]
            for method in methods
            if method["name"] in [r["method"] for r in method_results]
        )

        best_domain = None
        best_score = 0

        for domain, score in domain_scores.items():
            normalized_score = score / total_weight

            if normalized_score > best_score:
                best_score = normalized_score
                best_domain = domain

        # 构建结果
        domain_probs = {domain: score / total_weight for domain, score in domain_scores.items()}

        return {
            "entity_id": entity_id,
            "success": True,
            "domain": best_domain,
            "confidence": best_score,
            "all_domains": domain_probs,
            "methods": [r["method"] for r in method_results],
        }

    def _recognize_by_entity_type(
        self, entity_id: str, entity_data: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        根据实体类型识别领域

        Args:
            entity_id: 实体ID
            entity_data: 实体数据

        Returns:
            识别结果
        """
        entity_type = entity_data.get("entity_type")

        if not entity_type:
            return {"success": False, "error": "实体数据缺少entity_type字段"}

        # 检查实体类型到领域的映射
        if entity_type in self.entity_type_domains:
            domains = self.entity_type_domains[entity_type]

            if len(domains) == 1:
                # 唯一领域
                domain = next(iter(domains))
                return {
                    "success": True,
                    "domain": domain,
                    "confidence": 1.0,
                    "method": "entity_type",
                }
            # 多个可能的领域
            return {
                "success": True,
                "domain": next(iter(domains)),  # 返回第一个
                "confidence": 1.0 / len(domains),  # 平均分配置信度
                "method": "entity_type",
                "possible_domains": list(domains),
            }

        # 无法通过实体类型识别领域
        return {"success": False, "error": f"未知的实体类型: {entity_type}"}

    def _recognize_by_relations(
        self, entity_id: str, entity_data: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        根据实体关系识别领域

        Args:
            entity_id: 实体ID
            entity_data: 实体数据

        Returns:
            识别结果
        """
        # 获取实体的关系
        relations = self.cross_domain_connector.relation_manager.get_entity_relations(
            entity_id=entity_id, direction="both"
        )

        if not relations:
            return {"success": False, "error": "实体没有关系"}

        # 统计相邻实体的领域
        domain_counts = Counter()

        for relation in relations:
            other_id = relation.target_id if relation.source_id == entity_id else relation.source_id

            # 获取相邻实体的领域
            other_domain = self.cross_domain_connector._identify_entity_domain(other_id)

            if other_domain:
                domain_counts[other_domain.value] += 1

        # 如果没有发现领域，返回失败
        if not domain_counts:
            return {"success": False, "error": "无法从相邻实体识别领域"}

        # 找出最常见的领域
        total_relations = sum(domain_counts.values())
        best_domain, best_count = domain_counts.most_common(1)[0]
        confidence = best_count / total_relations

        return {
            "success": True,
            "domain": best_domain,
            "confidence": confidence,
            "method": "relations",
            "domain_counts": dict(domain_counts),
        }

    def _recognize_by_content(self, entity_id: str, entity_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        根据实体内容识别领域

        使用语义相似度将实体内容与领域特征进行比较。

        Args:
            entity_id: 实体ID
            entity_data: 实体数据

        Returns:
            识别结果
        """
        # 检查向量存储是否可用
        if not self.vector_storage.is_available():
            return {"success": False, "error": "向量存储不可用"}

        # 提取实体内容
        content = self._extract_entity_content(entity_data)

        if not content.strip():
            return {"success": False, "error": "实体内容为空"}

        # 生成嵌入向量
        try:
            entity_embedding = self.vector_storage.generate_embedding(content)
        except Exception as e:
            return {"success": False, "error": f"生成嵌入向量时出错: {e!s}"}

        # 如果没有领域特征，返回失败
        if not self.domain_features:
            return {"success": False, "error": "没有可用的领域特征"}

        # 计算与领域特征的相似度
        domain_similarities = {}

        for domain, features in self.domain_features.items():
            if "embedding" in features:
                similarity = self._calculate_similarity(entity_embedding, features["embedding"])

                domain_similarities[domain] = float(similarity)

        # 如果没有计算出相似度，返回失败
        if not domain_similarities:
            return {"success": False, "error": "无法计算与领域特征的相似度"}

        # 找出最相似的领域
        best_domain = max(domain_similarities.items(), key=lambda x: x[1])

        return {
            "success": True,
            "domain": best_domain[0],
            "confidence": best_domain[1],
            "method": "content",
            "all_similarities": domain_similarities,
        }

    def _recognize_by_classifier(
        self, entity_id: str, entity_data: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        使用分类器识别领域

        Args:
            entity_id: 实体ID
            entity_data: 实体数据

        Returns:
            识别结果
        """
        # 检查分类器是否已训练
        if self.classifier is None:
            return {"success": False, "error": "分类器未训练"}

        # 提取特征
        features = self._extract_entity_features(entity_data)

        if not features:
            return {"success": False, "error": "无法提取实体特征"}

        # 确保特征顺序与训练时一致
        feature_vector = [features.get(name, 0) for name in self.feature_names]

        # 预测领域
        try:
            # 预测概率
            domain_probs = self.classifier.predict_proba([feature_vector])[0]
            domains = self.classifier.classes_

            # 创建领域到概率的映射
            domain_probabilities = {domains[i]: float(prob) for i, prob in enumerate(domain_probs)}

            # 找出最可能的领域
            best_idx = np.argmax(domain_probs)
            best_domain = domains[best_idx]
            best_prob = domain_probs[best_idx]

            return {
                "success": True,
                "domain": best_domain,
                "confidence": float(best_prob),
                "method": "classifier",
                "all_probabilities": domain_probabilities,
            }

        except Exception as e:
            return {"success": False, "error": f"使用分类器预测时出错: {e!s}"}

    def _collect_labeled_entities(self) -> List[Dict[str, Any]]:
        """
        从向量存储收集已标记的实体

        Returns:
            已标记的实体列表
        """
        labeled_entities = []

        try:
            # 查询有领域标记的实体
            for domain in DomainType:
                results = self.vector_storage.search(
                    query="", filter={"domain": domain.value}, n_results=100
                )

                for result in results:
                    # 提取实体数据
                    entity_data = {
                        "id": result.id,
                        "domain": domain.value,
                        "entity_type": result.metadata.get("type"),
                        "content": result.text,
                        "properties": result.metadata.get("properties", {}),
                        "metadata": result.metadata,
                    }

                    labeled_entities.append(entity_data)

            logger.info(f"从向量存储收集了 {len(labeled_entities)} 个已标记实体")

        except Exception as e:
            logger.error(f"从向量存储收集已标记实体时出错: {e}")

        return labeled_entities

    def _extract_features(
        self, domains: Dict[str, List[Dict[str, Any]]]
    ) -> Tuple[List[List[float]], List[str], List[str]]:
        """
        提取特征和标记

        Args:
            domains: 按领域分组的实体列表

        Returns:
            特征矩阵，标记列表，特征名称列表
        """
        # 收集所有实体
        all_entities = []
        for domain_entities in domains.values():
            all_entities.extend(domain_entities)

        # 提取特征
        all_features = {}

        for entity in all_entities:
            entity_features = self._extract_entity_features(entity)

            for feature, value in entity_features.items():
                if feature not in all_features:
                    all_features[feature] = True

        # 创建特征名称列表
        feature_names = sorted(all_features.keys())

        # 创建特征矩阵和标记
        features = []
        labels = []

        for domain, domain_entities in domains.items():
            for entity in domain_entities:
                # 提取特征
                entity_features = self._extract_entity_features(entity)

                # 创建特征向量
                feature_vector = [entity_features.get(name, 0) for name in feature_names]

                # 添加到数据集
                features.append(feature_vector)
                labels.append(domain)

        return features, labels, feature_names

    def _extract_entity_features(self, entity_data: Dict[str, Any]) -> Dict[str, float]:
        """
        提取实体特征

        Args:
            entity_data: 实体数据

        Returns:
            特征字典
        """
        features = {}

        # 实体类型特征
        entity_type = entity_data.get("entity_type")
        if entity_type:
            features[f"type_{entity_type}"] = 1.0

        # 属性特征
        properties = entity_data.get("properties", {})
        for prop_name in properties:
            features[f"has_property_{prop_name}"] = 1.0

        features["property_count"] = len(properties)

        # 关系特征
        relations = entity_data.get("relations", {})
        for rel_name in relations:
            features[f"has_relation_{rel_name}"] = 1.0

        features["relation_count"] = len(relations)

        return features

    def _extract_domain_features(self, entities: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        提取领域特征

        Args:
            entities: 领域实体列表

        Returns:
            领域特征
        """
        features = {
            "entity_count": len(entities),
            "entity_types": Counter(),
            "property_names": Counter(),
            "relation_names": Counter(),
        }

        # 收集内容
        content = []

        for entity in entities:
            # 统计实体类型
            entity_type = entity.get("entity_type")
            if entity_type:
                features["entity_types"][entity_type] += 1

            # 统计属性
            properties = entity.get("properties", {})
            for prop_name in properties:
                features["property_names"][prop_name] += 1

            # 统计关系
            relations = entity.get("relations", {})
            for rel_name in relations:
                features["relation_names"][rel_name] += 1

            # 收集内容
            entity_content = self._extract_entity_content(entity)
            if entity_content:
                content.append(entity_content)

        # 生成领域嵌入向量（通过聚合实体内容）
        if content and self.vector_storage.is_available():
            try:
                # 合并内容
                domain_content = "\n\n".join(content[:10])  # 限制使用前10个实体

                # 生成嵌入向量
                embedding = self.vector_storage.generate_embedding(domain_content)
                features["embedding"] = embedding

            except Exception as e:
                logger.warning(f"生成领域嵌入向量时出错: {e}")

        return features

    def _extract_entity_content(self, entity_data: Dict[str, Any]) -> str:
        """
        提取实体内容

        Args:
            entity_data: 实体数据

        Returns:
            实体内容
        """
        # 优先使用现有内容
        if "content" in entity_data:
            return entity_data["content"]

        # 构建内容
        content_parts = []

        # 添加名称
        if "name" in entity_data:
            content_parts.append(f"Name: {entity_data['name']}")

        # 添加类型
        if "entity_type" in entity_data:
            content_parts.append(f"Type: {entity_data['entity_type']}")

        # 添加属性
        properties = entity_data.get("properties", {})
        if properties:
            prop_parts = [f"{k}: {v}" for k, v in properties.items()]
            content_parts.append("Properties: " + ", ".join(prop_parts))

        # 添加描述
        if "description" in entity_data:
            content_parts.append(f"Description: {entity_data['description']}")

        # 组合内容
        return "\n".join(content_parts)

    def _get_entity_data(self, entity_id: str) -> Optional[Dict[str, Any]]:
        """
        获取实体数据

        Args:
            entity_id: 实体ID

        Returns:
            实体数据
        """
        # 尝试从向量存储获取
        if self.vector_storage.is_available():
            try:
                entity_data = self.vector_storage.get_by_id(entity_id)
                if entity_data:
                    return {
                        "id": entity_id,
                        "entity_type": entity_data.metadata.get("type"),
                        "content": entity_data.text,
                        "properties": entity_data.metadata.get("properties", {}),
                        "metadata": entity_data.metadata,
                    }
            except Exception as e:
                logger.warning(f"从向量存储获取实体 {entity_id} 数据时出错: {e}")

        # 尝试从关系获取
        try:
            # 获取实体关系
            relations = self.cross_domain_connector.relation_manager.get_entity_relations(
                entity_id=entity_id, direction="both"
            )

            if relations:
                # 提取实体类型
                entity_type = None
                for relation in relations:
                    if hasattr(relation, "properties") and "source_type" in relation.properties:
                        entity_type = relation.properties["source_type"]
                        break

                # 创建实体数据
                return {"id": entity_id, "entity_type": entity_type, "relations": relations}
        except Exception as e:
            logger.warning(f"从关系获取实体 {entity_id} 数据时出错: {e}")

        # 无法获取实体数据
        return None

    def _calculate_similarity(self, vec1: np.ndarray, vec2: np.ndarray) -> float:
        """
        计算向量相似度

        Args:
            vec1: 向量1
            vec2: 向量2

        Returns:
            相似度
        """
        # 归一化向量
        vec1_norm = vec1 / np.linalg.norm(vec1)
        vec2_norm = vec2 / np.linalg.norm(vec2)

        # 计算余弦相似度
        return np.dot(vec1_norm, vec2_norm)

    def save_model(self, file_path: str) -> bool:
        """
        保存模型

        Args:
            file_path: 文件路径

        Returns:
            是否成功保存
        """
        if self.classifier is None:
            logger.warning("未训练模型，无法保存")
            return False

        try:
            # 准备保存内容
            model_data = {
                "classifier": self.classifier,
                "feature_names": self.feature_names,
                "entity_type_domains": self.entity_type_domains,
                "domain_features": {
                    k: {kk: vv for kk, vv in v.items() if kk != "embedding"}
                    for k, v in self.domain_features.items()
                },
            }

            # 保存模型
            joblib.dump(model_data, file_path)
            logger.info(f"模型已保存到 {file_path}")
            return True

        except Exception as e:
            logger.error(f"保存模型时出错: {e}")
            return False

    def load_model(self, file_path: str) -> bool:
        """
        加载模型

        Args:
            file_path: 文件路径

        Returns:
            是否成功加载
        """
        try:
            # 加载模型
            model_data = joblib.load(file_path)

            # 恢复模型
            self.classifier = model_data["classifier"]
            self.feature_names = model_data["feature_names"]
            self.entity_type_domains = model_data["entity_type_domains"]
            self.domain_features = model_data["domain_features"]

            # 更新统计信息
            self.stats["model_trained"] = True

            logger.info(f"模型已从 {file_path} 加载")
            return True

        except Exception as e:
            logger.error(f"加载模型时出错: {e}")
            return False

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息
        """
        # 更新统计信息
        if self.classifier:
            self.stats["feature_count"] = len(self.feature_names)
            self.stats["domain_count"] = len(self.domain_features)
            self.stats["entity_type_count"] = len(self.entity_type_domains)

        # 计算运行时间
        uptime = time.time() - self.stats["start_time"]
        self.stats["uptime"] = uptime

        # 计算缓存命中率
        if self.stats["total_recognitions"] > 0:
            self.stats["cache_hit_rate"] = (
                self.stats["cache_hits"] / self.stats["total_recognitions"]
            )
            self.stats["high_confidence_rate"] = (
                self.stats["high_confidence_recognitions"] / self.stats["total_recognitions"]
            )

        return self.stats
