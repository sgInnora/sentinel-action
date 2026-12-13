"""
领域本体映射器模块

提供领域本体之间的映射功能，实现领域之间的知识转换和迁移。
支持基于语义、结构和混合方法的本体映射。
"""

import json
import logging
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np
from sklearn.metrics.pairwise import cosine_similarity

from ..entity_model import EntityModel, EntityType
from ..relation_model import RelationType
from ..vector_storage import VectorStorageManager
from .cross_domain import DomainType


# 配置日志
logger = logging.getLogger(__name__)


@dataclass
class OntologyClass:
    """
    本体类

    表示领域本体中的类定义，包含类的属性、关系和约束。
    """

    class_id: str
    class_name: str
    domain: DomainType
    parent_classes: List[str] = field(default_factory=list)
    properties: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    relations: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    description: str = ""
    synonyms: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def add_property(
        self,
        name: str,
        data_type: str,
        required: bool = False,
        description: str = "",
        default_value: Any = None,
    ) -> None:
        """
        添加属性定义

        Args:
            name: 属性名称
            data_type: 数据类型
            required: 是否必需
            description: 描述
            default_value: 默认值
        """
        self.properties[name] = {
            "data_type": data_type,
            "required": required,
            "description": description,
            "default_value": default_value,
        }

    def add_relation(
        self, name: str, target_class: str, cardinality: str = "many", description: str = ""
    ) -> None:
        """
        添加关系定义

        Args:
            name: 关系名称
            target_class: 目标类ID
            cardinality: 基数（"one", "many"）
            description: 描述
        """
        self.relations[name] = {
            "target_class": target_class,
            "cardinality": cardinality,
            "description": description,
        }

    def add_synonym(self, synonym: str) -> None:
        """
        添加同义词

        Args:
            synonym: 同义词
        """
        if synonym not in self.synonyms:
            self.synonyms.append(synonym)

    def is_subclass_of(self, parent_class_id: str) -> bool:
        """
        判断是否是指定类的子类

        Args:
            parent_class_id: 父类ID

        Returns:
            是否是子类
        """
        return parent_class_id in self.parent_classes

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典表示

        Returns:
            字典表示
        """
        return {
            "class_id": self.class_id,
            "class_name": self.class_name,
            "domain": self.domain.value,
            "parent_classes": self.parent_classes,
            "properties": self.properties,
            "relations": self.relations,
            "description": self.description,
            "synonyms": self.synonyms,
            "metadata": self.metadata,
        }


@dataclass
class DomainOntology:
    """
    领域本体

    表示特定领域的本体定义，包含类、关系和规则。
    """

    domain: DomainType
    name: str
    description: str = ""
    version: str = "1.0"
    classes: Dict[str, OntologyClass] = field(default_factory=dict)
    axioms: List[Dict[str, Any]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def add_class(self, ontology_class: OntologyClass) -> None:
        """
        添加本体类

        Args:
            ontology_class: 本体类对象
        """
        self.classes[ontology_class.class_id] = ontology_class

    def get_class(self, class_id: str) -> Optional[OntologyClass]:
        """
        获取本体类

        Args:
            class_id: 类ID

        Returns:
            本体类对象
        """
        return self.classes.get(class_id)

    def add_axiom(self, axiom_type: str, expression: str, description: str = "") -> None:
        """
        添加公理

        Args:
            axiom_type: 公理类型
            expression: 表达式
            description: 描述
        """
        self.axioms.append(
            {"type": axiom_type, "expression": expression, "description": description}
        )

    def get_class_hierarchy(self) -> Dict[str, List[str]]:
        """
        获取类层次结构

        Returns:
            类层次结构（父类ID -> 子类ID列表）
        """
        hierarchy = defaultdict(list)

        for class_id, onto_class in self.classes.items():
            for parent_id in onto_class.parent_classes:
                hierarchy[parent_id].append(class_id)

        return dict(hierarchy)

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典表示

        Returns:
            字典表示
        """
        return {
            "domain": self.domain.value,
            "name": self.name,
            "description": self.description,
            "version": self.version,
            "classes": {
                class_id: onto_class.to_dict() for class_id, onto_class in self.classes.items()
            },
            "axioms": self.axioms,
            "metadata": self.metadata,
        }


class DomainOntologyMapper:
    """
    领域本体映射器

    提供领域本体之间的映射功能，支持类、属性和关系的映射。
    """

    def __init__(
        self, vector_storage: VectorStorageManager, similarity_threshold: float = 0.7
    ) -> None:
        """
        初始化领域本体映射器

        Args:
            vector_storage: 向量存储管理器
            similarity_threshold: 相似度阈值
        """
        self.vector_storage = vector_storage
        self.similarity_threshold = similarity_threshold
        self.ontologies = {}  # domain -> 本体
        self.mappings = {}  # (source_domain, target_domain) -> 映射
        self.mapping_scores = {}  # (source_domain, target_domain) -> 分数
        self.class_embeddings = {}  # (domain, class_id) -> 向量

        # 统计信息
        self.stats = {
            "ontologies_loaded": 0,
            "mappings_created": 0,
            "total_classes_mapped": 0,
            "total_properties_mapped": 0,
            "total_relations_mapped": 0,
            "start_time": time.time(),
        }

    def register_ontology(self, ontology: DomainOntology) -> None:
        """
        注册领域本体

        Args:
            ontology: 领域本体对象
        """
        domain = ontology.domain
        if domain in self.ontologies:
            logger.warning(f"领域 {domain.value} 的本体已存在，将被覆盖")

        self.ontologies[domain] = ontology

        # 更新统计信息
        self.stats["ontologies_loaded"] += 1

        # 生成类嵌入向量
        if self.vector_storage.is_available():
            self._generate_class_embeddings(ontology)

        logger.info(f"已注册领域 {domain.value} 的本体，包含 {len(ontology.classes)} 个类")

    def _generate_class_embeddings(self, ontology: DomainOntology) -> None:
        """
        生成类嵌入向量

        为本体中的每个类生成嵌入向量表示。

        Args:
            ontology: 领域本体对象
        """
        domain = ontology.domain

        for class_id, onto_class in ontology.classes.items():
            # 构建类描述
            class_description = (
                f"{onto_class.class_name}: {onto_class.description}. "
                f"同义词: {', '.join(onto_class.synonyms)}. "
                f"属性: {', '.join(onto_class.properties.keys())}. "
                f"关系: {', '.join(onto_class.relations.keys())}."
            )

            try:
                # 生成嵌入向量
                embedding = self.vector_storage.generate_embedding(class_description)

                # 存储嵌入向量
                self.class_embeddings[(domain, class_id)] = embedding
            except Exception as e:
                logger.warning(f"生成类 {class_id} 的嵌入向量时出错: {e}")

    def create_mapping(
        self,
        source_domain: Union[DomainType, str],
        target_domain: Union[DomainType, str],
        method: str = "semantic",
        manual_mappings: Dict[str, Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        创建领域间映射

        支持多种映射方法：
        - semantic: 基于语义相似性的自动映射
        - structure: 基于结构相似性的映射
        - hybrid: 结合语义和结构的混合映射
        - manual: 手动指定的映射

        Args:
            source_domain: 源领域
            target_domain: 目标领域
            method: 映射方法
            manual_mappings: 手动指定的映射

        Returns:
            映射结果
        """
        # 转换领域类型
        if isinstance(source_domain, str):
            source_domain = DomainType(source_domain)
        if isinstance(target_domain, str):
            target_domain = DomainType(target_domain)

        # 检查本体是否存在
        if source_domain not in self.ontologies:
            return {"error": f"源领域 {source_domain.value} 的本体不存在"}
        if target_domain not in self.ontologies:
            return {"error": f"目标领域 {target_domain.value} 的本体不存在"}

        # 获取本体
        source_ontology = self.ontologies[source_domain]
        target_ontology = self.ontologies[target_domain]

        # 创建映射
        mapping_key = (source_domain, target_domain)
        mapping = {
            "source_domain": source_domain.value,
            "target_domain": target_domain.value,
            "method": method,
            "created_at": time.time(),
            "class_mappings": {},
            "property_mappings": {},
            "relation_mappings": {},
        }

        # 根据方法创建映射
        if method == "semantic":
            self._create_semantic_mapping(source_ontology, target_ontology, mapping)
        elif method == "structure":
            self._create_structure_mapping(source_ontology, target_ontology, mapping)
        elif method == "hybrid":
            self._create_hybrid_mapping(source_ontology, target_ontology, mapping)
        elif method == "manual":
            if not manual_mappings:
                return {"error": "使用手动映射方法时需要提供manual_mappings参数"}
            self._apply_manual_mapping(source_ontology, target_ontology, manual_mappings, mapping)
        else:
            return {"error": f"不支持的映射方法: {method}"}

        # 存储映射
        self.mappings[mapping_key] = mapping

        # 计算映射分数
        score = self._calculate_mapping_score(mapping)
        self.mapping_scores[mapping_key] = score
        mapping["score"] = score

        # 更新统计信息
        self.stats["mappings_created"] += 1
        self.stats["total_classes_mapped"] += len(mapping["class_mappings"])
        self.stats["total_properties_mapped"] += len(mapping["property_mappings"])
        self.stats["total_relations_mapped"] += len(mapping["relation_mappings"])

        logger.info(
            f"创建了从 {source_domain.value} 到 {target_domain.value} 的映射，"
            f"包含 {len(mapping['class_mappings'])} 个类映射"
        )

        return mapping

    def _create_semantic_mapping(
        self,
        source_ontology: DomainOntology,
        target_ontology: DomainOntology,
        mapping: Dict[str, Any],
    ) -> None:
        """
        创建基于语义相似性的映射

        Args:
            source_ontology: 源本体
            target_ontology: 目标本体
            mapping: 映射结果
        """
        # 检查向量存储是否可用
        if not self.vector_storage.is_available():
            logger.warning("向量存储不可用，无法创建基于语义的映射")
            mapping["error"] = "向量存储不可用，无法创建基于语义的映射"
            return

        # 映射类
        class_mappings = {}

        for source_class_id, source_class in source_ontology.classes.items():
            best_target_id = None
            best_similarity = 0

            source_key = (source_ontology.domain, source_class_id)
            source_embedding = self.class_embeddings.get(source_key)

            if source_embedding is None:
                continue

            # 计算与所有目标类的相似度
            for target_class_id, target_class in target_ontology.classes.items():
                target_key = (target_ontology.domain, target_class_id)
                target_embedding = self.class_embeddings.get(target_key)

                if target_embedding is None:
                    continue

                # 计算相似度
                similarity = cosine_similarity(
                    source_embedding.reshape(1, -1), target_embedding.reshape(1, -1)
                )[0][0]

                # 更新最佳匹配
                if similarity > best_similarity and similarity >= self.similarity_threshold:
                    best_similarity = similarity
                    best_target_id = target_class_id

            # 添加映射
            if best_target_id:
                class_mappings[source_class_id] = {
                    "target_class_id": best_target_id,
                    "confidence": float(best_similarity),
                    "method": "semantic",
                }

        # 映射属性
        property_mappings = {}

        for source_class_id, mapping_info in class_mappings.items():
            target_class_id = mapping_info["target_class_id"]
            source_class = source_ontology.classes[source_class_id]
            target_class = target_ontology.classes[target_class_id]

            # 遍历源类的属性
            for source_prop, source_prop_info in source_class.properties.items():
                best_target_prop = None
                best_similarity = 0

                # 计算与目标类属性的相似度
                for target_prop, target_prop_info in target_class.properties.items():
                    # 简单启发式：检查名称和类型
                    name_similarity = self._text_similarity(source_prop, target_prop)
                    type_similarity = (
                        1.0
                        if source_prop_info["data_type"] == target_prop_info["data_type"]
                        else 0.5
                    )

                    # 综合相似度
                    similarity = 0.7 * name_similarity + 0.3 * type_similarity

                    # 更新最佳匹配
                    if similarity > best_similarity and similarity >= self.similarity_threshold:
                        best_similarity = similarity
                        best_target_prop = target_prop

                # 添加映射
                if best_target_prop:
                    property_key = f"{source_class_id}.{source_prop}"
                    property_mappings[property_key] = {
                        "target_property": f"{target_class_id}.{best_target_prop}",
                        "confidence": float(best_similarity),
                        "method": "semantic",
                    }

        # 映射关系
        relation_mappings = {}

        for source_class_id, mapping_info in class_mappings.items():
            source_class = source_ontology.classes[source_class_id]

            # 遍历源类的关系
            for source_rel, source_rel_info in source_class.relations.items():
                # 获取关系目标类的映射
                source_target_class = source_rel_info["target_class"]
                if source_target_class not in class_mappings:
                    continue

                mapped_target_class = class_mappings[source_target_class]["target_class_id"]

                # 在目标类中查找类似关系
                target_class_id = mapping_info["target_class_id"]
                target_class = target_ontology.classes[target_class_id]

                best_target_rel = None
                best_similarity = 0

                for target_rel, target_rel_info in target_class.relations.items():
                    # 检查目标类是否匹配
                    if target_rel_info["target_class"] != mapped_target_class:
                        continue

                    # 计算相似度
                    similarity = self._text_similarity(source_rel, target_rel)

                    # 更新最佳匹配
                    if similarity > best_similarity and similarity >= self.similarity_threshold:
                        best_similarity = similarity
                        best_target_rel = target_rel

                # 添加映射
                if best_target_rel:
                    relation_key = f"{source_class_id}.{source_rel}"
                    relation_mappings[relation_key] = {
                        "target_relation": f"{target_class_id}.{best_target_rel}",
                        "confidence": float(best_similarity),
                        "method": "semantic",
                        "bidirectional": False,  # 默认为单向
                    }

        # 更新映射
        mapping["class_mappings"] = class_mappings
        mapping["property_mappings"] = property_mappings
        mapping["relation_mappings"] = relation_mappings

    def _create_structure_mapping(
        self,
        source_ontology: DomainOntology,
        target_ontology: DomainOntology,
        mapping: Dict[str, Any],
    ) -> None:
        """
        创建基于结构相似性的映射

        基于类的层次结构、关系和属性结构进行映射。

        Args:
            source_ontology: 源本体
            target_ontology: 目标本体
            mapping: 映射结果
        """
        # 构建结构特征
        source_features = self._extract_structural_features(source_ontology)
        target_features = self._extract_structural_features(target_ontology)

        # 映射类
        class_mappings = {}

        for source_class_id, src_feats in source_features.items():
            best_target_id = None
            best_similarity = 0

            # 计算与所有目标类的结构相似度
            for target_class_id, tgt_feats in target_features.items():
                # 计算相似度
                hierarchy_sim = self._compare_hierarchy_features(
                    src_feats["hierarchy"], tgt_feats["hierarchy"]
                )
                property_sim = self._compare_property_features(
                    src_feats["properties"], tgt_feats["properties"]
                )
                relation_sim = self._compare_relation_features(
                    src_feats["relations"], tgt_feats["relations"]
                )

                # 加权相似度
                similarity = 0.4 * hierarchy_sim + 0.3 * property_sim + 0.3 * relation_sim

                # 更新最佳匹配
                if similarity > best_similarity and similarity >= self.similarity_threshold:
                    best_similarity = similarity
                    best_target_id = target_class_id

            # 添加映射
            if best_target_id:
                class_mappings[source_class_id] = {
                    "target_class_id": best_target_id,
                    "confidence": float(best_similarity),
                    "method": "structure",
                }

        # 基于类映射映射属性和关系
        property_mappings = {}
        relation_mappings = {}

        for source_class_id, mapping_info in class_mappings.items():
            target_class_id = mapping_info["target_class_id"]
            source_class = source_ontology.classes[source_class_id]
            target_class = target_ontology.classes[target_class_id]

            # 映射属性（基于位置和类型）
            source_props = list(source_class.properties.items())
            target_props = list(target_class.properties.items())

            # 排序属性（按名称）
            source_props.sort(key=lambda x: x[0])
            target_props.sort(key=lambda x: x[0])

            for i, (source_prop, source_info) in enumerate(source_props):
                if i < len(target_props):
                    target_prop, target_info = target_props[i]

                    # 简单匹配：位置和类型
                    if source_info["data_type"] == target_info["data_type"]:
                        property_key = f"{source_class_id}.{source_prop}"
                        property_mappings[property_key] = {
                            "target_property": f"{target_class_id}.{target_prop}",
                            "confidence": 0.7,  # 基于位置和类型的固定置信度
                            "method": "structure",
                        }

            # 映射关系（基于目标类映射）
            for source_rel, source_info in source_class.relations.items():
                source_target = source_info["target_class"]

                # 检查目标类是否有映射
                if source_target in class_mappings:
                    mapped_target = class_mappings[source_target]["target_class_id"]

                    # 查找匹配的目标关系
                    for target_rel, target_info in target_class.relations.items():
                        if target_info["target_class"] == mapped_target:
                            relation_key = f"{source_class_id}.{source_rel}"
                            relation_mappings[relation_key] = {
                                "target_relation": f"{target_class_id}.{target_rel}",
                                "confidence": 0.8,  # 基于目标类匹配的固定置信度
                                "method": "structure",
                            }
                            break

        # 更新映射
        mapping["class_mappings"] = class_mappings
        mapping["property_mappings"] = property_mappings
        mapping["relation_mappings"] = relation_mappings

    def _create_hybrid_mapping(
        self,
        source_ontology: DomainOntology,
        target_ontology: DomainOntology,
        mapping: Dict[str, Any],
    ) -> None:
        """
        创建混合映射

        结合语义和结构特征进行映射。

        Args:
            source_ontology: 源本体
            target_ontology: 目标本体
            mapping: 映射结果
        """
        # 创建语义映射
        semantic_mapping = {
            "source_domain": source_ontology.domain.value,
            "target_domain": target_ontology.domain.value,
            "method": "semantic",
            "class_mappings": {},
            "property_mappings": {},
            "relation_mappings": {},
        }
        self._create_semantic_mapping(source_ontology, target_ontology, semantic_mapping)

        # 创建结构映射
        structure_mapping = {
            "source_domain": source_ontology.domain.value,
            "target_domain": target_ontology.domain.value,
            "method": "structure",
            "class_mappings": {},
            "property_mappings": {},
            "relation_mappings": {},
        }
        self._create_structure_mapping(source_ontology, target_ontology, structure_mapping)

        # 合并映射
        class_mappings = {}
        property_mappings = {}
        relation_mappings = {}

        # 合并类映射
        sem_class_mappings = semantic_mapping.get("class_mappings", {})
        str_class_mappings = structure_mapping.get("class_mappings", {})

        for source_class_id in set(sem_class_mappings) | set(str_class_mappings):
            sem_mapping = sem_class_mappings.get(source_class_id)
            str_mapping = str_class_mappings.get(source_class_id)

            if sem_mapping and str_mapping:
                # 两种方法都有映射
                sem_target = sem_mapping["target_class_id"]
                str_target = str_mapping["target_class_id"]

                if sem_target == str_target:
                    # 目标一致，取高置信度
                    confidence = max(sem_mapping["confidence"], str_mapping["confidence"])
                    class_mappings[source_class_id] = {
                        "target_class_id": sem_target,
                        "confidence": confidence,
                        "method": "hybrid",
                    }
                else:
                    # 目标不一致，取高置信度
                    if sem_mapping["confidence"] >= str_mapping["confidence"]:
                        class_mappings[source_class_id] = {
                            "target_class_id": sem_target,
                            "confidence": sem_mapping["confidence"],
                            "method": "hybrid_semantic",
                        }
                    else:
                        class_mappings[source_class_id] = {
                            "target_class_id": str_target,
                            "confidence": str_mapping["confidence"],
                            "method": "hybrid_structure",
                        }
            elif sem_mapping:
                # 只有语义映射
                class_mappings[source_class_id] = {
                    "target_class_id": sem_mapping["target_class_id"],
                    "confidence": sem_mapping["confidence"],
                    "method": "semantic",
                }
            elif str_mapping:
                # 只有结构映射
                class_mappings[source_class_id] = {
                    "target_class_id": str_mapping["target_class_id"],
                    "confidence": str_mapping["confidence"],
                    "method": "structure",
                }

        # 合并属性映射（简单合并，偏好语义映射）
        sem_prop_mappings = semantic_mapping.get("property_mappings", {})
        str_prop_mappings = structure_mapping.get("property_mappings", {})

        for prop_key in set(sem_prop_mappings) | set(str_prop_mappings):
            if prop_key in sem_prop_mappings:
                property_mappings[prop_key] = sem_prop_mappings[prop_key]
            else:
                property_mappings[prop_key] = str_prop_mappings[prop_key]

        # 合并关系映射（简单合并，偏好语义映射）
        sem_rel_mappings = semantic_mapping.get("relation_mappings", {})
        str_rel_mappings = structure_mapping.get("relation_mappings", {})

        for rel_key in set(sem_rel_mappings) | set(str_rel_mappings):
            if rel_key in sem_rel_mappings:
                relation_mappings[rel_key] = sem_rel_mappings[rel_key]
            else:
                relation_mappings[rel_key] = str_rel_mappings[rel_key]

        # 更新映射
        mapping["class_mappings"] = class_mappings
        mapping["property_mappings"] = property_mappings
        mapping["relation_mappings"] = relation_mappings
        mapping["method"] = "hybrid"

    def _apply_manual_mapping(
        self,
        source_ontology: DomainOntology,
        target_ontology: DomainOntology,
        manual_mappings: Dict[str, Dict[str, Any]],
        mapping: Dict[str, Any],
    ) -> None:
        """
        应用手动映射

        Args:
            source_ontology: 源本体
            target_ontology: 目标本体
            manual_mappings: 手动映射
            mapping: 映射结果
        """
        # 验证手动映射
        class_mappings = manual_mappings.get("class_mappings", {})
        property_mappings = manual_mappings.get("property_mappings", {})
        relation_mappings = manual_mappings.get("relation_mappings", {})

        # 验证类映射
        valid_class_mappings = {}
        for source_id, target_info in class_mappings.items():
            # 检查源类是否存在
            if source_id not in source_ontology.classes:
                logger.warning(f"源本体中不存在类 {source_id}，跳过映射")
                continue

            # 获取目标类ID
            if isinstance(target_info, str):
                target_id = target_info
                confidence = 1.0
            else:
                target_id = target_info.get("target_class_id")
                confidence = target_info.get("confidence", 1.0)

            # 检查目标类是否存在
            if target_id not in target_ontology.classes:
                logger.warning(f"目标本体中不存在类 {target_id}，跳过映射")
                continue

            # 添加到有效映射
            valid_class_mappings[source_id] = {
                "target_class_id": target_id,
                "confidence": confidence,
                "method": "manual",
            }

        # 验证属性映射
        valid_property_mappings = {}
        for prop_key, target_info in property_mappings.items():
            # 解析属性键（格式：class_id.property）
            parts = prop_key.split(".")
            if len(parts) != 2:
                logger.warning(f"属性键 {prop_key} 格式无效，跳过映射")
                continue

            source_class_id, source_prop = parts

            # 检查源类和属性是否存在
            if source_class_id not in source_ontology.classes:
                logger.warning(f"源本体中不存在类 {source_class_id}，跳过映射")
                continue

            source_class = source_ontology.classes[source_class_id]
            if source_prop not in source_class.properties:
                logger.warning(f"源类 {source_class_id} 中不存在属性 {source_prop}，跳过映射")
                continue

            # 获取目标属性
            if isinstance(target_info, str):
                target_prop_key = target_info
                confidence = 1.0
            else:
                target_prop_key = target_info.get("target_property")
                confidence = target_info.get("confidence", 1.0)

            # 解析目标属性键
            target_parts = target_prop_key.split(".")
            if len(target_parts) != 2:
                logger.warning(f"目标属性键 {target_prop_key} 格式无效，跳过映射")
                continue

            target_class_id, target_prop = target_parts

            # 检查目标类和属性是否存在
            if target_class_id not in target_ontology.classes:
                logger.warning(f"目标本体中不存在类 {target_class_id}，跳过映射")
                continue

            target_class = target_ontology.classes[target_class_id]
            if target_prop not in target_class.properties:
                logger.warning(f"目标类 {target_class_id} 中不存在属性 {target_prop}，跳过映射")
                continue

            # 添加到有效映射
            valid_property_mappings[prop_key] = {
                "target_property": target_prop_key,
                "confidence": confidence,
                "method": "manual",
            }

        # 验证关系映射
        valid_relation_mappings = {}
        for rel_key, target_info in relation_mappings.items():
            # 解析关系键（格式：class_id.relation）
            parts = rel_key.split(".")
            if len(parts) != 2:
                logger.warning(f"关系键 {rel_key} 格式无效，跳过映射")
                continue

            source_class_id, source_rel = parts

            # 检查源类和关系是否存在
            if source_class_id not in source_ontology.classes:
                logger.warning(f"源本体中不存在类 {source_class_id}，跳过映射")
                continue

            source_class = source_ontology.classes[source_class_id]
            if source_rel not in source_class.relations:
                logger.warning(f"源类 {source_class_id} 中不存在关系 {source_rel}，跳过映射")
                continue

            # 获取目标关系
            if isinstance(target_info, str):
                target_rel_key = target_info
                confidence = 1.0
                bidirectional = False
            else:
                target_rel_key = target_info.get("target_relation")
                confidence = target_info.get("confidence", 1.0)
                bidirectional = target_info.get("bidirectional", False)

            # 解析目标关系键
            target_parts = target_rel_key.split(".")
            if len(target_parts) != 2:
                logger.warning(f"目标关系键 {target_rel_key} 格式无效，跳过映射")
                continue

            target_class_id, target_rel = target_parts

            # 检查目标类和关系是否存在
            if target_class_id not in target_ontology.classes:
                logger.warning(f"目标本体中不存在类 {target_class_id}，跳过映射")
                continue

            target_class = target_ontology.classes[target_class_id]
            if target_rel not in target_class.relations:
                logger.warning(f"目标类 {target_class_id} 中不存在关系 {target_rel}，跳过映射")
                continue

            # 添加到有效映射
            valid_relation_mappings[rel_key] = {
                "target_relation": target_rel_key,
                "confidence": confidence,
                "method": "manual",
                "bidirectional": bidirectional,
            }

        # 更新映射
        mapping["class_mappings"] = valid_class_mappings
        mapping["property_mappings"] = valid_property_mappings
        mapping["relation_mappings"] = valid_relation_mappings

    def _extract_structural_features(self, ontology: DomainOntology) -> Dict[str, Dict[str, Any]]:
        """
        提取本体结构特征

        Args:
            ontology: 本体对象

        Returns:
            类结构特征
        """
        features = {}

        # 获取类层次结构
        hierarchy = ontology.get_class_hierarchy()

        for class_id, onto_class in ontology.classes.items():
            # 提取特征
            class_features = {
                # 层次特征
                "hierarchy": {
                    "depth": self._calculate_class_depth(class_id, hierarchy),
                    "parents": onto_class.parent_classes,
                    "children": hierarchy.get(class_id, []),
                    "is_leaf": class_id not in hierarchy or not hierarchy[class_id],
                },
                # 属性特征
                "properties": {
                    "count": len(onto_class.properties),
                    "types": [prop["data_type"] for prop in onto_class.properties.values()],
                    "required_count": sum(
                        1 for prop in onto_class.properties.values() if prop["required"]
                    ),
                },
                # 关系特征
                "relations": {
                    "count": len(onto_class.relations),
                    "targets": [rel["target_class"] for rel in onto_class.relations.values()],
                    "cardinalities": [rel["cardinality"] for rel in onto_class.relations.values()],
                },
            }

            features[class_id] = class_features

        return features

    def _calculate_class_depth(self, class_id: str, hierarchy: Dict[str, List[str]]) -> int:
        """
        计算类在层次结构中的深度

        Args:
            class_id: 类ID
            hierarchy: 类层次结构

        Returns:
            深度
        """
        # 创建反向映射（子类 -> 父类）
        child_to_parents = {}
        for parent, children in hierarchy.items():
            for child in children:
                if child not in child_to_parents:
                    child_to_parents[child] = []
                child_to_parents[child].append(parent)

        # 计算深度
        depth = 0
        current = class_id

        while current in child_to_parents and child_to_parents[current]:
            depth += 1
            current = child_to_parents[current][0]  # 简化：只取第一个父类

        return depth

    def _compare_hierarchy_features(
        self, source_features: Dict[str, Any], target_features: Dict[str, Any]
    ) -> float:
        """
        比较层次结构特征

        Args:
            source_features: 源特征
            target_features: 目标特征

        Returns:
            相似度
        """
        # 深度相似度
        depth_diff = abs(source_features["depth"] - target_features["depth"])
        depth_sim = 1.0 / (1.0 + depth_diff)

        # 叶节点相似度
        leaf_sim = 1.0 if source_features["is_leaf"] == target_features["is_leaf"] else 0.5

        # 子节点数相似度
        source_children = len(source_features["children"])
        target_children = len(target_features["children"])
        children_diff = abs(source_children - target_children)
        children_sim = 1.0 / (1.0 + children_diff)

        # 加权合并
        similarity = 0.4 * depth_sim + 0.3 * leaf_sim + 0.3 * children_sim

        return similarity

    def _compare_property_features(
        self, source_features: Dict[str, Any], target_features: Dict[str, Any]
    ) -> float:
        """
        比较属性特征

        Args:
            source_features: 源特征
            target_features: 目标特征

        Returns:
            相似度
        """
        # 属性数量相似度
        count_diff = abs(source_features["count"] - target_features["count"])
        count_sim = 1.0 / (1.0 + count_diff)

        # 必需属性数量相似度
        required_diff = abs(source_features["required_count"] - target_features["required_count"])
        required_sim = 1.0 / (1.0 + required_diff)

        # 类型分布相似度
        source_types = Counter(source_features["types"])
        target_types = Counter(target_features["types"])

        # 计算类型交集
        common_types = set(source_types.keys()) & set(target_types.keys())
        type_sim = len(common_types) / max(
            1, len(set(source_types.keys()) | set(target_types.keys()))
        )

        # 加权合并
        similarity = 0.3 * count_sim + 0.3 * required_sim + 0.4 * type_sim

        return similarity

    def _compare_relation_features(
        self, source_features: Dict[str, Any], target_features: Dict[str, Any]
    ) -> float:
        """
        比较关系特征

        Args:
            source_features: 源特征
            target_features: 目标特征

        Returns:
            相似度
        """
        # 关系数量相似度
        count_diff = abs(source_features["count"] - target_features["count"])
        count_sim = 1.0 / (1.0 + count_diff)

        # 基数分布相似度
        source_cards = Counter(source_features["cardinalities"])
        target_cards = Counter(target_features["cardinalities"])

        # 计算基数交集
        common_cards = set(source_cards.keys()) & set(target_cards.keys())
        card_sim = len(common_cards) / max(
            1, len(set(source_cards.keys()) | set(target_cards.keys()))
        )

        # 简单相似度
        similarity = 0.6 * count_sim + 0.4 * card_sim

        return similarity

    def _calculate_mapping_score(self, mapping: Dict[str, Any]) -> float:
        """
        计算映射分数

        Args:
            mapping: 映射结果

        Returns:
            分数
        """
        # 提取映射
        class_mappings = mapping.get("class_mappings", {})
        property_mappings = mapping.get("property_mappings", {})
        relation_mappings = mapping.get("relation_mappings", {})

        # 类映射分数
        class_confidences = [m["confidence"] for m in class_mappings.values()]
        class_score = sum(class_confidences) / max(1, len(class_confidences))

        # 属性映射分数
        prop_confidences = [m["confidence"] for m in property_mappings.values()]
        prop_score = sum(prop_confidences) / max(1, len(prop_confidences))

        # 关系映射分数
        rel_confidences = [m["confidence"] for m in relation_mappings.values()]
        rel_score = sum(rel_confidences) / max(1, len(rel_confidences))

        # 覆盖率（类映射占源类总数的比例）
        source_domain = mapping["source_domain"]
        source_ontology = self.ontologies.get(DomainType(source_domain))

        if source_ontology:
            coverage = len(class_mappings) / max(1, len(source_ontology.classes))
        else:
            coverage = 0.0

        # 加权合并
        score = 0.4 * class_score + 0.2 * prop_score + 0.2 * rel_score + 0.2 * coverage

        return score

    def _text_similarity(self, text1: str, text2: str) -> float:
        """
        计算文本相似度

        Args:
            text1: 文本1
            text2: 文本2

        Returns:
            相似度
        """
        # 简化实现：基于字符重叠
        if not text1 or not text2:
            return 0.0

        text1 = text1.lower()
        text2 = text2.lower()

        # 检查完全匹配
        if text1 == text2:
            return 1.0

        # 检查包含关系
        if text1 in text2 or text2 in text1:
            return 0.8

        # 计算Jaccard相似度
        set1 = set(text1)
        set2 = set(text2)

        intersection = len(set1 & set2)
        union = len(set1 | set2)

        return intersection / union

    def apply_mapping(
        self,
        source_domain: Union[DomainType, str],
        target_domain: Union[DomainType, str],
        entity_data: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """
        应用映射转换实体数据

        将源领域的实体数据转换为目标领域的实体数据。

        Args:
            source_domain: 源领域
            target_domain: 目标领域
            entity_data: 实体数据

        Returns:
            转换后的实体数据
        """
        # 转换领域类型
        if isinstance(source_domain, str):
            source_domain = DomainType(source_domain)
        if isinstance(target_domain, str):
            target_domain = DomainType(target_domain)

        # 获取映射
        mapping_key = (source_domain, target_domain)
        if mapping_key not in self.mappings:
            logger.warning(f"未找到从 {source_domain.value} 到 {target_domain.value} 的映射")
            return None

        mapping = self.mappings[mapping_key]

        # 提取实体类型
        entity_type = entity_data.get("entity_type")
        if not entity_type:
            logger.warning("实体数据缺少entity_type字段")
            return None

        # 检查类映射
        if entity_type not in mapping["class_mappings"]:
            logger.warning(f"未找到类型 {entity_type} 的映射")
            return None

        target_type = mapping["class_mappings"][entity_type]["target_class_id"]

        # 创建目标实体
        target_entity = {
            "entity_type": target_type,
            "properties": {},
            "relations": {},
            "metadata": {
                "source_domain": source_domain.value,
                "source_type": entity_type,
                "mapping_confidence": mapping["class_mappings"][entity_type]["confidence"],
                "mapped_at": time.time(),
            },
        }

        # 复制ID
        if "id" in entity_data:
            target_entity["id"] = entity_data["id"]

        # 映射属性
        source_properties = entity_data.get("properties", {})

        for prop_name, prop_value in source_properties.items():
            prop_key = f"{entity_type}.{prop_name}"

            if prop_key in mapping["property_mappings"]:
                # 获取目标属性
                target_prop = mapping["property_mappings"][prop_key]["target_property"]
                target_prop_name = target_prop.split(".")[1]

                # 添加到目标实体
                target_entity["properties"][target_prop_name] = prop_value

        # 映射关系
        source_relations = entity_data.get("relations", {})

        for rel_name, rel_values in source_relations.items():
            rel_key = f"{entity_type}.{rel_name}"

            if rel_key in mapping["relation_mappings"]:
                # 获取目标关系
                target_rel = mapping["relation_mappings"][rel_key]["target_relation"]
                target_rel_name = target_rel.split(".")[1]

                # 添加到目标实体
                target_entity["relations"][target_rel_name] = rel_values

        return target_entity

    def get_mapping(
        self, source_domain: Union[DomainType, str], target_domain: Union[DomainType, str]
    ) -> Optional[Dict[str, Any]]:
        """
        获取映射

        Args:
            source_domain: 源领域
            target_domain: 目标领域

        Returns:
            映射结果
        """
        # 转换领域类型
        if isinstance(source_domain, str):
            source_domain = DomainType(source_domain)
        if isinstance(target_domain, str):
            target_domain = DomainType(target_domain)

        # 获取映射
        mapping_key = (source_domain, target_domain)
        return self.mappings.get(mapping_key)

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息
        """
        # 更新统计信息
        self.stats["ontology_count"] = len(self.ontologies)
        self.stats["mapping_count"] = len(self.mappings)

        # 计算运行时间
        uptime = time.time() - self.stats["start_time"]
        self.stats["uptime"] = uptime

        # 计算平均映射分数
        if self.mapping_scores:
            self.stats["avg_mapping_score"] = sum(self.mapping_scores.values()) / len(
                self.mapping_scores
            )

        return self.stats
