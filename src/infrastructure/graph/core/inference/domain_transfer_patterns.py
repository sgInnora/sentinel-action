"""
跨领域知识转移模式模块

为CrossDomainConnector增强跨领域知识连接和迁移能力，提供高级的领域迁移模式识别和
知识转移优化功能，支持知识图谱中不同领域之间的知识推理和融合。
"""

import logging
import time
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..entity_model import EntityModel, EntityType
from ..relation_model import RelationType
from ..vector_storage import SearchResult, VectorStorageManager
from .cross_domain import CrossDomainConnector, DomainType
from .inference_engine import InferenceResult


# 配置日志
logger = logging.getLogger(__name__)


class DomainTransferPattern:
    """
    领域转移模式类

    表示两个领域之间的知识迁移模式，包括实体映射、关系转换和迁移规则。
    """

    def __init__(
        self,
        source_domain: DomainType,
        target_domain: DomainType,
        pattern_type: str,
        pattern_name: str,
        confidence: float,
        description: str = "",
        metadata: Dict[str, Any] = None,
    ):
        """
        初始化领域转移模式

        Args:
            source_domain: 源领域
            target_domain: 目标领域
            pattern_type: 模式类型
            pattern_name: 模式名称
            confidence: 置信度
            description: 模式描述
            metadata: 元数据
        """
        self.source_domain = source_domain
        self.target_domain = target_domain
        self.pattern_type = pattern_type
        self.pattern_name = pattern_name
        self.confidence = confidence
        self.description = description
        self.metadata = metadata or {}
        self.entity_mappings = {}  # 实体类型映射
        self.relation_mappings = {}  # 关系类型映射
        self.attribute_mappings = {}  # 属性映射
        self.examples = []  # 模式实例示例
        self.created_at = time.time()

    def add_entity_mapping(
        self, source_type: str, target_types: List[str], weight: float = 1.0
    ) -> None:
        """
        添加实体类型映射

        Args:
            source_type: 源实体类型
            target_types: 目标实体类型列表
            weight: 映射权重
        """
        self.entity_mappings[source_type] = {"target_types": target_types, "weight": weight}

    def add_relation_mapping(self, source_type: str, target_type: str, weight: float = 1.0) -> None:
        """
        添加关系类型映射

        Args:
            source_type: 源关系类型
            target_type: 目标关系类型
            weight: 映射权重
        """
        self.relation_mappings[source_type] = {"target_type": target_type, "weight": weight}

    def add_attribute_mapping(
        self, source_attr: str, target_attr: str, transform_func: Callable = None
    ) -> None:
        """
        添加属性映射

        Args:
            source_attr: 源属性名
            target_attr: 目标属性名
            transform_func: 转换函数
        """
        self.attribute_mappings[source_attr] = {
            "target_attr": target_attr,
            "transform_func": transform_func,
        }

    def add_example(self, example: Dict[str, Any]) -> None:
        """
        添加模式实例示例

        Args:
            example: 实例示例
        """
        self.examples.append(example)

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典表示

        Returns:
            字典表示
        """
        return {
            "source_domain": self.source_domain.value,
            "target_domain": self.target_domain.value,
            "pattern_type": self.pattern_type,
            "pattern_name": self.pattern_name,
            "confidence": self.confidence,
            "description": self.description,
            "entity_mappings": self.entity_mappings,
            "relation_mappings": self.relation_mappings,
            "attribute_mappings": {
                k: {"target_attr": v["target_attr"]} for k, v in self.attribute_mappings.items()
            },
            "examples": self.examples[:5],  # 限制示例数量
            "metadata": self.metadata,
            "created_at": self.created_at,
        }


class DomainTransferPatternMiner:
    """
    领域转移模式挖掘器

    分析知识图谱数据，发现和提取领域间的知识转移模式，并支持基于这些模式进行知识迁移。
    """

    def __init__(
        self,
        cross_domain_connector: CrossDomainConnector,
        min_confidence: float = 0.6,
        min_support: int = 5,
        max_patterns: int = 100,
    ):
        """
        初始化领域转移模式挖掘器

        Args:
            cross_domain_connector: 跨领域连接器
            min_confidence: 最小置信度
            min_support: 最小支持度（出现次数）
            max_patterns: 最大模式数
        """
        self.cross_domain_connector = cross_domain_connector
        self.min_confidence = min_confidence
        self.min_support = min_support
        self.max_patterns = max_patterns
        self.patterns = {}  # 域对 -> 模式列表

        # 访问内部组件
        self.relation_manager = cross_domain_connector.relation_manager
        self.graph_query = cross_domain_connector.graph_query
        self.vector_storage = cross_domain_connector.vector_storage

        # 统计数据
        self.stats = {
            "patterns_discovered": 0,
            "patterns_applied": 0,
            "successful_transfers": 0,
            "total_processing_time": 0.0,
        }

    def discover_patterns(
        self, source_domain: Union[DomainType, str], target_domain: Union[DomainType, str]
    ) -> List[DomainTransferPattern]:
        """
        发现领域转移模式

        分析两个领域之间的连接，发现频繁出现的实体映射、关系转换和属性映射模式。

        Args:
            source_domain: 源领域
            target_domain: 目标领域

        Returns:
            领域转移模式列表
        """
        start_time = time.time()

        # 转换领域类型
        if isinstance(source_domain, str):
            source_domain = DomainType(source_domain)
        if isinstance(target_domain, str):
            target_domain = DomainType(target_domain)

        # 检查缓存
        domain_pair = (source_domain.value, target_domain.value)
        if domain_pair in self.patterns:
            return self.patterns[domain_pair]

        # 获取领域连接模式
        transfer_data = self.cross_domain_connector.find_domain_transfer_patterns(
            source_domain, target_domain, self.min_confidence
        )

        if "error" in transfer_data:
            logger.warning(f"发现领域转移模式时出错: {transfer_data['error']}")
            return []

        # 提取模式
        patterns = []

        # 1. 从预定义的领域连接中提取模式
        predefined_connections = transfer_data.get("predefined_connections", [])
        for conn in predefined_connections:
            pattern = DomainTransferPattern(
                source_domain=source_domain,
                target_domain=target_domain,
                pattern_type="predefined",
                pattern_name=f"预定义连接: {conn.get('relation_type', 'unknown')}",
                confidence=conn.get("confidence", 0.7),
                description=conn.get("description", "预定义的领域连接模式"),
                metadata={"source": "predefined"},
            )

            # 添加实体映射
            entity_mappings = conn.get("mapping_rules", {}).get("entity_mappings", {})
            for src_type, tgt_types in entity_mappings.items():
                pattern.add_entity_mapping(
                    src_type, tgt_types if isinstance(tgt_types, list) else [tgt_types]
                )

            # 添加关系映射
            relation_mappings = conn.get("mapping_rules", {}).get("relation_mappings", {})
            for src_type, tgt_type in relation_mappings.items():
                pattern.add_relation_mapping(src_type, tgt_type)

            patterns.append(pattern)

        # 2. 从频繁模式中提取模式
        frequent_patterns = transfer_data.get("frequent_patterns", {})

        # 实体类型模式
        entity_patterns = frequent_patterns.get("entity_type_patterns", {})
        for pattern_key, count in entity_patterns.items():
            if count < self.min_support:
                continue

            if "->" in pattern_key:
                src_type, tgt_type = pattern_key.split("->")

                pattern = DomainTransferPattern(
                    source_domain=source_domain,
                    target_domain=target_domain,
                    pattern_type="entity_mapping",
                    pattern_name=f"实体映射: {src_type} -> {tgt_type}",
                    confidence=min(0.5 + (count / 20), 0.95),  # 根据出现次数调整置信度
                    description=f"从{source_domain.value}领域的{src_type}类型到{target_domain.value}领域的{tgt_type}类型的映射模式",
                    metadata={"support": count, "source": "discovered"},
                )

                pattern.add_entity_mapping(src_type, [tgt_type])
                patterns.append(pattern)

        # 关系类型模式
        relation_patterns = frequent_patterns.get("relation_type_patterns", {})
        rel_mapping_pattern = None

        # 收集频繁关系类型
        if relation_patterns:
            rel_mapping_pattern = DomainTransferPattern(
                source_domain=source_domain,
                target_domain=target_domain,
                pattern_type="relation_mapping",
                pattern_name="关系类型映射模式",
                confidence=0.75,
                description=f"从{source_domain.value}领域到{target_domain.value}领域的关系类型映射模式",
                metadata={"source": "discovered"},
            )

            for rel_type, count in relation_patterns.items():
                if count < self.min_support:
                    continue

                # 添加到映射模式
                # 这里简化处理，假设关系类型可以直接映射
                # 实际应用中可能需要更复杂的映射逻辑
                rel_mapping_pattern.add_relation_mapping(rel_type, rel_type)
                rel_mapping_pattern.metadata[f"support_{rel_type}"] = count

            if rel_mapping_pattern.relation_mappings:
                patterns.append(rel_mapping_pattern)

        # 3. 从实体对齐中提取模式
        entity_alignments = transfer_data.get("entity_alignments", [])
        alignment_groups = {}  # 按类型分组

        for alignment in entity_alignments:
            source_id = alignment.get("source_id")
            target_id = alignment.get("target_id")
            confidence = alignment.get("confidence", 0.0)

            if confidence < self.min_confidence:
                continue

            # 获取实体类型（简化处理，实际情况可能需要查询实体存储）
            source_type = "unknown"
            target_type = "unknown"

            # 尝试从关系中获取实体类型
            source_relations = self.relation_manager.get_entity_relations(
                source_id, direction="both"
            )
            target_relations = self.relation_manager.get_entity_relations(
                target_id, direction="both"
            )

            for relation in source_relations:
                if hasattr(relation, "properties") and "source_type" in relation.properties:
                    source_type = relation.properties["source_type"]
                    break

            for relation in target_relations:
                if hasattr(relation, "properties") and "source_type" in relation.properties:
                    target_type = relation.properties["source_type"]
                    break

            # 按类型对创建分组
            key = f"{source_type}->{target_type}"
            if key not in alignment_groups:
                alignment_groups[key] = []

            alignment_groups[key].append(
                {"source_id": source_id, "target_id": target_id, "confidence": confidence}
            )

        # 从分组中创建模式
        for key, alignments in alignment_groups.items():
            if len(alignments) < self.min_support:
                continue

            src_type, tgt_type = key.split("->")

            pattern = DomainTransferPattern(
                source_domain=source_domain,
                target_domain=target_domain,
                pattern_type="entity_alignment",
                pattern_name=f"实体对齐: {src_type} <-> {tgt_type}",
                confidence=sum(a["confidence"] for a in alignments) / len(alignments),
                description=f"基于实体对齐的{source_domain.value}领域{src_type}类型与{target_domain.value}领域{tgt_type}类型的映射",
                metadata={"support": len(alignments), "source": "alignment"},
            )

            pattern.add_entity_mapping(src_type, [tgt_type])

            # 添加示例
            for alignment in alignments[:5]:  # 最多5个示例
                pattern.add_example(alignment)

            patterns.append(pattern)

        # 4. 从关系转换规则中提取模式
        relation_rules = transfer_data.get("relation_transformation_rules", {})
        direct_mappings = relation_rules.get("direct_mappings", {})

        if direct_mappings:
            rule_pattern = DomainTransferPattern(
                source_domain=source_domain,
                target_domain=target_domain,
                pattern_type="relation_transformation",
                pattern_name="关系转换规则",
                confidence=0.8,
                description=f"从{source_domain.value}领域到{target_domain.value}领域的关系转换规则",
                metadata={"source": "transformation_rules"},
            )

            for src_rel, tgt_rel in direct_mappings.items():
                rule_pattern.add_relation_mapping(src_rel, tgt_rel)

            # 添加示例
            examples = relation_rules.get("transformation_examples", [])
            for example in examples[:5]:
                rule_pattern.add_example(example)

            patterns.append(rule_pattern)

        # 5. 从知识转移建议中提取元数据
        suggestions = transfer_data.get("knowledge_transfer_suggestions", [])
        if suggestions:
            for pattern in patterns:
                pattern.metadata["suggestions"] = [
                    {
                        "type": s.get("type"),
                        "description": s.get("description"),
                        "priority": s.get("priority"),
                    }
                    for s in suggestions[:3]  # 最多3个建议
                ]

        # 缓存结果
        self.patterns[domain_pair] = patterns

        # 更新统计数据
        self.stats["patterns_discovered"] += len(patterns)
        self.stats["total_processing_time"] += time.time() - start_time

        return patterns

    def apply_pattern(
        self, pattern: DomainTransferPattern, source_entity_id: str
    ) -> Dict[str, Any]:
        """
        应用转移模式

        将转移模式应用于源实体，生成目标领域的知识。

        Args:
            pattern: 转移模式
            source_entity_id: 源实体ID

        Returns:
            转移结果
        """
        start_time = time.time()

        # 获取源实体的领域
        source_domain = self.cross_domain_connector._identify_entity_domain(source_entity_id)
        if not source_domain or source_domain != pattern.source_domain:
            return {
                "error": f"实体 {source_entity_id} 不属于模式的源领域 {pattern.source_domain.value}"
            }

        # 获取实体信息
        entity_content = self.cross_domain_connector._get_entity_content(source_entity_id)
        if not entity_content:
            return {"error": f"无法获取实体 {source_entity_id} 的内容"}

        # 获取实体关系
        entity_relations = self.relation_manager.get_entity_relations(
            source_entity_id, direction="outgoing"
        )

        # 应用转移模式
        transfer_results = []

        # 根据实体关系应用转移
        for relation in entity_relations:
            rel_type = relation.relationship_type.value

            # 检查是否有关系映射
            if rel_type not in pattern.relation_mappings:
                continue

            target_rel_mapping = pattern.relation_mappings[rel_type]
            target_rel_type = target_rel_mapping["target_type"]
            transfer_weight = target_rel_mapping.get("weight", 1.0)

            # 目标实体
            target_entity_id = relation.target_id

            # 计算转移置信度
            transfer_confidence = (
                relation.confidence * transfer_weight * pattern.confidence
                if hasattr(relation, "confidence")
                else 0.7 * transfer_weight * pattern.confidence
            )

            # 创建转移结果
            transfer_result = {
                "source_entity": source_entity_id,
                "target_entity": target_entity_id,
                "source_relation": rel_type,
                "target_relation": target_rel_type,
                "confidence": transfer_confidence,
                "pattern_id": f"{pattern.pattern_type}:{pattern.pattern_name}",
                "created": False,
            }

            # 尝试创建关系
            if transfer_confidence >= self.min_confidence:
                try:
                    # 使用跨领域连接器创建关系
                    new_relation = self.cross_domain_connector.create_domain_connection(
                        source_id=source_entity_id,
                        target_id=target_entity_id,
                        relation_type=target_rel_type,
                        confidence=transfer_confidence,
                    )

                    if new_relation:
                        transfer_result["created"] = True
                        transfer_result["relation_id"] = new_relation.get("relation_id")
                        self.stats["successful_transfers"] += 1
                except Exception as e:
                    logger.error(f"应用转移模式创建关系时出错: {e}")
                    transfer_result["error"] = str(e)

            transfer_results.append(transfer_result)

        # 更新统计数据
        self.stats["patterns_applied"] += 1
        self.stats["total_processing_time"] += time.time() - start_time

        return {
            "pattern": pattern.to_dict(),
            "source_entity_id": source_entity_id,
            "transfer_results": transfer_results,
            "successful_transfers": sum(1 for r in transfer_results if r.get("created", False)),
            "processing_time": time.time() - start_time,
        }

    def discover_and_apply(
        self,
        source_domain: Union[DomainType, str],
        target_domain: Union[DomainType, str],
        source_entity_ids: List[str],
    ) -> Dict[str, Any]:
        """
        发现模式并应用

        发现领域转移模式并应用于提供的源实体。

        Args:
            source_domain: 源领域
            target_domain: 目标领域
            source_entity_ids: 源实体ID列表

        Returns:
            转移结果
        """
        start_time = time.time()

        # 发现模式
        patterns = self.discover_patterns(source_domain, target_domain)

        if not patterns:
            return {"error": f"未找到从 {source_domain} 到 {target_domain} 的转移模式"}

        # 对每个实体应用所有模式
        all_results = []

        for entity_id in source_entity_ids:
            entity_results = []

            for pattern in patterns:
                result = self.apply_pattern(pattern, entity_id)
                if "error" not in result:
                    entity_results.append(result)

            if entity_results:
                all_results.append(
                    {
                        "entity_id": entity_id,
                        "transfer_results": entity_results,
                        "pattern_count": len(entity_results),
                        "successful_transfers": sum(
                            r["successful_transfers"] for r in entity_results
                        ),
                    }
                )

        return {
            "source_domain": (
                source_domain.value if isinstance(source_domain, DomainType) else source_domain
            ),
            "target_domain": (
                target_domain.value if isinstance(target_domain, DomainType) else target_domain
            ),
            "pattern_count": len(patterns),
            "entity_count": len(source_entity_ids),
            "transfer_results": all_results,
            "successful_entities": sum(
                1 for r in all_results if r.get("successful_transfers", 0) > 0
            ),
            "processing_time": time.time() - start_time,
        }

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息
        """
        stats = self.stats.copy()

        # 添加模式统计
        stats["pattern_count"] = sum(len(patterns) for patterns in self.patterns.values())
        stats["domain_pair_count"] = len(self.patterns)

        # 计算平均处理时间
        if stats["patterns_discovered"] > 0:
            stats["avg_discovery_time"] = (
                stats["total_processing_time"] / stats["patterns_discovered"]
            )

        if stats["patterns_applied"] > 0:
            stats["avg_application_time"] = (
                stats["total_processing_time"] / stats["patterns_applied"]
            )
            stats["success_rate"] = stats["successful_transfers"] / stats["patterns_applied"]

        return stats


class DomainKnowledgeTransfer:
    """
    领域知识转移

    提供跨领域知识迁移功能，支持自动发现和应用转移模式，优化知识迁移效果。
    """

    def __init__(
        self,
        cross_domain_connector: CrossDomainConnector,
        min_confidence: float = 0.65,
        max_candidates: int = 50,
    ):
        """
        初始化领域知识转移

        Args:
            cross_domain_connector: 跨领域连接器
            min_confidence: 最小置信度
            max_candidates: 最大候选实体数
        """
        self.cross_domain_connector = cross_domain_connector
        self.min_confidence = min_confidence
        self.max_candidates = max_candidates

        # 创建模式挖掘器
        self.pattern_miner = DomainTransferPatternMiner(
            cross_domain_connector=cross_domain_connector, min_confidence=min_confidence
        )

        # 访问内部组件
        self.relation_manager = cross_domain_connector.relation_manager
        self.graph_query = cross_domain_connector.graph_query
        self.vector_storage = cross_domain_connector.vector_storage

        # 统计数据
        self.stats = {
            "total_transfers": 0,
            "successful_transfers": 0,
            "total_entities_analyzed": 0,
            "total_processing_time": 0.0,
        }

    def transfer_knowledge(
        self,
        source_domain: Union[DomainType, str],
        target_domain: Union[DomainType, str],
        entity_ids: List[str] = None,
        auto_discover: bool = True,
        auto_create: bool = False,
    ) -> Dict[str, Any]:
        """
        跨领域知识迁移

        执行从源领域到目标领域的知识迁移，可以指定源实体或自动发现合适的源实体。

        Args:
            source_domain: 源领域
            target_domain: 目标领域
            entity_ids: 源实体ID列表，为空则自动发现
            auto_discover: 是否自动发现源实体
            auto_create: 是否自动创建新关系

        Returns:
            迁移结果
        """
        start_time = time.time()

        # 转换领域类型
        if isinstance(source_domain, str):
            source_domain = DomainType(source_domain)
        if isinstance(target_domain, str):
            target_domain = DomainType(target_domain)

        # 如果未指定实体，自动发现候选实体
        if not entity_ids and auto_discover:
            entity_ids = self._discover_candidate_entities(source_domain, target_domain)

            if not entity_ids:
                return {
                    "error": f"无法找到适合从 {source_domain.value} 迁移到 {target_domain.value} 的实体"
                }

        # 限制实体数量
        if len(entity_ids) > self.max_candidates:
            entity_ids = entity_ids[: self.max_candidates]

        # 使用跨领域连接器进行知识迁移
        transfer_result = self.cross_domain_connector.transfer_domain_knowledge(
            source_domain=source_domain,
            target_domain=target_domain,
            entity_ids=entity_ids,
            min_confidence=self.min_confidence,
            auto_create=auto_create,
        )

        # 增强转移结果
        if "error" not in transfer_result:
            # 分析转移效果
            transfer_result["effectiveness"] = self._analyze_transfer_effectiveness(transfer_result)

            # 提供优化建议
            transfer_result["optimization_suggestions"] = self._generate_optimization_suggestions(
                transfer_result, source_domain, target_domain
            )

            # 更新统计数据
            self.stats["total_transfers"] += 1
            self.stats["total_entities_analyzed"] += len(entity_ids)
            self.stats["successful_transfers"] += transfer_result.get("created_relation_count", 0)

        self.stats["total_processing_time"] += time.time() - start_time
        transfer_result["processing_time"] = time.time() - start_time

        return transfer_result

    def transfer_knowledge_with_patterns(
        self,
        source_domain: Union[DomainType, str],
        target_domain: Union[DomainType, str],
        entity_ids: List[str] = None,
        auto_discover: bool = True,
    ) -> Dict[str, Any]:
        """
        使用模式的知识迁移

        使用领域转移模式执行知识迁移，提供更精确的迁移效果。

        Args:
            source_domain: 源领域
            target_domain: 目标领域
            entity_ids: 源实体ID列表，为空则自动发现
            auto_discover: 是否自动发现源实体

        Returns:
            迁移结果
        """
        start_time = time.time()

        # 如果未指定实体，自动发现候选实体
        if not entity_ids and auto_discover:
            entity_ids = self._discover_candidate_entities(source_domain, target_domain)

            if not entity_ids:
                return {
                    "error": f"无法找到适合从 {source_domain.value} 迁移到 {target_domain.value} 的实体"
                }

        # 限制实体数量
        if len(entity_ids) > self.max_candidates:
            entity_ids = entity_ids[: self.max_candidates]

        # 使用模式挖掘器实现知识迁移
        transfer_result = self.pattern_miner.discover_and_apply(
            source_domain=source_domain, target_domain=target_domain, source_entity_ids=entity_ids
        )

        # 更新统计数据
        if "error" not in transfer_result:
            self.stats["total_transfers"] += 1
            self.stats["total_entities_analyzed"] += len(entity_ids)
            self.stats["successful_transfers"] += transfer_result.get("successful_entities", 0)

        self.stats["total_processing_time"] += time.time() - start_time
        transfer_result["processing_time"] = time.time() - start_time

        return transfer_result

    def _discover_candidate_entities(
        self, source_domain: DomainType, target_domain: DomainType
    ) -> List[str]:
        """
        发现候选实体

        自动发现适合知识迁移的源实体。

        Args:
            source_domain: 源领域
            target_domain: 目标领域

        Returns:
            实体ID列表
        """
        # 使用跨领域连接器的方法
        entity_ids = self.cross_domain_connector._select_transferable_entities(
            source_domain.value, target_domain.value, self.min_confidence
        )

        # 增强搜索 - 使用向量搜索找出最具代表性的实体
        if self.vector_storage.is_available() and entity_ids:
            try:
                # 构建更高级的查询
                query = f"领域迁移 {source_domain.value} 到 {target_domain.value} 的核心实体"

                # 在源领域中搜索
                enhanced_results = self.vector_storage.search(
                    query=query,
                    filter={"domain": source_domain.value},
                    n_results=min(20, self.max_candidates),
                )

                # 提取实体ID
                enhanced_ids = [
                    result.id for result in enhanced_results if result.score >= self.min_confidence
                ]

                # 合并结果
                if enhanced_ids:
                    # 确保增强的结果优先
                    combined_ids = enhanced_ids + [
                        id for id in entity_ids if id not in enhanced_ids
                    ]
                    entity_ids = combined_ids[: self.max_candidates]

            except Exception as e:
                logger.warning(f"增强候选实体发现时出错: {e}")

        return entity_ids

    def _analyze_transfer_effectiveness(self, transfer_result: Dict[str, Any]) -> Dict[str, Any]:
        """
        分析转移效果

        分析知识迁移的效果，包括成功率、覆盖率和质量。

        Args:
            transfer_result: 迁移结果

        Returns:
            效果分析
        """
        # 提取关键指标
        entity_count = transfer_result.get("entity_count", 0)
        transferred_count = transfer_result.get("transferred_count", 0)
        created_count = transfer_result.get("created_relation_count", 0)
        failed_count = len(transfer_result.get("failed_transfers", []))

        # 计算效果指标
        success_rate = created_count / entity_count if entity_count > 0 else 0
        coverage_rate = transferred_count / entity_count if entity_count > 0 else 0
        failure_rate = failed_count / entity_count if entity_count > 0 else 0

        # 质量评估
        quality_level = "高"
        quality_score = 0.9

        if success_rate < 0.3:
            quality_level = "低"
            quality_score = 0.3
        elif success_rate < 0.7:
            quality_level = "中"
            quality_score = 0.6

        # 返回结果
        return {
            "success_rate": success_rate,
            "coverage_rate": coverage_rate,
            "failure_rate": failure_rate,
            "quality_level": quality_level,
            "quality_score": quality_score,
            "overall_score": (success_rate * 0.5 + coverage_rate * 0.3 + quality_score * 0.2),
        }

    def _generate_optimization_suggestions(
        self, transfer_result: Dict[str, Any], source_domain: DomainType, target_domain: DomainType
    ) -> List[Dict[str, Any]]:
        """
        生成优化建议

        基于迁移结果生成优化建议。

        Args:
            transfer_result: 迁移结果
            source_domain: 源领域
            target_domain: 目标领域

        Returns:
            优化建议列表
        """
        suggestions = []

        # 提取效果分析
        effectiveness = transfer_result.get("effectiveness", {})
        success_rate = effectiveness.get("success_rate", 0)
        coverage_rate = effectiveness.get("coverage_rate", 0)
        quality_score = effectiveness.get("quality_score", 0)

        # 建议1：基于成功率
        if success_rate < 0.3:
            suggestions.append(
                {
                    "type": "improve_success_rate",
                    "description": f"提高从 {source_domain.value} 到 {target_domain.value} 的迁移成功率",
                    "priority": "high",
                    "details": "考虑调整迁移规则和映射关系，增加实体类型映射，降低最小置信度阈值等方法。",
                }
            )

        # 建议2：基于覆盖率
        if coverage_rate < 0.5:
            suggestions.append(
                {
                    "type": "improve_coverage",
                    "description": f"扩大从 {source_domain.value} 到 {target_domain.value} 的迁移覆盖范围",
                    "priority": "medium",
                    "details": "尝试添加更多关系类型映射，增加实体选择范围，使用更多迁移模式等方法。",
                }
            )

        # 建议3：基于质量
        if quality_score < 0.6:
            suggestions.append(
                {
                    "type": "improve_quality",
                    "description": f"提高从 {source_domain.value} 到 {target_domain.value} 的迁移质量",
                    "priority": "medium",
                    "details": "优化关系映射规则，提高实体选择准确性，使用模式挖掘器进行迁移，增加人工验证环节等方法。",
                }
            )

        # 建议4：基于模式
        patterns = self.pattern_miner.discover_patterns(source_domain, target_domain)
        if not patterns:
            suggestions.append(
                {
                    "type": "discover_patterns",
                    "description": f"发现从 {source_domain.value} 到 {target_domain.value} 的迁移模式",
                    "priority": "high",
                    "details": "使用模式挖掘器分析现有连接，发现潜在迁移模式，并应用于后续迁移中。",
                }
            )
        elif len(patterns) < 3:
            suggestions.append(
                {
                    "type": "enrich_patterns",
                    "description": f"丰富从 {source_domain.value} 到 {target_domain.value} 的迁移模式",
                    "priority": "medium",
                    "details": "增加更多的实体和关系映射规则，分析更多的实例数据，优化现有模式。",
                }
            )

        # 添加特定领域的建议
        self._add_domain_specific_suggestions(suggestions, source_domain, target_domain)

        return suggestions

    def _add_domain_specific_suggestions(
        self,
        suggestions: List[Dict[str, Any]],
        source_domain: DomainType,
        target_domain: DomainType,
    ) -> None:
        """
        添加特定领域的建议

        根据领域特性添加特定的优化建议。

        Args:
            suggestions: 建议列表
            source_domain: 源领域
            target_domain: 目标领域
        """
        # 安全 -> 代码领域
        if source_domain == DomainType.SECURITY and target_domain == DomainType.CODE:
            suggestions.append(
                {
                    "type": "security_code_mapping",
                    "description": "优化安全漏洞到代码组件的映射",
                    "priority": "high",
                    "details": "创建更精确的CVE到函数级别的映射，改进漏洞类型与代码模式的关联，添加安全缓解措施映射。",
                }
            )

        # 代码 -> Web3领域
        elif source_domain == DomainType.CODE and target_domain == DomainType.WEB3:
            suggestions.append(
                {
                    "type": "code_web3_patterns",
                    "description": "增强代码模式到Web3合约模式的映射",
                    "priority": "medium",
                    "details": "分析EVM字节码与源代码的对应关系，建立函数签名映射，优化智能合约设计模式识别。",
                }
            )

        # Web3 -> 安全领域
        elif source_domain == DomainType.WEB3 and target_domain == DomainType.SECURITY:
            suggestions.append(
                {
                    "type": "web3_security_analysis",
                    "description": "增强Web3合约安全漏洞映射",
                    "priority": "high",
                    "details": "创建合约漏洞模式库，建立标准漏洞分类与Web3特有漏洞的映射，优化交易异常检测。",
                }
            )

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息
        """
        stats = self.stats.copy()

        # 合并模式挖掘器的统计
        pattern_stats = self.pattern_miner.get_stats()
        stats["patterns"] = pattern_stats

        # 计算整体成功率
        if stats["total_transfers"] > 0:
            stats["overall_success_rate"] = stats["successful_transfers"] / stats["total_transfers"]

        # 计算平均处理时间
        if stats["total_transfers"] > 0:
            stats["avg_transfer_time"] = stats["total_processing_time"] / stats["total_transfers"]

        return stats
