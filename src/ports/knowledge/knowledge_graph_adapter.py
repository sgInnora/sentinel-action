#!/usr/bin/env python3

"""
知识图谱适配器模块
-----------------

为统一分析框架提供知识图谱集成接口，实现分析结果与知识图谱之间的双向数据流动。
"""

import logging
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple, Union

from ...core.analyzers.unified_framework import AnalysisContext, AnalysisType, BaseAnalyzer
from ...knowledge.knowledge_graph.entity_model import Entity, Relationship
from ...knowledge.knowledge_graph_system import KnowledgeGraphSystem


logger = logging.getLogger(__name__)


class KnowledgeGraphAdapter:
    """知识图谱适配器，连接统一分析框架和知识图谱系统"""

    def __init__(self, knowledge_graph_system: Optional[KnowledgeGraphSystem] = None) -> None:
        """
        初始化知识图谱适配器

        Args:
            knowledge_graph_system: 知识图谱系统实例，如果为None则自动创建
        """
        self.kg_system = knowledge_graph_system or KnowledgeGraphSystem()
        self.logger = logging.getLogger(__name__)

    def process_analysis_result(
        self, analysis_result: Dict[str, Any]
    ) -> Tuple[List[Entity], List[Relationship]]:
        """
        处理分析结果，集成到知识图谱

        Args:
            analysis_result: 分析结果字典

        Returns:
            添加的实体和关系元组
        """
        try:
            start_time = time.time()
            self.logger.info("开始处理分析结果，集成到知识图谱")

            # 集成到知识图谱
            entities, relationships = self.kg_system.integrate_from_binary_analysis(analysis_result)

            duration = time.time() - start_time
            self.logger.info(
                f"分析结果处理完成，提取了 {len(entities)} 个实体和 {len(relationships)} 个关系，"
                f"耗时 {duration:.2f} 秒"
            )

            return entities, relationships

        except Exception as e:
            self.logger.error(f"处理分析结果时出错: {e!s}", exc_info=True)
            return [], []

    def enrich_analysis_context(
        self, context: AnalysisContext, entity_types: Optional[List[str]] = None
    ) -> bool:
        """
        使用知识图谱数据丰富分析上下文

        Args:
            context: 分析上下文
            entity_types: 需要查询的实体类型列表

        Returns:
            是否成功丰富上下文
        """
        try:
            file_path = context.file_path
            file_type = context.file_type

            if not entity_types:
                entity_types = ["Binary", "Vulnerability", "SecurityPattern"]

            # 查询与文件相关的知识
            relevant_entities = []

            # 首先尝试按文件路径查找
            for entity_type in entity_types:
                entities = self.kg_system.find_entities(entity_type=entity_type, path=file_path)
                relevant_entities.extend(entities)

            # 如果没有找到，尝试按文件名查找
            if not relevant_entities:
                import os

                filename = os.path.basename(file_path)

                for entity_type in entity_types:
                    entities = self.kg_system.find_entities(entity_type=entity_type, name=filename)
                    relevant_entities.extend(entities)

            # 将找到的知识添加到上下文
            if relevant_entities:
                knowledge_data = {
                    "entities": [entity.to_dict() for entity in relevant_entities],
                    "count": len(relevant_entities),
                    "types": list(set(entity.entity_type for entity in relevant_entities)),
                }

                # 添加到上下文
                if "knowledge" not in context.results:
                    context.results["knowledge"] = {}

                context.results["knowledge"].update({"graph_data": knowledge_data})

                self.logger.info(f"使用 {len(relevant_entities)} 个知识图谱实体丰富了分析上下文")
                return True

            self.logger.info("未找到相关知识图谱数据来丰富分析上下文")
            return False

        except Exception as e:
            self.logger.error(f"丰富分析上下文时出错: {e!s}", exc_info=True)
            return False

    def query_related_findings(
        self,
        binary_hash: Optional[str] = None,
        function_name: Optional[str] = None,
        vulnerability_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        查询相关的安全发现

        Args:
            binary_hash: 二进制文件哈希
            function_name: 函数名称
            vulnerability_type: 漏洞类型

        Returns:
            相关的安全发现列表
        """
        query_conditions = {}

        if binary_hash:
            # 首先找到匹配的二进制文件
            binary_entities = self.kg_system.find_entities(entity_type="Binary", hash=binary_hash)

            if binary_entities:
                binary_id = binary_entities[0].id

                # 查找与该二进制文件关联的安全发现
                related_findings = []

                # 获取二进制文件的邻域
                neighborhood = self.kg_system.get_entity_neighborhood(binary_id, depth=2)

                # 过滤出安全发现节点
                for node in neighborhood.get("nodes", []):
                    if node.get("type") == "SecurityFinding":
                        related_findings.append(node)

                return related_findings

        if function_name:
            # 查找与函数名相关的安全发现
            function_entities = self.kg_system.find_entities(
                entity_type="Function", name=function_name
            )

            if function_entities:
                function_id = function_entities[0].id

                # 获取函数的邻域
                neighborhood = self.kg_system.get_entity_neighborhood(function_id, depth=1)

                # 过滤出安全发现节点
                related_findings = []
                for node in neighborhood.get("nodes", []):
                    if node.get("type") == "SecurityFinding":
                        related_findings.append(node)

                return related_findings

        if vulnerability_type:
            # 直接查询指定类型的安全发现
            vulnerability_entities = self.kg_system.find_entities(
                entity_type="SecurityFinding", vulnerability_type=vulnerability_type
            )

            return [entity.to_dict() for entity in vulnerability_entities]

        # 如果没有提供任何条件，返回空列表
        return []

    def get_security_recommendations(self, analysis_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        基于分析结果获取安全建议

        Args:
            analysis_result: 分析结果

        Returns:
            安全建议列表
        """
        try:
            # 1. 首先处理分析结果，确保相关知识已添加到图谱
            self.process_analysis_result(analysis_result)

            # 2. 提取二进制文件信息
            file_info = analysis_result.get("results", {}).get("file_info", {})
            binary_hash = file_info.get("md5") or file_info.get("sha1") or file_info.get("sha256")

            # 3. 如果有哈希值，查找对应的二进制文件实体
            if binary_hash:
                binary_entities = self.kg_system.find_entities(
                    entity_type="Binary", hash=binary_hash
                )

                if binary_entities:
                    binary_id = binary_entities[0].id

                    # 4. 为该实体生成安全建议
                    recommendations = self.kg_system.generate_security_recommendations(binary_id)
                    return recommendations

            # 5. 如果无法找到特定实体，生成通用建议
            return self.kg_system.generate_security_recommendations()

        except Exception as e:
            self.logger.error(f"获取安全建议时出错: {e!s}", exc_info=True)
            return []

    def visualize_analysis_result(
        self, analysis_result: Dict[str, Any], format: str = "html"
    ) -> str:
        """
        可视化分析结果的知识图谱

        Args:
            analysis_result: 分析结果
            format: 输出格式 (html, react, d3, cytoscape, graphml)

        Returns:
            可视化内容
        """
        try:
            # 1. 处理分析结果
            self.process_analysis_result(analysis_result)

            # 2. 获取可视化数据
            nodes, edges = self.kg_system.get_visualization_data()

            # 3. 生成可视化
            visualization = self.kg_system.generate_visualization(nodes, edges, format)

            return visualization

        except Exception as e:
            self.logger.error(f"可视化分析结果时出错: {e!s}", exc_info=True)
            return f"可视化失败: {e!s}"

    def generate_knowledge_report(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """
        生成知识报告，总结分析结果中提取的知识

        Args:
            analysis_result: 分析结果

        Returns:
            知识报告
        """
        try:
            # 1. 处理分析结果
            entities, relationships = self.process_analysis_result(analysis_result)

            # 2. 统计实体类型分布
            entity_types = {}
            for entity in entities:
                entity_type = entity.entity_type
                if entity_type not in entity_types:
                    entity_types[entity_type] = 0
                entity_types[entity_type] += 1

            # 3. 统计关系类型分布
            relationship_types = {}
            for relationship in relationships:
                rel_type = relationship.relationship_type
                if rel_type not in relationship_types:
                    relationship_types[rel_type] = 0
                relationship_types[rel_type] += 1

            # 4. 获取中心性分析
            centrality = self.kg_system.analyze_entity_centrality()

            # 5. 选择最重要的实体
            important_entities = []
            for entity_id, score in sorted(centrality.items(), key=lambda x: x[1], reverse=True)[
                :5
            ]:
                entity = next((e for e in entities if e.id == entity_id), None)
                if entity:
                    important_entities.append(
                        {
                            "id": entity.id,
                            "name": entity.name,
                            "type": entity.entity_type,
                            "centrality": score,
                        }
                    )

            # 6. 生成社区检测
            communities = self.kg_system.detect_communities()

            # 7. 统计社区分布
            community_stats = {}
            for entity_id, community_id in communities.items():
                if community_id not in community_stats:
                    community_stats[community_id] = 0
                community_stats[community_id] += 1

            # 8. 组装报告
            report = {
                "summary": {
                    "total_entities": len(entities),
                    "total_relationships": len(relationships),
                    "entity_types": entity_types,
                    "relationship_types": relationship_types,
                    "communities_count": len(community_stats),
                },
                "important_entities": important_entities,
                "community_distribution": community_stats,
                "timestamp": time.time(),
            }

            return report

        except Exception as e:
            self.logger.error(f"生成知识报告时出错: {e!s}", exc_info=True)
            return {"error": str(e), "success": False}

    def close(self) -> None:
        """关闭适配器和底层知识图谱系统"""
        try:
            if self.kg_system:
                self.kg_system.close()
        except Exception as e:
            self.logger.error(f"关闭知识图谱系统时出错: {e!s}")


class KnowledgeGraphAnalyzer(BaseAnalyzer):
    """基于知识图谱的分析器，集成到统一分析框架"""

    def __init__(self, adapter: Optional[KnowledgeGraphAdapter] = None) -> None:
        """
        初始化知识图谱分析器

        Args:
            adapter: 知识图谱适配器，如果为None则自动创建
        """
        super().__init__("knowledge_graph_analyzer", "1.0.0")
        self._description = "基于知识图谱的安全分析器"
        self._analysis_types = {
            AnalysisType.BINARY,
            AnalysisType.CRYPTO,
            AnalysisType.COMPREHENSIVE,
        }
        self._supported_file_types = ["binary", "elf", "exe", "dll", "so", "apk"]
        self._priority = 50  # 优先级较高，通常在其他分析之后运行

        self.adapter = adapter or KnowledgeGraphAdapter()

    def analyze(self, context: AnalysisContext) -> Dict[str, Any]:
        """
        基于知识图谱执行分析

        Args:
            context: 分析上下文

        Returns:
            分析结果
        """
        start_time = time.time()
        self.logger.info(f"开始知识图谱分析: {context.file_path}")

        try:
            # 1. 首先尝试从知识图谱中查找相关知识，丰富分析上下文
            self.adapter.enrich_analysis_context(context)

            # 2. 收集其他分析器的结果
            analysis_results = {}
            for analyzer_name, result in context.results.items():
                if analyzer_name != self.name:  # 避免循环引用
                    analysis_results[analyzer_name] = result

            # 3. 合并所有分析结果，创建完整结果集
            merged_results = self._merge_analysis_results(analysis_results)
            merged_results["file_path"] = context.file_path
            merged_results["file_type"] = context.file_type

            # 4. 处理合并后的结果，集成到知识图谱
            entities, relationships = self.adapter.process_analysis_result(merged_results)

            # 5. 生成安全建议
            recommendations = self.adapter.get_security_recommendations(merged_results)

            # 6. 生成知识报告
            knowledge_report = self.adapter.generate_knowledge_report(merged_results)

            # 7. 准备返回结果
            result = {
                "success": True,
                "analyzer": self.name,
                "timestamp": time.time(),
                "duration": time.time() - start_time,
                "knowledge_graph": {
                    "entities_count": len(entities),
                    "relationships_count": len(relationships),
                    "important_entities": knowledge_report.get("important_entities", []),
                    "community_count": knowledge_report.get("summary", {}).get(
                        "communities_count", 0
                    ),
                },
                "security_recommendations": recommendations,
            }

            return result

        except Exception as e:
            self.logger.error(f"知识图谱分析失败: {e!s}", exc_info=True)
            return {
                "success": False,
                "analyzer": self.name,
                "error": str(e),
                "timestamp": time.time(),
                "duration": time.time() - start_time,
            }

    async def analyze_async(self, context: AnalysisContext) -> Dict[str, Any]:
        """
        异步分析实现

        Args:
            context: 分析上下文

        Returns:
            分析结果
        """
        # 知识图谱操作可能是I/O密集型，但当前实现为同步
        # 这里直接调用同步版本
        return self.analyze(context)

    def _merge_analysis_results(self, results: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
        """
        合并多个分析器的结果

        Args:
            results: 分析器名称到结果的映射

        Returns:
            合并后的结果
        """
        merged = {"success": True, "analyzers": list(results.keys()), "results": {}}

        # 遍历所有分析器结果
        for analyzer_name, result in results.items():
            if result.get("success", False):
                # 排除元数据字段
                for key, value in result.items():
                    if key not in ["success", "analyzer", "timestamp", "duration"]:
                        # 合并到结果集
                        if (
                            key in merged["results"]
                            and isinstance(merged["results"][key], dict)
                            and isinstance(value, dict)
                        ):
                            # 如果字典与字典，则合并字典
                            merged["results"][key].update(value)
                        elif (
                            key in merged["results"]
                            and isinstance(merged["results"][key], list)
                            and isinstance(value, list)
                        ):
                            # 如果列表与列表，则扩展列表（去重）
                            existing_items = set(str(item) for item in merged["results"][key])
                            for item in value:
                                if str(item) not in existing_items:
                                    merged["results"][key].append(item)
                        else:
                            # 否则直接替换
                            merged["results"][key] = value

        return merged
