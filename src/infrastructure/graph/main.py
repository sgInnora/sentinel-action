#!/usr/bin/env python3
"""
Innora-Sentinel 知识图谱推理引擎

提供完整的知识图谱推理引擎功能，包括关系推理、规则推理、不确定性推理和跨领域知识连接。
可以作为独立模块运行，也可以集成到Innora-Sentinel平台中。
"""

import argparse
import json
import logging
import os
import sys
from typing import Any, Dict, List, Optional


# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[logging.StreamHandler(sys.stdout), logging.FileHandler("knowledge_graph.log")],
)

logger = logging.getLogger(__name__)

# 导入知识图谱模块
from src.infrastructure.graph.core.entity_model import EntityModel, EntityType
from src.infrastructure.graph.core.graph_query import GraphQuery
from src.infrastructure.graph.core.inference.cross_domain import CrossDomainConnector, DomainType

# 导入推理引擎模块
from src.infrastructure.graph.core.inference.inference_engine import (
    InferenceEngine,
    InferenceResult,
)
from src.infrastructure.graph.core.inference.relation_inference import RelationInferenceEngine
from src.infrastructure.graph.core.inference.rule_engine import Rule, RuleEngine, RuleType
from src.infrastructure.graph.core.inference.uncertainty import UncertaintyHandler
from src.infrastructure.graph.core.relation_manager import (
    RelationManager,
    RelationQuery,
    RelationStorage,
)
from src.infrastructure.graph.core.relation_model import RelationModel, RelationType
from src.infrastructure.graph.core.vector_storage import VectorStorageManager


def load_config(config_path: str) -> Dict[str, Any]:
    """
    加载配置文件

    Args:
        config_path: 配置文件路径

    Returns:
        配置字典
    """
    try:
        with open(config_path, encoding="utf-8") as f:
            config = json.load(f)

        logger.info(f"从 {config_path} 加载配置")
        return config
    except Exception as e:
        logger.error(f"加载配置文件时出错: {e}")
        return {}


def create_knowledge_engine(config: Dict[str, Any]) -> InferenceEngine:
    """
    创建知识推理引擎

    Args:
        config: 配置字典

    Returns:
        推理引擎实例
    """
    # 创建关系管理器
    relation_config = config.get("relation_manager", {})
    storage_type_str = relation_config.get("storage_type", "memory")
    storage_path = relation_config.get("storage_path", "./data/relations")
    graph_db_config = relation_config.get("graph_db_config", {})

    # 确定存储类型
    storage_type = RelationStorage.MEMORY
    if storage_type_str == "json":
        storage_type = RelationStorage.JSON
    elif storage_type_str == "graph_db":
        storage_type = RelationStorage.GRAPH_DB

    # 创建关系管理器
    relation_manager = RelationManager(
        storage_type=storage_type, storage_path=storage_path, graph_db_config=graph_db_config
    )

    # 创建向量存储管理器
    vector_config = config.get("vector_storage", {})
    vector_storage = VectorStorageManager(config=vector_config)

    # 创建图查询
    graph_query = GraphQuery(relation_manager=relation_manager, vector_storage=vector_storage)

    # 创建推理引擎
    inference_engine = InferenceEngine(
        relation_manager=relation_manager,
        graph_query=graph_query,
        vector_storage=vector_storage,
        config=config.get("inference_engine", {}),
    )

    logger.info("知识推理引擎创建完成")
    return inference_engine


def run_inference_example(engine: InferenceEngine) -> None:
    """
    运行推理示例

    Args:
        engine: 推理引擎
    """
    # 创建示例实体和关系
    logger.info("创建示例实体和关系...")

    # 创建关系
    vulnerability = RelationModel.create(
        relation_type=RelationType.AFFECTS,
        source_id="vuln-001",
        target_id="component-001",
        description="漏洞001影响组件001",
        confidence=0.9,
        affected_version="1.0.0",
    )

    mitigation = RelationModel.create(
        relation_type=RelationType.MITIGATES,
        source_id="patch-001",
        target_id="vuln-001",
        description="补丁001缓解漏洞001",
        confidence=0.95,
        patch_version="1.0.1",
    )

    component_dependency = RelationModel.create(
        relation_type=RelationType.DEPENDS_ON,
        source_id="component-001",
        target_id="component-002",
        description="组件001依赖组件002",
        confidence=0.8,
    )

    function_call = RelationModel.create(
        relation_type=RelationType.CALLS,
        source_id="function-001",
        target_id="function-002",
        description="函数001调用函数002",
        confidence=0.9,
    )

    # 添加关系
    relation_manager = engine.relation_manager
    relation_manager.add_relation(vulnerability)
    relation_manager.add_relation(mitigation)
    relation_manager.add_relation(component_dependency)
    relation_manager.add_relation(function_call)

    # 运行关系推理
    logger.info("运行关系推理...")
    relation_results = engine.infer_new_relations("vuln-001")

    logger.info(f"关系推理结果数量: {len(relation_results)}")
    for i, result in enumerate(relation_results):
        logger.info(f"  结果 {i + 1}:")
        logger.info(f"    置信度: {result.confidence}")
        logger.info(f"    推理类型: {result.inference_type}")
        logger.info(f"    证据数量: {len(result.evidence)}")

    # 运行规则推理
    logger.info("运行规则推理...")
    rule_results = engine.apply_rules("component-001")

    logger.info(f"规则推理结果数量: {len(rule_results)}")
    for i, result in enumerate(rule_results):
        logger.info(f"  结果 {i + 1}:")
        logger.info(f"    置信度: {result.confidence}")
        logger.info(f"    推理类型: {result.inference_type}")
        logger.info(f"    证据数量: {len(result.evidence)}")

    # 运行跨领域连接查找
    logger.info("运行跨领域连接查找...")
    cross_domain_result = engine.find_cross_domain_connections("vuln-001")

    logger.info("跨领域连接结果:")
    logger.info(f"  置信度: {cross_domain_result.confidence}")
    logger.info(f"  推理类型: {cross_domain_result.inference_type}")
    connection_count = 0
    if isinstance(cross_domain_result.conclusion, dict):
        connection_count = cross_domain_result.conclusion.get("connection_count", 0)
    logger.info(f"  连接数量: {connection_count}")


def main() -> None:
    """主函数"""
    # 解析命令行参数
    parser = argparse.ArgumentParser(description="Innora-Sentinel 知识图谱推理引擎")
    parser.add_argument("--config", default="config.json", help="配置文件路径")
    parser.add_argument("--run-example", action="store_true", help="运行推理示例")
    parser.add_argument("--infer-relations", metavar="ENTITY_ID", help="对指定实体推理关系")
    parser.add_argument("--apply-rules", metavar="ENTITY_ID", help="对指定实体应用规则")
    parser.add_argument("--find-connections", metavar="ENTITY_ID", help="查找指定实体的跨领域连接")
    args = parser.parse_args()

    # 加载配置
    config = load_config(args.config)

    # 创建推理引擎
    engine = create_knowledge_engine(config)

    # 运行推理
    if args.run_example:
        # 运行示例
        run_inference_example(engine)

    elif args.infer_relations:
        # 对指定实体推理关系
        entity_id = args.infer_relations
        logger.info(f"对实体 {entity_id} 推理关系...")
        results = engine.infer_new_relations(entity_id)

        logger.info(f"推理结果数量: {len(results)}")
        for i, result in enumerate(results):
            logger.info(f"  结果 {i + 1}:")
            logger.info(f"    置信度: {result.confidence}")
            logger.info(f"    推理类型: {result.inference_type}")
            logger.info(f"    证据数量: {len(result.evidence)}")

    elif args.apply_rules:
        # 对指定实体应用规则
        entity_id = args.apply_rules
        logger.info(f"对实体 {entity_id} 应用规则...")
        results = engine.apply_rules(entity_id)

        logger.info(f"推理结果数量: {len(results)}")
        for i, result in enumerate(results):
            logger.info(f"  结果 {i + 1}:")
            logger.info(f"    置信度: {result.confidence}")
            logger.info(f"    推理类型: {result.inference_type}")
            logger.info(f"    证据数量: {len(result.evidence)}")

    elif args.find_connections:
        # 查找指定实体的跨领域连接
        entity_id = args.find_connections
        logger.info(f"查找实体 {entity_id} 的跨领域连接...")
        result = engine.find_cross_domain_connections(entity_id)

        logger.info("跨领域连接结果:")
        logger.info(f"  置信度: {result.confidence}")
        logger.info(f"  推理类型: {result.inference_type}")
        connection_count = 0
        if isinstance(result.conclusion, dict):
            connection_count = result.conclusion.get("connection_count", 0)
        logger.info(f"  连接数量: {connection_count}")

    # 关闭引擎
    logger.info("关闭知识推理引擎...")
    engine.close()

    logger.info("完成")


if __name__ == "__main__":
    main()
