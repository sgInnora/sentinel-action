#!/usr/bin/env python3
"""
知识推理引擎测试脚本

测试知识图谱的关系推理、规则推理、不确定性推理和跨领域连接功能。
"""

import json
import logging
import os
from typing import Any, Dict, List


# 配置日志
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)

logger = logging.getLogger(__name__)

# 导入知识图谱模块
from src.infrastructure.graph.core.entity_model import EntityModel, EntityType
from src.infrastructure.graph.core.graph_query import GraphQuery
from src.infrastructure.graph.core.inference.cross_domain import CrossDomainConnector, DomainType

# 导入推理引擎模块
from src.infrastructure.graph.core.inference.inference_engine import InferenceEngine
from src.infrastructure.graph.core.inference.relation_inference import RelationInferenceEngine
from src.infrastructure.graph.core.inference.rule_engine import RuleEngine
from src.infrastructure.graph.core.inference.uncertainty import UncertaintyHandler
from src.infrastructure.graph.core.relation_manager import RelationManager, RelationStorage
from src.infrastructure.graph.core.relation_model import RelationModel, RelationType
from src.infrastructure.graph.core.vector_storage import VectorStorageManager


def setup_test_data(relation_manager: RelationManager) -> Dict[str, str]:
    """
    设置测试数据

    Args:
        relation_manager: 关系管理器

    Returns:
        实体ID字典
    """
    logger.info("设置测试数据...")

    # 创建安全领域实体
    vuln_id = "vuln-001"
    exploit_id = "exploit-001"
    mitigation_id = "patch-001"

    # 创建代码领域实体
    component_id = "component-001"
    function_id = "function-001"
    module_id = "module-001"

    # 创建应用领域实体
    app_id = "app-001"
    service_id = "service-001"

    # 创建Web3领域实体
    contract_id = "contract-001"
    wallet_id = "wallet-001"

    # 创建关系
    # 安全领域关系
    vuln_affects = RelationModel.create(
        relation_type=RelationType.AFFECTS,
        source_id=vuln_id,
        target_id=component_id,
        description="漏洞001影响组件001",
        confidence=0.9,
        affected_version="1.0.0",
        source_domain="security",
        target_domain="code",
    )

    exploit_exploits = RelationModel.create(
        relation_type=RelationType.EXPLOITS,
        source_id=exploit_id,
        target_id=vuln_id,
        description="利用程序001利用漏洞001",
        confidence=0.8,
        source_domain="security",
        target_domain="security",
    )

    mitigation_mitigates = RelationModel.create(
        relation_type=RelationType.MITIGATES,
        source_id=mitigation_id,
        target_id=vuln_id,
        description="补丁001缓解漏洞001",
        confidence=0.95,
        patch_version="1.0.1",
        source_domain="security",
        target_domain="security",
    )

    # 代码领域关系
    component_contains = RelationModel.create(
        relation_type=RelationType.CONTAINS,
        source_id=component_id,
        target_id=function_id,
        description="组件001包含函数001",
        confidence=0.9,
        source_domain="code",
        target_domain="code",
    )

    module_contains = RelationModel.create(
        relation_type=RelationType.CONTAINS,
        source_id=module_id,
        target_id=component_id,
        description="模块001包含组件001",
        confidence=0.9,
        source_domain="code",
        target_domain="code",
    )

    function_calls = RelationModel.create(
        relation_type=RelationType.CALLS,
        source_id=function_id,
        target_id="function-002",
        description="函数001调用函数002",
        confidence=0.9,
        source_domain="code",
        target_domain="code",
    )

    # 应用领域关系
    app_contains = RelationModel.create(
        relation_type=RelationType.CONTAINS,
        source_id=app_id,
        target_id=service_id,
        description="应用001包含服务001",
        confidence=0.9,
        source_domain="application",
        target_domain="application",
    )

    service_uses_permission = RelationModel.create(
        relation_type=RelationType.USES_PERMISSION,
        source_id=service_id,
        target_id="permission-001",
        description="服务001使用权限001",
        confidence=0.8,
        source_domain="application",
        target_domain="application",
    )

    # Web3领域关系
    contract_interacts = RelationModel.create(
        relation_type=RelationType.INTERACTS_WITH,
        source_id=contract_id,
        target_id=wallet_id,
        description="合约001与钱包001交互",
        confidence=0.7,
        source_domain="web3",
        target_domain="web3",
    )

    # 跨领域关系
    component_implements = RelationModel.create(
        relation_type=RelationType.IMPLEMENTS,
        source_id=component_id,
        target_id=service_id,
        description="组件001实现服务001",
        confidence=0.85,
        source_domain="code",
        target_domain="application",
    )

    contract_related = RelationModel.create(
        relation_type=RelationType.RELATED_TO,
        source_id=contract_id,
        target_id=vuln_id,
        description="合约001与漏洞001相关",
        confidence=0.6,
        source_domain="web3",
        target_domain="security",
    )

    # 添加关系
    relations = [
        vuln_affects,
        exploit_exploits,
        mitigation_mitigates,
        component_contains,
        module_contains,
        function_calls,
        app_contains,
        service_uses_permission,
        contract_interacts,
        component_implements,
        contract_related,
    ]

    for relation in relations:
        relation_manager.add_relation(relation)

    logger.info(f"已添加 {len(relations)} 条关系")

    # 返回实体ID字典
    return {
        "vuln_id": vuln_id,
        "exploit_id": exploit_id,
        "mitigation_id": mitigation_id,
        "component_id": component_id,
        "function_id": function_id,
        "module_id": module_id,
        "app_id": app_id,
        "service_id": service_id,
        "contract_id": contract_id,
        "wallet_id": wallet_id,
    }


def test_relation_inference(engine: InferenceEngine, entity_ids: Dict[str, str]) -> None:
    """
    测试关系推理

    Args:
        engine: 推理引擎
        entity_ids: 实体ID字典
    """
    logger.info("\n===== 测试关系推理 =====")

    # 对漏洞实体进行关系推理
    vuln_id = entity_ids["vuln_id"]
    logger.info(f"对漏洞 {vuln_id} 进行关系推理...")

    vuln_results = engine.infer_new_relations(vuln_id)
    logger.info(f"漏洞关系推理结果数量: {len(vuln_results)}")

    for i, result in enumerate(vuln_results):
        logger.info(f"  结果 {i + 1}:")
        logger.info(f"    推理类型: {result.inference_type}")
        logger.info(f"    置信度: {result.confidence:.2f}")

        if isinstance(result.conclusion, dict):
            relation_type = result.conclusion.get("relation_type", "未知")
            source_id = result.conclusion.get("source_id", "未知")
            target_id = result.conclusion.get("target_id", "未知")
            logger.info(f"    关系: {source_id} -{relation_type}-> {target_id}")

    # 对组件实体进行关系推理
    component_id = entity_ids["component_id"]
    logger.info(f"\n对组件 {component_id} 进行关系推理...")

    component_results = engine.infer_new_relations(component_id)
    logger.info(f"组件关系推理结果数量: {len(component_results)}")

    for i, result in enumerate(component_results):
        logger.info(f"  结果 {i + 1}:")
        logger.info(f"    推理类型: {result.inference_type}")
        logger.info(f"    置信度: {result.confidence:.2f}")

        if isinstance(result.conclusion, dict):
            relation_type = result.conclusion.get("relation_type", "未知")
            source_id = result.conclusion.get("source_id", "未知")
            target_id = result.conclusion.get("target_id", "未知")
            logger.info(f"    关系: {source_id} -{relation_type}-> {target_id}")


def test_rule_inference(engine: InferenceEngine, entity_ids: Dict[str, str]) -> None:
    """
    测试规则推理

    Args:
        engine: 推理引擎
        entity_ids: 实体ID字典
    """
    logger.info("\n===== 测试规则推理 =====")

    # 对应用服务实体应用规则
    service_id = entity_ids["service_id"]
    logger.info(f"对服务 {service_id} 应用规则...")

    # 添加额外的上下文信息
    context = {
        "entity_type": "app_component",
        "permissions": ["android.permission.ACCESS_FINE_LOCATION", "android.permission.INTERNET"],
        "cvss_score": 0.0,  # 非漏洞实体
    }

    service_results = engine.apply_rules(service_id, context=context)
    logger.info(f"服务规则推理结果数量: {len(service_results)}")

    for i, result in enumerate(service_results):
        logger.info(f"  结果 {i + 1}:")
        logger.info(f"    推理类型: {result.inference_type}")
        logger.info(f"    置信度: {result.confidence:.2f}")

        if isinstance(result.conclusion, dict):
            rule_id = result.conclusion.get("rule_id", "未知")
            rule_name = result.conclusion.get("rule_name", "未知")
            logger.info(f"    规则: {rule_id} ({rule_name})")

            actions = result.conclusion.get("actions", [])
            logger.info(f"    执行动作: {actions}")

    # 对漏洞实体应用规则
    vuln_id = entity_ids["vuln_id"]
    logger.info(f"\n对漏洞 {vuln_id} 应用规则...")

    # 添加额外的上下文信息
    context = {
        "entity_type": "vulnerability",
        "cvss_score": 8.5,  # 高风险漏洞
        "permissions": [],
    }

    vuln_results = engine.apply_rules(vuln_id, context=context)
    logger.info(f"漏洞规则推理结果数量: {len(vuln_results)}")

    for i, result in enumerate(vuln_results):
        logger.info(f"  结果 {i + 1}:")
        logger.info(f"    推理类型: {result.inference_type}")
        logger.info(f"    置信度: {result.confidence:.2f}")

        if isinstance(result.conclusion, dict):
            rule_id = result.conclusion.get("rule_id", "未知")
            rule_name = result.conclusion.get("rule_name", "未知")
            logger.info(f"    规则: {rule_id} ({rule_name})")

            actions = result.conclusion.get("actions", [])
            logger.info(f"    执行动作: {actions}")


def test_cross_domain(engine: InferenceEngine, entity_ids: Dict[str, str]) -> None:
    """
    测试跨领域连接

    Args:
        engine: 推理引擎
        entity_ids: 实体ID字典
    """
    logger.info("\n===== 测试跨领域连接 =====")

    # 测试漏洞的跨领域连接
    vuln_id = entity_ids["vuln_id"]
    logger.info(f"查找漏洞 {vuln_id} 的跨领域连接...")

    vuln_result = engine.find_cross_domain_connections(vuln_id)

    if isinstance(vuln_result.conclusion, dict):
        source_domain = vuln_result.conclusion.get("source_domain", "未知")
        connection_count = vuln_result.conclusion.get("connection_count", 0)
        logger.info(f"漏洞的领域: {source_domain}")
        logger.info(f"跨领域连接数量: {connection_count}")

        connections = vuln_result.conclusion.get("connections", [])
        for i, conn in enumerate(connections[:3]):  # 只显示前3个连接
            target_id = conn.get("target_id", "未知")
            target_domain = conn.get("target_domain", "未知")
            relation_type = conn.get("relation_type", "未知")
            confidence = conn.get("confidence", 0.0)

            logger.info(
                f"  连接 {i + 1}: {vuln_id} -{relation_type}-> {target_id} ({target_domain}), 置信度: {confidence:.2f}"
            )

    # 测试组件的跨领域连接
    component_id = entity_ids["component_id"]
    logger.info(f"\n查找组件 {component_id} 的跨领域连接...")

    component_result = engine.find_cross_domain_connections(component_id)

    if isinstance(component_result.conclusion, dict):
        source_domain = component_result.conclusion.get("source_domain", "未知")
        connection_count = component_result.conclusion.get("connection_count", 0)
        logger.info(f"组件的领域: {source_domain}")
        logger.info(f"跨领域连接数量: {connection_count}")

        connections = component_result.conclusion.get("connections", [])
        for i, conn in enumerate(connections[:3]):  # 只显示前3个连接
            target_id = conn.get("target_id", "未知")
            target_domain = conn.get("target_domain", "未知")
            relation_type = conn.get("relation_type", "未知")
            confidence = conn.get("confidence", 0.0)

            logger.info(
                f"  连接 {i + 1}: {component_id} -{relation_type}-> {target_id} ({target_domain}), 置信度: {confidence:.2f}"
            )


def test_uncertainty(engine: InferenceEngine, entity_ids: Dict[str, str]) -> None:
    """
    测试不确定性推理

    Args:
        engine: 推理引擎
        entity_ids: 实体ID字典
    """
    logger.info("\n===== 测试不确定性推理 =====")

    # 对漏洞实体进行关系推理
    vuln_id = entity_ids["vuln_id"]
    logger.info(f"对漏洞 {vuln_id} 进行关系推理，并分析不确定性...")

    vuln_results = engine.infer_new_relations(vuln_id)

    if vuln_results:
        result = vuln_results[0]  # 取第一个结果

        # 获取不确定性解释
        uncertainty_info = engine.explain_inference(
            f"relation_inference_{vuln_id}_{result.inference_type}"
        )

        if "uncertainty" in uncertainty_info:
            uncertainty = uncertainty_info["uncertainty"]
            logger.info("不确定性信息:")
            logger.info(f"  类型: {uncertainty.get('type', '未知')}")
            logger.info(f"  置信度: {uncertainty.get('confidence', 0.0):.2f}")
            logger.info(f"  描述: {uncertainty.get('description', '无描述')}")

            if "factors" in uncertainty:
                factors = uncertainty["factors"]
                logger.info("  影响因素:")
                for key, value in factors.items():
                    logger.info(f"    {key}: {value}")


def main() -> None:
    """主函数"""
    logger.info("开始测试知识推理引擎...")

    # 创建临时数据目录
    os.makedirs("./data/relations", exist_ok=True)
    os.makedirs("./data/vector_storage", exist_ok=True)

    # 创建关系管理器
    relation_manager = RelationManager(
        storage_type=RelationStorage.MEMORY  # 使用内存存储以简化测试
    )

    # 创建向量存储管理器
    vector_storage = VectorStorageManager(
        config={"collection_name": "test_entities", "persist_directory": "./data/vector_storage"}
    )

    # 创建图查询
    graph_query = GraphQuery(relation_manager=relation_manager, vector_storage=vector_storage)

    # 创建推理引擎
    engine = InferenceEngine(
        relation_manager=relation_manager, graph_query=graph_query, vector_storage=vector_storage
    )

    # 设置测试数据
    entity_ids = setup_test_data(relation_manager)

    # 运行测试
    test_relation_inference(engine, entity_ids)
    test_rule_inference(engine, entity_ids)
    test_cross_domain(engine, entity_ids)
    test_uncertainty(engine, entity_ids)

    # 关闭引擎
    engine.close()

    logger.info("\n测试完成")


if __name__ == "__main__":
    main()
