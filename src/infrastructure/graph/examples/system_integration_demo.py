"""
知识图谱系统集成演示

这个脚本演示了知识图谱推理系统的系统集成功能，包括：
- Neo4j数据库集成
- 向量存储集成
- AI模型集成
- 统一分析引擎
- API服务

运行此脚本前请确保：
1. 本地或远程Neo4j实例已启动
2. 相关依赖已安装
3. 环境变量中包含必要的API密钥
"""

import json
import logging
import os
import sys
import time
from pathlib import Path


# 将项目根目录添加到路径
sys.path.append(str(Path(__file__).parent.parent))

from typing import Any

# 导入知识图谱推理系统
from src.infrastructure.graph.core.inference.integration_module import KnowledgeGraphInferenceSystem
from src.infrastructure.graph.core.inference.system_integration import create_system_integration
from src.infrastructure.graph.core.neo4j_connection_manager import Neo4jConnectionManager
from src.infrastructure.graph.core.vector_storage import VectorStorageManager


# 配置日志
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


def configure_system() -> Any:
    """配置系统集成参数"""
    # 从环境变量获取凭据
    neo4j_uri = os.environ.get("NEO4J_URI", "bolt://192.168.80.2:7687")
    neo4j_username = os.environ.get("NEO4J_USERNAME", "neo4j")
    neo4j_password = os.environ.get("NEO4J_PASSWORD", "")
    openai_api_key = os.environ.get("OPENAI_API_KEY", "")

    # 系统配置
    config = {
        "enable_system_integration": True,
        "system_integration": {
            "neo4j": {"uri": neo4j_uri, "username": neo4j_username, "password": neo4j_password},
            "vector_storage": {
                "collection_name": "knowledge_graph_demo",
                "embedding_dimension": 1536,
                "persistence_path": "./vector_db_demo",
            },
            "ai_model": {
                "model_provider": "openai",
                "model_name": "gpt-4",
                "api_key": openai_api_key,
            },
        },
    }

    return config


def demo_neo4j_integration(system: Any) -> None:
    """演示Neo4j集成功能"""
    logger.info("=== 演示Neo4j集成功能 ===")

    # 检查Neo4j连接
    if not system.system_integration:
        logger.error("系统集成模块未启用")
        return

    try:
        # 执行简单查询
        neo4j_integration = system.system_integration.neo4j_integration
        result = neo4j_integration.execute_query("MATCH (n) RETURN count(n) as count LIMIT 1")
        node_count = result.records[0]["count"] if result.records else 0
        logger.info(f"Neo4j数据库中的节点数量: {node_count}")

        # 演示查询优化
        optimized_query = neo4j_integration.optimize_query(
            "MATCH (n)-[r]->(m) WHERE n.name CONTAINS 'tech' RETURN n, r, m LIMIT 10"
        )
        logger.info(f"优化后的查询: {optimized_query}")

        # 演示批量操作
        batch_operations = [
            ("MERGE (n:Demo {name: $name}) RETURN n", {"name": "示例节点1"}),
            ("MERGE (n:Demo {name: $name}) RETURN n", {"name": "示例节点2"}),
            (
                "MATCH (a:Demo), (b:Demo) WHERE a.name = $name1 AND b.name = $name2 "
                "MERGE (a)-[r:RELATED_TO]->(b) RETURN a, r, b",
                {"name1": "示例节点1", "name2": "示例节点2"},
            ),
        ]
        batch_results = neo4j_integration.batch_operation(batch_operations)
        logger.info(f"批量操作结果数量: {len(batch_results)}")

        # 演示缓存功能
        cache_query = "MATCH (n:Demo) RETURN count(n) as count"
        start_time = time.time()
        first_result = neo4j_integration.execute_query(cache_query)
        first_query_time = time.time() - start_time

        start_time = time.time()
        second_result = neo4j_integration.execute_query(cache_query)
        second_query_time = time.time() - start_time

        logger.info(
            f"首次查询时间: {first_query_time:.6f}秒, 缓存查询时间: {second_query_time:.6f}秒"
        )
        logger.info(
            f"缓存加速比: {first_query_time / second_query_time if second_query_time > 0 else 'N/A'}"
        )

        # 清理测试数据
        neo4j_integration.execute_query("MATCH (n:Demo) DETACH DELETE n", read_only=False)
        logger.info("Neo4j集成功能演示完成")

    except Exception as e:
        logger.error(f"Neo4j集成演示失败: {e!s}")


def demo_vector_storage_integration(system: Any) -> None:
    """演示向量存储集成功能"""
    logger.info("=== 演示向量存储集成功能 ===")

    # 检查系统集成
    if not system.system_integration:
        logger.error("系统集成模块未启用")
        return

    try:
        # 获取向量存储集成组件
        vector_integration = system.system_integration.vector_integration

        # 添加示例向量
        texts = [
            "知识图谱是表示知识的一种方式，由节点和边组成",
            "Neo4j是一种图数据库，适合存储复杂的关联数据",
            "向量数据库可以存储和检索高维向量，支持语义搜索",
            "人工智能可以辅助知识图谱的构建和推理",
            "系统集成是将多个子系统连接起来形成一个有机整体",
        ]

        metadata = [
            {"domain": "知识表示", "confidence": 0.95},
            {"domain": "数据库", "confidence": 0.92},
            {"domain": "向量存储", "confidence": 0.89},
            {"domain": "人工智能", "confidence": 0.91},
            {"domain": "系统设计", "confidence": 0.93},
        ]

        # 生成IDs
        import uuid

        ids = [f"demo-{uuid.uuid4()}" for _ in range(len(texts))]

        # 添加向量
        logger.info(f"添加 {len(texts)} 个向量到向量存储...")
        result = vector_integration.add_vectors(texts, metadata, ids)
        logger.info(f"向量添加结果: {'成功' if result else '失败'}")

        # 执行向量搜索
        logger.info("执行向量相似度搜索...")
        search_result = vector_integration.search_similar(query="知识图谱和人工智能的关系", top_k=2)

        for i, item in enumerate(search_result):
            logger.info(f"搜索结果 #{i + 1}: 相似度={item['score']:.4f}, 内容='{item['content']}'")

        # 执行混合搜索
        logger.info("执行混合搜索（向量+关键词）...")
        hybrid_result = vector_integration.hybrid_search(query="Neo4j 数据库", top_k=2)

        for i, item in enumerate(hybrid_result):
            logger.info(
                f"混合搜索结果 #{i + 1}: 综合分数={item['score']:.4f}, "
                f"向量分数={item['original_score']:.4f}, "
                f"关键词分数={item['keyword_score']:.4f}, 内容='{item['content']}'"
            )

        # 删除测试数据
        vector_integration.delete_vectors(ids)
        logger.info("向量存储集成功能演示完成")

    except Exception as e:
        logger.error(f"向量存储集成演示失败: {e!s}")


def demo_ai_model_integration(system: Any) -> None:
    """演示AI模型集成功能"""
    logger.info("=== 演示AI模型集成功能 ===")

    # 检查系统集成
    if not system.system_integration:
        logger.error("系统集成模块未启用")
        return

    # 检查API密钥
    if not os.environ.get("OPENAI_API_KEY"):
        logger.warning("未找到 OPENAI_API_KEY 环境变量，跳过AI模型集成演示")
        return

    try:
        # 获取AI模型集成组件
        ai_integration = system.system_integration.ai_integration

        # 生成文本
        logger.info("执行文本生成...")
        prompt = "简要解释知识图谱推理的原理和应用场景"
        system_prompt = "你是一个专注于知识图谱和人工智能的助手。请提供简洁、准确的回答。"

        response = ai_integration.generate_text(prompt, system_prompt)
        logger.info(f"AI生成的回答: {response[:150]}..." if len(response) > 150 else response)

        # 实体提取
        logger.info("执行实体提取...")
        text = "Neo4j是一种图数据库，而TensorFlow和PyTorch是流行的深度学习框架，它们可以与知识图谱结合使用。"
        entities = ai_integration.extract_entities(text)

        logger.info(f"提取的实体: {json.dumps(entities, ensure_ascii=False, indent=2)}")

        # 关系提取
        logger.info("执行关系提取...")
        relations = ai_integration.extract_relations(text)

        logger.info(f"提取的关系: {json.dumps(relations, ensure_ascii=False, indent=2)}")

        # 知识验证
        logger.info("执行知识验证...")
        statement = "TensorFlow是一个由谷歌开发的开源机器学习框架"
        verification = ai_integration.verify_knowledge(statement)

        logger.info(f"知识验证结果: {json.dumps(verification, ensure_ascii=False, indent=2)}")

        logger.info("AI模型集成功能演示完成")

    except Exception as e:
        logger.error(f"AI模型集成演示失败: {e!s}")


def demo_unified_analysis(system: Any) -> None:
    """演示统一分析引擎功能"""
    logger.info("=== 演示统一分析引擎功能 ===")

    # 检查系统集成
    if not system.system_integration:
        logger.error("系统集成模块未启用")
        return

    try:
        # 准备演示数据
        neo4j_integration = system.system_integration.neo4j_integration

        # 创建一些示例数据用于演示
        setup_queries = [
            ("MERGE (n:Concept {name: '知识图谱', id: 'kg1'}) RETURN n", {}),
            ("MERGE (n:Concept {name: '图数据库', id: 'db1'}) RETURN n", {}),
            ("MERGE (n:Concept {name: '人工智能', id: 'ai1'}) RETURN n", {}),
            ("MERGE (n:Concept {name: '机器学习', id: 'ml1'}) RETURN n", {}),
            (
                "MATCH (a:Concept), (b:Concept) WHERE a.name = '知识图谱' AND b.name = '图数据库' "
                "MERGE (a)-[r:USES]->(b) RETURN a, r, b",
                {},
            ),
            (
                "MATCH (a:Concept), (b:Concept) WHERE a.name = '知识图谱' AND b.name = '人工智能' "
                "MERGE (a)-[r:RELATED_TO]->(b) RETURN a, r, b",
                {},
            ),
            (
                "MATCH (a:Concept), (b:Concept) WHERE a.name = '人工智能' AND b.name = '机器学习' "
                "MERGE (a)-[r:INCLUDES]->(b) RETURN a, r, b",
                {},
            ),
        ]

        for query, params in setup_queries:
            neo4j_integration.execute_query(query, params, read_only=False)

        logger.info("创建示例数据完成")

        # 执行统一分析
        analysis_engine = system.system_integration.analysis_engine

        # 1. 使用统一分析执行丰富的知识查询
        logger.info("执行丰富的知识查询...")
        query_result = analysis_engine.enriched_knowledge_query(
            query="知识图谱", include_vectors=True, include_ai_verification=True
        )

        # 输出结果摘要
        graph_nodes = query_result.get("graph_results", {}).get("nodes", [])
        graph_rels = query_result.get("graph_results", {}).get("relationships", [])

        logger.info(f"查询结果: {len(graph_nodes)} 个节点, {len(graph_rels)} 个关系")
        logger.info(f"查询时间: {query_result.get('query_time_ms', 0)} 毫秒")

        # 2. 执行知识验证流水线
        logger.info("执行知识验证流水线...")
        statement = "知识图谱利用图数据库存储和查询数据"
        verification_result = analysis_engine.knowledge_verification_pipeline(statement)

        confidence = verification_result.get("confidence", 0)
        matches = verification_result.get("neo4j_matches", [])
        ai_verification = verification_result.get("ai_verification", {})

        logger.info(f"陈述验证结果: 置信度={confidence:.4f}")
        logger.info(f"匹配关系数量: {len(matches)}")
        logger.info(
            f"AI验证: {ai_verification.get('is_valid', False)}, 理由: {ai_verification.get('reasoning', '无')[:100]}..."
        )

        # 3. 执行多系统并行查询
        logger.info("执行多系统并行查询...")
        parallel_result = analysis_engine.multi_system_query("图数据库")

        graph_data = parallel_result.get("graph_results", {})
        vector_data = parallel_result.get("vector_results", [])
        ai_insights = parallel_result.get("ai_insights", "")

        logger.info(
            f"并行查询结果: {len(graph_data.get('nodes', []))} 个节点, {len(vector_data)} 个向量结果"
        )
        logger.info(f"AI洞见: {ai_insights[:100]}..." if len(ai_insights) > 100 else ai_insights)

        # 清理示例数据
        neo4j_integration.execute_query("MATCH (n:Concept) DETACH DELETE n", read_only=False)
        logger.info("统一分析引擎功能演示完成")

    except Exception as e:
        logger.error(f"统一分析引擎演示失败: {e!s}")


def demo_api_service(system: Any) -> None:
    """演示API服务功能"""
    logger.info("=== 演示API服务功能 ===")

    # 检查系统集成
    if not system.system_integration:
        logger.error("系统集成模块未启用")
        return

    try:
        # 获取API服务
        api_service = system.system_integration.api_service

        # 1. 查询知识
        logger.info("通过API服务查询知识...")
        query_result = api_service.query_knowledge(
            query="知识图谱技术", include_vectors=True, include_ai_verification=True
        )

        # 2. 验证陈述
        logger.info("通过API服务验证知识陈述...")
        statement = "Neo4j是一种流行的图数据库"
        verification_result = api_service.verify_statement(statement)

        # 3. 并行查询
        logger.info("通过API服务执行并行查询...")
        parallel_result = api_service.parallel_query("图数据库和AI")

        # 4. 获取API指标
        logger.info("获取API服务指标...")
        metrics = api_service.get_api_metrics()

        logger.info(f"API服务请求总数: {metrics.get('request_count', 0)}")
        logger.info(f"API服务成功率: {metrics.get('success_rate', 0):.4f}")
        logger.info(f"API服务平均延迟: {metrics.get('avg_latency', 0):.4f} 秒")

        logger.info("API服务功能演示完成")

    except Exception as e:
        logger.error(f"API服务演示失败: {e!s}")


def run_demo() -> None:
    """运行完整演示"""
    logger.info("=== 知识图谱系统集成演示开始 ===")

    # 配置系统
    config = configure_system()

    # 创建推理系统
    logger.info("创建知识图谱推理系统...")
    system = KnowledgeGraphInferenceSystem(config=config)

    try:
        # 检查系统集成是否启用
        if not system.system_integration:
            logger.error("系统集成模块未启用，请检查配置")
            return

        logger.info("系统集成模块初始化成功")

        # 运行各个演示
        demo_neo4j_integration(system)
        demo_vector_storage_integration(system)
        demo_ai_model_integration(system)
        demo_unified_analysis(system)
        demo_api_service(system)

        # 获取系统指标
        logger.info("获取整体系统指标...")
        metrics = system.get_system_metrics()

        if "system_integration" in metrics:
            si_metrics = metrics["system_integration"]
            for component, component_metrics in si_metrics.items():
                if component != "system_integration":
                    logger.info(f"{component} 组件指标:")
                    logger.info(f"  - 请求数: {component_metrics.get('request_count', 0)}")
                    logger.info(f"  - 成功率: {component_metrics.get('success_rate', 0):.4f}")
                    logger.info(f"  - 平均延迟: {component_metrics.get('avg_latency', 0):.4f} 秒")

    finally:
        # 关闭系统
        logger.info("关闭系统...")
        system.close()

    logger.info("=== 知识图谱系统集成演示完成 ===")


if __name__ == "__main__":
    # 运行演示
    run_demo()
