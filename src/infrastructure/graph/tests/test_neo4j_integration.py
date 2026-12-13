#!/usr/bin/env python3
"""
Neo4j集成测试

测试知识图谱系统与Neo4j的集成，包括大规模数据导入和查询性能。
"""

import json
import logging
import os
import random
import sys
import time
import unittest
from typing import Any, Dict, List, Optional


# 添加项目根目录到路径
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

# 导入知识图谱组件
from knowledge_graph.core.entity_model import EntityModel, EntityType
from knowledge_graph.core.graph_query import GraphQuery
from knowledge_graph.core.relation_manager import RelationManager, RelationQuery, RelationStorage
from knowledge_graph.core.relation_model import RelationModel, RelationType


# 配置日志
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


class Neo4jIntegrationTest(unittest.TestCase):
    """Neo4j集成测试"""

    # Neo4j连接配置
    NEO4J_CONFIG = {
        "uri": os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
        "username": os.environ.get("NEO4J_USERNAME", "neo4j"),
        "password": os.environ.get("NEO4J_PASSWORD", ""),
    }

    # 测试数据量
    SMALL_DATASET = 100  # 100个实体，200个关系
    MEDIUM_DATASET = 1000  # 1000个实体，5000个关系
    LARGE_DATASET = 10000  # 10000个实体，50000个关系

    def setUp(self) -> None:
        """初始化测试环境"""
        # 检查是否跳过大型测试
        self.skip_large_tests = os.environ.get("SKIP_LARGE_TESTS", "False").lower() == "true"

        # 创建关系管理器
        self.relation_manager = RelationManager(
            storage_type=RelationStorage.GRAPH_DB, graph_db_config=self.NEO4J_CONFIG
        )

        # 创建图查询引擎
        self.graph_query = GraphQuery(relation_manager=self.relation_manager)

    def tearDown(self) -> None:
        """清理测试环境"""
        # 清空关系
        self.relation_manager.clear_all()

        # 关闭连接
        self.relation_manager.close()

    def _generate_test_data(
        self, entity_count: int, relation_factor: float = 5.0
    ) -> Dict[str, Any]:
        """
        生成测试数据

        Args:
            entity_count: 实体数量
            relation_factor: 关系数量相对于实体数量的因子

        Returns:
            测试数据字典，包含实体和关系
        """
        logger.info(f"生成测试数据：{entity_count}个实体")

        # 实体类型列表
        entity_types = [
            EntityType.VULNERABILITY,
            EntityType.CODE_FUNCTION,
            EntityType.APP_COMPONENT,
            EntityType.SMART_CONTRACT,
            EntityType.CONCEPT,
            EntityType.TOOL,
        ]

        # 关系类型列表
        relation_types = [
            RelationType.AFFECTS,
            RelationType.CALLS,
            RelationType.CONTAINS,
            RelationType.DEPENDS_ON,
            RelationType.IMPLEMENTS,
            RelationType.MITIGATES,
            RelationType.PART_OF,
            RelationType.RELATED_TO,
        ]

        # 生成实体
        entities = []
        for i in range(entity_count):
            entity_type = random.choice(entity_types)

            # 根据类型生成合适的属性
            attrs = {}
            if entity_type == EntityType.VULNERABILITY:
                attrs = {
                    "severity": random.choice(["low", "medium", "high", "critical"]),
                    "cvss_score": round(random.uniform(0, 10), 1),
                    "status": random.choice(["open", "fixed", "in_progress"]),
                }
            elif entity_type == EntityType.CODE_FUNCTION:
                attrs = {
                    "source_file": f"file_{random.randint(1, 100)}.c",
                    "line_start": random.randint(1, 1000),
                    "line_end": random.randint(1, 1000),
                    "complexity": random.randint(1, 100),
                }

            # 创建实体
            entity = EntityModel.create_from_schema(
                entity_type=entity_type, name=f"entity_{i}", description=f"测试实体 {i}", **attrs
            )

            entities.append(entity)

        # 生成关系
        relations = []
        relation_count = int(entity_count * relation_factor)

        for i in range(relation_count):
            # 随机选择两个实体
            source_entity = random.choice(entities)
            target_entity = random.choice(entities)

            # 避免自环
            while target_entity.id == source_entity.id:
                target_entity = random.choice(entities)

            # 随机选择关系类型
            relation_type = random.choice(relation_types)

            # 创建关系
            relation = RelationModel.create(
                relation_type=relation_type,
                source_id=source_entity.id,
                target_id=target_entity.id,
                description=f"测试关系 {i}",
                confidence=random.uniform(0.5, 1.0),
                weight=random.uniform(0.1, 2.0),
            )

            relations.append(relation)

        logger.info(f"生成了 {len(entities)} 个实体和 {len(relations)} 个关系")

        return {"entities": entities, "relations": relations}

    def _measure_performance(self, func: Any, *args: Any, **kwargs: Any) -> Dict[str, float]:
        """
        测量函数性能

        Args:
            func: 要测量的函数
            *args, **kwargs: 函数参数

        Returns:
            性能指标
        """
        # 预热
        func(*args, **kwargs)

        # 执行多次并计算平均时间
        runs = 5
        times = []

        for _ in range(runs):
            start_time = time.time()
            func(*args, **kwargs)
            end_time = time.time()
            times.append(end_time - start_time)

        # 计算统计数据
        avg_time = sum(times) / len(times)
        min_time = min(times)
        max_time = max(times)

        return {"average": avg_time, "min": min_time, "max": max_time, "runs": runs}

    def test_connection(self) -> None:
        """测试Neo4j连接"""
        # 验证关系管理器是否正确初始化
        self.assertEqual(self.relation_manager.storage_type, RelationStorage.GRAPH_DB)
        self.assertIsNotNone(self.relation_manager.graph_db)

        # 验证是否可以添加和检索关系
        test_relation = RelationModel.create(
            relation_type=RelationType.RELATED_TO,
            source_id="test_source",
            target_id="test_target",
            description="测试关系",
        )

        relation_id = self.relation_manager.add_relation(test_relation)
        self.assertIsNotNone(relation_id)

        retrieved_relation = self.relation_manager.get_relation(relation_id)
        self.assertIsNotNone(retrieved_relation)
        self.assertEqual(retrieved_relation.source_id, "test_source")
        self.assertEqual(retrieved_relation.target_id, "test_target")

        logger.info("Neo4j连接测试通过")

    def test_small_dataset_import(self) -> Any:
        """测试小型数据集导入性能"""
        # 生成测试数据
        data = self._generate_test_data(self.SMALL_DATASET)

        # 测量批量添加性能
        def add_relations() -> Any:
            return self.relation_manager.batch_add_relations(data["relations"])

        performance = self._measure_performance(add_relations)

        # 验证导入是否成功
        count = self.relation_manager.get_relation_count()
        self.assertEqual(count, len(data["relations"]))

        logger.info(
            f"小型数据集导入性能：平均 {performance['average']:.4f}秒，"
            + f"最小 {performance['min']:.4f}秒，最大 {performance['max']:.4f}秒"
        )

    def test_medium_dataset_import(self) -> None:
        """测试中型数据集导入性能"""
        # 生成测试数据
        data = self._generate_test_data(self.MEDIUM_DATASET)

        # 测量批量添加性能
        start_time = time.time()
        ids = self.relation_manager.batch_add_relations(data["relations"])
        end_time = time.time()

        import_time = end_time - start_time

        # 验证导入是否成功
        count = self.relation_manager.get_relation_count()
        self.assertEqual(count, len(data["relations"]))

        # 计算导入速率
        import_rate = len(ids) / import_time

        logger.info(
            f"中型数据集导入性能：总时间 {import_time:.2f}秒，" + f"导入速率 {import_rate:.2f}条/秒"
        )

    def test_large_dataset_import(self) -> None:
        """测试大型数据集导入性能"""
        if self.skip_large_tests:
            self.skipTest("跳过大型数据集测试")

        # 生成测试数据
        data = self._generate_test_data(self.LARGE_DATASET)

        # 测量批量添加性能（分批导入）
        batch_size = 1000
        total_relations = len(data["relations"])
        total_time = 0

        for i in range(0, total_relations, batch_size):
            batch = data["relations"][i : i + batch_size]

            start_time = time.time()
            self.relation_manager.batch_add_relations(batch)
            end_time = time.time()

            batch_time = end_time - start_time
            total_time += batch_time

            logger.info(
                f"批次 {i // batch_size + 1}：导入 {len(batch)} 条关系，耗时 {batch_time:.2f}秒"
            )

        # 验证导入是否成功
        count = self.relation_manager.get_relation_count()
        self.assertEqual(count, total_relations)

        # 计算导入速率
        import_rate = total_relations / total_time

        logger.info(
            f"大型数据集导入性能：总时间 {total_time:.2f}秒，" + f"导入速率 {import_rate:.2f}条/秒"
        )

    def test_query_performance(self) -> Any:
        """测试查询性能"""
        # 生成测试数据
        data = self._generate_test_data(self.SMALL_DATASET, relation_factor=10.0)

        # 导入数据
        self.relation_manager.batch_add_relations(data["relations"])

        # 测试不同查询的性能

        # 1. 按关系类型查询
        def query_by_type() -> Any:
            query = RelationQuery(relation_types=[RelationType.AFFECTS])
            return self.relation_manager.query_relations(query)

        type_query_perf = self._measure_performance(query_by_type)
        logger.info(f"按关系类型查询性能：平均 {type_query_perf['average']:.4f}秒")

        # 2. 按实体ID查询
        if data["relations"]:
            test_entity_id = data["relations"][0].source_id

            def query_by_entity() -> Any:
                return self.relation_manager.get_entity_relations(test_entity_id)

            entity_query_perf = self._measure_performance(query_by_entity)
            logger.info(f"按实体ID查询性能：平均 {entity_query_perf['average']:.4f}秒")

        # 3. 路径查询
        if len(data["relations"]) >= 2:
            source_id = data["relations"][0].source_id
            target_id = data["relations"][-1].target_id

            def query_path() -> Any:
                return self.graph_query.find_path(source_id, target_id, max_depth=3)

            path_query_perf = self._measure_performance(query_path)
            logger.info(f"路径查询性能：平均 {path_query_perf['average']:.4f}秒")

        # 4. 子图探索
        if data["relations"]:
            center_id = data["relations"][0].source_id

            def explore_subgraph() -> Any:
                return self.graph_query.explore_subgraph(center_id, max_depth=2, max_nodes=50)

            subgraph_perf = self._measure_performance(explore_subgraph)
            logger.info(f"子图探索性能：平均 {subgraph_perf['average']:.4f}秒")

    def test_optimized_queries(self) -> None:
        """测试优化的Cypher查询"""
        # 生成并导入测试数据
        data = self._generate_test_data(self.MEDIUM_DATASET)
        self.relation_manager.batch_add_relations(data["relations"])

        # 获取测试实体ID
        if not data["relations"]:
            self.skipTest("没有测试数据")

        test_entity_id = data["relations"][0].source_id

        # 使用自定义Cypher查询（通过Neo4j驱动直接执行）
        if hasattr(self.relation_manager, "graph_db") and self.relation_manager.graph_db:
            try:
                # 1. 标准查询 - 获取实体的所有关系
                standard_query = """
                MATCH (source {id: $entity_id})-[r]-()
                RETURN r
                """

                # 2. 优化查询 - 使用USING索引提示
                optimized_query = """
                MATCH (source {id: $entity_id})-[r]-()
                USING INDEX source:Entity(id)
                RETURN r
                """

                # 3. 高级优化查询 - 预热+PROFILE
                advanced_query = """
                MATCH (source {id: $entity_id})-[r]-()
                USING INDEX source:Entity(id)
                WITH r
                RETURN r
                """

                # 执行查询并测量性能
                with self.relation_manager.graph_db.session() as session:
                    # 预热
                    session.run(standard_query, {"entity_id": test_entity_id})

                    # 标准查询性能
                    start_time = time.time()
                    standard_result = session.run(standard_query, {"entity_id": test_entity_id})
                    standard_relations = list(standard_result)
                    standard_time = time.time() - start_time

                    # 优化查询性能
                    start_time = time.time()
                    optimized_result = session.run(optimized_query, {"entity_id": test_entity_id})
                    optimized_relations = list(optimized_result)
                    optimized_time = time.time() - start_time

                    # 高级优化查询性能
                    start_time = time.time()
                    advanced_result = session.run(advanced_query, {"entity_id": test_entity_id})
                    advanced_relations = list(advanced_result)
                    advanced_time = time.time() - start_time

                    # 验证结果数量相同
                    self.assertEqual(len(standard_relations), len(optimized_relations))
                    self.assertEqual(len(standard_relations), len(advanced_relations))

                    # 记录性能差异
                    logger.info(f"标准查询时间: {standard_time:.4f}秒")
                    logger.info(f"优化查询时间: {optimized_time:.4f}秒")
                    logger.info(f"高级优化查询时间: {advanced_time:.4f}秒")

                    if standard_time > 0:
                        optimized_speedup = (standard_time - optimized_time) / standard_time * 100
                        advanced_speedup = (standard_time - advanced_time) / standard_time * 100

                        logger.info(f"优化查询提速: {optimized_speedup:.2f}%")
                        logger.info(f"高级优化查询提速: {advanced_speedup:.2f}%")

            except Exception as e:
                logger.error(f"执行Cypher查询时出错: {e}")
                raise

    def test_batch_operations(self) -> None:
        """测试批量操作性能"""
        # 生成测试数据
        data = self._generate_test_data(self.MEDIUM_DATASET)
        relations = data["relations"]

        # 测试不同批次大小的导入性能
        batch_sizes = [10, 100, 500, 1000]

        for batch_size in batch_sizes:
            # 清空数据库
            self.relation_manager.clear_all()

            # 分批导入
            total_time = 0
            total_relations = len(relations)

            for i in range(0, total_relations, batch_size):
                batch = relations[i : i + batch_size]

                start_time = time.time()
                self.relation_manager.batch_add_relations(batch)
                end_time = time.time()

                total_time += end_time - start_time

            # 验证导入数量
            count = self.relation_manager.get_relation_count()
            self.assertEqual(count, len(relations))

            # 计算导入速率
            import_rate = total_relations / total_time

            logger.info(
                f"批次大小 {batch_size}: 总时间 {total_time:.2f}秒，"
                + f"导入速率 {import_rate:.2f}条/秒"
            )


if __name__ == "__main__":
    unittest.main()
